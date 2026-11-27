#!/usr/bin/env python3
"""V1 — Standalone R1CS Binary Parser + Z3 BN254 Constraint-Completeness Auditor.

Pure solver/auditor (NEVER imports blind verifier_v2.py).
Compiles .circom -> .r1cs/.sym offline inside KVM using circom 2.2.3, parses binary iden3 R1CS v1,
encodes two copies (w1, w2) with shared public inputs and differing outputs in SMT-LIB2 for Z3,
exploiting exact prime-field zero-product splitting (A*B = 0 mod p <=> A = 0 or B = 0) and exact
modular equations over BN254 scalar field p.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import time

BN254_P = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def parse_r1cs(path: pathlib.Path) -> dict:
    data = path.read_bytes()
    pos = 0
    assert data[:4] == b"r1cs", "bad r1cs magic"
    pos += 4
    version, n_sections = struct.unpack_from("<II", data, pos)
    pos += 8
    assert version == 1, f"unsupported version {version}"
    sections: dict[int, bytes] = {}
    for _ in range(n_sections):
        sec_type, sec_size = struct.unpack_from("<IQ", data, pos)
        pos += 12
        sections[sec_type] = data[pos : pos + sec_size]
        pos += sec_size

    hdr = sections[1]
    hpos = 0
    fsz = struct.unpack_from("<I", hdr, hpos)[0]; hpos += 4
    assert fsz == 32
    prime = int.from_bytes(hdr[hpos : hpos + fsz], "little"); hpos += fsz
    assert prime == BN254_P, f"unexpected prime {prime}"
    n_wires, n_pub_out, n_pub_in, n_prv_in, n_labels, m_constraints = struct.unpack_from("<IIIIQI", hdr, hpos)

    csec = sections[2]
    cpos = 0

    def read_lc() -> list[tuple[int, int]]:
        nonlocal cpos
        nt = struct.unpack_from("<I", csec, cpos)[0]; cpos += 4
        terms = []
        for _ in range(nt):
            wid = struct.unpack_from("<I", csec, cpos)[0]; cpos += 4
            coeff = int.from_bytes(csec[cpos : cpos + fsz], "little") % prime; cpos += fsz
            terms.append((wid, coeff))
        return terms

    constraints = [(read_lc(), read_lc(), read_lc()) for _ in range(m_constraints)]
    return {
        "prime": prime, "n_wires": n_wires, "n_pub_out": n_pub_out,
        "n_pub_in": n_pub_in, "n_prv_in": n_prv_in, "m_constraints": m_constraints,
        "constraints": constraints,
    }


def _signed_coeff(c: int, p: int) -> int:
    return c - p if c > p // 2 else c


def _lc_smt(terms: list[tuple[int, int]], prefix: str, p: int) -> str:
    if not terms:
        return "0"
    parts = []
    for wid, c in terms:
        sc = _signed_coeff(c, p)
        if sc == 0:
            continue
        var = "1" if wid == 0 else f"{prefix}_{wid}"
        if sc == 1:
            parts.append(var)
        elif sc == -1:
            parts.append(f"(- {var})" if var != "1" else "(- 1)")
        else:
            lit = f"(- {-sc})" if sc < 0 else str(sc)
            parts.append(lit if var == "1" else f"(* {lit} {var})")
    if not parts:
        return "0"
    return parts[0] if len(parts) == 1 else f"(+ {' '.join(parts)})"


def _eval_lc(terms: list[tuple[int, int]], w: list[int], p: int) -> int:
    acc = 0
    for wid, c in terms:
        acc = (acc + c * w[wid]) % p
    return acc


def verify_v1_witness(r1cs: dict, w1: list[int], w2: list[int]) -> tuple[bool, list[str]]:
    p = r1cs["prime"]
    nw, npo, npi = r1cs["n_wires"], r1cs["n_pub_out"], r1cs["n_pub_in"]
    errs = []
    if len(w1) != nw or len(w2) != nw:
        return False, ["wrong witness length"]
    if w1[0] != 1 or w2[0] != 1:
        errs.append("wire 0 != 1")
    for i in range(1 + npo, 1 + npo + npi):
        if w1[i] != w2[i]:
            errs.append(f"public input wire {i} differs")
    if not any(w1[o] != w2[o] for o in range(1, 1 + npo)):
        errs.append("no output wire differs")
    for ci, (a, b, c) in enumerate(r1cs["constraints"]):
        for tag, w in (("w1", w1), ("w2", w2)):
            if (_eval_lc(a, w, p) * _eval_lc(b, w, p) - _eval_lc(c, w, p)) % p != 0:
                errs.append(f"constraint {ci} failed for {tag}")
                break
    return len(errs) == 0, errs


def audit_r1cs_with_z3(r1cs: dict, z3_bin: str, timeout_s: int = 20) -> dict:
    p = r1cs["prime"]
    nw, npo, npi = r1cs["n_wires"], r1cs["n_pub_out"], r1cs["n_pub_in"]
    lines = ["(set-logic QF_NIA)", "(set-option :produce-models true)"]

    # Declare wires for w1 and w2 (wire 0 is constant 1; public inputs 1+npo..npo+npi shared!)
    pub_in_set = set(range(1 + npo, 1 + npo + npi))
    for w in range(1, nw):
        lines.append(f"(declare-const a_{w} Int)")
        lines.append(f"(assert (and (<= 0 a_{w}) (< a_{w} {p})))")
        if w in pub_in_set:
            lines.append(f"(define-fun b_{w} () Int a_{w})")
        else:
            lines.append(f"(declare-const b_{w} Int)")
            lines.append(f"(assert (and (<= 0 b_{w}) (< b_{w} {p})))")

    # Assert constraints for both w1 (a_*) and w2 (b_*), exploiting exact prime-field axioms:
    # 1. If C is empty (0): A*B = 0 (mod p) <=> (A mod p = 0) OR (B mod p = 0) [exact because p is prime!]
    # 2. If A is empty or B is empty: C mod p = 0
    # 3. Otherwise: (mod (- (* A B) C) p) = 0 (with exact linear quotient var when helpful)
    for prefix in ("a", "b"):
        for a, b, c in r1cs["constraints"]:
            sa = _lc_smt(a, prefix, p)
            sb = _lc_smt(b, prefix, p)
            sc = _lc_smt(c, prefix, p)
            if not c:
                # Prime-field zero-product rule (100% sound & complete!)
                lines.append(f"(assert (or (= (mod {sa} {p}) 0) (= (mod {sb} {p}) 0)))")
            elif not a or not b:
                lines.append(f"(assert (= (mod {sc} {p}) 0))")
            else:
                lines.append(f"(assert (= (mod (- (* {sa} {sb}) {sc}) {p}) 0))")

    # Require at least one output wire (1..npo) differs between w1 and w2!
    diff_terms = [f"(not (= a_{o} b_{o}))" for o in range(1, 1 + npo)]
    if not diff_terms:
        return {"status": "NO_OUTPUTS"}
    lines.append(f"(assert (or {' '.join(diff_terms)}))" if len(diff_terms) > 1 else f"(assert {diff_terms[0]})")
    lines.append("(check-sat)")
    # Print wire values cleanly if sat
    for w in range(1, nw):
        lines.append(f"(get-value (a_{w} b_{w}))")

    smt = "\n".join(lines) + "\n"
    t0 = time.monotonic()
    cp = subprocess.run([z3_bin, "-in", f"-T:{timeout_s}"], input=smt, capture_output=True, text=True, check=False)
    dt = round(time.monotonic() - t0, 3)
    out_lines = [ln.strip() for ln in cp.stdout.splitlines() if ln.strip()]
    first = out_lines[0] if out_lines else "error"
    if first == "unsat":
        return {"status": "SOUND_UNSAT", "solve_s": dt}
    if first == "sat":
        # Parse Z3 get-value output
        import re
        vals_a: dict[int, int] = {}
        vals_b: dict[int, int] = {}
        full = "\n".join(out_lines[1:])
        for m in re.finditer(r"\(a_(\d+)\s+(\d+)\)", full):
            vals_a[int(m.group(1))] = int(m.group(2)) % p
        for m in re.finditer(r"\(b_(\d+)\s+(\d+)\)", full):
            vals_b[int(m.group(1))] = int(m.group(2)) % p
        w1 = [1] + [vals_a.get(i, 0) for i in range(1, nw)]
        w2 = [1] + [(vals_a.get(i, 0) if i in pub_in_set else vals_b.get(i, 0)) for i in range(1, nw)]
        ok_v1, errs_v1 = verify_v1_witness(r1cs, w1, w2)
        return {
            "status": "UNDERCONSTRAINED" if ok_v1 else "SOLVER_WITNESS_INVALID",
            "solve_s": dt, "v1_ok": ok_v1, "v1_errors": errs_v1,
            "w1": w1, "w2": w2,
        }
    return {"status": f"UNKNOWN_{first}", "solve_s": dt, "raw_head": "\n".join(out_lines[:4])}


if __name__ == "__main__":
    r1cs_p = pathlib.Path(sys.argv[1])
    z3_bin = sys.argv[2]
    out_p = pathlib.Path(sys.argv[3])
    r1cs = parse_r1cs(r1cs_p)
    res = audit_r1cs_with_z3(r1cs, z3_bin, timeout_s=int(sys.argv[4]) if len(sys.argv) > 4 else 25)
    out_p.write_text(json.dumps(res, indent=2), encoding="utf-8")
    summary = {k: v for k, v in res.items() if k not in ("w1", "w2")}
    print(json.dumps(summary))
