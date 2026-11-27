#!/usr/bin/env python3
"""Deterministic driver for the Z0 synthetic Circom R1CS suite (compile + V1 audit + blind V2 verify).

Usage:
  python3 run_pilot2_z0.py [--circom /path/to/circom] [--z3 /path/to/z3] [--out /path/to/outdir]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

REPO_DIR = pathlib.Path(__file__).resolve().parent

FIXTURES = [
    ("bug1_missing_bit_check.circom", "UNDERCONSTRAINED"),
    ("bug2_unchecked_iszero_inv.circom", "UNDERCONSTRAINED"),
    ("bug3_missing_msb_bool.circom", "UNDERCONSTRAINED"),
    ("ctrl1_sound_num2bits8.circom", "SOUND_UNSAT"),
    ("ctrl2_sound_iszero.circom", "SOUND_UNSAT"),
    ("ctrl3_sound_mux1_4bit.circom", "SOUND_UNSAT"),
]


def main() -> int:
    ap = argparse.ArgumentParser(description="Compile, audit, and dual-verify the Z0 synthetic Circom R1CS suite.")
    ap.add_argument("--circom", default=None, help="Path to circom 2.x binary (defaults to PATH lookup)")
    ap.add_argument("--z3", default=None, help="Path to z3 SMT solver binary (defaults to PATH lookup)")
    ap.add_argument("--out", type=pathlib.Path, default=None, help="Output directory (defaults to a fresh temp directory)")
    args = ap.parse_args()

    circom_bin = args.circom or shutil.which("circom")
    z3_bin = args.z3 or shutil.which("z3")
    if not circom_bin:
        print("ERROR: circom binary not found on PATH; pass --circom /path/to/circom", file=sys.stderr)
        return 2
    if not z3_bin:
        print("ERROR: z3 binary not found on PATH; pass --z3 /path/to/z3", file=sys.stderr)
        return 2

    out_dir = args.out if args.out is not None else pathlib.Path(tempfile.mkdtemp(prefix="zk_z0_run_"))
    t0 = time.monotonic()
    build_dir = out_dir / "r1cs"
    pair_dir = out_dir / "pairs"
    build_dir.mkdir(parents=True, exist_ok=True)
    pair_dir.mkdir(parents=True, exist_ok=True)

    results = []
    bugs_caught = 0
    controls_proved = 0
    ctrl_fp = 0
    compile_errors = 0
    unexpected_statuses = 0
    tamp_caught = False

    for fname, expected in FIXTURES:
        src = REPO_DIR / "z0_fixtures" / fname
        stem = src.stem
        cc = subprocess.run(
            [circom_bin, str(src), "--r1cs", "--sym", "-o", str(build_dir)],
            capture_output=True, text=True, timeout=30, check=False,
        )
        r1cs_p = build_dir / f"{stem}.r1cs"
        if cc.returncode != 0 or not r1cs_p.is_file():
            compile_errors += 1
            results.append({"fixture": fname, "expected": expected, "compile_rc": cc.returncode, "err": cc.stderr[-300:]})
            print(f"Z0 {fname:32s}: COMPILE_ERROR rc={cc.returncode}", flush=True)
            continue
        pair_p = pair_dir / f"{stem}_pair.json"
        av1 = subprocess.run(
            [sys.executable, str(REPO_DIR / "auditor_v1.py"), str(r1cs_p), z3_bin, str(pair_p), "25"],
            capture_output=True, text=True, timeout=40, check=False,
        )
        v1_sum = json.loads(av1.stdout.strip().splitlines()[-1]) if av1.stdout.strip() else {"status": "ERROR", "err": av1.stderr[-300:]}
        row = {"fixture": fname, "expected": expected, "r1cs_sha256": hashlib.sha256(r1cs_p.read_bytes()).hexdigest(), "v1": v1_sum}
        got_status = v1_sum.get("status")
        # Independently verify witness pair with blind verifier_v2.py
        if got_status == "UNDERCONSTRAINED":
            v2 = subprocess.run(
                [sys.executable, str(REPO_DIR / "verifier_v2.py"), str(r1cs_p), str(pair_p)],
                capture_output=True, text=True, timeout=20, check=False,
            )
            v2_res = json.loads(v2.stdout.strip().splitlines()[-1]) if v2.stdout.strip() else {"passed": False, "err": v2.stderr[-300:]}
            row["v2"] = v2_res
            if expected == "UNDERCONSTRAINED" and v2_res.get("passed") is True:
                bugs_caught += 1
            elif expected == "SOUND_UNSAT":
                ctrl_fp += 1
            else:
                unexpected_statuses += 1
            if fname == "bug1_missing_bit_check.circom" and v2_res.get("passed") is True:
                pdat = json.loads(pair_p.read_text(encoding="utf-8"))
                pdat["w2"][1] = (pdat["w2"][1] + 7) % 1000003
                tp = pair_dir / "tamp_bug1_corrupt.json"
                tp.write_text(json.dumps(pdat), encoding="utf-8")
                vt = subprocess.run([sys.executable, str(REPO_DIR / "verifier_v2.py"), str(r1cs_p), str(tp)], capture_output=True, text=True)
                vt_res = json.loads(vt.stdout.strip().splitlines()[-1]) if vt.stdout.strip() else {"passed": True}
                tamp_caught = (vt_res.get("passed") is False)
                row["tampered_v2_caught"] = tamp_caught
                row["tampered_v2"] = vt_res
        elif got_status == "SOUND_UNSAT" and expected == "SOUND_UNSAT":
            controls_proved += 1
        else:
            unexpected_statuses += 1
        results.append(row)
        print(f"Z0 {fname:32s}: expected={expected:16s} got={got_status} v2={row.get('v2',{}).get('passed')} t={v1_sum.get('solve_s')}s", flush=True)

    go = (
        bugs_caught == 3
        and controls_proved == 3
        and ctrl_fp == 0
        and compile_errors == 0
        and unexpected_statuses == 0
        and tamp_caught
    )
    rep = {
        "run": "zk-z0-suite",
        "elapsed_total_s": round(time.monotonic() - t0, 3),
        "bugs_caught": bugs_caught,
        "bugs_total": 3,
        "controls_proved": controls_proved,
        "controls_total": 3,
        "control_false_positives": ctrl_fp,
        "compile_errors": compile_errors,
        "unexpected_statuses": unexpected_statuses,
        "tampered_control_caught": tamp_caught,
        "z0_go": go,
        "results": results,
    }
    out_p = out_dir / "pilot2_z0_report.json"
    tmp = out_p.with_suffix(".tmp")
    tmp.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    with open(tmp, "rb") as fh:
        os.fsync(fh.fileno())
    os.replace(tmp, out_p)
    print(
        f"DONE zk-z0-suite bugs={bugs_caught}/3 controls={controls_proved}/3 fp={ctrl_fp} "
        f"compile_err={compile_errors} tamp_caught={tamp_caught} z0_go={go} report={out_p}",
        flush=True,
    )
    return 0 if go else 1


if __name__ == "__main__":
    raise SystemExit(main())
