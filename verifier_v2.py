#!/usr/bin/env python3
"""
verifier_v2.py -- Blind Verifier V2 (Synthetic Suite, frozen Z0 spec).

Strict, exact, stdlib-only:
  * iden3 R1CS v1 binary parser (BN254 scalar field only),
  * Circom .sym symbol table parser (optional cross-check),
  * witness-pair verifier for under-constrained R1CS counterexamples.

CLI:
    python3 verifier_v2.py <file.r1cs> <witness_pair.json> [--sym <file.sym>]

Prints one line of JSON:
    {"passed": bool, "n_wires": int, "n_pub_out": int, "n_pub_in": int,
     "n_constraints": int, "differing_outputs": [int,...], "errors": [str,...]}
and exits 0 iff passed, else 1.  Everything fails closed: any parse error,
malformed input or unexpected exception yields passed == false.

Strictness decisions beyond the letter of the spec (all fail closed):
  * section types other than 1, 2, 3 are rejected (4/5 are custom gates, whose
    constraints are not expressible as R1CS equations);
  * duplicate sections, trailing bytes and size mismatches are rejected;
  * coefficients must be canonical (< p);
  * a wire may appear at most once per linear combination (consumers disagree
    on whether duplicates sum or overwrite, so the file is ambiguous);
  * JSON duplicate keys, NaN/Infinity, floats, bools and non-canonical decimal
    strings (sign, whitespace, leading zeros, non-ASCII digits) are rejected.
"""

import json
import re
import sys

__all__ = [
    "BN254_P",
    "R1CSFormatError",
    "SymFormatError",
    "WitnessFormatError",
    "R1CS",
    "SymEntry",
    "parse_r1cs",
    "parse_r1cs_bytes",
    "parse_sym",
    "parse_sym_text",
    "check_sym_against_r1cs",
    "eval_lc",
    "failing_constraints",
    "verify_witness_pair",
    "main",
]

BN254_P = 21888242871839275222246405745257275088548364400416034343698204186575808495617

_FIELD_SIZE = 32
_HEADER_SIZE = 4 + _FIELD_SIZE + 4 + 4 + 4 + 4 + 8 + 4  # 64 bytes
_TERM_SIZE = 4 + _FIELD_SIZE
_MAX_REPORTED = 16  # cap on repeated per-item error messages

_SEC_HEADER = 1
_SEC_CONSTRAINTS = 2
_SEC_WIRE2LABEL = 3

_DEC_RE = re.compile(r"(?:0|[1-9][0-9]{0,76})")  # p has 77 decimal digits
_NONNEG_RE = re.compile(r"(?:0|[1-9][0-9]{0,18})")
_WIRE_RE = re.compile(r"(?:-1|0|[1-9][0-9]{0,18})")


class R1CSFormatError(Exception):
    """Malformed, truncated, unsupported or non-BN254 R1CS file."""


class SymFormatError(Exception):
    """Malformed .sym symbol table."""


class WitnessFormatError(Exception):
    """Malformed witness-pair JSON."""


def _short(value, limit=80):
    text = repr(value)
    return text if len(text) <= limit else text[:limit] + "..."


# --------------------------------------------------------------------------
# R1CS v1 binary parser
# --------------------------------------------------------------------------

class R1CS(object):
    """Parsed R1CS.  constraints[i] == (A, B, C); each LC is a tuple of
    (wire_id, coeff) pairs with unique wire ids and 0 <= coeff < p."""

    __slots__ = (
        "version", "field_size", "prime", "n_wires", "n_pub_out", "n_pub_in",
        "n_prv_in", "n_labels", "n_constraints", "constraints", "wire2label",
    )

    def __init__(self):
        self.version = 0
        self.field_size = 0
        self.prime = 0
        self.n_wires = 0
        self.n_pub_out = 0
        self.n_pub_in = 0
        self.n_prv_in = 0
        self.n_labels = 0
        self.n_constraints = 0
        self.constraints = []
        self.wire2label = None

    def output_wires(self):
        return range(1, 1 + self.n_pub_out)

    def public_input_wires(self):
        return range(1 + self.n_pub_out, 1 + self.n_pub_out + self.n_pub_in)


class _Reader(object):
    """Bounds-checked little-endian cursor over data[pos:end]."""

    __slots__ = ("data", "pos", "end", "ctx")

    def __init__(self, data, start, end, ctx):
        self.data = data
        self.pos = start
        self.end = end
        self.ctx = ctx

    def remaining(self):
        return self.end - self.pos

    def take(self, n, what):
        if n < 0 or self.end - self.pos < n:
            raise R1CSFormatError(
                "truncated %s: need %d byte(s) for %s at offset %d, only %d available"
                % (self.ctx, n, what, self.pos, self.end - self.pos))
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def uint(self, n, what):
        return int.from_bytes(self.take(n, what), "little", signed=False)

    def u32(self, what):
        return self.uint(4, what)

    def u64(self, what):
        return self.uint(8, what)


def parse_r1cs_bytes(data):
    """Strictly parse an iden3 R1CS v1 binary image.  Raises R1CSFormatError."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise R1CSFormatError("R1CS data must be bytes")
    data = bytes(data)
    total = len(data)

    rd = _Reader(data, 0, total, "file preamble")
    magic = rd.take(4, "magic")
    if magic != b"r1cs":
        raise R1CSFormatError("bad magic %s (expected b'r1cs')" % _short(magic))
    version = rd.u32("version")
    if version != 1:
        raise R1CSFormatError("unsupported R1CS version %d (expected 1)" % version)
    n_sections = rd.u32("section count")
    if n_sections * 12 > rd.remaining():
        raise R1CSFormatError(
            "truncated file: %d section(s) declared but only %d byte(s) follow"
            % (n_sections, rd.remaining()))

    # Pass 1: section table.  Sections may come in any order, each at most once.
    sections = {}
    for k in range(n_sections):
        rd.ctx = "section #%d header" % k
        sec_type = rd.u32("section type")
        sec_size = rd.u64("section size")
        if sec_size > rd.remaining():
            raise R1CSFormatError(
                "truncated section #%d (type %d): declared size %d exceeds remaining %d byte(s)"
                % (k, sec_type, sec_size, rd.remaining()))
        if sec_type in (4, 5):
            raise R1CSFormatError(
                "section #%d has type %d (custom gates); not supported, refusing to verify"
                % (k, sec_type))
        if sec_type not in (_SEC_HEADER, _SEC_CONSTRAINTS, _SEC_WIRE2LABEL):
            raise R1CSFormatError("section #%d has unknown type %d" % (k, sec_type))
        if sec_type in sections:
            raise R1CSFormatError("duplicate section of type %d" % sec_type)
        sections[sec_type] = (rd.pos, rd.pos + sec_size)
        rd.pos += sec_size
    if rd.pos != total:
        raise R1CSFormatError(
            "%d trailing byte(s) after the last declared section" % (total - rd.pos))
    if _SEC_HEADER not in sections:
        raise R1CSFormatError("missing header section (type 1)")
    if _SEC_CONSTRAINTS not in sections:
        raise R1CSFormatError("missing constraints section (type 2)")

    # Header section.
    h_start, h_end = sections[_SEC_HEADER]
    hd = _Reader(data, h_start, h_end, "header section")
    field_size = hd.u32("field size")
    if field_size != _FIELD_SIZE:
        raise R1CSFormatError(
            "field size is %d byte(s); expected %d (BN254)" % (field_size, _FIELD_SIZE))
    if h_end - h_start != _HEADER_SIZE:
        raise R1CSFormatError(
            "header section size is %d; expected exactly %d" % (h_end - h_start, _HEADER_SIZE))
    prime = hd.uint(_FIELD_SIZE, "prime")
    if prime != BN254_P:
        raise R1CSFormatError("prime %d is not the BN254 scalar field modulus" % prime)
    n_wires = hd.u32("nWires")
    n_pub_out = hd.u32("nPubOut")
    n_pub_in = hd.u32("nPubIn")
    n_prv_in = hd.u32("nPrvIn")
    n_labels = hd.u64("nLabels")
    n_constraints = hd.u32("mConstraints")
    if hd.pos != h_end:
        raise R1CSFormatError("header section not fully consumed")
    if n_wires < 1:
        raise R1CSFormatError("nWires is 0; wire 0 (constant 1) must exist")
    if 1 + n_pub_out + n_pub_in + n_prv_in > n_wires:
        raise R1CSFormatError(
            "inconsistent header: 1 + nPubOut(%d) + nPubIn(%d) + nPrvIn(%d) > nWires(%d)"
            % (n_pub_out, n_pub_in, n_prv_in, n_wires))

    # Constraints section.
    c_start, c_end = sections[_SEC_CONSTRAINTS]
    cd = _Reader(data, c_start, c_end, "constraints section")
    if n_constraints * 12 > c_end - c_start:
        raise R1CSFormatError(
            "truncated constraints section: %d constraint(s) declared but section has %d byte(s)"
            % (n_constraints, c_end - c_start))
    constraints = []
    for i in range(n_constraints):
        triple = []
        for lc_name in ("A", "B", "C"):
            n_terms = cd.u32("constraint %d LC %s nTerms" % (i, lc_name))
            if n_terms > n_wires:
                raise R1CSFormatError(
                    "constraint %d LC %s: nTerms %d exceeds nWires %d"
                    % (i, lc_name, n_terms, n_wires))
            if n_terms * _TERM_SIZE > cd.remaining():
                raise R1CSFormatError(
                    "truncated constraints section: constraint %d LC %s declares %d term(s) "
                    "but only %d byte(s) remain" % (i, lc_name, n_terms, cd.remaining()))
            terms = []
            seen = set()
            pos = cd.pos
            for t in range(n_terms):
                wire = int.from_bytes(data[pos:pos + 4], "little", signed=False)
                coeff = int.from_bytes(
                    data[pos + 4:pos + _TERM_SIZE], "little", signed=False)
                pos += _TERM_SIZE
                if wire >= n_wires:
                    raise R1CSFormatError(
                        "constraint %d LC %s term %d: wire id %d out of range (nWires %d)"
                        % (i, lc_name, t, wire, n_wires))
                if wire in seen:
                    raise R1CSFormatError(
                        "constraint %d LC %s term %d: duplicate wire id %d"
                        % (i, lc_name, t, wire))
                if coeff >= BN254_P:
                    raise R1CSFormatError(
                        "constraint %d LC %s term %d: non-canonical coefficient (>= p)"
                        % (i, lc_name, t))
                seen.add(wire)
                terms.append((wire, coeff))
            cd.pos = pos
            triple.append(tuple(terms))
        constraints.append((triple[0], triple[1], triple[2]))
    if cd.pos != c_end:
        raise R1CSFormatError(
            "constraints section has %d unexpected trailing byte(s)" % (c_end - cd.pos))
    if len(constraints) != n_constraints:
        raise R1CSFormatError("internal error: constraint count mismatch")

    # Optional Wire2LabelId map.
    wire2label = None
    if _SEC_WIRE2LABEL in sections:
        w_start, w_end = sections[_SEC_WIRE2LABEL]
        if w_end - w_start != 8 * n_wires:
            raise R1CSFormatError(
                "wire2label section size is %d; expected exactly 8 * nWires = %d"
                % (w_end - w_start, 8 * n_wires))
        wire2label = [
            int.from_bytes(data[w_start + 8 * k:w_start + 8 * k + 8], "little", signed=False)
            for k in range(n_wires)
        ]

    r1cs = R1CS()
    r1cs.version = version
    r1cs.field_size = field_size
    r1cs.prime = prime
    r1cs.n_wires = n_wires
    r1cs.n_pub_out = n_pub_out
    r1cs.n_pub_in = n_pub_in
    r1cs.n_prv_in = n_prv_in
    r1cs.n_labels = n_labels
    r1cs.n_constraints = n_constraints
    r1cs.constraints = constraints
    r1cs.wire2label = wire2label
    return r1cs


def parse_r1cs(path):
    """Read and strictly parse an R1CS file.  Raises R1CSFormatError / OSError."""
    with open(path, "rb") as handle:
        data = handle.read()
    return parse_r1cs_bytes(data)


# --------------------------------------------------------------------------
# .sym symbol table parser
# --------------------------------------------------------------------------

class SymEntry(object):
    """One .sym line: labelId,wireId,componentId,qualified.name
    (wire_id == -1 means the signal was optimised out of the R1CS)."""

    __slots__ = ("label_id", "wire_id", "component_id", "name")

    def __init__(self, label_id, wire_id, component_id, name):
        self.label_id = label_id
        self.wire_id = wire_id
        self.component_id = component_id
        self.name = name

    def __repr__(self):
        return "SymEntry(%d, %d, %d, %r)" % (
            self.label_id, self.wire_id, self.component_id, self.name)


def parse_sym_text(text):
    """Strictly parse .sym contents.  Raises SymFormatError."""
    if not isinstance(text, str):
        raise SymFormatError(".sym contents must be text")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    entries = []
    seen_labels = set()
    for lineno, raw in enumerate(lines, 1):
        line = raw[:-1] if raw.endswith("\r") else raw
        if line == "":
            raise SymFormatError("line %d: empty line" % lineno)
        parts = line.split(",", 3)
        if len(parts) != 4:
            raise SymFormatError(
                "line %d: expected 'labelId,wireId,componentId,name', got %s"
                % (lineno, _short(line)))
        label_s, wire_s, comp_s, name = parts
        if not _NONNEG_RE.fullmatch(label_s):
            raise SymFormatError("line %d: bad label id %s" % (lineno, _short(label_s)))
        if not _WIRE_RE.fullmatch(wire_s):
            raise SymFormatError("line %d: bad wire id %s" % (lineno, _short(wire_s)))
        if not _NONNEG_RE.fullmatch(comp_s):
            raise SymFormatError("line %d: bad component id %s" % (lineno, _short(comp_s)))
        if name == "" or name != name.strip() or "," in name:
            raise SymFormatError("line %d: bad signal name %s" % (lineno, _short(name)))
        label_id = int(label_s)
        if label_id in seen_labels:
            raise SymFormatError("line %d: duplicate label id %d" % (lineno, label_id))
        seen_labels.add(label_id)
        entries.append(SymEntry(label_id, int(wire_s), int(comp_s), name))
    return entries


def parse_sym(path):
    """Read and strictly parse a .sym file.  Raises SymFormatError / OSError."""
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SymFormatError("not valid UTF-8: %s" % exc)
    return parse_sym_text(text)


def check_sym_against_r1cs(entries, r1cs):
    """Cross-check a parsed .sym table against a parsed R1CS.
    Returns a list of error strings (empty when consistent)."""
    errors = []
    suppressed = 0

    def report(message):
        nonlocal suppressed
        if len(errors) < _MAX_REPORTED:
            errors.append(message)
        else:
            suppressed += 1

    by_label = {}
    named_wires = set()
    for entry in entries:
        by_label[entry.label_id] = entry
        if entry.label_id >= r1cs.n_labels:
            report("sym: label id %d (%s) >= nLabels %d"
                   % (entry.label_id, entry.name, r1cs.n_labels))
        if entry.wire_id >= r1cs.n_wires:
            report("sym: wire id %d (%s) >= nWires %d"
                   % (entry.wire_id, entry.name, r1cs.n_wires))
        elif entry.wire_id >= 0:
            named_wires.add(entry.wire_id)
    for wire in range(1, r1cs.n_wires):
        if r1cs.wire2label is not None:
            label = r1cs.wire2label[wire]
            entry = by_label.get(label)
            if entry is None:
                report("sym: wire %d maps to label %d which has no .sym entry" % (wire, label))
            elif entry.wire_id != wire:
                report("sym: wire %d maps to label %d (%s) but .sym assigns it wire %d"
                       % (wire, label, entry.name, entry.wire_id))
        elif wire not in named_wires:
            report("sym: wire %d is not named by any .sym entry" % wire)
    if suppressed:
        errors.append("sym: %d further inconsistency(ies) not shown" % suppressed)
    return errors


# --------------------------------------------------------------------------
# Constraint evaluation
# --------------------------------------------------------------------------

def eval_lc(lc, witness):
    """Evaluate a linear combination over the witness, reduced mod p."""
    acc = 0
    for wire, coeff in lc:
        acc += coeff * witness[wire]
    return acc % BN254_P


def failing_constraints(r1cs, witness):
    """Indices i where (A.w)*(B.w) - (C.w) is nonzero mod p."""
    failed = []
    for index, (lc_a, lc_b, lc_c) in enumerate(r1cs.constraints):
        a = eval_lc(lc_a, witness)
        b = eval_lc(lc_b, witness)
        c = eval_lc(lc_c, witness)
        if (a * b - c) % BN254_P != 0:
            failed.append(index)
    return failed


# --------------------------------------------------------------------------
# Witness-pair JSON
# --------------------------------------------------------------------------

def _reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise WitnessFormatError("duplicate JSON key %s" % _short(key))
        obj[key] = value
    return obj


def _reject_constant(token):
    raise WitnessFormatError("non-finite JSON number %s is not allowed" % _short(token))


def _load_pair_json(path):
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise WitnessFormatError("witness pair file is not valid UTF-8: %s" % exc)
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except WitnessFormatError:
        raise
    except RecursionError:
        raise WitnessFormatError("witness pair JSON is nested too deeply")
    except ValueError as exc:  # includes json.JSONDecodeError and int digit limits
        raise WitnessFormatError("invalid witness pair JSON: %s" % exc)


def _coerce_field_element(value):
    """Return (int, None) for a canonical element of [0, p-1], else (None, reason)."""
    if type(value) is bool:
        return None, "boolean is not a field element"
    if type(value) is int:
        number = value
    elif type(value) is str:
        if not _DEC_RE.fullmatch(value):
            return None, "not a canonical non-negative decimal string: %s" % _short(value)
        number = int(value, 10)
    elif type(value) is float:
        return None, "float is not a field element: %s" % _short(value)
    else:
        return None, "unsupported element type %s" % type(value).__name__
    if number < 0:
        return None, "negative value"
    if number >= BN254_P:
        return None, "value >= p"
    return number, None


def _validate_witness(raw, name, n_wires, errors):
    """Return a list of ints in [0, p-1] of length n_wires, or None (errors appended)."""
    if type(raw) is not list:
        errors.append("%s: must be a JSON array, got %s" % (name, type(raw).__name__))
        return None
    if len(raw) != n_wires:
        errors.append("%s: length %d != nWires %d" % (name, len(raw), n_wires))
        return None
    values = []
    bad = 0
    for index, item in enumerate(raw):
        number, reason = _coerce_field_element(item)
        if reason is not None:
            bad += 1
            if bad <= _MAX_REPORTED:
                errors.append("%s[%d]: %s" % (name, index, reason))
            continue
        values.append(number)
    if bad:
        if bad > _MAX_REPORTED:
            errors.append("%s: %d further invalid element(s) not shown"
                          % (name, bad - _MAX_REPORTED))
        return None
    return values


# --------------------------------------------------------------------------
# Verifier
# --------------------------------------------------------------------------

def _new_result():
    return {
        "passed": False,
        "n_wires": 0,
        "n_pub_out": 0,
        "n_pub_in": 0,
        "n_constraints": 0,
        "differing_outputs": [],
        "errors": [],
    }


def _verify(r1cs_path, pair_path, sym_path, result):
    errors = result["errors"]

    # 1. R1CS (strict).
    try:
        r1cs = parse_r1cs(r1cs_path)
    except R1CSFormatError as exc:
        errors.append("r1cs: %s" % exc)
        return
    except OSError as exc:
        errors.append("r1cs: cannot read file: %s" % exc)
        return
    result["n_wires"] = r1cs.n_wires
    result["n_pub_out"] = r1cs.n_pub_out
    result["n_pub_in"] = r1cs.n_pub_in
    result["n_constraints"] = r1cs.n_constraints

    # Optional .sym cross-check.
    if sym_path is not None:
        try:
            entries = parse_sym(sym_path)
        except SymFormatError as exc:
            errors.append("sym: %s" % exc)
        except OSError as exc:
            errors.append("sym: cannot read file: %s" % exc)
        else:
            errors.extend(check_sym_against_r1cs(entries, r1cs))

    # Witness pair JSON.
    try:
        pair = _load_pair_json(pair_path)
    except WitnessFormatError as exc:
        errors.append("pair: %s" % exc)
        return
    except OSError as exc:
        errors.append("pair: cannot read file: %s" % exc)
        return
    if type(pair) is not dict:
        errors.append("pair: top-level JSON value must be an object")
        return
    status = pair.get("status")
    if "status" not in pair:
        errors.append("pair: missing 'status'")
    elif type(status) is not str or status != "UNDERCONSTRAINED":
        errors.append("pair: status is %s, not \"UNDERCONSTRAINED\"; no counterexample to verify"
                      % _short(status))
    missing = [key for key in ("w1", "w2") if key not in pair]
    if missing:
        errors.append("pair: missing %s" % ", ".join("'%s'" % key for key in missing))
        return

    # 3. Every wire value is an integer in [0, p-1]; exact length nWires.
    w1 = _validate_witness(pair["w1"], "w1", r1cs.n_wires, errors)
    w2 = _validate_witness(pair["w2"], "w2", r1cs.n_wires, errors)
    if w1 is None or w2 is None:
        return

    # 2. Constant wire.
    if w1[0] != 1:
        errors.append("w1[0] != 1")
    if w2[0] != 1:
        errors.append("w2[0] != 1")

    # 4. All constraints hold mod p for both witnesses.
    for name, witness in (("w1", w1), ("w2", w2)):
        failed = failing_constraints(r1cs, witness)
        for index in failed[:_MAX_REPORTED]:
            errors.append("%s violates constraint %d" % (name, index))
        if len(failed) > _MAX_REPORTED:
            errors.append("%s violates %d further constraint(s) not shown"
                          % (name, len(failed) - _MAX_REPORTED))

    # 5. All public inputs match.
    mismatched = [s for s in r1cs.public_input_wires() if w1[s] != w2[s]]
    for wire in mismatched[:_MAX_REPORTED]:
        errors.append("public input wire %d differs between w1 and w2" % wire)
    if len(mismatched) > _MAX_REPORTED:
        errors.append("%d further public input mismatch(es) not shown"
                      % (len(mismatched) - _MAX_REPORTED))

    # 6. At least one output differs.
    differing = [o for o in r1cs.output_wires() if w1[o] != w2[o]]
    result["differing_outputs"] = differing
    if not differing:
        if r1cs.n_pub_out == 0:
            errors.append("circuit has no output wires; no output can differ")
        else:
            errors.append("no output wire differs between w1 and w2")


def verify_witness_pair(r1cs_path, pair_path, sym_path=None):
    """Verify an under-constrained witness pair against an R1CS file.

    Returns the result dict described in the module docstring.  Never raises
    for bad input: every failure is reported in 'errors' with passed == False.
    """
    result = _new_result()
    try:
        _verify(r1cs_path, pair_path, sym_path, result)
    except Exception as exc:  # fail closed on anything unexpected
        result["errors"].append(
            "internal error: %s: %s" % (type(exc).__name__, _short(str(exc), 200)))
    result["passed"] = len(result["errors"]) == 0
    if not result["passed"] and not result["errors"]:
        result["errors"].append("verification failed")
    return result


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

_USAGE = "usage: verifier_v2.py <file.r1cs> <witness_pair.json> [--sym <file.sym>]"


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    positional = []
    sym_path = None
    usage_error = None
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--sym":
            if index + 1 >= len(args) or sym_path is not None:
                usage_error = _USAGE
                break
            sym_path = args[index + 1]
            index += 2
        elif arg.startswith("--sym="):
            if sym_path is not None or arg == "--sym=":
                usage_error = _USAGE
                break
            sym_path = arg[len("--sym="):]
            index += 1
        else:
            positional.append(arg)
            index += 1
    if usage_error is None and len(positional) != 2:
        usage_error = _USAGE

    if usage_error is not None:
        result = _new_result()
        result["errors"].append(usage_error)
    else:
        result = verify_witness_pair(positional[0], positional[1], sym_path=sym_path)

    sys.stdout.write(json.dumps(result, separators=(", ", ": ")) + "\n")
    sys.stdout.flush()
    return 0 if result["passed"] is True else 1


if __name__ == "__main__":
    sys.exit(main())
