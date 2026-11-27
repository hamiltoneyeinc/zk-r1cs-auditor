#!/usr/bin/env python3
"""Offline verification entrypoint for the Z0 synthetic regression suite.

Checks presence of all 6 synthetic Circom fixtures in z0_fixtures/ and validates
the summary flags recorded in reports/pilot2_z0_report.json.
"""
from __future__ import annotations

import json
import pathlib
import sys

BASE = pathlib.Path(__file__).resolve().parent
REPORT = BASE / "reports" / "pilot2_z0_report.json"
EXPECTED_FIXTURES = (
    "bug1_missing_bit_check.circom",
    "bug2_unchecked_iszero_inv.circom",
    "bug3_missing_msb_bool.circom",
    "ctrl1_sound_num2bits8.circom",
    "ctrl2_sound_iszero.circom",
    "ctrl3_sound_mux1_4bit.circom",
)


def main() -> int:
    for fname in EXPECTED_FIXTURES:
        fp = BASE / "z0_fixtures" / fname
        if not fp.is_file():
            print(f"FAIL: missing Z0 fixture {fname}", file=sys.stderr)
            return 1
    z0 = json.loads(REPORT.read_text(encoding="utf-8"))
    ok = (
        z0.get("z0_go") is True
        and z0.get("bugs_caught") == 3
        and z0.get("bugs_total") == 3
        and z0.get("control_false_positives") == 0
        and z0.get("tampered_control_caught") is True
    )
    print(
        f"Z0_ONLY_VERIFY: bugs={z0.get('bugs_caught')}/{z0.get('bugs_total')} "
        f"false_positives={z0.get('control_false_positives')} "
        f"tamper_rejected={z0.get('tampered_control_caught')} ok={ok}"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
