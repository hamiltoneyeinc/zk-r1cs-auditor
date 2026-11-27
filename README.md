# Deterministic BN254 R1CS Output-Uniqueness Auditor (`zk-r1cs-auditor`)

[![Zenodo DOI](https://img.shields.io/badge/Zenodo-10.5281%2Fzenodo.24596223-blue.svg)](https://doi.org/10.5281/zenodo.24596223)

Deterministic SMT-based **output-uniqueness** (constraint-completeness) auditor for binary iden3 R1CS v1 circuits over the BN254 scalar field, paired with an independently authored blind R1CS witness-pair verifier and synthetic regression suite.

## Formal Property Checked
Given an R1CS constraint system over the BN254 prime field $\mathbb{F}_p$ ($p = 21888242871839275222246405745257275088548364400416034343698204186575808495617$), the auditor checks **deterministic output uniqueness**: whether there exist two valid witness vectors $w_1, w_2 \in \mathbb{F}_p^m$ satisfying all R1CS constraints $(A w)(B w) \equiv C w \pmod p$ and $w_1[0] = w_2[0] = 1$ that agree on every public input wire yet differ on at least one output wire.
- `UNDERCONSTRAINED` (`SAT`): emits a concrete witness pair $(w_1, w_2)$ violating uniqueness, independently checked by `verifier_v2.py`.
- `SOUND_UNSAT` (`UNSAT`): proves no differing-output witness pair exists under the checked R1CS system (note: `SOUND_UNSAT` is the script status label for deterministic output uniqueness, distinct from zero-knowledge proof-system cryptographic soundness).

This approach complements existing Circom static analyzers and SMT/symbolic uniqueness checkers such as **Picus**, **Circomspect**, and **Ecne** by keeping the solver and witness-pair verifier strictly separated with zero shared parsing or field-arithmetic code.

## Components
- **`auditor_v1.py`:** Binary iden3 R1CS v1 parser + `QF_NIA` Z3 encoder exploiting exact prime-field zero-product splitting ($A \cdot B \equiv 0 \pmod p \iff A \equiv 0 \lor B \equiv 0$) + witness-pair checker.
- **`verifier_v2.py`:** Independently authored blind verifier built strictly from `Z0_SPEC.md` (zero shared code with `auditor_v1.py`), checking R1CS header integrity, BN254 prime modulus, $w_1[0]=w_2[0]=1$, exact constraint satisfaction across all constraints, equal public inputs, and differing outputs.
- **`z0_fixtures/`:** 6 independently written synthetic Circom fixtures (3 planted under-constrained bugs + 3 deterministic controls, including the textbook quadratic zero-check idiom in `ctrl2_sound_iszero.circom`).

## Archived Synthetic Suite Results (`reports/pilot2_z0_report.json`)
- **Planted under-constrained bugs caught & dual-verified (`V1 + blind V2`):** `3 / 3` (`bug1_missing_bit_check`, `bug2_unchecked_iszero_inv`, `bug3_missing_msb_bool`)
- **Deterministic controls proved `SOUND_UNSAT`:** `3 / 3` (`ctrl1_sound_num2bits8`, `ctrl2_sound_iszero`, `ctrl3_sound_mux1_4bit` — `0` false positives)
- **Corrupted-witness negative control:** `PASS` (tampered witness rejected by blind `V2` on constraint 0)

## Archived Summary & Fixture Inventory Check (No Solver)
`verify_z0_only.py` checks file integrity (`SHA256SUMS`), fixture presence, and archived summary flags in `reports/pilot2_z0_report.json`; it does **not** invoke `circom`, `z3`, or `verifier_v2.py`:

```bash
# On macOS use: shasum -a 256 -c SHA256SUMS
sha256sum -c SHA256SUMS
python3 verify_z0_only.py
```

## Full From-Scratch Compilation, SMT Solving & Blind Verification (Python `3.10+`)
Requires [`circom` 2.x](https://docs.circom.io/getting-started/installation/) and [`z3`](https://github.com/Z3Prover/z3) on `PATH` (or via `--circom` / `--z3`). Fails closed unless all `3/3` planted bugs are caught & verified by blind `V2`, all `3/3` sound controls return `SOUND_UNSAT`, `0` compile/solve errors occur, and the corrupted-witness tamper is rejected:

```bash
python3 run_pilot2_z0.py
# Or with explicit binary paths:
python3 run_pilot2_z0.py --circom /path/to/circom --z3 /path/to/z3 --out /tmp/z0_out
```

## Archive, Methodology & Licenses
- Permanent Zenodo archive: [`10.5281/zenodo.24596223`](https://doi.org/10.5281/zenodo.24596223).
- Methodology: Auditor and blind verifier were authored independently from `Z0_SPEC.md` in a verifier-gated multi-model workflow (not peer-reviewed); every reported counterexample is validated by the blind verifier.
- Code and synthetic fixtures: **MIT License** (`LICENSE`).
- Specification and archived report data: **CC-BY-4.0** (`LICENSE-DATA`).
- Contact: Christopher Hamilton (`christopherhamiltonresearch@gmail.com`).
