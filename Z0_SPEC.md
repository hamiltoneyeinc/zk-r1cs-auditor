# (Defensive ZK Constraint-Completeness Audit) — Frozen Z0 Spec

## Goal
Build and dual-verify an offline, bounded, exact SMT/SAT constraint-completeness auditor for Circom R1CS circuits that proves whether an under-constrained witness pair `(w1, w2)` exists with identical public inputs (`pub(w1) == pub(w2)`) and differing outputs (`out(w1) != out(w2)`), OR certifies completeness (UNSAT) for small bit-width arithmetic/Boolean/bit-decomposition gadgets.

## Truth & Verification Contract
- **V1 & Independent Blind V2:** Independently parse Circom's `.r1cs` binary (iden3 R1CS v1 format; optional `.sym` symbol table for wire-name cross-checking), check exact R1CS field equations `(A·w) * (B·w) ≡ (C·w) (mod p)` over BN254 scalar field `p = 21888242871839275222246405745257275088548364400416034343698204186575808495617`, and verify any reported witness pair `(w1, w2)`:
  1. `w1[0] == 1` and `w2[0] == 1`
  2. Every constraint `i` holds strictly `mod p` for both `w1` and `w2`
  3. All public input signals match (`w1[s] == w2[s]` for all public inputs)
  4. At least one output signal differs (`w1[o] != w2[o]` for some output `o`)
- **Zero-False-Positive Sound Controls (Z0):** Sound circuits MUST return `SOUND_UNSAT` (proven UNSAT by SMT/SAT solver; no differing-output witness pair exists).

## Z0 Synthetic Fixture Suite (`z0_fixtures/`)
1. `bug1_missing_bit_check.circom` (**UNDER-CONSTRAINED**): 8-bit `Num2Bits` using `<--` witness hint and linear sum constraint `lc === in`, deliberately omitting the quadratic booleanity constraint `out[i] * (out[i] - 1) === 0`. Allows non-binary `out[i]` satisfying the same public input `in`.
2. `bug2_unchecked_iszero_inv.circom` (**UNDER-CONSTRAINED**): `IsZero` variant that computes `out <== -in*inv + 1` but omits the soundness constraint `in * out === 0`, allowing a malicious prover to choose `inv = 0` for `in != 0` and claim `out = 1`.
3. `bug3_missing_msb_bool.circom` (**UNDER-CONSTRAINED**): 4-bit comparator `LessThan4(a, b)` that computes `diff = a + 16 - b` decomposed into 5 bits while deliberately omitting the booleanity check on the most significant bit (`bits[4]`), allowing a forged witness pair with identical public `(a, b)` and differing output `out`.
4. `ctrl1_sound_num2bits8.circom` (**SOUND CONTROL**): Full `Num2Bits(8)` with all 8 `out[i]*(out[i]-1) === 0` + exact sum constraint `lc === in`. Unique witness for every valid `in in [0, 255]`.
5. `ctrl2_sound_iszero.circom` (**SOUND CONTROL**): Standard Circomlib `IsZero` with both `out <== -in*inv + 1` AND `in * out === 0`. Unique `out` for every `in in F_p`.
6. `ctrl3_sound_mux1_4bit.circom` (**SOUND CONTROL**): Boolean selector `s*(s-1) === 0` with `out[i] <== c0[i] + s*(c1[i] - c0[i])` for `i=0..3`. Unique `out` for every public `(s, c0, c1)`.
