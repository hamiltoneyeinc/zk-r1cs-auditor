pragma circom 2.0.0;

// Z0 Bug #2 (UNDER-CONSTRAINED): IsZero omitting soundness constraint in * out === 0
template BugIsZero() {
    signal input in;
    signal output out;
    signal inv;
    inv <-- in != 0 ? 1 / in : 0;
    out <== -in * inv + 1;
    // BUG: omitted in * out === 0;
}

component main {public [in]} = BugIsZero();
