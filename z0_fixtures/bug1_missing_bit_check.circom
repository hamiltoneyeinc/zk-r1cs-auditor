pragma circom 2.0.0;

// Z0 Bug #1 (UNDER-CONSTRAINED): 8-bit Num2Bits omitting quadratic booleanity check out[i]*(out[i]-1) === 0
template BugNum2Bits(n) {
    signal input in;
    signal output out[n];
    var lc = 0;
    var e2 = 1;
    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> i) & 1;
        // BUG: omitted out[i] * (out[i] - 1) === 0;
        lc += out[i] * e2;
        e2 = e2 + e2;
    }
    lc === in;
}

component main {public [in]} = BugNum2Bits(8);
