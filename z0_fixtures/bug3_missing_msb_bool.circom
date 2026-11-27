pragma circom 2.0.0;

// Z0 Bug #3 (UNDER-CONSTRAINED): 4-bit LessThan omitting booleanity on MSB bit[4]
template BugLessThan4() {
    signal input a;
    signal input b;
    signal output out;
    signal bits[5];
    var diff = a + 16 - b;
    var lc = 0;
    var e2 = 1;
    for (var i = 0; i < 5; i++) {
        bits[i] <-- (diff >> i) & 1;
        if (i < 4) {
            bits[i] * (bits[i] - 1) === 0;
        }
        // BUG: omitted bits[4] * (bits[4] - 1) === 0!
        lc += bits[i] * e2;
        e2 = e2 + e2;
    }
    lc === a + 16 - b;
    out <== 1 - bits[4];
}

component main {public [a, b]} = BugLessThan4();
