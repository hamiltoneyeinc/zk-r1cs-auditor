pragma circom 2.0.0;

// Z0 Control #1 (SOUND): Complete 8-bit Num2Bits
template SoundNum2Bits(n) {
    signal input in;
    signal output out[n];
    var lc = 0;
    var e2 = 1;
    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> i) & 1;
        out[i] * (out[i] - 1) === 0;
        lc += out[i] * e2;
        e2 = e2 + e2;
    }
    lc === in;
}

component main {public [in]} = SoundNum2Bits(8);
