pragma circom 2.0.0;

// Z0 Control #3 (SOUND): Complete 4-bit boolean Mux1
template SoundMux1(n) {
    signal input s;
    signal input c0[n];
    signal input c1[n];
    signal output out[n];
    s * (s - 1) === 0;
    for (var i = 0; i < n; i++) {
        out[i] <== c0[i] + s * (c1[i] - c0[i]);
    }
}

component main {public [s, c0, c1]} = SoundMux1(4);
