pragma circom 2.0.0;

// Z0 Control #2 (SOUND): Complete Circomlib IsZero
template SoundIsZero() {
    signal input in;
    signal output out;
    signal inv;
    inv <-- in != 0 ? 1 / in : 0;
    out <== -in * inv + 1;
    in * out === 0;
}

component main {public [in]} = SoundIsZero();
