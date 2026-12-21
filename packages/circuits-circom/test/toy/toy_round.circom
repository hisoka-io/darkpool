pragma circom 2.2.3;

// One full round of a Poseidon-style permutation on a width-3 state over the BLS12-381 scalar field:
// add round constants, x^5 on every lane (a permutation since gcd(5, r - 1) = 1), then a 3x3 linear mix.
// Toy constants: this proves the toolchain, it is not a hash. secret[0] must be non-zero, so a bad input fails at witness time.
template Pow5() {
    signal input in;
    signal output out;
    signal sq <== in * in;
    signal qu <== sq * sq;
    out <== qu * in;
}

template ToyRound() {
    signal input state[3];
    signal output out[3];
    var RC[3] = [1, 2, 3];
    var M[3][3] = [[2, 1, 1], [1, 2, 1], [1, 1, 3]];
    component sbox[3];
    for (var i = 0; i < 3; i++) {
        sbox[i] = Pow5();
        sbox[i].in <== state[i] + RC[i];
    }
    for (var i = 0; i < 3; i++) {
        var acc = 0;
        for (var j = 0; j < 3; j++) {
            acc += M[i][j] * sbox[j].out;
        }
        out[i] <== acc;
    }
}

template ToyHash() {
    signal input domain;
    signal input secret[2];
    signal output digest[2];
    signal secretInv <-- secret[0] != 0 ? 1 / secret[0] : 0;
    secretInv * secret[0] === 1;
    component round = ToyRound();
    round.state[0] <== domain;
    round.state[1] <== secret[0];
    round.state[2] <== secret[1];
    digest[0] <== round.out[0];
    digest[1] <== round.out[1];
    _ <== round.out[2];
}
