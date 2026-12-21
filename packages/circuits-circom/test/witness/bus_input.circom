pragma circom 2.2.3;

// Input naming fixture for the witness loader: a bus, a bus array, a 2-D array and a scalar on main.
bus Point() {
    signal x;
    signal y;
}

template BusInput() {
    input Point() p;
    input Point() ps[2];
    signal input m[2][2];
    signal input a;
    signal output o;
    signal t <== p.x * ps[1].y;
    o <== t * (m[1][0] + 2 * m[0][1] + 3 * ps[0].x + 5 * p.y + 7 * ps[1].x + 11 * m[0][0] + 13 * m[1][1]) + a;
}

component main = BusInput();
