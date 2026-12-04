use keytree_parity::keystream;

fn main(cek: Field, plaintext: [Field; 7]) -> pub [Field; 7] {
    let ks: [Field; 7] = keystream(cek);
    let mut ct = [0; 7];
    for i in 0..7 {
        ct[i] = plaintext[i] + ks[i];
    }
    ct
}
