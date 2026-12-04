use keytree_parity::keystream_leaf_keyed;

fn main(cek: Field, leaf: Field, plaintext: [Field; 7]) -> pub [Field; 7] {
    let ks: [Field; 7] = keystream_leaf_keyed(cek, leaf);
    let mut ct = [0; 7];
    for i in 0..7 {
        ct[i] = plaintext[i] + ks[i];
    }
    ct
}
