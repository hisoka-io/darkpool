fn main(
    public_key_x: [[u8; 32]; 2],
    public_key_y: [[u8; 32]; 2],
    signature: [[u8; 64]; 2],
    message_hash: [[u8; 32]; 2],
) {
    for i in 0..2 {
        assert(std::ecdsa_secp256k1::verify_signature(
            public_key_x[i],
            public_key_y[i],
            signature[i],
            message_hash[i],
        ));
    }
}
