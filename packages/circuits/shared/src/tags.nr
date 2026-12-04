// Capacity-word domain tags: the top 8 bytes of keccak256(label), each below 2^64 (see sponge.nr).
pub global LEAF: Field = 0x450c025ae6a1c343; // "hisoka.howl.leaf"
pub global OWNER: Field = 0x665812e0bacdba9a; // "hisoka.howl.owner"
pub global NF: Field = 0xf70de79c250c01e8; // "hisoka.howl.nf"
pub global PSI: Field = 0x210fd2280b370d7e; // "hisoka.howl.psi"
pub global ENC: Field = 0x92ce6d9c6c1cfd4a; // "hisoka.howl.enc"
pub global WRAP: Field = 0xca6ffa3c88fc3286; // "hisoka.howl.wrap"
pub global RULE: Field = 0x615ec4df74acccdd; // "hisoka.howl.rule"
pub global MSG_WITHDRAW: Field = 0x313f6ed0970287c4; // "hisoka.howl.msg.withdraw"
pub global MSG_TRANSFER: Field = 0x27393155388e0b0f; // "hisoka.howl.msg.transfer"
pub global MSG_JOIN: Field = 0x8743ab6d1ae821ba; // "hisoka.howl.msg.join"
pub global MSG_SPLIT: Field = 0xca3ae47ef40f9257; // "hisoka.howl.msg.split"
pub global CLAIM: Field = 0xad636316b5a4802e; // "hisoka.howl.claim"
pub global MSG_CLAIM: Field = 0x99bc4cca9a8226bf; // "hisoka.howl.msg.claim"
pub global KEYSTORE: Field = 0x9fa29e27d12b83d3; // "hisoka.howl.keystore"
pub global TREE_ROLLOVER: Field = 0xbfc2872d8c7a7a87; // "hisoka.howl.tree.rollover"

// FROST-GRUMPKIN-POSEIDON2-v1 challenge domain, an input word by the ciphersuite's definition:
// keccak256("hisoka.frost.grumpkin") mod BN254 Fr.
pub global SCHNORR_DOMAIN: Field =
    0x1aed2865f0df5d7c4317dd156de4b3a2a106b6068226a33f8a762d135fd0e932;

global ALL: [Field; 15] = [
    LEAF,
    OWNER,
    NF,
    PSI,
    ENC,
    WRAP,
    RULE,
    MSG_WITHDRAW,
    MSG_TRANSFER,
    MSG_JOIN,
    MSG_SPLIT,
    CLAIM,
    MSG_CLAIM,
    KEYSTORE,
    TREE_ROLLOVER,
];

#[test]
fn tags_are_distinct_nonzero_and_below_2_pow_64() {
    for i in 0..ALL.len() {
        assert(ALL[i] != 0);
        assert(ALL[i].lt(crate::sponge::TWO_POW_64));
        for j in (i + 1)..ALL.len() {
            assert(ALL[i] != ALL[j]);
        }
    }
}
