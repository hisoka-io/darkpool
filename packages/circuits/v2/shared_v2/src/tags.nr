// Capacity-word domain tags: the top 8 bytes of keccak256(label), each below 2^64 (see sponge.nr).
pub global LEAF: Field = 0xddaee50636190e9d; // "hisoka.v2.leaf"
pub global OWNER: Field = 0x4d3bcac56a0adbe2; // "hisoka.v2.owner"
pub global NF: Field = 0x22c86df82a7a0cee; // "hisoka.v2.nf"
pub global PSI: Field = 0xc7496539f1eda418; // "hisoka.v2.psi"
pub global ENC: Field = 0x88d76369f45c8f3c; // "hisoka.v2.enc"
pub global WRAP: Field = 0xdd0202ce10b5cce7; // "hisoka.v2.wrap"
pub global RULE: Field = 0x67f772f8047896c2; // "hisoka.v2.rule"
pub global MSG_WITHDRAW: Field = 0x4cb1956973735754; // "hisoka.v2.msg.withdraw"
pub global MSG_TRANSFER: Field = 0x3e3b36879d5da013; // "hisoka.v2.msg.transfer"
pub global MSG_JOIN: Field = 0xd8f9b548f113319b; // "hisoka.v2.msg.join"
pub global MSG_SPLIT: Field = 0xb14cb2f2166af0ca; // "hisoka.v2.msg.split"
pub global CLAIM: Field = 0xa7291477578bf31a; // "hisoka.v2.claim"
pub global MSG_CLAIM: Field = 0xa20459023e28d8fc; // "hisoka.v2.msg.claim"
pub global KEYSTORE: Field = 0x03b7d6d6d31e9da1; // "hisoka.v2.keystore"
pub global TREE_ROLLOVER: Field = 0x50f185f66f42c068; // "hisoka.v2.tree.rollover"

// FROST-GRUMPKIN-POSEIDON2-v1 challenge domain, an input word by the ciphersuite's definition:
// keccak256("hisoka.frost.grumpkin.v1") mod BN254 Fr.
pub global SCHNORR_DOMAIN: Field =
    0x139e8d498ce9b957f9d6934dac8fd33d1a1d034092cd901442a6245269f014f2;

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
