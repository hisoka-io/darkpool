// Capacity-word domain tags: the top 8 bytes of keccak256(label), each below 2^64 (see sponge.nr).
pub global CORE: Field = 0xa9d4f7b128b7a98a; // "hisoka.howl.core"
pub global LEAF: Field = 0x450c025ae6a1c343; // "hisoka.howl.leaf"
pub global OWNER: Field = 0x665812e0bacdba9a; // "hisoka.howl.owner"
pub global HANDLE: Field = 0x4577f17b553a6373; // "hisoka.howl.owner.handle"
pub global OWNER_ACCOUNT: Field = 0x1872ffb67dc742d1; // "hisoka.howl.owner.account"
// The owner tag's two preimages, hashed by the wallet, NoteLib and the hash exit, never inside a circuit; listed here
// so the distinctness tests cover them.
pub global RECOVERY: Field = 0x5e73e7b8605f2c29; // "hisoka.howl.recovery"
pub global OWNER_AUTHORITY: Field = 0x321263f55cacb2d1; // "hisoka.howl.owner.authority"
pub global NF: Field = 0xf70de79c250c01e8; // "hisoka.howl.nf"
pub global PSI: Field = 0x210fd2280b370d7e; // "hisoka.howl.psi"
pub global ENC: Field = 0x92ce6d9c6c1cfd4a; // "hisoka.howl.enc"
pub global ENC_CORE: Field = 0xde4becf84a2bbd78; // "hisoka.howl.enc.core"
pub global OUT: Field = 0x72906650fa9146ed; // "hisoka.howl.out"
pub global WRAP: Field = 0xca6ffa3c88fc3286; // "hisoka.howl.wrap"
pub global RULE: Field = 0x615ec4df74acccdd; // "hisoka.howl.rule"
pub global MSG_WITHDRAW: Field = 0x313f6ed0970287c4; // "hisoka.howl.msg.withdraw"
pub global MSG_TRANSFER: Field = 0x27393155388e0b0f; // "hisoka.howl.msg.transfer"
pub global MSG_JOIN: Field = 0x8743ab6d1ae821ba; // "hisoka.howl.msg.join"
pub global MSG_SPLIT: Field = 0xca3ae47ef40f9257; // "hisoka.howl.msg.split"
pub global MSG_SWAP_INTENT: Field = 0x8d0bbed9775fd80a; // "hisoka.howl.msg.swap.intent"
pub global MSG_SWAP_SETTLE: Field = 0xbaa610781018afda; // "hisoka.howl.msg.swap.settle"
pub global SWAP_TERMS: Field = 0xc06902ff971c45f0; // "hisoka.howl.swap.terms"
pub global KEYSTORE: Field = 0x9fa29e27d12b83d3; // "hisoka.howl.keystore"
pub global TREE_ROLLOVER: Field = 0xbfc2872d8c7a7a87; // "hisoka.howl.tree.rollover"
pub global KS_ACCOUNT: Field = 0xd926b887a7deee12; // "hisoka.keystore.account"
pub global KS_KEY: Field = 0xf84bee3bae687162; // "hisoka.keystore.key"
pub global KS_RECOVERY: Field = 0x8661e8681e71af35; // "hisoka.keystore.recovery"
pub global KS_LEAF: Field = 0x37b307f3a336d4d7; // "hisoka.keystore.leaf"
pub global MSG_KEYSTORE: Field = 0x1a54c96f63ad84e3; // "hisoka.keystore.msg"

// FROST-GRUMPKIN-POSEIDON2-v1 challenge domain, an input word by the ciphersuite's definition:
// keccak256("hisoka.frost.grumpkin") mod BN254 Fr.
pub global SCHNORR_DOMAIN: Field =
    0x1aed2865f0df5d7c4317dd156de4b3a2a106b6068226a33f8a762d135fd0e932;

global ALL: [Field; 28] = [
    CORE,
    LEAF,
    OWNER,
    HANDLE,
    OWNER_ACCOUNT,
    RECOVERY,
    OWNER_AUTHORITY,
    NF,
    PSI,
    ENC,
    ENC_CORE,
    OUT,
    WRAP,
    RULE,
    MSG_WITHDRAW,
    MSG_TRANSFER,
    MSG_JOIN,
    MSG_SPLIT,
    MSG_SWAP_INTENT,
    MSG_SWAP_SETTLE,
    SWAP_TERMS,
    KEYSTORE,
    TREE_ROLLOVER,
    KS_ACCOUNT,
    KS_KEY,
    KS_RECOVERY,
    KS_LEAF,
    MSG_KEYSTORE,
];

// Every Poseidon2 call of the format as (tag, input count); count 0 marks a keyed stream, whose capacity word is the
// bare tag (OUT keys the wallet's sender record, which no circuit computes). The capacity word count * 2^64 + tag
// must differ between sites, so no two sites share a permutation input. Rows with tag 0 are the untagged Merkle node
// of both trees (notes and keystore) and the Schnorr challenge.
global SITES: [(Field, Field); 28] = [
    (CORE, 7),
    (LEAF, 3),
    (OWNER, 3),
    (HANDLE, 2),
    (OWNER_ACCOUNT, 3),
    (RECOVERY, 2),
    (OWNER_AUTHORITY, 3),
    (NF, 3),
    (PSI, 1),
    (WRAP, 1),
    (MSG_WITHDRAW, 5),
    (MSG_TRANSFER, 7),
    (MSG_JOIN, 4),
    (MSG_SPLIT, 4),
    (MSG_SWAP_INTENT, 4),
    (MSG_SWAP_SETTLE, 4),
    (SWAP_TERMS, 8),
    (ENC, 0),
    (ENC_CORE, 0),
    (OUT, 0),
    (RULE, 9),
    (KS_ACCOUNT, 2),
    (KS_KEY, 3),
    (KS_RECOVERY, 3),
    (KS_LEAF, 6),
    (MSG_KEYSTORE, 5),
    (0, 3),
    (0, 6),
];

#[test]
fn call_sites_have_distinct_capacity_words() {
    for i in 0..SITES.len() {
        let (tag_i, n_i) = SITES[i];
        let iv_i = n_i * crate::sponge::TWO_POW_64 + tag_i;
        for j in (i + 1)..SITES.len() {
            let (tag_j, n_j) = SITES[j];
            assert(
                iv_i != n_j * crate::sponge::TWO_POW_64 + tag_j,
                "two call sites share a capacity word",
            );
        }
    }
}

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
