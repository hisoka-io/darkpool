// Payee close of a unidirectional payment channel. The channel note is a CONDITIONAL note owned by the payee
// key whose conditions_hash commits to the channel terms; the payer authorises a cumulative balance with one
// Schnorr signature. Outputs: the payee's self note (the balance) and an incoming note to the payer (the rest).
// expiry stays private: the closer publishes a coarse close_time, the circuit proves close_time < expiry and the
// contract checks block.timestamp <= close_time. The refund path proves expiry <= refund_time and consumes the
// same nullifier Poseidon2(psi, channel_index), so a channel pays out once.

use ::ecdh::{bjj::{BJJ, check_subgroup}, ECDHTrait, Point};
use ::edwards::{bjj::BabyJubJub, CurveTrait};
use ::poseidon::poseidon2::Poseidon2;
use ::shared::{assert_subgroup_scalar, conservation, lean_imt_inclusion_proof, mint, TREE_DEPTH};
use ::shared::frost::verify_frost_spend;
use ::shared::note::{
    assert_asset_id, assert_parents_bound, Note, NOTE_TYPE_CONDITIONAL, NOTE_VERSION,
    PARENTS_HIDDEN,
};
use ::shared::test_fixtures::{FIXTURE_COMPLIANCE_X, FIXTURE_COMPLIANCE_Y};

// keccak256("hisoka.channel.update.v1") mod p and keccak256("hisoka.channel.terms.v1") mod p; mirrored in TS.
global CHANNEL_UPDATE_DOMAIN: Field =
    0x0b5dc10b2a8740b98ef18e7ad5da291791c9503cb2f3b7e1ba313bc3bfcd1f62;
global CHANNEL_TERMS_DOMAIN: Field =
    0x13c28fed42f074f0476a92e718249992e3c7161974f5bb1d0574979e09464891;

// The pool's 72 h exit bound; mirrored as CHANNEL_MAX_LIFETIME_SEC in TS.
global CHANNEL_MAX_LIFETIME_SEC: u64 = 259200;

// Same formulas as shared owner::pubkey_owner, note_nullifier::nullifier and even_y::is_even_y (KATs below).
fn pubkey_owner(pk: Point) -> Field {
    Poseidon2::hash([pk.x, pk.y], 2)
}

fn nullifier(psi: Field, leaf_index: Field) -> Field {
    Poseidon2::hash([psi, leaf_index], 2)
}

global HALF_MODULUS: Field = 0x183227397098d014dc2822db40c0ac2e9419f4243cdcb848a1f0fac9f8000001;

fn is_even_y(p: Point) -> bool {
    (p.y * HALF_MODULUS).lt(HALF_MODULUS)
}

pub fn terms_hash(payer_pub: Point, payee_pub: Point, refund_owner: Field, expiry: u64) -> Field {
    Poseidon2::hash(
        [
            CHANNEL_TERMS_DOMAIN,
            payer_pub.x,
            payer_pub.y,
            payee_pub.x,
            payee_pub.y,
            refund_owner,
            expiry as Field,
        ],
        7,
    )
}

pub fn update_message(channel_leaf: Field, cumulative: u128) -> Field {
    Poseidon2::hash(
        [CHANNEL_UPDATE_DOMAIN, channel_leaf, cumulative as Field],
        3,
    )
}

// What a channel-open circuit asserts on the keys and expiry it commits into conditions_hash: the close's
// verify_frost_spend and mint_incoming_note need exactly these facts, so every channel leaf stays closable, and
// the lifetime bound against a contract-checked open_time keeps the payer's exit within 72 h.
pub fn assert_closable_terms(payer_pub: Point, refund_pub: Point, open_time: u64, expiry: u64) {
    let payer_ed = BabyJubJub::new(payer_pub.x, payer_pub.y);
    assert(check_subgroup(payer_ed), "payer key not in prime-order subgroup");
    assert(!payer_ed.is_zero(), "payer key must not be the identity");
    let refund_ed = BabyJubJub::new(refund_pub.x, refund_pub.y);
    assert(check_subgroup(refund_ed), "refund key not in prime-order subgroup");
    assert(!refund_ed.is_zero(), "refund key must not be the identity");
    assert(is_even_y(refund_pub), "refund key must be even-y");
    assert(open_time < expiry, "expiry not after open");
    assert(
        expiry - open_time <= CHANNEL_MAX_LIFETIME_SEC,
        "channel lifetime exceeds the exit bound",
    );
}

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    close_time: pub u64,
    expiry: u64,
    channel_note: Note,
    channel_index: Field,
    channel_path: [Field; TREE_DEPTH],
    payer_pub: Point,
    payee_spend_scalar: Field,
    refund_pub: Point,
    sig_r: Point,
    sig_z: Field,
    cumulative: u128,
    payee_note: Note,
    payee_eph: Field,
    refund_note: Note,
    refund_eph: Field,
) -> pub (Field, Field, Field, Field, [Field; 7], Field, Field, Field, Field, [Field; 7]) {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    mint::assert_valid_compliance_pk(compliance_pk);

    assert(close_time < expiry, "close time not before expiry");
    assert(channel_note.note_version == NOTE_VERSION, "unexpected note version");
    assert(channel_note.note_type == NOTE_TYPE_CONDITIONAL, "not a channel note");
    assert_asset_id(channel_note.asset_id);

    assert_subgroup_scalar(payee_spend_scalar);
    let payee_pub = BJJ::new(payee_spend_scalar).derive_public_key();
    let payee_owner = pubkey_owner(payee_pub);
    assert(channel_note.owner == payee_owner, "payee does not own the channel");
    assert(
        channel_note.conditions_hash
            == terms_hash(payer_pub, payee_pub, pubkey_owner(refund_pub), expiry),
        "channel terms mismatch",
    );

    let channel_leaf = channel_note.leaf();
    let root = lean_imt_inclusion_proof(channel_leaf, channel_index, channel_path);
    let nf = nullifier(channel_note.psi, channel_index);

    verify_frost_spend(
        payer_pub,
        sig_r,
        sig_z,
        update_message(channel_leaf, cumulative),
    );

    assert(payee_note.asset_id == channel_note.asset_id, "payee asset mismatch");
    assert(refund_note.asset_id == channel_note.asset_id, "refund asset mismatch");
    assert(payee_note.value == cumulative, "payee value is not the signed balance");
    conservation::assert_conserved(
        [channel_note.value],
        [payee_note.value, refund_note.value],
        0,
    );
    assert(payee_eph != refund_eph, "ephemerals must be distinct");
    assert(payee_note.owner == payee_owner, "payee note not owned by the payee");
    assert_parents_bound(payee_note, [channel_index, 0]);
    assert(refund_note.parents == PARENTS_HIDDEN, "refund parents must be hidden sentinel");

    let payee = mint::mint_self_note(payee_note, payee_eph, compliance_pk);
    let refund = mint::mint_incoming_note(
        refund_note,
        refund_eph,
        compliance_pk,
        refund_pub,
        refund_pub,
    );

    (
        nf, root, payee.leaf, payee.eph_pub.x, payee.ciphertext, refund.leaf, refund.eph_pub.x,
        refund.tag, refund.cek_wrap, refund.ciphertext,
    )
}

global ASSET: Field = 0x1234567890123456789012345678901234567890;
global OTHER_ASSET: Field = 0x1234567890123456789012345678901234567891;
global EXPIRY: u64 = 1000000;
global OPEN_TIME: u64 = 827200;
global PAYEE_SK: Field = 0x0fedcba987654321;
global PAYEE_OWNER: Field = 0x203fd1d6871f7d877021563b1cf98353a8e3055ba9f2e0b6ad8a13dd1946fdf8;
global REFUND_OWNER: Field = 0x190d6a918f009f632a109c7ee31e9743a099019ef68deec446fa3a39d6c6d981;
global CHANNEL_LEAF: Field = 0x01584f2449ae1cf6ab2f56a5d7553c3ad91904ca78c67dcbcea264311bbedcb8;
global SIG_Z: Field = 0x02b69fa6e741ddaa0bdd2fa7c6835abb2d95125f864154fc38ad97fa973f8371;

fn payer_pub() -> Point {
    Point {
        x: 0x238f77728c1ef5b2e0ac55ac42c847e7139fa6a72df841031679721fb0aa52b3,
        y: 0x0d0dc96211fb697dcca0feac270c2540a60abdd303ca356306106e51b8c1d884,
    }
}

fn payee_pub() -> Point {
    Point {
        x: 0x24c41699d29435d2864347a3cc3ec13085d6f56ced9f851b1107e5ed53ffbb87,
        y: 0x2b4b894bdbb85f317905c686e78f7a5a5373a6d88c1b244c0c4ba9b7ae0168b1,
    }
}

fn refund_pub() -> Point {
    Point {
        x: 0x00b4da25c4b746f7a8e7b58b2c17fea765977edc7c7657f70947c1d610376ac9,
        y: 0x07abb7b2ba1e78f9814c0a46a6818e61e87980a9b1a44eba0838e97db1f388e8,
    }
}

// 2 * BASE8: in the prime-order subgroup with odd y, so no incoming note can be minted to it.
fn odd_refund_pub() -> Point {
    Point {
        x: 0x162d7e417903fa1c82f2d227e35b846b1133cfca4f558b5feb9fdcd5f81dd902,
        y: 0x01666cafbf0a30da8b9ebeaf848a1da067a892296f1043188e1705402b6d6853,
    }
}

fn sig_r() -> Point {
    Point {
        x: 0x07d270b4af436ba02b1f9d5fbbea21cb8e47f6e68bea40ab7e9fe3707ffd47f9,
        y: 0x2ff1030f31f81941e612bcbc945124fa77c50240cba3332eba14e7e40d2e119d,
    }
}

fn channel_note() -> Note {
    Note {
        note_version: 1,
        asset_id: ASSET,
        note_type: 2,
        conditions_hash: 0x2f2e4216fff99e625e43b8360226798246a858a4df9e846ce9853773c19cb648,
        value: 1000,
        owner: PAYEE_OWNER,
        psi: 0x0981a88f9e119b057498a4ab99ed5379a1ea91c642454fc0c07aacc1f5cd5731,
        parents: 0,
    }
}

// psi values are Poseidon2((eph * C).x, PSI_DOMAIN) for eph 9 and 15 under the fixture compliance key.
fn payee_note(value: u128) -> Note {
    Note {
        note_version: 1,
        asset_id: ASSET,
        note_type: 0,
        conditions_hash: 0,
        value,
        owner: PAYEE_OWNER,
        psi: 0x0b78b93ec011fe550e1f125af7f7fa286a69a839cca56d248fa04abfe9312f7b,
        parents: 0,
    }
}

fn refund_note(value: u128) -> Note {
    Note {
        note_version: 1,
        asset_id: ASSET,
        note_type: 0,
        conditions_hash: 0,
        value,
        owner: REFUND_OWNER,
        psi: 0x017131231dbfc29f6bdfb775d6e859c148b7379acc2844380ff9f824fa7073ad,
        parents: PARENTS_HIDDEN,
    }
}

struct CloseArgs {
    close_time: u64,
    expiry: u64,
    channel: Note,
    payee_sk: Field,
    refund_pub: Point,
    z: Field,
    cumulative: u128,
    payee: Note,
    payee_eph: Field,
    refund: Note,
    refund_eph: Field,
}

fn honest() -> CloseArgs {
    CloseArgs {
        close_time: EXPIRY - 3600,
        expiry: EXPIRY,
        channel: channel_note(),
        payee_sk: PAYEE_SK,
        refund_pub: refund_pub(),
        z: SIG_Z,
        cumulative: 250,
        payee: payee_note(250),
        payee_eph: 9,
        refund: refund_note(750),
        refund_eph: 15,
    }
}

fn close(
    a: CloseArgs,
) -> (Field, Field, Field, Field, [Field; 7], Field, Field, Field, Field, [Field; 7]) {
    main(
        FIXTURE_COMPLIANCE_X,
        FIXTURE_COMPLIANCE_Y,
        a.close_time,
        a.expiry,
        a.channel,
        0,
        [0; TREE_DEPTH],
        payer_pub(),
        a.payee_sk,
        a.refund_pub,
        sig_r(),
        a.z,
        a.cumulative,
        a.payee,
        a.payee_eph,
        a.refund,
        a.refund_eph,
    )
}

#[test]
fn kat_owner_nullifier_and_parity_match_shared() {
    let in_pub = Point {
        x: 0x158b1d9682257c0832785c20b002c360b7f84f59f253e667659cf90c1455f764,
        y: 0x132a0f65758b4775374cfc0a98d7f8a186e1cad626e4e4cd37b73532d7e50101,
    };
    assert(
        pubkey_owner(in_pub) == 0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785,
    );
    let psi = 0x0441d9b1006cd55062a6458b5dd1db14869f1a5c8fbc66f73032208c2b109956;
    assert(nullifier(psi, 3) == 0x0ced8160f191dfff5c3432bc36f182188226143b294192021ea754f282075897);
    assert(is_even_y(refund_pub()));
    assert(!is_even_y(odd_refund_pub()));
}

// TS parity: the same literals are pinned in wallets channel-state.test.ts.
#[test]
fn kat_terms_leaf_message_match_ts() {
    assert(pubkey_owner(payee_pub()) == PAYEE_OWNER);
    assert(pubkey_owner(refund_pub()) == REFUND_OWNER);
    let derived = BJJ::new(PAYEE_SK).derive_public_key();
    assert((derived.x == payee_pub().x) & (derived.y == payee_pub().y));
    assert(
        terms_hash(payer_pub(), payee_pub(), REFUND_OWNER, EXPIRY)
            == channel_note().conditions_hash,
    );
    assert(channel_note().leaf() == CHANNEL_LEAF);
    assert(
        update_message(CHANNEL_LEAF, 250)
            == 0x1a8e4921b5c8e3fbcf2fd4556c60aee0d7b2889150174937f76eb88df5deb3e9,
    );
}

#[test]
fn close_accepts_the_ts_signed_balance() {
    let (nf, root, payee_leaf, _, _, refund_leaf, _, tag, _, _) = close(honest());
    assert(root == CHANNEL_LEAF);
    assert(nf == nullifier(channel_note().psi, 0));
    assert(payee_leaf == payee_note(250).leaf());
    assert(refund_leaf == refund_note(750).leaf());
    assert(tag == refund_pub().x);
}

#[test(should_fail_with = "close time not before expiry")]
fn close_rejects_a_close_time_at_expiry() {
    let mut a = honest();
    a.close_time = EXPIRY;
    let _ = close(a);
}

#[test(should_fail_with = "FROST signature invalid")]
fn close_rejects_a_raised_balance() {
    let mut a = honest();
    a.cumulative = 251;
    a.payee = payee_note(251);
    a.refund = refund_note(749);
    let _ = close(a);
}

#[test(should_fail_with = "value not conserved")]
fn close_rejects_inflated_refund() {
    let mut a = honest();
    a.refund = refund_note(751);
    let _ = close(a);
}

#[test(should_fail_with = "payee value is not the signed balance")]
fn close_rejects_payee_taking_more() {
    let mut a = honest();
    a.payee = payee_note(260);
    a.refund = refund_note(740);
    let _ = close(a);
}

#[test(should_fail_with = "payee does not own the channel")]
fn close_rejects_a_stranger() {
    let mut a = honest();
    a.payee_sk = 0x0123456789abcdef;
    let _ = close(a);
}

#[test(should_fail_with = "channel terms mismatch")]
fn close_rejects_a_later_expiry() {
    let mut a = honest();
    a.expiry = EXPIRY + 1;
    let _ = close(a);
}

#[test(should_fail_with = "channel terms mismatch")]
fn close_rejects_redirected_refund() {
    let mut a = honest();
    a.refund_pub = payee_pub();
    let _ = close(a);
}

#[test(should_fail_with = "not a channel note")]
fn close_rejects_a_standard_note() {
    let mut a = honest();
    a.channel.note_type = 0;
    let _ = close(a);
}

#[test(should_fail_with = "unexpected note version")]
fn close_rejects_another_note_version() {
    let mut a = honest();
    a.channel.note_version = 2;
    let _ = close(a);
}

#[test(should_fail_with = "payee asset mismatch")]
fn close_rejects_payee_asset_mismatch() {
    let mut a = honest();
    a.payee.asset_id = OTHER_ASSET;
    let _ = close(a);
}

#[test(should_fail_with = "refund asset mismatch")]
fn close_rejects_refund_asset_mismatch() {
    let mut a = honest();
    a.refund.asset_id = OTHER_ASSET;
    let _ = close(a);
}

#[test(should_fail_with = "ephemerals must be distinct")]
fn close_rejects_a_shared_ephemeral() {
    let mut a = honest();
    a.refund_eph = 9;
    let _ = close(a);
}

#[test(should_fail_with = "payee note not owned by the payee")]
fn close_rejects_payee_note_to_another_owner() {
    let mut a = honest();
    a.payee.owner = REFUND_OWNER;
    let _ = close(a);
}

#[test(should_fail_with = "output parents not bound to consumed inputs")]
fn close_rejects_unbound_payee_parents() {
    let mut a = honest();
    a.payee.parents = 5;
    let _ = close(a);
}

#[test(should_fail_with = "refund parents must be hidden sentinel")]
fn close_rejects_revealed_refund_parents() {
    let mut a = honest();
    a.refund.parents = 0;
    let _ = close(a);
}

// Terms, leaf and signature are all valid for this key; only the refund mint fails, which is why the open checks it.
#[test(should_fail_with = "incoming discovery tag must be even-y")]
fn close_cannot_mint_to_an_odd_y_refund_key() {
    let mut a = honest();
    a.channel.conditions_hash = 0x1dd0e03a5d7c05b130ddd2feb48d56bf5acb9eae936d6a5c4921bd669da598d5;
    assert(a.channel.leaf() == 0x1bcc3818decc519ba4c22c809c5896d6fb45740651bcb92061f5f6122ee40a4c);
    a.refund_pub = odd_refund_pub();
    a.z = 0x0395b1821d37f54a5e51e998d81e53028bb94d04e680ee1d7c3d1f23ebe1cc92;
    a.refund.owner = 0x1d8b14a41c35114b2c982ef58e85260e773449bda1a31569af4a77c3ff64c8a6;
    let _ = close(a);
}

#[test]
fn open_accepts_the_fixture_terms() {
    assert_closable_terms(payer_pub(), refund_pub(), OPEN_TIME, EXPIRY);
    assert_closable_terms(
        payer_pub(),
        refund_pub(),
        EXPIRY - CHANNEL_MAX_LIFETIME_SEC,
        EXPIRY,
    );
}

#[test(should_fail_with = "refund key must be even-y")]
fn open_rejects_an_odd_y_refund_key() {
    assert_closable_terms(payer_pub(), odd_refund_pub(), OPEN_TIME, EXPIRY);
}

#[test(should_fail_with = "refund key must not be the identity")]
fn open_rejects_the_identity_as_refund_key() {
    assert_closable_terms(payer_pub(), Point { x: 0, y: 1 }, OPEN_TIME, EXPIRY);
}

#[test(should_fail_with = "refund key not in prime-order subgroup")]
fn open_rejects_a_low_order_refund_key() {
    assert_closable_terms(payer_pub(), Point { x: 0, y: -1 }, OPEN_TIME, EXPIRY);
}

#[test(should_fail_with = "payer key not in prime-order subgroup")]
fn open_rejects_a_low_order_payer_key() {
    assert_closable_terms(Point { x: 0, y: -1 }, refund_pub(), OPEN_TIME, EXPIRY);
}

#[test(should_fail_with = "channel lifetime exceeds the exit bound")]
fn open_rejects_a_lifetime_past_72h() {
    assert_closable_terms(
        payer_pub(),
        refund_pub(),
        EXPIRY - CHANNEL_MAX_LIFETIME_SEC - 1,
        EXPIRY,
    );
}

#[test(should_fail_with = "expiry not after open")]
fn open_rejects_an_expiry_before_open() {
    assert_closable_terms(payer_pub(), refund_pub(), EXPIRY, EXPIRY);
}
