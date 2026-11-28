// Payee close of a unidirectional payment channel. The channel note is a CONDITIONAL note owned by the payee
// key whose conditions_hash commits to the channel terms; the payer authorises a cumulative balance with one
// Schnorr signature. Outputs: the payee's self note (the balance) and an incoming note to the payer (the rest).
// The contract checks block.timestamp < expiry; the refund path (payer, block.timestamp >= expiry) is separate.

use ::ecdh::{bjj::BJJ, ECDHTrait, Point};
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

// Same formulas as shared owner::pubkey_owner and note_nullifier::nullifier (pinned by the KATs below).
fn pubkey_owner(pk: Point) -> Field {
    Poseidon2::hash([pk.x, pk.y], 2)
}

fn nullifier(psi: Field, leaf_index: Field) -> Field {
    Poseidon2::hash([psi, leaf_index], 2)
}

pub fn terms_hash(payer_pub: Point, payee_pub: Point, refund_owner: Field, expiry: Field) -> Field {
    Poseidon2::hash(
        [
            CHANNEL_TERMS_DOMAIN,
            payer_pub.x,
            payer_pub.y,
            payee_pub.x,
            payee_pub.y,
            refund_owner,
            expiry,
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

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    expiry: pub Field,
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
global EXPIRY: Field = 1000000;
global PAYEE_SK: Field = 0x0fedcba987654321;
global PAYEE_OWNER: Field = 0x203fd1d6871f7d877021563b1cf98353a8e3055ba9f2e0b6ad8a13dd1946fdf8;
global REFUND_OWNER: Field = 0x0cb3135e5751cbf578407107b73d4f40dfa7b57137b60ce4b9d51e705c217508;
global CHANNEL_LEAF: Field = 0x2cc4c49cc87aad563fe80ccb2b06349ce172f0d387b4de20cbbd7f2685920c9d;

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

fn sig_r() -> Point {
    Point {
        x: 0x07d270b4af436ba02b1f9d5fbbea21cb8e47f6e68bea40ab7e9fe3707ffd47f9,
        y: 0x2ff1030f31f81941e612bcbc945124fa77c50240cba3332eba14e7e40d2e119d,
    }
}

global SIG_Z: Field = 0x016325b78fe18fd26b6ce8adb4f5ff19932497b1710c34a123d163844adcb289;

fn channel_note() -> Note {
    Note {
        note_version: 1,
        asset_id: ASSET,
        note_type: 2,
        conditions_hash: 0x0ddc629751ee8c06e002f568745654bea4379fb404794232204fc4e0b55b1a56,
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

fn close(
    expiry: Field,
    channel: Note,
    payee_sk: Field,
    refund_pub: Point,
    z: Field,
    cumulative: u128,
    payee: Note,
    refund: Note,
) -> (Field, Field, Field, Field, [Field; 7], Field, Field, Field, Field, [Field; 7]) {
    main(
        FIXTURE_COMPLIANCE_X,
        FIXTURE_COMPLIANCE_Y,
        expiry,
        channel,
        0,
        [0; TREE_DEPTH],
        payer_pub(),
        payee_sk,
        refund_pub,
        sig_r(),
        z,
        cumulative,
        payee,
        9,
        refund,
        15,
    )
}

#[test]
fn kat_owner_and_nullifier_match_shared() {
    let in_pub = Point {
        x: 0x158b1d9682257c0832785c20b002c360b7f84f59f253e667659cf90c1455f764,
        y: 0x132a0f65758b4775374cfc0a98d7f8a186e1cad626e4e4cd37b73532d7e50101,
    };
    assert(
        pubkey_owner(in_pub) == 0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785,
    );
    let psi = 0x0441d9b1006cd55062a6458b5dd1db14869f1a5c8fbc66f73032208c2b109956;
    assert(nullifier(psi, 3) == 0x0ced8160f191dfff5c3432bc36f182188226143b294192021ea754f282075897);
}

// TS parity: the same literals are pinned in wallets channel-state.test.ts.
#[test]
fn kat_terms_leaf_message_match_ts() {
    assert(pubkey_owner(payee_pub()) == PAYEE_OWNER);
    assert(pubkey_owner(payer_pub()) == REFUND_OWNER);
    let derived = BJJ::new(PAYEE_SK).derive_public_key();
    assert((derived.x == payee_pub().x) & (derived.y == payee_pub().y));
    assert(
        terms_hash(payer_pub(), payee_pub(), REFUND_OWNER, EXPIRY)
            == channel_note().conditions_hash,
    );
    assert(channel_note().leaf() == CHANNEL_LEAF);
    assert(
        update_message(CHANNEL_LEAF, 250)
            == 0x160c736018b7babd3c9014e809c0d0676f111d8b4f18d88fcab9fc69e1b24aa6,
    );
}

#[test]
fn close_accepts_the_ts_signed_balance() {
    let (nf, root, payee_leaf, _, _, refund_leaf, _, tag, _, _) = close(
        EXPIRY,
        channel_note(),
        PAYEE_SK,
        payer_pub(),
        SIG_Z,
        250,
        payee_note(250),
        refund_note(750),
    );
    assert(root == CHANNEL_LEAF);
    assert(nf == nullifier(channel_note().psi, 0));
    assert(payee_leaf == payee_note(250).leaf());
    assert(refund_leaf == refund_note(750).leaf());
    assert(tag == payer_pub().x);
}

#[test(should_fail_with = "FROST signature invalid")]
fn close_rejects_a_raised_balance() {
    let _ = close(
        EXPIRY,
        channel_note(),
        PAYEE_SK,
        payer_pub(),
        SIG_Z,
        251,
        payee_note(251),
        refund_note(749),
    );
}

#[test(should_fail_with = "value not conserved")]
fn close_rejects_inflated_refund() {
    let _ = close(
        EXPIRY,
        channel_note(),
        PAYEE_SK,
        payer_pub(),
        SIG_Z,
        250,
        payee_note(250),
        refund_note(751),
    );
}

#[test(should_fail_with = "payee value is not the signed balance")]
fn close_rejects_payee_taking_more() {
    let _ = close(
        EXPIRY,
        channel_note(),
        PAYEE_SK,
        payer_pub(),
        SIG_Z,
        250,
        payee_note(260),
        refund_note(740),
    );
}

#[test(should_fail_with = "payee does not own the channel")]
fn close_rejects_a_stranger() {
    let _ = close(
        EXPIRY,
        channel_note(),
        0x0123456789abcdef,
        payer_pub(),
        SIG_Z,
        250,
        payee_note(250),
        refund_note(750),
    );
}

#[test(should_fail_with = "channel terms mismatch")]
fn close_rejects_a_later_expiry() {
    let _ = close(
        EXPIRY + 1,
        channel_note(),
        PAYEE_SK,
        payer_pub(),
        SIG_Z,
        250,
        payee_note(250),
        refund_note(750),
    );
}

#[test(should_fail_with = "channel terms mismatch")]
fn close_rejects_redirected_refund() {
    let _ = close(
        EXPIRY,
        channel_note(),
        PAYEE_SK,
        payee_pub(),
        SIG_Z,
        250,
        payee_note(250),
        refund_note(750),
    );
}

#[test(should_fail_with = "not a channel note")]
fn close_rejects_a_standard_note() {
    let mut channel = channel_note();
    channel.note_type = 0;
    let _ = close(
        EXPIRY,
        channel,
        PAYEE_SK,
        payer_pub(),
        SIG_Z,
        250,
        payee_note(250),
        refund_note(750),
    );
}
