use crate::grumpkin;
use crate::sponge;
use crate::tags;
use std::embedded_curve_ops::EmbeddedCurvePoint;

// The typed owner slot holds one of two kinds, which no public value tells apart. A key owner commits to its signing
// key; an account owner commits to a keystore account through a blinded handle, and the account's keystore leaf names
// the signing key, so the key rotates while the owner stays. The third word is the owner tag: the address's recovery
// word R = H_RECOVERY([rk, payout]) for a key owner, W = H_OWNER_AUTHORITY([AK_d.x, AK_d.y, R]) for an account owner,
// both computed outside the circuit. A key owner commits to AK.x only: AK and -AK name one owner, and a signature
// under -AK needs -ask, which only the holder of ask can produce.
pub fn owner(ak: EmbeddedCurvePoint, nk_x: Field, owner_tag: Field) -> Field {
    sponge::hash(tags::OWNER, [ak.x, nk_x, owner_tag])
}

pub fn handle(account_id: Field, blind: Field) -> Field {
    sponge::hash(tags::HANDLE, [account_id, blind])
}

pub fn account_owner(handle: Field, nk_x: Field, owner_tag: Field) -> Field {
    sponge::hash(tags::OWNER_ACCOUNT, [handle, nk_x, owner_tag])
}

// The owner of an address: a key address carries AK, an account address its handle; both carry NK.x. Equal to
// owner() or account_owner(), computed with one permutation. A zero tag is refused: a key owner without its recovery
// word could never use the hash exit. For an account owner the tag is W, which is non-zero even when R is zero, so the
// wallet and NoteLib refuse a zero R before hashing W.
pub fn address_owner(
    is_account: bool,
    ak: EmbeddedCurvePoint,
    handle: Field,
    nk_x: Field,
    owner_tag: Field,
) -> Field {
    if !is_account {
        grumpkin::assert_valid_point(ak, "address authority key not on Grumpkin");
    }
    assert(owner_tag != 0, "owner tag must be non-zero");
    sponge::hash_3_or_3(
        is_account,
        tags::OWNER,
        [ak.x, nk_x, owner_tag],
        tags::OWNER_ACCOUNT,
        [handle, nk_x, owner_tag],
    )
}

pub fn psi(cek: Field) -> Field {
    sponge::hash(tags::PSI, [cek])
}

// nf = H_NF([(nk * C_mint).x, psi, leaf_index]). The caller has validated c_mint and bound it to the leaf.
// Pending outside cryptographer review: soundness, one nullifier per note under key rotation, what NK reveals.
pub fn nullifier(
    nk: Field,
    c_mint: EmbeddedCurvePoint,
    note_psi: Field,
    leaf_index: Field,
) -> Field {
    nullifier_from_shared(grumpkin::ecdh_x(nk, c_mint), note_psi, leaf_index)
}

// shared_x = (nk * C_mint).x = (c * NK).x.
pub fn nullifier_from_shared(shared_x: Field, note_psi: Field, leaf_index: Field) -> Field {
    sponge::hash(tags::NF, [shared_x, note_psi, leaf_index])
}

// Compliance side of the same value: (c * NK).x == (nk * C).x.
pub fn nullifier_from_compliance(
    c: Field,
    nk_x: Field,
    nk_y: Field,
    note_psi: Field,
    leaf_index: Field,
) -> Field {
    let nk_pub = EmbeddedCurvePoint { x: nk_x, y: nk_y };
    nullifier_from_shared(grumpkin::ecdh_x(c, nk_pub), note_psi, leaf_index)
}

// Derives NK in circuit and returns (owner, NK.x): nk is never a free witness beside a free NK.
pub fn owner_of(ak: EmbeddedCurvePoint, nk: Field, owner_tag: Field) -> (Field, Field) {
    assert(nk != 0, "nullifier key must be non-zero");
    grumpkin::assert_valid_point(ak, "authority key not on Grumpkin");
    let nk_pub = grumpkin::fixed_base(nk);
    (owner(ak, nk_pub.x, owner_tag), nk_pub.x)
}

global Q_MINUS_P: Field = 147946756881789318990833708069417712966;

#[test]
fn compliance_and_owner_compute_the_same_nullifier() {
    let nk: Field = 8;
    let c: Field = 0x0c0ffee;
    let c_pub = grumpkin::fixed_base(c);
    let nk_pub = grumpkin::fixed_base(nk);
    let by_owner = nullifier(nk, c_pub, 0x77, 5);
    assert(by_owner == nullifier_from_compliance(c, nk_pub.x, nk_pub.y, 0x77, 5));
    assert(by_owner == nullifier_from_compliance(c, nk_pub.x, -nk_pub.y, 0x77, 5));
}

#[test]
fn twin_compliance_point_gives_the_same_nullifier_even_and_odd_nk() {
    let c_pub = grumpkin::fixed_base(0x0c0ffee);
    let twin = EmbeddedCurvePoint { x: c_pub.x, y: -c_pub.y };
    assert(grumpkin::is_on_curve(twin));
    assert(nullifier(8, c_pub, 0x77, 5) == nullifier(8, twin, 0x77, 5));
    assert(nullifier(7, c_pub, 0x77, 5) == nullifier(7, twin, 0x77, 5));
}

#[test]
fn negated_nk_has_the_same_owner_and_nullifier() {
    let nk: Field = 0x2000000000000000000000000000000000000000000000000000000000000000;
    let nk_neg = Q_MINUS_P - nk; // q - nk, reduced into Fr: valid because nk > q - p
    let ak = grumpkin::fixed_base(3);
    let (o1, x1) = owner_of(ak, nk, KAT_TAG);
    let (o2, x2) = owner_of(ak, nk_neg, KAT_TAG);
    assert(x1 == x2);
    assert(o1 == o2);
    assert(grumpkin::fixed_base(nk).y == -grumpkin::fixed_base(nk_neg).y);
    let c_pub = grumpkin::fixed_base(0x0c0ffee);
    assert(nullifier(nk, c_pub, 0x77, 5) == nullifier(nk_neg, c_pub, 0x77, 5));
}

// The recovery word of the known answers: R = H_RECOVERY([rk, payout]) with rk 0x7e5c0e and payout 0, and the
// account form's W = H_OWNER_AUTHORITY([AK_d.x, AK_d.y, R]) with AK_d = 3G. Circuits never compute either; the same
// R and W are pinned in wallets note.test.ts and evm note-lib.test.ts.
global KAT_RK: Field = 0x7e5c0e;
global KAT_TAG: Field = 0x221b8757ee2cae023850ade2621e292302adc3a68359d1db9487eee6ae6838bc;
global KAT_AUTHORITY: Field = 0x10202cc6c4e6b6240ef63455d7190343c0d178c9476085f14d3607afbc433855;

#[test]
fn recovery_and_authority_known_answers() {
    assert(sponge::hash(tags::RECOVERY, [KAT_RK, 0]) == KAT_TAG);
    let ak_d = grumpkin::fixed_base(3);
    assert(sponge::hash(tags::OWNER_AUTHORITY, [ak_d.x, ak_d.y, KAT_TAG]) == KAT_AUTHORITY);
}

// AK = G, nk = 8 and the owner tag R above: the same owner and NK.x are pinned in wallets note.test.ts and evm
// note-lib.test.ts.
#[test]
fn owner_known_answer() {
    let (o, nk_x) = owner_of(grumpkin::fixed_base(1), 8, KAT_TAG);
    assert(nk_x == 0x259a6ddd9348fb5332b09c7bc0b9b840d7f6669f143c2f6c1ee17278f3e2a139);
    assert(o == 0x218595f2a66cc4fabc57e3898e10ce00add660e30ceccc089dc888bb5d4df0c1);
}

// The key owner commits to AK.x only: AK and -AK give one owner, and a different tag gives a different owner.
#[test]
fn negated_ak_has_the_same_owner_and_the_tag_moves_it() {
    let ak = grumpkin::fixed_base(3);
    let neg = EmbeddedCurvePoint { x: ak.x, y: -ak.y };
    let nk_x = grumpkin::fixed_base(8).x;
    assert(owner(ak, nk_x, KAT_TAG) == owner(neg, nk_x, KAT_TAG));
    assert(address_owner(false, neg, 0, nk_x, KAT_TAG) == owner(ak, nk_x, KAT_TAG));
    assert(owner(ak, nk_x, KAT_TAG) != owner(ak, nk_x, KAT_TAG + 1));
    assert(account_owner(0x11, nk_x, KAT_TAG) != account_owner(0x11, nk_x, KAT_TAG + 1));
}

#[test(should_fail_with = "owner tag must be non-zero")]
fn address_owner_refuses_a_zero_key_owner_tag() {
    let _ = address_owner(
        false,
        grumpkin::fixed_base(1),
        0,
        grumpkin::fixed_base(8).x,
        0,
    );
}

#[test(should_fail_with = "owner tag must be non-zero")]
fn address_owner_refuses_a_zero_account_owner_tag() {
    let _ = address_owner(
        true,
        grumpkin::fixed_base(1),
        0x11,
        grumpkin::fixed_base(8).x,
        0,
    );
}

// nk = 8, C = 0x0c0ffee * G, psi 0x0a11ce, leaf index 1: the withdraw fixture's input. The same shared x and
// nullifier are pinned in wallets note.test.ts and evm note-lib.test.ts.
#[test]
fn nullifier_known_answer() {
    let c_pub = grumpkin::fixed_base(0x0c0ffee);
    assert(
        grumpkin::ecdh_x(8, c_pub)
            == 0x0e6e4bcbb2eb51b119313ed5b8f81c0d22b1a67c915b50bb23a4170dc04732c2,
    );
    assert(
        nullifier(8, c_pub, 0x0a11ce, 1)
            == 0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4,
    );
}

#[test]
fn distinct_nk_gives_distinct_owner() {
    let ak = grumpkin::fixed_base(3);
    let (o1, _) = owner_of(ak, 8, KAT_TAG);
    let (o2, _) = owner_of(ak, 9, KAT_TAG);
    assert(o1 != o2);
}

#[test(should_fail_with = "nullifier key must be non-zero")]
fn rejects_zero_nk() {
    let _ = owner_of(grumpkin::fixed_base(3), 0, KAT_TAG);
}

#[test(should_fail_with = "authority key not on Grumpkin")]
fn rejects_off_curve_ak() {
    let g = grumpkin::fixed_base(3);
    let _ = owner_of(EmbeddedCurvePoint { x: g.x, y: g.y + 1 }, 8, KAT_TAG);
}

// An account owner of the circuit fixtures: account (slot 777, secret 0x0a11ce5ec2e7), blind 0x0b11d, address scalar
// 42 (base 19 plus tweak 23), owner tag W above. The same handle and owner are pinned in wallets keystore.test.ts and
// evm note-lib.test.ts.
#[test]
fn account_owner_known_answer() {
    let acc = crate::keystore::account_id(777, 0x0a11ce5ec2e7);
    assert(acc == 0x21b9c44680b6eb7fa9bd25aeafc5636ad23a0ee6173258a93a8581e0b15c0800);
    let h = handle(acc, 0x0b11d);
    assert(h == 0x11b602deb9dc0447a72666ea32c80cbaa1f502aa581b7e318c75cbde95984267);
    let nk_x = grumpkin::fixed_base(42).x;
    assert(nk_x == 0x1043dd984b697ba6c4861b6e33bd8bad627385a2598c7f669879663d8b521add);
    assert(
        account_owner(h, nk_x, KAT_AUTHORITY)
            == 0x24cc0676b03f534315144c53a24d5fd82cc9e5ea8f505266032b47c4c876a6d2,
    );
}

// address_owner computes either kind with one permutation and returns exactly the owner_known_answer and
// account_owner_known_answer values.
#[test]
fn address_owner_gives_both_known_owners() {
    let nk_x = grumpkin::fixed_base(8).x;
    assert(
        address_owner(false, grumpkin::fixed_base(1), 0x5eed, nk_x, KAT_TAG)
            == 0x218595f2a66cc4fabc57e3898e10ce00add660e30ceccc089dc888bb5d4df0c1,
    );
    let h = handle(crate::keystore::account_id(777, 0x0a11ce5ec2e7), 0x0b11d);
    let ak = grumpkin::fixed_base(3);
    assert(
        address_owner(true, ak, h, grumpkin::fixed_base(42).x, KAT_AUTHORITY)
            == 0x24cc0676b03f534315144c53a24d5fd82cc9e5ea8f505266032b47c4c876a6d2,
    );
}

// An account address carries no AK, so the account form never checks one.
#[test]
fn address_owner_of_an_account_ignores_the_authority_key() {
    let off_curve = EmbeddedCurvePoint { x: 1, y: 1 };
    assert(address_owner(true, off_curve, 0x11, 0x22, 0x33) == account_owner(0x11, 0x22, 0x33));
}

// The two owner kinds never collide on the same words: their tags differ.
#[test]
fn key_and_account_owners_differ_on_equal_words() {
    let ak = grumpkin::fixed_base(3);
    assert(owner(ak, 7, 9) != account_owner(ak.x, 7, 9));
    assert(handle(1, 2) != account_owner(1, 2, 0));
}
