use crate::grumpkin;
use crate::sponge;
use crate::tags;
use std::embedded_curve_ops::EmbeddedCurvePoint;

pub fn owner(ak: EmbeddedCurvePoint, nk_x: Field) -> Field {
    sponge::hash(tags::OWNER, [ak.x, ak.y, nk_x])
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
    sponge::hash(
        tags::NF,
        [grumpkin::ecdh_x(nk, c_mint), note_psi, leaf_index],
    )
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
    sponge::hash(
        tags::NF,
        [grumpkin::ecdh_x(c, nk_pub), note_psi, leaf_index],
    )
}

// Derives NK in circuit and returns (owner, NK.x): nk is never a free witness beside a free NK.
pub fn owner_of(ak: EmbeddedCurvePoint, nk: Field) -> (Field, Field) {
    assert(nk != 0, "nullifier key must be non-zero");
    grumpkin::assert_valid_point(ak, "authority key not on Grumpkin");
    let nk_pub = grumpkin::fixed_base(nk);
    (owner(ak, nk_pub.x), nk_pub.x)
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
    let (o1, x1) = owner_of(ak, nk);
    let (o2, x2) = owner_of(ak, nk_neg);
    assert(x1 == x2);
    assert(o1 == o2);
    assert(grumpkin::fixed_base(nk).y == -grumpkin::fixed_base(nk_neg).y);
    let c_pub = grumpkin::fixed_base(0x0c0ffee);
    assert(nullifier(nk, c_pub, 0x77, 5) == nullifier(nk_neg, c_pub, 0x77, 5));
}

// AK = G and nk = 8: the same owner and NK.x are pinned in wallets note.test.ts and evm note-lib.test.ts.
#[test]
fn owner_known_answer() {
    let (o, nk_x) = owner_of(grumpkin::fixed_base(1), 8);
    assert(nk_x == 0x259a6ddd9348fb5332b09c7bc0b9b840d7f6669f143c2f6c1ee17278f3e2a139);
    assert(o == 0x2f35088193b9a464f26346ef451b61a71666082d2fd6fd9b1d231e5bcd9238c8);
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
    let (o1, _) = owner_of(ak, 8);
    let (o2, _) = owner_of(ak, 9);
    assert(o1 != o2);
}

#[test(should_fail_with = "nullifier key must be non-zero")]
fn rejects_zero_nk() {
    let _ = owner_of(grumpkin::fixed_base(3), 0);
}

#[test(should_fail_with = "authority key not on Grumpkin")]
fn rejects_off_curve_ak() {
    let g = grumpkin::fixed_base(3);
    let _ = owner_of(EmbeddedCurvePoint { x: g.x, y: g.y + 1 }, 8);
}
