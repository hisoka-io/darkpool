use crate::{grumpkin, keys, TREE_DEPTH};
use crate::keystore::{key_commit, KS_DEPTH, Leaf, recovery_commit, sparse_root};
use crate::note::{Note, NOTE_VERSION};
use super::{authorize, KeystoreWitness, open_input};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global SLOT: Field = 5;
global ACC_SECRET: Field = 0x1111;
global BLIND: Field = 0x0b11d;
global NOW: u64 = 1900000000;
global C_SECRET: Field = 0x0c0ffee;
global Q_MINUS_P: Field = 147946756881789318990833708069417712966;
global TWO_POW_252: Field = 0x1000000000000000000000000000000000000000000000000000000000000000;
global TWO_POW_253: Field = 0x2000000000000000000000000000000000000000000000000000000000000000;

// Base nullifier scalar and address tweak with nk + rn below p, both above q - p so each has a negation below p.
global NK_BASE: Field = TWO_POW_253;
global RN: Field = TWO_POW_252 + 5;

fn key(sk: Field) -> EmbeddedCurvePoint {
    grumpkin::fixed_base(sk)
}

fn acc() -> Field {
    crate::keystore::account_id(SLOT, ACC_SECRET)
}

fn path() -> [Field; KS_DEPTH] {
    let mut p = [0; KS_DEPTH];
    for i in 0..KS_DEPTH {
        p[i] = (1000 + i) as Field;
    }
    p
}

fn time_word(now: u64) -> Field {
    now as Field
}

fn leaf_for(nk_base: Field, spend: Field, recovery: Field, pending: Field, eta: u64) -> Leaf {
    Leaf {
        account_id: acc(),
        nk_hash: key(nk_base).x,
        version: 1,
        spend_commit: spend,
        recovery_commit: recovery,
        pending_commit: pending,
        pending_eta: eta,
    }
}

fn witness(rn: Field, leaf: Leaf) -> KeystoreWitness {
    KeystoreWitness {
        is_account: true,
        slot: SLOT,
        acc_secret: ACC_SECRET,
        blind: BLIND,
        rn,
        leaf,
        path: path(),
    }
}

fn root_of(leaf: Leaf) -> Field {
    sparse_root(leaf.hash(), SLOT, path())
}

// The key spend_sk spends the account at `now`; returns the spender's owner.
fn spend(spend_sk: Field, now: u64, leaf: Leaf) -> Field {
    let nk_d = NK_BASE + RN;
    authorize(
        key(spend_sk),
        nk_d,
        witness(RN, leaf),
        root_of(leaf),
        time_word(now),
    )
        .owner
}

fn fresh() -> Leaf {
    leaf_for(
        NK_BASE,
        key_commit(acc(), key(2)),
        recovery_commit(acc(), key(5)),
        0,
        0,
    )
}

// An account note at leaf index 0 of an otherwise empty tree, owned by the address whose scalar is honest_nk.
fn account_note(honest_nk: Field) -> Note {
    let c = key(C_SECRET);
    Note {
        note_version: NOTE_VERSION,
        asset_id: 1,
        note_type: 0,
        conditions_hash: 0,
        value: 5,
        owner: keys::account_owner(keys::handle(acc(), BLIND), key(honest_nk).x),
        psi: 0x77,
        parents: 0,
        c_mint_x: c.x,
    }
}

// Spends `note` with the witness pair (nk, rn) against an account whose base scalar is nk_base; returns the nullifier.
fn nullifier_of(note: Note, nk_base: Field, nk: Field, rn: Field) -> Field {
    let leaf = leaf_for(nk_base, key_commit(acc(), key(2)), 0, 0, 0);
    let spender = authorize(key(2), nk, witness(rn, leaf), root_of(leaf), time_word(NOW));
    let (nf, _) = open_input(note, spender.owner, nk, key(C_SECRET), 0, [0; TREE_DEPTH]);
    nf
}

fn honest_nf() -> Field {
    nullifier_of(account_note(NK_BASE + RN), NK_BASE, NK_BASE + RN, RN)
}

#[test]
fn an_account_spends_with_its_address_scalar() {
    let nk_d = NK_BASE + RN;
    let nf = honest_nf();
    let p = key(nk_d);
    assert(nf == keys::nullifier_from_compliance(C_SECRET, p.x, p.y, 0x77, 0));
    // The address point less the tweak is the base point the keystore leaf names.
    assert(grumpkin::sub(key(nk_d), key(RN)).x == key(NK_BASE).x);
}

// T7: a negated base scalar (q - nk) keeps NK.x, so the leaf check passes, but -NK + rn*G is another address point:
// the owner no longer opens.
#[test(should_fail_with = "spender does not own this note")]
fn t7_negated_base_scalar_cannot_spend() {
    let note = account_note(NK_BASE + RN);
    let _ = nullifier_of(note, NK_BASE, (Q_MINUS_P - NK_BASE) + RN, RN);
}

// T7: a negated tweak (q - rn) with the honest address scalar names NK_d + rn*G, which is not the account's point.
#[test(should_fail_with = "nullifier key is not the account's")]
fn t7_negated_tweak_cannot_spend() {
    let note = account_note(NK_BASE + RN);
    let _ = nullifier_of(note, NK_BASE, NK_BASE + RN, Q_MINUS_P - RN);
}

// The same with the field negation p - rn, which is not a group negation.
#[test(should_fail_with = "nullifier key is not the account's")]
fn t7_field_negated_tweak_cannot_spend() {
    let note = account_note(NK_BASE + RN);
    let _ = nullifier_of(note, NK_BASE, NK_BASE + RN, 0 - RN);
}

// A negated address scalar with the honest tweak: -NK_d - rn*G is not +-NK.
#[test(should_fail_with = "nullifier key is not the account's")]
fn t7_negated_address_scalar_alone_cannot_spend() {
    let note = account_note(NK_BASE + RN);
    let _ = nullifier_of(note, NK_BASE, Q_MINUS_P - (NK_BASE + RN), RN);
}

// T7: both negated, q - nk_d with q - rn: -NK_d - (q - rn)*G = -NK, the same x, and q - nk_d gives the same owner x and
// the same nullifier. The one scalar the nullifier reads is the one behind the owner's NK_d.x, up to sign.
#[test]
fn t7_both_negated_give_the_same_nullifier() {
    let note = account_note(NK_BASE + RN);
    let nf = nullifier_of(note, NK_BASE, Q_MINUS_P - (NK_BASE + RN), Q_MINUS_P - RN);
    assert(nf == honest_nf());
}

// T7: nk + rn at or above q. The wallet's scalar is nk + rn - q; reducing mod p instead (the field sum) names another
// point, so the spend fails. Here nk + rn = 2^254 + 1 > q.
#[test]
fn t7_sum_above_q_spends_with_the_mod_q_scalar() {
    let base = TWO_POW_253 + 1;
    let rn = TWO_POW_253;
    let nk_d = base + rn - Q_MINUS_P;
    let note = account_note(nk_d);
    let nf = nullifier_of(note, base, nk_d, rn);
    let p = key(nk_d);
    assert(nf == keys::nullifier_from_compliance(C_SECRET, p.x, p.y, 0x77, 0));
}

#[test(should_fail_with = "nullifier key is not the account's")]
fn t7_sum_above_q_reduced_mod_p_cannot_spend() {
    let base = TWO_POW_253 + 1;
    let rn = TWO_POW_253;
    let note = account_note(base + rn - Q_MINUS_P);
    let _ = nullifier_of(note, base, base + rn, rn);
}

// T7: p <= nk + rn < q. The scalar is not a field element, so the wallet proves q - (nk + rn), whose point is -NK_d;
// then -NK_d - rn*G is no longer +-NK, so the wallet also moves the tweak witness to r = -(2nk + rn) mod q, which gives
// -NK_d - r*G = NK (the leaf's x). The field sum (nk + rn - p) names another point and fails.
#[test]
fn t7_sum_between_p_and_q_spends_with_the_negated_scalar() {
    let base = TWO_POW_253;
    let rn = 0 - TWO_POW_253 + 3;
    let nk_d = Q_MINUS_P - 3;
    let r = 2 * Q_MINUS_P - TWO_POW_253 - 3;
    let note = account_note(nk_d);
    let nf = nullifier_of(note, base, nk_d, r);
    let p = key(nk_d);
    assert(nf == keys::nullifier_from_compliance(C_SECRET, p.x, p.y, 0x77, 0));
}

// The negated address scalar with the address's own tweak names -NK - 2rn*G: refused.
#[test(should_fail_with = "nullifier key is not the account's")]
fn t7_sum_between_p_and_q_needs_the_moved_tweak() {
    let base = TWO_POW_253;
    let rn = 0 - TWO_POW_253 + 3;
    let note = account_note(Q_MINUS_P - 3);
    let _ = nullifier_of(note, base, Q_MINUS_P - 3, rn);
}

#[test(should_fail_with = "nullifier key is not the account's")]
fn t7_sum_between_p_and_q_reduced_mod_p_cannot_spend() {
    let base = TWO_POW_253;
    let rn = 0 - TWO_POW_253 + 3;
    let note = account_note(Q_MINUS_P - 3);
    let _ = nullifier_of(note, base, base + rn, rn);
}

// T6 / F10: two addresses of one account share no item. Each carries its own handle (blind), NK_d (tweak rn) and V_d
// (tweak rv); the keystore leaf keeps the base NK only, and both spend under that one leaf.
#[test]
fn t6_two_addresses_of_one_account_share_no_item() {
    let v_base: Field = 31;
    let blinds: [Field; 2] = [0xb1, 0xb2];
    let rns: [Field; 2] = [23, 29];
    let rvs: [Field; 2] = [41, 43];
    let leaf = leaf_for(19, key_commit(acc(), key(2)), 0, 0, 0);
    let mut items: [[Field; 3]; 2] = [[0; 3]; 2];
    for i in 0..2 {
        let nk_d = 19 + rns[i];
        items[i] = [keys::handle(acc(), blinds[i]), key(nk_d).x, key(v_base + rvs[i]).x];
        let mut ks = witness(rns[i], leaf);
        ks.blind = blinds[i];
        let spender = authorize(key(2), nk_d, ks, root_of(leaf), time_word(NOW));
        assert(spender.owner == keys::account_owner(items[i][0], items[i][1]));
    }
    for a in 0..3 {
        for b in 0..3 {
            assert(items[0][a] != items[1][b], "two addresses of one account share an item");
        }
        assert(items[0][a] != key(19).x);
        assert(items[1][a] != key(19).x);
    }
}

// A key owner's keystore witness is ignored: any keystore root, every word zero.
#[test]
fn a_key_owner_ignores_the_keystore_witness() {
    let ks = KeystoreWitness {
        is_account: false,
        slot: 0,
        acc_secret: 0,
        blind: 0,
        rn: 0,
        leaf: Leaf {
            account_id: 0,
            nk_hash: 0,
            version: 0,
            spend_commit: 0,
            recovery_commit: 0,
            pending_commit: 0,
            pending_eta: 0,
        },
        path: [0; KS_DEPTH],
    };
    let a = authorize(key(1), 8, ks, 0x1234, time_word(NOW));
    let b = authorize(key(1), 8, ks, 0x5678, time_word(NOW + 1));
    assert(a.owner == keys::owner(key(1), key(8).x));
    assert(a.owner == b.owner);
    assert(a.self_owner(0x99) == a.owner);
}

#[test(should_fail_with = "account nullifier point is the identity")]
fn an_account_tweak_equal_to_the_address_scalar_is_refused() {
    let leaf = leaf_for(NK_BASE, key_commit(acc(), key(2)), 0, 0, 0);
    let _ = authorize(key(2), 42, witness(42, leaf), root_of(leaf), time_word(NOW));
}

// Ported keystore spend rules: the leaf belongs to the account, names its base point and the key live at `now`.
#[test]
fn spend_with_the_stored_key_at_any_time() {
    let _ = spend(2, NOW, fresh());
    let _ = spend(2, 0xffffffff, fresh());
}

#[test(should_fail_with = "keystore leaf belongs to another account")]
fn spend_rejects_the_same_secret_at_another_slot() {
    let leaf = fresh();
    let mut ks = witness(RN, leaf);
    ks.slot = SLOT + 1;
    let _ = authorize(key(2), NK_BASE + RN, ks, root_of(leaf), time_word(NOW));
}

#[test(should_fail_with = "nullifier key is not the account's")]
fn spend_rejects_another_nullifier_key() {
    let leaf = leaf_for(NK_BASE + 1, key_commit(acc(), key(2)), 0, 0, 0);
    let _ = authorize(
        key(2),
        NK_BASE + RN,
        witness(RN, leaf),
        root_of(leaf),
        time_word(NOW),
    );
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn spend_rejects_a_key_not_in_the_leaf() {
    let _ = spend(4, NOW, fresh());
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn spend_rejects_the_recovery_key() {
    let _ = spend(5, NOW, fresh());
}

#[test(should_fail_with = "keystore leaf not under the keystore root")]
fn spend_rejects_a_root_without_the_leaf() {
    let leaf = fresh();
    let _ = authorize(
        key(2),
        NK_BASE + RN,
        witness(RN, leaf),
        root_of(leaf) + 1,
        time_word(NOW),
    );
}

// A leaf with key 3 scheduled at NOW + 100: the stored key 2 spends before, the scheduled key from the eta on, under
// the same root.
fn scheduled() -> Leaf {
    leaf_for(
        NK_BASE,
        key_commit(acc(), key(2)),
        recovery_commit(acc(), key(5)),
        key_commit(acc(), key(3)),
        NOW + 100,
    )
}

#[test]
fn stored_key_spends_before_eta() {
    let _ = spend(2, NOW + 99, scheduled());
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn scheduled_key_rejected_before_eta() {
    let _ = spend(3, NOW + 99, scheduled());
}

#[test]
fn scheduled_key_spends_from_eta_under_the_same_root() {
    let _ = spend(3, NOW + 100, scheduled());
    let _ = spend(3, NOW + 10000, scheduled());
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn stored_key_rejected_from_eta() {
    let _ = spend(2, NOW + 100, scheduled());
}

// The live-key rule reads `now` from the low word of the time word; the root time above it does not move it.
#[test]
fn the_live_key_reads_now_from_the_time_word() {
    let leaf = scheduled();
    let tw = time_word(NOW + 100) + 0x713fa4f0 * crate::sponge::TWO_POW_64;
    let _ = authorize(key(3), NK_BASE + RN, witness(RN, leaf), root_of(leaf), tw);
}
