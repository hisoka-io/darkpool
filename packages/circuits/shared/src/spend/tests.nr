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

// An account's base nullifier scalar and one address tweak, both above q - p so each has a negation below p, with
// nk + rn below p. The wallet derives the address scalar from them; the spend sees only that scalar.
global NK_BASE: Field = TWO_POW_253;
global RN: Field = TWO_POW_252 + 5;
global NK_D: Field = NK_BASE + RN;
// The account address's owner tag W; the circuit only carries it into the owner.
global TAG: Field = 0x7a6;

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

fn leaf_for(spend: Field, recovery: Field, pending: Field, eta: u64) -> Leaf {
    Leaf {
        account_id: acc(),
        version: 1,
        spend_commit: spend,
        recovery_commit: recovery,
        pending_commit: pending,
        pending_eta: eta,
    }
}

fn witness(leaf: Leaf) -> KeystoreWitness {
    KeystoreWitness {
        is_account: true,
        slot: SLOT,
        acc_secret: ACC_SECRET,
        blind: BLIND,
        leaf,
        path: path(),
    }
}

fn root_of(leaf: Leaf) -> Field {
    sparse_root(leaf.hash(), SLOT, path())
}

// The key spend_sk spends the account at `now`; returns the spender's owner.
fn spend(spend_sk: Field, now: u64, leaf: Leaf) -> Field {
    authorize(
        key(spend_sk),
        NK_D,
        TAG,
        witness(leaf),
        root_of(leaf),
        time_word(now),
    )
        .owner
}

fn fresh() -> Leaf {
    leaf_for(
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
        owner: keys::account_owner(keys::handle(acc(), BLIND), key(honest_nk).x, TAG),
        psi: 0x77,
        parents: 0,
        c_mint_x: c.x,
    }
}

// Spends `note` with the nullifier scalar nk under the account's live key; returns the nullifier.
fn nullifier_of(note: Note, nk: Field) -> Field {
    let leaf = leaf_for(key_commit(acc(), key(2)), 0, 0, 0);
    let spender = authorize(
        key(2),
        nk,
        TAG,
        witness(leaf),
        root_of(leaf),
        time_word(NOW),
    );
    let (nf, _) = open_input(note, spender.owner, nk, key(C_SECRET), 0, [0; TREE_DEPTH]);
    nf
}

fn honest_nf() -> Field {
    nullifier_of(account_note(NK_D), NK_D)
}

#[test]
fn an_account_spends_with_its_address_scalar() {
    let p = key(NK_D);
    assert(honest_nf() == keys::nullifier_from_compliance(C_SECRET, p.x, p.y, 0x77, 0));
}

// The nullifier comes from the one scalar, up to sign, whose G-multiple has the owner's NK_d.x. A wallet that
// combines a negated base scalar (q - nk) with the tweak names another point, so the owner does not open.
#[test(should_fail_with = "spender does not own this note")]
fn negated_base_scalar_cannot_spend() {
    let _ = nullifier_of(account_note(NK_D), (Q_MINUS_P - NK_BASE) + RN);
}

// A negated tweak (q - rn) with the base scalar names NK - rn*G.
#[test(should_fail_with = "spender does not own this note")]
fn negated_tweak_cannot_spend() {
    let _ = nullifier_of(account_note(NK_D), NK_BASE + (Q_MINUS_P - RN));
}

// The same with the field negation p - rn, which is not a group negation.
#[test(should_fail_with = "spender does not own this note")]
fn field_negated_tweak_cannot_spend() {
    let _ = nullifier_of(account_note(NK_D), NK_BASE - RN);
}

// Both negated, (q - nk) + (q - rn) = q - nk_d mod q, names -NK_d: the same x, owner and nullifier.
#[test]
fn both_negated_give_the_same_nullifier() {
    let nf = nullifier_of(account_note(NK_D), Q_MINUS_P - NK_D);
    assert(nf == honest_nf());
}

// nk + rn at or above q. The wallet's scalar is nk + rn - q; reducing mod p instead (the field sum) names another
// point, so the spend fails. Here nk + rn = 2^254 + 1 > q.
#[test]
fn sum_above_q_spends_with_the_mod_q_scalar() {
    let nk_d = (TWO_POW_253 + 1) + TWO_POW_253 - Q_MINUS_P;
    let nf = nullifier_of(account_note(nk_d), nk_d);
    let p = key(nk_d);
    assert(nf == keys::nullifier_from_compliance(C_SECRET, p.x, p.y, 0x77, 0));
}

#[test(should_fail_with = "spender does not own this note")]
fn sum_above_q_reduced_mod_p_cannot_spend() {
    let note = account_note((TWO_POW_253 + 1) + TWO_POW_253 - Q_MINUS_P);
    let _ = nullifier_of(note, (TWO_POW_253 + 1) + TWO_POW_253);
}

// p <= nk + rn < q. The scalar s = p + 3 is not a field element, so the wallet proves q - s, whose point is -NK_d
// with the same x. The field sum (3) names another point and fails.
#[test]
fn sum_between_p_and_q_spends_with_the_negated_scalar() {
    let honest = Q_MINUS_P - 3;
    let nf = nullifier_of(account_note(honest), honest);
    let p = key(honest);
    assert(nf == keys::nullifier_from_compliance(C_SECRET, p.x, p.y, 0x77, 0));
}

#[test(should_fail_with = "spender does not own this note")]
fn sum_between_p_and_q_reduced_mod_p_cannot_spend() {
    let base = TWO_POW_253;
    let rn = 0 - TWO_POW_253 + 3;
    let _ = nullifier_of(account_note(Q_MINUS_P - 3), base + rn);
}

// Two addresses of one account share no item. Each carries its own handle (blind), NK_d and V_d (wallet-side
// tweaks of account-wide points); the keystore leaf names neither, and both spend under that one leaf.
#[test]
fn two_addresses_of_one_account_share_no_item() {
    let nk_base: Field = 19;
    let v_base: Field = 31;
    let blinds: [Field; 2] = [0xb1, 0xb2];
    let rns: [Field; 2] = [23, 29];
    let rvs: [Field; 2] = [41, 43];
    let leaf = leaf_for(key_commit(acc(), key(2)), 0, 0, 0);
    let mut items: [[Field; 3]; 2] = [[0; 3]; 2];
    for i in 0..2 {
        let nk_d = nk_base + rns[i];
        items[i] = [keys::handle(acc(), blinds[i]), key(nk_d).x, key(v_base + rvs[i]).x];
        let mut ks = witness(leaf);
        ks.blind = blinds[i];
        let spender = authorize(key(2), nk_d, TAG, ks, root_of(leaf), time_word(NOW));
        assert(spender.owner == keys::account_owner(items[i][0], items[i][1], TAG));
    }
    for a in 0..3 {
        for b in 0..3 {
            assert(items[0][a] != items[1][b], "two addresses of one account share an item");
        }
        assert(items[0][a] != key(nk_base).x);
        assert(items[1][a] != key(nk_base).x);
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
        leaf: Leaf {
            account_id: 0,
            version: 0,
            spend_commit: 0,
            recovery_commit: 0,
            pending_commit: 0,
            pending_eta: 0,
        },
        path: [0; KS_DEPTH],
    };
    let a = authorize(key(1), 8, TAG, ks, 0x1234, time_word(NOW));
    let b = authorize(key(1), 8, TAG, ks, 0x5678, time_word(NOW + 1));
    assert(a.owner == keys::owner(key(1), key(8).x, TAG));
    assert(a.owner == b.owner);
    assert(a.self_owner(0x99) == a.owner);
}

// Ported keystore spend rules: the leaf belongs to the account and names the key live at `now`.
#[test]
fn spend_with_the_stored_key_at_any_time() {
    let _ = spend(2, NOW, fresh());
    let _ = spend(2, 0xffffffff, fresh());
}

#[test(should_fail_with = "keystore leaf belongs to another account")]
fn spend_rejects_the_same_secret_at_another_slot() {
    let leaf = fresh();
    let mut ks = witness(leaf);
    ks.slot = SLOT + 1;
    let _ = authorize(key(2), NK_D, TAG, ks, root_of(leaf), time_word(NOW));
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
        NK_D,
        TAG,
        witness(leaf),
        root_of(leaf) + 1,
        time_word(NOW),
    );
}

// A leaf with key 3 scheduled at NOW + 100: the stored key 2 spends before, the scheduled key from the eta on, under
// the same root.
fn scheduled() -> Leaf {
    leaf_for(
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
    let _ = authorize(key(3), NK_D, TAG, witness(leaf), root_of(leaf), tw);
}

// A self output keeps the tag the input was opened with, in both owner kinds; a spend under another tag names another
// owner, so the input does not open.
#[test]
fn self_outputs_keep_the_spenders_owner_tag() {
    let leaf = leaf_for(key_commit(acc(), key(2)), 0, 0, 0);
    let spender = authorize(
        key(2),
        NK_D,
        TAG,
        witness(leaf),
        root_of(leaf),
        time_word(NOW),
    );
    assert(
        spender.self_owner(0x99)
            == keys::account_owner(keys::handle(acc(), 0x99), key(NK_D).x, TAG),
    );
    let other = authorize(
        key(2),
        NK_D,
        TAG + 1,
        witness(leaf),
        root_of(leaf),
        time_word(NOW),
    );
    assert(other.owner != spender.owner);
    assert(other.self_owner(0x99) != spender.self_owner(0x99));
}

#[test(should_fail_with = "spender does not own this note")]
fn an_account_input_does_not_open_under_another_tag() {
    let leaf = leaf_for(key_commit(acc(), key(2)), 0, 0, 0);
    let spender = authorize(
        key(2),
        NK_D,
        TAG + 1,
        witness(leaf),
        root_of(leaf),
        time_word(NOW),
    );
    let _ = open_input(
        account_note(NK_D),
        spender.owner,
        NK_D,
        key(C_SECRET),
        0,
        [0; TREE_DEPTH],
    );
}

#[test(should_fail_with = "owner tag must be non-zero")]
fn a_spend_refuses_a_zero_owner_tag() {
    let leaf = leaf_for(key_commit(acc(), key(2)), 0, 0, 0);
    let _ = authorize(
        key(2),
        NK_D,
        0,
        witness(leaf),
        root_of(leaf),
        time_word(NOW),
    );
}
