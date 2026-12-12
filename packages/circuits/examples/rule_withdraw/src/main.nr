//! Example rule circuit, test only: the withdraw statement spending a note under a TIMELOCK rule once the lock is
//! open. It proves the plain withdraw's statement exactly, so the pool takes it at the withdraw entrypoint under the
//! rule withdraw id. The rule is consumed: the change carries none.
mod tests;

use ::shared::{conservation, TREE_DEPTH};
use ::shared::{grumpkin, message, mint, rule, spend};
use ::shared::note::{Note, pack_parents};
use ::shared::spend::KeystoreWitness;
use std::embedded_curve_ops::EmbeddedCurvePoint;

fn main(
    bound_params_hash: pub Field,
    time_word: pub Field,
    ks_root: pub Field,
    hook_root: pub Field,
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    recipient: pub Field,
    withdraw_value: pub u128,
    old_note: Note,
    ak: EmbeddedCurvePoint,
    nk: Field,
    owner_tag: Field,
    keystore: KeystoreWitness,
    c_mint: EmbeddedCurvePoint,
    old_note_index: Field,
    old_note_path: [Field; TREE_DEPTH],
    sig_r: EmbeddedCurvePoint,
    sig_z: Field,
    change_note: Note,
    change_eph: Field,
    change_blind: Field,
    rule_words: [Field; rule::RULE_WORDS],
) -> pub (Field, Field, Field, Field, Field, [Field; 5]) {
    let _ = (hook_root, recipient);
    let compliance_pk = EmbeddedCurvePoint { x: compliance_pubkey_x, y: compliance_pubkey_y };
    grumpkin::assert_valid_point(compliance_pk, "compliance key not on Grumpkin");

    rule::assert_timelock_open(rule_words, time_word);
    let conditions = rule::rule_hash(rule::KIND_TIMELOCK, rule_words);

    let spender = spend::authorize(ak, nk, owner_tag, keystore, ks_root, time_word);
    let (nullifier, root) = spend::open_input_under_rule(
        old_note,
        spender.owner,
        spend::input_key(nk, c_mint),
        old_note_index,
        old_note_path,
        conditions,
    );

    assert(change_note.asset_id == old_note.asset_id, "change asset mismatch");
    assert(
        change_note.owner == spender.self_owner(change_blind),
        "change must return to the spender",
    );
    assert(
        change_note.parents == pack_parents(old_note_index, 0),
        "change parents not bound to input",
    );
    conservation::assert_conserved([old_note.value], [change_note.value], withdraw_value);

    let change = mint::mint_self(change_note, change_eph, compliance_pk, spender.nk_x);

    let m = message::withdraw(
        nullifier,
        change.leaf,
        withdraw_value,
        old_note.asset_id,
        bound_params_hash,
    );
    grumpkin::assert_schnorr(ak, sig_r, sig_z, m);

    (nullifier, root, old_note.asset_id, change.leaf, change.eph_x, change.ciphertext)
}
