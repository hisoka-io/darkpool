// Fixture: the production transfer KAT (spend scalar 789, ephemerals 15 and 9, fixture compliance key).
use super::main;
use ::circle_lib::{ALLOWLIST_DEPTH, member_leaf, policy_conditions};
use ::ecdh::Point;
use ::shared::lean_imt_inclusion_proof;
use ::shared::note::Note;
use ::shared::test_fixtures::{FIXTURE_COMPLIANCE_X, FIXTURE_COMPLIANCE_Y, fixture_note};
use ::shared::TREE_DEPTH;

global PAYEE: Field = 0x1113074e2fb269d979ad2b64e6fe70b1967c67b007b706600603b847306aefe3;
global CAP: u128 = 50;

fn recipient() -> Point {
    Point {
        x: 0x1b16e357953d68d73398c838aa883cc65ddae2aef75a4bc437e4232afdbe43c8,
        y: 0x02d7ee0be055310d2895c5ed5090a8aa1c700e73c64294f1e817ec77f46b4fdc,
    }
}

fn memo(value: u128) -> Note {
    Note {
        note_version: 1,
        asset_id: 0x1234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value,
        owner: PAYEE,
        psi: 0x017131231dbfc29f6bdfb775d6e859c148b7379acc2844380ff9f824fa7073ad,
        parents: 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000,
    }
}

fn change(value: u128, owner: Field, rule: Field) -> Note {
    Note {
        note_version: 1,
        asset_id: 0x1234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: rule,
        value,
        owner,
        psi: 0x0b78b93ec011fe550e1f125af7f7fa286a69a839cca56d248fa04abfe9312f7b,
        parents: 0,
    }
}

// Allowlist {PAYEE, 0x0abc}; `with_payee == false` builds one that holds 0x0abc and 0x0abd instead.
fn allowlist(with_payee: bool) -> (Field, [Field; ALLOWLIST_DEPTH]) {
    let mut path = [0; ALLOWLIST_DEPTH];
    path[0] = member_leaf(0x0abc);
    let first = if with_payee { PAYEE } else { 0x0abd };
    (lean_imt_inclusion_proof(member_leaf(first), 0, path), path)
}

fn spend(
    rule: Field,
    memo_note: Note,
    change_note: Note,
    path: [Field; ALLOWLIST_DEPTH],
) -> (Field, Field, Field, Field, Field, Field, [Field; 7], Field, Field, [Field; 7]) {
    let mut old = fixture_note();
    old.conditions_hash = rule;
    main(
        FIXTURE_COMPLIANCE_X,
        FIXTURE_COMPLIANCE_Y,
        recipient(),
        recipient(),
        old,
        789,
        0,
        [0; TREE_DEPTH],
        memo_note,
        15,
        change_note,
        9,
        CAP,
        0,
        path,
    )
}

fn owner() -> Field {
    fixture_note().owner
}

// A plain note spends exactly as the production transfer: same nullifier, memo and change words as its KAT.
#[test]
fn plain_spend_matches_transfer_kat() {
    let (nf, _, memo_leaf, _, _, _, _, ch_leaf, _, ch_ct) =
        spend(0, memo(40), change(60, owner(), 0), [0; ALLOWLIST_DEPTH]);
    assert(nf == 0x2761654f0b4e9f47ac9bafe900c723ead042a888da718a34b6ecc8036850755e);
    assert(memo_leaf == 0x24865e6a40c43311de26adacd9309c99c518638e7f6ff3c5823e275ae350d92a);
    assert(ch_leaf == 0x1dfb591c5a79719d6d3b8f3c602079a6c186a567bd8b3d1d8e7993a660ac5983);
    assert(ch_ct[6] == 0x186a5c31e828e71e5f90dd57189b8c718fc107fecda0a132f22e705a6896c8d6);
}

#[test]
fn policy_spend_within_rule_accepted() {
    let (root, path) = allowlist(true);
    let rule = policy_conditions(root, CAP);
    let (_, _, _, _, _, _, _, ch_leaf, _, _) =
        spend(rule, memo(40), change(60, owner(), rule), path);
    assert(ch_leaf == change(60, owner(), rule).leaf());
}

#[test(should_fail_with = "payment above the account cap")]
fn policy_spend_over_cap_rejected() {
    let (root, path) = allowlist(true);
    let rule = policy_conditions(root, CAP);
    let _ = spend(rule, memo(60), change(40, owner(), rule), path);
}

#[test(should_fail_with = "payee or cap outside the account policy")]
fn policy_spend_off_allowlist_rejected() {
    let (root, _) = allowlist(false);
    let (_, path) = allowlist(true);
    let rule = policy_conditions(root, CAP);
    let _ = spend(rule, memo(40), change(60, owner(), rule), path);
}

// The bypass a memo-only rule allowed: pay the allowlisted payee nothing and route the value through the change.
#[test(should_fail_with = "change must stay with the spent note's owner")]
fn policy_spend_value_through_change_rejected() {
    let (root, path) = allowlist(true);
    let rule = policy_conditions(root, CAP);
    let _ = spend(rule, memo(0), change(100, 0xdead, rule), path);
}

#[test(should_fail_with = "change must carry the spent note's condition")]
fn policy_spend_dropping_rule_rejected() {
    let (root, path) = allowlist(true);
    let rule = policy_conditions(root, CAP);
    let _ = spend(rule, memo(40), change(60, owner(), 0), path);
}

#[test(should_fail_with = "plain spend must mint a plain change")]
fn plain_spend_minting_a_rule_rejected() {
    let (root, _) = allowlist(true);
    let _ = spend(
        0,
        memo(40),
        change(60, owner(), policy_conditions(root, CAP)),
        [0; ALLOWLIST_DEPTH],
    );
}
