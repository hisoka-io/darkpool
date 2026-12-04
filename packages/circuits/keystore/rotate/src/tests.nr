use crate::main;
use ::shared::{grumpkin, sponge};
use ::shared::keystore::{
    account_id, action_message, key_commit, KS_DEPTH, Leaf, Mutation, OP_CANCEL, OP_RECOVER,
    OP_SCHEDULE, OP_SET_RECOVERY, recovery_commit, rotate, ROTATION_DELAY, sparse_root,
};
use ::shared::spend::{authorize, KeystoreWitness};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global CHAIN: Field = 31337;
global SLOT: Field = 777;
global ACC_SECRET: Field = 0x0a11ce5ec2e7;
global NOW: u64 = 1795000000;
global NONCE: Field = 0x1234567;
// The account's base nullifier scalar and one address tweak; the leaf holds (NK_BASE * G).x.
global NK_BASE: Field = 19;
global RN: Field = 23;

// Small secret keys, so the fixture signer can reduce each signature exactly.
global OWNER_SK: u8 = 2;
global NEXT_SK: u8 = 3;
global THIEF_SK: u8 = 4;
global GUARDIAN_SK: u8 = 5;
global NEW_GUARDIAN_SK: u8 = 1;

fn key(sk: u8) -> EmbeddedCurvePoint {
    grumpkin::fixed_base(sk as Field)
}

fn acc() -> Field {
    account_id(SLOT, ACC_SECRET)
}

fn kc(sk: u8) -> Field {
    key_commit(acc(), key(sk))
}

fn rc(sk: u8) -> Field {
    recovery_commit(acc(), key(sk))
}

fn path() -> [Field; KS_DEPTH] {
    let mut p = [0; KS_DEPTH];
    for i in 0..KS_DEPTH {
        p[i] = (1000 + i) as Field;
    }
    p
}

fn zero_path() -> [Field; KS_DEPTH] {
    let mut z = [0; KS_DEPTH];
    let mut cur = 0;
    for i in 0..KS_DEPTH {
        z[i] = cur;
        cur = sponge::hash(0, [cur, cur, i as Field]);
    }
    z
}

fn leaf(version: Field, spend: Field, recovery: Field, pending: Field, eta: u64) -> Leaf {
    Leaf {
        account_id: acc(),
        nk_hash: grumpkin::fixed_base(NK_BASE).x,
        version,
        spend_commit: spend,
        recovery_commit: recovery,
        pending_commit: pending,
        pending_eta: eta,
    }
}

// The owner's registered leaf (keystore_register's golden vector): spend key OWNER_SK, recovery key GUARDIAN_SK.
fn fresh() -> Leaf {
    leaf(1, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0)
}

// Signs the transition old -> expected with signer_sk and runs it; `expected` is this file's own oracle for the op.
fn run(op: u8, now: u64, old: Leaf, signer_sk: u8, new_commit: Field, expected: Leaf) -> Mutation {
    let (r, z) = fixtures::sign(
        signer_sk,
        action_message(CHAIN, op, SLOT, old.hash(), expected.hash()),
        NONCE,
    );
    let out = rotate(
        CHAIN,
        SLOT,
        now,
        op,
        path(),
        old,
        key(signer_sk),
        r,
        z,
        new_commit,
    );
    assert(out.leaf_hash == expected.hash(), "transition differs from the test oracle");
    assert(out.old_root == sparse_root(old.hash(), SLOT, path()), "old root not over the old leaf");
    assert(
        out.new_root == sparse_root(expected.hash(), SLOT, path()),
        "new root not over the new leaf",
    );
    out
}

// The spend side of a leaf: the key sk spends a note of the account at `now`, through the spend circuits' rule.
fn spend(sk: u8, now: u64, l: Leaf) -> Field {
    let ks = KeystoreWitness {
        is_account: true,
        slot: SLOT,
        acc_secret: ACC_SECRET,
        blind: 0x0b11d,
        rn: RN,
        leaf: l,
        path: path(),
    };
    let root = sparse_root(l.hash(), SLOT, path());
    let _ = authorize(key(sk), NK_BASE + RN, ks, root, now as Field);
    root
}

fn scheduled(eta: u64) -> Leaf {
    leaf(2, kc(OWNER_SK), rc(GUARDIAN_SK), kc(NEXT_SK), eta)
}

// The leaf a RECOVER of fresh() at NOW writes: the recovered key waits the same delay a rotation does.
fn recovered() -> Leaf {
    leaf(
        2,
        kc(OWNER_SK),
        rc(GUARDIAN_SK),
        kc(NEXT_SK),
        NOW + ROTATION_DELAY,
    )
}

// Golden vectors shared with wallets keystore.test.ts (evm Keystore tests pin the registered root): from the
// registered leaf on the empty tree, a SCHEDULE signed by OWNER_SK, a RECOVER signed by GUARDIAN_SK (which replaces
// the pending key and waits the delay), then a CANCEL of that recovery signed by OWNER_SK.
global KAT_ACCOUNT: Field = 0x21b9c44680b6eb7fa9bd25aeafc5636ad23a0ee6173258a93a8581e0b15c0800;
global KAT_OWNER_COMMIT: Field = 0x1a6831f03ec9cc96834ec1f3e8871b5912487c97acaaa7254c4be3343f660b7e;
global KAT_RECOVERY_COMMIT: Field =
    0x211ee7eeaf15d3d146fb9f766685c6bc0e1162cf91bba78380acfcff5a0bcc11;
global KAT_NEXT_COMMIT: Field = 0x22b2f922731b03c283d3fa0dc3b748650b6213fd1a70560be7d8e51f9138e32b;
global KAT_FRESH_COMMIT: Field = 0x0c100fa2f637bb6af76fe5885bd35f791597a5def43e36fb7e9750f169cf4779;
global KAT_ROOT_REGISTERED: Field =
    0x093cd97a3a24292ce3b4db1cc797279cc7b8d4648271b4778538c093b36a6a19;
global KAT_ROOT_SCHEDULED: Field =
    0x265c5c08e3f833879a69751189d3aa2d9f59c05369135bf7bcaf12ec5ee32e39;
global KAT_ROOT_RECOVERED: Field =
    0x0e0230e7ee6ba887cabe4f2a6a5a386cf77e4cc46ed1de2c86e2a8dec391836d;
global KAT_ROOT_CANCELLED: Field =
    0x0a999fc7a43ce8b413cdaba9edaa426d596f8292bda8cd27e748aa2caf82c9f5;
global KAT_LEAF_SCHEDULED: Field =
    0x1cdd2f3b4a31ae340359f702cd17370c4236f735f75207ce157d014621ba2d1a;
global KAT_LEAF_RECOVERED: Field =
    0x05bec33eeb8c623dc743911f8b1fafd1323f104851db74422c1f272ffcb332d8;
global KAT_LEAF_CANCELLED: Field =
    0x2914286991014bbe9ecc347153466d80b8cc1be39f943ad98140350bd3b2622a;
global KAT_SCHEDULE_MESSAGE: Field =
    0x05afc2083acb392812ce11e2607881a6392bfa77dac22f5001a66ad8e3d53685;

fn kat_run(
    op: u8,
    now: u64,
    old: Leaf,
    signer_sk: u8,
    new_commit: Field,
    signed_new: Leaf,
) -> (Field, Field, Field, Field, Field, Field, Field, u64) {
    let (r, z) = fixtures::sign(
        signer_sk,
        action_message(CHAIN, op, SLOT, old.hash(), signed_new.hash()),
        NONCE,
    );
    main(
        CHAIN,
        SLOT,
        now,
        op,
        zero_path(),
        old,
        key(signer_sk),
        r,
        z,
        new_commit,
    )
}

#[test]
fn kat_commitments_and_account() {
    assert(acc() == KAT_ACCOUNT);
    assert(kc(OWNER_SK) == KAT_OWNER_COMMIT);
    assert(rc(GUARDIAN_SK) == KAT_RECOVERY_COMMIT);
    assert(kc(NEXT_SK) == KAT_NEXT_COMMIT);
    assert(kc(NEW_GUARDIAN_SK) == KAT_FRESH_COMMIT);
    let sched = leaf(
        2,
        KAT_OWNER_COMMIT,
        KAT_RECOVERY_COMMIT,
        KAT_NEXT_COMMIT,
        NOW + ROTATION_DELAY,
    );
    assert(
        action_message(CHAIN, OP_SCHEDULE, SLOT, fresh().hash(), sched.hash())
            == KAT_SCHEDULE_MESSAGE,
    );
}

#[test]
fn kat_schedule_by_the_spend_key() {
    let sched = leaf(
        2,
        KAT_OWNER_COMMIT,
        KAT_RECOVERY_COMMIT,
        KAT_NEXT_COMMIT,
        NOW + ROTATION_DELAY,
    );
    let out = kat_run(OP_SCHEDULE, NOW, fresh(), OWNER_SK, KAT_NEXT_COMMIT, sched);
    assert(
        out
            == (
                KAT_ROOT_REGISTERED, KAT_ROOT_SCHEDULED, KAT_LEAF_SCHEDULED, 2, KAT_OWNER_COMMIT,
                KAT_RECOVERY_COMMIT, KAT_NEXT_COMMIT, 1795172800,
            ),
    );
}

#[test]
fn kat_recover_by_the_recovery_key() {
    let sched = leaf(
        2,
        KAT_OWNER_COMMIT,
        KAT_RECOVERY_COMMIT,
        KAT_NEXT_COMMIT,
        NOW + ROTATION_DELAY,
    );
    let rec = leaf(
        3,
        KAT_OWNER_COMMIT,
        KAT_RECOVERY_COMMIT,
        KAT_FRESH_COMMIT,
        NOW + 60 + ROTATION_DELAY,
    );
    let out = kat_run(
        OP_RECOVER,
        NOW + 60,
        sched,
        GUARDIAN_SK,
        KAT_FRESH_COMMIT,
        rec,
    );
    assert(
        out
            == (
                KAT_ROOT_SCHEDULED, KAT_ROOT_RECOVERED, KAT_LEAF_RECOVERED, 3, KAT_OWNER_COMMIT,
                KAT_RECOVERY_COMMIT, KAT_FRESH_COMMIT, 1795172860,
            ),
    );
}

#[test]
fn kat_cancel_of_the_recovery_by_the_spend_key() {
    let rec = leaf(
        3,
        KAT_OWNER_COMMIT,
        KAT_RECOVERY_COMMIT,
        KAT_FRESH_COMMIT,
        NOW + 60 + ROTATION_DELAY,
    );
    let can = leaf(4, KAT_OWNER_COMMIT, KAT_RECOVERY_COMMIT, 0, 0);
    let out = kat_run(OP_CANCEL, NOW + 120, rec, OWNER_SK, 0, can);
    assert(
        out
            == (
                KAT_ROOT_RECOVERED, KAT_ROOT_CANCELLED, KAT_LEAF_CANCELLED, 4, KAT_OWNER_COMMIT,
                KAT_RECOVERY_COMMIT, 0, 0,
            ),
    );
}

#[test(should_fail_with = "spend signature invalid")]
fn kat_schedule_signature_does_not_authorise_another_chain() {
    let sched = leaf(
        2,
        KAT_OWNER_COMMIT,
        KAT_RECOVERY_COMMIT,
        KAT_NEXT_COMMIT,
        NOW + ROTATION_DELAY,
    );
    let (r, z) = fixtures::sign(
        OWNER_SK,
        action_message(CHAIN, OP_SCHEDULE, SLOT, fresh().hash(), sched.hash()),
        NONCE,
    );
    let _ = main(
        1,
        SLOT,
        NOW,
        OP_SCHEDULE,
        zero_path(),
        fresh(),
        key(OWNER_SK),
        r,
        z,
        KAT_NEXT_COMMIT,
    );
}

#[test(should_fail_with = "spend signature invalid")]
fn kat_schedule_signature_does_not_authorise_another_time() {
    let sched = leaf(
        2,
        KAT_OWNER_COMMIT,
        KAT_RECOVERY_COMMIT,
        KAT_NEXT_COMMIT,
        NOW + ROTATION_DELAY,
    );
    let (r, z) = fixtures::sign(
        OWNER_SK,
        action_message(CHAIN, OP_SCHEDULE, SLOT, fresh().hash(), sched.hash()),
        NONCE,
    );
    let _ = main(
        CHAIN,
        SLOT,
        NOW + 1,
        OP_SCHEDULE,
        zero_path(),
        fresh(),
        key(OWNER_SK),
        r,
        z,
        KAT_NEXT_COMMIT,
    );
}

#[test]
fn rotated_leaf_gives_another_root() {
    let old = fresh();
    let new = leaf(2, kc(NEXT_SK), rc(GUARDIAN_SK), 0, 0);
    assert(spend(OWNER_SK, NOW, old) != sparse_root(new.hash(), SLOT, path()));
    assert(spend(NEXT_SK, NOW, new) != spend(OWNER_SK, NOW, old));
}

#[test]
fn scheduled_key_spends_from_eta_under_the_same_root() {
    let at_eta = spend(NEXT_SK, NOW, scheduled(NOW));
    let before = spend(OWNER_SK, NOW - 1, scheduled(NOW));
    assert(at_eta == before);
}

#[test]
fn schedule_by_the_spend_key() {
    let old = fresh();
    let out = run(
        OP_SCHEDULE,
        NOW,
        old,
        OWNER_SK,
        kc(NEXT_SK),
        scheduled(NOW + ROTATION_DELAY),
    );
    assert(out.leaf.pending_eta == NOW + 172800);
    assert(out.leaf.account_id == old.account_id);
    assert(out.leaf.nk_hash == old.nk_hash);
    assert(out.leaf.version == 2);
}

#[test(should_fail_with = "signer not authorised for this op")]
fn schedule_rejects_another_key() {
    let _ = run(
        OP_SCHEDULE,
        NOW,
        fresh(),
        THIEF_SK,
        kc(THIEF_SK),
        scheduled(NOW + ROTATION_DELAY),
    );
}

#[test(should_fail_with = "signer not authorised for this op")]
fn recovery_key_cannot_schedule() {
    let _ = run(
        OP_SCHEDULE,
        NOW,
        fresh(),
        GUARDIAN_SK,
        kc(NEXT_SK),
        scheduled(NOW + ROTATION_DELAY),
    );
}

#[test(should_fail_with = "scheduled key commitment must be non-zero")]
fn schedule_rejects_a_zero_commitment() {
    let _ = run(
        OP_SCHEDULE,
        NOW,
        fresh(),
        OWNER_SK,
        0,
        leaf(2, kc(OWNER_SK), rc(GUARDIAN_SK), 0, NOW + ROTATION_DELAY),
    );
}

// A thief holding the stored key replaces the owner's schedule and restarts the delay.
#[test]
fn thief_with_the_spend_key_overwrites_a_schedule() {
    let expected = leaf(
        3,
        kc(OWNER_SK),
        rc(GUARDIAN_SK),
        kc(THIEF_SK),
        NOW + ROTATION_DELAY,
    );
    let _ = run(
        OP_SCHEDULE,
        NOW,
        scheduled(NOW + 10),
        OWNER_SK,
        kc(THIEF_SK),
        expected,
    );
}

#[test]
fn live_scheduled_key_folds_in_and_schedules_the_next() {
    let expected = leaf(
        3,
        kc(NEXT_SK),
        rc(GUARDIAN_SK),
        kc(THIEF_SK),
        NOW + ROTATION_DELAY,
    );
    let _ = run(
        OP_SCHEDULE,
        NOW,
        scheduled(NOW - 1),
        NEXT_SK,
        kc(THIEF_SK),
        expected,
    );
}

#[test(should_fail_with = "signer not authorised for this op")]
fn stored_key_cannot_schedule_after_eta() {
    let _ = run(
        OP_SCHEDULE,
        NOW,
        scheduled(NOW - 1),
        OWNER_SK,
        kc(THIEF_SK),
        leaf(
            3,
            kc(OWNER_SK),
            rc(GUARDIAN_SK),
            kc(THIEF_SK),
            NOW + ROTATION_DELAY,
        ),
    );
}

#[test]
fn recovery_schedules_the_key_after_the_delay() {
    let out = run(
        OP_RECOVER,
        NOW,
        fresh(),
        GUARDIAN_SK,
        kc(NEXT_SK),
        recovered(),
    );
    assert(out.leaf.spend_commit == kc(OWNER_SK));
    assert(out.leaf.pending_commit == kc(NEXT_SK));
    assert(out.leaf.pending_eta == NOW + 172800);
    let _ = spend(NEXT_SK, NOW + ROTATION_DELAY, out.leaf);
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn recovered_key_rejected_before_eta() {
    let out = run(
        OP_RECOVER,
        NOW,
        fresh(),
        GUARDIAN_SK,
        kc(NEXT_SK),
        recovered(),
    );
    let _ = spend(NEXT_SK, NOW + ROTATION_DELAY - 1, out.leaf);
}

// Until the recovery's eta the owner's key spends on the recovered leaf, and it can cancel.
#[test]
fn owner_keeps_spending_until_the_recovery_eta() {
    let out = run(
        OP_RECOVER,
        NOW,
        fresh(),
        GUARDIAN_SK,
        kc(NEXT_SK),
        recovered(),
    );
    let _ = spend(OWNER_SK, NOW + ROTATION_DELAY - 1, out.leaf);
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn owner_rejected_from_the_recovery_eta() {
    let out = run(
        OP_RECOVER,
        NOW,
        fresh(),
        GUARDIAN_SK,
        kc(NEXT_SK),
        recovered(),
    );
    let _ = spend(OWNER_SK, NOW + ROTATION_DELAY, out.leaf);
}

// A RECOVER signed over a leaf that replaces the spend key at once does not verify: RECOVER always writes a pending
// key.
#[test(should_fail_with = "spend signature invalid")]
fn instant_recovery_is_not_provable() {
    let old = fresh();
    let instant = leaf(2, kc(NEXT_SK), rc(GUARDIAN_SK), 0, 0);
    let (r, z) = fixtures::sign(
        GUARDIAN_SK,
        action_message(CHAIN, OP_RECOVER, SLOT, old.hash(), instant.hash()),
        NONCE,
    );
    let _ = rotate(
        CHAIN,
        SLOT,
        NOW,
        OP_RECOVER,
        path(),
        old,
        key(GUARDIAN_SK),
        r,
        z,
        kc(NEXT_SK),
    );
}

// The recovered key takes over at eta and from then on acts as the live spend key.
#[test]
fn recovered_key_folds_in_at_its_next_schedule() {
    let live = leaf(2, kc(OWNER_SK), rc(GUARDIAN_SK), kc(NEXT_SK), NOW - 1);
    let expected = leaf(
        3,
        kc(NEXT_SK),
        rc(GUARDIAN_SK),
        kc(THIEF_SK),
        NOW + ROTATION_DELAY,
    );
    let _ = run(OP_SCHEDULE, NOW, live, NEXT_SK, kc(THIEF_SK), expected);
}

// A recovery replaces an owner's schedule that is not yet live.
#[test]
fn recovery_replaces_a_pending_schedule() {
    let expected = leaf(
        3,
        kc(OWNER_SK),
        rc(GUARDIAN_SK),
        kc(THIEF_SK),
        NOW + ROTATION_DELAY,
    );
    let _ = run(
        OP_RECOVER,
        NOW,
        scheduled(NOW + 10),
        GUARDIAN_SK,
        kc(THIEF_SK),
        expected,
    );
}

// A recovery after a schedule went live keeps that live key as the stored key, exactly as SCHEDULE does.
#[test]
fn recovery_after_a_live_schedule_folds_it_in() {
    let thief_live = leaf(2, kc(OWNER_SK), rc(GUARDIAN_SK), kc(THIEF_SK), NOW - 1);
    let out = run(
        OP_RECOVER,
        NOW,
        thief_live,
        GUARDIAN_SK,
        kc(NEXT_SK),
        leaf(
            3,
            kc(THIEF_SK),
            rc(GUARDIAN_SK),
            kc(NEXT_SK),
            NOW + ROTATION_DELAY,
        ),
    );
    assert(out.leaf.spend_commit == kc(THIEF_SK));
}

// The owner may also schedule over a pending recovery: SCHEDULE replaces any schedule that is not yet live.
#[test]
fn owner_schedules_over_a_pending_recovery() {
    let out = run(
        OP_SCHEDULE,
        NOW + 60,
        recovered(),
        OWNER_SK,
        kc(THIEF_SK),
        leaf(
            3,
            kc(OWNER_SK),
            rc(GUARDIAN_SK),
            kc(THIEF_SK),
            NOW + 60 + ROTATION_DELAY,
        ),
    );
    assert(out.leaf.pending_commit == kc(THIEF_SK));
}

#[test(should_fail_with = "signer not authorised for this op")]
fn thief_with_the_spend_key_cannot_recover() {
    let _ = run(
        OP_RECOVER,
        NOW,
        fresh(),
        OWNER_SK,
        kc(THIEF_SK),
        leaf(
            2,
            kc(OWNER_SK),
            rc(GUARDIAN_SK),
            kc(THIEF_SK),
            NOW + ROTATION_DELAY,
        ),
    );
}

#[test(should_fail_with = "account has no recovery key")]
fn recover_rejected_without_a_recovery_key() {
    let _ = run(
        OP_RECOVER,
        NOW,
        leaf(1, kc(OWNER_SK), 0, 0, 0),
        GUARDIAN_SK,
        kc(NEXT_SK),
        leaf(2, kc(OWNER_SK), 0, kc(NEXT_SK), NOW + ROTATION_DELAY),
    );
}

#[test(should_fail_with = "scheduled key commitment must be non-zero")]
fn recover_rejects_a_zero_commitment() {
    let _ = run(
        OP_RECOVER,
        NOW,
        fresh(),
        GUARDIAN_SK,
        0,
        leaf(2, kc(OWNER_SK), rc(GUARDIAN_SK), 0, NOW + ROTATION_DELAY),
    );
}

#[test]
fn spend_key_cancels_a_pending_recovery() {
    let out = run(
        OP_CANCEL,
        NOW + ROTATION_DELAY - 1,
        recovered(),
        OWNER_SK,
        0,
        leaf(3, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0),
    );
    assert(out.leaf.pending_eta == 0);
    let _ = spend(OWNER_SK, NOW + ROTATION_DELAY, out.leaf);
}

#[test]
fn spend_key_cancels_its_own_schedule() {
    let _ = run(
        OP_CANCEL,
        NOW,
        scheduled(NOW + 10),
        OWNER_SK,
        0,
        leaf(3, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0),
    );
}

// At eta the pending key is the live key, so the stored key no longer signs for the account.
#[test(should_fail_with = "signer not authorised for this op")]
fn stored_key_cannot_cancel_from_the_recovery_eta() {
    let _ = run(
        OP_CANCEL,
        NOW + ROTATION_DELAY,
        recovered(),
        OWNER_SK,
        0,
        leaf(3, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0),
    );
}

#[test(should_fail_with = "scheduled key already live")]
fn cancel_rejected_once_the_scheduled_key_is_live() {
    let _ = run(
        OP_CANCEL,
        NOW + ROTATION_DELAY,
        recovered(),
        NEXT_SK,
        0,
        leaf(3, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0),
    );
}

#[test(should_fail_with = "no scheduled key to cancel")]
fn cancel_rejected_with_nothing_scheduled() {
    let _ = run(
        OP_CANCEL,
        NOW,
        fresh(),
        OWNER_SK,
        0,
        leaf(2, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0),
    );
}

#[test(should_fail_with = "signer not authorised for this op")]
fn recovery_key_cannot_cancel() {
    let _ = run(
        OP_CANCEL,
        NOW,
        recovered(),
        GUARDIAN_SK,
        0,
        leaf(3, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0),
    );
}

#[test(should_fail_with = "signer not authorised for this op")]
fn pending_key_cannot_cancel_before_eta() {
    let _ = run(
        OP_CANCEL,
        NOW,
        recovered(),
        NEXT_SK,
        0,
        leaf(3, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0),
    );
}

// The accepted availability trade-off: whoever holds the live spend key cancels every recovery before its eta.
#[test]
fn spend_key_holder_cancels_every_recovery() {
    let first = run(
        OP_RECOVER,
        NOW,
        fresh(),
        GUARDIAN_SK,
        kc(NEXT_SK),
        recovered(),
    );
    let cancelled = run(
        OP_CANCEL,
        NOW + 60,
        first.leaf,
        OWNER_SK,
        0,
        leaf(3, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0),
    );
    let again = run(
        OP_RECOVER,
        NOW + 120,
        cancelled.leaf,
        GUARDIAN_SK,
        kc(NEXT_SK),
        leaf(
            4,
            kc(OWNER_SK),
            rc(GUARDIAN_SK),
            kc(NEXT_SK),
            NOW + 120 + ROTATION_DELAY,
        ),
    );
    let _ = run(
        OP_CANCEL,
        NOW + 180,
        again.leaf,
        OWNER_SK,
        0,
        leaf(5, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0),
    );
}

#[test]
fn recovery_key_replaces_itself() {
    let out = run(
        OP_SET_RECOVERY,
        NOW,
        fresh(),
        GUARDIAN_SK,
        rc(NEW_GUARDIAN_SK),
        leaf(2, kc(OWNER_SK), rc(NEW_GUARDIAN_SK), 0, 0),
    );
    let next = leaf(
        3,
        kc(OWNER_SK),
        rc(NEW_GUARDIAN_SK),
        kc(NEXT_SK),
        NOW + ROTATION_DELAY,
    );
    let _ = run(
        OP_RECOVER,
        NOW,
        out.leaf,
        NEW_GUARDIAN_SK,
        kc(NEXT_SK),
        next,
    );
}

#[test(should_fail_with = "signer not authorised for this op")]
fn replaced_recovery_key_loses_authority() {
    let replaced = leaf(2, kc(OWNER_SK), rc(NEW_GUARDIAN_SK), 0, 0);
    let _ = run(
        OP_RECOVER,
        NOW,
        replaced,
        GUARDIAN_SK,
        kc(NEXT_SK),
        leaf(
            3,
            kc(OWNER_SK),
            rc(NEW_GUARDIAN_SK),
            kc(NEXT_SK),
            NOW + ROTATION_DELAY,
        ),
    );
}

#[test(should_fail_with = "signer not authorised for this op")]
fn spend_key_cannot_replace_the_recovery_key() {
    let _ = run(
        OP_SET_RECOVERY,
        NOW,
        fresh(),
        OWNER_SK,
        rc(THIEF_SK),
        leaf(2, kc(OWNER_SK), rc(THIEF_SK), 0, 0),
    );
}

// A key commitment and a recovery commitment of the same key differ (separate tags), so a spend key's commitment
// installed as the recovery commitment does not let the spend key act as the recovery key.
#[test(should_fail_with = "signer not authorised for this op")]
fn a_spend_key_commitment_in_the_recovery_slot_does_not_authorise() {
    let old = leaf(1, kc(OWNER_SK), kc(OWNER_SK), 0, 0);
    let _ = run(
        OP_SET_RECOVERY,
        NOW,
        old,
        OWNER_SK,
        rc(THIEF_SK),
        leaf(2, kc(OWNER_SK), rc(THIEF_SK), 0, 0),
    );
}

#[test]
fn set_recovery_keeps_a_pending_schedule() {
    let expected = leaf(3, kc(OWNER_SK), rc(NEW_GUARDIAN_SK), kc(NEXT_SK), NOW + 10);
    let _ = run(
        OP_SET_RECOVERY,
        NOW,
        scheduled(NOW + 10),
        GUARDIAN_SK,
        rc(NEW_GUARDIAN_SK),
        expected,
    );
}

#[test(should_fail_with = "unknown keystore op")]
fn unknown_op_rejected() {
    let _ = run(4, NOW, fresh(), GUARDIAN_SK, kc(NEXT_SK), recovered());
}

fn signed_rotate(
    chain: Field,
    op: u8,
    slot: Field,
    signed_new: Leaf,
    new_commit: Field,
    now: u64,
) -> Mutation {
    let old = fresh();
    let (r, z) = fixtures::sign(
        GUARDIAN_SK,
        action_message(chain, op, slot, old.hash(), signed_new.hash()),
        NONCE,
    );
    rotate(
        CHAIN,
        SLOT,
        now,
        OP_RECOVER,
        path(),
        old,
        key(GUARDIAN_SK),
        r,
        z,
        new_commit,
    )
}

#[test]
fn recover_signature_accepted_as_signed() {
    let _ = signed_rotate(CHAIN, OP_RECOVER, SLOT, recovered(), kc(NEXT_SK), NOW);
}

#[test(should_fail_with = "spend signature invalid")]
fn signature_for_another_chain_rejected() {
    let _ = signed_rotate(1, OP_RECOVER, SLOT, recovered(), kc(NEXT_SK), NOW);
}

#[test(should_fail_with = "spend signature invalid")]
fn signature_for_another_op_rejected() {
    let _ = signed_rotate(CHAIN, OP_SET_RECOVERY, SLOT, recovered(), kc(NEXT_SK), NOW);
}

#[test(should_fail_with = "spend signature invalid")]
fn signature_for_another_slot_rejected() {
    let _ = signed_rotate(CHAIN, OP_RECOVER, 6, recovered(), kc(NEXT_SK), NOW);
}

#[test(should_fail_with = "spend signature invalid")]
fn signature_for_another_new_key_rejected() {
    let _ = signed_rotate(
        CHAIN,
        OP_RECOVER,
        SLOT,
        leaf(
            2,
            kc(OWNER_SK),
            rc(GUARDIAN_SK),
            kc(THIEF_SK),
            NOW + ROTATION_DELAY,
        ),
        kc(NEXT_SK),
        NOW,
    );
}

// A recovery signature binds its eta, so it is proven within NOW_TOLERANCE of the time it was signed for.
#[test(should_fail_with = "spend signature invalid")]
fn recover_signature_for_another_time_rejected() {
    let _ = signed_rotate(CHAIN, OP_RECOVER, SLOT, recovered(), kc(NEXT_SK), NOW + 1);
}

#[test(should_fail_with = "spend signature invalid")]
fn mutated_signature_scalar_rejected() {
    let old = fresh();
    let (r, z) = fixtures::sign(
        GUARDIAN_SK,
        action_message(CHAIN, OP_RECOVER, SLOT, old.hash(), recovered().hash()),
        NONCE,
    );
    let _ = rotate(
        CHAIN,
        SLOT,
        NOW,
        OP_RECOVER,
        path(),
        old,
        key(GUARDIAN_SK),
        r,
        z + 1,
        kc(NEXT_SK),
    );
}

// On Grumpkin a public key is valid exactly when it is on the curve; an off-curve signer is refused before any
// commitment it matches could count.
#[test(should_fail_with = "authority key not on Grumpkin")]
fn signer_off_the_curve_rejected() {
    let g = key(GUARDIAN_SK);
    let bad = EmbeddedCurvePoint { x: g.x, y: g.y + 1 };
    let old = leaf(1, kc(OWNER_SK), recovery_commit(acc(), bad), 0, 0);
    let (r, z) = fixtures::sign(GUARDIAN_SK, 1, NONCE);
    let _ = rotate(
        CHAIN,
        SLOT,
        NOW,
        OP_RECOVER,
        path(),
        old,
        bad,
        r,
        z,
        kc(NEXT_SK),
    );
}

#[test]
fn every_op_increments_the_version_and_keeps_the_statics() {
    let ops = [OP_SCHEDULE, OP_RECOVER, OP_SET_RECOVERY];
    let expected =
        [scheduled(NOW + ROTATION_DELAY), recovered(), leaf(2, kc(OWNER_SK), kc(NEXT_SK), 0, 0)];
    let signers = [OWNER_SK, GUARDIAN_SK, GUARDIAN_SK];
    for i in 0..3 {
        let out = run(ops[i], NOW, fresh(), signers[i], kc(NEXT_SK), expected[i]);
        assert(out.leaf.version == fresh().version + 1);
        assert(out.leaf.account_id == acc());
        assert(out.leaf.nk_hash == grumpkin::fixed_base(NK_BASE).x);
        assert(out.new_root != out.old_root);
    }
}

// The golden SCHEDULE signature: the fixture signer's (r, z) for KAT_SCHEDULE_MESSAGE under OWNER_SK, nonce
// 0x1234567. wallets keystore.test.ts verifies the same signature with the TS verifier.
#[test]
fn kat_schedule_signature() {
    let (r, z) = fixtures::sign(OWNER_SK, KAT_SCHEDULE_MESSAGE, NONCE);
    assert(r.x == 0x018e8c4570ca96d7f6da120d441dd6f76886e7c981ee5f0e8afac37cbedd4af3);
    assert(r.y == 0x0eddda774026e91fa1d3e0e6f154bef3beba1330490c588fb640ebff60690bd6);
    assert(z == 0x048e8cd363c50e6cc66ae84b12aba654a2c1990893ac4040ad4d8dec918c56d3);
    grumpkin::assert_schnorr(key(OWNER_SK), r, z, KAT_SCHEDULE_MESSAGE);
}
