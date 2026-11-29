use super::{ACCOUNT_DOMAIN, ACTION_KEYSTORE, LEAF_DOMAIN};
use super::{
    account_id, action_message, authorize_key, commit, EMPTY_ROOT, KEY_DOMAIN, KS_DEPTH, Leaf,
    Mutation, OP_CANCEL, OP_RECOVER, OP_SCHEDULE, OP_SET_RECOVERY, RECOVERY_DOMAIN, register,
    rotate, ROTATION_DELAY, sparse_root,
};
use ecdh::{bjj::BJJ, ECDHTrait, Point};
use poseidon::poseidon2::Poseidon2;
use shared::mutation;

// Frozen copies of shared/src/common/domains.nr, for the distinctness check and the test signer.
global ENC_DOMAIN: Field = 0x1a0ef2d9219ffd1fa6aaa00b33818a7f5503303777b95cfcc6bb7653189dfca3;
global PSI_DOMAIN: Field = 0x138d495e7a5c1b3f504318dd6cfcf0a7cf7bb6d69cf9eadb049cc35d6831ef5b;
global SCHNORR_DOMAIN: Field = 0x2107179dff41b3dd7a3f1dafc51478ba9cf2daee14867e12f614e781f5aeba85;
global ACTION_WITHDRAW: Field = 0x10bdf6418845f80562b4936e9fc0f64de27bc95b7c96f2c0898fd9511d751d47;
global ACTION_TRANSFER: Field = 0x2ff0294e5ed0c2a9655cc6709bc96e34b62c677397e3dd0416c299b945c63314;
global ACTION_SPLIT: Field = 0x10ab6394a1de647bbaa0f2e7b6316e2a73e63b8afa79018783d2a22202083d08;
global ACTION_JOIN: Field = 0x1bc4c29e7730275b30fd38d913559fc7f15eb4fabc3e1aed2295e2d0ef006617;

global CHAIN: Field = 31337;
global SLOT: Field = 5;
global ACC_SECRET: Field = 0x1111;
global NK_HASH: Field = 0x3333;
global NOW: u64 = 1795000000;

// Secret keys below 6 keep k + sk * e under the subgroup order (e < 2^248), so the test signer needs no reduction.
global OWNER_SK: Field = 2;
global NEXT_SK: Field = 3;
global THIEF_SK: Field = 4;
global GUARDIAN_SK: Field = 5;
global NEW_GUARDIAN_SK: Field = 1;
global NONCE: Field = 0x1234567;

fn key(sk: Field) -> Point {
    BJJ::new(sk).derive_public_key()
}

// Schnorr over BabyJubJub with the challenge verify_frost_spend recomputes (low 248 bits of the Poseidon2 hash).
fn sign(sk: Field, m: Field) -> (Point, Field) {
    let r = key(NONCE);
    let pk = key(sk);
    let e_full = Poseidon2::hash([SCHNORR_DOMAIN, r.x, r.y, pk.x, pk.y, m], 6);
    let e_bytes: [u8; 32] = e_full.to_le_bytes();
    let mut e: Field = 0;
    let mut pow: Field = 1;
    for i in 0..31 {
        e += (e_bytes[i] as Field) * pow;
        pow *= 256;
    }
    (r, NONCE + sk * e)
}

fn acc() -> Field {
    account_id(SLOT, ACC_SECRET)
}

fn kc(sk: Field) -> Field {
    commit(KEY_DOMAIN, acc(), key(sk))
}

fn rc(sk: Field) -> Field {
    commit(RECOVERY_DOMAIN, acc(), key(sk))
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
        cur = Poseidon2::hash([cur, cur, i as Field], 3);
    }
    z
}

fn leaf(version: Field, spend: Field, recovery: Field, pending: Field, eta: u64) -> Leaf {
    Leaf {
        account_id: acc(),
        nk_hash: NK_HASH,
        version,
        spend_commit: spend,
        recovery_commit: recovery,
        pending_commit: pending,
        pending_eta: eta,
    }
}

// The owner's registered leaf: spend key OWNER_SK, recovery key GUARDIAN_SK, nothing scheduled.
fn fresh() -> Leaf {
    leaf(1, kc(OWNER_SK), rc(GUARDIAN_SK), 0, 0)
}

// Signs the transition old -> expected with signer_sk and runs it; `expected` is this file's own oracle for the op.
fn run(
    op: u8,
    now: u64,
    old: Leaf,
    signer_sk: Field,
    new_commit: Field,
    expected: Leaf,
) -> Mutation {
    let (r, z) = sign(
        signer_sk,
        action_message(CHAIN, op, SLOT, old.hash(), expected.hash()),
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

fn spend(sk: Field, now: u64, l: Leaf) -> Field {
    authorize_key(key(sk), NK_HASH, now, SLOT, ACC_SECRET, l, path())
}

#[test]
fn empty_root_matches_the_pinned_constant() {
    assert(sparse_root(0, 0, zero_path()) == EMPTY_ROOT);
    assert(sparse_root(0, 0xfffff, zero_path()) == EMPTY_ROOT);
}

// Golden vector for the tree fold, pinned in wallets keystore.test.ts too.
#[test]
fn sparse_root_parity_vector() {
    assert(
        sparse_root(0x1234, 5, zero_path())
            == 0x25f3e27a6fc6c312af9488f20acc39b365f7d29500583c35929ff160dbe24372,
    );
}

#[test(should_fail)]
fn slot_beyond_the_tree_is_rejected() {
    let _ = sparse_root(0x1234, 0x100000, zero_path());
}

#[test]
fn domains_pairwise_distinct() {
    let tags = [
        LEAF_DOMAIN,
        ACCOUNT_DOMAIN,
        KEY_DOMAIN,
        RECOVERY_DOMAIN,
        ACTION_KEYSTORE,
        ENC_DOMAIN,
        PSI_DOMAIN,
        SCHNORR_DOMAIN,
        ACTION_WITHDRAW,
        ACTION_TRANSFER,
        ACTION_SPLIT,
        ACTION_JOIN,
    ];
    for i in 0..tags.len() {
        for j in (i + 1)..tags.len() {
            assert(tags[i] != tags[j], "domain tags must be pairwise distinct");
        }
    }
}

#[test]
fn register_writes_the_first_leaf_into_an_empty_slot() {
    let r = register(
        SLOT,
        zero_path(),
        ACC_SECRET,
        NK_HASH,
        key(OWNER_SK),
        true,
        key(GUARDIAN_SK),
    );
    assert(r.old_root == EMPTY_ROOT);
    assert(r.leaf_hash == fresh().hash());
    assert(r.new_root == sparse_root(fresh().hash(), SLOT, zero_path()));
    assert(r.leaf.version == 1);
    assert(r.leaf.pending_commit == 0);
    assert(r.leaf.pending_eta == 0);
}

#[test]
fn register_without_recovery_key_leaves_it_zero() {
    let r = register(
        SLOT,
        path(),
        ACC_SECRET,
        NK_HASH,
        key(OWNER_SK),
        false,
        key(GUARDIAN_SK),
    );
    assert(r.leaf.recovery_commit == 0);
    assert(r.leaf.spend_commit == kc(OWNER_SK));
}

#[test]
fn register_binds_the_account_to_its_slot() {
    let r5 = register(
        5,
        path(),
        ACC_SECRET,
        NK_HASH,
        key(OWNER_SK),
        false,
        key(GUARDIAN_SK),
    );
    let r6 = register(
        6,
        path(),
        ACC_SECRET,
        NK_HASH,
        key(OWNER_SK),
        false,
        key(GUARDIAN_SK),
    );
    assert(r5.leaf.account_id != r6.leaf.account_id);
    assert(r5.leaf.account_id == account_id(5, ACC_SECRET));
}

#[test]
fn spend_with_the_stored_key_at_any_time() {
    let l = fresh();
    assert(spend(OWNER_SK, 0, l) == sparse_root(l.hash(), SLOT, path()));
    let _ = spend(OWNER_SK, 0xffffffffffffffff, l);
}

#[test(should_fail_with = "keystore leaf belongs to another account")]
fn spend_rejects_the_same_secret_at_another_slot() {
    let l = fresh();
    let _ = authorize_key(key(OWNER_SK), NK_HASH, NOW, 6, ACC_SECRET, l, path());
}

// The nullifier key is fixed per account: a spend with any other one would give the note a second nullifier.
#[test(should_fail_with = "nullifier key is not the account's")]
fn spend_rejects_another_nullifier_key() {
    let _ = authorize_key(
        key(OWNER_SK),
        0x4444,
        NOW,
        SLOT,
        ACC_SECRET,
        fresh(),
        path(),
    );
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn spend_rejects_a_key_not_in_the_leaf() {
    let _ = spend(THIEF_SK, NOW, fresh());
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn spend_rejects_the_recovery_key() {
    let _ = spend(GUARDIAN_SK, NOW, fresh());
}

#[test]
fn rotated_leaf_gives_another_root() {
    let old = fresh();
    let new = leaf(2, kc(NEXT_SK), rc(GUARDIAN_SK), 0, 0);
    assert(spend(OWNER_SK, NOW, old) != sparse_root(new.hash(), SLOT, path()));
    assert(spend(NEXT_SK, NOW, new) != spend(OWNER_SK, NOW, old));
}

fn scheduled(eta: u64) -> Leaf {
    leaf(2, kc(OWNER_SK), rc(GUARDIAN_SK), kc(NEXT_SK), eta)
}

#[test]
fn stored_key_spends_before_eta() {
    let _ = spend(OWNER_SK, NOW - 1, scheduled(NOW));
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn scheduled_key_rejected_before_eta() {
    let _ = spend(NEXT_SK, NOW - 1, scheduled(NOW));
}

#[test]
fn scheduled_key_spends_from_eta_under_the_same_root() {
    let at_eta = spend(NEXT_SK, NOW, scheduled(NOW));
    let before = spend(OWNER_SK, NOW - 1, scheduled(NOW));
    assert(at_eta == before);
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn stored_key_rejected_from_eta() {
    let _ = spend(OWNER_SK, NOW, scheduled(NOW));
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

// A thief holding the stored key replaces the owner's schedule and restarts the delay; only the recovery key ends
// that contest.
#[test]
fn thief_with_the_spend_key_overwrites_a_schedule() {
    let owner_schedule = scheduled(NOW + 10);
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
        owner_schedule,
        OWNER_SK,
        kc(THIEF_SK),
        expected,
    );
}

#[test]
fn live_scheduled_key_folds_in_and_schedules_the_next() {
    let old = scheduled(NOW - 1);
    let expected = leaf(
        3,
        kc(NEXT_SK),
        rc(GUARDIAN_SK),
        kc(THIEF_SK),
        NOW + ROTATION_DELAY,
    );
    let _ = run(OP_SCHEDULE, NOW, old, NEXT_SK, kc(THIEF_SK), expected);
}

#[test(should_fail_with = "signer not authorised for this op")]
fn stored_key_cannot_schedule_after_eta() {
    let old = scheduled(NOW - 1);
    let _ = run(
        OP_SCHEDULE,
        NOW,
        old,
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

// Signing the old instant transition no longer authorises anything: RECOVER always writes a pending key.
#[test(should_fail_with = "FROST signature invalid")]
fn instant_recovery_is_not_provable() {
    let old = fresh();
    let instant = leaf(2, kc(NEXT_SK), rc(GUARDIAN_SK), 0, 0);
    let (r, z) = sign(
        GUARDIAN_SK,
        action_message(CHAIN, OP_RECOVER, SLOT, old.hash(), instant.hash()),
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
    let old = leaf(1, kc(OWNER_SK), 0, 0, 0);
    let _ = run(
        OP_RECOVER,
        NOW,
        old,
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

#[test]
fn set_recovery_keeps_a_pending_schedule() {
    let old = scheduled(NOW + 10);
    let expected = leaf(3, kc(OWNER_SK), rc(NEW_GUARDIAN_SK), kc(NEXT_SK), NOW + 10);
    let _ = run(
        OP_SET_RECOVERY,
        NOW,
        old,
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
    let (r, z) = sign(
        GUARDIAN_SK,
        action_message(chain, op, slot, old.hash(), signed_new.hash()),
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

#[test(should_fail_with = "FROST signature invalid")]
fn signature_for_another_chain_rejected() {
    let _ = signed_rotate(1, OP_RECOVER, SLOT, recovered(), kc(NEXT_SK), NOW);
}

#[test(should_fail_with = "FROST signature invalid")]
fn signature_for_another_op_rejected() {
    let _ = signed_rotate(CHAIN, OP_SET_RECOVERY, SLOT, recovered(), kc(NEXT_SK), NOW);
}

#[test(should_fail_with = "FROST signature invalid")]
fn signature_for_another_slot_rejected() {
    let _ = signed_rotate(CHAIN, OP_RECOVER, 6, recovered(), kc(NEXT_SK), NOW);
}

#[test(should_fail_with = "FROST signature invalid")]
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
#[test(should_fail_with = "FROST signature invalid")]
fn recover_signature_for_another_time_rejected() {
    let _ = signed_rotate(CHAIN, OP_RECOVER, SLOT, recovered(), kc(NEXT_SK), NOW + 1);
}

#[test(should_fail_with = "FROST signature invalid")]
fn mutated_signature_scalar_rejected() {
    let old = fresh();
    let new = recovered();
    let (r, z) = sign(
        GUARDIAN_SK,
        action_message(CHAIN, OP_RECOVER, SLOT, old.hash(), new.hash()),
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

#[test(should_fail_with = "gpk not in prime-order subgroup")]
fn signer_outside_the_subgroup_rejected() {
    let bad = mutation::bad_non_subgroup();
    let old = leaf(1, kc(OWNER_SK), commit(RECOVERY_DOMAIN, acc(), bad), 0, 0);
    let (r, z) = sign(GUARDIAN_SK, 1);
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
        assert(out.leaf.nk_hash == NK_HASH);
        assert(out.new_root != out.old_root);
    }
}
