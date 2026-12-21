// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/field.circom";
include "lib/sponge.circom";
include "lib/tags.circom";
include "lib/tree.circom";
include "lib/jubjub.circom";
include "lib/schnorr.circom";
include "lib/keystore.circom";

function ksRotationDelaySeconds() { return 172800; }

// assumes nothing; ensures slot < 2^20, now < 2^64, leaf[5] < 2^64, op is 0 (schedule), 1 (recover), 2 (cancel) or 3 (set recovery), signer has prime order n and its signature (sig_r, sig_z_bits) verifies on H(MSG_KEYSTORE, [chain_id, op, slot, H(KS_LEAF, leaf), new_leaf]); for op 1 and 3: leaf[3] != 0 and H(KS_RECOVERY, [leaf[0], signer]) = leaf[3]; for op 0 and 2: H(KS_KEY, [leaf[0], signer]) = live, the live spend commitment of leaf at now; the new leaf is [leaf[0], version, spend_commit, recovery_commit, pending_commit, pending_eta] with version = leaf[1] + 1 in the field and every other word copied from leaf except: op 0 and 1 need new_commit != 0 and set spend_commit = live, pending_commit = new_commit, pending_eta = now + 172800 < 2^64; op 2 needs leaf[4] != 0 and now < leaf[5] and sets pending_commit = pending_eta = 0; op 3 sets recovery_commit = new_commit; new_leaf is its H(KS_LEAF, ..), and old_root, new_root are the sparse roots of H(KS_LEAF, leaf) and of new_leaf at slot along path, both steered by the one split of slot.
template KeystoreRotate() {
    signal input chain_id_in;
    signal input slot_in;
    signal input now_in;
    signal input op_in;
    signal input path[20];
    signal input leaf[6];
    signal input signer[2];
    signal input signer_eighth[2];
    signal input sig_r[2];
    signal input sig_z_bits[252];
    signal input new_commit;
    signal output chain_id;
    signal output slot;
    signal output now;
    signal output op;
    signal output old_root;
    signal output new_root;
    signal output new_leaf;
    signal output version;
    signal output spend_commit;
    signal output recovery_commit;
    signal output pending_commit;
    signal output pending_eta;

    chain_id <== chain_id_in;
    slot <== slot_in;
    now <== now_in;
    op <== op_in;

    signal slot_bit[20] <== Bits(20)(slot);
    Range(64)(now);
    signal op_bit[2] <== Bits(2)(op);
    signal cancels <== op_bit[1] * (1 - op_bit[0]);
    var schedules = 1 - op_bit[1];
    var sets_recovery = op_bit[1] - cancels;

    signal no_recovery <== IsZero()(leaf[3]);
    op_bit[0] * no_recovery === 0;

    signal live <== KsLiveSpendCommit()(leaf, now);
    signal spend_key_commit <== KsKeyCommit()(leaf[0], signer);
    signal recovery_key_commit <== KsRecoveryCommit()(leaf[0], signer);
    signal held <== Mux()(op_bit[0], spend_key_commit, recovery_key_commit);
    signal wanted <== Mux()(op_bit[0], live, leaf[3]);
    held === wanted;

    signal no_new_commit <== IsZero()(new_commit);
    schedules * no_new_commit === 0;
    signal unscheduled <== IsZero()(leaf[4]);
    cancels * unscheduled === 0;
    signal due <== GreaterEq(64)(now, leaf[5]);
    cancels * due === 0;

    version <== leaf[1] + 1;
    spend_commit <== Mux()(schedules, leaf[2], live);
    recovery_commit <== Mux()(sets_recovery, leaf[3], new_commit);
    signal kept_commit <== sets_recovery * leaf[4];
    pending_commit <== schedules * new_commit + kept_commit;
    signal kept_eta <== sets_recovery * leaf[5];
    pending_eta <== schedules * (now + ksRotationDelaySeconds()) + kept_eta;
    Range(64)(pending_eta);

    signal old_leaf <== KsLeafHash()(leaf);
    new_leaf <== KsLeafHash()([leaf[0], version, spend_commit, recovery_commit, pending_commit, pending_eta]);
    signal message <== Hash(tagMsgKeystore(), 5)([chain_id, op, slot, old_leaf, new_leaf]);

    component key = SubgroupPoint();
    key.p <== signer;
    key.eighth <== signer_eighth;
    component signature = SchnorrVerify();
    signature.ak <== key.out;
    signature.sig_r <== sig_r;
    signature.sig_z_bits <== sig_z_bits;
    signature.m <== message;

    old_root <== SparseRoot(20)(old_leaf, slot_bit, path);
    new_root <== SparseRoot(20)(new_leaf, slot_bit, path);
}
