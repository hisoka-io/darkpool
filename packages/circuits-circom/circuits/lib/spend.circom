// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "field.circom";
include "tree.circom";
include "jubjub.circom";
include "note.circom";
include "keystore.circom";

// assumes nothing; ensures now < 2^64, root_time < 2^64 and time_word = now + root_time * 2^64, so time_word < 2^128
template TimeWord() {
    signal input time_word;
    signal output now;
    signal output root_time;

    signal bit[128] <== Bits(128)(time_word);
    var low = 0;
    var high = 0;
    for (var i = 0; i < 64; i++) {
        low += bit[i] * 2 ** i;
        high += bit[64 + i] * 2 ** i;
    }
    now <== low;
    root_time <== high;
}

// assumes nothing; ensures ak_sub = ak of prime order n, nk_u = nk_bits with every bit 0 or 1, nk_x = ([2^251 + 1 + nk_u]G).x with that point not the identity, keystore_is_account is 0 or 1, keystore_slot < 2^20, keystore_leaf[5] < 2^64, owner_tag != 0, (now, root_time) = TimeWord(time_word), account_id = H(KS_ACCOUNT, [keystore_slot, keystore_acc_secret]), owner = keystore_is_account ? H(OWNER_ACCOUNT, [H(HANDLE, [account_id, keystore_blind]), nk_x, owner_tag]) : H(OWNER, [ak[0], nk_x, owner_tag]), and when keystore_is_account is 1: keystore_leaf[0] = account_id, H(KS_KEY, [account_id, ak[0], ak[1]]) is the leaf's live spend commitment at now, and H(KS_LEAF, keystore_leaf) sits at keystore_slot under ks_root
template Authorize() {
    signal input ak[2];
    signal input ak_eighth[2];
    signal input nk_bits[252];
    signal input owner_tag;
    signal input keystore_is_account;
    signal input keystore_slot;
    signal input keystore_acc_secret;
    signal input keystore_blind;
    signal input keystore_leaf[6];
    signal input keystore_path[20];
    signal input ks_root;
    signal input time_word;
    signal output owner;
    signal output nk_x;
    signal output nk_u[252];
    signal output account_id;
    signal output now;
    signal output root_time;
    signal output {subgroup} ak_sub[2];

    ak_sub <== SubgroupPoint()(ak, ak_eighth);

    nk_u <== ScalarBits()(nk_bits);
    signal nk_pub[2] <== ScalarBaseG()(nk_u);
    NotIdentity()(nk_pub);
    nk_x <== nk_pub[0];

    Bool()(keystore_is_account);
    signal slot_bit[20] <== Bits(20)(keystore_slot);
    var slot = 0;
    for (var i = 0; i < 20; i++) {
        slot += slot_bit[i] * 2 ** i;
    }
    account_id <== KsAccountId()(slot, keystore_acc_secret);
    signal handle <== Handle()(account_id, keystore_blind);
    owner <== AddressOwnerHash()(keystore_is_account, ak_sub[0], handle, nk_x, owner_tag);

    (now, root_time) <== TimeWord()(time_word);
    signal live <== KsLiveSpendCommit()(keystore_leaf, now);
    signal key_commit <== KsKeyCommit()(account_id, ak_sub);
    signal leaf_hash <== KsLeafHash()(keystore_leaf);
    signal root <== SparseRoot(20)(leaf_hash, slot_bit, keystore_path);

    keystore_is_account * (keystore_leaf[0] - account_id) === 0;
    keystore_is_account * (key_commit - live) === 0;
    keystore_is_account * (root - ks_root) === 0;
}

// assumes is_account is 0 or 1; ensures out = is_account ? H(OWNER_ACCOUNT, [H(HANDLE, [account_id, blind]), nk_x, owner_tag]) : owner
template SelfOwner() {
    signal input is_account;
    signal input owner;
    signal input account_id;
    signal input blind;
    signal input nk_x;
    signal input owner_tag;
    signal output out;

    signal handle <== Handle()(account_id, blind);
    signal by_account <== AccountOwner()(handle, nk_x, owner_tag);
    out <== Mux()(is_account, owner, by_account);
}

// assumes every nk_u[i] is 0 or 1 (Authorize's nk_u); ensures c_mint has prime order n and shared_x = ([2^251 + 1 + nk_u]c_mint).x
template InputKey() {
    signal input nk_u[252];
    signal input c_mint[2];
    signal input c_mint_eighth[2];
    signal output shared_x;

    signal shared[2] <== ScalarMul()(nk_u, SubgroupPoint()(c_mint, c_mint_eighth));
    shared_x <== shared[0];
}

// assumes shared_x is InputKey's output for the point whose x is c_mint_x; ensures note[0] = noteVersion(), note[5] = owner, note[3] = rule, note[8] = c_mint_x, note[4] < 2^128, index < 2^32, root is the lean root of the note's leaf at index along path, nullifier = H(NF, [shared_x, note[6], index])
template OpenInput() {
    signal input note[9];
    signal input owner;
    signal input shared_x;
    signal input c_mint_x;
    signal input index;
    signal input path[32];
    signal input rule;
    signal output nullifier;
    signal output root;

    note[0] === noteVersion();
    note[5] === owner;
    note[3] === rule;
    note[8] === c_mint_x;
    Range(128)(note[4]);

    signal core <== NoteCore()(note);
    signal leaf <== NoteLeaf()(core, note[1], note[4]);
    root <== LeanRoot(32)(leaf, index, path);
    nullifier <== Nullifier()(shared_x, note[6], index);
}

// assumes every term is below 2^128, NIN <= 16 and NOUT <= 15, so neither sum reaches r; ensures sum(ins) = public_out + sum(outs) over the integers
template Conservation(NIN, NOUT) {
    assert(NIN >= 1 && NIN <= 16);
    assert(NOUT >= 1 && NOUT <= 15);
    signal input ins[NIN];
    signal input outs[NOUT];
    signal input public_out;

    var total_in = 0;
    for (var i = 0; i < NIN; i++) {
        total_in += ins[i];
    }
    var total_out = public_out;
    for (var i = 0; i < NOUT; i++) {
        total_out += outs[i];
    }
    total_in === total_out;
}
