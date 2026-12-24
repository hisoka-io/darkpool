// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "field.circom";
include "sponge.circom";
include "tags.circom";
include "jubjub.circom";

function noteVersion() { return 2; }

// assumes nothing; ensures core = H(CORE, [note_version, note_type, conditions_hash, owner, psi, parents, c_mint_x]).
template NoteCore() {
    signal input note[9];
    signal output core;

    component h = Hash(tagCore(), 7);
    h.in[0] <== note[0];
    h.in[1] <== note[2];
    h.in[2] <== note[3];
    h.in[3] <== note[5];
    h.in[4] <== note[6];
    h.in[5] <== note[7];
    h.in[6] <== note[8];
    core <== h.out;
}

// assumes nothing (callers range check value); ensures leaf = H(LEAF, [core, asset_id, value]).
template NoteLeaf() {
    signal input core;
    signal input asset_id;
    signal input value;
    signal output leaf;

    component h = Hash(tagLeaf(), 3);
    h.in[0] <== core;
    h.in[1] <== asset_id;
    h.in[2] <== value;
    leaf <== h.out;
}

// assumes nothing (injective only while asset_id < 2^232, note_type < 2^8, note_version < 2^14, value < 2^128 and parents < 2^126); ensures head = [asset_id + note_type * 2^232 + note_version * 2^240, value + parents * 2^128, conditions_hash, owner, nk_x].
template NoteHead() {
    signal input note[9];
    signal input nk_x;
    signal output head[5];

    head[0] <== note[1] + note[2] * (2 ** 232) + note[0] * (2 ** 240);
    head[1] <== note[4] + note[7] * (2 ** 128);
    head[2] <== note[3];
    head[3] <== note[5];
    head[4] <== nk_x;
}

// assumes nothing; ensures out = H(HANDLE, [account_id, blind]).
template Handle() {
    signal input account_id;
    signal input blind;
    signal output out;

    component h = Hash(tagHandle(), 2);
    h.in[0] <== account_id;
    h.in[1] <== blind;
    out <== h.out;
}

// assumes nothing; ensures out = H(OWNER_ACCOUNT, [handle, nk_x, owner_tag]).
template AccountOwner() {
    signal input handle;
    signal input nk_x;
    signal input owner_tag;
    signal output out;

    component h = Hash(tagOwnerAccount(), 3);
    h.in[0] <== handle;
    h.in[1] <== nk_x;
    h.in[2] <== owner_tag;
    out <== h.out;
}

// assumes is_account is 0 or 1; ensures owner_tag != 0 and owner = is_account ? H(OWNER_ACCOUNT, [handle, nk_x, owner_tag]) : H(OWNER, [ak_x, nk_x, owner_tag]).
template AddressOwnerHash() {
    signal input is_account;
    signal input ak_x;
    signal input handle;
    signal input nk_x;
    signal input owner_tag;
    signal output owner;

    component tag_nonzero = NonZero();
    tag_nonzero.in <== owner_tag;

    component h = Hash3Or3(tagOwner(), tagOwnerAccount());
    h.pick <== is_account;
    h.a[0] <== ak_x;
    h.a[1] <== nk_x;
    h.a[2] <== owner_tag;
    h.b[0] <== handle;
    h.b[1] <== nk_x;
    h.b[2] <== owner_tag;
    owner <== h.out;
}

// assumes nothing; ensures is_account is 0 or 1, owner_tag != 0, ak_eighth on the curve, ak of prime order n when is_account = 0 (free when 1), and owner as in AddressOwnerHash.
template AddressOwner() {
    signal input is_account;
    signal input ak[2];
    signal input ak_eighth[2];
    signal input handle;
    signal input nk_x;
    signal input owner_tag;
    signal output owner;

    Bool()(is_account);

    component key = GatedSubgroupPoint();
    key.enable <== 1 - is_account;
    key.p[0] <== ak[0];
    key.p[1] <== ak[1];
    key.eighth[0] <== ak_eighth[0];
    key.eighth[1] <== ak_eighth[1];

    component h = AddressOwnerHash();
    h.is_account <== is_account;
    h.ak_x <== ak[0];
    h.handle <== handle;
    h.nk_x <== nk_x;
    h.owner_tag <== owner_tag;
    owner <== h.owner;
}

// assumes nothing; ensures psi = H(PSI, [cek]).
template Psi() {
    signal input cek;
    signal output psi;

    component h = Hash(tagPsi(), 1);
    h.in[0] <== cek;
    psi <== h.out;
}

// assumes nothing (callers fix shared_x, psi and index from the note and its path); ensures out = H(NF, [shared_x, psi, index]).
template Nullifier() {
    signal input shared_x;
    signal input psi;
    signal input index;
    signal output out;

    component h = Hash(tagNf(), 3);
    h.in[0] <== shared_x;
    h.in[1] <== psi;
    h.in[2] <== index;
    out <== h.out;
}
