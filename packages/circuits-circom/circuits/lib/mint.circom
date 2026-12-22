// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "field.circom";
include "sponge.circom";
include "tags.circom";
include "jubjub.circom";
include "note.circom";
include "gen/mint_core_const.circom";

function mintNoteVersion() { return 1; }
function paymentParents() { return 2 ** 64; }

// assumes k is a SubgroupPoint output; ensures eph_u = eph_bits with every bit 0 or 1 and, for s = 2^251 + 1 + eph_u: [s]G is not the identity, eph_x = ([s]G)[0], cek = ([s]k)[0], note_version = 1, note_type is 0 or 1, conditions_hash = rule, owner != 0, c_mint_x = k[0], psi = H(PSI, [cek]).
template MintChecks() {
    signal input note[9];
    signal input eph_bits[252];
    signal input {subgroup} k[2];
    signal input rule;
    signal output eph_x;
    signal output cek;
    signal output eph_u[252];

    component word = ScalarBits();
    word.in <== eph_bits;
    eph_u <== word.out;

    component eph_pub = ScalarBaseG();
    eph_pub.u <== eph_u;
    component live = NotIdentity();
    live.p <== eph_pub.out;
    eph_x <== eph_pub.out[0];

    note[0] === mintNoteVersion();
    component kind = Bool();
    kind.in <== note[2];
    note[3] === rule;
    component owned = NonZero();
    owned.in <== note[5];
    note[8] === k[0];

    component shared = ScalarMul();
    shared.u <== eph_u;
    shared.p <== k;
    cek <== shared.out[0];
    _ <== shared.out[1];

    component bound = Psi();
    bound.cek <== cek;
    note[6] === bound.psi;

    _ <== note[1];
    _ <== note[4];
    _ <== note[7];
}

// assumes note_version = 1, note_type is 0 or 1 and conditions_hash = 0 (MintChecks under rule 0); ensures core = NoteCore of that note with two permutations: the first of NoteCore's three takes [1, note_type, 0] under a fixed capacity word, so its state is row note_type of mintCoreState(), picked linearly.
template MintCore() {
    signal input note[9];
    signal output core;

    var S[2][4] = mintCoreState();
    var first[4];
    for (var j = 0; j < 4; j++) {
        first[j] = S[0][j] + note[2] * (S[1][j] - S[0][j]);
    }
    component mid = Poseidon2Perm();
    mid.in[0] <== first[0] + note[5];
    mid.in[1] <== first[1] + note[6];
    mid.in[2] <== first[2] + note[7];
    mid.in[3] <== first[3];
    component last = Poseidon2Perm();
    last.in[0] <== mid.out[0] + note[8];
    last.in[1] <== mid.out[1];
    last.in[2] <== mid.out[2];
    last.in[3] <== mid.out[3];
    core <== last.out[0];

    _ <== note[0];
    _ <== note[1];
    _ <== note[3];
    _ <== note[4];
}

// assumes k is a SubgroupPoint output and RULED is 0 or 1 (compile-time assert); ensures MintChecks with conditions_hash = RULED * rule (rule is not read when RULED = 0), value < 2^128, leaf = H(LEAF, [core, asset_id, value]) for the note's core, ct = (head(note, nk_x) ++ extra) + keystream(ENC, cek, leaf).
template MintLeaf(EXTRA, RULED) {
    assert(RULED == 0 || RULED == 1);
    signal input note[9];
    signal input eph_bits[252];
    signal input {subgroup} k[2];
    signal input rule;
    signal input nk_x;
    signal input extra[EXTRA];
    signal output leaf;
    signal output eph_x;
    signal output cek;
    signal output eph_u[252];
    signal output ct[5 + EXTRA];

    component checks = MintChecks();
    checks.note <== note;
    checks.eph_bits <== eph_bits;
    checks.k <== k;
    checks.rule <== RULED * rule;
    eph_x <== checks.eph_x;
    cek <== checks.cek;
    eph_u <== checks.eph_u;

    Range(128)(note[4]);
    signal core;
    if (RULED == 1) {
        core <== NoteCore()(note);
    } else {
        core <== MintCore()(note);
        _ <== rule;
    }
    component commit = NoteLeaf();
    commit.core <== core;
    commit.asset_id <== note[1];
    commit.value <== note[4];
    leaf <== commit.leaf;

    component head = NoteHead();
    head.note <== note;
    head.nk_x <== nk_x;
    component enc = Encrypt(tagEnc(), 5 + EXTRA);
    enc.cek <== cek;
    enc.seed <== leaf;
    for (var i = 0; i < 5; i++) {
        enc.pt[i] <== head.head[i];
    }
    for (var i = 0; i < EXTRA; i++) {
        enc.pt[5 + i] <== extra[i];
    }
    ct <== enc.ct;
}

// assumes k is a SubgroupPoint output and nk_x is the NK.x of the note's owner; ensures MintLeaf without a rule (conditions_hash = 0) and no extra word.
template MintSelf() {
    signal input note[9];
    signal input eph_bits[252];
    signal input {subgroup} k[2];
    signal input nk_x;
    signal output leaf;
    signal output eph_x;
    signal output ct[5];

    component m = MintLeaf(0, 0);
    m.note <== note;
    m.eph_bits <== eph_bits;
    m.k <== k;
    m.rule <== 0;
    m.nk_x <== nk_x;
    leaf <== m.leaf;
    eph_x <== m.eph_x;
    ct <== m.ct;
    _ <== m.cek;
    _ <== m.eph_u;
}

// assumes k is a SubgroupPoint output and nk_x is the NK.x of the note's owner; ensures rule != 0 and MintLeaf with conditions_hash = rule and no extra word.
template MintSelfUnderRule() {
    signal input note[9];
    signal input eph_bits[252];
    signal input {subgroup} k[2];
    signal input nk_x;
    signal input rule;
    signal output leaf;
    signal output eph_x;
    signal output ct[5];

    component ruled = NonZero();
    ruled.in <== rule;

    component m = MintLeaf(0, 1);
    m.note <== note;
    m.eph_bits <== eph_bits;
    m.k <== k;
    m.rule <== rule;
    m.nk_x <== nk_x;
    leaf <== m.leaf;
    eph_x <== m.eph_x;
    ct <== m.ct;
    _ <== m.cek;
    _ <== m.eph_u;
}

// assumes k is a SubgroupPoint output and nk_x is the NK.x of the note's owner; ensures asset_id = 0, value = 0, MintChecks with conditions_hash = 0, core = H(CORE, ..) of the note, ct = head(note, nk_x) + keystream(ENC_CORE, cek, core).
template MintPartial() {
    signal input note[9];
    signal input eph_bits[252];
    signal input {subgroup} k[2];
    signal input nk_x;
    signal output core;
    signal output eph_x;
    signal output ct[5];

    note[1] === 0;
    note[4] === 0;

    component checks = MintChecks();
    checks.note <== note;
    checks.eph_bits <== eph_bits;
    checks.k <== k;
    checks.rule <== 0;
    eph_x <== checks.eph_x;
    _ <== checks.eph_u;

    component partial = MintCore();
    partial.note <== note;
    core <== partial.core;

    component head = NoteHead();
    head.note <== note;
    head.nk_x <== nk_x;
    component enc = Encrypt(tagEncCore(), 5);
    enc.cek <== checks.cek;
    enc.seed <== core;
    enc.pt <== head.head;
    ct <== enc.ct;
}

// assumes k is a SubgroupPoint output and MEMO is 0 or 2 (compile-time assert); ensures payee_view has prime order n, owner = AddressOwner of the payee words, parents = 2^64, MintLeaf without a rule (conditions_hash = 0), nk_x = payee_nk_x and extra = memo, tag = payee_view[0], cek_wrap = cek + H(WRAP, [([2^251 + 1 + eph_u]payee_view)[0]]).
template MintPayment(MEMO) {
    assert(MEMO == 0 || MEMO == 2);
    signal input note[9];
    signal input eph_bits[252];
    signal input {subgroup} k[2];
    signal input payee_is_account;
    signal input payee_ak[2];
    signal input payee_ak_eighth[2];
    signal input payee_handle;
    signal input payee_nk_x;
    signal input payee_owner_tag;
    signal input payee_view[2];
    signal input payee_view_eighth[2];
    signal input memo[MEMO];
    signal output leaf;
    signal output eph_x;
    signal output tag;
    signal output cek_wrap;
    signal output ct[5 + MEMO];

    component view = SubgroupPoint();
    view.p <== payee_view;
    view.eighth <== payee_view_eighth;

    component payee = AddressOwner();
    payee.is_account <== payee_is_account;
    payee.ak <== payee_ak;
    payee.ak_eighth <== payee_ak_eighth;
    payee.handle <== payee_handle;
    payee.nk_x <== payee_nk_x;
    payee.owner_tag <== payee_owner_tag;
    note[5] === payee.owner;
    note[7] === paymentParents();

    component m = MintLeaf(MEMO, 0);
    m.note <== note;
    m.eph_bits <== eph_bits;
    m.k <== k;
    m.rule <== 0;
    m.nk_x <== payee_nk_x;
    m.extra <== memo;
    leaf <== m.leaf;
    eph_x <== m.eph_x;
    ct <== m.ct;

    tag <== payee_view[0];
    component view_shared = ScalarMul();
    view_shared.u <== m.eph_u;
    view_shared.p <== view.out;
    component pad = Hash(tagWrap(), 1);
    pad.in[0] <== view_shared.out[0];
    _ <== view_shared.out[1];
    cek_wrap <== m.cek + pad.out;
}
