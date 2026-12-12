use crate::context;
use crate::grumpkin;
use crate::keys;
use crate::keystore::{self, KS_DEPTH, Leaf};
use crate::{lean_imt_inclusion_proof, TREE_DEPTH};
use crate::note::{Note, NOTE_VERSION};
use std::embedded_curve_ops::EmbeddedCurvePoint;

// The keystore half of a spend witness. A key owner passes is_account = false and zeros; the asserts below skip it,
// and only the slot range (below 2^20) and the u64 pending eta still bind its witness.
pub struct KeystoreWitness {
    pub is_account: bool,
    pub slot: Field,
    pub acc_secret: Field,
    // blind of the input's handle, H_HANDLE([account_id, blind])
    pub blind: Field,
    pub leaf: Leaf,
    pub path: [Field; KS_DEPTH],
}

pub struct Spender {
    // the owner every input of this spend must carry
    pub owner: Field,
    // NK_d.x, word 4 of every self output: compliance computes the output's nullifier from it
    pub nk_x: Field,
    is_account: bool,
    account_id: Field,
    // the owner tag the input was opened with; every self output keeps it
    owner_tag: Field,
}

impl Spender {
    // A self output (change, split and join outputs) and a join's second input: for a key owner the spender's own
    // owner; for an account owner the spender's account and NK_d.x under any blind.
    pub fn self_owner(self, blind: Field) -> Field {
        let by_account = keys::account_owner(
            keys::handle(self.account_id, blind),
            self.nk_x,
            self.owner_tag,
        );
        if self.is_account {
            by_account
        } else {
            self.owner
        }
    }
}

// Both owner kinds run the same constraints and read the same public inputs (ks_root, time_word); is_account selects
// which owner the input carries and whether the keystore leaf binds. nk is the nullifier scalar of the input's own
// address, and the nullifier comes from it alone: any accepted nk has nk * G = +-NK_d, the same x and nullifier. The
// keystore leaf names no nullifier point: the owner already fixes NK_d.x, so a relation to an account-wide point would
// add no spend property.
pub fn authorize(
    ak: EmbeddedCurvePoint,
    nk: Field,
    owner_tag: Field,
    ks: KeystoreWitness,
    ks_root: Field,
    time_word: Field,
) -> Spender {
    assert(nk != 0, "nullifier key must be non-zero");
    grumpkin::assert_valid_point(ak, "authority key not on Grumpkin");
    let nk_pub = grumpkin::fixed_base(nk);
    let account = keystore::account_id(ks.slot, ks.acc_secret);
    let owner = keys::address_owner(
        ks.is_account,
        ak,
        keys::handle(account, ks.blind),
        nk_pub.x,
        owner_tag,
    );
    let (now, _) = context::split_time_word(time_word);
    let key_ok = keystore::key_commit(account, ak) == ks.leaf.live_spend_commit(now);
    let root = keystore::sparse_root(ks.leaf.hash(), ks.slot, ks.path);
    if ks.is_account {
        assert(ks.leaf.account_id == account, "keystore leaf belongs to another account");
        assert(key_ok, "key not authorised by the keystore");
        assert(root == ks_root, "keystore leaf not under the keystore root");
    }
    Spender { owner, nk_x: nk_pub.x, is_account: ks.is_account, account_id: account, owner_tag }
}

// The spender's nullifier secret under one compliance key: C_mint checked on the curve and (nk * C_mint).x computed
// once, for every input minted under that key.
pub struct InputKey {
    c_mint_x: Field,
    shared_x: Field,
}

pub fn input_key(nk: Field, c_mint: EmbeddedCurvePoint) -> InputKey {
    grumpkin::assert_valid_point(c_mint, "C_mint not on Grumpkin");
    InputKey { c_mint_x: c_mint.x, shared_x: grumpkin::ecdh_x(nk, c_mint) }
}

// Opens one input already shown to belong to the caller's owner: version, rule slot, C_mint binding,
// membership (the LeanIMT fold) and the nullifier. Returns (nullifier, root).
pub fn open_input_with(
    note: Note,
    owner: Field,
    key: InputKey,
    leaf_index: Field,
    path: [Field; TREE_DEPTH],
) -> (Field, Field) {
    open_input_under_rule(note, owner, key, leaf_index, path, 0)
}

// The same for a circuit that enforces `rule`: the input's rule slot must hold exactly that rule (0 for none). The
// caller checks the rule's terms; nothing here reads them.
pub fn open_input_under_rule(
    note: Note,
    owner: Field,
    key: InputKey,
    leaf_index: Field,
    path: [Field; TREE_DEPTH],
    rule: Field,
) -> (Field, Field) {
    assert(note.note_version == NOTE_VERSION, "input note version unsupported");
    assert(note.owner == owner, "spender does not own this note");
    assert(note.conditions_hash == rule, "input carries a rule this circuit does not enforce");
    assert(key.c_mint_x == note.c_mint_x, "C_mint is not the key the note committed");
    let root = lean_imt_inclusion_proof(note.leaf(), leaf_index, path);
    (keys::nullifier_from_shared(key.shared_x, note.psi, leaf_index), root)
}

pub fn open_input(
    note: Note,
    owner: Field,
    nk: Field,
    c_mint: EmbeddedCurvePoint,
    leaf_index: Field,
    path: [Field; TREE_DEPTH],
) -> (Field, Field) {
    open_input_with(note, owner, input_key(nk, c_mint), leaf_index, path)
}

mod tests;
