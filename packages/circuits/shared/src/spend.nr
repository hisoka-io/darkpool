use crate::context;
use crate::grumpkin;
use crate::keys;
use crate::keystore::{self, KS_DEPTH, Leaf};
use crate::{lean_imt_inclusion_proof, TREE_DEPTH};
use crate::note::{Note, NOTE_VERSION};
use std::embedded_curve_ops::EmbeddedCurvePoint;

// The keystore half of a spend witness. A key owner passes is_account = false and zeros: nothing below binds them.
pub struct KeystoreWitness {
    pub is_account: bool,
    pub slot: Field,
    pub acc_secret: Field,
    // blind of the input's handle, H_HANDLE([account_id, blind])
    pub blind: Field,
    // the address tweak: the input's NK_d = NK + rn * G, NK the account's base point in its keystore leaf
    pub rn: Field,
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
}

impl Spender {
    // A self output (change, split and join outputs) and a join's second input: for a key owner the spender's own
    // owner; for an account owner the spender's account and NK_d.x under any blind.
    pub fn self_owner(self, blind: Field) -> Field {
        let by_account = keys::account_owner(keys::handle(self.account_id, blind), self.nk_x);
        if self.is_account {
            by_account
        } else {
            self.owner
        }
    }
}

// Both owner kinds run the same constraints and read the same public inputs (ks_root, time_word); is_account selects
// which owner the input carries and whether the keystore leaf binds. nk is the nullifier scalar of the input's own
// address, and the nullifier comes from it alone: any accepted nk has nk * G = +-NK_d, the same x and nullifier.
pub fn authorize(
    ak: EmbeddedCurvePoint,
    nk: Field,
    ks: KeystoreWitness,
    ks_root: Field,
    time_word: Field,
) -> Spender {
    assert(nk != 0, "nullifier key must be non-zero");
    grumpkin::assert_valid_point(ak, "authority key not on Grumpkin");
    let nk_pub = grumpkin::fixed_base(nk);
    let by_key = keys::owner(ak, nk_pub.x);

    let account = keystore::account_id(ks.slot, ks.acc_secret);
    let by_account = keys::account_owner(keys::handle(account, ks.blind), nk_pub.x);
    let base = grumpkin::sub(nk_pub, grumpkin::fixed_base(ks.rn));
    let (now, _) = context::split_time_word(time_word);
    let key_ok = keystore::key_commit(account, ak) == ks.leaf.live_spend_commit(now);
    let root = keystore::sparse_root(ks.leaf.hash(), ks.slot, ks.path);
    if ks.is_account {
        assert(grumpkin::is_on_curve(base), "account nullifier point is the identity");
        assert(ks.leaf.account_id == account, "keystore leaf belongs to another account");
        assert(ks.leaf.nk_hash == base.x, "nullifier key is not the account's");
        assert(key_ok, "key not authorised by the keystore");
        assert(root == ks_root, "keystore leaf not under the keystore root");
    }
    let owner = if ks.is_account { by_account } else { by_key };
    Spender { owner, nk_x: nk_pub.x, is_account: ks.is_account, account_id: account }
}

// Opens one input already shown to belong to the caller's owner: version, rule slot, C_mint binding,
// membership (the LeanIMT fold) and the nullifier. Returns (nullifier, root).
pub fn open_input(
    note: Note,
    owner: Field,
    nk: Field,
    c_mint: EmbeddedCurvePoint,
    leaf_index: Field,
    path: [Field; TREE_DEPTH],
) -> (Field, Field) {
    assert(note.note_version == NOTE_VERSION, "input note version unsupported");
    assert(note.owner == owner, "spender does not own this note");
    assert(note.conditions_hash == 0, "input carries a rule this circuit does not enforce");
    grumpkin::assert_valid_point(c_mint, "C_mint not on Grumpkin");
    assert(c_mint.x == note.c_mint_x, "C_mint is not the key the note committed");
    let root = lean_imt_inclusion_proof(note.leaf(), leaf_index, path);
    (keys::nullifier(nk, c_mint, note.psi, leaf_index), root)
}

mod tests;
