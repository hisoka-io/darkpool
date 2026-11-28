//! Proof of reserves for a FROST group: up to SLOTS notes owned by gpk sit in pool root `root`, none is spent at
//! the auditor's block (each nullifier falls strictly inside a gap of the auditor's sorted gap tree over every
//! NullifierSpent up to that block), and they sum to at least `threshold` of one asset. No nullifier, leaf index
//! or value leaves the proof; each counted note yields a per-statement tag the auditor can match across
//! statements with the same statement_id. A FROST signature by gpk over the whole statement proves the group itself
//! made it: knowing the notes' plaintexts (a sender, the compliance key) is not enough.

mod tests;

use ::ecdh::Point;
use ::poseidon::poseidon2::Poseidon2;
use ::shared::{frost::verify_frost_spend, lean_imt_inclusion_proof, open_multisig_note, TREE_DEPTH};
use ::shared::note::Note;

global SLOTS: u32 = 4;
global GAP_DEPTH: u32 = 32;
// keccak256("hisoka.reserves.gap.v1") % BN254_Fr
global GAP_DOMAIN: Field = 0x13f6624764bae39ab617d125191266143919cd3588f713c765aac4ff2d49964a;
// keccak256("hisoka.reserves.stmt.v1") % BN254_Fr
global STMT_DOMAIN: Field = 0x1cfe606a274df93756f9c153a5b895419ddee7cf85f647104f0ba2f9f43bdc17;
// keccak256("hisoka.reserves.sig.v1") % BN254_Fr; distinct from every spend ACTION tag, so a reserves signature
// never authorizes a spend.
global RESERVES_SIG_DOMAIN: Field =
    0x1696b26892055ddf6cc3991910ba322d395d07e7f0542d40d094ae474fcd97e0;

pub fn gap_leaf(low: Field, high: Field) -> Field {
    Poseidon2::hash([GAP_DOMAIN, low, high], 3)
}

// psi never reaches the chain, so a later NullifierSpent cannot be matched to a tag.
pub fn statement_tag(psi: Field, statement_id: Field) -> Field {
    Poseidon2::hash([STMT_DOMAIN, psi, statement_id], 3)
}

pub fn statement_message(
    root: Field,
    gap_root: Field,
    gpk: Point,
    asset_id: Field,
    threshold: u128,
    statement_id: Field,
) -> Field {
    Poseidon2::hash(
        [
            RESERVES_SIG_DOMAIN,
            root,
            gap_root,
            gpk.x,
            gpk.y,
            asset_id,
            threshold as Field,
            statement_id,
        ],
        8,
    )
}

fn main(
    root: pub Field,
    gap_root: pub Field,
    gpk: pub Point,
    asset_id: pub Field,
    threshold: pub u128,
    statement_id: pub Field,
    sig_r: Point,
    sig_z: Field,
    used: [bool; SLOTS],
    notes: [Note; SLOTS],
    indexes: [Field; SLOTS],
    paths: [[Field; TREE_DEPTH]; SLOTS],
    gap_lows: [Field; SLOTS],
    gap_highs: [Field; SLOTS],
    gap_indexes: [Field; SLOTS],
    gap_paths: [[Field; GAP_DEPTH]; SLOTS],
) -> pub [Field; SLOTS] {
    let mut total: u128 = 0;
    let mut tags = [0; SLOTS];
    for i in 0..SLOTS {
        if used[i] {
            let (nf, computed_root) = open_multisig_note(notes[i], gpk, indexes[i], paths[i]);
            assert(computed_root == root, "note not in the attested pool root");
            assert(notes[i].asset_id == asset_id, "note asset differs from the statement asset");
            let gap = lean_imt_inclusion_proof(
                gap_leaf(gap_lows[i], gap_highs[i]),
                gap_indexes[i],
                gap_paths[i],
            );
            assert(gap == gap_root, "gap not in the auditor's gap tree");
            assert(gap_lows[i].lt(nf), "nullifier not above its gap: spent or wrong gap");
            assert(nf.lt(gap_highs[i]), "nullifier not below its gap: spent or wrong gap");
            for j in 0..i {
                if used[j] {
                    assert(indexes[j] != indexes[i], "note counted twice");
                }
            }
            total += notes[i].value;
            tags[i] = statement_tag(notes[i].psi, statement_id);
        }
    }
    assert(total >= threshold, "reserves below the attested threshold");
    verify_frost_spend(
        gpk,
        sig_r,
        sig_z,
        statement_message(root, gap_root, gpk, asset_id, threshold, statement_id),
    );
    tags
}
