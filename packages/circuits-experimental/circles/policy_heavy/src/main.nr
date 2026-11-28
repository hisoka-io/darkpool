//! Size variant: the members policy plus a fixed Poseidon2 chain standing in for heavier institution logic. It
//! exists to show one outer verification key accepts policy circuits of a different size.

use ::circle_lib::{action_digest, member_leaf};
use ::poseidon::poseidon2::Poseidon2;
use ::shared::lean_imt_inclusion_proof;
use ::shared::note::Note;

global MEMBER_DEPTH: u32 = 16;
global WORK_ROUNDS: u32 = 600;

fn main(
    circle_id: pub Field,
    nullifier: Field,
    spent_note: Note,
    memo_note: Note,
    change_note: Note,
    member_index: Field,
    member_path: [Field; MEMBER_DEPTH],
    asset_id: Field,
    cap: u128,
    work_seed: Field,
) -> pub (Field, Field) {
    assert(circle_id != 0, "circle id must be non-zero");
    let member_root =
        lean_imt_inclusion_proof(member_leaf(memo_note.owner), member_index, member_path);
    assert(memo_note.asset_id == asset_id, "payment asset is not the circle asset");
    assert(change_note.asset_id == asset_id, "change asset is not the circle asset");
    assert(memo_note.value <= cap, "payment above the circle cap");
    let mut acc = work_seed;
    for i in 0..WORK_ROUNDS {
        acc = Poseidon2::hash([acc, i as Field], 2);
    }
    let params_hash = Poseidon2::hash([member_root, asset_id, cap as Field, acc], 4);
    (
        params_hash,
        action_digest(
            nullifier,
            spent_note.leaf(),
            memo_note.leaf(),
            change_note.leaf(),
        ),
    )
}
