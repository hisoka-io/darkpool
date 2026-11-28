//! Example circle policy: approved payroll. Each payout equals one line (payee, amount, asset) of the period's
//! payroll root, which the group approved once; params_hash = Poseidon2(payroll_root, period).

use ::circle_lib::{action_digest, payline_leaf};
use ::poseidon::poseidon2::Poseidon2;
use ::shared::lean_imt_inclusion_proof;
use ::shared::note::Note;

global PAYROLL_DEPTH: u32 = 32;

fn main(
    circle_id: pub Field,
    nullifier: Field,
    spent_note: Note,
    memo_note: Note,
    change_note: Note,
    line_index: Field,
    line_path: [Field; PAYROLL_DEPTH],
    period: Field,
) -> pub (Field, Field) {
    assert(circle_id != 0, "circle id must be non-zero");
    let line = payline_leaf(memo_note.owner, memo_note.value, memo_note.asset_id);
    let payroll_root = lean_imt_inclusion_proof(line, line_index, line_path);
    assert(
        change_note.asset_id == memo_note.asset_id,
        "change asset differs from the payroll line",
    );
    let params_hash = Poseidon2::hash([payroll_root, period], 2);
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
