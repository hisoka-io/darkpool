use super::{GAP_DEPTH, gap_leaf, main, SLOTS, statement_tag};
use ::ecdh::Point;
use ::poseidon::poseidon2::Poseidon2;
use ::shared::note::Note;
use ::shared::{open_multisig_note, TREE_DEPTH};

global ASSET: Field = 0x1234567890123456789012345678901234567890;
global FR_MAX: Field = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000;
global STATEMENT: Field = 0x5157;
// A spent nullifier splitting the gap tree in two.
global SPLIT: Field = 0x2000000000000000000000000000000000000000000000000000000000000000;

fn gpk() -> Point {
    Point {
        x: 0x2546ab52faee9ab8ead1ad868567473b9757c6456c137274b12a5c51330d764d,
        y: 0x0d7a564269d3675f75799ee9d7574b00d01190b243041994c0e460af507a71aa,
    }
}

fn group_note(value: u128, psi: Field) -> Note {
    let g = gpk();
    Note {
        note_version: 1,
        asset_id: ASSET,
        note_type: 1,
        conditions_hash: 0,
        value,
        owner: Poseidon2::hash([g.x, g.y], 2),
        psi,
        parents: 0,
    }
}

struct Fixture {
    root: Field,
    gap_root: Field,
    used: [bool; SLOTS],
    notes: [Note; SLOTS],
    indexes: [Field; SLOTS],
    paths: [[Field; TREE_DEPTH]; SLOTS],
    gap_lows: [Field; SLOTS],
    gap_highs: [Field; SLOTS],
    gap_indexes: [Field; SLOTS],
    gap_paths: [[Field; GAP_DEPTH]; SLOTS],
}

fn h3(l: Field, r: Field, level: Field) -> Field {
    Poseidon2::hash([l, r, level], 3)
}

// Three group notes at leaves 0, 1, 2 of the pool; the gap tree holds [0, SPLIT] and [SPLIT, FR_MAX].
fn fixture() -> Fixture {
    let notes = [
        group_note(100, 0x0101),
        group_note(250, 0x0202),
        group_note(50, 0x0303),
        group_note(0, 0),
    ];
    let l = [notes[0].leaf(), notes[1].leaf(), notes[2].leaf()];
    let h01 = h3(l[0], l[1], 0);
    let mut paths = [[0; TREE_DEPTH]; SLOTS];
    paths[0][0] = l[1];
    paths[0][1] = l[2];
    paths[1][0] = l[0];
    paths[1][1] = l[2];
    paths[2][1] = h01;

    let g0 = gap_leaf(0, SPLIT);
    let g1 = gap_leaf(SPLIT, FR_MAX);
    let mut f = Fixture {
        root: h3(h01, l[2], 1),
        gap_root: h3(g0, g1, 0),
        used: [true, true, true, false],
        notes,
        indexes: [0, 1, 2, 0],
        paths,
        gap_lows: [0; SLOTS],
        gap_highs: [0; SLOTS],
        gap_indexes: [0; SLOTS],
        gap_paths: [[0; GAP_DEPTH]; SLOTS],
    };
    for i in 0..3 {
        let (nf, _) = open_multisig_note(notes[i], gpk(), i as Field, paths[i]);
        if nf.lt(SPLIT) {
            f.gap_lows[i] = 0;
            f.gap_highs[i] = SPLIT;
            f.gap_indexes[i] = 0;
            f.gap_paths[i][0] = g1;
        } else {
            f.gap_lows[i] = SPLIT;
            f.gap_highs[i] = FR_MAX;
            f.gap_indexes[i] = 1;
            f.gap_paths[i][0] = g0;
        }
    }
    f
}

fn prove(f: Fixture, threshold: u128, asset_id: Field) -> [Field; SLOTS] {
    main(
        f.root,
        f.gap_root,
        gpk(),
        asset_id,
        threshold,
        STATEMENT,
        f.used,
        f.notes,
        f.indexes,
        f.paths,
        f.gap_lows,
        f.gap_highs,
        f.gap_indexes,
        f.gap_paths,
    )
}

#[test]
fn reserves_at_threshold_accepted() {
    let tags = prove(fixture(), 400, ASSET);
    assert(tags[0] == statement_tag(0x0101, STATEMENT));
    assert(tags[1] == statement_tag(0x0202, STATEMENT));
    assert(tags[2] == statement_tag(0x0303, STATEMENT));
    assert(tags[3] == 0);
}

#[test]
fn statement_tag_kat() {
    assert(
        statement_tag(0x0101, STATEMENT)
            == 0x0b20901c7cdbbbed8f91f526f790e42a4f6f5baf8c5644a9a2b84e4c15c695ad,
    );
}

#[test]
fn tag_is_never_the_nullifier() {
    let f = fixture();
    let (nf, _) = open_multisig_note(f.notes[0], gpk(), 0, f.paths[0]);
    assert(statement_tag(f.notes[0].psi, STATEMENT) != nf);
    assert(
        statement_tag(f.notes[0].psi, STATEMENT) != statement_tag(f.notes[0].psi, STATEMENT + 1),
    );
}

#[test(should_fail_with = "reserves below the attested threshold")]
fn reserves_below_threshold_rejected() {
    let _ = prove(fixture(), 401, ASSET);
}

#[test(should_fail_with = "note asset differs from the statement asset")]
fn other_asset_rejected() {
    let _ = prove(fixture(), 1, ASSET + 1);
}

#[test(should_fail_with = "note counted twice")]
fn duplicate_note_rejected() {
    let mut f = fixture();
    f.used[3] = true;
    f.notes[3] = f.notes[0];
    f.indexes[3] = f.indexes[0];
    f.paths[3] = f.paths[0];
    f.gap_lows[3] = f.gap_lows[0];
    f.gap_highs[3] = f.gap_highs[0];
    f.gap_indexes[3] = f.gap_indexes[0];
    f.gap_paths[3] = f.gap_paths[0];
    let _ = prove(f, 500, ASSET);
}

#[test(should_fail_with = "spender does not own this multisig note")]
fn foreign_note_rejected() {
    let mut f = fixture();
    f.notes[2].owner = 0xbeef;
    let _ = prove(f, 1, ASSET);
}

#[test(should_fail_with = "note not in the attested pool root")]
fn note_outside_root_rejected() {
    let mut f = fixture();
    f.root = f.root + 1;
    let _ = prove(f, 1, ASSET);
}

#[test(should_fail_with = "gap not in the auditor's gap tree")]
fn forged_gap_rejected() {
    let mut f = fixture();
    f.gap_lows[0] = 0;
    f.gap_highs[0] = FR_MAX;
    let _ = prove(f, 1, ASSET);
}

// The spent note's own nullifier is a gap boundary, so no gap holds it strictly inside.
#[test(should_fail_with = "nullifier not above its gap: spent or wrong gap")]
fn spent_note_rejected() {
    let mut f = fixture();
    let (nf, _) = open_multisig_note(f.notes[1], gpk(), 1, f.paths[1]);
    let g0 = gap_leaf(0, nf);
    let g1 = gap_leaf(nf, FR_MAX);
    f.gap_root = h3(g0, g1, 0);
    f.used = [false, true, false, false];
    f.gap_lows[1] = nf;
    f.gap_highs[1] = FR_MAX;
    f.gap_indexes[1] = 1;
    f.gap_paths[1] = [0; GAP_DEPTH];
    f.gap_paths[1][0] = g0;
    let _ = prove(f, 1, ASSET);
}

#[test(should_fail_with = "nullifier not below its gap: spent or wrong gap")]
fn spent_note_lower_gap_rejected() {
    let mut f = fixture();
    let (nf, _) = open_multisig_note(f.notes[1], gpk(), 1, f.paths[1]);
    let g0 = gap_leaf(0, nf);
    let g1 = gap_leaf(nf, FR_MAX);
    f.gap_root = h3(g0, g1, 0);
    f.used = [false, true, false, false];
    f.gap_lows[1] = 0;
    f.gap_highs[1] = nf;
    f.gap_indexes[1] = 0;
    f.gap_paths[1] = [0; GAP_DEPTH];
    f.gap_paths[1][0] = g1;
    let _ = prove(f, 1, ASSET);
}
