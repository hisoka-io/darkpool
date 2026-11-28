use super::{GAP_DEPTH, gap_leaf, main, SLOTS, statement_message, statement_tag};
use ::ecdh::Point;
use ::poseidon::poseidon2::Poseidon2;
use ::shared::note::Note;
use ::shared::{open_multisig_note, TREE_DEPTH};

global ASSET: Field = 0x1234567890123456789012345678901234567890;
global FR_MAX: Field = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000;
global STATEMENT: Field = 0x5157;
// A spent nullifier splitting the gap tree in two.
// statement_message for the fixture at threshold 400, and the TS signatures over it: by gpk, and by
// 0x3c3c3c3c3c3c3c * Base8 with the same nonce.
global MSG_400: Field = 0x27f513db39ce1c5fdfbfdd46be3501a9553bfd798886b7a163d73cad306f6426;
global SIG_Z: Field = 0x05c2deeb2cf69aaa4ab83eeb8a09016c0de48400a82358233316dcff5f6c0f27;
global OTHER_KEY_Z: Field = 0x05bb1c3d0f5b8c717b2e182fa5e6f241d1a8b8986f32b4492ad7c69babd81931;
fn sig_r() -> Point {
    Point {
        x: 0x04870c012dfef06e8c9ff9ae36f5be575dd0b70a276f9df03b92308b4d3d050f,
        y: 0x15159ddf51bb28b579d3f25cf616750c632f4a560e731fb0565d68e52a018fcb,
    }
}
global SPLIT: Field = 0x2000000000000000000000000000000000000000000000000000000000000000;

// gpk = 0x2a2a2a2a2a2a2a * Base8. Signatures below come from the wallets TS FROST ciphersuite (nonce
// 0x1b1b1b1b1b1b1b) and pass its own verify, so these vectors also pin TS <-> Noir challenge parity.
fn gpk() -> Point {
    Point {
        x: 0x2c1e6acffd7d7ad03f08b11cb5febf2935c336c2f526593e2777a4744cf540cf,
        y: 0x23d07be1c8df6dcad0190086588b5c2db3d877f28f28e35f058972a788be4481,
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
    prove_signed(f, threshold, asset_id, sig_r(), SIG_Z)
}

fn prove_signed(
    f: Fixture,
    threshold: u128,
    asset_id: Field,
    r: Point,
    z: Field,
) -> [Field; SLOTS] {
    main(
        f.root,
        f.gap_root,
        gpk(),
        asset_id,
        threshold,
        STATEMENT,
        r,
        z,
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

#[test]
fn statement_message_kat() {
    let f = fixture();
    assert(statement_message(f.root, f.gap_root, gpk(), ASSET, 400, STATEMENT) == MSG_400);
}

#[test]
fn statement_message_binds_every_field() {
    let g = gpk();
    let base = statement_message(1, 2, g, 3, 4, 5);
    assert(base != statement_message(9, 2, g, 3, 4, 5));
    assert(base != statement_message(1, 9, g, 3, 4, 5));
    assert(base != statement_message(1, 2, Point { x: g.y, y: g.x }, 3, 4, 5));
    assert(base != statement_message(1, 2, g, 9, 4, 5));
    assert(base != statement_message(1, 2, g, 3, 9, 5));
    assert(base != statement_message(1, 2, g, 3, 4, 9));
}

#[test(should_fail_with = "FROST signature invalid")]
fn signature_tampered_rejected() {
    let _ = prove_signed(fixture(), 400, ASSET, sig_r(), SIG_Z + 1);
}

// Signed for threshold 400; presenting it for 300 must fail even though 300 is covered.
#[test(should_fail_with = "FROST signature invalid")]
fn signature_over_other_threshold_rejected() {
    let _ = prove_signed(fixture(), 300, ASSET, sig_r(), SIG_Z);
}

// A valid signature over the same statement by another key: knowing the notes is not control of gpk.
#[test(should_fail_with = "FROST signature invalid")]
fn signature_by_other_key_rejected() {
    let _ = prove_signed(fixture(), 400, ASSET, sig_r(), OTHER_KEY_Z);
}
