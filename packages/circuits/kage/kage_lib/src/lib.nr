//! Kage private in-pool swap: four self-notes, two minted by each party, so neither party can redirect or
//! shortchange the other's outputs (each mints only to its own owner) nor learn the other's psi or leaf index.
//!
//! The taker proves `swap_intent` alone: one input, a change output in the input's asset and a received output in
//! the target asset. The maker proves `swap_settle`, which verifies the intent proof inside under a pinned key hash,
//! spends the maker's input and mints the maker's two outputs.
//!
//! Conservation per asset, across the two proofs:
//!   give asset: taker_in == give_value + taker_change (intent); maker_received == give_value (settle)
//!   want asset: maker_in == taker_received + maker_change (settle)
//! Surplus rule: each party gives exactly its signed give value and receives exactly the other party's give value;
//! that receipt must be at least its own signed minimum return, and whatever lies above the minimum stays with the
//! party that receives it. The four outputs are the only notes a settlement creates, so no solver or third party
//! can take any part of a swap.
//!
//! Each party signs its own bound hash, whose action_params commits to its terms through `terms` below (salted, so
//! the chain sees no asset, amount or limit). The settle recomputes both commitments from the values it enforces and
//! exposes them; the settlement module recomputes both bound hashes from them.
use shared::{conservation, grumpkin, message, mint, spend, sponge, tags, TREE_DEPTH};
use shared::mint::SELF_WORDS;
use shared::note::{Note, pack_parents};
use shared::spend::KeystoreWitness;
use std::embedded_curve_ops::EmbeddedCurvePoint;

// `verification_key` is a witness the settle prover supplies; this constant is all that ties it to swap_intent.
// barretenberg asserts hash(vk) == key_hash, so any other value (zero included) rejects every intent proof. It must
// stay a compile-time constant and moves with every swap_intent change, together with the widths below.
pub global INTENT_VK_HASH: Field =
    0x1b94335464197ba730fb4d1274fe61cb1cfc5f8ed97f07a91a5d8b7803e03ddb;
// verify_proof_with_type proof type 6: an UltraHonk zero-knowledge proof (the noir-recursive target).
pub global PROOF_TYPE: u32 = 6;
pub global INTENT_VK_LEN: u32 = 115;
pub global INTENT_PROOF_LEN: u32 = 458;

// The spend statement prefix every spend carries: bound, time word, keystore root, hook root, C.x, C.y.
pub global PREFIX_LEN: u32 = 6;
// nullifier, root, give asset, want asset, give value, received value, then (leaf, eph_x, ciphertext) per output.
global OUTPUT_WORDS: u32 = 2 + SELF_WORDS;
pub global INTENT_OUT_LEN: u32 = 6 + 2 * OUTPUT_WORDS;
pub global INTENT_PI_LEN: u32 = PREFIX_LEN + INTENT_OUT_LEN;
// taker's bound, time word, keystore root, hook root; both terms commitments; both nullifiers and the shared root;
// then the four outputs: taker change, taker received, maker received, maker change.
pub global SETTLE_OUT_LEN: u32 = 9 + 4 * OUTPUT_WORDS;

pub struct Output {
    pub leaf: Field,
    pub eph_x: Field,
    pub ciphertext: [Field; SELF_WORDS],
}

// The taker's public statement as the settle reads it from the verified intent proof.
pub struct Intent {
    pub bound: Field,
    pub time_word: Field,
    pub ks_root: Field,
    pub hook_root: Field,
    pub compliance_x: Field,
    pub compliance_y: Field,
    pub nullifier: Field,
    pub root: Field,
    pub give_asset: Field,
    pub want_asset: Field,
    pub give_value: u128,
    pub received_value: u128,
    pub change: Output,
    pub received: Output,
}

// A party's signed terms, hidden by its salt.
pub fn terms(
    give_asset: Field,
    give_value: u128,
    want_asset: Field,
    min_return: u128,
    salt: Field,
) -> Field {
    sponge::hash(
        tags::SWAP_TERMS,
        [give_asset, give_value as Field, want_asset, min_return as Field, salt],
    )
}

fn put_output<let N: u32>(words: &mut [Field; N], at: u32, o: Output) {
    words[at] = o.leaf;
    words[at + 1] = o.eph_x;
    for i in 0..SELF_WORDS {
        words[at + 2 + i] = o.ciphertext[i];
    }
}

fn get_output<let N: u32>(words: [Field; N], at: u32) -> Output {
    let mut ciphertext = [0; SELF_WORDS];
    for i in 0..SELF_WORDS {
        ciphertext[i] = words[at + 2 + i];
    }
    Output { leaf: words[at], eph_x: words[at + 1], ciphertext }
}

fn minted(m: mint::SelfMint) -> Output {
    Output { leaf: m.leaf, eph_x: m.eph_x, ciphertext: m.ciphertext }
}

// The recursion already constrains every intent value to its type; the explicit range check keeps a silent
// narrowing cast from ever reading a wider word.
fn as_u128<let N: u32>(word: Field, msg: str<N>) -> u128 {
    let v = word as u128;
    assert(v as Field == word, msg);
    v
}

pub fn unpack_intent(w: [Field; INTENT_PI_LEN]) -> Intent {
    Intent {
        bound: w[0],
        time_word: w[1],
        ks_root: w[2],
        hook_root: w[3],
        compliance_x: w[4],
        compliance_y: w[5],
        nullifier: w[6],
        root: w[7],
        give_asset: w[8],
        want_asset: w[9],
        give_value: as_u128(w[10], "intent give value exceeds u128"),
        received_value: as_u128(w[11], "intent received value exceeds u128"),
        change: get_output(w, 12),
        received: get_output(w, 12 + OUTPUT_WORDS),
    }
}

// swap_intent: the taker spends one input into a change output (input asset) and a received output (target asset),
// both to itself, and signs the two leaves under its bound hash.
pub fn intent(
    bound_params_hash: Field,
    time_word: Field,
    ks_root: Field,
    compliance_pk: EmbeddedCurvePoint,
    note_in: Note,
    ak: EmbeddedCurvePoint,
    nk: Field,
    keystore: KeystoreWitness,
    c_mint: EmbeddedCurvePoint,
    index_in: Field,
    path_in: [Field; TREE_DEPTH],
    sig_r: EmbeddedCurvePoint,
    sig_z: Field,
    give_value: u128,
    change_note: Note,
    change_eph: Field,
    change_blind: Field,
    received_note: Note,
    received_eph: Field,
    received_blind: Field,
) -> [Field; INTENT_OUT_LEN] {
    grumpkin::assert_valid_point(compliance_pk, "compliance key not on Grumpkin");
    let spender = spend::authorize(ak, nk, keystore, ks_root, time_word);
    let (nullifier, root) =
        spend::open_input(note_in, spender.owner, nk, c_mint, index_in, path_in);

    assert(change_note.asset_id == note_in.asset_id, "change asset mismatch");
    assert(received_note.asset_id != note_in.asset_id, "swap assets must differ");
    // A zero leg is an order no counterparty can fill and only mints a zero-value note.
    assert(give_value != 0, "give value must be non-zero");
    assert(received_note.value != 0, "received value must be non-zero");
    // psi binds the CEK, and on Grumpkin eph and q - eph share one CEK, so distinct scalars are not enough.
    assert(change_note.psi != received_note.psi, "outputs must use distinct CEKs");
    assert(
        change_note.owner == spender.self_owner(change_blind),
        "swap outputs must return to the spender",
    );
    assert(
        received_note.owner == spender.self_owner(received_blind),
        "swap outputs must return to the spender",
    );
    let parents = pack_parents(index_in, 0);
    assert(change_note.parents == parents, "change parents not bound to input");
    assert(received_note.parents == parents, "received parents not bound to input");
    conservation::assert_conserved([note_in.value], [change_note.value], give_value);

    let change = mint::mint_self(change_note, change_eph, compliance_pk, spender.nk_x);
    let received = mint::mint_self(received_note, received_eph, compliance_pk, spender.nk_x);

    let m = message::swap_intent(nullifier, change.leaf, received.leaf, bound_params_hash);
    grumpkin::assert_schnorr(ak, sig_r, sig_z, m);

    let mut out = [0; INTENT_OUT_LEN];
    out[0] = nullifier;
    out[1] = root;
    out[2] = note_in.asset_id;
    out[3] = received_note.asset_id;
    out[4] = give_value as Field;
    out[5] = received_note.value as Field;
    put_output(&mut out, 6, minted(change));
    put_output(&mut out, 6 + OUTPUT_WORDS, minted(received));
    out
}

// swap_settle after the intent proof has verified: the maker spends one input in the taker's want asset, receives
// exactly the taker's give value in the give asset and keeps the rest as change, under the taker's compliance key and
// root. Both minimum returns and both terms commitments are checked here.
pub fn settle(
    bound_params_hash: Field,
    time_word: Field,
    ks_root: Field,
    compliance_pk: EmbeddedCurvePoint,
    intent_words: [Field; INTENT_PI_LEN],
    taker_min_return: u128,
    taker_salt: Field,
    note_in: Note,
    ak: EmbeddedCurvePoint,
    nk: Field,
    keystore: KeystoreWitness,
    c_mint: EmbeddedCurvePoint,
    index_in: Field,
    path_in: [Field; TREE_DEPTH],
    sig_r: EmbeddedCurvePoint,
    sig_z: Field,
    maker_min_return: u128,
    maker_salt: Field,
    received_note: Note,
    received_eph: Field,
    received_blind: Field,
    change_note: Note,
    change_eph: Field,
    change_blind: Field,
) -> [Field; SETTLE_OUT_LEN] {
    let taker = unpack_intent(intent_words);
    grumpkin::assert_valid_point(compliance_pk, "compliance key not on Grumpkin");
    // Compliance must open all four outputs with one key.
    assert(
        (taker.compliance_x == compliance_pk.x) & (taker.compliance_y == compliance_pk.y),
        "compliance key differs between the two sides",
    );

    let spender = spend::authorize(ak, nk, keystore, ks_root, time_word);
    let (nullifier, root) =
        spend::open_input(note_in, spender.owner, nk, c_mint, index_in, path_in);
    assert(root == taker.root, "both inputs must open under one root");
    assert(nullifier != taker.nullifier, "a note cannot swap with itself");
    assert(note_in.asset_id == taker.want_asset, "maker input is not the taker's want asset");

    assert(received_note.asset_id == taker.give_asset, "maker received asset mismatch");
    assert(
        received_note.value == taker.give_value,
        "maker must receive exactly the taker's give value",
    );
    assert(change_note.asset_id == note_in.asset_id, "maker change asset mismatch");
    // The maker gives exactly what the taker's received output holds.
    conservation::assert_conserved(
        [note_in.value],
        [taker.received_value, change_note.value],
        0,
    );
    assert(taker.received_value >= taker_min_return, "taker receives less than its minimum return");
    assert(taker.give_value >= maker_min_return, "maker receives less than its minimum return");

    assert(received_note.psi != change_note.psi, "outputs must use distinct CEKs");
    assert(
        received_note.owner == spender.self_owner(received_blind),
        "swap outputs must return to the spender",
    );
    assert(
        change_note.owner == spender.self_owner(change_blind),
        "swap outputs must return to the spender",
    );
    let parents = pack_parents(index_in, 0);
    assert(received_note.parents == parents, "received parents not bound to input");
    assert(change_note.parents == parents, "change parents not bound to input");

    let received = mint::mint_self(received_note, received_eph, compliance_pk, spender.nk_x);
    let change = mint::mint_self(change_note, change_eph, compliance_pk, spender.nk_x);
    // Equal x means equal or opposite ephemerals, hence one CEK; the taker's pair is checked in its own proof.
    let taker_ephs = [taker.change.eph_x, taker.received.eph_x];
    for i in 0..2 {
        assert(taker_ephs[i] != received.eph_x, "output ephemerals must be distinct");
        assert(taker_ephs[i] != change.eph_x, "output ephemerals must be distinct");
    }

    let m = message::swap_settle(nullifier, received.leaf, change.leaf, bound_params_hash);
    grumpkin::assert_schnorr(ak, sig_r, sig_z, m);

    let mut out = [0; SETTLE_OUT_LEN];
    out[0] = taker.bound;
    out[1] = taker.time_word;
    out[2] = taker.ks_root;
    out[3] = taker.hook_root;
    out[4] = terms(
        taker.give_asset,
        taker.give_value,
        taker.want_asset,
        taker_min_return,
        taker_salt,
    );
    out[5] = terms(
        note_in.asset_id,
        taker.received_value,
        taker.give_asset,
        maker_min_return,
        maker_salt,
    );
    out[6] = taker.nullifier;
    out[7] = nullifier;
    out[8] = root;
    put_output(&mut out, 9, taker.change);
    put_output(&mut out, 9 + OUTPUT_WORDS, taker.received);
    put_output(&mut out, 9 + 2 * OUTPUT_WORDS, minted(received));
    put_output(&mut out, 9 + 3 * OUTPUT_WORDS, minted(change));
    out
}

mod tests;
