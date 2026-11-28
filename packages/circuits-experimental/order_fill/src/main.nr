//! order_fill: fills a resting ORDER note while its maker is offline.
//!
//! The order note is CONDITIONAL with conditions_hash = hash(OrderTerms) and carries no spend key: the terms are
//! the spend authority. The taker spends a buy-asset note, pays the maker the ceiling of the order price into a
//! payback note, takes the filled sell asset, and re-posts the unfilled part as a remainder ORDER under the same
//! terms. Payback and remainder ephemerals derive from (order_seed, order nullifier), so the offline maker and the
//! order book recover both outputs from chain data alone. Settlement-hook layout k = 2, m = 4, e = 0.
//!
//! Provenance: seed-derived output secrets with no spend key at claim follow Penumbra's SwapClaim
//! (penumbra-zone/penumbra@36a31c1, docs/protocol/src/dex/swap.md). The concrete derivation (Poseidon2 over seed,
//! order nullifier and a rejection-sampled u8 counter) is new and awaits outside cryptographic review.

use ecdh::{bjj::BJJ, ECDHTrait, Point};
use poseidon::poseidon2::Poseidon2;
use shared::{assert_subgroup_scalar, lean_imt_inclusion_proof, TREE_DEPTH, verify_spend};
use shared::mint::{assert_valid_compliance_pk, mint_self_note, SelfMint};
use shared::note::{
    assert_asset_id, assert_parents_bound, Note, NOTE_TYPE_CONDITIONAL, NOTE_TYPE_STANDARD,
    NOTE_VERSION, pack_parents, Parent,
};

// keccak256("hisoka.order.v1") % BN254_Fr
global ORDER_RULE_DOMAIN: Field =
    0x05e2448feacc16d8aba05f72d50955b9e648a80145a29691cc4cdce0ae61be86;
// keccak256("hisoka.order.payback.v1") % BN254_Fr
global PAYBACK_EPH_DOMAIN: Field =
    0x19838d289ffdf541070ffc8cd5ec3592afb268b27d465b0b66ad1cabfb70546b;
// keccak256("hisoka.order.remainder.v1") % BN254_Fr
global REMAINDER_EPH_DOMAIN: Field =
    0x228e1db002b64f41472f150e34774a5d5d694c68d5d64708b2ba6a63f90b1778;
// Copies of the crate-private shared/src/common/domains.nr and even_y.nr constants; the mint parity test pins them.
global PSI_DOMAIN: Field = 0x138d495e7a5c1b3f504318dd6cfcf0a7cf7bb6d69cf9eadb049cc35d6831ef5b;
global ENC_DOMAIN: Field = 0x1a0ef2d9219ffd1fa6aaa00b33818a7f5503303777b95cfcc6bb7653189dfca3;
global HALF_MODULUS: Field = 0x183227397098d014dc2822db40c0ac2e9419f4243cdcb848a1f0fac9f8000001;

global CT_LEN: u32 = 7;
global FILL_PI_LEN: u32 = 39;

pub struct OrderTerms {
    pub buy_asset: Field,
    pub price_num: u64,
    pub price_den: u64,
    pub min_fill: u128,
    pub expiry: Field,
    pub payback_owner: Field,
    pub order_seed: Field,
}

impl OrderTerms {
    pub fn hash(self) -> Field {
        Poseidon2::hash(
            [
                ORDER_RULE_DOMAIN,
                self.buy_asset,
                self.price_num as Field,
                self.price_den as Field,
                self.min_fill as Field,
                self.expiry,
                self.payback_owner,
                self.order_seed,
            ],
            8,
        )
    }
}

// The counter only skips candidates that miss the subgroup range or the even-y tag; the mint rejects those, so a
// taker picking any accepted counter still yields an output the maker finds by trying all 256.
pub fn order_eph(domain: Field, order_seed: Field, order_nullifier: Field, ctr: u8) -> Field {
    Poseidon2::hash([domain, order_seed, order_nullifier, ctr as Field], 4)
}

// shared::mint's self mint minus its conditions_hash == 0 rule, which today forbids every CONDITIONAL output.
pub fn mint_conditional(note: Note, eph: Field, compliance_pk: Point) -> SelfMint {
    assert_subgroup_scalar(eph);
    assert(note.owner != 0, "note owner must be non-zero");
    assert(note.note_version == NOTE_VERSION, "unexpected note version");
    assert(note.note_type == NOTE_TYPE_CONDITIONAL, "remainder must be CONDITIONAL");
    assert_asset_id(note.asset_id);

    let key = BJJ::new(eph);
    let cek = key.derive_shared_key(compliance_pk);
    assert(note.psi == Poseidon2::hash([cek, PSI_DOMAIN], 2), "psi not bound to CEK");
    let eph_pub = key.derive_public_key();
    assert((eph_pub.y * HALF_MODULUS).lt(HALF_MODULUS), "remainder tag must be even-y");

    let plaintext = [
        note.note_version,
        note.asset_id,
        note.note_type,
        note.conditions_hash,
        note.value as Field,
        note.owner,
        note.parents,
    ];
    let mut ciphertext = [0; CT_LEN];
    for k in 0..CT_LEN {
        ciphertext[k] = plaintext[k] + Poseidon2::hash([cek, ENC_DOMAIN, k as Field], 3);
    }
    SelfMint { leaf: note.leaf(), eph_pub, ciphertext }
}

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    current_timestamp: pub Field,
    order: Note,
    terms: OrderTerms,
    order_index: Field,
    order_path: [Field; TREE_DEPTH],
    fill_amount: u128,
    payback_psi: Field,
    payback_ctr: u8,
    remainder_psi: Field,
    remainder_ctr: u8,
    taker_note_in: Note,
    taker_spend_scalar: Field,
    taker_index: Field,
    taker_path: [Field; TREE_DEPTH],
    taker_received: Note,
    taker_received_eph: Field,
    taker_change: Note,
    taker_change_eph: Field,
) -> pub [Field; FILL_PI_LEN] {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    assert_valid_compliance_pk(compliance_pk);

    assert(order.note_version == NOTE_VERSION, "unexpected order version");
    assert(order.note_type == NOTE_TYPE_CONDITIONAL, "order note must be CONDITIONAL");
    assert(order.conditions_hash == terms.hash(), "terms do not open the order note");
    let sell_asset = order.asset_id;
    assert_asset_id(sell_asset);
    assert_asset_id(terms.buy_asset);
    assert(sell_asset != terms.buy_asset, "order assets must differ");
    assert(terms.price_num != 0, "order price must be non-zero");
    assert(terms.price_den != 0, "order price denominator must be non-zero");
    // A zero minimum lets one plaintext holder take each order version with a dust fill every block.
    assert(terms.min_fill != 0, "order minimum must be non-zero");

    // No owner proof for the order: anyone holding its plaintext may fill it on its terms.
    let root = lean_imt_inclusion_proof(order.leaf(), order_index, order_path);
    let order_nf = Poseidon2::hash([order.psi, order_index], 2);

    let (taker_nf, taker_root) =
        verify_spend(taker_note_in, taker_spend_scalar, taker_index, taker_path);
    assert(taker_root == root, "inputs must share a root");
    assert(taker_nf != order_nf, "the order cannot fill itself");
    assert(taker_note_in.asset_id == terms.buy_asset, "taker input must be the buy asset");

    // The hook registers maxPast = 0, so block time <= current_timestamp < expiry.
    assert(current_timestamp.lt(terms.expiry), "order expired");

    assert(fill_amount != 0, "fill must be non-zero");
    let remaining = order.value - fill_amount;
    assert((remaining == 0) | (fill_amount >= terms.min_fill), "fill below the order minimum");

    // pay = ceil(fill * num / den), rounded toward the maker. Each product stays below 2^192, so no field wrap.
    let pay = taker_note_in.value - taker_change.value;
    let slack = (pay as Field) * (terms.price_den as Field)
        - (fill_amount as Field) * (terms.price_num as Field);
    let slack_u64 = slack as u64;
    assert(slack_u64 as Field == slack, "payment below the order price");
    assert(slack_u64 < terms.price_den, "payment is not the ceiling of the order price");

    assert(taker_change.asset_id == terms.buy_asset, "taker change asset mismatch");
    assert(taker_received.asset_id == sell_asset, "taker received asset mismatch");
    assert(taker_received.value == fill_amount, "taker received value mismatch");
    assert_parents_bound(taker_change, [taker_index, 0]);
    assert_parents_bound(taker_received, [taker_index, 0]);
    let received = mint_self_note(taker_received, taker_received_eph, compliance_pk);
    let change = mint_self_note(taker_change, taker_change_eph, compliance_pk);

    // order_index < 2^32 is enforced by the inclusion proof's bit decomposition.
    let maker_parents = pack_parents([
        Parent { leaf_index: order_index as u32 },
        Parent { leaf_index: 0 },
    ]);
    let payback = mint_self_note(
        Note {
            note_version: NOTE_VERSION,
            asset_id: terms.buy_asset,
            note_type: NOTE_TYPE_STANDARD,
            conditions_hash: 0,
            value: pay,
            owner: terms.payback_owner,
            psi: payback_psi,
            parents: maker_parents,
        },
        order_eph(PAYBACK_EPH_DOMAIN, terms.order_seed, order_nf, payback_ctr),
        compliance_pk,
    );
    let remainder = mint_conditional(
        Note {
            note_version: NOTE_VERSION,
            asset_id: sell_asset,
            note_type: NOTE_TYPE_CONDITIONAL,
            conditions_hash: order.conditions_hash,
            value: remaining,
            owner: order.owner,
            psi: remainder_psi,
            parents: maker_parents,
        },
        order_eph(
            REMAINDER_EPH_DOMAIN,
            terms.order_seed,
            order_nf,
            remainder_ctr,
        ),
        compliance_pk,
    );

    // A shared ephemeral gives a shared CEK, a two-time pad on the stream DEM.
    let mints = [payback, remainder, received, change];
    for i in 0..4 {
        for j in (i + 1)..4 {
            assert(mints[i].eph_pub.x != mints[j].eph_pub.x, "output ephemerals must be distinct");
        }
    }

    let mut out = [0; FILL_PI_LEN];
    out[0] = order_nf;
    out[1] = taker_nf;
    out[2] = root;
    for n in 0..4 {
        out[3 + 9 * n] = mints[n].leaf;
        out[4 + 9 * n] = mints[n].eph_pub.x;
        for k in 0..CT_LEN {
            out[5 + 9 * n + k] = mints[n].ciphertext[k];
        }
    }
    out
}

mod tests;
