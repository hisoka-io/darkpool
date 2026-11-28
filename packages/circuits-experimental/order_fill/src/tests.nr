use super::{
    main, mint_conditional, order_eph, OrderTerms, PAYBACK_EPH_DOMAIN, PSI_DOMAIN,
    REMAINDER_EPH_DOMAIN,
};
use ecdh::{bjj::BJJ, ECDHTrait, Point};
use poseidon::poseidon2::Poseidon2;
use shared::mint::mint_self_note;
use shared::note::Note;
use shared::{SUBORDER, TREE_DEPTH};
use shared::test_fixtures::{FIXTURE_COMPLIANCE_X, FIXTURE_COMPLIANCE_Y};

global SELL: Field = 0x1234567890123456789012345678901234567890;
global BUY: Field = 0xabcdefabcdefabcdefabcdefabcdefabcdefabcd;
// Spend key 789 -> owner (shared owner KAT); the taker's notes and outputs.
global TAKER_OWNER: Field = 0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785;
global TAKER_SPEND: Field = 789;
// Any non-zero owner commitments work for the maker: the fill never proves the maker's key. The payback owner
// differs from the order owner so a circuit that swaps them fails the KAT.
global MAKER_OWNER: Field = 0x0bb44e077410f254c45a30b25976ce465e83511d7fda88f26e1296c6978eaf27;
global PAYBACK_OWNER: Field = 0x1f0c5a8e3b7d29e4a6c1f08b2d93e75a4c6b1e0f9d8a7c6b5e4d3c2b1a090807;
global ORDER_SEED: Field = 0x5eed;
global EXPIRY: Field = 2000000000;
global NOW: Field = 1000000000;
// Even-y ephemerals already used by the Kage KATs.
global EPH_ORDER: Field = 28;
global EPH_TAKER_IN: Field = 20;
global EPH_RECEIVED: Field = 15;
global EPH_CHANGE: Field = 9;
// Tree [genesis, order, taker]: both inputs sit at non-zero indexes, so a dropped parents binding changes a word.
global GENESIS_LEAF: Field = 0x0e9e;
global ORDER_INDEX: Field = 1;
global TAKER_INDEX: Field = 2;

fn compliance() -> Point {
    Point { x: FIXTURE_COMPLIANCE_X, y: FIXTURE_COMPLIANCE_Y }
}

fn psi_of(eph: Field) -> Field {
    Poseidon2::hash(
        [BJJ::new(eph).derive_shared_key(compliance()), PSI_DOMAIN],
        2,
    )
}

fn is_even(p: Point) -> bool {
    let bytes: [u8; 32] = p.y.to_le_bytes();
    (bytes[0] & 1) == 0
}

// The n-th counter (from `from`) whose candidate is in the subgroup range and even-y: what the maker scans.
unconstrained fn find_ctr(domain: Field, nf: Field, from: u8) -> u8 {
    let mut found: u8 = 0;
    let mut done = false;
    for i in 0..256 {
        let ctr = i as u8;
        if !done & (ctr >= from) {
            let eph = order_eph(domain, ORDER_SEED, nf, ctr);
            if eph.lt(SUBORDER) {
                if is_even(BJJ::new(eph).derive_public_key()) {
                    found = ctr;
                    done = true;
                }
            }
        }
    }
    assert(done, "no accepted counter in range");
    found
}

// A counter whose candidate is in range but odd-y: the even-y tag rule must reject it.
unconstrained fn find_odd_ctr(domain: Field, nf: Field) -> u8 {
    let mut found: u8 = 0;
    let mut done = false;
    for i in 0..256 {
        let ctr = i as u8;
        if !done {
            let eph = order_eph(domain, ORDER_SEED, nf, ctr);
            if eph.lt(SUBORDER) {
                if !is_even(BJJ::new(eph).derive_public_key()) {
                    found = ctr;
                    done = true;
                }
            }
        }
    }
    assert(done, "no odd-y counter in range");
    found
}

struct Params {
    order_type: Field,
    order_value: u128,
    buy_asset: Field,
    price_num: u64,
    price_den: u64,
    min_fill: u128,
    fill: u128,
    taker_asset: Field,
    taker_value: u128,
    change_value: u128,
    ts: Field,
}

// Order 1000 SELL at 3/2 BUY per SELL (min fill 100); the taker fills 333 from 800 BUY: pay ceil(499.5) = 500.
fn base() -> Params {
    Params {
        order_type: 2,
        order_value: 1000,
        buy_asset: BUY,
        price_num: 3,
        price_den: 2,
        min_fill: 100,
        fill: 333,
        taker_asset: BUY,
        taker_value: 800,
        change_value: 300,
        ts: NOW,
    }
}

struct Fill {
    order: Note,
    terms: OrderTerms,
    order_path: [Field; TREE_DEPTH],
    fill: u128,
    payback_psi: Field,
    payback_ctr: u8,
    remainder_psi: Field,
    remainder_ctr: u8,
    taker_in: Note,
    taker_path: [Field; TREE_DEPTH],
    received: Note,
    received_eph: Field,
    change: Note,
    change_eph: Field,
    ts: Field,
    order_nf: Field,
}

fn std_note(asset: Field, value: u128, psi: Field, parents: Field) -> Note {
    Note {
        note_version: 1,
        asset_id: asset,
        note_type: 0,
        conditions_hash: 0,
        value,
        owner: TAKER_OWNER,
        psi,
        parents,
    }
}

// Order at index 1, the taker's note at index 2: every derived value is consistent, so a test's single bad
// parameter is the only thing the circuit can reject.
fn build(p: Params) -> Fill {
    let terms = OrderTerms {
        buy_asset: p.buy_asset,
        price_num: p.price_num,
        price_den: p.price_den,
        min_fill: p.min_fill,
        expiry: EXPIRY,
        payback_owner: PAYBACK_OWNER,
        order_seed: ORDER_SEED,
    };
    let order = Note {
        note_version: 1,
        asset_id: SELL,
        note_type: p.order_type,
        conditions_hash: terms.hash(),
        value: p.order_value,
        owner: MAKER_OWNER,
        psi: psi_of(EPH_ORDER),
        parents: 0,
    };
    let taker_in = std_note(p.taker_asset, p.taker_value, psi_of(EPH_TAKER_IN), 0);
    let mut order_path = [0; TREE_DEPTH];
    order_path[0] = GENESIS_LEAF;
    order_path[1] = taker_in.leaf();
    let mut taker_path = [0; TREE_DEPTH];
    taker_path[1] = Poseidon2::hash([GENESIS_LEAF, order.leaf(), 0], 3);

    let order_nf = Poseidon2::hash([order.psi, ORDER_INDEX], 2);
    // Safety: test-only counter search; the mint re-derives and checks every value it feeds.
    let payback_ctr = unsafe { find_ctr(PAYBACK_EPH_DOMAIN, order_nf, 0) };
    // Safety: as above.
    let remainder_ctr = unsafe { find_ctr(REMAINDER_EPH_DOMAIN, order_nf, 0) };
    Fill {
        order,
        terms,
        order_path,
        fill: p.fill,
        payback_psi: psi_of(
            order_eph(PAYBACK_EPH_DOMAIN, ORDER_SEED, order_nf, payback_ctr),
        ),
        payback_ctr,
        remainder_psi: psi_of(
            order_eph(REMAINDER_EPH_DOMAIN, ORDER_SEED, order_nf, remainder_ctr),
        ),
        remainder_ctr,
        taker_in,
        taker_path,
        received: std_note(SELL, p.fill, psi_of(EPH_RECEIVED), TAKER_INDEX),
        received_eph: EPH_RECEIVED,
        change: std_note(p.buy_asset, p.change_value, psi_of(EPH_CHANGE), TAKER_INDEX),
        change_eph: EPH_CHANGE,
        ts: p.ts,
        order_nf,
    }
}

fn run(f: Fill) -> [Field; 39] {
    main(
        FIXTURE_COMPLIANCE_X,
        FIXTURE_COMPLIANCE_Y,
        f.ts,
        f.order,
        f.terms,
        ORDER_INDEX,
        f.order_path,
        f.fill,
        f.payback_psi,
        f.payback_ctr,
        f.remainder_psi,
        f.remainder_ctr,
        f.taker_in,
        TAKER_SPEND,
        TAKER_INDEX,
        f.taker_path,
        f.received,
        f.received_eph,
        f.change,
        f.change_eph,
    )
}

// Words recomputed independently by the TypeScript order module (packages/wallets experimental/orderNote).
#[test]
fn partial_fill_pins_all_39_words() {
    let out = run(build(base()));
    let want: [Field; 39] = [
        0x2d12a3bc26f7bdbe8c375e92f8f3a53eaf2e8e79d8b32a97b426d666a11081ed,
        0x0b0720253418cd9ebd32e2d17ab2768ac496dc8dda1b19eaa6b57e626db5a1e8,
        0x2ac6a0ea7dbab2c793c7d55fa1e12f2cd74f6820c00940567e56f4f8159a7c5b,
        0x22de93805917047dc11e329acd4115272314162a1bf71bc38bf6a437218b3d61,
        0x289150ab821fb8dfbb0a54458b51be7f23296df3d9c9fc51d183b63bf870cbcc,
        0x020aaaccafb246f59e84c1f5a416b64b99d74483e23839fc73c366d9b910c044,
        0x1c6d3af72f5b381eb1be9473c04eb3cf1c0fbd8c9a2a87ae2d91d7ae55599042,
        0x1259e7678edeb475b2ddd6d5dca9584f1e1395ebc8070e1e964f0a15e0d3ee66,
        0x275307b5c26c04d90b290f5480b286f84ba9840c79578723fc9070e08bd1a5e4,
        0x1c3160d1301103c6f8b12e858940615aed3f92c8215899248c278645c8bf1e6b,
        0x089b7d2248bf6860dc7c3bd2b4a0a2ac31385c4884f1fd24eeb73e31926004a5,
        0x1859c4cd6b4d6ea0ab5df215f8c1d3c275dfb6b5ec77eaf4dd8207274beee99e,
        0x1b8ace3ece544ee650f3c38e8c0c3f1336844ec4622096ce456392ad5434ddb3,
        0x22b8b9add1f944a8e2e853fda69e5dfbfeebe200cbb820cff820f3d56d4fee67,
        0x129b53ce5e7bf51ed33519b83478dadb3827571a76c640452fe61ac4c4ae287e,
        0x1b4c378fe2186f73e6395c2d1cabb4d9da9d3c09223ac03581d4c3ba6a4cdc7b,
        0x13b5a9ebf3c220184ef6ed597db59a2d86841e55d6a0e18c11b14294bf6433e5,
        0x1c4dcdce8bc1cc8e07940e1c287f9a7c61e9a8015757392965865bd77a977192,
        0x295324d103023476ca5f6e5153ae1df1b076a943122eb23a91ce7e3498cef0f1,
        0x288b29fb46fa3314f040ef86d78f2878caafd1dfcaba310777d0583801ce9e94,
        0x2df581273a1f4232229bf63edbbe2982859b7865e4b17709d5254abf414cbbf6,
        0x24fd72c810d62042aa0b3eb8a8fd56d2655e73f4a4787fc6ddb45f0b311ae9ba,
        0x0d2c8ddcfdd735e9fdd0d51538022ba533cfa83b81d2acec70b17f505c17f048,
        0x068ce47d657722bad36cdc4a62ea2eda509a4d750d3aed5a6217f6bac4126413,
        0x20d005ef9d502a7c74d019cd228fce2fbc0af25226d21acc3b7c54b7959d1bb0,
        0x2c95d08b6f16d6013ce1bab83111e497e933c08bb1cbe85f7e6cbc8c28f4ada3,
        0x0e9454ccf13ae61faf1d29834fcdd952fcd84a1922d932ecc8c1fe671f19c157,
        0x1283d25e8fb77781bbffc4e9e66a68d1ed0ae3baadc24b5527b830a0800a5ad2,
        0x2334f5ea84be17fe4c0b551281985862af6d372b19f9d6da098d40c184d30099,
        0x1adf0a5630fed360a4526ca7027b61171ea5afee21d64e9345340c07213b99ae,
        0x08a3958fa25fc354295e23f0be78c27282cfb170028d4f11ba282b942cabc623,
        0x0a677185fd6cd905b6a544b1006f4b3ea4a0dd596d47cabdab76a305859d928f,
        0x2a64ecd1a565510001a4be3b38c6c62610915f6941a0f2e33f2ab960e327f28c,
        0x2487da39c75d3102e92179b77b242ad89698c7b415d3406f2d5f7054bdfc523e,
        0x2d104abee506979217f3c4499106ed8f2144676bfbcd87ee5cb8dcb9a4568f1b,
        0x208beb9124bdd6633db485f1a8fec05fe5a51dac055a19b30b3db487412c876d,
        0x26e8efa7c73ddd8647956a8d55c31890c2fa65c2e9268f3ceaa1cf7489805eca,
        0x0679b3ef37fd71c7040a1d4fc5d55d701b9f629cc63ff1e7ade3192780d2d2ee,
        0x186a5c31e828e71e5f90dd57189b8c718fc107fecda0a132f22e705a6896c8d8,
    ];
    for i in 0..39 {
        assert(out[i] == want[i], f"fill public input {i} drifted");
    }
}

#[test]
fn full_fill_below_minimum_is_accepted() {
    let mut p = base();
    p.order_value = 80;
    p.fill = 80;
    p.taker_value = 120;
    p.change_value = 0;
    let _ = run(build(p));
}

#[test]
fn remainder_mint_matches_the_shared_self_mint() {
    let eph = EPH_CHANGE;
    let standard = std_note(BUY, 300, psi_of(eph), TAKER_INDEX);
    let mut conditional = standard;
    conditional.note_type = 2;
    let a = mint_self_note(standard, eph, compliance());
    let b = mint_conditional(conditional, eph, compliance());
    assert(a.eph_pub.x == b.eph_pub.x);
    assert(a.eph_pub.y == b.eph_pub.y);
    for k in 0..7 {
        if k == 2 {
            assert(b.ciphertext[k] - a.ciphertext[k] == 2, "only the type word may differ");
        } else {
            assert(a.ciphertext[k] == b.ciphertext[k], "keystream copy drifted from shared");
        }
    }
}

#[test(should_fail_with = "order note must be CONDITIONAL")]
fn rejects_a_standard_order_note() {
    let mut p = base();
    p.order_type = 0;
    let _ = run(build(p));
}

#[test(should_fail_with = "terms do not open the order note")]
fn rejects_terms_that_do_not_open_the_order() {
    let mut f = build(base());
    f.terms.price_num = 4;
    let _ = run(f);
}

#[test(should_fail_with = "order assets must differ")]
fn rejects_same_asset_order() {
    let mut p = base();
    p.buy_asset = SELL;
    p.taker_asset = SELL;
    let _ = run(build(p));
}

#[test(should_fail_with = "order price must be non-zero")]
fn rejects_zero_price() {
    let mut p = base();
    p.price_num = 0;
    let _ = run(build(p));
}

#[test(should_fail_with = "order price denominator must be non-zero")]
fn rejects_zero_denominator() {
    let mut p = base();
    p.price_den = 0;
    let _ = run(build(p));
}

#[test(should_fail_with = "order minimum must be non-zero")]
fn rejects_a_zero_minimum() {
    let mut p = base();
    p.min_fill = 0;
    let _ = run(build(p));
}

#[test(should_fail_with = "inputs must share a root")]
fn rejects_inputs_under_different_roots() {
    let mut f = build(base());
    f.taker_path[0] = f.taker_path[0] + 1;
    let _ = run(f);
}

#[test(should_fail_with = "taker input must be the buy asset")]
fn rejects_a_taker_input_in_the_wrong_asset() {
    let mut p = base();
    p.taker_asset = 0x1111111111111111111111111111111111111111;
    let _ = run(build(p));
}

#[test(should_fail_with = "order expired")]
fn rejects_a_fill_at_expiry() {
    let mut p = base();
    p.ts = EXPIRY;
    let _ = run(build(p));
}

#[test(should_fail_with = "fill must be non-zero")]
fn rejects_a_zero_fill() {
    let mut p = base();
    p.fill = 0;
    p.change_value = 800;
    let _ = run(build(p));
}

#[test(should_fail_with = "attempt to subtract with overflow")]
fn rejects_an_overfill() {
    let mut p = base();
    p.fill = 1001;
    let _ = run(build(p));
}

#[test(should_fail_with = "fill below the order minimum")]
fn rejects_a_partial_fill_below_minimum() {
    let mut p = base();
    p.fill = 50;
    p.change_value = 725;
    let _ = run(build(p));
}

#[test(should_fail_with = "payment below the order price")]
fn rejects_an_underpayment() {
    let mut p = base();
    p.change_value = 301;
    let _ = run(build(p));
}

#[test(should_fail_with = "payment is not the ceiling of the order price")]
fn rejects_an_overpayment() {
    let mut p = base();
    p.change_value = 299;
    let _ = run(build(p));
}

#[test(should_fail_with = "attempt to subtract with overflow")]
fn rejects_change_above_the_input() {
    let mut p = base();
    p.change_value = 801;
    let _ = run(build(p));
}

#[test(should_fail_with = "taker change asset mismatch")]
fn rejects_change_in_the_sell_asset() {
    let mut f = build(base());
    f.change.asset_id = SELL;
    let _ = run(f);
}

#[test(should_fail_with = "taker received asset mismatch")]
fn rejects_received_in_the_buy_asset() {
    let mut f = build(base());
    f.received.asset_id = BUY;
    let _ = run(f);
}

#[test(should_fail_with = "taker received value mismatch")]
fn rejects_received_above_the_fill() {
    let mut f = build(base());
    f.received.value = 334;
    let _ = run(f);
}

#[test(should_fail_with = "output parents not bound to consumed inputs")]
fn rejects_unbound_taker_parents() {
    let mut f = build(base());
    f.change.parents = 0;
    let _ = run(f);
}

#[test(should_fail_with = "psi not bound to CEK")]
fn rejects_a_payback_psi_off_the_derived_ephemeral() {
    let mut f = build(base());
    f.payback_psi = f.payback_psi + 1;
    let _ = run(f);
}

#[test(should_fail_with = "psi not bound to CEK")]
fn rejects_a_payback_counter_that_does_not_match_its_psi() {
    let mut f = build(base());
    // Safety: test-only search for the next accepted counter.
    f.payback_ctr = unsafe { find_ctr(PAYBACK_EPH_DOMAIN, f.order_nf, f.payback_ctr + 1) };
    let _ = run(f);
}

#[test(should_fail_with = "psi not bound to CEK")]
fn rejects_a_remainder_psi_off_the_derived_ephemeral() {
    let mut f = build(base());
    f.remainder_psi = f.remainder_psi + 1;
    let _ = run(f);
}

#[test(should_fail_with = "remainder tag must be even-y")]
fn rejects_an_odd_y_remainder_ephemeral() {
    let mut f = build(base());
    // Safety: test-only search for an in-range odd-y counter.
    let ctr = unsafe { find_odd_ctr(REMAINDER_EPH_DOMAIN, f.order_nf) };
    f.remainder_ctr = ctr;
    f.remainder_psi = psi_of(order_eph(REMAINDER_EPH_DOMAIN, ORDER_SEED, f.order_nf, ctr));
    let _ = run(f);
}

#[test(should_fail_with = "output ephemerals must be distinct")]
fn rejects_a_taker_output_reusing_the_payback_ephemeral() {
    let mut f = build(base());
    let eph = order_eph(PAYBACK_EPH_DOMAIN, ORDER_SEED, f.order_nf, f.payback_ctr);
    f.received_eph = eph;
    f.received.psi = psi_of(eph);
    let _ = run(f);
}
