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
// Any non-zero owner commitment works for the maker: the fill never proves the maker's key.
global MAKER_OWNER: Field = 0x0bb44e077410f254c45a30b25976ce465e83511d7fda88f26e1296c6978eaf27;
global ORDER_SEED: Field = 0x5eed;
global EXPIRY: Field = 2000000000;
global NOW: Field = 1000000000;
// Even-y ephemerals already used by the Kage KATs.
global EPH_ORDER: Field = 28;
global EPH_TAKER_IN: Field = 20;
global EPH_RECEIVED: Field = 15;
global EPH_CHANGE: Field = 9;
global ORDER_INDEX: Field = 0;
global TAKER_INDEX: Field = 1;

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

// Order at index 0, the taker's note at index 1: every derived value is consistent, so a test's single bad
// parameter is the only thing the circuit can reject.
fn build(p: Params) -> Fill {
    let terms = OrderTerms {
        buy_asset: p.buy_asset,
        price_num: p.price_num,
        price_den: p.price_den,
        min_fill: p.min_fill,
        expiry: EXPIRY,
        payback_owner: MAKER_OWNER,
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
    order_path[0] = taker_in.leaf();
    let mut taker_path = [0; TREE_DEPTH];
    taker_path[0] = order.leaf();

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
        received: std_note(SELL, p.fill, psi_of(EPH_RECEIVED), 1),
        received_eph: EPH_RECEIVED,
        change: std_note(p.buy_asset, p.change_value, psi_of(EPH_CHANGE), 1),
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
        0x2c086f794a7de016438e6a7cc4be18f14b9d26ed84d39c3ba225318cf8474743,
        0x25b01f8de2803367bb9a496e82fe4ea7cb9992a224795f356f1026a6d2998d30,
        0x08e32012d321978ec118b4e6dcb40d4f1e6d4ff2411a2b908dfe0628004c64c7,
        0x112099bfef2f7c97177724f624b8d4d536e2bfb8ecc659366f787b2b88d20f8e,
        0x1b4a0674cd7fb626adc087bf0cbf47f278c2f0cd13f84e5837d3659a2d451a9c,
        0x0665065432ce4f7b3ce1e672c17da5f46ab2d5caec998eb6094e16ad80aca716,
        0x0cdbf3498075bd5d0692b5cbfa29e59cbe8c5f6f5a4fa910913c1fe8ea5cf347,
        0x1b2e4ade9a9b8f4842171c336838cc76e728f7b5568303c408cff04349108c7e,
        0x14e3bdbd8806e340ef2488bca18010af25a5311fec41bafab5fdf7e3b9100429,
        0x03b49c4c59f181c0b4f4c45f42ce06de71f05c3a8a12d362adcca512bb476981,
        0x2995176a920babc216cd4bc797ef1895e515417d423367226a8cc17616a58756,
        0x21dde1a186105e3734561e1a2a258de326c6d152104f3ebba21942dc7081bf58,
        0x1c2d04b4bc13f369365cce077429a608cfbcb8f5c48c1d1a6493254ee0056105,
        0x0c0f86785f1b9fd7f999578fbd723868d07f303caed169804243178635b68b4a,
        0x090a639d1193b3fc9938532f02103b2482b944cdf848d4d3945f699329d3b871,
        0x09ffe9b6fa57f4a85db7e724f5327dba7822012c641b191b08e5d0ad986d05c6,
        0x168f93f02ff4a99da782d34a094ef3231c3005866c2d41964b6087680f8d7b00,
        0x17aee75992908db41bd10b4e16d92cba325f7fdb3fc5d793eced2d5c1f3661ce,
        0x1902044fd75957013f465de80432e260627cb291c0f9b3f4869b4d57bed13ddf,
        0x1ab43fc4224bbe08ad8e941fec59d01637b7e16d92ff53fb6d07ef206fc07b68,
        0x21030481ab9856f88d584437cb4a4642fc86742e8da44bbb66f666f5731cbcb0,
        0x2944293403337c61cf8ca0d0655e260fa3aba179b41fc5fc766bfc17a24fadf5,
        0x0d2c8ddcfdd735e9fdd0d51538022ba533cfa83b81d2acec70b17f505c17f048,
        0x068ce47d657722bad36cdc4a62ea2eda509a4d750d3aed5a6217f6bac4126413,
        0x20d005ef9d502a7c74d019cd228fce2fbc0af25226d21acc3b7c54b7959d1bb0,
        0x2c95d08b6f16d6013ce1bab83111e497e933c08bb1cbe85f7e6cbc8c28f4ada3,
        0x0e9454ccf13ae61faf1d29834fcdd952fcd84a1922d932ecc8c1fe671f19c157,
        0x1283d25e8fb77781bbffc4e9e66a68d1ed0ae3baadc24b5527b830a0800a5ad2,
        0x2334f5ea84be17fe4c0b551281985862af6d372b19f9d6da098d40c184d30099,
        0x1adf0a5630fed360a4526ca7027b61171ea5afee21d64e9345340c07213b99ad,
        0x01c535126e1e58adc16eb215e2e196396191dd6dbd13d05c3bdb768e4baf8cc5,
        0x0a677185fd6cd905b6a544b1006f4b3ea4a0dd596d47cabdab76a305859d928f,
        0x2a64ecd1a565510001a4be3b38c6c62610915f6941a0f2e33f2ab960e327f28c,
        0x2487da39c75d3102e92179b77b242ad89698c7b415d3406f2d5f7054bdfc523e,
        0x2d104abee506979217f3c4499106ed8f2144676bfbcd87ee5cb8dcb9a4568f1b,
        0x208beb9124bdd6633db485f1a8fec05fe5a51dac055a19b30b3db487412c876d,
        0x26e8efa7c73ddd8647956a8d55c31890c2fa65c2e9268f3ceaa1cf7489805eca,
        0x0679b3ef37fd71c7040a1d4fc5d55d701b9f629cc63ff1e7ade3192780d2d2ee,
        0x186a5c31e828e71e5f90dd57189b8c718fc107fecda0a132f22e705a6896c8d7,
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
    let standard = std_note(BUY, 300, psi_of(eph), 1);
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
