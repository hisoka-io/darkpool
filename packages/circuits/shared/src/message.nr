//! Signed spend messages. Each output leaf fixes owner, value, asset, psi (hence every ciphertext word) and
//! c_mint_x; the payment tag fixes the payee's discovery key; memo words are witnesses, so they are signed directly.
use crate::sponge;
use crate::tags;

pub fn withdraw(
    nf: Field,
    change_leaf: Field,
    withdraw_value: u128,
    asset_id: Field,
    bound_params_hash: Field,
) -> Field {
    sponge::hash(
        tags::MSG_WITHDRAW,
        [nf, change_leaf, withdraw_value as Field, asset_id, bound_params_hash],
    )
}

pub fn transfer(
    nf: Field,
    payment_leaf: Field,
    payment_tag: Field,
    memo: [Field; 2],
    change_leaf: Field,
    bound_params_hash: Field,
) -> Field {
    sponge::hash(
        tags::MSG_TRANSFER,
        [nf, payment_leaf, payment_tag, memo[0], memo[1], change_leaf, bound_params_hash],
    )
}

pub fn join(nf_a: Field, nf_b: Field, out_leaf: Field, bound_params_hash: Field) -> Field {
    sponge::hash(tags::MSG_JOIN, [nf_a, nf_b, out_leaf, bound_params_hash])
}

pub fn split(nf: Field, out_1_leaf: Field, out_2_leaf: Field, bound_params_hash: Field) -> Field {
    sponge::hash(
        tags::MSG_SPLIT,
        [nf, out_1_leaf, out_2_leaf, bound_params_hash],
    )
}

pub fn claim(memo_id: Field, out_leaf: Field, bound_params_hash: Field) -> Field {
    sponge::hash(tags::MSG_CLAIM, [memo_id, out_leaf, bound_params_hash])
}

// The layout B bound hash of wallets bound.test.ts and evm note-lib.test.ts (a withdraw to 0xc0 with the sender
// record's data_hash), signed under small stand-in words; the wallet test pins the same message.
global KAT_LAYOUT_B_BOUND: Field =
    0x27c5fd43c302737322583231620351ed5fe3eb4a54e9e93beec29ab4b93c172c;

#[test]
fn signs_the_layout_b_bound_hash() {
    assert(
        withdraw(1, 2, 3, 4, KAT_LAYOUT_B_BOUND)
            == 0x236523010ce244b10479a2a600ede5c2e42edee1351ae3b2329ceafabe976e4d,
    );
}
