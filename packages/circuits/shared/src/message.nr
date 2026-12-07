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

// One side of a private swap, signed by its party: the taker in the intent, the maker in the settle. Each side's
// two leaves fix its whole outcome; the bound hash fixes its terms, expiry and submitter.
pub fn swap_intent(
    nf: Field,
    change_leaf: Field,
    received_leaf: Field,
    bound_params_hash: Field,
) -> Field {
    sponge::hash(
        tags::MSG_SWAP_INTENT,
        [nf, change_leaf, received_leaf, bound_params_hash],
    )
}

pub fn swap_settle(
    nf: Field,
    received_leaf: Field,
    change_leaf: Field,
    bound_params_hash: Field,
) -> Field {
    sponge::hash(
        tags::MSG_SWAP_SETTLE,
        [nf, received_leaf, change_leaf, bound_params_hash],
    )
}

// The bound hash KAT of wallets bound.test.ts and evm note-lib.test.ts (a withdraw to 0xc0 with the sender
// record's data_hash), signed under small stand-in words; the wallet test pins the same message.
global KAT_BOUND_PARAMS: Field = 0x27c5fd43c302737322583231620351ed5fe3eb4a54e9e93beec29ab4b93c172c;

#[test]
fn signs_the_bound_params_hash() {
    assert(
        withdraw(1, 2, 3, 4, KAT_BOUND_PARAMS)
            == 0x236523010ce244b10479a2a600ede5c2e42edee1351ae3b2329ceafabe976e4d,
    );
}

// Same values in wallets note.test.ts.
#[test]
fn swap_sides_sign_under_their_own_tags() {
    assert(
        swap_intent(1, 2, 3, 4)
            == 0x0be85e5494fb1983eeae3ac172be56386efd5e8d779b322afb99eede6a81f8da,
    );
    assert(
        swap_settle(1, 2, 3, 4)
            == 0x04587548a8331f4c8ebe0797194351e0582ffd6feb1ce62258cb54b45d30ca4b,
    );
}
