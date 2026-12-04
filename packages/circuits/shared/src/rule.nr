//! The rule slot: conditions_hash = H_RULE([kind, w0, ..., w7]) with the RULE tag in the capacity word and unused
//! words 0, so one rule has one hash. Kind numbers are provisional until the first rule circuit ships, and a number
//! is never reused. Every circuit here asserts conditions_hash == 0 at mint and at spend, so no rule note can exist
//! before a circuit that enforces its kind.
use crate::sponge;
use crate::tags;

pub global RULE_WORDS: u32 = 8;

pub global KIND_TIMELOCK: Field = 1;
pub global KIND_HTLC: Field = 2;
pub global KIND_INHERIT: Field = 3;
pub global KIND_CLAWBACK: Field = 4;
pub global KIND_VESTING: Field = 5;
pub global KIND_POLICY: Field = 6;
pub global KIND_CIRCLE: Field = 7;
pub global KIND_ESCROW: Field = 8;
pub global KIND_ORDER: Field = 9;
pub global KIND_ALL_OF: Field = 12;

pub fn rule_hash(kind: Field, words: [Field; RULE_WORDS]) -> Field {
    sponge::hash(
        tags::RULE,
        [kind, words[0], words[1], words[2], words[3], words[4], words[5], words[6], words[7]],
    )
}

global KINDS: [Field; 10] = [
    KIND_TIMELOCK,
    KIND_HTLC,
    KIND_INHERIT,
    KIND_CLAWBACK,
    KIND_VESTING,
    KIND_POLICY,
    KIND_CIRCLE,
    KIND_ESCROW,
    KIND_ORDER,
    KIND_ALL_OF,
];

// A timelock until 1,900,000,000, an HTLC (hashlock 0x0a, refund key x 0x0b, timeout 1,900,000,000) and an escrow
// with all eight words set, so every word position is pinned. Same vectors in wallets rule.test.ts and evm
// note-lib.test.ts.
#[test]
fn kat_rule_hash() {
    let timelock = rule_hash(KIND_TIMELOCK, [1900000000, 0, 0, 0, 0, 0, 0, 0]);
    assert(timelock == KAT_TIMELOCK);
    assert(timelock == sponge::hash(tags::RULE, [1, 1900000000, 0, 0, 0, 0, 0, 0, 0]));
    assert(rule_hash(KIND_HTLC, [0x0a, 0x0b, 1900000000, 0, 0, 0, 0, 0]) == KAT_HTLC);
    assert(rule_hash(KIND_ESCROW, [1, 2, 3, 4, 5, 6, 7, 8]) == KAT_FULL_WIDTH);
}

// Every kind gives a non-zero slot even with all words zero, so the conditions_hash == 0 asserts refuse every one,
// and no two kinds share a slot.
#[test]
fn every_kind_hashes_to_a_distinct_non_zero_slot() {
    let zero: [Field; RULE_WORDS] = [0; RULE_WORDS];
    for i in 0..KINDS.len() {
        let h = rule_hash(KINDS[i], zero);
        assert(h != 0);
        for j in (i + 1)..KINDS.len() {
            assert(KINDS[i] != KINDS[j]);
            assert(h != rule_hash(KINDS[j], zero));
        }
    }
}

global KAT_TIMELOCK: Field = 0x1403beee5af1d04509a9463e56d956a64b11b420d52cff8e062410828d6ccc29;
global KAT_FULL_WIDTH: Field = 0x266d1d0f3e6f9cb0c7d9c32a2504ea7b38a9d9690d73953a5570bd0ca557eae0;
global KAT_HTLC: Field = 0x2f25c6e44f5f27a145c49a310c0bec9db620a0502bb332716b11f9c5375811e7;
