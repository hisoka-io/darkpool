use poseidon::poseidon2::Poseidon2;

// keccak256("hisoka.cond.v1") % BN254_Fr
pub global COND_DOMAIN: Field = 0x1a594d5d1c613d7dcbd598e964f3d05542da94c5dd7c504b846672f4951f067f;
// keccak256("hisoka.htlc.lock.v1") % BN254_Fr
pub global HTLC_LOCK_DOMAIN: Field =
    0x15b65ad823cad0064186de94134a7ac41e31b932e30a9c84dae038650ea7fa6a;
// keccak256("hisoka.htlc.reveal.v1") % BN254_Fr
pub global HTLC_REVEAL_DOMAIN: Field =
    0x2c39a6f97839f80d3321a73b868f1c6945c574702c7038ae08d6334b41de61c2;

pub global RULE_WORDS: u32 = 6;
pub global KIND_HTLC: Field = 2;

// conditions_hash == 0 means "no rule"; every kind shares this one fixed-arity preimage so a single circuit can
// open any kind and dispatch on `kind`.
pub struct Rule {
    pub kind: Field,
    pub words: [Field; RULE_WORDS],
}

impl Rule {
    pub fn hash(self) -> Field {
        let mut preimage = [0; RULE_WORDS + 2];
        preimage[0] = COND_DOMAIN;
        preimage[1] = self.kind;
        for i in 0..RULE_WORDS {
            preimage[i + 2] = self.words[i];
        }
        Poseidon2::hash(preimage, RULE_WORDS + 2)
    }
}

// Word layout: [hashlock, refund_owner, timeout, 0, 0, 0]. The owner branch is the note's own `owner`.
pub struct Htlc {
    pub hashlock: Field,
    pub refund_owner: Field,
    pub timeout: u64,
}

impl Htlc {
    pub fn open(rule: Rule) -> Htlc {
        assert(rule.kind == KIND_HTLC, "rule kind is not HTLC");
        // Unused words pinned to zero so one HTLC has exactly one conditions_hash.
        for i in 3..RULE_WORDS {
            assert(rule.words[i] == 0, "HTLC rule unused words must be zero");
        }
        rule.words[2].assert_max_bit_size::<64>();
        Htlc { hashlock: rule.words[0], refund_owner: rule.words[1], timeout: rule.words[2] as u64 }
    }
}

pub fn lock_hash(preimage: Field) -> Field {
    Poseidon2::hash([HTLC_LOCK_DOMAIN, preimage], 2)
}

// psi is known to payer and payee (both derive it from the CEK) and unique per note, so the pad never repeats.
pub fn reveal_mask(psi: Field) -> Field {
    Poseidon2::hash([HTLC_REVEAL_DOMAIN, psi], 2)
}
