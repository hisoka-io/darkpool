use ::compliance_lib::screening::{self, DepositFacts};
use ::ecdh::Point;
use ::shared::mint;
use ::shared::note::Note;

// Comparison only: one screener signature checked as secp256k1 ECDSA (an ordinary Ethereum or HSM key).
fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    screener_key_x: pub [u8; 32],
    screener_key_y: pub [u8; 32],
    origin: pub Field,
    deposit_nonce: pub u64,
    now: pub u64,
    note: Note,
    eph: Field,
    tier: u8,
    expiry: u64,
    signature: [u8; 64],
) -> pub (Field, Field, Field, Field, [Field; 7], Field) {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    mint::assert_valid_compliance_pk(compliance_pk);
    assert(note.parents == 0, "deposit output parents must be zero");
    let minted = mint::mint_deposit(note, eph, compliance_pk);
    let facts = DepositFacts {
        origin,
        deposit_nonce: deposit_nonce as Field,
        asset_id: note.asset_id,
        value: note.value as Field,
        deposit_binding: minted.eph_pub.x,
    };
    assert(tier <= screening::TIER_HIGH, "attested tier out of range");
    assert(now <= expiry, "attestation expired");
    let m: [u8; 32] = screening::attestation_message(facts, tier, expiry).to_be_bytes();
    assert(
        std::ecdsa_secp256k1::verify_signature(screener_key_x, screener_key_y, signature, m),
        "screener signature invalid",
    );
    let rule = screening::rule_commit(
        screening::ripe_epoch(now, tier),
        origin,
        screening::rule_blinder(note.psi),
    );
    (minted.leaf, minted.eph_pub.x, note.value as Field, note.asset_id, minted.ciphertext, rule)
}
