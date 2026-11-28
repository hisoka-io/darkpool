use ::compliance_lib::screened_deposit::screened_deposit;
use ::compliance_lib::screening::{Attestation, GPoint};
use ::ecdh::Point;
use ::shared::note::Note;

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    screener_set: pub Field,
    context: pub Field,
    now: pub u64,
    note: Note,
    eph: Field,
    keys: [GPoint; 1],
    atts: [Attestation; 1],
    rule_blinder: Field,
) -> pub (Field, Field, Field, Field, [Field; 7], Field) {
    let d = screened_deposit(
        Point { x: compliance_pubkey_x, y: compliance_pubkey_y },
        screener_set,
        context,
        now,
        note,
        eph,
        keys,
        atts,
        rule_blinder,
    );
    (d.leaf, d.eph_pub_x, d.value, d.asset_id, d.ciphertext, d.rule_commit)
}
