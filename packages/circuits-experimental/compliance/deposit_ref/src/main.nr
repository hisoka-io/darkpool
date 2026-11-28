use ::ecdh::Point;
use ::shared::mint;
use ::shared::note::Note;

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    note: Note,
    eph: Field,
) -> pub (Field, Field, Field, Field, [Field; 7]) {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    mint::assert_valid_compliance_pk(compliance_pk);
    assert(note.parents == 0, "deposit output parents must be zero");
    let minted = mint::mint_deposit(note, eph, compliance_pk);
    (minted.leaf, minted.eph_pub.x, note.value as Field, note.asset_id, minted.ciphertext)
}
