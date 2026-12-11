//! psi == H_PSI(cek) is asserted against the leaf, so the leaf fixes the CEK and every ciphertext word. A minted note's
//! keystream is keyed by the CEK and its public leaf; only a partial note, whose circuit never sees asset or value,
//! is keyed by the CEK and its public core (tag ENC_CORE).
use crate::grumpkin;
use crate::keys;
use crate::note::{assert_valid_note_type, Note, NOTE_VERSION, PARENTS_HIDDEN};
use crate::sponge;
use crate::tags;
use std::embedded_curve_ops::EmbeddedCurvePoint;

pub global SELF_WORDS: u32 = 5;
pub global PAYMENT_WORDS: u32 = 7;

pub struct SelfMint {
    pub leaf: Field,
    pub eph_x: Field,
    pub ciphertext: [Field; SELF_WORDS],
}

pub struct PartialMint {
    pub core: Field,
    pub eph_x: Field,
    pub ciphertext: [Field; SELF_WORDS],
}

pub struct PaymentMint {
    pub leaf: Field,
    pub eph_x: Field,
    pub tag: Field,
    pub cek_wrap: Field,
    pub ciphertext: [Field; PAYMENT_WORDS],
}

pub struct UnmemoedPaymentMint {
    pub leaf: Field,
    pub eph_x: Field,
    pub tag: Field,
    pub cek_wrap: Field,
    pub ciphertext: [Field; SELF_WORDS],
}

// compliance_pk is validated once by the circuit entry point. Returns (eph_x, cek).
fn mint_checks(note: Note, eph: Field, compliance_pk: EmbeddedCurvePoint) -> (Field, Field) {
    assert(eph != 0, "ephemeral scalar must be non-zero");
    assert(note.note_version == NOTE_VERSION, "output note version unsupported");
    assert_valid_note_type(note.note_type);
    assert(note.conditions_hash == 0, "output rule slot must be zero");
    assert(note.owner != 0, "note owner must be non-zero");
    assert(note.c_mint_x == compliance_pk.x, "output C_mint must be the current compliance key");
    let cek = grumpkin::ecdh_x(eph, compliance_pk);
    assert(note.psi == keys::psi(cek), "psi not bound to CEK");
    let eph_x = grumpkin::fixed_base(eph).x;
    (eph_x, cek)
}

fn mint_common(note: Note, eph: Field, compliance_pk: EmbeddedCurvePoint) -> (Field, Field, Field) {
    let (eph_x, cek) = mint_checks(note, eph, compliance_pk);
    (note.leaf(), eph_x, cek)
}

fn head_words(note: Note, nk_x: Field) -> [Field; SELF_WORDS] {
    let head = note.packed_head();
    [head[0], head[1], note.conditions_hash, note.owner, nk_x]
}

// nk_x MUST be the NK.x the circuit derived for this owner: compliance computes the note's nullifier from it.
pub fn mint_self(
    note: Note,
    eph: Field,
    compliance_pk: EmbeddedCurvePoint,
    nk_x: Field,
) -> SelfMint {
    let (leaf, eph_x, cek) = mint_common(note, eph, compliance_pk);
    SelfMint {
        leaf,
        eph_x,
        ciphertext: sponge::encrypt(tags::ENC, cek, leaf, head_words(note, nk_x)),
    }
}

// A self output that carries `rule` (non-zero) in its rule slot, for a circuit that enforces that rule: every other
// mint check runs as for mint_self, and the leaf and ciphertext cover the rule word.
pub fn mint_self_under_rule(
    note: Note,
    eph: Field,
    compliance_pk: EmbeddedCurvePoint,
    nk_x: Field,
    rule: Field,
) -> SelfMint {
    assert(rule != 0, "a rule output needs a non-zero rule");
    assert(note.conditions_hash == rule, "output rule slot is not the circuit's rule");
    let mut ruleless = note;
    ruleless.conditions_hash = 0;
    let (eph_x, cek) = mint_checks(ruleless, eph, compliance_pk);
    let leaf = note.leaf();
    SelfMint {
        leaf,
        eph_x,
        ciphertext: sponge::encrypt(tags::ENC, cek, leaf, head_words(note, nk_x)),
    }
}

// A partial note: every mint check, asset and value left at zero for the pool to supply, and the stream keyed by the
// core, the one commitment the proof can publish. The pool's completion adds asset to word 0 and value to word 1.
pub fn mint_partial(
    note: Note,
    eph: Field,
    compliance_pk: EmbeddedCurvePoint,
    nk_x: Field,
) -> PartialMint {
    assert(note.asset_id == 0, "a partial note leaves its asset to the pool");
    assert(note.value == 0, "a partial note leaves its value to the pool");
    let (eph_x, cek) = mint_checks(note, eph, compliance_pk);
    let core = note.core();
    PartialMint {
        core,
        eph_x,
        ciphertext: sponge::encrypt(tags::ENC_CORE, cek, core, head_words(note, nk_x)),
    }
}

// The payee's owner is recomputed from the address, which binds word 4 (NK.x) to the owner. A key address carries
// AK, an account address its handle; the payer proves which one it paid without saying so. Returns the leaf, eph_x,
// CEK and the five head words.
fn payment_common(
    note: Note,
    eph: Field,
    compliance_pk: EmbeddedCurvePoint,
    payee_is_account: bool,
    payee_ak: EmbeddedCurvePoint,
    payee_handle: Field,
    payee_nk_x: Field,
    payee_owner_tag: Field,
    payee_view: EmbeddedCurvePoint,
) -> (Field, Field, Field, [Field; SELF_WORDS]) {
    grumpkin::assert_valid_point(payee_view, "payee view key not on Grumpkin");
    assert(
        note.owner
            == keys::address_owner(
                payee_is_account,
                payee_ak,
                payee_handle,
                payee_nk_x,
                payee_owner_tag,
            ),
        "payment owner is not the payee's",
    );
    assert(note.parents == PARENTS_HIDDEN, "payment parents must be the hidden sentinel");
    let (leaf, eph_x, cek) = mint_common(note, eph, compliance_pk);
    (leaf, eph_x, cek, head_words(note, payee_nk_x))
}

fn wrap_cek(cek: Field, eph: Field, payee_view: EmbeddedCurvePoint) -> Field {
    cek + sponge::hash(tags::WRAP, [grumpkin::ecdh_x(eph, payee_view)])
}

pub fn mint_payment(
    note: Note,
    eph: Field,
    compliance_pk: EmbeddedCurvePoint,
    payee_is_account: bool,
    payee_ak: EmbeddedCurvePoint,
    payee_handle: Field,
    payee_nk_x: Field,
    payee_owner_tag: Field,
    payee_view: EmbeddedCurvePoint,
    memo: [Field; 2],
) -> PaymentMint {
    let (leaf, eph_x, cek, head) = payment_common(
        note,
        eph,
        compliance_pk,
        payee_is_account,
        payee_ak,
        payee_handle,
        payee_nk_x,
        payee_owner_tag,
        payee_view,
    );
    let ciphertext = sponge::encrypt(
        tags::ENC,
        cek,
        leaf,
        [head[0], head[1], head[2], head[3], head[4], memo[0], memo[1]],
    );
    let cek_wrap = wrap_cek(cek, eph, payee_view);
    PaymentMint { leaf, eph_x, tag: payee_view.x, cek_wrap, ciphertext }
}

// A payment with no memo: the self-output ciphertext layout (five head words, the stream a payment's first five
// words use), so a statement that only carries self-shaped outputs can still pay an address; tag and cek_wrap ride
// beside it.
pub fn mint_payment_without_memo(
    note: Note,
    eph: Field,
    compliance_pk: EmbeddedCurvePoint,
    payee_is_account: bool,
    payee_ak: EmbeddedCurvePoint,
    payee_handle: Field,
    payee_nk_x: Field,
    payee_owner_tag: Field,
    payee_view: EmbeddedCurvePoint,
) -> UnmemoedPaymentMint {
    let (leaf, eph_x, cek, head) = payment_common(
        note,
        eph,
        compliance_pk,
        payee_is_account,
        payee_ak,
        payee_handle,
        payee_nk_x,
        payee_owner_tag,
        payee_view,
    );
    let ciphertext = sponge::encrypt(tags::ENC, cek, leaf, head);
    let cek_wrap = wrap_cek(cek, eph, payee_view);
    UnmemoedPaymentMint { leaf, eph_x, tag: payee_view.x, cek_wrap, ciphertext }
}

// The payee's side: (v * eph_pub).x is the same for either sign of eph_pub.y.
pub fn unwrap_cek(cek_wrap: Field, view_key: Field, eph_x: Field, eph_y: Field) -> Field {
    cek_wrap
        - sponge::hash(
            tags::WRAP,
            [grumpkin::ecdh_x(view_key, EmbeddedCurvePoint { x: eph_x, y: eph_y })],
        )
}

#[test(should_fail_with = "note owner must be non-zero")]
fn rejects_zero_owner() {
    let eph: Field = 0x0e0e;
    let c = grumpkin::fixed_base(0x0c0ffee);
    let note = Note {
        note_version: NOTE_VERSION,
        asset_id: 0x11234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value: 100,
        owner: 0,
        psi: keys::psi(grumpkin::ecdh_x(eph, c)),
        parents: 0,
        c_mint_x: c.x,
    };
    let _ = mint_self(note, eph, c, grumpkin::fixed_base(8).x);
}

fn payment_with(value: u128) -> (Note, PaymentMint) {
    let eph: Field = 0x0f0f;
    let c = grumpkin::fixed_base(0x0c0ffee);
    let payee_ak = grumpkin::fixed_base(11);
    let payee_nk_x = grumpkin::fixed_base(13).x;
    let note = Note {
        note_version: NOTE_VERSION,
        asset_id: KAT_ASSET,
        note_type: 0,
        conditions_hash: 0,
        value,
        owner: keys::owner(payee_ak, payee_nk_x, KAT_PAYEE_TAG),
        psi: keys::psi(grumpkin::ecdh_x(eph, c)),
        parents: PARENTS_HIDDEN,
        c_mint_x: c.x,
    };
    let minted = mint_payment(
        note,
        eph,
        c,
        false,
        payee_ak,
        0,
        payee_nk_x,
        KAT_PAYEE_TAG,
        grumpkin::fixed_base(17),
        [0, 0],
    );
    (note, minted)
}

// A wallet that rebuilds a payment with the same ephemeral (hence the same CEK) and only a new amount gets a new
// leaf, so a new stream: the two ciphertexts differ in every word, including the words whose plaintext is equal.
#[test]
fn a_retry_that_changes_only_the_amount_gets_a_new_stream() {
    let (_, a) = payment_with(40);
    let (_, b) = payment_with(41);
    assert(a.cek_wrap == b.cek_wrap);
    assert(a.leaf != b.leaf);
    for i in 0..PAYMENT_WORDS {
        assert(a.ciphertext[i] != b.ciphertext[i]);
    }
}

// A partial note is encrypted with asset and value zero under its core, which excludes asset and value. The cipher
// only adds, so adding asset_id to word 0 and value to word 1 gives the ciphertext of the completed note under the
// same core stream: what the pool does at completion (NoteLib.completeCiphertextHead). Compliance, holding c and
// the public eph_x and core, opens it before and after. Same vectors in wallets note.test.ts and evm note-lib.test.ts.
#[test]
fn a_partial_note_completes_by_adding_asset_and_value() {
    let (full, _) = payment_with(40);
    let mut empty = full;
    empty.asset_id = 0;
    empty.value = 0;
    let core = full.core();
    assert(empty.core() == core);
    let c = grumpkin::fixed_base(0x0c0ffee);
    let cek = grumpkin::ecdh_x(0x0f0f, c);
    let payee_nk_x = grumpkin::fixed_base(13).x;
    let pt_full = head_words(full, payee_nk_x);
    let pt_empty = head_words(empty, payee_nk_x);
    let partial = sponge::encrypt(tags::ENC_CORE, cek, core, pt_empty);
    assert(partial[0] == KAT_PARTIAL_CT_0);
    assert(partial[1] == KAT_PARTIAL_CT_1);
    let mut completed = partial;
    completed[0] += KAT_ASSET;
    completed[1] += 40;
    assert(completed[0] == KAT_COMPLETED_CT_0);
    assert(completed[1] == KAT_COMPLETED_CT_1);
    assert(completed == sponge::encrypt(tags::ENC_CORE, cek, core, pt_full));

    let eph = grumpkin::fixed_base(0x0f0f);
    let cek_c = grumpkin::ecdh_x(0x0c0ffee, EmbeddedCurvePoint { x: eph.x, y: -eph.y });
    assert(sponge::decrypt(tags::ENC_CORE, cek_c, core, partial) == pt_empty);
    assert(sponge::decrypt(tags::ENC_CORE, cek_c, core, completed) == pt_full);
    assert(keys::psi(cek_c) == full.psi);
    assert(crate::note::leaf_of(core, KAT_ASSET, 40) == full.leaf());
}

// The completed note is keyed by its core and a minted one by its leaf: same layout, different stream, and a
// decryptor that tries the wrong seed reads neither the version byte nor the owner.
#[test]
fn a_minted_note_and_a_completed_one_use_different_streams() {
    let (full, minted) = payment_with(40);
    let cek = grumpkin::ecdh_x(0x0f0f, grumpkin::fixed_base(0x0c0ffee));
    let payee_nk_x = grumpkin::fixed_base(13).x;
    let pt = head_words(full, payee_nk_x);
    let completed: [Field; SELF_WORDS] = sponge::encrypt(tags::ENC_CORE, cek, full.core(), pt);
    let wrong = sponge::decrypt(tags::ENC, cek, full.leaf(), completed);
    assert(wrong[0] != pt[0]);
    assert(wrong[3] != pt[3]);
    let minted_head: [Field; SELF_WORDS] = [
        minted.ciphertext[0],
        minted.ciphertext[1],
        minted.ciphertext[2],
        minted.ciphertext[3],
        minted.ciphertext[4],
    ];
    let wrong_minted = sponge::decrypt(tags::ENC_CORE, cek, full.core(), minted_head);
    assert(wrong_minted[0] != pt[0]);
    assert(wrong_minted[3] != pt[3]);
    assert(sponge::decrypt(tags::ENC, cek, full.leaf(), minted_head) == pt);
}

global KAT_ASSET: Field = 0x11234567890123456789012345678901234567890;
// The payee's recovery word: keys.nr's KAT_TAG, H_RECOVERY([0x7e5c0e, 0]).
global KAT_PAYEE_TAG: Field = 0x221b8757ee2cae023850ade2621e292302adc3a68359d1db9487eee6ae6838bc;
global KAT_PARTIAL_CT_0: Field = 0x13bfae354deeb751fe55b58e9328159f20ad5b7c97d99b93ede77d4fc37dd630;
global KAT_PARTIAL_CT_1: Field = 0x1429dd0d8613860539c628e68905b9149dc0855834f3953131301b8db6e8682c;
global KAT_COMPLETED_CT_0: Field =
    0x13bfae354deeb751fe55b58fa55c6c17b0bf8fd31069adc844600d61f7d44ec0;
global KAT_COMPLETED_CT_1: Field =
    0x1429dd0d8613860539c628e68905b9149dc0855834f3953131301b8db6e86854;
