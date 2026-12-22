// Maps a withdraw vector (Noir parameter names plus the circom words) to the input signals of circuits/withdraw.circom.
const NOTE = [
  "note_version",
  "asset_id",
  "note_type",
  "conditions_hash",
  "value",
  "owner",
  "psi",
  "parents",
  "c_mint_x",
];
const KS_LEAF = [
  "account_id",
  "version",
  "spend_commit",
  "recovery_commit",
  "pending_commit",
  "pending_eta",
];
const PREFIX = [
  "bound_params_hash",
  "time_word",
  "ks_root",
  "hook_root",
  "compliance_pubkey_x",
  "compliance_pubkey_y",
  "recipient",
  "withdraw_value",
];

const word = (v) => (typeof v === "boolean" ? Number(v) : v);
const point = (p) => [p.x, p.y];
const pick = (o, names) => names.map((k) => word(o[k]));

export function withdrawInput({ inputs, circom }) {
  const { keystore } = inputs;
  const out = {
    compliance_pk_eighth: point(circom.compliance_pk_eighth),
    old_note: pick(inputs.old_note, NOTE),
    ak: point(inputs.ak),
    ak_eighth: point(circom.ak_eighth),
    nk_bits: circom.nk_bits,
    owner_tag: inputs.owner_tag,
    keystore_is_account: word(keystore.is_account),
    keystore_slot: keystore.slot,
    keystore_acc_secret: keystore.acc_secret,
    keystore_blind: keystore.blind,
    keystore_leaf: pick(keystore.leaf, KS_LEAF),
    keystore_path: keystore.path,
    c_mint: point(inputs.c_mint),
    c_mint_eighth: point(circom.c_mint_eighth),
    old_note_index: inputs.old_note_index,
    old_note_path: inputs.old_note_path,
    sig_r: point(circom.sig_r),
    sig_z_bits: circom.sig_z_bits,
    change_note: pick(inputs.change_note, NOTE),
    change_eph_bits: circom.change_eph_bits,
    change_blind: inputs.change_blind,
  };
  for (const k of PREFIX) out[`${k}_in`] = inputs[k];
  return out;
}
