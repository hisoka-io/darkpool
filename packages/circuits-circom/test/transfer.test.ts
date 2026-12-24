// SPDX-License-Identifier: Apache-2.0
import budgets from "./budgets/transfer.json";
import { entrySuite } from "./entry_cases";

const COMPLIANCE_KEY = ["SubgroupPoint"];
const C_MINT = ["SubgroupPoint", "InputKey"];
const PAYEE_KEY = ["GatedSubgroupPoint", "AddressOwner", "MintPayment"];
const VIEW_KEY = ["SubgroupPoint", "MintPayment"];
const CHANGE = ["MintLeaf", "MintSelf"];
const TWO_CHECKS =
  "refused twice, by the compliance key check and by the c_mint check: compliance_key and torsion_nullifier take one each";
const MINT_LIBRARY =
  "a check of MintPayment, planted in the mint library's own faults";

entrySuite({
  file: "transfer",
  template: "Transfer",
  words: [
    "bound_params_hash",
    "time_word",
    "ks_root",
    "hook_root",
    "compliance_pubkey_x",
    "compliance_pubkey_y",
    "nullifier",
    "root",
    "payment_leaf",
    "payment_eph_x",
    "payment_tag",
    "cek_wrap",
    ...[0, 1, 2, 3, 4, 5, 6].map((i) => `payment_ct[${i}]`),
    "change_leaf",
    "change_eph_x",
    ...[0, 1, 2, 3, 4].map((i) => `change_ct[${i}]`),
  ],
  unread: ["hook_root"],
  accountOnly: ["ks_root"],
  refusedIn: {
    "008": ["Conservation"],
    "009": C_MINT,
    "011": COMPLIANCE_KEY,
    "012": COMPLIANCE_KEY,
    "013": ["Authorize"],
    "014": ["LeanRoot", "OpenInput"],
    "068": PAYEE_KEY,
    "075": PAYEE_KEY,
    "082": PAYEE_KEY,
    "069": VIEW_KEY,
    "076": VIEW_KEY,
    "083": VIEW_KEY,
    compliance_key: COMPLIANCE_KEY,
    foreign_note: ["OpenInput"],
    ruled_note: ["OpenInput"],
    second_nullifier: ["OpenInput"],
    torsion_nullifier: C_MINT,
    change_asset: [],
    change_owner: [],
    account_change_owner: [],
    change_parents: [],
    negative_change: ["Bits", "Range", ...CHANGE],
    signature: ["SchnorrVerify"],
    unsigned_params: ["SchnorrVerify"],
    payment_asset: [],
    zero_payment: ["NonZero"],
    same_cek: ["NonZero"],
    payment_owner: ["MintPayment"],
    payment_parents: ["MintPayment"],
    unsigned_memo: ["SchnorrVerify"],
    unsigned_nullifier: ["SchnorrVerify"],
    unsigned_change: ["SchnorrVerify"],
    unsigned_payment: ["SchnorrVerify"],
    unsigned_tag: ["SchnorrVerify"],
    detached_nullifier: ["SchnorrVerify"],
    ephemeral_nullifier: ["SchnorrVerify"],
    wide_input: ["Bits", "Range", "OpenInput"],
    input_version: ["OpenInput"],
    input_version_next: ["OpenInput"],
    wide_time_word: ["Bits", "TimeWord", "Authorize"],
    wide_slot: ["Bits", "Authorize"],
    wide_eta: ["Bits", "Range", "KsLiveSpendCommit", "Authorize"],
  },
  unplanted: {
    "009":
      "refused twice, by the c_mint check and by the note's c_mint_x: torsion_nullifier puts that x in the note",
    "011": TWO_CHECKS,
    "012": TWO_CHECKS,
    "068": MINT_LIBRARY,
    "075": MINT_LIBRARY,
    "082": MINT_LIBRARY,
    "069": MINT_LIBRARY,
    "076": MINT_LIBRARY,
    "083": MINT_LIBRARY,
  },
  keyChecks: {
    compliance_pk: COMPLIANCE_KEY,
    payee_ak: PAYEE_KEY,
    payee_view: VIEW_KEY,
  },
  stored: { rules: 3, edges: 8 },
  budget: budgets.templates[0],
});
