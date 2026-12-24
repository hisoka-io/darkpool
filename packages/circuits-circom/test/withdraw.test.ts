// SPDX-License-Identifier: Apache-2.0
import budgets from "./budgets/withdraw.json";
import { entrySuite } from "./entry_cases";

const COMPLIANCE_KEY = ["SubgroupPoint"];
const C_MINT = ["SubgroupPoint", "InputKey"];
const AUTHORITY_KEY = ["SubgroupPoint", "Authorize"];
const CHANGE = ["MintLeaf", "MintSelf"];
const TWO_CHECKS =
  "refused twice, by the compliance key check and by the c_mint check: compliance_key and torsion_nullifier take one each";

entrySuite({
  file: "withdraw",
  template: "Withdraw",
  words: [
    "bound_params_hash",
    "time_word",
    "ks_root",
    "hook_root",
    "compliance_pubkey_x",
    "compliance_pubkey_y",
    "recipient",
    "withdraw_value",
    "nullifier",
    "root",
    "asset_id",
    "change_leaf",
    "change_eph_x",
    ...[0, 1, 2, 3, 4].map((i) => `change_ct[${i}]`),
  ],
  unread: ["hook_root", "recipient"],
  accountOnly: ["ks_root"],
  refusedIn: {
    "000": ["Conservation"],
    "001": C_MINT,
    "003": COMPLIANCE_KEY,
    "004": COMPLIANCE_KEY,
    "005": ["Authorize"],
    "006": ["LeanRoot", "OpenInput"],
    "062": ["NotIdentity", "MintChecks", ...CHANGE],
    "063": ["NotIdentity", "Authorize"],
    "065": AUTHORITY_KEY,
    "072": AUTHORITY_KEY,
    "079": AUTHORITY_KEY,
    "070": COMPLIANCE_KEY,
    "077": COMPLIANCE_KEY,
    "084": COMPLIANCE_KEY,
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
    negative_amount: ["Bits", "Range"],
    unsigned_amount: ["SchnorrVerify"],
    unsigned_nullifier: ["SchnorrVerify"],
    unsigned_change: ["SchnorrVerify"],
    detached_nullifier: ["SchnorrVerify"],
    ephemeral_nullifier: ["SchnorrVerify"],
    wide_input: ["Bits", "Range", "OpenInput"],
    input_version: ["OpenInput"],
    input_version_next: ["OpenInput"],
    wide_time_word: ["Bits", "TimeWord", "Authorize"],
    wide_slot: ["Bits", "Authorize"],
    wide_eta: ["Bits", "Range", "KsLiveSpendCommit", "Authorize"],
    unsigned_asset: ["SchnorrVerify"],
  },
  unplanted: {
    "001":
      "refused twice, by the c_mint check and by the note's c_mint_x: torsion_nullifier puts that x in the note",
    "003": TWO_CHECKS,
    "004": TWO_CHECKS,
    "070": TWO_CHECKS,
    "077": TWO_CHECKS,
    "084": TWO_CHECKS,
  },
  keyChecks: {
    compliance_pk: COMPLIANCE_KEY,
    ak: AUTHORITY_KEY,
    c_mint: C_MINT,
  },
  stored: { rules: 11, edges: 12 },
  budget: budgets.templates[0],
});
