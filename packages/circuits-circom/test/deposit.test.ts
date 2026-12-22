// SPDX-License-Identifier: Apache-2.0
import budgets from "./budgets/deposit.json";
import { entrySuite } from "./entry_cases";

const COMPLIANCE_KEY = ["SubgroupPoint"];
const NULLIFIER_KEY = ["SubgroupPoint"];
const AUTHORITY_KEY = ["GatedSubgroupPoint", "AddressOwner"];
const MINT = ["MintChecks", "MintLeaf", "MintSelf"];

entrySuite({
  file: "deposit",
  template: "Deposit",
  words: [
    "bound_params_hash",
    "compliance_pubkey_x",
    "compliance_pubkey_y",
    "leaf",
    "eph_x",
    "value",
    "asset_id",
    ...[0, 1, 2, 3, 4].map((i) => `ct[${i}]`),
  ],
  unread: ["bound_params_hash"],
  accountOnly: [],
  refusedIn: {
    "050": COMPLIANCE_KEY,
    "071": COMPLIANCE_KEY,
    "078": COMPLIANCE_KEY,
    "085": COMPLIANCE_KEY,
    "061": ["NotIdentity", ...MINT],
    "064": ["NotIdentity", ...NULLIFIER_KEY],
    "066": AUTHORITY_KEY,
    "073": AUTHORITY_KEY,
    "080": AUTHORITY_KEY,
    "067": NULLIFIER_KEY,
    "074": NULLIFIER_KEY,
    "081": NULLIFIER_KEY,
    compliance_key: COMPLIANCE_KEY,
    owner: [],
    account_owner: [],
    parents: [],
    rule: MINT,
    wide_value: ["Bits", "Range", "MintLeaf", "MintSelf"],
  },
  unplanted: {
    "050":
      "the model multiplies by eph, the circuit by 2^251 + 1 + its word: compliance_key is this fault with the circuit's multiple",
    "071": "as 050",
    "078": "as 050",
    "085": "as 050",
  },
  keyChecks: {
    compliance_pk: COMPLIANCE_KEY,
    nk_pub: NULLIFIER_KEY,
    ak: AUTHORITY_KEY,
  },
  stored: { rules: 3, edges: 6 },
  budget: budgets.templates[0],
});
