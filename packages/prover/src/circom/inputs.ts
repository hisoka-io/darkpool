import { TREE_DEPTH } from "@hisoka/wallets";
import {
  type AffinePoint,
  FR_MODULUS,
  type Note,
  RULE_WORDS,
  assertValidKey,
  eighthPoint,
  scalarWord,
} from "@hisoka/wallets/note";
import {
  KS_DEPTH,
  type KeystoreLeaf,
  type KeystoreOp,
  assertSlot,
  assertU64,
} from "@hisoka/wallets/keystore";
import type {
  DepositWitness,
  InputWitness,
  JoinWitness,
  PaymentOutputWitness,
  PostingWitness,
  SelfOutputWitness,
  SpendContextWitness,
  SpenderWitness,
  SpendKeystoreWitness,
  SplitWitness,
  TransferWitness,
  WithdrawWitness,
} from "@hisoka/wallets/tx";
import { ProofInputError } from "../errors.js";
import type { SwapSideInputs } from "../provers/kage/types.js";
import type { CircomInput } from "./witness.js";

const U128_MAX = (1n << 128n) - 1n;

type Pair = readonly [bigint, bigint];

// The curve's identity [1, 0], the eighth point of a key no constraint reads.
const IDENTITY: Pair = [1n, 0n];
const NO_KEY: AffinePoint = { x: 0n, y: 0n };

// Messages name the input and never carry its value: a witness holds spending scalars.
function field(circuit: string, name: string, v: bigint): bigint {
  if (v < 0n) throw new ProofInputError(circuit, `${name} is negative`);
  if (v >= FR_MODULUS)
    throw new ProofInputError(circuit, `${name} is not below the field order`);
  return v;
}

function fields(
  circuit: string,
  name: string,
  words: readonly bigint[],
  length: number,
  what: string,
): bigint[] {
  if (words.length !== length)
    throw new ProofInputError(
      circuit,
      `${name} has ${words.length} ${what}, the circuit takes ${length}`,
    );
  return words.map((w, i) => field(circuit, `${name} ${what} ${i}`, w));
}

function u128(circuit: string, name: string, v: bigint): bigint {
  if (v < 0n || v > U128_MAX)
    throw new ProofInputError(circuit, `${name} does not fit in u128`);
  return v;
}

function u64(circuit: string, name: string, v: bigint): bigint {
  try {
    assertU64(name, v);
  } catch {
    throw new ProofInputError(circuit, `${name} does not fit in u64`);
  }
  return v;
}

function slot(circuit: string, v: bigint): bigint {
  try {
    assertSlot(v);
  } catch {
    throw new ProofInputError(
      circuit,
      `slot is outside the depth-${KS_DEPTH} keystore tree`,
    );
  }
  return v;
}

const flag = (b: boolean): bigint => (b ? 1n : 0n);

function point(circuit: string, name: string, p: AffinePoint): Pair {
  return [field(circuit, `${name}.x`, p.x), field(circuit, `${name}.y`, p.y)];
}

const KEY_RULE =
  "is not a key: it must lie on the curve, have prime order and differ from the identity";

/** P and its eighth point Q, 8Q = P: how a circuit proves a key to have prime order. */
function keyWitness(
  circuit: string,
  name: string,
  p: AffinePoint,
): { point: Pair; eighth: Pair } {
  let q: AffinePoint;
  try {
    q = eighthPoint(p);
  } catch {
    throw new ProofInputError(circuit, `${name} ${KEY_RULE}`);
  }
  return { point: [p.x, p.y], eighth: [q.x, q.y] };
}

function key(circuit: string, name: string, p: AffinePoint): CircomInput {
  const w = keyWitness(circuit, name, p);
  return { [name]: w.point, [`${name}_eighth`]: w.eighth };
}

/** A key only a key address has: an account address passes a placeholder, whose eighth point is the identity. */
function gatedKey(
  circuit: string,
  name: string,
  used: boolean,
  p: AffinePoint,
): CircomInput {
  if (used) return key(circuit, name, p);
  return { [name]: point(circuit, name, p), [`${name}_eighth`]: IDENTITY };
}

/** A scalar as the 252 bits of its word u, s = 2^251 + 1 + u mod the subgroup order. */
function scalar(circuit: string, name: string, s: bigint): CircomInput {
  return { [`${name}_bits`]: scalarWord(field(circuit, name, s)).bits };
}

/** note_version, asset_id, note_type, conditions_hash, value, owner, psi, parents, c_mint_x. */
function noteWords(circuit: string, name: string, n: Note): bigint[] {
  return [
    field(circuit, `${name} note_version`, n.noteVersion),
    field(circuit, `${name} asset_id`, n.assetId),
    field(circuit, `${name} note_type`, n.noteType),
    field(circuit, `${name} conditions_hash`, n.conditionsHash),
    u128(circuit, `${name} value`, n.value),
    field(circuit, `${name} owner`, n.owner),
    field(circuit, `${name} psi`, n.psi),
    field(circuit, `${name} parents`, n.parents),
    field(circuit, `${name} c_mint_x`, n.cMintX),
  ];
}

/** account_id, version, spend_commit, recovery_commit, pending_commit, pending_eta. */
function leafWords(circuit: string, l: KeystoreLeaf): bigint[] {
  return [
    field(circuit, "leaf account_id", l.accountId),
    field(circuit, "leaf version", l.version),
    field(circuit, "leaf spend_commit", l.spendCommit),
    field(circuit, "leaf recovery_commit", l.recoveryCommit),
    field(circuit, "leaf pending_commit", l.pendingCommit),
    u64(circuit, "leaf pending_eta", l.pendingEta),
  ];
}

function compliance(circuit: string, c: AffinePoint): CircomInput {
  const { point, eighth } = keyWitness(circuit, "compliance_pk", c);
  return {
    compliance_pubkey_x_in: point[0],
    compliance_pubkey_y_in: point[1],
    compliance_pk_eighth: eighth,
  };
}

function context(circuit: string, c: SpendContextWitness): CircomInput {
  return {
    bound_params_hash_in: field(
      circuit,
      "bound_params_hash",
      c.boundParamsHash,
    ),
    time_word_in: u128(circuit, "time_word", c.timeWord),
    ks_root_in: field(circuit, "ks_root", c.ksRoot),
    hook_root_in: field(circuit, "hook_root", c.hookRoot),
    ...compliance(circuit, c.compliancePk),
  };
}

function keystore(circuit: string, k: SpendKeystoreWitness): CircomInput {
  return {
    keystore_is_account: flag(k.isAccount),
    keystore_slot: slot(circuit, k.slot),
    keystore_acc_secret: field(circuit, "acc_secret", k.accSecret),
    keystore_blind: field(circuit, "keystore blind", k.blind),
    keystore_leaf: leafWords(circuit, k.leaf),
    keystore_path: fields(
      circuit,
      "keystore path",
      k.path,
      KS_DEPTH,
      "siblings",
    ),
  };
}

function spender(circuit: string, s: SpenderWitness): CircomInput {
  return {
    ...key(circuit, "ak", s.ak),
    ...scalar(circuit, "nk", s.nk),
    owner_tag: field(circuit, "owner_tag", s.ownerTag),
    ...keystore(circuit, s.keystore),
    ...key(circuit, "c_mint", s.cMint),
    sig_r: point(circuit, "sig_r", s.signature.r),
    ...scalar(circuit, "sig_z", s.signature.z),
  };
}

function treePath(circuit: string, name: string, path: readonly bigint[]) {
  return fields(circuit, `${name} path`, path, TREE_DEPTH, "siblings");
}

function selfOutput(
  circuit: string,
  names: { note: string; eph: string; blind: string },
  o: SelfOutputWitness,
): CircomInput {
  return {
    [names.note]: noteWords(circuit, names.note, o.note),
    ...scalar(circuit, names.eph, o.eph),
    [names.blind]: field(circuit, names.blind, o.blind),
  };
}

const CHANGE = {
  note: "change_note",
  eph: "change_eph",
  blind: "change_blind",
} as const;

function payee(
  circuit: string,
  p: Omit<PaymentOutputWitness, "memo">,
): CircomInput {
  return {
    payee_is_account: flag(p.payeeIsAccount),
    ...gatedKey(circuit, "payee_ak", !p.payeeIsAccount, p.payeeAk),
    payee_handle: field(circuit, "payee_handle", p.payeeHandle),
    payee_nk_x: field(circuit, "payee_nk_x", p.payeeNkX),
    payee_owner_tag: field(circuit, "payee_owner_tag", p.payeeOwnerTag),
    ...key(circuit, "payee_view", p.payeeView),
  };
}

function ruleWords(circuit: string, words: readonly bigint[]): CircomInput {
  return { rule_words: fields(circuit, "rule", words, RULE_WORDS, "words") };
}

function mint(
  circuit: string,
  i: DepositWitness | PostingWitness,
): CircomInput {
  return {
    bound_params_hash_in: field(
      circuit,
      "bound_params_hash",
      i.boundParamsHash,
    ),
    ...compliance(circuit, i.compliancePk),
    note: noteWords(circuit, "note", i.note),
    is_account: flag(i.isAccount),
    ...gatedKey(circuit, "ak", !i.isAccount, i.ak),
    handle: field(circuit, "handle", i.handle),
    ...key(circuit, "nk_pub", i.nkPub),
    owner_tag: field(circuit, "owner_tag", i.ownerTag),
    ...scalar(circuit, "eph", i.eph),
  };
}

function withdrawal(circuit: string, i: WithdrawWitness): CircomInput {
  return {
    ...context(circuit, i.context),
    recipient_in: field(circuit, "recipient", i.recipient),
    withdraw_value_in: u128(circuit, "withdraw_value", i.withdrawValue),
    ...spender(circuit, i.spender),
    ...oldNote(circuit, i.input),
    ...selfOutput(circuit, CHANGE, i.change),
  };
}

function oldNote(circuit: string, n: InputWitness): CircomInput {
  return {
    old_note: noteWords(circuit, "old_note", n.note),
    old_note_index: field(circuit, "old_note_index", n.index),
    old_note_path: treePath(circuit, "old_note", n.path),
  };
}

export const depositInputs = (i: DepositWitness): CircomInput =>
  mint("deposit", i);

/** A deposit's words over a partial note: asset and value are zero. */
export const postingInputs = (i: PostingWitness): CircomInput =>
  mint("posting", i);

export const withdrawInputs = (i: WithdrawWitness): CircomInput =>
  withdrawal("withdraw", i);

/** `words` are the rule's eight words, its conditions_hash being `ruleHash(kind, words)`. */
export const ruleDepositInputs = (
  i: DepositWitness,
  words: readonly bigint[],
): CircomInput => ({
  ...mint("rule_deposit", i),
  ...ruleWords("rule_deposit", words),
});

export const ruleWithdrawInputs = (
  i: WithdrawWitness,
  words: readonly bigint[],
): CircomInput => ({
  ...withdrawal("rule_withdraw", i),
  ...ruleWords("rule_withdraw", words),
});

export function transferInputs(i: TransferWitness): CircomInput {
  const name = "transfer";
  const p = i.payment;
  return {
    ...context(name, i.context),
    ...spender(name, i.spender),
    ...oldNote(name, i.input),
    ...payee(name, p),
    payment_note: noteWords(name, "payment_note", p.note),
    ...scalar(name, "payment_eph", p.eph),
    memo: fields(name, "memo", p.memo, 2, "words"),
    ...selfOutput(name, CHANGE, i.change),
  };
}

export function splitInputs(i: SplitWitness): CircomInput {
  const name = "split";
  const [first, second] = i.outputs;
  return {
    ...context(name, i.context),
    ...spender(name, i.spender),
    note_in: noteWords(name, "note_in", i.input.note),
    index_in: field(name, "index_in", i.input.index),
    path_in: treePath(name, "note_in", i.input.path),
    ...selfOutput(
      name,
      { note: "note_out_1", eph: "eph_1", blind: "blind_1" },
      first,
    ),
    ...selfOutput(
      name,
      { note: "note_out_2", eph: "eph_2", blind: "blind_2" },
      second,
    ),
  };
}

export function joinInputs(i: JoinWitness): CircomInput {
  const name = "join";
  const [a, b] = i.inputs;
  if (a.index >= b.index)
    throw new ProofInputError(
      name,
      "inputs must be strictly index-ordered; pass the lower leaf index first",
    );
  return {
    ...context(name, i.context),
    ...spender(name, i.spender),
    note_a: noteWords(name, "note_a", a.note),
    index_a: field(name, "index_a", a.index),
    path_a: treePath(name, "note_a", a.path),
    note_b: noteWords(name, "note_b", b.note),
    blind_b: field(name, "blind_b", i.blindB),
    index_b: field(name, "index_b", b.index),
    path_b: treePath(name, "note_b", b.path),
    ...selfOutput(
      name,
      { note: "note_out", eph: "eph_out", blind: "blind_out" },
      i.output,
    ),
  };
}

export interface KeystoreRegisterInputs {
  readonly slot: bigint;
  /** Siblings of `slot` in the current tree; the slot itself must be empty. */
  readonly path: readonly bigint[];
  readonly accSecret: bigint;
  readonly spendKey: AffinePoint;
  readonly recoveryKey?: AffinePoint;
}

export function keystoreRegisterInputs(i: KeystoreRegisterInputs): CircomInput {
  const name = "keystore_register";
  return {
    slot_in: slot(name, i.slot),
    path: fields(name, "path", i.path, KS_DEPTH, "siblings"),
    acc_secret: field(name, "acc_secret", i.accSecret),
    spend_key: hashedKey(name, "spend_key", i.spendKey),
    has_recovery: flag(i.recoveryKey !== undefined),
    recovery_key:
      i.recoveryKey === undefined
        ? point(name, "recovery_key", NO_KEY)
        : hashedKey(name, "recovery_key", i.recoveryKey),
  };
}

// The circuit only hashes these keys, so a bad one would register and then never sign.
function hashedKey(circuit: string, name: string, p: AffinePoint): Pair {
  try {
    assertValidKey(p, name);
  } catch {
    throw new ProofInputError(circuit, `${name} ${KEY_RULE}`);
  }
  return [p.x, p.y];
}

export interface KeystoreRotateInputs {
  readonly chainId: bigint;
  readonly slot: bigint;
  /** Within NOW_TOLERANCE of the block that includes the proof. */
  readonly now: bigint;
  readonly op: KeystoreOp;
  readonly path: readonly bigint[];
  /** The account's current leaf, opened from its last LeafWritten event plus its account id. */
  readonly leaf: KeystoreLeaf;
  readonly signer: AffinePoint;
  /** Over actionMessage(chainId, op, slot, leafHash(leaf), leafHash(nextLeaf(op, leaf, now, newCommit))). */
  readonly signature: { readonly r: AffinePoint; readonly z: bigint };
  readonly newCommit: bigint;
}

export function keystoreRotateInputs(i: KeystoreRotateInputs): CircomInput {
  const name = "keystore_rotate";
  return {
    chain_id_in: field(name, "chain_id", i.chainId),
    slot_in: slot(name, i.slot),
    now_in: u64(name, "now", i.now),
    op_in: BigInt(i.op),
    path: fields(name, "path", i.path, KS_DEPTH, "siblings"),
    leaf: leafWords(name, i.leaf),
    ...key(name, "signer", i.signer),
    sig_r: point(name, "sig_r", i.signature.r),
    ...scalar(name, "sig_z", i.signature.z),
    new_commit: field(name, "new_commit", i.newCommit),
  };
}

export function swapSideInputs(i: SwapSideInputs): CircomInput {
  const name = "kage_side";
  const { spend } = i;
  // A leg hides its asset and amount only behind the salt: zero leaves listed assets and round amounts to a guess.
  if (i.salt === 0n)
    throw new ProofInputError(
      name,
      "salt is zero; draw a fresh random salt for every order",
    );
  return {
    ...context(name, i.context),
    partner_in: field(name, "partner", i.partner),
    ...spender(name, spend),
    note_in: noteWords(name, "note_in", spend.noteIn),
    index_in: field(name, "index_in", spend.index),
    path_in: treePath(name, "note_in", spend.path),
    give_value: u128(name, "give_value", i.giveValue),
    salt: field(name, "salt", i.salt),
    ...selfOutput(name, CHANGE, i.change),
    ...selfOutput(
      name,
      {
        note: "received_note",
        eph: "received_eph",
        blind: "received_blind",
      },
      i.received,
    ),
    fee_note: noteWords(name, "fee_note", i.fee.note),
    ...scalar(name, "fee_eph", i.fee.eph),
    ...payee(name, i.fee),
  };
}

export const complianceKeyInputs = (c: AffinePoint): CircomInput =>
  compliance("compliance_key", c);
