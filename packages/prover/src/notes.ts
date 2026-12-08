import type { InputMap } from "@noir-lang/noir_js";
import { TREE_DEPTH } from "@hisoka/wallets";
import type { Note } from "@hisoka/wallets/note";
import {
  KS_DEPTH,
  assertSlot,
  assertU64,
  type KeystoreLeaf,
} from "@hisoka/wallets/keystore";
import { generateProof } from "./prover-base.js";
import { circuit as depositCircuit } from "./generated/deposit_circuit.js";
import { circuit as withdrawCircuit } from "./generated/withdraw_circuit.js";
import { circuit as transferCircuit } from "./generated/transfer_circuit.js";
import { circuit as splitCircuit } from "./generated/split_circuit.js";
import { circuit as joinCircuit } from "./generated/join_circuit.js";
import { ProofInputError } from "./errors.js";
import type { ProofData } from "./types.js";
import type { GrumpkinPoint } from "./keystore.js";

const U128_MAX = (1n << 128n) - 1n;

/** The keystore half of a spend witness. A key owner passes `KEY_OWNER_KEYSTORE`. */
export interface SpendKeystore {
  readonly isAccount: boolean;
  readonly slot: bigint;
  readonly accSecret: bigint;
  /** Blind of the input's handle. */
  readonly blind: bigint;
  readonly leaf: KeystoreLeaf;
  readonly path: readonly bigint[];
}

const EMPTY_LEAF: KeystoreLeaf = {
  accountId: 0n,
  version: 0n,
  spendCommit: 0n,
  recoveryCommit: 0n,
  pendingCommit: 0n,
  pendingEta: 0n,
};

/** A key owner's keystore witness: every word zero, which the circuit skips. */
export const KEY_OWNER_KEYSTORE: SpendKeystore = {
  isAccount: false,
  slot: 0n,
  accSecret: 0n,
  blind: 0n,
  leaf: EMPTY_LEAF,
  path: Array.from({ length: KS_DEPTH }, () => 0n),
};

/** The words every spend statement opens with, in statement order. */
export interface SpendContext {
  readonly boundParamsHash: bigint;
  readonly timeWord: bigint;
  readonly ksRoot: bigint;
  readonly hookRoot: bigint;
  readonly compliancePk: GrumpkinPoint;
}

/** The spender: authority key, the input address's nullifier scalar, the keystore witness and the signature. */
export interface Spender {
  readonly ak: GrumpkinPoint;
  readonly nk: bigint;
  readonly keystore: SpendKeystore;
  /** The compliance key every input was minted under. */
  readonly cMint: GrumpkinPoint;
  readonly signature: { readonly r: GrumpkinPoint; readonly z: bigint };
}

export interface SpendInput {
  readonly note: Note;
  readonly index: bigint;
  readonly path: readonly bigint[];
}

export interface SelfOutput {
  readonly note: Note;
  readonly eph: bigint;
  /** Handle blind of an account-owned output; ignored for a key owner. */
  readonly blind: bigint;
}

export interface DepositInputs {
  readonly boundParamsHash: bigint;
  readonly compliancePk: GrumpkinPoint;
  readonly note: Note;
  readonly isAccount: boolean;
  /** Read only for a key address. */
  readonly ak: GrumpkinPoint;
  /** Read only for an account address. */
  readonly handle: bigint;
  readonly nkPub: GrumpkinPoint;
  readonly eph: bigint;
}

export interface WithdrawInputs {
  readonly context: SpendContext;
  readonly recipient: bigint;
  readonly withdrawValue: bigint;
  readonly spender: Spender;
  readonly input: SpendInput;
  readonly change: SelfOutput;
}

export interface PaymentOutput {
  readonly note: Note;
  readonly eph: bigint;
  readonly payeeIsAccount: boolean;
  readonly payeeAk: GrumpkinPoint;
  readonly payeeHandle: bigint;
  readonly payeeNkX: bigint;
  readonly payeeView: GrumpkinPoint;
  readonly memo: readonly [bigint, bigint];
}

export interface TransferInputs {
  readonly context: SpendContext;
  readonly spender: Spender;
  readonly input: SpendInput;
  readonly payment: PaymentOutput;
  readonly change: SelfOutput;
}

export interface SplitInputs {
  readonly context: SpendContext;
  readonly spender: Spender;
  readonly input: SpendInput;
  readonly outputs: readonly [SelfOutput, SelfOutput];
}

export interface JoinInputs {
  readonly context: SpendContext;
  readonly spender: Spender;
  /** Strictly index-ordered: `inputs[0].index < inputs[1].index`. */
  readonly inputs: readonly [SpendInput, SpendInput];
  /** Handle blind of the second input (an account owner may hold the two under different handles). */
  readonly blindB: bigint;
  readonly output: SelfOutput;
}

function field(circuit: string, name: string, v: bigint): string {
  if (v < 0n) throw new ProofInputError(circuit, `${name} is negative (${v})`);
  return v.toString();
}

function point(p: GrumpkinPoint): { x: string; y: string } {
  return { x: p.x.toString(), y: p.y.toString() };
}

function noteInput(circuit: string, role: string, n: Note): InputMap {
  if (n.value < 0n || n.value > U128_MAX)
    throw new ProofInputError(
      circuit,
      `${role} value ${n.value} does not fit in u128`,
    );
  return {
    note_version: field(circuit, `${role} note_version`, n.noteVersion),
    asset_id: field(circuit, `${role} asset_id`, n.assetId),
    note_type: field(circuit, `${role} note_type`, n.noteType),
    conditions_hash: field(
      circuit,
      `${role} conditions_hash`,
      n.conditionsHash,
    ),
    value: n.value.toString(),
    owner: field(circuit, `${role} owner`, n.owner),
    psi: field(circuit, `${role} psi`, n.psi),
    parents: field(circuit, `${role} parents`, n.parents),
    c_mint_x: field(circuit, `${role} c_mint_x`, n.cMintX),
  };
}

function treePath(
  circuit: string,
  role: string,
  path: readonly bigint[],
): string[] {
  if (path.length !== TREE_DEPTH)
    throw new ProofInputError(
      circuit,
      `${role} path has ${path.length} siblings, want ${TREE_DEPTH}`,
    );
  return path.map((s, i) => field(circuit, `${role} sibling ${i}`, s));
}

function keystoreInput(circuit: string, ks: SpendKeystore): InputMap {
  if (ks.path.length !== KS_DEPTH)
    throw new ProofInputError(
      circuit,
      `keystore path has ${ks.path.length} siblings, want ${KS_DEPTH}`,
    );
  try {
    assertSlot(ks.slot);
    assertU64("pending_eta", ks.leaf.pendingEta);
  } catch (err) {
    throw new ProofInputError(
      circuit,
      err instanceof Error ? err.message : String(err),
    );
  }
  const l = ks.leaf;
  return {
    is_account: ks.isAccount,
    slot: ks.slot.toString(),
    acc_secret: field(circuit, "acc_secret", ks.accSecret),
    blind: field(circuit, "keystore blind", ks.blind),
    leaf: {
      account_id: field(circuit, "leaf account_id", l.accountId),
      version: field(circuit, "leaf version", l.version),
      spend_commit: field(circuit, "leaf spend_commit", l.spendCommit),
      recovery_commit: field(circuit, "leaf recovery_commit", l.recoveryCommit),
      pending_commit: field(circuit, "leaf pending_commit", l.pendingCommit),
      pending_eta: l.pendingEta.toString(),
    },
    path: ks.path.map((s, i) => field(circuit, `keystore sibling ${i}`, s)),
  };
}

function contextInput(circuit: string, c: SpendContext): InputMap {
  return {
    bound_params_hash: field(circuit, "bound_params_hash", c.boundParamsHash),
    time_word: field(circuit, "time_word", c.timeWord),
    ks_root: field(circuit, "ks_root", c.ksRoot),
    hook_root: field(circuit, "hook_root", c.hookRoot),
    compliance_pubkey_x: c.compliancePk.x.toString(),
    compliance_pubkey_y: c.compliancePk.y.toString(),
  };
}

function spenderInput(circuit: string, s: Spender): InputMap {
  return {
    ak: point(s.ak),
    nk: field(circuit, "nk", s.nk),
    keystore: keystoreInput(circuit, s.keystore),
    c_mint: point(s.cMint),
    sig_r: point(s.signature.r),
    sig_z: field(circuit, "sig_z", s.signature.z),
  };
}

/** The deposit circuit's private and public inputs, also the prefix of a deposit-statement rule circuit's. */
export function depositInputs(i: DepositInputs, name = "deposit"): InputMap {
  return {
    bound_params_hash: field(name, "bound_params_hash", i.boundParamsHash),
    compliance_pubkey_x: i.compliancePk.x.toString(),
    compliance_pubkey_y: i.compliancePk.y.toString(),
    note: noteInput(name, "note", i.note),
    is_account: i.isAccount,
    ak: point(i.ak),
    handle: field(name, "handle", i.handle),
    nk_pub: point(i.nkPub),
    eph: field(name, "eph", i.eph),
  };
}

/** Public inputs: [bound, C.x, C.y, leaf, eph_x, value, asset_id, ciphertext x5]. */
export async function proveDeposit(i: DepositInputs): Promise<ProofData> {
  return generateProof("deposit", depositCircuit, depositInputs(i));
}

/** The withdraw circuit's private and public inputs, also the prefix of a withdraw-statement rule circuit's. */
export function withdrawInputs(i: WithdrawInputs, name = "withdraw"): InputMap {
  if (i.withdrawValue < 0n || i.withdrawValue > U128_MAX)
    throw new ProofInputError(
      name,
      `withdraw value ${i.withdrawValue} does not fit in u128`,
    );
  return {
    ...contextInput(name, i.context),
    recipient: field(name, "recipient", i.recipient),
    withdraw_value: i.withdrawValue.toString(),
    old_note: noteInput(name, "input", i.input.note),
    ...spenderInput(name, i.spender),
    old_note_index: field(name, "input index", i.input.index),
    old_note_path: treePath(name, "input", i.input.path),
    change_note: noteInput(name, "change", i.change.note),
    change_eph: field(name, "change eph", i.change.eph),
    change_blind: field(name, "change blind", i.change.blind),
  };
}

/** Public inputs: spend prefix [0..5], recipient, value, nullifier, root, asset_id, change leaf, eph_x, ciphertext x5. */
export async function proveWithdraw(i: WithdrawInputs): Promise<ProofData> {
  return generateProof("withdraw", withdrawCircuit, withdrawInputs(i));
}

/** Public inputs: spend prefix [0..5], nullifier, root, payment leaf, eph_x, tag, cek_wrap, ciphertext x7, change
 *  leaf, eph_x, ciphertext x5. */
export async function proveTransfer(i: TransferInputs): Promise<ProofData> {
  const name = "transfer";
  const p = i.payment;
  return generateProof(name, transferCircuit, {
    ...contextInput(name, i.context),
    old_note: noteInput(name, "input", i.input.note),
    ...spenderInput(name, i.spender),
    old_note_index: field(name, "input index", i.input.index),
    old_note_path: treePath(name, "input", i.input.path),
    payee_is_account: p.payeeIsAccount,
    payee_ak: point(p.payeeAk),
    payee_handle: field(name, "payee handle", p.payeeHandle),
    payee_nk_x: field(name, "payee nk_x", p.payeeNkX),
    payee_view: point(p.payeeView),
    payment_note: noteInput(name, "payment", p.note),
    payment_eph: field(name, "payment eph", p.eph),
    memo: p.memo.map((m, k) => field(name, `memo ${k}`, m)),
    change_note: noteInput(name, "change", i.change.note),
    change_eph: field(name, "change eph", i.change.eph),
    change_blind: field(name, "change blind", i.change.blind),
  });
}

/** Public inputs: spend prefix [0..5], nullifier, root, out1 leaf, eph_x, ciphertext x5, out2 leaf, eph_x,
 *  ciphertext x5. */
export async function proveSplit(i: SplitInputs): Promise<ProofData> {
  const name = "split";
  const [o1, o2] = i.outputs;
  return generateProof(name, splitCircuit, {
    ...contextInput(name, i.context),
    note_in: noteInput(name, "input", i.input.note),
    ...spenderInput(name, i.spender),
    index_in: field(name, "input index", i.input.index),
    path_in: treePath(name, "input", i.input.path),
    note_out_1: noteInput(name, "output 1", o1.note),
    eph_1: field(name, "output 1 eph", o1.eph),
    blind_1: field(name, "output 1 blind", o1.blind),
    note_out_2: noteInput(name, "output 2", o2.note),
    eph_2: field(name, "output 2 eph", o2.eph),
    blind_2: field(name, "output 2 blind", o2.blind),
  });
}

/** Public inputs: spend prefix [0..5], nullifier a, nullifier b, root, out leaf, eph_x, ciphertext x5. */
export async function proveJoin(i: JoinInputs): Promise<ProofData> {
  const name = "join";
  const [a, b] = i.inputs;
  if (a.index >= b.index)
    throw new ProofInputError(
      name,
      `inputs must be strictly index-ordered, got ${a.index} then ${b.index}`,
    );
  const s = spenderInput(name, i.spender);
  return generateProof(name, joinCircuit, {
    ...contextInput(name, i.context),
    ak: s.ak,
    nk: s.nk,
    keystore: s.keystore,
    c_mint: s.c_mint,
    note_a: noteInput(name, "input a", a.note),
    index_a: field(name, "input a index", a.index),
    path_a: treePath(name, "input a", a.path),
    note_b: noteInput(name, "input b", b.note),
    blind_b: field(name, "input b blind", i.blindB),
    index_b: field(name, "input b index", b.index),
    path_b: treePath(name, "input b", b.path),
    sig_r: s.sig_r,
    sig_z: s.sig_z,
    note_out: noteInput(name, "output", i.output.note),
    eph_out: field(name, "output eph", i.output.eph),
    blind_out: field(name, "output blind", i.output.blind),
  });
}
