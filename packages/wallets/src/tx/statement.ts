/**
 * The public words of each pool statement and of a keystore registration, computed from the wallet's own assembly in
 * the circuits' statement order. A deposit and a registration carry no signature, so the wallet compares a returned
 * proof's words with these before it sends anything; whoever proved it, only the wallet's own statement lands.
 */
import { type KeystoreLeaf, leafHash } from "../keystore/leaf.js";
import { rootFromPath } from "../keystore/tree.js";
import type {
  Assembled,
  AssembledSelfOutput,
  DepositWitness,
  JoinWitness,
  RegistrationWitness,
  SpendContextWitness,
  SplitWitness,
  TransferWitness,
  WithdrawWitness,
} from "./assemble.js";
import type { MintedOutput, MintedPayment } from "./outputs.js";

function spendPrefix(c: SpendContextWitness): bigint[] {
  return [
    c.boundParamsHash,
    c.timeWord,
    c.ksRoot,
    c.hookRoot,
    c.compliancePk.x,
    c.compliancePk.y,
  ];
}

function mintWords(o: MintedOutput): bigint[] {
  return [o.leaf, o.ephX, ...o.ciphertext];
}

/** [bound, C.x, C.y, leaf, eph_x, value, asset_id, ciphertext x5]. */
export function depositStatement(
  a: Pick<Assembled<DepositWitness>, "witness"> & {
    readonly output: Pick<AssembledSelfOutput, "output">;
  },
): bigint[] {
  const { boundParamsHash, compliancePk, note } = a.witness;
  const { leaf, ephX, ciphertext } = a.output.output;
  return [
    boundParamsHash,
    compliancePk.x,
    compliancePk.y,
    leaf,
    ephX,
    note.value,
    note.assetId,
    ...ciphertext,
  ];
}

/** The spend prefix, then [recipient, value, nullifier, root, asset_id], then the change's mint words. `root` is the
 *  note root the action was assembled under, here and in the other spends. */
export function withdrawStatement(
  a: Pick<Assembled<WithdrawWitness>, "witness" | "nullifiers"> & {
    readonly change: Pick<AssembledSelfOutput, "output">;
  },
  root: bigint,
): bigint[] {
  const w = a.witness;
  return [
    ...spendPrefix(w.context),
    w.recipient,
    w.withdrawValue,
    ...a.nullifiers,
    root,
    w.input.note.assetId,
    ...mintWords(a.change.output),
  ];
}

/** The spend prefix, then [nullifier, root], then the payment's [leaf, eph_x, tag, cek_wrap, ciphertext x7] and the
 *  change's mint words. */
export function transferStatement(
  a: Pick<Assembled<TransferWitness>, "witness" | "nullifiers"> & {
    readonly payment: MintedPayment;
    readonly change: Pick<AssembledSelfOutput, "output">;
  },
  root: bigint,
): bigint[] {
  const { leaf, ephX, tag, cekWrap, ciphertext } = a.payment;
  return [
    ...spendPrefix(a.witness.context),
    ...a.nullifiers,
    root,
    leaf,
    ephX,
    tag,
    cekWrap,
    ...ciphertext,
    ...mintWords(a.change.output),
  ];
}

/** The spend prefix, then [nullifier, root], then both outputs' mint words. */
export function splitStatement(
  a: Pick<Assembled<SplitWitness>, "witness" | "nullifiers"> & {
    readonly outputs: readonly [
      Pick<AssembledSelfOutput, "output">,
      Pick<AssembledSelfOutput, "output">,
    ];
  },
  root: bigint,
): bigint[] {
  return [
    ...spendPrefix(a.witness.context),
    ...a.nullifiers,
    root,
    ...mintWords(a.outputs[0].output),
    ...mintWords(a.outputs[1].output),
  ];
}

/** The spend prefix, then [nullifier a, nullifier b, root], then the output's mint words. */
export function joinStatement(
  a: Pick<Assembled<JoinWitness>, "witness" | "nullifiers"> & {
    readonly output: Pick<AssembledSelfOutput, "output">;
  },
  root: bigint,
): bigint[] {
  return [
    ...spendPrefix(a.witness.context),
    ...a.nullifiers,
    root,
    ...mintWords(a.output.output),
  ];
}

/** [slot, old_root, new_root, leaf, spend_commit, recovery_commit] of a registration that writes `leaf` into the empty
 *  slot `w.path` leads to. */
export async function registrationStatement(
  w: Pick<RegistrationWitness, "slot" | "path">,
  leaf: KeystoreLeaf,
): Promise<bigint[]> {
  const written = await leafHash(leaf);
  return [
    w.slot,
    await rootFromPath(0n, w.slot, w.path),
    await rootFromPath(written, w.slot, w.path),
    written,
    leaf.spendCommit,
    leaf.recoveryCommit,
  ];
}
