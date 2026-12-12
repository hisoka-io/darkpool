/**
 * A party's side of a Kage settlement, built from the wallet's own keys so a seed-only restore rebuilds it: both of
 * the party's self outputs under its own `tau_int` (keyed by the nullifier of the note it spends) at their places in
 * the settle statement, and its solver fee under its own `tau_out` at the fee's place, with the sender record that
 * names the fee's payee. Each party derives its words from its own nullifier, so the two parties of one settlement
 * never share a stream, and a wallet that is both parties (or the solver too) finds each side under its own input.
 * The maker's settle proof mints every one of the six notes; the taker hands the maker its fee note's ephemeral with
 * its order, so the fee the maker mints is the one the taker's record names.
 */
import {
  cekFor,
  encryptWords,
  selfPlaintext,
  wrapCek,
} from "../note/cipher.js";
import { type AffinePoint, fixedBase, pointFromX } from "../note/grumpkin.js";
import {
  NOTE_TYPE_SINGLE,
  NOTE_VERSION,
  noteLeaf,
  PARENTS_HIDDEN,
  psiFromCek,
} from "../note/note.js";
import type { SenderRecord } from "../note/record.js";
import type { FullViewingKey } from "../keys/account.js";
import {
  type PaymentAddress,
  addressOwner,
  assertPayable,
} from "../keys/address.js";
import { paymentEphemeral, transactionSecrets } from "../keys/ephemeral.js";
import { writeSenderRecord } from "../keys/sent.js";
import {
  type MintedOutput,
  type MintedPayment,
  type NoteHolder,
  OutputError,
  type OutputValue,
  type OwnedNote,
  selfOutputOf,
} from "./outputs.js";

/** The statement positions of each party's notes (kage_lib settle: taker change, taker received, maker received,
 *  maker change, taker fee, maker fee). */
export const SETTLE_POSITIONS = {
  taker: { change: 0n, received: 1n, fee: 4n },
  maker: { received: 2n, change: 3n, fee: 5n },
} as const;

export type SettleRole = keyof typeof SETTLE_POSITIONS;

/** A solver fee note: an unmemoed payment, five words under the leaf-keyed stream, its CEK wrapped to the payee. */
export async function mintFeeOutput(
  eph: bigint,
  compliance: AffinePoint,
  payee: PaymentAddress,
  amount: OutputValue,
): Promise<MintedPayment> {
  const owner = await addressOwner(payee);
  if (owner === 0n) throw new OutputError("note owner must be non-zero");
  const cek = await cekFor(eph, compliance);
  const note = {
    noteVersion: NOTE_VERSION,
    assetId: amount.assetId,
    noteType: NOTE_TYPE_SINGLE,
    conditionsHash: 0n,
    value: amount.value,
    owner,
    psi: await psiFromCek(cek),
    parents: PARENTS_HIDDEN,
    cMintX: compliance.x,
  };
  const leaf = await noteLeaf(note);
  return {
    eph,
    note,
    leaf,
    ephX: (await fixedBase(eph)).x,
    cek,
    tag: payee.viewX,
    cekWrap: await wrapCek(cek, eph, await pointFromX(payee.viewX)),
    ciphertext: await encryptWords(
      cek,
      { leaf },
      selfPlaintext(note, payee.nkX),
    ),
  };
}

export interface SettleSide {
  readonly role: SettleRole;
  /** The nullifier of the note this party spends: its `tau_int` and `tau_out` are keyed by it. */
  readonly nullifier: bigint;
  readonly change: { output: MintedOutput; holder: NoteHolder };
  readonly received: { output: MintedOutput; holder: NoteHolder };
  readonly fee: MintedPayment;
  /** The record this party signs in its bound hash and the module emits: the fee's payee under its `ovk`. */
  readonly record: SenderRecord;
}

/**
 * One party's notes: `change` in the asset it gives, `received` in the asset it wants (both owned as the circuit's
 * `self_owner` of `spender`), and its fee to `solver`, whose address must name the settling pool's chain and pool and
 * be unexpired at `at.now`.
 */
export async function settleSide(args: {
  fvk: FullViewingKey;
  role: SettleRole;
  nullifier: bigint;
  spender: OwnedNote;
  compliance: AffinePoint;
  parents: bigint;
  change: OutputValue;
  received: OutputValue;
  solver: PaymentAddress;
  fee: OutputValue;
  at: { chainId: bigint; pool: string; now: bigint };
}): Promise<SettleSide> {
  assertPayable(args.solver, args.at.chainId, args.at.pool, args.at.now);
  const at = SETTLE_POSITIONS[args.role];
  const self = (position: bigint, amount: OutputValue) =>
    selfOutputOf(
      args.fvk,
      args.nullifier,
      position,
      args.spender,
      args.compliance,
      args.parents,
      amount,
    );
  const tx = await transactionSecrets(args.fvk, args.nullifier);
  const fee = await mintFeeOutput(
    await paymentEphemeral(tx, at.fee, args.solver.viewX),
    args.compliance,
    args.solver,
    args.fee,
  );
  return {
    role: args.role,
    nullifier: args.nullifier,
    change: await self(at.change, args.change),
    received: await self(at.received, args.received),
    fee,
    record: await writeSenderRecord(
      args.fvk,
      {
        kind: "spend",
        firstNullifier: args.nullifier,
        firstOutputLeaf: fee.leaf,
      },
      { leaf: fee.leaf, payeeViewX: args.solver.viewX },
    ),
  };
}
