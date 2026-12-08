/**
 * The pool's public history as a wallet reads it: one row per action with its nullifiers, its outputs in statement
 * order and its sender record, the compliance key announcements and the keystore's leaf events. Everything here is
 * public chain data; a restore reads nothing else besides the seed.
 */
import { getAddress } from "ethers";
import { PAYMENT_WORDS, SELF_WORDS } from "../note/cipher.js";
import { FR_MODULUS } from "../note/grumpkin.js";
import type { SenderRecord } from "../note/record.js";
import type { ComplianceKeyEpoch } from "./complianceKeys.js";

export class PoolHistoryError extends Error {
  constructor(message: string) {
    super(`pool history: ${message}`);
    this.name = "PoolHistoryError";
  }
}

export type PoolCircuit =
  | "deposit"
  | "withdraw"
  | "transfer"
  | "split"
  | "join";

/** A self output (`NewNote`): position is its place in the circuit's statement. */
export interface SelfOutputRow {
  readonly kind: "self";
  readonly position: bigint;
  readonly leafIndex: bigint;
  readonly leaf: bigint;
  readonly ephX: bigint;
  readonly ciphertext: readonly bigint[];
}

/** A payment output (`NewPrivateMemo`), tagged with the payee address's `V_d.x`. */
export interface PaymentOutputRow {
  readonly kind: "payment";
  readonly position: bigint;
  readonly leafIndex: bigint;
  readonly leaf: bigint;
  readonly tag: bigint;
  readonly ephX: bigint;
  readonly cekWrap: bigint;
  readonly ciphertext: readonly bigint[];
}

export type OutputRow = SelfOutputRow | PaymentOutputRow;

export interface PoolActionRow {
  readonly circuit: PoolCircuit;
  /** In statement order: the first is the action's anchor. */
  readonly nullifiers: readonly bigint[];
  readonly outputs: readonly OutputRow[];
  readonly record: SenderRecord;
}

/** The pool seeds a genesis leaf at index 0 (`newSeededTree`), so the first output of the first action is leaf 1. */
export const FIRST_NOTE_INDEX = 1n;

/** Keystore.sol `OP_REGISTER`; ops 0 to 3 are the rotate circuit's (`KeystoreOp`). */
export const KEYSTORE_OP_REGISTER = 4;

/** Keystore.sol `LeafWritten`: the leaf and its preimage words, so a wallet can recognise its own registration. */
export interface KeystoreLeafWritten {
  readonly slot: bigint;
  readonly op: number;
  readonly leaf: bigint;
  readonly version: bigint;
  readonly spendCommit: bigint;
  readonly recoveryCommit: bigint;
  readonly pendingCommit: bigint;
  readonly pendingEta: bigint;
  readonly newRoot: bigint;
}

export interface PoolHistory {
  readonly chainId: bigint;
  readonly complianceKeys: readonly ComplianceKeyEpoch[];
  readonly actions: readonly PoolActionRow[];
  readonly keystore: {
    readonly address: string;
    /** The keystore's `currentRoot` at the history's last block. The events must replay to it, so a history cut
     *  short at the tail (the newest registrations missing) fails the restore instead of restoring without them. */
    readonly root: bigint;
    readonly events: readonly KeystoreLeafWritten[];
  };
}

// The outputs each circuit publishes, in statement order (transfer: payment 0, change 1).
const SHAPE: Record<
  PoolCircuit,
  { inputs: number; outputs: OutputRow["kind"][] }
> = {
  deposit: { inputs: 0, outputs: ["self"] },
  withdraw: { inputs: 1, outputs: ["self"] },
  transfer: { inputs: 1, outputs: ["payment", "self"] },
  split: { inputs: 1, outputs: ["self", "self"] },
  join: { inputs: 2, outputs: ["self"] },
};

function field(where: string, v: bigint): void {
  if (v < 0n || v >= FR_MODULUS)
    throw new PoolHistoryError(
      `${where} 0x${v.toString(16)} is not a canonical field element`,
    );
}

/**
 * Checks what a restore relies on: each action has its circuit's shape, every word is canonical, and leaf indexes
 * run from `FIRST_NOTE_INDEX` up by one across the whole history, so no output is missing and none is out of order.
 */
export function assertPoolHistory(history: PoolHistory): void {
  let nextLeaf = FIRST_NOTE_INDEX;
  history.actions.forEach((a, i) => {
    const shape = SHAPE[a.circuit];
    if (shape === undefined)
      throw new PoolHistoryError(
        `action ${i}: unknown circuit ${String(a.circuit)}`,
      );
    if (a.nullifiers.length !== shape.inputs)
      throw new PoolHistoryError(
        `action ${i} (${a.circuit}) has ${a.nullifiers.length} nullifiers, the circuit spends ${shape.inputs}`,
      );
    if (a.outputs.length !== shape.outputs.length)
      throw new PoolHistoryError(
        `action ${i} (${a.circuit}) has ${a.outputs.length} outputs, the circuit mints ${shape.outputs.length}`,
      );
    a.nullifiers.forEach((n, j) => field(`action ${i} nullifier ${j}`, n));
    a.record.forEach((h, j) => field(`action ${i} record half ${j}`, h));
    a.outputs.forEach((o, j) => {
      const where = `action ${i} output ${j}`;
      if (o.kind !== shape.outputs[j] || o.position !== BigInt(j))
        throw new PoolHistoryError(
          `${where} is a ${o.kind} output at position ${o.position}; ${a.circuit} mints a ${shape.outputs[j]} output at position ${j}`,
        );
      if (o.leafIndex !== nextLeaf)
        throw new PoolHistoryError(
          `${where} has leaf index ${o.leafIndex}, expected ${nextLeaf}: an output is missing or out of order`,
        );
      nextLeaf++;
      const words = o.kind === "self" ? SELF_WORDS : PAYMENT_WORDS;
      if (o.ciphertext.length !== words)
        throw new PoolHistoryError(
          `${where} carries ${o.ciphertext.length} words, not ${words}`,
        );
      [o.leaf, o.ephX, ...o.ciphertext].forEach((w) => field(where, w));
      if (o.kind === "payment")
        [o.tag, o.cekWrap].forEach((w) => field(where, w));
    });
  });
  field("keystore root", history.keystore.root);
  history.keystore.events.forEach((e, i) => {
    if (!Number.isInteger(e.op) || e.op < 0 || e.op > KEYSTORE_OP_REGISTER)
      throw new PoolHistoryError(`keystore event ${i} has op ${e.op}`);
    [
      e.slot,
      e.leaf,
      e.version,
      e.spendCommit,
      e.recoveryCommit,
      e.pendingCommit,
      e.pendingEta,
      e.newRoot,
    ].forEach((w) => field(`keystore event ${i}`, w));
  });
}

// JSON form: every word as a 0x-prefixed lowercase hex string, so a recorded history round-trips exactly.

type Json = string | number | Json[] | { [k: string]: Json };

const hex = (v: bigint): string => `0x${v.toString(16)}`;

function word(v: Json, where: string): bigint {
  if (
    typeof v !== "string" ||
    !/^0x[0-9a-f]+$/.test(v) ||
    (v.length > 3 && v.startsWith("0x0"))
  )
    throw new PoolHistoryError(
      `${where} is not a minimal lowercase 0x hex word`,
    );
  return BigInt(v);
}

function obj(v: Json, where: string): { [k: string]: Json } {
  if (typeof v !== "object" || v === null || Array.isArray(v))
    throw new PoolHistoryError(`${where} is not an object`);
  return v;
}

function arr(v: Json | undefined, where: string): Json[] {
  if (!Array.isArray(v)) throw new PoolHistoryError(`${where} is not an array`);
  return v;
}

function outputJson(o: OutputRow): Json {
  const common = {
    kind: o.kind,
    position: hex(o.position),
    leafIndex: hex(o.leafIndex),
    leaf: hex(o.leaf),
  };
  return o.kind === "self"
    ? { ...common, ephX: hex(o.ephX), ciphertext: o.ciphertext.map(hex) }
    : {
        ...common,
        tag: hex(o.tag),
        ephX: hex(o.ephX),
        cekWrap: hex(o.cekWrap),
        ciphertext: o.ciphertext.map(hex),
      };
}

export function poolHistoryToJson(history: PoolHistory): string {
  assertPoolHistory(history);
  const out: Json = {
    chainId: hex(history.chainId),
    complianceKeys: history.complianceKeys.map((e) => ({
      version: hex(e.version),
      x: hex(e.key.x),
      y: hex(e.key.y),
    })),
    actions: history.actions.map((a) => ({
      circuit: a.circuit,
      nullifiers: a.nullifiers.map(hex),
      record: a.record.map(hex),
      outputs: a.outputs.map(outputJson),
    })),
    keystore: {
      address: getAddress(history.keystore.address),
      root: hex(history.keystore.root),
      events: history.keystore.events.map((e) => ({
        slot: hex(e.slot),
        op: e.op,
        leaf: hex(e.leaf),
        version: hex(e.version),
        spendCommit: hex(e.spendCommit),
        recoveryCommit: hex(e.recoveryCommit),
        pendingCommit: hex(e.pendingCommit),
        pendingEta: hex(e.pendingEta),
        newRoot: hex(e.newRoot),
      })),
    },
  };
  return `${JSON.stringify(out, null, 2)}\n`;
}

export function poolHistoryFromJson(text: string): PoolHistory {
  let parsed: Json;
  try {
    parsed = JSON.parse(text) as Json;
  } catch (cause) {
    throw new PoolHistoryError(
      `not JSON: ${cause instanceof Error ? cause.message : String(cause)}`,
    );
  }
  const root = obj(parsed, "history");
  const ks = obj(root.keystore, "keystore");
  if (typeof ks.address !== "string")
    throw new PoolHistoryError("keystore address is not a string");
  const history: PoolHistory = {
    chainId: word(root.chainId, "chainId"),
    complianceKeys: arr(root.complianceKeys, "complianceKeys").map((e, i) => {
      const o = obj(e, `compliance key ${i}`);
      return {
        version: word(o.version, `compliance key ${i} version`),
        key: {
          x: word(o.x, `compliance key ${i} x`),
          y: word(o.y, `compliance key ${i} y`),
        },
      };
    }),
    actions: arr(root.actions, "actions").map((e, i) => {
      const a = obj(e, `action ${i}`);
      const circuit = a.circuit;
      if (typeof circuit !== "string" || !(circuit in SHAPE))
        throw new PoolHistoryError(
          `action ${i} circuit is not one of ${Object.keys(SHAPE).join(", ")}`,
        );
      const record = arr(a.record, `action ${i} record`).map((w) =>
        word(w, `action ${i} record`),
      );
      if (record.length !== 2)
        throw new PoolHistoryError(
          `action ${i} record has ${record.length} halves`,
        );
      return {
        circuit: circuit as PoolCircuit,
        nullifiers: arr(a.nullifiers, `action ${i} nullifiers`).map((w) =>
          word(w, `action ${i} nullifier`),
        ),
        record: [record[0], record[1]],
        outputs: arr(a.outputs, `action ${i} outputs`).map(
          (x, j): OutputRow => {
            const o = obj(x, `action ${i} output ${j}`);
            const w = (k: string): bigint =>
              word(o[k], `action ${i} output ${j} ${k}`);
            const ciphertext = arr(
              o.ciphertext,
              `action ${i} output ${j} ciphertext`,
            ).map((c) => word(c, `action ${i} output ${j} ciphertext`));
            const base = {
              position: w("position"),
              leafIndex: w("leafIndex"),
              leaf: w("leaf"),
              ephX: w("ephX"),
              ciphertext,
            };
            if (o.kind === "self") return { kind: "self", ...base };
            if (o.kind === "payment")
              return {
                kind: "payment",
                ...base,
                tag: w("tag"),
                cekWrap: w("cekWrap"),
              };
            throw new PoolHistoryError(
              `action ${i} output ${j} kind is not self or payment`,
            );
          },
        ),
      };
    }),
    keystore: {
      address: getAddress(ks.address),
      root: word(ks.root, "keystore root"),
      events: arr(ks.events, "keystore events").map((x, i) => {
        const e = obj(x, `keystore event ${i}`);
        const w = (k: string): bigint => word(e[k], `keystore event ${i} ${k}`);
        if (typeof e.op !== "number")
          throw new PoolHistoryError(`keystore event ${i} op is not a number`);
        return {
          slot: w("slot"),
          op: e.op,
          leaf: w("leaf"),
          version: w("version"),
          spendCommit: w("spendCommit"),
          recoveryCommit: w("recoveryCommit"),
          pendingCommit: w("pendingCommit"),
          pendingEta: w("pendingEta"),
          newRoot: w("newRoot"),
        };
      }),
    },
  };
  assertPoolHistory(history);
  return history;
}
