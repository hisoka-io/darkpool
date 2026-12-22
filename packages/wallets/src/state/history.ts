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
  | "join"
  | "adaptor"
  | "posting"
  | "publicPayment"
  | "settle";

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

/** A completed partial note (`NewNote` then `NoteCompleted`): its keystream seed is the `core` the completion names. */
export interface CompletedOutputRow {
  readonly kind: "completed";
  readonly position: bigint;
  readonly leafIndex: bigint;
  readonly leaf: bigint;
  readonly ephX: bigint;
  readonly ciphertext: readonly bigint[];
  readonly core: bigint;
}

/** A settlement module's fee note (`NewNote` with the module's `SolverFeeNote` naming its leaf): an unmemoed payment,
 *  five words under the leaf-keyed stream, tagged with the payee address's `V_d.x` and its CEK wrapped to it. */
export interface FeeOutputRow {
  readonly kind: "fee";
  readonly position: bigint;
  readonly leafIndex: bigint;
  readonly leaf: bigint;
  readonly tag: bigint;
  readonly ephX: bigint;
  readonly cekWrap: bigint;
  readonly ciphertext: readonly bigint[];
}

export type OutputRow =
  | SelfOutputRow
  | PaymentOutputRow
  | CompletedOutputRow
  | FeeOutputRow;

/**
 * One action as the pool logged it. `adaptor` is a withdraw to an adaptor: its change, then the partial notes it
 * completed. `posting` is a posting proof's sender record alone: an adaptor spend logs one per core before its own.
 * `publicPayment` is a completed public-payer escrow: its posting's sender record, then the note. `settle` is a
 * settlement module's action: its nullifiers and notes carry no sender record of the pool's; the module's own records
 * (one per party, in the order the module emitted them) ride in `moduleRecords`, and the notes its fee events name
 * are `fee` rows. A row's `position` is its place in the action; `settlementPartyRows` gives its place in the
 * statement of the party that minted it.
 */
export interface PoolActionRow {
  readonly circuit: PoolCircuit;
  /** In statement order: the first is the action's anchor. */
  readonly nullifiers: readonly bigint[];
  readonly outputs: readonly OutputRow[];
  /** Null for a module settlement only. */
  readonly record: SenderRecord | null;
  /** A module settlement's party records; absent or empty for every other action. */
  readonly moduleRecords?: readonly SenderRecord[];
}

/**
 * The rows one party of a module settlement minted, each with its position in that party's own statement. The pool's
 * pair settlement spends the first side's note, then the second's, and inserts the first side's notes, then the
 * second's (DarkPoolModules `_settlePair`), so the party behind the k-th nullifier owns the k-th equal run of the
 * outputs. Which side comes first is the submitter's choice, so a party finds its rows by its nullifier, never by a
 * fixed place. Empty when `nullifier` is not the action's or the outputs do not divide among its nullifiers.
 */
export function settlementPartyRows(
  action: PoolActionRow,
  nullifier: bigint,
): { readonly row: OutputRow; readonly position: bigint }[] {
  const party = action.nullifiers.indexOf(nullifier);
  const parties = action.nullifiers.length;
  if (party < 0 || action.outputs.length % parties !== 0) return [];
  const each = action.outputs.length / parties;
  return action.outputs
    .slice(party * each, (party + 1) * each)
    .map((row, k) => ({ row, position: BigInt(k) }));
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

/**
 * A keystore the pool named after initialize: one it failed over to (`KeystoreFailover`, spends read it until the
 * closure episode the failover opened or joined ends), one it adopted (`KeystoreAdopted`, spends read it from then on),
 * or both. A SeededKeystore names its predecessor and the root it starts from (`SeededFrom`); a keystore that emitted
 * none starts from the empty root.
 */
export interface FailoverKeystore {
  readonly address: string;
  /** Every closure end the pool announced with a failover to it, in log order; empty for a keystore only adopted. */
  readonly until: readonly bigint[];
  readonly seededFrom: {
    readonly predecessor: string;
    readonly root: bigint;
  } | null;
  /** Its `currentRoot` at the history's last block. */
  readonly root: bigint;
  /** The `LeafWritten` events it emitted itself, in log order. */
  readonly events: readonly KeystoreLeafWritten[];
}

export interface PoolHistory {
  readonly chainId: bigint;
  /** The pool deployment the history was read from. Every address's recovery key is per deployment, so a restore
   *  derives the owners it looks for on this pool. */
  readonly pool: string;
  readonly complianceKeys: readonly ComplianceKeyEpoch[];
  readonly actions: readonly PoolActionRow[];
  readonly keystore: {
    readonly address: string;
    /** The keystore's `currentRoot` at the history's last block. The events must replay to it, so a history cut
     *  short at the tail (the newest registrations missing) fails the restore instead of restoring without them. */
    readonly root: bigint;
    readonly events: readonly KeystoreLeafWritten[];
  };
  /** The keystores the pool failed over to or adopted, in the order it first named them; absent or empty when it
   *  never did. */
  readonly failoverKeystores?: readonly FailoverKeystore[];
  /** Every keystore adoption, in log order: the keystore set at initialize or one of `failoverKeystores`. The last is
   *  the keystore spends read outside a failover. Absent or empty when the pool never adopted one. */
  readonly adoptedKeystores?: readonly string[];
}

/** DarkPoolAdmin MAX_COMPLETION_CORES: partial notes one adaptor spend completes. */
export const MAX_COMPLETION_CORES = 4;
/** DarkPoolAdmin MAX_MODULE_NULLIFIERS and MAX_MODULE_OUTPUTS. */
export const MAX_MODULE_NULLIFIERS = 16;
export const MAX_MODULE_OUTPUTS = 16;

// The outputs each action publishes, in statement order (transfer: payment 0, change 1), for `count` outputs logged.
// Null when no action of that circuit publishes `count` outputs.
const SHAPE: Record<
  PoolCircuit,
  {
    inputs: (n: number) => boolean;
    outputs: (count: number) => OutputRow["kind"][] | null;
  }
> = {
  deposit: { inputs: (n) => n === 0, outputs: fixed(["self"]) },
  withdraw: { inputs: (n) => n === 1, outputs: fixed(["self"]) },
  transfer: { inputs: (n) => n === 1, outputs: fixed(["payment", "self"]) },
  split: { inputs: (n) => n === 1, outputs: fixed(["self", "self"]) },
  join: { inputs: (n) => n === 2, outputs: fixed(["self"]) },
  adaptor: {
    inputs: (n) => n === 1,
    outputs: (count) =>
      count >= 2 && count <= 1 + MAX_COMPLETION_CORES
        ? ["self", ...Array<"completed">(count - 1).fill("completed")]
        : null,
  },
  posting: { inputs: (n) => n === 0, outputs: fixed([]) },
  publicPayment: { inputs: (n) => n === 0, outputs: fixed(["completed"]) },
  settle: {
    inputs: (n) => n >= 1 && n <= MAX_MODULE_NULLIFIERS,
    outputs: (count) =>
      count <= MAX_MODULE_OUTPUTS ? Array<"self">(count).fill("self") : null,
  },
};

function fixed(
  kinds: OutputRow["kind"][],
): (count: number) => OutputRow["kind"][] | null {
  return (count) => (count === kinds.length ? kinds : null);
}

const WORDS: Record<OutputRow["kind"], number> = {
  self: SELF_WORDS,
  completed: SELF_WORDS,
  payment: PAYMENT_WORDS,
  fee: SELF_WORDS,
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
  try {
    getAddress(history.pool);
  } catch {
    throw new PoolHistoryError(
      `pool ${String(history.pool)} is not an address`,
    );
  }
  let nextLeaf = FIRST_NOTE_INDEX;
  history.actions.forEach((a, i) => {
    const shape = SHAPE[a.circuit];
    if (shape === undefined)
      throw new PoolHistoryError(
        `action ${i}: unknown circuit ${String(a.circuit)}`,
      );
    if (!shape.inputs(a.nullifiers.length))
      throw new PoolHistoryError(
        `action ${i} (${a.circuit}) has ${a.nullifiers.length} nullifiers, which no ${a.circuit} spends`,
      );
    const kinds = shape.outputs(a.outputs.length);
    if (kinds === null)
      throw new PoolHistoryError(
        `action ${i} (${a.circuit}) has ${a.outputs.length} outputs, which no ${a.circuit} mints`,
      );
    if ((a.record === null) !== (a.circuit === "settle"))
      throw new PoolHistoryError(
        `action ${i} (${a.circuit}) ${a.record === null ? "has no" : "has a"} sender record; only a module settlement has none`,
      );
    a.nullifiers.forEach((n, j) => field(`action ${i} nullifier ${j}`, n));
    a.record?.forEach((h, j) => field(`action ${i} record half ${j}`, h));
    const moduleRecords = a.moduleRecords ?? [];
    if (moduleRecords.length > 0 && a.circuit !== "settle")
      throw new PoolHistoryError(
        `action ${i} (${a.circuit}) carries module records; only a module settlement does`,
      );
    if (moduleRecords.length > a.nullifiers.length)
      throw new PoolHistoryError(
        `action ${i} carries ${moduleRecords.length} module records for ${a.nullifiers.length} spent notes`,
      );
    moduleRecords.forEach((r, k) =>
      r.forEach((h, j) => field(`action ${i} module record ${k} half ${j}`, h)),
    );
    a.outputs.forEach((o, j) => {
      const where = `action ${i} output ${j}`;
      const expected =
        a.circuit === "settle" && o.kind === "fee" ? "fee" : kinds[j];
      if (o.kind !== expected || o.position !== BigInt(j))
        throw new PoolHistoryError(
          `${where} is a ${o.kind} output at position ${o.position}; ${a.circuit} mints a ${kinds[j]} output at position ${j}`,
        );
      if (o.leafIndex !== nextLeaf)
        throw new PoolHistoryError(
          `${where} has leaf index ${o.leafIndex}, expected ${nextLeaf}: an output is missing or out of order`,
        );
      nextLeaf++;
      const words = WORDS[o.kind];
      if (o.ciphertext.length !== words)
        throw new PoolHistoryError(
          `${where} carries ${o.ciphertext.length} words, not ${words}`,
        );
      [o.leaf, o.ephX, ...o.ciphertext].forEach((w) => field(where, w));
      if (o.kind === "payment" || o.kind === "fee")
        [o.tag, o.cekWrap].forEach((w) => field(where, w));
      if (o.kind === "completed") field(where, o.core);
    });
  });
  assertKeystoreEvents(
    "keystore",
    history.keystore.root,
    history.keystore.events,
  );
  const named = new Set([address("keystore", history.keystore.address)]);
  const adopted = (history.adoptedKeystores ?? []).map((a, i) =>
    address(`adopted keystore ${i}`, a),
  );
  (history.failoverKeystores ?? []).forEach((k, i) => {
    const where = `failover keystore ${i}`;
    const at = address(where, k.address);
    if (named.has(at))
      throw new PoolHistoryError(
        `${where} ${at} is named twice; one entry carries every failover to it`,
      );
    if (k.until.length === 0 && !adopted.includes(at))
      throw new PoolHistoryError(
        `${where} ${at} carries no failover and was never adopted`,
      );
    k.until.forEach((u) => {
      if (u < 0n || u >= 1n << 256n)
        throw new PoolHistoryError(`${where} until ${u} is not a uint256`);
    });
    if (k.seededFrom !== null) {
      const from = address(`${where} predecessor`, k.seededFrom.predecessor);
      if (!named.has(from))
        throw new PoolHistoryError(
          `${where} ${at} is seeded from ${from}, which the history names nowhere before it`,
        );
      field(`${where} seed root`, k.seededFrom.root);
    }
    assertKeystoreEvents(where, k.root, k.events);
    named.add(at);
  });
  adopted.forEach((a, i) => {
    if (!named.has(a))
      throw new PoolHistoryError(
        `adopted keystore ${i} ${a} is neither the keystore set at initialize nor a failover keystore entry, so its tree is missing from the history`,
      );
  });
}

function address(where: string, value: string): string {
  try {
    return getAddress(value);
  } catch {
    throw new PoolHistoryError(`${where} ${String(value)} is not an address`);
  }
}

function assertKeystoreEvents(
  where: string,
  root: bigint,
  events: readonly KeystoreLeafWritten[],
): void {
  field(`${where} root`, root);
  events.forEach((e, i) => {
    if (!Number.isInteger(e.op) || e.op < 0 || e.op > KEYSTORE_OP_REGISTER)
      throw new PoolHistoryError(`${where} event ${i} has op ${e.op}`);
    [
      e.slot,
      e.leaf,
      e.version,
      e.spendCommit,
      e.recoveryCommit,
      e.pendingCommit,
      e.pendingEta,
      e.newRoot,
    ].forEach((w) => field(`${where} event ${i}`, w));
  });
}

// JSON form: every word as a 0x-prefixed lowercase hex string, so a recorded history round-trips exactly.

type Json = string | number | null | Json[] | { [k: string]: Json };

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
  if (o.kind === "self")
    return { ...common, ephX: hex(o.ephX), ciphertext: o.ciphertext.map(hex) };
  if (o.kind === "completed")
    return {
      ...common,
      ephX: hex(o.ephX),
      ciphertext: o.ciphertext.map(hex),
      core: hex(o.core),
    };
  return {
    ...common,
    tag: hex(o.tag),
    ephX: hex(o.ephX),
    cekWrap: hex(o.cekWrap),
    ciphertext: o.ciphertext.map(hex),
  };
}

function actionJson(a: PoolActionRow): Json {
  const out: { [k: string]: Json } = {
    circuit: a.circuit,
    nullifiers: a.nullifiers.map(hex),
    record: a.record === null ? null : a.record.map(hex),
    outputs: a.outputs.map(outputJson),
  };
  if ((a.moduleRecords ?? []).length > 0)
    out.moduleRecords = (a.moduleRecords ?? []).map((r) => r.map(hex));
  return out;
}

export function poolHistoryToJson(history: PoolHistory): string {
  assertPoolHistory(history);
  const out: { [k: string]: Json } = {
    chainId: hex(history.chainId),
    pool: getAddress(history.pool),
    complianceKeys: history.complianceKeys.map((e) => ({
      version: hex(e.version),
      x: hex(e.key.x),
      y: hex(e.key.y),
    })),
    actions: history.actions.map(actionJson),
    keystore: {
      address: getAddress(history.keystore.address),
      root: hex(history.keystore.root),
      events: history.keystore.events.map(keystoreEventJson),
    },
  };
  const failovers = history.failoverKeystores ?? [];
  if (failovers.length > 0)
    out.failoverKeystores = failovers.map((k) => ({
      address: getAddress(k.address),
      until: k.until.map(hex),
      seededFrom:
        k.seededFrom === null
          ? null
          : {
              predecessor: getAddress(k.seededFrom.predecessor),
              root: hex(k.seededFrom.root),
            },
      root: hex(k.root),
      events: k.events.map(keystoreEventJson),
    }));
  const adopted = history.adoptedKeystores ?? [];
  if (adopted.length > 0)
    out.adoptedKeystores = adopted.map((a) => getAddress(a));
  return `${JSON.stringify(out, null, 2)}\n`;
}

function keystoreEventJson(e: KeystoreLeafWritten): Json {
  return {
    slot: hex(e.slot),
    op: e.op,
    leaf: hex(e.leaf),
    version: hex(e.version),
    spendCommit: hex(e.spendCommit),
    recoveryCommit: hex(e.recoveryCommit),
    pendingCommit: hex(e.pendingCommit),
    pendingEta: hex(e.pendingEta),
    newRoot: hex(e.newRoot),
  };
}

function keystoreEventsFromJson(
  v: Json | undefined,
  where: string,
): KeystoreLeafWritten[] {
  return arr(v, `${where} events`).map((x, i) => {
    const e = obj(x, `${where} event ${i}`);
    const w = (k: string): bigint => word(e[k], `${where} event ${i} ${k}`);
    if (typeof e.op !== "number")
      throw new PoolHistoryError(`${where} event ${i} op is not a number`);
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
  });
}

function failoverKeystoreFromJson(v: Json, i: number): FailoverKeystore {
  const where = `failover keystore ${i}`;
  const k = obj(v, where);
  if (typeof k.address !== "string")
    throw new PoolHistoryError(`${where} address is not a string`);
  let seededFrom: FailoverKeystore["seededFrom"] = null;
  if (k.seededFrom !== null) {
    const s = obj(k.seededFrom, `${where} seededFrom`);
    if (typeof s.predecessor !== "string")
      throw new PoolHistoryError(`${where} predecessor is not a string`);
    seededFrom = {
      predecessor: getAddress(s.predecessor),
      root: word(s.root, `${where} seed root`),
    };
  }
  return {
    address: getAddress(k.address),
    until: arr(k.until, `${where} until`).map((u) => word(u, `${where} until`)),
    seededFrom,
    root: word(k.root, `${where} root`),
    events: keystoreEventsFromJson(k.events, where),
  };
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
  if (typeof root.pool !== "string")
    throw new PoolHistoryError("pool address is not a string");
  const history: PoolHistory = {
    chainId: word(root.chainId, "chainId"),
    pool: getAddress(root.pool),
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
      const record =
        a.record === null
          ? null
          : arr(a.record, `action ${i} record`).map((w) =>
              word(w, `action ${i} record`),
            );
      if (record !== null && record.length !== 2)
        throw new PoolHistoryError(
          `action ${i} record has ${record.length} halves`,
        );
      const moduleRecords =
        a.moduleRecords === undefined
          ? []
          : arr(a.moduleRecords, `action ${i} module records`).map((r, k) => {
              const halves = arr(r, `action ${i} module record ${k}`).map((w) =>
                word(w, `action ${i} module record ${k}`),
              );
              if (halves.length !== 2)
                throw new PoolHistoryError(
                  `action ${i} module record ${k} has ${halves.length} halves`,
                );
              return [halves[0], halves[1]] as SenderRecord;
            });
      return {
        ...(moduleRecords.length > 0 ? { moduleRecords } : {}),
        circuit: circuit as PoolCircuit,
        nullifiers: arr(a.nullifiers, `action ${i} nullifiers`).map((w) =>
          word(w, `action ${i} nullifier`),
        ),
        record: record === null ? null : [record[0], record[1]],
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
            if (o.kind === "completed")
              return { kind: "completed", ...base, core: w("core") };
            if (o.kind === "payment" || o.kind === "fee")
              return {
                kind: o.kind,
                ...base,
                tag: w("tag"),
                cekWrap: w("cekWrap"),
              };
            throw new PoolHistoryError(
              `action ${i} output ${j} kind is not self, payment, completed or fee`,
            );
          },
        ),
      };
    }),
    keystore: {
      address: getAddress(ks.address),
      root: word(ks.root, "keystore root"),
      events: keystoreEventsFromJson(ks.events, "keystore"),
    },
    ...(root.failoverKeystores === undefined
      ? {}
      : {
          failoverKeystores: arr(
            root.failoverKeystores,
            "failoverKeystores",
          ).map(failoverKeystoreFromJson),
        }),
    ...(root.adoptedKeystores === undefined
      ? {}
      : {
          adoptedKeystores: arr(root.adoptedKeystores, "adoptedKeystores").map(
            (a, i) => {
              if (typeof a !== "string")
                throw new PoolHistoryError(
                  `adopted keystore ${i} is not a string`,
                );
              return address(`adopted keystore ${i}`, a);
            },
          ),
        }),
  };
  assertPoolHistory(history);
  return history;
}
