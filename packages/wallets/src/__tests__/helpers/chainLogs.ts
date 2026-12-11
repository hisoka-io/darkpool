// A pool history written back as the logs DarkPool and Keystore emit for it, in emission order: the keystore's leaf
// events in block 1 (the keystore exists and takes registrations before the pool), the genesis seed and the
// compliance keys in block 2 (the pool's deployment), then per action (one block each) its sender record, nullifiers
// and outputs in statement order (a completed partial note: its NewNote, then its NoteCompleted); a module
// settlement has no pool record: the module's party records come first, the pool's rows end with its ModuleSettled,
// and the module's SolverFeeNote for each fee row follows. The module is registered in the deployment block.
import { getAddress } from "ethers";
import { genesisLeaf } from "../../merkle/genesis";
import {
  type ChainLog,
  KEYSTORE_EVENTS,
  type LogSource,
  MODULE_EVENTS,
  POOL_EVENTS,
  POOL_PASSIVE_EVENTS,
  type PoolHistory,
} from "../../state";

const hex32 = (v: bigint) => `0x${v.toString(16).padStart(64, "0")}`;

export const POOL = getAddress("0x00000000000000000000000000000000000000b1");
export const SETTLEMENT_MODULE = getAddress(
  "0x00000000000000000000000000000000000000c5",
);
export const KEYSTORE_BLOCK = 1;
export const POOL_BLOCK = 2;

/** The keystore's root after its last event, as `currentRoot` reads at the last block. */
export function keystoreRootOf(history: PoolHistory): bigint {
  return history.keystore.root;
}

export async function historyLogs(history: PoolHistory): Promise<ChainLog[]> {
  const logs: ChainLog[] = [];
  let block = 1;
  const push = (address: string, encoded: { topics: string[]; data: string }) =>
    logs.push({
      address,
      blockNumber: block,
      index: logs.filter((l) => l.blockNumber === block).length,
      removed: false,
      topics: encoded.topics,
      data: encoded.data,
    });
  const pool = (name: string, values: unknown[]) =>
    push(POOL, POOL_EVENTS.encodeEventLog(name, values));
  const module = (name: string, values: unknown[]) =>
    push(SETTLEMENT_MODULE, MODULE_EVENTS.encodeEventLog(name, values));
  for (const e of history.keystore.events)
    push(
      history.keystore.address,
      KEYSTORE_EVENTS.encodeEventLog("LeafWritten", [
        e.slot,
        e.op,
        hex32(e.leaf),
        e.version,
        hex32(e.spendCommit),
        hex32(e.recoveryCommit),
        hex32(e.pendingCommit),
        e.pendingEta,
        hex32(e.newRoot),
      ]),
    );
  block++;
  pool("GenesisSeeded", [
    history.chainId,
    hex32((await genesisLeaf(history.chainId)).toBigInt()),
  ]);
  for (const k of history.complianceKeys)
    pool("ComplianceKeyRotated", [k.version - 1n, k.version, k.key.x, k.key.y]);
  if (history.actions.some((a) => a.circuit === "settle"))
    push(
      POOL,
      POOL_PASSIVE_EVENTS.encodeEventLog("ModuleRegistered", [
        SETTLEMENT_MODULE,
        SETTLEMENT_MODULE,
        2,
        6,
        6,
        0,
        0,
      ]),
    );
  for (const a of history.actions) {
    block++;
    for (const r of a.moduleRecords ?? []) module("SenderRecord", [r[0], r[1]]);
    if (a.record !== null) pool("SenderRecord", [a.record[0], a.record[1]]);
    for (const nf of a.nullifiers) pool("NullifierSpent", [hex32(nf)]);
    for (const o of a.outputs)
      if (o.kind === "payment")
        pool("NewPrivateMemo", [
          o.leafIndex,
          hex32(o.leaf),
          o.tag,
          o.ephX,
          o.cekWrap,
          o.ciphertext.map(hex32),
        ]);
      else {
        pool("NewNote", [
          o.leafIndex,
          hex32(o.leaf),
          o.ephX,
          o.ciphertext.map(hex32),
        ]);
        if (o.kind === "completed")
          pool("NoteCompleted", [o.leafIndex, hex32(o.core)]);
      }
    if (a.circuit === "settle")
      pool("ModuleSettled", [
        SETTLEMENT_MODULE,
        a.outputs[0]?.leafIndex ?? 0n,
        BigInt(a.outputs.length),
      ]);
    for (const o of a.outputs)
      if (o.kind === "fee")
        module("SolverFeeNote", [o.tag, hex32(o.leaf), o.cekWrap]);
  }
  return logs;
}

/** Serves `logs` as a provider would, counting calls and refusing a range wider than `cap` blocks. */
export function logSource(
  logs: readonly ChainLog[],
  cap: number,
): LogSource & { calls: number } {
  const source = {
    calls: 0,
    async getLogs(f: {
      address: string[];
      fromBlock: number;
      toBlock: number;
    }) {
      source.calls++;
      if (f.toBlock < f.fromBlock)
        throw new Error(`range ${f.fromBlock}..${f.toBlock} is inverted`);
      if (f.toBlock - f.fromBlock + 1 > cap)
        throw new Error(
          `range ${f.fromBlock}..${f.toBlock} exceeds ${cap} blocks`,
        );
      const wanted = new Set(f.address.map((a) => getAddress(a)));
      return logs.filter(
        (l) =>
          wanted.has(getAddress(l.address)) &&
          l.blockNumber >= f.fromBlock &&
          l.blockNumber <= f.toBlock,
      );
    },
  };
  return source;
}

/**
 * `history` followed by one action of each kind the pool logs beside the note circuits, on fresh leaves: an adaptor
 * spend (its two postings' records, then the withdraw with its change and two completed notes), a completed public
 * payment (its posting's record, then the note), a module settlement after an output, and a module settlement right
 * after a record with no rows of its own.
 */
export function withPartialAndModuleActions(history: PoolHistory): PoolHistory {
  let leafIndex = 0n;
  for (const a of history.actions)
    for (const o of a.outputs) leafIndex = o.leafIndex;
  let word = 0x7a11n;
  const w = () => (word += 0x101n);
  const self = (position: bigint) => ({
    kind: "self" as const,
    position,
    leafIndex: ++leafIndex,
    leaf: w(),
    ephX: w(),
    ciphertext: [w(), w(), w(), w(), w()],
  });
  const completed = (position: bigint) => ({
    ...self(position),
    kind: "completed" as const,
    core: w(),
  });
  const record = (): [bigint, bigint] => [w(), w()];
  const posting = () => ({
    circuit: "posting" as const,
    nullifiers: [],
    outputs: [],
    record: record(),
  });
  return {
    ...history,
    actions: [
      ...history.actions,
      posting(),
      posting(),
      {
        circuit: "adaptor",
        nullifiers: [w()],
        outputs: [self(0n), completed(1n), completed(2n)],
        record: record(),
      },
      {
        circuit: "publicPayment",
        nullifiers: [],
        outputs: [completed(0n)],
        record: record(),
      },
      {
        circuit: "settle",
        nullifiers: [w(), w()],
        outputs: [self(0n), self(1n), self(2n), self(3n)],
        record: null,
      },
      posting(),
      {
        circuit: "settle",
        nullifiers: [w()],
        outputs: [self(0n)],
        record: null,
      },
    ],
  };
}
