/**
 * The pool's history read from chain logs: DarkPool's rows and compliance key announcements and the Keystore's leaf
 * events, over a block range, in log order. Every action emits its `SenderRecord` first, then its nullifiers, then
 * its outputs in statement order, so a record opens an action and the rows after it belong to that action until the
 * next record. The result passes `assertPoolHistory`, and the keystore's events replay from the empty root to the
 * keystore's root at the last block read, so a missing or reordered log fails here.
 */
import { getAddress, Interface } from "ethers";
import { genesisLeaf } from "../merkle/genesis.js";
import { KeystoreInputError } from "../keystore/errors.js";
import { KeystoreTree } from "../keystore/tree.js";
import type { ComplianceKeyEpoch } from "./complianceKeys.js";
import {
  assertPoolHistory,
  type KeystoreLeafWritten,
  type OutputRow,
  type PoolActionRow,
  type PoolCircuit,
  type PoolHistory,
  PoolHistoryError,
} from "./history.js";

/** The events a restore reads, as DarkPool.sol, ExitControls.sol (emitted by the pool) and Keystore.sol declare them. */
export const POOL_EVENTS = new Interface([
  "event GenesisSeeded(uint256 indexed chainId, bytes32 genesisLeaf)",
  "event ComplianceKeyRotated(uint256 oldVersion, uint256 newVersion, uint256 newX, uint256 newY)",
  "event SenderRecord(uint256 record0, uint256 record1)",
  "event NullifierSpent(bytes32 indexed nullifierHash)",
  "event NewNote(uint256 indexed leafIndex, bytes32 indexed commitment, uint256 ephemeralPK_x, bytes32[5] packedCiphertext)",
  "event NewPrivateMemo(uint256 indexed leafIndex, bytes32 indexed commitment, uint256 indexed tag, uint256 ephemeralPK_x, uint256 cekWrap, bytes32[7] packedCiphertext)",
  "event ModuleSettled(address indexed controller, uint256 firstLeafIndex, uint256 outputCount)",
  "event NewPublicMemo(bytes32 indexed memoId, address asset, uint256 value, uint256 timelock, uint256 salt)",
  "event KeystoreFailover(address successor, uint256 until)",
]);

export const KEYSTORE_EVENTS = new Interface([
  "event LeafWritten(uint256 indexed slot, uint8 op, bytes32 leaf, uint256 version, bytes32 spendCommit, bytes32 recoveryCommit, bytes32 pendingCommit, uint256 pendingEta, bytes32 newRoot)",
]);

/** The fields of a log the reader uses (an ethers `Log` has them). */
export interface ChainLog {
  readonly address: string;
  readonly blockNumber: number;
  readonly index: number;
  readonly removed: boolean;
  readonly topics: readonly string[];
  readonly data: string;
}

/** The one provider call the reader makes (an ethers `Provider` satisfies it). */
export interface LogSource {
  getLogs(filter: {
    address: string[];
    fromBlock: number;
    toBlock: number;
  }): Promise<readonly ChainLog[]>;
}

export interface PoolChainRange {
  readonly chainId: bigint;
  readonly pool: string;
  readonly keystore: string;
  /** The pool's deployment block: its `GenesisSeeded` and first compliance key are inside the range. */
  readonly fromBlock: number;
  /** The keystore's deployment block. The keystore exists before the pool and takes registrations from then, so its
   *  events are read from here. */
  readonly keystoreFromBlock: number;
  readonly toBlock: number;
  /** The keystore's `currentRoot` at `toBlock`: the replay of its events must end there, or an event is missing. */
  readonly keystoreRoot: bigint;
  /** The widest block range one `getLogs` call may ask for (providers cap it). */
  readonly maxBlockSpan: number;
}

const SHAPES: ReadonlyArray<{
  circuit: PoolCircuit;
  inputs: number;
  outputs: string;
}> = [
  { circuit: "deposit", inputs: 0, outputs: "self" },
  { circuit: "withdraw", inputs: 1, outputs: "self" },
  { circuit: "transfer", inputs: 1, outputs: "payment,self" },
  { circuit: "split", inputs: 1, outputs: "self,self" },
  { circuit: "join", inputs: 2, outputs: "self" },
];

interface OpenAction {
  readonly at: string;
  readonly record: [bigint, bigint];
  readonly nullifiers: bigint[];
  readonly outputs: OutputRow[];
}

function where(log: ChainLog): string {
  return `block ${log.blockNumber} log ${log.index}`;
}

function closeAction(open: OpenAction): PoolActionRow {
  const kinds = open.outputs.map((o) => o.kind).join(",");
  const shape = SHAPES.find(
    (s) => s.inputs === open.nullifiers.length && s.outputs === kinds,
  );
  if (shape === undefined)
    throw new PoolHistoryError(
      `the action at ${open.at} spends ${open.nullifiers.length} notes and mints [${kinds}], which no note circuit does`,
    );
  return {
    circuit: shape.circuit,
    nullifiers: open.nullifiers,
    outputs: open.outputs.map((o, i) => ({ ...o, position: BigInt(i) })),
    record: open.record,
  };
}

const words = (v: readonly string[]): bigint[] => v.map((w) => BigInt(w));

/** Reads the pool's history from `range.fromBlock` to `range.toBlock` and checks it as a restore needs it. */
export async function readPoolHistory(
  source: LogSource,
  range: PoolChainRange,
): Promise<PoolHistory> {
  if (!Number.isInteger(range.maxBlockSpan) || range.maxBlockSpan < 1)
    throw new PoolHistoryError(
      `maxBlockSpan ${range.maxBlockSpan} must be a positive integer`,
    );
  if (range.toBlock < range.fromBlock)
    throw new PoolHistoryError(
      `toBlock ${range.toBlock} is before fromBlock ${range.fromBlock}`,
    );
  if (range.keystoreFromBlock > range.fromBlock)
    throw new PoolHistoryError(
      `keystoreFromBlock ${range.keystoreFromBlock} is after the pool's deployment block ${range.fromBlock}; the pool cannot initialise before its keystore exists`,
    );
  const pool = getAddress(range.pool);
  const keystore = getAddress(range.keystore);
  const logs: ChainLog[] = [];
  for (let from = range.keystoreFromBlock; from <= range.toBlock; ) {
    const to = Math.min(from + range.maxBlockSpan - 1, range.toBlock);
    logs.push(
      ...(await source.getLogs({
        address: [pool, keystore],
        fromBlock: from,
        toBlock: to,
      })),
    );
    from = to + 1;
  }
  logs.sort((a, b) => a.blockNumber - b.blockNumber || a.index - b.index);

  const complianceKeys: ComplianceKeyEpoch[] = [];
  const actions: PoolActionRow[] = [];
  const keystoreEvents: KeystoreLeafWritten[] = [];
  let open: OpenAction | null = null;
  let seeded = false;
  const expectedGenesis = (await genesisLeaf(range.chainId)).toBigInt();

  const within = (log: ChainLog, what: string): OpenAction => {
    if (open === null)
      throw new PoolHistoryError(
        `${what} at ${where(log)} comes before any SenderRecord; the reader cannot place it in an action`,
      );
    return open;
  };

  for (const log of logs) {
    if (log.removed)
      throw new PoolHistoryError(
        `log at ${where(log)} was removed by a reorganisation; read again past the reorganised blocks`,
      );
    const emitter = getAddress(log.address);
    if (emitter === keystore) {
      const parsed = KEYSTORE_EVENTS.parseLog(log);
      if (parsed === null || parsed.name !== "LeafWritten") continue;
      const a = parsed.args;
      keystoreEvents.push({
        slot: BigInt(a.slot),
        op: Number(a.op),
        leaf: BigInt(a.leaf),
        version: BigInt(a.version),
        spendCommit: BigInt(a.spendCommit),
        recoveryCommit: BigInt(a.recoveryCommit),
        pendingCommit: BigInt(a.pendingCommit),
        pendingEta: BigInt(a.pendingEta),
        newRoot: BigInt(a.newRoot),
      });
      continue;
    }
    if (emitter !== pool) continue;
    const parsed = POOL_EVENTS.parseLog(log);
    if (parsed === null) continue;
    const a = parsed.args;
    switch (parsed.name) {
      case "GenesisSeeded":
        if (BigInt(a.chainId) !== range.chainId)
          throw new PoolHistoryError(
            `the pool was seeded for chain ${a.chainId}, the reader expects ${range.chainId}`,
          );
        if (BigInt(a.genesisLeaf) !== expectedGenesis)
          throw new PoolHistoryError(
            `the pool's genesis leaf ${a.genesisLeaf} is not the genesis leaf of chain ${range.chainId}`,
          );
        seeded = true;
        break;
      case "ComplianceKeyRotated":
        complianceKeys.push({
          version: BigInt(a.newVersion),
          key: { x: BigInt(a.newX), y: BigInt(a.newY) },
        });
        break;
      case "SenderRecord":
        if (open !== null) actions.push(closeAction(open));
        open = {
          at: where(log),
          record: [BigInt(a.record0), BigInt(a.record1)],
          nullifiers: [],
          outputs: [],
        };
        break;
      case "NullifierSpent": {
        const current = within(log, "a nullifier");
        if (current.outputs.length > 0)
          throw new PoolHistoryError(
            `a nullifier at ${where(log)} follows an output of the same action`,
          );
        current.nullifiers.push(BigInt(a.nullifierHash));
        break;
      }
      case "NewNote":
        within(log, "a note").outputs.push({
          kind: "self",
          position: 0n,
          leafIndex: BigInt(a.leafIndex),
          leaf: BigInt(a.commitment),
          ephX: BigInt(a.ephemeralPK_x),
          ciphertext: words(a.packedCiphertext),
        });
        break;
      case "NewPrivateMemo":
        within(log, "a payment").outputs.push({
          kind: "payment",
          position: 0n,
          leafIndex: BigInt(a.leafIndex),
          leaf: BigInt(a.commitment),
          tag: BigInt(a.tag),
          ephX: BigInt(a.ephemeralPK_x),
          cekWrap: BigInt(a.cekWrap),
          ciphertext: words(a.packedCiphertext),
        });
        break;
      case "NewPublicMemo":
        // An escrow anyone may post: it writes no leaf and spends no note, so it is no part of any wallet's notes.
        break;
      case "ModuleSettled":
        throw new PoolHistoryError(
          `a ModuleSettled at ${where(log)}: a settlement module's nullifiers and notes carry no SenderRecord, and this reader cannot place them in an action`,
        );
      case "KeystoreFailover":
        throw new PoolHistoryError(
          `a KeystoreFailover to ${getAddress(a.successor)} at ${where(log)}: spends read that keystore until ${a.until}, and this reader reads only ${keystore}, so accounts registered or rotated there would be missing from the restore`,
        );
      default:
        break;
    }
  }
  if (open !== null) actions.push(closeAction(open));
  if (!seeded)
    throw new PoolHistoryError(
      `no GenesisSeeded from ${pool} in blocks ${range.fromBlock}..${range.toBlock}; start the range at the pool's deployment`,
    );
  try {
    await KeystoreTree.fromEvents(keystoreEvents, range.keystoreRoot);
  } catch (err) {
    if (!(err instanceof KeystoreInputError)) throw err;
    throw new PoolHistoryError(
      `keystore ${keystore} from block ${range.keystoreFromBlock}: ${err.message}`,
    );
  }
  const history: PoolHistory = {
    chainId: range.chainId,
    complianceKeys,
    actions,
    keystore: {
      address: keystore,
      root: range.keystoreRoot,
      events: keystoreEvents,
    },
  };
  assertPoolHistory(history);
  return history;
}
