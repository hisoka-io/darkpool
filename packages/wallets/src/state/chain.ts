/**
 * The pool's history read from chain logs: DarkPool's rows and compliance key announcements and the Keystore's leaf
 * events, over a block range, in log order. Every action emits its `SenderRecord` first, then its nullifiers, then
 * its outputs in statement order, so a record opens an action and the rows after it belong to that action until the
 * next record. A completed partial note is a `NewNote` followed by the `NoteCompleted` naming its core. A settlement
 * module's action emits no record: its nullifiers, then its notes, then `ModuleSettled`; a nullifier that cannot
 * belong to the open action (it follows an output, or no record came yet) starts one. Public-payer escrows and refunds
 * write no leaf and spend no note: the reader decodes them and adds no row. Each keystore the pool fails over to
 * (`KeystoreFailover`) or adopts after the kernel freeze (`KeystoreAdopted`) is read too, from the keystore's
 * deployment block: its `SeededFrom` and its own `LeafWritten` events, checked against its `currentRoot` at the last
 * block read (`failoverKeystoreRoot`), so a restore finds the accounts of every keystore the pool's spends read. A
 * reinitialization (the way a keystore repoint ships before the kernel freeze) is refused: spends then read a keystore
 * this reader does not follow.
 * Every settlement module the pool registered (`ModuleRegistered`) is read too:
 * its party `SenderRecord`s come before the pool's rows of the settlement and ride with it, and each `SolverFeeNote`
 * after it turns the note it names into a fee row with its tag and wrapped CEK; a module log the reader does not know,
 * a record no settlement follows, or a fee event naming no note of the last settlement is refused. Every other pool event is one the pool
 * declares and the reader names in `POOL_PASSIVE_EVENTS`; a pool log matching neither list is refused, so a new or
 * renamed event fails the read instead of being skipped. The result passes `assertPoolHistory`, and the
 * keystore's events replay from the empty root to the keystore's root at the last block read, so a missing or
 * reordered log fails here.
 */
import { type EventFragment, getAddress, Interface, type Result } from "ethers";
import { genesisLeaf } from "../merkle/genesis.js";
import type { ComplianceKeyEpoch } from "./complianceKeys.js";
import {
  assertPoolHistory,
  type FailoverKeystore,
  type KeystoreLeafWritten,
  type OutputRow,
  type PoolActionRow,
  type PoolCircuit,
  type PoolHistory,
  PoolHistoryError,
} from "./history.js";
import { replayTrusted, trustedKeystores } from "./keystores.js";

/** The events a restore reads, as DarkPool.sol, ExitControls.sol (emitted by the pool) and Keystore.sol declare them. */
export const POOL_EVENTS = new Interface([
  "event GenesisSeeded(uint256 indexed chainId, bytes32 genesisLeaf)",
  "event ComplianceKeyRotated(uint256 oldVersion, uint256 newVersion, uint256 newX, uint256 newY)",
  "event SenderRecord(uint256 record0, uint256 record1)",
  "event NullifierSpent(bytes32 indexed nullifierHash)",
  "event NewNote(uint256 indexed leafIndex, bytes32 indexed commitment, uint256 ephemeralPK_x, bytes32[5] packedCiphertext)",
  "event NewPrivateMemo(uint256 indexed leafIndex, bytes32 indexed commitment, uint256 indexed tag, uint256 ephemeralPK_x, uint256 cekWrap, bytes32[7] packedCiphertext)",
  "event NoteCompleted(uint256 indexed leafIndex, bytes32 indexed core)",
  "event ModuleSettled(address indexed controller, uint256 firstLeafIndex, uint256 outputCount)",
  "event KeystoreFailover(address successor, uint256 until)",
  "event KeystoreAdopted(address keystore)",
  "event Initialized(uint64 version)",
  "event PostingPaid(bytes32 indexed escrow, bytes32 indexed leaf, bytes32 indexed core, uint256 assetId, uint256 value, uint256 minValue, address refundTo, uint64 expiry)",
  "event PostingRefunded(bytes32 indexed escrow, bytes32 indexed leaf, address refundTo, uint256 value)",
]);

/** The pool's other events: administration, pauses and the freeze, outflow-ledger settings, second-proof records and
 *  deposits/withdrawals, which change no
 *  history row. Together with
 *  `POOL_EVENTS` this is every event DarkPool's ABI declares. */
export const POOL_PASSIVE_EVENTS = new Interface([
  "event AssetPolicyUpdated(address previousPolicy, address policy)",
  "event CheckpointSaved(bytes32 indexed root, uint256 leafCount)",
  "event DefaultAdminDelayChangeCanceled()",
  "event DefaultAdminDelayChangeScheduled(uint48 newDelay, uint48 effectSchedule)",
  "event DefaultAdminTransferCanceled()",
  "event DefaultAdminTransferScheduled(address indexed newAdmin, uint48 acceptSchedule)",
  "event Deposited(address indexed depositor, address indexed asset, uint256 value)",
  "event ExitCircuitReopened(uint256 indexed circuitId)",
  "event ExitCircuitSuspended(uint256 indexed circuitId, uint256 until)",
  "event ExitQueueSet(address previousQueue, address queue)",
  "event FreezeCommitted(bytes32 commitment)",
  "event FreezeKeyRootSet(bytes32 keyRoot)",
  "event FreezeSecretUsed(bytes32 leaf, bool raised)",
  "event FreezeSunsetSet(uint256 sunsetAt)",
  "event Frozen(bytes32 indexed trigger, bytes32 evidenceHash, uint256 until, address by)",
  "event HardPaused(address indexed by, uint256 until)",
  "event HardPauseLifted(address indexed by)",
  "event HookRootChanged(uint256 previousHookRoot, uint256 hookRoot, uint64 previousExpiresAt)",
  "event KernelFrozen(address indexed by)",
  "event MainDoorHeld(address indexed by, uint256 declaredAt, uint256 exitsHeldUntil)",
  "event MainDoorReleased(address indexed by)",
  "event ModuleDisabled(address indexed controller, address by)",
  "event ModuleEnabled(address indexed controller)",
  "event ModuleRegistered(address indexed controller, address verifier, uint8 nullifierCount, uint8 outputCount, uint8 extraCount, uint32 maxPast, uint32 maxFuture)",
  "event ModuleVerifierUpdated(address indexed controller, address verifier)",
  "event OutflowLimitsSet(address indexed asset, uint128 instantBudget, uint128 dailyLimit)",
  "event Paused(address account)",
  "event PreviousComplianceKeyRevoked(uint256 version)",
  "event RoleAdminChanged(bytes32 indexed role, bytes32 indexed previousAdminRole, bytes32 indexed newAdminRole)",
  "event RoleGranted(bytes32 indexed role, address indexed account, address indexed sender)",
  "event RoleRevoked(bytes32 indexed role, address indexed account, address indexed sender)",
  "event SecondProofRecorded(bytes32 indexed word, address verifier)",
  "event Unfrozen(address by, uint256 nextFreezeAt)",
  "event Unpaused(address account)",
  "event Upgraded(address indexed implementation)",
  "event VerifierUpdated(uint256 indexed circuitId, address previousVerifier, address verifier)",
  "event Withdrawal(bytes32 indexed nullifierHash, address indexed recipient, address relayer)",
]);

/** The events a settlement module emits around the pool's settle call (KageSettlement.sol). */
export const MODULE_EVENTS = new Interface([
  "event SenderRecord(uint256 record0, uint256 record1)",
  "event SolverFeeNote(uint256 indexed tag, bytes32 leaf, uint256 cekWrap)",
  "event KageSwapSettled(bytes32 takerNullifier, bytes32 makerNullifier)",
]);

const MODULE_REGISTERED = POOL_PASSIVE_EVENTS.getEvent("ModuleRegistered");

export const KEYSTORE_EVENTS = new Interface([
  "event LeafWritten(uint256 indexed slot, uint8 op, bytes32 leaf, uint256 version, bytes32 spendCommit, bytes32 recoveryCommit, bytes32 pendingCommit, uint256 pendingEta, bytes32 newRoot)",
  "event SeededFrom(address indexed predecessor, bytes32 seedRoot)",
]);

const KEYSTORE_FAILOVER = POOL_EVENTS.getEvent("KeystoreFailover");
const KEYSTORE_ADOPTED = POOL_EVENTS.getEvent("KeystoreAdopted");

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
  /** The `currentRoot` at `toBlock` of a keystore the pool failed over to or adopted. Needed once the range holds a
   *  `KeystoreFailover` or `KeystoreAdopted` naming a keystore other than `keystore`: the replay of that keystore's
   *  events must end there, or an event is missing. */
  readonly failoverKeystoreRoot?: (keystore: string) => Promise<bigint>;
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
  { circuit: "posting", inputs: 0, outputs: "" },
  { circuit: "publicPayment", inputs: 0, outputs: "completed" },
];

const ADAPTOR_KINDS = /^self(,completed)+$/;

interface OpenAction {
  readonly at: string;
  readonly record: [bigint, bigint];
  readonly nullifiers: bigint[];
  readonly outputs: OutputRow[];
}

/** A module settlement's rows, from its first nullifier until its `ModuleSettled`. */
interface OpenSettlement {
  readonly at: string;
  readonly nullifiers: bigint[];
  readonly outputs: OutputRow[];
}

async function logsOf(
  source: LogSource,
  address: string[],
  fromBlock: number,
  toBlock: number,
  span: number,
): Promise<ChainLog[]> {
  const logs: ChainLog[] = [];
  for (let from = fromBlock; from <= toBlock; ) {
    const to = Math.min(from + span - 1, toBlock);
    logs.push(
      ...(await source.getLogs({ address, fromBlock: from, toBlock: to })),
    );
    from = to + 1;
  }
  return logs;
}

function where(log: ChainLog): string {
  return `block ${log.blockNumber} log ${log.index}`;
}

function closeAction(open: OpenAction): PoolActionRow {
  const kinds = open.outputs.map((o) => o.kind).join(",");
  const circuit =
    SHAPES.find(
      (s) => s.inputs === open.nullifiers.length && s.outputs === kinds,
    )?.circuit ??
    (open.nullifiers.length === 1 && ADAPTOR_KINDS.test(kinds)
      ? "adaptor"
      : undefined);
  if (circuit === undefined)
    throw new PoolHistoryError(
      `the action at ${open.at} spends ${open.nullifiers.length} notes and mints [${kinds}], which no note circuit does`,
    );
  return {
    circuit,
    nullifiers: open.nullifiers,
    outputs: open.outputs.map((o, i) => ({ ...o, position: BigInt(i) })),
    record: open.record,
  };
}

const words = (v: readonly string[]): bigint[] => v.map((w) => BigInt(w));

interface ParsedLog {
  readonly name: string;
  readonly args: Result;
}

/** `Interface.parseLog` and `getAddress` for one read. ethers hashes an interface's event signatures again for every
 *  log it matches and an address again for every checksum, so each distinct topic and address is worked out once. */
class LogParser {
  readonly #events = new Map<Interface, Map<string, EventFragment | null>>();
  readonly #addresses = new Map<string, string>();

  parse(face: Interface, log: ChainLog): ParsedLog | null {
    const topic = log.topics[0];
    let events = this.#events.get(face);
    if (events === undefined) this.#events.set(face, (events = new Map()));
    let event = events.get(topic);
    if (event === undefined) events.set(topic, (event = face.getEvent(topic)));
    return event === null
      ? null
      : {
          name: event.name,
          args: face.decodeEventLog(event, log.data, log.topics),
        };
  }

  address(raw: string): string {
    let checksummed = this.#addresses.get(raw);
    if (checksummed === undefined)
      this.#addresses.set(raw, (checksummed = getAddress(raw)));
    return checksummed;
  }
}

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
  const logs = await logsOf(
    source,
    [pool, keystore],
    range.keystoreFromBlock,
    range.toBlock,
    range.maxBlockSpan,
  );
  const parser = new LogParser();
  const modules = new Set<string>();
  const successors = new Map<string, MutableFailover>();
  for (const log of [...logs].sort(
    (a, b) => a.blockNumber - b.blockNumber || a.index - b.index,
  ))
    if (parser.address(log.address) === pool) {
      if (log.topics[0] === MODULE_REGISTERED?.topicHash) {
        const parsed = parser.parse(POOL_PASSIVE_EVENTS, log);
        if (parsed !== null) modules.add(getAddress(parsed.args.controller));
      } else if (
        log.topics[0] === KEYSTORE_FAILOVER?.topicHash ||
        log.topics[0] === KEYSTORE_ADOPTED?.topicHash
      ) {
        const parsed = parser.parse(POOL_EVENTS, log);
        const successor =
          parsed === null
            ? null
            : getAddress(
                parsed.name === "KeystoreAdopted"
                  ? parsed.args.keystore
                  : parsed.args.successor,
              );
        if (
          successor !== null &&
          successor !== keystore &&
          !successors.has(successor)
        )
          successors.set(successor, {
            address: successor,
            until: [],
            seededFrom: null,
            events: [],
          });
      }
    }
  if (successors.size > 0)
    logs.push(
      ...(await logsOf(
        source,
        [...successors.keys()],
        range.keystoreFromBlock,
        range.toBlock,
        range.maxBlockSpan,
      )),
    );
  if (modules.size > 0)
    logs.push(
      ...(await logsOf(
        source,
        [...modules],
        range.fromBlock,
        range.toBlock,
        range.maxBlockSpan,
      )),
    );
  logs.sort((a, b) => a.blockNumber - b.blockNumber || a.index - b.index);

  const complianceKeys: ComplianceKeyEpoch[] = [];
  const actions: PoolActionRow[] = [];
  const keystoreEvents: KeystoreLeafWritten[] = [];
  const adoptedKeystores: string[] = [];
  let open: OpenAction | null = null;
  let settling: OpenSettlement | null = null;
  let partyRecords: { at: string; record: [bigint, bigint] }[] = [];
  let lastSettlement: number | null = null;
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
    const emitter = parser.address(log.address);
    if (emitter === keystore) {
      const written = leafWritten(parser, log);
      if (written !== null) keystoreEvents.push(written);
      continue;
    }
    const successor = successors.get(emitter);
    if (successor !== undefined) {
      const parsed = parser.parse(KEYSTORE_EVENTS, log);
      if (parsed?.name === "SeededFrom") {
        if (successor.seededFrom !== null || successor.events.length > 0)
          throw new PoolHistoryError(
            `failover keystore ${emitter} logs a SeededFrom at ${where(log)} after its first event; a SeededKeystore emits it once, at construction`,
          );
        successor.seededFrom = {
          predecessor: getAddress(parsed.args.predecessor),
          root: BigInt(parsed.args.seedRoot),
        };
      } else {
        const written = leafWritten(parser, log);
        if (written !== null) successor.events.push(written);
      }
      continue;
    }
    if (modules.has(emitter)) {
      const parsed = parser.parse(MODULE_EVENTS, log);
      if (parsed === null)
        throw new PoolHistoryError(
          `settlement module ${emitter} log at ${where(log)} has topic ${log.topics[0] ?? "(none)"}, an event this reader does not know; update the reader to the module's ABI`,
        );
      const a = parsed.args;
      if (parsed.name === "SenderRecord") {
        if (settling !== null)
          throw new PoolHistoryError(
            `a module record at ${where(log)} inside the settlement from ${settling.at}`,
          );
        partyRecords.push({
          at: where(log),
          record: [BigInt(a.record0), BigInt(a.record1)],
        });
      } else if (parsed.name === "SolverFeeNote") {
        const settled =
          lastSettlement === null ? undefined : actions[lastSettlement];
        const k =
          settled?.outputs.findIndex(
            (o) => o.kind === "self" && o.leaf === BigInt(a.leaf),
          ) ?? -1;
        if (settled === undefined || lastSettlement === null || k < 0)
          throw new PoolHistoryError(
            `a SolverFeeNote at ${where(log)} names leaf ${a.leaf}, which is no plain note of the last settlement`,
          );
        const row = settled.outputs[k];
        const outputs = [...settled.outputs];
        outputs[k] = {
          kind: "fee",
          position: row.position,
          leafIndex: row.leafIndex,
          leaf: row.leaf,
          tag: BigInt(a.tag),
          ephX: row.ephX,
          cekWrap: BigInt(a.cekWrap),
          ciphertext: row.ciphertext,
        };
        actions[lastSettlement] = { ...settled, outputs };
      }
      continue;
    }
    if (emitter !== pool) continue;
    const parsed = parser.parse(POOL_EVENTS, log);
    if (parsed === null) {
      if (parser.parse(POOL_PASSIVE_EVENTS, log) !== null) continue;
      throw new PoolHistoryError(
        `pool log at ${where(log)} has topic ${log.topics[0] ?? "(none)"}, an event this reader does not know; update the reader to the pool's ABI`,
      );
    }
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
        if (partyRecords.length > 0)
          throw new PoolHistoryError(
            `module records from ${partyRecords[0].at} are followed by a pool record at ${where(log)}, not by a settlement`,
          );
        if (settling !== null)
          throw new PoolHistoryError(
            `the settlement rows from ${settling.at} end at ${where(log)} without a ModuleSettled`,
          );
        if (open !== null) actions.push(closeAction(open));
        open = {
          at: where(log),
          record: [BigInt(a.record0), BigInt(a.record1)],
          nullifiers: [],
          outputs: [],
        };
        break;
      case "NullifierSpent": {
        const nf = BigInt(a.nullifierHash);
        if (settling !== null) {
          if (settling.outputs.length > 0)
            throw new PoolHistoryError(
              `a nullifier at ${where(log)} follows a note of the settlement from ${settling.at}`,
            );
          settling.nullifiers.push(nf);
        } else if (
          open === null ||
          open.outputs.length > 0 ||
          partyRecords.length > 0
        )
          settling = { at: where(log), nullifiers: [nf], outputs: [] };
        else open.nullifiers.push(nf);
        break;
      }
      case "NewNote":
        (settling ?? within(log, "a note")).outputs.push({
          kind: "self",
          position: 0n,
          leafIndex: BigInt(a.leafIndex),
          leaf: BigInt(a.commitment),
          ephX: BigInt(a.ephemeralPK_x),
          ciphertext: words(a.packedCiphertext),
        });
        break;
      case "NoteCompleted": {
        const current = within(log, "a completion");
        const last = current.outputs.at(-1);
        if (
          settling !== null ||
          last === undefined ||
          last.kind !== "self" ||
          last.leafIndex !== BigInt(a.leafIndex)
        )
          throw new PoolHistoryError(
            `a NoteCompleted for leaf ${a.leafIndex} at ${where(log)} does not follow that leaf's NewNote`,
          );
        current.outputs[current.outputs.length - 1] = {
          ...last,
          kind: "completed",
          core: BigInt(a.core),
        };
        break;
      }
      case "NewPrivateMemo":
        if (settling !== null)
          throw new PoolHistoryError(
            `a payment at ${where(log)} inside the settlement from ${settling.at}; a module mints plain notes only`,
          );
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
      case "ModuleSettled": {
        let rows: OpenSettlement;
        if (settling !== null) {
          rows = settling;
          if (open !== null) actions.push(closeAction(open));
        } else {
          // The module's nullifiers came right after a record with no rows of its own: a posting's.
          const current = within(log, "a module settlement");
          rows = current;
          actions.push(
            closeAction({ ...current, nullifiers: [], outputs: [] }),
          );
        }
        open = null;
        settling = null;
        const count = Number(a.outputCount);
        if (
          rows.outputs.length !== count ||
          (count > 0 && rows.outputs[0].leafIndex !== BigInt(a.firstLeafIndex))
        )
          throw new PoolHistoryError(
            `the ModuleSettled at ${where(log)} names ${count} notes from leaf ${a.firstLeafIndex}; the settlement from ${rows.at} logged ${rows.outputs.length}`,
          );
        actions.push({
          circuit: "settle",
          nullifiers: rows.nullifiers,
          outputs: rows.outputs.map((o, i) => ({ ...o, position: BigInt(i) })),
          record: null,
          ...(partyRecords.length > 0
            ? { moduleRecords: partyRecords.map((r) => r.record) }
            : {}),
        });
        partyRecords = [];
        lastSettlement = actions.length - 1;
        break;
      }
      case "KeystoreFailover": {
        const to = getAddress(a.successor);
        if (to !== keystore) successors.get(to)?.until.push(BigInt(a.until));
        break;
      }
      case "KeystoreAdopted":
        adoptedKeystores.push(getAddress(a.keystore));
        break;
      case "Initialized":
        if (BigInt(a.version) !== 1n)
          throw new PoolHistoryError(
            `the pool reinitialized to version ${a.version} at ${where(log)}: before the kernel freeze a keystore repoint ships as a reinitialization, and this reader reads only ${keystore}; update the reader to that upgrade`,
          );
        break;
      case "PostingPaid":
      case "PostingRefunded":
        break;
      default:
        throw new PoolHistoryError(
          `pool event ${parsed.name} at ${where(log)} has no case in the reader`,
        );
    }
  }
  if (settling !== null)
    throw new PoolHistoryError(
      `the settlement rows from ${settling.at} end without a ModuleSettled; read past the settlement's transaction`,
    );
  if (partyRecords.length > 0)
    throw new PoolHistoryError(
      `module records from ${partyRecords[0].at} are followed by no settlement; read past the settlement's transaction`,
    );
  if (open !== null) actions.push(closeAction(open));
  if (!seeded)
    throw new PoolHistoryError(
      `no GenesisSeeded from ${pool} in blocks ${range.fromBlock}..${range.toBlock}; start the range at the pool's deployment`,
    );
  const failoverKeystores: FailoverKeystore[] = [];
  for (const s of successors.values()) {
    if (range.failoverKeystoreRoot === undefined)
      throw new PoolHistoryError(
        `the pool failed over to or adopted keystore ${s.address}; pass failoverKeystoreRoot so the reader can check that keystore's events against its current root at block ${range.toBlock}`,
      );
    failoverKeystores.push({
      ...s,
      root: await range.failoverKeystoreRoot(s.address),
    });
  }
  const history: PoolHistory = {
    chainId: range.chainId,
    pool,
    complianceKeys,
    actions,
    keystore: {
      address: keystore,
      root: range.keystoreRoot,
      events: keystoreEvents,
    },
    ...(failoverKeystores.length > 0 ? { failoverKeystores } : {}),
    ...(adoptedKeystores.length > 0 ? { adoptedKeystores } : {}),
  };
  assertPoolHistory(history);
  const trusted = trustedKeystores(history);
  for (const [i, t] of trusted.entries()) {
    try {
      await replayTrusted(t);
    } catch (err) {
      if (!(err instanceof PoolHistoryError)) throw err;
      if (i > 0)
        throw new PoolHistoryError(
          `failover or adopted keystore ${t.address} does not replay, so this reader stops; on chain, notes a key owns spend with no keystore and are unaffected: ${err.message}`,
        );
      throw new PoolHistoryError(
        `keystore ${keystore} from block ${range.keystoreFromBlock}: ${err.message}`,
      );
    }
  }
  return history;
}

interface MutableFailover {
  readonly address: string;
  readonly until: bigint[];
  seededFrom: FailoverKeystore["seededFrom"];
  readonly events: KeystoreLeafWritten[];
}

function leafWritten(
  parser: LogParser,
  log: ChainLog,
): KeystoreLeafWritten | null {
  const parsed = parser.parse(KEYSTORE_EVENTS, log);
  if (parsed === null || parsed.name !== "LeafWritten") return null;
  const a = parsed.args;
  return {
    slot: BigInt(a.slot),
    op: Number(a.op),
    leaf: BigInt(a.leaf),
    version: BigInt(a.version),
    spendCommit: BigInt(a.spendCommit),
    recoveryCommit: BigInt(a.recoveryCommit),
    pendingCommit: BigInt(a.pendingCommit),
    pendingEta: BigInt(a.pendingEta),
    newRoot: BigInt(a.newRoot),
  };
}
