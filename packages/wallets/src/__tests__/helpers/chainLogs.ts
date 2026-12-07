// A pool history written back as the logs DarkPool and Keystore emit for it, in emission order: the keystore's leaf
// events in block 1 (the keystore exists and takes registrations before the pool), the genesis seed and the
// compliance keys in block 2 (the pool's deployment), then per action (one block each) its sender record, nullifiers
// and outputs in statement order.
import { getAddress } from "ethers";
import { EMPTY_ROOT } from "../../keystore/constants";
import { genesisLeaf } from "../../merkle/genesis";
import {
  type ChainLog,
  KEYSTORE_EVENTS,
  type LogSource,
  POOL_EVENTS,
  type PoolHistory,
} from "../../state";

const hex32 = (v: bigint) => `0x${v.toString(16).padStart(64, "0")}`;

export const POOL = getAddress("0x00000000000000000000000000000000000000b1");
export const KEYSTORE_BLOCK = 1;
export const POOL_BLOCK = 2;

/** The keystore's root after its last event, as `currentRoot` reads at the last block. */
export function keystoreRootOf(history: PoolHistory): bigint {
  return history.keystore.events.at(-1)?.newRoot ?? EMPTY_ROOT;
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
  for (const a of history.actions) {
    block++;
    pool("SenderRecord", [a.record[0], a.record[1]]);
    for (const nf of a.nullifiers) pool("NullifierSpent", [hex32(nf)]);
    for (const o of a.outputs)
      if (o.kind === "self")
        pool("NewNote", [
          o.leafIndex,
          hex32(o.leaf),
          o.ephX,
          o.ciphertext.map(hex32),
        ]);
      else
        pool("NewPrivateMemo", [
          o.leafIndex,
          hex32(o.leaf),
          o.tag,
          o.ephX,
          o.cekWrap,
          o.ciphertext.map(hex32),
        ]);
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
