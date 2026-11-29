import { Fr } from "@aztec/foundation/fields";
import { DARK_POOL_INTERFACE, EVENT_TOPICS } from "../abi.js";
import type { ChainReader } from "../chain/chainReader.js";
import { invalidResponse, type BlockId, type BlockRef } from "../chain/rpc.js";
import {
  MAX_STABLE_READ_ATTEMPTS,
  newestCanonical,
  readAtStableHead,
  stillCanonical,
  type LogSource,
  type RawLog,
} from "../chain/logs.js";
import { deploymentBlock, type ChainConfig } from "../config.js";
import { describeCause, WalletRuntimeError } from "../errors.js";
import type { NoteStore } from "../store/noteStore.js";

export interface NullifierSweepDeps {
  readonly config: ChainConfig;
  readonly chain: Pick<ChainReader, "latest" | "blockByNumber">;
  readonly logs: LogSource;
}

/**
 * Marks spent every stored note whose nullifier the pool has published, reading the WHOLE public
 * `NullifierSpent` set from where the last sweep stopped to `latest`. Never a per-nullifier query: asking
 * the node about our own nullifiers tells it which notes are ours. The read starts after a checkpoint whose
 * anchor block is still canonical, and is applied only if that block is still canonical once the read is
 * done. A read whose starting checkpoint was lowered before it could be applied (a rollback, or a note found
 * in an older block) is discarded and read again.
 */
export async function sweepNullifiers(
  deps: NullifierSweepDeps,
  notes: NoteStore,
): Promise<BlockRef> {
  let lastHead: BlockRef | undefined;
  for (let attempt = 1; attempt <= MAX_STABLE_READ_ATTEMPTS; attempt++) {
    const anchor = await canonicalAnchor(deps, notes);
    const startedAfter = notes.sweptThrough;
    const from = Math.max(deploymentBlock(deps.config), startedAfter + 1);
    const { head, value } = await readAtStableHead(
      deps.chain,
      async (h, logsTo) =>
        from <= h.number
          ? logsTo([EVENT_TOPICS.NullifierSpent], from)
          : Promise.resolve([]),
      deps.logs,
    );
    lastHead = head;
    // A reorg under the anchor during the read replaced blocks below `from` that this read never covered.
    if (anchor !== null && !(await stillCanonical(deps.chain, anchor))) {
      continue;
    }
    const spends = value.map(spendOf);
    if (await notes.markSpent(spends, head, startedAfter)) return head;
  }
  throw new WalletRuntimeError(
    "HEAD_REORGED",
    `the sweep checkpoint was lowered, or the block it stands on left the chain, under each of ${MAX_STABLE_READ_ATTEMPTS} nullifier sweeps before one could be applied (last head ${lastHead?.number ?? "none"}); sync the wallet again`,
    {
      attempts: String(MAX_STABLE_READ_ATTEMPTS),
      head: String(lastHead?.number ?? ""),
    },
  );
}

/**
 * The block the sweep checkpoint stands on, confirmed canonical by hash. When the stored sweep head left the
 * chain, the blocks the last sweep read above the fork were replaced unread, so the checkpoint first drops to
 * the newest discovery head below it that is still canonical, under the same walk-back and `REORG_TOO_DEEP`
 * bound a sync's rollback uses, or to the deployment block when every one of them left the chain above that
 * bound. Null when the read starts from the deployment block and so trusts no checkpoint.
 */
async function canonicalAnchor(
  deps: NullifierSweepDeps,
  notes: NoteStore,
): Promise<BlockId | null> {
  const head = notes.sweptHead;
  if (head === null || (await stillCanonical(deps.chain, head))) return head;
  const { maxReorgBlocks } = deps.config;
  const anchor = await newestCanonical(
    deps.chain,
    [...(notes.cursor === null ? [] : [notes.cursor]), ...notes.heads].filter(
      (b) => b.number < head.number,
    ),
    head.number - maxReorgBlocks,
    maxReorgBlocks,
  );
  await notes.resweepFrom(
    anchor === null ? deploymentBlock(deps.config) : anchor.number + 1,
  );
  return anchor;
}

function spendOf(log: RawLog): {
  readonly nullifier: Fr;
  readonly block: { readonly number: number; readonly hash: string };
  readonly txHash: string;
} {
  let nullifier: unknown;
  try {
    nullifier = DARK_POOL_INTERFACE.parseLog({
      topics: [...log.topics],
      data: log.data,
    })?.args[0];
  } catch (cause) {
    return invalidResponse(
      "eth_getLogs NullifierSpent",
      log,
      `does not decode: ${describeCause(cause)}`,
    );
  }
  let field: Fr;
  try {
    if (typeof nullifier !== "string") throw new Error("no nullifier");
    field = new Fr(BigInt(nullifier));
  } catch (cause) {
    return invalidResponse(
      "eth_getLogs NullifierSpent",
      log,
      `carries no field element: ${describeCause(cause)}`,
    );
  }
  return {
    nullifier: field,
    block: { number: log.blockNumber, hash: log.blockHash },
    txHash: log.transactionHash,
  };
}
