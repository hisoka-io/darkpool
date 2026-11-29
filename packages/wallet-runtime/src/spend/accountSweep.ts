import type { Point } from "@zk-kit/baby-jubjub";
import { decodeHisokaAddress, type IDarkAccount } from "@hisoka/wallets";
import { planKeySweep } from "@hisoka/wallets/tx";
import { describeCause, WalletRuntimeError } from "../errors.js";
import { DISCOVERY_LOOKAHEAD, MAX_DISCOVERY_INDEX } from "../discovery/sync.js";
import type { NoteStore, StoredNote } from "../store/noteStore.js";
import type { SpendPipeline } from "./pipeline.js";

export interface AccountSweepDeps {
  readonly pipeline: Pick<SpendPipeline, "transfer">;
  readonly notes: Pick<NoteStore, "notes">;
  readonly account: Pick<IDarkAccount, "getSelfSpendPub" | "getIncomingPub">;
  /** Brings discovery and the nullifier sweep to the chain head before the notes are read. */
  readonly sync: () => Promise<void>;
  /** Highest incoming address index issued (the PSS counter), the same reading `WalletSyncDeps.highWater` takes. */
  readonly highWater: () => Promise<{ readonly incoming: number }>;
}

export interface AccountSweepOptions {
  /** Passed to every transfer; the same rule as `ActionOptions.selfSubmit`. */
  readonly selfSubmit?: boolean;
  /**
   * Assets to move first, as 32-byte hex words (`SweptNote.asset`); every other asset follows in the order its
   * first note sits in the tree. Within an asset the largest note goes first.
   */
  readonly assetOrder?: readonly string[];
  readonly onProgress?: (event: AccountSweepEvent) => void;
}

export interface SweptNote {
  readonly leafIndex: number;
  readonly asset: string;
  readonly value: bigint;
  readonly planId: string;
  readonly txHash: string;
}

/** A note the sweep could not move this run; `code` says why and whether a later run can (see `sweepAccount`). */
export interface UnsweptNote {
  readonly leafIndex: number;
  readonly asset: string;
  readonly value: bigint;
  readonly code: string;
  readonly message: string;
}

export type AccountSweepEvent =
  | {
      readonly kind: "planned";
      readonly notes: readonly {
        readonly leafIndex: number;
        readonly asset: string;
        readonly value: bigint;
      }[];
    }
  | {
      readonly kind: "sending";
      readonly leafIndex: number;
      readonly position: number;
      readonly total: number;
    }
  | ({ readonly kind: "swept" } & SweptNote)
  | ({ readonly kind: "failed" } & UnsweptNote);

export interface AccountSweepResult {
  readonly destination: string;
  readonly swept: readonly SweptNote[];
  readonly unswept: readonly UnsweptNote[];
  /** True when every unspent note of non-zero value moved this run. */
  readonly complete: boolean;
}

function assetHex(note: StoredNote): string {
  return `0x${note.note.assetId.toBigInt().toString(16).padStart(64, "0")}`;
}

function samePoint(a: Point<bigint>, b: Point<bigint>): boolean {
  return a[0] === b[0] && a[1] === b[1];
}

function decodeDestination(destination: string): Point<bigint> {
  try {
    return decodeHisokaAddress(destination).inPub;
  } catch (cause) {
    throw new WalletRuntimeError(
      "SWEEP_DESTINATION_INVALID",
      `the sweep destination is not a private payment address: ${describeCause(cause)}`,
      { destination, reason: "UNDECODABLE" },
      cause,
    );
  }
}

/**
 * Refuses a destination the swept account owns. The incoming window covers every address issued (unpaid ones
 * included) and every address discovery found used, plus the lookahead, read after `sync` so the notes found
 * by that sync count.
 */
async function refuseOwnDestination(
  destination: string,
  inPub: Point<bigint>,
  deps: AccountSweepDeps,
): Promise<void> {
  const own = [await deps.account.getSelfSpendPub()];
  const received = deps.notes.notes.reduce(
    (max, n) =>
      n.origin === "incoming" ? Math.max(max, n.derivationIndex) : max,
    0,
  );
  const issued = (await deps.highWater()).incoming;
  if (!Number.isSafeInteger(issued) || issued < 0) {
    throw new WalletRuntimeError(
      "SWEEP_ABORTED",
      `the incoming address high-water ${issued} is not a non-negative integer, so the own-account check cannot run`,
      { highWater: String(issued), swept: "0", planned: "0" },
    );
  }
  const last = Math.min(
    MAX_DISCOVERY_INDEX,
    Math.max(received, issued) + DISCOVERY_LOOKAHEAD,
  );
  for (let i = 0; i <= last; i++) {
    own.push(await deps.account.getIncomingPub(BigInt(i)));
  }
  if (own.some((p) => samePoint(p, inPub))) {
    throw new WalletRuntimeError(
      "SWEEP_DESTINATION_INVALID",
      "the sweep destination belongs to the account being swept; sweep to an address of a freshly created account",
      { destination, reason: "OWN_ACCOUNT" },
    );
  }
}

/**
 * The theft response: moves every unspent note of the account, whole, to one address of a fresh account, one
 * transfer per note in `planKeySweep` order (asset by asset, largest note first). Run it as soon as a key may be
 * stolen; the thief's copy of the key spends as fast as the owner's.
 *
 * Each note's failure is recorded and the sweep moves on to the next note, so one contested note never holds the
 * rest back. A note left in `unswept` stays where it was: `INPUT_SPENT` means it was spent elsewhere first,
 * `LEASE_HELD` and `INPUT_PENDING` clear on their own and a later run moves it. Running the sweep again resumes:
 * it re-reads the store after `sync`, so notes already moved are spent and skipped, and the zero-value change
 * each transfer leaves behind carries nothing to move. `sync` runs again before every later note, since each
 * transfer inserts leaves the next witness is read against.
 */
export async function sweepAccount(
  deps: AccountSweepDeps,
  destination: string,
  options: AccountSweepOptions = {},
): Promise<AccountSweepResult> {
  const recipient = decodeDestination(destination);
  await deps.sync();
  await refuseOwnDestination(destination, recipient, deps);
  const unspent = deps.notes.notes.filter((n) => n.spent === null);
  const byLeaf = new Map(unspent.map((n) => [n.leafIndex, n]));
  const treeOrder = [...unspent]
    .sort((a, b) => a.leafIndex - b.leafIndex)
    .map(assetHex);
  const plan = planKeySweep(
    unspent.map((n) => ({
      leafIndex: n.leafIndex,
      assetId: assetHex(n),
      value: n.note.value,
    })),
    [...(options.assetOrder ?? []).map((a) => a.toLowerCase()), ...treeOrder],
  ).map((step) => {
    const note = byLeaf.get(step.inputs[0] ?? -1);
    if (note === undefined) {
      throw new WalletRuntimeError(
        "SWEEP_ABORTED",
        `the sweep plan names leaf ${step.inputs.join(",")}, which is no unspent note of the account`,
        { leafIndex: step.inputs.join(","), swept: "0", planned: "0" },
      );
    }
    return note;
  });
  const emit = options.onProgress ?? (() => undefined);
  emit({
    kind: "planned",
    notes: plan.map((n) => ({
      leafIndex: n.leafIndex,
      asset: assetHex(n),
      value: n.note.value,
    })),
  });
  const actionOptions =
    options.selfSubmit === undefined ? {} : { selfSubmit: options.selfSubmit };
  const swept: SweptNote[] = [];
  const unswept: UnsweptNote[] = [];
  for (const [i, note] of plan.entries()) {
    emit({
      kind: "sending",
      leafIndex: note.leafIndex,
      position: i + 1,
      total: plan.length,
    });
    const base = {
      leafIndex: note.leafIndex,
      asset: assetHex(note),
      value: note.note.value,
    };
    try {
      if (i > 0) await deps.sync();
      const landed = await deps.pipeline.transfer(
        note,
        note.note.value,
        recipient,
        actionOptions,
      );
      const done = { ...base, planId: landed.planId, txHash: landed.txHash };
      swept.push(done);
      emit({ kind: "swept", ...done });
    } catch (cause) {
      if (!(cause instanceof WalletRuntimeError)) {
        throw new WalletRuntimeError(
          "SWEEP_ABORTED",
          `the sweep of leaf ${note.leafIndex} failed outside the runtime's typed errors after ${swept.length} of ${plan.length} notes moved; run the sweep again once the cause is fixed: ${describeCause(cause)}`,
          {
            leafIndex: String(note.leafIndex),
            swept: String(swept.length),
            planned: String(plan.length),
          },
          cause,
        );
      }
      const failed = { ...base, code: cause.code, message: cause.message };
      unswept.push(failed);
      emit({ kind: "failed", ...failed });
    }
  }
  return {
    destination,
    swept,
    unswept,
    complete: unswept.length === 0,
  };
}
