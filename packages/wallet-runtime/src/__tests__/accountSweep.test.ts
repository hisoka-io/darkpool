import { describe, expect, it } from "vitest";
import type { Point } from "@zk-kit/baby-jubjub";
import {
  encodeHisokaAddress,
  encodeHisokaPublicAddress,
} from "@hisoka/wallets";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { WalletRuntimeError } from "../errors.js";
import {
  sweepAccount,
  type AccountSweepEvent,
  type AccountSweepResult,
} from "../spend/accountSweep.js";
import type { StoredNote } from "../store/noteStore.js";
import type { PoolCall, SubmissionContext } from "../submit/ports.js";
import { funded, runtimeEnv, type RuntimeEnv } from "./fixtures/env.js";
import { Fr } from "@aztec/foundation/fields";
import {
  ASSET,
  evenIncomingIndex,
  evenSelfIndex,
  memoTo,
  selfNote,
} from "./fixtures/mint.js";
import { COMPLIANCE_PK } from "./fixtures/pool.js";
import { DISCOVERY_LOOKAHEAD } from "../discovery/sync.js";

async function freshAddress(
  env: RuntimeEnv,
): Promise<{ address: string; inPub: Point<bigint> }> {
  const inPub = await env.bob.getIncomingPub(
    BigInt(await evenIncomingIndex(env.bob, 0)),
  );
  return { address: encodeHisokaAddress({ inPub }), inPub };
}

function deps(env: RuntimeEnv, issued = 0) {
  return {
    pipeline: env.pipeline,
    notes: env.notes,
    account: env.alice,
    sync: async () => {
      await env.refresh();
    },
    highWater: async () => ({ incoming: issued }),
  };
}

/** The recipient tag and spent nullifier of every privateTransfer the pool received, in order. */
function recordTransfers(
  env: RuntimeEnv,
): { tag: bigint; nullifier: bigint }[] {
  const seen: { tag: bigint; nullifier: bigint }[] = [];
  const submit = env.submitter.submit.bind(env.submitter);
  env.submitter.submit = async (call: PoolCall, context: SubmissionContext) => {
    const parsed = DARK_POOL_INTERFACE.parseTransaction({ data: call.data });
    if (parsed?.name === "privateTransfer") {
      const pi = parsed.args[1] as string[];
      seen.push({ tag: BigInt(pi[6]!), nullifier: BigInt(pi[2]!) });
    }
    return submit(call, context);
  };
  return seen;
}

/** The value of every memo and change note the prover was asked to prove, in order. */
function recordTransferValues(
  env: RuntimeEnv,
): { memo: bigint; change: bigint }[] {
  const seen: { memo: bigint; change: bigint }[] = [];
  const prove = env.prover.prove.bind(env.prover);
  env.prover.prove = (async (circuit, witness) => {
    if (circuit === "transfer") {
      const w = witness as unknown as {
        memo_note: { value: string };
        change_note: { value: string };
      };
      seen.push({
        memo: BigInt(w.memo_note.value),
        change: BigInt(w.change_note.value),
      });
    }
    return prove(circuit, witness);
  }) as typeof env.prover.prove;
  return seen;
}

function unspentValue(notes: readonly StoredNote[]): bigint {
  return notes
    .filter((n) => n.spent === null)
    .reduce((sum, n) => sum + n.note.value, 0n);
}

async function failure(p: Promise<unknown>): Promise<WalletRuntimeError> {
  const e = await p.then(
    () => null,
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(WalletRuntimeError);
  return e as WalletRuntimeError;
}

describe(
  "sweepAccount: the one-action theft response",
  { timeout: 120_000 },
  () => {
    it("moves every note whole to the fresh account, largest first, and leaves nothing of value behind", async () => {
      const env = await runtimeEnv();
      const notes = await funded(env, [40n, 100n, 7n]);
      const { address, inPub } = await freshAddress(env);
      const transfers = recordTransfers(env);
      const values = recordTransferValues(env);
      const events: AccountSweepEvent[] = [];

      const result = await sweepAccount(deps(env), address, {
        onProgress: (e) => events.push(e),
      });

      expect(result.complete).toBe(true);
      expect(result.unswept).toEqual([]);
      expect(result.swept.map((s) => s.value)).toEqual([100n, 40n, 7n]);
      expect(values).toEqual([
        { memo: 100n, change: 0n },
        { memo: 40n, change: 0n },
        { memo: 7n, change: 0n },
      ]);
      expect(transfers.map((t) => t.tag)).toEqual([
        inPub[0],
        inPub[0],
        inPub[0],
      ]);
      const byValue = new Map(notes.map((n) => [n.note.value, n]));
      expect(transfers.map((t) => t.nullifier)).toEqual(
        [100n, 40n, 7n].map((v) => byValue.get(v)!.nullifier.toBigInt()),
      );
      expect(env.submitter.calls.map((c) => c.name)).toEqual([
        "privateTransfer",
        "privateTransfer",
        "privateTransfer",
      ]);

      await env.refresh();
      expect(unspentValue(env.notes.notes)).toBe(0n);
      for (const n of notes) {
        const stored = env.notes.notes.find((s) => s.leafIndex === n.leafIndex);
        expect(stored?.spent, `leaf ${n.leafIndex}`).not.toBe(null);
      }

      expect(events.map((e) => e.kind)).toEqual([
        "planned",
        "sending",
        "swept",
        "sending",
        "swept",
        "sending",
        "swept",
      ]);
      const planned = events[0];
      expect(
        planned?.kind === "planned" && planned.notes.map((n) => n.value),
      ).toEqual([100n, 40n, 7n]);
    });

    it("records a failed note and moves on; a second run resumes with only what is left", async () => {
      const env = await runtimeEnv();
      await funded(env, [50n, 30n, 20n]);
      const { address } = await freshAddress(env);
      let sends = 0;
      env.submitter.onSubmit = () => {
        sends += 1;
        if (sends === 2) {
          env.submitter.next = {
            status: "not-sent",
            stage: "broadcast",
            detail: "relayer down",
          };
        }
      };

      const first: AccountSweepResult = await sweepAccount(deps(env), address);
      expect(first.complete).toBe(false);
      expect(first.swept.map((s) => s.value)).toEqual([50n, 20n]);
      expect(first.unswept.map((u) => u.value)).toEqual([30n]);
      expect(first.unswept[0]!.code).toBe("SUBMIT_FAILED");

      env.submitter.onSubmit = null;
      const second = await sweepAccount(deps(env), address);
      expect(second.complete).toBe(true);
      expect(second.swept.map((s) => s.value)).toEqual([30n]);

      await env.refresh();
      expect(unspentValue(env.notes.notes)).toBe(0n);
      const third = await sweepAccount(deps(env), address);
      expect(third).toEqual({
        destination: address,
        swept: [],
        unswept: [],
        complete: true,
      });
    });

    it("a note the thief spends first is reported spent and every other note still moves", async () => {
      const env = await runtimeEnv();
      const notes = await funded(env, [60n, 50n, 40n]);
      const { address } = await freshAddress(env);
      const stolen = notes.find((n) => n.note.value === 50n)!;
      const result = await sweepAccount(deps(env), address, {
        onProgress: (e) => {
          if (e.kind === "sending" && e.leafIndex === stolen.leafIndex) {
            env.pool.chain.mine();
            env.pool.spend(env.pool.chain.head, stolen.nullifier);
          }
        },
      });
      expect(result.swept.map((s) => s.value)).toEqual([60n, 40n]);
      expect(result.unswept.map((u) => [u.value, u.code])).toEqual([
        [50n, "INPUT_SPENT"],
      ]);
      expect(result.complete).toBe(false);
      const again = await sweepAccount(deps(env), address);
      expect(again).toEqual({
        destination: address,
        swept: [],
        unswept: [],
        complete: true,
      });
    });

    it("moves the assets named first ahead of the rest, each asset largest note first", async () => {
      const env = await runtimeEnv();
      const other = new Fr(0xbeefn);
      const minted: [bigint, Fr][] = [
        [5n, ASSET],
        [70n, other],
        [9n, ASSET],
        [3n, other],
      ];
      let index = -1;
      for (const [i, [value, asset]] of minted.entries()) {
        index = await evenSelfIndex(env.alice, index + 1);
        await env.pool.insertSelf(
          10 + i,
          await selfNote(env.alice, index, value, COMPLIANCE_PK[0]!, asset),
        );
      }
      await env.refresh();
      const { address } = await freshAddress(env);
      const word = (f: Fr) =>
        `0x${f.toBigInt().toString(16).padStart(64, "0")}`;

      const treeOrder = await sweepAccount(deps(env), address, {
        onProgress: (e) => {
          if (e.kind === "planned") {
            expect(e.notes.map((n) => [n.asset, n.value])).toEqual([
              [word(ASSET), 9n],
              [word(ASSET), 5n],
              [word(other), 70n],
              [word(other), 3n],
            ]);
          }
        },
      });
      expect(treeOrder.complete).toBe(true);

      const env2 = await runtimeEnv();
      index = -1;
      for (const [i, [value, asset]] of minted.entries()) {
        index = await evenSelfIndex(env2.alice, index + 1);
        await env2.pool.insertSelf(
          10 + i,
          await selfNote(env2.alice, index, value, COMPLIANCE_PK[0]!, asset),
        );
      }
      await env2.refresh();
      const named = await sweepAccount(
        deps(env2),
        (await freshAddress(env2)).address,
        { assetOrder: [word(other).toUpperCase().replace("0X", "0x")] },
      );
      expect(named.swept.map((s) => [s.asset, s.value])).toEqual([
        [word(other), 70n],
        [word(other), 3n],
        [word(ASSET), 9n],
        [word(ASSET), 5n],
      ]);
    });

    it("refuses a destination that is not a private payment address, or that belongs to the swept account, before any work", async () => {
      const env = await runtimeEnv();
      await funded(env, [10n]);
      const own = encodeHisokaAddress({
        inPub: await env.alice.getIncomingPub(
          BigInt(await evenIncomingIndex(env.alice, 0)),
        ),
      });
      const publicAddress = encodeHisokaPublicAddress({
        ownerPub: await env.bob.getPublicIncomingPub(0n),
        index: 0n,
      });
      for (const [destination, reason] of [
        ["hiso_not-an-address", "UNDECODABLE"],
        [publicAddress, "UNDECODABLE"],
        [own, "OWN_ACCOUNT"],
      ] as const) {
        const err = await failure(sweepAccount(deps(env), destination));
        expect(err.code).toBe("SWEEP_DESTINATION_INVALID");
        expect(err.context.reason).toBe(reason);
      }
      expect(env.submitter.calls).toEqual([]);
    });

    it("refuses an own address issued but never paid, and one past a note the first sync finds", async () => {
      const env = await runtimeEnv();
      await funded(env, [10n]);
      const ownAt = async (from: number): Promise<string> =>
        encodeHisokaAddress({
          inPub: await env.alice.getIncomingPub(
            BigInt(await evenIncomingIndex(env.alice, from)),
          ),
        });
      const issuedOnly = await ownAt(DISCOVERY_LOOKAHEAD + 5);
      const unpaid = await failure(
        sweepAccount(deps(env, DISCOVERY_LOOKAHEAD + 10), issuedOnly),
      );
      expect(unpaid.code).toBe("SWEEP_DESTINATION_INVALID");
      expect(unpaid.context.reason).toBe("OWN_ACCOUNT");

      const pastIndex = await evenIncomingIndex(
        env.alice,
        DISCOVERY_LOOKAHEAD + 1,
      );
      const paidIndex = await evenIncomingIndex(
        env.alice,
        pastIndex - DISCOVERY_LOOKAHEAD,
      );
      env.pool.chain.mine();
      await env.pool.insertMemo(
        env.pool.chain.head,
        await memoTo(env.alice, paidIndex, 4n, COMPLIANCE_PK[0]!, 11n),
      );
      const pastPaid = await ownAt(pastIndex);
      expect(env.notes.notes.some((n) => n.origin === "incoming")).toBe(false);
      const found = await failure(sweepAccount(deps(env), pastPaid));
      expect(found.code).toBe("SWEEP_DESTINATION_INVALID");
      expect(found.context.reason).toBe("OWN_ACCOUNT");
      expect(env.submitter.calls).toEqual([]);
    });

    it("keeps the relayed default: through the wallet's own account every note is refused until selfSubmit", async () => {
      const env = await runtimeEnv();
      await funded(env, [10n, 20n]);
      const { address } = await freshAddress(env);
      env.submitter.sender = "wallet";
      const refused = await sweepAccount(deps(env), address);
      expect(refused.complete).toBe(false);
      expect(refused.unswept.map((u) => u.code)).toEqual([
        "SELF_SUBMIT_REFUSED",
        "SELF_SUBMIT_REFUSED",
      ]);
      expect(env.submitter.calls).toEqual([]);
      const sent = await sweepAccount(deps(env), address, { selfSubmit: true });
      expect(sent.complete).toBe(true);
      expect(sent.swept.map((s) => s.value)).toEqual([20n, 10n]);
    });

    it("stops with a typed error, naming what already moved, when a transfer fails outside the runtime's errors", async () => {
      const env = await runtimeEnv();
      await funded(env, [10n, 20n, 30n]);
      const { address } = await freshAddress(env);
      let calls = 0;
      const pipeline = {
        transfer: async (...args: Parameters<typeof env.pipeline.transfer>) => {
          calls += 1;
          if (calls === 2) throw new RangeError("unexpected");
          return env.pipeline.transfer(...args);
        },
      };
      const err = await failure(
        sweepAccount({ ...deps(env), pipeline }, address),
      );
      expect(err.code).toBe("SWEEP_ABORTED");
      expect(err.context).toMatchObject({ swept: "1", planned: "3" });
      expect(err.cause).toBeInstanceOf(RangeError);
      expect(calls).toBe(2);
    });
  },
);
