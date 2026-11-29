import { describe, expect, it } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import type { Point } from "@zk-kit/baby-jubjub";
import { WalletRuntimeError } from "../errors.js";
import { noteKey } from "../store/noteStore.js";
import {
  addressToFr,
  derivePublicIncomingKey,
  publicKey,
  publicMemoId,
} from "@hisoka/wallets";
import { AbiCoder, getBytes, hexlify } from "ethers";
import { howlPaymentIntent } from "@hisoka/adaptors";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { RpcLogSource } from "../chain/logs.js";
import {
  encodeNoxResume,
  NoxSubmitter,
  type NoxPaidExecutor,
} from "../submit/nox.js";
import { sweepNullifiers } from "../history/nullifiers.js";
import { readPublicMemos } from "../history/publicMemos.js";
import type { PlanResult } from "../spend/pipeline.js";
import { funded, runtimeEnv, type RuntimeEnv } from "./fixtures/env.js";
import { evenIncomingIndex } from "./fixtures/mint.js";
import { COMPLIANCE_PK } from "./fixtures/pool.js";

const RECIPIENT = "0x00000000000000000000000000000000000000c0";

async function failure(p: Promise<unknown>): Promise<WalletRuntimeError> {
  const e = await p.then(
    () => null,
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(WalletRuntimeError);
  return e as WalletRuntimeError;
}

/** Records the order the pipeline reaches each port. */
function recordOrder(env: RuntimeEnv): string[] {
  const order: string[] = [];
  const notes = env.notes as unknown as {
    acquire: (...a: unknown[]) => Promise<void>;
  };
  const acquire = notes.acquire.bind(env.notes);
  notes.acquire = async (...a: unknown[]) => {
    order.push("select");
    return acquire(...a);
  };
  const index = env.index as unknown as {
    witness: (i: number, n: number) => Promise<unknown>;
  };
  const witness = index.witness.bind(env.index);
  index.witness = async (i: number, n: number) => {
    order.push("witness");
    return witness(i, n);
  };
  const chain = env.chain as unknown as {
    isKnownRoot: (...a: unknown[]) => Promise<boolean>;
  };
  const known = chain.isKnownRoot.bind(env.chain);
  chain.isKnownRoot = async (...a: unknown[]) => {
    order.push("root check");
    return known(...a);
  };
  const prover = env.prover;
  const prove = prover.prove.bind(prover);
  prover.prove = async (c, w) => {
    order.push("prove");
    return prove(c, w);
  };
  const verify = prover.verify.bind(prover);
  prover.verify = async (e) => {
    order.push("verify");
    return verify(e);
  };
  env.submitter.onSubmit = () => order.push("submit");
  return order;
}

const RELAYED_SPENDS = [
  "withdraw",
  "transfer",
  "split",
  "join",
  "public_claim",
] as const;
type RelayedSpend = (typeof RELAYED_SPENDS)[number];

describe("spend pipeline", () => {
  it("refuses to withdraw through the wallet's own account unless asked, before any proof", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    const order = recordOrder(env);
    env.submitter.sender = "wallet";
    const refused = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(refused.code).toBe("SELF_SUBMIT_REFUSED");
    expect(order).toEqual([]);
    expect(env.submitter.calls).toEqual([]);

    await env.pipeline.withdraw(note!, 30n, RECIPIENT, undefined, {
      selfSubmit: true,
    });
    expect(env.submitter.calls.map((c) => c.name)).toEqual(["withdraw"]);
  });

  it.each(RELAYED_SPENDS)(
    "%s: refused through the wallet's own account before any proof, and sent with selfSubmit",
    async (circuit: RelayedSpend) => {
      const env = await runtimeEnv();
      const [n0, n1] = await funded(env, [100n, 60n]);
      const recipient = await env.bob.getIncomingPub(
        BigInt(await evenIncomingIndex(env.bob, 0)),
      );
      const asset = "0x00000000000000000000000000000000000a55e7";
      const viewKey = await env.alice.getViewKey();
      const owner = publicKey(await derivePublicIncomingKey(viewKey, 2n));
      const memoId = await publicMemoId(
        {
          assetId: addressToFr(asset),
          value: 40n,
          timelock: 0n,
          salt: new Fr(9n),
        },
        owner,
      );
      env.pool.chain.emit(12, "NewPublicMemo", [
        memoId.toString(),
        asset,
        40n,
        0n,
        9n,
      ]);
      const [memo] = (
        await readPublicMemos(
          {
            config: env.pool.config,
            chain: env.chain,
            logs: RpcLogSource.over(env.pool.chain.rpc, env.pool.config),
          },
          viewKey,
          0,
        )
      ).memos;
      const run = (options?: {
        readonly selfSubmit: boolean;
      }): Promise<PlanResult> => {
        switch (circuit) {
          case "withdraw":
            return env.pipeline.withdraw(
              n0!,
              30n,
              RECIPIENT,
              undefined,
              options,
            );
          case "transfer":
            return env.pipeline.transfer(n0!, 30n, recipient, options);
          case "split":
            return env.pipeline.split(n0!, 30n, options);
          case "join":
            return env.pipeline.join(n0!, n1!, options);
          case "public_claim":
            return env.pipeline.claimPublic(memo!, options);
        }
      };
      const order = recordOrder(env);
      env.submitter.sender = "wallet";
      const refused = await failure(run());
      expect(refused.code).toBe("SELF_SUBMIT_REFUSED");
      expect(refused.context.circuit).toBe(circuit);
      expect(order).toEqual([]);
      expect(env.submitter.calls).toEqual([]);
      await run({ selfSubmit: true });
      expect(env.submitter.calls.length).toBeGreaterThan(0);
    },
  );

  it("applies the relayed default to every spend type, but not to a deposit its sender pays", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    env.submitter.sender = "wallet";
    const refused = await failure(env.pipeline.split(note!, 40n));
    expect(refused.code).toBe("SELF_SUBMIT_REFUSED");
    expect(refused.context.circuit).toBe("split");
    expect(env.submitter.calls).toEqual([]);
    await env.pipeline.deposit(
      "0x00000000000000000000000000000000000a55e7",
      10n,
    );
    expect(env.submitter.calls.map((c) => c.name)).toEqual([
      "approve",
      "deposit",
    ]);
  });

  it("runs select, witness, root check, assemble, prove, verify, submit in that order and the change is found after", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    const order = recordOrder(env);
    const counterBefore = await env.counter.highWater("self");
    const result = await env.pipeline.withdraw(note!, 30n, RECIPIENT);

    const assembleAt = order.indexOf("prove");
    expect(order.slice(0, 3)).toEqual(["select", "witness", "root check"]);
    expect(order.slice(assembleAt)).toEqual(["prove", "verify", "submit"]);
    // Assembly reserved the change ephemeral between the root check and proving.
    expect(await env.counter.highWater("self")).toBeGreaterThan(counterBefore);
    expect(env.submitter.calls.map((c) => c.name)).toEqual(["withdraw"]);
    expect(
      env.notes.plans.find((p) => p.planId === result.planId)?.status,
    ).toBe("included");

    const after = await env.refresh();
    expect(
      after.find((n) => noteKey(n) === noteKey(note!))?.spent,
    ).not.toBeNull();
    const change = after.find((n) =>
      n.commitment.equals(result.commitments[0]!),
    );
    expect(change?.note.value).toBe(70n);
  });

  it("stops a note no checkpoint covers yet at NOT_CHECKPOINTED before proving, sending nothing", async () => {
    const env = await runtimeEnv(40, { checkpointFallback: true });
    env.pool.checkpointEveryInsert = false;
    const [note] = await funded(env, [100n]);
    const err = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(err.code).toBe("NOT_CHECKPOINTED");
    expect(err.context).toMatchObject({ leafIndex: "1", checkpointCount: "1" });
    expect(env.submitter.calls).toEqual([]);
    expect(env.notes.plans[env.notes.plans.length - 1]).toMatchObject({
      status: "failed",
      leased: [],
    });
  });

  it("in a quiet pool past the time trigger, saves a checkpoint first and then spends at it", async () => {
    const env = await runtimeEnv(80, { checkpointFallback: true });
    env.pool.checkpointEveryInsert = false;
    const [note] = await funded(env, [100n]);
    const result = await env.pipeline.withdraw(note!, 30n, RECIPIENT);
    expect(env.submitter.calls.map((c) => c.name)).toEqual([
      "checkpoint",
      "withdraw",
    ]);
    expect(
      env.notes.plans.find((p) => p.planId === result.planId)?.status,
    ).toBe("included");
  });

  it("without a checkpointer, a quiet pool past the trigger still stops at NOT_CHECKPOINTED", async () => {
    const env = await runtimeEnv(80);
    env.pool.checkpointEveryInsert = false;
    const [note] = await funded(env, [100n]);
    expect(
      (await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT))).code,
    ).toBe("NOT_CHECKPOINTED");
    expect(env.submitter.calls).toEqual([]);
  });

  it("stops at ROOT_UNKNOWN before reserving an ephemeral or proving, and frees the note", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    const order = recordOrder(env);
    const chain = env.chain as unknown as {
      isKnownRoot: () => Promise<boolean>;
    };
    chain.isKnownRoot = async () => {
      order.push("root check");
      return false;
    };
    const counterBefore = await env.counter.highWater("self");
    expect(
      (await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT))).code,
    ).toBe("ROOT_UNKNOWN");
    expect(order).toEqual(["select", "witness", "root check"]);
    expect(await env.counter.highWater("self")).toBe(counterBefore);
    const plan = env.notes.plans[env.notes.plans.length - 1];
    expect(plan).toMatchObject({ status: "failed", leased: [] });
  });

  it("takes both join witnesses at the one pinned tree size while the live tree grows", async () => {
    const env = await runtimeEnv();
    const [a, b] = await funded(env, [40n, 50n]);
    const sizes: number[] = [];
    const index = env.index as unknown as {
      witness: (i: number, n: number) => Promise<unknown>;
    };
    const witness = index.witness.bind(env.index);
    index.witness = async (i: number, n: number) => {
      sizes.push(n);
      // Between the two paths a new leaf lands and discovery syncs it.
      if (sizes.length === 1) {
        env.pool.chain.mine();
        await env.pool.insertRaw(
          env.pool.chain.head,
          new Fr(77n),
          new Fr(1n),
          Array(7).fill(new Fr(2n)),
        );
        await env.index.sync();
      }
      return witness(i, n);
    };
    const result = await env.pipeline.join(b!, a!);
    expect(sizes).toHaveLength(2);
    expect(sizes[0]).toBe(sizes[1]);
    const after = await env.refresh();
    expect(
      after.find((n) => n.commitment.equals(result.commitments[0]!))?.note
        .value,
    ).toBe(90n);
  });

  it.each([
    ["withdraw", [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 16]],
    ["transfer", [0, 1, 2, 3, 4, 5, 6, 7, 8, 14, 15, 16, 17, 23]],
    ["split", [0, 1, 2, 3, 4, 5, 6, 12, 13, 14, 15, 21]],
    ["join", [0, 1, 2, 3, 4, 5, 6, 7, 13]],
    ["deposit", [0, 1, 2, 3, 4, 5, 6, 12]],
  ] as const)(
    "%s: a proof with any bound public input changed is refused naming the position, and nothing is sent",
    async (circuit: string, positions: readonly number[]) => {
      const env = await runtimeEnv();
      const notes = await funded(env, [100n, 60n]);
      const recipient = await env.bob.getIncomingPub(
        BigInt(await evenIncomingIndex(env.bob, 0)),
      );
      const run = () => {
        const [n0, n1] = notes;
        switch (circuit) {
          case "withdraw":
            return env.pipeline.withdraw(n0!, 30n, RECIPIENT);
          case "transfer":
            return env.pipeline.transfer(n0!, 30n, recipient);
          case "split":
            return env.pipeline.split(n0!, 30n);
          case "join":
            return env.pipeline.join(n0!, n1!);
          default:
            return env.pipeline.deposit(RECIPIENT, 5n);
        }
      };
      for (const position of positions) {
        env.prover.corrupt = { index: position, value: new Fr(0xdeadn) };
        const err = await failure(run());
        expect(err.code).toBe("PUBLIC_INPUT_MISMATCH");
        expect(err.context.position).toBe(String(position));
      }
      env.prover.corrupt = null;
      env.prover.truncate = true;
      expect((await failure(run())).context.position).toBe("length");
      expect(env.submitter.calls).toEqual([]);
      env.prover.truncate = false;
      await run();
      expect(env.submitter.calls.length).toBeGreaterThan(0);
    },
  );

  it("public_claim: claims a posted memo at chain time, and refuses any changed bound public input", async () => {
    const env = await runtimeEnv();
    const asset = "0x00000000000000000000000000000000000a55e7";
    const viewKey = await env.alice.getViewKey();
    const owner = publicKey(await derivePublicIncomingKey(viewKey, 2n));
    const terms = {
      assetId: addressToFr(asset),
      value: 40n,
      timelock: 0n,
      salt: new Fr(9n),
    };
    const memoId = await publicMemoId(terms, owner);
    env.pool.chain.emit(12, "NewPublicMemo", [
      memoId.toString(),
      asset,
      40n,
      0n,
      9n,
    ]);
    const read = await readPublicMemos(
      {
        config: env.pool.config,
        chain: env.chain,
        logs: RpcLogSource.over(env.pool.chain.rpc, env.pool.config),
      },
      viewKey,
      0,
    );
    const memo = read.memos[0]!;
    expect(memo.claimable).toBe(true);
    for (const position of [0, 1, 2, 3, 4, 5, 6, 12]) {
      env.prover.corrupt = { index: position, value: new Fr(0xdeadn) };
      const err = await failure(env.pipeline.claimPublic(memo));
      expect(err.code).toBe("PUBLIC_INPUT_MISMATCH");
      expect(err.context.position).toBe(String(position));
    }
    env.prover.corrupt = null;
    expect(env.submitter.calls).toEqual([]);
    const result = await env.pipeline.claimPublic(memo);
    const after = await env.refresh();
    expect(
      after.find((n) => n.commitment.equals(result.commitments[0]!))?.note
        .value,
    ).toBe(40n);
    expect(
      (await failure(env.pipeline.claimPublic({ ...memo, claimable: false })))
        .code,
    ).toBe("INPUT_SPENT");
  });

  it("refuses an unverified proof and wraps a prover failure, sending nothing either way", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    env.prover.verdict = false;
    const unverified = await failure(
      env.pipeline.withdraw(note!, 30n, RECIPIENT),
    );
    expect(unverified.code).toBe("PROOF_UNVERIFIED");
    expect(unverified.context.circuit).toBe("withdraw");
    env.prover.verdict = true;
    env.prover.failProve = new Error("wasm out of memory");
    const failed = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(failed.code).toBe("PROOF_FAILED");
    expect(failed.message).toContain("wasm out of memory");
    expect(env.submitter.calls).toEqual([]);
    expect(
      env.notes.plans.every(
        (p) => p.status === "failed" && p.leased.length === 0,
      ),
    ).toBe(true);
  });

  it("refuses to submit when the input was spent while the proof was built", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    env.prover.onProve = async () => {
      env.pool.chain.mine();
      env.pool.spend(env.pool.chain.head, note!.nullifier);
    };
    const err = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(err.code).toBe("INPUT_SPENT");
    expect(env.submitter.calls).toEqual([]);
  });

  it("refuses at the pre-submit sweep an input spent in a block that replaced the select sweep's head", async () => {
    const env = await runtimeEnv(30);
    const [note] = await funded(env, [100n]);
    env.pool.chain.mine(5);
    env.prover.onProve = async () => {
      env.pool.reorgFrom(33);
      env.pool.spend(34, note!.nullifier);
      env.pool.chain.mine(2);
    };
    const err = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(err.code).toBe("INPUT_SPENT");
    expect(err.context.leafIndex).toBe(String(note!.leafIndex));
    expect(env.notes.find(noteKey(note!))?.spent?.block.number).toBe(34);
    expect(env.submitter.calls).toEqual([]);
  });

  it("maps a reverted simulation to SIMULATION_REVERTED and an unknown outcome to SUBMIT_UNKNOWN that keeps the lease", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    env.submitter.next = {
      status: "not-sent",
      stage: "simulation",
      detail: "eth_call reverted: ComplianceKeyStale",
      errorName: "ComplianceKeyStale",
    };
    const sim = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(sim.code).toBe("SIMULATION_REVERTED");
    expect(sim.context.errorName).toBe("ComplianceKeyStale");

    env.submitter.next = {
      status: "unknown",
      detail: "relayer timed out",
      resumeToken: JSON.stringify({
        executionId: `0x${"12".repeat(32)}`,
        validUntilUnix: "9999999999",
      }),
    };
    const unknown = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(unknown.code).toBe("SUBMIT_UNKNOWN");
    expect(unknown.message).toContain("later than chain time 9999999999");
    const plan = env.notes.plans[env.notes.plans.length - 1]!;
    expect(plan.status).toBe("submitted");
    expect(plan.leased).toEqual([noteKey(note!)]);
    expect(plan.resume).toEqual({
      executionId: `0x${"12".repeat(32)}`,
      validUntilUnix: 9999999999n,
    });
    expect(
      (await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT))).code,
    ).toBe("INPUT_SPENT");
  });

  it("does not take the submitter's word for inclusion: a block without the action's logs is SUBMIT_UNKNOWN", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    env.submitter.next = {
      status: "included",
      txHash: `0x${"ab".repeat(32)}`,
      blockNumber: env.pool.chain.head,
    };
    const err = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(err.code).toBe("SUBMIT_UNKNOWN");
    expect(err.message).toContain(`nullifier ${note!.nullifier.toString()}`);
    const plan = env.notes.plans[env.notes.plans.length - 1]!;
    expect(plan).toMatchObject({
      status: "submitted",
      leased: [noteKey(note!)],
    });
  });

  it("refuses inclusion from a block that spends the nullifier but lacks the new leaf", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    env.submitter.onSubmit = () => {
      env.pool.chain.mine();
      env.pool.spend(env.pool.chain.head, note!.nullifier);
    };
    env.submitter.next = {
      status: "included",
      txHash: `0x${"ac".repeat(32)}`,
      blockNumber: env.pool.chain.head + 1,
    };
    const err = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(err.code).toBe("SUBMIT_UNKNOWN");
    expect(err.message).toContain("lack leaf");
    expect(err.message).not.toContain("nullifier");
    expect(env.notes.plans[env.notes.plans.length - 1]?.status).toBe(
      "submitted",
    );
  });

  it("releases an unknown action's notes once a confirmed block passes validUntilUnix, and counts a late landing once", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    let sent = "";
    const submit = env.submitter.submit.bind(env.submitter);
    env.submitter.submit = async (call, context) => {
      sent = call.data;
      return submit(call, context);
    };
    const validUntil = (await env.chain.latest()).timestamp + 60n;
    env.submitter.next = {
      status: "unknown",
      detail: "exit went silent",
      resumeToken: encodeNoxResume({
        executionId: `0x${"12".repeat(32)}`,
        validUntilUnix: validUntil,
      }),
    };
    expect(
      (await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT))).code,
    ).toBe("SUBMIT_UNKNOWN");
    const unknownPlan = env.notes.plans[env.notes.plans.length - 1]!.planId;

    // Up to the deadline the lease holds, through a sync too.
    env.pool.chain.mine(5);
    await env.refresh();
    expect(
      (await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT))).code,
    ).toBe("INPUT_SPENT");

    // A confirmed block past validUntilUnix with the nullifier unspent: the sync releases the note.
    env.pool.chain.mine(1);
    await env.refresh();
    const view = {
      confirmedHead: env.pool.chain.head,
      sweptThrough: env.notes.sweptThrough,
      now: (await env.chain.latest()).timestamp,
    };
    expect(env.notes.plans.find((p) => p.planId === unknownPlan)).toMatchObject(
      { status: "failed", leased: [] },
    );
    expect(env.notes.spendable(view).map((n) => n.leafIndex)).toEqual([1]);

    // The late transaction lands while a new action on the same note proves: refused before sending.
    const withdrawsBefore = env.submitter.calls.filter(
      (c) => c.name === "withdraw",
    ).length;
    env.prover.onProve = async () => {
      env.prover.onProve = null;
      env.pool.chain.mine();
      await env.submitter.play(sent, env.pool.chain.head);
    };
    const late = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(late.code).toBe("INPUT_SPENT");
    expect(
      env.submitter.calls.filter((c) => c.name === "withdraw").length,
    ).toBe(withdrawsBefore);

    // After a sync the funds are the change alone: the input is spent, never counted beside its change.
    await env.refresh();
    const after = {
      confirmedHead: env.pool.chain.head,
      sweptThrough: env.notes.sweptThrough,
      now: (await env.chain.latest()).timestamp,
    };
    const spendable = env.notes.spendable(after);
    expect(spendable.map((n) => n.note.value)).toEqual([70n]);
    expect(env.notes.state(env.notes.find(noteKey(note!))!, after)).toBe(
      "spent",
    );
  });

  it("stops before proving when discovery rewinds past an input during preflight", async () => {
    const env = await runtimeEnv(20);
    const [note] = await funded(env, [100n]);
    let proved = false;
    env.prover.onProve = async () => {
      proved = true;
    };
    const chain = env.chain as unknown as {
      isKnownRoot: (...a: unknown[]) => Promise<boolean>;
    };
    const known = chain.isKnownRoot.bind(env.chain);
    chain.isKnownRoot = async (...a: unknown[]) => {
      const answer = await known(...a);
      chain.isKnownRoot = known;
      env.pool.reorgFrom(10);
      return answer;
    };
    const err = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(err.code).toBe("HEAD_REORGED");
    expect(err.context).toMatchObject({ rewoundTo: "1", leafIndex: "1" });
    expect(proved).toBe(false);
    expect(env.notes.plans[0]).toMatchObject({ status: "failed", leased: [] });
  });

  it("names a discovery failure in the counter reconcile DISCOVERY_UNAVAILABLE and a counter failure PSS_UNAVAILABLE", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    let proofs = 0;
    env.prover.onProve = async () => {
      proofs += 1;
    };
    const index = env.index as unknown as {
      match: (tags: readonly Fr[]) => Promise<unknown>;
    };
    const match = index.match.bind(env.index);
    index.match = async () => {
      throw new Error("feed connection reset");
    };
    const discovery = await failure(
      env.pipeline.withdraw(note!, 30n, RECIPIENT),
    );
    expect(discovery.code).toBe("DISCOVERY_UNAVAILABLE");
    expect(discovery.context.operation).toBe("match");
    expect(discovery.message).toContain("feed connection reset");

    index.match = match;
    const counter = env.counter as unknown as {
      highWater: (scope: string) => Promise<number>;
    };
    counter.highWater = async () => {
      throw new Error("state payload unreadable");
    };
    const pss = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(pss.code).toBe("PSS_UNAVAILABLE");
    expect(pss.context.operation).toBe("reconcile");
    expect(proofs).toBe(0);
    expect(env.notes.plans.map((p) => p.status)).toEqual(["failed", "failed"]);
  });

  it("refuses to mint on a read-only install before reserving any ephemeral index", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    env.pss.state = {
      mode: "readonly",
      heldBy: { installId: "0x01", platform: "mobile/ios" },
    };
    const before = await env.counter.highWater("self");
    const err = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(err.code).toBe("NOT_WRITER");
    expect(err.context.heldByPlatform).toBe("mobile/ios");
    expect(await env.counter.highWater("self")).toBe(before);
    expect(env.notes.plans).toEqual([]);
  });

  it("deposits after an exact approval of the deposit amount", async () => {
    const env = await runtimeEnv();
    const asset = "0x00000000000000000000000000000000000a55e7";
    const result = await env.pipeline.deposit(asset, 25n);
    expect(env.submitter.calls).toEqual([
      { name: "approve", to: asset },
      { name: "deposit", to: env.pool.config.deployment.dark_pool },
    ]);
    expect(env.submitter.approvals).toEqual([25n]);
    const after = await env.refresh();
    expect(
      after.find((n) => n.commitment.equals(result.commitments[0]!))?.note
        .value,
    ).toBe(25n);
  });

  it("syncs and withdraws after a rotation to a key outside the subgroup that governance then corrected", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    // (-x, -y) is a valid key plus the order-2 point (0, -1): on the curve, which is all the pool checks.
    const P = Fr.MODULUS;
    const offSubgroup: Point<bigint> = [
      P - COMPLIANCE_PK[1]![0],
      P - COMPLIANCE_PK[1]![1],
    ];
    env.pool.chain.mine();
    env.pool.rotate(env.pool.chain.head, 2, offSubgroup);
    env.pool.chain.mine();
    env.pool.rotate(env.pool.chain.head, 3);
    env.pool.chain.mine();

    const found = await env.refresh();
    expect(found.some((n) => noteKey(n) === noteKey(note!))).toBe(true);
    await env.pipeline.withdraw(note!, 30n, RECIPIENT);
    expect(env.submitter.calls.map((c) => c.name)).toEqual(["withdraw"]);
    const after = await env.refresh();
    expect(
      after.find((n) => noteKey(n) === noteKey(note!))?.spent,
    ).not.toBeNull();
  });

  it("refuses to assemble when the compliance key rotated after the history was read", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    const deps = (
      env.pipeline as unknown as { deps: { history: () => Promise<unknown> } }
    ).deps;
    const stale = await deps.history();
    env.pool.chain.mine();
    env.pool.rotate(env.pool.chain.head, 2);
    deps.history = async () => stale;
    const err = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(err.code).toBe("COMPLIANCE_HISTORY_INVALID");
    expect(COMPLIANCE_PK).toHaveLength(3);
  });
});

const ADAPTER = "0x00000000000000000000000000000000000000ad";
const EXECUTION_ID = `0x${"5e".repeat(32)}`;

/**
 * Stands in for nox-client's `executePaid` against the simulated pool: checks the action, asks the payment
 * source for the fee at the quote's amount and execution id, then lands the fee withdraw and the action in
 * one block, as `NoxEntryPoint` does.
 */
function noxOver(env: RuntimeEnv, feeAmount: bigint, maxTotalFee = 10n) {
  const seen: { paymentData: string | null } = { paymentData: null };
  const executor: NoxPaidExecutor = {
    async execute(options) {
      options.payment.checkAction?.({ data: options.action.data });
      const paymentData = await options.payment.buildPaymentData({
        executionId: getBytes(EXECUTION_ID),
        amount: feeAmount,
        feeAsset: options.payment.feeAsset,
      });
      seen.paymentData = hexlify(paymentData);
      const [proof, inputs] = AbiCoder.defaultAbiCoder().decode(
        ["bytes", "bytes32[]"],
        paymentData,
      ) as unknown as [string, string[]];
      env.pool.chain.mine();
      const block = env.pool.chain.head;
      await env.submitter.play(
        DARK_POOL_INTERFACE.encodeFunctionData("withdraw", [proof, inputs]),
        block,
      );
      await env.submitter.play(hexlify(options.action.data), block);
      return {
        status: "settled",
        executionId: EXECUTION_ID,
        transactionHash: `0x${"cc".repeat(32)}`,
        blockNumber: BigInt(block),
      };
    },
  };
  const submitter = new NoxSubmitter({
    executor,
    chainId: 31337n,
    entryPoint: "0x00000000000000000000000000000000000000e0",
    paymentAdapter: ADAPTER,
    maxTotalFee,
    intentSalt: new Uint8Array(32),
    preflight: {
      // The pool's leaf count read answers one leaf; the withdraw adapter's MULTISIG() answers false.
      call: async (tx) =>
        tx.data ===
        DARK_POOL_INTERFACE.getFunction("getNextLeafIndex")!.selector
          ? DARK_POOL_INTERFACE.encodeFunctionResult("getNextLeafIndex", [1n])
          : `0x${"00".repeat(32)}`,
      estimateGas: async () => 0n,
    },
  });
  (
    env.pipeline as unknown as { deps: { submitter: NoxSubmitter } }
  ).deps.submitter = submitter;
  return seen;
}

describe("spend pipeline over Nox", () => {
  it("leases the fee note with the input, proves the fee withdraw at the quote, and confirms both from the block", async () => {
    const env = await runtimeEnv();
    const [input, fee] = await funded(env, [100n, 10n]);
    const seen = noxOver(env, 3n);
    const counterBefore = await env.counter.highWater("self");
    const result = await env.pipeline.withdraw(
      input!,
      30n,
      RECIPIENT,
      undefined,
      {
        fee: fee!,
      },
    );
    const plan = env.notes.plans.find((p) => p.planId === result.planId)!;
    expect(plan.status).toBe("included");
    expect(plan.leased).toEqual([noteKey(input!), noteKey(fee!)]);
    // One reservation for the action's change, one for the fee change.
    expect(await env.counter.highWater("self")).toBeGreaterThanOrEqual(
      counterBefore + 2,
    );
    const [, feeInputs] = AbiCoder.defaultAbiCoder().decode(
      ["bytes", "bytes32[]"],
      seen.paymentData!,
    ) as unknown as [string, string[]];
    expect(BigInt(feeInputs[0]!)).toBe(3n);
    expect(BigInt(feeInputs[1]!)).toBe(BigInt(ADAPTER));
    expect(BigInt(feeInputs[2]!)).toBe(
      howlPaymentIntent(EXECUTION_ID).toBigInt(),
    );
    expect(BigInt(feeInputs[5]!)).toBe(fee!.nullifier.toBigInt());

    const after = await env.refresh();
    const values = after
      .filter((n) => n.spent === null)
      .map((n) => n.note.value)
      .sort((a, b) => Number(a - b));
    expect(values).toEqual([7n, 70n]);
    expect(
      after.find((n) => noteKey(n) === noteKey(fee!))?.spent,
    ).not.toBeNull();
  });

  it("in a quiet pool, refuses a direct checkpoint() before a relayed spend and sends nothing", async () => {
    const env = await runtimeEnv(80, { checkpointFallback: true });
    env.pool.checkpointEveryInsert = false;
    const [input, fee] = await funded(env, [100n, 10n]);
    noxOver(env, 3n);
    const err = await failure(
      env.pipeline.withdraw(input!, 30n, RECIPIENT, undefined, { fee: fee! }),
    );
    expect(err.code).toBe("NOT_CHECKPOINTED");
    expect(err.context).toMatchObject({ route: "direct" });
    expect(env.submitter.calls).toEqual([]);
  });

  it("in a quiet pool, runs a direct checkpoint() before a relayed spend when the app opted in", async () => {
    const env = await runtimeEnv(80, {
      checkpointFallback: "beforeRelayedSpends",
    });
    env.pool.checkpointEveryInsert = false;
    const [input, fee] = await funded(env, [100n, 10n]);
    noxOver(env, 3n);
    const result = await env.pipeline.withdraw(
      input!,
      30n,
      RECIPIENT,
      undefined,
      { fee: fee! },
    );
    expect(env.submitter.calls.map((c) => c.name)[0]).toBe("checkpoint");
    expect(
      env.notes.plans.find((p) => p.planId === result.planId)?.status,
    ).toBe("included");
  });

  it("refuses a fee withdraw proof whose public inputs are not the quote's, before anything lands", async () => {
    const env = await runtimeEnv();
    const [input, fee] = await funded(env, [100n, 10n]);
    noxOver(env, 3n);
    let proofs = 0;
    env.prover.onProve = async () => {
      proofs += 1;
      env.prover.corrupt =
        proofs === 2 ? { index: 2, value: new Fr(0xdeadn) } : null;
    };
    const head = env.pool.chain.head;
    const err = await failure(
      env.pipeline.withdraw(input!, 30n, RECIPIENT, undefined, { fee: fee! }),
    );
    expect(err.code).toBe("PUBLIC_INPUT_MISMATCH");
    expect(err.context.position).toBe("2");
    expect(proofs).toBe(2);
    expect(env.pool.chain.head).toBe(head);
    expect(env.notes.plans[env.notes.plans.length - 1]).toMatchObject({
      status: "failed",
      leased: [],
    });
  });

  it("refuses a received note as the fee note before leasing or proving anything", async () => {
    const env = await runtimeEnv();
    const [input, fee] = await funded(env, [100n, 10n]);
    // The store's copy decides, so the store must hold the fee note as received.
    const received = { ...fee!, origin: "incoming" as const };
    await env.notes.record([received], null);
    expect(env.notes.find(noteKey(received))?.origin).toBe("incoming");
    noxOver(env, 3n);
    let proofs = 0;
    env.prover.onProve = async () => {
      proofs += 1;
    };
    const head = env.pool.chain.head;
    const err = await failure(
      env.pipeline.withdraw(input!, 30n, RECIPIENT, undefined, {
        fee: received,
      }),
    );
    expect(err.code).toBe("FEE_NOTE_INCOMING");
    expect(proofs).toBe(0);
    expect(env.pool.chain.head).toBe(head);
    expect(env.notes.plans).toEqual([]);
  });

  it("refuses a fee note that is also an input, and a Nox action with no fee note, sending nothing", async () => {
    const env = await runtimeEnv();
    const [input] = await funded(env, [100n]);
    noxOver(env, 3n);
    const same = await failure(
      env.pipeline.withdraw(input!, 30n, RECIPIENT, undefined, { fee: input! }),
    );
    expect(same.code).toBe("LEASE_HELD");
    expect(env.notes.plans).toEqual([]);
    const unpaid = await failure(env.pipeline.withdraw(input!, 30n, RECIPIENT));
    expect(unpaid.code).toBe("SUBMIT_FAILED");
    expect(unpaid.context.stage).toBe("payment");
    expect(env.notes.plans[env.notes.plans.length - 1]).toMatchObject({
      status: "failed",
      leased: [],
    });
  });

  it("refuses a quote above maxTotalFee before proving the fee withdraw", async () => {
    const env = await runtimeEnv();
    const [input, fee] = await funded(env, [100n, 10n]);
    noxOver(env, 3n, 2n);
    let proofs = 0;
    env.prover.onProve = async () => {
      proofs += 1;
    };
    const head = env.pool.chain.head;
    const err = await failure(
      env.pipeline.withdraw(input!, 30n, RECIPIENT, undefined, { fee: fee! }),
    );
    expect(err.code).toBe("QUOTE_REJECTED");
    expect(err.context).toMatchObject({ field: "amount", actual: "3" });
    expect(proofs).toBe(1);
    expect(env.pool.chain.head).toBe(head);
    expect(env.notes.plans[env.notes.plans.length - 1]).toMatchObject({
      status: "failed",
      leased: [],
    });
  });
});

describe("spend pipeline input selection", () => {
  it("selects the store's copy: a stale caller copy of a spent note is refused before proving", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    env.pool.chain.mine();
    env.pool.spend(env.pool.chain.head, note!.nullifier);
    await env.refresh();
    expect(env.notes.find(noteKey(note!))?.spent).not.toBeNull();
    expect(note!.spent).toBeNull();
    let proofs = 0;
    env.prover.onProve = async () => {
      proofs += 1;
    };
    const err = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(err.code).toBe("INPUT_SPENT");
    expect(proofs).toBe(0);
    expect(env.submitter.calls).toEqual([]);
  });

  it("refuses at select an input spent in a block that replaced the last sweep head", async () => {
    const env = await runtimeEnv(30);
    const [note] = await funded(env, [100n]);
    env.pool.chain.mine(5);
    const config = env.pool.config;
    await sweepNullifiers(
      {
        config,
        chain: env.chain,
        logs: RpcLogSource.over(env.pool.chain.rpc, config),
      },
      env.notes,
    );
    env.pool.reorgFrom(33);
    env.pool.spend(34, note!.nullifier);
    env.pool.chain.mine(2);
    let proofs = 0;
    env.prover.onProve = async () => {
      proofs += 1;
    };
    const err = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(err.code).toBe("INPUT_SPENT");
    expect(err.context.leafIndex).toBe(String(note!.leafIndex));
    expect(env.notes.find(noteKey(note!))?.spent?.block.number).toBe(34);
    expect(proofs).toBe(0);
    expect(env.submitter.calls).toEqual([]);
  });

  it("refuses a caller copy whose nullifier the store does not hold for that note, before proving", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    let proofs = 0;
    env.prover.onProve = async () => {
      proofs += 1;
    };
    const forged = { ...note!, nullifier: new Fr(0x77n) };
    const err = await failure(env.pipeline.withdraw(forged, 30n, RECIPIENT));
    expect(err.code).toBe("PUBLIC_INPUT_MISMATCH");
    expect(err.context).toMatchObject({
      position: "nullifier",
      actual: new Fr(0x77n).toString(),
    });
    expect(proofs).toBe(0);
    expect(env.notes.plans).toEqual([]);
  });

  it("refuses a note the store no longer holds, at select and at the pre-submit check", async () => {
    const env = await runtimeEnv();
    const [a, b] = await funded(env, [100n, 50n]);
    let proofs = 0;
    env.prover.onProve = async () => {
      proofs += 1;
    };
    await env.notes.discard(noteKey(a!), null);
    const atSelect = await failure(env.pipeline.withdraw(a!, 30n, RECIPIENT));
    expect(atSelect.code).toBe("HEAD_REORGED");
    expect(atSelect.context.leafIndex).toBe(String(a!.leafIndex));
    expect(proofs).toBe(0);

    env.prover.onProve = async () => {
      proofs += 1;
      await env.notes.discard(noteKey(b!), null);
    };
    const atSubmit = await failure(env.pipeline.withdraw(b!, 10n, RECIPIENT));
    expect(atSubmit.code).toBe("HEAD_REORGED");
    expect(proofs).toBe(1);
    expect(env.submitter.calls).toEqual([]);
  });

  it("verifies an unverified input against the pinned tree, records it verified, and spends it", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    await env.notes.discard(noteKey(note!), null);
    await env.notes.record([{ ...note!, verification: "unverified" }], null);
    expect(env.notes.find(noteKey(note!))?.verification).toBe("unverified");
    const result = await env.pipeline.withdraw(note!, 30n, RECIPIENT);
    expect(
      env.notes.plans.find((p) => p.planId === result.planId)?.status,
    ).toBe("included");
    expect(env.notes.find(noteKey(note!))?.verification).toBe("verified");
  });

  it("refuses an input whose leaf the pinned tree does not hold, and leaves it unverified", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    const fake = { ...note!, commitment: new Fr(0x1234n) };
    await env.notes.record([{ ...fake, verification: "unverified" }], null);
    const err = await failure(env.pipeline.withdraw(fake, 30n, RECIPIENT));
    expect(err.code).toBe("LEAF_MISMATCH");
    expect(env.notes.find(noteKey(fake))?.verification).toBe("unverified");
  });

  it("names a pending input INPUT_PENDING and a leased one LEASE_HELD", async () => {
    const env = await runtimeEnv();
    const [note] = await funded(env, [100n]);
    const later = {
      ...note!,
      leafIndex: note!.leafIndex + 7,
      block: { number: env.pool.chain.head + 5, hash: `0x${"ee".repeat(32)}` },
    };
    await env.notes.record([later], null);
    const pending = await failure(env.pipeline.withdraw(later, 30n, RECIPIENT));
    expect(pending.code).toBe("INPUT_PENDING");
    expect(pending.context.leafIndex).toBe(String(later.leafIndex));

    await env.notes.acquire("holder", [noteKey(note!)], 1n << 62n, 0n);
    const held = await failure(env.pipeline.withdraw(note!, 30n, RECIPIENT));
    expect(held.code).toBe("LEASE_HELD");
    expect(held.context.planId).toBe("holder");
  });

  it("prunes finished plans from the journal once the reorg bound passes them", async () => {
    const env = await runtimeEnv(20);
    const [a, b] = await funded(env, [100n, 50n]);
    const ok = await env.pipeline.withdraw(a!, 30n, RECIPIENT);
    env.submitter.next = {
      status: "not-sent",
      stage: "simulation",
      detail: "eth_call reverted: ComplianceKeyStale",
      errorName: "ComplianceKeyStale",
    };
    await failure(env.pipeline.withdraw(b!, 10n, RECIPIENT));
    expect(env.notes.plans.map((p) => p.status)).toEqual([
      "included",
      "failed",
    ]);
    await env.refresh();
    expect(env.notes.plans.map((p) => p.planId)).toEqual([ok.planId]);
    env.pool.chain.mine(env.pool.config.maxReorgBlocks);
    await env.refresh();
    expect(env.notes.plans).toEqual([]);
  });

  it("ratchets the self counter past every index the chain shows used before the first mint", async () => {
    const env = await runtimeEnv();
    const [note, second] = await funded(env, [100n, 20n, 5n]);
    const highest = Math.max(...env.notes.notes.map((n) => n.derivationIndex));
    expect(highest).toBeGreaterThan(0);
    expect(await env.counter.highWater("self")).toBe(0);
    const spans: number[] = [];
    const counter = env.counter as unknown as {
      reserve: (scope: string, span: number) => Promise<unknown>;
    };
    const reserve = counter.reserve.bind(env.counter);
    counter.reserve = async (scope: string, span: number) => {
      spans.push(span);
      return reserve(scope, span);
    };
    await env.pipeline.withdraw(note!, 30n, RECIPIENT);
    expect(spans[0]).toBe(highest + 1);
    expect(spans.slice(1).every((s) => s === 1)).toBe(true);
    const first = spans.length;
    await env.refresh();
    await env.pipeline.withdraw(second!, 5n, RECIPIENT);
    expect(spans.slice(first).every((s) => s === 1)).toBe(true);
  });
});
