import { Wallet, ZeroAddress } from "ethers";
import { describe, expect, it } from "vitest";
import { DARK_POOL_INTERFACE } from "../abi.js";
import {
  type ClientProver,
  type ClientState,
  HowlClient,
  type OpenAction,
} from "../client/index.js";
import { MemoryStore } from "../store/memoryStore.js";
import type { SubmissionOutcome, SubmitterPort } from "../submit/ports.js";
import {
  SIM_POOL,
  SIM_TOKEN,
  type SimChain,
  SimChain as Chain,
  simProver,
} from "./fixtures/simPool.js";
import {
  approveData,
  openSimWallet,
  OTHER_PHRASE,
  type SimWallet,
} from "./fixtures/simWallet.js";

const RELAYER = Wallet.createRandom().address;

/** A relayer that lands what it is handed, or answers with `instead`. */
function relayerOn(
  chain: SimChain,
  instead?: () => SubmissionOutcome,
): SubmitterPort & { calls: string[] } {
  const calls: string[] = [];
  return {
    sender: "relayer",
    calls,
    submit: async (call) => {
      calls.push(call.data);
      if (instead !== undefined) return instead();
      return {
        status: "included",
        txHash: await chain.submit(RELAYER, call.to, call.data),
        blockNumber: chain.head,
      };
    },
  };
}

const name = (data: string): string =>
  DARK_POOL_INTERFACE.parseTransaction({ data })?.name ?? "approve";
const sentBy = (chain: SimChain, account: string): string[] =>
  chain.sent.filter((t) => t.from === account).map((t) => name(t.data));
const values = (s: ClientState): string =>
  HowlClient.unspent(s)
    .map((n) => n.note.value)
    .sort((a, b) => Number(a - b))
    .join(" ");
const only = async (w: SimWallet): Promise<bigint> =>
  HowlClient.unspent(await w.client.sync())[0].leafIndex;

/** A pool where one wallet shielded 100 under a saved root, and that wallet's store. */
async function shielded(
  relay: (chain: SimChain) => SubmitterPort | undefined = () => undefined,
  prover?: ClientProver,
): Promise<{ chain: SimChain; wallet: SimWallet; store: MemoryStore }> {
  const chain = await Chain.start();
  const store = new MemoryStore();
  const submitter = relay(chain);
  const wallet = await openSimWallet(chain, {
    store,
    ...(submitter === undefined ? {} : { submitter }),
    ...(prover === undefined ? {} : { prover }),
  });
  await wallet.client.deposit(SIM_TOKEN, 100n);
  await chain.submit(
    RELAYER,
    SIM_POOL,
    DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
  );
  return { chain, wallet, store };
}

describe("who sends, and what the read node learns", () => {
  it("a relayed payment tells the read node neither the public account, nor the call, nor its hash", async () => {
    const relayer: { port?: ReturnType<typeof relayerOn> } = {};
    const { chain, wallet } = await shielded(
      (c) => (relayer.port = relayerOn(c)),
    );
    const payee = await openSimWallet(chain, { phrase: OTHER_PHRASE });
    const to = (await payee.client.newAddress()).address;
    wallet.own.seen.length = 0;
    const paid = await wallet.client.transfer(await only(wallet), to, 30n, [
      1n,
      2n,
    ]);
    const told = JSON.stringify(wallet.reads.seen).toLowerCase();
    for (const secret of [
      wallet.account,
      relayer.port?.calls[0] ?? "",
      paid.txHash,
    ]) {
      expect(secret.length).toBeGreaterThan(40);
      expect(told).not.toContain(secret.toLowerCase().slice(2));
    }
    expect(wallet.own.seen).toEqual([]);
    expect(sentBy(chain, wallet.account)).toEqual(["approve", "deposit"]);
    expect(values(await payee.client.sync())).toBe("30");
    expect(values(await wallet.client.sync())).toBe("70");
    expect(paid.gasUsed).toBeNull();
  });

  it("a relayed spend is open to any sender and carries a 30 minute expiry; the wallet's own are bound to its account", async () => {
    const contextOf = (data: string) =>
      DARK_POOL_INTERFACE.parseTransaction({ data })?.args[2] as {
        submitter: string;
        expiry: bigint;
      };
    for (const relayed of [true, false]) {
      const { chain, wallet } = await shielded((c) =>
        relayed ? relayerOn(c) : undefined,
      );
      const before = chain.time;
      await wallet.client.withdraw(await only(wallet), 40n, RELAYER);
      const [deposit, withdraw] = ["deposit", "withdraw"].map((n) =>
        contextOf(chain.sent.find((t) => name(t.data) === n)?.data ?? ""),
      );
      expect(withdraw.submitter).toBe(relayed ? ZeroAddress : wallet.account);
      // 30 minutes on, rounded up to 5.
      expect(withdraw.expiry % 300n).toBe(0n);
      expect(withdraw.expiry - before).toBeGreaterThanOrEqual(1_800n);
      expect(withdraw.expiry - before).toBeLessThan(2_100n);
      expect(deposit.submitter).toBe(wallet.account);
      expect(deposit.expiry).toBeGreaterThan(0n);
    }
  });

  it("other people's new notes cost nothing: no checkpoint is sent and the first try lands", async () => {
    let proofs = 0;
    const world: { chain?: SimChain } = {};
    const { chain, wallet } = await shielded(undefined, {
      ...simProver,
      withdraw: async (w) => {
        proofs++;
        await world.chain?.foreignDeposit(2);
        return simProver.withdraw(w);
      },
    });
    world.chain = chain;
    await chain.foreignDeposit(3);
    const [, saved] = [chain.leafCount, await only(wallet)];
    const checkpoints = () =>
      chain.sent.filter((t) => name(t.data) === "checkpoint").length;
    const before = checkpoints();
    await wallet.client.withdraw(saved, 40n, RELAYER);
    expect(checkpoints()).toBe(before);
    expect(proofs).toBe(1);
    expect(chain.balanceOf(SIM_TOKEN, RELAYER)).toBe(40n);
  });

  it("a note newer than the last saved root has the relayer save one, never the public account", async () => {
    const relayer: { port?: ReturnType<typeof relayerOn> } = {};
    const chain = await Chain.start();
    relayer.port = relayerOn(chain);
    const wallet = await openSimWallet(chain, { submitter: relayer.port });
    await wallet.client.deposit(SIM_TOKEN, 100n);
    await wallet.client.withdraw(await only(wallet), 40n, RELAYER);
    expect(relayer.port.calls.map(name)).toEqual(["checkpoint", "withdraw"]);
    expect(sentBy(chain, wallet.account)).toEqual(["approve", "deposit"]);
  });

  it("sends nothing from an account on another network", async () => {
    const chain = await Chain.start();
    const wallet = await openSimWallet(chain);
    wallet.own.fault = {
      rewrite: (method) => (method === "eth_chainId" ? "0x1" : undefined),
    };
    await expect(wallet.client.deposit(SIM_TOKEN, 100n)).rejects.toMatchObject({
      code: "WRONG_NETWORK",
    });
    expect(chain.sent).toEqual([]);
  });
});

describe("an account whose node is a block behind", () => {
  /** The own node refuses the first simulation of `call` with `error`. */
  const behind = (
    w: SimWallet,
    call: string,
    error: string,
    args: unknown[],
  ) => {
    let refused = 0;
    w.own.fault = {
      refuse: (method, params) => {
        const { data } = (params[0] ?? {}) as { data?: string };
        if (method !== "eth_call" || data === undefined || name(data) !== call)
          return null;
        return refused++ > 0
          ? null
          : Object.assign(new Error("execution reverted"), {
              data: DARK_POOL_INTERFACE.encodeErrorResult(error, args),
            });
      },
    };
  };

  it("has the action built again when it does not know the saved root yet", async () => {
    const { chain, wallet } = await shielded();
    behind(wallet, "withdraw", "InvalidRoot", []);
    await wallet.client.withdraw(await only(wallet), 40n, RELAYER);
    expect(chain.balanceOf(SIM_TOKEN, RELAYER)).toBe(40n);
    expect(wallet.lines.join()).toMatch(/had not caught up.*attempt 2 of 3/);
  });

  it("has the deposit built again when it does not show the approval yet, and only then", async () => {
    for (const approved of [false, true]) {
      const chain = await Chain.start();
      const wallet = await openSimWallet(chain);
      if (approved)
        await chain.submit(wallet.account, SIM_TOKEN, approveData(100n));
      behind(wallet, "deposit", "ERC20InsufficientAllowance", [
        SIM_POOL,
        0n,
        100n,
      ]);
      const deposit = wallet.client.deposit(SIM_TOKEN, 100n);
      if (approved)
        await expect(deposit).rejects.toMatchObject({ code: "SUBMISSION" });
      else expect((await deposit).minted[0].value).toBe(100n);
    }
  });

  it("has the action built again when it did not answer before sending", async () => {
    const { chain, wallet } = await shielded();
    let silent = 0;
    wallet.own.fault = {
      refuse: (method) =>
        method === "eth_call" && silent++ < 1
          ? new Error("request timeout")
          : null,
    };
    await wallet.client.withdraw(await only(wallet), 40n, RELAYER);
    expect(chain.balanceOf(SIM_TOKEN, RELAYER)).toBe(40n);
    expect(silent).toBeGreaterThan(1);
  });
});

describe("a relayer that fails", () => {
  it("leaves the action open; the wallet starts nothing new, and can land the same call itself, once", async () => {
    const { chain, wallet, store } = await shielded((c) =>
      relayerOn(c, () => ({
        status: "unknown",
        detail: "the relayer is down",
        resumeToken: null,
      })),
    );
    const leaf = await only(wallet);
    await expect(
      wallet.client.withdraw(leaf, 40n, RELAYER),
    ).rejects.toMatchObject({ code: "UNCONFIRMED" });
    await expect(
      wallet.client.withdraw(leaf, 40n, RELAYER),
    ).rejects.toMatchObject({ code: "ACTION_OPEN" });
    const again = await openSimWallet(chain, { store });
    const open = (await again.client.pending()) as OpenAction;
    expect(open.action).toBe("withdraw");
    await again.client.sendOpenAction();
    expect(chain.balanceOf(SIM_TOKEN, RELAYER)).toBe(40n);
    expect(await again.client.pending()).toBeNull();
    expect(values(await again.client.sync())).toBe("60");
  });

  it("is not believed when it says an action landed that the log does not show", async () => {
    const { chain, wallet } = await shielded((c) =>
      relayerOn(c, () => ({
        status: "included",
        txHash: `0x${"ab".repeat(32)}`,
        blockNumber: 1,
      })),
    );
    await expect(
      wallet.client.withdraw(await only(wallet), 40n, RELAYER),
    ).rejects.toMatchObject({ code: "UNCONFIRMED" });
    expect((await wallet.client.pending())?.action).toBe("withdraw");
    chain.time += 2_200n;
    expect(await wallet.client.pending()).toBeNull();
  });

  it("frees the wallet at once when it refuses before sending", async () => {
    const { wallet } = await shielded((c) =>
      relayerOn(c, () => ({
        status: "not-sent",
        stage: "simulation",
        detail: "eth_call reverted: EnforcedPause",
        errorName: "EnforcedPause",
      })),
    );
    await expect(
      wallet.client.withdraw(await only(wallet), 40n, RELAYER),
    ).rejects.toMatchObject({
      code: "SUBMISSION",
      context: { errorName: "EnforcedPause" },
    });
    expect(await wallet.client.pending()).toBeNull();
  });
});
