import { toBeHex, Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import { checkpointGasHeadroom } from "@hisoka/adaptors";
import { DARK_POOL_INTERFACE } from "../abi.js";
import {
  ClientError,
  type ClientProver,
  type DelegationTerms,
  GAS_MARGIN_DIVISOR,
  GAS_MARGIN_FIXED,
  HowlClient,
  type ProvedStatement,
} from "../client/index.js";
import { NEW_STORAGE_GAS } from "../submit/direct.js";
import type { SubmitterPort } from "../submit/ports.js";
import {
  SIM_GAS_ESTIMATE,
  SIM_POOL,
  SIM_ROOT_WINDOW,
  SIM_TOKEN,
  SimChain,
  simProver,
} from "./fixtures/simPool.js";
import {
  openSimWallet,
  OTHER_PHRASE,
  type SimWallet,
} from "./fixtures/simWallet.js";

// The rules the client holds whatever its prover answers: every public word is compared before anything is sent, a
// deposit's approval included; a prover on another machine gets a witness only on terms; a payment expires with its
// payee's address; and every transaction of the wallet's own account has one gas margin.
const RELAYER = Wallet.createRandom().address;
const PAYOUT = Wallet.createRandom().address;

const name = (data: string): string =>
  DARK_POOL_INTERFACE.parseTransaction({ data })?.name ?? "approve";
const sentNames = (chain: SimChain): string[] =>
  chain.sent.map((t) => name(t.data));
const contextOf = (chain: SimChain, call: string) =>
  DARK_POOL_INTERFACE.parseTransaction({
    data: chain.sent.find((t) => name(t.data) === call)?.data ?? "",
  })?.args[2] as { submitter: string; expiry: bigint };

const refusal = async (action: Promise<unknown>): Promise<ClientError> => {
  try {
    await action;
  } catch (err) {
    if (err instanceof ClientError) return err;
    throw err;
  }
  throw new Error("the action was not refused");
};

const changed = (proof: ProvedStatement, word: number): ProvedStatement => ({
  proof: proof.proof,
  publicInputs: proof.publicInputs.map((w, i) =>
    i === word ? toBeHex(BigInt(w) ^ 1n, 32) : w,
  ),
});

type Act = "deposit" | "transfer" | "split" | "join" | "withdraw";

/** The simulated prover, answering `altered.action` with one word changed, and a list of what it was asked. */
function answering() {
  const state: {
    altered: { action: Act; word: number } | null;
    asked: string[];
    sentWhenAsked: number[];
    chain: SimChain | null;
  } = { altered: null, asked: [], sentWhenAsked: [], chain: null };
  const wrap =
    <W>(action: Act, prove: (w: W) => Promise<ProvedStatement>) =>
    async (w: W): Promise<ProvedStatement> => {
      state.asked.push(action);
      state.sentWhenAsked.push(state.chain?.sent.length ?? 0);
      const proof = await prove(w);
      return state.altered?.action === action
        ? changed(proof, state.altered.word)
        : proof;
    };
  const prover: ClientProver = {
    runsOn: "device",
    deposit: wrap("deposit", simProver.deposit),
    transfer: wrap("transfer", simProver.transfer),
    split: wrap("split", simProver.split),
    join: wrap("join", simProver.join),
    withdraw: wrap("withdraw", simProver.withdraw),
  };
  return { prover, state };
}

const relayerOn = (chain: SimChain): SubmitterPort & { calls: string[] } => {
  const calls: string[] = [];
  return {
    sender: "relayer",
    calls,
    submit: async (call) => {
      calls.push(call.data);
      return {
        status: "included",
        txHash: await chain.submit(RELAYER, call.to, call.data),
        blockNumber: chain.head,
      };
    },
  };
};

const saveRoot = (chain: SimChain) =>
  chain.submit(
    RELAYER,
    SIM_POOL,
    DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
  );
const notes = async (w: SimWallet) => HowlClient.unspent(await w.client.sync());

describe("the client and its prover's answer", () => {
  it("approves nothing for a proof the pool's verifier refuses, though every word is the wallet's", async () => {
    const chain = await SimChain.start();
    const { client } = await openSimWallet(chain);
    chain.refusesProofs = true;
    const err = await refusal(client.deposit(SIM_TOKEN, 100n));
    expect(err.code).toBe("PROOF_INVALID");
    expect(chain.sent).toEqual([]);
    chain.refusesProofs = false;
    await client.deposit(SIM_TOKEN, 100n);
    expect(sentNames(chain)).toEqual(["approve", "deposit"]);
  });

  it("sends nothing, the approval included, when a deposit's proof differs in one word", async () => {
    const chain = await SimChain.start();
    const { prover, state } = answering();
    const wallet = await openSimWallet(chain, { prover });
    state.altered = { action: "deposit", word: 3 };
    const err = await refusal(wallet.client.deposit(SIM_TOKEN, 100n));
    expect(err.code).toBe("PROOF_MISMATCH");
    expect(err.context.word).toBe("3");
    expect(err.message).toMatch(
      /deposit: public word 3 .* this wallet did not send the deposit/,
    );
    expect(chain.sent).toEqual([]);

    state.altered = null;
    await wallet.client.deposit(SIM_TOKEN, 100n);
    expect(sentNames(chain)).toEqual(["approve", "deposit"]);
  });

  it("asks for a deposit's proof before it approves", async () => {
    const chain = await SimChain.start();
    const { prover, state } = answering();
    state.chain = chain;
    const wallet = await openSimWallet(chain, { prover });
    await wallet.client.deposit(SIM_TOKEN, 100n);
    expect(state.asked).toEqual(["deposit"]);
    expect(state.sentWhenAsked).toEqual([0]);
    expect(sentNames(chain)).toEqual(["approve", "deposit"]);

    const failing = await openSimWallet(chain, {
      prover: {
        ...simProver,
        deposit: () => Promise.reject(new Error("out of memory")),
      },
    });
    const sent = chain.sent.length;
    expect((await refusal(failing.client.deposit(SIM_TOKEN, 5n))).code).toBe(
      "PROVER",
    );
    expect(chain.sent).toHaveLength(sent);
  });

  it("hands no spend to its account or its relayer when one word differs", async () => {
    for (const relayed of [false, true]) {
      const chain = await SimChain.start();
      const { prover, state } = answering();
      const relayer = relayerOn(chain);
      const wallet = await openSimWallet(chain, {
        prover,
        ...(relayed ? { submitter: relayer } : {}),
      });
      const payee = await openSimWallet(chain, { phrase: OTHER_PHRASE });
      const to = (await payee.client.newAddress()).address;
      const own = await wallet.client.ownAddress();
      await wallet.client.deposit(SIM_TOKEN, 100n, own);
      await wallet.client.deposit(SIM_TOKEN, 50n, own);
      await saveRoot(chain);
      const [x, y] = (await notes(wallet)).map((n) => n.leafIndex);
      const acts: [Act, number, () => Promise<unknown>][] = [
        ["transfer", 12, () => wallet.client.transfer(x, to, 10n, [1n, 2n])],
        ["split", 15, () => wallet.client.split(x, 10n)],
        ["join", 9, () => wallet.client.join(x, y)],
        ["withdraw", 11, () => wallet.client.withdraw(x, 10n, PAYOUT)],
      ];
      for (const [action, word, act] of acts) {
        state.altered = { action, word };
        const sent = chain.sent.length;
        const err = await refusal(act());
        expect(err.code, action).toBe("PROOF_MISMATCH");
        expect(err.context.word, action).toBe(word.toString());
        expect(chain.sent, action).toHaveLength(sent);
        expect(relayer.calls, action).toEqual([]);
        expect(await wallet.client.openAction(), action).toBeNull();
      }
      state.altered = null;
      await wallet.client.withdraw(x, 10n, PAYOUT);
      expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(10n);
    }
  });
});

describe("a prover on another machine", () => {
  const remote = (asked: string[]): ClientProver => ({
    runsOn: "remote",
    deposit: (w) => (asked.push("deposit"), simProver.deposit(w)),
    transfer: (w) => (asked.push("transfer"), simProver.transfer(w)),
    split: (w) => (asked.push("split"), simProver.split(w)),
    join: (w) => (asked.push("join"), simProver.join(w)),
    withdraw: (w) => (asked.push("withdraw"), simProver.withdraw(w)),
  });
  const terms = (seconds: bigint): DelegationTerms => ({
    actionLifetimeSeconds: seconds,
    revealAccountSecret: false,
  });

  it("is refused without terms, and when it does not say where it runs", async () => {
    const chain = await SimChain.start();
    const unsaid = {
      ...simProver,
      runsOn: undefined,
    } as unknown as ClientProver;
    for (const prover of [remote([]), unsaid]) {
      const err = await refusal(openSimWallet(chain, { prover }));
      expect(err.code).toBe("CONFIG");
      expect(err.message).toMatch(/delegation terms/);
    }
  });

  it("gets no witness on terms longer than the keystore's root window, and nothing is sent", async () => {
    const chain = await SimChain.start();
    const asked: string[] = [];
    const wallet = await openSimWallet(chain, {
      prover: remote(asked),
      delegation: terms(SIM_ROOT_WINDOW + 1n),
    });
    const err = await refusal(wallet.client.deposit(SIM_TOKEN, 100n));
    expect(err.code).toBe("DELEGATION");
    expect(asked).toEqual([]);
    expect(chain.sent).toEqual([]);
  });

  it("gets a witness that expires with its terms when they end before the 30 minutes", async () => {
    const chain = await SimChain.start();
    const asked: string[] = [];
    const wallet = await openSimWallet(chain, {
      prover: remote(asked),
      delegation: terms(600n),
    });
    const built = chain.time;
    await wallet.client.deposit(SIM_TOKEN, 100n);
    expect(asked).toEqual(["deposit"]);
    expect(contextOf(chain, "deposit").expiry).toBe(built + 600n);

    const long = await SimChain.start();
    const patient = await openSimWallet(long, {
      prover: remote([]),
      delegation: terms(SIM_ROOT_WINDOW),
    });
    const from = long.time;
    await patient.client.deposit(SIM_TOKEN, 100n);
    const { expiry } = contextOf(long, "deposit");
    expect(expiry % 300n).toBe(0n);
    expect(expiry - from).toBeGreaterThanOrEqual(1_800n);
    expect(expiry - from).toBeLessThan(2_100n);
  });
});

describe("a payment to an address that stops taking payments", () => {
  it("expires with the address when that is before the 30 minutes, and lands", async () => {
    const chain = await SimChain.start();
    const wallet = await openSimWallet(chain);
    const payee = await openSimWallet(chain, { phrase: OTHER_PHRASE });
    await wallet.client.deposit(SIM_TOKEN, 100n);
    await saveRoot(chain);
    const [note] = await notes(wallet);
    const until = chain.time + 900n;
    const to = { ...(await payee.client.newAddress()).address, expiry: until };
    await wallet.client.transfer(note.leafIndex, to, 30n, [1n, 2n]);
    expect(contextOf(chain, "privateTransfer").expiry).toBe(until);
    expect((await notes(payee)).map((n) => n.note.value)).toEqual([30n]);
  });

  it("keeps the 30 minutes when the address lasts longer", async () => {
    const chain = await SimChain.start();
    const wallet = await openSimWallet(chain);
    const payee = await openSimWallet(chain, { phrase: OTHER_PHRASE });
    await wallet.client.deposit(SIM_TOKEN, 100n);
    await saveRoot(chain);
    const [note] = await notes(wallet);
    const built = chain.time;
    const to = {
      ...(await payee.client.newAddress()).address,
      expiry: built + 86_400n,
    };
    await wallet.client.transfer(note.leafIndex, to, 30n, [1n, 2n]);
    const { expiry } = contextOf(chain, "privateTransfer");
    expect(expiry % 300n).toBe(0n);
    expect(expiry - built).toBeLessThan(2_100n);
  });
});

describe("the gas of the wallet's own transactions", () => {
  it("is the estimate, a quarter and a fixed part, and for a checkpoint its headroom and new storage on top", async () => {
    const chain = await SimChain.start();
    const wallet = await openSimWallet(chain);
    await wallet.client.deposit(SIM_TOKEN, 100n);
    const leaves = BigInt(chain.leafCount);
    const [note] = await notes(wallet);
    await wallet.client.withdraw(note.leafIndex, 40n, PAYOUT);
    const margin =
      SIM_GAS_ESTIMATE +
      SIM_GAS_ESTIMATE / GAS_MARGIN_DIVISOR +
      GAS_MARGIN_FIXED;
    const gasOf = (call: string) =>
      chain.sent.find((t) => name(t.data) === call)?.gas;
    expect(gasOf("approve")).toBe(margin);
    expect(gasOf("checkpoint")).toBe(
      margin + checkpointGasHeadroom(leaves) + NEW_STORAGE_GAS,
    );
  });
});
