import { getAddress, toBeHex, Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import {
  decodeHowlPayment,
  howlPaymentGasLimit,
  HOWL_PAYMENT_PROFILE,
} from "@hisoka/adaptors";
import type { RuntimeStore } from "../store/runtimeStore.js";
import { MemoryStore } from "../store/memoryStore.js";
import type { PaidOrder, PaidResult } from "../submit/paid.js";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { ClientError, feeStep, type WalletProgress } from "../client/index.js";
import { PAYOUT, RELAYER, relayerOn, saveRoot } from "./fixtures/simCalls.js";
import {
  ADAPTER,
  EXIT,
  exitsOn,
  FEE,
  strangerOn,
  type Turn,
} from "./fixtures/simExits.js";
import { SIM_TOKEN, SimChain, simProver } from "./fixtures/simPool.js";
import { openSimCalls, OTHER_PHRASE, SIM_HUSD } from "./fixtures/simWallet.js";

// Payments and cash outs an exit lands for a fee from another note: the exits of the simulated pool settle a payment
// the way the EntryPoint and the payment adapter do, the action and its fee in one transaction or neither.
const KEY = Wallet.createRandom().privateKey;
const silent = (detail: string, validUntil = 5n): PaidResult => ({
  status: "unknown",
  detail,
  pending: { executionId: toBeHex(1n, 32), validUntil },
});
type Stage = Extract<PaidResult, { status: "not-paid" }>["stage"];
const refuses =
  (stage: Stage, detail = "SIMULATION_FAILED: PaymentFailed"): Turn =>
  () =>
    Promise.resolve({ status: "not-paid", stage, detail });

/** A wallet with a note of each value and a root over them, on exits that take `turns`. */
async function shielded(
  values: readonly bigint[],
  options: {
    readonly turns?: Turn[];
    readonly fee?: bigint;
    readonly relayed?: boolean;
    readonly store?: RuntimeStore;
    readonly prover?: typeof simProver;
  } = {},
) {
  const chain = await SimChain.start();
  const { turns, fee, relayed, ...rest } = options;
  const exits = exitsOn(chain, turns, fee);
  const plain = relayerOn(chain);
  const asked: string[] = [];
  const relayer: typeof plain = {
    ...plain,
    submit: (call, context) => {
      asked.push(
        DARK_POOL_INTERFACE.parseTransaction({ data: call.data })?.name ?? "",
      );
      return plain.submit(call, context);
    },
  };
  const store = rest.store ?? new MemoryStore();
  const open = () =>
    openSimCalls(chain, {
      key: KEY,
      paid: exits.route,
      ...rest,
      store,
      ...(relayed === true ? { submitter: relayer } : {}),
    });
  const first = await open();
  for (const value of values) await first.wallet.shield("hUSD", value);
  await saveRoot(chain);
  const own = () => chain.sent.filter((t) => t.from === first.account).length;
  return { chain, open, asked, ...exits, ...first, own };
}
const refusal = async (action: Promise<unknown>): Promise<ClientError> => {
  try {
    await action;
  } catch (err) {
    if (err instanceof ClientError) return err;
    throw err;
  }
  throw new Error("the action was not refused");
};
const steps = (told: readonly WalletProgress[]) => told.map((t) => t.step);
const holds = async (wallet: {
  balance(): Promise<{ tokens: readonly { total: bigint }[] }>;
}) => (await wallet.balance()).tokens[0]?.total;

describe("a payment an exit lands for a fee from another note", () => {
  it("pays the payee and the exit in one transaction, and the public account sends nothing", async () => {
    const w = await shielded([100n, 50n]);
    const payee = await openSimCalls(w.chain, { phrase: OTHER_PHRASE });
    const before = w.own();
    const sent = await w.wallet.payWithFee(
      "hUSD",
      30n,
      await payee.wallet.newAddress(),
      10n,
    );
    expect(sent).toMatchObject({ transactions: 1, fee: FEE });
    expect(w.chain.sent.at(-1)?.from).toBe(EXIT);
    expect(w.own()).toBe(before);
    expect(await holds(payee.wallet)).toBe(30n);
    expect(await holds(w.wallet)).toBe(150n - 30n - FEE);
    expect(w.chain.balanceOf(SIM_TOKEN, ADAPTER)).toBe(FEE);
    // Nobody but the adapter can land the action, so none can land it and leave the exit unpaid.
    const { paired } = decodeHowlPayment(w.payments[0] ?? "0x");
    const { submitter } = DARK_POOL_INTERFACE.parseTransaction({
      data: paired.call,
    })?.args[2] as { submitter: string };
    expect(submitter).toBe(getAddress(ADAPTER));
  });

  it("says the exact fee before anything is sent, and names the exit as the sender", async () => {
    const w = await shielded([100n, 50n]);
    let sentWhenTold = -1;
    const push = w.told.push.bind(w.told);
    w.told.push = (...at) => {
      if (at[0]?.step === "fee") sentWhenTold = w.payments.length;
      return push(...at);
    };
    await w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n);
    expect(sentWhenTold).toBe(0);
    expect(w.told).toContainEqual({
      step: "fee",
      token: SIM_TOKEN,
      amount: 7n,
    });
    expect(w.told).toContainEqual({
      step: "sending",
      action: "withdraw",
      by: "exit",
    });
    expect(w.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(30n);
  });

  it("sizes the gas for the pool's leaves at the quote, and asks again when the pool outgrew it", async () => {
    let grow = async (): Promise<void> => undefined;
    const w = await shielded([100n, 50n], {
      turns: [
        async () => {
          await grow();
          return {
            status: "not-paid",
            stage: "preflight",
            detail: "SIMULATION_FAILED: PaymentFailed",
          };
        },
      ],
    });
    const quoted = BigInt(w.chain.leafCount);
    grow = () => w.chain.foreignDeposit(Number(quoted) * 4);
    const { fee } = await w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n);
    expect(fee).toBe(FEE);
    expect(w.orders).toHaveLength(2);
    const [first, second] = w.orders as [PaidOrder, PaidOrder];
    const frame = HOWL_PAYMENT_PROFILE.withdrawFrameGas;
    expect(first.payment.gasLimit).toBe(
      howlPaymentGasLimit(HOWL_PAYMENT_PROFILE, frame, quoted),
    );
    expect(second.payment.gasLimit).toBe(
      howlPaymentGasLimit(HOWL_PAYMENT_PROFILE, frame, quoted * 5n),
    );
    expect(second.salt).toEqual(first.salt);
    expect(second.payment.paymentId).toEqual(first.payment.paymentId);
    expect(w.lines.join("\n")).toMatch(/the pool grew from \d+ to \d+ leaves/);
    expect(w.chain.balanceOf(SIM_TOKEN, ADAPTER)).toBe(FEE);
  });

  it("asks once, and says so, when a payment is refused in a pool of the same size", async () => {
    const refused: Turn = () =>
      Promise.resolve({
        status: "not-paid",
        stage: "preflight",
        detail: "SIMULATION_FAILED: PaymentFailed",
      });
    const w = await shielded([100n, 50n], { turns: [refused] });
    const err = await refusal(
      w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n),
    );
    expect(err.code).toBe("SUBMISSION");
    expect(err.message).toMatch(/PaymentFailed; repeat it from the same note/);
    expect(w.orders).toHaveLength(1);
    expect(await holds(w.wallet)).toBe(150n);
  });
});

describe("what the user agrees to", () => {
  it("is asked of an exit with no proof made and no word of the payment", async () => {
    let proofs = 0;
    const w = await shielded([100n, 50n], {
      prover: {
        ...simProver,
        withdraw: (x) => (proofs++, simProver.withdraw(x)),
        transfer: (x) => (proofs++, simProver.transfer(x)),
      },
    });
    const { token, fee, max } = await w.wallet.estimateFee("pay");
    expect([token.symbol, fee, max]).toEqual(["hUSD", 7n, 9n]);
    expect((await w.wallet.estimateFee("cashOut")).fee).toBe(FEE);
    expect(proofs).toBe(0);
    expect(w.payments).toEqual([]);
    const [pay, cashOut] = w.orders as [PaidOrder, PaidOrder];
    expect(pay.salt).not.toEqual(cashOut.salt);
  });

  it("is a limit: an exit that asks more gets nothing, and the wallet goes on", async () => {
    const w = await shielded([100n, 50n]);
    const err = await refusal(w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 6n));
    expect(err.code).toBe("FEE_TOO_HIGH");
    expect(err.message).toMatch(/more than the 6 agreed to, and nothing was/);
    expect(w.payments).toEqual([]);
    expect(await w.wallet.pending()).toBeNull();
    await w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 7n);
    expect(w.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(30n);
  });

  it("is refused before any proof when the pool cannot pay the fee at once", async () => {
    const chain = await SimChain.start({ instant: 0n });
    const { route, orders } = exitsOn(chain);
    const { wallet } = await openSimCalls(chain, { paid: route });
    await wallet.shield("hUSD", 20n);
    await wallet.shield("hUSD", 9n);
    await saveRoot(chain);
    const err = await refusal(wallet.cashOutWithFee("hUSD", 20n, PAYOUT, 10n));
    expect(err.code).toBe("ABOVE_LIMIT");
    expect(orders).toEqual([]);
  });

  it("needs exits: a wallet opened without them says so", async () => {
    const chain = await SimChain.start();
    const { wallet } = await openSimCalls(chain);
    expect(wallet.feeToken).toBeNull();
    for (const call of [
      wallet.estimateFee("pay"),
      wallet.cashOutWithFee("hUSD", 1n, PAYOUT, 1n),
    ])
      expect((await refusal(call)).code).toBe("CONFIG");
  });
});

describe("a wallet with one note", () => {
  it("has the relayer split it first, says why, and never uses the public account", async () => {
    const w = await shielded([100n], { relayed: true });
    const before = w.own();
    const sent = await w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n);
    expect(w.told).toContainEqual({ step: "preparing", why: "fee" });
    expect(w.asked).toEqual(["split", "checkpoint"]);
    expect(sent).toMatchObject({ status: "paid", fee: FEE, transactions: 3 });
    expect(w.own()).toBe(before);
    expect(await holds(w.wallet)).toBe(63n);
  });

  it("is refused without a relayer, with the reason and a way out, and nothing is proven or sent", async () => {
    let proofs = 0;
    const w = await shielded([100n], {
      prover: { ...simProver, split: (x) => (proofs++, simProver.split(x)) },
    });
    const sent = w.chain.sent.length;
    const err = await refusal(
      w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n),
    );
    expect(err.code).toBe("NO_FEE_NOTE");
    expect(err.message).toMatch(
      /the fee has to come from another one\. .* would show that account .* shield or receive a second note that covers 0\.00001 hUSD/,
    );
    expect(proofs).toBe(0);
    expect(w.chain.sent).toHaveLength(sent);
    await w.wallet.shield("hUSD", 10n);
    await saveRoot(w.chain);
    await w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n);
    expect(w.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(30n);
  });

  it("that covers the amount and not the fee on top says what is missing", async () => {
    const w = await shielded([35n], { relayed: true });
    const err = await refusal(
      w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n),
    );
    expect(err.code).toBe("INSUFFICIENT_FUNDS");
    expect(err.message).toMatch(/not for a fee of up to 0\.00001 hUSD on top/);
  });

  it("the public account saves no root for a paid action either", async () => {
    const w = await shielded([100n, 50n]);
    await w.wallet.shield("hUSD", 200n);
    const sent = w.chain.sent.length;
    const err = await refusal(
      w.wallet.cashOutWithFee("hUSD", 150n, PAYOUT, 10n),
    );
    expect(err.message).toMatch(/newer than the pool's last saved root/);
    expect(w.chain.sent).toHaveLength(sent);
  });
});

describe("a paid action whose answer was lost", () => {
  it("that landed is told with its fee after a reload, and a repeat is held back once", async () => {
    const w = await shielded([100n, 50n], {
      turns: [
        async (settle) => {
          await settle();
          return silent("the exit went away");
        },
      ],
    });
    const { fee, status } = await w.wallet.cashOutWithFee(
      "hUSD",
      30n,
      PAYOUT,
      10n,
    );
    expect([status, fee]).toEqual(["paid", FEE]);
    expect(w.orders).toHaveLength(1);
  });

  it("that lands after a reload is found by its fee's own change, and paid once", async () => {
    let late: (() => Promise<PaidResult>) | null = null;
    const w = await shielded([100n, 50n], {
      turns: [
        (settle) => {
          late = settle;
          return Promise.resolve(silent("no settlement yet"));
        },
      ],
    });
    const err = await refusal(
      w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n),
    );
    expect(err.code).toBe("UNCONFIRMED");
    const again = await w.open();
    expect(await again.wallet.pending()).toMatchObject({
      call: "cashOut",
      status: "waiting",
    });
    await late!();
    expect(
      (await refusal(again.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n)))
        .code,
    ).toBe("EARLIER_LANDED");
    expect(w.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(30n);
    expect(w.chain.balanceOf(SIM_TOKEN, ADAPTER)).toBe(FEE);
    expect(w.orders).toHaveLength(1);
  });

  it("tells pending() the fee of one that landed meanwhile", async () => {
    let late: (() => Promise<PaidResult>) | null = null;
    const w = await shielded([100n, 50n], {
      turns: [
        (settle) => {
          late = settle;
          return Promise.resolve(silent("no settlement yet"));
        },
      ],
    });
    await refusal(w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n));
    await late!();
    const again = await w.open();
    expect(await again.wallet.pending()).toMatchObject({
      call: "cashOut",
      status: "landed",
      payout: null,
      fee: FEE,
    });
  });

  it("goes to the exits again after a reload with the same payment id and salt, and is paid once", async () => {
    const w = await shielded([100n, 50n], {
      turns: [() => Promise.resolve(silent("no settlement yet"))],
    });
    await refusal(w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n));
    const again = await w.open();
    const { txHash } = await again.wallet.sendPending();
    expect(txHash).toMatch(/^0x/);
    const [first, second] = w.orders as [PaidOrder, PaidOrder];
    expect(second.salt).toEqual(first.salt);
    expect(second.payment.paymentId).toEqual(first.payment.paymentId);
    expect(second.pending).toEqual({
      executionId: toBeHex(1n, 32),
      validUntil: 5n,
    });
    const [a, b] = w.payments.map((p) => decodeHowlPayment(p));
    expect(b?.paired).toEqual(a?.paired);
    expect(w.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(30n);
    expect(w.chain.balanceOf(SIM_TOKEN, ADAPTER)).toBe(FEE);
    expect(await holds(again.wallet)).toBe(150n - 30n - FEE);
  });

  it("is told as landed when an exit called it unpaid and landed it all the same", async () => {
    const w = await shielded([100n, 50n], {
      turns: [
        async (settle) => {
          await settle();
          return {
            status: "not-paid",
            stage: "expired",
            detail: "QUOTE_EXPIRED_UNSETTLED",
          };
        },
      ],
    });
    const out = await w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n);
    expect(out).toMatchObject({ status: "paid", fee: FEE });
    expect(w.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(30n);
  });

  it("is not believed when an exit says it landed and the log does not show it", async () => {
    const w = await shielded([100n, 50n], {
      turns: [
        () =>
          Promise.resolve({
            status: "settled",
            txHash: `0x${"ab".repeat(32)}`,
            blockNumber: 1,
          }),
      ],
    });
    const err = await refusal(
      w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n),
    );
    expect(err.code).toBe("UNCONFIRMED");
  });
});

describe("the notes of a paid action", () => {
  it("are picked again when another device spent the fee's note meanwhile", async () => {
    const w = await shielded([100n, 50n, 60n], {
      turns: [
        async () => {
          const other = await openSimCalls(w.chain, {
            submitter: relayerOn(w.chain),
          });
          await other.wallet.cashOut("hUSD", 45n, RELAYER);
          return {
            status: "not-paid",
            stage: "preflight",
            detail: "SIMULATION_FAILED: PaymentFailed",
          };
        },
      ],
    });
    const out = await w.wallet.cashOutWithFee("hUSD", 90n, PAYOUT, 10n);
    expect(out).toMatchObject({ status: "paid", fee: FEE });
    expect(w.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(90n);
    expect(await holds(w.wallet)).toBe(210n - 45n - 90n - FEE);
  });

  it("a proof the prover did not make leaves nothing in flight", async () => {
    let asked = 0;
    const w = await shielded([100n, 50n], {
      prover: {
        ...simProver,
        withdraw: (x) =>
          ++asked === 2
            ? Promise.reject(new Error("out of memory"))
            : simProver.withdraw(x),
      },
    });
    const err = await refusal(
      w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n),
    );
    expect(err.message).toMatch(
      /nothing was sent and no fee was paid .*memory/,
    );
    expect(await w.wallet.pending()).toBeNull();
    await w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n);
    expect(w.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(30n);
  });

  const planned = (
    held: readonly (readonly [leaf: number, value: bigint, asset?: string])[],
    target: bigint,
    maxFee: bigint,
    feeAssetId = "a",
  ) =>
    feeStep(
      held.map(([leafIndex, value, assetId = "a"]) => ({
        leafIndex,
        value,
        assetId,
        cMintX: 1n,
        address: "0:key",
      })),
      {
        op: "WITHDRAW",
        assetId: "a",
        target,
        currentCMintX: 1n,
        home: "0:key",
        lostThroughLeaf: 0n,
        feeAssetId,
        maxFee,
      },
    );

  it("are two: the smallest that fits the amount, and the smallest other one that fits the fee", () => {
    expect(
      planned(
        [
          [1, 100n],
          [2, 50n],
          [3, 9n],
        ],
        40n,
        5n,
      ),
    ).toEqual({
      do: "spend",
      leaf: 2n,
      fee: 3n,
    });
    // The only note that covers the fee is the best fit for the amount: the next one takes the amount.
    expect(
      planned(
        [
          [1, 100n],
          [2, 50n],
        ],
        40n,
        60n,
      ),
    ).toEqual({
      do: "spend",
      leaf: 2n,
      fee: 1n,
    });
    expect(
      planned(
        [
          [1, 50n],
          [2, 100n],
        ],
        45n,
        50n,
      ),
    ).toEqual({
      do: "spend",
      leaf: 1n,
      fee: 2n,
    });
    expect(
      planned(
        [
          [1, 100n],
          [2, 9n, "b"],
        ],
        40n,
        5n,
        "b",
      ),
    ).toEqual({
      do: "spend",
      leaf: 1n,
      fee: 2n,
    });
  });

  it("come from one note by a split, and from small ones by joins", () => {
    expect(planned([[1, 100n]], 40n, 5n)).toEqual({
      do: "split",
      why: "fee",
      leaf: 1n,
      first: 40n,
    });
    expect(
      planned(
        [
          [1, 30n],
          [2, 30n],
        ],
        40n,
        5n,
      ),
    ).toMatchObject({
      do: "join",
    });
    expect(
      planned(
        [
          [1, 100n],
          [2, 3n, "b"],
          [3, 3n, "b"],
        ],
        40n,
        5n,
        "b",
      ),
    ).toMatchObject({ do: "join", leaves: [2n, 3n] });
    expect(planned([[1, 44n]], 40n, 5n)).toEqual({
      do: "nothing",
      why: "too-little",
    });
    expect(planned([[1, 100n]], 40n, 5n, "b")).toEqual({
      do: "nothing",
      why: "one-note",
    });
    expect(
      planned(
        [
          [1, 100n],
          [2, 100n],
        ],
        40n,
        5n,
        "b",
      ),
    ).toEqual({
      do: "nothing",
      why: "no-fee-note",
    });
  });
});

describe("a paid call somebody else holds", () => {
  /** A wallet with notes of 50 and 100 and a payment of 30 whose first try takes `turn`; the 100 pays its fee. The
   *  payee, and a stranger who can land the call for a fee of their own. */
  async function tried(turn: Turn) {
    const w = await shielded([50n, 100n], { turns: [turn], relayed: true });
    const land = await strangerOn(w.chain, w.route.exits);
    await saveRoot(w.chain);
    const payee = await openSimCalls(w.chain, { phrase: OTHER_PHRASE });
    const to = await payee.wallet.newAddress();
    const err = await refusal(w.wallet.payWithFee("hUSD", 30n, to, 10n));
    const [held] = w.payments;
    return { ...w, to, err, land: () => land(held), payee: payee.wallet };
  }
  /** The same wallet on another device spends the 100 and keeps 40 of it. */
  const otherDevice = async (chain: SimChain): Promise<void> => {
    const other = await openSimCalls(chain, { submitter: relayerOn(chain) });
    await other.wallet.cashOut("hUSD", 60n, RELAYER);
    await saveRoot(chain);
  };

  it.each([
    ["a cash out", 60n, null],
    ["a cash out for a fee", 60n, 44n],
    ["the fee of a cash out", 45n, 60n],
  ] as const)(
    "is still shut out by its repeat once %s took its fee note",
    async (_: string, amount: bigint, maxFee: bigint | null) => {
      const w = await tried(refuses("submit", "SimulationFailed"));
      expect(w.err.code).toBe("SUBMISSION");
      if (maxFee === null) await w.wallet.cashOut("hUSD", amount, PAYOUT);
      else {
        for (const more of [45n, 40n]) await w.wallet.shield("hUSD", more);
        await saveRoot(w.chain);
        await w.wallet.cashOutWithFee("hUSD", amount, PAYOUT, maxFee);
      }
      await saveRoot(w.chain);
      await w.wallet.pay("hUSD", 30n, w.to);
      expect((await w.land()).status).toBe("not-paid");
      expect(await holds(w.payee)).toBe(30n);
    },
  );

  it("is shut out by the wallet's own next pick when another device took the fee note", async () => {
    let chain: SimChain | null = null;
    const w = await shielded([50n, 100n], {
      turns: [
        async () => {
          await otherDevice(chain as unknown as SimChain);
          return {
            status: "not-paid",
            stage: "preflight",
            detail: "SIMULATION_FAILED: PaymentFailed",
          };
        },
      ],
    });
    ({ chain } = w);
    const land = await strangerOn(w.chain, w.route.exits);
    await saveRoot(w.chain);
    const { fee } = await w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n);
    expect(fee).toBe(FEE);
    expect((await land(w.payments[0])).status).toBe("not-paid");
    expect(w.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(30n);
  });

  it("holds the wallet up no longer when its answer was lost and its fee note is gone, and its repeat shuts it out", async () => {
    const w = await tried(() => Promise.resolve(silent("no settlement yet")));
    expect(w.err.code).toBe("UNCONFIRMED");
    expect((await w.wallet.pending())?.status).toBe("waiting");
    await otherDevice(w.chain);
    expect(await w.wallet.pending()).toBeNull();
    await w.wallet.payWithFee("hUSD", 30n, w.to, 10n);
    expect((await w.land()).status).toBe("not-paid");
    expect(await holds(w.payee)).toBe(30n);
  });

  it("is told as landed when they land it after its fee note is gone, and its repeat is held back", async () => {
    const w = await tried(refuses("submit", "SimulationFailed"));
    await w.wallet.cashOut("hUSD", 60n, PAYOUT);
    await saveRoot(w.chain);
    expect((await w.land()).status).toBe("settled");
    expect(
      (await refusal(w.wallet.payWithFee("hUSD", 30n, w.to, 10n))).code,
    ).toBe("EARLIER_LANDED");
    expect(await holds(w.payee)).toBe(30n);
    expect(await holds(w.wallet)).toBe(150n - 60n - 30n);
  });

  it("is shut out by a repeat for a fee though smaller notes came in meanwhile", async () => {
    const w = await tried(refuses("submit", "SimulationFailed"));
    // One that covers the payment and one that covers the fee, both before the refused call's own note.
    for (const more of [40n, 45n]) await w.wallet.shield("hUSD", more);
    await saveRoot(w.chain);
    await w.wallet.payWithFee("hUSD", 30n, w.to, 10n);
    expect((await w.land()).status).toBe("not-paid");
    expect(await holds(w.payee)).toBe(30n);
  });

  it("is named to whoever names the notes, when only its fee note was taken", async () => {
    let chain: SimChain | null = null;
    const w = await shielded([50n, 100n], {
      turns: [
        async (settle) => {
          await otherDevice(chain as unknown as SimChain);
          return settle();
        },
      ],
    });
    ({ chain } = w);
    const { client } = w.wallet;
    const [action, fee] = (await client.sync()).restored.notes;
    const err = await refusal(
      client.withdraw(action.leafIndex, 30n, PAYOUT, {
        leaf: fee.leafIndex,
        max: 10n,
      }),
    );
    expect(err.code).toBe("NOTE_SPENT");
    expect(err.message).toMatch(
      /the note that was to pay the fee was spent by another action.*repeat it from the same note/,
    );
  });
});

describe("what a refused try says", () => {
  it("keeps an earlier execution on file while it may settle, and says so", async () => {
    let late: (() => Promise<PaidResult>) | null = null;
    const until = 99_999_999_999n;
    const away = refuses("precheck", "CHAIN_READ_FAILED: rate limited");
    const w = await shielded([100n, 50n], {
      turns: [
        (settle) => {
          late = settle;
          return Promise.resolve(silent("no settlement yet", until));
        },
        away,
        away,
      ],
    });
    await refusal(w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n));
    for (let i = 0; i < 2; i++) {
      const err = await refusal(w.wallet.sendPending());
      expect(err.code).toBe("UNCONFIRMED");
      expect(err.message).toMatch(
        /the payment of an earlier try may still settle until 5138-11-16T09:46:39\.000Z.*rate limited/,
      );
      expect(err.message).not.toMatch(/nothing was sent|no fee was paid/);
    }
    expect(w.orders.map((o) => o.pending?.validUntil)).toEqual([
      undefined,
      until,
      until,
    ]);
    await late!();
    expect((await refusal(w.wallet.sendPending())).code).toBe("EARLIER_LANDED");
    expect(w.chain.balanceOf(SIM_TOKEN, ADAPTER)).toBe(FEE);
  });

  it("takes an earlier execution as open while the chain's time cannot be read", async () => {
    let clockAway = (): void => undefined;
    const w = await shielded([100n, 50n], {
      turns: [
        () => Promise.resolve(silent("no settlement yet")),
        (settle) => {
          clockAway();
          return refuses("precheck", "CHAIN_READ_FAILED: rate limited")(settle);
        },
      ],
    });
    await refusal(w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n));
    clockAway = () => {
      w.reads.fault = {
        refuse: (method) =>
          method === "eth_getBlockByNumber" ? new Error("rate limited") : null,
      };
    };
    const err = await refusal(w.wallet.sendPending());
    expect(err.code).toBe("UNCONFIRMED");
    expect(err.message).toMatch(/an earlier try may still settle/);
  });

  it("does not call a second try's refusal the end of the first, and keeps the action open", async () => {
    const w = await shielded([100n, 50n], {
      turns: [
        () => Promise.resolve(silent("no settlement yet")),
        refuses("quote", "NO_PAID_EXIT: none"),
      ],
    });
    await refusal(w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n));
    const err = await refusal(w.wallet.sendPending());
    expect(err.code).toBe("SUBMISSION");
    expect(err.message).toMatch(
      /this try was not paid \(NO_PAID_EXIT: none\); an earlier one may still land until \d{4}-/,
    );
    expect(err.message).not.toMatch(/nothing was sent|no fee was paid/);
    expect((await w.wallet.pending())?.status).toBe("waiting");
    expect(
      (await refusal(w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n))).code,
    ).toBe("ACTION_OPEN");
  });

  it.each([
    ["quote", "SUBMISSION"],
    ["fee-cap", "FEE_TOO_HIGH"],
  ] as const)(
    "warns that an exit saw the call when the next one stops at %s",
    async (stage: Stage, code: string) => {
      const w = await shielded([100n, 50n], {
        turns: [refuses(stage, "Unprofitable: no")],
      });
      const err = await refusal(
        w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n),
      );
      expect(w.payments).toHaveLength(1);
      expect(err.code).toBe(code);
      expect(err.message).toMatch(
        /repeat it from the same note, .* anyone who saw the call may still send it/,
      );
      expect(err.message).not.toMatch(/nothing was sent/);
    },
  );

  it("asks for a new price when the pool outgrew the first one, whichever exit stopped last", async () => {
    let grow = async (): Promise<void> => undefined;
    const w = await shielded([100n, 50n], {
      turns: [
        async (settle) => {
          await grow();
          return refuses("quote", "Unprofitable: no")(settle);
        },
      ],
    });
    grow = () => w.chain.foreignDeposit(w.chain.leafCount * 4);
    await w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n);
    expect(w.orders).toHaveLength(2);
  });

  it("asks for a price three times at most while the pool keeps growing", async () => {
    let grow = async (): Promise<void> => undefined;
    const outgrown: Turn = async (settle) => {
      await grow();
      return refuses("preflight")(settle);
    };
    const w = await shielded([100n, 50n], {
      turns: [outgrown, outgrown, outgrown, outgrown],
    });
    // Just past what the last price covered: more blocks would outlive the action.
    grow = () => {
      const now = w.chain.leafCount;
      return w.chain.foreignDeposit(2 ** (now.toString(2).length + 1) - now);
    };
    const err = await refusal(
      w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n),
    );
    expect(err.code).toBe("SUBMISSION");
    expect(w.orders).toHaveLength(3);
  });

  it("tells a user whose open action got too dear when it ends and what to do until then", async () => {
    const w = await shielded([100n, 50n], {
      turns: [
        () => Promise.resolve(silent("no settlement yet")),
        refuses("fee-cap", "quoted fee 12"),
      ],
    });
    await refusal(w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n));
    const err = await refusal(w.wallet.sendPending());
    expect(err.code).toBe("FEE_TOO_HIGH");
    expect(err.message).toMatch(
      /asks more than the 10 agreed to, .*an earlier one may still land until \d{4}-.*send it again when the price has fallen/,
    );
    expect(err.message).not.toMatch(/ask for its fee again/);
    const { fee } = await w.wallet.sendPending();
    expect(fee).toBe(FEE);
    expect(w.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(30n);
  });

  it("names the exits, not the account, when they never answer", async () => {
    let chain: SimChain | null = null;
    const w = await shielded([100n, 50n], {
      turns: [
        () => {
          (chain as unknown as SimChain).time += 4_000n;
          return new Promise<never>(() => undefined);
        },
      ],
    });
    ({ chain } = w);
    const err = await refusal(
      w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n),
    );
    expect(err.message).toMatch(/the exits gave no answer in time/);
    expect(err.message).not.toMatch(/your account/);
  });
});

describe("the note named for a fee", () => {
  const other = {
    symbol: "oUSD",
    address: getAddress(`0x${"0e".repeat(20)}`),
    decimals: 6,
  };

  it("is another one than the action spends, and of the token the exits take", async () => {
    let transfers = 0;
    const chain = await SimChain.start();
    const { route, orders } = exitsOn(chain);
    const { wallet, account } = await openSimCalls(chain, {
      paid: route,
      tokens: [SIM_HUSD, other],
      prover: {
        ...simProver,
        transfer: (x) => (transfers++, simProver.transfer(x)),
      },
    });
    chain.mint(other.address, account, 1_000n);
    await wallet.shield("hUSD", 100n);
    await wallet.shield("oUSD", 90n);
    await saveRoot(chain);
    const { client } = wallet;
    const [first, second] = (await client.sync()).restored.notes;
    const { address } = await client.newAddress();
    const payFrom = (leaf: bigint) =>
      refusal(
        client.transfer(first.leafIndex, address, 30n, [0n, 0n], false, {
          leaf,
          max: 10n,
        }),
      );
    expect((await payFrom(first.leafIndex)).code).toBe("NO_FEE_NOTE");
    expect(transfers).toBe(0);
    const err = await payFrom(second.leafIndex);
    expect(err.code).toBe("NOTE_SELECTION");
    expect(err.message).toMatch(/is not of the token the exits take/);
    expect(orders).toEqual([]);
  });

  it("is of a token the wallet shows, or it does not open", async () => {
    const chain = await SimChain.start();
    const paid = { ...exitsOn(chain).route, feeToken: other.address };
    expect((await refusal(openSimCalls(chain, { paid }))).code).toBe("CONFIG");
  });
});

it("keeps the steps in the order a page shows them", async () => {
  const w = await shielded([100n, 50n]);
  w.told.length = 0;
  await w.wallet.cashOutWithFee("hUSD", 30n, PAYOUT, 10n);
  const shown = steps(w.told).filter((s) => s !== "reading");
  expect(shown).toEqual(["proving", "fee", "proving", "sending", "confirming"]);
});
