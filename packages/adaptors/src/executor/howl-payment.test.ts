import { describe, expect, it } from "vitest";
import { AbiCoder, dataLength, getBytes, hexlify } from "ethers";
import {
  boundParamsHash,
  dataHash,
  feeActionParams,
  feeIntentHash,
  FR_MODULUS,
  withdrawActionParams,
} from "@hisoka/wallets/note";
import {
  CIRCUIT_ID,
  DEPOSIT_WORDS,
  JOIN_WORDS,
  SPLIT_WORDS,
  type StatementLayout,
  SWAP_SIDE_WORDS,
  TRANSFER_WORDS,
  WITHDRAW_WORDS,
} from "@hisoka/wallets/tx";
import {
  DARK_POOL_INTERFACE,
  HOWL_PAYMENT_TUPLE,
  KAGE_SETTLEMENT_INTERFACE,
  WETH_ROUTER_INTERFACE,
} from "./abi.js";
import { buildBundle, encodeBundleExecute } from "./bundle.js";
import { CHECKPOINT_BASE_GAS, howlCheckpointAction } from "./checkpoint.js";
import {
  buildHowlPayment,
  decodeHowlPayment,
  HOWL_PAYMENT_PROFILE,
  HOWL_WITHDRAW_ACTION_GAS_LIMIT,
  type HowlFeeRequest,
  howlPairedFrameGas,
  howlPaymentDataLength,
  howlPaymentGasLimit,
  howlPaymentSource,
  type HowlPaymentSourceArgs,
  howlTreeAllowanceGas,
  howlTreeOutgrew,
  howlWithdrawActionGasLimit,
  type PairedAction,
  pairedPoolAction,
} from "./howl-payment.js";
import type { BoundContext, BoundProof, BundleCall } from "./types.js";

const CHAIN = 31337n;
const EXECUTION_ID = `0x${"11".repeat(32)}`;
const ADAPTER = "0x2222222222222222222222222222222222222222";
const TOKEN = "0x3333333333333333333333333333333333333333";
const FEE_NOTE = `0x${"44".repeat(32)}`;
const PAIRED_NOTE = `0x${"55".repeat(32)}`;
const OTHER_NOTE = `0x${"66".repeat(32)}`;
const EXECUTOR = "0x6666666666666666666666666666666666666666";
const DARK_POOL = "0x7777777777777777777777777777777777777777";
const ROUTER = "0x8888888888888888888888888888888888888888";
const PAYEE = "0x9999999999999999999999999999999999999999";
const NOTE_VALUE = 100n;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const ASSET_ID = BigInt(TOKEN) + CHAIN * (1n << 160n);
const DOMAIN = { chainId: CHAIN, pool: DARK_POOL, adapter: ADAPTER };
const OPEN: BoundContext = {
  submitter: ZERO_ADDRESS,
  expiry: 0n,
  record: [0n, 0n],
};
const ADAPTER_ONLY: BoundContext = {
  submitter: ADAPTER,
  expiry: 1_900_000_000n,
  record: [7n, 9n],
};
const ctx = (c: BoundContext) => [c.submitter, c.expiry, [...c.record]];

function word(value: bigint | string): string {
  return `0x${BigInt(value).toString(16).padStart(64, "0")}`;
}

function statement(
  layout: StatementLayout,
  overrides: Record<number, string> = {},
): string[] {
  const publicInputs = Array<string>(layout.length).fill(word(0n));
  for (const [index, value] of Object.entries(overrides)) {
    publicInputs[Number(index)] = value;
  }
  return publicInputs;
}

function withdrawBound(
  context: BoundContext,
  actionParams: string,
  pool = DARK_POOL,
): string {
  return word(
    boundParamsHash({
      chainId: CHAIN,
      pool,
      circuitId: CIRCUIT_ID.withdraw,
      submitter: context.submitter,
      expiry: context.expiry,
      actionParams,
      dataHash: dataHash([context.record[0], context.record[1]]),
    }),
  );
}

const PROOF = hexlify(new Uint8Array(HOWL_PAYMENT_PROFILE.proofBytes).fill(7));

function poolCall(name: string, layout: StatementLayout, nullifiers: string[]) {
  const pi = statement(
    layout,
    Object.fromEntries(layout.nullifiers.map((w, i) => [w, nullifiers[i]!])),
  );
  pi[0] = word(0xb0n);
  const args: unknown[] = [PROOF, pi, ctx(OPEN)];
  if (name === "withdraw" || name === "withdrawFee") args.push(word(0n));
  if (name === "withdrawToAdaptor")
    args.push(["0x", [[1n, ASSET_ID, 0n]], ZERO_ADDRESS, 0n], []);
  return { pi, call: DARK_POOL_INTERFACE.encodeFunctionData(name, args) };
}

const pairedTransfer = (nullifier = PAIRED_NOTE): PairedAction =>
  pairedPoolAction(
    DARK_POOL,
    poolCall("privateTransfer", TRANSFER_WORDS, [nullifier]).call,
  );

function feeProof(
  request: HowlFeeRequest,
  context: BoundContext = ADAPTER_ONLY,
  overrides: Record<number, string> = {},
): BoundProof {
  const intent = feeIntentHash(
    request.paired.boundHash,
    request.paired.key,
    request.paired.paymentId,
  );
  return {
    proof: PROOF,
    publicInputs: statement(WITHDRAW_WORDS, {
      0: withdrawBound(context, feeActionParams(request.adapter, intent)),
      [WITHDRAW_WORDS.recipient]: word(request.adapter),
      [WITHDRAW_WORDS.value]: word(request.amount),
      [WITHDRAW_WORDS.nullifier]: FEE_NOTE,
      [WITHDRAW_WORDS.assetId]: word(ASSET_ID),
      ...overrides,
    }),
    context,
  };
}

const request = (paired: PairedAction, amount = 40n): HowlFeeRequest => ({
  amount,
  adapter: ADAPTER,
  paired: {
    boundHash: paired.boundHash,
    key: paired.key,
    paymentId: EXECUTION_ID,
    spends: [paired.key],
  },
});

function source(overrides: Partial<HowlPaymentSourceArgs> = {}) {
  return howlPaymentSource({
    ...DOMAIN,
    feeAsset: TOKEN,
    feeNoteNullifier: FEE_NOTE,
    feeNoteValue: NOTE_VALUE,
    paired: pairedTransfer(),
    proveFeeWithdraw: (fee) => Promise.resolve(feeProof(fee)),
    ...overrides,
  });
}

const paymentRequest = {
  executionId: getBytes(EXECUTION_ID),
  amount: 40n,
  feeAsset: TOKEN,
};

function boundCall(data: string, target = DARK_POOL): BundleCall {
  return {
    target,
    data,
    value: 0n,
    requireSuccess: true,
    approveToken: ZERO_ADDRESS,
    approveAmount: 0n,
    gasLimit: 900_000n,
    returnDataLimit: 0n,
  };
}

function bundleCall(nullifier: string, calls: readonly string[] = []): string {
  const bundle = buildBundle(
    { chainId: CHAIN, executor: EXECUTOR, darkPool: DARK_POOL },
    calls.map((c) => boundCall(c)),
    1893456000n,
    [TOKEN],
    [],
  );
  return encodeBundleExecute(bundle, {
    proof: PROOF,
    publicInputs: statement(WITHDRAW_WORDS, {
      0: withdrawBound(
        OPEN,
        withdrawActionParams(EXECUTOR, bundle.intentHash.toString()),
      ),
      [WITHDRAW_WORDS.recipient]: word(EXECUTOR),
      [WITHDRAW_WORDS.nullifier]: nullifier,
    }),
    context: OPEN,
  });
}

function sidesCall(
  iface: typeof DARK_POOL_INTERFACE,
  name: string,
  nullifiers: [string, string],
): string {
  const side = (nullifier: string, bound: bigint) => {
    const pi = statement(SWAP_SIDE_WORDS, {
      0: word(bound),
      [SWAP_SIDE_WORDS.nullifiers[0]]: nullifier,
    });
    return name === "settleSwap" ? [PROOF, pi, 0n, [0n, 0n]] : [PROOF, pi];
  };
  return iface.encodeFunctionData(name, [
    side(nullifiers[0], 0xa1n),
    side(nullifiers[1], 0xa2n),
  ]);
}

/** Every call that makes the pool spend `nullifier`, by name. */
function spendsOf(nullifier: string): [string, string][] {
  const routerPi = statement(WITHDRAW_WORDS, {
    [WITHDRAW_WORDS.nullifier]: nullifier,
  });
  return [
    ["withdraw", poolCall("withdraw", WITHDRAW_WORDS, [nullifier]).call],
    ["withdrawFee", poolCall("withdrawFee", WITHDRAW_WORDS, [nullifier]).call],
    [
      "withdrawToAdaptor",
      poolCall("withdrawToAdaptor", WITHDRAW_WORDS, [nullifier]).call,
    ],
    [
      "privateTransfer",
      poolCall("privateTransfer", TRANSFER_WORDS, [nullifier]).call,
    ],
    ["split", poolCall("split", SPLIT_WORDS, [nullifier]).call],
    [
      "join (first)",
      poolCall("join", JOIN_WORDS, [nullifier, OTHER_NOTE]).call,
    ],
    [
      "join (second)",
      poolCall("join", JOIN_WORDS, [OTHER_NOTE, nullifier]).call,
    ],
    [
      "settlePair (first side)",
      sidesCall(DARK_POOL_INTERFACE, "settlePair", [nullifier, OTHER_NOTE]),
    ],
    [
      "settlePair (second side)",
      sidesCall(DARK_POOL_INTERFACE, "settlePair", [OTHER_NOTE, nullifier]),
    ],
    [
      "settleSwap (taker)",
      sidesCall(KAGE_SETTLEMENT_INTERFACE, "settleSwap", [
        nullifier,
        OTHER_NOTE,
      ]),
    ],
    [
      "settleSwap (maker)",
      sidesCall(KAGE_SETTLEMENT_INTERFACE, "settleSwap", [
        OTHER_NOTE,
        nullifier,
      ]),
    ],
    [
      "withdrawETH",
      WETH_ROUTER_INTERFACE.encodeFunctionData("withdrawETH", [
        PROOF,
        routerPi,
        ctx(OPEN),
        PAYEE,
      ]),
    ],
    ["bundle execute", bundleCall(nullifier)],
    [
      "a bundle's bound call",
      bundleCall(OTHER_NOTE, [
        poolCall("withdraw", WITHDRAW_WORDS, [nullifier]).call,
      ]),
    ],
  ];
}

describe("Howl Nox payment builder", () => {
  it("encodes the Payment the adapter decodes, for a fee bound to the execution and the paired action", () => {
    const paired = pairedTransfer();
    const fee = feeProof(request(paired));
    const payment = buildHowlPayment(EXECUTION_ID, DOMAIN, paired, fee);
    expect(payment.nullifier).toBe(FEE_NOTE);
    expect(payment.feeAsset).toBe(TOKEN);
    expect(payment.amount).toBe(40n);
    expect(payment.intentHash).toBe(
      feeIntentHash(paired.boundHash, paired.key, EXECUTION_ID),
    );
    const [decoded] = AbiCoder.defaultAbiCoder().decode(
      [HOWL_PAYMENT_TUPLE],
      payment.paymentData,
    );
    expect(decoded.pairedTarget).toBe(DARK_POOL);
    expect(decoded.pairedCall).toBe(paired.call);
    expect(decoded.pairedBoundHash).toBe(paired.boundHash);
    expect(decoded.pairedKey).toBe(BigInt(PAIRED_NOTE));
    expect(decoded.proof).toBe(PROOF);
    expect([...decoded.publicInputs]).toEqual(fee.publicInputs);
    expect(decoded.ctx.submitter).toBe(ADAPTER);
    expect(decoded.ctx.expiry).toBe(ADAPTER_ONLY.expiry);
    expect([...decoded.ctx.record]).toEqual([7n, 9n]);
    expect(decodeHowlPayment(payment.paymentData)).toEqual({
      paired,
      fee: {
        proof: PROOF,
        publicInputs: fee.publicInputs,
        context: ADAPTER_ONLY,
      },
    });
    expect(dataLength(payment.paymentData)).toBe(
      howlPaymentDataLength(
        dataLength(paired.call),
        HOWL_PAYMENT_PROFILE.proofBytes,
      ),
    );
  });

  it("refuses a fee the adapter would refuse", () => {
    const paired = pairedTransfer();
    const build = (fee: BoundProof, execution = EXECUTION_ID, p = paired) =>
      buildHowlPayment(execution, DOMAIN, p, fee);
    const good = feeProof(request(paired));
    expect(() => build(good, `0x${"12".repeat(32)}`)).toThrow(
      /not bound to this execution and paired action/,
    );
    expect(() => build(good, EXECUTION_ID, pairedTransfer(OTHER_NOTE))).toThrow(
      /not bound to this execution and paired action/,
    );
    expect(() => build({ ...good, context: OPEN })).toThrow(
      /not bound to this execution and paired action/,
    );
    expect(() =>
      buildHowlPayment(
        EXECUTION_ID,
        { ...DOMAIN, pool: EXECUTOR },
        paired,
        good,
      ),
    ).toThrow(/not bound to this execution and paired action/);
    expect(() =>
      buildHowlPayment(EXECUTION_ID, { ...DOMAIN, chainId: 1n }, paired, good),
    ).toThrow(/not an ERC-20 of chain 1/);
    const withdrawDomain = feeProof(request(paired), ADAPTER_ONLY, {
      0: withdrawBound(
        ADAPTER_ONLY,
        withdrawActionParams(
          ADAPTER,
          feeIntentHash(paired.boundHash, paired.key, EXECUTION_ID),
        ),
      ),
    });
    expect(() => build(withdrawDomain)).toThrow(
      /not bound to this execution and paired action/,
    );
    const override = (o: Record<number, string>) =>
      feeProof(request(paired), ADAPTER_ONLY, o);
    expect(() =>
      build(override({ [WITHDRAW_WORDS.recipient]: word(EXECUTOR) })),
    ).toThrow(/recipient is not the payment adapter/);
    expect(() =>
      build(override({ [WITHDRAW_WORDS.nullifier]: word(0n) })),
    ).toThrow(/zero nullifier/);
    expect(() => build(override({ [WITHDRAW_WORDS.value]: word(0n) }))).toThrow(
      /amount must be positive/,
    );
    expect(() =>
      build(
        override({ [WITHDRAW_WORDS.assetId]: word(ASSET_ID + (1n << 224n)) }),
      ),
    ).toThrow(/not an ERC-20 of chain/);
    expect(() =>
      build({ ...good, publicInputs: good.publicInputs.slice(1) }),
    ).toThrow(`requires ${WITHDRAW_WORDS.length} public inputs, got 17`);
    expect(() =>
      build({
        ...good,
        publicInputs: good.publicInputs.map((w, i) => (i === 3 ? "0x01" : w)),
      }),
    ).toThrow(/public input 3 must be exactly 32 bytes/);
    expect(() => build(good, "0x1234")).toThrow(/exactly 32 bytes/);
    expect(() =>
      build(good, EXECUTION_ID, { ...paired, key: FR_MODULUS }),
    ).toThrow(/paired action cannot be bound/);
    expect(() => decodeHowlPayment("0x1234")).toThrow(
      /does not decode as a Payment/,
    );
  });
});

describe("Howl paired action", () => {
  it("reads the bound hash and the pairing key of each pool action from its calldata", () => {
    for (const [name, layout] of [
      ["withdraw", WITHDRAW_WORDS],
      ["withdrawToAdaptor", WITHDRAW_WORDS],
      ["privateTransfer", TRANSFER_WORDS],
      ["split", SPLIT_WORDS],
      ["join", JOIN_WORDS],
    ] as const) {
      const { call, pi } = poolCall(name, layout, [PAIRED_NOTE, OTHER_NOTE]);
      expect(pairedPoolAction(DARK_POOL, call), name).toEqual({
        target: DARK_POOL,
        call,
        boundHash: BigInt(pi[0]!),
        key: BigInt(PAIRED_NOTE),
      });
    }
    const leaf = word(0x1eafn);
    const deposit = statement(DEPOSIT_WORDS, {
      0: word(0xd0n),
      [DEPOSIT_WORDS.leaf]: leaf,
    });
    for (const call of [
      DARK_POOL_INTERFACE.encodeFunctionData("deposit", [
        PROOF,
        deposit,
        ctx(OPEN),
      ]),
      WETH_ROUTER_INTERFACE.encodeFunctionData("depositETH", [
        PROOF,
        deposit,
        ctx(OPEN),
      ]),
    ]) {
      const paired = pairedPoolAction(ROUTER, call);
      expect(paired.boundHash).toBe(0xd0n);
      expect(paired.key).toBe(BigInt(leaf));
    }
    const swap = pairedPoolAction(
      ROUTER,
      sidesCall(KAGE_SETTLEMENT_INTERFACE, "settleSwap", [
        PAIRED_NOTE,
        OTHER_NOTE,
      ]),
    );
    expect(swap.boundHash).toBe(0xa1n);
    expect(swap.key).toBe(BigInt(PAIRED_NOTE));
    const bundle = pairedPoolAction(EXECUTOR, bundleCall(PAIRED_NOTE));
    expect(bundle.key).toBe(BigInt(PAIRED_NOTE));
  });

  it("refuses a call it cannot read a pairing from", () => {
    expect(() => pairedPoolAction(DARK_POOL, "0x")).toThrow(/has no selector/);
    expect(() => pairedPoolAction(DARK_POOL, "0xdeadbeef")).toThrow(
      /0xdeadbeef is not a pool action/,
    );
    expect(() =>
      pairedPoolAction(
        DARK_POOL,
        DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
      ),
    ).toThrow(/is not a pool action/);
    expect(() =>
      pairedPoolAction(
        EXECUTOR,
        bundleCall(PAIRED_NOTE, [
          poolCall("withdraw", WITHDRAW_WORDS, [OTHER_NOTE]).call,
        ]),
      ),
    ).toThrow(/bound calls reach the pool again/);
    expect(() =>
      pairedPoolAction(
        DARK_POOL,
        DARK_POOL_INTERFACE.encodeFunctionData("settle", [PROOF, []]),
      ),
    ).toThrow(/module settlement/);
    // The pool pairs a fee with a completed posting, not with the bundle's withdraw before it.
    const completion = DARK_POOL_INTERFACE.encodeFunctionData(
      "completePosting",
      [[1n, ASSET_ID, 0n, PAYEE, 0n], 5n, [PROOF, [word(1n)], ctx(OPEN)]],
    );
    expect(() =>
      pairedPoolAction(EXECUTOR, bundleCall(PAIRED_NOTE, [completion])),
    ).toThrow(/bound calls reach the pool again/);
    expect(() => pairedPoolAction(DARK_POOL, completion)).toThrow(
      /is not a pool action this package can read a pairing from/,
    );
    const short = DARK_POOL_INTERFACE.encodeFunctionData("privateTransfer", [
      PROOF,
      statement(TRANSFER_WORDS).slice(2),
      ctx(OPEN),
    ]);
    expect(() => pairedPoolAction(DARK_POOL, short)).toThrow(
      `requires ${TRANSFER_WORDS.length} public inputs, got 24`,
    );
  });
});

describe("Howl Nox payment source", () => {
  it("exposes a fresh random payment ID, never the fee note nullifier", () => {
    const first = source();
    const second = source();
    expect(first.paymentId).toHaveLength(32);
    expect(hexlify(first.paymentId)).not.toBe(FEE_NOTE);
    expect(hexlify(first.paymentId)).not.toBe(hexlify(second.paymentId));
    expect(first.adapter).toBe(ADAPTER);
    expect(first.feeAsset).toBe(TOKEN);
  });

  it("proves the quoted amount to the adapter for the paired action and the execution", async () => {
    const paired = pairedTransfer();
    const asked: HowlFeeRequest[] = [];
    const s = source({
      paired,
      proveFeeWithdraw: (fee) => {
        asked.push(fee);
        return Promise.resolve(feeProof(fee));
      },
    });
    const data = await s.buildPaymentData(paymentRequest);
    expect(asked).toEqual([request(paired)]);
    expect(data.length).toBe(s.paymentDataLength);
    const decoded = decodeHowlPayment(hexlify(data));
    expect(decoded.paired).toEqual(paired);
    expect(decoded.fee.publicInputs[WITHDRAW_WORDS.value]).toBe(word(40n));

    const join = pairedPoolAction(
      DARK_POOL,
      poolCall("join", JOIN_WORDS, [PAIRED_NOTE, OTHER_NOTE]).call,
    );
    const joined: HowlFeeRequest[] = [];
    await source({
      paired: join,
      proveFeeWithdraw: (fee) => {
        joined.push(fee);
        return Promise.resolve(feeProof(fee));
      },
    }).buildPaymentData(paymentRequest);
    expect(joined[0]?.paired.spends).toEqual([
      BigInt(PAIRED_NOTE),
      BigInt(OTHER_NOTE),
    ]);
  });

  it("declares the size of its payment data from the paired call and the proof size", () => {
    const paired = pairedTransfer();
    const callBytes = dataLength(paired.call);
    const padded = (n: number) => Math.ceil(n / 32) * 32;
    const expected =
      32 +
      (6 * 32 + 4 * 32) +
      (32 + padded(callBytes)) +
      (32 + padded(HOWL_PAYMENT_PROFILE.proofBytes)) +
      (32 + WITHDRAW_WORDS.length * 32);
    expect(source({ paired }).paymentDataLength).toBe(expected);
    expect(howlPaymentDataLength(callBytes, 512)).toBe(expected);
    expect(() => howlPaymentDataLength(0, 512)).toThrow(/paired call size/);
    expect(() => howlPaymentDataLength(100, 1.5)).toThrow(
      /withdraw proof size/,
    );
  });

  it("takes its gas limit from the traced frames of the paired action's entrypoint", () => {
    const profile = HOWL_PAYMENT_PROFILE;
    const allowance = 33n * 24_000n + CHECKPOINT_BASE_GAS;
    const up = (gas: bigint, bps: bigint) =>
      (gas * (10_000n + bps) + 9_999n) / 10_000n;
    const limit = (paired: bigint) =>
      up(profile.payFrameGas + paired + 2n * allowance, 1_000n);
    const transfer =
      profile.pairedFrameGas[
        "privateTransfer(bytes,bytes32[],(address,uint64,uint256[2]))"
      ]!;
    expect(source().gasLimit).toBe(limit(transfer));
    const withdraw = pairedPoolAction(
      DARK_POOL,
      poolCall("withdraw", WITHDRAW_WORDS, [PAIRED_NOTE]).call,
    );
    expect(source({ paired: withdraw }).gasLimit).toBe(
      limit(profile.withdrawFrameGas),
    );
    expect(howlPairedFrameGas(profile, withdraw.call)).toBe(
      profile.withdrawFrameGas,
    );
    const bundle = pairedPoolAction(EXECUTOR, bundleCall(PAIRED_NOTE));
    expect(() => source({ paired: bundle })).toThrow(
      /no traced frame for the paired action execute\(/,
    );
    expect(source({ paired: bundle, pairedFrameGas: 900_000n }).gasLimit).toBe(
      limit(900_000n),
    );
    expect(source({ gasLimit: 1_234_567n }).gasLimit).toBe(1_234_567n);
    expect(() => source({ gasLimit: 0n })).toThrow(/must be positive/);
    expect(() => howlPaymentGasLimit(profile, 0n)).toThrow(/must be positive/);
    expect(() =>
      howlPaymentGasLimit({ ...profile, payFrameGas: 0n }, 1n),
    ).toThrow(/must be positive/);
    expect(HOWL_WITHDRAW_ACTION_GAS_LIMIT).toBe(
      up(profile.withdrawFrameGas + allowance, 2_000n),
    );
    expect(() =>
      howlWithdrawActionGasLimit({ ...profile, withdrawFrameGas: 0n }),
    ).toThrow(/must be positive/);
  });

  it("carries the tree allowance of a tree up to twice the quoted leaf count, or of a full tree", () => {
    const profile = HOWL_PAYMENT_PROFILE;
    const up = (gas: bigint) => (gas * 11_000n + 9_999n) / 10_000n;
    const hashes = (count: bigint) =>
      (count + 1n) * 24_000n + CHECKPOINT_BASE_GAS;
    expect(howlTreeAllowanceGas()).toBe(hashes(32n));
    // 20 has five bits: the allowance covers every index below 2^6.
    expect(howlTreeAllowanceGas(20n)).toBe(hashes(6n));
    expect(howlTreeAllowanceGas(1n)).toBe(hashes(2n));
    expect(howlTreeAllowanceGas(63n)).toBe(hashes(7n));
    expect(howlTreeAllowanceGas(64n)).toBe(hashes(8n));
    expect(howlTreeAllowanceGas((1n << 30n) - 1n)).toBe(hashes(31n));
    for (const deep of [1n << 30n, 1n << 31n, (1n << 32n) - 1n])
      expect(howlTreeAllowanceGas(deep)).toBe(howlTreeAllowanceGas());
    for (const outside of [0n, -1n, 1n << 32n])
      expect(() => howlTreeAllowanceGas(outside)).toThrow(
        /is outside the pool tree/,
      );

    const transfer =
      profile.pairedFrameGas[
        "privateTransfer(bytes,bytes32[],(address,uint64,uint256[2]))"
      ]!;
    expect(source({ leafCount: 20n }).gasLimit).toBe(
      up(profile.payFrameGas + transfer + 2n * hashes(6n)),
    );
    expect(howlPaymentGasLimit(profile, transfer, 20n)).toBe(
      source({ leafCount: 20n }).gasLimit,
    );
    expect(source().gasLimit - source({ leafCount: 20n }).gasLimit).toBe(
      up(profile.payFrameGas + transfer + 2n * hashes(32n)) -
        up(profile.payFrameGas + transfer + 2n * hashes(6n)),
    );
    expect(source({ leafCount: 1n << 31n }).gasLimit).toBe(source().gasLimit);
    expect(() => source({ leafCount: 0n })).toThrow(/is outside the pool tree/);
    expect(source({ leafCount: 20n, gasLimit: 7n }).gasLimit).toBe(7n);
  });

  it("says when a pool has outgrown the leaf count a payment was sized for", () => {
    for (const quoted of [1n, 20n, 63n, 64n]) {
      const covered = howlTreeAllowanceGas(quoted);
      let last = quoted;
      while (!howlTreeOutgrew(quoted, last + 1n)) last += 1n;
      // One hash per bit below the first count that is not covered, and one more.
      expect(covered).toBe(
        (BigInt(last.toString(2).length) + 1n) * 24_000n + CHECKPOINT_BASE_GAS,
      );
      expect((last + 1n).toString(2)).toMatch(/^10+$/);
      expect(last).toBeGreaterThanOrEqual(2n * quoted);
    }
  });

  it("refuses a quote it cannot pay before proving", async () => {
    let proofs = 0;
    const s = source({
      proveFeeWithdraw: (fee) => {
        proofs += 1;
        return Promise.resolve(feeProof(fee));
      },
    });
    await expect(
      s.buildPaymentData({ ...paymentRequest, amount: NOTE_VALUE + 1n }),
    ).rejects.toThrow(/exceeds the fee note value/);
    await expect(
      s.buildPaymentData({ ...paymentRequest, feeAsset: EXECUTOR }),
    ).rejects.toThrow(/is not the fee note asset/);
    expect(proofs).toBe(0);
  });

  it("rejects a proof for another note, amount or asset", async () => {
    const paired = pairedTransfer();
    const proving = (o: Record<number, string>, amount?: bigint) =>
      source({
        paired,
        proveFeeWithdraw: (fee) =>
          Promise.resolve(
            feeProof(
              amount === undefined ? fee : { ...fee, amount },
              ADAPTER_ONLY,
              o,
            ),
          ),
      }).buildPaymentData(paymentRequest);
    await expect(
      proving({ [WITHDRAW_WORDS.nullifier]: OTHER_NOTE }),
    ).rejects.toThrow(/spends a different note/);
    await expect(proving({}, 41n)).rejects.toThrow(/pays 41, quoted fee is 40/);
    await expect(
      proving({
        [WITHDRAW_WORDS.assetId]: word(BigInt(EXECUTOR) + CHAIN * (1n << 160n)),
      }),
    ).rejects.toThrow(/quoted fee asset is/);
  });

  it("refuses a malformed fee note or a paired target the adapter refuses", () => {
    expect(() => source({ feeNoteNullifier: word(0n) })).toThrow(
      /non-zero 32-byte value/,
    );
    expect(() => source({ feeNoteNullifier: "0x12" })).toThrow(
      /non-zero 32-byte value/,
    );
    expect(() => source({ feeNoteValue: 0n })).toThrow(/must be positive/);
    for (const target of [ADAPTER, TOKEN, ZERO_ADDRESS]) {
      expect(() => source({ paired: { ...pairedTransfer(), target } })).toThrow(
        /which the payment adapter refuses/,
      );
    }
  });

  it("refuses a paired pool call bound to another submitter than the adapter", () => {
    const boundTo = (submitter: string, target = DARK_POOL): PairedAction => {
      const pi = statement(TRANSFER_WORDS, {
        0: word(0xb0n),
        [TRANSFER_WORDS.nullifiers[0]]: PAIRED_NOTE,
      });
      return pairedPoolAction(
        target,
        DARK_POOL_INTERFACE.encodeFunctionData("privateTransfer", [
          PROOF,
          pi,
          [submitter, 0n, [0n, 0n]],
        ]),
      );
    };
    expect(() => source({ paired: boundTo(PAYEE) })).toThrow(
      `bound to the submitter ${PAYEE}, but the payment adapter ${ADAPTER} is the pool's caller`,
    );
    for (const submitter of [ADAPTER, ZERO_ADDRESS])
      expect(source({ paired: boundTo(submitter) }).adapter).toBe(ADAPTER);
    // Sent to another contract, the pool's caller is that contract, whatever it is.
    expect(source({ paired: boundTo(PAYEE, ROUTER) }).adapter).toBe(ADAPTER);
    const viaExecutor = pairedPoolAction(EXECUTOR, bundleCall(PAIRED_NOTE));
    expect(
      source({ paired: viaExecutor, pairedFrameGas: 900_000n }).adapter,
    ).toBe(ADAPTER);
  });

  it("refuses payment data larger than it declared", async () => {
    const s = source({
      profile: { ...HOWL_PAYMENT_PROFILE, proofBytes: 480 },
    });
    await expect(s.buildPaymentData(paymentRequest)).rejects.toThrow(
      /above the declared/,
    );
  });
});

describe("Howl payment source spend veto", () => {
  const checkpoint = getBytes(
    DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
  );

  for (const [name, call] of spendsOf(FEE_NOTE)) {
    it(`refuses a paired ${name} that spends the fee note`, async () => {
      const paired: PairedAction = {
        target: DARK_POOL,
        call,
        boundHash: 1n,
        key: 2n,
      };
      let proofs = 0;
      const s = source({
        paired,
        pairedFrameGas: 900_000n,
        proveFeeWithdraw: (fee) => {
          proofs += 1;
          return Promise.resolve(feeProof(fee));
        },
      });
      expect(() => s.checkAction({ data: checkpoint })).toThrow(
        /Paired action spends the fee note through .*the payment would revert/,
      );
      await expect(s.buildPaymentData(paymentRequest)).rejects.toThrow(
        /Paired action spends the fee note/,
      );
      expect(proofs).toBe(0);
    });

    it(`refuses a paid action ${name} that spends the fee note`, () => {
      expect(() => source().checkAction({ data: getBytes(call) })).toThrow(
        /Paid action spends the fee note through .*after the fee is paid/,
      );
    });
  }

  for (const [name, call] of spendsOf(PAIRED_NOTE)) {
    it(`refuses a paid action ${name} that spends the paired action's note`, () => {
      expect(() => source().checkAction({ data: getBytes(call) })).toThrow(
        /Paid action spends a note of the paired action through /,
      );
    });
  }

  it("names the entrypoint and the statement word of the spend", () => {
    expect(() =>
      source().checkAction({
        data: getBytes(
          poolCall("join", JOIN_WORDS, [OTHER_NOTE, FEE_NOTE]).call,
        ),
      }),
    ).toThrow(
      "through join(bytes,bytes32[],(address,uint64,uint256[2])) (public input 7)",
    );
  });

  it("passes actions that spend other notes or no note", () => {
    const s = source();
    for (const [, call] of spendsOf(OTHER_NOTE)) {
      s.checkAction({ data: getBytes(call) });
    }
    s.checkAction({ data: checkpoint });
    s.checkAction({ data: new Uint8Array() });
    s.checkAction({ data: getBytes("0xdeadbeef00") });
    s.checkAction({
      data: getBytes(
        DARK_POOL_INTERFACE.encodeFunctionData("deposit", [
          PROOF,
          statement(DEPOSIT_WORDS, { [DEPOSIT_WORDS.leaf]: FEE_NOTE }),
          ctx(OPEN),
        ]),
      ),
    });
  });

  it("refuses what it cannot check: a module settlement, undecodable arguments, a wrong length, deep nesting", () => {
    const s = source();
    expect(() =>
      s.checkAction({
        data: getBytes(
          DARK_POOL_INTERFACE.encodeFunctionData("settle", [PROOF, []]),
        ),
      }),
    ).toThrow(/module settlement/);
    const withdraw = poolCall("withdraw", WITHDRAW_WORDS, [OTHER_NOTE]).call;
    expect(() =>
      s.checkAction({ data: getBytes(withdraw.slice(0, 200)) }),
    ).toThrow(/arguments do not decode/);
    expect(() =>
      s.checkAction({
        data: getBytes(
          DARK_POOL_INTERFACE.encodeFunctionData("withdraw", [
            PROOF,
            statement(WITHDRAW_WORDS).slice(1),
            ctx(OPEN),
            word(0n),
          ]),
        ),
      }),
    ).toThrow(`requires ${WITHDRAW_WORDS.length} public inputs, got 17`);

    let nested = poolCall("withdraw", WITHDRAW_WORDS, [OTHER_NOTE]).call;
    for (let depth = 0; depth < 4; depth++) {
      nested = bundleCall(OTHER_NOTE, [nested]);
    }
    s.checkAction({ data: getBytes(nested) });
    expect(() =>
      s.checkAction({ data: getBytes(bundleCall(OTHER_NOTE, [nested])) }),
    ).toThrow(/nests bundles deeper than 4/);
    let buried = poolCall("withdraw", WITHDRAW_WORDS, [FEE_NOTE]).call;
    for (let depth = 0; depth < 4; depth++) {
      buried = bundleCall(OTHER_NOTE, [buried]);
    }
    expect(() => s.checkAction({ data: getBytes(buried) })).toThrow(
      /Paid action spends the fee note/,
    );
    expect(() =>
      source({ paired: { ...pairedTransfer(), call: withdraw.slice(0, 200) } }),
    ).toThrow(
      /Paired action carries a withdraw.* call whose arguments do not decode/,
    );
  });
});

describe("Howl checkpoint action", () => {
  it("is the pool's checkpoint call with room for the fold after the payment's leaves", () => {
    const action = howlCheckpointAction(DARK_POOL, 9n);
    expect(action.target).toBe(DARK_POOL);
    expect(hexlify(action.data)).toBe(
      DARK_POOL_INTERFACE.getFunction("checkpoint")!.selector,
    );
    expect(action.gasLimit).toBe(
      ((CHECKPOINT_BASE_GAS + 23_300n * 4n + 12_000n) * 12n) / 10n,
    );
    expect(howlCheckpointAction(DARK_POOL, 8n).gasLimit).toBe(
      ((CHECKPOINT_BASE_GAS + 23_300n * 3n + 12_000n) * 12n) / 10n,
    );
  });
});
