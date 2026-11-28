import { describe, expect, it } from "vitest";
import {
  ChannelError,
  type ChannelErrorCode,
  type ChannelTerms,
  PayeeChannel,
  PayerChannel,
  channelNote,
  conditionsHash,
  signUpdate,
  updateMessage,
  verifyUpdate,
} from "../experimental/channels/channel.js";
import { BASE8, IDENTITY, SUBORDER, scalarMul } from "../tss/bjj.js";
import { pubkeyOwner } from "../note/keys.js";
import { leaf } from "../note/note.js";

const PAYER_SK = 0x0123456789abcdefn;
const PAYEE_SK = 0x0fedcba987654321n;
const LEAF =
  0x24865e6a40c43311de26adacd9309c99c518638e7f6ff3c5823e275ae350d92an;
const OTHER_LEAF = LEAF + 1n;
const CHANNEL_PSI =
  0x0981a88f9e119b057498a4ab99ed5379a1ea91c642454fc0c07aacc1f5cd5731n;
const EXPIRY = 1_000_000n;
const MARGIN = 3_600n;

function rnd(seed: number): Uint8Array {
  return new Uint8Array(32).map((_, i) => (seed * 31 + i * 7 + 1) & 0xff);
}

async function terms(capacity = 1000n): Promise<ChannelTerms> {
  const payerPub = scalarMul(PAYER_SK, BASE8);
  return {
    assetId: 0x1234567890123456789012345678901234567890n,
    capacity,
    payerPub,
    payeePub: scalarMul(PAYEE_SK, BASE8),
    refundOwner: (await pubkeyOwner(payerPub)).toBigInt(),
    expiry: EXPIRY,
  };
}

async function expectCode(
  p: Promise<unknown> | (() => unknown),
  code: ChannelErrorCode,
): Promise<void> {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    expect(e).toBeInstanceOf(ChannelError);
    expect((e as ChannelError).code).toBe(code);
    return;
  }
  throw new Error(`expected ChannelError ${code}`);
}

async function openPair(capacity = 1000n) {
  const t = await terms(capacity);
  return {
    t,
    payer: new PayerChannel(t, LEAF, PAYER_SK),
    payee: new PayeeChannel(t, LEAF, MARGIN),
  };
}

describe("channel golden vectors, pinned again in the Noir channel_close tests", () => {
  it("conditions hash, channel leaf, update message and signature", async () => {
    const t = await terms();
    expect(t.payerPub).toEqual([
      0x238f77728c1ef5b2e0ac55ac42c847e7139fa6a72df841031679721fb0aa52b3n,
      0x0d0dc96211fb697dcca0feac270c2540a60abdd303ca356306106e51b8c1d884n,
    ]);
    expect(t.payeePub).toEqual([
      0x24c41699d29435d2864347a3cc3ec13085d6f56ced9f851b1107e5ed53ffbb87n,
      0x2b4b894bdbb85f317905c686e78f7a5a5373a6d88c1b244c0c4ba9b7ae0168b1n,
    ]);
    expect(t.refundOwner).toBe(
      0x0cb3135e5751cbf578407107b73d4f40dfa7b57137b60ce4b9d51e705c217508n,
    );
    expect((await pubkeyOwner(t.payeePub)).toBigInt()).toBe(
      0x203fd1d6871f7d877021563b1cf98353a8e3055ba9f2e0b6ad8a13dd1946fdf8n,
    );
    expect(await conditionsHash(t)).toBe(
      0x0ddc629751ee8c06e002f568745654bea4379fb404794232204fc4e0b55b1a56n,
    );
    const note = await channelNote(t, CHANNEL_PSI);
    const channelLeaf = (await leaf(note)).toBigInt();
    expect(channelLeaf).toBe(
      0x2cc4c49cc87aad563fe80ccb2b06349ce172f0d387b4de20cbbd7f2685920c9dn,
    );
    expect(await updateMessage(channelLeaf, 250n)).toBe(
      0x160c736018b7babd3c9014e809c0d0676f111d8b4f18d88fcab9fc69e1b24aa6n,
    );
    const r = new Uint8Array(32).map((_, i) => i + 1);
    const u = await signUpdate(PAYER_SK, channelLeaf, 250n, r);
    expect(u.signature.R).toEqual([
      0x07d270b4af436ba02b1f9d5fbbea21cb8e47f6e68bea40ab7e9fe3707ffd47f9n,
      0x2ff1030f31f81941e612bcbc945124fa77c50240cba3332eba14e7e40d2e119dn,
    ]);
    expect(u.signature.z).toBe(
      0x016325b78fe18fd26b6ce8adb4f5ff19932497b1710c34a123d163844adcb289n,
    );
    expect(await verifyUpdate(t.payerPub, u)).toBe(true);
  });
});

describe("payment channel state machine", () => {
  it("credits each increment once and splits capacity at close", async () => {
    const { t, payer, payee } = await openPair();
    const credited: bigint[] = [];
    for (const [i, amt] of [10n, 25n, 5n].entries()) {
      const u = await payer.pay(amt, 100n, rnd(i));
      credited.push(await payee.accept(u, 100n));
    }
    expect(credited).toEqual([10n, 25n, 5n]);
    expect(payer.cumulative).toBe(40n);
    expect(payee.cumulative).toBe(40n);
    const w = payee.closeWitness(200n);
    expect(w.payeeValue).toBe(40n);
    expect(w.refundValue).toBe(960n);
    expect(w.payeeValue + w.refundValue).toBe(t.capacity);
  });

  it("refuses to sign or accept past capacity", async () => {
    const { payer, payee } = await openPair(50n);
    await payee.accept(await payer.pay(50n, 1n, rnd(1)), 1n);
    await expectCode(payer.pay(1n, 1n, rnd(2)), "OVER_CAPACITY");
    const forged = await signUpdate(PAYER_SK, LEAF, 51n, rnd(3));
    await expectCode(payee.accept(forged, 1n), "OVER_CAPACITY");
  });

  it("rejects a replayed or lower balance", async () => {
    const { payer, payee } = await openPair();
    const first = await payer.pay(10n, 1n, rnd(1));
    const second = await payer.pay(10n, 1n, rnd(2));
    await payee.accept(second, 1n);
    await expectCode(payee.accept(first, 1n), "NOT_MONOTONE");
    await expectCode(payee.accept(second, 1n), "NOT_MONOTONE");
    expect(payee.cumulative).toBe(20n);
  });

  it("rejects tampered, foreign-key and cross-channel updates", async () => {
    const { payer, payee } = await openPair();
    const u = await payer.pay(10n, 1n, rnd(1));
    await expectCode(
      payee.accept({ ...u, cumulative: 11n }, 1n),
      "BAD_SIGNATURE",
    );
    const stranger = await signUpdate(PAYEE_SK, LEAF, 10n, rnd(2));
    await expectCode(payee.accept(stranger, 1n), "BAD_SIGNATURE");
    const otherChannel = await signUpdate(PAYER_SK, OTHER_LEAF, 10n, rnd(3));
    await expectCode(payee.accept(otherChannel, 1n), "BAD_SIGNATURE");
    const relabelled = { ...otherChannel, channelLeaf: LEAF };
    await expectCode(payee.accept(relabelled, 1n), "BAD_SIGNATURE");
  });

  it("rejects signatures the close circuit would reject", async () => {
    const t = await terms();
    const u = await signUpdate(PAYER_SK, LEAF, 10n, rnd(1));
    const bad = [
      { R: IDENTITY, z: u.signature.z },
      {
        R: [u.signature.R[0], u.signature.R[1] + 1n] as [bigint, bigint],
        z: u.signature.z,
      },
      { R: u.signature.R, z: u.signature.z + SUBORDER },
      { R: u.signature.R, z: 0n },
    ];
    for (const signature of bad)
      expect(await verifyUpdate(t.payerPub, { ...u, signature })).toBe(false);
  });

  it("enforces the close deadline and the refund window", async () => {
    const { t, payer, payee } = await openPair();
    const deadline = EXPIRY - MARGIN;
    await payee.accept(
      await payer.pay(10n, deadline - 1n, rnd(1)),
      deadline - 1n,
    );
    expect(payee.mustClose(deadline - 1n)).toBe(false);
    expect(payee.mustClose(deadline)).toBe(true);
    await expectCode(
      payee.accept(await payer.pay(5n, deadline, rnd(2)), deadline),
      "PAST_DEADLINE",
    );
    await expectCode(payer.pay(5n, EXPIRY, rnd(3)), "PAST_DEADLINE");
    expect(() => payee.closeWitness(EXPIRY - 1n)).not.toThrow();
    await expectCode(() => payee.closeWitness(EXPIRY), "PAST_DEADLINE");
    await expectCode(() => payer.refund(EXPIRY - 1n), "NOT_EXPIRED");
    expect(payer.refund(EXPIRY)).toEqual({
      value: t.capacity,
      owner: t.refundOwner,
    });
    await expectCode(payer.pay(1n, 1n, rnd(4)), "NOT_OPEN");
  });

  it("validates terms and inputs", async () => {
    const t = await terms();
    await expectCode(
      () => new PayerChannel({ ...t, capacity: 1n << 128n }, LEAF, PAYER_SK),
      "INVALID_TERMS",
    );
    await expectCode(
      () => new PayerChannel(t, LEAF, PAYEE_SK),
      "INVALID_TERMS",
    );
    await expectCode(
      () => new PayeeChannel({ ...t, payerPub: IDENTITY }, LEAF, MARGIN),
      "INVALID_TERMS",
    );
    await expectCode(() => new PayeeChannel(t, LEAF, EXPIRY), "INVALID_TERMS");
    const payer = new PayerChannel(t, LEAF, PAYER_SK);
    await expectCode(payer.pay(0n, 1n, rnd(1)), "INVALID_AMOUNT");
    await expectCode(payer.pay(1n, 1n, new Uint8Array(31)), "INVALID_NONCE");
    await expectCode(
      () => new PayeeChannel(t, LEAF, MARGIN).closeWitness(1n),
      "NOTHING_TO_CLOSE",
    );
  });

  it("keeps payer and payee in lockstep over random sessions", async () => {
    let seed = 0x9e3779b9;
    const next = () => {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      return seed;
    };
    for (let session = 0; session < 6; session++) {
      const capacity = BigInt(50 + (next() % 200));
      const { t, payer, payee } = await openPair(capacity);
      let credited = 0n;
      for (let step = 0; step < 12; step++) {
        const amount = BigInt(1 + (next() % 40));
        if (payer.cumulative + amount > capacity) {
          await expectCode(payer.pay(amount, 1n, rnd(step)), "OVER_CAPACITY");
          continue;
        }
        credited += await payee.accept(
          await payer.pay(amount, 1n, rnd(step)),
          1n,
        );
        expect(payee.cumulative).toBe(payer.cumulative);
        expect(credited).toBe(payer.cumulative);
        expect(payee.cumulative <= t.capacity).toBe(true);
      }
      if (payee.cumulative > 0n) {
        const w = payee.closeWitness(1n);
        expect(w.payeeValue + w.refundValue).toBe(t.capacity);
        expect(w.refundValue >= 0n).toBe(true);
      }
    }
  });
});
