import { Fr } from "@aztec/foundation/fields";
import { describe, expect, it } from "vitest";
import {
  CHANNEL_MAX_LIFETIME_SEC,
  ChannelError,
  type ChannelErrorCode,
  type ChannelOpening,
  type ChannelTerms,
  PayeeChannel,
  PayerChannel,
  channelLeaf,
  channelNote,
  conditionsHash,
  signUpdate,
  updateMessage,
  verifyUpdate,
} from "../experimental/channels/channel.js";
import { BASE8, IDENTITY, SUBORDER, scalarMul } from "../tss/bjj.js";
import { pubkeyOwner } from "../note/keys.js";
import { leaf } from "../note/note.js";
import { LeanIMT } from "../merkle/LeanIMT.js";
import { TREE_DEPTH } from "../merkle/genesis.js";

const PAYER_SK = 0x0123456789abcdefn;
const PAYEE_SK = 0x0fedcba987654321n;
const REFUND_SK = 0x0abcdef123456789n;
const CHANNEL_PSI =
  0x0981a88f9e119b057498a4ab99ed5379a1ea91c642454fc0c07aacc1f5cd5731n;
const EXPIRY = 1_000_000n;
const OPEN = EXPIRY - 48n * 3600n;
const MARGIN = 3_600n;
const CHANNEL_INDEX = 2;
const BN254_P =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

function rnd(seed: number): Uint8Array {
  return new Uint8Array(32).map((_, i) => (seed * 31 + i * 7 + 1) & 0xff);
}

function terms(capacity = 1000n): ChannelTerms {
  return {
    assetId: 0x1234567890123456789012345678901234567890n,
    capacity,
    payerPub: scalarMul(PAYER_SK, BASE8),
    payeePub: scalarMul(PAYEE_SK, BASE8),
    refundPub: scalarMul(REFUND_SK, BASE8),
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

/** A tree holding two unrelated leaves, then the channel leaf at CHANNEL_INDEX. */
async function openingFor(
  t: ChannelTerms,
  psi = CHANNEL_PSI,
): Promise<ChannelOpening> {
  const tree = new LeanIMT(TREE_DEPTH);
  await tree.insert(new Fr(11n));
  await tree.insert(new Fr(12n));
  await tree.insert(new Fr(await channelLeaf(t, psi)));
  return {
    psi,
    leafIndex: BigInt(CHANNEL_INDEX),
    path: tree.getMerklePath(CHANNEL_INDEX).map((s) => s.toBigInt()),
    knownRoot: tree.getRoot().toBigInt(),
  };
}

async function openPair(capacity = 1000n) {
  const t = terms(capacity);
  const payer = await PayerChannel.open(t, CHANNEL_PSI, PAYER_SK, OPEN);
  const payee = await PayeeChannel.open(t, await openingFor(t), MARGIN, OPEN);
  return { t, payer, payee };
}

async function payAndAck(
  payer: PayerChannel,
  payee: PayeeChannel,
  amount: bigint,
  now: bigint,
  seed: number,
): Promise<bigint> {
  const credited = await payee.accept(
    await payer.pay(amount, now, rnd(seed)),
    amount,
    now,
  );
  payer.acknowledge(payee.cumulative);
  return credited;
}

describe("channel golden vectors, pinned again in the Noir channel_close tests", () => {
  it("conditions hash, channel leaf, update message and signature", async () => {
    const t = terms();
    expect(t.payerPub).toEqual([
      0x238f77728c1ef5b2e0ac55ac42c847e7139fa6a72df841031679721fb0aa52b3n,
      0x0d0dc96211fb697dcca0feac270c2540a60abdd303ca356306106e51b8c1d884n,
    ]);
    expect(t.payeePub).toEqual([
      0x24c41699d29435d2864347a3cc3ec13085d6f56ced9f851b1107e5ed53ffbb87n,
      0x2b4b894bdbb85f317905c686e78f7a5a5373a6d88c1b244c0c4ba9b7ae0168b1n,
    ]);
    expect(t.refundPub).toEqual([
      0x00b4da25c4b746f7a8e7b58b2c17fea765977edc7c7657f70947c1d610376ac9n,
      0x07abb7b2ba1e78f9814c0a46a6818e61e87980a9b1a44eba0838e97db1f388e8n,
    ]);
    expect((await pubkeyOwner(t.refundPub)).toBigInt()).toBe(
      0x190d6a918f009f632a109c7ee31e9743a099019ef68deec446fa3a39d6c6d981n,
    );
    expect((await pubkeyOwner(t.payeePub)).toBigInt()).toBe(
      0x203fd1d6871f7d877021563b1cf98353a8e3055ba9f2e0b6ad8a13dd1946fdf8n,
    );
    expect(await conditionsHash(t)).toBe(
      0x2f2e4216fff99e625e43b8360226798246a858a4df9e846ce9853773c19cb648n,
    );
    const note = await channelNote(t, CHANNEL_PSI);
    const leafValue = (await leaf(note)).toBigInt();
    expect(leafValue).toBe(
      0x01584f2449ae1cf6ab2f56a5d7553c3ad91904ca78c67dcbcea264311bbedcb8n,
    );
    expect(await channelLeaf(t, CHANNEL_PSI)).toBe(leafValue);
    expect(await updateMessage(leafValue, 250n)).toBe(
      0x1a8e4921b5c8e3fbcf2fd4556c60aee0d7b2889150174937f76eb88df5deb3e9n,
    );
    const r = new Uint8Array(32).map((_, i) => i + 1);
    const u = await signUpdate(PAYER_SK, leafValue, 250n, r);
    expect(u.signature.R).toEqual([
      0x07d270b4af436ba02b1f9d5fbbea21cb8e47f6e68bea40ab7e9fe3707ffd47f9n,
      0x2ff1030f31f81941e612bcbc945124fa77c50240cba3332eba14e7e40d2e119dn,
    ]);
    expect(u.signature.z).toBe(
      0x02b69fa6e741ddaa0bdd2fa7c6835abb2d95125f864154fc38ad97fa973f8371n,
    );
    expect(await verifyUpdate(t.payerPub, u)).toBe(true);
  });
});

describe("payment channel state machine", () => {
  it("credits each increment once and splits capacity at close", async () => {
    const { t, payer, payee } = await openPair();
    const credited: bigint[] = [];
    for (const [i, amt] of [10n, 25n, 5n].entries())
      credited.push(await payAndAck(payer, payee, amt, OPEN, i));
    expect(credited).toEqual([10n, 25n, 5n]);
    expect(payer.acknowledged).toBe(40n);
    expect(payee.cumulative).toBe(40n);
    const w = payee.closeWitness(OPEN + 1n);
    expect(w.payeeValue).toBe(40n);
    expect(w.refundValue).toBe(960n);
    expect(w.payeeValue + w.refundValue).toBe(t.capacity);
    expect(w.leafIndex).toBe(BigInt(CHANNEL_INDEX));
    expect(w.path).toHaveLength(TREE_DEPTH);
  });

  it("refuses to sign or accept past capacity", async () => {
    const { payer, payee } = await openPair(50n);
    await payAndAck(payer, payee, 50n, OPEN, 1);
    await expectCode(payer.pay(1n, OPEN, rnd(2)), "OVER_CAPACITY");
    const forged = await signUpdate(PAYER_SK, payee.channelLeaf, 51n, rnd(3));
    await expectCode(payee.accept(forged, 1n, OPEN), "OVER_CAPACITY");
  });

  it("rejects a replayed or lower balance", async () => {
    const { payer, payee } = await openPair();
    const first = await payer.pay(10n, OPEN, rnd(1));
    await payee.accept(first, 10n, OPEN);
    payer.acknowledge(payee.cumulative);
    const second = await payer.pay(10n, OPEN, rnd(2));
    await payee.accept(second, 10n, OPEN);
    await expectCode(payee.accept(first, 10n, OPEN), "NOT_MONOTONE");
    await expectCode(payee.accept(second, 10n, OPEN), "NOT_MONOTONE");
    expect(payee.cumulative).toBe(20n);
  });

  it("rejects an increment that does not match the price", async () => {
    const { payer, payee } = await openPair();
    const u = await payer.pay(10n, OPEN, rnd(1));
    await expectCode(payee.accept(u, 9n, OPEN), "WRONG_INCREMENT");
    await expectCode(payee.accept(u, 11n, OPEN), "WRONG_INCREMENT");
    expect(payee.cumulative).toBe(0n);
    expect(await payee.accept(u, 10n, OPEN)).toBe(10n);
  });

  it("rejects tampered, foreign-key and cross-channel updates", async () => {
    const { payer, payee } = await openPair();
    const leafValue = payee.channelLeaf;
    const u = await payer.pay(10n, OPEN, rnd(1));
    await expectCode(
      payee.accept({ ...u, cumulative: 11n }, 11n, OPEN),
      "BAD_SIGNATURE",
    );
    const stranger = await signUpdate(PAYEE_SK, leafValue, 10n, rnd(2));
    await expectCode(payee.accept(stranger, 10n, OPEN), "BAD_SIGNATURE");
    const other = await signUpdate(PAYER_SK, leafValue + 1n, 10n, rnd(3));
    await expectCode(payee.accept(other, 10n, OPEN), "BAD_SIGNATURE");
    const relabelled = { ...other, channelLeaf: leafValue };
    await expectCode(payee.accept(relabelled, 10n, OPEN), "BAD_SIGNATURE");
  });

  it("rejects signatures the close circuit would reject", async () => {
    const t = terms();
    const u = await signUpdate(PAYER_SK, 7n, 10n, rnd(1));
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
    await payAndAck(payer, payee, 10n, deadline - 1n, 1);
    expect(payee.mustClose(deadline - 1n)).toBe(false);
    expect(payee.mustClose(deadline)).toBe(true);
    await expectCode(
      payee.accept(await payer.pay(5n, deadline, rnd(2)), 5n, deadline),
      "PAST_DEADLINE",
    );
    await expectCode(payer.pay(5n, EXPIRY, rnd(3)), "PAST_DEADLINE");
    expect(() => payee.closeWitness(EXPIRY - 1n)).not.toThrow();
    await expectCode(() => payee.closeWitness(EXPIRY), "PAST_DEADLINE");
    await expectCode(() => payer.refund(EXPIRY - 1n), "NOT_EXPIRED");
    expect(payer.refund(EXPIRY)).toEqual({
      value: t.capacity,
      owner: (await pubkeyOwner(t.refundPub)).toBigInt(),
    });
    await expectCode(payer.pay(1n, OPEN, rnd(4)), "NOT_OPEN");
  });

  it("refuses terms whose close the circuit could never prove", async () => {
    const t = terms();
    const oddY = scalarMul(2n, BASE8);
    expect(oddY[1] & 1n).toBe(1n);
    const orderTwo: [bigint, bigint] = [0n, BN254_P - 1n];
    for (const refundPub of [oddY, IDENTITY, orderTwo]) {
      const bad = { ...t, refundPub };
      await expectCode(
        PayerChannel.open(bad, CHANNEL_PSI, PAYER_SK, OPEN),
        "INVALID_TERMS",
      );
      await expectCode(
        PayeeChannel.open(bad, await openingFor(t), MARGIN, OPEN),
        "INVALID_TERMS",
      );
    }
  });

  it("caps the channel lifetime at the 72 h exit bound", async () => {
    const t = terms();
    const atCap = EXPIRY - CHANNEL_MAX_LIFETIME_SEC;
    await PayerChannel.open(t, CHANNEL_PSI, PAYER_SK, atCap);
    await PayeeChannel.open(t, await openingFor(t), MARGIN, atCap);
    await expectCode(
      PayerChannel.open(t, CHANNEL_PSI, PAYER_SK, atCap - 1n),
      "INVALID_TERMS",
    );
    await expectCode(
      PayeeChannel.open(t, await openingFor(t), MARGIN, atCap - 1n),
      "INVALID_TERMS",
    );
    await expectCode(
      PayerChannel.open(t, CHANNEL_PSI, PAYER_SK, EXPIRY),
      "INVALID_TERMS",
    );
  });

  it("serves only a channel leaf that matches the terms and the known root", async () => {
    const t = terms();
    const good = await openingFor(t);
    await PayeeChannel.open(t, good, MARGIN, OPEN);
    await expectCode(
      PayeeChannel.open(t, { ...good, psi: good.psi + 1n }, MARGIN, OPEN),
      "NOT_IN_TREE",
    );
    await expectCode(
      PayeeChannel.open({ ...t, capacity: 999n }, good, MARGIN, OPEN),
      "NOT_IN_TREE",
    );
    await expectCode(
      PayeeChannel.open(t, { ...good, knownRoot: 0xdeadbeefn }, MARGIN, OPEN),
      "NOT_IN_TREE",
    );
    await expectCode(
      PayeeChannel.open(t, { ...good, leafIndex: 3n }, MARGIN, OPEN),
      "NOT_IN_TREE",
    );
    await expectCode(
      PayeeChannel.open(t, { ...good, path: good.path.slice(1) }, MARGIN, OPEN),
      "NOT_IN_TREE",
    );
    await expectCode(
      PayeeChannel.open(t, { ...good, leafIndex: 1n << 32n }, MARGIN, OPEN),
      "NOT_IN_TREE",
    );
  });

  it("validates terms and inputs", async () => {
    const t = terms();
    const opening = await openingFor(t);
    await expectCode(
      PayerChannel.open(
        { ...t, capacity: 1n << 128n },
        CHANNEL_PSI,
        PAYER_SK,
        OPEN,
      ),
      "INVALID_TERMS",
    );
    await expectCode(
      PayerChannel.open(t, CHANNEL_PSI, PAYEE_SK, OPEN),
      "INVALID_TERMS",
    );
    await expectCode(
      PayeeChannel.open({ ...t, payerPub: IDENTITY }, opening, MARGIN, OPEN),
      "INVALID_TERMS",
    );
    await expectCode(
      PayeeChannel.open(t, opening, EXPIRY - OPEN, OPEN),
      "INVALID_TERMS",
    );
    const payer = await PayerChannel.open(t, CHANNEL_PSI, PAYER_SK, OPEN);
    await expectCode(payer.pay(0n, OPEN, rnd(1)), "INVALID_AMOUNT");
    await expectCode(payer.pay(1n, OPEN, new Uint8Array(31)), "INVALID_NONCE");
    await payer.pay(5n, OPEN, rnd(2));
    expect(() => payer.acknowledge(6n)).toThrow(ChannelError);
    const payee = await PayeeChannel.open(t, opening, MARGIN, OPEN);
    await expectCode(() => payee.closeWitness(OPEN), "NOTHING_TO_CLOSE");
  });

  it("charges only served requests when updates and acks are lost", async () => {
    let seed = 0x9e3779b9;
    const next = () => {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      return seed;
    };
    for (let session = 0; session < 8; session++) {
      const capacity = BigInt(80 + (next() % 200));
      const { t, payer, payee } = await openPair(capacity);
      let served = 0n;
      for (let step = 0; step < 16; step++) {
        const price = BigInt(1 + (next() % 30));
        if (payer.acknowledged + price > capacity) {
          await expectCode(payer.pay(price, OPEN, rnd(step)), "OVER_CAPACITY");
          continue;
        }
        const update = await payer.pay(price, OPEN, rnd(step));
        if (next() % 4 !== 0) {
          try {
            served += await payee.accept(update, price, OPEN);
          } catch (e) {
            expect(e).toBeInstanceOf(ChannelError);
            expect(["NOT_MONOTONE", "WRONG_INCREMENT"]).toContain(
              (e as ChannelError).code,
            );
          }
        }
        if (next() % 4 !== 0) payer.acknowledge(payee.cumulative);
        expect(payee.cumulative).toBe(served);
        expect(payer.acknowledged <= payee.cumulative).toBe(true);
        expect(payee.cumulative <= payer.exposure).toBe(true);
        expect(payer.exposure - payer.acknowledged <= 30n).toBe(true);
      }
      if (payee.cumulative > 0n) {
        const w = payee.closeWitness(OPEN);
        expect(w.payeeValue).toBe(served);
        expect(w.payeeValue + w.refundValue).toBe(t.capacity);
      }
    }
  });
});
