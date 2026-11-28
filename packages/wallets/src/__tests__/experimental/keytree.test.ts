import { describe, expect, it } from "vitest";
import { Grumpkin, poseidon2Hash } from "@aztec/foundation/crypto";
import { Fr, GrumpkinScalar, Point } from "@aztec/foundation/fields";
import { keccak256, toUtf8Bytes } from "ethers";
import {
  add,
  equalPoints,
  GENERATOR,
  GRUMPKIN_P,
  GRUMPKIN_Q,
  type GrumpkinPoint,
  mul,
  mulBase,
  sub,
} from "../../experimental/keytree/grumpkin";
import { tagOf, taggedHash } from "../../experimental/keytree/sponge";
import {
  kdf,
  KEY_LABELS,
  NOTE_FORMAT_TAGS,
  V1_LABELS,
} from "../../experimental/keytree/labels";
import {
  addressGenerationKey,
  addressNullifierKey,
  addressTweaks,
  addressViewingKey,
  assertNoteMatchesAddress,
  changeEphemeral,
  depositEphemeral,
  deriveAccount,
  deriveAddress,
  deriveGroupViewing,
  fullViewingKeyOf,
  incomingViewingKey,
  paymentEphemeral,
  paymentTag,
  transactionSecrets,
  tweakResponse,
} from "../../experimental/keytree/keyTree";

const SK_ROOT =
  0x0b1e55ed5eed0f4a110001c0ffee000000000000000000000000000000000001n;

const GOLDEN = {
  ask: 0x1332b9371f7a94e4b8cd3799dc4a669971f79f77fd1b7dbb3ddd65e6431c901dn,
  nk: 0x0c55358fa3696106b1a05d5edfbd553e349fe092070078b6e9fde60d785aae03n,
  v: 0x143f7cbf4481139c3298f1db7817727ecd21ab374adfa2217df57f11ed352ff0n,
  dk: 0x2104de1d5bf6f50716f3099c316dfa8c4e156ff05b2962b4d1ad4464dd57934bn,
  int: 0x09f88d806a7890d2da49ce56f93704f51536d0fbd1f4a448a4903833f1872883n,
  ovk: 0x05c21728de42a1fbaf6d230ef263e2f79faf1bc73ed8e8d37e33e29897ea68d3n,
  AK: {
    x: 0x25525222df42bfe66b4dd16e40b0e003e14446876cdef90810f074a7669da47an,
    y: 0x29e63f55919fe64a6a28bd19ec2df2698bf9f78fb6f0fce7f6d83d0e6cd4c164n,
  },
  NK: {
    x: 0x15b8ff32ab4e08a3a0ca93523a5fbaf0aec8194212a3787df8137301c065a6a9n,
    y: 0x07054e21ae94e723a38973ac65ccd05ed8e8ccec74e6f2afbbccb161380ff97bn,
  },
  V: {
    x: 0x151ad23fbc466cdc108eef176b2969b107db3a74b7b502bb983763d74ec57f1dn,
    y: 0x045ed5962663c04260110b48687c1e0af27b50833fd129764cbeb76d847976dfn,
  },
  rn0: 0x0fe3abf00d5be8a9cd2b6ca7a9e43199e7152368f8983787371cbefa83588465n,
  nk0: 0x1c38e17fb0c549b07ecbca0689a186d81bb503faff98b03e211aa507fbb33268n,
  address0: {
    AK: {
      x: 0x280e617a621f91ba824860a1ded84f05e234ed6b8d252251a4cf9363ae895d0en,
      y: 0x20332156d5b369e9c72a1cdbde6a3ba70d0ca64d751895307bb9d54ae60ecc8dn,
    },
    NK: {
      x: 0x04ea91713863ff43c2f06e9f4f56f4b398dc6458303d4176341b1a361cdab0b7n,
      y: 0x17cd52d1e914c1386f672d3f60ba0a05db3175e4a69b6b91aad56ef374cf4851n,
    },
    V: {
      x: 0x08fb82833560ecf641a31eac118eaa322c24973f56f8aef3961414a4b6fd8f0fn,
      y: 0x17e4a02262e495d4205135a4f9ae63e50c067f8e2c964a66e0da1999d183bb9dn,
    },
    owner: 0x01002ba7e4ece71e06db9e4e4ddd4b6951d150f828db9f5de6adf57f9e9ea800n,
  },
  address1Owner:
    0x01ff333873ad957b6af408b8f94750ae54e82821ac4d518d5c3f65cc859c866fn,
  tag00: 0x07b3fa2ba4b268dbb150ab03b2a98e0add88ba9b17397c3c7e55eab4d135ea5dn,
  tag01: 0x00221bdf0a6c0790f8c8c9d0d91a9e6bd8a1159014a7b167bd03b2134787b62en,
  txOut: 0x1ee3d2166bb6126659b8aca294c50ffa3ef5ce3ca3728f03c137b2893a8572fen,
  txInt: 0x0c20e88b008c1164dda2c04e5b379fc349a78a4d3c9a078013291cf2e759d413n,
  paymentEph:
    0x0d8d5c74dd1eed40d584d590001c4efd5355588ba262835f7227e720fb573085n,
  changeEph:
    0x1502b8f852c42dde73642a61731acdb6a6b0b21d2480abc0f2a17aa7b59b6bc6n,
  depositEph:
    0x0e18da2b90636d3d575de0ad0f9a737a456ee7ce7c435658ef9ebe0e4d050c2en,
  groupNk: 0x037980279d5f7a11fe1644cb33cc936ae46292f7863a773e54e03790670b7327n,
  groupV: 0x1e29e11b80d2e6885580a3b6251316e8c9e9d63ec8815dca0d09d356846cdde3n,
};

const SCHNORR_DOMAIN =
  BigInt(keccak256(toUtf8Bytes("hisoka.frost.grumpkin.v1"))) % GRUMPKIN_P;

async function fixtureAccount() {
  const secrets = await deriveAccount(SK_ROOT, 0n);
  const fvk = fullViewingKeyOf(secrets);
  const ivk = incomingViewingKey(fvk);
  return { secrets, fvk, ivk, gen: addressGenerationKey(ivk) };
}

async function bbMul(point: GrumpkinPoint, k: bigint): Promise<GrumpkinPoint> {
  const r = await new Grumpkin().mul(
    new Point(new Fr(point.x), new Fr(point.y), false),
    new GrumpkinScalar(k),
  );
  return { x: r.x.toBigInt(), y: r.y.toBigInt() };
}

describe("experimental key tree", () => {
  it("grumpkin arithmetic matches barretenberg", async () => {
    const bbGen = Grumpkin.generator;
    expect(GENERATOR).toEqual({ x: bbGen.x.toBigInt(), y: bbGen.y.toBigInt() });
    const scalars = [
      1n,
      2n,
      3n,
      17n,
      GRUMPKIN_P - 1n,
      GRUMPKIN_Q - 1n,
      GOLDEN.ask,
    ];
    for (const k of scalars) {
      expect(mulBase(k)).toEqual(await bbMul(GENERATOR, k));
    }
    const P = mulBase(GOLDEN.nk);
    expect(mul(P, 12345n)).toEqual(await bbMul(P, 12345n));
    const bbSum = await new Grumpkin().add(
      new Point(new Fr(P.x), new Fr(P.y), false),
      new Point(new Fr(GENERATOR.x), new Fr(GENERATOR.y), false),
    );
    expect(add(P, GENERATOR)).toEqual({
      x: bbSum.x.toBigInt(),
      y: bbSum.y.toBigInt(),
    });
    expect(() => mulBase(GRUMPKIN_Q)).toThrow(/zero modulo the group order/);
    expect(() => mul({ x: 1n, y: 2n }, 5n)).toThrow(/not a Grumpkin point/);
  });

  it("tag 0 is the plain Poseidon2 hash and tags separate domains", async () => {
    for (let n = 1; n <= 7; n++) {
      const input = Array.from({ length: n }, (_, i) => BigInt(i + 1));
      const plain = await poseidon2Hash(input.map((x) => new Fr(x)));
      expect(await taggedHash(0n, input)).toBe(plain.toBigInt());
    }
    expect(await taggedHash(0n, [1n, 2n, 3n])).toBe(
      0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8n,
    );
    const owner = await taggedHash(KEY_LABELS.ACCOUNT.tag, [1n, 2n]);
    expect(owner).not.toBe(await taggedHash(KEY_LABELS.DIV_AK.tag, [1n, 2n]));
    expect(owner).not.toBe(await taggedHash(0n, [1n, 2n]));
    await expect(taggedHash(1n << 64n, [1n])).rejects.toThrow(/\[0, 2\^64\)/);
    await expect(taggedHash(0n, [GRUMPKIN_P])).rejects.toThrow(/canonical/);
  });

  it("label registry: every label, name and tag is distinct, non-zero and clear of the note format", () => {
    const entries = Object.values(KEY_LABELS);
    const keys = Object.keys(KEY_LABELS);
    expect(entries.map((e) => e.name)).toEqual(keys);
    const labels = entries.map((e) => e.label);
    const tags = entries.map((e) => e.tag);
    expect(new Set(labels).size).toBe(labels.length);
    expect(new Set(tags).size).toBe(tags.length);
    for (const e of entries) {
      expect(e.tag).toBe(tagOf(e.label));
      expect(e.tag).not.toBe(0n);
      expect(e.arity).toBeGreaterThanOrEqual(1);
      expect(e.label.startsWith("hisoka.v2.")).toBe(true);
    }
    for (const reserved of NOTE_FORMAT_TAGS) {
      expect(tagOf(reserved.label)).toBe(reserved.tag);
      expect(labels).not.toContain(reserved.label);
      expect(tags).not.toContain(reserved.tag);
    }
    for (const v1 of V1_LABELS) expect(labels).not.toContain(v1);
  });

  it("a KDF refuses a call with the wrong number of words", async () => {
    await expect(kdf(KEY_LABELS.ASK, [1n, 2n])).rejects.toThrow(
      /ASK absorbs 1 words, got 2/,
    );
    await expect(kdf(KEY_LABELS.DIV_NK, [1n, 2n])).rejects.toThrow(
      /DIV_NK absorbs 3 words, got 2/,
    );
  });

  it("golden vectors: account 0 and its first addresses", async () => {
    const { secrets, fvk, ivk, gen } = await fixtureAccount();
    expect(secrets.ask).toBe(GOLDEN.ask);
    expect(fvk.nk).toBe(GOLDEN.nk);
    expect(fvk.v).toBe(GOLDEN.v);
    expect(fvk.dk).toBe(GOLDEN.dk);
    expect(fvk.int).toBe(GOLDEN.int);
    expect(fvk.ovk).toBe(GOLDEN.ovk);
    expect(fvk.AK).toEqual(GOLDEN.AK);
    expect(ivk.NK).toEqual(GOLDEN.NK);
    expect(ivk.V).toEqual(GOLDEN.V);
    expect((await addressTweaks(fvk.dk, 0n)).rn).toBe(GOLDEN.rn0);
    expect(await addressNullifierKey(fvk, 0n)).toBe(GOLDEN.nk0);
    const a0 = await deriveAddress(gen, 0n);
    expect({ AK: a0.AK, NK: a0.NK, V: a0.V, owner: a0.owner }).toEqual(
      GOLDEN.address0,
    );
    expect((await deriveAddress(gen, 1n)).owner).toBe(GOLDEN.address1Owner);
    expect(await paymentTag(a0, 0n)).toBe(GOLDEN.tag00);
    expect(await paymentTag(a0, 1n)).toBe(GOLDEN.tag01);
    const tx = await transactionSecrets(fvk, 0x1234n);
    expect(tx).toEqual({ out: GOLDEN.txOut, int: GOLDEN.txInt });
    expect(await paymentEphemeral(tx, 0n)).toBe(GOLDEN.paymentEph);
    expect(await changeEphemeral(tx, 1n)).toBe(GOLDEN.changeEph);
    expect(await depositEphemeral(fvk, 0n)).toBe(GOLDEN.depositEph);
    const group = await deriveGroupViewing(SK_ROOT, mulBase(42n));
    expect({ nk: group.nk, v: group.v }).toEqual({
      nk: GOLDEN.groupNk,
      v: GOLDEN.groupV,
    });
  });

  it("the owner's per-address nullifier key matches the address server's point and stays below P", async () => {
    const { fvk, gen } = await fixtureAccount();
    expect(fvk.nk < 1n << 252n).toBe(true);
    for (let d = 0n; d < 24n; d++) {
      const { rn } = await addressTweaks(fvk.dk, d);
      expect(rn < 1n << 252n).toBe(true);
      const nkd = await addressNullifierKey(fvk, d);
      expect(nkd < GRUMPKIN_P).toBe(true);
      const address = await deriveAddress(gen, d);
      expect(mulBase(nkd)).toEqual(address.NK);
    }
  });

  it("addresses use independent tweaks: no shared point, no shared difference", async () => {
    const { gen } = await fixtureAccount();
    const addrs = [];
    for (let d = 0n; d < 6n; d++) addrs.push(await deriveAddress(gen, d));
    const xs = addrs.flatMap((a) => [a.AK.x, a.NK.x, a.V.x]);
    expect(new Set(xs).size).toBe(xs.length);
    expect(new Set(addrs.map((a) => a.owner)).size).toBe(addrs.length);
    const gaps = addrs.map((a) => sub(a.AK, a.NK).x);
    expect(new Set(gaps).size).toBe(addrs.length);
    for (let i = 1; i < addrs.length; i++) {
      const dAK = sub(addrs[i].AK, addrs[0].AK);
      const dNK = sub(addrs[i].NK, addrs[0].NK);
      const dV = sub(addrs[i].V, addrs[0].V);
      expect(equalPoints(dAK, dNK)).toBe(false);
      expect(equalPoints(dAK, dV)).toBe(false);
      expect(equalPoints(dNK, dV)).toBe(false);
    }
  });

  it("an address viewing key opens its own address and no other", async () => {
    const { ivk } = await fixtureAccount();
    const k0 = await addressViewingKey(ivk, 0n);
    const k1 = await addressViewingKey(ivk, 1n);
    expect(mulBase(k0.vd)).toEqual(k0.address.V);
    expect(mulBase(k1.vd)).toEqual(k1.address.V);
    expect(equalPoints(mulBase(k0.vd), k1.address.V)).toBe(false);
    const eph = 0x77n;
    const payer = mul(k0.address.V, eph).x;
    expect(mul(mulBase(eph), k0.vd).x).toBe(payer);
    expect(mul(mulBase(eph), k1.vd).x).not.toBe(payer);
  });

  it("a signature by ask under the address challenge verifies for AK_d once the tweak is added", async () => {
    const { secrets, gen } = await fixtureAccount();
    const address = await deriveAddress(gen, 3n);
    const { ra } = await addressTweaks(gen.dk, 3n);
    const message = 0x5eedn;
    for (let attempt = 1n; ; attempt++) {
      const nonce = (0xabcdefn * attempt) % GRUMPKIN_Q;
      const R = mulBase(nonce);
      const e = (
        await poseidon2Hash(
          [SCHNORR_DOMAIN, R.x, R.y, address.AK.x, address.AK.y, message].map(
            (x) => new Fr(x),
          ),
        )
      ).toBigInt();
      const z = (nonce + e * secrets.ask) % GRUMPKIN_Q;
      const zd = tweakResponse(z, e, ra);
      if (zd === null) continue;
      expect(zd < GRUMPKIN_P).toBe(true);
      expect(sub(mulBase(zd), mul(address.AK, e))).toEqual(R);
      expect(equalPoints(sub(mulBase(z), mul(address.AK, e)), R)).toBe(false);
      break;
    }
  });

  it("transaction secrets are fixed by the first nullifier and differ across nullifiers and sides", async () => {
    const { fvk } = await fixtureAccount();
    const a = await transactionSecrets(fvk, 0x1234n);
    const again = await transactionSecrets(fvk, 0x1234n);
    const b = await transactionSecrets(fvk, 0x1235n);
    expect(again).toEqual(a);
    expect(b.out).not.toBe(a.out);
    expect(b.int).not.toBe(a.int);
    expect(a.out).not.toBe(a.int);
    const outputs = [
      await paymentEphemeral(a, 0n),
      await paymentEphemeral(a, 1n),
      await changeEphemeral(a, 0n),
      await changeEphemeral(a, 1n),
      await paymentEphemeral(b, 0n),
    ];
    expect(new Set(outputs).size).toBe(outputs.length);
  });

  it("group viewing secrets are bound to the group key and apart from the personal account", async () => {
    const { fvk } = await fixtureAccount();
    const g1 = await deriveGroupViewing(SK_ROOT, mulBase(42n));
    const g2 = await deriveGroupViewing(SK_ROOT, mulBase(43n));
    const personal = [fvk.nk, fvk.v, fvk.dk, fvk.int, fvk.ovk];
    for (const g of [g1, g2]) {
      for (const s of [g.nk, g.v, g.dk, g.int, g.ovk]) {
        expect(personal).not.toContain(s);
      }
    }
    expect(g2.v).not.toBe(g1.v);
    expect(g2.nk).not.toBe(g1.nk);
  });

  it("payment tags differ per payment and per address; the Janus check refuses a foreign owner", async () => {
    const { gen } = await fixtureAccount();
    const a0 = await deriveAddress(gen, 0n);
    const a1 = await deriveAddress(gen, 1n);
    const tags = [
      await paymentTag(a0, 0n),
      await paymentTag(a0, 1n),
      await paymentTag(a1, 0n),
      await paymentTag(a1, 1n),
      a0.V.x,
      a1.V.x,
    ];
    expect(new Set(tags).size).toBe(tags.length);
    expect(() => assertNoteMatchesAddress(a0, a0.owner)).not.toThrow();
    expect(() => assertNoteMatchesAddress(a0, a1.owner)).toThrow(
      /carries another owner/,
    );
  });
});
