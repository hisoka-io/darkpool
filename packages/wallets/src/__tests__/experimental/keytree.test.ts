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
  deviceSign,
  FIRST_CONTACT_LANE,
  fullViewingKeyOf,
  incomingViewingKey,
  newGroupSecret,
  nullifierWitness,
  paymentEphemeral,
  paymentTag,
  recoverPaymentEphemeral,
  spendChallenge,
  tagWindow,
  transactionSecrets,
  tweakResponse,
} from "../../experimental/keytree/keyTree";

const SK_ROOT =
  0x0b1e55ed5eed0f4a110001c0ffee000000000000000000000000000000000001n;

const LANE =
  0x1a4e5c0ffee0000000000000000000000000000000000000000000000000d00dn;
const GROUP_SECRET =
  0x2b0b5ec2e7000000000000000000000000000000000000000000000000000007n;

const GOLDEN = {
  ask: 0x076a61387fbc165515d35f6f177f16c98b0c4d07e3ea04a5c19a6be279d761f9n,
  nk: 0x14ab938bd709b91cbb068e5f427788c5ca8e0dd43b477ac201777f751ac13a1fn,
  v: 0x151bccb9eedb051d15e441a5296dc775e8bdd33a7163daafe410a64d30a2323bn,
  dk: 0x10c8a347a365d6694df7979bf2043e41b5da4cc0c0e515f454067b661e205044n,
  int: 0x24750f5b478c5361ee7496f761a2054667a8ac65ada0e5e1704276722dad96fcn,
  ovk: 0x2ded93110cd733430fcb56b073fb0b28f9a540ebd3803d4d7eca506f395521e4n,
  AK: {
    x: 0x2f1d484869521a62a69a250b678e90dabaf67b1211ed85a51332f36b54b9a025n,
    y: 0x16e54ffc50a50ec99ea764a9ad8696ebd9f16086da33b08c12ed2869283fc4ccn,
  },
  NK: {
    x: 0x1a2bd7dbc1bd2ada792281ccec88d6bab04cbcf0e094ae29e58acbd4f466480bn,
    y: 0x1b7be72ca6562ec4fbcadc1ef00a4f92e6f5d81d2c2170038291bfdd31006b3dn,
  },
  V: {
    x: 0x2399ae7aa2d86dda0311d6f9087df4bc6dcdbe8e7d6b93a7f671f0cca38f43cen,
    y: 0x11831becc89833c8f7a64c343fc19cc3c85a3a27236a2dbfa63f0cb612d1a39bn,
  },
  rn0: 0x1a05d0084f86615deb400192dde59ad8975be963332e52815024169b422c3e84n,
  nk0: 0x2eb1639426901a7aa6468ff2205d239e61e9f7376e75cd43519b96105ced78a3n,
  nk1: 0x11df38ef271bcab2204631643a6926a0fc0e1a1f0a7cfc0a250098f8fb76961dn,
  address0: {
    AK: {
      x: 0x22024684cd32c8d9bd2be411494992fdce1e6913676e40eef1e93b1e73e226acn,
      y: 0x253038e8d37eaa67a457868ef0304c8880aa2cf9cf28257bbc6c5303647c170dn,
    },
    NK: {
      x: 0x17f8cce36c9fedef79beb1f7f7648bf4186a75ce54f7d26a7d3b37c2e6a67ae1n,
      y: 0x111d459aedaa8fa56ecb98936e843d23ca0ffd5bef09297110eea58e7a97dec7n,
    },
    V: {
      x: 0x0907c93548ed54ec82ea512e005fe72c7929198936c5e8e648fa430263102e86n,
      y: 0x09a052316e9e6ba5f6c39ab02a29d6f33232aa2bd56b3c4053d2f1fe6209bbe6n,
    },
    owner: 0x03e9e07cb0755fc30813d45cf36912a706e9205f94743f342f1931bba1729b20n,
  },
  address1Owner:
    0x022e6fa659ae81ce7f1ac13dd6dad790f50e58e494979df871b4e1dcaf7fe52en,
  tagFirstContact:
    0x257a80312b12f330da4f0719f25678f61e8e995f4b136c94367ad2763a5641b2n,
  tagLane0: 0x21ba2862eb8b395a8b9a943e976082f9cf342ad5f79f309e2cdf56b37692fd62n,
  tagLane1: 0x117cc536d0757b6103c7f23882f1187bd3578acb127d5d5755906273b47dc87cn,
  txOut: 0x2fe384911426685c63921292a704259c477f3bd96d99225e5cf9f1259fcd1f4dn,
  txInt: 0x16ba27123cff5554d5c59df0243a9b0aca46961a16cdc8d231f2db3917564f9an,
  paymentEph:
    0x161f6ffa432e9a1c55032400d1fe89cea0c92fd65a030edef9bba29b71d6a569n,
  changeEph:
    0x2807a4be2f59c64b72a5a3a53fc0cde3b46ed8dcc9ae03cb4dcf6a85fa6df93fn,
  depositEph:
    0x0d4332c50c4287dd49e04df72cdc7d441c3863a35ad1a72a435b1136e23c2876n,
  groupNk: 0x22ce469feefbf0cc6f1dfbaf616048b1b00c05673eb704febff18405b161ebban,
  groupV: 0x1ecfad3f4ed63c12c60e35483fa49ea4687ae380d62642062ecf08453d0864fan,
};

function powMod(base: bigint, exp: bigint, m: bigint): bigint {
  let result = 1n;
  let b = ((base % m) + m) % m;
  for (let e = exp; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
  }
  return result;
}

const invQ = (x: bigint): bigint => powMod(x, GRUMPKIN_Q - 2n, GRUMPKIN_Q);
const modQ = (x: bigint): bigint =>
  ((x % GRUMPKIN_Q) + GRUMPKIN_Q) % GRUMPKIN_Q;

const SCHNORR_DOMAIN =
  BigInt(keccak256(toUtf8Bytes("hisoka.frost.grumpkin"))) % GRUMPKIN_P;

async function challengeOf(
  R: GrumpkinPoint,
  AK: GrumpkinPoint,
  message: bigint,
): Promise<bigint> {
  return (
    await poseidon2Hash(
      [SCHNORR_DOMAIN, R.x, R.y, AK.x, AK.y, message].map((x) => new Fr(x)),
    )
  ).toBigInt();
}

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
      expect(e.label.startsWith("hisoka.howl.")).toBe(true);
    }
    for (const reserved of NOTE_FORMAT_TAGS) {
      expect(tagOf(reserved.label)).toBe(reserved.tag);
      expect(labels).not.toContain(reserved.label);
      expect(tags).not.toContain(reserved.tag);
    }
  });

  it("a KDF refuses a call with the wrong number of words", async () => {
    await expect(kdf(KEY_LABELS.ASK, [1n, 2n])).rejects.toThrow(
      /ASK absorbs 1 words, got 2/,
    );
    await expect(kdf(KEY_LABELS.DEPOSIT_EPH, [1n, 2n])).rejects.toThrow(
      /DEPOSIT_EPH absorbs 3 words, got 2/,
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
    expect(await addressNullifierKey(fvk, 1n)).toBe(GOLDEN.nk1);
    const a0 = await deriveAddress(gen, 0n);
    expect({ AK: a0.AK, NK: a0.NK, V: a0.V, owner: a0.owner }).toEqual(
      GOLDEN.address0,
    );
    expect((await deriveAddress(gen, 1n)).owner).toBe(GOLDEN.address1Owner);
    expect(await paymentTag(a0, FIRST_CONTACT_LANE, 0n)).toBe(
      GOLDEN.tagFirstContact,
    );
    expect(await paymentTag(a0, LANE, 0n)).toBe(GOLDEN.tagLane0);
    expect(await paymentTag(a0, LANE, 1n)).toBe(GOLDEN.tagLane1);
    const tx = await transactionSecrets(fvk, 0x1234n);
    expect(tx).toEqual({ out: GOLDEN.txOut, int: GOLDEN.txInt });
    expect(await paymentEphemeral(tx, 0n, a0)).toBe(GOLDEN.paymentEph);
    expect(await changeEphemeral(tx, 1n)).toBe(GOLDEN.changeEph);
    expect(await depositEphemeral(fvk, 0n, 0n)).toBe(GOLDEN.depositEph);
    const group = await deriveGroupViewing(GROUP_SECRET, mulBase(42n));
    expect({ nk: group.nk, v: group.v }).toEqual({
      nk: GOLDEN.groupNk,
      v: GOLDEN.groupV,
    });
  });

  it("the per-address nullifier witness is below P and opens the address server's NK_d.x", async () => {
    const { fvk, gen } = await fixtureAccount();
    let wrapped = 0;
    for (let d = 0n; d < 24n; d++) {
      const { rn } = await addressTweaks(fvk.dk, d);
      const witness = await addressNullifierKey(fvk, d);
      expect(witness < GRUMPKIN_P).toBe(true);
      const address = await deriveAddress(gen, d);
      expect(mulBase(witness).x).toBe(address.NK.x);
      if (fvk.nk + rn >= GRUMPKIN_Q) {
        wrapped++;
        expect(mulBase((fvk.nk + rn) % GRUMPKIN_P).x).not.toBe(address.NK.x);
      }
    }
    expect(wrapped).toBeGreaterThan(0);
  });

  it("a scalar in [P, Q) is proven by its negation, which shares the point's x", () => {
    for (const s of [GRUMPKIN_P, GRUMPKIN_P + 5n, GRUMPKIN_Q - 1n]) {
      const w = nullifierWitness(s);
      expect(w).toBe(GRUMPKIN_Q - s);
      expect(w < GRUMPKIN_P).toBe(true);
      expect(mulBase(w).x).toBe(mulBase(s).x);
      expect(mulBase(w).y).toBe(GRUMPKIN_P - mulBase(s).y);
    }
    expect(nullifierWitness(12345n)).toBe(12345n);
    expect(nullifierWitness(GRUMPKIN_Q + 7n)).toBe(7n);
    expect(() => nullifierWitness(GRUMPKIN_Q)).toThrow(/zero mod Q/);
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

  it("each key tier carries exactly its listed secrets", async () => {
    const { fvk, ivk, gen } = await fixtureAccount();
    expect(Object.keys(fvk).sort()).toEqual(
      ["AK", "dk", "int", "nk", "ovk", "v"].sort(),
    );
    expect(Object.keys(ivk).sort()).toEqual(
      ["AK", "NK", "V", "dk", "v"].sort(),
    );
    expect(Object.keys(gen).sort()).toEqual(["AK", "NK", "V", "dk"].sort());
    expect(Object.keys(await addressViewingKey(ivk, 0n)).sort()).toEqual([
      "address",
      "vd",
    ]);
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

  it("a device signature for address d verifies under the spend equation for the address's own AK_d", async () => {
    const { secrets, gen } = await fixtureAccount();
    for (const d of [0n, 3n]) {
      const sig = await deviceSign(secrets, d, 0x5eedn, 0x99n);
      expect(sig.AK).toEqual((await deriveAddress(gen, d)).AK);
      expect(sig.z < GRUMPKIN_P).toBe(true);
      const e = await challengeOf(sig.R, sig.AK, 0x5eedn);
      expect(await spendChallenge(sig.R, sig.AK, 0x5eedn)).toBe(e);
      expect(sub(mulBase(sig.z), mul(sig.AK, e))).toEqual(sig.R);
    }
  });

  it("device nonces never repeat across addresses, messages or randomness, so two responses never yield ask", async () => {
    const { secrets, gen } = await fixtureAccount();
    const m = 0x5eedn;
    const s0 = await deviceSign(secrets, 0n, m, 0n);
    const s1 = await deviceSign(secrets, 1n, m, 0n);
    expect(await deviceSign(secrets, 0n, m, 0n)).toEqual(s0);
    const rs = [
      s0.R.x,
      s1.R.x,
      (await deviceSign(secrets, 0n, m + 1n, 0n)).R.x,
      (await deviceSign(secrets, 0n, m, 1n)).R.x,
    ];
    expect(new Set(rs).size).toBe(rs.length);
    const ra0 = (await addressTweaks(gen.dk, 0n)).ra;
    const ra1 = (await addressTweaks(gen.dk, 1n)).ra;
    const e0 = await challengeOf(s0.R, s0.AK, m);
    const e1 = await challengeOf(s1.R, s1.AK, m);
    const candidate = modQ(
      (s0.z - s1.z - e0 * ra0 + e1 * ra1) * invQ(modQ(e0 - e1)),
    );
    expect(candidate).not.toBe(secrets.ask);

    const hostAK0 = s0.AK;
    const hostAK1 = add(s0.AK, mulBase(7n));
    const k = (await taggedHash(0n, [secrets.ask, m])) % GRUMPKIN_Q;
    const R = mulBase(k);
    const f0 = await challengeOf(R, hostAK0, m);
    const f1 = await challengeOf(R, hostAK1, m);
    const z0 = modQ(k + f0 * secrets.ask);
    const z1 = modQ(k + f1 * secrets.ask);
    expect(modQ((z0 - z1) * invQ(modQ(f0 - f1)))).toBe(secrets.ask);
  });

  it("a FROST response tweaked by e * ra_d verifies for AK_d, and a response in [P, Q) is refused", async () => {
    const { secrets, gen } = await fixtureAccount();
    const address = await deriveAddress(gen, 3n);
    const { ra } = await addressTweaks(gen.dk, 3n);
    const message = 0x5eedn;
    for (let attempt = 1n; ; attempt++) {
      const nonce = (0xabcdefn * attempt) % GRUMPKIN_Q;
      const R = mulBase(nonce);
      const e = await challengeOf(R, address.AK, message);
      const z = (nonce + e * secrets.ask) % GRUMPKIN_Q;
      const zd = tweakResponse(z, e, ra);
      if (zd === null) continue;
      expect(zd < GRUMPKIN_P).toBe(true);
      expect(sub(mulBase(zd), mul(address.AK, e))).toEqual(R);
      expect(equalPoints(sub(mulBase(z), mul(address.AK, e)), R)).toBe(false);
      break;
    }
    expect(tweakResponse(GRUMPKIN_Q - 1n, 1n, 0n)).toBeNull();
    expect(tweakResponse(GRUMPKIN_P, 0n, 0n)).toBeNull();
    expect(tweakResponse(GRUMPKIN_P - 1n, 0n, 0n)).toBe(GRUMPKIN_P - 1n);
  });

  it("transaction secrets are fixed by the first nullifier and differ across nullifiers and sides", async () => {
    const { fvk, gen } = await fixtureAccount();
    const payee = await deriveAddress(gen, 9n);
    const a = await transactionSecrets(fvk, 0x1234n);
    const again = await transactionSecrets(fvk, 0x1234n);
    const b = await transactionSecrets(fvk, 0x1235n);
    expect(again).toEqual(a);
    expect(b.out).not.toBe(a.out);
    expect(b.int).not.toBe(a.int);
    expect(a.out).not.toBe(a.int);
    const outputs = [
      await paymentEphemeral(a, 0n, payee),
      await paymentEphemeral(a, 1n, payee),
      await changeEphemeral(a, 0n),
      await changeEphemeral(a, 1n),
      await paymentEphemeral(b, 0n, payee),
    ];
    expect(new Set(outputs).size).toBe(outputs.length);
  });

  it("a payment rebuilt from the same first input to another payee gets another CEK; sent history recovers it from contacts", async () => {
    const { fvk } = await fixtureAccount();
    const payeeKey = async (root: bigint) =>
      addressGenerationKey(
        incomingViewingKey(fullViewingKeyOf(await deriveAccount(root, 0n))),
      );
    const bob = await deriveAddress(await payeeKey(SK_ROOT + 1n), 0n);
    const carol = await deriveAddress(await payeeKey(SK_ROOT + 2n), 0n);
    const compliance = mulBase(0xc0ffeen);
    const tx = await transactionSecrets(fvk, 0x1234n);
    const ephBob = await paymentEphemeral(tx, 0n, bob);
    const ephCarol = await paymentEphemeral(tx, 0n, carol);
    expect(ephCarol).not.toBe(ephBob);
    expect(mul(compliance, ephCarol).x).not.toBe(mul(compliance, ephBob).x);
    expect(await paymentEphemeral(tx, 0n, bob)).toBe(ephBob);
    const landed = mulBase(ephCarol).x;
    const found = await recoverPaymentEphemeral(tx, 0n, landed, [bob, carol]);
    expect(found?.eph).toBe(ephCarol);
    expect(found?.recipient).toEqual(carol);
    expect(await recoverPaymentEphemeral(tx, 0n, landed, [bob])).toBeNull();
  });

  it("group viewing secrets are bound to the group secret and key and apart from the personal account", async () => {
    const { fvk } = await fixtureAccount();
    const g1 = await deriveGroupViewing(GROUP_SECRET, mulBase(42n));
    const g2 = await deriveGroupViewing(GROUP_SECRET, mulBase(43n));
    const g3 = await deriveGroupViewing(GROUP_SECRET + 1n, mulBase(42n));
    const personal = [fvk.nk, fvk.v, fvk.dk, fvk.int, fvk.ovk];
    for (const g of [g1, g2, g3]) {
      for (const s of [g.nk, g.v, g.dk, g.int, g.ovk]) {
        expect(personal).not.toContain(s);
      }
    }
    expect(new Set([g1.v, g2.v, g3.v]).size).toBe(3);
    expect(new Set([g1.nk, g2.nk, g3.nk]).size).toBe(3);
    await expect(deriveGroupViewing(0n, mulBase(42n))).rejects.toThrow(
      /group secret derived to zero/,
    );
  });

  it("after a re-key the removed creator derives none of the new group's secrets", async () => {
    const oldSecret = newGroupSecret();
    const newSecret = newGroupSecret();
    for (const s of [oldSecret, newSecret]) {
      expect(s > 0n && s < GRUMPKIN_P).toBe(true);
    }
    expect(newSecret).not.toBe(oldSecret);
    const oldGpk = mulBase(42n);
    const newGpk = mulBase(43n);
    const fresh = await deriveGroupViewing(newSecret, newGpk);
    const reachable = [
      await deriveGroupViewing(oldSecret, newGpk),
      await deriveGroupViewing(oldSecret, oldGpk),
      (await deriveAccount(SK_ROOT, 0n)).viewing,
      (await deriveAccount(SK_ROOT, 1n)).viewing,
    ].flatMap((g) => [g.nk, g.v, g.dk, g.int, g.ovk]);
    for (const s of [fresh.nk, fresh.v, fresh.dk, fresh.int, fresh.ovk]) {
      expect(reachable).not.toContain(s);
    }
  });

  it("payment tags differ per payment, lane and address; the Janus check refuses a foreign owner", async () => {
    const { gen } = await fixtureAccount();
    const a0 = await deriveAddress(gen, 0n);
    const a1 = await deriveAddress(gen, 1n);
    const tags = [
      await paymentTag(a0, LANE, 0n),
      await paymentTag(a0, LANE, 1n),
      await paymentTag(a0, LANE + 1n, 0n),
      await paymentTag(a1, LANE, 0n),
      await paymentTag(a1, LANE, 1n),
      await paymentTag(a0, FIRST_CONTACT_LANE, 0n),
      a0.V.x,
      a1.V.x,
    ];
    expect(new Set(tags).size).toBe(tags.length);
    expect(() => assertNoteMatchesAddress(a0, a0.owner)).not.toThrow();
    expect(() => assertNoteMatchesAddress(a0, a1.owner)).toThrow(
      /carries another owner/,
    );
  });

  it("two payers on one published address share only the first-contact tag, and the window always covers it", async () => {
    const { gen } = await fixtureAccount();
    const published = await deriveAddress(gen, 0n);
    const laneA = LANE;
    const laneB = LANE + 0x51n;
    const firstContact = await paymentTag(published, FIRST_CONTACT_LANE, 0n);
    const laneTags: bigint[] = [];
    for (const lane of [laneA, laneB]) {
      for (let k = 0n; k < 3n; k++) {
        laneTags.push(await paymentTag(published, lane, k));
      }
    }
    expect(new Set(laneTags).size).toBe(laneTags.length);
    expect(laneTags).not.toContain(firstContact);

    const beforeB = await tagWindow(published, [{ lane: laneA, next: 5n }], 4n);
    expect(beforeB).toContain(firstContact);
    expect(beforeB).toContain(await paymentTag(published, laneA, 5n));
    expect(beforeB).toContain(await paymentTag(published, laneA, 8n));
    expect(beforeB).not.toContain(await paymentTag(published, laneA, 4n));
    expect(beforeB).toHaveLength(5);
    const afterB = await tagWindow(
      published,
      [
        { lane: laneA, next: 5n },
        { lane: laneB, next: 0n },
      ],
      4n,
    );
    expect(afterB).toContain(await paymentTag(published, laneB, 0n));
    await expect(
      tagWindow(published, [{ lane: FIRST_CONTACT_LANE, next: 0n }], 4n),
    ).rejects.toThrow(/first-contact lane/);
  });

  it("deposit ephemerals differ per device lane and per counter", async () => {
    const { fvk } = await fixtureAccount();
    const ephs = [
      await depositEphemeral(fvk, 0n, 0n),
      await depositEphemeral(fvk, 0n, 1n),
      await depositEphemeral(fvk, 1n, 0n),
      await depositEphemeral(fvk, 1n, 1n),
    ];
    expect(new Set(ephs).size).toBe(ephs.length);
  });
});
