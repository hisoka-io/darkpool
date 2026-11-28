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
  ask: 0x1332b9371f7a94e4b8cd3799dc4a669971f79f77fd1b7dbb3ddd65e6431c901dn,
  nk: 0x1484382dd5c7e7d0ea79458499a85626aa6e53c898858c07567e5d032c8c02bbn,
  v: 0x143f7cbf4481139c3298f1db7817727ecd21ab374adfa2217df57f11ed352ff0n,
  dk: 0x2104de1d5bf6f50716f3099c316dfa8c4e156ff05b2962b4d1ad4464dd57934bn,
  int: 0x09f88d806a7890d2da49ce56f93704f51536d0fbd1f4a448a4903833f1872883n,
  ovk: 0x05c21728de42a1fbaf6d230ef263e2f79faf1bc73ed8e8d37e33e29897ea68d3n,
  AK: {
    x: 0x25525222df42bfe66b4dd16e40b0e003e14446876cdef90810f074a7669da47an,
    y: 0x29e63f55919fe64a6a28bd19ec2df2698bf9f78fb6f0fce7f6d83d0e6cd4c164n,
  },
  NK: {
    x: 0x26583620244388f9c8b8023273b80f9c986824bcbd4c9b4ef0176f2b311ad171n,
    y: 0x194b7c3adb6e68ae65f09fdca2410d3ee60d6f660d69bedce4d604c2cd20ed4bn,
  },
  V: {
    x: 0x151ad23fbc466cdc108eef176b2969b107db3a74b7b502bb983763d74ec57f1dn,
    y: 0x045ed5962663c04260110b48687c1e0af27b50833fd129764cbeb76d847976dfn,
  },
  rn0: 0x1182c3cf81a4ffcff993e233de1d92fcb5287184ba22831e0383c2f7ed5989c1n,
  nk0: 0x2606fbfd576ce7a0e40d27b877c5e9235f96c54d52a80f255a021ffb19e58c7cn,
  nk1: 0x0fcd561afdb36d2cac2502b1b2cceaab3a306c76c8036d4392111e0e664864d6n,
  address0: {
    AK: {
      x: 0x280e617a621f91ba824860a1ded84f05e234ed6b8d252251a4cf9363ae895d0en,
      y: 0x20332156d5b369e9c72a1cdbde6a3ba70d0ca64d751895307bb9d54ae60ecc8dn,
    },
    NK: {
      x: 0x0a41e1a912c15a3795cf99867caf04a4033a84aaa391196f94091384f63e1856n,
      y: 0x0412f68c611f28de1471bd690d3c798d1d4d2f504215b95fad833e165d603839n,
    },
    V: {
      x: 0x08fb82833560ecf641a31eac118eaa322c24973f56f8aef3961414a4b6fd8f0fn,
      y: 0x17e4a02262e495d4205135a4f9ae63e50c067f8e2c964a66e0da1999d183bb9dn,
    },
    owner: 0x273f284012ccfbbebfea8f609ed90006cce23cb63984f5fd77450f56310ed953n,
  },
  address1Owner:
    0x1c6bf917fc1a5153a006652eca2e09857f262fba374eaf3e22cf3dcfde700f23n,
  tagFirstContact:
    0x28944fbfbb061c553d0f4633956405931f98fb8e76d769947207a0dd8118f05an,
  tagLane0: 0x28fb2f82ddc0c6ec36e82cd8ad0398ddf28d6d27320a0defa588e4020721e499n,
  tagLane1: 0x2eff3cdaa18636768a0d1739d9068ddd8398eaa072e94f6d684c7669a66fa1edn,
  txOut: 0x1ee3d2166bb6126659b8aca294c50ffa3ef5ce3ca3728f03c137b2893a8572fen,
  txInt: 0x0c20e88b008c1164dda2c04e5b379fc349a78a4d3c9a078013291cf2e759d413n,
  paymentEph:
    0x1def2785f2db5b3467e1313918553bd983808ee9a144c560a3d990dfd93282fcn,
  changeEph:
    0x1502b8f852c42dde73642a61731acdb6a6b0b21d2480abc0f2a17aa7b59b6bc6n,
  depositEph:
    0x0a882fa86d6dd4b59e3b70fb16145599e86b4a4c71555f36474015a51ec8d4f5n,
  groupNk: 0x1051100ab31313355eb080a706ed3d1eb1874e97784489d94127d9858e89c130n,
  groupV: 0x05b62173a08c2835776522423d324f8bafa8ea228bcbdd22fbaec1b59bb6b978n,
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
  BigInt(keccak256(toUtf8Bytes("hisoka.frost.grumpkin.v1"))) % GRUMPKIN_P;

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
