import { describe, expect, it } from "vitest";
import { Grumpkin } from "@aztec/foundation/crypto";
import { Fr, GrumpkinScalar } from "@aztec/foundation/fields";
import {
  add,
  type AffinePoint,
  challenge,
  ecdhX,
  fixedBase,
  FR_MODULUS,
  GRUMPKIN_ORDER,
  mul,
  pointFromX,
  schnorrVerify,
} from "../note/grumpkin";
import { accountNullifierScalar, accountOwner, keyOwner } from "../note/note";
import { TAG_LABELS, TAG } from "../note/tags";
import { taggedHash } from "../note/sponge";
import {
  addressGenerationKey,
  addressNullifierScalar,
  addressTweaks,
  addressViewingKey,
  AddressMismatchError,
  assertNoteMatchesAddress,
  deriveAddress,
  deriveGroupViewing,
  incomingViewingKey,
  KEY_LABELS,
  kdf,
  modOrder,
  mulBaseModOrder,
  newGroupSecret,
  SpendingKey,
  subPoints,
  tagOf,
  tweakResponse,
  xOnlyScalar,
  samePoint,
} from "../keys";

// Pinned since the key tree's first prototype: SK_ROOT and every derived value below.
const SK_ROOT =
  0x0b1e55ed5eed0f4a110001c0ffee000000000000000000000000000000000001n;
const GROUP_SECRET =
  0x2b0b5ec2e7000000000000000000000000000000000000000000000000000007n;
const CHAIN = 1n;
const ACCOUNT_ID =
  0x0a11ce000000000000000000000000000000000000000000000000000000000dn;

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
    nkX: 0x17f8cce36c9fedef79beb1f7f7648bf4186a75ce54f7d26a7d3b37c2e6a67ae1n,
    viewX: 0x0907c93548ed54ec82ea512e005fe72c7929198936c5e8e648fa430263102e86n,
    owner: 0x03e9e07cb0755fc30813d45cf36912a706e9205f94743f342f1931bba1729b20n,
  },
  address1Owner:
    0x022e6fa659ae81ce7f1ac13dd6dad790f50e58e494979df871b4e1dcaf7fe52en,
  groupNk: 0x22ce469feefbf0cc6f1dfbaf616048b1b00c05673eb704febff18405b161ebban,
  groupV: 0x1ecfad3f4ed63c12c60e35483fa49ea4687ae380d62642062ecf08453d0864fan,
};

async function fixture() {
  const spending = await SpendingKey.derive(SK_ROOT, 0n);
  const fvk = spending.fullViewingKey;
  const ivk = await incomingViewingKey(fvk);
  return { spending, fvk, ivk, gen: addressGenerationKey(ivk) };
}

async function bbMulBase(k: bigint): Promise<AffinePoint> {
  const r = await new Grumpkin().mul(Grumpkin.generator, new GrumpkinScalar(k));
  return { x: r.x.toBigInt(), y: r.y.toBigInt() };
}

// Every bigint reachable from a value, so a tier test can show a secret is nowhere inside it.
function bigints(value: unknown): bigint[] {
  if (typeof value === "bigint") return [value];
  if (value === null || typeof value !== "object") return [];
  return Object.values(value).flatMap(bigints);
}

describe("key tree", () => {
  it("scalars mod q map to barretenberg's points, including those in [p, q)", async () => {
    for (const k of [
      1n,
      17n,
      FR_MODULUS - 1n,
      FR_MODULUS,
      FR_MODULUS + 5n,
      GRUMPKIN_ORDER - 1n,
      GOLDEN.ask,
    ]) {
      expect(await mulBaseModOrder(k, "k")).toEqual(await bbMulBase(k));
    }
    await expect(mulBaseModOrder(GRUMPKIN_ORDER, "k")).rejects.toThrow(
      /zero modulo the group order/,
    );
    expect(modOrder(-1n)).toBe(GRUMPKIN_ORDER - 1n);
  });

  it("label registry: every label, name and tag is distinct, non-zero and clear of the note format's tags", () => {
    const entries = Object.values(KEY_LABELS);
    expect(entries.map((e) => e.name)).toEqual(Object.keys(KEY_LABELS));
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
    for (const name of Object.keys(TAG) as (keyof typeof TAG)[]) {
      expect(tagOf(TAG_LABELS[name])).toBe(TAG[name]);
      expect(labels).not.toContain(TAG_LABELS[name]);
      expect(tags).not.toContain(TAG[name]);
    }
  });

  it("a KDF refuses the wrong number of words and a non-canonical word", async () => {
    await expect(kdf(KEY_LABELS.ASK, [1n, 2n])).rejects.toThrow(
      /ASK absorbs 1 words, got 2/,
    );
    await expect(kdf(KEY_LABELS.ASK, [FR_MODULUS])).rejects.toThrow(
      /not a canonical field element/,
    );
    expect(await kdf(KEY_LABELS.ASK, [1n])).toBe(
      (await taggedHash(KEY_LABELS.ASK.tag, [new Fr(1n)])).toBigInt(),
    );
  });

  it("golden vectors: account 0, its keys and its first addresses", async () => {
    const { spending, fvk, ivk, gen } = await fixture();
    expect(fvk.AK).toEqual(GOLDEN.AK);
    expect(fvk.AK).toEqual(await fixedBase(GOLDEN.ask));
    expect(fvk.nk).toBe(GOLDEN.nk);
    expect(fvk.v).toBe(GOLDEN.v);
    expect(fvk.dk).toBe(GOLDEN.dk);
    expect(fvk.int).toBe(GOLDEN.int);
    expect(fvk.ovk).toBe(GOLDEN.ovk);
    expect(ivk.NK).toEqual(GOLDEN.NK);
    expect(ivk.V).toEqual(GOLDEN.V);
    expect((await addressTweaks(fvk.dk, 0n)).rn).toBe(GOLDEN.rn0);
    expect(await addressNullifierScalar(fvk, 0n)).toBe(GOLDEN.nk0);
    expect(await addressNullifierScalar(fvk, 1n)).toBe(GOLDEN.nk1);
    const a0 = await deriveAddress(gen, CHAIN, 0n);
    expect({
      AK: a0.address.authority,
      nkX: a0.address.nkX,
      viewX: a0.address.viewX,
      owner: a0.owner,
    }).toEqual(GOLDEN.address0);
    expect(a0.owner).toBe(await keyOwner(a0.address.authority, a0.address.nkX));
    expect((await deriveAddress(gen, CHAIN, 1n)).owner).toBe(
      GOLDEN.address1Owner,
    );
    const group = await deriveGroupViewing(GROUP_SECRET, await fixedBase(42n));
    expect({ nk: group.nk, v: group.v }).toEqual({
      nk: GOLDEN.groupNk,
      v: GOLDEN.groupV,
    });
    expect(spending.account).toBe(0n);
  });

  it("the per-address nullifier witness is below p and opens the address's NK_d.x, through the one witness rule", async () => {
    const { fvk, gen } = await fixture();
    let wrapped = 0;
    for (let d = 0n; d < 24n; d++) {
      const { rn } = await addressTweaks(fvk.dk, d);
      const witness = await addressNullifierScalar(fvk, d);
      expect(witness).toBe(accountNullifierScalar(fvk.nk, rn));
      expect(witness < FR_MODULUS).toBe(true);
      const issued = await deriveAddress(gen, CHAIN, d);
      expect((await fixedBase(witness)).x).toBe(issued.address.nkX);
      if (fvk.nk + rn >= GRUMPKIN_ORDER) {
        wrapped++;
        expect((await fixedBase((fvk.nk + rn) % FR_MODULUS)).x).not.toBe(
          issued.address.nkX,
        );
      }
    }
    expect(wrapped).toBeGreaterThan(0);
  });

  it("a scalar in [p, q) is proven by its negation, which shares the point's x", async () => {
    for (const s of [FR_MODULUS, FR_MODULUS + 5n, GRUMPKIN_ORDER - 1n]) {
      const w = xOnlyScalar(s, "s");
      expect(w).toBe(GRUMPKIN_ORDER - s);
      expect(w < FR_MODULUS).toBe(true);
      const point = await mulBaseModOrder(s, "s");
      const proven = await fixedBase(w);
      expect(proven.x).toBe(point.x);
      expect(proven.y).toBe(FR_MODULUS - point.y);
    }
    expect(xOnlyScalar(12345n, "s")).toBe(12345n);
    expect(xOnlyScalar(GRUMPKIN_ORDER + 7n, "s")).toBe(7n);
    expect(() => xOnlyScalar(GRUMPKIN_ORDER, "s")).toThrow(/zero modulo/);
  });

  it("two addresses share no item: no point, handle, owner or difference of points repeats", async () => {
    const { gen } = await fixture();
    const issued = [];
    for (let d = 0n; d < 6n; d++) {
      issued.push(await deriveAddress(gen, CHAIN, d));
      issued.push(
        await deriveAddress(gen, CHAIN, d + 100n, { accountId: ACCOUNT_ID }),
      );
    }
    const items = issued.flatMap((i) => [
      i.address.authority.x,
      i.address.nkX,
      i.address.viewX,
      ...(i.address.handle === null ? [] : [i.address.handle]),
      ...(i.blind === null ? [] : [i.blind]),
    ]);
    expect(new Set(items).size).toBe(items.length);
    expect(new Set(issued.map((i) => i.owner)).size).toBe(issued.length);
    // From the address items alone, as a payer sees them: NK_d and V_d are known up to sign, so each difference is
    // compared as the pair of x values {x(P - Q), x(P + Q)}, which is the same for either sign of either point.
    const pts = await Promise.all(
      issued.map(async (i) => ({
        AK: i.address.authority,
        NK: await pointFromX(i.address.nkX),
        V: await pointFromX(i.address.viewX),
      })),
    );
    const xs = async (a: AffinePoint, b: AffinePoint) => [
      (await subPoints(a, b)).x,
      (await add(a, b)).x,
    ];
    const gaps = (await Promise.all(pts.map((p) => xs(p.AK, p.NK)))).flat();
    expect(new Set(gaps).size).toBe(gaps.length);
    for (let i = 1; i < pts.length; i++) {
      const dAK = (await subPoints(pts[i].AK, pts[0].AK)).x;
      const dNK = await xs(pts[i].NK, pts[0].NK);
      const dV = await xs(pts[i].V, pts[0].V);
      expect(dNK).not.toContain(dAK);
      expect(dV).not.toContain(dAK);
      expect(dV.filter((x) => dNK.includes(x))).toEqual([]);
    }
  });

  it("an account address commits to its handle and NK_d.x, with a per-address blind from dk", async () => {
    const { gen } = await fixture();
    const a = await deriveAddress(gen, CHAIN, 3n, { accountId: ACCOUNT_ID });
    const k = await deriveAddress(gen, CHAIN, 3n);
    expect(a.address.authority).toEqual(k.address.authority);
    expect(a.address.nkX).toBe(k.address.nkX);
    expect(a.blind).toBe(await kdf(KEY_LABELS.DIV_BLIND, [gen.dk, 3n]));
    expect(a.address.handle).toBe(
      (
        await taggedHash(TAG.HANDLE, [new Fr(ACCOUNT_ID), new Fr(a.blind!)])
      ).toBigInt(),
    );
    expect(a.owner).toBe(await accountOwner(a.address.handle!, a.address.nkX));
    expect(a.owner).not.toBe(k.owner);
  });

  it("each tier holds exactly its listed fields, and none holds ask, acc_secret or an account root", async () => {
    const { spending, fvk, ivk, gen } = await fixture();
    const issued = await deriveAddress(gen, CHAIN, 0n, {
      accountId: ACCOUNT_ID,
    });
    const avk = await addressViewingKey(ivk, issued);
    expect(Object.keys(fvk).sort()).toEqual(
      ["AK", "dk", "int", "nk", "ovk", "v"].sort(),
    );
    expect(Object.keys(ivk).sort()).toEqual(
      ["AK", "NK", "V", "dk", "v"].sort(),
    );
    expect(Object.keys(gen).sort()).toEqual(["AK", "NK", "V", "dk"].sort());
    expect(Object.keys(avk).sort()).toEqual(["address", "vd"]);
    const accountRoot = await kdf(KEY_LABELS.ACCOUNT, [SK_ROOT, 0n]);
    const forbidden = [
      SK_ROOT,
      accountRoot,
      GOLDEN.ask,
      modOrder(GOLDEN.ask + (await addressTweaks(fvk.dk, 0n)).ra),
      await spending.keystoreSecret(
        CHAIN,
        "0x00000000000000000000000000000000000000a1",
        0n,
      ),
    ];
    const reachable = [fvk, ivk, gen, avk, issued].flatMap(bigints);
    for (const secret of forbidden) expect(reachable).not.toContain(secret);
    expect(Object.keys(spending).sort()).toEqual(["account", "fullViewingKey"]);
    expect(bigints(structuredClone({ ...spending }))).not.toContain(GOLDEN.ask);
    expect(() => JSON.stringify(spending)).toThrow(/refusing to serialise/);
    expect(ivk).not.toHaveProperty("nk");
    expect(gen).not.toHaveProperty("v");
    expect(avk).not.toHaveProperty("dk");
  });

  it("no view tier can sign: only the spending key's signature verifies under AK_d", async () => {
    const { spending, fvk, ivk, gen } = await fixture();
    const issued = await deriveAddress(gen, CHAIN, 2n);
    const m = 0x5eedn;
    const sig = await spending.sign(m, { d: 2n });
    expect(
      await schnorrVerify(issued.address.authority, { r: sig.R, z: sig.z }, m),
    ).toBe(true);
    const avk = await addressViewingKey(ivk, issued);
    for (const candidate of [...bigints(fvk), ...bigints(avk)]) {
      if (candidate === 0n || candidate >= GRUMPKIN_ORDER) continue;
      const point = await mulBaseModOrder(candidate, "candidate");
      expect(samePoint(point, issued.address.authority)).toBe(false);
      expect(samePoint(point, fvk.AK)).toBe(false);
    }
  });

  it("an address viewing key opens its own address and no other, and refuses an address it did not issue", async () => {
    const { ivk, gen } = await fixture();
    const i0 = await deriveAddress(gen, CHAIN, 0n);
    const i1 = await deriveAddress(gen, CHAIN, 1n);
    const k0 = await addressViewingKey(ivk, i0);
    const k1 = await addressViewingKey(ivk, i1);
    expect((await fixedBase(k0.vd)).x).toBe(i0.address.viewX);
    expect((await fixedBase(k1.vd)).x).toBe(i1.address.viewX);
    const eph = 0x77n;
    const ephPub = await fixedBase(eph);
    const payer = await ecdhX(eph, await pointFromX(i0.address.viewX));
    expect(await ecdhX(k0.vd, ephPub)).toBe(payer);
    expect(await ecdhX(k1.vd, ephPub)).not.toBe(payer);
    await expect(addressViewingKey(ivk, { ...i0, d: 5n })).rejects.toThrow(
      /not issued by this incoming viewing key/,
    );
  });

  it("a signature for address d verifies under the spend equation for the address's own AK_d", async () => {
    const { spending, gen } = await fixture();
    for (const d of [0n, 3n]) {
      const sig = await spending.sign(0x5eedn, { d, auxRand: 0x99n });
      const { ra } = await addressTweaks(gen.dk, d);
      expect(sig.AK).toEqual(
        (await deriveAddress(gen, CHAIN, d)).address.authority,
      );
      expect(sig.AK).toEqual(await mulBaseModOrder(GOLDEN.ask + ra, "ask_d"));
      expect(sig.z > 0n && sig.z < FR_MODULUS).toBe(true);
      const e = await challenge(sig.R, sig.AK, 0x5eedn);
      expect(
        await subPoints(await fixedBase(sig.z), await mul(sig.AK, e)),
      ).toEqual(sig.R);
      expect(await schnorrVerify(sig.AK, { r: sig.R, z: sig.z }, 0x5eedn)).toBe(
        true,
      );
    }
    const base = await spending.sign(0x5eedn, { auxRand: 1n });
    expect(base.AK).toEqual(GOLDEN.AK);
  });

  it("nonces never repeat across addresses, messages or randomness, so two responses never yield ask", async () => {
    const { spending, gen } = await fixture();
    const m = 0x5eedn;
    const s0 = await spending.sign(m, { d: 0n, auxRand: 0n });
    const s1 = await spending.sign(m, { d: 1n, auxRand: 0n });
    expect(await spending.sign(m, { d: 0n, auxRand: 0n })).toEqual(s0);
    const rs = [
      s0.R.x,
      s1.R.x,
      (await spending.sign(m + 1n, { d: 0n, auxRand: 0n })).R.x,
      (await spending.sign(m, { d: 0n, auxRand: 1n })).R.x,
      (await spending.sign(m, { d: 0n })).R.x,
    ];
    expect(new Set(rs).size).toBe(rs.length);
    const inv = (x: bigint): bigint => {
      let result = 1n;
      let b = modOrder(x);
      for (let e = GRUMPKIN_ORDER - 2n; e > 0n; e >>= 1n) {
        if (e & 1n) result = (result * b) % GRUMPKIN_ORDER;
        b = (b * b) % GRUMPKIN_ORDER;
      }
      return result;
    };
    const ra0 = (await addressTweaks(gen.dk, 0n)).ra;
    const ra1 = (await addressTweaks(gen.dk, 1n)).ra;
    const e0 = await challenge(s0.R, s0.AK, m);
    const e1 = await challenge(s1.R, s1.AK, m);
    const candidate = modOrder(
      (s0.z - s1.z - e0 * ra0 + e1 * ra1) * inv(modOrder(e0 - e1)),
    );
    expect(candidate).not.toBe(GOLDEN.ask);

    // The composition the signer refuses: one nonce from (ask, m) answered under two caller-chosen keys.
    const hostAK0 = s0.AK;
    const hostAK1 = await add(s0.AK, await fixedBase(7n));
    const k = modOrder(
      (await taggedHash(0n, [new Fr(GOLDEN.ask), new Fr(m)])).toBigInt(),
    );
    const R = await fixedBase(k);
    const f0 = await challenge(R, hostAK0, m);
    const f1 = await challenge(R, hostAK1, m);
    const z0 = modOrder(k + f0 * GOLDEN.ask);
    const z1 = modOrder(k + f1 * GOLDEN.ask);
    expect(modOrder((z0 - z1) * inv(modOrder(f0 - f1)))).toBe(GOLDEN.ask);
  });

  it("a FROST response tweaked by e * ra_d verifies for AK_d, and a response outside (0, p) is refused", async () => {
    const { gen } = await fixture();
    const issued = await deriveAddress(gen, CHAIN, 3n);
    const { ra } = await addressTweaks(gen.dk, 3n);
    const message = 0x5eedn;
    for (let attempt = 1n; ; attempt++) {
      const nonce = (0xabcdefn * attempt) % FR_MODULUS;
      const R = await fixedBase(nonce);
      const e = await challenge(R, issued.address.authority, message);
      const z = modOrder(nonce + e * GOLDEN.ask);
      const zd = tweakResponse(z, e, ra);
      if (zd === null) continue;
      expect(
        await schnorrVerify(issued.address.authority, { r: R, z: zd }, message),
      ).toBe(true);
      if (z > 0n && z < FR_MODULUS)
        expect(
          await schnorrVerify(issued.address.authority, { r: R, z }, message),
        ).toBe(false);
      break;
    }
    expect(tweakResponse(GRUMPKIN_ORDER - 1n, 1n, 0n)).toBeNull();
    expect(tweakResponse(FR_MODULUS, 0n, 0n)).toBeNull();
    expect(tweakResponse(0n, 0n, 0n)).toBeNull();
    expect(tweakResponse(FR_MODULUS - 1n, 0n, 0n)).toBe(FR_MODULUS - 1n);
  });

  it("group viewing secrets are bound to the group secret and key and apart from every personal account", async () => {
    const { fvk } = await fixture();
    const g1 = await deriveGroupViewing(GROUP_SECRET, await fixedBase(42n));
    const g2 = await deriveGroupViewing(GROUP_SECRET, await fixedBase(43n));
    const g3 = await deriveGroupViewing(
      GROUP_SECRET + 1n,
      await fixedBase(42n),
    );
    const personal = [fvk.nk, fvk.v, fvk.dk, fvk.int, fvk.ovk];
    for (const g of [g1, g2, g3])
      for (const s of [g.nk, g.v, g.dk, g.int, g.ovk])
        expect(personal).not.toContain(s);
    expect(new Set([g1.v, g2.v, g3.v]).size).toBe(3);
    expect(new Set([g1.nk, g2.nk, g3.nk]).size).toBe(3);
    expect(g1.AK).toEqual(await fixedBase(42n));
    await expect(deriveGroupViewing(0n, await fixedBase(42n))).rejects.toThrow(
      /group secret derived to zero/,
    );
  });

  it("after a re-key the removed creator derives none of the new group's secrets", async () => {
    const oldSecret = newGroupSecret();
    const newSecret = newGroupSecret();
    for (const s of [oldSecret, newSecret])
      expect(s > 0n && s < FR_MODULUS).toBe(true);
    expect(newSecret).not.toBe(oldSecret);
    const oldGpk = await fixedBase(42n);
    const newGpk = await fixedBase(43n);
    const fresh = await deriveGroupViewing(newSecret, newGpk);
    const reachable = [
      await deriveGroupViewing(oldSecret, newGpk),
      await deriveGroupViewing(oldSecret, oldGpk),
      (await SpendingKey.derive(SK_ROOT, 0n)).fullViewingKey,
      (await SpendingKey.derive(SK_ROOT, 1n)).fullViewingKey,
    ].flatMap((g) => [g.nk, g.v, g.dk, g.int, g.ovk]);
    for (const s of [fresh.nk, fresh.v, fresh.dk, fresh.int, fresh.ovk])
      expect(reachable).not.toContain(s);
    const draws = Array.from({ length: 64 }, () => newGroupSecret());
    expect(new Set(draws).size).toBe(draws.length);
    expect(draws.some((d) => d >> 250n !== 0n)).toBe(true);
  });

  it("the Janus check refuses a note found under an address's tag with another address's owner", async () => {
    const { gen } = await fixture();
    const a0 = await deriveAddress(gen, CHAIN, 0n);
    const a1 = await deriveAddress(gen, CHAIN, 1n);
    expect(() => assertNoteMatchesAddress(a0, a0.owner)).not.toThrow();
    expect(() => assertNoteMatchesAddress(a0, a1.owner)).toThrow(
      AddressMismatchError,
    );
  });
});
