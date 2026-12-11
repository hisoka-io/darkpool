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
  SCHNORR_NONCE_TAG,
  schnorrVerify,
} from "../note/grumpkin";
import { FROST_TAG, FROST_TAG_LABELS } from "../frost/ciphersuites/grumpkin";
import { DLEQ_NONCE_TAG, DLEQ_TAG } from "../threshold/decrypt";
import {
  accountNullifierScalar,
  accountOwner,
  authorityWord,
  keyOwner,
  recoveryWord,
} from "../note/note";
import { TAG_LABELS, TAG } from "../note/tags";
import { taggedHash } from "../note/sponge";
import { deriveAddress, InMemoryRecoveryKeyUses } from "../keys/account";
import {
  type AddressIndex,
  addressGenerationKey,
  addressNullifierScalar,
  addressTweaks,
  addressViewingKey,
  AddressMismatchError,
  assertNoteMatchesAddress,
  deriveGroupViewing,
  incomingViewingKey,
  KEY_LABELS,
  KeyTreeError,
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
import { TEST_POOL } from "./helpers/pool";
import { AbiCoder, id as ethersId, keccak256 as ethersKeccak } from "ethers";
import {
  recoveryKeyOfRoot,
  wotsKeyRoot,
  wotsPublicKey,
  wotsRecover,
} from "../keys/wots";

const ethersAbi = AbiCoder.defaultAbiCoder();

// SK_ROOT and every derived value below; the Noir keytree_parity crate pins the same values.
const SK_ROOT =
  0x0b1e55ed5eed0f4a110001c0ffee000000000000000000000000000000000001n;
const GROUP_SECRET =
  0x2b0b5ec2e7000000000000000000000000000000000000000000000000000007n;
const CHAIN = 1n;
const ACCOUNT_ID =
  0x0a11ce000000000000000000000000000000000000000000000000000000000dn;
const OTHER_ACCOUNT_ID = 0x0b0bn;

/** Key address `d` on `CHAIN`. */
const K = (d: bigint, chainId = CHAIN): AddressIndex => ({
  chainId,
  d,
  account: null,
});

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
  rn0: 0x0edb946b65ed0ccbc9f29803c008de4b43956737e37e3e02245c4dc6e8022c3fn,
  nk0: 0x238727f73cf6c5e884f92663028067110e23750c1ec5b8c425d3cd3c02c3665en,
  // Address 3 wraps past q: nk + rn_3 >= q, so its witness is nk + rn_3 - q.
  nk3: 0x0d61406aac5525155622727e6b7967df46da837325760198859628e4d6f5a695n,
  address0: {
    AK: {
      x: 0x0aa1c5c0ad60cf3adb4d7dd073ce7df76d6cb949c400ac820677524c53ce18dan,
      y: 0x1d5bda4f2256cc42e4c15fb4ee5f546fa98382aaa5a838f116d686cddd3a419fn,
    },
    nkX: 0x19bdbdd119707a806568cef4d38912a0be8b588fc815cd929851ea3ba3afe3c5n,
    viewX: 0x1db7a7fe8713a55a0298894061a2aded2c81388b98fb9b5b772a96dc1d65a278n,
    owner: 0x15c25b87a0540942ac44565de5d62133dbc5c974f6ea8174ea488c86833646a6n,
  },
  recovery0:
    0x2c80975994bf4b4a9cd1be9556df873b58cb696983f790f58fbc20ea5b4e5e72n,
  address3Owner:
    0x17795da011feb3f5ac658eea40d91b05aec82bb2b893de6db93198f8b6a0dd50n,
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
    // Tags the signers and the compliance decryption hold outside both registries.
    const outside: [string, bigint][] = [
      ["hisoka.howl.schnorr.nonce", SCHNORR_NONCE_TAG],
      ...(Object.keys(FROST_TAG) as (keyof typeof FROST_TAG)[]).map(
        (n): [string, bigint] => [FROST_TAG_LABELS[n], FROST_TAG[n]],
      ),
      ["hisoka.compliance.dleq", DLEQ_TAG],
      ["hisoka.compliance.dleq.nonce", DLEQ_NONCE_TAG],
    ];
    const every = [...tags, ...Object.values(TAG)];
    for (const [label, tag] of outside) {
      expect(tagOf(label)).toBe(tag);
      expect(labels).not.toContain(label);
      expect(every).not.toContain(tag);
    }
    expect(new Set(outside.map(([, t]) => t)).size).toBe(outside.length);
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
    expect((await addressTweaks(fvk.dk, K(0n))).rn).toBe(GOLDEN.rn0);
    expect(await addressNullifierScalar(fvk, K(0n))).toBe(GOLDEN.nk0);
    expect(await addressNullifierScalar(fvk, K(3n))).toBe(GOLDEN.nk3);
    const a0 = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    expect({
      AK: a0.address.authority,
      nkX: a0.address.nkX,
      viewX: a0.address.viewX,
      owner: a0.owner,
    }).toEqual(GOLDEN.address0);
    expect(a0.ownerTag).toBe(a0.address.recovery);
    expect(a0.owner).toBe(
      await keyOwner(a0.address.authority, a0.address.nkX, a0.ownerTag),
    );
    expect(
      (await deriveAddress(gen, spending.recovery(TEST_POOL), CHAIN, 3n)).owner,
    ).toBe(GOLDEN.address3Owner);
    const group = await deriveGroupViewing(GROUP_SECRET, await fixedBase(42n));
    expect({ nk: group.nk, v: group.v }).toEqual({
      nk: GOLDEN.groupNk,
      v: GOLDEN.groupV,
    });
    expect(spending.account).toBe(0n);
  });

  it("the per-address nullifier witness is below p and opens the address's NK_d.x, through the one witness rule", async () => {
    const { spending, fvk, gen } = await fixture();
    let wrapped = 0;
    for (let d = 0n; d < 24n; d++) {
      const { rn } = await addressTweaks(fvk.dk, K(d));
      const witness = await addressNullifierScalar(fvk, K(d));
      expect(witness).toBe(accountNullifierScalar(fvk.nk, rn));
      expect(witness < FR_MODULUS).toBe(true);
      const issued = await deriveAddress(
        gen,
        spending.recovery(TEST_POOL),
        CHAIN,
        d,
      );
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

  it("known limits of additive tweaks: dk with one address's v_d gives v, and dk with one spend witness w_d gives nk", async () => {
    const { spending, fvk, ivk, gen } = await fixture();
    // `dk` and the public points are what the address generation key holds; the incoming viewing key holds them too.
    const recover = async (scalar: bigint, r: bigint, base: AffinePoint) => {
      const found = [];
      for (const c of [modOrder(scalar - r), modOrder(-scalar - r)])
        if (samePoint(await mulBaseModOrder(c, "candidate"), base))
          found.push(c);
      return found;
    };
    for (const d of [3n, 5n]) {
      const issued = await deriveAddress(
        gen,
        spending.recovery(TEST_POOL),
        CHAIN,
        d,
      );
      const { rn, rv } = await addressTweaks(gen.dk, K(d));
      const { vd } = await addressViewingKey(ivk, issued);
      expect(await recover(vd, rv, gen.V)).toEqual([fvk.v]);
      const w = await addressNullifierScalar(fvk, K(d));
      expect(await recover(w, rn, gen.NK)).toEqual([fvk.nk]);
    }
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

  it("two addresses share no item: across indexes, forms, accounts and chains no point, handle, owner or difference of points repeats", async () => {
    const { spending, gen } = await fixture();
    const issued = [];
    for (let d = 0n; d < 4n; d++)
      for (const chain of [CHAIN, 10n]) {
        issued.push(
          await deriveAddress(gen, spending.recovery(TEST_POOL), chain, d),
        );
        issued.push(
          await deriveAddress(gen, spending.recovery(TEST_POOL), chain, d, {
            accountId: ACCOUNT_ID,
          }),
        );
        issued.push(
          await deriveAddress(gen, spending.recovery(TEST_POOL), chain, d, {
            accountId: OTHER_ACCOUNT_ID,
          }),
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

  it("the recovery word comes from the recovery root beside ask, per chain, pool, index and form", async () => {
    const { spending, gen } = await fixture();
    const root = await kdf(KEY_LABELS.ACCOUNT, [SK_ROOT, 0n]);
    const rsRoot = await kdf(KEY_LABELS.RECOVERY_ROOT, [root]);
    const OTHER_POOL = "0x00000000000000000000000000000000000000b2";
    const byHand = async (
      chainId: bigint,
      pool: string,
      d: bigint,
      accountId: bigint,
    ) => {
      const rs = await kdf(KEY_LABELS.DIV_RECOVERY, [
        rsRoot,
        chainId,
        BigInt(pool),
        d,
        accountId,
      ]);
      const pubSeed = await kdf(KEY_LABELS.RECOVERY_SEED, [rs]);
      const pks = [0, 1, 2, 3].map((j) => wotsPublicKey(rs, pubSeed, j));
      return recoveryWord(recoveryKeyOfRoot(wotsKeyRoot(pks)), 0n);
    };
    const word = async (pool: string, at: AddressIndex) =>
      (await spending.recoveryKey(pool, at)).word;
    const words = [
      await word(TEST_POOL, K(0n)),
      await word(TEST_POOL, { ...K(0n), chainId: 10n }),
      await word(TEST_POOL, { ...K(0n), account: { accountId: ACCOUNT_ID } }),
      await word(TEST_POOL, {
        chainId: 10n,
        d: 0n,
        account: { accountId: ACCOUNT_ID },
      }),
      await word(OTHER_POOL, K(0n)),
    ];
    expect(words[0]).toBe(GOLDEN.recovery0);
    expect(words).toEqual([
      await byHand(CHAIN, TEST_POOL, 0n, 0n),
      await byHand(10n, TEST_POOL, 0n, 0n),
      await byHand(CHAIN, TEST_POOL, 0n, ACCOUNT_ID),
      await byHand(10n, TEST_POOL, 0n, ACCOUNT_ID),
      await byHand(CHAIN, OTHER_POOL, 0n, 0n),
    ]);
    expect(new Set(words).size).toBe(5);
    expect(
      (await deriveAddress(gen, spending.recovery(TEST_POOL), CHAIN, 0n))
        .address.recovery,
    ).toBe(words[0]);
    const other = await SpendingKey.derive(SK_ROOT, 1n);
    expect((await other.recoveryKey(TEST_POOL, K(0n))).word).not.toBe(words[0]);
  });

  it("each of the four one-time keys signs a payout digest that recovers to the address's rk_d", async () => {
    const { spending } = await fixture();
    const at = K(3n);
    const key = await spending.recoveryKey(TEST_POOL, at);
    expect(key.publicKeys.length).toBe(4);
    expect(new Set(key.publicKeys).size).toBe(4);
    expect(key.word).toBe(await recoveryWord(key.rk, 0n));
    const digest = BigInt(ethersId("payout digest"));
    const uses = new InMemoryRecoveryKeyUses();
    for (const j of [0, 1, 2, 3]) {
      const sig = await spending.signRecovery(TEST_POOL, at, j, digest, uses);
      expect(sig.pubSeed).toBe(key.pubSeed);
      const pk = wotsRecover(sig.pubSeed, j, digest, sig.words);
      expect(pk).toBe(key.publicKeys[j]);
      const level1 = BigInt(
        ethersKeccak(
          ethersAbi.encode(
            ["uint256", "uint256"],
            j % 2 === 0 ? [pk, sig.keyPath[0]] : [sig.keyPath[0], pk],
          ),
        ),
      );
      const top = BigInt(
        ethersKeccak(
          ethersAbi.encode(
            ["uint256", "uint256"],
            j < 2 ? [level1, sig.keyPath[1]] : [sig.keyPath[1], level1],
          ),
        ),
      );
      expect(recoveryKeyOfRoot(top)).toBe(key.rk);
      expect(wotsRecover(sig.pubSeed, j, digest ^ 1n, sig.words)).not.toBe(pk);
    }
  });

  it("a one-time recovery key signs one message: the same again after a lost transaction, never a second", async () => {
    const { spending } = await fixture();
    const uses = new InMemoryRecoveryKeyUses();
    const digest = BigInt(ethersId("payout digest"));
    const OTHER_POOL = "0x00000000000000000000000000000000000000b2";
    const first = await spending.signRecovery(
      TEST_POOL,
      K(3n),
      0,
      digest,
      uses,
    );
    expect(
      await spending.signRecovery(TEST_POOL, K(3n), 0, digest, uses),
    ).toEqual(first);
    await expect(
      spending.signRecovery(TEST_POOL, K(3n), 0, digest ^ 1n, uses),
    ).rejects.toThrow(/key 0 of address 3 .* already signed another message/);
    await spending.signRecovery(TEST_POOL, K(3n), 1, digest ^ 1n, uses);
    await spending.signRecovery(TEST_POOL, K(4n), 0, digest ^ 1n, uses);
    await spending.signRecovery(OTHER_POOL, K(3n), 0, digest ^ 1n, uses);
    await spending.signRecovery(
      TEST_POOL,
      { ...K(3n), account: { accountId: ACCOUNT_ID } },
      0,
      digest ^ 1n,
      uses,
    );
    await expect(
      spending.signRecovery(TEST_POOL, K(3n), 4, digest, uses),
    ).rejects.toThrow(/outside 0..3/);
  });

  it("an account address commits to its handle and NK_d.x, with a per-address blind from dk", async () => {
    const { spending, gen } = await fixture();
    const a = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      3n,
      {
        accountId: ACCOUNT_ID,
      },
    );
    const k = await deriveAddress(gen, spending.recovery(TEST_POOL), CHAIN, 3n);
    expect(a.address.authority).not.toEqual(k.address.authority);
    expect(a.address.nkX).not.toBe(k.address.nkX);
    expect(a.address.viewX).not.toBe(k.address.viewX);
    expect(a.blind).toBe(
      await kdf(KEY_LABELS.DIV_BLIND, [gen.dk, CHAIN, 3n, ACCOUNT_ID]),
    );
    expect(a.address.handle).toBe(
      (
        await taggedHash(TAG.HANDLE, [new Fr(ACCOUNT_ID), new Fr(a.blind!)])
      ).toBigInt(),
    );
    expect(a.ownerTag).toBe(
      await authorityWord(a.address.authority, a.address.recovery),
    );
    expect(a.owner).toBe(
      await accountOwner(a.address.handle!, a.address.nkX, a.ownerTag),
    );
    expect(a.owner).not.toBe(k.owner);
  });

  it("each tier holds exactly its listed fields, and none holds ask, acc_secret or an account root", async () => {
    const { spending, fvk, ivk, gen } = await fixture();
    const issued = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      0n,
      {
        accountId: ACCOUNT_ID,
      },
    );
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
      modOrder(GOLDEN.ask + (await addressTweaks(fvk.dk, K(0n))).ra),
      modOrder(
        GOLDEN.ask +
          (
            await addressTweaks(fvk.dk, {
              chainId: CHAIN,
              d: 0n,
              account: { accountId: ACCOUNT_ID },
            })
          ).ra,
      ),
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
    const issued = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      2n,
    );
    const m = 0x5eedn;
    const sig = await spending.sign(m, { at: K(2n) });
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
    const { spending, ivk, gen } = await fixture();
    const i0 = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const i1 = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      1n,
    );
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
      const sig = await spending.sign(0x5eedn, { at: K(d), auxRand: 0x99n });
      const { ra } = await addressTweaks(gen.dk, K(d));
      expect(sig.AK).toEqual(
        (await deriveAddress(gen, spending.recovery(TEST_POOL), CHAIN, d))
          .address.authority,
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
    const s0 = await spending.sign(m, { at: K(0n), auxRand: 0n });
    const s1 = await spending.sign(m, { at: K(1n), auxRand: 0n });
    expect(await spending.sign(m, { at: K(0n), auxRand: 0n })).toEqual(s0);
    const rs = [
      s0.R.x,
      s1.R.x,
      (await spending.sign(m + 1n, { at: K(0n), auxRand: 0n })).R.x,
      (await spending.sign(m, { at: K(0n), auxRand: 1n })).R.x,
      (await spending.sign(m, { at: K(0n) })).R.x,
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
    const ra0 = (await addressTweaks(gen.dk, K(0n))).ra;
    const ra1 = (await addressTweaks(gen.dk, K(1n))).ra;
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
    const { spending, gen } = await fixture();
    const issued = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      3n,
    );
    const { ra } = await addressTweaks(gen.dk, K(3n));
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
    expect(tweakResponse(GRUMPKIN_ORDER - 1n, 0n, 1n)).toBeNull();
    expect(tweakResponse(FR_MODULUS, 0n, 1n)).toBeNull();
    expect(tweakResponse(0n, 0n, 1n)).toBeNull();
    expect(tweakResponse(FR_MODULUS - 1n, 0n, 1n)).toBe(FR_MODULUS - 1n);
  });

  it("never answers for a raw group key: a zero tweak is refused, so no request or posting is signed under it", () => {
    for (const ra of [0n, GRUMPKIN_ORDER, 2n * GRUMPKIN_ORDER])
      expect(() => tweakResponse(1n, 1n, ra)).toThrow(KeyTreeError);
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
    const { spending, gen } = await fixture();
    const a0 = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const a1 = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      1n,
    );
    expect(() => assertNoteMatchesAddress(a0, a0.owner)).not.toThrow();
    expect(() => assertNoteMatchesAddress(a0, a1.owner)).toThrow(
      AddressMismatchError,
    );
  });
});
