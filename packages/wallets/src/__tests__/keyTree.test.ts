import { describe, expect, it } from "vitest";
import { jubjub } from "@noble/curves/jubjub";
import { Fr } from "../crypto/fields";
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
import {
  addressAuthority,
  addressPoints,
  deriveAddress,
  InMemoryRecoveryKeyUses,
} from "../keys/account";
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
  newRequestId,
  newSwapSalt,
  SpendingKey,
  subPoints,
  tagOf,
  tweakResponse,
  xOnlyScalar,
  samePoint,
} from "../keys";
import { TEST_POOL } from "./helpers/pool";
import { offSubgroup, ORDER_TWO } from "./helpers/torsion";
import { AbiCoder, id as ethersId, keccak256 as ethersKeccak } from "ethers";
import {
  recoveryKeyOfRoot,
  wotsKeyRoot,
  wotsPublicKey,
  wotsRecover,
} from "../keys/wots";

const ethersAbi = AbiCoder.defaultAbiCoder();

// SK_ROOT and every derived value below.
const SK_ROOT =
  0x0b1e55ed5eed0f4a110001c0ffee000000000000000000000000000000000001n;
const GROUP_SECRET =
  0x2b0b5ec2e7000000000000000000000000000000000000000000000000000007n;
const CHAIN = 1n;
const ACCOUNT_ID =
  0x0a11ce000000000000000000000000000000000000000000000000000000000dn;
const OTHER_ACCOUNT_ID = 0x0b0bn;

const OTHER_POOL = "0x00000000000000000000000000000000000000b2";

/** Key address `d` on `CHAIN` and `TEST_POOL`. */
const K = (d: bigint, chainId = CHAIN, pool = TEST_POOL): AddressIndex => ({
  chainId,
  pool,
  d,
  account: null,
});

const GOLDEN = {
  ask: 0x4af04a5d4a622f61d366332e6670bc225777f0532c30b31ed7843f9578b023e3n,
  nk: 0x2ea11c1be1f07e06ac61a1cc8db856933255f68be3b17c21b0f3d14a5e71542an,
  v: 0x2f30cb3979f4fd679db5cc3be642af94c31b5647ca45187e189e18fe4e740834n,
  dk: 0x1e2ec84800b3f9a33def7c254d74b036f01414a46364fdc072a94d5496b3b4d3n,
  int: 0x081824e6cbd6332e4ec4507d7e80eda9f9d9682aaaf6fd18041714023d608efan,
  ovk: 0x6e823a5029f1b17bba65f3b5ad7d1577537d3ed9a31b95fb15cd8480cd43215an,
  AK: {
    x: 0x123d31ad49094465d4d416873d808cecc5970b4fe6aa9c428960a1495aad1bfan,
    y: 0x1ca1d2ac034f229556d137a22b31249892672aaad60dbab78dfb2d5fde68a8e5n,
  },
  NK: {
    x: 0x14adad3b29a284664dfad35b48ac986711c832f6e0177908ab67759b1919bc20n,
    y: 0x2d4f1ab68db4ecb65aef1a615a0fa209b5db116015d6568bbe157653112147a0n,
  },
  V: {
    x: 0x2c91c4d42e12335e972d1bef3f5b23f119a81c2a183325c023cf12d7390498den,
    y: 0x3b899d2e25410a712ba0e35a1316b13ca2d12bc2eddd8ed9acbb666143c6c0ccn,
  },
  rn0: 0x33e893541e5687fb393ee29b4952b4024e94e29be018506ea100679cc5439a97n,
  nk0: 0x0b9771f1a110e80bbf352261cfd1a8919a7a15b0f719697f6e69e2ae19e9e277n,
  // The witness of an address is (nk + rn_d) mod q.
  nk3: 0x07ec3d93d40812ecd55552c9aa11074a42d3a90c669cebf7306f58aa4e8c1466n,
  address0: {
    AK: {
      x: 0x6eb1bf0259e42f689f34ea4a0b607dd8a7251e9f54519d0507055b9f935f850fn,
      y: 0x5953bed2fea99428b181c6c6c721ba02d683ea3486738693d06d29102fe13a02n,
    },
    nkX: 0x409aafd2dcd12a37f24dde7421803c8a4fecb486361a79698e63f3a6225b6c0cn,
    viewX: 0x017ea5fcee7f64062a41ca7eeea2566782f196b437c0d8425a0022af10e7c80dn,
    owner: 0x64d8b7224e030e31340a6c38fbc6b202376bd2b9f7a8368aa558340e0668e757n,
  },
  recovery0:
    0x653aa29efbed292708dc13c6d473034942a84d4b35671bc5d24858c8a313c02en,
  address3Owner:
    0x0c13e7de148128962716868ceb9f04586fb5a1a9282359b11ae4225d5e5542cdn,
  groupNk: 0x58a2a444d7314fd75b2d894b77128cbd08aca504743c6a0774ba0d6168b46256n,
  groupV: 0x727b06a135cbab320983f7ce622a8eaf1e78acc098d84c3fe640a73c1145e8fan,
};

async function fixture() {
  const spending = await SpendingKey.derive(SK_ROOT, 0n);
  const fvk = spending.fullViewingKey;
  const ivk = await incomingViewingKey(fvk);
  return { spending, fvk, ivk, gen: addressGenerationKey(ivk) };
}

function nobleMulBase(k: bigint): AffinePoint {
  const { x, y } = jubjub.ExtendedPoint.BASE.multiply(k).toAffine();
  return { x: y, y: x };
}

function nobleSumBase(a: bigint, b: bigint): AffinePoint {
  const base = jubjub.ExtendedPoint.BASE;
  const { x, y } = base
    .multiply(a % GRUMPKIN_ORDER)
    .add(base.multiply(b % GRUMPKIN_ORDER))
    .toAffine();
  return { x: y, y: x };
}

// Every bigint reachable from a value, so a tier test can show a secret is nowhere inside it.
function bigints(value: unknown): bigint[] {
  if (typeof value === "bigint") return [value];
  if (value === null || typeof value !== "object") return [];
  return Object.values(value).flatMap(bigints);
}

describe("key tree", () => {
  it("scalars reduce mod L onto the subgroup's points, including those at and above L", async () => {
    for (const k of [
      1n,
      17n,
      FR_MODULUS - 1n,
      FR_MODULUS,
      FR_MODULUS + 5n,
      GRUMPKIN_ORDER - 1n,
      GRUMPKIN_ORDER + 1n,
      GOLDEN.ask,
    ]) {
      expect(await mulBaseModOrder(k, "k")).toEqual(
        nobleMulBase(k % GRUMPKIN_ORDER),
      );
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

  it("the per-address nullifier witness is below q and its point is the address's NK_d, through the one witness rule", async () => {
    const { spending, fvk, gen } = await fixture();
    let pastR = 0;
    for (let d = 0n; d < 24n; d++) {
      const { rn } = await addressTweaks(fvk.dk, K(d));
      const witness = await addressNullifierScalar(fvk, K(d));
      expect(witness).toBe(accountNullifierScalar(fvk.nk, rn));
      expect(witness < GRUMPKIN_ORDER).toBe(true);
      const issued = await deriveAddress(
        gen,
        spending.recovery(TEST_POOL),
        CHAIN,
        d,
      );
      const nkD = nobleSumBase(fvk.nk, rn);
      expect(await fixedBase(witness)).toEqual(nkD);
      expect(nkD.x).toBe(issued.address.nkX);
      if (fvk.nk + rn >= FR_MODULUS) {
        pastR++;
        expect((await fixedBase((fvk.nk + rn) % FR_MODULUS)).x).not.toBe(
          issued.address.nkX,
        );
      }
    }
    expect(pastR).toBeGreaterThan(0);
  });

  it("derives no address from a base key outside the prime-order subgroup, or from the identity", async () => {
    const G = await fixedBase(1n);
    const at: AddressIndex = {
      chainId: 31337n,
      pool: TEST_POOL,
      d: 0n,
      account: null,
    };
    const good = { AK: G, NK: G, V: G, dk: 7n };
    await expect(addressPoints(good, at)).resolves.toBeDefined();
    for (const bad of [offSubgroup(G), ORDER_TWO, { x: 1n, y: 0n }]) {
      for (const field of ["AK", "NK", "V"] as const)
        await expect(
          addressPoints({ ...good, [field]: bad }, at),
        ).rejects.toThrow(/outside the prime-order subgroup|is the identity/);
      await expect(addressAuthority({ AK: bad, dk: 7n }, at)).rejects.toThrow(
        /outside the prime-order subgroup|is the identity/,
      );
    }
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
      expect(await recover(vd, rv, gen.V)).toEqual([modOrder(fvk.v)]);
      const w = await addressNullifierScalar(fvk, K(d));
      expect(await recover(w, rn, gen.NK)).toEqual([modOrder(fvk.nk)]);
    }
  });

  it("a scalar at or above L is proven by its residue, which is an element of Fr", async () => {
    for (const s of [GRUMPKIN_ORDER + 5n, FR_MODULUS - 1n, FR_MODULUS + 5n]) {
      const w = xOnlyScalar(s, "s");
      expect(w).toBe(s % GRUMPKIN_ORDER);
      expect(w < FR_MODULUS).toBe(true);
      expect(await fixedBase(w)).toEqual(await mulBaseModOrder(s, "s"));
    }
    expect(xOnlyScalar(12345n, "s")).toBe(12345n);
    expect(xOnlyScalar(GRUMPKIN_ORDER + 7n, "s")).toBe(7n);
    expect(() => xOnlyScalar(GRUMPKIN_ORDER, "s")).toThrow(/zero modulo/);
  });

  it("two addresses share no item: across indexes, forms, accounts, chains and pools no point, handle, owner or difference of points repeats", async () => {
    const { spending, gen } = await fixture();
    const issued = [];
    for (let d = 0n; d < 4n; d++)
      for (const [chain, pool] of [
        [CHAIN, TEST_POOL],
        [10n, TEST_POOL],
        [CHAIN, OTHER_POOL],
      ] as const) {
        const words = spending.recovery(pool);
        issued.push(await deriveAddress(gen, words, chain, d));
        issued.push(
          await deriveAddress(gen, words, chain, d, {
            accountId: ACCOUNT_ID,
          }),
        );
        issued.push(
          await deriveAddress(gen, words, chain, d, {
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
        pool: TEST_POOL,
        d: 0n,
        account: { accountId: ACCOUNT_ID },
      }),
      await word(OTHER_POOL, K(0n, CHAIN, OTHER_POOL)),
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
    await spending.signRecovery(
      OTHER_POOL,
      K(3n, CHAIN, OTHER_POOL),
      0,
      digest ^ 1n,
      uses,
    );
    await expect(
      spending.signRecovery(OTHER_POOL, K(3n), 0, digest ^ 1n, uses),
    ).rejects.toThrow(/is on pool .*, the recovery words are of pool/);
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
      await kdf(KEY_LABELS.DIV_BLIND, [
        gen.dk,
        CHAIN,
        BigInt(TEST_POOL),
        3n,
        ACCOUNT_ID,
      ]),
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
              pool: TEST_POOL,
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
      expect(sig.z > 0n && sig.z < GRUMPKIN_ORDER).toBe(true);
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
    expect(candidate).not.toBe(modOrder(GOLDEN.ask));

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
    expect(modOrder((z0 - z1) * inv(modOrder(f0 - f1)))).toBe(
      modOrder(GOLDEN.ask),
    );
  });

  it("a FROST response tweaked by e * ra_d verifies for AK_d, and a response that is zero mod q is refused", async () => {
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
    expect(tweakResponse(GRUMPKIN_ORDER - 1n, 1n, 1n)).toBeNull();
    expect(tweakResponse(2n * GRUMPKIN_ORDER - 6n, 2n, 3n)).toBeNull();
    expect(tweakResponse(0n, 0n, 1n)).toBeNull();
    expect(tweakResponse(GRUMPKIN_ORDER - 1n, 0n, 1n)).toBe(
      GRUMPKIN_ORDER - 1n,
    );
    expect(tweakResponse(GRUMPKIN_ORDER + 4n, 1n, 3n)).toBe(7n);
  });

  it("draws request ids, swap salts and group secrets across the whole field, never zero or out of range", () => {
    for (const draw of [newRequestId, newSwapSalt, newGroupSecret]) {
      const drawn = Array.from({ length: 64 }, () => draw());
      expect(drawn.every((v) => v > 0n && v < FR_MODULUS)).toBe(true);
      expect(drawn.some((v) => v >= 1n << 254n)).toBe(true);
    }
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
