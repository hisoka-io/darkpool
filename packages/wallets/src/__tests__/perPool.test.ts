import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { getAddress } from "ethers";
import { fixedBase, GRUMPKIN_ORDER } from "../note/grumpkin";
import {
  addressAt,
  addressPoints,
  deriveAddress,
  groupRecoveryWords,
} from "../keys/account";
import {
  type AddressIndex,
  addressGenerationKey,
  addressNullifierScalar,
  addressTweaks,
  assertPayable,
  decodeAddress,
  decodeBech32m,
  depositEphemeral,
  deriveGroupViewing,
  encodeAddress,
  encodeBech32m,
  incomingViewingKey,
  kdf,
  KEY_LABELS,
  KeyLabelError,
  KeyTreeError,
  payeePostingEphemeral,
  poolWord,
  RecoveryWordTable,
  SeedRoot,
  SpendingKey,
  throwawayPayee,
} from "../keys";
import { groupAddress, groupSpendKey } from "../frost/groupSpend";
import {
  DepositLane,
  InMemoryDepositCounters,
  laneAfterSeedRestore,
  restoreAccount,
  restoreSeed,
} from "../state";
import { ownedNullifier } from "../tx/outputs";
import { LiveWallet, SimulatedPool } from "./helpers/pool";

interface PointHex {
  x: string;
  y: string;
}

interface AddressHex {
  AK: PointHex;
  nkX: string;
  viewX: string;
  owner: string;
  handle?: string;
  blind?: string;
  ownerTag?: string;
}

interface LaneEphemeral {
  pool: string;
  lane: number;
  counter: number;
  eph: string;
  ephX: string;
}

interface Vectors {
  skRoot: string;
  pool: string;
  otherPool: string;
  chainId: number;
  accountId: string;
  rn0: string;
  nk0: string;
  nk3: string;
  wrappedIndexes: number[];
  address0: AddressHex;
  recovery0: string;
  address3Owner: string;
  account0: AddressHex;
  otherPoolAddress0: AddressHex;
  otherPoolRecovery0: string;
  fourWordTweaks0: { ra: string; rn: string; rv: string };
  fourWordRecovery0: string;
  fourWordKeyAddress: string;
  keyAddress: string;
  depositEph: LaneEphemeral[];
  payeePostingEph: LaneEphemeral[];
  fourWordDepositEph: string;
  group: {
    secret: string;
    gpk: PointHex;
    recovery0: string;
    otherPoolRecovery0: string;
    address0: AddressHex;
    otherPoolAddress0: AddressHex;
  };
}

// Computed by the independent Python model, never by the code under test.
const V = JSON.parse(
  readFileSync(
    fileURLToPath(
      new URL("./vectors/addresses-per-pool.json", import.meta.url),
    ),
    "utf8",
  ),
) as Vectors;

const POOL = getAddress(V.pool);
const OTHER_POOL = getAddress(V.otherPool);
const CHAIN = BigInt(V.chainId);
const ACCOUNT_ID = BigInt(V.accountId);

const point = (p: PointHex) => ({ x: BigInt(p.x), y: BigInt(p.y) });

function expected(a: AddressHex) {
  return {
    AK: point(a.AK),
    nkX: BigInt(a.nkX),
    viewX: BigInt(a.viewX),
    owner: BigInt(a.owner),
    handle: a.handle === undefined ? null : BigInt(a.handle),
    blind: a.blind === undefined ? null : BigInt(a.blind),
  };
}

function shape(issued: Awaited<ReturnType<typeof deriveAddress>>) {
  return {
    AK: issued.address.authority,
    nkX: issued.address.nkX,
    viewX: issued.address.viewX,
    owner: issued.owner,
    handle: issued.address.handle,
    blind: issued.blind,
  };
}

async function fixture() {
  const spending = await SpendingKey.derive(BigInt(V.skRoot), 0n);
  const fvk = spending.fullViewingKey;
  const gen = addressGenerationKey(await incomingViewingKey(fvk));
  return { spending, fvk, gen };
}

const at = (pool: string, d = 0n): AddressIndex => ({
  chainId: CHAIN,
  pool,
  d,
  account: null,
});

describe("addresses and lane ephemerals per pool", () => {
  it("matches the model: key and account addresses, the witness scalars and the address string on one pool", async () => {
    const { spending, fvk, gen } = await fixture();
    const words = spending.recovery(POOL);
    const a0 = await deriveAddress(gen, words, CHAIN, 0n);
    expect(shape(a0)).toEqual(expected(V.address0));
    expect(a0.address.recovery).toBe(BigInt(V.recovery0));
    expect(a0.address.pool).toBe(POOL);
    expect((await addressTweaks(fvk.dk, at(POOL))).rn).toBe(BigInt(V.rn0));
    expect(await addressNullifierScalar(fvk, at(POOL))).toBe(BigInt(V.nk0));
    expect(await addressNullifierScalar(fvk, at(POOL, 3n))).toBe(BigInt(V.nk3));
    expect((await deriveAddress(gen, words, CHAIN, 3n)).owner).toBe(
      BigInt(V.address3Owner),
    );
    const account = await deriveAddress(gen, words, CHAIN, 0n, {
      accountId: ACCOUNT_ID,
    });
    expect(shape(account)).toEqual(expected(V.account0));
    expect(account.ownerTag).toBe(BigInt(V.account0.ownerTag!));
    const text = await encodeAddress(a0.address);
    expect(text).toBe(V.keyAddress);
    expect((await decodeAddress(text)).pool).toBe(POOL);
    const wrapped: number[] = [];
    for (let d = 0n; d < 24n; d++) {
      const { rn } = await addressTweaks(fvk.dk, at(POOL, d));
      if ((fvk.nk % GRUMPKIN_ORDER) + (rn % GRUMPKIN_ORDER) >= GRUMPKIN_ORDER)
        wrapped.push(Number(d));
    }
    expect(wrapped).toEqual(V.wrappedIndexes);
  });

  it("one index on two pools of one chain gives unrelated addresses, and neither repeats a word of the four-word form", async () => {
    const { spending, fvk, gen } = await fixture();
    const here = await deriveAddress(gen, spending.recovery(POOL), CHAIN, 0n);
    const there = await deriveAddress(
      gen,
      spending.recovery(OTHER_POOL),
      CHAIN,
      0n,
    );
    expect(shape(there)).toEqual(expected(V.otherPoolAddress0));
    expect(there.address.recovery).toBe(BigInt(V.otherPoolRecovery0));
    expect(there.address.pool).toBe(OTHER_POOL);
    const words = (i: typeof here) => [
      i.address.authority.x,
      i.address.authority.y,
      i.address.nkX,
      i.address.viewX,
      i.address.recovery,
      i.owner,
    ];
    expect(new Set([...words(here), ...words(there)]).size).toBe(12);
    const tweaks = [
      await addressTweaks(fvk.dk, at(POOL)),
      await addressTweaks(fvk.dk, at(OTHER_POOL)),
    ].flatMap((t) => [t.ra, t.rn, t.rv]);
    const fourWord = Object.values(V.fourWordTweaks0).map(BigInt);
    expect(new Set([...tweaks, ...fourWord]).size).toBe(9);
    expect(here.address.recovery).not.toBe(BigInt(V.fourWordRecovery0));
    for (const label of [
      KEY_LABELS.DIV_AK,
      KEY_LABELS.DIV_NK,
      KEY_LABELS.DIV_V,
      KEY_LABELS.DIV_BLIND,
      KEY_LABELS.GROUP_RECOVERY,
      KEY_LABELS.DEPOSIT_EPH,
      KEY_LABELS.PAYEE_POSTING_EPH,
    ]) {
      expect(label.arity).toBe(5);
      await expect(kdf(label, [fvk.dk, CHAIN, 0n, 0n])).rejects.toThrow(
        KeyLabelError,
      );
    }
    expect(await addressNullifierScalar(fvk, at(POOL))).not.toBe(
      await addressNullifierScalar(fvk, at(OTHER_POOL)),
    );
  });

  it("refuses the string of a four-word address by its version, so no payer pays a note no restore finds", async () => {
    await expect(decodeAddress(V.fourWordKeyAddress)).rejects.toMatchObject({
      reason: "VERSION",
      message: expect.stringMatching(/ask the payee for a new address/),
    });
    const { spending, gen } = await fixture();
    const a0 = await deriveAddress(gen, spending.recovery(POOL), CHAIN, 0n);
    const payload = decodeBech32m(await encodeAddress(a0.address)).payload;
    expect(payload[0]).toBe(2);
    const relabelled = Uint8Array.from(payload);
    relabelled[0] = 1;
    await expect(
      decodeAddress(encodeBech32m("hiso", relabelled)),
    ).rejects.toMatchObject({ reason: "VERSION" });
  });

  it("deposit and payee-posting ephemerals match the model on two pools, and none is the four-word ephemeral", async () => {
    const { fvk } = await fixture();
    const seen = new Set<bigint>([BigInt(V.fourWordDepositEph)]);
    for (const [vectors, derive] of [
      [V.depositEph, depositEphemeral],
      [V.payeePostingEph, payeePostingEphemeral],
    ] as const)
      for (const v of vectors) {
        const eph = await derive(
          fvk,
          CHAIN,
          v.pool,
          BigInt(v.lane),
          BigInt(v.counter),
        );
        expect(eph).toBe(BigInt(v.eph));
        expect((await fixedBase(eph)).x).toBe(BigInt(v.ephX));
        seen.add(eph);
      }
    expect(seen.size).toBe(V.depositEph.length + V.payeePostingEph.length + 1);
  });

  it("a group has unrelated addresses and closed words on two pools, as the model derives them", async () => {
    const viewing = await deriveGroupViewing(
      BigInt(V.group.secret),
      point(V.group.gpk),
    );
    const here = await groupAddress(viewing, CHAIN, POOL, 0n);
    const there = await groupAddress(viewing, CHAIN, OTHER_POOL, 0n);
    expect(shape(here)).toEqual(expected(V.group.address0));
    expect(shape(there)).toEqual(expected(V.group.otherPoolAddress0));
    expect(here.address.recovery).toBe(BigInt(V.group.recovery0));
    expect(there.address.recovery).toBe(BigInt(V.group.otherPoolRecovery0));
    const key = await groupSpendKey(viewing, POOL, at(POOL));
    expect(key.owner).toBe(here.owner);
    await expect(
      groupSpendKey(viewing, OTHER_POOL, at(POOL)),
    ).rejects.toMatchObject({ reason: "MALFORMED" });
    await expect(
      groupRecoveryWords(viewing, OTHER_POOL).recoveryWord(at(POOL)),
    ).rejects.toThrow(/is on pool .*, the recovery words are of pool/);
  });

  it("refuses a derivation with no pool, a malformed pool, or words of another pool", async () => {
    const { spending, fvk, gen } = await fixture();
    for (const bad of ["0x" + "00".repeat(20), "0x12", ""]) {
      expect(() => poolWord(bad)).toThrow(KeyLabelError);
      await expect(addressTweaks(fvk.dk, at(bad))).rejects.toThrow(
        KeyLabelError,
      );
      await expect(depositEphemeral(fvk, CHAIN, bad, 0n, 0n)).rejects.toThrow(
        KeyLabelError,
      );
      await expect(
        payeePostingEphemeral(fvk, CHAIN, bad, 0n, 0n),
      ).rejects.toThrow(KeyLabelError);
    }
    expect(poolWord(POOL.toLowerCase())).toBe(poolWord(POOL));
    const points = await addressPoints(gen, at(POOL));
    await expect(
      addressAt(points, spending.recovery(OTHER_POOL), at(POOL)),
    ).rejects.toThrow(KeyTreeError);
    const unchecked = {
      pool: OTHER_POOL,
      recoveryWord: () => Promise.resolve(1n),
    };
    await expect(addressAt(points, unchecked, at(POOL))).rejects.toThrow(
      /is on pool .*, the recovery words are of pool/,
    );
    await expect(throwawayPayee(CHAIN, "0x" + "00".repeat(20))).rejects.toThrow(
      KeyLabelError,
    );
    await expect(throwawayPayee(CHAIN, "0x12")).rejects.toThrow(KeyLabelError);
    await expect(spending.recoveryKey(OTHER_POOL, at(POOL))).rejects.toThrow(
      /is on pool .*, the recovery words are of pool/,
    );
    const table = await RecoveryWordTable.of(
      spending.recovery(POOL),
      { chainId: CHAIN, from: 0n, end: 2n, accounts: [] },
      { dk: fvk.dk },
    );
    expect(table.covers(at(POOL))).toBe(true);
    expect(table.covers(at(OTHER_POOL))).toBe(false);
    await expect(table.recoveryWord(at(OTHER_POOL))).rejects.toThrow(
      /no recovery word/,
    );
  });
});

const PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PAYER =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const LOCAL_CHAIN = 31337n;
const ASSET = 0xa11cen + LOCAL_CHAIN * (1n << 160n);
const COMPLIANCE = 0xc0ffeen;

describe("one phrase on two pools of one chain", () => {
  async function onPool(address: string) {
    const pool = await SimulatedPool.create(LOCAL_CHAIN, COMPLIANCE, address);
    const seed = await SeedRoot.fromMnemonic(PHRASE);
    const wallet = await LiveWallet.of(await seed.account(0n, null));
    const payer = await LiveWallet.of(
      await (await SeedRoot.fromMnemonic(PAYER)).account(0n, null),
    );
    const words = wallet.spending.recovery(address);
    const a0 = await deriveAddress(wallet.gen, words, LOCAL_CHAIN, 0n);
    const a1 = await deriveAddress(wallet.gen, words, LOCAL_CHAIN, 1n);
    const p0 = await deriveAddress(
      payer.gen,
      payer.spending.recovery(address),
      LOCAL_CHAIN,
      0n,
    );
    const first = await pool.deposit(wallet, a0, 0n, 100n, ASSET);
    await pool.deposit(wallet, a0, 0n, 50n, ASSET);
    const funded = await pool.deposit(payer, p0, 0n, 500n, ASSET);
    await pool.transfer(payer, funded, { wallet, to: a1 }, 70n, [0n, 0n]);
    return { pool, seed, wallet, a0, a1, first };
  }

  it("the public rows of the same actions share no word, with one compliance key on both pools", async () => {
    const here = await onPool(POOL);
    const there = await onPool(OTHER_POOL);
    const publicWords = (p: SimulatedPool) =>
      p
        .history()
        .actions.flatMap((a) => [
          ...a.nullifiers,
          ...(a.record ?? []),
          ...a.outputs.flatMap((o) => [
            o.leaf,
            o.ephX,
            ...("tag" in o ? [o.tag] : []),
            ...("cekWrap" in o ? [o.cekWrap] : []),
            ...o.ciphertext,
          ]),
        ]);
    const a = publicWords(here.pool);
    const b = publicWords(there.pool);
    expect(a.length).toBe(b.length);
    expect(a.filter((w) => b.includes(w))).toEqual([]);
    const ring = here.pool.ring();
    const nf = (s: typeof here) =>
      ownedNullifier(
        s.wallet.fvk,
        s.pool,
        s.first,
        ring.byX(s.first.note.cMintX),
      );
    expect(here.first.leafIndex).toBe(there.first.leafIndex);
    expect(await nf(here)).not.toBe(await nf(there));
    expect(here.first.note.psi).not.toBe(there.first.note.psi);
  });

  it("a restore from the phrase finds each pool's notes under that pool's derivation and nothing of the other pool's", async () => {
    const here = await onPool(POOL);
    const there = await onPool(OTHER_POOL);
    for (const side of [here, there]) {
      const [restored] = await restoreSeed(side.seed, side.pool.history());
      expect(restored.notes.map((n) => n.leafIndex).sort()).toEqual(
        [...side.wallet.notes.keys()].sort(),
      );
      expect(restored.heldApart).toEqual([]);
      expect(restored.depositLanes).toEqual([{ lane: 0n, highestCounter: 1n }]);
    }
    const crossed = { ...here.pool.history(), pool: OTHER_POOL };
    const [blind] = await restoreSeed(here.seed, crossed);
    expect(blind.notes).toEqual([]);
    expect(blind.depositLanes).toEqual([]);
    expect(() =>
      assertPayable(here.a0.address, LOCAL_CHAIN, OTHER_POOL, 0n),
    ).toThrow(/address is for pool/);
  });

  it("a restore finds the notes made before a wipe and the ones made after it, on the lane it resumes on", async () => {
    const { pool, seed, wallet, a0 } = await onPool(POOL);
    const before = await restoreAccount(wallet.spending, pool.history());
    const lane = laneAfterSeedRestore(before.depositLanes);
    expect(lane).toBe(1n);
    const restoredWallet = await LiveWallet.of(await seed.account(0n, null));
    restoredWallet.highestLane = 0n;
    expect(() =>
      DepositLane.open(new InMemoryDepositCounters(), lane, 0n),
    ).not.toThrow();
    const late = await pool.deposit(restoredWallet, a0, lane, 9n, ASSET);
    const [after] = await restoreSeed(seed, pool.history());
    const leaves = after.notes.map((n) => n.leafIndex);
    for (const n of before.notes) expect(leaves).toContain(n.leafIndex);
    expect(leaves).toContain(late.leafIndex);
    expect(after.notes).toHaveLength(before.notes.length + 1);
    expect(after.depositLanes).toEqual([
      { lane: 0n, highestCounter: 1n },
      { lane: 1n, highestCounter: 0n },
    ]);
  });
});
