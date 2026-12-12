import { describe, expect, it } from "vitest";
import { AbiCoder, getAddress, keccak256, Mnemonic } from "ethers";
import {
  assertGroupDoor,
  type GroupDoor,
  GroupDoorKey,
  groupDoorRoot,
  groupPayoutDigest,
  groupRecoveryKey,
  InMemoryRecoveryKeyUses,
  kdf,
  KEY_LABELS,
  recoveryKeyOfRoot,
  SeedRoot,
  wotsKeyRoot,
  wotsPublicKey,
  wotsRecover,
} from "../keys/index.js";
import { FR_MODULUS } from "../note/grumpkin.js";

// The same literals as HashExit.t.sol test_group_door_matches_the_wallet_known_answer: member 0's door key is the
// WOTS+ known answer's rk (skSeed 0x5eed01, pubSeed 0x5eed02, wots.test.ts).
const KAT = {
  doorKeys: [
    0x1ea42940befde0d9797808f520a6d3e9fbc0e11b0e249dccf513d0c40572ac46n,
    0x0b0bn,
    0x0c0cn,
  ],
  threshold: 2,
  rkG: 0x167e212a06219a3f32cfaa0415fb365e3268d499c7aa2fdd03bad5b253ab225dn,
  closed: 0x0a0an,
  rkD: 0x0b9e7ea45c0dd74e80384bada192768bac5b7dcb73d452b4c6c0f1831fca61ben,
  pool: "0x00000000000000000000000000000000000000F0",
  payout: "0x000000000000000000000000000000000000BEEF",
  chainId: 31337n,
  key: 1,
  feeBps: 30,
  digest: 0x952315e7417a39f1c554a46a9a0152794afcf0e1369b932cd1a966062a9e4ed1n,
};

const PHRASES = [
  "test test test test test test test test test test test junk",
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "legal winner thank year wave sausage worth useful legal winner thank yellow",
];
const POOL = getAddress("0x5fbdb2315678afecb367f032d93f642f64180aa3");
const OTHER_POOL = getAddress("0xe7f1725e7734ce288f8367e1bb143e90bb3f0512");
const CHAIN = 31337n;
const PAYOUT = getAddress("0x000000000000000000000000000000000000beef");

/** `sk_root` as SeedRoot.fromMnemonic computes it: the BIP-39 seed in 31-byte words under SEED_ROOT. */
async function rootOf(phrase: string): Promise<bigint> {
  const hex = Mnemonic.fromPhrase(phrase).computeSeed().slice(2);
  const words: bigint[] = [];
  for (let at = 0; at < hex.length; at += 62)
    words.push(BigInt(`0x${hex.slice(at, at + 62)}`));
  return kdf(KEY_LABELS.SEED_ROOT, words);
}

async function doorsOf(index = 0n, pool = POOL): Promise<GroupDoorKey[]> {
  const seeds = await Promise.all(PHRASES.map((p) => SeedRoot.fromMnemonic(p)));
  return Promise.all(
    seeds.map((s) =>
      s.groupDoorKey(index, CHAIN, pool, index === 0n ? null : index - 1n),
    ),
  );
}

describe("group door known answers", () => {
  it("reproduces the exit library's rk_g, rk_d and payout digest", () => {
    const door: GroupDoor = {
      pool: KAT.pool,
      threshold: KAT.threshold,
      doorKeys: KAT.doorKeys,
    };
    expect(groupDoorRoot(door)).toBe(KAT.rkG);
    expect(groupRecoveryKey(KAT.rkG, KAT.closed)).toBe(KAT.rkD);
    expect(
      groupPayoutDigest(
        KAT.chainId,
        KAT.pool,
        KAT.rkG,
        KAT.payout,
        KAT.key,
        KAT.feeBps,
      ),
    ).toBe(KAT.digest);
    expect(
      GroupDoorKey.create(0x5eed01n, 0x5eed02n, 0n, CHAIN, KAT.pool).doorKey,
    ).toBe(KAT.doorKeys[0]);
  });

  it("rk_g is the domain-tagged keccak over the threshold and the concatenated door keys", () => {
    const abi = AbiCoder.defaultAbiCoder();
    const inner = keccak256(
      abi.encode(
        KAT.doorKeys.map(() => "uint256"),
        KAT.doorKeys,
      ),
    );
    expect(inner).toBe(
      "0x27a35177fff8dae741b4d9443208c50da8c5217d15b729ca17841b7c010aa1db",
    );
    const reordered: GroupDoor = {
      pool: KAT.pool,
      threshold: KAT.threshold,
      doorKeys: [KAT.doorKeys[1], KAT.doorKeys[0], KAT.doorKeys[2]],
    };
    expect(groupDoorRoot(reordered)).not.toBe(KAT.rkG);
    expect(
      groupDoorRoot({ pool: KAT.pool, threshold: 1, doorKeys: KAT.doorKeys }),
    ).not.toBe(KAT.rkG);
  });
});

describe("a member's door key", () => {
  it("is a function of the member's sk_root, copy index, chain and pool alone", async () => {
    for (const phrase of PHRASES) {
      const seed = await SeedRoot.fromMnemonic(phrase);
      const root = await rootOf(phrase);
      expect((await seed.groupCopyKey(2n, null)).secret).toBe(
        await kdf(KEY_LABELS.GROUP_COPY, [root, 2n]),
      );
      const gds = await kdf(KEY_LABELS.GROUP_DOOR, [
        root,
        2n,
        CHAIN,
        BigInt(POOL),
      ]);
      const pubSeed = await kdf(KEY_LABELS.RECOVERY_SEED, [gds]);
      const pks = [0, 1, 2, 3].map((j) => wotsPublicKey(gds, pubSeed, j));
      const door = await seed.groupDoorKey(2n, CHAIN, POOL, null);
      expect(door.pubSeed).toBe(pubSeed);
      expect(door.publicKeys).toEqual(pks);
      expect(door.doorKey).toBe(recoveryKeyOfRoot(wotsKeyRoot(pks)));
    }
  });

  it("never comes from the group secret, a copy key or any other Grumpkin scalar of the member", async () => {
    const seed = await SeedRoot.fromMnemonic(PHRASES[0]);
    const root = await rootOf(PHRASES[0]);
    const door = await seed.groupDoorKey(0n, CHAIN, POOL, null);
    const copy = await seed.groupCopyKey(0n, null);
    const account = await seed.account(0n, null);
    const fvk = account.fullViewingKey;
    const grumpkin = [copy.secret, fvk.nk, fvk.v, fvk.dk, fvk.ovk, fvk.int];
    for (const scalar of grumpkin) {
      const asSeed = await kdf(KEY_LABELS.GROUP_DOOR, [
        scalar % FR_MODULUS,
        0n,
        CHAIN,
        BigInt(POOL),
      ]);
      expect(asSeed).not.toBe(
        await kdf(KEY_LABELS.GROUP_DOOR, [root, 0n, CHAIN, BigInt(POOL)]),
      );
      expect(
        GroupDoorKey.create(
          asSeed,
          await kdf(KEY_LABELS.RECOVERY_SEED, [asSeed]),
          0n,
          CHAIN,
          POOL,
        ).doorKey,
      ).not.toBe(door.doorKey);
    }
    // The key exists before any group does: two groups the member joins at one index carry the same door key, so
    // nothing of either group's secret enters it.
    expect((await seed.groupDoorKey(0n, CHAIN, POOL, null)).doorKey).toBe(
      door.doorKey,
    );
  });

  it("differs per copy index, chain and pool, and falls under the copy key's restore window", async () => {
    const seed = await SeedRoot.fromMnemonic(PHRASES[1]);
    const base = (await seed.groupDoorKey(0n, CHAIN, POOL, null)).doorKey;
    const others = [
      (await seed.groupDoorKey(1n, CHAIN, POOL, 0n)).doorKey,
      (await seed.groupDoorKey(0n, CHAIN + 1n, POOL, null)).doorKey,
      (await seed.groupDoorKey(0n, CHAIN, OTHER_POOL, null)).doorKey,
    ];
    expect(new Set([base, ...others]).size).toBe(4);
    await expect(seed.groupDoorKey(5n, CHAIN, POOL, null)).rejects.toThrow();
  });

  it("never serialises its seed", async () => {
    const door = (await doorsOf())[0];
    expect(() => JSON.stringify(door)).toThrow("refusing to serialise");
  });
});

describe("signing a group binding", () => {
  it("each member's signature recovers its own door key over the digest it derives from the payout", async () => {
    const doors = await doorsOf();
    const door: GroupDoor = {
      pool: POOL,
      threshold: 2,
      doorKeys: doors.map((d) => d.doorKey),
    };
    const digest = groupPayoutDigest(
      CHAIN,
      POOL,
      groupDoorRoot(door),
      PAYOUT,
      0,
      30,
    );
    for (const [m, d] of doors.entries()) {
      const sig = await d.sign(
        door,
        PAYOUT,
        0,
        30,
        new InMemoryRecoveryKeyUses(),
      );
      expect(sig.member).toBe(m);
      const pk = wotsRecover(sig.pubSeed, 0, digest, sig.words);
      expect(pk).toBe(d.publicKeys[0]);
      expect(sig.keyPath[0]).toBe(d.publicKeys[1]);
    }
  });

  it("refuses a door without its key, another pool, and a second binding under one key", async () => {
    const doors = await doorsOf();
    const door: GroupDoor = {
      pool: POOL,
      threshold: 2,
      doorKeys: doors.map((d) => d.doorKey),
    };
    const outsider = (await doorsOf(1n))[0];
    await expect(
      outsider.sign(door, PAYOUT, 0, 0, new InMemoryRecoveryKeyUses()),
    ).rejects.toThrow("not among the door's keys");
    await expect(
      doors[0].sign(
        { ...door, pool: OTHER_POOL },
        PAYOUT,
        0,
        0,
        new InMemoryRecoveryKeyUses(),
      ),
    ).rejects.toThrow("serves pool");
    const uses = new InMemoryRecoveryKeyUses();
    const first = await doors[1].sign(door, PAYOUT, 1, 0, uses);
    expect(await doors[1].sign(door, PAYOUT, 1, 0, uses)).toEqual(first);
    await expect(
      doors[1].sign(
        door,
        getAddress("0x000000000000000000000000000000000000dead"),
        1,
        0,
        uses,
      ),
    ).rejects.toThrow("already signed another binding");
    await expect(doors[1].sign(door, PAYOUT, 1, 10, uses)).rejects.toThrow(
      "already signed another binding",
    );
  });

  it("refuses a door that carries one member's key at two positions, and no member signs for it", async () => {
    const doors = await doorsOf();
    const [k0, , k2] = doors.map((d) => d.doorKey);
    const repeated: GroupDoor = {
      pool: POOL,
      threshold: 2,
      doorKeys: [k0, k0, k2],
    };
    expect(() => assertGroupDoor(repeated)).toThrow(
      "members 0 and 1 carry one door key",
    );
    expect(() => groupDoorRoot(repeated)).toThrow("carry one door key");
    for (const d of [doors[0], doors[2]])
      await expect(
        d.sign(repeated, PAYOUT, 0, 0, new InMemoryRecoveryKeyUses()),
      ).rejects.toThrow("carry one door key");
    expect(() =>
      assertGroupDoor({ pool: POOL, threshold: 2, doorKeys: [k2, k0, k2] }),
    ).toThrow("members 0 and 2 carry one door key");
  });

  it("refuses a malformed door and out-of-range terms", () => {
    const keys = [1n, 2n, 3n];
    for (const bad of [
      { pool: POOL, threshold: 0, doorKeys: keys },
      { pool: POOL, threshold: 4, doorKeys: keys },
      { pool: POOL, threshold: 1, doorKeys: [] },
      {
        pool: POOL,
        threshold: 1,
        doorKeys: Array.from({ length: 33 }, () => 1n),
      },
      { pool: POOL, threshold: 1, doorKeys: [0n] },
      { pool: POOL, threshold: 1, doorKeys: [FR_MODULUS] },
      {
        pool: "0x0000000000000000000000000000000000000000",
        threshold: 1,
        doorKeys: keys,
      },
    ])
      expect(() => assertGroupDoor(bad)).toThrow();
    const rkG = groupDoorRoot({ pool: POOL, threshold: 2, doorKeys: keys });
    expect(() => groupPayoutDigest(CHAIN, POOL, rkG, PAYOUT, 4, 0)).toThrow();
    expect(() => groupPayoutDigest(CHAIN, POOL, rkG, PAYOUT, 0, 501)).toThrow();
    expect(() =>
      groupPayoutDigest(
        CHAIN,
        POOL,
        rkG,
        "0x0000000000000000000000000000000000000000",
        0,
        0,
      ),
    ).toThrow();
    expect(() => groupRecoveryKey(rkG, FR_MODULUS)).toThrow();
  });
});
