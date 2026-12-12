import { AbiCoder, getAddress, keccak256, toUtf8Bytes } from "ethers";
import { FR_MODULUS } from "../note/grumpkin.js";
import type { RecoveryKeyUses } from "./account.js";
import {
  recoveryKeyOfRoot,
  WOTS_KEYS_PER_ADDRESS,
  wotsKeyPath,
  wotsKeyRoot,
  wotsPublicKey,
  wotsSign,
} from "./wots.js";

/**
 * A group's hash-only door. Each member holds one door key per group: a WOTS+ key set from its own seed
 * (`gds_i = H_GROUP_DOOR([sk_root, i, chainId, pool])`, `i` the copy key index the member joined the group under),
 * whose key root mod p is its door key `mk_i`. The group's recovery key commits to the threshold and every member's
 * door key, `rk_g = keccak(GROUP_ROOT, t, keccak(mk_0 || ... || mk_{n-1}))`, and each group address's rk is
 * `rk_d = keccak(GROUP_RECOVERY, rk_g, closed_d) mod p` under the address's salt `closed_d`. A payout binding needs `t`
 * members' signatures over one digest; it is stored under `rk_g`, so it serves every address of the group.
 * packages/evm-contracts/contracts/test/hash-exit/HashExitLib.sol recomputes each value here.
 */

export class GroupDoorError extends Error {
  constructor(message: string) {
    super(`group door: ${message}`);
    this.name = "GroupDoorError";
  }
}

/** The most members one group creation carries (GroupBoard.MAX_MEMBERS). */
export const MAX_GROUP_MEMBERS = 32;
/** The highest fee a binding may sign, in basis points (HashExitLib.MAX_FEE_BPS). */
export const MAX_DOOR_FEE_BPS = 500;

const GROUP_ROOT_DOMAIN = keccak256(toUtf8Bytes("hisoka.howl.exit.group.root"));
const GROUP_RECOVERY_DOMAIN = keccak256(
  toUtf8Bytes("hisoka.howl.exit.group.recovery"),
);
const GROUP_PAYOUT_DOMAIN = keccak256(
  toUtf8Bytes("hisoka.howl.exit.group.payout"),
);
const abi = AbiCoder.defaultAbiCoder();
const UINT256_MAX = (1n << 256n) - 1n;

/** What a group's creation posts about its door on one pool: every member acks it. */
export interface GroupDoor {
  readonly pool: string;
  readonly threshold: number;
  readonly doorKeys: readonly bigint[];
}

export function assertGroupDoor(door: GroupDoor): void {
  const n = door.doorKeys.length;
  if (n < 1 || n > MAX_GROUP_MEMBERS)
    throw new GroupDoorError(
      `a door carries ${n} member keys; a group has 1 to ${MAX_GROUP_MEMBERS} members`,
    );
  if (
    !Number.isInteger(door.threshold) ||
    door.threshold < 1 ||
    door.threshold > n
  )
    throw new GroupDoorError(`threshold ${door.threshold} is not in [1, ${n}]`);
  door.doorKeys.forEach((k, i) => {
    if (k <= 0n || k >= FR_MODULUS)
      throw new GroupDoorError(
        `member ${i}'s door key is zero or not a canonical field element`,
      );
    const first = door.doorKeys.indexOf(k);
    if (first !== i)
      throw new GroupDoorError(
        `members ${first} and ${i} carry one door key; it would count one member twice toward the threshold`,
      );
  });
  if (BigInt(getAddress(door.pool)) === 0n)
    throw new GroupDoorError("the door names the zero address as its pool");
}

/** `rk_g`: the threshold and the members' door keys in member order, a 256-bit word. */
export function groupDoorRoot(door: GroupDoor): bigint {
  assertGroupDoor(door);
  const keys = abi.encode(
    door.doorKeys.map(() => "uint256"),
    door.doorKeys,
  );
  return BigInt(
    keccak256(
      abi.encode(
        ["bytes32", "uint256", "bytes32"],
        [GROUP_ROOT_DOMAIN, BigInt(door.threshold), keccak256(keys)],
      ),
    ),
  );
}

/** `rk_d` of one group address: `rk_g` under the address's salt `closed`, reduced mod p. */
export function groupRecoveryKey(rkG: bigint, closed: bigint): bigint {
  if (rkG < 0n || rkG > UINT256_MAX)
    throw new GroupDoorError("rk_g is a 32-byte word");
  if (closed < 0n || closed >= FR_MODULUS)
    throw new GroupDoorError("an address salt is a canonical field element");
  return (
    BigInt(
      keccak256(
        abi.encode(
          ["bytes32", "uint256", "uint256"],
          [GROUP_RECOVERY_DOMAIN, rkG, closed],
        ),
      ),
    ) % FR_MODULUS
  );
}

/** The digest every signing member signs to bind `payout` at `feeBps` with one-time key `key` on pool `pool`. */
export function groupPayoutDigest(
  chainId: bigint,
  pool: string,
  rkG: bigint,
  payout: string,
  key: number,
  feeBps: number,
): bigint {
  if (!Number.isInteger(key) || key < 0 || key >= WOTS_KEYS_PER_ADDRESS)
    throw new GroupDoorError(
      `one-time key ${key} is outside 0..${WOTS_KEYS_PER_ADDRESS - 1}`,
    );
  if (!Number.isInteger(feeBps) || feeBps < 0 || feeBps > MAX_DOOR_FEE_BPS)
    throw new GroupDoorError(
      `fee ${feeBps} bps is outside 0..${MAX_DOOR_FEE_BPS}`,
    );
  if (BigInt(getAddress(payout)) === 0n)
    throw new GroupDoorError("a binding pays the zero address");
  return BigInt(
    keccak256(
      abi.encode(
        [
          "bytes32",
          "uint256",
          "address",
          "uint256",
          "address",
          "uint256",
          "uint256",
        ],
        [
          GROUP_PAYOUT_DOMAIN,
          chainId,
          getAddress(pool),
          rkG,
          getAddress(payout),
          BigInt(key),
          BigInt(feeBps),
        ],
      ),
    ),
  );
}

/** One member's signature in a group binding: `member` is its position in the door's keys. */
export interface GroupDoorSignature {
  readonly member: number;
  readonly pubSeed: bigint;
  readonly key: number;
  readonly keyPath: readonly [bigint, bigint];
  readonly words: readonly bigint[];
}

/**
 * One member's door key for one group on one pool. Derived from the member's seed by keyed hashes on its own label
 * (`SeedRoot.groupDoorKey`): no group secret, copy key or other Grumpkin scalar enters it, so a Grumpkin discrete
 * log reaches none of it.
 */
export class GroupDoorKey {
  readonly #seed: bigint;

  private constructor(
    seed: bigint,
    readonly index: bigint,
    readonly chainId: bigint,
    readonly pool: string,
    readonly pubSeed: bigint,
    readonly publicKeys: readonly bigint[],
    readonly doorKey: bigint,
  ) {
    this.#seed = seed;
  }

  /** From `gds = H_GROUP_DOOR([sk_root, index, chainId, pool])`; the public seed is `H_RECOVERY_SEED([gds])`, as an
   *  address's recovery key takes it. */
  static create(
    seed: bigint,
    pubSeed: bigint,
    index: bigint,
    chainId: bigint,
    pool: string,
  ): GroupDoorKey {
    const publicKeys = Array.from({ length: WOTS_KEYS_PER_ADDRESS }, (_, j) =>
      wotsPublicKey(seed, pubSeed, j),
    );
    const doorKey = recoveryKeyOfRoot(wotsKeyRoot(publicKeys));
    if (doorKey === 0n) throw new GroupDoorError("door key derived to zero");
    return new GroupDoorKey(
      seed,
      index,
      chainId,
      getAddress(pool),
      pubSeed,
      publicKeys,
      doorKey,
    );
  }

  /**
   * Signs the binding of `payout` at `feeBps` with one-time key `key` for the group `door` names. The digest comes
   * from the payout approved here, never from a caller. Each key signs one message in its life: `uses` records the
   * digest first and refuses a different one under the same key, while the same digest signs again after a lost
   * transaction.
   */
  async sign(
    door: GroupDoor,
    payout: string,
    key: number,
    feeBps: number,
    uses: RecoveryKeyUses,
  ): Promise<GroupDoorSignature> {
    if (getAddress(door.pool) !== this.pool)
      throw new GroupDoorError(
        `this door key serves pool ${this.pool}, the door names ${getAddress(door.pool)}`,
      );
    const member = door.doorKeys.indexOf(this.doorKey);
    if (member < 0)
      throw new GroupDoorError(
        "this member's door key is not among the door's keys; refuse to sign for a door it never acknowledged",
      );
    const digest = groupPayoutDigest(
      this.chainId,
      this.pool,
      groupDoorRoot(door),
      payout,
      key,
      feeBps,
    );
    const use = `group-door:${this.pool}:${this.chainId}:${this.index}:${this.doorKey}:${key}`;
    if ((await uses.claim(use, digest)) !== digest)
      throw new GroupDoorError(
        `one-time door key ${key} of group copy index ${this.index} already signed another binding; sign with the next unused key`,
      );
    return {
      member,
      pubSeed: this.pubSeed,
      key,
      keyPath: wotsKeyPath(this.publicKeys, key),
      words: wotsSign(this.#seed, this.pubSeed, key, digest),
    };
  }

  toJSON(): never {
    throw new GroupDoorError("refusing to serialise a door key's seed");
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return `GroupDoorKey <index ${this.index}, door key ${this.doorKey}>`;
  }
}
