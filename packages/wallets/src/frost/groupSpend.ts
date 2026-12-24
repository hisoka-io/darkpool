// A group spends through the standard circuits as a key owner: its address d has the authority `AK_d = gpk + ra_d*G`
// and the nullifier scalar `nk_g + rn_d` from the group secret. The quorum signs with the challenge over `AK_d`; the
// coordinator adds `e * ra_d` to the aggregate, which turns it into a signature the circuit checks under `AK_d`.

import { getAddress } from "ethers";
import {
  type AddressIndex,
  type FullViewingKey,
  type IssuedAddress,
  addressGenerationKey,
  addressNullifierScalar,
  addressTweaks,
  deriveAddress,
  groupRecoveryWords,
  incomingViewingKey,
  tweakResponse,
} from "../keys/account.js";
import {
  type AffinePoint,
  type SchnorrSignature,
  FR_MODULUS,
  GRUMPKIN_ORDER,
  challenge,
  fixedBase,
  isValidKey,
  schnorrVerify,
} from "../note/grumpkin.js";
import { keyOwner } from "../note/note.js";
import { encodeMessage } from "./ciphersuites/grumpkin.js";
import type { Signature } from "./frost.js";
import { GroupError } from "./group.js";

/** What a quorum proves a spend of a note at one group address with. Public except `nk`. */
export interface GroupSpendKey {
  readonly at: AddressIndex;
  /** `AK_d`: the key the quorum's signature verifies under in the circuit. */
  readonly authority: AffinePoint;
  /** `ra_d`: the coordinator's tweak of the aggregate response. */
  readonly ra: bigint;
  /** `nk_g + rn_d mod q`: the nullifier scalar of every note at this address. */
  readonly nk: bigint;
  /** The group address's closed recovery word: the owner tag every spend of its notes passes. */
  readonly ownerTag: bigint;
  readonly owner: bigint;
}

/** The group's key address `d` on `chainId` for pool `pool`: what a payer pays and what the group's own change goes
 *  to. Its points and its closed word are derived for that pool, so one group has unrelated addresses on two pools. */
export async function groupAddress(
  viewing: FullViewingKey,
  chainId: bigint,
  pool: string,
  d: bigint,
): Promise<IssuedAddress> {
  return deriveAddress(
    addressGenerationKey(await incomingViewingKey(viewing)),
    groupRecoveryWords(viewing, pool),
    chainId,
    d,
  );
}

export async function groupSpendKey(
  viewing: FullViewingKey,
  pool: string,
  at: AddressIndex,
): Promise<GroupSpendKey> {
  if (at.account !== null)
    throw new GroupError(
      "MALFORMED",
      "a group spends as a key owner; an account address has no group spend key",
    );
  if (getAddress(at.pool) !== getAddress(pool))
    throw new GroupError(
      "MALFORMED",
      `group address ${at.d} is on pool ${at.pool}, the spend is on pool ${pool}`,
    );
  const { ra } = await addressTweaks(viewing.dk, at);
  const issued = await groupAddress(viewing, at.chainId, pool, at.d);
  const nk = await addressNullifierScalar(viewing, at);
  const owner = await keyOwner(
    issued.address.authority,
    issued.address.nkX,
    issued.address.recovery,
  );
  if (owner !== issued.owner)
    throw new GroupError(
      "VIEW_MISMATCH",
      `group address ${at.d} derives owner ${owner}, its issued owner is ${issued.owner}`,
    );
  if ((await fixedBase(nk)).x !== issued.address.nkX)
    throw new GroupError(
      "VIEW_MISMATCH",
      `group address ${at.d}: the nullifier scalar does not match the address's NK_d`,
    );
  return {
    at,
    authority: issued.address.authority,
    ra,
    nk,
    ownerTag: issued.address.recovery,
    owner,
  };
}

/** The 32-byte message each signer signs for spend message `m` (the quorum signs under `key.authority`). */
export function groupSpendSigningMessage(m: bigint): Uint8Array {
  if (m < 0n || m >= FR_MODULUS)
    throw new GroupError(
      "MALFORMED",
      "a spend message is not an element of Fr",
    );
  return encodeMessage(m);
}

/**
 * Coordinator: turns the quorum's aggregate over `key.authority` into the circuit's signature and checks it. Throws
 * `BAD_SIGNATURE` when it does not verify under `AK_d` (fewer than a quorum, a wrong share or a wrong message), and
 * `null` comes back only for a response that is zero mod the group order, which the circuit refuses: run a fresh
 * round.
 */
export async function groupSpendSignature(
  key: GroupSpendKey,
  m: bigint,
  aggregate: Signature<AffinePoint>,
): Promise<SchnorrSignature | null> {
  const { R, z } = aggregate;
  if (!isValidKey(R) || z < 0n || z >= GRUMPKIN_ORDER)
    throw new GroupError(
      "MALFORMED",
      "the aggregate's R is not a key of the prime-order subgroup or its z is not below the group order",
    );
  const zd = tweakResponse(z, await challenge(R, key.authority, m), key.ra);
  if (zd === null) return null;
  const signature = { r: R, z: zd };
  if (!(await schnorrVerify(key.authority, signature, m)))
    throw new GroupError(
      "BAD_SIGNATURE",
      `the quorum's signature does not verify under group address ${key.at.d}'s authority; refuse to prove`,
    );
  return signature;
}
