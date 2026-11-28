// Experimental: two-chamber escrow key T = C + G. A compliance committee holds C, a guardian chamber holds G, each
// as a (t, n) Shamir sharing; every note's CEK is (eph * T).x, so the circuits take T where they take C today and
// neither chamber alone recovers a CEK. Each chamber's partials combine in the exponent (threshold/compliance.ts);
// the two results add. Membership changes keep the secret through verifiable secret redistribution
// (Desmedt and Jajodia 1997, "Redistributing secret shares to new access structures"; Wong, Wang and Wing 2002,
// "Verifiable secret redistribution for archive systems"): each old quorum member deals lambda_i * s_i to the new
// members under Feldman commitments, and commitment 0 must equal lambda_i * V_i, so no dealer can change the secret.

import {
  Point,
  BASE8,
  IDENTITY,
  assertInSubgroup,
  isIdentity,
  modSub,
  pointAdd,
  pointEq,
  randScalar,
  scalarMul,
} from "../../tss/bjj.js";
import { lagrangeAtZero, polyEval } from "../../tss/shamir.js";
import { feldmanCommit, feldmanVerifyShare } from "../../tss/vss.js";
import { cpProve, cpVerify, type DleqProof } from "../../tss/chaumPedersen.js";
import { combine, type Partial } from "../../threshold/compliance.js";

export class ChamberError extends Error {
  constructor(message: string) {
    super(`two-chamber: ${message}`);
    this.name = "ChamberError";
  }
}

export interface Chamber {
  key: Point;
  threshold: number;
  verificationShares: ReadonlyMap<bigint, Point>;
}

export interface ChamberPartials {
  chamber: Chamber;
  partials: Partial[];
}

/** T = C + G; both halves must be prime-order, non-identity, and T itself must not be the identity. */
export function escrowKey(c: Point, g: Point): Point {
  assertInSubgroup(c, "committee key C");
  assertInSubgroup(g, "guardian key G");
  if (isIdentity(c) || isIdentity(g))
    throw new ChamberError("a chamber key is the identity");
  const t = pointAdd(c, g);
  if (isIdentity(t))
    throw new ChamberError("T = C + G is the identity (G = -C)");
  return t;
}

export async function twoChamberCek(
  ephPub: Point,
  committee: ChamberPartials,
  guardians: ChamberPartials,
): Promise<bigint> {
  const sc = await combine(
    ephPub,
    committee.partials,
    committee.chamber.verificationShares,
    committee.chamber.threshold,
  );
  const sg = await combine(
    ephPub,
    guardians.partials,
    guardians.chamber.verificationShares,
    guardians.chamber.threshold,
  );
  return pointAdd(sc, sg)[0];
}

/**
 * Proof of possession for a chamber key: a Chaum-Pedersen proof with base B8 on both sides is a Schnorr proof
 * of knowledge of log(key). In production the outgoing quorum produces it with a threshold signature; the rogue
 * key C' = X - G fails it because nobody knows log(C').
 */
export async function provePossession(secret: bigint): Promise<DleqProof> {
  return cpProve(secret, BASE8);
}

export async function verifyPossession(
  key: Point,
  pop: DleqProof,
): Promise<boolean> {
  if (!pointEq(pop.D, key)) return false;
  return cpVerify(key, BASE8, pop);
}

export interface RedistributionDealing {
  from: bigint;
  commitments: Point[];
  subShares: ReadonlyMap<bigint, bigint>;
}

function assertDistinctIds(ids: readonly bigint[], label: string): void {
  const seen = new Set<bigint>();
  for (const id of ids) {
    if (modSub(id) === 0n)
      throw new ChamberError(
        `${label}: identifier ${id} is zero mod the subgroup order`,
      );
    if (seen.has(id))
      throw new ChamberError(`${label}: duplicate identifier ${id}`);
    seen.add(id);
  }
}

/** One old quorum member's dealing. `share` is secret; never log it or the polynomial. */
export function redistributeDeal(
  from: bigint,
  share: bigint,
  oldQuorum: readonly bigint[],
  newIds: readonly bigint[],
  newThreshold: number,
): RedistributionDealing {
  assertDistinctIds(oldQuorum, "old quorum");
  assertDistinctIds(newIds, "new members");
  if (!oldQuorum.includes(from))
    throw new ChamberError(`dealer ${from} is not in the old quorum`);
  if (
    !Number.isInteger(newThreshold) ||
    newThreshold < 1 ||
    newThreshold > newIds.length
  )
    throw new ChamberError(
      `new threshold ${newThreshold} outside [1, ${newIds.length}]`,
    );
  const coeffs = [modSub(lagrangeAtZero(from, [...oldQuorum]) * share)];
  for (let k = 1; k < newThreshold; k++) coeffs.push(randScalar());
  const subShares = new Map<bigint, bigint>();
  for (const j of newIds) subShares.set(j, polyEval(coeffs, j));
  return { from, commitments: feldmanCommit(coeffs), subShares };
}

export interface RedistributedShare {
  id: bigint;
  share: bigint;
}

/**
 * New member `id` checks every dealing against the old verification shares and sums its sub-shares.
 * Fails closed on a missing dealer, a dealing that changes the secret, or a sub-share off its commitments.
 */
export function redistributeReceive(
  id: bigint,
  dealings: readonly RedistributionDealing[],
  oldQuorum: readonly bigint[],
  oldVerificationShares: ReadonlyMap<bigint, Point>,
  newThreshold: number,
): RedistributedShare {
  assertDistinctIds(oldQuorum, "old quorum");
  const byDealer = new Map<bigint, RedistributionDealing>();
  for (const d of dealings) {
    if (byDealer.has(d.from))
      throw new ChamberError(`dealer ${d.from} dealt twice`);
    byDealer.set(d.from, d);
  }
  let share = 0n;
  for (const i of oldQuorum) {
    const d = byDealer.get(i);
    if (d === undefined)
      throw new ChamberError(`dealing from old member ${i} is missing`);
    if (d.commitments.length !== newThreshold)
      throw new ChamberError(
        `dealer ${i} committed to degree ${d.commitments.length - 1}, need ${newThreshold - 1}`,
      );
    const vi = oldVerificationShares.get(i);
    if (vi === undefined)
      throw new ChamberError(`no verification share for old member ${i}`);
    if (
      !pointEq(
        d.commitments[0],
        scalarMul(lagrangeAtZero(i, [...oldQuorum]), vi),
      )
    )
      throw new ChamberError(
        `dealer ${i} dealt a value other than its weighted share`,
      );
    const s = d.subShares.get(id);
    if (s === undefined)
      throw new ChamberError(`dealer ${i} sent no sub-share to member ${id}`);
    if (!feldmanVerifyShare(id, s, d.commitments))
      throw new ChamberError(
        `sub-share from dealer ${i} to member ${id} fails its commitments`,
      );
    share = modSub(share + s);
  }
  return { id, share };
}

/** New verification share V'_j = sum over dealers of sum_k j^k * C_{i,k}; anyone can compute it. */
export function redistributedVerificationShare(
  id: bigint,
  dealings: readonly RedistributionDealing[],
): Point {
  let acc: Point = IDENTITY;
  for (const d of dealings) {
    let jpow = 1n;
    for (const c of d.commitments) {
      acc = pointAdd(acc, scalarMul(jpow, c));
      jpow = modSub(jpow * id);
    }
  }
  return acc;
}

/** Lagrange in the exponent over a quorum of verification shares; equals the chamber key iff the sharing holds. */
export function keyFromVerificationShares(
  shares: ReadonlyMap<bigint, Point>,
  quorum: readonly bigint[],
): Point {
  let acc: Point = IDENTITY;
  for (const i of quorum) {
    const v = shares.get(i);
    if (v === undefined)
      throw new ChamberError(`no verification share for member ${i}`);
    acc = pointAdd(acc, scalarMul(lagrangeAtZero(i, [...quorum]), v));
  }
  return acc;
}
