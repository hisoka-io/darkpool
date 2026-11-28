// Experimental: a two-chamber compliance key T = C + G. The compliance committee holds C, the guardian chamber holds
// G, each as a (t, n) Shamir sharing; every note's CEK is (eph * T).x, so the circuits take T where they take C today
// and neither chamber alone recovers a CEK. Each chamber's partials combine in the exponent (threshold/compliance.ts);
// the two results add. A chamber key is admitted only as the sum of its members' DKG constant terms, each with a
// Schnorr proof of knowledge bound to the member id and to a context naming the chamber and the epoch (FROST keygen
// round 1, Komlo and Goldberg, eprint 2020/852; proofs of possession against rogue keys, Ristenpart and Yilek,
// EUROCRYPT 2007). Membership changes keep the secret through verifiable secret redistribution (Desmedt and Jajodia
// 1997, "Redistributing secret shares to new access structures"; Wong, Wang and Wing 2002, "Verifiable secret
// redistribution for archive systems"): each old quorum member deals lambda_i * s_i to the new members under Feldman
// commitments, and commitment 0 must equal lambda_i * V_i, so no dealer can change the secret.

import {
  Point,
  IDENTITY,
  assertInSubgroup,
  inSubgroupNonId,
  isIdentity,
  modSub,
  pointAdd,
  pointEq,
  randScalar,
  scalarBaseMul,
  scalarMul,
} from "../../tss/bjj.js";
import { lagrangeAtZero, polyEval } from "../../tss/shamir.js";
import { feldmanCommit, feldmanVerifyShare } from "../../tss/vss.js";
import { provePoP, verifyPoP, type SchnorrPoP } from "../../tss/dkg.js";
import { poseidon2 } from "../../tss/hashToScalar.js";
import { combine, type Partial } from "../../threshold/compliance.js";

// keccak256("hisoka.chamber.ctx.v1") % BN254_Fr
export const CHAMBER_CONTEXT_DOMAIN =
  0x1a91d72f618a1440722eb0b90ce7552ed8c57e5ae64c9676823fb45fc433de30n;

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

/**
 * T = C + G; both halves must be prime-order and non-identity, C = G and C = -G are refused, and T must not be the
 * identity. Arithmetic cannot see any other relation between C and G; that the chambers have distinct members is
 * what `chamberKeyFromTranscript` records per member id.
 */
export function complianceKeyFromChambers(c: Point, g: Point): Point {
  assertInSubgroup(c, "committee key C");
  assertInSubgroup(g, "guardian key G");
  if (isIdentity(c) || isIdentity(g))
    throw new ChamberError("a chamber key is the identity");
  if (pointEq(c, g))
    throw new ChamberError("C = G: one chamber would hold the whole key");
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

export type ChamberRole = "committee" | "guardian";

export interface PossessionContext {
  role: ChamberRole;
  epoch: bigint;
  memberId: bigint;
}

export async function chamberContext(
  role: ChamberRole,
  epoch: bigint,
): Promise<bigint> {
  if (epoch < 0n || epoch >= 1n << 64n)
    throw new ChamberError(`epoch ${epoch} must fit in u64`);
  return poseidon2([
    CHAMBER_CONTEXT_DOMAIN,
    role === "committee" ? 1n : 2n,
    epoch,
  ]);
}

/** Proof of knowledge of log(secret * B8), bound to one chamber, epoch and member; `secret` is never logged. */
export async function provePossession(
  secret: bigint,
  ctx: PossessionContext,
): Promise<SchnorrPoP> {
  return provePoP(
    ctx.memberId,
    await chamberContext(ctx.role, ctx.epoch),
    secret,
    scalarBaseMul(secret),
  );
}

export async function verifyPossession(
  key: Point,
  ctx: PossessionContext,
  pop: SchnorrPoP,
): Promise<boolean> {
  if (!inSubgroupNonId(key) || !inSubgroupNonId(pop.R)) return false;
  return verifyPoP(
    ctx.memberId,
    await chamberContext(ctx.role, ctx.epoch),
    [key],
    pop,
  );
}

export interface MemberKeyEntry {
  memberId: bigint;
  /** The member's DKG constant-term commitment a_i0 * B8. */
  commitment: Point;
  pop: SchnorrPoP;
}

/**
 * A chamber key from its own DKG transcript: every member proves knowledge of its constant term under this chamber's
 * role and epoch, so a rogue term X - sum(others) and a proof replayed from the other chamber or epoch both fail.
 */
export async function chamberKeyFromTranscript(
  role: ChamberRole,
  epoch: bigint,
  entries: readonly MemberKeyEntry[],
): Promise<Point> {
  if (entries.length === 0)
    throw new ChamberError(`${role} transcript for epoch ${epoch} is empty`);
  assertDistinctIds(
    entries.map((e) => e.memberId),
    `${role} transcript`,
  );
  let key: Point = IDENTITY;
  for (const e of entries) {
    if (
      !(await verifyPossession(
        e.commitment,
        { role, epoch, memberId: e.memberId },
        e.pop,
      ))
    )
      throw new ChamberError(
        `${role} member ${e.memberId} has no valid proof of possession for epoch ${epoch}`,
      );
    key = pointAdd(key, e.commitment);
  }
  if (isIdentity(key))
    throw new ChamberError(`${role} key for epoch ${epoch} is the identity`);
  return key;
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
 * The old quorum's dealings, one per member, each checked against its weighted verification share. Dealings from
 * outside the quorum carry no standing and are dropped, so a stranger posting one cannot move any V'_j.
 */
function quorumDealings(
  dealings: readonly RedistributionDealing[],
  oldQuorum: readonly bigint[],
  oldVerificationShares: ReadonlyMap<bigint, Point>,
  newThreshold: number,
): RedistributionDealing[] {
  assertDistinctIds(oldQuorum, "old quorum");
  const byDealer = new Map<bigint, RedistributionDealing>();
  for (const d of dealings) {
    if (!oldQuorum.includes(d.from)) continue;
    if (byDealer.has(d.from))
      throw new ChamberError(`dealer ${d.from} dealt twice`);
    byDealer.set(d.from, d);
  }
  const out: RedistributionDealing[] = [];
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
    out.push(d);
  }
  return out;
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
  let share = 0n;
  for (const d of quorumDealings(
    dealings,
    oldQuorum,
    oldVerificationShares,
    newThreshold,
  )) {
    const i = d.from;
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

/** New verification share V'_j = sum over the old quorum's checked dealings of sum_k j^k * C_{i,k}; public. */
export function redistributedVerificationShare(
  id: bigint,
  dealings: readonly RedistributionDealing[],
  oldQuorum: readonly bigint[],
  oldVerificationShares: ReadonlyMap<bigint, Point>,
  newThreshold: number,
): Point {
  let acc: Point = IDENTITY;
  for (const d of quorumDealings(
    dealings,
    oldQuorum,
    oldVerificationShares,
    newThreshold,
  )) {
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
