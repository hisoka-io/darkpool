// GJKR anti-bias DKG over BabyJubJub (Gennaro-Jarecki-Krawczyk-Rabin, J. Cryptology 2007).

import { unpackPoint } from "@zk-kit/baby-jubjub";
import {
  Point,
  BASE8,
  IDENTITY,
  scalarMul,
  scalarBaseMul,
  pointAdd,
  pointEq,
  isIdentity,
  assertInSubgroup,
  modSub,
  invSub,
  randScalar,
} from "./bjj.js";
import { polyEval } from "./shamir.js";
import { feldmanCommit, feldmanVerifyShare } from "./vss.js";
import { poseidon2 } from "./hashToScalar.js";
import { stringToFr } from "../crypto/fields.js";
import {
  DealerContribution,
  DkgResult,
  provePoP,
  verifyPoP,
  aggregate,
} from "./dkg.js";

const COFACTOR = 8n;

const H_SEED_DOMAIN = "hisoka.tss.pedersen.h";

const H_MAX_TRIES = 256n;

/** Nothing-up-my-sleeve H with discrete log wrt Base8 unknown to all parties; that is what hides the secret. */
async function deriveH(): Promise<Point> {
  const seed = (await stringToFr(H_SEED_DOMAIN)).toBigInt();
  for (let ctr = 0n; ctr < H_MAX_TRIES; ctr++) {
    const candidate = await poseidon2([seed, ctr]);
    const unpacked = unpackPoint(candidate);
    if (unpacked === null) continue;
    const h = scalarMul(COFACTOR, [unpacked[0], unpacked[1]]);
    if (isIdentity(h)) continue;
    if (pointEq(h, BASE8)) continue;
    assertInSubgroup(h, "H");
    return h;
  }
  throw new Error(
    "gjkr: failed to derive H within the try-and-increment bound",
  );
}

// Lazy, not module-load: a top-level await breaks the CJS build.
let hPromise: Promise<Point> | null = null;

export function getH(): Promise<Point> {
  if (hPromise === null) hPromise = deriveH();
  return hPromise;
}

export async function pedersenCommit(
  aCoeffs: bigint[],
  bCoeffs: bigint[],
): Promise<Point[]> {
  if (aCoeffs.length !== bCoeffs.length)
    throw new Error(
      `gjkr: Pedersen coefficient length mismatch (a=${aCoeffs.length}, b=${bCoeffs.length})`,
    );
  const h = await getH();
  return aCoeffs.map((a, k) =>
    pointAdd(scalarBaseMul(a), scalarMul(bCoeffs[k], h)),
  );
}

export async function pedersenVerifyShare(
  id: bigint,
  fShare: bigint,
  fPrimeShare: bigint,
  commitments: Point[],
): Promise<boolean> {
  const h = await getH();
  const lhs = pointAdd(scalarBaseMul(fShare), scalarMul(fPrimeShare, h));
  let rhs: Point = IDENTITY;
  let ipow = 1n;
  for (const com of commitments) {
    rhs = pointAdd(rhs, scalarMul(ipow, com));
    ipow = modSub(ipow * id);
  }
  return pointEq(lhs, rhs);
}

interface PedersenDealer {
  id: bigint;
  aCoeffs: bigint[];
  bCoeffs: bigint[];
  commitments: Point[];
  aShares: Map<bigint, bigint>;
  fPrimeShares: Map<bigint, bigint>;
}

async function contribute(
  id: bigint,
  participants: bigint[],
  t: number,
): Promise<PedersenDealer> {
  const aCoeffs: bigint[] = [];
  const bCoeffs: bigint[] = [];
  for (let k = 0; k < t; k++) {
    aCoeffs.push(randScalar());
    bCoeffs.push(randScalar());
  }
  const commitments = await pedersenCommit(aCoeffs, bCoeffs);
  const aShares = new Map<bigint, bigint>();
  const fPrimeShares = new Map<bigint, bigint>();
  for (const j of participants) {
    aShares.set(j, polyEval(aCoeffs, j));
    fPrimeShares.set(j, polyEval(bCoeffs, j));
  }
  return { id, aCoeffs, bCoeffs, commitments, aShares, fPrimeShares };
}

/** A dealer's two Pedersen-VSS evaluations at one member: f_i(j) and f'_i(j). */
export interface DualShare {
  f: bigint;
  fPrime: bigint;
}

/**
 * GJKR step 4(b): a member's complaint that dealer i's Feldman commitments do not match its share is valid only
 * when the share it publishes satisfies the Pedersen commitments and fails the Feldman ones. Anyone can check
 * this, so a member who files a false complaint cannot make the others reconstruct an honest dealer's secret.
 */
export async function isValidFeldmanComplaint(
  complainer: bigint,
  share: DualShare,
  pedersen: Point[],
  feldman: Point[],
): Promise<boolean> {
  if (feldman.length !== pedersen.length) return true;
  return (
    (await pedersenVerifyShare(complainer, share.f, share.fPrime, pedersen)) &&
    !feldmanVerifyShare(complainer, share.f, feldman)
  );
}

/**
 * GJKR step 4(c): recompute a faulty QUAL dealer's polynomial f_i from the members' revealed shares. Only reveals
 * that satisfy the dealer's Pedersen commitments count, so a member revealing a wrong share cannot steer the result.
 */
export async function reconstructDealerPolynomial(
  revealed: ReadonlyMap<bigint, DualShare>,
  pedersen: Point[],
  t: number,
): Promise<bigint[]> {
  const points: [bigint, bigint][] = [];
  for (const [j, s] of revealed) {
    if (points.length === t) break;
    if (await pedersenVerifyShare(j, s.f, s.fPrime, pedersen))
      points.push([j, s.f]);
  }
  if (points.length < t)
    throw new Error(
      `gjkr: reconstruction needs ${t} Pedersen-valid reveals, got ${points.length}`,
    );
  return interpolateCoefficients(points);
}

// Lagrange basis expanded into monomial coefficients, mod the BabyJubJub subgroup order.
function interpolateCoefficients(points: [bigint, bigint][]): bigint[] {
  const coeffs: bigint[] = new Array<bigint>(points.length).fill(0n);
  for (const [xi, yi] of points) {
    let basis: bigint[] = [1n];
    let den = 1n;
    for (const [xj] of points) {
      if (xj === xi) continue;
      const next: bigint[] = new Array<bigint>(basis.length + 1).fill(0n);
      for (let k = 0; k < basis.length; k++) {
        next[k] = modSub(next[k] - xj * basis[k]);
        next[k + 1] = modSub(next[k + 1] + basis[k]);
      }
      basis = next;
      den = modSub(den * (xi - xj));
    }
    const scale = modSub(yi * invSub(den));
    for (let k = 0; k < basis.length; k++)
      coeffs[k] = modSub(coeffs[k] + basis[k] * scale);
  }
  return coeffs;
}

export interface GjkrResult extends DkgResult {
  /** Dealers removed in phase 1: at least t complaints, or an answer that fails their Pedersen commitments. */
  disqualified: bigint[];
  /** QUAL dealers whose secret f_i(0) the others reconstructed in the clear after a valid phase-2 complaint. */
  reconstructed: ReadonlyMap<bigint, bigint>;
}

export interface GjkrFaults {
  /** Deal one member a wrong share and stand by it when that member complains. */
  badShareDealers?: Set<bigint>;
  /** Publish a wrong A_0 in phase 2, which its proof of possession then fails. */
  badFeldmanDealers?: Set<bigint>;
  /** Publish a wrong top Feldman coefficient A_{t-1} with a correct A_0, so only the members' complaints catch it. */
  badFeldmanTailDealers?: Set<bigint>;
  /** Complain against every other dealer in both phases, whatever the shares received. */
  falseComplainers?: Set<bigint>;
}

/**
 * Single-process GJKR driver (Gennaro, Jarecki, Krawczyk, Rabin, "Secure Distributed Key Generation for
 * Discrete-Log Based Cryptosystems", J. Cryptology 20(1), 2007, protocol New-DKG): phase 1 fixes QUAL over
 * hiding Pedersen commitments with a complaint-and-answer round; phase 2 extracts the public key over Feldman
 * commitments, and a QUAL dealer that cheats there is reconstructed, never allowed to abort the run.
 */
export async function runGjkrDkg(
  n: number,
  t: number,
  context: bigint,
  faults?: GjkrFaults,
): Promise<GjkrResult> {
  const participants: bigint[] = [];
  for (let i = 1; i <= n; i++) participants.push(BigInt(i));
  const falseComplainers = faults?.falseComplainers ?? new Set<bigint>();

  const dealers: PedersenDealer[] = [];
  for (const id of participants) {
    const dealer = await contribute(id, participants, t);
    if (faults?.badShareDealers?.has(id)) {
      const victim = participants.find((p) => p !== id) ?? id;
      const corrupted = (dealer.aShares.get(victim) ?? 0n) + 1n;
      dealer.aShares.set(victim, modSub(corrupted));
    }
    dealers.push(dealer);
  }

  // held.get(i).get(j): the dual share member j holds from dealer i after phase 1.
  const held = new Map<bigint, Map<bigint, DualShare>>();
  const qual: PedersenDealer[] = [];
  const disqualified: bigint[] = [];
  for (const dealer of dealers) {
    const shares = new Map<bigint, DualShare>();
    for (const j of participants) {
      const f = dealer.aShares.get(j);
      const fPrime = dealer.fPrimeShares.get(j);
      if (f !== undefined && fPrime !== undefined) shares.set(j, { f, fPrime });
    }
    const complainers: bigint[] = [];
    for (const j of participants) {
      if (j === dealer.id) continue;
      const s = shares.get(j);
      const valid =
        s !== undefined &&
        (await pedersenVerifyShare(j, s.f, s.fPrime, dealer.commitments));
      if (!valid || falseComplainers.has(j)) complainers.push(j);
    }
    // Step 1(c)-(d): the dealer answers each complaint in public with what it dealt; a member whose answer
    // verifies holds it, and only t or more complaints, or a failing answer, remove the dealer.
    let answersHold = true;
    for (const j of complainers) {
      const answer = shares.get(j);
      if (
        answer === undefined ||
        !(await pedersenVerifyShare(
          j,
          answer.f,
          answer.fPrime,
          dealer.commitments,
        ))
      ) {
        answersHold = false;
        break;
      }
    }
    if (complainers.length >= t || !answersHold) {
      disqualified.push(dealer.id);
      continue;
    }
    qual.push(dealer);
    held.set(dealer.id, shares);
  }
  if (qual.length === 0) throw new Error("gjkr: no qualified dealers");

  const reconstructed = new Map<bigint, bigint>();
  const qualContributions: DealerContribution[] = [];
  for (const dealer of qual) {
    const shares = held.get(dealer.id) ?? new Map<bigint, DualShare>();
    let feldman = feldmanCommit(dealer.aCoeffs);
    if (faults?.badFeldmanDealers?.has(dealer.id))
      feldman = [pointAdd(feldman[0], BASE8), ...feldman.slice(1)];
    if (faults?.badFeldmanTailDealers?.has(dealer.id)) {
      if (feldman.length < 2)
        throw new Error(
          `gjkr: a tail Feldman fault needs t >= 2 coefficients, dealer ${dealer.id} has ${feldman.length}`,
        );
      const top = feldman.length - 1;
      feldman = [...feldman.slice(0, top), pointAdd(feldman[top], BASE8)];
    }
    let pop = await provePoP(dealer.id, context, dealer.aCoeffs[0], feldman[0]);

    let validComplaint = !(await verifyPoP(dealer.id, context, feldman, pop));
    for (const j of participants) {
      if (j === dealer.id || validComplaint) continue;
      const s = shares.get(j);
      if (s === undefined) continue;
      const fails = !feldmanVerifyShare(j, s.f, feldman);
      if (!fails && !falseComplainers.has(j)) continue;
      // A false complainer publishes its true share or a forged one; neither passes the check below.
      const filed: DualShare = fails
        ? s
        : { f: modSub(s.f + 1n), fPrime: s.fPrime };
      if (await isValidFeldmanComplaint(j, filed, dealer.commitments, feldman))
        validComplaint = true;
    }

    if (validComplaint) {
      const coeffs = await reconstructDealerPolynomial(
        shares,
        dealer.commitments,
        t,
      );
      reconstructed.set(dealer.id, coeffs[0]);
      feldman = feldmanCommit(coeffs);
      // The reconstructed secret is public, so anyone can prove it; aggregate reads only the shares and A_0.
      pop = await provePoP(dealer.id, context, coeffs[0], feldman[0]);
    }

    const memberShares = new Map<bigint, bigint>();
    for (const [j, s] of shares) memberShares.set(j, s.f);
    qualContributions.push({
      id: dealer.id,
      commitments: feldman,
      pop,
      shares: memberShares,
    });
  }

  return {
    ...aggregate(participants, qualContributions),
    disqualified,
    reconstructed,
  };
}
