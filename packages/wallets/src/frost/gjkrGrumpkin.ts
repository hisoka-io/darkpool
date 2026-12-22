// Per-party GJKR DKG on Jubjub's prime-order subgroup for FROST-GRUMPKIN-POSEIDON2-v1 groups (Gennaro, Jarecki, Krawczyk, Rabin,
// "Secure Distributed Key Generation for Discrete-Log Based Cryptosystems", J. Cryptology 20(1), 2007, Fig. 2):
// phase 1 Pedersen VSS fixes QUAL before any a_i0 * G is public, phase 2 extracts the Feldman values. A phase-2
// cheater aborts the run and is named (no secret is reconstructed). Each extracted a_i0 carries a Schnorr proof of
// possession bound to the group context (RFC 9591 Appendix C PoP). Pending outside cryptographer review.
// The paper's uniform group key needs n >= 2t - 1, so that t honest members check each phase-2 reveal. Below that
// (2-of-2, 3-of-3) the member that reveals last can still pick its a_i0 after seeing the others' reveals and steer the
// group key's value, without learning its secret.

import { Fr } from "../crypto/fields.js";
import {
  AffinePoint,
  GENERATOR,
  GRUMPKIN_ORDER,
  isValidKey,
} from "../note/grumpkin.js";
import { taggedHash } from "../note/sponge.js";
import {
  FROST_TAG,
  GRUMPKIN_IDENTITY,
  grumpkinCiphersuite as cs,
} from "./ciphersuites/grumpkin.js";

// Try and increment, so nobody knows log_G(H): the first counter byte i for which keccak256("hisoka.howl.gjkr.h" || i)
// mod r is the x of a curve point; that point with its even y, times the cofactor 8.
export const GJKR_H: AffinePoint = {
  x: 0x2224256258b8f2e3ea5552cb6415e781b7437e2b41f1fe43f01c0570b9e2d03cn,
  y: 0x359f6d324e1a780b7689f82d18b1291e0f8281f2e75ec0c4366d020048fdf480n,
};

export class GjkrError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GjkrError";
  }
}

export interface ShareSend {
  s: bigint;
  sPrime: bigint;
}

export interface PedersenDeal {
  dealer: bigint;
  pedersen: AffinePoint[];
  shares: ReadonlyMap<bigint, ShareSend>;
}

// Kept by the dealer until phase 2; never sent.
export interface DealerSecret {
  dealer: bigint;
  a: bigint[];
}

export interface FeldmanReveal {
  dealer: bigint;
  feldman: AffinePoint[];
  pop: { R: AffinePoint; z: bigint };
}

export interface GjkrKeyShare {
  id: bigint;
  share: bigint;
  groupKey: AffinePoint;
  verifyingShares: ReadonlyMap<bigint, AffinePoint>;
  qual: bigint[];
}

const modQ = (k: bigint): bigint =>
  ((k % GRUMPKIN_ORDER) + GRUMPKIN_ORDER) % GRUMPKIN_ORDER;

/** CSPRNG scalar in [1, q); 384-bit draw keeps the modular bias below 2^-128. */
export function randomGrumpkinScalar(): bigint {
  const bytes = new Uint8Array(48);
  globalThis.crypto.getRandomValues(bytes);
  let acc = 0n;
  for (const b of bytes) acc = (acc << 8n) | BigInt(b);
  return (acc % (GRUMPKIN_ORDER - 1n)) + 1n;
}

function assertParticipants(participants: bigint[], t: number): void {
  if (!Number.isInteger(t) || t < 1 || t > participants.length)
    throw new GjkrError(
      `threshold ${t} is not in [1, ${participants.length}] for ${participants.length} participants`,
    );
  const seen = new Set<bigint>();
  for (const id of participants) {
    if (id <= 0n || id >= GRUMPKIN_ORDER)
      throw new GjkrError(`participant identifier ${id} is not in [1, q)`);
    if (seen.has(id))
      throw new GjkrError(`participant identifier ${id} appears twice`);
    seen.add(id);
  }
}

function polyEval(coeffs: bigint[], x: bigint): bigint {
  let acc = 0n;
  for (let k = coeffs.length - 1; k >= 0; k--) acc = modQ(acc * x + coeffs[k]);
  return acc;
}

/** sum_k x^k * C_k: a committed polynomial evaluated in the exponent. A zero coefficient's identity is allowed. */
export function evalInExponent(
  commitments: readonly AffinePoint[],
  x: bigint,
): AffinePoint {
  let acc = GRUMPKIN_IDENTITY;
  let xpow = 1n;
  for (const [k, c] of commitments.entries()) {
    if (!cs.eq(c, GRUMPKIN_IDENTITY) && !isValidKey(c))
      throw new GjkrError(
        `commitment ${k} is outside the prime-order subgroup`,
      );
    acc = cs.add(acc, cs.scalarMul(xpow, c));
    xpow = modQ(xpow * x);
  }
  return acc;
}

// t points of the prime-order subgroup, none the identity.
function wellFormed(points: AffinePoint[], t: number): boolean {
  return points.length === t && points.every(isValidKey);
}

/** Phase 1, dealer: Pedersen-commit f and f', one private share pair per participant (self included). */
export function gjkrDeal(
  dealer: bigint,
  participants: bigint[],
  t: number,
): { deal: PedersenDeal; secret: DealerSecret } {
  assertParticipants(participants, t);
  if (!participants.includes(dealer))
    throw new GjkrError(`dealer ${dealer} is not a participant`);
  const a: bigint[] = [];
  const b: bigint[] = [];
  for (let k = 0; k < t; k++) {
    a.push(randomGrumpkinScalar());
    b.push(randomGrumpkinScalar());
  }
  const pedersen = a.map((ak, k) =>
    cs.add(cs.scalarMul(ak, GENERATOR), cs.scalarMul(b[k], GJKR_H)),
  );
  const shares = new Map<bigint, ShareSend>();
  for (const j of participants)
    shares.set(j, { s: polyEval(a, j), sPrime: polyEval(b, j) });
  return { deal: { dealer, pedersen, shares }, secret: { dealer, a } };
}

/** Phase 1, recipient j: s*G + s'*H == sum j^k C_k. A false result is a complaint against the dealer. */
export function gjkrVerifyPedersenShare(
  recipient: bigint,
  send: ShareSend,
  pedersen: AffinePoint[],
  t: number,
): boolean {
  if (!wellFormed(pedersen, t)) return false;
  if (
    send.s < 0n ||
    send.s >= GRUMPKIN_ORDER ||
    send.sPrime < 0n ||
    send.sPrime >= GRUMPKIN_ORDER
  )
    return false;
  const lhs = cs.add(
    cs.scalarMul(send.s, GENERATOR),
    cs.scalarMul(send.sPrime, GJKR_H),
  );
  return cs.eq(lhs, evalInExponent(pedersen, recipient));
}

/**
 * Phase 1 resolution: a dealer answers each complaint by broadcasting the disputed pair; it stays in QUAL only if
 * every broadcast pair verifies. `complaints` maps dealer -> complaining recipients; `answers` maps
 * dealer -> recipient -> broadcast pair.
 */
export function gjkrQualify(
  deals: PedersenDeal[],
  t: number,
  complaints: ReadonlyMap<bigint, bigint[]>,
  answers: ReadonlyMap<bigint, ReadonlyMap<bigint, ShareSend>>,
): bigint[] {
  const qual: bigint[] = [];
  for (const deal of deals) {
    if (!wellFormed(deal.pedersen, t)) continue;
    const against = [...new Set(complaints.get(deal.dealer) ?? [])];
    if (against.length >= t) continue;
    const answered = answers.get(deal.dealer);
    const cleared = against.every((j) => {
      const pair = answered?.get(j);
      return (
        pair !== undefined && gjkrVerifyPedersenShare(j, pair, deal.pedersen, t)
      );
    });
    if (cleared) qual.push(deal.dealer);
  }
  if (qual.length === 0) throw new GjkrError("no dealer qualified in phase 1");
  return qual.sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
}

async function popChallenge(
  dealer: bigint,
  context: bigint,
  a0: AffinePoint,
  R: AffinePoint,
): Promise<bigint> {
  const h = await taggedHash(
    FROST_TAG.POP,
    [dealer, context, a0.x, a0.y, R.x, R.y].map((v) => new Fr(v)),
  );
  return modQ(h.toBigInt());
}

/** Phase 2, QUAL dealer: broadcast a_k * G and a proof of possession of a_0 bound to `context`. */
export async function gjkrReveal(
  secret: DealerSecret,
  context: bigint,
): Promise<FeldmanReveal> {
  const feldman = secret.a.map((ak) => cs.scalarMul(ak, GENERATOR));
  const k = randomGrumpkinScalar();
  const R = cs.scalarMul(k, GENERATOR);
  const e = await popChallenge(secret.dealer, context, feldman[0], R);
  return {
    dealer: secret.dealer,
    feldman,
    pop: { R, z: modQ(k + e * secret.a[0]) },
  };
}

/** Anyone: the reveal is well formed and its proof of possession of a_0 holds for `context`. */
export async function gjkrVerifyPop(
  reveal: FeldmanReveal,
  t: number,
  context: bigint,
): Promise<boolean> {
  if (!wellFormed(reveal.feldman, t) || !isValidKey(reveal.pop.R)) return false;
  if (reveal.pop.z < 0n || reveal.pop.z >= GRUMPKIN_ORDER) return false;
  const e = await popChallenge(
    reveal.dealer,
    context,
    reveal.feldman[0],
    reveal.pop.R,
  );
  return cs.eq(
    cs.scalarMul(reveal.pop.z, GENERATOR),
    cs.add(reveal.pop.R, cs.scalarMul(e, reveal.feldman[0])),
  );
}

/** Phase 2, recipient j: s*G == sum j^k A_k and the PoP holds. */
export async function gjkrVerifyReveal(
  recipient: bigint,
  s: bigint,
  reveal: FeldmanReveal,
  t: number,
  context: bigint,
): Promise<boolean> {
  if (!wellFormed(reveal.feldman, t)) return false;
  if (
    !cs.eq(
      cs.scalarMul(s, GENERATOR),
      evalInExponent(reveal.feldman, recipient),
    )
  )
    return false;
  return gjkrVerifyPop(reveal, t, context);
}

/**
 * Participant j's final key share. `received` holds j's Pedersen-verified share from every QUAL dealer, `reveals`
 * every QUAL dealer's phase-2 broadcast. Any missing or failing reveal aborts naming the dealer.
 */
export async function gjkrFinalize(
  recipient: bigint,
  participants: bigint[],
  t: number,
  qual: bigint[],
  received: ReadonlyMap<bigint, bigint>,
  reveals: FeldmanReveal[],
  context: bigint,
): Promise<GjkrKeyShare> {
  assertParticipants(participants, t);
  const byDealer = new Map<bigint, FeldmanReveal>();
  for (const r of reveals) {
    if (byDealer.has(r.dealer))
      throw new GjkrError(`dealer ${r.dealer} revealed twice`);
    byDealer.set(r.dealer, r);
  }
  let share = 0n;
  let groupKey = GRUMPKIN_IDENTITY;
  for (const dealer of qual) {
    const reveal = byDealer.get(dealer);
    const s = received.get(dealer);
    if (reveal === undefined)
      throw new GjkrError(
        `QUAL dealer ${dealer} sent no phase-2 reveal; restart without it`,
      );
    if (s === undefined)
      throw new GjkrError(
        `participant ${recipient} holds no share from QUAL dealer ${dealer}`,
      );
    if (!(await gjkrVerifyReveal(recipient, s, reveal, t, context)))
      throw new GjkrError(
        `QUAL dealer ${dealer} phase-2 reveal fails for participant ${recipient}; restart without it`,
      );
    share = modQ(share + s);
    groupKey = cs.add(groupKey, reveal.feldman[0]);
  }
  if (cs.eq(groupKey, GRUMPKIN_IDENTITY))
    throw new GjkrError("group key is the identity; restart the DKG");
  if (share === 0n)
    throw new GjkrError(
      `participant ${recipient} share is zero; restart the DKG`,
    );
  const verifyingShares = new Map<bigint, AffinePoint>();
  for (const j of participants) {
    let y = GRUMPKIN_IDENTITY;
    for (const dealer of qual) {
      const reveal = byDealer.get(dealer);
      if (reveal !== undefined)
        y = cs.add(y, evalInExponent(reveal.feldman, j));
    }
    verifyingShares.set(j, y);
  }
  const own = verifyingShares.get(recipient);
  if (own === undefined || !cs.eq(own, cs.scalarMul(share, GENERATOR)))
    throw new GjkrError(
      `participant ${recipient} share does not match its verifying share`,
    );
  return { id: recipient, share, groupKey, verifyingShares, qual };
}

/**
 * Everything one participant saw broadcast during a run. GJKR assumes a reliable broadcast; over point-to-point
 * channels a dealer can show two participants different commitment vectors whose shares each verify, leaving them
 * with different group keys. Participants compare `gjkrTranscriptDigest` of their views before using the key.
 */
export interface GjkrTranscriptView {
  participants: bigint[];
  t: number;
  context: bigint;
  /** dealer -> the Pedersen commitment vector as this participant received it */
  pedersen: ReadonlyMap<bigint, readonly AffinePoint[]>;
  complaints: ReadonlyMap<bigint, readonly bigint[]>;
  answers: ReadonlyMap<bigint, ReadonlyMap<bigint, ShareSend>>;
  qual: readonly bigint[];
  reveals: readonly FeldmanReveal[];
}

const LIMB = 1n << 128n;
const byId = (x: bigint, y: bigint): number => (x < y ? -1 : x > y ? 1 : 0);

// A scalar is absorbed as two 128-bit limbs.
function scalarWords(k: bigint): bigint[] {
  return [k / LIMB, k % LIMB];
}

function pointWords(p: AffinePoint): bigint[] {
  return [p.x, p.y];
}

/** A digest of one participant's view; every list is length-prefixed and sorted, so equal views give equal digests. */
export async function gjkrTranscriptDigest(
  view: GjkrTranscriptView,
): Promise<bigint> {
  assertParticipants(view.participants, view.t);
  const words: bigint[] = [BigInt(view.t), view.context];
  const ids = [...view.participants].sort(byId);
  words.push(BigInt(ids.length), ...ids);
  const dealers = [...view.pedersen.keys()].sort(byId);
  words.push(BigInt(dealers.length));
  for (const dealer of dealers) {
    const points = view.pedersen.get(dealer) ?? [];
    words.push(dealer, BigInt(points.length), ...points.flatMap(pointWords));
  }
  const accused = [...view.complaints.keys()].sort(byId);
  words.push(BigInt(accused.length));
  for (const dealer of accused) {
    const by = [...new Set(view.complaints.get(dealer) ?? [])].sort(byId);
    words.push(dealer, BigInt(by.length), ...by);
  }
  const answering = [...view.answers.keys()].sort(byId);
  words.push(BigInt(answering.length));
  for (const dealer of answering) {
    const pairs = view.answers.get(dealer) ?? new Map<bigint, ShareSend>();
    const to = [...pairs.entries()].sort(([x], [y]) => byId(x, y));
    words.push(dealer, BigInt(to.length));
    for (const [j, pair] of to)
      words.push(j, ...scalarWords(pair.s), ...scalarWords(pair.sPrime));
  }
  const qual = [...view.qual].sort(byId);
  words.push(BigInt(qual.length), ...qual);
  const reveals = [...view.reveals].sort((a, b) => byId(a.dealer, b.dealer));
  words.push(BigInt(reveals.length));
  for (const r of reveals) {
    words.push(
      r.dealer,
      BigInt(r.feldman.length),
      ...r.feldman.flatMap(pointWords),
      ...pointWords(r.pop.R),
      ...scalarWords(r.pop.z),
    );
  }
  return (
    await taggedHash(
      FROST_TAG.TRANSCRIPT,
      words.map((w) => new Fr(w)),
    )
  ).toBigInt();
}

/**
 * Refuses the run unless every participant reported the same digest as `own`. Names the participants whose view
 * differs (a split broadcast) or who reported nothing; nobody may use the group key after a refusal.
 */
export function gjkrAssertAgreement(
  self: bigint,
  own: bigint,
  participants: readonly bigint[],
  reported: ReadonlyMap<bigint, bigint>,
): void {
  const silent = participants.filter((j) => j !== self && !reported.has(j));
  if (silent.length > 0)
    throw new GjkrError(
      `participant ${self} has no transcript digest from ${silent.join(", ")}; the group key is unusable until every participant reports`,
    );
  const differ = participants.filter(
    (j) => j !== self && reported.get(j) !== own,
  );
  if (differ.length > 0)
    throw new GjkrError(
      `participant ${self} saw a different transcript from ${differ.join(", ")}: a broadcast was split; discard the run and restart`,
    );
}
