// Generic FROST 2-round threshold Schnorr signing, ciphersuite-parameterized. Section refs are RFC 9591.

import { Ciphersuite, Commitment } from "./ciphersuite.js";

/** Round-1 secret nonces (hiding d_i, binding e_i). ONE-TIME: reuse solves sk*lambda = (z1-z2)/(c1-c2). Never log. */
export interface Nonces {
  d: bigint;
  e: bigint;
}

/** One round's nonces with the commitment published for them, so a signer answers only for its own. */
export class NonceHandle<G> implements Nonces {
  readonly d: bigint;
  readonly e: bigint;
  readonly commitment: Commitment<G>;
  #consumed = false;
  constructor(d: bigint, e: bigint, commitment: Commitment<G>) {
    this.d = d;
    this.e = e;
    this.commitment = Object.freeze({ ...commitment });
  }
  markConsumed(): void {
    if (this.#consumed)
      throw new Error(
        "frost: one-time nonce reused (round-1 handle already consumed)",
      );
    this.#consumed = true;
  }
}

export interface Signature<G> {
  R: G;
  z: bigint;
}

function mod(x: bigint, m: bigint): bigint {
  return ((x % m) + m) % m;
}

function modInverse(x: bigint, m: bigint): bigint {
  let [old_r, r] = [mod(x, m), m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  if (old_r !== 1n) throw new Error("frost: scalar has no inverse mod order");
  return mod(old_s, m);
}

function sortById<G>(commitments: Commitment<G>[]): Commitment<G>[] {
  return [...commitments].sort((a, b) =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
  );
}

/** `hidingRandom`/`bindingRandom` MUST each be 32 fresh CSPRNG bytes per call; a deterministic nonce recovers the key. */
export async function commit<G>(
  cs: Ciphersuite<G>,
  id: bigint,
  secret: bigint,
  hidingRandom: Uint8Array,
  bindingRandom: Uint8Array,
): Promise<{ nonces: NonceHandle<G>; commitment: Commitment<G> }> {
  const d = await cs.nonceScalar(hidingRandom, secret);
  const e = await cs.nonceScalar(bindingRandom, secret);
  const commitment = {
    id,
    D: cs.scalarMul(d, cs.generator),
    E: cs.scalarMul(e, cs.generator),
  };
  return { nonces: new NonceHandle(d, e, commitment), commitment };
}

export async function bindingFactors<G>(
  cs: Ciphersuite<G>,
  gpk: G,
  msg: Uint8Array,
  commitments: Commitment<G>[],
): Promise<Map<bigint, bigint>> {
  const sorted = sortById(commitments);
  const out = new Map<bigint, bigint>();
  for (const c of sorted) {
    out.set(c.id, await cs.bindingFactor(gpk, msg, sorted, c.id));
  }
  return out;
}

function assertValidCommitment<G>(cs: Ciphersuite<G>, c: Commitment<G>): void {
  if (
    cs.isValidElement !== undefined &&
    !(cs.isValidElement(c.D) && cs.isValidElement(c.E))
  )
    throw new Error(
      `frost: commitment of signer ${c.id} is not a valid group element`,
    );
}

export function groupCommitment<G>(
  cs: Ciphersuite<G>,
  commitments: Commitment<G>[],
  rhos: Map<bigint, bigint>,
): G {
  let R = cs.identity;
  for (const c of sortById(commitments)) {
    const rho = rhos.get(c.id);
    if (rho === undefined)
      throw new Error(`frost: missing binding factor for ${c.id}`);
    assertValidCommitment(cs, c);
    R = cs.add(R, cs.add(c.D, cs.scalarMul(rho, c.E)));
  }
  return R;
}

export function lagrangeCoefficient<G>(
  cs: Ciphersuite<G>,
  id: bigint,
  signerSet: bigint[],
): bigint {
  const m = cs.order;
  let num = 1n;
  let den = 1n;
  for (const j of signerSet) {
    if (j === id) continue;
    num = mod(num * mod(j, m), m);
    den = mod(den * mod(j - id, m), m);
  }
  return mod(num * modInverse(den, m), m);
}

/** No guard on nonce reuse, on the signer's own commitment or on the threshold (KAT and low-level path). Production
 *  MUST call `signShare`. */
export async function signShareUnchecked<G>(
  cs: Ciphersuite<G>,
  id: bigint,
  nonces: Nonces,
  secretShare: bigint,
  gpk: G,
  msg: Uint8Array,
  commitments: Commitment<G>[],
): Promise<bigint> {
  const m = cs.order;
  const signerSet = commitments.map((c) => c.id);
  const rhos = await bindingFactors(cs, gpk, msg, commitments);
  const R = groupCommitment(cs, commitments, rhos);
  const c = await cs.challenge(R, gpk, msg);
  const lambda = lagrangeCoefficient(cs, id, signerSet);
  const rho = rhos.get(id);
  if (rho === undefined)
    throw new Error(`frost: signer ${id} not in commitment list`);
  return mod(
    nonces.d +
      mod(nonces.e * rho, m) +
      mod(mod(lambda * secretShare, m) * c, m),
    m,
  );
}

/**
 * A signer's answer in round 2. `threshold` and `members`, the ids of every member, are the group's, from the signer's
 * own record and never from the coordinator. The list must hold at least that many members and no one else, each once
 * and with a valid commitment, and for this signer exactly the commitment its nonces were published under. A refusal
 * leaves the nonces unused; an answer consumes them.
 */
export async function signShare<G>(
  cs: Ciphersuite<G>,
  id: bigint,
  nonces: NonceHandle<G>,
  secretShare: bigint,
  gpk: G,
  msg: Uint8Array,
  commitments: Commitment<G>[],
  threshold: number,
  members: readonly bigint[],
): Promise<bigint> {
  if (!Number.isSafeInteger(threshold) || threshold < 1)
    throw new Error(`frost: threshold ${threshold} is not a positive integer`);
  // One copy, so the list checked is the list signed.
  const list = commitments.map((c) => ({ ...c }));
  const signers = new Set(list.map((c) => c.id));
  if (signers.size !== list.length)
    throw new Error("frost: a signer appears twice in the commitment list");
  const roster = new Set(members);
  for (const { id: signer } of list)
    if (!roster.has(signer))
      throw new Error(
        `frost: signer ${signer} in the commitment list is no member of the group`,
      );
  if (signers.size < threshold)
    throw new Error(
      `frost: ${signers.size} signers in the commitment list, below threshold ${threshold}`,
    );
  const own = nonces.commitment;
  const listed = list.find((c) => c.id === id);
  if (
    own.id !== id ||
    listed === undefined ||
    !cs.eq(listed.D, own.D) ||
    !cs.eq(listed.E, own.E)
  )
    throw new Error(
      `frost: the commitment list does not hold signer ${id}'s own commitment`,
    );
  if (cs.isValidElement !== undefined && !cs.isValidElement(gpk))
    throw new Error("frost: the signing key is not a valid group element");
  for (const c of list) assertValidCommitment(cs, c);
  nonces.markConsumed();
  return signShareUnchecked(cs, id, nonces, secretShare, gpk, msg, list);
}

export async function verifySignatureShare<G>(
  cs: Ciphersuite<G>,
  id: bigint,
  zShare: bigint,
  publicShare: G,
  gpk: G,
  msg: Uint8Array,
  commitments: Commitment<G>[],
): Promise<boolean> {
  if (cs.isValidElement !== undefined && !cs.isValidElement(publicShare))
    return false;
  const m = cs.order;
  const signerSet = commitments.map((c) => c.id);
  const rhos = await bindingFactors(cs, gpk, msg, commitments);
  const R = groupCommitment(cs, commitments, rhos);
  const c = await cs.challenge(R, gpk, msg);
  const commitment = commitments.find((k) => k.id === id);
  if (commitment === undefined) return false;
  const rho = rhos.get(id)!;
  const lambda = lagrangeCoefficient(cs, id, signerSet);
  const lhs = cs.scalarMul(zShare, cs.generator);
  const commShare = cs.add(commitment.D, cs.scalarMul(rho, commitment.E));
  const rhs = cs.add(commShare, cs.scalarMul(mod(c * lambda, m), publicShare));
  return cs.eq(lhs, rhs);
}

/** PURE: no per-share verify -- a production coordinator MUST use `coordinatorAggregate`. */
export function aggregate<G>(
  cs: Ciphersuite<G>,
  R: G,
  zShares: bigint[],
): Signature<G> {
  const m = cs.order;
  let z = 0n;
  for (const zi of zShares) z = mod(z + zi, m);
  return { R, z };
}

export async function coordinatorAggregate<G>(
  cs: Ciphersuite<G>,
  R: G,
  gpk: G,
  msg: Uint8Array,
  commitments: Commitment<G>[],
  partials: { id: bigint; z: bigint; publicShare: G }[],
  threshold: number,
): Promise<Signature<G>> {
  const seen = new Set<bigint>();
  for (const s of partials) {
    if (seen.has(s.id))
      throw new Error(
        `frost: duplicate signature share from signer ${s.id} (replay rejected)`,
      );
    seen.add(s.id);
  }
  if (seen.size < threshold)
    throw new Error(
      `frost: ${seen.size} distinct shares below threshold ${threshold}`,
    );

  for (const s of partials) {
    const ok = await verifySignatureShare(
      cs,
      s.id,
      s.z,
      s.publicShare,
      gpk,
      msg,
      commitments,
    );
    if (!ok)
      throw new Error(
        `frost: signature share from signer ${s.id} failed verification (identifiable abort)`,
      );
  }
  return aggregate(
    cs,
    R,
    partials.map((s) => s.z),
  );
}

export async function verify<G>(
  cs: Ciphersuite<G>,
  gpk: G,
  msg: Uint8Array,
  sig: Signature<G>,
): Promise<boolean> {
  if (
    cs.isValidElement !== undefined &&
    !(cs.isValidElement(gpk) && cs.isValidElement(sig.R))
  )
    return false;
  const c = await cs.challenge(sig.R, gpk, msg);
  const lhs = cs.scalarMul(sig.z, cs.generator);
  const rhs = cs.add(sig.R, cs.scalarMul(c, gpk));
  return cs.eq(lhs, rhs);
}
