/**
 * Compliance-key ceremony: the GJKR distributed key generation (Gennaro, Jarecki, Krawczyk, Rabin, "Secure
 * Distributed Key Generation for Discrete-Log Based Cryptosystems", J. Cryptology 20(1), 2007) over BabyJubJub,
 * split into the rounds one participant runs. Round 1 deals Pedersen-VSS shares, which fixes the dealer set before
 * any public-key contribution is visible; round 2 reveals Feldman commitments with a Schnorr proof of possession of
 * the constant term. The compliance key is C = sum of every dealer's constant-term commitment, and no party ever
 * holds c. A complaint in either round aborts the ceremony and names the accuser and the accused dealer: no share
 * is ever reconstructed in public, and a re-run draws fresh, independent polynomials. A complaint is the accuser's
 * word only (nothing here adjudicates it), so an abort never decides who is at fault: re-run with the same
 * threshold and the committee roster fixed before the ceremony, never with the accused dropped.
 *
 * Every participant object holds only its own polynomials and the shares dealt to it. How the private dealings
 * travel between machines is the caller's concern; the message types here carry secrets and are never logged.
 */

import { AbiCoder, keccak256, sha256, toUtf8Bytes } from "ethers";
import {
  Point,
  IDENTITY,
  SUBORDER,
  scalarBaseMul,
  scalarMul,
  pointAdd,
  pointEq,
  modSub,
  randScalar,
  inSubgroupNonId,
} from "../tss/bjj.js";
import { polyEval } from "../tss/shamir.js";
import { feldmanCommit, feldmanVerifyShare } from "../tss/vss.js";
import { SchnorrPoP, provePoP, verifyPoP } from "../tss/dkg.js";
import { pedersenCommit, pedersenVerifyShare } from "../tss/gjkr.js";

export const COMPLIANCE_CEREMONY_KIND = "hisoka.compliance-dkg.v1";
export const COMPLIANCE_SHARE_KIND = "hisoka.compliance-dkg-share.v1";
const CONTEXT_LABEL = "hisoka.compliance.dkg.v1";

/** Below 2 one participant alone opens every note; the upper bound keeps an untrusted transcript cheap to check. */
export const MIN_CEREMONY_THRESHOLD = 2;
export const MAX_CEREMONY_COMMITTEE = 64;

const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export type CeremonyErrorReason =
  | "INVALID_PARAMS"
  | "MALFORMED"
  | "PROTOCOL_ORDER"
  | "COMPLAINT"
  | "TRANSCRIPT_MISMATCH";

export class CeremonyError extends Error {
  constructor(
    readonly reason: CeremonyErrorReason,
    message: string,
  ) {
    super(message);
    this.name = "CeremonyError";
  }
}

export interface CeremonyParams {
  readonly chainId: bigint;
  readonly threshold: number;
  readonly committeeSize: number;
  /** 32 random bytes, 0x-hex; makes every ceremony's proof-of-possession context unique. */
  readonly nonce: string;
}

export interface DealingBroadcast {
  readonly dealer: bigint;
  readonly pedersenCommitments: readonly Point[];
}

/** Secret: sent to `recipient` alone. */
export interface PrivateDealing {
  readonly dealer: bigint;
  readonly recipient: bigint;
  readonly share: bigint;
  readonly blindingShare: bigint;
}

export interface FeldmanBroadcast {
  readonly dealer: bigint;
  readonly feldmanCommitments: readonly Point[];
  readonly pop: SchnorrPoP;
}

export interface Complaint {
  readonly accuser: bigint;
  readonly accused: bigint;
  readonly round: "pedersen" | "feldman";
}

export interface DealerRecord {
  readonly id: bigint;
  readonly pedersenCommitments: readonly Point[];
  readonly feldmanCommitments: readonly Point[];
  readonly pop: SchnorrPoP;
}

export interface CeremonyTranscript {
  readonly kind: typeof COMPLIANCE_CEREMONY_KIND;
  readonly chainId: bigint;
  readonly threshold: number;
  readonly committeeSize: number;
  readonly nonce: string;
  readonly context: bigint;
  readonly dealers: readonly DealerRecord[];
  readonly complianceKey: Point;
  readonly verificationKeys: ReadonlyMap<bigint, Point>;
}

export interface VerifiedCeremony {
  readonly chainId: bigint;
  readonly threshold: number;
  readonly committeeSize: number;
  readonly context: bigint;
  readonly complianceKey: Point;
  readonly verificationKeys: ReadonlyMap<bigint, Point>;
}

/** Secret: participant `id`'s Shamir share of c. */
export interface ParticipantShare {
  readonly kind: typeof COMPLIANCE_SHARE_KIND;
  readonly chainId: bigint;
  readonly context: bigint;
  readonly transcriptSha256: string;
  readonly threshold: number;
  readonly committeeSize: number;
  readonly id: bigint;
  readonly share: bigint;
  readonly verificationKey: Point;
  readonly complianceKey: Point;
}

const NONCE_PATTERN = /^0x[0-9a-f]{64}$/;

export function assertCeremonyParams(params: CeremonyParams): void {
  const { chainId, threshold, committeeSize, nonce } = params;
  if (chainId <= 0n || chainId >= 1n << 64n)
    throw new CeremonyError(
      "INVALID_PARAMS",
      `ceremony chain id ${chainId} is not a positive 64-bit chain id`,
    );
  if (
    !Number.isSafeInteger(committeeSize) ||
    committeeSize < MIN_CEREMONY_THRESHOLD ||
    committeeSize > MAX_CEREMONY_COMMITTEE
  )
    throw new CeremonyError(
      "INVALID_PARAMS",
      `ceremony committee size ${committeeSize} must be an integer in [${MIN_CEREMONY_THRESHOLD}, ${MAX_CEREMONY_COMMITTEE}]`,
    );
  if (
    !Number.isSafeInteger(threshold) ||
    threshold < MIN_CEREMONY_THRESHOLD ||
    threshold > committeeSize
  )
    throw new CeremonyError(
      "INVALID_PARAMS",
      `ceremony threshold ${threshold} must be an integer in [${MIN_CEREMONY_THRESHOLD}, committee size ${committeeSize}]`,
    );
  if (!NONCE_PATTERN.test(nonce))
    throw new CeremonyError(
      "INVALID_PARAMS",
      "ceremony nonce must be 32 bytes of lowercase 0x-hex",
    );
}

export function ceremonyParticipants(committeeSize: number): bigint[] {
  const ids: bigint[] = [];
  for (let i = 1; i <= committeeSize; i++) ids.push(BigInt(i));
  return ids;
}

/** Binds every proof of possession to this chain, committee shape and run. */
export function ceremonyContext(params: CeremonyParams): bigint {
  assertCeremonyParams(params);
  const encoded = AbiCoder.defaultAbiCoder().encode(
    ["string", "uint256", "uint256", "uint256", "bytes32"],
    [
      CONTEXT_LABEL,
      params.chainId,
      params.threshold,
      params.committeeSize,
      params.nonce,
    ],
  );
  return BigInt(keccak256(encoded)) % BN254_FR;
}

function assertKnownId(id: bigint, committeeSize: number, label: string) {
  if (id < 1n || id > BigInt(committeeSize))
    throw new CeremonyError(
      "MALFORMED",
      `${label} ${id} is not a participant id in [1, ${committeeSize}]`,
    );
}

function assertCommitments(
  commitments: readonly Point[],
  threshold: number,
  label: string,
): void {
  if (commitments.length !== threshold)
    throw new CeremonyError(
      "MALFORMED",
      `${label} has ${commitments.length} commitments, the threshold is ${threshold}`,
    );
  commitments.forEach((p, k) => {
    if (!inSubgroupNonId(p))
      throw new CeremonyError(
        "MALFORMED",
        `${label} commitment ${k} is not a non-identity point of the BabyJubJub prime-order subgroup`,
      );
  });
}

function evalCommitments(commitments: readonly Point[], id: bigint): Point {
  let acc: Point = IDENTITY;
  let power = 1n;
  for (const com of commitments) {
    acc = pointAdd(acc, scalarMul(power, com));
    power = modSub(power * id);
  }
  return acc;
}

function sameCommitments(a: readonly Point[], b: readonly Point[]): boolean {
  return a.length === b.length && a.every((p, k) => pointEq(p, b[k]));
}

export class CeremonyParticipant {
  readonly id: bigint;
  readonly params: CeremonyParams;
  readonly context: bigint;
  #coefficients: bigint[];
  #blinding: bigint[];
  readonly #pedersen = new Map<bigint, readonly Point[]>();
  readonly #received = new Map<bigint, bigint>();
  readonly #feldman = new Map<bigint, FeldmanBroadcast>();
  readonly #complaints: Complaint[] = [];
  #revealed = false;
  #finished = false;

  private constructor(
    id: bigint,
    params: CeremonyParams,
    coefficients: bigint[],
    blinding: bigint[],
  ) {
    this.id = id;
    this.params = params;
    this.context = ceremonyContext(params);
    this.#coefficients = coefficients;
    this.#blinding = blinding;
  }

  /** Round 1: draw f and f', broadcast the Pedersen commitments, and deal one private share pair per participant. */
  static async deal(
    id: bigint,
    params: CeremonyParams,
  ): Promise<{
    participant: CeremonyParticipant;
    broadcast: DealingBroadcast;
    dealings: PrivateDealing[];
  }> {
    assertCeremonyParams(params);
    assertKnownId(id, params.committeeSize, "participant");
    const coefficients: bigint[] = [];
    const blinding: bigint[] = [];
    for (let k = 0; k < params.threshold; k++) {
      coefficients.push(randScalar());
      blinding.push(randScalar());
    }
    const participant = new CeremonyParticipant(
      id,
      params,
      coefficients,
      blinding,
    );
    const pedersenCommitments = await pedersenCommit(coefficients, blinding);
    const dealings = ceremonyParticipants(params.committeeSize).map(
      (recipient) => ({
        dealer: id,
        recipient,
        share: polyEval(coefficients, recipient),
        blindingShare: polyEval(blinding, recipient),
      }),
    );
    return {
      participant,
      broadcast: { dealer: id, pedersenCommitments },
      dealings,
    };
  }

  get complaints(): readonly Complaint[] {
    return [...this.#complaints];
  }

  /** Round 1 receive: checks the private share pair against the dealer's Pedersen commitments. */
  async acceptDealing(
    broadcast: DealingBroadcast,
    dealing: PrivateDealing,
  ): Promise<Complaint | null> {
    if (this.#revealed || this.#finished)
      throw new CeremonyError(
        "PROTOCOL_ORDER",
        `participant ${this.id} already left the dealing round`,
      );
    const { threshold, committeeSize } = this.params;
    assertKnownId(broadcast.dealer, committeeSize, "dealer");
    if (dealing.dealer !== broadcast.dealer || dealing.recipient !== this.id)
      throw new CeremonyError(
        "MALFORMED",
        `dealing from ${dealing.dealer} to ${dealing.recipient} delivered to participant ${this.id} with dealer ${broadcast.dealer}'s broadcast`,
      );
    if (this.#pedersen.has(broadcast.dealer))
      throw new CeremonyError(
        "MALFORMED",
        `participant ${this.id} already accepted a dealing from ${broadcast.dealer}`,
      );
    assertCommitments(
      broadcast.pedersenCommitments,
      threshold,
      `dealer ${broadcast.dealer} Pedersen`,
    );
    this.#pedersen.set(broadcast.dealer, broadcast.pedersenCommitments);
    const inRange =
      dealing.share >= 0n &&
      dealing.share < SUBORDER &&
      dealing.blindingShare >= 0n &&
      dealing.blindingShare < SUBORDER;
    if (
      !inRange ||
      !(await pedersenVerifyShare(
        this.id,
        dealing.share,
        dealing.blindingShare,
        [...broadcast.pedersenCommitments],
      ))
    ) {
      const complaint: Complaint = {
        accuser: this.id,
        accused: broadcast.dealer,
        round: "pedersen",
      };
      this.#complaints.push(complaint);
      return complaint;
    }
    this.#received.set(broadcast.dealer, dealing.share);
    return null;
  }

  /** Round 2: only after a clean dealing round from every participant, so the dealer set is fixed first. */
  async revealFeldman(): Promise<FeldmanBroadcast> {
    this.#assertCleanRound(this.#pedersen, "dealing");
    if (this.#revealed)
      throw new CeremonyError(
        "PROTOCOL_ORDER",
        `participant ${this.id} already revealed its Feldman commitments`,
      );
    this.#revealed = true;
    const feldmanCommitments = feldmanCommit(this.#coefficients);
    const pop = await provePoP(
      this.id,
      this.context,
      this.#coefficients[0],
      feldmanCommitments[0],
    );
    return { dealer: this.id, feldmanCommitments, pop };
  }

  /** Round 2 receive: the dealt share must also satisfy the Feldman commitments, and the PoP must hold. */
  async acceptFeldman(broadcast: FeldmanBroadcast): Promise<Complaint | null> {
    this.#assertCleanRound(this.#pedersen, "dealing");
    if (this.#finished)
      throw new CeremonyError(
        "PROTOCOL_ORDER",
        `participant ${this.id} already finished`,
      );
    const { threshold, committeeSize } = this.params;
    assertKnownId(broadcast.dealer, committeeSize, "dealer");
    if (this.#feldman.has(broadcast.dealer))
      throw new CeremonyError(
        "MALFORMED",
        `participant ${this.id} already accepted Feldman commitments from ${broadcast.dealer}`,
      );
    assertCommitments(
      broadcast.feldmanCommitments,
      threshold,
      `dealer ${broadcast.dealer} Feldman`,
    );
    this.#feldman.set(broadcast.dealer, broadcast);
    const share = this.#received.get(broadcast.dealer);
    const ok =
      share !== undefined &&
      feldmanVerifyShare(this.id, share, [...broadcast.feldmanCommitments]) &&
      (await verifyPoP(
        broadcast.dealer,
        this.context,
        [...broadcast.feldmanCommitments],
        broadcast.pop,
      ));
    if (!ok) {
      const complaint: Complaint = {
        accuser: this.id,
        accused: broadcast.dealer,
        round: "feldman",
      };
      this.#complaints.push(complaint);
      return complaint;
    }
    return null;
  }

  /**
   * Attest to the assembled transcript and take this participant's share: the transcript must carry exactly the
   * commitments this participant accepted, and its recorded verification key must match the share.
   */
  finish(
    transcript: CeremonyTranscript,
    transcriptSha256: string,
  ): ParticipantShare {
    this.#assertCleanRound(this.#feldman, "Feldman");
    if (this.#finished)
      throw new CeremonyError(
        "PROTOCOL_ORDER",
        `participant ${this.id} already finished`,
      );
    if (
      transcript.chainId !== this.params.chainId ||
      transcript.threshold !== this.params.threshold ||
      transcript.committeeSize !== this.params.committeeSize ||
      transcript.nonce !== this.params.nonce ||
      transcript.context !== this.context
    )
      throw new CeremonyError(
        "TRANSCRIPT_MISMATCH",
        `transcript parameters differ from the ceremony participant ${this.id} joined`,
      );
    if (transcript.dealers.length !== this.params.committeeSize)
      throw new CeremonyError(
        "TRANSCRIPT_MISMATCH",
        `transcript lists ${transcript.dealers.length} dealers, participant ${this.id} accepted ${this.params.committeeSize}`,
      );
    for (const dealer of transcript.dealers) {
      const pedersen = this.#pedersen.get(dealer.id);
      const feldman = this.#feldman.get(dealer.id);
      if (
        pedersen === undefined ||
        feldman === undefined ||
        !sameCommitments(pedersen, dealer.pedersenCommitments) ||
        !sameCommitments(feldman.feldmanCommitments, dealer.feldmanCommitments)
      )
        throw new CeremonyError(
          "TRANSCRIPT_MISMATCH",
          `transcript commitments for dealer ${dealer.id} differ from what participant ${this.id} accepted`,
        );
    }
    let share = 0n;
    for (const s of this.#received.values()) share = modSub(share + s);
    const verificationKey = scalarBaseMul(share);
    const recorded = transcript.verificationKeys.get(this.id);
    if (recorded === undefined || !pointEq(recorded, verificationKey))
      throw new CeremonyError(
        "TRANSCRIPT_MISMATCH",
        `transcript verification key for participant ${this.id} does not match its share`,
      );
    this.#finished = true;
    this.#coefficients.fill(0n);
    this.#blinding.fill(0n);
    this.#coefficients = [];
    this.#blinding = [];
    return {
      kind: COMPLIANCE_SHARE_KIND,
      chainId: transcript.chainId,
      context: transcript.context,
      transcriptSha256,
      threshold: transcript.threshold,
      committeeSize: transcript.committeeSize,
      id: this.id,
      share,
      verificationKey,
      complianceKey: transcript.complianceKey,
    };
  }

  #assertCleanRound(
    accepted: ReadonlyMap<bigint, unknown>,
    round: string,
  ): void {
    if (this.#complaints.length > 0) {
      const accused = [...new Set(this.#complaints.map((c) => c.accused))];
      throw new CeremonyError(
        "COMPLAINT",
        `participant ${this.id} complained against dealer(s) ${accused.join(", ")}; the ceremony aborts. A complaint is unadjudicated, so the accuser and the accused are equally suspect: re-run with the same threshold and roster`,
      );
    }
    if (accepted.size !== this.params.committeeSize)
      throw new CeremonyError(
        "PROTOCOL_ORDER",
        `participant ${this.id} holds ${accepted.size} of ${this.params.committeeSize} ${round} messages`,
      );
  }
}

/** Assembles the public transcript from both rounds' broadcasts; C and every V_j are derived, never supplied. */
export function buildTranscript(
  params: CeremonyParams,
  dealings: readonly DealingBroadcast[],
  reveals: readonly FeldmanBroadcast[],
): CeremonyTranscript {
  const context = ceremonyContext(params);
  const ids = ceremonyParticipants(params.committeeSize);
  const dealers: DealerRecord[] = ids.map((id) => {
    const dealing = dealings.filter((d) => d.dealer === id);
    const reveal = reveals.filter((r) => r.dealer === id);
    if (dealing.length !== 1 || reveal.length !== 1)
      throw new CeremonyError(
        "MALFORMED",
        `dealer ${id} needs exactly one dealing and one Feldman broadcast (got ${dealing.length} and ${reveal.length})`,
      );
    assertCommitments(
      dealing[0].pedersenCommitments,
      params.threshold,
      `dealer ${id} Pedersen`,
    );
    assertCommitments(
      reveal[0].feldmanCommitments,
      params.threshold,
      `dealer ${id} Feldman`,
    );
    return {
      id,
      pedersenCommitments: dealing[0].pedersenCommitments,
      feldmanCommitments: reveal[0].feldmanCommitments,
      pop: reveal[0].pop,
    };
  });
  if (dealings.length !== ids.length || reveals.length !== ids.length)
    throw new CeremonyError(
      "MALFORMED",
      `expected ${ids.length} broadcasts per round, got ${dealings.length} dealings and ${reveals.length} reveals`,
    );
  const { complianceKey, verificationKeys } = deriveKeys(dealers, ids);
  return {
    kind: COMPLIANCE_CEREMONY_KIND,
    chainId: params.chainId,
    threshold: params.threshold,
    committeeSize: params.committeeSize,
    nonce: params.nonce,
    context,
    dealers,
    complianceKey,
    verificationKeys,
  };
}

function deriveKeys(
  dealers: readonly DealerRecord[],
  ids: readonly bigint[],
): { complianceKey: Point; verificationKeys: Map<bigint, Point> } {
  let complianceKey: Point = IDENTITY;
  for (const d of dealers)
    complianceKey = pointAdd(complianceKey, d.feldmanCommitments[0]);
  if (!inSubgroupNonId(complianceKey))
    throw new CeremonyError(
      "MALFORMED",
      "the dealers' constant terms sum to the identity; the ceremony must be re-run",
    );
  const verificationKeys = new Map<bigint, Point>();
  for (const j of ids) {
    let v: Point = IDENTITY;
    for (const d of dealers)
      v = pointAdd(v, evalCommitments(d.feldmanCommitments, j));
    verificationKeys.set(j, v);
  }
  return { complianceKey, verificationKeys };
}

/**
 * Checks a transcript anyone may hold: parameters, context, one dealer per participant, subgroup membership, every
 * proof of possession, and that C and each V_j are what the Feldman commitments imply. It cannot show that the
 * dealers were distinct people; each participant attests that by holding a share file naming this transcript's hash.
 */
export async function verifyTranscript(
  transcript: CeremonyTranscript,
  expected: { readonly chainId?: bigint } = {},
): Promise<VerifiedCeremony> {
  if (transcript.kind !== COMPLIANCE_CEREMONY_KIND)
    throw new CeremonyError(
      "MALFORMED",
      `transcript kind ${String(transcript.kind)} is not ${COMPLIANCE_CEREMONY_KIND}`,
    );
  const params: CeremonyParams = {
    chainId: transcript.chainId,
    threshold: transcript.threshold,
    committeeSize: transcript.committeeSize,
    nonce: transcript.nonce,
  };
  const context = ceremonyContext(params);
  if (expected.chainId !== undefined && expected.chainId !== params.chainId)
    throw new CeremonyError(
      "TRANSCRIPT_MISMATCH",
      `transcript is bound to chain id ${params.chainId}, expected ${expected.chainId}`,
    );
  if (transcript.context !== context)
    throw new CeremonyError(
      "TRANSCRIPT_MISMATCH",
      "transcript context is not the hash of its own parameters",
    );
  const ids = ceremonyParticipants(params.committeeSize);
  if (transcript.dealers.length !== ids.length)
    throw new CeremonyError(
      "MALFORMED",
      `transcript lists ${transcript.dealers.length} dealers for a committee of ${ids.length}`,
    );
  for (const [k, dealer] of transcript.dealers.entries()) {
    if (dealer.id !== ids[k])
      throw new CeremonyError(
        "MALFORMED",
        `transcript dealer ${k} has id ${dealer.id}, expected ${ids[k]}`,
      );
    assertCommitments(
      dealer.pedersenCommitments,
      params.threshold,
      `dealer ${dealer.id} Pedersen`,
    );
    assertCommitments(
      dealer.feldmanCommitments,
      params.threshold,
      `dealer ${dealer.id} Feldman`,
    );
    if (
      !inSubgroupNonId(dealer.pop.R) ||
      dealer.pop.z < 0n ||
      dealer.pop.z >= SUBORDER ||
      !(await verifyPoP(
        dealer.id,
        context,
        [...dealer.feldmanCommitments],
        dealer.pop,
      ))
    )
      throw new CeremonyError(
        "MALFORMED",
        `dealer ${dealer.id} proof of possession does not verify`,
      );
  }
  const derived = deriveKeys(transcript.dealers, ids);
  if (!pointEq(derived.complianceKey, transcript.complianceKey))
    throw new CeremonyError(
      "TRANSCRIPT_MISMATCH",
      "transcript compliance key is not the sum of the dealers' constant-term commitments",
    );
  if (transcript.verificationKeys.size !== ids.length)
    throw new CeremonyError(
      "MALFORMED",
      `transcript carries ${transcript.verificationKeys.size} verification keys for ${ids.length} participants`,
    );
  for (const j of ids) {
    const recorded = transcript.verificationKeys.get(j);
    const expectedKey = derived.verificationKeys.get(j);
    if (
      recorded === undefined ||
      expectedKey === undefined ||
      !pointEq(recorded, expectedKey)
    )
      throw new CeremonyError(
        "TRANSCRIPT_MISMATCH",
        `transcript verification key for participant ${j} is not what the Feldman commitments imply`,
      );
  }
  return {
    chainId: params.chainId,
    threshold: params.threshold,
    committeeSize: params.committeeSize,
    context,
    complianceKey: derived.complianceKey,
    verificationKeys: derived.verificationKeys,
  };
}

/** A share file belongs to the transcript it names, and its scalar must reproduce the recorded verification key. */
export function assertShareMatches(
  share: ParticipantShare,
  ceremony: VerifiedCeremony,
  transcriptSha256: string,
): void {
  const recorded = ceremony.verificationKeys.get(share.id);
  if (
    share.transcriptSha256 !== transcriptSha256 ||
    share.chainId !== ceremony.chainId ||
    share.context !== ceremony.context ||
    share.threshold !== ceremony.threshold ||
    share.committeeSize !== ceremony.committeeSize ||
    !pointEq(share.complianceKey, ceremony.complianceKey) ||
    recorded === undefined ||
    !pointEq(share.verificationKey, recorded) ||
    !pointEq(scalarBaseMul(share.share), recorded)
  )
    throw new CeremonyError(
      "TRANSCRIPT_MISMATCH",
      `share file for participant ${share.id} does not belong to transcript ${transcriptSha256}`,
    );
}

type Json = string | number | boolean | null | Json[] | { [k: string]: Json };

function pointJson(p: Point): [string, string] {
  return [p[0].toString(), p[1].toString()];
}

export function serializeTranscript(transcript: CeremonyTranscript): string {
  const body: { [k: string]: Json } = {
    kind: transcript.kind,
    chainId: transcript.chainId.toString(),
    threshold: transcript.threshold,
    committeeSize: transcript.committeeSize,
    nonce: transcript.nonce,
    context: transcript.context.toString(),
    dealers: transcript.dealers.map((d) => ({
      id: d.id.toString(),
      pedersenCommitments: d.pedersenCommitments.map(pointJson),
      feldmanCommitments: d.feldmanCommitments.map(pointJson),
      pop: { R: pointJson(d.pop.R), z: d.pop.z.toString() },
    })),
    complianceKey: pointJson(transcript.complianceKey),
    verificationKeys: [...transcript.verificationKeys.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([id, key]) => ({ id: id.toString(), key: pointJson(key) })),
  };
  return `${JSON.stringify(body, null, 2)}\n`;
}

/** sha256 of the exact transcript file bytes, 0x-hex. */
export function transcriptDigest(serialized: string): string {
  return sha256(toUtf8Bytes(serialized));
}

const DECIMAL = /^(0|[1-9][0-9]*)$/;

function field(obj: unknown, key: string, where: string): unknown {
  if (typeof obj !== "object" || obj === null || Array.isArray(obj))
    throw new CeremonyError("MALFORMED", `${where} is not an object`);
  if (!Object.prototype.hasOwnProperty.call(obj, key))
    throw new CeremonyError("MALFORMED", `${where}.${key} is missing`);
  return (obj as Record<string, unknown>)[key];
}

function decimal(value: unknown, bound: bigint, where: string): bigint {
  if (typeof value !== "string" || !DECIMAL.test(value))
    throw new CeremonyError(
      "MALFORMED",
      `${where} must be a canonical decimal string`,
    );
  const n = BigInt(value);
  if (n >= bound)
    throw new CeremonyError("MALFORMED", `${where} is out of range`);
  return n;
}

function integer(value: unknown, where: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value))
    throw new CeremonyError("MALFORMED", `${where} must be an integer`);
  return value;
}

function point(value: unknown, where: string): Point {
  if (!Array.isArray(value) || value.length !== 2)
    throw new CeremonyError("MALFORMED", `${where} must be an [x, y] pair`);
  return [
    decimal(value[0], BN254_FR, `${where}.x`),
    decimal(value[1], BN254_FR, `${where}.y`),
  ];
}

function points(value: unknown, where: string): Point[] {
  if (!Array.isArray(value) || value.length > MAX_CEREMONY_COMMITTEE)
    throw new CeremonyError(
      "MALFORMED",
      `${where} must be an array of at most ${MAX_CEREMONY_COMMITTEE} points`,
    );
  return value.map((p, k) => point(p, `${where}[${k}]`));
}

function parseJson(text: string, what: string): unknown {
  try {
    return JSON.parse(text);
  } catch (e) {
    throw new CeremonyError(
      "MALFORMED",
      `${what} is not JSON: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
}

/** Parses untrusted transcript text; run verifyTranscript on the result before trusting any key in it. */
export function parseTranscript(text: string): CeremonyTranscript {
  const raw = parseJson(text, "ceremony transcript");
  const kind = field(raw, "kind", "transcript");
  if (kind !== COMPLIANCE_CEREMONY_KIND)
    throw new CeremonyError(
      "MALFORMED",
      `transcript kind ${String(kind)} is not ${COMPLIANCE_CEREMONY_KIND}`,
    );
  const nonce = field(raw, "nonce", "transcript");
  if (typeof nonce !== "string")
    throw new CeremonyError("MALFORMED", "transcript.nonce must be a string");
  const dealersRaw = field(raw, "dealers", "transcript");
  if (!Array.isArray(dealersRaw) || dealersRaw.length > MAX_CEREMONY_COMMITTEE)
    throw new CeremonyError(
      "MALFORMED",
      `transcript.dealers must be an array of at most ${MAX_CEREMONY_COMMITTEE} entries`,
    );
  const dealers: DealerRecord[] = dealersRaw.map((d, k) => {
    const where = `transcript.dealers[${k}]`;
    const pop = field(d, "pop", where);
    return {
      id: decimal(field(d, "id", where), 1n << 64n, `${where}.id`),
      pedersenCommitments: points(
        field(d, "pedersenCommitments", where),
        `${where}.pedersenCommitments`,
      ),
      feldmanCommitments: points(
        field(d, "feldmanCommitments", where),
        `${where}.feldmanCommitments`,
      ),
      pop: {
        R: point(field(pop, "R", `${where}.pop`), `${where}.pop.R`),
        z: decimal(field(pop, "z", `${where}.pop`), SUBORDER, `${where}.pop.z`),
      },
    };
  });
  const vkRaw = field(raw, "verificationKeys", "transcript");
  if (!Array.isArray(vkRaw) || vkRaw.length > MAX_CEREMONY_COMMITTEE)
    throw new CeremonyError(
      "MALFORMED",
      `transcript.verificationKeys must be an array of at most ${MAX_CEREMONY_COMMITTEE} entries`,
    );
  const verificationKeys = new Map<bigint, Point>();
  vkRaw.forEach((entry, k) => {
    const where = `transcript.verificationKeys[${k}]`;
    const id = decimal(field(entry, "id", where), 1n << 64n, `${where}.id`);
    if (verificationKeys.has(id))
      throw new CeremonyError(
        "MALFORMED",
        `${where} repeats participant ${id}`,
      );
    verificationKeys.set(id, point(field(entry, "key", where), `${where}.key`));
  });
  return {
    kind: COMPLIANCE_CEREMONY_KIND,
    chainId: decimal(field(raw, "chainId", "transcript"), 1n << 64n, "chainId"),
    threshold: integer(field(raw, "threshold", "transcript"), "threshold"),
    committeeSize: integer(
      field(raw, "committeeSize", "transcript"),
      "committeeSize",
    ),
    nonce,
    context: decimal(field(raw, "context", "transcript"), BN254_FR, "context"),
    dealers,
    complianceKey: point(
      field(raw, "complianceKey", "transcript"),
      "complianceKey",
    ),
    verificationKeys,
  };
}

/** Secret output: write it only to the participant's own storage, owner-readable. */
export function serializeShare(share: ParticipantShare): string {
  const body: { [k: string]: Json } = {
    kind: share.kind,
    chainId: share.chainId.toString(),
    context: share.context.toString(),
    transcriptSha256: share.transcriptSha256,
    threshold: share.threshold,
    committeeSize: share.committeeSize,
    id: share.id.toString(),
    share: share.share.toString(),
    verificationKey: pointJson(share.verificationKey),
    complianceKey: pointJson(share.complianceKey),
  };
  return `${JSON.stringify(body, null, 2)}\n`;
}

const DIGEST = /^0x[0-9a-f]{64}$/;

export function parseShare(text: string): ParticipantShare {
  const raw = parseJson(text, "share file");
  if (field(raw, "kind", "share") !== COMPLIANCE_SHARE_KIND)
    throw new CeremonyError(
      "MALFORMED",
      `share kind is not ${COMPLIANCE_SHARE_KIND}`,
    );
  const digest = field(raw, "transcriptSha256", "share");
  if (typeof digest !== "string" || !DIGEST.test(digest))
    throw new CeremonyError(
      "MALFORMED",
      "share.transcriptSha256 must be 32 bytes of lowercase 0x-hex",
    );
  return {
    kind: COMPLIANCE_SHARE_KIND,
    chainId: decimal(field(raw, "chainId", "share"), 1n << 64n, "chainId"),
    context: decimal(field(raw, "context", "share"), BN254_FR, "context"),
    transcriptSha256: digest,
    threshold: integer(field(raw, "threshold", "share"), "threshold"),
    committeeSize: integer(
      field(raw, "committeeSize", "share"),
      "committeeSize",
    ),
    id: decimal(field(raw, "id", "share"), 1n << 64n, "id"),
    share: decimal(field(raw, "share", "share"), SUBORDER, "share"),
    verificationKey: point(
      field(raw, "verificationKey", "share"),
      "verificationKey",
    ),
    complianceKey: point(field(raw, "complianceKey", "share"), "complianceKey"),
  };
}
