import { keccak256, toUtf8Bytes } from "ethers";
import {
  add,
  GRUMPKIN_P,
  GRUMPKIN_Q,
  type GrumpkinPoint,
  mulBase,
} from "./grumpkin.js";
import { kdf, KEY_LABELS, OWNER_TAG } from "./labels.js";
import { taggedHash } from "./sponge.js";

const FIELD_BYTES = 32;
const TOP_BYTE_MASK = 0x3f;
const MAX_SAMPLE_ATTEMPTS = 64;
const MAX_SIGN_ATTEMPTS = 64n;

/** The version 2 spend signature's challenge domain (FROST-GRUMPKIN-POSEIDON2-v1, an RFC 9591 instantiation). */
export const SCHNORR_DOMAIN =
  BigInt(keccak256(toUtf8Bytes("hisoka.frost.grumpkin.v1"))) % GRUMPKIN_P;

export class KeyTreeError extends Error {
  constructor(message: string) {
    super(`key tree: ${message}`);
  }
}

function nonZero(value: bigint, context: string): bigint {
  if (value === 0n) throw new KeyTreeError(`${context} derived to zero`);
  return value;
}

/** The secrets of one account that read, find and nullify; spend authority `ask` is held apart. */
export interface ViewingSecrets {
  readonly nk: bigint;
  readonly v: bigint;
  readonly dk: bigint;
  readonly int: bigint;
  readonly ovk: bigint;
}

export interface AccountSecrets {
  readonly ask: bigint;
  readonly viewing: ViewingSecrets;
}

/** Reads every note of the account, sees spends, cannot sign. */
export interface FullViewingKey extends ViewingSecrets {
  readonly AK: GrumpkinPoint;
}

/** Finds and opens payments to every address of the account; sees no change, no spends, no sent history. */
export interface IncomingViewingKey {
  readonly AK: GrumpkinPoint;
  readonly NK: GrumpkinPoint;
  readonly V: GrumpkinPoint;
  readonly v: bigint;
  readonly dk: bigint;
}

/** Makes addresses; cannot read, find payments' contents, nullify or spend. */
export interface AddressGenerationKey {
  readonly AK: GrumpkinPoint;
  readonly NK: GrumpkinPoint;
  readonly V: GrumpkinPoint;
  readonly dk: bigint;
}

/** What a payer receives for address `d`. The three points use independent tweaks, so no two addresses of one
 *  account share a point or a fixed difference between points. */
export interface DiversifiedAddress {
  readonly d: bigint;
  readonly AK: GrumpkinPoint;
  readonly NK: GrumpkinPoint;
  readonly V: GrumpkinPoint;
  readonly owner: bigint;
}

export interface AddressTweaks {
  readonly ra: bigint;
  readonly rn: bigint;
  readonly rv: bigint;
}

/** Opens payments to one address only. */
export interface AddressViewingKey {
  readonly address: DiversifiedAddress;
  readonly vd: bigint;
}

export async function deriveAccount(
  skRoot: bigint,
  account: bigint,
): Promise<AccountSecrets> {
  const root = await kdf(KEY_LABELS.ACCOUNT, [skRoot, account]);
  return {
    ask: nonZero(await kdf(KEY_LABELS.ASK, [root]), "ask"),
    viewing: await deriveViewingSecrets(root),
  };
}

async function deriveViewingSecrets(root: bigint): Promise<ViewingSecrets> {
  return {
    nk: nonZero(await kdf(KEY_LABELS.NK, [root]), "nk"),
    v: nonZero(await kdf(KEY_LABELS.IVK, [root]), "v"),
    dk: await kdf(KEY_LABELS.DK, [root]),
    int: await kdf(KEY_LABELS.INT, [root]),
    ovk: await kdf(KEY_LABELS.OVK, [root]),
  };
}

export function fullViewingKey(
  AK: GrumpkinPoint,
  viewing: ViewingSecrets,
): FullViewingKey {
  return {
    AK,
    nk: viewing.nk,
    v: viewing.v,
    dk: viewing.dk,
    int: viewing.int,
    ovk: viewing.ovk,
  };
}

export function fullViewingKeyOf(secrets: AccountSecrets): FullViewingKey {
  return fullViewingKey(mulBase(secrets.ask, "ask"), secrets.viewing);
}

export function incomingViewingKey(fvk: FullViewingKey): IncomingViewingKey {
  return {
    AK: fvk.AK,
    NK: mulBase(fvk.nk, "nk"),
    V: mulBase(fvk.v, "v"),
    v: fvk.v,
    dk: fvk.dk,
  };
}

export function addressGenerationKey(
  ivk: IncomingViewingKey,
): AddressGenerationKey {
  return { AK: ivk.AK, NK: ivk.NK, V: ivk.V, dk: ivk.dk };
}

export async function addressTweaks(
  dk: bigint,
  d: bigint,
): Promise<AddressTweaks> {
  return {
    ra: nonZero(await kdf(KEY_LABELS.DIV_AK, [dk, d]), "ra_d"),
    rn: nonZero(await kdf(KEY_LABELS.DIV_NK, [dk, d]), "rn_d"),
    rv: nonZero(await kdf(KEY_LABELS.DIV_V, [dk, d]), "rv_d"),
  };
}

/** `owner` is the version 2 note format's `H_OWNER([AK.x, AK.y, NK.x])` over the address's own points. */
export async function deriveAddress(
  gen: AddressGenerationKey,
  d: bigint,
): Promise<DiversifiedAddress> {
  const t = await addressTweaks(gen.dk, d);
  const AK = add(gen.AK, mulBase(t.ra, "ra_d"));
  const NK = add(gen.NK, mulBase(t.rn, "rn_d"));
  const V = add(gen.V, mulBase(t.rv, "rv_d"));
  const owner = await taggedHash(OWNER_TAG, [AK.x, AK.y, NK.x]);
  return { d, AK, NK, V, owner };
}

/** The field element a spend circuit takes for the scalar `s mod Q`. Owner and nullifier read only `NK.x` and
 *  `(nk * C).x`, and `(Q - s) * G = -(s * G)` shares its x, so a scalar in [P, Q) is proven as `Q - s`, which is
 *  below P because Q - P < 2^127. */
export function nullifierWitness(scalar: bigint): bigint {
  const s = ((scalar % GRUMPKIN_Q) + GRUMPKIN_Q) % GRUMPKIN_Q;
  if (s === 0n) throw new KeyTreeError("nullifier scalar is zero mod Q");
  return s < GRUMPKIN_P ? s : GRUMPKIN_Q - s;
}

/** The nullifier witness for notes at address `d`: `(nk + rn_d) mod Q`, the scalar of the address server's
 *  `NK + rn_d * G`, mapped below P by `nullifierWitness`. Reducing mod P instead would miss that point about half
 *  the time. */
export async function addressNullifierKey(
  fvk: FullViewingKey,
  d: bigint,
): Promise<bigint> {
  const { rn } = await addressTweaks(fvk.dk, d);
  return nullifierWitness(fvk.nk + rn);
}

export async function addressViewingKey(
  ivk: IncomingViewingKey,
  d: bigint,
): Promise<AddressViewingKey> {
  const address = await deriveAddress(addressGenerationKey(ivk), d);
  const { rv } = await addressTweaks(ivk.dk, d);
  return { address, vd: (ivk.v + rv) % GRUMPKIN_Q };
}

/** The version 2 spend challenge `e = Poseidon2([SCHNORR_DOMAIN, R.x, R.y, AK.x, AK.y, m])`. */
export function spendChallenge(
  R: GrumpkinPoint,
  AK: GrumpkinPoint,
  message: bigint,
): Promise<bigint> {
  return taggedHash(0n, [SCHNORR_DOMAIN, R.x, R.y, AK.x, AK.y, message]);
}

export interface SpendSignature {
  readonly AK: GrumpkinPoint;
  readonly R: GrumpkinPoint;
  readonly z: bigint;
}

/** A single-key signer (hardware device) signing for address `d`. The host sends `d` and the message, never a
 *  public key: the device derives `AK_d` and `ask_d = ask + ra_d` itself, so no host can pair one nonce with two
 *  challenge keys. The nonce absorbs the secret, `AK_d`, the message and fresh randomness `auxRand` (hedged, as
 *  BIP 340), so a repeated request with the same randomness repeats the whole signature and nothing else. */
export async function deviceSign(
  secrets: AccountSecrets,
  d: bigint,
  message: bigint,
  auxRand: bigint,
): Promise<SpendSignature> {
  const { ra } = await addressTweaks(secrets.viewing.dk, d);
  const askD = (secrets.ask + ra) % GRUMPKIN_Q;
  const AK = mulBase(askD, "ask_d");
  for (let attempt = 0n; attempt < MAX_SIGN_ATTEMPTS; attempt++) {
    const nonce = nonZero(
      await kdf(KEY_LABELS.SIGN_NONCE, [
        askD % GRUMPKIN_P,
        AK.x,
        AK.y,
        message,
        auxRand,
        attempt,
      ]),
      "signing nonce",
    );
    const R = mulBase(nonce, "nonce");
    const e = await spendChallenge(R, AK, message);
    const z = (nonce + e * askD) % GRUMPKIN_Q;
    if (z < GRUMPKIN_P) return { AK, R, z };
  }
  throw new KeyTreeError(
    `no response below P for address ${d} in ${MAX_SIGN_ATTEMPTS} attempts`,
  );
}

/** FROST aggregation under address `d`: the quorum answers for the group key with the challenge over AK_d, and the
 *  aggregator adds `e * ra_d`. Safe only with RFC 9591 round-one nonces, which each participant commits before the
 *  challenge exists and deletes after one response; a deterministic single-key signer uses `deviceSign` instead.
 *  Returns null when the response leaves [0, P), which the circuit's field-element `z` cannot carry. */
export function tweakResponse(z: bigint, e: bigint, ra: bigint): bigint | null {
  const zd = (z + e * ra) % GRUMPKIN_Q;
  return zd < GRUMPKIN_P ? zd : null;
}

/** Payment `k` in lane `lane` of an address: `H_PAY_TAG([V_d.x, lane, k])`. Lane 0 is the first-contact lane of a
 *  published address and only ever holds k = 0; every other lane is a random value one payer and the recipient
 *  share (from a payment request, or sent in the payer's first contact), so payers never share a tag. */
export function paymentTag(
  address: DiversifiedAddress,
  lane: bigint,
  k: bigint,
): Promise<bigint> {
  return kdf(KEY_LABELS.PAY_TAG, [address.V.x, lane, k]);
}

export const FIRST_CONTACT_LANE = 0n;

export interface PaymentLane {
  readonly lane: bigint;
  readonly next: bigint;
}

/** The tags a recipient asks Raven for on one address: the first-contact tag (read with a since-leaf cursor, so a
 *  new payer is found however far other lanes have moved) and `width` tags from each known lane's next index. */
export async function tagWindow(
  address: DiversifiedAddress,
  lanes: ReadonlyArray<PaymentLane>,
  width: bigint,
): Promise<bigint[]> {
  const tags = [await paymentTag(address, FIRST_CONTACT_LANE, 0n)];
  for (const { lane, next } of lanes) {
    if (lane === FIRST_CONTACT_LANE) {
      throw new KeyTreeError(
        "lane 0 is the first-contact lane, not a payer lane",
      );
    }
    for (let k = next; k < next + width; k++) {
      tags.push(await paymentTag(address, lane, k));
    }
  }
  return tags;
}

/** One secret per transaction and side, keyed by the first input's nullifier, which is unique among landed
 *  transactions. */
export interface TransactionSecrets {
  readonly out: bigint;
  readonly int: bigint;
}

export async function transactionSecrets(
  fvk: FullViewingKey,
  firstNullifier: bigint,
): Promise<TransactionSecrets> {
  return {
    out: await kdf(KEY_LABELS.TX_OUT, [fvk.ovk, firstNullifier]),
    int: await kdf(KEY_LABELS.TX_INT, [fvk.int, firstNullifier]),
  };
}

/** A payment ephemeral also absorbs the recipient's `V_d.x`: a rebuilt transaction that spends the same first input
 *  to another payee gets another CEK, so the payee of a failed attempt cannot open the landed payment. */
export async function paymentEphemeral(
  tx: TransactionSecrets,
  output: bigint,
  recipient: DiversifiedAddress,
): Promise<bigint> {
  return nonZero(
    await kdf(KEY_LABELS.OUT_EPH, [tx.out, output, recipient.V.x]),
    "payment eph",
  );
}

export interface RecoveredPayment {
  readonly eph: bigint;
  readonly recipient: DiversifiedAddress;
}

/** Sent-history recovery of one payment output: try each contact's address until `eph * G` matches the published
 *  `eph_pub.x`. Returns null when the payee is not in `contacts`. */
export async function recoverPaymentEphemeral(
  tx: TransactionSecrets,
  output: bigint,
  ephPubX: bigint,
  contacts: ReadonlyArray<DiversifiedAddress>,
): Promise<RecoveredPayment | null> {
  for (const recipient of contacts) {
    const eph = await paymentEphemeral(tx, output, recipient);
    if (mulBase(eph, "payment eph").x === ephPubX) return { eph, recipient };
  }
  return null;
}

export async function changeEphemeral(
  tx: TransactionSecrets,
  output: bigint,
): Promise<bigint> {
  return nonZero(await kdf(KEY_LABELS.INT_EPH, [tx.int, output]), "change eph");
}

/** A deposit spends nothing, so its ephemeral comes from a counter in a per-device lane: each device enrols a lane
 *  index once (through PSS) and deposits on its own lane offline; a restore scans lanes and counters to a gap limit. */
export async function depositEphemeral(
  fvk: FullViewingKey,
  deviceLane: bigint,
  counter: bigint,
): Promise<bigint> {
  return nonZero(
    await kdf(KEY_LABELS.DEPOSIT_EPH, [fvk.int, deviceLane, counter]),
    "deposit eph",
  );
}

/** A fresh uniform group secret below P. Each group, and each re-key after a member leaves, starts from one drawn by
 *  a member who stays; it travels to members through their PSS and never derives from anyone's seed. */
export function newGroupSecret(): bigint {
  for (let attempt = 0; attempt < MAX_SAMPLE_ATTEMPTS; attempt++) {
    const bytes = globalThis.crypto.getRandomValues(
      new Uint8Array(FIELD_BYTES),
    );
    bytes[0] &= TOP_BYTE_MASK;
    const candidate = BigInt(
      `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`,
    );
    if (candidate !== 0n && candidate < GRUMPKIN_P) return candidate;
  }
  throw new KeyTreeError(
    `no group secret below P in ${MAX_SAMPLE_ATTEMPTS} draws; the random source is broken`,
  );
}

/** A group's viewing secrets: keyed by the group secret and bound to the group key `gpk`. */
export async function deriveGroupViewing(
  groupSecret: bigint,
  gpk: GrumpkinPoint,
): Promise<ViewingSecrets> {
  const root = await kdf(KEY_LABELS.GROUP_ACCOUNT, [
    nonZero(groupSecret, "group secret"),
    gpk.x,
    gpk.y,
  ]);
  return deriveViewingSecrets(root);
}

/** Janus check: a note found under address `d`'s tag is shown as a payment to `d` only if its owner is `d`'s owner.
 *  A mismatch is a payer crossing one address's tag with another's owner; the wallet keeps such a note apart
 *  (spendable on the user's explicit action) and never acknowledges it, so the payer learns nothing. */
export function assertNoteMatchesAddress(
  address: DiversifiedAddress,
  decryptedOwner: bigint,
): void {
  if (decryptedOwner !== address.owner) {
    throw new KeyTreeError(
      `note found under address ${address.d} carries another owner; hold it apart, do not acknowledge it`,
    );
  }
}
