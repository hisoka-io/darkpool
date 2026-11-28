import {
  add,
  GRUMPKIN_P,
  GRUMPKIN_Q,
  type GrumpkinPoint,
  mulBase,
} from "./grumpkin.js";
import { kdf, KEY_LABELS, OWNER_TAG } from "./labels.js";
import { taggedHash } from "./sponge.js";

/** A tweakable nullifier scalar enters the spend circuit as one field element, so `nk + rn_d` must stay below P.
 *  Both terms are drawn uniformly below 2^252 (rejection from [0, 3 * 2^252)), so their sum is below 2^253 < P. */
const TWEAKABLE_BITS = 252n;
const TWEAKABLE_BOUND = 1n << TWEAKABLE_BITS;
const TWEAKABLE_ACCEPT = 3n * TWEAKABLE_BOUND;
const MAX_REJECTIONS = 64n;

export class KeyTreeError extends Error {
  constructor(message: string) {
    super(`key tree: ${message}`);
  }
}

function nonZero(value: bigint, context: string): bigint {
  if (value === 0n) throw new KeyTreeError(`${context} derived to zero`);
  return value;
}

async function tweakable(
  derive: (attempt: bigint) => Promise<bigint>,
  context: string,
): Promise<bigint> {
  for (let attempt = 0n; attempt < MAX_REJECTIONS; attempt++) {
    const candidate = await derive(attempt);
    if (candidate < TWEAKABLE_ACCEPT) {
      return nonZero(candidate % TWEAKABLE_BOUND, context);
    }
  }
  throw new KeyTreeError(
    `${context}: no candidate below 3 * 2^252 in ${MAX_REJECTIONS} attempts`,
  );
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
    nk: await tweakable((a) => kdf(KEY_LABELS.NK, [root, a]), "nk"),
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
  return { AK, ...viewing };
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
    rn: await tweakable((a) => kdf(KEY_LABELS.DIV_NK, [dk, d, a]), "rn_d"),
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

/** The nullifier scalar a spend of a note at address `d` proves: `nk + rn_d`, below P by construction. */
export async function addressNullifierKey(
  fvk: FullViewingKey,
  d: bigint,
): Promise<bigint> {
  const { rn } = await addressTweaks(fvk.dk, d);
  const nkd = fvk.nk + rn;
  if (nkd >= GRUMPKIN_P) {
    throw new KeyTreeError(
      `nk_${d} = nk + rn_d reached P; a tweak escaped its bound`,
    );
  }
  return nkd;
}

export async function addressViewingKey(
  ivk: IncomingViewingKey,
  d: bigint,
): Promise<AddressViewingKey> {
  const address = await deriveAddress(addressGenerationKey(ivk), d);
  const { rv } = await addressTweaks(ivk.dk, d);
  return { address, vd: (ivk.v + rv) % GRUMPKIN_Q };
}

/** Schnorr response for address `d`: the signer answers for AK with a challenge computed over AK_d, and the
 *  holder of the address tweak adds `e * ra_d`. The signer never learns `ra_d`. Returns null when the response
 *  leaves [0, P), which the circuit's field-element `z` cannot carry; the signer then signs with a fresh nonce. */
export function tweakResponse(z: bigint, e: bigint, ra: bigint): bigint | null {
  const zd = (z + e * ra) % GRUMPKIN_Q;
  return zd < GRUMPKIN_P ? zd : null;
}

/** Per-payment discovery tag: payment `k` to an address is `H_PAY_TAG([V_d.x, k])`, so payments to one address
 *  carry unrelated tags to anyone without the address string. */
export function paymentTag(
  address: DiversifiedAddress,
  k: bigint,
): Promise<bigint> {
  return kdf(KEY_LABELS.PAY_TAG, [address.V.x, k]);
}

/** One secret per transaction and side, keyed by the first input's nullifier: unique for every transaction that
 *  lands, so two devices on one seed never derive the same ephemeral for different landed transactions. */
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

export async function paymentEphemeral(
  tx: TransactionSecrets,
  output: bigint,
): Promise<bigint> {
  return nonZero(
    await kdf(KEY_LABELS.OUT_EPH, [tx.out, output]),
    "payment eph",
  );
}

export async function changeEphemeral(
  tx: TransactionSecrets,
  output: bigint,
): Promise<bigint> {
  return nonZero(await kdf(KEY_LABELS.INT_EPH, [tx.int, output]), "change eph");
}

/** A deposit spends nothing, so its ephemeral comes from a counter (leased through PSS across devices). */
export async function depositEphemeral(
  fvk: FullViewingKey,
  counter: bigint,
): Promise<bigint> {
  return nonZero(
    await kdf(KEY_LABELS.DEPOSIT_EPH, [fvk.int, counter]),
    "deposit eph",
  );
}

/** A group's viewing secrets hang off the creator's group branch, outside every personal viewing key, and are bound
 *  to the group key: a new DKG after a member leaves gives an unrelated set. */
export async function deriveGroupViewing(
  skRoot: bigint,
  gpk: GrumpkinPoint,
): Promise<ViewingSecrets> {
  const groupRoot = await kdf(KEY_LABELS.GROUP_ROOT, [skRoot]);
  const root = await kdf(KEY_LABELS.GROUP_ACCOUNT, [groupRoot, gpk.x, gpk.y]);
  return deriveViewingSecrets(root);
}

/** Janus check: a note found under address `d`'s tag is shown only if its owner is address `d`'s owner, so a payer
 *  holding two addresses cannot learn they share a wallet by crossing one address's tag with the other's owner. */
export function assertNoteMatchesAddress(
  address: DiversifiedAddress,
  decryptedOwner: bigint,
): void {
  if (decryptedOwner !== address.owner) {
    throw new KeyTreeError(
      `note found under address ${address.d} carries another owner; refusing to show it`,
    );
  }
}
