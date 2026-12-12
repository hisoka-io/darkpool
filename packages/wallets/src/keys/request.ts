import { getAddress } from "ethers";
import {
  type AffinePoint,
  FR_MODULUS,
  schnorrVerify,
} from "../note/grumpkin.js";
import {
  indexOf,
  type IssuedAddress,
  newRequestId,
  type SpendingKey,
} from "./account.js";
import { addressOwner, type PaymentAddress } from "./address.js";
import { kdf, KEY_LABELS } from "./labels.js";

const TWO_POW_64 = 1n << 64n;
const TWO_POW_128 = 1n << 128n;
const TWO_POW_232 = 1n << 232n;

/**
 * The longest a payment request may stay payable, in seconds from its signing. The pool refuses a posting payment past
 * its expiry, so this also bounds how long a request a wiped device signed can still be paid: a seed-only restore with
 * no surviving counter store waits this long before it opens a posting lane (`DepositLane.openPostingAfterSeedRestore`).
 */
export const MAX_REQUEST_LIFETIME = 7n * 24n * 60n * 60n;

/**
 * A payee's request to be paid into a partial note it proved: the posted core and the posting's terms (the same
 * words the posting's `action_params` binds) with a request id and the chain. Anyone can prove a core for a payee's
 * public keys, but only the payee's own wallet knows that core's `psi`; a payer who paid a core the payee did not
 * issue would strand the funds, so a payer completes only a core whose request the payee signed.
 */
export interface PaymentRequest {
  readonly chainId: bigint;
  readonly core: bigint;
  readonly assetId: bigint;
  readonly minValue: bigint;
  readonly refundTo: string;
  readonly expiry: bigint;
  readonly id: bigint;
}

export interface SignedPaymentRequest {
  readonly request: PaymentRequest;
  readonly R: AffinePoint;
  readonly z: bigint;
}

export class PaymentRequestError extends Error {
  constructor(message: string) {
    super(`payment request: ${message}`);
    this.name = "PaymentRequestError";
  }
}

function inRange(name: string, v: bigint, low: bigint, high: bigint): bigint {
  if (v < low || v >= high)
    throw new PaymentRequestError(`${name} ${v} is outside [${low}, ${high})`);
  return v;
}

/**
 * `H_REQUEST([chain_id, owner, V_d.x, address expiry or 0, core, asset_id, min_value, refund_to, expiry, id, pool])`;
 * the tag keeps it apart from every spend message, so a request signature never authorises a spend. The address's
 * owner, `V_d.x`, expiry and pool are signed too, so an honest request does not verify against a string with any of
 * them rewritten.
 * Both owner kinds commit to `AK_d` (a key owner directly, an account owner through `W_d`), so rewriting the authority
 * item changes the owner the payer computes: a payer that pinned the payee's owner refuses the rewritten string. A
 * payer that pinned only `V_d.x` is still fooled by a string rewritten whole, signed by whoever rewrote it, so a payer
 * takes the string from a channel it trusts or pins the owner.
 */
export async function requestMessage(
  address: PaymentAddress,
  r: PaymentRequest,
): Promise<bigint> {
  return kdf(KEY_LABELS.REQUEST, [
    inRange("chain id", r.chainId, 1n, TWO_POW_64),
    await addressOwner(address),
    address.viewX,
    address.expiry ?? 0n,
    inRange("core", r.core, 1n, FR_MODULUS),
    inRange("asset id", r.assetId, 1n, TWO_POW_232),
    inRange("minimum value", r.minValue, 0n, TWO_POW_128),
    BigInt(getAddress(r.refundTo)),
    inRange("expiry", r.expiry, 1n, TWO_POW_64),
    inRange("request id", r.id, 1n, FR_MODULUS),
    BigInt(getAddress(address.pool)),
  ]);
}

/** Signed under the address's own `AK_d` (the authority item of either owner kind), by the spending key alone, with a
 *  request id the signer draws, at `now` (chain time, seconds): its expiry lies after `now` and at most
 *  MAX_REQUEST_LIFETIME past it. */
export async function signPaymentRequest(
  spending: SpendingKey,
  issued: IssuedAddress,
  terms: Omit<PaymentRequest, "id">,
  now: bigint,
): Promise<SignedPaymentRequest> {
  if (terms.chainId !== issued.address.chainId)
    throw new PaymentRequestError(
      `request chain ${terms.chainId} differs from the address's chain ${issued.address.chainId}`,
    );
  if (terms.expiry <= now || terms.expiry > now + MAX_REQUEST_LIFETIME)
    throw new PaymentRequestError(
      `request expiry ${terms.expiry} must lie after now (${now}) and at most ${MAX_REQUEST_LIFETIME} s past it`,
    );
  const request: PaymentRequest = { ...terms, id: newRequestId() };
  const signature = await spending.sign(
    await requestMessage(issued.address, request),
    { at: indexOf(issued) },
  );
  if (
    signature.AK.x !== issued.address.authority.x ||
    signature.AK.y !== issued.address.authority.y
  )
    throw new PaymentRequestError(
      `address ${issued.d} was not issued by this spending key`,
    );
  return { request, R: signature.R, z: signature.z };
}

/** What a payer checks before completing the core on `pool`: same chain as the address, the address names `pool`,
 *  not expired, and signed by the address's authority key. It shows the request came from whoever holds the string's
 *  `AK_d`, which the owner commits to; it ties the request to the payee when the payer pinned the payee's owner or
 *  took the string from the payee (see `requestMessage`). */
export async function verifyPaymentRequest(
  address: PaymentAddress,
  signed: SignedPaymentRequest,
  pool: string,
  now: bigint,
): Promise<void> {
  const { request } = signed;
  if (request.chainId !== address.chainId)
    throw new PaymentRequestError(
      `request chain ${request.chainId} differs from the address's chain ${address.chainId}`,
    );
  if (BigInt(address.pool) !== BigInt(getAddress(pool)))
    throw new PaymentRequestError(
      `request ${request.id} is for pool ${address.pool}, the payment is on pool ${getAddress(pool)}; ask the payee for a request on this pool`,
    );
  if (now >= request.expiry)
    throw new PaymentRequestError(
      `request ${request.id} expired at ${request.expiry} (now ${now})`,
    );
  const valid = await schnorrVerify(
    address.authority,
    { r: signed.R, z: signed.z },
    await requestMessage(address, request),
  );
  if (!valid)
    throw new PaymentRequestError(
      `request ${request.id} is not signed by this address's authority key; do not pay its core`,
    );
}
