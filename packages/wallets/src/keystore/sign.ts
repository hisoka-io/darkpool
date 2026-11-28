// A keystore mutation is authorised by one Schnorr signature over actionMessage, checked in-circuit by
// verify_frost_spend. A guardian quorum signs it with FROST over encodeMessage(message); a single key (a cold
// recovery key or the device spend key) signs it here, which is FROST with one signer.

import { bjjCiphersuite, encodeMessage } from "../frost/ciphersuites/bjj.js";
import { verify } from "../frost/frost.js";
import { SUBORDER, scalarBaseMul, type Point } from "../tss/bjj.js";
import { KeystoreInputError } from "./errors.js";

export interface KeystoreSignature {
  readonly r: Point;
  readonly z: bigint;
}

/** The nonce is hedged as in RFC 9591 nonce_generate and fresh on every call; a repeated nonce reveals `sk`. */
export async function signKeystoreAction(
  sk: bigint,
  message: bigint,
): Promise<KeystoreSignature> {
  if (sk <= 0n || sk >= SUBORDER)
    throw new KeystoreInputError(
      "sk",
      "signing key is not a scalar in [1, SUBORDER)",
    );
  const msg = encodeMessage(message);
  const random32 = new Uint8Array(32);
  globalThis.crypto.getRandomValues(random32);
  const k = await bjjCiphersuite.nonceScalar(random32, sk);
  if (k === 0n)
    throw new KeystoreInputError("nonce", "derived nonce is zero; sign again");
  const r = scalarBaseMul(k);
  const e = await bjjCiphersuite.challenge(r, scalarBaseMul(sk), msg);
  return { r, z: (k + e * sk) % SUBORDER };
}

export async function verifyKeystoreSignature(
  signer: Point,
  message: bigint,
  sig: KeystoreSignature,
): Promise<boolean> {
  return verify(bjjCiphersuite, signer, encodeMessage(message), {
    R: sig.r,
    z: sig.z,
  });
}
