// A keystore mutation is authorised by one Grumpkin Schnorr signature over actionMessage (FROST-GRUMPKIN-POSEIDON2-v1
// with one signer); a guardian group signs the same message with FROST. The rotate circuit checks it in-circuit.

import {
  AffinePoint,
  FR_MODULUS,
  SchnorrSignature,
  SignatureRangeError,
  schnorrSign,
  schnorrVerify,
} from "../note/grumpkin.js";
import { KeystoreInputError } from "./errors.js";

const NONCE_ATTEMPTS = 8;

// 64 fresh random bytes reduced into [1, p): a repeated or predictable nonce reveals the signing key.
function freshNonce(): bigint {
  const bytes = new Uint8Array(64);
  globalThis.crypto.getRandomValues(bytes);
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return (v % (FR_MODULUS - 1n)) + 1n;
}

export async function signKeystoreAction(
  sk: bigint,
  message: bigint,
): Promise<SchnorrSignature> {
  if (sk <= 0n || sk >= FR_MODULUS)
    throw new KeystoreInputError(
      "sk",
      "signing key is not a non-zero element of BN254 Fr",
    );
  for (let attempt = 0; attempt < NONCE_ATTEMPTS; attempt++) {
    try {
      return await schnorrSign(sk, freshNonce(), message);
    } catch (e) {
      if (!(e instanceof SignatureRangeError)) throw e;
    }
  }
  throw new KeystoreInputError(
    "nonce",
    `${NONCE_ATTEMPTS} fresh nonces each gave z in [p, q); sign again`,
  );
}

export async function verifyKeystoreSignature(
  signer: AffinePoint,
  message: bigint,
  sig: SchnorrSignature,
): Promise<boolean> {
  return schnorrVerify(signer, sig, message);
}
