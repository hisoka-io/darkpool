// A keystore mutation is authorised by one Schnorr signature over actionMessage (FROST-GRUMPKIN-POSEIDON2-v1 with one
// signer); a guardian group signs the same message with FROST. The rotate circuit checks it in-circuit.

import {
  AffinePoint,
  FR_MODULUS,
  GRUMPKIN_ORDER,
  SchnorrSignature,
  schnorrSignHedged,
  schnorrVerify,
} from "../note/grumpkin.js";
import { KeystoreInputError } from "./errors.js";

export async function signKeystoreAction(
  sk: bigint,
  message: bigint,
): Promise<SchnorrSignature> {
  if (sk <= 0n || sk >= FR_MODULUS || sk % GRUMPKIN_ORDER === 0n)
    throw new KeystoreInputError(
      "sk",
      "signing key is not an element of Fr that is non-zero modulo the group order",
    );
  return schnorrSignHedged(sk, message);
}

export async function verifyKeystoreSignature(
  signer: AffinePoint,
  message: bigint,
  sig: SchnorrSignature,
): Promise<boolean> {
  return schnorrVerify(signer, sig, message);
}
