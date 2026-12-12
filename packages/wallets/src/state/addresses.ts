import {
  type AddressGenerationKey,
  deriveAddress,
  type IssuedAddress,
  type KeystoreAccountRef,
  type RecoveryWords,
} from "../keys/account.js";
import { assertRestorable } from "../keys/scan.js";

/** Issues address `d`, refusing one a seed-only restore would not reach (the address gap past the highest address
 *  with a landed note). */
export async function issueAddress(
  gen: AddressGenerationKey,
  words: RecoveryWords,
  chainId: bigint,
  d: bigint,
  highestUsed: bigint | null,
  account?: KeystoreAccountRef,
): Promise<IssuedAddress> {
  assertRestorable("address", d, highestUsed);
  return deriveAddress(gen, words, chainId, d, account);
}
