import type { AffinePoint } from "../note/grumpkin.js";
import { type KeystoreLeaf, registrationLeaf } from "../keystore/leaf.js";
import type { GuardianRecord } from "../keystore/wallet.js";
import type { KeystoreAccountRef, SpendingKey } from "./account.js";

/** Where a keystore account lives: a chain, a keystore deployment, the wallet's registration number there and the
 *  slot the registration took. Public facts; `acc_secret` re-derives from the spending key and these. */
export interface KeystoreAccountLocation {
  readonly chainId: bigint;
  readonly keystore: string;
  readonly n: bigint;
  readonly slot: bigint;
}

export interface KeystoreRegistration {
  readonly leaf: KeystoreLeaf;
  readonly ref: KeystoreAccountRef;
  readonly guardian: GuardianRecord;
}

/**
 * The first leaf of a keystore account, from the spending key: `acc_secret` derives per chain, deployment and `n`
 * and never leaves this call. The spend key defaults to the account's base `AK` (signed with `SpendingKey.sign`
 * without an address index). The returned reference and guardian record carry the account id only.
 */
export async function registerKeystoreAccount(
  spending: SpendingKey,
  at: KeystoreAccountLocation,
  keys: { spendKey?: AffinePoint; recoveryKey?: AffinePoint } = {},
): Promise<KeystoreRegistration> {
  const leaf = await registrationLeaf({
    slot: at.slot,
    accSecret: await spending.keystoreSecret(at.chainId, at.keystore, at.n),
    spendKey: keys.spendKey ?? spending.fullViewingKey.AK,
    recoveryKey: keys.recoveryKey,
  });
  return {
    leaf,
    ref: { accountId: leaf.accountId },
    guardian: { slot: at.slot, accountId: leaf.accountId },
  };
}
