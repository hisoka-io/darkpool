import {
  getAddress,
  Mnemonic,
  Signature,
  type TypedDataDomain,
  type TypedDataField,
} from "ethers";
import { type AffinePoint, fixedBase } from "../note/grumpkin.js";
import { SpendingKey } from "./account.js";
import { constantTimeEqual } from "./constantTime.js";
import { GroupDoorKey } from "./groupDoor.js";
import { kdf, KEY_LABELS } from "./labels.js";
import { assertRestorable } from "./scan.js";

export class SeedError extends Error {
  constructor(message: string) {
    super(`seed: ${message}`);
    this.name = "SeedError";
  }
}

export type SignerLoginFailure = "SIGNER_FAILED" | "NON_DETERMINISTIC_SIGNER";

export class SignerLoginError extends Error {
  constructor(
    readonly reason: SignerLoginFailure,
    message: string,
    cause?: unknown,
  ) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = "SignerLoginError";
  }
}

/** The one method of an EVM signer that signature login needs (an ethers v6 `Signer` satisfies it). */
export interface TypedDataSigner {
  signTypedData(
    domain: TypedDataDomain,
    types: Record<string, TypedDataField[]>,
    value: Record<string, string>,
  ): Promise<string>;
}

// No chainId or verifyingContract: the root is one identity across every chain and pool deployment, and the named
// domain is what a wallet shows the user, so a page asking for a plain personal_sign can never obtain this signature.
export const SIGNER_LOGIN_DOMAIN: TypedDataDomain = {
  name: "Hisoka",
  version: "1",
};
export const SIGNER_LOGIN_TYPES: Record<string, TypedDataField[]> = {
  HisokaAccountRoot: [{ name: "action", type: "string" }],
};
export const SIGNER_LOGIN_MESSAGE: Record<string, string> = {
  action:
    "Derive my Hisoka shielded account. This signature is the account secret: sign it only inside a Hisoka wallet.",
};

const BIP39_SEED_BYTES = 64;
const SIGNATURE_BYTES = 65;
// 31 bytes always sit below p, so each chunk is a canonical field element and no two byte strings share words.
const CHUNK_BYTES = 31;

function chunkWords(bytes: Uint8Array): bigint[] {
  const words: bigint[] = [];
  for (let at = 0; at < bytes.length; at += CHUNK_BYTES) {
    let v = 0n;
    for (const b of bytes.subarray(at, at + CHUNK_BYTES))
      v = (v << 8n) | BigInt(b);
    words.push(v);
  }
  return words;
}

function hexBytes(hex: string): Uint8Array {
  const body = hex.startsWith("0x") ? hex.slice(2) : hex;
  return Uint8Array.from(body.match(/../g) ?? [], (h) => parseInt(h, 16));
}

function signatureBytes(signature: string): Uint8Array {
  const sig = Signature.from(signature);
  const bytes = new Uint8Array(SIGNATURE_BYTES);
  bytes.set(hexBytes(sig.r), 0);
  bytes.set(hexBytes(sig.s), 32);
  bytes[64] = sig.yParity;
  return bytes;
}

/** A key that receives a group secret's on-chain copy (groups wrap one copy to each member). */
export interface GroupCopyKey {
  readonly index: bigint;
  readonly secret: bigint;
  readonly publicKey: AffinePoint;
}

/**
 * The wallet's root secret `sk_root`, from a BIP-39 recovery phrase or a deterministic EIP-712 signature. It derives
 * every account (`account(k)`), the PSS state key and the group copy keys; no viewing tier holds it or anything
 * derived beside the accounts, so handing out a viewing key never opens PSS state or a group copy.
 */
export class SeedRoot {
  #root: bigint;

  private constructor(root: bigint) {
    this.#root = root;
  }

  static async fromMnemonic(phrase: string): Promise<SeedRoot> {
    let seed: string;
    try {
      seed = Mnemonic.fromPhrase(phrase).computeSeed();
    } catch (cause) {
      throw new SeedError(
        `the recovery phrase is not a valid BIP-39 phrase: ${cause instanceof Error ? cause.message : String(cause)}`,
      );
    }
    const bytes = hexBytes(seed);
    if (bytes.length !== BIP39_SEED_BYTES)
      throw new SeedError(`BIP-39 seed has ${bytes.length} bytes, not 64`);
    return new SeedRoot(await kdf(KEY_LABELS.SEED_ROOT, chunkWords(bytes)));
  }

  /**
   * The root from an EIP-712 signature over a fixed Hisoka domain. The signer is asked twice and both signatures
   * must match: an MPC or randomised-nonce signer would otherwise yield a different, empty account on every login.
   * The signature is the root secret and is never returned or stored.
   */
  static async fromSigner(signer: TypedDataSigner): Promise<SeedRoot> {
    const sign = async (attempt: number): Promise<Uint8Array> => {
      try {
        return signatureBytes(
          await signer.signTypedData(
            SIGNER_LOGIN_DOMAIN,
            SIGNER_LOGIN_TYPES,
            SIGNER_LOGIN_MESSAGE,
          ),
        );
      } catch (cause) {
        throw new SignerLoginError(
          "SIGNER_FAILED",
          `signature login: the signer refused or returned an invalid EIP-712 signature on request ${attempt} of 2`,
          cause,
        );
      }
    };
    const first = await sign(1);
    const second = await sign(2);
    // The signature is the root secret, so the comparison must not leak where the two first differ.
    if (!constantTimeEqual(first, second)) {
      throw new SignerLoginError(
        "NON_DETERMINISTIC_SIGNER",
        "signature login: the signer returned two different signatures for the same message, so it cannot derive a stable account; log in with the recovery phrase instead",
      );
    }
    return new SeedRoot(await kdf(KEY_LABELS.SIGNER_ROOT, chunkWords(first)));
  }

  /**
   * Account `k`, refused when a seed-only restore would not reach it: `highestActive` is the highest account with
   * activity on chain (null: none), and account `k + 1` opens only once account `k` has some.
   */
  async account(k: bigint, highestActive: bigint | null): Promise<SpendingKey> {
    assertRestorable("account", k, highestActive);
    return SpendingKey.derive(this.#root, k);
  }

  /** The 32-byte key PSS encrypts wallet state under. */
  async stateKey(): Promise<Uint8Array> {
    const k = await kdf(KEY_LABELS.STATE, [this.#root]);
    return hexBytes(k.toString(16).padStart(64, "0"));
  }

  /**
   * Copy key `index` for groups: a member hands its public key to a group's creation, which posts the group secret
   * encrypted to it on chain. A fresh index per group means no key repeats across groups, so the copies of one member
   * share no static value; a restore scans indexes to a gap limit and tries each against the chain's copies, so an
   * index past that window is refused: `highestUsed` is the highest index a posted copy opens under (null: none).
   */
  async groupCopyKey(
    index: bigint,
    highestUsed: bigint | null,
  ): Promise<GroupCopyKey> {
    assertRestorable("groupCopy", index, highestUsed);
    const secret = await kdf(KEY_LABELS.GROUP_COPY, [this.#root, index]);
    if (secret === 0n) throw new SeedError("group copy key derived to zero");
    return { index, secret, publicKey: await fixedBase(secret) };
  }

  /**
   * The door key a member brings to the group it joins under copy key `index`, for pool `pool` on `chainId`:
   * `gds = H_GROUP_DOOR([sk_root, index, chainId, pool])`, a keyed hash of the seed on its own label. Nothing from the
   * group (its secret, its copy keys, any Grumpkin scalar) enters it, so the group's door rests on the members' hash
   * keys alone. The restore window is the copy key's.
   */
  async groupDoorKey(
    index: bigint,
    chainId: bigint,
    pool: string,
    highestUsed: bigint | null,
  ): Promise<GroupDoorKey> {
    assertRestorable("groupCopy", index, highestUsed);
    const seed = await kdf(KEY_LABELS.GROUP_DOOR, [
      this.#root,
      index,
      chainId,
      BigInt(getAddress(pool)),
    ]);
    if (seed === 0n) throw new SeedError("group door seed derived to zero");
    const pubSeed = await kdf(KEY_LABELS.RECOVERY_SEED, [seed]);
    if (pubSeed === 0n)
      throw new SeedError("group door public seed derived to zero");
    return GroupDoorKey.create(seed, pubSeed, index, chainId, pool);
  }

  toJSON(): never {
    throw new SeedError("refusing to serialise the root secret");
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return "SeedRoot <redacted>";
  }
}
