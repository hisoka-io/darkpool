import { Fr } from "@aztec/foundation/fields";
import type { DerivedEph } from "../types/ephemeral.js";
import {
  Mnemonic,
  Signature,
  type TypedDataDomain,
  type TypedDataField,
} from "ethers";
import { Point } from "@zk-kit/baby-jubjub";
import { Kdf } from "../crypto/Kdf.js";
import { toReducedFr } from "../crypto/fields.js";
import { IDarkAccount } from "../interfaces.js";
import {
  CanonicalAddress,
  PublicIncomingAddress,
  canonicalIncomingAddress,
  canonicalPublicAddress,
  canonicalSelfTag,
  deriveIncomingKey,
  derivePublicIncomingKey,
  deriveSelfEphemeral,
  deriveSelfSpendKey,
  deriveViewKey,
  publicKey,
} from "../note/keys.js";

const MNEMONIC_LABEL = "hisoka.mnemonic";
const ROOT_LABEL = "hisoka.root";
const PSS_STATE_LABEL = "hisoka.pss.state";

async function mnemonicToSeed(mnemonic: string): Promise<Uint8Array> {
  const encoder = new TextEncoder();
  const passwordBytes = encoder.encode(mnemonic);
  const saltBytes = encoder.encode("mnemonic");
  return new Promise((resolve, reject) => {
    crypto.subtle
      .importKey("raw", passwordBytes, { name: "PBKDF2" }, false, [
        "deriveBits",
      ])
      .then((baseKey) =>
        crypto.subtle.deriveBits(
          {
            name: "PBKDF2",
            salt: saltBytes,
            iterations: 2048,
            hash: "SHA-512",
          },
          baseKey,
          512,
        ),
      )
      .then((bits) => resolve(new Uint8Array(bits)))
      .catch(reject);
  });
}

class DerivationError extends Error {
  constructor(msg: string) {
    super(`DarkAccount Derivation: ${msg}`);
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

// No chainId or verifyingContract: the account is one identity across every chain and pool deployment,
// and the named domain is what a wallet shows the user, so a page asking for a plain personal_sign can
// never obtain this signature.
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

function signatureBytes(signature: string): Uint8Array {
  const sig = Signature.from(signature);
  const bytes = new Uint8Array(65);
  bytes.set(Buffer.from(sig.r.slice(2), "hex"), 0);
  bytes.set(Buffer.from(sig.s.slice(2), "hex"), 32);
  bytes[64] = sig.yParity;
  return bytes;
}

// The signature is the root secret, so the comparison must not leak where the two first differ.
function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export class DarkAccount implements IDarkAccount {
  // #private (not TS `private`): key material is unreachable via spread/Object.keys/structuredClone.
  #skRoot: Fr;
  #skView?: Fr;
  #selfSpend?: Fr;
  #stateKey?: Fr;

  private constructor(skRoot: Fr) {
    this.#skRoot = skRoot;
  }

  public toJSON(): never {
    throw new DerivationError("refusing to serialize key material");
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return "DarkAccount <redacted>";
  }

  public async getViewKey(): Promise<Fr> {
    if (this.#skView === undefined) {
      this.#skView = await deriveViewKey(this.#skRoot);
    }
    return this.#skView;
  }

  public async getIncomingKey(index: bigint): Promise<Fr> {
    return deriveIncomingKey(await this.getViewKey(), index);
  }

  public async getIncomingPub(index: bigint): Promise<Point<bigint>> {
    return publicKey(await this.getIncomingKey(index));
  }

  public async getPublicIncomingKey(index: bigint): Promise<Fr> {
    return derivePublicIncomingKey(await this.getViewKey(), index);
  }

  public async getPublicIncomingPub(index: bigint): Promise<Point<bigint>> {
    return publicKey(await this.getPublicIncomingKey(index));
  }

  public async getSelfEphemeral(index: bigint): Promise<DerivedEph> {
    return deriveSelfEphemeral(await this.getViewKey(), index);
  }

  public async getSelfSpendKey(): Promise<Fr> {
    if (this.#selfSpend === undefined) {
      this.#selfSpend = await deriveSelfSpendKey(await this.getViewKey());
    }
    return this.#selfSpend;
  }

  public async getSelfSpendPub(): Promise<Point<bigint>> {
    return publicKey(await this.getSelfSpendKey());
  }

  /** Derived from the root secret, beside the view key rather than under it, so PSS state keys stay
   *  domain-separated from the note key tree. The view key is spend material (it derives every incoming
   *  and self spend key), so it must never be shared. */
  public async getStateKey(): Promise<Fr> {
    if (this.#stateKey === undefined) {
      this.#stateKey = await Kdf.derive(PSS_STATE_LABEL, this.#skRoot);
    }
    return this.#stateKey;
  }

  public async canonicalIncomingAddress(
    startIndex: bigint,
  ): Promise<CanonicalAddress> {
    return canonicalIncomingAddress(await this.getViewKey(), startIndex);
  }

  public async canonicalSelfTag(startIndex: bigint): Promise<CanonicalAddress> {
    return canonicalSelfTag(await this.getViewKey(), startIndex);
  }

  public async canonicalPublicAddress(
    index: bigint,
  ): Promise<PublicIncomingAddress> {
    return canonicalPublicAddress(await this.getViewKey(), index);
  }

  public static async fromMnemonic(mnemonic: string): Promise<DarkAccount> {
    let canonicalPhrase: string;
    try {
      canonicalPhrase = Mnemonic.fromPhrase(mnemonic).phrase;
    } catch {
      throw new DerivationError("Invalid mnemonic");
    }
    const seedBytes = await mnemonicToSeed(canonicalPhrase);
    const seedHex = Array.from(seedBytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    const skRoot = await Kdf.derive(
      MNEMONIC_LABEL,
      toReducedFr("0x" + seedHex),
    );
    return new DarkAccount(skRoot);
  }

  /**
   * Derives the account from an EIP-712 signature over a fixed Hisoka domain. The signer is asked twice and
   * both signatures must match: an MPC or randomised-nonce signer would otherwise yield a different, empty
   * account on every login. The signature IS the root secret and is never returned or stored.
   */
  public static async fromSigner(
    signer: TypedDataSigner,
  ): Promise<DarkAccount> {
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
    if (!constantTimeEqual(first, second)) {
      throw new SignerLoginError(
        "NON_DETERMINISTIC_SIGNER",
        "signature login: the signer returned two different signatures for the same message, so it cannot derive a stable account; log in with the recovery phrase instead",
      );
    }
    const skRoot = await Kdf.derive(
      ROOT_LABEL,
      toReducedFr("0x" + Buffer.from(first).toString("hex")),
    );
    return new DarkAccount(skRoot);
  }
}
