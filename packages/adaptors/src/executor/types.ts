import { Fr } from "@hisoka/wallets";

export interface BundleCall {
  readonly target: string;
  readonly data: string;
  readonly value: bigint;
  readonly requireSuccess: boolean;
  readonly approveToken: string;
  readonly approveAmount: bigint;
  readonly gasLimit: bigint;
  readonly returnDataLimit: bigint;
}

export interface BundleDomain {
  readonly chainId: bigint;
  readonly executor: string;
  readonly darkPool: string;
}

/** `execute` recomputes intentHash and hands it to the pool as the withdraw's intent, a word of its bound hash. */
export interface BuiltBundle {
  readonly intentHash: Fr;
  readonly domain: BundleDomain;
  readonly boundCalls: BundleCall[];
  readonly deadline: bigint;
  readonly trackedAssets: string[];
  readonly recipients: string[];
  readonly encodedBundle: string;
}

/** `IDarkPool.BoundContext`: the words of a proof's bound hash that travel beside the proof. */
export interface BoundContext {
  /** The only allowed msg.sender, or the zero address for anyone. */
  readonly submitter: string;
  /** The last valid block timestamp, or 0 for none. */
  readonly expiry: bigint;
  /** The action's 64-byte sender record. */
  readonly record: readonly [bigint, bigint];
}

/** A proven pool statement with the context it lands under. */
export interface BoundProof {
  readonly proof: Uint8Array | string;
  readonly publicInputs: readonly string[];
  readonly context: BoundContext;
}
