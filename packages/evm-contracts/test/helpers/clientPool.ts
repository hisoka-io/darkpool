import { ethers } from "hardhat";
import type { Signer, TransactionRequest } from "ethers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  ClientError,
  type ClientDeps,
  type ClientProvider,
  HowlClient,
  type PoolConfig,
} from "@hisoka/wallet-runtime/client";
import { LOCAL_PROVER } from "../../scripts/howl-client";
import { RealProofPool } from "./realProofPool";

export const USER_SEED = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
export const RIVAL_SEED =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/** A real pool with real proofs and wallet clients on it. */
export interface ClientPool {
  readonly rp: RealProofPool;
  readonly token: string;
  readonly config: PoolConfig;
  readonly user: HardhatEthersSigner;
  readonly rival: HardhatEthersSigner;
  open(
    signer: Signer,
    mnemonic: string,
    changes?: Partial<ClientDeps>,
  ): Promise<HowlClient>;
}

export async function deployClientPool(): Promise<ClientPool> {
  const [user, pauser, upgrader, hardPauser, rival] = await ethers.getSigners();
  const startBlock = await ethers.provider.getBlockNumber();
  const rp = await RealProofPool.deploy({
    admin: user,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: 0x0c0ffee5eedn,
  });
  const config: PoolConfig = {
    chainId: rp.chainId,
    pool: rp.addresses.pool,
    keystore: rp.addresses.keystore,
    startBlock,
  };
  await (await rp.token.mint(rival.address, 1_000_000n)).wait();
  return {
    rp,
    token: await rp.token.getAddress(),
    config,
    user,
    rival,
    open: async (signer, mnemonic, changes = {}) =>
      HowlClient.open({
        provider: ethers.provider as unknown as ClientProvider,
        signer,
        config,
        seed: await SeedRoot.fromMnemonic(mnemonic),
        prover: LOCAL_PROVER,
        logSpan: 64,
        receiptPollMs: 20,
        receiptTimeoutMs: 120_000,
        log: () => undefined,
        ...changes,
      }),
  };
}

/** `signer`, with `send` in place of its sendTransaction. */
export function sendingThrough(
  signer: HardhatEthersSigner,
  send: (
    tx: TransactionRequest,
  ) => ReturnType<HardhatEthersSigner["sendTransaction"]>,
): Signer {
  return new Proxy(signer, {
    get(target, prop) {
      if (prop === "sendTransaction") return send;
      const value: unknown = Reflect.get(target, prop, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

/** The client error `action` is refused with. */
export async function clientRefusal(
  action: Promise<unknown>,
): Promise<ClientError> {
  try {
    await action;
  } catch (err) {
    if (err instanceof ClientError) return err;
    throw err;
  }
  throw new Error("the action was not refused");
}
