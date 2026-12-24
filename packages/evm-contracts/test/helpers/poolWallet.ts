import { ethers } from "hardhat";
import type { Signer } from "ethers";
import {
  proveDeposit,
  proveJoin,
  proveSplit,
  proveTransfer,
  proveWithdraw,
  type ProofData,
} from "@hisoka/prover";
import type { BoundProof } from "@hisoka/adaptors";
import { KeystoreTree } from "@hisoka/wallets/keystore";
import {
  addressGenerationKey,
  type AddressGenerationKey,
  incomingViewingKey,
  InMemoryPaymentAttempts,
  type IssuedAddress,
  PaymentAttemptLog,
  SeedRoot,
  type SpendingKey,
} from "@hisoka/wallets/keys";
import {
  ComplianceKeyRing,
  DepositLane,
  InMemoryDepositCounters,
  issueAddress,
  noteTreeFromHistory,
  readPoolHistory,
} from "@hisoka/wallets/state";
import {
  assembleDeposit,
  assembleFeeWithdraw,
  assembleJoin,
  assembleSplit,
  assembleTransfer,
  assembleWithdraw,
  type BoundContextWords,
  type FeePairing,
  type OwnedNote,
  ownedNullifier,
  type PoolBinding,
  type SpendChainView,
} from "@hisoka/wallets/tx";
import type { DarkPool, Keystore } from "../../typechain-types";

/** A deployed pool as a wallet reads it. */
export interface PoolSite {
  readonly pool: DarkPool;
  readonly keystore: Keystore;
  readonly chainId: bigint;
  /** The block the keystore was deployed in, or an earlier one. */
  readonly startBlock: number;
}

/** A proof nobody has sent, with the context it lands under and what it spends and mints. */
export interface Proven extends BoundProof {
  readonly proof: string;
  readonly publicInputs: string[];
  readonly context: {
    submitter: string;
    expiry: bigint;
    record: [bigint, bigint];
  };
  readonly boundParamsHash: bigint;
  readonly nullifiers: readonly bigint[];
  /** The leaves it inserts, in statement order. */
  readonly leaves: readonly bigint[];
}

const LOG_SPAN = 2_000;

function proven(
  proof: ProofData,
  a: {
    context: BoundContextWords;
    boundParamsHash: bigint;
    nullifiers: readonly bigint[];
  },
  leaves: readonly bigint[],
): Proven {
  return {
    proof: ethers.hexlify(proof.proof),
    publicInputs: proof.publicInputs,
    context: {
      submitter: a.context.submitter,
      expiry: a.context.expiry,
      record: [a.context.record[0], a.context.record[1]],
    },
    boundParamsHash: a.boundParamsHash,
    nullifiers: a.nullifiers,
    leaves,
  };
}

/**
 * A key-owner wallet on a real pool: it reads the chain the way a wallet does (the pool's logs, the checkpointed
 * root, the keystore's events), assembles with @hisoka/wallets and proves with @hisoka/prover. It sends a deposit,
 * and `view` sends the pool's public `checkpoint()` from the default signer when the saved root is behind the
 * leaves; every spend comes back as a proof for the caller to hand on.
 */
export class PoolWallet {
  private readonly lane = DepositLane.open(
    new InMemoryDepositCounters(),
    0n,
    null,
  );
  private readonly attempts = new PaymentAttemptLog(
    new InMemoryPaymentAttempts(),
  );

  private constructor(
    readonly site: PoolSite,
    private readonly poolAddress: string,
    private readonly spending: SpendingKey,
    private readonly gen: AddressGenerationKey,
    readonly own: IssuedAddress,
  ) {}

  static async open(phrase: string, site: PoolSite): Promise<PoolWallet> {
    const spending = await (
      await SeedRoot.fromMnemonic(phrase)
    ).account(0n, null);
    const gen = addressGenerationKey(
      await incomingViewingKey(spending.fullViewingKey),
    );
    const poolAddress = await site.pool.getAddress();
    return new PoolWallet(
      site,
      poolAddress,
      spending,
      gen,
      await issueAddress(
        gen,
        spending.recovery(poolAddress),
        site.chainId,
        0n,
        null,
      ),
    );
  }

  /** The binding of an action only `submitter` may land (the zero address: anyone), with no expiry. */
  at(submitter: string = ethers.ZeroAddress): PoolBinding {
    return {
      chainId: this.site.chainId,
      pool: this.poolAddress,
      submitter,
      expiry: 0n,
    };
  }

  /** The words a spend proves against, after saving a checkpoint when the pool's latest is behind its leaves. */
  async view(): Promise<SpendChainView> {
    const { pool, keystore, chainId, startBlock } = this.site;
    const read = async () => {
      const toBlock = await ethers.provider.getBlockNumber();
      return readPoolHistory(ethers.provider, {
        chainId,
        pool: this.poolAddress,
        keystore: await keystore.getAddress(),
        fromBlock: startBlock,
        keystoreFromBlock: startBlock,
        toBlock,
        keystoreRoot: BigInt(await keystore.currentRoot({ blockTag: toBlock })),
        maxBlockSpan: LOG_SPAN,
      });
    };
    let history = await read();
    let tree = await noteTreeFromHistory(history);
    if ((await pool.latestCheckpoint())[1] !== BigInt(tree.nextLeafIndex)) {
      await (await pool.checkpoint()).wait();
      history = await read();
      tree = await noteTreeFromHistory(history);
    }
    const [root, leafCount] = await pool.latestCheckpoint();
    if (
      BigInt(root) !== tree.getRoot().toBigInt() ||
      leafCount !== BigInt(tree.nextLeafIndex)
    )
      throw new Error(
        `the pool's checkpoint (${leafCount} leaves) is not the tree read from its logs (${tree.nextLeafIndex} leaves)`,
      );
    const [savedAt] = await pool.rootStamp(root);
    const block = await ethers.provider.getBlock("latest");
    if (block === null) throw new Error("no latest block");
    const ks = await KeystoreTree.fromEvents(
      history.keystore.events,
      BigInt(await keystore.currentRoot()),
    );
    const [, hookRoot] = await pool.spendContext();
    const ring = ComplianceKeyRing.from(history.complianceKeys);
    return {
      root: BigInt(root),
      rootTime: savedAt,
      keystore: { root: ks.root(), currentAt: BigInt(block.timestamp) },
      hookRoot,
      compliance: ring.current().key,
      ring,
      path: (i) => tree.getMerklePath(Number(i)).map((f) => f.toBigInt()),
    };
  }

  private note(
    leafIndex: bigint,
    minted: {
      output: Pick<OwnedNote, "note" | "leaf">;
      holder: OwnedNote["holder"];
    },
  ): OwnedNote {
    return {
      note: minted.output.note,
      leaf: minted.output.leaf,
      leafIndex,
      d: this.own.d,
      nkX: this.own.address.nkX,
      holder: minted.holder,
    };
  }

  /** The nullifier a spend of `note` publishes. */
  async nullifierOf(note: OwnedNote): Promise<bigint> {
    return ownedNullifier(
      this.spending.fullViewingKey,
      { chainId: this.site.chainId, pool: this.poolAddress },
      note,
      (await this.view()).ring.byX(note.note.cMintX),
    );
  }

  /** Proves a deposit of `value` of `assetId` to this wallet's address for `submitter` to land. */
  async proveDeposit(
    assetId: bigint,
    value: bigint,
    submitter?: string,
  ): Promise<Proven & { held(leafIndex: bigint): OwnedNote }> {
    const reservation = await this.lane.reserve();
    const compliance = (await this.view()).compliance;
    const a = await assembleDeposit({
      spending: this.spending,
      at: this.at(submitter),
      compliance,
      to: this.own,
      keystore: null,
      reservation,
      assetId,
      value,
    });
    const proof = await proveDeposit(a.witness);
    await this.lane.landed(reservation);
    return {
      ...proven(proof, a, [a.output.output.leaf]),
      held: (leafIndex) => this.note(leafIndex, a.output),
    };
  }

  /** Deposits `value` of `assetId` from `from`, which holds and has approved the token. */
  async deposit(
    from: Signer,
    assetId: bigint,
    value: bigint,
  ): Promise<OwnedNote> {
    const d = await this.proveDeposit(assetId, value);
    const receipt = await (
      await this.site.pool
        .connect(from)
        .deposit(d.proof, d.publicInputs, d.context)
    ).wait();
    return d.held(await this.leafIndexIn(receipt, d.leaves[0]));
  }

  /** The index the pool gave `leaf` in a mined transaction. */
  async leafIndexIn(
    receipt: {
      logs: readonly { topics: readonly string[]; data: string }[];
    } | null,
    leaf: bigint,
  ): Promise<bigint> {
    for (const log of receipt?.logs ?? []) {
      const parsed = this.site.pool.interface.parseLog(log);
      if (
        parsed !== null &&
        (parsed.name === "NewNote" || parsed.name === "NewPrivateMemo") &&
        BigInt(parsed.args.commitment as string) === leaf
      )
        return parsed.args.leafIndex as bigint;
    }
    throw new Error(`the transaction inserted no leaf 0x${leaf.toString(16)}`);
  }

  /** The change note `p` leaves this wallet once it has landed at `leafIndex`. */
  private changeOf(change: {
    output: Pick<OwnedNote, "note" | "leaf">;
    holder: OwnedNote["holder"];
  }): (leafIndex: bigint) => OwnedNote {
    return (leafIndex) => this.note(leafIndex, change);
  }

  async proveWithdraw(
    input: OwnedNote,
    value: bigint,
    recipient: string,
    intentHash: string,
    submitter?: string,
  ): Promise<Proven & { change(leafIndex: bigint): OwnedNote }> {
    const a = await assembleWithdraw({
      spending: this.spending,
      at: this.at(submitter),
      view: await this.view(),
      keystore: null,
      input,
      value,
      recipient,
      intentHash,
    });
    return {
      ...proven(await proveWithdraw(a.witness), a, [a.change.output.leaf]),
      change: this.changeOf(a.change),
    };
  }

  /** The relayer fee `paired` and its payment id name, paid from `input` to `adapter`, which alone may land it. */
  async proveFee(
    input: OwnedNote,
    value: bigint,
    adapter: string,
    paired: FeePairing,
  ): Promise<Proven> {
    const a = await assembleFeeWithdraw({
      spending: this.spending,
      at: this.at(adapter),
      view: await this.view(),
      keystore: null,
      input,
      value,
      adapter,
      paired,
    });
    return proven(await proveWithdraw(a.witness), a, [a.change.output.leaf]);
  }

  async proveTransfer(
    input: OwnedNote,
    payee: IssuedAddress,
    value: bigint,
    submitter?: string,
  ): Promise<Proven> {
    const a = await assembleTransfer({
      spending: this.spending,
      at: this.at(submitter),
      view: await this.view(),
      keystore: null,
      input,
      payee: payee.address,
      value,
      memo: [0n, 0n],
      attempts: this.attempts,
    });
    return proven(await proveTransfer(a.witness), a, [
      a.payment.leaf,
      a.change.output.leaf,
    ]);
  }

  async proveSplit(
    input: OwnedNote,
    first: bigint,
    submitter?: string,
  ): Promise<Proven> {
    const a = await assembleSplit({
      spending: this.spending,
      at: this.at(submitter),
      view: await this.view(),
      keystore: null,
      input,
      first,
    });
    return proven(await proveSplit(a.witness), a, [
      a.outputs[0].output.leaf,
      a.outputs[1].output.leaf,
    ]);
  }

  async proveJoin(
    inputs: [OwnedNote, OwnedNote],
    submitter?: string,
  ): Promise<Proven> {
    const a = await assembleJoin({
      spending: this.spending,
      at: this.at(submitter),
      view: await this.view(),
      keystore: null,
      inputs,
    });
    return proven(await proveJoin(a.witness), a, [a.output.output.leaf]);
  }
}
