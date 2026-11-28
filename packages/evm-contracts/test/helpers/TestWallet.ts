import { ethers } from "ethers";
import {
  DarkAccount,
  LeanIMT,
  Fr,
  toFr,
  addressToFr,
  completeComplianceHistory,
  isEvenY,
  publicKey,
  pubkeyOwner,
  SelfMintPreflight,
  CIPHERTEXT_KEPT_INDICES,
  COMMITMENT_PREFIX_BYTES,
  HOWL_NOTE_LAYOUT_VERSION,
  RECORD_KIND_INCOMING,
  type HowlNoteRecord,
  type SelfMintAuthorization,
} from "@hisoka/wallets";
import {
  assembleDeposit,
  assembleWithdraw,
  assembleTransfer,
  assembleSplit,
  assembleJoin,
  LocalTreeWitnessSource,
  WitnessSourceError,
} from "@hisoka/wallets/tx";
import type { AssemblyContext, MerkleWitnessSource } from "@hisoka/wallets/tx";
import {
  KeyRepository,
  InMemoryEphemeralCounterStore,
  UtxoRepository,
  ScanEngine,
  WalletNote,
} from "@hisoka/wallets/reference";
import {
  proveDeposit,
  proveWithdraw,
  proveTransfer,
  proveSplit,
  proveJoin,
  provePublicClaim,
  PublicClaimInputs,
  ProofData,
} from "@hisoka/prover";
import { Point } from "@zk-kit/baby-jubjub";
import {
  COMPLIANCE_PK,
  HARDHAT_CHAIN_ID,
  newSeededTree,
  mintSelfNote,
  noteToInput,
  subgroupScalar,
} from "./fixtures";
import { DarkPool, MockERC20 } from "../../typechain-types";

const TEST_COMPLIANCE_HISTORY = completeComplianceHistory({
  genesisPk: COMPLIANCE_PK,
  rotations: [],
  currentPk: COMPLIANCE_PK,
  currentVersion: 1,
});
const TEST_MISS_RECORD: HowlNoteRecord = {
  layoutVersion: HOWL_NOTE_LAYOUT_VERSION,
  recordKind: RECORD_KIND_INCOMING,
  leafIndex: 0,
  commitmentPrefix: new Uint8Array(COMMITMENT_PREFIX_BYTES),
  ephemeralPkX: Fr.ZERO,
  cekWrap: Fr.ZERO,
  ciphertextKept: CIPHERTEXT_KEPT_INDICES.map(() => Fr.ZERO),
};

export interface WithdrawOptions {
  asset?: string;
  recipient?: string;
  intentHash?: Fr;
  /** Nullifier of the note to spend; without it the first unspent note that covers the amount is used. */
  inputNullifier?: Fr;
}

export interface ReceiveAddress {
  inKey: Fr;
  inPub: Point<bigint>;
  index: number;
}

export class TestWallet {
  public account!: DarkAccount;
  public keyRepo!: KeyRepository;
  public utxoRepo!: UtxoRepository;
  public scanEngine!: ScanEngine;
  public tree!: LeanIMT;
  public fromBlock: number = 0;
  public chainId: bigint = HARDHAT_CHAIN_ID;
  private compliancePk: Point<bigint> = COMPLIANCE_PK;
  private complianceHistory = TEST_COMPLIANCE_HISTORY;

  /** Sends every pool call (and a deposit's approval and funds); the owning signer by default. */
  public submitter: ethers.ContractRunner & { address: string };

  private constructor(
    public readonly signer: ethers.ContractRunner & { address: string },
    public readonly darkPool: DarkPool,
    public readonly token: MockERC20,
  ) {
    this.submitter = signer;
  }

  static async create(
    signer: ethers.ContractRunner & {
      address: string;
      signTypedData: ethers.Signer["signTypedData"];
    },
    darkPool: DarkPool,
    token: MockERC20,
    fromBlock?: number,
    /** Version 1 compliance key of the pool; the local fixture key when omitted. */
    compliancePk?: Point<bigint>,
  ) {
    const wallet = new TestWallet(signer, darkPool, token);
    if (compliancePk !== undefined) {
      wallet.compliancePk = compliancePk;
      wallet.complianceHistory = completeComplianceHistory({
        genesisPk: compliancePk,
        rotations: [],
        currentPk: compliancePk,
        currentVersion: 1,
      });
    }
    wallet.account = await DarkAccount.fromSigner(signer);

    const provider = signer.provider;
    const chainId = provider
      ? (await provider.getNetwork()).chainId
      : HARDHAT_CHAIN_ID;
    wallet.chainId = chainId;
    wallet.tree = await newSeededTree(chainId);
    wallet.keyRepo = new KeyRepository(
      wallet.account,
      new InMemoryEphemeralCounterStore(),
    );
    wallet.utxoRepo = new UtxoRepository();
    wallet.fromBlock = fromBlock ?? 0;

    // `scanFloor` is min(fromBlock, deploymentBlock), so leaving deploymentBlock at 0 discards the caller's
    // start block and scans from genesis. Harmless on a fresh chain; on a mainnet fork it is ~25M blocks and
    // every real RPC caps eth_getLogs well below that.
    wallet.scanEngine = new ScanEngine(
      darkPool as unknown as ethers.Contract,
      wallet.keyRepo,
      wallet.utxoRepo,
      wallet.compliancePk,
      wallet.tree,
      undefined,
      wallet.fromBlock,
    );

    return wallet;
  }

  async syncTree(commitment: Fr) {
    await this.tree.insert(commitment);
  }

  get notes(): WalletNote[] {
    return this.utxoRepo.getAllNotes();
  }

  async sync() {
    await this.scanEngine.sync(this.fromBlock);
  }

  getBalance(asset?: string): bigint {
    return this.utxoRepo.getBalance(asset ? addressToFr(asset) : undefined);
  }

  /** The assembler's ports, backed by this wallet's own synced tree. */
  private assemblyCtx(): AssemblyContext {
    return {
      compliancePk: this.compliancePk,
      complianceVersion: 1,
      complianceHistory: this.complianceHistory,
      ...this.selfMintDomain(),
      merkle: this.checkpointedWitnesses(),
    };
  }

  /**
   * Witnesses at the pool's latest checkpoint. A test pool is quiet, so when a note is not under a checkpoint yet
   * the spender saves one itself and retries, as the wallet's quiet-pool fallback does.
   */
  private checkpointedWitnesses(): MerkleWitnessSource {
    const local = new LocalTreeWitnessSource(this.tree, {
      latestCheckpointCount: async () =>
        Number((await this.darkPool.latestCheckpoint()).leafCount),
    });
    return {
      witnessFor: async (leaf, expectedLeafIndex) => {
        try {
          return await local.witnessFor(leaf, expectedLeafIndex);
        } catch (e) {
          if (
            !(e instanceof WitnessSourceError) ||
            e.reason !== "LEAF_NOT_CHECKPOINTED"
          ) {
            throw e;
          }
          await (await this.darkPool.connect(this.signer).checkpoint()).wait();
          return local.witnessFor(leaf, expectedLeafIndex);
        }
      },
    };
  }

  private selfMintDomain() {
    return {
      chainId: this.chainId,
      poolAddress: this.darkPool.target.toString(),
      deploymentAnchor: BigInt(this.fromBlock),
    };
  }

  private async assetFr(asset?: string): Promise<Fr> {
    return addressToFr(asset ?? (await this.token.getAddress()));
  }

  private pickNote(assetFr: Fr, minValue: bigint, nullifier?: Fr): WalletNote {
    const note = this.utxoRepo
      .getUnspentNotes()
      .find(
        (n) =>
          n.note.assetId.equals(assetFr) &&
          n.note.value >= minValue &&
          (nullifier === undefined || n.nullifier.equals(nullifier)),
      );
    if (!note) {
      throw new Error(
        nullifier === undefined
          ? `Insufficient funds: need >= ${minValue} of ${assetFr.toString()}`
          : `Note ${nullifier.toString()} is not an unspent note holding >= ${minValue} of ${assetFr.toString()}`,
      );
    }
    return note;
  }

  private selfMints(count: 1): Promise<readonly [SelfMintAuthorization]>;
  private selfMints(
    count: 2,
  ): Promise<readonly [SelfMintAuthorization, SelfMintAuthorization]>;
  private async selfMints(count: 1 | 2) {
    const preflight = new SelfMintPreflight({
      allocator: { next: () => this.keyRepo.nextSelfEphemeral() },
      discovery: {
        probeFirst: (tags) =>
          Promise.resolve(
            tags.map((tag) => ({
              tag,
              record: TEST_MISS_RECORD,
              occurrenceCount: 0,
            })),
          ),
        fetchOccurrences: () => Promise.resolve([]),
        fetchLeafBlock: () => Promise.resolve([]),
      },
      history: this.complianceHistory,
      ownerCommitment: await pubkeyOwner(await this.keyRepo.getSelfSpendPub()),
      domain: this.selfMintDomain(),
    });
    return count === 1 ? preflight.take(1) : preflight.take(2);
  }

  async getReceiveAddress(): Promise<ReceiveAddress> {
    const addr = await this.keyRepo.nextIncomingAddress();
    return { inKey: addr.inKey, inPub: addr.inPub, index: addr.index };
  }

  async deposit(amount: bigint, asset?: string) {
    const assetFr = await this.assetFr(asset);
    const [selfMint] = await this.selfMints(1);
    const spendScalar = await this.account.getSelfSpendKey();
    const assembled = await assembleDeposit(this.assemblyCtx(), {
      value: amount,
      assetId: assetFr,
      spendScalar,
      selfMint,
    });
    const built = assembled.minted;

    const proof = await proveDeposit(assembled.inputs);

    let tokenContract = this.token;
    if (asset && asset !== (await this.token.getAddress())) {
      tokenContract = new ethers.Contract(
        asset,
        this.token.interface,
        this.signer,
      ) as unknown as MockERC20;
    }

    await (
      await tokenContract
        .connect(this.submitter)
        .approve(await this.darkPool.getAddress(), amount)
    ).wait();
    const tx = await this.darkPool
      .connect(this.submitter)
      .deposit(proof.proof, proof.publicInputs);
    const receipt = await tx.wait();

    return { commitment: built.commitment, receipt };
  }

  async withdraw(
    amount: bigint,
    options: WithdrawOptions = {},
  ): Promise<ProofData> {
    const assetFr = await this.assetFr(options.asset);
    const recipient = options.recipient ?? this.signer.address;
    const intentHash = options.intentHash ?? toFr(0n);

    const input = this.pickNote(assetFr, amount, options.inputNullifier);
    const [changeMint] = await this.selfMints(1);

    // Delegated to the shipped assembler, so this suite grades @hisoka/wallets rather than a parallel copy.
    // Change derivation, parents packing and the merkle-index cross-check all live in the assembler.
    const assembled = await assembleWithdraw(this.assemblyCtx(), {
      input: {
        note: noteToInput(input.note),
        leaf: input.commitment,
        leafIndex: Number(input.leafIndex),
        spendScalar: input.spendScalar,
      },
      value: amount,
      recipient: addressToFr(recipient),
      selfSpendScalar: await this.account.getSelfSpendKey(),
      changeMint,
      intentHash,
    });
    const proof = await proveWithdraw(assembled.inputs);

    if (!intentHash.isZero()) {
      return proof;
    }

    const tx = await this.darkPool
      .connect(this.submitter)
      .withdraw(proof.proof, proof.publicInputs);
    await tx.wait();
    return proof;
  }

  async transfer(
    amount: bigint,
    recipientInPub: Point<bigint>,
    asset?: string,
  ) {
    const assetFr = await this.assetFr(asset);
    const input = this.pickNote(assetFr, amount);

    // The emitted memo eph_pub must be even-y so its y is recoverable off-chain; roll until even.
    let memoEph = subgroupScalar(ethers.toBigInt(ethers.randomBytes(16)));
    while (!isEvenY(publicKey(memoEph))) {
      memoEph = subgroupScalar(ethers.toBigInt(ethers.randomBytes(16)));
    }

    const [changeMint] = await this.selfMints(1);
    // The assembler sets PARENTS_HIDDEN on the memo and packs the change note's parents.
    const assembled = await assembleTransfer(this.assemblyCtx(), {
      input: {
        note: noteToInput(input.note),
        leaf: input.commitment,
        leafIndex: Number(input.leafIndex),
        spendScalar: input.spendScalar,
      },
      value: amount,
      recipientInPub,
      selfSpendScalar: await this.account.getSelfSpendKey(),
      memoEph,
      changeMint,
    });
    const memo = assembled.memo;
    const change = assembled.change;
    const proof = await proveTransfer(assembled.inputs);
    const tx = await this.darkPool
      .connect(this.submitter)
      .privateTransfer(proof.proof, proof.publicInputs);
    await tx.wait();

    return {
      memoCommitment: memo.commitment,
      changeCommitment: change.commitment,
      publicInputs: proof.publicInputs,
    };
  }

  async split(amountA: bigint, amountB: bigint, asset?: string) {
    const assetFr = await this.assetFr(asset);
    const input = this.pickNote(assetFr, amountA + amountB);
    const selfMints = await this.selfMints(2);

    // amountB is implied: the assembler derives output 2 as the remainder, which is what the circuit
    // conserves. Passing both would let a caller state a total that does not add up.
    const assembled = await assembleSplit(this.assemblyCtx(), {
      input: {
        note: noteToInput(input.note),
        leaf: input.commitment,
        leafIndex: Number(input.leafIndex),
        spendScalar: input.spendScalar,
      },
      value1: amountA,
      selfSpendScalar: await this.account.getSelfSpendKey(),
      selfMints,
    });
    const out1 = assembled.out1;
    const out2 = assembled.out2;
    if (out2.note.value.toBigInt() !== amountB) {
      throw new Error(
        `split remainder ${out2.note.value.toBigInt()} does not match requested ${amountB}`,
      );
    }
    const proof = await proveSplit(assembled.inputs);
    const tx = await this.darkPool
      .connect(this.submitter)
      .split(proof.proof, proof.publicInputs);
    await tx.wait();

    return { commitment1: out1.commitment, commitment2: out2.commitment };
  }

  async join(asset?: string) {
    const assetFr = await this.assetFr(asset);
    const notes = this.utxoRepo
      .getUnspentNotes()
      .filter((n) => n.note.assetId.equals(assetFr))
      .sort((a, b) => Number(a.leafIndex) - Number(b.leafIndex));
    if (notes.length < 2) {
      throw new Error("join requires >= 2 unspent notes of the asset");
    }
    const [noteA, noteB] = notes;
    const [selfMint] = await this.selfMints(1);
    // The assembler sorts the pair ascending itself, so the sort above is belt and braces.
    const assembled = await assembleJoin(this.assemblyCtx(), {
      inputA: {
        note: noteToInput(noteA.note),
        leaf: noteA.commitment,
        leafIndex: Number(noteA.leafIndex),
        spendScalar: noteA.spendScalar,
      },
      inputB: {
        note: noteToInput(noteB.note),
        leaf: noteB.commitment,
        leafIndex: Number(noteB.leafIndex),
        spendScalar: noteB.spendScalar,
      },
      selfSpendScalar: await this.account.getSelfSpendKey(),
      selfMint,
    });
    const out = assembled.out;
    const proof = await proveJoin(assembled.inputs);
    const tx = await this.darkPool
      .connect(this.submitter)
      .join(proof.proof, proof.publicInputs);
    await tx.wait();

    return { commitment: out.commitment };
  }

  async claimPublic(
    args: {
      memoId: string;
      ownerX: bigint;
      ownerY: bigint;
      asset: string;
      value: bigint;
      timelock: bigint;
      salt: bigint;
    },
    recipientSk: Fr,
  ) {
    const assetFr = addressToFr(args.asset);
    const { eph } = await this.keyRepo.nextSelfEphemeral();
    const spendScalar = await this.account.getSelfSpendKey();
    const noteOut = await mintSelfNote(eph, args.value, spendScalar, assetFr);

    const inputs: PublicClaimInputs = {
      memoId: toFr(args.memoId),
      compliancePk: COMPLIANCE_PK,
      currentTimestamp: Math.floor(Date.now() / 1000),
      val: toFr(args.value),
      assetId: assetFr,
      timelock: toFr(args.timelock),
      ownerX: toFr(args.ownerX),
      ownerY: toFr(args.ownerY),
      salt: toFr(args.salt),
      recipientSk,
      noteOut: noteOut.note,
      eph,
    };

    const proof = await provePublicClaim(inputs);
    const tx = await this.darkPool
      .connect(this.submitter)
      .publicClaim(proof.proof, proof.publicInputs);
    await tx.wait();

    return { commitment: noteOut.commitment };
  }
}
