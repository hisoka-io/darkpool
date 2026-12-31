import { ethers, upgrades } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type {
  ContractTransactionReceipt,
  ContractTransactionResponse,
} from "ethers";
import {
  assertCircuitsFresh,
  proveComplianceKey,
  proveDeposit,
  proveJoin,
  proveSplit,
  proveTransfer,
  proveWithdraw,
  type ProofData,
  type ResidentTransferSession,
  type SelfOutput,
  type WithdrawInputs,
} from "@hisoka/prover";
import {
  addressHandle,
  fixedBase,
  type AffinePoint,
} from "@hisoka/wallets/note";
import { KeystoreTree, type KeystoreLeaf } from "@hisoka/wallets/keystore";
import type { DarkPool, Keystore, MockERC20 } from "../../typechain-types";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { unlimitedOutflow } from "./poolGuards";
import { deployVerifierAddress } from "./verifiers";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  assetId as assetIdOf,
  boundParamsHash,
  withdrawActionParams,
  type BoundContext,
} from "./statement";
import {
  PARENTS_HIDDEN,
  PoolMirror,
  freshEph,
  keystoreOf,
  messages,
  noteLeaf,
  outputNote,
  packParents,
  selfOutput,
  sign,
  spendContext,
  spendNullifier,
  type Owned,
  type Spender,
} from "./noteActions";

// One pool on the generated verifiers and a real Keystore, with C = c*G for a c the test knows, and the proof
// builders the real-proof suites and the gas bench share. Witness assembly is test-only (noteActions.ts).

export const REAL_KEYSTORE_WINDOW = 6n * 60n * 60n;

const PROVEN_CIRCUITS = [
  "compliance_key",
  "deposit",
  "withdraw",
  "transfer",
  "join",
  "split",
  "posting",
  "keystore_register",
  "keystore_rotate",
];

export interface WithdrawProofArgs {
  input: Owned;
  value: bigint;
  recipient: string;
  ctx?: BoundContext;
  circuitId?: number;
  chainOffset?: bigint;
  poolAddress?: string;
  hookRoot?: bigint;
  ksRoot?: string;
  /** action_params of the bound hash; a plain withdraw with a zero intent when omitted. */
  actionParams?: string;
  /** The change output to prove; a fresh one when omitted. Passing an earlier proof's change re-proves its statement. */
  change?: SelfOutput;
  /** The root time the proof claims in its time word; the pool's stamp of the root when omitted. */
  rootTime?: bigint;
  /** The compliance key the input was minted under; the pool's current key when omitted. */
  cMint?: AffinePoint;
  /** Proves the assembled inputs; the withdraw circuit when omitted (a rule circuit of the withdraw family otherwise). */
  prove?: (inputs: WithdrawInputs) => Promise<ProofData>;
}

export class RealProofPool {
  readonly gas: Record<string, bigint> = {};
  accountLeaf: KeystoreLeaf | undefined;

  private constructor(
    readonly pool: DarkPool,
    readonly keystore: Keystore,
    readonly token: MockERC20,
    /** The pool's current compliance key: statements and new notes use it. Reassign after a rotation. */
    public c: AffinePoint,
    readonly chainId: bigint,
    readonly asset: bigint,
    readonly mirror: PoolMirror,
    readonly ksTree: KeystoreTree,
    /** Pool, verifier and keystore addresses by name. */
    readonly addresses: Readonly<Record<string, string>>,
  ) {}

  /** Deploys the six note verifiers, a Keystore on its two generated verifiers, the pool and one token that
   *  `admin` holds and has approved to the pool, with that token's outflow limits set past any balance a suite holds. `registryFor`, when given, deploys the verifier registry for the
   *  six verifiers (in circuit id order) and the compliance key proof's verifier, and the pool grants it VERIFIER_REGISTRY_ROLE in place of `upgrader`.
   *  `governor`, when given, takes the pool's admin and upgrader roles in place of `admin` and `upgrader`, as the
   *  Timelock does in production; `admin` still holds and approves the token. `implementation`, when given, names a
   *  test-only subclass of DarkPool to put behind the proxy (it runs DarkPool.initialize), with its constructor
   *  arguments and the libraries it links beyond DarkPool's. `proveKey` proves the compliance key the pool starts
   *  with; the compliance_key circuit when omitted. */
  static async deploy(args: {
    admin: HardhatEthersSigner;
    pauser: HardhatEthersSigner;
    upgrader: HardhatEthersSigner;
    hardPauser: HardhatEthersSigner;
    complianceSecret: bigint;
    proveKey?: (key: AffinePoint) => Promise<ProofData>;
    registryFor?: (
      verifiers: readonly string[],
      complianceKeyVerifier: string,
    ) => Promise<string>;
    governor?: string;
    implementation?: {
      name: string;
      constructorArgs: readonly unknown[];
      libraries: Readonly<Record<string, string>>;
    };
  }): Promise<RealProofPool> {
    await assertCircuitsFresh(PROVEN_CIRCUITS);
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const c = await fixedBase(args.complianceSecret);
    const v = (name: string) => deployVerifierAddress(name);
    const addresses: Record<string, string> = {};
    for (const n of [
      "Deposit",
      "Withdraw",
      "Transfer",
      "Join",
      "Split",
      "Posting",
    ])
      addresses[n] = await v(`${n}Verifier`);
    addresses.ComplianceKey = await v("ComplianceKeyVerifier");
    const keyProof = await (args.proveKey ?? proveComplianceKey)(c);
    const keystore = (await (
      await ethers.getContractFactory("Keystore")
    ).deploy(
      await v("KeystoreRegisterVerifier"),
      await v("KeystoreRotateVerifier"),
      REAL_KEYSTORE_WINDOW,
    )) as unknown as Keystore;
    const registry =
      args.registryFor === undefined
        ? args.upgrader.address
        : await args.registryFor(
            ["Deposit", "Withdraw", "Transfer", "Join", "Split", "Posting"].map(
              (n) => addresses[n],
            ),
            addresses.ComplianceKey,
          );
    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    const Factory = await ethers.getContractFactory(
      args.implementation?.name ?? "DarkPool",
      {
        libraries: {
          ...(await deployDarkPoolLibraries(await pos.getAddress())),
          ...args.implementation?.libraries,
        },
      },
    );
    const pool = (await upgrades.deployProxy(
      Factory,
      [
        [
          addresses.Deposit,
          addresses.Withdraw,
          addresses.Transfer,
          addresses.Join,
          addresses.Split,
          addresses.Posting,
          await keystore.getAddress(),
          c.x,
          c.y,
          0,
          args.governor ?? args.admin.address,
          args.pauser.address,
          args.governor ?? args.upgrader.address,
          registry,
          args.hardPauser.address,
          addresses.ComplianceKey,
          keyProof.proof,
        ],
      ],
      args.implementation === undefined
        ? {
            kind: "uups",
            initializer: "initialize",
            unsafeAllow: ["external-library-linking"],
          }
        : {
            kind: "uups",
            initializer: "initialize",
            constructorArgs: [...args.implementation.constructorArgs],
            unsafeAllow: [
              "external-library-linking",
              "constructor",
              "state-variable-immutable",
              "missing-initializer",
            ],
          },
    )) as unknown as DarkPool;
    addresses.pool = await pool.getAddress();
    addresses.keystore = await keystore.getAddress();
    const token = (await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("Real", "REAL", 18)) as unknown as MockERC20;
    await token.mint(args.admin.address, 10n ** 24n);
    await token.connect(args.admin).approve(addresses.pool, 10n ** 24n);
    await unlimitedOutflow(
      pool,
      await token.getAddress(),
      args.governor ?? args.upgrader.address,
    );
    return new RealProofPool(
      pool,
      keystore,
      token,
      c,
      chainId,
      assetIdOf(await token.getAddress(), chainId),
      await PoolMirror.create(pool, chainId),
      await KeystoreTree.create(),
      addresses,
    );
  }

  /** The proof builders over a pool someone else deployed, minting under its current compliance key and spending
   *  through its keystore. The mirror starts at the genesis leaf and follows only the receipts handed to it, so the
   *  pool must hold no other note yet, unless `replayFrom` names the block to replay the pool's transactions from. */
  static async attach(
    pool: DarkPool,
    token: MockERC20,
    replayFrom?: number,
  ): Promise<RealProofPool> {
    await assertCircuitsFresh(PROVEN_CIRCUITS);
    const poolAddr = await pool.getAddress();
    const leaves = await pool.getNextLeafIndex();
    if (leaves !== 1n && replayFrom === undefined)
      throw new Error(
        `pool ${poolAddr} holds ${leaves} leaves; attach needs a pool with only its genesis leaf`,
      );
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const mirror = await PoolMirror.create(pool, chainId);
    if (replayFrom !== undefined) {
      const logs = await ethers.provider.getLogs({
        address: poolAddr,
        fromBlock: replayFrom,
        toBlock: "latest",
      });
      for (const hash of new Set(logs.map((l) => l.transactionHash)))
        await mirror.follow(
          (await ethers.provider.getTransactionReceipt(
            hash,
          )) as ContractTransactionReceipt | null,
        );
      if (BigInt(mirror.nextLeafIndex()) !== leaves)
        throw new Error(
          `pool ${poolAddr} holds ${leaves} leaves, its transactions from block ${replayFrom} insert up to ${mirror.nextLeafIndex()}`,
        );
    }
    const [x, y] = await pool.complianceKey();
    const [keystoreAddr] = await pool.spendContext();
    const keystore = (await ethers.getContractAt(
      "Keystore",
      keystoreAddr,
    )) as unknown as Keystore;
    return new RealProofPool(
      pool,
      keystore,
      token,
      { x, y },
      chainId,
      assetIdOf(await token.getAddress(), chainId),
      mirror,
      await KeystoreTree.create(),
      { pool: poolAddr, keystore: keystoreAddr },
    );
  }

  /** Mines `tx`, records its gas under `label` and follows its events into the mirror; returns the new leaf
   *  indexes. */
  async land(
    label: string,
    tx: Promise<ContractTransactionResponse>,
  ): Promise<number[]> {
    const receipt = await (await tx).wait();
    if (receipt === null) throw new Error(`${label}: no receipt`);
    this.gas[label] = receipt.gasUsed;
    return this.mirror.follow(receipt);
  }

  /** Saves a checkpoint at the mirror's root when the pool's latest one is behind it; a spend proves against it. */
  async syncCheckpoint(): Promise<void> {
    if (BigInt((await this.pool.latestCheckpoint())[0]) !== this.mirror.root())
      await (await this.pool.checkpoint()).wait();
  }

  bound(circuitId: number, actionParams?: string, ctx = OPEN_CONTEXT): bigint {
    return boundParamsHash({
      chainId: this.chainId,
      pool: this.addresses.pool,
      circuitId,
      ctx,
      actionParams,
    });
  }

  private ksWitness(s: Spender) {
    if (s.account === undefined) return keystoreOf(s);
    if (this.accountLeaf === undefined)
      throw new Error("an account spender needs its registered keystore leaf");
    return keystoreOf(s, this.accountLeaf, this.ksTree.path(s.account.slot));
  }

  /** The spend authority of `s` over message `m`: keys, keystore witness, the input's mint key, signature. */
  async spender(s: Spender, m: bigint, cMint: AffinePoint = this.c) {
    return {
      ak: s.ak,
      nk: s.nk,
      ownerTag: s.ownerTag,
      keystore: this.ksWitness(s),
      cMint,
      signature: await sign(s, m),
    };
  }

  /** The spend prefix of a proof bound to `bound`, at the latest block over the mirror's root. */
  async context(
    bound: bigint,
    hookRoot?: bigint,
    ksRoot?: string,
    rootTime?: bigint,
  ) {
    const { context } = await spendContext({
      pool: this.pool,
      mirror: this.mirror,
      keystoreRoot: ksRoot ?? (await this.keystore.currentRoot()),
      bound,
      c: this.c,
      hookRoot,
    });
    if (rootTime === undefined) return context;
    const proofNow = context.timeWord & ((1n << 64n) - 1n);
    return { ...context, timeWord: proofNow | (rootTime << 64n) };
  }

  async depositProof(
    owner: Spender,
    value: bigint,
    ctx: BoundContext = OPEN_CONTEXT,
    boundOverride?: bigint,
    asset: bigint = this.asset,
    eph: bigint = freshEph(),
  ): Promise<{ proof: ProofData; note: Owned["note"] }> {
    const note = await outputNote({
      c: this.c,
      eph,
      owner: owner.owner,
      assetId: asset,
      value,
      parents: 0n,
    });
    const handle =
      owner.account === undefined
        ? 0n
        : await addressHandle(owner.account.accountId, owner.account.blind);
    const proof = await proveDeposit({
      boundParamsHash:
        boundOverride ?? this.bound(CIRCUIT.DEPOSIT, undefined, ctx),
      compliancePk: this.c,
      note,
      isAccount: owner.account !== undefined,
      ak: owner.ak,
      handle,
      nkPub: owner.nkPub,
      ownerTag: owner.ownerTag,
      eph,
    });
    return { proof, note };
  }

  /** Proves and lands a deposit of `asset` from the token holder, under `eph` (a fresh one when omitted); returns the
   *  minted note. */
  async landDeposit(
    label: string,
    owner: Spender,
    value: bigint,
    asset: bigint = this.asset,
    eph?: bigint,
  ): Promise<Owned> {
    const { proof, note } = await this.depositProof(
      owner,
      value,
      OPEN_CONTEXT,
      undefined,
      asset,
      eph,
    );
    const [index] = await this.land(
      label,
      this.pool.deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    );
    return { note, index: BigInt(index), owner };
  }

  async withdrawProof(args: WithdrawProofArgs) {
    const s = args.input.owner;
    const b = boundParamsHash({
      chainId: this.chainId + (args.chainOffset ?? 0n),
      pool: args.poolAddress ?? this.addresses.pool,
      circuitId: args.circuitId ?? CIRCUIT.WITHDRAW,
      ctx: args.ctx ?? OPEN_CONTEXT,
      actionParams:
        args.actionParams ??
        withdrawActionParams(args.recipient, ethers.ZeroHash),
    });
    const context = await this.context(
      b,
      args.hookRoot,
      args.ksRoot,
      args.rootTime,
    );
    const asset = args.input.note.assetId;
    const change =
      args.change ??
      (await selfOutput(
        s,
        this.c,
        asset,
        args.input.note.value - args.value,
        packParents(args.input.index, 0n),
      ));
    const m = await messages.withdraw(
      await spendNullifier(args.input, args.cMint ?? this.c),
      await noteLeaf(change.note),
      args.value,
      asset,
      b,
    );
    const proof = await (args.prove ?? proveWithdraw)({
      context,
      recipient: BigInt(args.recipient),
      withdrawValue: args.value,
      spender: await this.spender(s, m, args.cMint),
      input: this.mirror.input(args.input),
      change,
    });
    return { proof, change };
  }

  async transferProof(
    input: Owned,
    payee: Spender,
    value: bigint,
    session?: ResidentTransferSession,
  ) {
    const s = input.owner;
    const b = this.bound(CIRCUIT.TRANSFER);
    const context = await this.context(b);
    const viewKey = payee.view ?? (await fixedBase(0x71e3n + payee.nk));
    const payEph = freshEph();
    const payNote = await outputNote({
      c: this.c,
      eph: payEph,
      owner: payee.owner,
      assetId: this.asset,
      value,
      parents: PARENTS_HIDDEN,
    });
    const change = await selfOutput(
      s,
      this.c,
      this.asset,
      input.note.value - value,
      packParents(input.index, 0n),
    );
    const memo: [bigint, bigint] = [0x6d656d6fn, 0n];
    const m = await messages.transfer(
      await spendNullifier(input, this.c),
      await noteLeaf(payNote),
      viewKey.x,
      memo,
      await noteLeaf(change.note),
      b,
    );
    const proof = await proveTransfer(
      {
        context,
        spender: await this.spender(s, m),
        input: this.mirror.input(input),
        payment: {
          note: payNote,
          eph: payEph,
          payeeIsAccount: false,
          payeeAk: payee.ak,
          payeeHandle: 0n,
          payeeNkX: payee.nkPub.x,
          payeeOwnerTag: payee.ownerTag,
          payeeView: viewKey,
          memo,
        },
        change,
      },
      session,
    );
    return { proof, payNote, change };
  }

  /** Splits `input` into two self notes of `values`. */
  async splitProof(input: Owned, values: readonly [bigint, bigint]) {
    const s = input.owner;
    const b = this.bound(CIRCUIT.SPLIT);
    const context = await this.context(b);
    const parents = packParents(input.index, 0n);
    const o1 = await selfOutput(s, this.c, this.asset, values[0], parents);
    const o2 = await selfOutput(s, this.c, this.asset, values[1], parents);
    const m = await messages.split(
      await spendNullifier(input, this.c),
      await noteLeaf(o1.note),
      await noteLeaf(o2.note),
      b,
    );
    const proof = await proveSplit({
      context,
      spender: await this.spender(s, m),
      input: this.mirror.input(input),
      outputs: [o1, o2],
    });
    return { proof, outputs: [o1, o2] as const };
  }

  /** Joins `a` and `b` (same owner, `a` first in tree order) into one self note of their sum. */
  async joinProof(a: Owned, b: Owned) {
    const s = a.owner;
    const bound = this.bound(CIRCUIT.JOIN);
    const context = await this.context(bound);
    const out = await selfOutput(
      s,
      this.c,
      this.asset,
      a.note.value + b.note.value,
      packParents(a.index, b.index),
    );
    const m = await messages.join(
      await spendNullifier(a, this.c),
      await spendNullifier(b, this.c),
      await noteLeaf(out.note),
      bound,
    );
    const proof = await proveJoin({
      context,
      spender: await this.spender(s, m),
      inputs: [this.mirror.input(a), this.mirror.input(b)],
      blindB: 0n,
      output: out,
    });
    return { proof, output: out };
  }
}
