import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { existsSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { ContractTransactionResponse } from "ethers";
import {
  proveDeposit,
  proveJoin,
  proveKeystoreRegister,
  proveSplit,
  proveTransfer,
  proveWithdraw,
  type ProofData,
} from "@hisoka/prover";
import {
  addressHandle,
  fixedBase,
  type AffinePoint,
} from "@hisoka/wallets/note";
import {
  KeystoreTree,
  leafHash,
  registrationLeaf,
  type KeystoreLeaf,
} from "@hisoka/wallets/keystore";
import {
  backwardTrace,
  forwardTrace,
  localComplianceEcdh,
  openRow,
  type ComplianceView,
} from "@hisoka/wallets/threshold";
import type {
  DarkPool,
  Keystore,
  MockERC20,
  VerifierGasProbe,
} from "../../typechain-types";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  assetId as assetIdOf,
  b32,
  boundParamsHash,
  withdrawActionParams,
  type BoundContext,
} from "../helpers/statement";
import {
  PARENTS_HIDDEN,
  PoolMirror,
  accountSpender,
  diversified,
  freshEph,
  keySpender,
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
} from "../helpers/noteActions";

// Every note circuit end to end with real proofs on one pool: deposit, transfer, split, join, withdraw, a keystore
// account's spend, a diversified address's spend and a hatch exit under a soft pause, then the context refusals and
// the compliance trace in both directions over the chain they built.

const C_SECRET = 0x0c0ffee5eedn;
const KS_WINDOW = 6n * 60n * 60n;

// Proofs come from the prover's bundled bytecode, so a circuit edited without a rebuild would prove stale bytecode.
function newestSourceMs(dir: string): { path: string; ms: number } {
  let best = { path: "", ms: 0 };
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (["target", "node_modules", "experimental"].includes(entry.name))
        continue;
      const inner = newestSourceMs(p);
      if (inner.ms > best.ms) best = inner;
    } else if (entry.name.endsWith(".nr") || entry.name === "Nargo.toml") {
      const ms = statSync(p).mtimeMs;
      if (ms > best.ms) best = { path: p, ms };
    }
  }
  return best;
}

function assertProverFresh(): void {
  const dist = resolve(process.cwd(), "../prover/dist/index.js");
  if (!existsSync(dist))
    throw new Error(
      `prover bundle missing at ${dist}: run the prover build before this suite`,
    );
  const src = newestSourceMs(resolve(process.cwd(), "../circuits"));
  if (statSync(dist).mtimeMs < src.ms)
    throw new Error(
      `prover bundle is older than ${src.path}: rebuild the prover, or this suite proves old circuits`,
    );
}

function corruptProof(proof: Uint8Array): string {
  const bytes = ethers.getBytesCopy(proof);
  bytes[32] ^= 0x01;
  return ethers.hexlify(bytes);
}

type Submit = (proof: Uint8Array | string, pi: string[]) => Promise<unknown>;

/** The pristine proof is accepted (simulated) while a corrupted proof and a change to any one public input are each
 *  refused, so every refusal comes from the change. */
async function assertEveryInputBound(submit: Submit, p: ProofData) {
  await submit(p.proof, p.publicInputs);
  await expect(submit(corruptProof(p.proof), p.publicInputs)).to.be.reverted;
  for (let i = 0; i < p.publicInputs.length; i++) {
    const pi = [...p.publicInputs];
    pi[i] = b32(BigInt(pi[i]) + 1n);
    await expect(submit(p.proof, pi), `public input [${i}]`).to.be.reverted;
  }
}

describe("Real proofs end to end on the note circuits", function () {
  this.timeout(1_800_000);

  let pool: DarkPool;
  let keystore: Keystore;
  let token: MockERC20;
  let admin: HardhatEthersSigner;
  let pauser: HardhatEthersSigner;
  let upgrader: HardhatEthersSigner;
  let relayer: HardhatEthersSigner;
  let hardPauser: HardhatEthersSigner;
  let C: AffinePoint;
  let chainId: bigint;
  let asset: bigint;
  let mirror: PoolMirror;
  const ksTree = { tree: undefined as KeystoreTree | undefined };
  const verifiers: Record<string, string> = {};
  const samples: Record<string, ProofData> = {};
  const gas: Record<string, bigint> = {};

  let alice: Spender;
  let bob: Spender;
  let aliceD: Spender;
  let account: Spender;
  let accountLeaf: KeystoreLeaf;
  const notes: Record<string, Owned> = {};

  async function land(
    label: string,
    tx: Promise<ContractTransactionResponse>,
  ): Promise<number[]> {
    const receipt = await (await tx).wait();
    if (receipt === null) throw new Error(`${label}: no receipt`);
    gas[label] = receipt.gasUsed;
    return mirror.follow(receipt);
  }

  function bound(circuitId: number, actionParams?: string, ctx = OPEN_CONTEXT) {
    return boundParamsHash({
      chainId,
      pool: verifiers.pool,
      circuitId,
      ctx,
      actionParams,
    });
  }

  async function ksWitness(s: Spender) {
    if (s.account === undefined) return keystoreOf(s);
    const tree = ksTree.tree;
    if (tree === undefined) throw new Error("keystore tree not built");
    return keystoreOf(s, accountLeaf, tree.path(s.account.slot));
  }

  async function deposit(
    owner: Spender,
    value: bigint,
    ctx: BoundContext = OPEN_CONTEXT,
    boundOverride?: bigint,
  ): Promise<{ proof: ProofData; note: Owned["note"] }> {
    const eph = freshEph();
    const note = await outputNote({
      c: C,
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
      boundParamsHash: boundOverride ?? bound(CIRCUIT.DEPOSIT, undefined, ctx),
      compliancePk: C,
      note,
      isAccount: owner.account !== undefined,
      ak: owner.ak,
      handle,
      nkPub: owner.nkPub,
      eph,
    });
    return { proof, note };
  }

  async function landDeposit(label: string, owner: Spender, value: bigint) {
    const { proof, note } = await deposit(owner, value);
    const [index] = await land(
      label,
      pool.deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    );
    samples.deposit ??= proof;
    return { note, index: BigInt(index), owner };
  }

  async function withdrawProof(args: {
    input: Owned;
    value: bigint;
    recipient: string;
    ctx?: BoundContext;
    circuitId?: number;
    chainOffset?: bigint;
    poolAddress?: string;
    hookRoot?: bigint;
    ksRoot?: string;
  }) {
    const ctx = args.ctx ?? OPEN_CONTEXT;
    const s = args.input.owner;
    const b = boundParamsHash({
      chainId: chainId + (args.chainOffset ?? 0n),
      pool: args.poolAddress ?? verifiers.pool,
      circuitId: args.circuitId ?? CIRCUIT.WITHDRAW,
      ctx,
      actionParams: withdrawActionParams(args.recipient, ethers.ZeroHash),
    });
    const { context } = await spendContext({
      pool,
      mirror,
      keystoreRoot: args.ksRoot ?? (await keystore.currentRoot()),
      bound: b,
      c: C,
      hookRoot: args.hookRoot,
    });
    const change = await selfOutput(
      s,
      C,
      asset,
      args.input.note.value - args.value,
      packParents(args.input.index, 0n),
    );
    const nf = await spendNullifier(args.input, C);
    const m = await messages.withdraw(
      nf,
      await noteLeaf(change.note),
      args.value,
      asset,
      b,
    );
    const proof = await proveWithdraw({
      context,
      recipient: BigInt(args.recipient),
      withdrawValue: args.value,
      spender: {
        ak: s.ak,
        nk: s.nk,
        keystore: await ksWitness(s),
        cMint: C,
        signature: await sign(s, m),
      },
      input: mirror.input(args.input),
      change,
    });
    return { proof, change };
  }

  async function landWithdraw(
    label: string,
    input: Owned,
    value: bigint,
    recipient: string,
  ): Promise<Owned> {
    const { proof, change } = await withdrawProof({ input, value, recipient });
    const before = await token.balanceOf(recipient);
    const [index] = await land(
      label,
      pool
        .connect(relayer)
        .withdraw(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ),
    );
    expect((await token.balanceOf(recipient)) - before).to.equal(value);
    samples.withdraw ??= proof;
    return { note: change.note, index: BigInt(index), owner: input.owner };
  }

  async function transferProof(input: Owned, payee: Spender, value: bigint) {
    const s = input.owner;
    const b = bound(CIRCUIT.TRANSFER);
    const { context } = await spendContext({
      pool,
      mirror,
      keystoreRoot: await keystore.currentRoot(),
      bound: b,
      c: C,
    });
    const viewKey = await fixedBase(0x71e3n + payee.nk);
    const payEph = freshEph();
    const payNote = await outputNote({
      c: C,
      eph: payEph,
      owner: payee.owner,
      assetId: asset,
      value,
      parents: PARENTS_HIDDEN,
    });
    const change = await selfOutput(
      s,
      C,
      asset,
      input.note.value - value,
      packParents(input.index, 0n),
    );
    const memo: [bigint, bigint] = [0x6d656d6fn, 0n];
    const m = await messages.transfer(
      await spendNullifier(input, C),
      await noteLeaf(payNote),
      viewKey.x,
      memo,
      await noteLeaf(change.note),
      b,
    );
    const proof = await proveTransfer({
      context,
      spender: {
        ak: s.ak,
        nk: s.nk,
        keystore: await ksWitness(s),
        cMint: C,
        signature: await sign(s, m),
      },
      input: mirror.input(input),
      payment: {
        note: payNote,
        eph: payEph,
        payeeIsAccount: false,
        payeeAk: payee.ak,
        payeeHandle: 0n,
        payeeNkX: payee.nkPub.x,
        payeeView: viewKey,
        memo,
      },
      change,
    });
    return { proof, payNote, change };
  }

  async function transfer(
    label: string,
    input: Owned,
    payee: Spender,
    value: bigint,
  ): Promise<{ payment: Owned; change: Owned }> {
    const s = input.owner;
    const { proof, payNote, change } = await transferProof(input, payee, value);
    samples.transfer ??= proof;
    if (label === "transfer")
      await assertEveryInputBound(
        (p, pi) =>
          pool.connect(relayer).privateTransfer.staticCall(p, pi, OPEN_CONTEXT),
        proof,
      );
    const [payIndex, changeIndex] = await land(
      label,
      pool
        .connect(relayer)
        .privateTransfer(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    );
    return {
      payment: { note: payNote, index: BigInt(payIndex), owner: payee },
      change: { note: change.note, index: BigInt(changeIndex), owner: s },
    };
  }

  before(async function () {
    assertProverFresh();
    [admin, pauser, upgrader, relayer, hardPauser] = await ethers.getSigners();
    chainId = (await ethers.provider.getNetwork()).chainId;
    C = await fixedBase(C_SECRET);
    const v = async (name: string) =>
      (
        await (
          await ethers.getContractFactory(
            `contracts/verifiers/${name}.sol:HonkVerifier`,
          )
        ).deploy()
      ).getAddress();
    for (const n of ["Deposit", "Withdraw", "Transfer", "Join", "Split"])
      verifiers[n] = await v(`${n}Verifier`);
    keystore = (await (
      await ethers.getContractFactory("Keystore")
    ).deploy(
      await v("KeystoreRegisterVerifier"),
      await v("KeystoreRotateVerifier"),
      KS_WINDOW,
    )) as unknown as Keystore;
    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    const Factory = await ethers.getContractFactory("DarkPool", {
      libraries: await deployDarkPoolLibraries(await pos.getAddress()),
    });
    pool = (await upgrades.deployProxy(
      Factory,
      [
        [
          verifiers.Deposit,
          verifiers.Withdraw,
          verifiers.Transfer,
          verifiers.Join,
          verifiers.Split,
          await keystore.getAddress(),
          C.x,
          C.y,
          0,
          admin.address,
          pauser.address,
          upgrader.address,
          upgrader.address,
          hardPauser.address,
        ],
      ],
      {
        kind: "uups",
        initializer: "initialize",
        unsafeAllow: ["external-library-linking"],
      },
    )) as unknown as DarkPool;
    verifiers.pool = await pool.getAddress();
    token = (await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("Real", "REAL", 18)) as unknown as MockERC20;
    await token.mint(admin.address, 10n ** 24n);
    await token.approve(verifiers.pool, 10n ** 24n);
    asset = assetIdOf(await token.getAddress(), chainId);
    mirror = await PoolMirror.create(pool, chainId);
    ksTree.tree = await KeystoreTree.create();

    alice = await keySpender(0xa11cen, 0x8a11cen);
    bob = await keySpender(0xb0bn, 0x8b0bn);
    aliceD = await diversified(alice, 0xd1ae5n);
    account = await accountSpender({
      ask: 0xacc0a7n,
      slot: 4242n,
      accSecret: 0x5ec2e7n,
      blind: 0xb11dn,
      nk: 0x8acc0n,
    });
  });

  after(function () {
    for (const [label, g] of Object.entries(gas))
      console.log(`      real-proof gas ${label}: ${g}`);
  });

  it("deposit: mints the note at index 1 and pulls the exact value; every public input is bound", async function () {
    const { proof, note } = await deposit(alice, 100n);
    await assertEveryInputBound(
      (p, pi) => pool.deposit.staticCall(p, pi, OPEN_CONTEXT),
      proof,
    );
    const before = await token.balanceOf(verifiers.pool);
    const [index] = await land(
      "deposit",
      pool.deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    );
    samples.deposit = proof;
    expect(index).to.equal(1);
    const row = mirror.getLeaf(1);
    expect(row?.ciphertext).to.deep.equal(
      proof.publicInputs.slice(7, 12).map((w) => BigInt(w)),
    );
    const opened = await openRow(
      row ?? { leaf: 0n, ephX: 0n, ciphertext: [] },
      {
        ecdh: localComplianceEcdh(C_SECRET),
        keyXs: [C.x],
      },
    );
    expect(opened?.note).to.deep.equal(note);
    expect((await token.balanceOf(verifiers.pool)) - before).to.equal(100n);
    notes.aliceDeposit = { note, index: 1n, owner: alice };
  });

  it("transfer: pays bob 30 and returns 70 to alice; every public input is bound", async function () {
    const { payment, change } = await transfer(
      "transfer",
      notes.aliceDeposit,
      bob,
      30n,
    );
    expect([payment.index, change.index]).to.deep.equal([2n, 3n]);
    notes.bobPayment = payment;
    notes.aliceChange = change;
  });

  it("split: alice's 70 becomes 40 and 30 under her own owner", async function () {
    const s = alice;
    const input = notes.aliceChange;
    const b = bound(CIRCUIT.SPLIT);
    const { context } = await spendContext({
      pool,
      mirror,
      keystoreRoot: await keystore.currentRoot(),
      bound: b,
      c: C,
    });
    const parents = packParents(input.index, 0n);
    const o1 = await selfOutput(s, C, asset, 40n, parents);
    const o2 = await selfOutput(s, C, asset, 30n, parents);
    const m = await messages.split(
      await spendNullifier(input, C),
      await noteLeaf(o1.note),
      await noteLeaf(o2.note),
      b,
    );
    const proof = await proveSplit({
      context,
      spender: {
        ak: s.ak,
        nk: s.nk,
        keystore: await ksWitness(s),
        cMint: C,
        signature: await sign(s, m),
      },
      input: mirror.input(input),
      outputs: [o1, o2],
    });
    samples.split = proof;
    await assertEveryInputBound(
      (p, pi) => pool.connect(relayer).split.staticCall(p, pi, OPEN_CONTEXT),
      proof,
    );
    const [i1, i2] = await land(
      "split",
      pool
        .connect(relayer)
        .split(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    );
    notes.split40 = { note: o1.note, index: BigInt(i1), owner: s };
    notes.split30 = { note: o2.note, index: BigInt(i2), owner: s };
  });

  it("join: alice's 40 and 30 become one note of 70", async function () {
    const s = alice;
    const [a, bIn] = [notes.split40, notes.split30];
    const b = bound(CIRCUIT.JOIN);
    const { context } = await spendContext({
      pool,
      mirror,
      keystoreRoot: await keystore.currentRoot(),
      bound: b,
      c: C,
    });
    const out = await selfOutput(
      s,
      C,
      asset,
      70n,
      packParents(a.index, bIn.index),
    );
    const m = await messages.join(
      await spendNullifier(a, C),
      await spendNullifier(bIn, C),
      await noteLeaf(out.note),
      b,
    );
    const proof = await proveJoin({
      context,
      spender: {
        ak: s.ak,
        nk: s.nk,
        keystore: await ksWitness(s),
        cMint: C,
        signature: await sign(s, m),
      },
      inputs: [mirror.input(a), mirror.input(bIn)],
      blindB: 0n,
      output: out,
    });
    samples.join = proof;
    await assertEveryInputBound(
      (p, pi) => pool.connect(relayer).join.staticCall(p, pi, OPEN_CONTEXT),
      proof,
    );
    const [i] = await land(
      "join",
      pool.connect(relayer).join(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    );
    notes.joined = { note: out.note, index: BigInt(i), owner: s };
  });

  it("withdraw: alice takes 50 of the joined 70 to a recipient and keeps 20; every public input is bound", async function () {
    const recipient = ethers.Wallet.createRandom().address;
    const { proof, change } = await withdrawProof({
      input: notes.joined,
      value: 50n,
      recipient,
    });
    await assertEveryInputBound(
      (p, pi) =>
        pool
          .connect(relayer)
          .withdraw.staticCall(p, pi, OPEN_CONTEXT, ethers.ZeroHash),
      proof,
    );
    const before = await token.balanceOf(recipient);
    const [i] = await land(
      "withdraw",
      pool
        .connect(relayer)
        .withdraw(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ),
    );
    samples.withdraw = proof;
    expect((await token.balanceOf(recipient)) - before).to.equal(50n);
    notes.aliceRest = { note: change.note, index: BigInt(i), owner: alice };
  });

  it("keystore account: registers with a real proof, receives a deposit and spends it under the keystore root", async function () {
    const tree = ksTree.tree;
    if (tree === undefined || account.account === undefined)
      throw new Error("keystore fixture missing");
    const slot = account.account.slot;
    accountLeaf = await registrationLeaf({
      slot,
      accSecret: account.account.accSecret,
      spendKey: account.ak,
    });
    const reg = await proveKeystoreRegister({
      slot,
      path: tree.path(slot),
      accSecret: account.account.accSecret,
      spendKey: account.ak,
    });
    await (await keystore.register(reg.proof, reg.publicInputs)).wait();
    await tree.set(slot, await leafHash(accountLeaf));
    expect(await keystore.currentRoot()).to.equal(b32(tree.root()));

    const dep = await landDeposit("deposit to account", account, 60n);
    const recipient = ethers.Wallet.createRandom().address;
    notes.accountChange = await landWithdraw(
      "withdraw by account",
      dep,
      25n,
      recipient,
    );
    expect(notes.accountChange.note.owner).to.equal(account.owner);
  });

  it("diversified address: bob pays alice's diversified address, which then spends with its own nullifier scalar", async function () {
    expect(aliceD.nk).to.not.equal(alice.nk);
    expect(aliceD.owner).to.not.equal(alice.owner);
    const { payment, change } = await transfer(
      "transfer to diversified",
      notes.bobPayment,
      aliceD,
      12n,
    );
    notes.bobChange = change;
    notes.aliceDPayment = payment;
    notes.aliceDRest = await landWithdraw(
      "withdraw by diversified",
      payment,
      5n,
      ethers.Wallet.createRandom().address,
    );
  });

  it("hatch under a soft pause: transfers stop, an account's withdraw exits at the keystore head root and low-word now", async function () {
    await (await pool.connect(pauser).pause()).wait();
    try {
      const refused = await transferProof(notes.aliceRest, bob, 1n);
      await expect(
        pool
          .connect(relayer)
          .privateTransfer.staticCall(
            refused.proof.proof,
            refused.proof.publicInputs,
            OPEN_CONTEXT,
          ),
      ).to.be.revertedWithCustomError(pool, "EnforcedPause");
      const recipient = ethers.Wallet.createRandom().address;
      const { proof, change } = await withdrawProof({
        input: notes.accountChange,
        value: 5n,
        recipient,
      });
      const word = BigInt(proof.publicInputs[1]);
      const block = await ethers.provider.getBlock("latest");
      expect(word & ((1n << 64n) - 1n)).to.equal(BigInt(block?.timestamp ?? 0));
      expect(word >> 64n).to.not.equal(0n);
      expect(proof.publicInputs[2]).to.equal(await keystore.currentRoot());
      const before = await token.balanceOf(recipient);
      const [i] = await land(
        "hatch withdraw by account (soft pause)",
        pool
          .connect(relayer)
          .withdraw(
            proof.proof,
            proof.publicInputs,
            OPEN_CONTEXT,
            ethers.ZeroHash,
          ),
      );
      expect((await token.balanceOf(recipient)) - before).to.equal(5n);
      notes.accountChange = {
        note: change.note,
        index: BigInt(i),
        owner: account,
      };
    } finally {
      await (await pool.connect(admin).unpause()).wait();
    }
  });

  describe("context refusals with real proofs", function () {
    let harnessAddr: string;
    const noteLibErr = async () =>
      ethers.getContractAt("NoteLibHarness", harnessAddr);

    before(async function () {
      harnessAddr = await (
        await (await ethers.getContractFactory("NoteLibHarness")).deploy()
      ).getAddress();
    });

    it("a deposit proof bound to another chain id, pool or circuit id is refused", async function () {
      const other = (
        ctx: BoundContext,
        patch: Partial<Parameters<typeof boundParamsHash>[0]>,
      ) =>
        boundParamsHash({
          chainId,
          pool: verifiers.pool,
          circuitId: CIRCUIT.DEPOSIT,
          ctx,
          ...patch,
        });
      for (const [label, b] of [
        ["chain id", other(OPEN_CONTEXT, { chainId: chainId + 1n })],
        [
          "pool",
          other(OPEN_CONTEXT, { pool: ethers.Wallet.createRandom().address }),
        ],
        ["circuit id", other(OPEN_CONTEXT, { circuitId: CIRCUIT.WITHDRAW })],
      ] as const) {
        const { proof } = await deposit(alice, 3n, OPEN_CONTEXT, b);
        await expect(
          pool.deposit.staticCall(
            proof.proof,
            proof.publicInputs,
            OPEN_CONTEXT,
          ),
          label,
        ).to.be.revertedWithCustomError(pool, "BoundParamsMismatch");
      }
    });

    it("a deposit proof locked to one submitter is refused from another, and past its expiry from anyone", async function () {
      const locked: BoundContext = {
        submitter: admin.address,
        expiry: 0n,
        record: [0n, 0n],
      };
      const { proof } = await deposit(alice, 4n, locked);
      const noteLib = await noteLibErr();
      await expect(
        pool
          .connect(relayer)
          .deposit.staticCall(proof.proof, proof.publicInputs, locked),
      ).to.be.revertedWithCustomError(noteLib, "SubmitterMismatch");
      const now = BigInt(
        (await ethers.provider.getBlock("latest"))?.timestamp ?? 0,
      );
      const expiring: BoundContext = {
        submitter: ethers.ZeroAddress,
        expiry: now + 60n,
        record: [0n, 0n],
      };
      const late = await deposit(alice, 5n, expiring);
      await ethers.provider.send("evm_increaseTime", [120]);
      await ethers.provider.send("evm_mine", []);
      await expect(
        pool.deposit.staticCall(
          late.proof.proof,
          late.proof.publicInputs,
          expiring,
        ),
      ).to.be.revertedWithCustomError(noteLib, "BoundParamsExpired");
    });

    it("a withdraw proof is refused at the fee entrypoint, and with a hook root or keystore root the pool does not hold", async function () {
      const recipient = ethers.Wallet.createRandom().address;
      const plain = await withdrawProof({
        input: notes.aliceRest,
        value: 1n,
        recipient,
      });
      const stale = await withdrawProof({
        input: notes.aliceRest,
        value: 1n,
        recipient,
        hookRoot: 7n,
      });
      await expect(
        pool
          .connect(relayer)
          .withdraw.staticCall(
            stale.proof.proof,
            stale.proof.publicInputs,
            OPEN_CONTEXT,
            ethers.ZeroHash,
          ),
      ).to.be.revertedWithCustomError(pool, "HookRootStale");
      const forged = await withdrawProof({
        input: notes.aliceRest,
        value: 1n,
        recipient,
        ksRoot: b32(0x5eed5n),
      });
      await expect(
        pool
          .connect(relayer)
          .withdraw.staticCall(
            forged.proof.proof,
            forged.proof.publicInputs,
            OPEN_CONTEXT,
            ethers.ZeroHash,
          ),
      ).to.be.revertedWithCustomError(keystore, "KeystoreRootNotRecent");
      await expect(
        pool
          .connect(relayer)
          .withdrawFee.staticCall(
            plain.proof.proof,
            plain.proof.publicInputs,
            OPEN_CONTEXT,
            ethers.ZeroHash,
          ),
      ).to.be.revertedWithCustomError(pool, "FeeNotPaired");
    });

    it("the hook root moves only through the timelocked role, and a proof carrying the new root lands", async function () {
      const H = 0x4004n;
      for (const who of [pauser, hardPauser, admin])
        await expect(
          pool.connect(who).setHookRoot.staticCall(H),
        ).to.be.revertedWithCustomError(
          pool,
          "AccessControlUnauthorizedAccount",
        );
      await (await pool.connect(upgrader).setHookRoot(H)).wait();
      const recipient = ethers.Wallet.createRandom().address;
      const { proof, change } = await withdrawProof({
        input: notes.aliceRest,
        value: 2n,
        recipient,
      });
      expect(BigInt(proof.publicInputs[3])).to.equal(H);
      const [i] = await land(
        "withdraw under a set hook root",
        pool
          .connect(relayer)
          .withdraw(
            proof.proof,
            proof.publicInputs,
            OPEN_CONTEXT,
            ethers.ZeroHash,
          ),
      );
      notes.aliceRest = { note: change.note, index: BigInt(i), owner: alice };
    });
  });

  it("a statement one word short is refused at every entrypoint before any context check", async function () {
    const short = (p: ProofData) =>
      [p.proof, p.publicInputs.slice(0, -1)] as const;
    const d = short(samples.deposit);
    const t = short(samples.transfer);
    const sp = short(samples.split);
    const j = short(samples.join);
    const w = short(samples.withdraw);
    for (const [label, call] of [
      ["deposit", () => pool.deposit.staticCall(d[0], d[1], OPEN_CONTEXT)],
      [
        "transfer",
        () => pool.privateTransfer.staticCall(t[0], t[1], OPEN_CONTEXT),
      ],
      ["split", () => pool.split.staticCall(sp[0], sp[1], OPEN_CONTEXT)],
      ["join", () => pool.join.staticCall(j[0], j[1], OPEN_CONTEXT)],
      [
        "withdraw",
        () =>
          pool.withdraw.staticCall(w[0], w[1], OPEN_CONTEXT, ethers.ZeroHash),
      ],
    ] as const)
      await expect(call(), label).to.be.revertedWithCustomError(
        pool,
        "InvalidInputsLength",
      );
  });

  it("prices each verifier and the verify gas of one more public input", async function () {
    const probe = (await (
      await ethers.getContractFactory("VerifierGasProbe")
    ).deploy()) as unknown as VerifierGasProbe;
    const byPi: [number, bigint][] = [];
    for (const [name, key] of [
      ["deposit", "Deposit"],
      ["withdraw", "Withdraw"],
      ["transfer", "Transfer"],
      ["split", "Split"],
      ["join", "Join"],
    ] as const) {
      const s = samples[name];
      const g = await probe.measure(verifiers[key], s.proof, s.publicInputs);
      gas[`verify ${name} (${s.publicInputs.length} public inputs)`] = g;
      if (name !== "deposit") byPi.push([s.publicInputs.length, g]);
    }
    // Least squares over the four LOG_N 14 verifiers: verify gas per public input word.
    const n = BigInt(byPi.length);
    const sx = byPi.reduce((a, [x]) => a + BigInt(x), 0n);
    const sy = byPi.reduce((a, [, y]) => a + y, 0n);
    const sxx = byPi.reduce((a, [x]) => a + BigInt(x * x), 0n);
    const sxy = byPi.reduce((a, [x, y]) => a + BigInt(x) * y, 0n);
    const slope = (n * sxy - sx * sy) / (n * sxx - sx * sx);
    gas["verify per public input (ks_root's verify cost)"] = slope;
    expect(slope).to.be.greaterThan(0n);
    expect(slope).to.be.lessThan(5_000n);
  });

  it("compliance traces every note forward to its spend and every payment back to its source", async function () {
    const view: ComplianceView = {
      ecdh: localComplianceEcdh(C_SECRET),
      keyXs: [C.x],
    };
    const fwd = await forwardTrace(1, mirror, view);
    expect(fwd.truncated).to.deep.equal([]);
    for (const k of [
      "bobPayment",
      "aliceChange",
      "split40",
      "split30",
      "joined",
      "aliceDPayment",
      "bobChange",
    ])
      expect(fwd.nodes, `forward reaches ${k}`).to.include(
        Number(notes[k].index),
      );
    expect(fwd.edges).to.deep.include([1, Number(notes.bobPayment.index)]);
    expect(fwd.edges).to.deep.include([
      Number(notes.bobPayment.index),
      Number(notes.aliceDPayment.index),
    ]);

    const back = await backwardTrace(
      Number(notes.aliceDRest.index),
      mirror,
      view,
    );
    expect(back.truncated).to.deep.equal([]);
    expect(back.nodes).to.include.members([
      1,
      Number(notes.bobPayment.index),
      Number(notes.aliceDPayment.index),
      Number(notes.aliceDRest.index),
    ]);

    const accountBack = await backwardTrace(
      Number(notes.accountChange.index),
      mirror,
      view,
    );
    expect(accountBack.truncated).to.deep.equal([]);
    const accountDeposit = Math.min(...accountBack.nodes);
    const accountFwd = await forwardTrace(accountDeposit, mirror, view);
    expect(accountFwd.nodes).to.include(Number(notes.accountChange.index));

    const wrong: ComplianceView = {
      ecdh: localComplianceEcdh(C_SECRET + 1n),
      keyXs: [(await fixedBase(C_SECRET + 1n)).x],
    };
    expect((await forwardTrace(1, mirror, wrong)).nodes).to.deep.equal([1]);
  });

  it("rotates the compliance key through the timelocked role; a proof under the previous key lands inside the overlap", async function () {
    const C2 = await fixedBase(C_SECRET + 2n);
    await expect(
      pool.connect(pauser).rotateComplianceKey.staticCall(C2.x, C2.y),
    ).to.be.revertedWithCustomError(pool, "AccessControlUnauthorizedAccount");
    const receipt = await (
      await pool.connect(upgrader).rotateComplianceKey(C2.x, C2.y)
    ).wait();
    gas.rotateComplianceKey = receipt?.gasUsed ?? 0n;
    const recipient = ethers.Wallet.createRandom().address;
    const { proof, change } = await withdrawProof({
      input: notes.aliceRest,
      value: 1n,
      recipient,
    });
    expect(BigInt(proof.publicInputs[4])).to.equal(C.x);
    const [i] = await land(
      "withdraw under the previous compliance key",
      pool
        .connect(relayer)
        .withdraw(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ),
    );
    notes.aliceRest = { note: change.note, index: BigInt(i), owner: alice };
    const view: ComplianceView = {
      ecdh: localComplianceEcdh(C_SECRET),
      keyXs: [C.x],
    };
    expect((await backwardTrace(i, mirror, view)).truncated).to.deep.equal([]);
  });

  it("prices publicTransfer beside the actions (escrow path, removed with the completion path)", async function () {
    const two = await fixedBase(2n);
    for (const salt of [1n, 2n]) {
      const receipt = await (
        await pool.publicTransfer(
          two.x,
          two.y,
          await token.getAddress(),
          3n,
          0n,
          salt,
        )
      ).wait();
      gas[`publicTransfer (memo ${salt})`] = receipt?.gasUsed ?? 0n;
    }
  });
});
