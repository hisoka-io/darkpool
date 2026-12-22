import { expect } from "chai";
import { ethers } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { ContractTransactionResponse } from "ethers";
import {
  proveComplianceKey,
  proveKeystoreRegister,
  type ProofData,
} from "@hisoka/prover";
import { fixedBase, type AffinePoint } from "@hisoka/wallets/note";
import {
  KeystoreTree,
  leafHash,
  registrationLeaf,
} from "@hisoka/wallets/keystore";
import {
  backwardTrace,
  forwardTrace,
  localComplianceEcdh,
  openRow,
  type ComplianceView,
} from "@hisoka/wallets/threshold";
import type {
  AcceptingRecipient,
  ActionBatcher,
  DarkPool,
  Keystore,
  MockERC20,
  VerifierGasProbe,
} from "../../typechain-types";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  b32,
  boundParamsHash,
  feeActionParams,
  feeIntentHash,
  type BoundContext,
} from "../helpers/statement";
import {
  PoolMirror,
  accountSpender,
  diversified,
  keySpender,
  type Owned,
  type Spender,
} from "../helpers/noteActions";
import {
  RealProofPool,
  type WithdrawProofArgs,
} from "../helpers/realProofPool";

// Every note circuit end to end with real proofs on one pool: deposit, transfer, split, join, withdraw, a keystore
// account's spend, a diversified address's spend and a hatch exit under a soft pause, then the context refusals, a
// relayer fee paired with its action, and the compliance trace in both directions over the chain they built.

const C_SECRET = 0x0c0ffee5eedn;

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

  let rp: RealProofPool;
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
  let mirror: PoolMirror;
  let ksTree: KeystoreTree;
  const verifiers: Record<string, string> = {};
  const samples: Record<string, ProofData> = {};
  let gas: Record<string, bigint>;

  let alice: Spender;
  let bob: Spender;
  let aliceD: Spender;
  let account: Spender;
  const notes: Record<string, Owned> = {};

  const land = (label: string, tx: Promise<ContractTransactionResponse>) =>
    rp.land(label, tx);

  const deposit = (
    owner: Spender,
    value: bigint,
    ctx: BoundContext = OPEN_CONTEXT,
    boundOverride?: bigint,
  ) => rp.depositProof(owner, value, ctx, boundOverride);

  const landDeposit = (label: string, owner: Spender, value: bigint) =>
    rp.landDeposit(label, owner, value);

  const withdrawProof = (args: WithdrawProofArgs) => rp.withdrawProof(args);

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

  const transferProof = (input: Owned, payee: Spender, value: bigint) =>
    rp.transferProof(input, payee, value);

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
    [admin, pauser, upgrader, relayer, hardPauser] = await ethers.getSigners();
    rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    ({ pool, keystore, token, chainId, mirror, ksTree, gas } = rp);
    C = rp.c;
    Object.assign(verifiers, rp.addresses);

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
    const { proof, outputs } = await rp.splitProof(notes.aliceChange, [
      40n,
      30n,
    ]);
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
    notes.split40 = { note: outputs[0].note, index: BigInt(i1), owner: s };
    notes.split30 = { note: outputs[1].note, index: BigInt(i2), owner: s };
  });

  it("join: alice's 40 and 30 become one note of 70", async function () {
    const { proof, output } = await rp.joinProof(notes.split40, notes.split30);
    samples.join = proof;
    await assertEveryInputBound(
      (p, pi) => pool.connect(relayer).join.staticCall(p, pi, OPEN_CONTEXT),
      proof,
    );
    const [i] = await land(
      "join",
      pool.connect(relayer).join(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    );
    expect(output.note.value).to.equal(70n);
    notes.joined = { note: output.note, index: BigInt(i), owner: alice };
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
    const tree = ksTree;
    if (account.account === undefined)
      throw new Error("keystore fixture missing");
    const slot = account.account.slot;
    const accountLeaf = await registrationLeaf({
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
    rp.accountLeaf = accountLeaf;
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

    it("a spend proof locked to one submitter lands only from it, and a deposit past its expiry from nobody", async function () {
      const locked: BoundContext = {
        submitter: admin.address,
        expiry: 0n,
        record: [0n, 0n],
      };
      // A withdraw moves no token from its submitter, so the lock is the only thing between the relayer and success.
      const { proof } = await withdrawProof({
        input: notes.aliceRest,
        value: 1n,
        recipient: ethers.Wallet.createRandom().address,
        ctx: locked,
      });
      const noteLib = await noteLibErr();
      await expect(
        pool
          .connect(relayer)
          .withdraw.staticCall(
            proof.proof,
            proof.publicInputs,
            locked,
            ethers.ZeroHash,
          ),
      ).to.be.revertedWithCustomError(noteLib, "SubmitterMismatch");
      await pool
        .connect(admin)
        .withdraw.staticCall(
          proof.proof,
          proof.publicInputs,
          locked,
          ethers.ZeroHash,
        );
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
    // Least squares over the four spend verifiers: verify gas per public input word.
    const slopeOf = (points: readonly [number, bigint][]): bigint => {
      const n = BigInt(points.length);
      const sx = points.reduce((a, [x]) => a + BigInt(x), 0n);
      const sy = points.reduce((a, [, y]) => a + y, 0n);
      const sxx = points.reduce((a, [x]) => a + BigInt(x * x), 0n);
      const sxy = points.reduce((a, [x, y]) => a + BigInt(x) * y, 0n);
      return (n * sxy - sx * sy) / (n * sxx - sx * sx);
    };
    const slope = slopeOf(byPi);
    gas["verify per public input (ks_root's verify cost)"] = slope;
    // Each word is one more point of the G1 multi-scalar multiplication, at EIP-2537's price with its discount per
    // mille for that many points; loading and range-checking the word adds a few hundred gas.
    const discount: Record<number, bigint> = {
      16: 677n,
      18: 669n,
      22: 654n,
      26: 642n,
    };
    const priced = slopeOf(
      byPi.map(([k]) => [k, (BigInt(k) * 12_000n * discount[k]) / 1_000n]),
    );
    expect(slope - priced).to.be.within(0n, 500n);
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
    const { proof: keyProof } = await proveComplianceKey(C2);
    await expect(
      pool.connect(pauser).rotateComplianceKey.staticCall(C2.x, C2.y, keyProof),
    ).to.be.revertedWithCustomError(pool, "AccessControlUnauthorizedAccount");
    const receipt = await (
      await pool.connect(upgrader).rotateComplianceKey(C2.x, C2.y, keyProof)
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

  it("a relayer fee lands with a real proof only right after the action it pays for, in one transaction", async function () {
    const actionNote = await landDeposit(
      "deposit for a paid transfer",
      bob,
      40n,
    );
    const feeNote = await landDeposit("deposit for a fee", bob, 9n);
    const action = await transferProof(actionNote, alice, 10n);
    const pairedBound = BigInt(action.proof.publicInputs[0]);
    const pairedKey = BigInt(action.proof.publicInputs[6]);
    const paymentId = ethers.id("relayer execution 1");
    const adapter = (await (
      await ethers.getContractFactory("AcceptingRecipient")
    ).deploy()) as unknown as AcceptingRecipient;
    const adapterAddr = await adapter.getAddress();
    const intent = feeIntentHash(pairedBound, pairedKey, paymentId);
    const fee = await withdrawProof({
      input: feeNote,
      value: 2n,
      recipient: adapterAddr,
      actionParams: feeActionParams(adapterAddr, intent),
    });
    const poolAddr = verifiers.pool;

    // At the plain withdraw entrypoint the same proof carries the wrong action domain.
    await expect(
      pool
        .connect(relayer)
        .withdraw.staticCall(
          fee.proof.proof,
          fee.proof.publicInputs,
          OPEN_CONTEXT,
          intent,
        ),
    ).to.be.revertedWithCustomError(pool, "BoundParamsMismatch");
    // With no action before it in the transaction it pays nothing.
    await expect(
      pool
        .connect(relayer)
        .withdrawFee.staticCall(
          fee.proof.proof,
          fee.proof.publicInputs,
          OPEN_CONTEXT,
          paymentId,
        ),
    ).to.be.revertedWithCustomError(pool, "FeeNotPaired");

    const batcher = (await (
      await ethers.getContractFactory("ActionBatcher")
    ).deploy()) as unknown as ActionBatcher;
    const actionCall = pool.interface.encodeFunctionData("privateTransfer", [
      action.proof.proof,
      action.proof.publicInputs,
      OPEN_CONTEXT,
    ]);
    const feeCall = (id: string) =>
      pool.interface.encodeFunctionData("withdrawFee", [
        fee.proof.proof,
        fee.proof.publicInputs,
        OPEN_CONTEXT,
        id,
      ]);
    // Paired with the right action but named for another execution, it is refused.
    await expect(
      batcher
        .connect(relayer)
        .run.staticCall(
          [poolAddr, poolAddr],
          [actionCall, feeCall(ethers.id("relayer execution 2"))],
        ),
    ).to.be.revertedWithCustomError(pool, "BoundParamsMismatch");

    const before = await token.balanceOf(adapterAddr);
    const leaves = await land(
      "transfer + relayer fee (one transaction)",
      batcher
        .connect(relayer)
        .run([poolAddr, poolAddr], [actionCall, feeCall(paymentId)]),
    );
    expect(leaves).to.have.length(3);
    expect((await token.balanceOf(adapterAddr)) - before).to.equal(2n);
    expect(await adapter.lastIntent()).to.equal(BigInt(intent));
    expect(await pool.isNullifierSpent(action.proof.publicInputs[6])).to.equal(
      true,
    );
    expect(await pool.isNullifierSpent(fee.proof.publicInputs[8])).to.equal(
      true,
    );
  });
});
