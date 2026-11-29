import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { Base8, mulPointEscalar } from "@zk-kit/baby-jubjub";
import {
  ProofError,
  proveKeystoreRegister,
  proveKeystoreRotate,
} from "@hisoka/prover";
import {
  EMPTY_ROOT,
  KeystoreOp,
  KeystoreTransitionError,
  KeystoreTree,
  actionMessage,
  keyCommit,
  leafHash,
  nextLeaf,
  recoveryCommit,
  registrationLeaf,
  signKeystoreAction,
  type KeystoreLeaf,
  type KeystoreSignature,
} from "@hisoka/wallets/keystore";
import type { Keystore } from "../../typechain-types";

type Point = [bigint, bigint];
type Proof = { proof: Uint8Array; publicInputs: string[] };

const WINDOW = 6 * 3600;
const TOL = 15 * 60;
const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
// Golden registration shared with Noir keystore_register kat_tests.nr and wallets keystore.test.ts.
const KAT = {
  slot: 777n,
  accSecret: 0x0a11ce5ec2e7n,
  nkHash: 0x0b0b5eedn,
  rootRegistered:
    "0x2736fbe84bc14e50d78e04e56261f8e0d930a5e92f1bca8ca816a406372c2223",
  leafRegistered:
    "0x0c58da1d8a3418ff17ddc4fd5fe874c706c41dc93b8e986ba5029cf2273280c3",
};
const BOB = { slot: 776n, accSecret: 0xb0bn, nkHash: 0xb0b0n };

const key = (sk: bigint): Point => {
  const p = mulPointEscalar(Base8, sk);
  return [p[0], p[1]];
};
const word = (v: bigint): string => ethers.toBeHex(v, 32);

function corruptProof(proof: Uint8Array): string {
  const bytes = ethers.getBytesCopy(proof);
  bytes[32] ^= 0x01;
  return ethers.hexlify(bytes);
}

type Submit = (proof: Uint8Array | string, pi: string[]) => Promise<unknown>;

/** The pristine proof is accepted (simulated) while every single change to it is refused, so a refusal comes from
 *  the change, never from stale state, and the root stays where it was. */
async function assertEveryInputBound(
  ks: Keystore,
  accept: Submit,
  submit: Submit,
  p: Proof,
): Promise<void> {
  const before = await ks.currentRoot();
  await accept(p.proof, p.publicInputs);
  await expect(submit(corruptProof(p.proof), p.publicInputs)).to.be.reverted;
  for (let i = 0; i < p.publicInputs.length; i++) {
    const pi = [...p.publicInputs];
    pi[i] = word(BigInt(pi[i]) + 1n);
    await expect(submit(p.proof, pi), `public input [${i}]`).to.be.reverted;
    pi[i] = word(BigInt(p.publicInputs[i]) + BN254_FR);
    await expect(
      submit(p.proof, pi),
      `public input [${i}] + BN254_Fr`,
    ).to.be.revertedWithCustomError(ks, "NonCanonicalField");
  }
  expect(await ks.currentRoot()).to.equal(before);
}

describe("Keystore with real proofs", function () {
  this.timeout(900_000);

  let ks: Keystore;
  let chainId: bigint;
  const tree = { current: undefined as unknown as KeystoreTree };
  const gas: Record<string, bigint> = {};
  let alice: KeystoreLeaf;
  let bob: KeystoreLeaf;
  let preScheduleRoot: string;
  const verifiers: Record<string, string> = {};
  const sample: Record<string, Proof> = {};

  // Builds, signs and proves one mutation of `leaf` at `slot`, landing in the next block at `now`.
  async function rotation(args: {
    slot: bigint;
    leaf: KeystoreLeaf;
    op: KeystoreOp;
    signerSk: bigint;
    newCommit: bigint;
    now: bigint;
    signature?: KeystoreSignature;
  }) {
    const next = nextLeaf(args.op, args.leaf, args.now, args.newCommit);
    const signature =
      args.signature ??
      (await signKeystoreAction(
        args.signerSk,
        await actionMessage({
          chainId,
          op: args.op,
          slot: args.slot,
          oldLeaf: await leafHash(args.leaf),
          newLeaf: await leafHash(next),
        }),
      ));
    const proof = await proveKeystoreRotate({
      chainId,
      slot: args.slot,
      now: args.now,
      op: args.op,
      path: tree.current.path(args.slot),
      leaf: args.leaf,
      signer: key(args.signerSk),
      signature,
      newCommit: args.newCommit,
    });
    return { next, proof, signature };
  }

  async function land(
    label: string,
    slot: bigint,
    next: KeystoreLeaf,
    send: () => Promise<{ wait: () => Promise<unknown> }>,
  ) {
    const tx = await send();
    const receipt = (await tx.wait()) as { gasUsed: bigint };
    gas[label] = receipt.gasUsed;
    await tree.current.set(slot, await leafHash(next));
    expect(await ks.currentRoot()).to.equal(word(tree.current.root()));
  }

  async function nextBlockAt(): Promise<bigint> {
    const t = BigInt((await time.latest()) + 30);
    await time.setNextBlockTimestamp(t);
    return t;
  }

  before(async function () {
    const v = async (name: string) =>
      (
        await (
          await ethers.getContractFactory(
            `contracts/verifiers/${name}.sol:HonkVerifier`,
          )
        ).deploy()
      ).getAddress();
    verifiers.register = await v("KeystoreRegisterVerifier");
    verifiers.rotate = await v("KeystoreRotateVerifier");
    ks = (await (
      await ethers.getContractFactory("Keystore")
    ).deploy(
      verifiers.register,
      verifiers.rotate,
      WINDOW,
    )) as unknown as Keystore;
    chainId = (await ethers.provider.getNetwork()).chainId;
    tree.current = await KeystoreTree.create();
    expect(await ks.currentRoot()).to.equal(word(EMPTY_ROOT));
  });

  after(function () {
    for (const [label, g] of Object.entries(gas))
      console.log(`      keystore gas ${label}: ${g}`);
  });

  it("registers the golden account into the empty tree at the pinned root", async function () {
    alice = await registrationLeaf({
      slot: KAT.slot,
      accSecret: KAT.accSecret,
      nkHash: KAT.nkHash,
      spendKey: key(789n),
      recoveryKey: key(791n),
    });
    const proof = await proveKeystoreRegister({
      slot: KAT.slot,
      path: tree.current.path(KAT.slot),
      accSecret: KAT.accSecret,
      nkHash: KAT.nkHash,
      spendKey: key(789n),
      recoveryKey: key(791n),
    });
    expect(proof.publicInputs[3]).to.equal(KAT.leafRegistered);
    sample.register = proof;
    await assertEveryInputBound(
      ks,
      (p, pi) => ks.register.staticCall(p, pi),
      (p, pi) => ks.register(p, pi),
      proof,
    );
    await land("register", KAT.slot, alice, () =>
      ks.register(proof.proof, proof.publicInputs),
    );
    expect(await ks.currentRoot()).to.equal(KAT.rootRegistered);
    await expect(
      ks.register(proof.proof, proof.publicInputs),
    ).to.be.revertedWithCustomError(ks, "StaleKeystoreRoot");
  });

  it("registers a neighbour with no recovery key, moving the first account's path", async function () {
    bob = await registrationLeaf({
      slot: BOB.slot,
      accSecret: BOB.accSecret,
      nkHash: BOB.nkHash,
      spendKey: key(800n),
    });
    expect(bob.recoveryCommit).to.equal(0n);
    const proof = await proveKeystoreRegister({
      slot: BOB.slot,
      path: tree.current.path(BOB.slot),
      accSecret: BOB.accSecret,
      nkHash: BOB.nkHash,
      spendKey: key(800n),
    });
    await land("register (second)", BOB.slot, bob, () =>
      ks.register(proof.proof, proof.publicInputs),
    );
    expect(tree.current.path(KAT.slot)[0]).to.equal(await leafHash(bob));
  });

  it("schedules a key rotation signed by the spend key", async function () {
    preScheduleRoot = await ks.currentRoot();
    const now = await nextBlockAt();
    const nextC = await keyCommit(alice.accountId, key(790n));
    const { next, proof } = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Schedule,
      signerSk: 789n,
      newCommit: nextC,
      now,
    });
    const tx = await ks.rotate(proof.proof, proof.publicInputs);
    await expect(tx)
      .to.emit(ks, "LeafWritten")
      .withArgs(
        KAT.slot,
        KeystoreOp.Schedule,
        word(await leafHash(next)),
        2,
        word(alice.spendCommit),
        word(alice.recoveryCommit),
        word(nextC),
        now + 172_800n,
        word(BigInt(proof.publicInputs[5])),
      );
    gas["rotate schedule"] = (await tx.wait())!.gasUsed;
    await tree.current.set(KAT.slot, await leafHash(next));
    expect(await ks.currentRoot()).to.equal(word(tree.current.root()));
    alice = next;
  });

  it("binds every public input and the proof bytes of a rotation", async function () {
    const now = await nextBlockAt();
    const { proof } = await rotation({
      slot: BOB.slot,
      leaf: bob,
      op: KeystoreOp.Schedule,
      signerSk: 800n,
      newCommit: 0x1234n,
      now,
    });
    sample.rotate = proof;
    await assertEveryInputBound(
      ks,
      (p, pi) => ks.rotate.staticCall(p, pi),
      (p, pi) => ks.rotate(p, pi),
      proof,
    );
  });

  it("keeps the pre-schedule root spendable for the window, for proofs made while it was current", async function () {
    const at = await ks.supersededAt(preScheduleRoot);
    await ks.requireSpendable(preScheduleRoot, at);
    await expect(ks.requireSpendable(preScheduleRoot, at + BigInt(TOL) + 1n))
      .to.be.revertedWithCustomError(ks, "ProofAfterRootSuperseded")
      .withArgs(preScheduleRoot, at + BigInt(TOL) + 1n, at);
    await time.increaseTo(at + BigInt(WINDOW) - 1n);
    await ks.requireSpendable(preScheduleRoot, at + BigInt(TOL));
    await time.increaseTo(at + BigInt(WINDOW));
    await expect(
      ks.requireSpendable(preScheduleRoot, at + BigInt(TOL)),
    ).to.be.revertedWithCustomError(ks, "KeystoreRootNotRecent");
    await ks.requireSpendable(await ks.currentRoot(), await time.latest());
  });

  it("refuses to prove a recovery signed by the spend key", async function () {
    const now = await nextBlockAt();
    let failure: unknown;
    try {
      await rotation({
        slot: KAT.slot,
        leaf: alice,
        op: KeystoreOp.Recover,
        signerSk: 789n,
        newCommit: await keyCommit(alice.accountId, key(666n)),
        now,
      });
    } catch (err) {
      failure = err;
    }
    expect(failure).to.be.instanceOf(ProofError);
    expect(String(failure)).to.contain("signer not authorised for this op");
    await ethers.provider.send("evm_mine", []);
  });

  it("schedules a recovery with a guardian signature that survives another account's mutation", async function () {
    const now = await nextBlockAt();
    const freshC = await keyCommit(alice.accountId, key(792n));
    const first = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Recover,
      signerSk: 791n,
      newCommit: freshC,
      now,
    });
    const bobNext = await rotation({
      slot: BOB.slot,
      leaf: bob,
      op: KeystoreOp.Schedule,
      signerSk: 800n,
      newCommit: 0x1234n,
      now,
    });
    await land("rotate schedule (second)", BOB.slot, bobNext.next, () =>
      ks.rotate(bobNext.proof.proof, bobNext.proof.publicInputs),
    );
    bob = bobNext.next;
    await expect(
      ks.rotate(first.proof.proof, first.proof.publicInputs),
    ).to.be.revertedWithCustomError(ks, "StaleKeystoreRoot");

    // The signature binds the recovery's eta, so it re-proves at its signed time, never at another.
    let failure: unknown;
    try {
      await rotation({
        slot: KAT.slot,
        leaf: alice,
        op: KeystoreOp.Recover,
        signerSk: 791n,
        newCommit: freshC,
        now: now + 1n,
        signature: first.signature,
      });
    } catch (err) {
      failure = err;
    }
    expect(failure).to.be.instanceOf(ProofError);
    expect(String(failure)).to.contain("FROST signature invalid");

    await nextBlockAt();
    const again = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Recover,
      signerSk: 791n,
      newCommit: freshC,
      now,
      signature: first.signature,
    });
    const tx = await ks.rotate(again.proof.proof, again.proof.publicInputs);
    await expect(tx)
      .to.emit(ks, "LeafWritten")
      .withArgs(
        KAT.slot,
        KeystoreOp.Recover,
        word(await leafHash(again.next)),
        3,
        word(alice.spendCommit),
        word(alice.recoveryCommit),
        word(freshC),
        now + 172_800n,
        word(BigInt(again.proof.publicInputs[5])),
      );
    gas["rotate recover"] = (await tx.wait())!.gasUsed;
    await tree.current.set(KAT.slot, await leafHash(again.next));
    expect(await ks.currentRoot()).to.equal(word(tree.current.root()));
    expect(again.next.spendCommit).to.equal(alice.spendCommit);
    alice = again.next;
  });

  it("refuses the recovered key before the recovery's eta", async function () {
    const now = await nextBlockAt();
    let failure: unknown;
    try {
      await rotation({
        slot: KAT.slot,
        leaf: alice,
        op: KeystoreOp.Schedule,
        signerSk: 792n,
        newCommit: await keyCommit(alice.accountId, key(666n)),
        now,
      });
    } catch (err) {
      failure = err;
    }
    expect(failure).to.be.instanceOf(ProofError);
    expect(String(failure)).to.contain("signer not authorised for this op");
    await ethers.provider.send("evm_mine", []);
  });

  it("lets the spend key cancel the pending recovery, which then never goes live", async function () {
    const now = await nextBlockAt();
    const cancel = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Cancel,
      signerSk: 789n,
      newCommit: 0n,
      now,
    });
    const preCancelRoot = await ks.currentRoot();
    await land("rotate cancel", KAT.slot, cancel.next, () =>
      ks.rotate(cancel.proof.proof, cancel.proof.publicInputs),
    );
    alice = cancel.next;
    expect(alice.pendingCommit).to.equal(0n);
    expect(alice.pendingEta).to.equal(0n);

    const at = await ks.supersededAt(preCancelRoot);
    await time.increase(TOL);
    await ks.requireSpendable(preCancelRoot, at);
    await expect(
      ks.requireSpendable(preCancelRoot, at + BigInt(TOL) + 1n),
    ).to.be.revertedWithCustomError(ks, "ProofAfterRootSuperseded");
  });

  it("completes a second recovery 48 h after it was scheduled", async function () {
    let now = await nextBlockAt();
    const freshC = await keyCommit(alice.accountId, key(792n));
    const rec = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Recover,
      signerSk: 791n,
      newCommit: freshC,
      now,
    });
    await land("rotate recover (second)", KAT.slot, rec.next, () =>
      ks.rotate(rec.proof.proof, rec.proof.publicInputs),
    );
    alice = rec.next;
    const eta = alice.pendingEta;
    expect(eta).to.equal(now + 172_800n);

    await time.increaseTo(eta);
    now = await nextBlockAt();
    expect(() => nextLeaf(KeystoreOp.Cancel, alice, now, 0n)).to.throw(
      KeystoreTransitionError,
      "scheduled key already live",
    );

    const sch = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Schedule,
      signerSk: 792n,
      newCommit: await keyCommit(alice.accountId, key(793n)),
      now,
    });
    await land("rotate schedule (third)", KAT.slot, sch.next, () =>
      ks.rotate(sch.proof.proof, sch.proof.publicInputs),
    );
    alice = sch.next;
    expect(alice.spendCommit).to.equal(freshC);
  });

  it("cancels its own schedule and replaces the recovery key, after which the old one cannot act", async function () {
    let now = await nextBlockAt();
    const cancel = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Cancel,
      signerSk: 792n,
      newCommit: 0n,
      now,
    });
    await land("rotate cancel (second)", KAT.slot, cancel.next, () =>
      ks.rotate(cancel.proof.proof, cancel.proof.publicInputs),
    );
    alice = cancel.next;
    expect(alice.pendingCommit).to.equal(0n);

    now = await nextBlockAt();
    const setRec = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.SetRecovery,
      signerSk: 791n,
      newCommit: await recoveryCommit(alice.accountId, key(794n)),
      now,
    });
    await land("rotate set_recovery", KAT.slot, setRec.next, () =>
      ks.rotate(setRec.proof.proof, setRec.proof.publicInputs),
    );
    alice = setRec.next;

    now = await nextBlockAt();
    let failure: unknown;
    try {
      await rotation({
        slot: KAT.slot,
        leaf: alice,
        op: KeystoreOp.Recover,
        signerSk: 791n,
        newCommit: await keyCommit(alice.accountId, key(666n)),
        now,
      });
    } catch (err) {
      failure = err;
    }
    expect(failure).to.be.instanceOf(ProofError);
    await ethers.provider.send("evm_mine", []);
  });

  // Anyone holding an account's statics (account id, nk hash) opens its current leaf from public events alone.
  it("rebuilds the tree and opens every leaf from the events", async function () {
    const events = await ks.queryFilter(ks.filters.LeafWritten(), 0, "latest");
    const rebuilt = await KeystoreTree.fromEvents(
      events.map((e) => ({
        slot: e.args.slot,
        leaf: BigInt(e.args.leaf),
        newRoot: BigInt(e.args.newRoot),
      })),
      BigInt(await ks.currentRoot()),
    );
    expect(word(rebuilt.root())).to.equal(await ks.currentRoot());
    const statics = new Map([
      [KAT.slot, alice],
      [BOB.slot, bob],
    ]);
    for (const e of events) {
      const s = statics.get(e.args.slot);
      expect(s, `unexpected slot ${e.args.slot}`).to.not.equal(undefined);
      const opened = await leafHash({
        accountId: s!.accountId,
        nkHash: s!.nkHash,
        version: e.args.version,
        spendCommit: BigInt(e.args.spendCommit),
        recoveryCommit: BigInt(e.args.recoveryCommit),
        pendingCommit: BigInt(e.args.pendingCommit),
        pendingEta: e.args.pendingEta,
      });
      expect(word(opened)).to.equal(e.args.leaf);
    }
  });

  it("prices one verification of each circuit", async function () {
    const probe = await (
      await ethers.getContractFactory("VerifierGasProbe")
    ).deploy();
    for (const name of ["register", "rotate"]) {
      gas[`verify ${name}`] = await probe.measure(
        verifiers[name],
        sample[name].proof,
        sample[name].publicInputs,
      );
    }
    expect(gas["verify rotate"]).to.be.greaterThan(gas["verify register"]);
    const ceilings: [RegExp, bigint][] = [
      [/^verify register$/, 660_000n],
      [/^verify rotate$/, 700_000n],
      [/^register/, 830_000n],
      [/^rotate/, 880_000n],
    ];
    for (const [label, g] of Object.entries(gas)) {
      const ceiling = ceilings.find(([re]) => re.test(label));
      expect(ceiling, `no gas ceiling for ${label}`).to.not.equal(undefined);
      expect(g, `${label} gas ceiling`).to.be.lessThan(ceiling![1]);
    }
  });
});
