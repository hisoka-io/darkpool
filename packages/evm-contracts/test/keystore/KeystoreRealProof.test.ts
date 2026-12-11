import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { Grumpkin } from "@aztec/foundation/crypto";
import { Fq } from "@aztec/foundation/fields";
import {
  ProofError,
  proveKeystoreRegister,
  proveKeystoreRotate,
  type GrumpkinPoint,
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
} from "@hisoka/wallets/keystore";
import type { Keystore } from "../../typechain-types";

type Proof = { proof: Uint8Array; publicInputs: string[] };
type Signature = Awaited<ReturnType<typeof signKeystoreAction>>;

const WINDOW = 6 * 3600;
const TOL = 15 * 60;
const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
// Golden registration shared with Noir keystore_register tests.nr and wallets keystore.test.ts: spend key 2G,
// recovery key 5G.
const KAT = {
  slot: 777n,
  accSecret: 0x0a11ce5ec2e7n,
  spendSk: 2n,
  recoverySk: 5n,
  rootRegistered:
    "0x0413f75f596aa8e0794d90fb8342c085b75132569bf0fc4af3c35598d36a880d",
  leafRegistered:
    "0x277a98efba272d91abc4fea100bce63c9202026916820f700728aa57ef41e90f",
};
const SK = { next: 3n, fresh: 7n, later: 11n, guardian: 13n, wrong: 17n };
const BOB = { slot: 776n, accSecret: 0xb0bn, spendSk: 19n };

const curve = new Grumpkin();
const keys = new Map<bigint, GrumpkinPoint>();
async function key(sk: bigint): Promise<GrumpkinPoint> {
  const hit = keys.get(sk);
  if (hit !== undefined) return hit;
  const p = await curve.mul(Grumpkin.generator, new Fq(sk));
  const out = { x: p.x.toBigInt(), y: p.y.toBigInt() };
  keys.set(sk, out);
  return out;
}
const word = (v: bigint): string => ethers.toBeHex(v, 32);

function corruptProof(proof: Uint8Array): string {
  const bytes = ethers.getBytesCopy(proof);
  bytes[32] ^= 0x01;
  return ethers.hexlify(bytes);
}

type Submit = (proof: Uint8Array | string, pi: string[]) => Promise<unknown>;

/** The pristine proof is accepted while every single change to it is refused, all simulated at one state, so a
 *  refusal comes from the change, never from stale state, and the root stays where it was. Refusals are checked as
 *  simulated calls because a JSON-RPC node such as anvil mines a failing transaction instead of throwing. */
async function assertEveryInputBound(
  ks: Keystore,
  simulate: Submit,
  p: Proof,
): Promise<void> {
  const before = await ks.currentRoot();
  await simulate(p.proof, p.publicInputs);
  await expect(simulate(corruptProof(p.proof), p.publicInputs)).to.be.reverted;
  for (let i = 0; i < p.publicInputs.length; i++) {
    const pi = [...p.publicInputs];
    pi[i] = word(BigInt(pi[i]) + 1n);
    await expect(simulate(p.proof, pi), `public input [${i}]`).to.be.reverted;
    pi[i] = word(BigInt(p.publicInputs[i]) + BN254_FR);
    await expect(
      simulate(p.proof, pi),
      `public input [${i}] + BN254_Fr`,
    ).to.be.revertedWithCustomError(ks, "NonCanonicalField");
  }
  expect(await ks.currentRoot()).to.equal(before);
}

async function failureOf(body: () => Promise<unknown>): Promise<unknown> {
  try {
    await body();
  } catch (err) {
    return err;
  }
  return undefined;
}

describe("Keystore with real proofs", function () {
  this.timeout(900_000);

  let ks: Keystore;
  let chainId: bigint;
  let tree: KeystoreTree;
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
    signature?: Signature;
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
      path: tree.path(args.slot),
      leaf: args.leaf,
      signer: await key(args.signerSk),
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
    await tree.set(slot, await leafHash(next));
    expect(await ks.currentRoot()).to.equal(word(tree.root()));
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
    tree = await KeystoreTree.create();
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
      spendKey: await key(KAT.spendSk),
      recoveryKey: await key(KAT.recoverySk),
    });
    const proof = await proveKeystoreRegister({
      slot: KAT.slot,
      path: tree.path(KAT.slot),
      accSecret: KAT.accSecret,
      spendKey: await key(KAT.spendSk),
      recoveryKey: await key(KAT.recoverySk),
    });
    expect(proof.publicInputs[3]).to.equal(KAT.leafRegistered);
    sample.register = proof;
    await assertEveryInputBound(
      ks,
      (p, pi) => ks.register.staticCall(p, pi),
      proof,
    );
    await land("register", KAT.slot, alice, () =>
      ks.register(proof.proof, proof.publicInputs),
    );
    expect(await ks.currentRoot()).to.equal(KAT.rootRegistered);
    await expect(
      ks.register.staticCall(proof.proof, proof.publicInputs),
    ).to.be.revertedWithCustomError(ks, "StaleKeystoreRoot");
  });

  it("registers a neighbour with no recovery key, moving the first account's path", async function () {
    bob = await registrationLeaf({
      slot: BOB.slot,
      accSecret: BOB.accSecret,
      spendKey: await key(BOB.spendSk),
    });
    expect(bob.recoveryCommit).to.equal(0n);
    const proof = await proveKeystoreRegister({
      slot: BOB.slot,
      path: tree.path(BOB.slot),
      accSecret: BOB.accSecret,
      spendKey: await key(BOB.spendSk),
    });
    await land("register (second)", BOB.slot, bob, () =>
      ks.register(proof.proof, proof.publicInputs),
    );
    expect(tree.path(KAT.slot)[0]).to.equal(await leafHash(bob));
  });

  it("schedules a key rotation signed by the spend key", async function () {
    preScheduleRoot = await ks.currentRoot();
    const now = await nextBlockAt();
    const nextC = await keyCommit(alice.accountId, await key(SK.next));
    const { next, proof } = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Schedule,
      signerSk: KAT.spendSk,
      newCommit: nextC,
      now,
    });
    const tx = await ks.rotate(proof.proof, proof.publicInputs);
    gas["rotate schedule"] = ((await tx.wait()) as { gasUsed: bigint }).gasUsed;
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
    await tree.set(KAT.slot, await leafHash(next));
    expect(await ks.currentRoot()).to.equal(word(tree.root()));
    alice = next;
  });

  it("binds every public input and the proof bytes of a rotation", async function () {
    const now = await nextBlockAt();
    const { proof } = await rotation({
      slot: BOB.slot,
      leaf: bob,
      op: KeystoreOp.Schedule,
      signerSk: BOB.spendSk,
      newCommit: 0x1234n,
      now,
    });
    sample.rotate = proof;
    await assertEveryInputBound(
      ks,
      (p, pi) => ks.rotate.staticCall(p, pi),
      proof,
    );
  });

  it("keeps the pre-schedule root spendable for the window, for proofs made while it was current", async function () {
    const at = await ks.supersededAt(preScheduleRoot);
    // A block after the schedule, so a proof time just past its tolerance is still inside the call's own window on
    // any node (anvil simulates at the latest block, hardhat at a pending one).
    await time.increase(1);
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
    const failure = await failureOf(async () =>
      rotation({
        slot: KAT.slot,
        leaf: alice,
        op: KeystoreOp.Recover,
        signerSk: KAT.spendSk,
        newCommit: await keyCommit(alice.accountId, await key(SK.wrong)),
        now,
      }),
    );
    expect(failure).to.be.instanceOf(ProofError);
    expect(String(failure)).to.contain("signer not authorised for this op");
    await ethers.provider.send("evm_mine", []);
  });

  it("schedules a recovery with a guardian signature that survives another account's mutation", async function () {
    const now = await nextBlockAt();
    const freshC = await keyCommit(alice.accountId, await key(SK.fresh));
    const first = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Recover,
      signerSk: KAT.recoverySk,
      newCommit: freshC,
      now,
    });
    const bobNext = await rotation({
      slot: BOB.slot,
      leaf: bob,
      op: KeystoreOp.Schedule,
      signerSk: BOB.spendSk,
      newCommit: 0x1234n,
      now,
    });
    await land("rotate schedule (second)", BOB.slot, bobNext.next, () =>
      ks.rotate(bobNext.proof.proof, bobNext.proof.publicInputs),
    );
    bob = bobNext.next;
    await expect(
      ks.rotate.staticCall(first.proof.proof, first.proof.publicInputs),
    ).to.be.revertedWithCustomError(ks, "StaleKeystoreRoot");

    // The signature binds the recovery's eta, so it re-proves at its signed time, never at another.
    const failure = await failureOf(() =>
      rotation({
        slot: KAT.slot,
        leaf: alice,
        op: KeystoreOp.Recover,
        signerSk: KAT.recoverySk,
        newCommit: freshC,
        now: now + 1n,
        signature: first.signature,
      }),
    );
    expect(failure).to.be.instanceOf(ProofError);

    await nextBlockAt();
    const again = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Recover,
      signerSk: KAT.recoverySk,
      newCommit: freshC,
      now,
      signature: first.signature,
    });
    const tx = await ks.rotate(again.proof.proof, again.proof.publicInputs);
    gas["rotate recover"] = ((await tx.wait()) as { gasUsed: bigint }).gasUsed;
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
    await tree.set(KAT.slot, await leafHash(again.next));
    expect(await ks.currentRoot()).to.equal(word(tree.root()));
    expect(again.next.spendCommit).to.equal(alice.spendCommit);
    alice = again.next;
  });

  it("refuses the recovered key before the recovery's eta", async function () {
    const now = await nextBlockAt();
    const failure = await failureOf(async () =>
      rotation({
        slot: KAT.slot,
        leaf: alice,
        op: KeystoreOp.Schedule,
        signerSk: SK.fresh,
        newCommit: await keyCommit(alice.accountId, await key(SK.wrong)),
        now,
      }),
    );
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
      signerSk: KAT.spendSk,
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
    const freshC = await keyCommit(alice.accountId, await key(SK.fresh));
    const rec = await rotation({
      slot: KAT.slot,
      leaf: alice,
      op: KeystoreOp.Recover,
      signerSk: KAT.recoverySk,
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
      signerSk: SK.fresh,
      newCommit: await keyCommit(alice.accountId, await key(SK.later)),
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
      signerSk: SK.fresh,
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
      signerSk: KAT.recoverySk,
      newCommit: await recoveryCommit(alice.accountId, await key(SK.guardian)),
      now,
    });
    await land("rotate set_recovery", KAT.slot, setRec.next, () =>
      ks.rotate(setRec.proof.proof, setRec.proof.publicInputs),
    );
    alice = setRec.next;

    now = await nextBlockAt();
    const failure = await failureOf(async () =>
      rotation({
        slot: KAT.slot,
        leaf: alice,
        op: KeystoreOp.Recover,
        signerSk: KAT.recoverySk,
        newCommit: await keyCommit(alice.accountId, await key(SK.wrong)),
        now,
      }),
    );
    expect(failure).to.be.instanceOf(ProofError);
    await ethers.provider.send("evm_mine", []);
  });

  // Anyone holding an account's id opens its current leaf from public events alone.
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
    const accounts = new Map([
      [KAT.slot, alice.accountId],
      [BOB.slot, bob.accountId],
    ]);
    for (const e of events) {
      const accountId = accounts.get(e.args.slot);
      expect(
        accountId !== undefined,
        `unexpected slot ${e.args.slot}`,
      ).to.equal(true);
      const opened = await leafHash({
        accountId: accountId ?? 0n,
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
      expect(g, `${label} gas ceiling`).to.be.lessThan(
        ceiling ? ceiling[1] : 0n,
      );
    }
  });
});
