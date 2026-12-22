import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import {
  depositInputs,
  generateProof,
  withdrawInputs,
  type ProofData,
  type WithdrawInputs,
} from "@hisoka/prover";
import {
  RULE_KIND,
  noteCore,
  ruleHash,
  type RuleKind,
} from "@hisoka/wallets/note";
import type { NoteLibHarness, RegistryStandIn } from "../../typechain-types";
import { OPEN_CONTEXT } from "../helpers/statement";
import {
  freshEph,
  keySpender,
  noteLeaf,
  outputNote,
  type Owned,
  type Spender,
} from "../helpers/noteActions";
import { RealProofPool } from "../helpers/realProofPool";
import { deployVerifierAddress } from "../helpers/verifiers";
import { stoppedAt } from "../helpers/witnessStop";

// The test-only example rule (packages/circuits-circom): a relative TIMELOCK minted by rule_deposit and spent by
// rule_withdraw, each proving its family's plain statement, at the pool's reserved rule slots. The pool, leaf,
// statement and entrypoints are the production ones.
const RULE_DEPOSIT = 8;
const RULE_WITHDRAW = 9;
const C_SECRET = 0x0c0ffee5eedn;
const DELTA = 3600n;
const WORDS = [0n, DELTA, 0n, 0n, 0n, 0n, 0n, 0n];
// H_RULE([TIMELOCK, 0, 3600, 0, 0, 0, 0, 0, 0]) over the BLS12-381 scalar field.
const KAT_RULE =
  0x4821d9e08977b71abf9ef6bee7d17023c8ca07b2394f703fadee4a2803e68e96n;

/** The witness stops at `constraint`: no proof exists to submit. */
async function expectUnprovable(
  attempt: Promise<unknown>,
  constraint: string,
): Promise<void> {
  let refusal: unknown;
  try {
    await attempt;
  } catch (err) {
    refusal = err;
  }
  expect(refusal, "a proof was produced").to.be.instanceOf(Error);
  expect(stoppedAt(refusal)).to.equal(constraint);
}

describe("Example rule: a relative timelock minted and spent through the rule slots, real proofs", function () {
  this.timeout(1_800_000);

  let rp: RealProofPool;
  let alice: Spender;
  let relayer: HardhatEthersSigner;
  let pauser: HardhatEthersSigner;
  let standIn: RegistryStandIn;
  let harness: NoteLibHarness;
  let ruleNote: Owned;

  const proveRuleWithdraw = (i: WithdrawInputs): Promise<ProofData> =>
    generateProof("rule_withdraw", {
      ...withdrawInputs(i),
      rule_words: WORDS,
    });

  async function ruleDepositProof(kind: RuleKind, value: bigint) {
    const eph = freshEph();
    const note = {
      ...(await outputNote({
        c: rp.c,
        eph,
        owner: alice.owner,
        assetId: rp.asset,
        value,
        parents: 0n,
      })),
      conditionsHash: await ruleHash(kind, WORDS),
    };
    const proof = await generateProof("rule_deposit", {
      ...depositInputs({
        boundParamsHash: rp.bound(RULE_DEPOSIT),
        compliancePk: rp.c,
        note,
        isAccount: false,
        ak: alice.ak,
        handle: 0n,
        nkPub: alice.nkPub,
        ownerTag: alice.ownerTag,
        eph,
      }),
      rule_words: WORDS,
    });
    return { proof, note };
  }

  const ruleWithdrawArgs = (value: bigint) => ({
    input: ruleNote,
    value,
    recipient: relayer.address,
    circuitId: RULE_WITHDRAW,
    prove: proveRuleWithdraw,
  });

  before(async function () {
    const [admin, pauserSigner, upgrader, relayerSigner, hardPauser] =
      await ethers.getSigners();
    pauser = pauserSigner;
    relayer = relayerSigner;
    rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    alice = await keySpender(0xa11cen, 0x5eedn);
    const verifier = (name: string) =>
      deployVerifierAddress(name, "contracts/test/rule-examples");
    standIn = (await (
      await ethers.getContractFactory("RegistryStandIn")
    ).deploy()) as unknown as RegistryStandIn;
    await rp.pool
      .connect(upgrader)
      .grantRole(
        ethers.id("VERIFIER_REGISTRY_ROLE"),
        await standIn.getAddress(),
      );
    await standIn.writeSlot(
      rp.addresses.pool,
      RULE_WITHDRAW,
      await verifier("RuleWithdrawVerifier"),
    );
    await rp.pool
      .connect(upgrader)
      .setVerifier(RULE_DEPOSIT, await verifier("RuleDepositVerifier"));
    harness = (await (
      await ethers.getContractFactory("NoteLibHarness")
    ).deploy()) as unknown as NoteLibHarness;
  });

  it("pins the rule word in TypeScript and Solidity", async function () {
    expect(await ruleHash(RULE_KIND.TIMELOCK, WORDS)).to.equal(KAT_RULE);
    expect(await harness.ruleHash(RULE_KIND.TIMELOCK, [...WORDS])).to.equal(
      KAT_RULE,
    );
  });

  it("mints a timelock note at the deposit entrypoint under the rule deposit id, with the plain leaf", async function () {
    const { proof, note } = await ruleDepositProof(RULE_KIND.TIMELOCK, 1_000n);
    const [index] = await rp.land(
      "rule deposit",
      rp.pool.deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    );
    ruleNote = { note, index: BigInt(index), owner: alice };
    const leaf = BigInt(proof.publicInputs[3]);
    expect(leaf).to.equal(await noteLeaf(note));
    expect(
      await harness.noteLeaf(await noteCore(note), note.assetId, note.value),
    ).to.equal(leaf);
  });

  it("the rule deposit refuses a kind outside its list, and the plain withdraw refuses the rule note", async function () {
    await expectUnprovable(
      ruleDepositProof(RULE_KIND.HTLC, 1_000n),
      "MintChecks: note[3] === rule;",
    );
    await expectUnprovable(
      rp.withdrawProof({
        input: ruleNote,
        value: 1n,
        recipient: relayer.address,
      }),
      "OpenInput: note[3] === rule;",
    );
  });

  it("the rule withdraw refuses to prove before the lock opens", async function () {
    await expectUnprovable(
      rp.withdrawProof(ruleWithdrawArgs(400n)),
      "TimelockOpen: (1 - no_delta.out) * (1 - aged.out) === 0;",
    );
  });

  it("refuses a proof that claims an older root time than the pool stamped", async function () {
    const [root] = await rp.pool.latestCheckpoint();
    const [savedAt] = await rp.pool.rootStamp(root);
    const { proof } = await rp.withdrawProof({
      ...ruleWithdrawArgs(400n),
      rootTime: savedAt - DELTA,
    });
    await expect(
      rp.pool
        .connect(relayer)
        .withdraw.staticCall(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ),
    ).to.be.revertedWithCustomError(rp.pool, "RootTimeMismatch");
  });

  it("opens once the note's root is as old as the lock, through the hatch under a soft pause and its outflow meter", async function () {
    await time.increase(DELTA);
    await rp.pool.connect(pauser).pause();
    const submit = (proof: ProofData) =>
      rp.pool
        .connect(relayer)
        .withdraw(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        );

    // Under a soft pause the asset's meter releases a tenth of the pool's balance (1,000) per window.
    const over = await rp.withdrawProof(ruleWithdrawArgs(101n));
    await expect(
      rp.pool
        .connect(relayer)
        .withdraw.staticCall(
          over.proof.proof,
          over.proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ),
    ).to.be.revertedWithCustomError(rp.pool, "HatchOutflowCapped");

    const { proof } = await rp.withdrawProof(ruleWithdrawArgs(100n));
    const before = await rp.token.balanceOf(relayer.address);
    await rp.land("rule withdraw", submit(proof));
    expect((await rp.token.balanceOf(relayer.address)) - before).to.equal(100n);
    expect(await rp.pool.isNullifierSpent(proof.publicInputs[8])).to.equal(
      true,
    );
  });
});
