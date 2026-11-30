import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { generateProof, proveWithdraw, type ProofData } from "@hisoka/prover";
import { toFr, addressToFr, packParents } from "@hisoka/wallets";
import {
  deployDarkPoolFixture,
  makeDeposit,
  mintSelfNote,
  evenYEphemeral,
  newSeededTree,
  COMPLIANCE_PK,
  writeVerifierSlot,
} from "../helpers/fixtures";
import { revertData } from "../helpers/revertData";
import { KAGE_PROOF, KAGE_PUBLIC_INPUTS } from "../integration/kageGolden";

// Raw selectors of the generated UltraHonk verifiers (the `*_SELECTOR` constants in contracts/verifiers/*.sol).
// The verifiers do not declare them in their ABI, so they are matched as revert bytes.
const SUMCHECK_FAILED = "0x9fc3a218";
const SHPLEMINI_FAILED = "0xa5d82e8a";
const PUBLIC_INPUTS_LENGTH_WRONG = "0xfa066593";
const PROOF_LENGTH_WRONG_WITH_LOG_N = "0x59895a53";

const PROVER_ROOT = join(__dirname, "../../../prover");
const CIRCUITS_TARGET = join(__dirname, "../../../circuits/target");

const CIRCUIT_WITHDRAW = 1;

type Witness = Parameters<typeof generateProof>[2];

interface VerifierSpec {
  circuit: string;
  source: string;
  logN: number;
  publicInputs: number;
}

// LOG_N and REAL_NUMBER_PUBLIC_INPUTS of each generated verifier; the "pins the verifier shapes" test reads
// them back from the sources so a regenerated verifier cannot drift away from this table unnoticed.
const VERIFIERS: VerifierSpec[] = [
  { circuit: "deposit", source: "DepositVerifier", logN: 14, publicInputs: 13 },
  {
    circuit: "withdraw",
    source: "WithdrawVerifier",
    logN: 14,
    publicInputs: 17,
  },
  {
    circuit: "transfer",
    source: "TransferVerifier",
    logN: 15,
    publicInputs: 24,
  },
  { circuit: "join", source: "JoinVerifier", logN: 15, publicInputs: 14 },
  { circuit: "split", source: "SplitVerifier", logN: 15, publicInputs: 22 },
  {
    circuit: "public_claim",
    source: "PublicClaimVerifier",
    logN: 14,
    publicInputs: 13,
  },
  {
    circuit: "withdraw_multisig",
    source: "WithdrawMultisigVerifier",
    logN: 15,
    publicInputs: 17,
  },
  {
    circuit: "transfer_multisig",
    source: "TransferMultisigVerifier",
    logN: 15,
    publicInputs: 24,
  },
  {
    circuit: "split_multisig",
    source: "SplitMultisigVerifier",
    logN: 15,
    publicInputs: 22,
  },
  {
    circuit: "join_multisig",
    source: "JoinMultisigVerifier",
    logN: 15,
    publicInputs: 14,
  },
  {
    circuit: "swap_settle",
    source: "KageVerifier",
    logN: 20,
    publicInputs: 42,
  },
];

const VECTOR_CIRCUITS = [
  "deposit",
  "withdraw",
  "transfer",
  "join",
  "split",
  "public_claim",
] as const;

interface LabelledProof {
  circuit: string;
  proof: string;
  publicInputs: string[];
}

function spec(circuit: string): VerifierSpec {
  const s = VERIFIERS.find((v) => v.circuit === circuit);
  if (s === undefined) throw new Error(`no verifier spec for ${circuit}`);
  return s;
}

function proofBytes(logN: number): number {
  return (82 + 12 * logN) * 32;
}

/** The revert a verifier owes a well-formed proof of another circuit, in the order its checks run. */
function expectedForeignRevert(
  proofOf: VerifierSpec,
  verifier: VerifierSpec,
): string {
  if (proofOf.logN !== verifier.logN) {
    return ethers.concat([
      PROOF_LENGTH_WRONG_WITH_LOG_N,
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["uint256", "uint256", "uint256"],
        [verifier.logN, proofBytes(proofOf.logN), proofBytes(verifier.logN)],
      ),
    ]);
  }
  if (proofOf.publicInputs !== verifier.publicInputs)
    return PUBLIC_INPUTS_LENGTH_WRONG;
  return SUMCHECK_FAILED;
}

async function proveVector(
  circuit: (typeof VECTOR_CIRCUITS)[number],
  witness: Witness,
): Promise<LabelledProof> {
  const raw = JSON.parse(
    readFileSync(join(CIRCUITS_TARGET, `${circuit}.json`), "utf8"),
  ) as { bytecode: string; abi: unknown };
  const proof: ProofData = await generateProof(circuit, raw, witness);
  return {
    circuit,
    proof: ethers.hexlify(proof.proof),
    publicInputs: proof.publicInputs,
  };
}

describe("Adversarial: negative proofs carry their exact error", function () {
  this.timeout(600_000);

  const proofs: LabelledProof[] = [];
  const verifiers = new Map<
    string,
    { verify: (p: string, pi: string[]) => Promise<boolean> }
  >();

  // Deploy before the first proof: once bb.js has initialised, hardhat-ethers' first lazy module load fails to
  // resolve in a process that has not loaded it yet.
  before(async function () {
    for (const v of VERIFIERS) {
      const factory = await ethers.getContractFactory(
        `contracts/verifiers/${v.source}.sol:HonkVerifier`,
      );
      const deployed = await factory.deploy();
      await deployed.waitForDeployment();
      verifiers.set(v.circuit, {
        verify: (p, pi) => deployed.getFunction("verify").staticCall(p, pi),
      });
    }
    const vectors = JSON.parse(
      readFileSync(join(PROVER_ROOT, "tx-vectors.json"), "utf8"),
    ) as Record<string, { witness: Witness }>;
    for (const circuit of VECTOR_CIRCUITS) {
      proofs.push(await proveVector(circuit, vectors[circuit].witness));
    }
    proofs.push({
      circuit: "swap_settle",
      proof: KAGE_PROOF,
      publicInputs: KAGE_PUBLIC_INPUTS,
    });
  });

  function verifierOf(circuit: string) {
    const v = verifiers.get(circuit);
    if (v === undefined)
      throw new Error(`verifier for ${circuit} not deployed`);
    return v;
  }

  it("pins the verifier shapes the matrix reasons about", function () {
    for (const v of VERIFIERS) {
      const src = readFileSync(
        join(__dirname, `../../contracts/verifiers/${v.source}.sol`),
        "utf8",
      );
      expect(src, v.source).to.include(`uint256 constant LOG_N = ${v.logN};`);
      expect(src, v.source).to.include(
        `uint256 constant REAL_NUMBER_PUBLIC_INPUTS = ${v.publicInputs};`,
      );
    }
    for (const p of proofs) {
      const s = spec(p.circuit);
      expect(ethers.dataLength(p.proof), p.circuit).to.equal(
        proofBytes(s.logN),
      );
      expect(p.publicInputs.length, p.circuit).to.equal(s.publicInputs);
    }
  });

  it("every proof verifies under its own key", async function () {
    for (const p of proofs) {
      expect(
        await verifierOf(p.circuit).verify(p.proof, p.publicInputs),
        p.circuit,
      ).to.equal(true);
    }
  });

  it("every verifier rejects every other circuit's proof with the error its check order owes", async function () {
    let pairs = 0;
    for (const p of proofs) {
      for (const v of VERIFIERS) {
        if (v.circuit === p.circuit) continue;
        const got = await revertData(
          verifierOf(v.circuit).verify(p.proof, p.publicInputs),
        );
        expect(got, `${p.circuit} proof -> ${v.source}`).to.equal(
          expectedForeignRevert(spec(p.circuit), v),
        );
        pairs++;
      }
    }
    expect(pairs).to.equal(proofs.length * (VERIFIERS.length - 1));
  });

  it("a proof under another key of the same shape fails sumcheck, not a parse check", async function () {
    const sameShape: [string, string][] = [
      ["deposit", "public_claim"],
      ["public_claim", "deposit"],
      ["transfer", "transfer_multisig"],
      ["split", "split_multisig"],
      ["join", "join_multisig"],
    ];
    for (const [proofOf, key] of sameShape) {
      const p = proofs.find((x) => x.circuit === proofOf);
      if (p === undefined) throw new Error(`no ${proofOf} proof`);
      expect(
        await revertData(verifierOf(key).verify(p.proof, p.publicInputs)),
        `${proofOf} proof under the ${key} key`,
      ).to.equal(SUMCHECK_FAILED);
    }
  });

  it("an all-zero proof of the right length is rejected by every verifier with one exact error", async function () {
    for (const v of VERIFIERS) {
      const own = proofs.find((x) => x.circuit === v.circuit);
      const publicInputs =
        own?.publicInputs ??
        Array.from({ length: v.publicInputs }, () => ethers.ZeroHash);
      const zeroProof = ethers.hexlify(new Uint8Array(proofBytes(v.logN)));
      expect(
        await revertData(verifierOf(v.circuit).verify(zeroProof, publicInputs)),
        v.source,
      ).to.equal(SHPLEMINI_FAILED);
    }
  });

  describe("DarkPool forwards the verifier's exact error and changes nothing", function () {
    async function withdrawFixture() {
      const ctx = await deployDarkPoolFixture();
      const { darkPool, alice, token } = ctx;
      const dep = await makeDeposit(darkPool, token, alice, 100n);
      const tree = await newSeededTree();
      await tree.insert(dep.commitment);
      const assetFr = addressToFr(await token.getAddress());
      const changeEph = evenYEphemeral(4242n);
      const change = await mintSelfNote(
        changeEph,
        60n,
        dep.spendScalar,
        assetFr,
        packParents([{ leafIndex: 1 }, { leafIndex: 0 }]),
      );
      const proof = await proveWithdraw({
        withdrawValue: toFr(40n),
        recipient: addressToFr(alice.address),
        intentHash: toFr(0n),
        compliancePk: COMPLIANCE_PK,
        oldNote: dep.built.note,
        spendScalar: dep.spendScalar,
        oldNoteIndex: 1,
        oldNotePath: tree.getMerklePath(1),
        changeNote: change.note,
        changeEph,
      });
      const multisigVerifier = await (
        await ethers.getContractFactory(
          "contracts/verifiers/WithdrawMultisigVerifier.sol:HonkVerifier",
        )
      ).deploy();
      return { ...ctx, proof, multisigVerifier };
    }

    async function snapshot(
      ctx: Awaited<ReturnType<typeof withdrawFixture>>,
    ): Promise<[string, bigint, boolean, bigint]> {
      const { darkPool, token, alice, proof } = ctx;
      return [
        await darkPool.getCurrentRoot(),
        await darkPool.getNextLeafIndex(),
        await darkPool.isNullifierSpent(proof.publicInputs[5]),
        await token.balanceOf(alice.address),
      ];
    }

    // withdraw (LOG_N 14) and withdraw_multisig (LOG_N 15) differ in shape, so the length check refuses first.
    const WITHDRAW_UNDER_MULTISIG_KEY = expectedForeignRevert(
      spec("withdraw"),
      spec("withdraw_multisig"),
    );

    it("a withdraw proof sent to withdrawMultisig reverts the proof-length error its LOG_N owes", async function () {
      const ctx = await loadFixture(withdrawFixture);
      const before = await snapshot(ctx);
      expect(
        await revertData(
          ctx.darkPool
            .connect(ctx.alice)
            .withdrawMultisig.staticCall(
              ctx.proof.proof,
              ctx.proof.publicInputs,
            ),
        ),
      ).to.equal(WITHDRAW_UNDER_MULTISIG_KEY);
      await expect(
        ctx.darkPool
          .connect(ctx.alice)
          .withdrawMultisig(ctx.proof.proof, ctx.proof.publicInputs),
      ).to.be.reverted;
      expect(await snapshot(ctx)).to.deep.equal(before);
    });

    it("an all-zero withdraw proof reverts ShpleminiFailed", async function () {
      const ctx = await loadFixture(withdrawFixture);
      const before = await snapshot(ctx);
      const zeroProof = ethers.hexlify(new Uint8Array(ctx.proof.proof.length));
      expect(
        await revertData(
          ctx.darkPool
            .connect(ctx.alice)
            .withdraw.staticCall(zeroProof, ctx.proof.publicInputs),
        ),
      ).to.equal(SHPLEMINI_FAILED);
      expect(await snapshot(ctx)).to.deep.equal(before);
    });

    it("after the withdraw key rotates, a proof under the old key reverts until it rotates back", async function () {
      const ctx = await loadFixture(withdrawFixture);
      const { darkPool, deployer, alice, proof, multisigVerifier } = ctx;
      const oldKey = await darkPool.verifier(CIRCUIT_WITHDRAW);
      await (
        await writeVerifierSlot(
          darkPool,
          deployer,
          CIRCUIT_WITHDRAW,
          await multisigVerifier.getAddress(),
        )
      ).wait();
      const before = await snapshot(ctx);
      expect(
        await revertData(
          darkPool
            .connect(alice)
            .withdraw.staticCall(proof.proof, proof.publicInputs),
        ),
      ).to.equal(WITHDRAW_UNDER_MULTISIG_KEY);
      expect(await snapshot(ctx)).to.deep.equal(before);

      await (
        await writeVerifierSlot(darkPool, deployer, CIRCUIT_WITHDRAW, oldKey)
      ).wait();
      await darkPool.connect(alice).withdraw(proof.proof, proof.publicInputs);
      expect(await darkPool.isNullifierSpent(proof.publicInputs[5])).to.equal(
        true,
      );
    });
  });
});
