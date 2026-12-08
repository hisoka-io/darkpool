import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { ProofData } from "@hisoka/prover";
import { writeVerifierSlot } from "../helpers/fixtures";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";
import { revertData } from "../helpers/revertData";

// Raw selectors of the generated UltraHonk verifiers (the `*_SELECTOR` constants in contracts/verifiers/*.sol).
// The verifiers do not declare them in their ABI, so they are matched as revert bytes.
const SUMCHECK_FAILED = "0x9fc3a218";
const SHPLEMINI_FAILED = "0xa5d82e8a";
const PUBLIC_INPUTS_LENGTH_WRONG = "0xfa066593";
const PROOF_LENGTH_WRONG_WITH_LOG_N = "0x59895a53";

const CIRCUIT_WITHDRAW = 1;
const NULLIFIER = 8;
const C_SECRET = 0x9e9a7n;

interface VerifierSpec {
  circuit: string;
  source: string;
  logN: number;
  publicInputs: number;
}

// LOG_N and REAL_NUMBER_PUBLIC_INPUTS of each generated verifier; the "pins the verifier shapes" test reads
// them back from the sources so a regenerated verifier cannot drift away from this table unnoticed.
const VERIFIERS: VerifierSpec[] = [
  { circuit: "deposit", source: "DepositVerifier", logN: 13, publicInputs: 12 },
  {
    circuit: "withdraw",
    source: "WithdrawVerifier",
    logN: 14,
    publicInputs: 18,
  },
  {
    circuit: "transfer",
    source: "TransferVerifier",
    logN: 14,
    publicInputs: 26,
  },
  { circuit: "join", source: "JoinVerifier", logN: 14, publicInputs: 16 },
  { circuit: "split", source: "SplitVerifier", logN: 14, publicInputs: 22 },
  { circuit: "posting", source: "PostingVerifier", logN: 13, publicInputs: 10 },
  {
    circuit: "keystore_register",
    source: "KeystoreRegisterVerifier",
    logN: 12,
    publicInputs: 6,
  },
  {
    circuit: "keystore_rotate",
    source: "KeystoreRotateVerifier",
    logN: 13,
    publicInputs: 12,
  },
  {
    circuit: "swap_settle",
    source: "KageVerifier",
    logN: 20,
    publicInputs: 61,
  },
];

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

const label = (circuit: string, p: ProofData): LabelledProof => ({
  circuit,
  proof: ethers.hexlify(p.proof),
  publicInputs: p.publicInputs,
});

async function newPool() {
  const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: C_SECRET,
  });
  const owner = await keySpender(0x9e9an, 0x09e9an);
  return { rp, admin, upgrader, owner };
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
    const { rp, owner } = await newPool();
    const a = await rp.landDeposit("depositA", owner, 100n);
    const b = await rp.landDeposit("depositB", owner, 50n);
    proofs.push(label("deposit", (await rp.depositProof(owner, 7n)).proof));
    proofs.push(
      label(
        "withdraw",
        (
          await rp.withdrawProof({
            input: a,
            value: 40n,
            recipient: ethers.Wallet.createRandom().address,
          })
        ).proof,
      ),
    );
    proofs.push(
      label("transfer", (await rp.transferProof(a, owner, 30n)).proof),
    );
    proofs.push(label("join", (await rp.joinProof(a, b)).proof));
    proofs.push(label("split", (await rp.splitProof(a, [60n, 40n])).proof));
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
    const sameShape: [string, string][] = [["deposit", "keystore_rotate"]];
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
      const { rp, admin, upgrader, owner } = await newPool();
      const input = await rp.landDeposit("deposit", owner, 100n);
      const { proof } = await rp.withdrawProof({
        input,
        value: 40n,
        recipient: admin.address,
      });
      const otherKey = await (
        await ethers.getContractFactory(
          "contracts/verifiers/DepositVerifier.sol:HonkVerifier",
        )
      ).deploy();
      return {
        darkPool: rp.pool,
        token: rp.token,
        alice: admin,
        registry: upgrader,
        proof,
        otherKey,
      };
    }

    const withdraw = (
      ctx: Awaited<ReturnType<typeof withdrawFixture>>,
      proof: string | Uint8Array,
    ) =>
      ctx.darkPool
        .connect(ctx.alice)
        .withdraw.staticCall(
          proof,
          ctx.proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        );

    async function snapshot(
      ctx: Awaited<ReturnType<typeof withdrawFixture>>,
    ): Promise<[string, bigint, boolean, bigint]> {
      const { darkPool, token, alice, proof } = ctx;
      return [
        await darkPool.getCurrentRoot(),
        await darkPool.getNextLeafIndex(),
        await darkPool.isNullifierSpent(proof.publicInputs[NULLIFIER]),
        await token.balanceOf(alice.address),
      ];
    }

    // withdraw (LOG_N 14) and deposit (LOG_N 13) differ in shape, so the length check refuses first.
    const WITHDRAW_UNDER_DEPOSIT_KEY = expectedForeignRevert(
      spec("withdraw"),
      spec("deposit"),
    );

    it("an all-zero withdraw proof reverts ShpleminiFailed", async function () {
      const ctx = await loadFixture(withdrawFixture);
      const before = await snapshot(ctx);
      const zeroProof = ethers.hexlify(new Uint8Array(ctx.proof.proof.length));
      expect(await revertData(withdraw(ctx, zeroProof))).to.equal(
        SHPLEMINI_FAILED,
      );
      expect(await snapshot(ctx)).to.deep.equal(before);
    });

    it("after the withdraw key rotates, a proof under the old key reverts until it rotates back", async function () {
      const ctx = await loadFixture(withdrawFixture);
      const { darkPool, registry, alice, proof, otherKey } = ctx;
      const oldKey = await darkPool.verifier(CIRCUIT_WITHDRAW);
      await (
        await writeVerifierSlot(
          darkPool,
          registry,
          CIRCUIT_WITHDRAW,
          await otherKey.getAddress(),
        )
      ).wait();
      const before = await snapshot(ctx);
      expect(await revertData(withdraw(ctx, proof.proof))).to.equal(
        WITHDRAW_UNDER_DEPOSIT_KEY,
      );
      expect(await snapshot(ctx)).to.deep.equal(before);

      await (
        await writeVerifierSlot(darkPool, registry, CIRCUIT_WITHDRAW, oldKey)
      ).wait();
      await darkPool
        .connect(alice)
        .withdraw(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        );
      expect(
        await darkPool.isNullifierSpent(proof.publicInputs[NULLIFIER]),
      ).to.equal(true);
    });
  });
});
