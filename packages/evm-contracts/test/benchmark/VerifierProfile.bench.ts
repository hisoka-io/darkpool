import { ethers } from "hardhat";
import { writeFileSync } from "fs";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";
import {
  GENERATED_VERIFIERS,
  deployVerifier,
  fixtureProof,
} from "../helpers/verifiers";

// PROFILE=1 npx hardhat test test/benchmark/VerifierProfile.bench.ts
const run = process.env.PROFILE ? describe : describe.skip;

const C_SECRET = 0x9a0f1en;

async function freshPool() {
  const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: C_SECRET,
  });
  return {
    rp,
    darkPool: rp.pool,
    alice: admin,
    owner: await keySpender(0x9a0fn, 0x09a0fn),
  };
}

function calldataGas(hexData: string): number {
  const b = hexData.startsWith("0x") ? hexData.slice(2) : hexData;
  let g = 0;
  for (let i = 0; i < b.length; i += 2)
    g += b.slice(i, i + 2) === "00" ? 4 : 16;
  return g;
}

function report(
  op: string,
  full: bigint,
  verifyEst: bigint,
  cdVerify: number,
  cdFull: number,
  proofBytes: number,
  pubCount: number,
) {
  const INTRINSIC = 21000;
  const verifyInternal = Number(verifyEst) - INTRINSIC - cdVerify;
  const overhead = Number(full) - INTRINSIC - cdFull - verifyInternal;
  const f = Number(full);
  const pct = (n: number) => `${((100 * n) / f).toFixed(1)}%`;
  console.log(`\n=== ${op} gas split ===`);
  console.log(
    `proof=${proofBytes}B, publicInputs=${pubCount}, full=${f}, verifyEst=${verifyEst}`,
  );
  console.log(
    `  intrinsic        ${INTRINSIC.toString().padStart(9)}  ${pct(INTRINSIC)}`,
  );
  console.log(
    `  calldata         ${cdFull.toString().padStart(9)}  ${pct(cdFull)}`,
  );
  console.log(
    `  VERIFY internal  ${verifyInternal.toString().padStart(9)}  ${pct(verifyInternal)}`,
  );
  console.log(
    `  OVERHEAD (ours)  ${overhead.toString().padStart(9)}  ${pct(overhead)}`,
  );
}

run("Verifier profile: verify vs overhead", function () {
  this.timeout(1_800_000);

  it("prices one honest verification and one deployment of every generated verifier", async function () {
    const probe = await (
      await ethers.getContractFactory("VerifierGasProbe")
    ).deploy();
    for (const { circuit, name, words } of GENERATED_VERIFIERS) {
      const verifier = await deployVerifier(name);
      const deployed = await verifier.deploymentTransaction()?.wait();
      const { proof, publicInputs } = fixtureProof(circuit);
      const gas = (await probe
        .getFunction("measure")
        .staticCall(
          await verifier.getAddress(),
          proof,
          publicInputs,
        )) as bigint;
      console.log(
        `${name.padEnd(26)} words=${String(words).padStart(2)}  verify=${gas}  deploy=${deployed?.gasUsed}`,
      );
    }
  });

  it("deposit / withdraw / split split", async function () {
    const verify = (await deployVerifier("DepositVerifier")).getFunction(
      "verify",
    );

    {
      const { rp, darkPool, alice, owner } = await freshPool();
      const { proof } = await rp.depositProof(owner, 100n);
      const proofDump = process.env["PROOF_DUMP"];
      if (proofDump) {
        writeFileSync(
          proofDump,
          JSON.stringify({
            proof: proof.proof,
            publicInputs: proof.publicInputs,
          }),
        );
      }
      const verifyEst = await verify.estimateGas(
        proof.proof,
        proof.publicInputs,
      );
      const cdV = calldataGas(
        (await verify.populateTransaction(proof.proof, proof.publicInputs))
          .data!,
      );
      const pop = await darkPool
        .connect(alice)
        .deposit.populateTransaction(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
        );
      const rc = await (
        await darkPool
          .connect(alice)
          .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT)
      ).wait();
      report(
        "deposit",
        rc!.gasUsed,
        verifyEst,
        cdV,
        calldataGas(pop.data!),
        ethers.dataLength(proof.proof),
        proof.publicInputs.length,
      );
    }

    {
      const { rp, darkPool, alice, owner } = await freshPool();
      const dep = await rp.landDeposit("deposit", owner, 100n);
      const { proof } = await rp.splitProof(dep, [40n, 60n]);
      // The split verifier differs; the deposit verifier is reused only for calldata shape.
      const pop = await darkPool
        .connect(alice)
        .split.populateTransaction(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
        );
      const rc = await (
        await darkPool
          .connect(alice)
          .split(proof.proof, proof.publicInputs, OPEN_CONTEXT)
      ).wait();
      console.log(
        `\n=== split full=${rc!.gasUsed} proof=${ethers.dataLength(proof.proof)}B pub=${proof.publicInputs.length} calldata=${calldataGas(pop.data!)} ===`,
      );
      console.log(
        "  (split has 2 inserts vs deposit's 1: full(split) - full(deposit) ~= 1 extra insert + 1 extra mint)",
      );
    }
  });
});
