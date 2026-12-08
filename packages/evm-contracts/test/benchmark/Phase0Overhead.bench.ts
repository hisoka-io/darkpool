import { ethers } from "hardhat";
import { writeVerifierSlot } from "../helpers/fixtures";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import { CIRCUIT, OPEN_CONTEXT } from "../helpers/statement";

// PHASE0=1 npx hardhat test test/benchmark/Phase0Overhead.bench.ts
// Verify-vs-overhead gas split: the first deposit into a fresh tree, run once against the real verifier and once
// against the no-op StubVerifier, so identical tree state gives a clean delta.
const run = process.env.PHASE0 ? describe : describe.skip;

const C_SECRET = 0x9a5e0n;

async function firstDepositGas(useStub: boolean): Promise<bigint> {
  const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: C_SECRET,
  });
  const owner = await keySpender(0x9a5en, 0x09a5en);
  const { proof } = await rp.depositProof(owner, 100n);

  let proofBytes: string | Uint8Array = proof.proof;
  if (useStub) {
    const stub = await (
      await ethers.getContractFactory("StubVerifier")
    ).deploy();
    // upgrader holds VERIFIER_REGISTRY_ROLE on a RealProofPool deployed without a registry.
    await (
      await writeVerifierSlot(
        rp.pool,
        upgrader,
        CIRCUIT.DEPOSIT,
        await stub.getAddress(),
      )
    ).wait();
    proofBytes = "0x";
  }

  const rc = await (
    await rp.pool
      .connect(admin)
      .deposit(proofBytes, proof.publicInputs, OPEN_CONTEXT)
  ).wait();
  if (rc === null) throw new Error("deposit was not mined");
  return rc.gasUsed;
}

run("Phase 0: verify vs overhead (mock no-op verifier)", function () {
  this.timeout(600_000);

  it("deposit split", async function () {
    const full = await firstDepositGas(false);
    const overhead = await firstDepositGas(true);
    const verify = full - overhead;
    const pct = (n: bigint) =>
      `${((100 * Number(n)) / Number(full)).toFixed(1)}%`;
    console.log(`\n=== Phase 0: deposit verify vs overhead (cancun) ===`);
    console.log(`  FULL action (real verifier) = ${full}`);
    console.log(
      `  OVERHEAD (stub verify)      = ${overhead}   ${pct(overhead)}`,
    );
    console.log(`  in-context VERIFY           = ${verify}   ${pct(verify)}`);
  });
});
