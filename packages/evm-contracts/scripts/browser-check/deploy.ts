/**
 * Deploys the pool and its keystore on their generated verifiers to the local chain and writes what the browser check
 * needs to BROWSER_CHECK_POOL: the pool config, the token, the two senders and the verifier of each circuit a page
 * proves. Run by scripts/browser-check/run.sh.
 */
import { writeFileSync } from "node:fs";
import { ethers } from "hardhat";
import { RealProofPool } from "../../test/helpers/realProofPool";
import { CIRCUIT } from "../../test/helpers/statement";

const COMPLIANCE_SECRET = 0x0c0ffee5eedn;
const BOB_FUNDS = ethers.parseEther("1");

async function main(): Promise<void> {
  const out = process.env.BROWSER_CHECK_POOL;
  if (!out) throw new Error("set BROWSER_CHECK_POOL to the file to write");
  const [alice, bob, pauser, upgrader, hardPauser] = await ethers.getSigners();
  const startBlock = await ethers.provider.getBlockNumber();
  const rp = await RealProofPool.deploy({
    admin: alice,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: COMPLIANCE_SECRET,
  });
  await (await rp.token.transfer(bob.address, BOB_FUNDS)).wait();
  const verifiers: Record<string, string> = {
    deposit: await rp.pool.verifier(CIRCUIT.DEPOSIT),
    withdraw: await rp.pool.verifier(CIRCUIT.WITHDRAW),
    transfer: await rp.pool.verifier(CIRCUIT.TRANSFER),
    join: await rp.pool.verifier(CIRCUIT.JOIN),
    split: await rp.pool.verifier(CIRCUIT.SPLIT),
    keystore_register: await rp.keystore.registerVerifier(),
  };
  writeFileSync(
    out,
    `${JSON.stringify(
      {
        config: {
          chainId: rp.chainId.toString(),
          pool: rp.addresses.pool,
          keystore: rp.addresses.keystore,
          startBlock,
        },
        token: await rp.token.getAddress(),
        alice: alice.address,
        bob: bob.address,
        verifiers,
      },
      null,
      2,
    )}\n`,
  );
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
