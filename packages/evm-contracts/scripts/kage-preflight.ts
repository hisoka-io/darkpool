/**
 * A valid Kage settle proof and its statement, for the verifier registry's preflight of the settlement module
 * (`VerifierRegistry.registerSettlementModule` checks the module verifier accepts it and refuses two tampered copies).
 * The registry checks the proof against the verifier alone, so any valid settle serves: this script deploys a scratch
 * pool with the generated verifiers on the in-process hardhat chain, deposits one note in each of two assets, proves
 * one swap (the taker's intent on bb.js, the maker's settle on native bb at BB_NATIVE_PATH), checks the Kage verifier
 * accepts it, and writes the file deploy.ts reads as KAGE_PREFLIGHT_FILE. Nothing reaches any other chain.
 *
 * Env:
 *   KAGE_PREFLIGHT_OUT  where { "proof": "0x..", "publicInputs": ["0x..", ...] } is written
 *
 * Usage:
 *   KAGE_PREFLIGHT_OUT=<file> npx hardhat run scripts/kage-preflight.ts --network hardhat
 */

import { ethers, network } from "hardhat";
import * as fs from "fs";
import { keySpender } from "../test/helpers/noteActions";
import { deployKageChain, payee, proveSwap } from "../test/kage/kageChain";
import { generatedVerifierName } from "./circuit-table";
import { KAGE_VERIFIER, kageModuleLayout, readModulePreflight } from "./deploy";
import { requireEnv } from "./gov/safe";

// The scratch pool's compliance key scalar; the proof it yields carries the scratch pool's statement only.
const SCRATCH_COMPLIANCE_SECRET = 0x707265666c69676874n;

export class KagePreflightError extends Error {}

async function main(): Promise<void> {
  if (network.name !== "hardhat") {
    throw new KagePreflightError(
      `kage-preflight deploys a scratch pool and runs only on the in-process hardhat network; got ${network.name}.`,
    );
  }
  const out = requireEnv("KAGE_PREFLIGHT_OUT");
  const chain = await deployKageChain(SCRATCH_COMPLIANCE_SECRET);
  const taker = await keySpender(0x7a6e4n, 0x87a6e4n);
  const maker = await keySpender(0x6d616b6n, 0x86d616b6n);
  const solver = await payee(0x5011e5n, 0x85011e5n);
  const swap = await proveSwap(chain, {
    taker: await chain.rp.landDeposit("preflight taker", taker, 100n),
    maker: await chain.rp.landDeposit(
      "preflight maker",
      maker,
      80n,
      chain.assetB,
    ),
    giveValue: 60n,
    receivedValue: 50n,
    takerMinReturn: 45n,
    makerMinReturn: 55n,
    takerFee: 2n,
    makerFee: 3n,
    solver,
  });
  const verifier = await ethers.getContractAt(
    generatedVerifierName(KAGE_VERIFIER.name),
    chain.kageVerifier,
  );
  const accepted = (await verifier
    .getFunction("verify")
    .staticCall(swap.proof, swap.publicInputs)) as boolean;
  if (!accepted) {
    throw new KagePreflightError(
      "the generated Kage verifier returned false for the settle proof just made; rebuild the prover and verifiers.",
    );
  }
  fs.writeFileSync(
    out,
    JSON.stringify(
      { proof: swap.proof, publicInputs: swap.publicInputs },
      null,
      2,
    ),
  );
  readModulePreflight(out, await kageModuleLayout(chain.settlement));
  console.log(
    `Kage preflight settle proof written: ${out} (${swap.publicInputs.length} public inputs, accepted by the generated verifier)`,
  );
}

if (require.main === module) {
  main()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error(error);
      process.exit(1);
    });
}
