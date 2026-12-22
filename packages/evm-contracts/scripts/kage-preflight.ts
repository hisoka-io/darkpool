/**
 * The three side proofs the verifier registry's pair preflight checks the Kage module with
 * (`VerifierRegistry.registerPairModule`): the two sides of one swap, which must settle together, and a side of
 * another swap, which must not. The registry checks them against the verifier and the pair rules alone, so any valid
 * swap serves: this script deploys a scratch pool with the generated verifiers on the in-process hardhat chain,
 * deposits one note in each of two assets, proves both sides of one swap, checks the Kage verifier accepts every
 * side, and writes the file deploy.ts reads as KAGE_PREFLIGHT_FILE. Nothing reaches any other chain.
 *
 * Env:
 *   KAGE_PREFLIGHT_OUT  where { "a", "b", "other" }, each { "proof": "0x..", "publicInputs": ["0x..", ...] }, is written
 *
 * Usage:
 *   KAGE_PREFLIGHT_OUT=<file> npx hardhat run scripts/kage-preflight.ts --network hardhat
 */

import { ethers, network } from "hardhat";
import * as fs from "fs";
import { keySpender } from "../test/helpers/noteActions";
import {
  deployKageChain,
  pairPreflight,
  payee,
  proveSwap,
} from "../test/kage/kageChain";
import { generatedVerifierName } from "./circuit-table";
import { KAGE_VERIFIER, readPairPreflight } from "./deploy";
import { requireEnv } from "./gov/safe";

// The scratch pool's compliance key scalar; the proofs it yields carry the scratch pool's statements only.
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
    takerFee: 2n,
    makerFee: 3n,
    solver: await payee(0x5011e5n, 0x85011e5n),
  });
  const verifier = await ethers.getContractAt(
    generatedVerifierName(KAGE_VERIFIER.name),
    chain.kageVerifier,
  );
  const preflight = pairPreflight(swap);
  for (const [name, side] of Object.entries(preflight)) {
    const accepted = (await verifier
      .getFunction("verify")
      .staticCall(side.proof, side.publicInputs)) as boolean;
    if (!accepted) {
      throw new KagePreflightError(
        `the generated Kage verifier returned false for side "${name}"; regenerate the verifiers from the prover's keys.`,
      );
    }
  }
  fs.writeFileSync(out, JSON.stringify(preflight, null, 2));
  readPairPreflight(out);
  console.log(
    `Kage preflight written: ${out} (${Object.keys(preflight).length} side proofs, accepted by the generated verifier)`,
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
