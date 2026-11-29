/**
 * Generates the compliance key through the threshold DKG (GJKR over BabyJubJub, see
 * packages/wallets/src/threshold/ceremony.ts) for the chain of the selected network, and writes:
 *   - the public transcript: C plus the commitments and proofs that verify it. Deploy with
 *     COMPLIANCE_CEREMONY_FILE=<transcript>; scripts/deploy.ts re-verifies it before any transaction.
 *   - one share file per participant, owner-readable only, in a directory the operator names. No file holds c.
 *
 * Every participant here runs in this one process, so this machine sees every share: test chains only. A launch
 * ceremony runs each participant on its own member's machine with the same participant API.
 *
 * Env:
 *   COMPLIANCE_SHARES_DIR      required; created owner-only, must be empty, refused inside the deployments directory
 *   COMPLIANCE_THRESHOLD       t, default 3
 *   COMPLIANCE_COMMITTEE_SIZE  n, default 5
 *   COMPLIANCE_CEREMONY_OUT    transcript path (default <DEPLOYMENTS_DIR>/<network>-compliance-ceremony-<stamp>.json)
 *   DEPLOYMENTS_DIR            default deployments/
 *
 * Usage:
 *   COMPLIANCE_SHARES_DIR=/path/outside/the/repo npx hardhat run scripts/compliance-ceremony.ts --network <net>
 */

import { ethers, network } from "hardhat";
import * as fs from "fs";
import * as path from "path";
import * as crypto from "crypto";
import { serializeShare } from "@hisoka/wallets/threshold";
import { runLocalComplianceCeremony } from "@hisoka/wallets/unsafe-sim";
import { deploymentBaseName, isTestChain, writeNewFile } from "./deploy";

export interface CeremonyRunOptions {
  readonly chainId: bigint;
  readonly networkName: string;
  readonly threshold: number;
  readonly committeeSize: number;
  readonly sharesDir: string;
  readonly deploymentsDir: string;
  readonly transcriptFile?: string;
}

export interface CeremonyRunResult {
  readonly transcriptFile: string;
  readonly transcriptSha256: string;
  readonly complianceKey: readonly [bigint, bigint];
  readonly shareFiles: readonly string[];
}

function resolveThroughExistingAncestor(p: string): string {
  const absolute = path.resolve(p);
  let existing = absolute;
  const rest: string[] = [];
  while (!fs.existsSync(existing)) {
    rest.unshift(path.basename(existing));
    const parent = path.dirname(existing);
    if (parent === existing) break;
    existing = parent;
  }
  return path.join(fs.realpathSync(existing), ...rest);
}

function isInside(child: string, parent: string): boolean {
  const rel = path.relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/** Refuses before any key material exists, so a bad directory never leaves a half-written ceremony behind. */
export function prepareSharesDir(sharesDir: string, deploymentsDir: string) {
  const shares = resolveThroughExistingAncestor(sharesDir);
  const deployments = resolveThroughExistingAncestor(deploymentsDir);
  if (isInside(shares, deployments) || isInside(deployments, shares)) {
    throw new Error(
      `COMPLIANCE_SHARES_DIR ${shares} overlaps the deployments directory ${deployments}; shares never sit with ` +
        "the deployment record, which is backed up and shared.",
    );
  }
  if (fs.existsSync(shares)) {
    if (!fs.statSync(shares).isDirectory()) {
      throw new Error(`COMPLIANCE_SHARES_DIR ${shares} is not a directory.`);
    }
    if (fs.readdirSync(shares).length > 0) {
      throw new Error(
        `COMPLIANCE_SHARES_DIR ${shares} is not empty; each ceremony writes its shares into a fresh directory.`,
      );
    }
  }
  fs.mkdirSync(shares, { recursive: true, mode: 0o700 });
  fs.chmodSync(shares, 0o700);
  return shares;
}

function integerEnv(name: string, fallback: string): number {
  const raw = (process.env[name] ?? "").trim() || fallback;
  if (!/^[0-9]+$/.test(raw)) {
    throw new Error(`${name}=${raw} must be a positive integer.`);
  }
  return Number(raw);
}

export async function runComplianceCeremony(
  options: CeremonyRunOptions,
): Promise<CeremonyRunResult> {
  if (!isTestChain(options.chainId)) {
    throw new Error(
      `chain id ${options.chainId} is not a test chain. This script runs every participant in one process; a launch ` +
        "ceremony runs each participant on its own member's machine.",
    );
  }
  const sharesDir = prepareSharesDir(options.sharesDir, options.deploymentsDir);
  fs.mkdirSync(options.deploymentsDir, { recursive: true });
  const transcriptFile =
    options.transcriptFile ??
    path.join(
      options.deploymentsDir,
      `${deploymentBaseName(`${options.networkName}-compliance-ceremony`)}.json`,
    );
  if (fs.existsSync(transcriptFile)) {
    throw new Error(
      `${transcriptFile} already exists; refusing to overwrite another ceremony's transcript.`,
    );
  }

  const run = await runLocalComplianceCeremony({
    chainId: options.chainId,
    threshold: options.threshold,
    committeeSize: options.committeeSize,
    nonce: `0x${crypto.randomBytes(32).toString("hex")}`,
  });

  writeNewFile(transcriptFile, run.serialized);
  const shareFiles = run.shares.map((share) => {
    const file = path.join(sharesDir, `participant-${share.id}.share.json`);
    writeNewFile(file, serializeShare(share), 0o600);
    return file;
  });
  return {
    transcriptFile,
    transcriptSha256: run.digest,
    complianceKey: [
      run.transcript.complianceKey[0],
      run.transcript.complianceKey[1],
    ],
    shareFiles,
  };
}

async function main(): Promise<void> {
  const sharesDir = (process.env.COMPLIANCE_SHARES_DIR ?? "").trim();
  if (sharesDir === "") {
    throw new Error(
      "COMPLIANCE_SHARES_DIR is required: the directory that receives one share file per participant.",
    );
  }
  const deploymentsDir =
    process.env.DEPLOYMENTS_DIR ?? path.join(__dirname, "../deployments");
  const out = (process.env.COMPLIANCE_CEREMONY_OUT ?? "").trim();
  const result = await runComplianceCeremony({
    chainId: (await ethers.provider.getNetwork()).chainId,
    networkName: network.name,
    threshold: integerEnv("COMPLIANCE_THRESHOLD", "3"),
    committeeSize: integerEnv("COMPLIANCE_COMMITTEE_SIZE", "5"),
    sharesDir,
    deploymentsDir,
    ...(out === "" ? {} : { transcriptFile: out }),
  });
  console.log("Compliance key ceremony complete");
  console.log(
    `  Compliance PK: (${result.complianceKey[0]}, ${result.complianceKey[1]})`,
  );
  console.log(`  Transcript:    ${result.transcriptFile}`);
  console.log(`  sha256:        ${result.transcriptSha256}`);
  for (const file of result.shareFiles) console.log(`  Share file:    ${file}`);
  console.log(
    "Hand each share file to its participant and remove it from this machine. Deploy with " +
      `COMPLIANCE_CEREMONY_FILE=${result.transcriptFile}.`,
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
