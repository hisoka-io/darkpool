import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import {
  runLocalComplianceCeremony,
  type LocalCeremonyResult,
} from "@hisoka/wallets/unsafe-sim";

export interface TestCeremony {
  readonly file: string;
  readonly run: LocalCeremonyResult;
}

/** A fresh local-participant ceremony transcript on disk, outside every deployments directory. */
export async function writeTestCeremony(
  chainId: bigint = 31337n,
  threshold = 3,
  committeeSize = 5,
): Promise<TestCeremony> {
  const run = await runLocalComplianceCeremony({
    chainId,
    threshold,
    committeeSize,
    nonce: `0x${crypto.randomBytes(32).toString("hex")}`,
  });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "compliance-ceremony-"));
  const file = path.join(dir, "transcript.json");
  fs.writeFileSync(file, run.serialized);
  return { file, run };
}

let shared: Promise<TestCeremony> | null = null;

/** One hardhat-chain ceremony shared by every deploy in a test process that does not care which key it gets. */
export function sharedTestCeremony(): Promise<TestCeremony> {
  if (shared === null) shared = writeTestCeremony();
  return shared;
}
