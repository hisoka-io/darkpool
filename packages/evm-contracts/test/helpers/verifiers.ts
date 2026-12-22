import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ethers } from "hardhat";
import type { BaseContract } from "ethers";
import { generatedVerifierName } from "../../scripts/circuit-table";
import {
  declaredVkHash,
  loadCircuitKeys,
  loadHonestProof,
  type HonestProof,
} from "../../scripts/circuit-keys";

const ROOT = join(__dirname, "../..");

/**
 * Every verifier of contracts/verifiers with the statement length its circuit is frozen at: the layout is part of the
 * key, and a replacement verifier must accept every note already in the tree.
 */
export const GENERATED_VERIFIERS = [
  { circuit: "deposit", name: "DepositVerifier", words: 12 },
  { circuit: "withdraw", name: "WithdrawVerifier", words: 18 },
  { circuit: "transfer", name: "TransferVerifier", words: 26 },
  { circuit: "join", name: "JoinVerifier", words: 16 },
  { circuit: "split", name: "SplitVerifier", words: 22 },
  { circuit: "posting", name: "PostingVerifier", words: 10 },
  { circuit: "keystore_register", name: "KeystoreRegisterVerifier", words: 6 },
  { circuit: "keystore_rotate", name: "KeystoreRotateVerifier", words: 12 },
  { circuit: "kage_side", name: "KageSideVerifier", words: 34 },
  { circuit: "compliance_key", name: "ComplianceKeyVerifier", words: 2 },
] as const;

/** The generated verifiers of the example rule circuits, which no deploy places. */
const RULE_VERIFIERS = [
  { circuit: "rule_deposit", name: "RuleDepositVerifier", words: 12 },
  { circuit: "rule_withdraw", name: "RuleWithdrawVerifier", words: 18 },
].map((v) => ({ ...v, dir: "contracts/test/rule-examples" }));

/** Every verifier the generator wrote, with the folder of one that sits outside contracts/verifiers. */
export const ALL_VERIFIERS: readonly {
  readonly circuit: string;
  readonly name: string;
  readonly words: number;
  readonly dir?: string;
}[] = [...GENERATED_VERIFIERS, ...RULE_VERIFIERS];

/** Deploys the generated verifier `fileStem`, from contracts/verifiers unless `dir` names another folder. */
export async function deployVerifier(
  fileStem: string,
  dir?: string,
): Promise<BaseContract> {
  const verifier = await (
    await ethers.getContractFactory(generatedVerifierName(fileStem, dir))
  ).deploy();
  await verifier.waitForDeployment();
  return verifier;
}

export async function deployVerifierAddress(
  fileStem: string,
  dir?: string,
): Promise<string> {
  return (await deployVerifier(fileStem, dir)).getAddress();
}

const verifierSource = (fileStem: string): string =>
  readFileSync(join(ROOT, `contracts/verifiers/${fileStem}.sol`), "utf8");

/** The statement length the generated verifier `fileStem` checks. */
export function publicWordCount(fileStem: string): number {
  const found = [
    ...verifierSource(fileStem).matchAll(
      /\buint256 internal constant N_PUBLIC = (\d+);/g,
    ),
  ];
  if (found.length !== 1)
    throw new Error(`${fileStem}.sol declares no single N_PUBLIC`);
  return Number(found[0][1]);
}

/** The key hash the generated verifier `fileStem` declares. */
export function verifierKeyHash(fileStem: string): string {
  const hash = declaredVkHash(verifierSource(fileStem));
  if (hash === null)
    throw new Error(`${fileStem}.sol declares no single VK_HASH`);
  return hash;
}

export type VerifierProof = HonestProof;

/** An honest proof of every committed verifier. */
export function fixtureProof(circuit: string): VerifierProof {
  const key = loadCircuitKeys(ROOT).get(circuit);
  if (key === undefined) throw new Error(`no key for circuit ${circuit}`);
  return loadHonestProof(ROOT, circuit, key);
}
