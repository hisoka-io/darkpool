/**
 * The key manifest of packages/circuits-circom (keys/manifest.json): per circuit, the hashes of the constraint system,
 * the verifying key and the generated verifier that belong together. The key hash a verifier source declares is only a
 * label next to the inlined key points, so a verifier is identified by the hash of its whole source.
 */

import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { id } from "ethers";
import type { VerifierArtifact } from "./circuit-table";

/** VerifierRegistry proof-system label of the generated verifiers: Groth16 over BLS12-381. */
export const GROTH16_PROOF_SYSTEM = id("groth16-bls12-381");

const EVM = path.join(__dirname, "..");
const CIRCUITS_PACKAGE = "../circuits-circom";
export const KEY_MANIFEST = `${CIRCUITS_PACKAGE}/keys/manifest.json`;
// What the two setup scripts of that package write. Each runs every party on one machine, so its keys are test keys.
const TEST_KEY_FORMATS: readonly unknown[] = [
  "howl-circom-dev-keys-v1",
  "howl-circom-ceremony-keys-v1",
];

const HASH_RE = /^0x[0-9a-f]{64}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const VK_HASH_RE = /\buint256 constant VK_HASH = (0x[0-9a-fA-F]{64});/g;

export class CircuitKeyError extends Error {
  constructor(detail: string) {
    super(`${KEY_MANIFEST}: ${detail}`);
    this.name = "CircuitKeyError";
  }
}

/** A file the manifest pins, with its path relative to packages/evm-contracts. */
export interface PinnedFile {
  readonly file: string;
  readonly sha256: string;
}

export interface CircuitKey {
  readonly contract: string;
  readonly publicWords: number;
  /** keccak256 of the serialized verifying key. */
  readonly vkHash: string;
  /** The constraint system the key was made for. */
  readonly r1cs: PinnedFile;
  /** The verifier source generated from the key. */
  readonly verifier: PinnedFile;
}

/** Every key of the manifest, by circuit name. */
export type CircuitKeys = ReadonlyMap<string, CircuitKey>;

interface RawKey {
  contract?: unknown;
  publicWords?: unknown;
  vkHash?: unknown;
  files?: Record<string, { path?: unknown; sha256?: unknown } | undefined>;
}

function pinnedFile(raw: RawKey, kind: string): PinnedFile | null {
  const f = raw.files?.[kind];
  return typeof f?.path === "string" &&
    typeof f.sha256 === "string" &&
    SHA256_RE.test(f.sha256)
    ? {
        file: path.relative(EVM, path.join(EVM, CIRCUITS_PACKAGE, f.path)),
        sha256: f.sha256,
      }
    : null;
}

function parseKey(circuit: string, raw: RawKey): CircuitKey {
  const { contract, publicWords, vkHash } = raw;
  const r1cs = pinnedFile(raw, "r1cs");
  const verifier = pinnedFile(raw, "verifier");
  if (
    typeof contract !== "string" ||
    typeof publicWords !== "number" ||
    !Number.isSafeInteger(publicWords) ||
    publicWords < 1 ||
    typeof vkHash !== "string" ||
    !HASH_RE.test(vkHash) ||
    r1cs === null ||
    verifier === null
  )
    throw new CircuitKeyError(
      `${circuit} lacks a contract, a public word count, a key hash or the hashes of its r1cs and verifier`,
    );
  return { contract, publicWords, vkHash, r1cs, verifier };
}

/** The key manifest as `root` (packages/evm-contracts) sees it. */
export function loadCircuitKeys(root: string = EVM): CircuitKeys {
  const file = path.join(root, KEY_MANIFEST);
  if (!fs.existsSync(file))
    throw new CircuitKeyError(
      "missing; run the setup of packages/circuits-circom",
    );
  const doc = JSON.parse(fs.readFileSync(file, "utf8")) as {
    format?: unknown;
    circuits?: Record<string, RawKey>;
  };
  if (!TEST_KEY_FORMATS.includes(doc.format))
    throw new CircuitKeyError(
      `format ${JSON.stringify(doc.format)} is none of ${TEST_KEY_FORMATS.join(", ")}`,
    );
  return new Map(
    Object.entries(doc.circuits ?? {}).map(([c, raw]) => [c, parseKey(c, raw)]),
  );
}

export function sha256Hex(file: string): string {
  return crypto
    .createHash("sha256")
    .update(fs.readFileSync(file))
    .digest("hex");
}

/** The VK_HASH a verifier source declares; null unless it declares exactly one. */
export function declaredVkHash(source: string): string | null {
  const found = [...source.matchAll(VK_HASH_RE)];
  return found.length === 1 ? found[0][1].toLowerCase() : null;
}

/** The key behind `spec`, after checking that its source is the verifier generated from that key. */
export function requireVerifierKey(
  root: string,
  spec: VerifierArtifact,
  keys: CircuitKeys,
): CircuitKey {
  const key = keys.get(spec.circuit);
  if (key === undefined)
    throw new CircuitKeyError(`no key for circuit ${spec.circuit}`);
  if (key.contract !== spec.contract || key.verifier.file !== spec.source)
    throw new CircuitKeyError(
      `${spec.circuit} names ${key.verifier.file}:${key.contract}, not ${spec.source}:${spec.contract}`,
    );
  const file = path.join(root, spec.source);
  const vkHash = declaredVkHash(fs.readFileSync(file, "utf8"));
  if (vkHash !== key.vkHash)
    throw new CircuitKeyError(
      `${spec.source} declares VK_HASH ${vkHash ?? "none"}, ${spec.circuit} has ${key.vkHash}`,
    );
  const sha256 = sha256Hex(file);
  if (sha256 !== key.verifier.sha256)
    throw new CircuitKeyError(
      `${spec.source} has sha256 ${sha256}, the verifier generated for ${spec.circuit} has ${key.verifier.sha256}`,
    );
  return key;
}
