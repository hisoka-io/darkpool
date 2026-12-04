/**
 * DarkPoolStorageBaseline storage-surface parity guard: fails (exit 1) if the baseline's ERC-7201 storage surface
 * (inheritance, ordered struct members, slot constants) diverges from DarkPool. Source-only.
 *   npx tsx scripts/regen-storage-baseline.ts
 *
 * The baseline is advanced by a reviewed human edit, not an automated rewrite.
 */

import * as fs from "fs";
import * as path from "path";

const CONTRACTS = path.join(__dirname, "..", "contracts");
const DARKPOOL = path.join(CONTRACTS, "DarkPool.sol");
const BASELINE = path.join(CONTRACTS, "DarkPoolStorageBaseline.sol");

interface StorageStruct {
  namespace: string;
  name: string;
  members: string[];
}
interface StorageSurface {
  bases: string[];
  structs: Map<string, StorageStruct>;
  slots: Map<string, string>;
}

function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
}

function parseMembers(body: string): string[] {
  return stripComments(body)
    .split(";")
    .map((m) => m.replace(/\s+/g, " ").trim())
    .filter((m) => m.length > 0);
}

function extractSurface(label: string, src: string): StorageSurface {
  const baseMatch = src.match(/contract\s+\w+\s+is\s+([\s\S]*?)\{/);
  if (baseMatch === null) {
    throw new Error(`${label}: could not locate the contract inheritance list`);
  }
  const bases = baseMatch[1]
    .split(",")
    .map((b) => b.replace(/\s+/g, " ").trim())
    .filter((b) => b.length > 0);

  const structs = new Map<string, StorageStruct>();
  const structRe =
    /@custom:storage-location\s+(erc7201:[^\s*]+)[\s\S]*?struct\s+(\w+)\s*\{([\s\S]*?)\}/g;
  for (let m = structRe.exec(src); m !== null; m = structRe.exec(src)) {
    const namespace = m[1];
    const name = m[2];
    const members = parseMembers(m[3]);
    if (structs.has(namespace)) {
      throw new Error(`${label}: duplicate storage namespace ${namespace}`);
    }
    structs.set(namespace, { namespace, name, members });
  }
  if (structs.size === 0) {
    throw new Error(`${label}: no ERC-7201 storage structs found`);
  }

  const slots = new Map<string, string>();
  const slotRe =
    /bytes32\s+private\s+constant\s+(\w+_LOCATION)\s*=\s*(0x[0-9a-fA-F]+)\s*;/g;
  for (let m = slotRe.exec(src); m !== null; m = slotRe.exec(src)) {
    slots.set(m[1], m[2].toLowerCase());
  }
  if (slots.size === 0) {
    throw new Error(`${label}: no namespace slot constants found`);
  }

  return { bases, structs, slots };
}

function diffSurface(ref: StorageSurface, live: StorageSurface): string[] {
  const drift: string[] = [];

  if (ref.bases.join(", ") !== live.bases.join(", ")) {
    drift.push(
      `inheritance list differs:\n    baseline: ${ref.bases.join(", ")}\n    current : ${live.bases.join(", ")}`,
    );
  }

  const namespaces = new Set([...ref.structs.keys(), ...live.structs.keys()]);
  for (const ns of namespaces) {
    const a = ref.structs.get(ns);
    const b = live.structs.get(ns);
    if (a === undefined) {
      drift.push(`namespace ${ns} exists in DarkPool but not in the baseline`);
      continue;
    }
    if (b === undefined) {
      drift.push(`namespace ${ns} exists in the baseline but not in DarkPool`);
      continue;
    }
    if (a.members.join(" | ") !== b.members.join(" | ")) {
      drift.push(
        `namespace ${ns} members differ:\n    baseline: [${a.members.join(", ")}]\n    current : [${b.members.join(", ")}]`,
      );
    }
  }

  const slotNames = new Set([...ref.slots.keys(), ...live.slots.keys()]);
  for (const name of slotNames) {
    const a = ref.slots.get(name);
    const b = live.slots.get(name);
    if (a !== b) {
      drift.push(
        `slot constant ${name} differs: baseline=${a ?? "<absent>"} current=${b ?? "<absent>"}`,
      );
    }
  }

  return drift;
}

function main(): void {
  const baseline = extractSurface(
    "DarkPoolStorageBaseline",
    fs.readFileSync(BASELINE, "utf8"),
  );
  const current = extractSurface("DarkPool", fs.readFileSync(DARKPOOL, "utf8"));

  console.log("DarkPoolStorageBaseline storage-surface parity guard");
  console.log(
    `  namespaces: ${current.structs.size}, slot constants: ${current.slots.size}`,
  );

  const drift = diffSurface(baseline, current);
  if (drift.length > 0) {
    console.error(
      "STORAGE-SURFACE DRIFT (DarkPoolStorageBaseline vs DarkPool):",
    );
    for (const d of drift) console.error(`  - ${d}`);
    console.error(
      "DarkPoolStorageBaseline is frozen; reconcile its storage surface with DarkPool (see file header).",
    );
    process.exit(1);
  }

  console.log(
    "  [PASS] DarkPoolStorageBaseline storage surface matches DarkPool",
  );
}

main();
