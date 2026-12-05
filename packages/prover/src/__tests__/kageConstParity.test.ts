import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  KAGE_PROOF_TYPE,
  INTENT_VK_HASH,
  INTENT_VK_LEN,
  INTENT_PROOF_LEN,
  INTENT_PI_LEN,
  SETTLE_PI_LEN,
} from "../config.js";
import { circuit as intentCircuit } from "../generated/swap_intent_circuit.js";
import { circuit as settleCircuit } from "../generated/swap_settle_circuit.js";

const LIB_NR = fileURLToPath(
  new URL("../../../circuits/kage/kage_lib/src/lib.nr", import.meta.url),
);

function noirGlobals(): Map<string, string> {
  // Strip comments first, or a commented-out `global` would win the Map over the live one.
  const src = readFileSync(LIB_NR, "utf8").replace(/\/\/[^\n]*/g, "");
  const globals = new Map<string, string>();
  const re = /^(?:pub\s+)?global\s+(\w+)\s*:\s*[\w:<>[\]; ]+?\s*=\s*([^;]+);/gm;
  for (const m of src.matchAll(re)) globals.set(m[1]!, m[2]!.trim());
  return globals;
}

type AbiType = {
  kind: string;
  length?: number;
  type?: AbiType;
  fields?: { type: AbiType }[];
};
interface Abi {
  parameters: { name: string; visibility: string; type: AbiType }[];
  return_type?: { abi_type: AbiType };
}

function width(t: AbiType | undefined): number {
  if (!t) return 0;
  if (t.kind === "array") return (t.length ?? 0) * width(t.type);
  if (t.kind === "struct")
    return (t.fields ?? []).reduce((s, f) => s + width(f.type), 0);
  return 1;
}

function publicWidth(abi: Abi): number {
  return (
    abi.parameters
      .filter((p) => p.visibility === "public")
      .reduce((s, p) => s + width(p.type), 0) + width(abi.return_type?.abi_type)
  );
}

describe("Kage constant parity (prover config <-> Noir kage_lib <-> compiled ABI)", () => {
  const globals = noirGlobals();

  it("INTENT_VK_HASH and the recursion widths match kage_lib", () => {
    expect(BigInt(globals.get("INTENT_VK_HASH")!)).toBe(BigInt(INTENT_VK_HASH));
    expect(Number(globals.get("INTENT_VK_LEN"))).toBe(INTENT_VK_LEN);
    expect(Number(globals.get("INTENT_PROOF_LEN"))).toBe(INTENT_PROOF_LEN);
    expect(Number(globals.get("PROOF_TYPE"))).toBe(KAGE_PROOF_TYPE);
  });

  it("the public widths are what the two compiled circuits expose", () => {
    expect(publicWidth((intentCircuit as { abi: Abi }).abi)).toBe(
      INTENT_PI_LEN,
    );
    expect(publicWidth((settleCircuit as { abi: Abi }).abi)).toBe(
      SETTLE_PI_LEN,
    );
    const settleWitness = (settleCircuit as { abi: Abi }).abi.parameters;
    const piParam = settleWitness.find(
      (p) => p.name === "intent_public_inputs",
    );
    expect(width(piParam?.type)).toBe(INTENT_PI_LEN);
    expect(
      width(settleWitness.find((p) => p.name === "verification_key")?.type),
    ).toBe(INTENT_VK_LEN);
    expect(
      width(settleWitness.find((p) => p.name === "intent_proof")?.type),
    ).toBe(INTENT_PROOF_LEN);
  });

  // 6 is an UltraHonk zero-knowledge proof; 7 is refused by the UltraBuilder.
  it("PROOF_TYPE is the zero-knowledge UltraHonk type", () => {
    expect(KAGE_PROOF_TYPE).toBe(6);
  });
});
