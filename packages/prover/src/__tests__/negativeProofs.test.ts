/**
 * Off-chain half of the negative proof suite: the bb.js UltraHonk backend, keyed by each circuit, must reject a
 * proof of another circuit, a proof under another key of the same shape, and an all-zero proof, with one exact
 * outcome per case. A thrown refusal is as final as a false: neither path returns a proof to the caller. The on-chain half (the generated Solidity verifiers) is
 * evm-contracts/test/adversarial/NegativeProofs.test.ts.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join as joinPath, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { UltraHonkBackend } from "@aztec/bb.js";
import type { CompiledCircuit, InputMap } from "@noir-lang/noir_js";
import { ensureBBInitialized, generateProof } from "../prover-base.js";
import { circuit as deposit } from "../generated/deposit_circuit.js";
import { circuit as withdraw } from "../generated/withdraw_circuit.js";
import { circuit as transfer } from "../generated/transfer_circuit.js";
import { circuit as split } from "../generated/split_circuit.js";
import { circuit as join } from "../generated/join_circuit.js";
import { circuit as public_claim } from "../generated/public_claim_circuit.js";
import { circuit as withdraw_multisig } from "../generated/withdraw_multisig_circuit.js";
import { circuit as transfer_multisig } from "../generated/transfer_multisig_circuit.js";
import { circuit as split_multisig } from "../generated/split_multisig_circuit.js";
import { circuit as join_multisig } from "../generated/join_multisig_circuit.js";

const VECTORS = joinPath(
  dirname(fileURLToPath(import.meta.url)),
  "../../tx-vectors.json",
);

const PROVEN = {
  deposit,
  withdraw,
  transfer,
  split,
  join,
  public_claim,
} as const;
const KEYS = {
  ...PROVEN,
  withdraw_multisig,
  transfer_multisig,
  split_multisig,
  join_multisig,
} as const;

type Proven = keyof typeof PROVEN;
type Keyed = keyof typeof KEYS;

// Circuit size and public-input count of each key, as the generated Solidity verifiers pin them (LOG_N and
// REAL_NUMBER_PUBLIC_INPUTS); bb.js counts the 8 pairing-point limbs as public inputs too.
const SHAPE: Record<Keyed, { logN: number; publicInputs: number }> = {
  deposit: { logN: 14, publicInputs: 13 },
  withdraw: { logN: 15, publicInputs: 17 },
  transfer: { logN: 15, publicInputs: 24 },
  split: { logN: 15, publicInputs: 22 },
  join: { logN: 15, publicInputs: 14 },
  public_claim: { logN: 14, publicInputs: 13 },
  withdraw_multisig: { logN: 15, publicInputs: 17 },
  transfer_multisig: { logN: 15, publicInputs: 24 },
  split_multisig: { logN: 15, publicInputs: 22 },
  join_multisig: { logN: 15, publicInputs: 14 },
};
const PAIRING_POINT_INPUTS = 8;

/** bb.js resolves false on a size mismatch, asserts on a public-input count mismatch, resolves false otherwise. */
function expectedForeign(proofOf: Keyed, key: Keyed): string {
  const p = SHAPE[proofOf];
  const k = SHAPE[key];
  if (p.logN !== k.logN || p.publicInputs === k.publicInputs) return "rejected";
  return (
    "threw: Assertion failed: (num_public_inputs == static_cast<size_t>(vk->num_public_inputs))\n" +
    `  Actual  : ${p.publicInputs + PAIRING_POINT_INPUTS}\n` +
    `  Expected: ${k.publicInputs + PAIRING_POINT_INPUTS}\n` +
    "  Reason  : OinkVerifier: num_public_inputs mismatch with VK"
  );
}

const ZERO_PROOF_OUTCOME =
  "threw: Cannot aggregate: incoming pairing points are at infinity (probably uninitialized).";

interface Proof {
  proof: Uint8Array;
  publicInputs: string[];
}

const EVM = { verifierTarget: "evm" } as const;

const proofs = new Map<Proven, Proof>();
const backends = new Map<Keyed, UltraHonkBackend>();

function backendOf(name: Keyed): UltraHonkBackend {
  const b = backends.get(name);
  if (b === undefined) throw new Error(`no backend for ${name}`);
  return b;
}

function proofOf(name: Proven): Proof {
  const p = proofs.get(name);
  if (p === undefined) throw new Error(`no proof for ${name}`);
  return p;
}

/** "rejected" when verifyProof resolves false, the thrown message when it throws, "accepted" otherwise. */
async function outcome(key: Keyed, p: Proof): Promise<string> {
  try {
    return (await backendOf(key).verifyProof(p, EVM)) ? "accepted" : "rejected";
  } catch (err) {
    return `threw: ${err instanceof Error ? err.message : String(err)}`;
  }
}

describe("bb.js rejects negative proofs with one exact outcome", () => {
  beforeAll(async () => {
    const api = await ensureBBInitialized();
    const vectors = JSON.parse(readFileSync(VECTORS, "utf8")) as Record<
      Proven,
      { witness: InputMap }
    >;
    for (const name of Object.keys(PROVEN) as Proven[]) {
      const p = await generateProof(name, PROVEN[name], vectors[name].witness);
      proofs.set(name, { proof: p.proof, publicInputs: p.publicInputs });
    }
    for (const name of Object.keys(KEYS) as Keyed[]) {
      backends.set(
        name,
        new UltraHonkBackend((KEYS[name] as CompiledCircuit).bytecode, api),
      );
    }
  }, 300_000);

  afterAll(() => {
    backends.clear();
  });

  it("each proof verifies under its own key", async () => {
    for (const name of Object.keys(PROVEN) as Proven[]) {
      expect(await outcome(name, proofOf(name)), name).toBe("accepted");
    }
  });

  it("every key rejects every other circuit's proof", async () => {
    let pairs = 0;
    for (const p of Object.keys(PROVEN) as Proven[]) {
      for (const k of Object.keys(KEYS) as Keyed[]) {
        if (k === p) continue;
        expect(await outcome(k, proofOf(p)), `${p} proof under ${k}`).toBe(
          expectedForeign(p, k),
        );
        pairs++;
      }
    }
    expect(pairs).toBe(6 * 9);
  }, 300_000);

  it("a proof under another key of the same shape resolves false", async () => {
    const sameShape: [Proven, Keyed][] = [
      ["deposit", "public_claim"],
      ["public_claim", "deposit"],
      ["withdraw", "withdraw_multisig"],
      ["transfer", "transfer_multisig"],
      ["split", "split_multisig"],
      ["join", "join_multisig"],
    ];
    for (const [p, k] of sameShape) {
      expect(SHAPE[p]).toEqual(SHAPE[k]);
      expect(await outcome(k, proofOf(p)), `${p} proof under ${k}`).toBe(
        "rejected",
      );
    }
  }, 300_000);

  it("an all-zero proof of the right length is refused under its own key", async () => {
    for (const name of Object.keys(PROVEN) as Proven[]) {
      const own = proofOf(name);
      const zero = {
        proof: new Uint8Array(own.proof.length),
        publicInputs: own.publicInputs,
      };
      expect(await outcome(name, zero), name).toBe(ZERO_PROOF_OUTCOME);
    }
  }, 300_000);
});
