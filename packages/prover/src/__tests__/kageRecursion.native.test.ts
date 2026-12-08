import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { UltraHonkBackend } from "@aztec/bb.js";
import { CompiledCircuit, Noir } from "@noir-lang/noir_js";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Buffer } from "node:buffer";
import { proveSwapIntent } from "../provers/kage/swapIntent.js";
import {
  IntentVkMismatchError,
  proveSwapSettle,
  nativeBbAvailable,
} from "../provers/kage/swapSettle.js";
import { proveSwapSettleNative } from "../provers/kage/settleNative.js";
import type { SwapIntentProof } from "../provers/kage/types.js";
import { ensureBBInitialized } from "../prover-base.js";
import { ProofError } from "../errors.js";
import {
  INTENT_PI_LEN,
  INTENT_PROOF_LEN,
  INTENT_VK_HASH,
  INTENT_VK_LEN,
  SETTLE_PI_LEN,
} from "../config.js";
import { swapFixture, type SwapFixture } from "./fixtures/kageSwap.js";

// Native-bb only, opt-in via `pnpm test:native`; skips loudly, never silently passes.
const OPT_IN = process.env.KAGE_NATIVE === "1";
const runnable = OPT_IN && nativeBbAvailable();
if (OPT_IN && !runnable) {
  console.warn(
    "[kage native gate] KAGE_NATIVE=1 but native bb unavailable -- skipping (not passing).",
  );
} else if (!OPT_IN) {
  console.warn(
    "[kage native gate] opt-in only; run `pnpm test:native` (needs native bb). Skipping.",
  );
}

const FORGER_DIR = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../test-harness/kage-intent-forger",
);
const NARGO = process.env.NARGO_PATH ?? "nargo";
const RECURSIVE = { verifierTarget: "noir-recursive" } as const;
const NATIVE_TIMEOUT_MS = 900_000;
// Intent word 11 is the received value: what the maker's input pays the taker.
const RECEIVED_VALUE_WORD = 11;

const flip = (arr: string[], i: number): string[] => {
  const c = [...arr];
  c[i] = c[i].endsWith("0") ? c[i].slice(0, -1) + "1" : c[i].slice(0, -1) + "0";
  return c;
};
const word = (n: bigint): string => "0x" + n.toString(16).padStart(64, "0");

/** Proves the forger crate over `intentWords`, exactly as a taker would prove swap_intent. */
async function forgeIntent(intentWords: string[]): Promise<SwapIntentProof> {
  const target = mkdtempSync(join(tmpdir(), "kage-forger-target-"));
  try {
    execFileSync(
      NARGO,
      ["compile", "--program-dir", FORGER_DIR, "--target-dir", target],
      { stdio: "pipe" },
    );
    const forger = JSON.parse(
      readFileSync(join(target, "kage_intent_forger.json"), "utf8"),
    ) as CompiledCircuit;
    const backend = new UltraHonkBackend(
      forger.bytecode,
      await ensureBBInitialized(),
    );
    const { witness } = await new Noir(forger).execute({
      intent: intentWords,
    });
    const { proof, publicInputs } = await backend.generateProof(
      witness,
      RECURSIVE,
    );
    expect(await backend.verifyProof({ proof, publicInputs }, RECURSIVE)).toBe(
      true,
    );
    const art = await backend.generateRecursiveProofArtifacts(
      proof,
      publicInputs.length,
      RECURSIVE,
    );
    const proofAsFields: string[] = [];
    for (let i = 0; i < proof.length; i += 32) {
      proofAsFields.push(
        "0x" + Buffer.from(proof.slice(i, i + 32)).toString("hex"),
      );
    }
    return {
      proof,
      proofAsFields,
      publicInputs,
      vkAsFields: art.vkAsFields,
      vkHash: art.vkHash,
      verified: true,
    };
  } finally {
    rmSync(target, { recursive: true, force: true });
  }
}

(runnable ? describe : describe.skip)(
  "Kage settle recursion and intent key pin (native bb)",
  () => {
    let honest: SwapFixture;
    let intent: SwapIntentProof;
    let scratch: string;
    const savedTmp = process.env.TMPDIR;

    beforeAll(async () => {
      honest = await swapFixture();
      intent = await proveSwapIntent(honest.intent);
      // The settle prover's secret scratch lands here, so each case can check nothing was left behind.
      scratch = mkdtempSync(join(tmpdir(), "kage-native-scratch-"));
      process.env.TMPDIR = scratch;
    }, NATIVE_TIMEOUT_MS);

    afterAll(() => {
      if (savedTmp === undefined) delete process.env.TMPDIR;
      else process.env.TMPDIR = savedTmp;
      if (scratch) rmSync(scratch, { recursive: true, force: true });
    });

    it(
      "settles the fixture swap with the 61 words the wallet primitives compute; a tampered key, proof or word rejects",
      async () => {
        const happy = await proveSwapSettle(honest.settle(intent));
        expect(happy.verified).toBe(true);
        expect(happy.publicInputs).toHaveLength(SETTLE_PI_LEN);
        expect(happy.publicInputs).toEqual(honest.settleWords);
        // The pool checks party 1's spend context on words 7 to 9: the taker's intent words, never the maker's prefix.
        const pi = happy.publicInputs;
        expect(pi.slice(6, 10)).toEqual(intent.publicInputs.slice(0, 4));
        for (const i of [1, 2, 3]) expect(pi[6 + i]).not.toBe(pi[i]);
        expect(readdirSync(scratch)).toEqual([]);

        const vk = { ...intent, vkAsFields: flip(intent.vkAsFields, 10) };
        await expect(proveSwapSettle(honest.settle(vk))).rejects.toThrow(
          IntentVkMismatchError,
        );
        await expect(proveSwapSettleNative(honest.settle(vk))).rejects.toThrow(
          ProofError,
        );
        await expect(
          proveSwapSettle(
            honest.settle({
              ...intent,
              proofAsFields: flip(intent.proofAsFields, 100),
            }),
          ),
        ).rejects.toThrow(ProofError);
        await expect(
          proveSwapSettle(
            honest.settle({
              ...intent,
              publicInputs: flip(intent.publicInputs, 13),
            }),
          ),
        ).rejects.toThrow(ProofError);
        expect(readdirSync(scratch)).toEqual([]);
      },
      NATIVE_TIMEOUT_MS,
    );

    it(
      "a valid proof of another circuit with swap_intent's shape is rejected by the key-hash pin",
      async () => {
        // The forged intent says the maker pays 1 while the relayed received leaf still commits to 50, and the settle
        // prover names a taker minimum of 1 so every outer check passes: only the key-hash pin is left to refuse it.
        const forgedWords = [...intent.publicInputs];
        forgedWords[RECEIVED_VALUE_WORD] = word(1n);
        const forged = await forgeIntent(forgedWords);

        expect(forged.vkAsFields).toHaveLength(INTENT_VK_LEN);
        expect(forged.proofAsFields).toHaveLength(INTENT_PROOF_LEN);
        expect(forged.publicInputs).toHaveLength(INTENT_PI_LEN);
        expect(forged.publicInputs).toEqual(forgedWords);
        expect(BigInt(forged.vkHash)).not.toBe(BigInt(INTENT_VK_HASH));

        const cheat = {
          ...(await swapFixture({ makerPays: 1n })).settle(forged),
          takerMinReturn: 1n,
        };
        const settle = proveSwapSettleNative(cheat);
        await expect(settle).rejects.toThrow(ProofError);
        await expect(settle).rejects.toThrow(
          /native verify rejected the settle proof; bb prove reported: .*Recursive Ultra Verifier: VK Hash Mismatch/,
        );
        expect(readdirSync(scratch)).toEqual([]);

        await expect(proveSwapSettle(cheat)).rejects.toThrow(
          IntentVkMismatchError,
        );
      },
      NATIVE_TIMEOUT_MS,
    );
  },
);
