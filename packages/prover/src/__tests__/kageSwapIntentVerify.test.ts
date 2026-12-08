import { beforeEach, describe, expect, it, vi } from "vitest";
import { INTENT_PI_LEN, INTENT_PROOF_LEN, INTENT_VK_LEN } from "../config.js";

const backend = vi.hoisted(() => ({
  verifies: true,
  proofFields: 0,
}));

vi.mock("@noir-lang/noir_js", () => ({
  Noir: class {
    execute() {
      return Promise.resolve({ witness: new Uint8Array([1]) });
    }
  },
}));

vi.mock("../srs.js", () => ({
  ensurePinnedSrs: () => Promise.resolve("/pinned-srs"),
}));

vi.mock("@aztec/bb.js", () => ({
  Barretenberg: {
    initSingleton: () => Promise.resolve(),
    getSingleton: () => ({}),
  },
  UltraHonkBackend: class {
    generateProof() {
      return Promise.resolve({
        proof: new Uint8Array(backend.proofFields * 32),
        publicInputs: Array.from({ length: INTENT_PI_LEN }, () => "0x01"),
      });
    }
    verifyProof() {
      return Promise.resolve(backend.verifies);
    }
    generateRecursiveProofArtifacts() {
      return Promise.resolve({
        vkAsFields: Array.from({ length: INTENT_VK_LEN }, () => "0x02"),
        vkHash: "0x03",
      });
    }
  },
}));

const { proveSwapIntent, UnverifiedIntentProofError } =
  await import("../provers/kage/swapIntent.js");
const { ProofError, ProofInputError, UnverifiedProofError } =
  await import("../errors.js");
const { swapFixture } = await import("./fixtures/kageSwap.js");
const { swapSettleInputMap } = await import("../provers/kage/settleNative.js");

describe("proveSwapIntent local verification", () => {
  beforeEach(() => {
    backend.verifies = true;
    backend.proofFields = INTENT_PROOF_LEN;
  });

  it("returns the recursion artifacts of a proof that verifies locally", async () => {
    const out = await proveSwapIntent((await swapFixture()).intent);
    expect(out.verified).toBe(true);
    expect(out.proofAsFields).toHaveLength(INTENT_PROOF_LEN);
    expect(out.vkAsFields).toHaveLength(INTENT_VK_LEN);
  });

  it("throws a typed error, not a proof object, when local verification fails", async () => {
    backend.verifies = false;
    const attempt = proveSwapIntent((await swapFixture()).intent);
    await expect(attempt).rejects.toBeInstanceOf(UnverifiedIntentProofError);
    await expect(attempt).rejects.toBeInstanceOf(UnverifiedProofError);
    await expect(attempt).rejects.toMatchObject({
      name: "UnverifiedIntentProofError",
      circuit: "swap_intent",
    });
  });

  it("reports a width drift, distinct from a verification failure", async () => {
    backend.proofFields = INTENT_PROOF_LEN - 1;
    const attempt = proveSwapIntent((await swapFixture()).intent);
    await expect(attempt).rejects.toBeInstanceOf(ProofError);
    await expect(attempt).rejects.not.toBeInstanceOf(
      UnverifiedIntentProofError,
    );
    await expect(attempt).rejects.toMatchObject({
      message: `proof failed for swap_intent: recursion width drift: vk=${INTENT_VK_LEN} proof=${INTENT_PROOF_LEN - 1} pi=${INTENT_PI_LEN}`,
    });
  });

  it("refuses inputs no circuit could take before any prove", async () => {
    const f = await swapFixture();
    await expect(
      proveSwapIntent({ ...f.intent, giveValue: 1n << 128n }),
    ).rejects.toBeInstanceOf(ProofInputError);
    await expect(
      proveSwapIntent({
        ...f.intent,
        spend: { ...f.intent.spend, path: f.intent.spend.path.slice(1) },
      }),
    ).rejects.toThrow("path has 31 siblings, the circuit takes 32");
  });
});

describe("swap_settle inputs", () => {
  it("refuses a zero swap salt on either side before any prove", async () => {
    const f = await swapFixture();
    backend.verifies = true;
    backend.proofFields = INTENT_PROOF_LEN;
    const inputs = f.settle(await proveSwapIntent(f.intent));
    const map = swapSettleInputMap(inputs);
    expect([map.taker_salt, map.maker_salt]).toEqual([
      `0x${inputs.takerSalt.toString(16)}`,
      `0x${inputs.makerSalt.toString(16)}`,
    ]);
    for (const side of ["takerSalt", "makerSalt"] as const) {
      const zero = () => swapSettleInputMap({ ...inputs, [side]: 0n });
      expect(zero).toThrow(ProofInputError);
      expect(zero).toThrow(`${side} is zero`);
    }
  });
});
