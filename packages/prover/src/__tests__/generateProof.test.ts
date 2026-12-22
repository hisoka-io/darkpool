import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { chmodSync, copyFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { defaultProverPath } from "../circom/groth16.js";
import { ProofError, UnverifiedProofError } from "../errors.js";
import { generateProof, verifyProof } from "../prover-base.js";
import {
  TOY,
  TOY_FILES,
  editToyEntry,
  setupToyKeys,
  toyCircuitsDir,
  toyWords,
  writeToyManifest,
} from "./fixtures/toyCircuits.js";

const INPUT = { domain: 7n, secret: [11n, 13n] };
const WORDS = toyWords(7n, [11n, 13n]);

describe("generateProof", () => {
  let dir: string;
  beforeEach(() => {
    dir = toyCircuitsDir();
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("returns a proof that verifies locally, with the words the circuit computes", async () => {
    const proof = await generateProof(TOY, INPUT, dir);
    expect(proof.verified).toBe(true);
    expect(proof.proof).toBeInstanceOf(Uint8Array);
    expect(proof.proof).toHaveLength(512);
    expect(proof.publicInputs).toEqual(WORDS);
  });

  it("throws a typed error naming the circuit when local verification fails", async () => {
    // Keys of two different setups: the proof is valid under its proving key and invalid under the stored one.
    const kept = join(dir, "first-pk.bin");
    copyFileSync(join(dir, TOY_FILES.pk), kept);
    setupToyKeys(dir);
    copyFileSync(kept, join(dir, TOY_FILES.pk));
    writeToyManifest(dir);
    const attempt = generateProof(TOY, INPUT, dir);
    await expect(attempt).rejects.toBeInstanceOf(UnverifiedProofError);
    await expect(attempt).rejects.toMatchObject({
      name: "UnverifiedProofError",
      circuit: TOY,
      message: expect.stringMatching(/^proof failed for toy_hash: /),
    });
  });

  it("wraps a proving failure in ProofError, distinct from a verification failure", async () => {
    const attempt = generateProof(TOY, { ...INPUT, secret: [0n, 13n] }, dir);
    await expect(attempt).rejects.toBeInstanceOf(ProofError);
    await expect(attempt).rejects.not.toBeInstanceOf(UnverifiedProofError);
    await expect(attempt).rejects.toMatchObject({
      circuit: TOY,
      message: expect.stringContaining("a constraint does not hold"),
    });
  });

  it("refuses a proof whose words are not the ones the manifest counts", async () => {
    for (const publicWords of [2, 4]) {
      editToyEntry(dir, (entry) => ({ ...entry, publicWords }));
      const attempt = generateProof(TOY, INPUT, dir);
      await expect(attempt).rejects.toBeInstanceOf(ProofError);
      await expect(attempt).rejects.toThrow(
        `the proof's 3 public words are not the ${publicWords} words the witness computed`,
      );
    }
  });

  it("refuses a proof for other public words than the witness computed, whatever verdict the prover reports", async () => {
    const other = toyWords(8n, [11n, 13n])[0].slice(2);
    const edit = join(dir, "edit.cjs");
    writeFileSync(
      edit,
      `const fs = require("fs");
const file = process.argv[2];
const doc = JSON.parse(fs.readFileSync(file, "utf8"));
doc.public_inputs[0] = "${other}";
fs.writeFileSync(file, JSON.stringify(doc));
`,
    );
    const prover = join(dir, "prover.sh");
    writeFileSync(
      prover,
      `#!/bin/sh
if [ "$1" = prove ]; then
  '${defaultProverPath()}' "$@" > /dev/null || exit 2
  exec '${process.execPath}' '${edit}' "$5"
fi
echo '{"command":"verify","accepted":true}'
`,
    );
    chmodSync(prover, 0o700);
    vi.stubEnv("HOWL_CIRCOM_PROVER", prover);
    try {
      await expect(generateProof(TOY, INPUT, dir)).rejects.toThrow(
        "the proof's 3 public words are not the 3 words the witness computed",
      );
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("verifies another party's proof under the circuit's own key and refuses a changed word or a short statement", async () => {
    const proof = await generateProof(TOY, INPUT, dir);
    expect(await verifyProof(TOY, proof, dir)).toBe(true);
    const other = toyWords(8n, [11n, 13n]);
    for (let i = 0; i < WORDS.length; i++) {
      const publicInputs = WORDS.map((w, j) => (j === i ? other[j] : w));
      expect(await verifyProof(TOY, { ...proof, publicInputs }, dir)).toBe(
        false,
      );
    }
    expect(
      await verifyProof(
        TOY,
        { ...proof, publicInputs: WORDS.slice(0, 2) },
        dir,
      ),
    ).toBe(false);
  });
});
