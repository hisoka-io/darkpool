import {
  appendFileSync,
  chmodSync,
  existsSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { assertCircuitsFresh, circuitArtifacts } from "../circom/artifacts.js";
import { CIRCUITS_DIR } from "../config.js";
import { ArtifactError } from "../errors.js";
import { generateProof, verifyProof } from "../prover-base.js";
import {
  MANIFEST,
  TOY,
  TOY_FILES,
  TOY_SOURCE,
  editToyEntry,
  sha256,
  toyCircuitsDir,
} from "./fixtures/toyCircuits.js";

const STATEMENTS = [
  "deposit",
  "withdraw",
  "transfer",
  "join",
  "split",
  "posting",
  "keystore_register",
  "keystore_rotate",
  "kage_side",
  "compliance_key",
  "rule_deposit",
  "rule_withdraw",
];

let dir: string;
beforeEach(() => {
  dir = toyCircuitsDir();
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

async function rejection(p: Promise<unknown>): Promise<ArtifactError> {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(ArtifactError);
  return err as ArtifactError;
}

function flipByte(file: string, at: number): void {
  const body = readFileSync(join(dir, file));
  body[at] ^= 0x01;
  writeFileSync(join(dir, file), body);
}

describe("circuitArtifacts", () => {
  it("returns the files the manifest names once each one has its recorded hash", async () => {
    const files = await circuitArtifacts(TOY, dir);
    expect(files).toMatchObject({
      circuit: TOY,
      publicWords: 3,
      r1cs: join(dir, TOY_FILES.r1cs),
      pk: join(dir, TOY_FILES.pk),
      vk: join(dir, TOY_FILES.vk),
    });
    expect(Buffer.from(files.wasm)).toEqual(
      readFileSync(join(dir, TOY_FILES.wasm)),
    );
  });

  for (const [kind, file] of Object.entries(TOY_FILES))
    it(`refuses a ${kind} with one flipped byte and names the file`, async () => {
      flipByte(file, 70);
      const err = await rejection(circuitArtifacts(TOY, dir));
      expect(err.file).toBe(file);
      expect(err.message).toContain("the manifest names");
    });

  it("refuses a key that is longer than the recorded one", async () => {
    appendFileSync(join(dir, TOY_FILES.vk), Buffer.from([0]));
    expect((await rejection(circuitArtifacts(TOY, dir))).file).toBe(
      TOY_FILES.vk,
    );
  });

  it("names a missing key and a missing manifest", async () => {
    rmSync(join(dir, TOY_FILES.pk));
    const err = await rejection(circuitArtifacts(TOY, dir));
    expect(err.file).toBe(TOY_FILES.pk);
    expect(err.message).toContain("cannot be read");
    rmSync(join(dir, MANIFEST));
    expect((await rejection(circuitArtifacts(TOY, dir))).file).toBe(MANIFEST);
  });

  it("refuses a circuit the manifest does not hold", async () => {
    for (const name of ["withdraw", "constructor"]) {
      const err = await rejection(circuitArtifacts(name, dir));
      expect(err.message).toContain(`has no circuit ${name}`);
    }
  });

  it("refuses a manifest that is not JSON or whose entry lacks a hash", async () => {
    editToyEntry(dir, (entry) => ({
      ...entry,
      files: { ...entry.files, pk: { path: TOY_FILES.pk } },
    }));
    expect((await rejection(circuitArtifacts(TOY, dir))).message).toContain(
      `entry ${TOY} is incomplete`,
    );
    writeFileSync(join(dir, MANIFEST), "{");
    expect((await rejection(circuitArtifacts(TOY, dir))).message).toContain(
      "is not JSON",
    );
  });
});

describe("keys of the wallet's circuits", () => {
  it("names one verifying key in the manifest and in each circuit's on-chain verifier", () => {
    const manifest = JSON.parse(
      readFileSync(join(CIRCUITS_DIR, MANIFEST), "utf8"),
    ) as {
      circuits: Record<
        string,
        {
          vkHash: string;
          files: { verifier: { path: string; sha256: string } };
        }
      >;
    };
    for (const name of STATEMENTS) {
      const { vkHash, files } = manifest.circuits[name] ?? {};
      const file = join(CIRCUITS_DIR, files?.verifier.path ?? name);
      expect(sha256(file), name).toBe(files.verifier.sha256);
      const constant = /uint256 constant VK_HASH = (0x[0-9a-f]{64});/.exec(
        readFileSync(file, "utf8"),
      );
      expect(constant?.[1], name).toBe(vkHash);
    }
  });
});

describe("generateProof on refused artifacts", () => {
  it("never starts the prover when a key fails its hash", async () => {
    const ran = join(dir, "prover-ran");
    const prover = join(dir, "prover.sh");
    writeFileSync(prover, `#!/bin/sh\ntouch ${ran}\nexit 2\n`);
    chmodSync(prover, 0o700);
    const prior = process.env.HOWL_CIRCOM_PROVER;
    process.env.HOWL_CIRCOM_PROVER = prover;
    try {
      const input = { domain: 7n, secret: [11n, 13n] };
      await expect(generateProof(TOY, input, dir)).rejects.toThrow(/exited 2/);
      expect(existsSync(ran)).toBe(true);
      rmSync(ran);
      flipByte(TOY_FILES.vk, 70);
      await rejection(generateProof(TOY, input, dir));
      await rejection(
        verifyProof(
          TOY,
          {
            proof: new Uint8Array(512),
            publicInputs: ["0x00", "0x00", "0x00"],
          },
          dir,
        ),
      );
      expect(existsSync(ran)).toBe(false);
    } finally {
      if (prior === undefined) delete process.env.HOWL_CIRCOM_PROVER;
      else process.env.HOWL_CIRCOM_PROVER = prior;
    }
  });
});

describe("assertCircuitsFresh", () => {
  const compiledAt = new Date("2026-01-02T00:00:00Z");
  const setTimes = (source: Date) => {
    utimesSync(join(dir, TOY_FILES.r1cs), compiledAt, compiledAt);
    utimesSync(join(dir, TOY_SOURCE), source, source);
  };

  it("accepts circuits compiled after their newest source", async () => {
    setTimes(new Date("2026-01-01T00:00:00Z"));
    await expect(assertCircuitsFresh([TOY], dir)).resolves.toBeUndefined();
  });

  it("refuses circuits compiled before a source changed and names both files", async () => {
    setTimes(new Date("2026-01-03T00:00:00Z"));
    const err = await rejection(assertCircuitsFresh([TOY], dir));
    expect(err.file).toBe(TOY_FILES.r1cs);
    expect(err.message).toContain(`is older than ${TOY_SOURCE}`);
  });

  it("refuses a package without circom sources", async () => {
    rmSync(join(dir, TOY_SOURCE));
    expect(
      (await rejection(assertCircuitsFresh([TOY], dir))).message,
    ).toContain("holds no circom source");
  });
});
