import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { prove } from "../circom/groth16.js";
import { withSecretWorkdir } from "../secretWorkdir.js";

const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

describe("the prover's secret scratch directory", () => {
  let scratch: string;
  const savedTmp = process.env.TMPDIR;
  beforeEach(() => {
    scratch = mkdtempSync(join(tmpdir(), "secret-workdir-test-"));
    process.env.TMPDIR = scratch;
  });
  afterEach(() => {
    if (savedTmp === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = savedTmp;
    rmSync(scratch, { recursive: true, force: true });
  });

  it("is readable by its owner only and gone once the job settles, failed or not", async () => {
    const mode = await withSecretWorkdir("job-", (dir) =>
      Promise.resolve(statSync(dir).mode & 0o777),
    );
    expect(mode).toBe(0o700);
    await expect(
      withSecretWorkdir("job-", () => Promise.reject(new Error("job failed"))),
    ).rejects.toThrow("job failed");
    expect(readdirSync(scratch)).toEqual([]);
  });

  it.each(["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"] as const)(
    "is removed on %s, together with the prover that was reading the witness",
    async (signal) => {
      const bin = mkdtempSync(join(tmpdir(), "stand-in-"));
      const pidFile = join(bin, "pid");
      const prover = join(bin, "prover.sh");
      writeFileSync(prover, `#!/bin/sh\necho $$ > ${pidFile}\nexec sleep 60\n`);
      chmodSync(prover, 0o700);
      // A listener of the host's own, so the signal is not raised again on this process.
      const host = vi.fn();
      process.on(signal, host);
      try {
        const job = prove({
          r1cs: "circuit.r1cs",
          wtns: new Uint8Array([1, 2, 3]),
          pk: "pk.bin",
          prover,
        }).catch((e: unknown) => e);
        await vi.waitUntil(
          () => existsSync(pidFile) && readFileSync(pidFile, "utf8").trim(),
          { timeout: 10_000 },
        );
        const pid = Number(readFileSync(pidFile, "utf8"));
        const held = () =>
          readdirSync(scratch).filter((d) => d.startsWith("howl-"));
        expect(held()).toHaveLength(1);
        expect(readdirSync(join(scratch, held()[0]))).toEqual([]);
        expect(alive(pid)).toBe(true);
        process.emit(signal, signal);
        expect(held()).toEqual([]);
        expect(await job).toBeInstanceOf(Error);
        expect(alive(pid)).toBe(false);
        expect(host).toHaveBeenCalledOnce();
      } finally {
        process.off(signal, host);
      }
    },
  );
});
