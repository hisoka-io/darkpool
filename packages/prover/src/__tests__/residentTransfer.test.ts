import { access, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as wait } from "node:timers/promises";
import { describe, expect, it, vi } from "vitest";
import { defaultProverPath } from "../circom/groth16.js";
import { proveTransfer } from "../notes.js";
import { openResidentTransfer } from "../prover-base.js";
import { VectorReader, vector } from "./fixtures/vectors.js";

type Fault =
  | "prove-wait"
  | "verify-wait"
  | "verify-reject"
  | "fatal"
  | "reject";

const fixture = () => new VectorReader(vector("transfer", "key")).transfer();

function shellWord(word: string): string {
  return "'" + word.replaceAll("'", "'\\''") + "'";
}

async function withWorker(
  fault: Fault,
  test: (worker: {
    session: Awaited<ReturnType<typeof openResidentTransfer>>;
    dir: string;
    pid: number;
  }) => Promise<void>,
): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "howl-resident-test-"));
  try {
    const binary = join(dir, "worker");
    const driver = fileURLToPath(
      new URL("./fixtures/residentWorker.mjs", import.meta.url),
    );
    const simulate = [process.execPath, driver, dir, fault]
      .map(shellWord)
      .join(" ");
    const resident = fault.startsWith("verify-")
      ? shellWord(defaultProverPath())
      : simulate;
    await writeFile(
      binary,
      `#!/bin/sh
if [ "$1" = verify ]; then exec ${simulate} "$@"; fi
echo "$$" > ${shellWord(join(dir, "worker.pid"))}
exec ${resident} "$@"
`,
      { mode: 0o700 },
    );
    const session = await openResidentTransfer(binary);
    try {
      const pid = Number(await readFile(join(dir, "worker.pid"), "utf8"));
      expect(pid).toBeGreaterThan(1);
      await test({ session, dir, pid });
    } finally {
      await session.close();
    }
  } finally {
    await rm(dir, { force: true, recursive: true });
  }
}

function expectReaped(pid: number): void {
  expect(() => process.kill(pid, 0)).toThrow(/ESRCH/);
}

describe.skipIf(process.platform !== "linux")("resident transfer", () => {
  it("verifies two different owners on one pinned worker and refuses a concurrent request", async () => {
    const key = vector("transfer", "key");
    const account = vector("transfer", "account");
    const session = await openResidentTransfer();
    try {
      const pending = proveTransfer(new VectorReader(key).transfer(), session);
      await expect(
        proveTransfer(new VectorReader(account).transfer(), session),
      ).rejects.toThrow(/busy or closed/);
      const first = await pending;
      const second = await proveTransfer(
        new VectorReader(account).transfer(),
        session,
      );
      for (const [proof, fixture] of [
        [first, key],
        [second, account],
      ] as const) {
        expect(proof.verified).toBe(true);
        expect(proof.proof).toHaveLength(512);
        expect(proof.publicInputs.map(BigInt)).toEqual(
          fixture.public.map(BigInt),
        );
      }
    } finally {
      await session.close();
    }
    await expect(session.prove({})).rejects.toThrow(/busy or closed/);
  }, 60_000);

  it("expires an idle worker and will not accept another witness", async () => {
    const session = await openResidentTransfer(undefined, undefined, 100);
    try {
      await wait(250);
      await expect(session.prove({})).rejects.toThrow(/busy or closed/);
    } finally {
      await session.close();
    }
  }, 60_000);

  it("cancels an active request and shares the same close promise", async () => {
    const session = await openResidentTransfer();
    const input = new VectorReader(vector("transfer", "key")).transfer();
    const rejected = expect(proveTransfer(input, session)).rejects.toThrow(
      /closed|ended/,
    );
    const closing = session.close();
    expect(session.close()).toBe(closing);
    await closing;
    await rejected;
  }, 60_000);

  it("reaps the worker when closed after a witness reaches it", async () => {
    await withWorker("prove-wait", async ({ session, dir, pid }) => {
      const proof = proveTransfer(fixture(), session);
      const rejection = expect(proof).rejects.toThrow(/closed during proving/);
      await vi.waitFor(() => access(join(dir, "proving")));
      await session.close();
      await rejection;
      expectReaped(pid);
    });
  }, 60_000);

  it("reaps both children and removes verifier scratch files if closed during verification", async () => {
    await withWorker("verify-wait", async ({ session, dir, pid }) => {
      const proof = proveTransfer(fixture(), session);
      const rejection = expect(proof).rejects.toThrow(/closed during proving/);
      const verifierFile = join(dir, "verification.json");
      const { pid: verifierPid, proofFile } = await vi.waitFor(
        async () =>
          JSON.parse(await readFile(verifierFile, "utf8")) as {
            pid: number;
            proofFile: string;
          },
        { timeout: 45_000 },
      );
      await session.close();
      await rejection;
      expectReaped(verifierPid);
      expectReaped(pid);
      await expect(access(proofFile)).rejects.toMatchObject({ code: "ENOENT" });
    });
  }, 60_000);

  it("retires the worker when independent verification rejects", async () => {
    await withWorker("verify-reject", async ({ session, pid }) => {
      await expect(proveTransfer(fixture(), session)).rejects.toThrow(
        /does not verify/,
      );
      expectReaped(pid);
      await expect(session.prove({})).rejects.toThrow(/busy or closed/);
    });
    const replacement = await openResidentTransfer();
    try {
      await expect(
        proveTransfer(fixture(), replacement),
      ).resolves.toMatchObject({
        verified: true,
      });
    } finally {
      await replacement.close();
    }
  }, 60_000);

  it("retires the worker on a fatal native failure", async () => {
    await withWorker("fatal", async ({ session, pid }) => {
      await expect(proveTransfer(fixture(), session)).rejects.toThrow(
        /failed while producing or verifying/,
      );
      expectReaped(pid);
      await expect(session.prove({})).rejects.toThrow(/busy or closed/);
    });
  }, 60_000);

  it("keeps ordinary rejections retryable until the hard request limit", async () => {
    await withWorker("reject", async ({ session, pid }) => {
      for (let i = 0; i < 16; i += 1) {
        await expect(proveTransfer(fixture(), session)).rejects.toThrow(
          /rejected the witness/,
        );
      }
      expectReaped(pid);
      await expect(session.prove({})).rejects.toThrow(/busy or closed/);
    });
  }, 60_000);
});
