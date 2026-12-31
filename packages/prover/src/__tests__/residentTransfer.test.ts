import { setTimeout as wait } from "node:timers/promises";
import { describe, expect, it } from "vitest";
import { proveTransfer } from "../notes.js";
import { openResidentTransfer } from "../prover-base.js";
import { VectorReader, vector } from "./fixtures/vectors.js";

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
});
