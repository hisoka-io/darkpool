import { beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({
  srs: null as Error | null,
  initCalls: [] as { crsPath: unknown; envAtInit: string | undefined }[],
}));

vi.mock("../srs.js", () => ({
  ensurePinnedSrs: () =>
    state.srs === null
      ? Promise.resolve("/pinned-srs")
      : Promise.reject(state.srs),
}));

vi.mock("@aztec/bb.js", () => ({
  Barretenberg: {
    initSingleton: (opts: { crsPath?: string }) => {
      state.initCalls.push({
        crsPath: opts.crsPath,
        envAtInit: process.env.CRS_PATH,
      });
      return Promise.resolve();
    },
    getSingleton: () => ({}),
  },
  UltraHonkBackend: class {},
}));

const { ensureBBInitialized } = await import("../prover-base.js");
const { SrsIntegrityError } = await import("../errors.js");

describe("ensureBBInitialized loads only the pinned SRS", () => {
  beforeEach(() => {
    state.initCalls.length = 0;
  });

  it("never starts bb when the SRS check fails", async () => {
    state.srs = new SrsIntegrityError("bn254_g2.dat", "planted mismatch");
    await expect(ensureBBInitialized()).rejects.toBeInstanceOf(
      SrsIntegrityError,
    );
    expect(state.initCalls).toHaveLength(0);
  });

  it("points both backends at the pinned directory and restores CRS_PATH", async () => {
    state.srs = null;
    const prior = process.env.CRS_PATH;
    process.env.CRS_PATH = "/somewhere-else";
    try {
      await ensureBBInitialized();
      expect(state.initCalls).toEqual([
        { crsPath: "/pinned-srs", envAtInit: "/pinned-srs" },
      ]);
      expect(process.env.CRS_PATH).toBe("/somewhere-else");
    } finally {
      if (prior === undefined) delete process.env.CRS_PATH;
      else process.env.CRS_PATH = prior;
    }
  });
});
