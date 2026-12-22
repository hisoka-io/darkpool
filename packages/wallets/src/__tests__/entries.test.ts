import { describe, expect, it } from "vitest";

const ENTRIES: Record<string, () => Promise<object>> = {
  ".": () => import("../index"),
  "./frost": () => import("../frost/index"),
  "./tx": () => import("../tx/index"),
  "./keystore": () => import("../keystore/index"),
  "./keys": () => import("../keys/index"),
  "./note": () => import("../note/index"),
  "./state": () => import("../state/index"),
  "./threshold": () => import("../threshold/index"),
  "./unsafe-sim": () => import("../unsafe-sim/index"),
};

describe("package entries", () => {
  for (const [entry, load] of Object.entries(ENTRIES)) {
    it(`${entry} loads`, async () => {
      expect(Object.keys(await load()).length).toBeGreaterThan(0);
    });
  }

  it("the root exports exactly its committed names", async () => {
    expect(Object.keys(await ENTRIES["."]()).sort()).toEqual([
      "Fr",
      "LeanIMT",
      "Poseidon",
      "TREE_DEPTH",
      "addressToFr",
      "genesisLeaf",
      "newSeededTree",
      "toFr",
      "toReducedFr",
    ]);
  });
});
