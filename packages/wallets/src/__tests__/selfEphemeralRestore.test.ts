import { describe, it, expect } from "vitest";
import { DarkAccount } from "../keys/DarkAccount";
import { KeyRepository } from "../state/KeyRepository";
import { InMemoryEphemeralCounterStore } from "../state/EphemeralCounterStore";

const MNEMONIC = "test test test test test test test test test test test junk";

describe("self ephemerals across a seed-only restore", () => {
  it("known gap: a restored wallet reissues a self ephemeral it already matched on chain", async () => {
    const account = await DarkAccount.fromMnemonic(MNEMONIC);
    const original = new KeyRepository(
      account,
      new InMemoryEphemeralCounterStore(),
    );
    const used = await original.nextSelfEphemeral();

    const restored = new KeyRepository(
      account,
      new InMemoryEphemeralCounterStore(),
    );
    await restored.restore({
      selfMintCounter: 0,
      selfScanIndex: 0,
      incomingIssueCounter: 0,
      incomingScanIndex: 0,
      highestMatchedSelf: -1,
      highestMatchedIncoming: -1,
    });
    expect(restored.matchSelfTag(used.ephPub[0])?.index).toBe(used.index);

    // The same eph means the same tag, CEK and psi, so the two self-notes share a DEM keystream and link on
    // chain. Invert this expectation when reservation starts past the highest matched self index.
    const next = await restored.nextSelfEphemeral();
    expect(next.index).toBe(used.index);
    expect(next.ephPub[0]).toBe(used.ephPub[0]);
  });
});
