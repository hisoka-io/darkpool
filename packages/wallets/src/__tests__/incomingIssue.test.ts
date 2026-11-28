import { describe, it, expect } from "vitest";
import { DarkAccount } from "../keys/DarkAccount";
import { KeyRepository } from "../state/KeyRepository";
import { InMemoryEphemeralCounterStore } from "../state/EphemeralCounterStore";
import type { KeyRepoState } from "../repositories";

const MNEMONIC = "test test test test test test test test test test test junk";

const LOST: KeyRepoState = {
  selfMintCounter: 0,
  selfScanIndex: 0,
  incomingIssueCounter: 0,
  incomingScanIndex: 0,
  highestMatchedSelf: -1,
  highestMatchedIncoming: -1,
};

async function repo(state: KeyRepoState): Promise<KeyRepository> {
  const account = await DarkAccount.fromMnemonic(MNEMONIC);
  const keys = new KeyRepository(account, new InMemoryEphemeralCounterStore());
  await keys.restore(state);
  return keys;
}

describe("incoming address issue counter", () => {
  it("never repeats an address across a restore that kept its counter", async () => {
    const first = await repo(LOST);
    const issued = new Set<number>();
    for (let i = 0; i < 5; i++)
      issued.add((await first.nextIncomingAddress()).index);
    const restored = await repo(first.getState());
    for (let i = 0; i < 5; i++) {
      const next = (await restored.nextIncomingAddress()).index;
      expect(issued.has(next)).toBe(false);
      issued.add(next);
    }
  });

  it("restarts past the highest paid index when the counter was lost", async () => {
    const before = await repo(LOST);
    const handedOut: number[] = [];
    const tags: bigint[] = [];
    for (let i = 0; i < 6; i++) {
      const address = await before.nextIncomingAddress();
      handedOut.push(address.index);
      tags.push(address.inPub[0]);
    }
    // Restored from the seed alone; discovery then finds a payment at the fourth address.
    const after = await repo(LOST);
    const paid = after.matchIncomingTag(tags[3]);
    expect(paid?.index).toBe(handedOut[3]);
    const next = await after.nextIncomingAddress();
    expect(handedOut).not.toContain(next.index);
    expect(next.index).toBeGreaterThanOrEqual(handedOut[3] + 20);
    expect(tags).not.toContain(next.inPub[0]);
  });
});
