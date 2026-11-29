import { describe, expect, it } from "vitest";
import { DarkAccount } from "../keys/DarkAccount";
import { KeyRepository } from "../state/KeyRepository";

const MNEMONIC = "test test test test test test test test test test test junk";

// Note records hold no scalar; spending re-derives it from the record's index and family.
describe("KeyRepository.spendScalarFor", () => {
  it("returns the self-spend key for a self note and in_key_j for an incoming note at index j", async () => {
    const account = await DarkAccount.fromMnemonic(MNEMONIC);
    const repo = new KeyRepository(account);
    const self = await repo.spendScalarFor({
      isIncoming: false,
      derivationIndex: 9,
    });
    expect(self.equals(await account.getSelfSpendKey())).toBe(true);
    for (const j of [0n, 1n, 7n]) {
      const inKey = await repo.spendScalarFor({
        isIncoming: true,
        derivationIndex: j,
      });
      expect(inKey.equals(await account.getIncomingKey(j))).toBe(true);
      expect(inKey.equals(self)).toBe(false);
    }
  });
});
