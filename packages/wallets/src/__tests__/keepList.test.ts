import { describe, expect, it } from "vitest";
import { DarkAccount } from "../keys/DarkAccount";
import { Kdf } from "../crypto/Kdf";
import { msgTransfer } from "../frost/message";

const MNEMONIC = "test test test test test test test test test test test junk";

// Key-tree properties a redesign must carry over. Each fails here if a refactor quietly drops it.
describe("keys keep-list", () => {
  it("k_state sits beside sk_view: it is not the PSS label applied to the view key", async () => {
    const account = await DarkAccount.fromMnemonic(MNEMONIC);
    const view = await account.getViewKey();
    const state = await account.getStateKey();
    expect(state.equals(await Kdf.derive("hisoka.pss.state", view))).toBe(
      false,
    );
    expect(state.equals(view)).toBe(false);
  });

  it("address families are split: in_key_j, pubIn_j and the self-spend key never coincide", async () => {
    const account = await DarkAccount.fromMnemonic(MNEMONIC);
    const self = (await account.getSelfSpendKey()).toString();
    const seen = new Set<string>([self]);
    for (let j = 0n; j < 4n; j++) {
      seen.add((await account.getIncomingKey(j)).toString());
      seen.add((await account.getPublicIncomingKey(j)).toString());
    }
    expect(seen.size).toBe(9);
  });

  it("the multisig transfer message binds the memo's view tag", async () => {
    const base = {
      root: 1n,
      nullifier: 2n,
      memoLeaf: 3n,
      memoTag: 4n,
      changeLeaf: 5n,
      asset: 6n,
    };
    expect(await msgTransfer(base)).not.toBe(
      await msgTransfer({ ...base, memoTag: 7n }),
    );
  });
});
