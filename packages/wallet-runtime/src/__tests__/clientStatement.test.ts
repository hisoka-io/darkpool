import { toBeHex } from "ethers";
import { describe, expect, it } from "vitest";
import {
  assertProved,
  ClientError,
  defaultAccountDepth,
  LOCAL_CHAIN_ID,
  type PoolConfig,
  RegistrationLog,
  type SentRegistration,
  SessionStore,
} from "../client/index.js";

const refusal = (run: () => unknown): ClientError => {
  try {
    run();
  } catch (err) {
    if (err instanceof ClientError) return err;
    throw err;
  }
  throw new Error("not refused");
};

describe("a returned proof's statement", () => {
  const words = [7n, 0n, (1n << 254n) + 5n];
  const proof = new Uint8Array([1, 2, 3]);
  const answer = words.map((w) => toBeHex(w, 32));

  it("passes with the wallet's own words when every word agrees", () => {
    expect(
      assertProved("deposit", { proof, publicInputs: answer }, words),
    ).toEqual({ proof, publicInputs: answer });
  });

  it("is refused for one changed, missing, added or malformed word, naming it", () => {
    for (const i of words.keys()) {
      for (const bad of [toBeHex(words[i] ^ 1n, 32), words[i].toString(), ""]) {
        const err = refusal(() =>
          assertProved(
            "deposit",
            { proof, publicInputs: answer.map((w, j) => (j === i ? bad : w)) },
            words,
          ),
        );
        expect(err.code).toBe("PROOF_MISMATCH");
        expect(err.context.word).toBe(String(i));
      }
    }
    for (const publicInputs of [[], answer.slice(1), [...answer, answer[0]]])
      expect(
        refusal(() => assertProved("deposit", { proof, publicInputs }, words))
          .code,
      ).toBe("PROOF_MISMATCH");
  });
});

describe("the registrations a wallet keeps", () => {
  const config: PoolConfig = {
    chainId: 11155111n,
    pool: "0x00000000000000000000000000000000000000B1",
    keystore: "0x00000000000000000000000000000000000000a5",
    startBlock: 42,
  };
  const first: SentRegistration = {
    keystore: "0x00000000000000000000000000000000000000A5",
    slot: 9n,
    n: 0n,
    accountId: 1n << 200n,
    landed: false,
    txHash: null,
  };
  const TX = `0x${"ab".repeat(32)}`;
  const keyOf = async (): Promise<string> => {
    const keys: string[] = [];
    await new RegistrationLog(
      {
        get: async (key) => (keys.push(key), null),
        set: async () => undefined,
        setMany: async () => undefined,
      },
      config,
    ).all();
    return keys[0];
  };

  it("read back as written, one row per account, per pool", async () => {
    const store = new SessionStore();
    const log = new RegistrationLog(store, config);
    expect(await log.all()).toEqual([]);
    await log.put(first);
    await log.put({ ...first, slot: 10n, n: 1n, accountId: 5n });
    await log.put({ ...first, landed: true });
    const again = new RegistrationLog(store, config);
    expect(await again.all()).toEqual([
      { ...first, slot: 10n, n: 1n, accountId: 5n },
      { ...first, landed: true },
    ]);
    await again.drop(first);
    expect((await log.all()).map((r) => r.accountId)).toEqual([5n]);
    expect(
      await new RegistrationLog(store, { ...config, chainId: 1n }).all(),
    ).toEqual([]);
  });

  it("refuse an entry they did not write instead of forgetting it", async () => {
    const row =
      '{"keystore":"0x00000000000000000000000000000000000000A5","slot":"9","n":"0","accountId":"7","landed":false';
    for (const text of [
      "{",
      "{}",
      '[{"slot":"1"}]',
      "[null]",
      `[${row},"txHash":"0xab"}]`,
      `[${row},"txHash":7}]`,
    ]) {
      const store = new SessionStore();
      const log = new RegistrationLog(store, config);
      await store.set(await keyOf(), text);
      await expect(log.all()).rejects.toMatchObject({ code: "CONFIG" });
    }
  });

  it("keep the transaction that carried one, and read a row written before they did as having none", async () => {
    const store = new SessionStore();
    const log = new RegistrationLog(store, config);
    await log.put({ ...first, txHash: TX });
    expect(await log.all()).toEqual([{ ...first, txHash: TX }]);
    await store.set(
      await keyOf(),
      '[{"keystore":"0x00000000000000000000000000000000000000A5","slot":"9","n":"0","accountId":"7","landed":true}]',
    );
    expect(await log.all()).toEqual([
      { ...first, accountId: 7n, landed: true, txHash: null },
    ]);
  });
});

describe("the depth a registration needs", () => {
  it("is the chain's finalized block everywhere but on the local development chain", () => {
    expect(defaultAccountDepth(1n)).toBe("finalized");
    expect(defaultAccountDepth(11155111n)).toBe("finalized");
    expect(defaultAccountDepth(LOCAL_CHAIN_ID)).toBe(0);
  });
});
