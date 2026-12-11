import { describe, expect, it } from "vitest";
import { Mnemonic, Wallet } from "ethers";
import {
  incomingViewingKey,
  kdf,
  KEY_LABELS,
  SCAN_GAP,
  ScanGapError,
  SeedRoot,
  SignerLoginError,
  SIGNER_LOGIN_DOMAIN,
  SIGNER_LOGIN_MESSAGE,
  SIGNER_LOGIN_TYPES,
  SpendingKey,
  type TypedDataSigner,
} from "../keys";
import { fixedBase } from "../note/grumpkin";

const PHRASE = "test test test test test test test test test test test junk";

function words31(hex: string): bigint[] {
  const bytes = hex.slice(2);
  const out: bigint[] = [];
  for (let at = 0; at < bytes.length; at += 62)
    out.push(BigInt(`0x${bytes.slice(at, at + 62)}`));
  return out;
}

function bigints(value: unknown): bigint[] {
  if (typeof value === "bigint") return [value];
  if (value === null || typeof value !== "object") return [];
  return Object.values(value).flatMap(bigints);
}

describe("seed root", () => {
  it("derives the root from the BIP-39 seed in 31-byte words under its own label", async () => {
    const seed = Mnemonic.fromPhrase(PHRASE).computeSeed();
    const words = words31(seed);
    expect(words).toHaveLength(3);
    const root = await kdf(KEY_LABELS.SEED_ROOT, words);
    const fromPhrase = await SeedRoot.fromMnemonic(PHRASE);
    const expected = await SpendingKey.derive(root, 0n);
    expect((await fromPhrase.account(0n, null)).fullViewingKey).toEqual(
      expected.fullViewingKey,
    );
    expect(
      (await (await SeedRoot.fromMnemonic(PHRASE)).account(1n, 0n))
        .fullViewingKey,
    ).toEqual((await SpendingKey.derive(root, 1n)).fullViewingKey);
    await expect(
      SeedRoot.fromMnemonic(
        "test test test test test test test test test test test test",
      ),
    ).rejects.toThrow(/not a valid BIP-39 phrase/);
  });

  it("logs in from a deterministic EIP-712 signature and refuses a signer that is not deterministic", async () => {
    const wallet = Wallet.fromPhrase(PHRASE);
    const a = await SeedRoot.fromSigner(wallet);
    const b = await SeedRoot.fromSigner(wallet);
    expect((await a.account(0n, null)).fullViewingKey).toEqual(
      (await b.account(0n, null)).fullViewingKey,
    );
    const sig = await wallet.signTypedData(
      SIGNER_LOGIN_DOMAIN,
      SIGNER_LOGIN_TYPES,
      SIGNER_LOGIN_MESSAGE,
    );
    const bytes = Uint8Array.from(Buffer.from(sig.slice(2), "hex"));
    bytes[64] = bytes[64] - 27;
    const root = await kdf(
      KEY_LABELS.SIGNER_ROOT,
      words31(`0x${Buffer.from(bytes).toString("hex")}`),
    );
    expect((await a.account(0n, null)).fullViewingKey).toEqual(
      (await SpendingKey.derive(root, 0n)).fullViewingKey,
    );
    expect((await a.account(0n, null)).fullViewingKey).not.toEqual(
      (await (await SeedRoot.fromMnemonic(PHRASE)).account(0n, null))
        .fullViewingKey,
    );

    let calls = 0;
    const flaky: TypedDataSigner = {
      signTypedData: async (d, t, v) => {
        calls++;
        return Wallet.createRandom().signTypedData(d, t, v);
      },
    };
    await expect(SeedRoot.fromSigner(flaky)).rejects.toMatchObject({
      reason: "NON_DETERMINISTIC_SIGNER",
    });
    expect(calls).toBe(2);
    const refusing: TypedDataSigner = {
      signTypedData: async () => {
        throw new Error("user rejected");
      },
    };
    await expect(SeedRoot.fromSigner(refusing)).rejects.toBeInstanceOf(
      SignerLoginError,
    );
  });

  it("keeps the state key and the group copy keys outside every viewing tier, and never serialises", async () => {
    const root = await SeedRoot.fromMnemonic(PHRASE);
    const tiers = [];
    for (const k of [0n, 1n]) {
      const fvk = (await root.account(k, k - 1n < 0n ? null : k - 1n))
        .fullViewingKey;
      tiers.push(fvk, await incomingViewingKey(fvk));
    }
    const reachable = tiers.flatMap(bigints);
    const state = await root.stateKey();
    expect(state).toHaveLength(32);
    expect(reachable).not.toContain(
      BigInt(`0x${Buffer.from(state).toString("hex")}`),
    );
    const copies = [];
    for (let i = 0n; i < 4n; i++) copies.push(await root.groupCopyKey(i, null));
    expect(new Set(copies.map((c) => c.secret)).size).toBe(4);
    expect(new Set(copies.map((c) => c.publicKey.x)).size).toBe(4);
    for (const c of copies) {
      expect(reachable).not.toContain(c.secret);
      expect(c.publicKey).toEqual(await fixedBase(c.secret));
    }
    expect((await root.groupCopyKey(2n, null)).secret).toBe(copies[2].secret);
    expect(() => JSON.stringify(root)).toThrow(/refusing to serialise/);
    expect(Object.keys(root)).toEqual([]);
  });

  it("refuses a group copy key past the restore window", async () => {
    const root = await SeedRoot.fromMnemonic(PHRASE);
    const end = SCAN_GAP.groupCopy;
    await expect(root.groupCopyKey(end, null)).rejects.toThrow(ScanGapError);
    await expect(root.groupCopyKey(-1n, null)).rejects.toThrow(ScanGapError);
    expect((await root.groupCopyKey(end, 0n)).index).toBe(end);
    await expect(root.groupCopyKey(end + 1n, 0n)).rejects.toThrow(ScanGapError);
  });
});
