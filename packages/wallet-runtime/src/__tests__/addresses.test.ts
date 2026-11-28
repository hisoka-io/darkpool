import { describe, expect, it } from "vitest";
import {
  DarkAccount,
  decodeHisokaAddress,
  decodeHisokaPublicAddress,
  isEvenY,
  publicKey,
} from "@hisoka/wallets";
import type { ParsedStatePayload } from "@hisoka/pss-client";
import {
  SwapType,
  buildRoundTripSwap,
  type FreshOwnerSource,
} from "@hisoka/adaptors";
import { AddressIssuer } from "../receive/addresses.js";
import { PUBLIC_MEMO_INDEX_WINDOW } from "../config.js";
import { DISCOVERY_LOOKAHEAD } from "../discovery/sync.js";
import { WalletRuntimeError } from "../errors.js";
import { FakePss } from "./fixtures/pss.js";
import { MNEMONIC } from "./fixtures/pool.js";

const account = (): Promise<DarkAccount> => DarkAccount.fromMnemonic(MNEMONIC);

function withCounters(
  pss: FakePss,
  incoming: number,
  publicHigh: number,
): FakePss {
  pss.payload = {
    known: {
      ...pss.payload.known,
      incomingIssueHighwater: incoming,
      publicIssueHighwater: publicHigh,
    },
    extra: pss.payload.extra,
  };
  return pss;
}

describe("receiving addresses from durable PSS counters", () => {
  it("hands every counterparty a fresh address and records the issue durably first", async () => {
    const wallet = await account();
    const pss = new FakePss();
    const issuer = new AddressIssuer(wallet, pss);
    const strings = new Set<string>();
    const tags = new Set<bigint>();
    let previous = -1;
    for (let i = 0; i < 12; i++) {
      const issued = await issuer.nextPaymentAddress();
      expect(issued.index).toBeGreaterThan(previous);
      previous = issued.index;
      expect(pss.current().known.incomingIssueHighwater).toBe(issued.index + 1);
      const expected = publicKey(
        await wallet.getIncomingKey(BigInt(issued.index)),
      );
      expect(issued.inPub).toEqual(expected);
      expect(isEvenY(expected)).toBe(true);
      expect(decodeHisokaAddress(issued.address)).toEqual({ inPub: expected });
      strings.add(issued.address);
      tags.add(expected[0]);
    }
    expect(strings.size).toBe(12);
    expect(tags.size).toBe(12);
  });

  it("never reissues an address after a restart", async () => {
    const pss = new FakePss();
    const before = new AddressIssuer(await account(), pss);
    const issued = new Set<number>();
    for (let i = 0; i < 4; i++)
      issued.add((await before.nextPaymentAddress()).index);
    const after = new AddressIssuer(await account(), pss);
    const next = await after.nextPaymentAddress();
    expect(Math.max(...issued)).toBeLessThan(next.index);
  });

  it("issues public addresses from their own counter, one per use", async () => {
    const wallet = await account();
    const pss = new FakePss();
    const issuer = new AddressIssuer(wallet, pss);
    const first = await issuer.nextPublicAddress();
    const second = await issuer.nextPublicAddress();
    expect([first.index, second.index]).toEqual([0, 1]);
    expect(first.ownerPub).not.toEqual(second.ownerPub);
    expect(pss.current().known.publicIssueHighwater).toBe(2);
    expect(pss.current().known.incomingIssueHighwater).toBe(0);
    expect(decodeHisokaPublicAddress(second.address)).toEqual({
      ownerPub: (await wallet.canonicalPublicAddress(1n)).pub,
      index: 1n,
    });
  });

  it("gives every Uniswap round trip its own durable public owner", async () => {
    const pss = new FakePss();
    const owners: FreshOwnerSource = new AddressIssuer(await account(), pss);
    const params = {
      type: SwapType.ExactInputSingle,
      assetIn: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
      assetOut: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      fee: 500,
      amountOutMin: 1n,
    } as const;
    const first = await buildRoundTripSwap(params, 1_800_000_000n, owners);
    const restarted: FreshOwnerSource = new AddressIssuer(await account(), pss);
    const second = await buildRoundTripSwap(params, 1_800_000_000n, restarted);
    expect([first.ownerIndex, second.ownerIndex]).toEqual([0, 1]);
    expect(second.recipient).not.toEqual(first.recipient);
    expect(pss.current().known.publicIssueHighwater).toBe(2);
  });

  it("floors a lost counter so the next address is the last one a seed-only restore scans", async () => {
    const wallet = await account();
    for (let highest = 0; highest < 16; highest++) {
      const issuer = new AddressIssuer(wallet, new FakePss());
      await issuer.floorPastDiscovered({ incoming: highest, public: highest });
      const reach = highest + DISCOVERY_LOOKAHEAD;
      const issued = (await issuer.nextPaymentAddress()).index;
      expect(issued).toBeGreaterThan(highest);
      expect(issued).toBeLessThanOrEqual(reach);
      for (let skipped = issued + 1; skipped <= reach; skipped++) {
        const inPub = publicKey(await wallet.getIncomingKey(BigInt(skipped)));
        expect(isEvenY(inPub)).toBe(false);
      }
      expect((await issuer.nextPublicAddress()).index).toBe(
        highest + PUBLIC_MEMO_INDEX_WINDOW,
      );
    }
  });

  it("leaves a counter that is already past every index found", async () => {
    const pss = withCounters(new FakePss(), 40, 9);
    const issuer = new AddressIssuer(await account(), pss);
    await issuer.floorPastDiscovered({ incoming: 10, public: 8 });
    expect(await issuer.highWater()).toEqual({ incoming: 40, public: 9 });
  });

  it("refuses to hand out an address when the durable write fails", async () => {
    const readOnly = new FakePss();
    readOnly.mutateAsWriterDurably = <T>(
      _change: (current: ParsedStatePayload) => {
        readonly payload: ParsedStatePayload;
        readonly value: T;
      },
    ): Promise<T> => Promise.reject(new Error("this install is read-only"));
    const issuer = new AddressIssuer(await account(), readOnly);
    const failure = await issuer.nextPaymentAddress().catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(WalletRuntimeError);
    expect((failure as WalletRuntimeError).code).toBe("ADDRESS_ISSUE_FAILED");
    expect((failure as WalletRuntimeError).message).toMatch(/read-only/);
  });

  it("rejects a discovered index that is not a non-negative integer", async () => {
    const issuer = new AddressIssuer(await account(), new FakePss());
    await expect(issuer.floorPastDiscovered({ incoming: -1 })).rejects.toThrow(
      /ADDRESS_ISSUE_FAILED/,
    );
  });
});
