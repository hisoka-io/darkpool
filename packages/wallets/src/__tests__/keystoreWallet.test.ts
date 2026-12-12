import { describe, expect, it } from "vitest";
import {
  firstSpendNow,
  gridFloor,
  KeystoreTree,
  keystoreContext,
  type KeystoreLeaf,
  type KeystoreLeafEvent,
  nextCheckIn,
  NOW_GRID,
  NOW_TOLERANCE,
  ROTATION_DELAY,
  signingKeyAt,
  SWEEP_LEAD,
  unrequestedPendingResponse,
} from "../keystore";
import { deriveAddress } from "../keys/account";
import {
  addressGenerationKey,
  addressViewingKey,
  incomingViewingKey,
  registerKeystoreAccount,
  ScanGapError,
  SpendingKey,
} from "../keys";
import { TEST_POOL } from "./helpers/pool";

const KEYSTORE = "0x00000000000000000000000000000000000000a1";
const OTHER_KEYSTORE = "0x00000000000000000000000000000000000000a2";

function bigints(value: unknown): bigint[] {
  if (typeof value === "bigint") return [value];
  if (value === null || typeof value !== "object") return [];
  return Object.values(value).flatMap(bigints);
}

function leafWith(pendingEta: bigint): KeystoreLeaf {
  return {
    accountId: 1n,
    version: 2n,
    spendCommit: 11n,
    recoveryCommit: 0n,
    pendingCommit: 22n,
    pendingEta,
  };
}

describe("keystore wallet rules", () => {
  it("one ks_root and now rule for both owner kinds: it reads only the sync point", () => {
    expect(keystoreContext.length).toBe(1);
    const sync = { root: 0xabcn, currentAt: 1_700_003_599n };
    const ctx = keystoreContext(sync);
    expect(ctx).toEqual({ ksRoot: 0xabcn, now: 1_700_002_800n });
    expect(ctx.now % NOW_GRID).toBe(0n);
    expect(ctx.now <= sync.currentAt).toBe(true);
    expect(sync.currentAt - ctx.now < NOW_GRID).toBe(true);
  });

  it("around a pending eta the replaced key spends below the grid eta and the scheduled key from it", () => {
    const eta = 1_700_000_000n + 1_234n;
    const leaf = leafWith(eta);
    const before = gridFloor(eta);
    expect(before < eta).toBe(true);
    expect(signingKeyAt(leaf, before)).toBe("stored");
    expect(firstSpendNow(eta)).toBe(before + NOW_GRID);
    expect(signingKeyAt(leaf, firstSpendNow(eta))).toBe("scheduled");
    expect(() => signingKeyAt(leaf, eta)).toThrow(/off the 3600 s grid/);
    const onGrid = gridFloor(eta);
    expect(firstSpendNow(onGrid)).toBe(onGrid);
    expect(signingKeyAt(leafWith(onGrid), onGrid)).toBe("scheduled");
    expect(
      signingKeyAt({ ...leaf, pendingCommit: 0n, pendingEta: 0n }, before),
    ).toBe("stored");
  });

  it("answers an unrequested schedule: cancel until eta - 15 min, sweep from eta - 1 h, nothing once cancelled", () => {
    const eta = 1_700_172_800n;
    const at = (t: bigint) => unrequestedPendingResponse(eta, t, false);
    expect(at(eta - ROTATION_DELAY)).toEqual({ cancel: true, sweep: false });
    expect(at(eta - SWEEP_LEAD - 1n)).toEqual({ cancel: true, sweep: false });
    expect(at(eta - SWEEP_LEAD)).toEqual({ cancel: true, sweep: true });
    expect(at(eta - NOW_TOLERANCE)).toEqual({ cancel: false, sweep: true });
    expect(at(eta + 1n)).toEqual({ cancel: false, sweep: true });
    expect(unrequestedPendingResponse(eta, eta - SWEEP_LEAD, true)).toEqual({
      cancel: false,
      sweep: false,
    });
  });

  it("with a recovery key the owner checks in before a recover landing just after its last check could go live", () => {
    const last = 1_700_000_000n;
    const deadline = nextCheckIn(last, true)!;
    expect(deadline).toBe(last + ROTATION_DELAY - SWEEP_LEAD);
    const eta = last + 1n + ROTATION_DELAY;
    expect(unrequestedPendingResponse(eta, deadline, false).cancel).toBe(true);
    expect(nextCheckIn(last, false)).toBeNull();
  });

  it("resumes path sync from a checkpoint and matches a full replay; a tampered checkpoint is refused", async () => {
    const full = await KeystoreTree.create();
    const events: KeystoreLeafEvent[] = [];
    for (const [slot, leaf] of [
      [5n, 0x51n],
      [9n, 0x91n],
      [5n, 0x52n],
      [1023n, 0x1023n],
      [6n, 0x61n],
    ] as const) {
      events.push({ slot, leaf, newRoot: await full.set(slot, leaf) });
    }
    const early = await KeystoreTree.fromEvents(
      events.slice(0, 3),
      events[2].newRoot,
    );
    const cp = early.checkpoint(100n);
    expect(cp.leaves).toEqual([
      [5n, 0x52n],
      [9n, 0x91n],
    ]);
    const resumed = await KeystoreTree.fromCheckpoint(
      JSON.parse(
        JSON.stringify(cp, (_k, v) => (typeof v === "bigint" ? `${v}n` : v)),
        (_k, v) =>
          typeof v === "string" && /^\d+n$/.test(v)
            ? BigInt(v.slice(0, -1))
            : v,
      ),
    );
    await resumed.apply(events.slice(3), full.root());
    expect(resumed.root()).toBe(full.root());
    expect(resumed.path(5n)).toEqual(full.path(5n));
    await expect(
      KeystoreTree.fromCheckpoint({
        ...cp,
        leaves: [
          [5n, 0x51n],
          [9n, 0x91n],
        ],
      }),
    ).rejects.toThrow(/checkpoint at block 100/);
    const again = await KeystoreTree.fromCheckpoint(cp);
    await expect(again.apply([events[4]], full.root())).rejects.toThrow(
      /emitted root|events are missing/,
    );
  });

  it("registers an account with a fresh acc_secret per chain, deployment and number; guardians and every tier hold only the account id", async () => {
    const spending = await SpendingKey.derive(7n, 0n);
    const at = { chainId: 1n, keystore: KEYSTORE, n: 0n, slot: 12n };
    const reg = await registerKeystoreAccount(spending, at, null);
    await expect(
      registerKeystoreAccount(spending, { ...at, n: 4n }, null),
    ).rejects.toBeInstanceOf(ScanGapError);
    await expect(
      registerKeystoreAccount(spending, { ...at, n: 5n }, 0n),
    ).rejects.toBeInstanceOf(ScanGapError);
    await registerKeystoreAccount(spending, { ...at, n: 4n }, 0n);
    expect(reg.guardian).toEqual({ slot: 12n, accountId: reg.leaf.accountId });
    expect(reg.ref).toEqual({ accountId: reg.leaf.accountId });
    expect(reg.leaf.version).toBe(1n);
    const secrets = [
      await spending.keystoreSecret(1n, KEYSTORE, 0n),
      await spending.keystoreSecret(2n, KEYSTORE, 0n),
      await spending.keystoreSecret(1n, OTHER_KEYSTORE, 0n),
      await spending.keystoreSecret(1n, KEYSTORE, 1n),
    ];
    expect(new Set(secrets).size).toBe(4);
    expect(
      await spending.keystoreSecret(
        1n,
        KEYSTORE.toUpperCase().replace("0X", "0x"),
        0n,
      ),
    ).toBe(secrets[0]);
    const fvk = spending.fullViewingKey;
    const ivk = await incomingViewingKey(fvk);
    const gen = addressGenerationKey(ivk);
    const issued = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      1n,
      0n,
      reg.ref,
    );
    const avk = await addressViewingKey(ivk, issued);
    const reachable = [reg, fvk, ivk, gen, issued, avk].flatMap(bigints);
    for (const s of secrets) expect(reachable).not.toContain(s);
  });
});
