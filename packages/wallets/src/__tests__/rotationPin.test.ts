import { describe, it, expect, beforeAll } from "vitest";
import { scalarBaseMul } from "../tss/index.js";
import {
  RotationPinError,
  evaluateComplianceRotation,
  type PinnedComplianceKey,
} from "../threshold/index.js";
import { runLocalComplianceCeremony } from "../unsafe-sim/index.js";
import type { LocalCeremonyResult } from "../unsafe-sim/index.js";

const CHAIN = 31337n;
const EXPIRES = 1_800_000_000n;

describe("wallet pin on compliance-key rotations", () => {
  let genesis: LocalCeremonyResult;
  let next: LocalCeremonyResult;
  let otherChain: LocalCeremonyResult;
  let pinned: PinnedComplianceKey;
  let rotated: PinnedComplianceKey;

  beforeAll(async () => {
    const params = { chainId: CHAIN, threshold: 2, committeeSize: 3 };
    genesis = await runLocalComplianceCeremony({
      ...params,
      nonce: `0x${"11".repeat(32)}`,
    });
    next = await runLocalComplianceCeremony({
      ...params,
      nonce: `0x${"22".repeat(32)}`,
    });
    otherChain = await runLocalComplianceCeremony({
      ...params,
      chainId: 43113n,
      nonce: `0x${"22".repeat(32)}`,
    });
    pinned = { version: 1, pk: genesis.transcript.complianceKey };
    rotated = { version: 2, pk: next.transcript.complianceKey };
  });

  const pool = () => ({
    current: rotated,
    previous: { ...pinned, expiresAt: EXPIRES },
  });

  it("mints against the pin while the pool still holds it", async () => {
    const d = await evaluateComplianceRotation({
      chainId: CHAIN,
      pinned,
      pool: { current: pinned },
      now: 0n,
    });
    expect(d.status).toBe("current");
  });

  it("moves the pin only with a ceremony transcript for this chain that yields the new key", async () => {
    const d = await evaluateComplianceRotation({
      chainId: CHAIN,
      pinned,
      pool: pool(),
      now: EXPIRES - 1n,
      transcript: next.transcript,
    });
    expect(d.status).toBe("rotation-verified");
    if (d.status === "rotation-verified") expect(d.newPin).toEqual(rotated);
  });

  it("keeps minting against the pin, and reports the window, when the new key is unproven", async () => {
    for (const [transcript, reason] of [
      [undefined, "no ceremony transcript"],
      [genesis.transcript, "for a different key"],
      [{ ...next.transcript, chainId: 1n }, "does not verify"],
      [otherChain.transcript, "does not verify"],
    ] as const) {
      const p =
        transcript === otherChain.transcript
          ? {
              current: {
                version: 2,
                pk: otherChain.transcript.complianceKey,
              },
              previous: { ...pinned, expiresAt: EXPIRES },
            }
          : pool();
      const d = await evaluateComplianceRotation({
        chainId: CHAIN,
        pinned,
        pool: p,
        now: EXPIRES - 1n,
        ...(transcript === undefined ? {} : { transcript }),
      });
      expect(d.status).toBe("rotation-unverified");
      if (d.status === "rotation-unverified") {
        expect(d.mintKey).toEqual(pinned);
        expect(d.expiresAt).toBe(EXPIRES);
        expect(d.reason).toContain(reason);
      }
    }
  });

  it("stops minting once the pool no longer accepts the pinned key, and still hands out a key to exit with", async () => {
    for (const transcript of [undefined, genesis.transcript] as const) {
      const d = await evaluateComplianceRotation({
        chainId: CHAIN,
        pinned,
        pool: pool(),
        now: EXPIRES,
        ...(transcript === undefined ? {} : { transcript }),
      });
      expect(d.status).toBe("pin-expired");
      if (d.status === "pin-expired") {
        expect(d.exitKey).toEqual(rotated);
        expect(d.expiredAt).toBe(EXPIRES);
      }
    }
  });

  it("refuses a pin the pool never held and a pin more than one rotation behind", async () => {
    const stranger = { version: 2, pk: scalarBaseMul(9n) };
    await expect(
      evaluateComplianceRotation({
        chainId: CHAIN,
        pinned: stranger,
        pool: pool(),
        now: 0n,
      }),
    ).rejects.toBeInstanceOf(RotationPinError);
    await expect(
      evaluateComplianceRotation({
        chainId: CHAIN,
        pinned,
        pool: {
          current: { version: 3, pk: scalarBaseMul(7n) },
          previous: { ...rotated, expiresAt: EXPIRES },
        },
        now: 0n,
      }),
    ).rejects.toThrow("verify every intermediate key's ceremony");
  });
});
