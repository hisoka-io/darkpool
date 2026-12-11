import { describe, it, expect } from "vitest";
import {
  planKeySweep,
  planSpend,
  spendableBalance,
  PlanError,
  DEFAULT_PLAN_POLICY,
  type PlannableNote,
  plannableAddress,
} from "../tx/plan.js";

const A = "0xaaaa";
const B = "0xbbbb";
const C = 0xc0n;
const note = (
  leafIndex: number,
  value: bigint,
  assetId = A,
  cMintX = C,
  address = "0:key",
): PlannableNote => ({
  leafIndex,
  assetId,
  value,
  cMintX,
  address,
});

describe("planSpend", () => {
  it("uses one note when one suffices", () => {
    const plan = planSpend([note(1, 100n), note(2, 500n)], {
      op: "WITHDRAW",
      currentCMintX: C,
      assetId: A,
      target: 80n,
    });
    expect(plan.joinsRequired).toBe(0);
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0]!.inputs).toEqual([1]);
    expect(plan.steps[0]!.change).toBe(20n);
  });

  it("picks BEST fit, not first fit and not largest", () => {
    // 500 comes first in insertion order and 1000 is largest; 100 is the tightest cover.
    const plan = planSpend([note(1, 500n), note(2, 1000n), note(3, 100n)], {
      op: "WITHDRAW",
      currentCMintX: C,
      assetId: A,
      target: 90n,
    });
    expect(plan.steps[0]!.inputs).toEqual([3]);
  });

  // The case the old TestWallet.pickNote could not express: it threw Insufficient funds while the wallet
  // demonstrably held enough. Arity, not balance, is what blocks the single transaction.
  it("plans joins when NO single note covers the target but the balance does", () => {
    const plan = planSpend([note(1, 40n), note(2, 40n), note(3, 40n)], {
      op: "WITHDRAW",
      currentCMintX: C,
      assetId: A,
      target: 100n,
    });
    expect(plan.joinsRequired).toBe(2);
    expect(plan.steps.map((s) => s.op)).toEqual(["JOIN", "JOIN", "WITHDRAW"]);
    expect(plan.totalSelected).toBe(120n);
    expect(plan.steps.at(-1)!.change).toBe(20n);
  });

  it("orders every join pair ascending by leaf index, as the circuit asserts", () => {
    const plan = planSpend([note(9, 40n), note(2, 40n), note(5, 40n)], {
      op: "WITHDRAW",
      currentCMintX: C,
      assetId: A,
      target: 100n,
    });
    for (const step of plan.steps) {
      if (step.op !== "JOIN") continue;
      const [a, b] = step.inputs;
      // -1 is the placeholder for the previous step's output, which has no index yet.
      if (a !== -1 && b !== -1) expect(a! < b!).toBe(true);
    }
  });

  it("avoids leaving dust when a non-dusty candidate exists", () => {
    const plan = planSpend(
      [note(1, 101n), note(2, 200n)],
      { op: "WITHDRAW", currentCMintX: C, assetId: A, target: 100n },
      { ...DEFAULT_PLAN_POLICY, dustFloor: 10n },
    );
    // Best fit alone would take note 1 and strand 1 unit; the dust guard prefers note 2.
    expect(plan.steps[0]!.inputs).toEqual([2]);
    expect(plan.steps[0]!.change).toBe(100n);
  });

  it("still uses a dusty note when it is the only cover", () => {
    const plan = planSpend(
      [note(1, 101n)],
      { op: "WITHDRAW", currentCMintX: C, assetId: A, target: 100n },
      { ...DEFAULT_PLAN_POLICY, dustFloor: 10n },
    );
    expect(plan.steps[0]!.inputs).toEqual([1]);
  });

  it("ignores notes of other assets", () => {
    expect(() =>
      planSpend([note(1, 1000n, B)], {
        op: "WITHDRAW",
        currentCMintX: C,
        assetId: A,
        target: 10n,
      }),
    ).toThrow(PlanError);
  });

  it("fails CLOSED and names the shortfall", () => {
    try {
      planSpend([note(1, 10n), note(2, 20n)], {
        op: "WITHDRAW",
        currentCMintX: C,
        assetId: A,
        target: 100n,
      });
      expect.unreachable("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(PlanError);
      const err = e as PlanError;
      expect(err.reason).toBe("INSUFFICIENT_TOTAL");
      expect(err.detail["held"]).toBe("30");
      expect(err.detail["needed"]).toBe("100");
    }
  });

  it("refuses to propose a plan longer than the step budget", () => {
    const many = Array.from({ length: 20 }, (_, i) => note(i + 1, 10n));
    try {
      planSpend(
        many,
        { op: "WITHDRAW", currentCMintX: C, assetId: A, target: 195n },
        { dustFloor: 0n, maxSteps: 3 },
      );
      expect.unreachable("should have thrown");
    } catch (e) {
      expect((e as PlanError).reason).toBe("EXCEEDS_MAX_STEPS");
    }
  });

  it("rejects a non-positive target", () => {
    expect(() =>
      planSpend([note(1, 10n)], {
        op: "WITHDRAW",
        currentCMintX: C,
        assetId: A,
        target: 0n,
      }),
    ).toThrow(PlanError);
  });

  it("is deterministic: the same snapshot plans identically every time", () => {
    const notes = [note(3, 70n), note(1, 40n), note(2, 55n)];
    const a = planSpend(notes, {
      op: "TRANSFER",
      currentCMintX: C,
      assetId: A,
      target: 90n,
    });
    const b = planSpend([...notes].reverse(), {
      op: "TRANSFER",
      currentCMintX: C,
      assetId: A,
      target: 90n,
    });
    expect(
      JSON.stringify(a, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
    ).toBe(
      JSON.stringify(b, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
    );
  });
});

describe("one compliance key per join", () => {
  const OLD = 0x01dn;
  it("joins only notes under the current key and spends an earlier-key note alone", () => {
    const notes = [
      note(1, 40n),
      note(2, 40n, A, OLD),
      note(3, 40n),
      note(4, 100n, A, OLD),
    ];
    const single = planSpend(notes, {
      op: "TRANSFER",
      currentCMintX: C,
      assetId: A,
      target: 90n,
    });
    expect(single.steps).toHaveLength(1);
    expect(single.steps[0]!.inputs).toEqual([4]);
    const two = planSpend([note(1, 40n), note(2, 40n, A, OLD), note(3, 40n)], {
      op: "WITHDRAW",
      currentCMintX: C,
      assetId: A,
      target: 70n,
    });
    expect(two.steps[0]!.op).toBe("JOIN");
    expect(two.steps[0]!.inputs).toEqual([1, 3]);
  });

  it("fails CLOSED when only a join across compliance keys would cover the target", () => {
    try {
      planSpend([note(1, 40n), note(2, 40n, A, OLD)], {
        op: "WITHDRAW",
        currentCMintX: C,
        assetId: A,
        target: 70n,
      });
      expect.unreachable("should have thrown");
    } catch (e) {
      expect((e as PlanError).reason).toBe("STALE_COMPLIANCE_KEY");
      expect((e as PlanError).detail["stale"]).toBe("1");
    }
    expect(() =>
      planSpend([note(1, 40n, A, OLD), note(2, 40n, A, OLD)], {
        op: "WITHDRAW",
        currentCMintX: C,
        assetId: A,
        target: 70n,
      }),
    ).toThrow(/re-mint them with a split or a self-transfer first/);
  });

  it("counts only current-key notes as foldable", () => {
    const bal = spendableBalance(
      [note(1, 40n), note(2, 40n, A, OLD), note(3, 30n)],
      A,
      C,
    );
    expect(bal.total).toBe(110n);
    expect(bal.inOneTx).toBe(40n);
    expect(bal.withPlan).toBe(70n);
    const stale = spendableBalance([note(1, 10n), note(2, 50n, A, OLD)], A, C);
    expect(stale.withPlan).toBe(50n);
  });
});

describe("spendableBalance", () => {
  it("separates total from what one transaction can actually move", () => {
    const bal = spendableBalance(
      [note(1, 40n), note(2, 40n), note(3, 40n)],
      A,
      C,
    );
    expect(bal.total).toBe(120n);
    // Arity caps a single transaction at the largest single note, which is the number a naive wallet hides.
    expect(bal.inOneTx).toBe(40n);
    expect(bal.withPlan).toBe(120n);
  });

  it("reports zero for an asset it does not hold", () => {
    const bal = spendableBalance([note(1, 40n)], B, C);
    expect(bal.total).toBe(0n);
    expect(bal.inOneTx).toBe(0n);
  });
});

describe("planKeySweep", () => {
  it("moves every note in its own transfer, largest first, with no change", () => {
    const steps = planKeySweep(
      [note(1, 100n), note(2, 500n), note(3, 300n)],
      [A],
    );
    expect(steps).toEqual([
      { op: "TRANSFER", inputs: [2], outgoing: 500n, change: 0n },
      { op: "TRANSFER", inputs: [3], outgoing: 300n, change: 0n },
      { op: "TRANSFER", inputs: [1], outgoing: 100n, change: 0n },
    ]);
  });

  it("follows the caller's asset order and leaves unnamed assets alone", () => {
    const steps = planKeySweep(
      [note(1, 7n, A), note(2, 9n, B), note(3, 5n, "0xcccc")],
      [B, A],
    );
    expect(steps.map((s) => s.inputs[0])).toEqual([2, 1]);
  });

  it("skips empty notes and a repeated asset", () => {
    const steps = planKeySweep([note(1, 0n), note(2, 4n)], [A, A]);
    expect(steps.map((s) => s.inputs[0])).toEqual([2]);
  });
});

describe("joins at one address", () => {
  it("folds only notes of one address and holder, and says so when the cover is scattered", () => {
    const at1 = plannableAddress({ d: 1n, holder: { kind: "key" } });
    const onAccount = plannableAddress({
      d: 1n,
      holder: { kind: "account", accountId: 0xacn },
    });
    expect(at1).not.toBe(onAccount);
    const notes = [
      note(1, 40n),
      note(2, 40n, A, C, at1),
      note(3, 40n, A, C, onAccount),
      note(4, 30n),
    ];
    const plan = planSpend(notes, {
      op: "WITHDRAW",
      currentCMintX: C,
      assetId: A,
      target: 70n,
    });
    expect(plan.steps[0]!.inputs).toEqual([1, 4]);
    try {
      planSpend(notes, {
        op: "WITHDRAW",
        currentCMintX: C,
        assetId: A,
        target: 100n,
      });
      throw new Error("planned a join across addresses");
    } catch (e) {
      expect(e).toBeInstanceOf(PlanError);
      expect((e as PlanError).reason).toBe("SCATTERED_ACROSS_ADDRESSES");
    }
    expect(spendableBalance(notes, A, C)).toEqual({
      total: 150n,
      inOneTx: 40n,
      withPlan: 70n,
    });
  });
});
