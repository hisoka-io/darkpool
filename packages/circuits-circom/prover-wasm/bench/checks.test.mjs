import assert from "node:assert/strict";
import { test } from "node:test";
import { requireDistinct, requireSharedWork, withDeadline } from "./checks.mjs";

test("every worker shares the work", () => {
  const recorded = [0.89, 0.88, 0.88, 0.87, 0.87, 0.86, 0.85, 0.84, 0.09];
  requireSharedWork(8, recorded);
  requireSharedWork(1, [6.7]);
  for (const [workers, cpu] of [
    [8, recorded.with(3, 0)],
    [8, recorded.with(3, 0.1)],
    [8, recorded.slice(2)],
    [1, [0]],
    [1, []],
  ])
    assert.throws(() => requireSharedWork(workers, cpu), /do not share/);
});

test("equal proofs are refused", () => {
  requireDistinct(["a", "b", "c"]);
  assert.throws(() => requireDistinct(["a", "b", "a"]), /randomness repeats/);
});

test("a prover that never answers is an error", async () => {
  assert.equal(await withDeadline(Promise.resolve(7), 1000, "prove"), 7);
  await assert.rejects(
    withDeadline(new Promise(() => {}), 20, "prove"),
    /prove: no answer in 20 ms/,
  );
});
