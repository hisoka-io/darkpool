// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { CIRCUITS, PKG, tester } from "./harness";
import vectors from "./vectors/hash.json";

const FIXTURE = path.join(PKG, "test", "fixtures", "hash", "circuits");

describe("tags.circom", () => {
  it("lists the same functions, in the same order, as the vector table and the probe", () => {
    const source = fs.readFileSync(
      path.join(CIRCUITS, "lib", "tags.circom"),
      "utf8",
    );
    const declared = [...source.matchAll(/^function (\w+)\(\)/gm)].map(
      (m) => m[1],
    );
    const probe = fs.readFileSync(
      path.join(FIXTURE, "tag_probe.circom"),
      "utf8",
    );
    const probed = [...probe.matchAll(/out\[(\d+)\] <== (\w+)\(\);/g)].map(
      (m) => [Number(m[1]), m[2]],
    );
    const table = vectors.tags.map((t) => t.fn);
    expect(declared).toEqual(table);
    expect(probed).toEqual(table.map((fn, i) => [i, fn]));
  });

  it("returns keccak256 of each label cut to 8 bytes, and the reduced Schnorr domain", async () => {
    const t = await tester("tags", {
      file: "tag_probe",
      template: "TagProbe",
      root: FIXTURE,
      dirBuild: path.join(PKG, "build", "circomkit", "tags"),
    });
    await t.expectPass({}, { out: vectors.tags.map((v) => BigInt(v.value)) });
  });

  it("keeps every tag non-zero, below 2^64 and distinct", () => {
    const tags = vectors.tags
      .filter((t) => t.fn !== "schnorrDomain")
      .map((t) => BigInt(t.value));
    expect(new Set(tags).size).toBe(tags.length);
    for (const v of tags) expect(v > 0n && v < 1n << 64n).toBe(true);
  });

  it("gives every hash call site of the format its own capacity word, the two swap tags included", () => {
    const arity = new Map(vectors.sites.map((s) => [s.name, s.n]));
    expect([arity.get("tagSwapLeg"), arity.get("tagMsgSwapSide")]).toEqual([
      3, 9,
    ]);
    const tagged = vectors.sites
      .filter((s) => BigInt(s.tag) !== 0n)
      .map((s) => BigInt(s.tag));
    expect(new Set(tagged).size).toBe(tagged.length);
    const capacity = vectors.sites.map(
      (s) => (BigInt(s.n) << 64n) + BigInt(s.tag),
    );
    expect(new Set(capacity).size).toBe(capacity.length);
    for (const t of vectors.tags.filter((t) => t.fn !== "schnorrDomain"))
      expect(tagged).toContain(BigInt(t.value));
  });
});
