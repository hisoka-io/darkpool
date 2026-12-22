// SPDX-License-Identifier: Apache-2.0
// The compiler's --inspect warnings over the twelve mains at O2 equal test/inspect.allow, line for line.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { PKG } from "./harness";

const LONG = 300_000;

type Listed = { name: string; main: string; test?: boolean };

/** Every warning of one main as "<code> <text> <example>", colours and line breaks removed. */
function warnings(main: string, out: string): string[] {
  const circom = process.env.CIRCOM ?? path.join(PKG, ".tools", "circom");
  const run = spawnSync(
    circom,
    [
      main,
      "--prime",
      "bls12381",
      "--O2",
      "--inspect",
      "-l",
      "circuits",
      "-o",
      out,
    ],
    { cwd: PKG, encoding: "utf8", maxBuffer: 1 << 26 },
  );
  const text = `${run.stdout}${run.stderr}`.replace(/\u001b\[[0-9;]*m/g, "");
  if (run.status !== 0 || !text.includes("Everything went okay"))
    throw new Error(`${main}: circom failed: ${text.slice(-400)}`);
  return text
    .split(/\n(?=warning\[)/)
    .filter((block) => block.startsWith("warning["))
    .map((block) =>
      block
        .split("\n\n")[0]
        .replace(/^warning\[(\w+)\]: /, "$1 ")
        .replace(/\s*\n\s*= /, " = ")
        .trim(),
    );
}

describe("compiler inspection of the mains", () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "inspect-"));
  afterAll(() => fs.rmSync(out, { recursive: true, force: true }));

  it(
    "reports the allowed warnings and no other",
    () => {
      const listed: Listed[] = JSON.parse(
        fs.readFileSync(path.join(PKG, "circuits.json"), "utf8"),
      ).circuits;
      const mains = listed.filter((c) => c.test !== true).map((c) => c.main);
      expect(mains.length).toBe(12);
      const found = new Set<string>();
      for (const main of mains)
        for (const line of warnings(main, out)) found.add(line);
      const allowed = fs
        .readFileSync(path.join(PKG, "test", "inspect.allow"), "utf8")
        .split("\n")
        .filter((line) => line !== "" && !line.startsWith("#"));
      expect([...found].sort()).toEqual(allowed);
    },
    LONG,
  );
});
