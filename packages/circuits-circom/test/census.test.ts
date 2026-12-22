// SPDX-License-Identifier: Apache-2.0
// Package-wide text guards: where hints and the subgroup tag may appear, and one ceiling per circuit.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { CIRCUITS, PKG } from "./harness";

const HINTS: { [file: string]: number } = {
  "lib/field.circom": 4,
  "lib/jubjub.circom": 14,
  "lib/tree.circom": 2,
};
const TAG_SOURCES = [
  "lib/jubjub.circom: signal output {subgroup} out[2];",
  "lib/spend.circom: signal output {subgroup} ak_sub[2];",
];
type Listed = {
  name: string;
  publicWords: number;
  constraintCeiling: number;
  test?: boolean;
};
const TAGGED_INPUT = /^signal input \{subgroup\} \w+\[2\];$/;
const CORE_USES = [
  "lib/mint.circom: MintLeaf: checks.note <== note; checks.rule <== RULED * rule; core <== MintCore()(note);",
  "lib/mint.circom: MintPartial: checks.note <== note; checks.rule <== 0; component partial = MintCore(); partial.note <== note;",
];

function sources(root: string): Map<string, string> {
  const found = new Map<string, string>();
  const walk = (dir: string): void => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      const name = path.relative(root, full).split(path.sep).join("/");
      if (e.isDirectory()) {
        if (name !== "lib/gen") walk(full);
      } else if (e.name.endsWith(".circom")) {
        found.set(name, fs.readFileSync(full, "utf8"));
      }
    }
  };
  walk(root);
  return found;
}

/** Number of `<--` in every file that holds one. */
function hints(root: string): { [file: string]: number } {
  const counts: { [file: string]: number } = {};
  for (const [name, text] of sources(root)) {
    const n = text.split("<--").length - 1;
    if (n > 0) counts[name] = n;
  }
  return counts;
}

/** Every line that names the subgroup tag and is not a tagged input, as "<file>: <line>". */
function tagSources(root: string): string[] {
  const lines: string[] = [];
  for (const [name, text] of sources(root)) {
    for (const line of text.split("\n")) {
      if (!line.includes("subgroup}")) continue;
      if (!TAGGED_INPUT.test(line.trim()))
        lines.push(`${name}: ${line.trim()}`);
    }
  }
  return lines.sort();
}

/**
 * Every template that instantiates MintCore, as "<file>: <template>: <lines>": the note and the rule it gives its
 * MintChecks, and the lines that create MintCore and feed it.
 */
function coreUses(root: string): string[] {
  const uses: string[] = [];
  for (const [name, text] of sources(root)) {
    for (const body of text.split(/^template /m).slice(1)) {
      const template = body.slice(0, body.indexOf("("));
      if (template === "MintCore" || !/\bMintCore\(/.test(body)) continue;
      const named = [
        ...body.matchAll(/component (\w+) = Mint(?:Core|Checks)\(/g),
      ].map((m) => m[1]);
      const wired = body
        .split("\n")
        .map((line) => line.trim())
        .filter(
          (line) =>
            line.includes("MintCore(") ||
            named.some((c) =>
              new RegExp(`^${c}\\.(note|rule)\\b.* <== `).test(line),
            ),
        );
      uses.push(`${name}: ${template}: ${wired.join(" ")}`);
    }
  }
  return uses.sort();
}

describe("census of the circuit sources", () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "census-"));
  afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

  function planted(name: string, file: string, find: string, replace: string) {
    const root = path.join(scratch, name);
    fs.cpSync(CIRCUITS, root, { recursive: true });
    const text = fs.readFileSync(path.join(root, file), "utf8");
    expect(text.split(find).length - 1).toBe(1);
    fs.writeFileSync(path.join(root, file), text.replace(find, replace));
    return root;
  }

  it("reads every library file, entry template and main", () => {
    const names = [...sources(CIRCUITS).keys()];
    expect(names.filter((n) => n.startsWith("lib/")).length).toBe(12);
    expect(names.filter((n) => n.startsWith("main/")).length).toBe(12);
    expect(names.filter((n) => !n.includes("/")).length).toBe(12);
    expect(names.some((n) => n.startsWith("lib/gen"))).toBe(false);
  });

  it("finds hints only in the field, curve and tree files, at their pinned counts", () => {
    expect(hints(CIRCUITS)).toEqual(HINTS);
  });

  it("notices a wire of an entry template or of the library turned into a hint", () => {
    const entry = planted(
      "entry",
      "withdraw.circom",
      "opened.shared_x <== key.shared_x;",
      "opened.shared_x <-- key.shared_x;",
    );
    expect(hints(entry)).toEqual({ ...HINTS, "withdraw.circom": 1 });
    const lib = planted(
      "lib",
      "lib/tree.circom",
      "left[i] <== cur[i]",
      "left[i] <-- cur[i]",
    );
    expect(hints(lib)).toEqual({ ...HINTS, "lib/tree.circom": 3 });
  });

  it("sets the subgroup tag in SubgroupPoint and Authorize only", () => {
    expect(tagSources(CIRCUITS)).toEqual(TAG_SOURCES);
  });

  it("notices a second template that sets the tag, and a tagged signal that is not an input", () => {
    const template = planted(
      "tag_template",
      "lib/note.circom",
      "template Psi() {",
      "template TagOnly() {\n    signal input p[2];\n    signal output {subgroup} out[2];\n    out <== p;\n}\n\ntemplate Psi() {",
    );
    expect(tagSources(template)).toEqual(
      [
        ...TAG_SOURCES,
        "lib/note.circom: signal output {subgroup} out[2];",
      ].sort(),
    );
    const signal = planted(
      "tag_signal",
      "withdraw.circom",
      "component key = InputKey();",
      "signal {subgroup} free[2];\n    component key = InputKey();",
    );
    expect(tagSources(signal)).toEqual(
      [...TAG_SOURCES, "withdraw.circom: signal {subgroup} free[2];"].sort(),
    );
  });

  it("uses MintCore only behind MintChecks of the same note under rule 0, in MintLeaf and MintPartial", () => {
    expect(coreUses(CIRCUITS)).toEqual(CORE_USES);
    expect(sources(CIRCUITS).get("lib/mint.circom")).toContain(
      "core <== MintCore()(note);\n        rule === 0;",
    );
  });

  it("notices a third use of MintCore, one whose MintChecks takes another rule word, and one fed another note", () => {
    const third = planted(
      "core_third",
      "lib/spend.circom",
      "signal core <== NoteCore()(note);",
      "signal core <== MintCore()(note);",
    );
    expect(coreUses(third)).toEqual(
      [
        ...CORE_USES,
        "lib/spend.circom: OpenInput: signal core <== MintCore()(note);",
      ].sort(),
    );
    const ruled = planted(
      "core_ruled",
      "lib/mint.circom",
      "checks.rule <== 0;",
      "checks.rule <== note[3];",
    );
    expect(coreUses(ruled)).toEqual([
      CORE_USES[0],
      CORE_USES[1].replace("checks.rule <== 0;", "checks.rule <== note[3];"),
    ]);
    const other = planted(
      "core_other_note",
      "lib/mint.circom",
      "partial.note <== note;",
      "partial.note <== other;",
    );
    expect(coreUses(other)).toEqual([
      CORE_USES[0],
      CORE_USES[1].replace("partial.note <== note;", "partial.note <== other;"),
    ]);
  });

  it("keeps every circuit, at its ceiling with its public words, inside the domain of its proving key", () => {
    const { circuits }: { circuits: Listed[] } = JSON.parse(
      fs.readFileSync(path.join(PKG, "circuits.json"), "utf8"),
    );
    const keys: { circuits: { [name: string]: { phase1: string } } } =
      JSON.parse(
        fs.readFileSync(path.join(PKG, "keys", "manifest.json"), "utf8"),
      );
    const shipped = circuits.filter((c) => c.test !== true);
    expect(shipped.map((c) => c.name).sort()).toEqual(
      Object.keys(keys.circuits).sort(),
    );
    const domain = (c: Listed) =>
      `phase1radix2m${Math.ceil(Math.log2(c.constraintCeiling + c.publicWords + 1))}`;
    expect(shipped.map((c) => [c.name, domain(c)])).toEqual(
      shipped.map((c) => [c.name, keys.circuits[c.name].phase1]),
    );
  });

  it("keeps one ceiling per circuit: test/budgets equals circuits.json", () => {
    const listed: Listed[] = JSON.parse(
      fs.readFileSync(path.join(PKG, "circuits.json"), "utf8"),
    ).circuits;
    const shipped = listed.filter((c) => c.test !== true);
    expect(shipped.length).toBe(12);
    for (const c of shipped) {
      const budget: { templates: { ceiling?: number }[] } = JSON.parse(
        fs.readFileSync(
          path.join(PKG, "test", "budgets", `${c.name}.json`),
          "utf8",
        ),
      );
      expect([c.name, budget.templates[0].ceiling]).toEqual([
        c.name,
        c.constraintCeiling,
      ]);
    }
  });
});
