import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { stringToFr } from "../crypto/fields";
import { ENC_DOMAIN, PSI_DOMAIN } from "../crypto/constants";

// Every KDF purpose label in production code, with what it derives from and whether it takes an index.
// `Kdf.derive` collapses index 0 onto the unindexed form, so one label used both ways would make index 0 of
// one key family equal to the other key: each label has exactly one arity.
const REGISTRY: Record<string, { from: string; indexed: boolean }> = {
  "hisoka.mnemonic": { from: "BIP-39 seed", indexed: false },
  "hisoka.root": { from: "setup signature", indexed: false },
  "hisoka.view": { from: "sk_root", indexed: false },
  "hisoka.pss.state": { from: "sk_root", indexed: false },
  "hisoka.selfSpend": { from: "sk_view", indexed: false },
  "hisoka.inKey": { from: "sk_view", indexed: true },
  "hisoka.selfEph": { from: "sk_view", indexed: true },
  "hisoka.pubIn": { from: "sk_view", indexed: true },
  "hisoka.msView": { from: "sk_view, salted by gpk and roll", indexed: true },
  "hisoka.msInKey": { from: "group view key v", indexed: true },
  "hisoka.msSelfEph": { from: "group view key v", indexed: true },
};

// Labels no production key may use again: a stale vector or an old wallet could still derive under them.
const RETIRED = ["hisoka.spend"];

const PACKAGES = join(dirname(fileURLToPath(import.meta.url)), "../../..");

function productionSources(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    if (entry === "node_modules" || entry === "dist" || entry === "__tests__")
      continue;
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) productionSources(path, out);
    else if (entry.endsWith(".ts") && !entry.endsWith(".test.ts"))
      out.push(path);
  }
  return out;
}

/** Top-level comma split of the argument list that starts right after `open`. */
function callArgs(src: string, open: number): string[] {
  const args: string[] = [];
  let depth = 0;
  let start = open;
  for (let i = open; i < src.length; i++) {
    const c = src[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") {
      if (depth === 0) {
        args.push(src.slice(start, i).trim());
        return args.filter((a) => a.length > 0);
      }
      depth--;
    } else if (c === "," && depth === 0) {
      args.push(src.slice(start, i).trim());
      start = i + 1;
    }
  }
  throw new Error(`unterminated call at offset ${open}`);
}

interface CallSite {
  file: string;
  label: string;
  indexed: boolean;
}

function kdfCallSites(): CallSite[] {
  const sites: CallSite[] = [];
  const srcDirs = readdirSync(PACKAGES)
    .map((p) => join(PACKAGES, p, "src"))
    .filter((p) => {
      try {
        return statSync(p).isDirectory();
      } catch {
        return false;
      }
    });
  for (const file of srcDirs.flatMap((d) => productionSources(d))) {
    const src = readFileSync(file, "utf8");
    const consts = new Map<string, string>();
    for (const m of src.matchAll(/const\s+([A-Z_][A-Z0-9_]*)\s*=\s*"([^"]*)"/g))
      consts.set(m[1], m[2]);
    for (const m of src.matchAll(/Kdf\.derive\(/g)) {
      const args = callArgs(src, (m.index ?? 0) + m[0].length);
      const rawLabel = args[0];
      const literal = /^"([^"]*)"$/.exec(rawLabel);
      const label = literal ? literal[1] : consts.get(rawLabel);
      if (label === undefined)
        throw new Error(
          `${relative(PACKAGES, file)}: Kdf.derive label ${rawLabel} is neither a literal nor a const in the file`,
        );
      sites.push({
        file: relative(PACKAGES, file),
        label,
        indexed: args.length === 3,
      });
    }
  }
  return sites;
}

describe("KDF label registry", () => {
  const sites = kdfCallSites();

  it("finds the production call sites", () => {
    expect(sites.length).toBeGreaterThanOrEqual(Object.keys(REGISTRY).length);
  });

  it("every Kdf.derive call site uses a registered label at its registered arity", () => {
    for (const s of sites) {
      const entry = REGISTRY[s.label];
      expect(entry, `${s.file}: unregistered label ${s.label}`).toBeDefined();
      expect(s.indexed, `${s.file}: ${s.label} arity`).toBe(entry.indexed);
    }
  });

  it("every registered label is still derived somewhere", () => {
    const used = new Set(sites.map((s) => s.label));
    for (const label of Object.keys(REGISTRY))
      expect(used.has(label), `${label} has no call site`).toBe(true);
  });

  it("no label is derived both with and without an index", () => {
    const arities = new Map<string, Set<boolean>>();
    for (const s of sites) {
      const set = arities.get(s.label) ?? new Set<boolean>();
      set.add(s.indexed);
      arities.set(s.label, set);
    }
    for (const [label, set] of arities)
      expect(set.size, `${label} is used both ways`).toBe(1);
  });

  // Every other string hashed through stringToFr; the genesis domain is keccak-derived and lives elsewhere.
  const NON_KDF_STRING_DOMAINS = ["hisoka.tss.pedersen.h"];

  it("label tags are pairwise distinct and distinct from the note-format and other string domains", async () => {
    const labels = Object.keys(REGISTRY);
    const tags = await Promise.all(
      [...labels, ...NON_KDF_STRING_DOMAINS].map((l) => stringToFr(l)),
    );
    const all = [...tags.map((t) => t.toBigInt()), ENC_DOMAIN, PSI_DOMAIN];
    expect(new Set(all).size).toBe(
      labels.length + NON_KDF_STRING_DOMAINS.length + 2,
    );
  });

  it("retired labels are neither registered nor used by production code", () => {
    for (const r of RETIRED) {
      expect(REGISTRY[r], r).toBeUndefined();
      expect(
        sites.filter((s) => s.label === r).map((s) => s.file),
        r,
      ).toEqual([]);
    }
  });
});
