import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";

// Every Poseidon2 call in the circuits, by arity and domain tag. Two sites of one arity hash into one space, so
// a preimage valid for one may be replayed as the other unless a tag word separates them. The registry pins
// which arities are shared today and by whom; a new site that joins a shared arity, or a tag reused across two
// purposes, fails here until it is reviewed and registered.

const CIRCUITS = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../circuits",
);
const SCAN_ROOTS = ["shared", "standard", "multisig", "kage"];
const SKIP_FILES = new Set([
  "tests.nr",
  "mutation_tests.nr",
  "poseidon2_arity.nr",
]);

interface Site {
  where: string;
  arity: number;
  /** Position and name of the domain-tag word (an UPPER_CASE global), or null when the preimage has none. */
  tag: { at: number; name: string } | null;
}

// `file#fn` -> purpose. A purpose may appear at several sites (the same hash computed in two places).
const REGISTRY: Record<
  string,
  { purpose: string; arity: number; tag: string | null }
> = {
  "shared/src/common/dem.nr#dem_keystream": {
    purpose: "dem keystream",
    arity: 3,
    tag: "1:ENC_DOMAIN",
  },
  "shared/src/common/kem.nr#wrap_cek": {
    purpose: "cek wrap pad",
    arity: 1,
    tag: null,
  },
  "shared/src/common/kem.nr#unwrap_cek": {
    purpose: "cek wrap pad",
    arity: 1,
    tag: null,
  },
  "shared/src/common/note.nr#leaf": {
    purpose: "note leaf",
    arity: 8,
    tag: null,
  },
  "shared/src/common/note_nullifier.nr#psi": {
    purpose: "psi",
    arity: 2,
    tag: "1:PSI_DOMAIN",
  },
  "shared/src/common/note_nullifier.nr#nullifier": {
    purpose: "nullifier",
    arity: 2,
    tag: null,
  },
  "shared/src/common/owner.nr#pubkey_owner": {
    purpose: "owner",
    arity: 2,
    tag: null,
  },
  "shared/src/lib.nr#lean_imt_inclusion_proof": {
    purpose: "tree node",
    arity: 3,
    tag: null,
  },
  "shared/src/multisig/frost.nr#verify_frost_spend": {
    purpose: "frost challenge",
    arity: 6,
    tag: "0:SCHNORR_DOMAIN",
  },
  "shared/src/multisig/frost.nr#msg_withdraw": {
    purpose: "frost withdraw message",
    arity: 8,
    tag: "0:ACTION_WITHDRAW",
  },
  "shared/src/multisig/frost.nr#msg_transfer": {
    purpose: "frost transfer message",
    arity: 7,
    tag: "0:ACTION_TRANSFER",
  },
  "shared/src/multisig/frost.nr#msg_split": {
    purpose: "frost split message",
    arity: 6,
    tag: "0:ACTION_SPLIT",
  },
  "shared/src/multisig/frost.nr#msg_join": {
    purpose: "frost join message",
    arity: 6,
    tag: "0:ACTION_JOIN",
  },
  "standard/public_claim/src/main.nr#main": {
    purpose: "public memo id",
    arity: 6,
    tag: null,
  },
  "kage/swap_intent/src/main.nr#psi_of": {
    purpose: "psi",
    arity: 2,
    tag: "1:PSI_DOMAIN",
  },
  "multisig/withdraw_multisig/src/main.nr#gpk_owner": {
    purpose: "owner",
    arity: 2,
    tag: null,
  },
  "multisig/transfer_multisig/src/main.nr#gpk_owner": {
    purpose: "owner",
    arity: 2,
    tag: null,
  },
  "multisig/split_multisig/src/main.nr#gpk_owner": {
    purpose: "owner",
    arity: 2,
    tag: null,
  },
  "multisig/join_multisig/src/main.nr#gpk_owner": {
    purpose: "owner",
    arity: 2,
    tag: null,
  },
};

// Arities that more than one purpose hashes into, with at least one untagged member. Each is safe today for a
// reason outside the hash (owner and nullifier preimages never meet in one check; the leaf's first word is the
// circuit-asserted note version 1, far from any 254-bit tag), and the format bump that adds first-slot tags
// shrinks this list. Changing it is a reviewed decision, never a way to get back to green.
const KNOWN_SHARED_ARITIES: Record<number, string[]> = {
  2: ["nullifier", "owner", "psi"],
  3: ["dem keystream", "tree node"],
  6: [
    "frost challenge",
    "frost join message",
    "frost split message",
    "public memo id",
  ],
  8: ["frost withdraw message", "note leaf"],
};

function nrFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    if (entry === "target" || entry === "vendor" || entry === "tests") continue;
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) nrFiles(path, out);
    else if (entry.endsWith(".nr") && !SKIP_FILES.has(entry)) out.push(path);
  }
  return out;
}

function closing(src: string, open: number, o: string, c: string): number {
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    if (src[i] === o) depth++;
    else if (src[i] === c && --depth === 0) return i;
  }
  throw new Error(`unbalanced ${o} at ${open}`);
}

function topLevelSplit(body: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) depth--;
    else if (ch === "," && depth === 0) {
      parts.push(body.slice(start, i).trim());
      start = i + 1;
    }
  }
  const last = body.slice(start).trim();
  if (last.length > 0) parts.push(last);
  return parts;
}

function scan(): Site[] {
  const sites: Site[] = [];
  for (const file of SCAN_ROOTS.flatMap((r) => nrFiles(join(CIRCUITS, r)))) {
    const src = readFileSync(file, "utf8");
    const fns = [
      ...src.matchAll(
        /(#\[test[^\]]*\]\s*)?(?:pub\s+)?(?:unconstrained\s+)?fn\s+(\w+)/g,
      ),
    ];
    for (const m of src.matchAll(/Poseidon2::hash\(/g)) {
      const at = m.index ?? 0;
      const owner = fns.filter((f) => (f.index ?? 0) < at).pop();
      if (owner === undefined || owner[1] !== undefined) continue;
      const open = at + m[0].length - 1;
      const args = topLevelSplit(
        src.slice(open + 1, closing(src, open, "(", ")")),
      );
      const elems = topLevelSplit(
        args[0].replace(/^\[/, "").replace(/\]$/, ""),
      );
      const arity = Number(args[1]);
      expect(
        elems.length,
        `${relative(CIRCUITS, file)}: array length vs arity`,
      ).toBe(arity);
      const tagAt = elems.findIndex((e) => /^[A-Z][A-Z0-9_]*$/.test(e));
      sites.push({
        where: `${relative(CIRCUITS, file)}#${owner[2]}`,
        arity,
        tag: tagAt < 0 ? null : { at: tagAt, name: elems[tagAt] },
      });
    }
  }
  return sites;
}

describe("Poseidon2 site registry (circuits)", () => {
  const sites = scan();

  it("every circuit Poseidon2 site is registered with its arity and tag, and every entry still exists", () => {
    for (const s of sites) {
      const entry = REGISTRY[s.where];
      expect(entry, `unregistered Poseidon2 site ${s.where}`).toBeDefined();
      expect(s.arity, `${s.where} arity`).toBe(entry.arity);
      expect(s.tag ? `${s.tag.at}:${s.tag.name}` : null, `${s.where} tag`).toBe(
        entry.tag,
      );
    }
    const seen = new Set(sites.map((s) => s.where));
    for (const where of Object.keys(REGISTRY))
      expect(seen.has(where), `${where} no longer hashes`).toBe(true);
    expect(sites.length).toBe(Object.keys(REGISTRY).length);
  });

  it("no tag word serves two purposes, and tag values are pairwise distinct", () => {
    const byTag = new Map<string, Set<string>>();
    for (const e of Object.values(REGISTRY)) {
      if (e.tag === null) continue;
      const key = `${e.arity}/${e.tag}`;
      byTag.set(key, (byTag.get(key) ?? new Set()).add(e.purpose));
    }
    for (const [key, purposes] of byTag)
      expect([...purposes], `tag ${key}`).toHaveLength(1);

    const domains = readFileSync(
      join(CIRCUITS, "shared/src/common/domains.nr"),
      "utf8",
    );
    const values = new Map<string, bigint>();
    for (const m of domains.matchAll(
      /pub global (\w+): Field =\s*(0x[0-9a-f]+);/g,
    ))
      values.set(m[1], BigInt(m[2]));
    const names = new Set(
      Object.values(REGISTRY).flatMap((e) =>
        e.tag ? [e.tag.split(":")[1]] : [],
      ),
    );
    for (const n of names)
      expect(values.has(n), `${n} defined in domains.nr`).toBe(true);
    const tagValues = [...names].map((n) => values.get(n));
    expect(new Set(tagValues).size).toBe(names.size);
  });

  it("the arities shared by more than one purpose are exactly the known set", () => {
    const byArity = new Map<number, Set<string>>();
    let untagged = new Set<number>();
    for (const e of Object.values(REGISTRY)) {
      byArity.set(e.arity, (byArity.get(e.arity) ?? new Set()).add(e.purpose));
      if (e.tag === null) untagged = untagged.add(e.arity);
    }
    const shared: Record<number, string[]> = {};
    for (const [arity, purposes] of byArity)
      if (purposes.size > 1 && untagged.has(arity))
        shared[arity] = [...purposes].sort();
    expect(shared).toEqual(KNOWN_SHARED_ARITIES);
  });
});
