#!/usr/bin/env bash
# Fails when a committed verifier is not the one generated for its circuit. The key manifest
# packages/circuits-circom/keys/manifest.json ties them together: the sha256 of the constraint system each key was made
# for, the hash of the key, and the sha256 of the verifier generated from it.
#   - circuits: the manifest covers exactly the circuits of circuits.json that are not marked test, with the same public
#     word counts;
#   - constraint systems: every circuit is compiled afresh with the pinned circom, and its r1cs must have the recorded
#     sha256;
#   - verifiers: every committed verifier must have the recorded sha256, declare the recorded key hash and check the
#     circuit's word count, and contracts/verifiers must hold nothing the manifest does not name;
#   - keys: where every file the manifest records for a circuit is on this machine (key files are never committed), the
#     setup's own --check regenerates the verifier from the key and compares every byte.
# A Groth16 setup is random, so a key cannot be derived again from its circuit: the manifest is that link's record.
#
# Usage: scripts/check-vk-identity.sh [--json OUT]
#   --json  also write every key hash to OUT
# Environment: CIRCOM names the circom binary (default: packages/circuits-circom/.tools/circom).
# Exit: 0 identical, 1 drift, 2 usage or toolchain error.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIRCUITS="$ROOT/packages/circuits-circom"
MANIFEST="$CIRCUITS/keys/manifest.json"
JSON_OUT=""

die() { echo "check-vk-identity: $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --json) JSON_OUT="$(realpath -m "${2:?--json needs a path}")"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done
for f in "$MANIFEST" "$CIRCUITS/circuits.json" "$CIRCUITS/scripts/build.mjs"; do
  [ -f "$f" ] || die "required file missing: ${f#"$ROOT"/}"
done
command -v node >/dev/null || die "node not found on PATH"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mapfile -t NAMES < <(node -e '
  const { circuits } = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  for (const c of circuits) if (!c.test) console.log(c.name);' "$CIRCUITS/circuits.json")
[ "${#NAMES[@]}" -gt 0 ] || die "circuits.json lists no circuit that is not marked test"
if ! node "$CIRCUITS/scripts/build.mjs" --only "$(IFS=,; echo "${NAMES[*]}")" --out "$WORK/build" > "$WORK/build.log" 2>&1; then
  cat "$WORK/build.log" >&2
  die "the circuits do not build"
fi

cat > "$WORK/check.mjs" <<'EOF'
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";

const [root, fresh, jsonOut] = process.argv.slice(2);
const pkg = path.join(root, "packages/circuits-circom");
const verifiersDir = path.join(root, "packages/evm-contracts/contracts/verifiers");
const SETUP = { "howl-circom-dev-keys-v1": "setup-dev.mjs", "howl-circom-ceremony-keys-v1": "setup.mjs" };

const read = (f) => JSON.parse(readFileSync(f, "utf8"));
const sha256 = (f) => createHash("sha256").update(readFileSync(f)).digest("hex");
const only = (source, re) => {
  const found = [...source.matchAll(re)];
  return found.length === 1 ? found[0][1] : `${found.length} declarations`;
};

const manifest = read(path.join(pkg, "keys/manifest.json"));
const circuits = read(path.join(pkg, "circuits.json")).circuits.filter((c) => !c.test);
let drifts = 0;
const drift = (text) => {
  drifts++;
  console.log(`DRIFT: ${text}`);
};
const same = (what, got, want) => {
  if (got !== want) drift(`${what} is ${got}, the key manifest records ${want}`);
};

for (const name of Object.keys(manifest.circuits))
  if (!circuits.some((c) => c.name === name)) drift(`the key manifest names ${name}, circuits.json does not`);

const byDir = new Map();
const named = new Set();
const hashes = {};
for (const c of circuits) {
  const key = manifest.circuits[c.name];
  if (key === undefined) {
    drift(`circuit ${c.name} has no key in the manifest`);
    continue;
  }
  const before = drifts;
  hashes[c.name] = key.vkHash;
  same(`${c.name} public words`, c.publicWords, key.publicWords);
  const stem = path.basename(c.main, ".circom");
  same(`${c.name} r1cs, compiled afresh,`, sha256(path.join(fresh, c.name, `${stem}.r1cs`)), key.files.r1cs.sha256);
  const file = path.resolve(pkg, key.files.verifier.path);
  const shown = path.relative(root, file);
  named.add(file);
  if (!existsSync(file)) {
    drift(`${shown} is missing`);
    continue;
  }
  const source = readFileSync(file, "utf8");
  same(`${shown} sha256`, sha256(file), key.files.verifier.sha256);
  same(`${shown} VK_HASH`, only(source, /\buint256 constant VK_HASH = (0x[0-9a-fA-F]{64});/g), key.vkHash);
  same(`${shown} N_PUBLIC`, only(source, /\buint256 internal constant N_PUBLIC = (\d+);/g), String(key.publicWords));
  same(`${shown} contract`, only(source, /^contract (\w+) \{$/gm), key.contract);
  const held = Object.values(key.files).every((f) => existsSync(path.resolve(pkg, f.path)));
  if (held) byDir.set(path.dirname(file), [...(byDir.get(path.dirname(file)) ?? []), c.name]);
  console.log(
    `${c.name.padEnd(18)} ${key.vkHash} ${drifts === before ? "ok" : "DRIFT"} (${key.contract}, key ${held ? "on this machine" : "not on this machine"})`,
  );
}
for (const f of readdirSync(verifiersDir))
  if (!named.has(path.join(verifiersDir, f)))
    drift(`packages/evm-contracts/contracts/verifiers/${f} is not a verifier the key manifest names`);

if (byDir.size > 0) {
  const script = SETUP[manifest.format];
  if (script === undefined) {
    console.error(`check-vk-identity: key manifest format ${manifest.format} is unknown`);
    process.exit(2);
  }
  for (const [dir, names] of byDir) {
    const r = spawnSync(
      process.execPath,
      [
        path.join(pkg, "scripts", script),
        ...["--check", "--only", names.join(",")],
        ...["--keys", path.join(pkg, "keys"), "--out-verifiers", dir],
      ],
      { encoding: "utf8" },
    );
    if (r.status !== 0) drift(`${script} --check: ${(r.stderr || r.stdout || String(r.error)).trim()}`);
  }
}
if (jsonOut) writeFileSync(jsonOut, `${JSON.stringify(hashes, null, 2)}\n`);
if (drifts > 0) {
  console.log("VK identity check FAILED: a circuit, its key or its verifier differs from the key manifest.");
  process.exit(1);
}
const regenerated = [...byDir.values()].flat().length;
console.log(
  `VK identity check passed: ${circuits.length} constraint systems and verifiers match the key manifest, ${regenerated} verifiers regenerated from keys on this machine.`,
);
EOF
node "$WORK/check.mjs" "$ROOT" "$WORK/build" "$JSON_OUT"
