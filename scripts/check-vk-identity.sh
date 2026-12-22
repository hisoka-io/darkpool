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
#   - key points: the verifying key is read back out of every committed verifier. Its serialization must hash to the
#     recorded key hash, no point of it may be the identity, no two input points may share an x, and the prover's
#     generator run on it must write the committed source again, so an edited point or line shows without any key file;
#   - keys: where every file the manifest records for a circuit is on this machine (key files are never committed), the
#     setup's own --check regenerates the verifier from the key and compares every byte.
# A Groth16 setup is random, so a key cannot be derived again from its circuit: the manifest is that link's record.
#
# Usage: scripts/check-vk-identity.sh [--json OUT]
#   --json  also write every key hash to OUT
# Environment: CIRCOM names the circom binary and HOWL_CIRCOM_PROVER the prover (default: circom and
#   howl-circom-prover in packages/circuits-circom/.tools), CAST foundry's cast (default: on PATH).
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
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done
for f in "$MANIFEST" "$CIRCUITS/circuits.json" "$CIRCUITS/scripts/build.mjs"; do
  [ -f "$f" ] || die "required file missing: ${f#"$ROOT"/}"
done
command -v node >/dev/null || die "node not found on PATH"
PROVER="${HOWL_CIRCOM_PROVER:-$CIRCUITS/.tools/howl-circom-prover}"
[ -x "$PROVER" ] || die "no prover binary at $PROVER: build packages/circuits-circom/prover or set HOWL_CIRCOM_PROVER"
CAST="${CAST:-cast}"
command -v "$CAST" >/dev/null || die "foundry's cast not found (set CAST)"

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

const [root, fresh, prover, cast, jsonOut] = process.argv.slice(2);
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

const FP = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
const tool = (command, args) => {
  const r = spawnSync(command, args, { encoding: "utf8" });
  if (r.status === 0) return r.stdout.trim();
  console.error(`check-vk-identity: ${command} ${args[0]}: ${(r.stderr || String(r.error)).trim()}`);
  process.exit(2);
};
/** A base field element as the prover serializes it: 48 bytes, big-endian. */
const fp = (word64) => word64.slice(32);
const negated = (word64) => fp((FP - BigInt(`0x${word64}`)).toString(16).padStart(128, "0"));

/** The verifying key a verifier source inlines, in the order its assembly stores the points. */
function inlinedKey(source, words) {
  const elements = [];
  const stored = [...source.matchAll(/mstore\(add\(add\([^\n]*?\), 0x[0-9a-f]+\), 0x([0-9a-f]{64})\)/g)].map((m) => m[1]);
  for (let i = 0; i < stored.length; i += 2) elements.push(`${stored[i]}${stored[i + 1]}`);
  const g1 = () => elements.splice(0, 2);
  const g2 = () => elements.splice(0, 4);
  if (elements.length !== 2 * (words + 1) + 2 + 3 * 4) return null;
  const inputs = Array.from({ length: words }, g1);
  const ic = [g1(), ...inputs];
  return { ic, alpha: g1(), negBeta: g2(), negGamma: g2(), negDelta: g2() };
}

/** Its keccak256 as the prover writes the key: G2 with c1 before c0, the points themselves and not their negations. */
function keyHash(k) {
  const g1 = ([x, y]) => fp(x) + fp(y);
  const g2 = ([x0, x1, y0, y1]) => fp(x1) + fp(x0) + negated(y1) + negated(y0);
  const count = Buffer.alloc(8);
  count.writeBigUInt64LE(BigInt(k.ic.length));
  const bytes = [g1(k.alpha), ...[k.negBeta, k.negGamma, k.negDelta].map(g2), count.toString("hex"), ...k.ic.map(g1)];
  return tool(cast, ["keccak", `0x${bytes.join("")}`]);
}

/** The committed source without the two lines a setup script adds to the generator's output. */
const asGenerated = (source) =>
  source
    .replace(/(pragma solidity [^\n]*\n)\n\/\/ TEST [^\n]*\n/, "$1")
    .replace(/ {4}uint256 constant VK_HASH = 0x[0-9a-f]{64};\n/, "");

function checkInlinedKey(c, key, shown, source) {
  const k = inlinedKey(source, key.publicWords);
  if (k === null) return drift(`${shown} does not inline a key with ${key.publicWords + 1} input points`);
  same(`${shown} keccak256 of the inlined key`, keyHash(k), key.vkHash);
  const zero = (p) => p.every((w) => /^0+$/.test(w));
  for (const [name, p] of Object.entries({ alpha: k.alpha, beta: k.negBeta, gamma: k.negGamma, delta: k.negDelta }))
    if (zero(p)) drift(`${shown}: ${name} is the identity, so a proof of any statement can be made`);
  if (k.ic.some(zero)) drift(`${shown}: an input point is the identity, so its word is not bound`);
  if (new Set(k.ic.map(([x]) => x)).size !== k.ic.length) drift(`${shown}: two input points share an x`);
  const provenance = only(source, /Key provenance: ([^\n]*)\.\n/g);
  const vk = path.join(fresh, `${c.name}.inlined-vk.json`);
  const sol = path.join(fresh, `${c.name}.sol`);
  writeFileSync(
    vk,
    JSON.stringify({
      ...{ format: "howl-groth16-vk-v1", curve: "BLS12-381", n_public: key.publicWords, provenance },
      ...{ alpha_g1: k.alpha.join(""), neg_beta_g2: k.negBeta.join(""), neg_gamma_g2: k.negGamma.join("") },
      ...{ neg_delta_g2: k.negDelta.join(""), ic: k.ic.map((p) => p.join("")) },
    }),
  );
  tool(prover, ["verifier", vk, key.contract, sol]);
  if (readFileSync(sol, "utf8") !== asGenerated(source))
    drift(`${shown} is not what the generator writes for the key it inlines`);
}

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
  checkInlinedKey(c, key, shown, source);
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
  `VK identity check passed: ${circuits.length} constraint systems match the key manifest, ${circuits.length} verifiers match it and the key they inline, ${regenerated} also regenerated from key files on this machine.`,
);
EOF
node "$WORK/check.mjs" "$ROOT" "$WORK/build" "$PROVER" "$CAST" "$JSON_OUT"
