// Collects what the page downloads into <site> and writes site/manifest.json: sha256 of each file, its size, and its
// size under gzip -9 and brotli -q 11.
// Usage: node bench/prepare.mjs <site>; paths come from the environment (bench/run.sh sets them).
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";
import { withdrawInput } from "./withdraw-input.mjs";

const site = resolve(process.argv[2] ?? "");
if (process.argv.length !== 3)
  throw new Error("usage: node bench/prepare.mjs <site>");
const need = (name) =>
  process.env[name] ??
  (() => {
    throw new Error(`set ${name}`);
  })();
const loader = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../../prover/src/circom/witness.ts",
);
const circuit = join(need("CIRCUIT"));

mkdirSync(site, { recursive: true });
const bundles = {};
for (const [name, flags] of [
  ["compressed", []],
  ["uncompressed", ["--uncompressed"]],
]) {
  const out = join(site, `withdraw.${name}.bundle`);
  const said = execFileSync(need("BUNDLE_TOOL"), [
    "write",
    join(circuit, "withdraw.r1cs"),
    join(circuit, "pk.bin"),
    out,
    ...flags,
  ]);
  bundles[name] = JSON.parse(said);
}
execFileSync(need("ESBUILD"), [
  loader,
  "--bundle",
  "--minify",
  "--format=esm",
  `--outfile=${join(site, "witness.js")}`,
]);
copyFileSync(
  join(circuit, "withdraw_js/withdraw.wasm"),
  join(site, "withdraw.wasm"),
);
const vector = JSON.parse(readFileSync(need("VECTOR"), "utf8"));
writeFileSync(join(site, "input.json"), JSON.stringify(withdrawInput(vector)));
writeFileSync(
  join(site, "public.json"),
  JSON.stringify(
    vector.public.map((w) => BigInt(w).toString(16).padStart(64, "0")),
  ),
);

const files = {};
for (const name of [
  "withdraw.compressed.bundle",
  "withdraw.uncompressed.bundle",
  "withdraw.wasm",
  "witness.js",
  "pkg/threads/prover_bg.wasm",
  "pkg/threads/prover.js",
  "pkg/single/prover_bg.wasm",
  "pkg/single/prover.js",
]) {
  const bytes = readFileSync(join(site, name));
  files[name] = {
    sha256: createHash("sha256").update(bytes).digest("hex"),
    bytes: bytes.length,
    gzip_bytes: gzipSync(bytes, { level: 9 }).length,
    brotli_bytes: brotliCompressSync(bytes, {
      params: {
        [constants.BROTLI_PARAM_QUALITY]: 11,
        [constants.BROTLI_PARAM_LGWIN]: 24,
        [constants.BROTLI_PARAM_SIZE_HINT]: bytes.length,
      },
    }).length,
  };
}
const r1cs = createHash("sha256")
  .update(readFileSync(join(circuit, "withdraw.r1cs")))
  .digest("hex");
const manifest = {
  circuit: "withdraw",
  r1cs_sha256: r1cs,
  vector: vector.circuit + "/" + vector.owner + "-" + vector.seed,
  files,
  bundles,
};
writeFileSync(
  join(site, "manifest.json"),
  `${JSON.stringify(manifest, null, 2)}\n`,
);
console.log(JSON.stringify(manifest, null, 2));
