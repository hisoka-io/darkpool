// Writes the folder a page serves for the browser prover: the prover's two builds, its worker, and for every circuit a
// wallet proves the witness calculator, the verifying key and the key bundle, with manifest.json naming the SHA-256
// and size of each. Every input is first checked against packages/circuits-circom/keys/manifest.json, so the folder
// follows the keys: run it again after a new setup.
//
// Usage: node scripts/browser-site.mjs <out dir> [--uncompressed] [--circuits a,b,...]
//        node scripts/browser-site.mjs --check <dir>
//   --uncompressed  bundles with uncompressed points: about 1.8 times the bytes, loaded several times faster
//   --circuits      the circuits and their download order; the user circuits of src/browser/manifest.ts unless set
//   --check         writes nothing: fails unless every file <dir>/manifest.json pins is there with its SHA-256 and
//                   size and every script under <dir> is pinned. For a page's build, on the folder it is about to serve.
// Env, to write a folder:
//   PROVER_PKG   the folder packages/circuits-circom/prover-wasm/scripts/build.sh wrote
//   BUNDLE_TOOL  the howl-prover-bundle binary (cargo build --release --features tools --bin howl-prover-bundle)
//   HOWL_CIRCUITS_DIR  the circuits package, packages/circuits-circom unless set
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  cpSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

const USAGE =
  "usage: node scripts/browser-site.mjs <out dir> [--uncompressed] [--circuits a,b,...] | --check <dir>";
const { values: flags, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    uncompressed: { type: "boolean", default: false },
    circuits: { type: "string" },
    check: { type: "boolean", default: false },
  },
});
if (positionals.length !== 1) throw new Error(USAGE);
const out = resolve(positionals[0]);
const here = dirname(fileURLToPath(import.meta.url));
// The bundler the wallets package pins for its own browser check.
const esbuild = createRequire(join(here, "../../wallets/package.json"))(
  "esbuild",
);
const [manifestModule] = esbuild.buildSync({
  entryPoints: [join(here, "../src/browser/manifest.ts")],
  bundle: true,
  format: "esm",
  target: "es2022",
  logLevel: "warning",
  write: false,
}).outputFiles;
const {
  PROVER_MANIFEST_FORMAT,
  USER_CIRCUITS,
  circuitFiles,
  parseProverManifest,
  scriptFiles,
} = await import(
  `data:text/javascript;base64,${Buffer.from(manifestModule.contents).toString("base64")}`
);

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** Every file under `dir`, as paths from `out`. */
const filesUnder = (dir) =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory()
      ? filesUnder(join(dir, entry.name))
      : [relative(out, join(dir, entry.name))],
  );

if (flags.check) {
  const manifest = parseProverManifest(
    JSON.parse(readFileSync(join(out, "manifest.json"), "utf8")),
  );
  const scripts = scriptFiles(manifest);
  const pins = [
    ...scripts,
    manifest.threads.wasm,
    manifest.single.wasm,
    ...manifest.circuits.flatMap(circuitFiles),
  ];
  for (const pin of pins) {
    let bytes;
    try {
      bytes = readFileSync(join(out, pin.path));
    } catch {
      throw new Error(`${out}: ${pin.path} is pinned and is not there`);
    }
    if (bytes.length !== pin.bytes || sha256(bytes) !== pin.sha256)
      throw new Error(
        `${out}: ${pin.path} has sha256 ${sha256(bytes)} and ${bytes.length} bytes, manifest.json pins ${pin.sha256} and ${pin.bytes}`,
      );
  }
  const pinnedScripts = new Set(scripts.map((file) => file.path));
  const loose = filesUnder(out).filter(
    (path) => path.endsWith(".js") && !pinnedScripts.has(path),
  );
  if (loose.length > 0)
    throw new Error(
      `${out}: manifest.json pins no ${loose.join(", ")}: a script the page would serve unchecked`,
    );
  console.log(
    `${out}: ${pins.length} files match manifest.json, ${scripts.length} of them scripts`,
  );
  process.exit(0);
}

const need = (name) => {
  const value = process.env[name];
  if (!value)
    throw new Error(`set ${name}; the header of this file says to what`);
  return value;
};
const circuitsDir = resolve(
  process.env.HOWL_CIRCUITS_DIR ?? join(here, "../../circuits-circom"),
);
const pkg = resolve(need("PROVER_PKG"));
const bundleTool = need("BUNDLE_TOOL");
const names = flags.circuits?.split(",") ?? USER_CIRCUITS;
const keys = JSON.parse(
  readFileSync(join(circuitsDir, "keys/manifest.json"), "utf8"),
).circuits;

/** The path of one of a circuit's files, once it has the SHA-256 the key manifest records. */
function checked(circuit, kind) {
  const entry = keys[circuit]?.files?.[kind];
  if (entry === undefined)
    throw new Error(`keys/manifest.json has no ${kind} for ${circuit}`);
  const file = resolve(circuitsDir, entry.path);
  const got = sha256(readFileSync(file));
  if (got !== entry.sha256)
    throw new Error(
      `${entry.path} has sha256 ${got}, keys/manifest.json names ${entry.sha256}: build the circuits and run their setup again`,
    );
  return file;
}

const sizes = {};
function pinned(path) {
  const bytes = readFileSync(join(out, path));
  sizes[path] = {
    bytes: bytes.length,
    gzip: gzipSync(bytes, { level: 9 }).length,
    brotli: brotliCompressSync(bytes, {
      params: {
        [constants.BROTLI_PARAM_QUALITY]: 11,
        [constants.BROTLI_PARAM_LGWIN]: 24,
        [constants.BROTLI_PARAM_SIZE_HINT]: bytes.length,
      },
    }).length,
  };
  return { path, sha256: sha256(bytes), bytes: bytes.length };
}

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "keys"), { recursive: true });
for (const build of ["threads", "single"])
  cpSync(join(pkg, build), join(out, build), { recursive: true });
for (const notice of ["LICENSE", "NOTICE"])
  copyFileSync(join(pkg, notice), join(out, notice));
esbuild.buildSync({
  entryPoints: [join(here, "../src/browser/worker.ts")],
  bundle: true,
  minify: true,
  format: "esm",
  target: "es2022",
  logLevel: "warning",
  outfile: join(out, "prover-worker.js"),
});

const circuits = names.map((name) => {
  const entry = keys[name];
  if (entry === undefined)
    throw new Error(`keys/manifest.json has no circuit ${name}`);
  copyFileSync(checked(name, "wasm"), join(out, `keys/${name}.wasm`));
  copyFileSync(checked(name, "vk"), join(out, `keys/${name}.vk`));
  const said = JSON.parse(
    execFileSync(bundleTool, [
      "write",
      checked(name, "r1cs"),
      checked(name, "pk"),
      join(out, `keys/${name}.bundle`),
      ...(flags.uncompressed ? ["--uncompressed"] : []),
    ]),
  );
  if (said.public_words !== entry.publicWords)
    throw new Error(
      `${name}: the bundle has ${said.public_words} public words, keys/manifest.json names ${entry.publicWords}`,
    );
  const bundle = pinned(`keys/${name}.bundle`);
  if (bundle.sha256 !== said.sha256)
    throw new Error(
      `${name}: the bundle on disk is not the one the tool wrote`,
    );
  return {
    name,
    publicWords: entry.publicWords,
    constraints: said.constraints,
    calculator: pinned(`keys/${name}.wasm`),
    vk: pinned(`keys/${name}.vk`),
    bundle,
  };
});

const build = (name) => ({
  script: pinned(`${name}/prover.js`),
  helpers: filesUnder(join(out, name))
    .filter((path) => path.endsWith(".js") && path !== `${name}/prover.js`)
    .sort()
    .map(pinned),
  wasm: pinned(`${name}/prover_bg.wasm`),
});
const manifest = {
  format: PROVER_MANIFEST_FORMAT,
  points: flags.uncompressed ? "uncompressed" : "compressed",
  worker: pinned("prover-worker.js"),
  threads: build("threads"),
  single: build("single"),
  circuits,
};
writeFileSync(
  join(out, "manifest.json"),
  `${JSON.stringify(manifest, null, 2)}\n`,
);
writeFileSync(join(out, "sizes.json"), `${JSON.stringify(sizes, null, 2)}\n`);
const total = (kind) =>
  Object.values(sizes).reduce((sum, size) => sum + size[kind], 0);
console.log(
  `${out}: ${circuits.length} circuits, ${manifest.points} points, ${total("bytes")} bytes (${total("gzip")} gzip, ${total("brotli")} brotli)`,
);
