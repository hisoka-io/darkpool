// Bundles `@hisoka/wallet-runtime/browser` for a browser target, so a Node-only import creeping into the client fails
// here and not in a page. Needs a build first (`pnpm build`); no browser. The aliases and the injected globals below are
// the ones a worker's bundler needs. The page's own entries take none of them: `page` and `fake` have to bundle bare and
// without the note code, which would crash a page that has no shims and weigh it down.
//
// Run: node scripts/browser-bundle.mjs
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const PKG = join(dirname(fileURLToPath(import.meta.url)), "..");
const SHIMS = join(PKG, "../wallets/browser-shims");
const { build } = createRequire(join(PKG, "../wallets/package.json"))(
  "esbuild",
);

const result = await build({
  entryPoints: [join(PKG, "dist/browser.js")],
  bundle: true,
  platform: "browser",
  format: "esm",
  write: false,
  minify: true,
  metafile: true,
  logLevel: "silent",
  alias: { util: join(SHIMS, "util.js"), tty: join(SHIMS, "tty.js") },
  inject: [join(SHIMS, "globals.js")],
}).catch((err) => {
  for (const e of err.errors ?? [err])
    console.error(
      `browser-bundle: ${e.text ?? e.message}${e.location ? ` (${e.location.file}:${e.location.line})` : ""}`,
    );
  process.exit(1);
});
const [out] = Object.values(result.metafile.outputs);
if (!out.exports.includes("HowlClient")) {
  console.error("browser-bundle: the bundle does not export HowlClient");
  process.exit(1);
}
console.log(
  `browser-bundle: OK, ${Object.keys(result.metafile.inputs).length} modules, ${(out.bytes / 1e6).toFixed(1)} MB minified`,
);

const HEAVY = /node_modules\/@aztec|packages\/(wallets|adaptors|prover)\//;
for (const entry of ["page", "fake"]) {
  const bare = await build({
    entryPoints: [join(PKG, `dist/${entry}.js`)],
    bundle: true,
    platform: "browser",
    format: "esm",
    write: false,
    minify: true,
    metafile: true,
    logLevel: "silent",
  }).catch((err) => ({ failed: err.errors?.[0]?.text ?? err.message }));
  const heavy = Object.keys(bare.metafile?.inputs ?? {}).find((i) =>
    HEAVY.test(i),
  );
  if (bare.failed !== undefined || heavy !== undefined) {
    console.error(
      `browser-bundle: the ${entry} entry ${heavy === undefined ? `does not bundle bare: ${bare.failed}` : `pulls in ${heavy}`}`,
    );
    process.exit(1);
  }
  const [{ bytes }] = Object.values(bare.metafile.outputs);
  console.log(
    `browser-bundle: ${entry} OK bare, ${(bytes / 1e6).toFixed(2)} MB minified`,
  );
}
