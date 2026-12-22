// Builds one page per import the guide names, with the bundler settings it names (`howl`) and nothing else.
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import { howl } from "../browser-check/vite.config.js";
import { claim, finish } from "./kit.mjs";

const root = join(fileURLToPath(new URL(".", import.meta.url)), ".imports");
const lines = {
  "the stand-in":
    'import { FakeWallet } from "@hisoka/wallet-runtime/fake"; console.log(FakeWallet);',
  "the page's side":
    'import { openPageWallet } from "@hisoka/wallet-runtime/page"; console.log(openPageWallet);',
  "the wallet":
    'import { serveWallet } from "@hisoka/wallet-runtime/browser"; console.log(serveWallet);',
  "the prover":
    'import { BrowserProver } from "@hisoka/prover/browser"; console.log(BrowserProver);',
};
try {
  for (const [name, line] of Object.entries(lines)) {
    mkdirSync(root, { recursive: true });
    writeFileSync(
      join(root, "index.html"),
      '<script type="module" src="/line.js"></script>',
    );
    writeFileSync(join(root, "line.js"), line);
    const said = await build({
      ...howl,
      configFile: false,
      root,
      logLevel: "silent",
      build: { target: "esnext", outDir: "out", emptyOutDir: true },
    }).then(
      () => null,
      (err) =>
        err.message.split("\n").find((l) => /resolve/.test(l)) ??
        err.message.slice(0, 200),
    );
    claim(
      `${name} builds with the documented settings`,
      said === null,
      said ?? undefined,
    );
  }
} finally {
  rmSync(root, { recursive: true, force: true });
}
finish();
