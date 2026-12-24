import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { Server, bytes, siteManifest } from "./fixtures/browserSite.js";

const SCRIPT = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../scripts/browser-site.mjs",
);
const made: string[] = [];

/** A served folder on disk with its manifest. */
function folder(): string {
  const dir = mkdtempSync(join(tmpdir(), "howl-prover-site-"));
  made.push(dir);
  const server = new Server();
  const manifest = siteManifest(server, ["deposit", "withdraw"]);
  for (const [path, body] of server.files) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), body);
  }
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest));
  return dir;
}

/** What the check of `dir` prints, or the error it ends with. */
function check(dir: string): string {
  try {
    return execFileSync(process.execPath, [SCRIPT, "--check", dir], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    return `failed: ${(err as { stderr: string }).stderr}`;
  }
}

describe("the check of a served prover folder", () => {
  afterEach(() => {
    for (const dir of made.splice(0))
      rmSync(dir, { recursive: true, force: true });
  });

  it("passes a folder whose files are the pinned ones", () => {
    expect(check(folder())).toMatch(
      /13 files match manifest\.json, 5 of them scripts/,
    );
  });

  it.each<[string, string]>([
    ["the worker", "prover-worker.js"],
    ["a build's script", "single/prover.js"],
    ["a script the threaded build loads itself", "threads/helper.js"],
    ["a prover wasm", "threads/prover_bg.wasm"],
    ["a key file", "keys/withdraw.bundle"],
  ])("fails when %s is not the pinned file", (_what: string, path: string) => {
    const dir = folder();
    const served = readFileSync(join(dir, path));
    writeFileSync(join(dir, path), bytes("other code"));
    expect(check(dir)).toMatch(/^failed: /);
    expect(check(dir)).toContain(`${path} has sha256`);
    served[0] ^= 1;
    writeFileSync(join(dir, path), served);
    expect(check(dir)).toContain(`${path} has sha256`);
  });

  it("fails when a pinned file is not there", () => {
    const dir = folder();
    rmSync(join(dir, "threads/helper.js"));
    expect(check(dir)).toMatch(
      /^failed: [^]*threads\/helper\.js is pinned and is not there/,
    );
  });

  it("fails when the folder holds a script the manifest does not pin", () => {
    const dir = folder();
    mkdirSync(join(dir, "threads/snippets"), { recursive: true });
    writeFileSync(join(dir, "threads/snippets/extra.js"), bytes("code"));
    expect(check(dir)).toMatch(
      /^failed: [^]*pins no threads\/snippets\/extra\.js/,
    );
  });
});
