import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { vkProblems } from "../scripts/lib.mjs";

const PKG = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

interface Entry {
  name: string;
  main: string;
  publicWords: number;
  constraintCeiling: number;
  test?: boolean;
  verifiers?: unknown;
}
const TOY: Entry = {
  name: "toy_hash",
  main: "test/toy/toy_hash.circom",
  publicWords: 3,
  constraintCeiling: 32,
  test: true,
};
const BUS: Entry = {
  name: "bus_input",
  main: "test/witness/bus_input.circom",
  publicWords: 1,
  constraintCeiling: 4,
  test: true,
};

interface KeyManifest {
  circuits: Record<
    string,
    { publicWords: number; constraints: number; vkHash: string }
  >;
}

let root: string;
let at: (...p: string[]) => string;

function circuits(...entries: Entry[]): void {
  writeFileSync(at("circuits.json"), JSON.stringify({ circuits: entries }));
}

function script(
  name: string,
  args: string[],
  env: Record<string, string> = {},
  dir = PKG,
): { code: number | null; out: string } {
  const r = spawnSync(
    process.execPath,
    [
      path.join(dir, "scripts", name),
      "--circuits",
      at("circuits.json"),
      ...args,
    ],
    { encoding: "utf8", env: { ...process.env, ...env } },
  );
  return { code: r.status, out: `${r.stdout}${r.stderr}` };
}
const build = (...args: string[]) =>
  script("build.mjs", ["--out", at("build"), ...args]);
const folders = () => [
  "--build",
  at("build"),
  "--keys",
  at("keys"),
  "--out-verifiers",
  at("sol"),
];
const setup = (...args: string[]) =>
  script("setup-dev.mjs", [...folders(), ...args]);

const keyManifest = (): KeyManifest =>
  JSON.parse(readFileSync(at("keys", "manifest.json"), "utf8")) as KeyManifest;

beforeAll(() => {
  root = mkdtempSync(path.join(tmpdir(), "howl-scripts-test-"));
  at = (...p) => path.join(root, ...p);
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

describe("build.mjs", () => {
  beforeEach(() => circuits(TOY));

  it("runs when it is started through a symlinked package folder", () => {
    symlinkSync(PKG, at("link"));
    const r = script("build.mjs", ["--out", at("build")], {}, at("link"));
    expect(r.out).toMatch(/^toy_hash .* ok$/m);
    expect(r.code).toBe(0);
  });

  it.each([
    ["a ceiling below its constraints", { constraintCeiling: 9 }],
    ["another public word count", { publicWords: 2 }],
  ])("refuses a circuit with %s and leaves no build of it", (_, change) => {
    expect(build().code).toBe(0);
    expect(existsSync(at("build", "toy_hash", "toy_hash.r1cs"))).toBe(true);
    circuits({ ...TOY, ...change });
    const r = build();
    expect(r.out).toMatch(/REFUSED/);
    expect(r.code).toBe(1);
    expect(existsSync(at("build", "toy_hash"))).toBe(false);
  });

  it("refuses a compiler of another version", () => {
    writeFileSync(at("circom"), "#!/bin/sh\necho circom compiler 2.2.1\n");
    chmodSync(at("circom"), 0o755);
    const r = script("build.mjs", ["--out", at("build")], {
      CIRCOM: at("circom"),
    });
    expect(r.out).toMatch(/pinned to circom compiler 2\.2\.3/);
    expect(r.code).toBe(1);
  });
});

describe("build.mjs under a compiler whose clock stepped back", () => {
  const real = process.env.CIRCOM ?? path.join(PKG, ".tools", "circom");
  const panic =
    "called `Result::unwrap()` on an `Err` value: SystemTimeError(1ms)";

  it.each([
    ["compiles again after one panic", 1, panic, 0, 2],
    ["refuses the circuit after two", 2, panic, 1, 2],
    ["does not repeat another failure", 1, "error[T3001]: planted", 1, 1],
  ])("%s", (_, failures, message, code, runs) => {
    circuits(TOY);
    const count = at("clock-runs");
    rmSync(count, { force: true });
    writeFileSync(
      at("clock-circom"),
      `#!/bin/sh
[ "$1" = --version ] && exec '${real}' --version
echo x >> '${count}'
[ "$(wc -l < '${count}')" -gt ${failures} ] && exec '${real}' "$@"
echo '${message}' >&2
exit 101
`,
      { mode: 0o755 },
    );
    const r = script("build.mjs", ["--out", at("build")], {
      CIRCOM: at("clock-circom"),
    });
    expect(r.code, r.out).toBe(code);
    expect(readFileSync(count, "utf8").split("\n").length - 1).toBe(runs);
    expect(existsSync(at("build", "toy_hash"))).toBe(code === 0);
  });
});

describe("setup-dev.mjs", () => {
  beforeAll(() => {
    circuits(TOY, BUS);
    expect(build().code).toBe(0);
  });

  beforeEach(() => {
    circuits(TOY);
    for (const d of ["keys", "sol"])
      rmSync(at(d), { recursive: true, force: true });
  });

  it("records what it measured and passes its own check", () => {
    expect(setup().code).toBe(0);
    expect(keyManifest().circuits.toy_hash).toMatchObject({
      publicWords: 3,
      constraints: 10,
    });
    expect(readdirSync(at("keys")).sort()).toEqual([
      "manifest.json",
      "toy_hash",
    ]);
    const r = setup("--check");
    expect(r.out).toMatch(/1 circuits match/);
    expect(r.code).toBe(0);
  });

  it.each([
    ["public word count", { publicWords: 2 }, /3 public words/],
    ["ceiling", { constraintCeiling: 5 }, /exceed the ceiling 5/],
  ])(
    "makes no key when the r1cs breaks the declared %s",
    (_, change, reason) => {
      circuits({ ...TOY, ...change });
      const r = setup();
      expect(r.out).toMatch(reason);
      expect(r.code).toBe(1);
      expect(existsSync(at("keys", "manifest.json"))).toBe(false);
      expect(existsSync(at("sol", "ToyHashVerifier.sol"))).toBe(false);
    },
  );

  it("check refuses a word count edited in circuits.json and the key manifest alike", () => {
    expect(setup().code).toBe(0);
    const doc = keyManifest();
    doc.circuits.toy_hash.publicWords = 4;
    writeFileSync(at("keys", "manifest.json"), JSON.stringify(doc));
    circuits({ ...TOY, publicWords: 4 });
    const r = setup("--check");
    expect(r.out).toMatch(/3 public words/);
    expect(r.code).toBe(1);
  });

  it("refuses a verifier folder in circuits.json that is not a path", () => {
    circuits({ ...TOY, verifiers: 5 });
    const r = setup("--check");
    expect(r.out).toMatch(/verifiers must be a folder path/);
    expect(r.code).toBe(1);
  });

  it("check refuses a key whose circuit has outgrown its ceiling", () => {
    expect(setup().code).toBe(0);
    circuits({ ...TOY, constraintCeiling: 9 });
    const r = setup("--check");
    expect(r.out).toMatch(/10 constraints exceed the ceiling 9/);
    expect(r.code).toBe(1);
  });

  it("check refuses a key manifest whose measured counts differ from the r1cs", () => {
    expect(setup().code).toBe(0);
    const doc = keyManifest();
    doc.circuits.toy_hash.constraints = 11;
    writeFileSync(at("keys", "manifest.json"), JSON.stringify(doc));
    const r = setup("--check");
    expect(r.out).toMatch(/10 constraints, the key manifest 11/);
    expect(r.code).toBe(1);
  });

  it("check refuses a missing manifest, a circuit without a key, and leftovers of a dropped circuit", () => {
    const missing = setup("--check");
    expect(missing.out).toMatch(/manifest\.json does not exist/);
    expect(missing.code).toBe(1);

    expect(setup().code).toBe(0);
    circuits(TOY, BUS);
    const unkeyed = setup("--check");
    expect(unkeyed.out).toMatch(/bus_input: not in the key manifest/);
    expect(unkeyed.code).toBe(1);

    expect(setup("--only", "bus_input").code).toBe(0);
    circuits(TOY);
    const leftover = setup("--check");
    expect(leftover.out).toMatch(/bus_input: in the key manifest/);
    expect(leftover.out).toMatch(/BusInputVerifier\.sol: generated for/);
    expect(leftover.code).toBe(1);
  });

  it("check refuses an edited verifier, key or hash", () => {
    expect(setup().code).toBe(0);
    for (const [file, from, to] of [
      [at("sol", "ToyHashVerifier.sol"), /VK_HASH = 0x./, "VK_HASH = 0xg"],
      [at("keys", "manifest.json"), /"vkHash": "0x./, '"vkHash": "0xg'],
    ] as const) {
      const good = readFileSync(file, "utf8");
      const bad = good.replace(from, to);
      expect(bad).not.toBe(good);
      writeFileSync(file, bad);
      expect(setup("--check").code).toBe(1);
      writeFileSync(file, good);
    }
    const pk = at("keys", "toy_hash", "pk.bin");
    const good = readFileSync(pk);
    const bad = Buffer.from(good);
    bad[bad.length - 1] ^= 1;
    writeFileSync(pk, bad);
    expect(setup("--check").code).toBe(1);
    writeFileSync(pk, good);
    expect(setup("--check").code).toBe(0);
  });

  it("keeps the old key when it is not forced, or when a program it needs is missing", () => {
    expect(setup().code).toBe(0);
    const vk = () => readFileSync(at("keys", "toy_hash", "vk.bin"));
    const before = vk();

    const unforced = setup();
    expect(unforced.out).toMatch(/pass --force/);
    expect(unforced.code).toBe(1);
    for (const [name, missing] of [
      ["CAST", "/nonexistent/cast"],
      ["HOWL_CIRCOM_PROVER", "/bin/true"],
    ]) {
      const r = script("setup-dev.mjs", [...folders(), "--force"], {
        [name]: missing,
      });
      expect(r.out).toMatch(/cannot run/);
      expect(r.code).toBe(1);
    }
    expect(vk().equals(before)).toBe(true);
    expect(setup("--check").code).toBe(0);

    expect(setup("--force").code).toBe(0);
    expect(vk().equals(before)).toBe(false);
    expect(setup("--check").code).toBe(0);
  });

  it("puts no test circuit where keys and contracts ship", () => {
    const contracts = path.join(PKG, "../evm-contracts/contracts/verifiers");
    for (const args of [
      ["--keys", path.join(PKG, "keys"), "--out-verifiers", at("sol")],
      ["--keys", at("keys"), "--out-verifiers", contracts],
    ]) {
      const r = script("setup-dev.mjs", ["--build", at("build"), ...args]);
      expect(r.out).toMatch(/a test circuit gets no key in/);
      expect(r.code).toBe(1);
    }
    mkdirSync(at("keys"), { recursive: true });
    expect(readdirSync(at("keys"))).toEqual([]);
    expect(existsSync(path.join(contracts, "ToyHashVerifier.sol"))).toBe(false);
  });

  it("refuses a verifying key that leaves a public word unbound", () => {
    const vk = {
      neg_gamma_g2: "01",
      neg_delta_g2: "02",
      n_public: 3,
      ic: ["0a", "0b", "0c", "0d"],
    };
    expect(vkProblems(TOY, vk)).toEqual([]);
    for (const bad of [
      { ...vk, neg_delta_g2: "01" },
      { ...vk, n_public: 2 },
      { ...vk, ic: ["0a", "00", "0c", "0d"] },
      { ...vk, ic: ["0a", "0b", "0b", "0d"] },
    ])
      expect(vkProblems(TOY, bad)).toHaveLength(1);
  });
});
