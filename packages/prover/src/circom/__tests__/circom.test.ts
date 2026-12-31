import { execFileSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { CircomProverError, CircomWitnessError } from "../errors.js";
import {
  defaultProverPath,
  prove,
  verify,
  type Groth16Proof,
  type Hex,
} from "../groth16.js";
import {
  BLS12_381_R,
  CircomWitnessCalculator,
  flattenCircomInput,
  type CircomInput,
} from "../witness.js";

const CIRCUITS = fileURLToPath(
  new URL("../../../../circuits-circom", import.meta.url),
);
const circom = process.env.CIRCOM ?? path.join(CIRCUITS, ".tools", "circom");
const build = (name: string) => path.join(scratch, "build", name);

// Independent model of test/toy/toy_round.circom: round constants, x^5 S-box, 3x3 mix, first two lanes out.
const RC = [1n, 2n, 3n];
const MIX = [
  [2n, 1n, 1n],
  [1n, 2n, 1n],
  [1n, 1n, 3n],
];
const mod = (x: bigint) => ((x % BLS12_381_R) + BLS12_381_R) % BLS12_381_R;
function toyDigest(domain: bigint, secret: [bigint, bigint]): [bigint, bigint] {
  const s = [domain, ...secret].map((x, i) => {
    const y = mod(x + RC[i]);
    return mod(mod(y * y) * mod(y * y) * y);
  });
  const out = MIX.map((row) =>
    mod(row.reduce((acc, k, j) => acc + k * s[j], 0n)),
  );
  return [out[0], out[1]];
}
const word = (v: bigint): Hex => `0x${v.toString(16).padStart(64, "0")}`;

/** Runs circom's own generate_witness.js (test oracle only) from the build folder. */
function oracleWtns(name: string, input: unknown, scratch: string): Buffer {
  const dir = build(name);
  const inFile = path.join(scratch, `${name}.input.json`);
  const outFile = path.join(scratch, `${name}.oracle.wtns`);
  writeFileSync(inFile, JSON.stringify(input));
  execFileSync(
    process.execPath,
    [
      `${name}_js/generate_witness.js`,
      `${name}_js/${name}.wasm`,
      inFile,
      outFile,
    ],
    { cwd: dir },
  );
  return readFileSync(outFile);
}

const loadCalculator = (name: string) =>
  CircomWitnessCalculator.load(
    readFileSync(path.join(build(name), `${name}_js`, `${name}.wasm`)),
  );

let scratch: string;

beforeAll(() => {
  scratch = mkdtempSync(path.join(tmpdir(), "howl-circom-test-"));
  execFileSync(
    process.execPath,
    [
      "scripts/build.mjs",
      "--only",
      "toy_hash,bus_input",
      "--out",
      path.join(scratch, "build"),
    ],
    { cwd: CIRCUITS },
  );
  execFileSync(defaultProverPath(), [
    "setup",
    path.join(build("toy_hash"), "toy_hash.r1cs"),
    path.join(scratch, "pk.bin"),
    path.join(scratch, "vk.bin"),
  ]);
});

afterAll(() => rmSync(scratch, { recursive: true, force: true }));

it("retains only public witness values and wipes its fresh resident Wasm memory", async () => {
  const calculator = await loadCalculator("toy_hash");
  const fixture = { domain: 3n, secret: [1n, 2n] };
  const standard = await calculator.calculate(fixture);
  const instantiate = WebAssembly.instantiate;
  let memory: WebAssembly.Memory | undefined;
  const track = vi.spyOn(WebAssembly, "instantiate").mockImplementation((async (
    module: WebAssembly.Module,
    imports?: WebAssembly.Imports,
  ) => {
    const result = await instantiate(module, imports);
    memory = result.exports.memory as WebAssembly.Memory;
    return result;
  }) as typeof instantiate);
  try {
    const resident = await calculator.calculateForProof(fixture, 1);
    expect(resident.wtns).toEqual(standard.wtns);
    expect(resident.values).toEqual(standard.values.slice(0, 2));
    expect(memory).toBeDefined();
    expect(new Uint8Array(memory!.buffer).some((byte) => byte !== 0)).toBe(
      false,
    );
    await expect(
      calculator.calculateForProof({ domain: 3n }, 1),
    ).rejects.toThrow();
    expect(new Uint8Array(memory!.buffer).some((byte) => byte !== 0)).toBe(
      false,
    );
  } finally {
    track.mockRestore();
  }
});

describe("flattenCircomInput", () => {
  it("names buses with dots, bus arrays with indices, and keeps number arrays whole", () => {
    const flat = flattenCircomInput({
      p: { x: 1n, y: 2 },
      ps: [
        { x: "3", y: "0x4" },
        { x: 5n, y: 6n },
      ],
      m: [
        [7n, 8n],
        [9n, 10n],
      ],
      a: 11n,
    });
    expect(flat.map((s) => [s.name, s.values])).toEqual([
      ["p.x", [1n]],
      ["p.y", [2n]],
      ["ps[0].x", [3n]],
      ["ps[0].y", [4n]],
      ["ps[1].x", [5n]],
      ["ps[1].y", [6n]],
      ["m", [7n, 8n, 9n, 10n]],
      ["a", [11n]],
    ]);
  });

  it("refuses values outside [0, r) and loose strings", () => {
    const bad: CircomInput[] = [
      { a: BLS12_381_R },
      { a: -1n },
      { a: "-1" },
      { a: "1e3" },
      { a: "01" },
      { a: "" },
      { a: 1.5 },
    ];
    for (const input of bad)
      expect(() => flattenCircomInput(input)).toThrow(CircomWitnessError);
  });

  it("refuses arrays that are mixed, ragged or have holes", () => {
    const hole = [11n, 0n, 13n];
    delete hole[1];
    for (const [a, why] of [
      [[1n, { x: 1n }], /mixes/],
      [[[1n, 2n], [3n]], /differ in shape/],
      [
        [
          [[1n], [2n]],
          [
            [3n, 4n],
            [5n, 6n],
          ],
        ],
        /differ in shape/,
      ],
      [hole, /element is missing/],
      [[[11n], hole], /element is missing/],
    ] as const)
      expect(() => flattenCircomInput({ a } as CircomInput)).toThrow(why);
  });

  it("refuses a field name that spells a path", () => {
    for (const name of ["p.x", "a[0]", ""])
      expect(() => flattenCircomInput({ p: { x: 1n }, [name]: 2n })).toThrow(
        /circom identifier/,
      );
  });
});

/** Runs `body` while every calculator instance has some of its exports replaced. */
async function withExports<T>(
  patch: (real: WebAssembly.Exports) => Record<string, unknown>,
  body: () => Promise<T>,
): Promise<T> {
  const instantiate = WebAssembly.instantiate;
  const spy = vi.spyOn(WebAssembly, "instantiate");
  spy.mockImplementation((async (
    module: WebAssembly.Module,
    imports: WebAssembly.Imports,
  ) => {
    const { exports } = await instantiate(module, imports);
    return { exports: { ...exports, ...patch(exports) } };
  }) as unknown as typeof WebAssembly.instantiate);
  try {
    return await body();
  } finally {
    spy.mockRestore();
  }
}
const call = (x: WebAssembly.Exports, name: string, ...args: number[]) =>
  (x[name] as (...a: number[]) => number)(...args);

describe("CircomWitnessCalculator", () => {
  const kind = (p: Promise<unknown>) =>
    p.then(
      () => "resolved",
      (e: unknown) => (e as CircomWitnessError).kind,
    );

  it("writes the same .wtns as circom's generate_witness.js, byte for byte (toy)", async () => {
    const input = { domain: "7", secret: ["11", "13"] };
    const w = await (await loadCalculator("toy_hash")).calculate(input);
    expect(
      Buffer.from(w.wtns).equals(oracleWtns("toy_hash", input, scratch)),
    ).toBe(true);
    expect(w.values.slice(0, 4)).toEqual([
      1n,
      ...toyDigest(7n, [11n, 13n]),
      7n,
    ]);
  });

  it("writes the same .wtns as the oracle for nested buses and arrays", async () => {
    const input = {
      p: { x: "2", y: "3" },
      ps: [
        { x: "5", y: "7" },
        { x: "11", y: "13" },
      ],
      m: [
        ["17", "19"],
        ["23", "29"],
      ],
      a: "31",
    };
    const w = await (await loadCalculator("bus_input")).calculate(input);
    expect(
      Buffer.from(w.wtns).equals(oracleWtns("bus_input", input, scratch)),
    ).toBe(true);
    const lin =
      23n + 2n * 19n + 3n * 5n + 5n * 3n + 7n * 11n + 11n * 17n + 13n * 29n;
    expect(w.values[1]).toBe(2n * 13n * lin + 31n);
  });

  it("fails at witness time with circom's template and line on an input that breaks a constraint", async () => {
    const src = readFileSync(
      path.join(CIRCUITS, "test/toy/toy_round.circom"),
      "utf8",
    ).split("\n");
    const line =
      src.findIndex((l) => l.includes("secretInv * secret[0] === 1")) + 1;
    expect(line).toBeGreaterThan(0);
    const calc = await loadCalculator("toy_hash");
    const err = await calc
      .calculate({ domain: 7n, secret: [0n, 13n] })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CircomWitnessError);
    expect((err as CircomWitnessError).kind).toBe("assert-failed");
    expect((err as CircomWitnessError).message).toMatch(
      new RegExp(`template ToyHash_\\d+ line: ${line}\\b`),
    );
  });

  it("refuses an unknown signal, a wrong length and a missing input", async () => {
    const calc = await loadCalculator("toy_hash");
    expect(
      await kind(calc.calculate({ domain: 7n, secret: [1n, 2n], extra: 1n })),
    ).toBe("unknown-signal");
    expect(
      await kind(calc.calculate({ domain: 7n, secret: [1n, 2n, 3n] })),
    ).toBe("wrong-length");
    expect(await kind(calc.calculate({ secret: [1n, 2n] }))).toBe(
      "missing-inputs",
    );
  });

  it("calls a name unknown whatever word the calculator returns as its size", async () => {
    const calc = await loadCalculator("toy_hash");
    for (const domain of [1n, 3n, 1n << 96n, BLS12_381_R - 1n])
      expect(
        await kind(calc.calculate({ domain, secret: [domain, 2n], extra: 1n })),
      ).toBe("unknown-signal");
    for (const size of [-1, 0, 1, 4])
      expect(
        await withExports(
          (real) => ({
            getInputSignalSize: (hi: number, lo: number) => {
              const known = call(real, "getInputSignalSize", hi, lo);
              return known > 0 ? known : size;
            },
          }),
          () =>
            kind(calc.calculate({ extra: 1n, domain: 7n, secret: [1n, 2n] })),
        ),
      ).toBe("unknown-signal");
  });

  it("refuses a circuit compiled for another prime", async () => {
    execFileSync(circom, [
      path.join(CIRCUITS, "test/toy/toy_hash.circom"),
      "--prime",
      "bn128",
      "--wasm",
      "-o",
      scratch,
    ]);
    const wasm = readFileSync(path.join(scratch, "toy_hash_js/toy_hash.wasm"));
    await expect(CircomWitnessCalculator.load(wasm)).rejects.toThrow(
      /compiled for prime 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;/,
    );
  });

  it("refuses bytes that are no witness calculator, and one of another circom generation", async () => {
    const emptyModule = Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0);
    await expect(CircomWitnessCalculator.load(emptyModule)).rejects.toThrow(
      /no export getVersion/,
    );
    await expect(
      CircomWitnessCalculator.load(Uint8Array.of(1, 2, 3)),
    ).rejects.toThrow(/does not compile/);
    await withExports(
      () => ({ getVersion: () => 1 }),
      () =>
        expect(loadCalculator("toy_hash")).rejects.toThrow(
          /from circom 1\.2\.3; this loader reads circom 2/,
        ),
    );
  });

  it("refuses a witness that is not reduced or does not start with 1", async () => {
    const calc = await loadCalculator("toy_hash");
    const input = { domain: 7n, secret: [11n, 13n] };
    await withExports(
      () => ({ readSharedRWMemory: () => -1 }),
      () =>
        expect(calc.calculate(input)).rejects.toThrow(
          /witness value 0 is not reduced/,
        ),
    );
    await withExports(
      (real) => ({
        getWitness: (i: number) => call(real, "getWitness", i === 0 ? 1 : i),
      }),
      () =>
        expect(calc.calculate(input)).rejects.toThrow(
          /witness value 0 is not 1/,
        ),
    );
  });
});

describe("Groth16 through the Rust prover", () => {
  let proof: Groth16Proof;
  const vk = () => path.join(scratch, "vk.bin");

  beforeAll(async () => {
    const w = await (
      await loadCalculator("toy_hash")
    ).calculate({ domain: 7n, secret: [11n, 13n] });
    proof = await prove({
      r1cs: path.join(build("toy_hash"), "toy_hash.r1cs"),
      wtns: w.wtns,
      pk: path.join(scratch, "pk.bin"),
    });
  });

  it("returns 512 proof bytes and the public words in witness order, and the proof verifies", async () => {
    expect(proof.proof).toMatch(/^0x[0-9a-f]{1024}$/);
    expect(proof.publicInputs).toEqual(
      [...toyDigest(7n, [11n, 13n]), 7n].map(word),
    );
    expect(await verify({ vk: vk(), proof })).toBe(true);
  });

  it("refuses the proof when any one public word changes", async () => {
    for (let i = 0; i < proof.publicInputs.length; i++) {
      const publicInputs = proof.publicInputs.map((h, j) =>
        j === i ? word(mod(BigInt(h) + 1n)) : h,
      );
      expect(
        await verify({ vk: vk(), proof: { ...proof, publicInputs } }),
      ).toBe(false);
    }
  });

  it("refuses to prove an unsatisfied witness", async () => {
    const w = await (
      await loadCalculator("toy_hash")
    ).calculate({ domain: 7n, secret: [11n, 13n] });
    const forged = Uint8Array.from(w.wtns);
    forged[forged.length - 1] ^= 1;
    await expect(
      prove({
        r1cs: path.join(build("toy_hash"), "toy_hash.r1cs"),
        wtns: forged,
        pk: path.join(scratch, "pk.bin"),
      }),
    ).rejects.toThrow(/does not satisfy/);
  });

  /** A stand-in prover: a shell script that gets the prover's arguments. */
  function standIn(name: string, body: string): string {
    const file = path.join(scratch, name);
    writeFileSync(file, `#!/bin/sh\n${body}\n`);
    chmodSync(file, 0o755);
    return file;
  }
  const proveWith = (prover: string, timeoutMs?: number) =>
    prove({
      r1cs: "x.r1cs",
      wtns: Uint8Array.of(1),
      pk: "pk.bin",
      prover,
      timeoutMs,
    });

  it("takes a verdict only from the prover's own report", async () => {
    const report = (accepted: boolean, code: number) =>
      standIn(
        `verdict-${accepted}-${code}`,
        `echo '{"command":"verify","accepted":${accepted}}'; exit ${code}`,
      );
    expect(await verify({ vk: vk(), proof, prover: report(true, 0) })).toBe(
      true,
    );
    expect(await verify({ vk: vk(), proof, prover: report(false, 1) })).toBe(
      false,
    );
    for (const prover of [
      "/bin/true",
      "/bin/false",
      "/bin/echo",
      report(true, 1),
      report(false, 0),
    ])
      await expect(verify({ vk: vk(), proof, prover })).rejects.toThrow(
        /without a matching verdict/,
      );
  });

  it("throws, and never answers false, when a verify input is malformed", async () => {
    const h = proof.publicInputs;
    const cases: [Groth16Proof, RegExp][] = [
      [{ ...proof, proof: "0x00" }, /proof is not 0x/],
      [
        { ...proof, proof: `0x${proof.proof.slice(2, -1)}G` },
        /proof is not 0x/,
      ],
      [
        { ...proof, publicInputs: [word(BLS12_381_R), ...h.slice(1)] },
        /public input 0 is not a 32-byte word/,
      ],
      [
        { ...proof, publicInputs: [h[0], "0x07", h[2]] },
        /public input 1 is not a 32-byte word/,
      ],
    ];
    for (const [bad, why] of cases)
      await expect(verify({ vk: vk(), proof: bad })).rejects.toThrow(why);
    for (const file of ["no-such-vk.bin", "pk.bin"])
      await expect(
        verify({ vk: path.join(scratch, file), proof }),
      ).rejects.toThrow(/exited 2/);
  });

  it("refuses a proof file that is missing or of another format", async () => {
    await expect(proveWith("/bin/true")).rejects.toThrow(
      /without a proof file/,
    );
    const doc = {
      format: "howl-groth16-proof-v1",
      curve: "BLS12-381",
      proof: proof.proof.slice(2),
      public_inputs: proof.publicInputs.map((x) => x.slice(2)),
    };
    const writes = (name: string, d: object) =>
      standIn(name, `echo '${JSON.stringify(d)}' > "$5"`);
    expect(await proveWith(writes("same", doc))).toEqual(proof);
    for (const [name, change, why] of [
      ["format", { format: "howl-groth16-proof-v0" }, /proof file is not/],
      ["curve", { curve: "BN254" }, /proof file is not/],
      ["short", { proof: "00" }, /not 512 bytes/],
      ["words", { public_inputs: [7] }, /not an array of strings/],
      [
        "order",
        { public_inputs: [BLS12_381_R.toString(16)] },
        /public input 0 is not/,
      ],
    ] as const)
      await expect(
        proveWith(writes(name, { ...doc, ...change })),
      ).rejects.toThrow(why);
  });

  it("hands the witness over in a file only its owner reads and no folder names, and stops at the timeout", async () => {
    const seen = path.join(scratch, "mode");
    const wtns = Uint8Array.from({ length: 200_000 }, (_, i) => i % 251);
    await expect(
      prove({
        r1cs: "x.r1cs",
        wtns,
        pk: "pk.bin",
        prover: standIn(
          "mode-of",
          `stat -L -c '%a %h' "$3" > '${seen}'; cat "$3" > '${seen}.wtns'; exit 2`,
        ),
      }),
    ).rejects.toThrow(CircomProverError);
    expect(readFileSync(seen, "utf8").trim()).toBe("600 0");
    expect(Uint8Array.from(readFileSync(`${seen}.wtns`))).toEqual(wtns);
    await expect(
      proveWith(standIn("slow", "exec sleep 20"), 200),
    ).rejects.toThrow(/killed after 200 ms/);
  });

  describe("configured by the environment", () => {
    const loaded = async (env: Record<string, string>) => {
      for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
      vi.resetModules();
      return import("../groth16.js");
    };
    afterEach(() => {
      vi.unstubAllEnvs();
      vi.resetModules();
    });

    it("takes the prover from HOWL_CIRCOM_PROVER first", () => {
      vi.stubEnv("HOWL_CIRCOM_PROVER", "/somewhere/prover");
      expect(defaultProverPath()).toBe("/somewhere/prover");
    });

    it("else takes the one binary of the circuits it proves, and looks nowhere else", async () => {
      const dir = path.join(scratch, "other-circuits");
      const env = { HOWL_CIRCOM_PROVER: "", HOWL_CIRCUITS_DIR: dir };
      const linked = path.join(dir, ".tools", "howl-circom-prover");
      await expect(
        loaded(env).then((m) => m.defaultProverPath()),
      ).rejects.toThrow(`link one at ${linked}`);
      mkdirSync(path.dirname(linked), { recursive: true });
      writeFileSync(linked, "");
      expect((await loaded(env)).defaultProverPath()).toBe(linked);
    });

    it("stops a prover that never answers at the configured limit, and refuses a limit that is not one", async () => {
      const slow = await loaded({ HOWL_PROVER_TIMEOUT_MS: "200" });
      await expect(
        slow.prove({
          r1cs: "x.r1cs",
          wtns: Uint8Array.of(1),
          pk: "pk.bin",
          prover: standIn("hangs", "exec sleep 20"),
        }),
      ).rejects.toThrow(/killed after 200 ms/);
      for (const bad of ["0", "-5", "ten", "1.5", "2147483648"])
        await expect(loaded({ HOWL_PROVER_TIMEOUT_MS: bad })).rejects.toThrow(
          /HOWL_PROVER_TIMEOUT_MS/,
        );
    });
  });
});
