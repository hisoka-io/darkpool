// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import {
  accepts,
  checkFault,
  type Fault,
  forge,
  fromBits,
  kit,
  mod,
  N,
  PKG,
  plantedFaults,
  R,
  symbols,
  type Tester,
  tester,
  toBits,
  valuesOf,
} from "./harness";

const FIXTURE = path.join(PKG, "test", "fixtures", "harness");
const ROOT = path.join(FIXTURE, "circuits");
const BUILD = path.join(PKG, "build", "circomkit", "harness");

function inverse(x: bigint): bigint {
  let acc = 1n;
  let base = mod(x);
  for (let e = R - 2n; e > 0n; e >>= 1n) {
    if (e & 1n) acc = mod(acc * base);
    base = mod(base * base);
  }
  return acc;
}

function wrapModel(
  input: bigint,
  flag: bigint,
): { out: bigint; square: bigint } {
  const lin = mod(2n * input + 7n);
  return { out: mod(flag * inverse(input)), square: mod(lin * lin) };
}

describe("harness constants and bit helpers", () => {
  it("carries the published decimal forms of r and n", () => {
    expect(R).toBe(
      52435875175126190479447740508185965837690552500527637822603658699938581184513n,
    );
    expect(N).toBe(
      6554484396890773809930967563523245729705921265872317281365359162392183254199n,
    );
  });

  it("splits and joins little-endian bits", () => {
    expect(toBits(6n, 4)).toEqual([0n, 1n, 1n, 0n]);
    expect(fromBits(toBits(R - 1n, 255))).toBe(R - 1n);
    expect(fromBits([2n, 1n])).toBe(4n);
    expect(() => toBits(16n, 4)).toThrow(/does not fit/);
    expect(() => toBits(-1n, 4)).toThrow(/does not fit/);
  });
});

describe("compiler pin", () => {
  it("refuses a circom that reports another version", () => {
    const fake = path.join(BUILD, "circom-other-version");
    fs.mkdirSync(BUILD, { recursive: true });
    fs.writeFileSync(fake, "#!/bin/sh\necho 'circom compiler 2.2.1'\n", {
      mode: 0o755,
    });
    const before = process.env.CIRCOM;
    process.env.CIRCOM = fake;
    try {
      expect(() => kit("harness")).toThrow(/pinned to circom compiler 2\.2\.3/);
    } finally {
      if (before === undefined) delete process.env.CIRCOM;
      else process.env.CIRCOM = before;
    }
    expect(() => kit("harness")).not.toThrow();
  });
});

describe("a compiler whose clock stepped back", () => {
  const real = process.env.CIRCOM ?? path.join(PKG, ".tools", "circom");
  const panic =
    "called `Result::unwrap()` on an `Err` value: SystemTimeError(1ms)";

  /** A circom that writes `message` and fails for its first `failures` compiles; `runs` counts the compiles. */
  async function compileWith(
    name: string,
    failures: number,
    message: string,
  ): Promise<{ outcome: string; runs: number }> {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "circom-clock-"));
    const count = path.join(dir, "runs");
    const fake = path.join(dir, "circom");
    fs.writeFileSync(
      fake,
      `#!/bin/sh
[ "$1" = --version ] && exec '${real}' --version
echo x >> '${count}'
[ "$(wc -l < '${count}')" -gt ${failures} ] && exec '${real}' "$@"
echo '${message}' >&2
exit 101
`,
      { mode: 0o755 },
    );
    const before = process.env.CIRCOM;
    process.env.CIRCOM = fake;
    try {
      const outcome = await tester(name, {
        file: "probe",
        template: "Wrap",
        root: ROOT,
        dirBuild: path.join(dir, "build"),
      }).then(
        () => "compiled",
        (e: unknown) => String(e),
      );
      const runs = fs.readFileSync(count, "utf8").split("\n").length - 1;
      return { outcome, runs };
    } finally {
      if (before === undefined) delete process.env.CIRCOM;
      else process.env.CIRCOM = before;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it("is run a second time, and no third", async () => {
    expect(await compileWith("clock_once", 1, panic)).toEqual({
      outcome: "compiled",
      runs: 2,
    });
    const twice = await compileWith("clock_twice", 2, panic);
    expect(twice.outcome).toMatch(/SystemTimeError/);
    expect(twice.runs).toBe(2);
  });

  it("is the only failure that is run again", async () => {
    const other = await compileWith("other_error", 1, "error[T3001]: planted");
    expect(other.outcome).toMatch(/T3001/);
    expect(other.runs).toBe(1);
  });
});

describe("tester and forge on the probe template", () => {
  let wrap: Tester;
  let wrapO2: Tester;
  const input = { in: 3n, flag: 1n, spare: 0n };

  beforeAll(async () => {
    wrap = await tester("wrap", {
      file: "probe",
      template: "Wrap",
      root: ROOT,
      dirBuild: BUILD,
    });
    wrapO2 = await tester("wrap", {
      file: "probe",
      template: "Wrap",
      root: ROOT,
      dirBuild: BUILD,
      opt: 2,
    });
  });

  it("computes in the BLS12-381 scalar field and matches the model on edge values", async () => {
    for (const [x, flag] of [
      [1n, 1n],
      [2n, 1n],
      [3n, 0n],
      [R - 1n, 1n],
      [(R - 1n) / 2n, 1n],
    ] as const) {
      await wrap.expectPass({ in: x, flag, spare: 9n }, wrapModel(x, flag));
    }
    expect(mod(2n * inverse(2n))).toBe(1n);
  });

  it("reads every signal at O1 and O2 as the O0 witness has it", async () => {
    const plain = await tester("wrap", {
      file: "probe",
      template: "Wrap",
      root: ROOT,
      dirBuild: BUILD,
      opt: 0,
    });
    const truth = valuesOf(plain, await plain.calculateWitness(input));
    expect(truth.size).toBe(symbols(plain).length);
    for (const t of [wrap, wrapO2]) {
      const read = valuesOf(t, await t.calculateWitness(input));
      for (const [name, value] of read)
        expect(value, name).toBe(truth.get(name));
      expect(symbols(t).filter((name) => !read.has(name))).toEqual([
        "main.spare",
      ]);
    }
  });

  it("returns one tester per configuration", async () => {
    expect(
      await tester("wrap", {
        file: "probe",
        template: "Wrap",
        root: ROOT,
        dirBuild: BUILD,
      }),
    ).toBe(wrap);
    expect(wrapO2).not.toBe(wrap);
    expect(await wrapO2.getConstraintCount()).toBe(4);
  });

  it("refuses a forged hint", async () => {
    await forge(wrap, input, { "main.p.inv": inverse(3n) + 1n });
    await forge(wrap, input, { "main.p.inv": 0n });
  });

  it("refuses a boolean forged to 2 and to r - 1 with every dependent signal adjusted", async () => {
    await forge(wrap, input, {
      "main.flag": 2n,
      "main.out": mod(2n * inverse(3n)),
    });
    await forge(wrap, input, {
      "main.flag": -1,
      "main.out": mod(-inverse(3n)),
    });
  });

  it("writes a renamed signal through to the wire it renames", async () => {
    await forge(wrap, input, { "main.p.in": 4n });
    expect(await accepts(wrap, input, { "main.p.in": 3n })).toBe(true);
    const other = wrapModel(4n, 1n);
    const moved = {
      "main.p.in": 4n,
      "main.p.inv": inverse(4n),
      "main.p.out": other.out,
      "main.lin": 15n,
      "main.square": other.square,
    };
    expect(await accepts(wrap, input, moved)).toBe(true);
    expect(await accepts(wrap, input, { ...moved, "main.in": 3n })).toBe(false);
  });

  it("refuses another value for a signal fixed to a constant", async () => {
    await forge(wrap, input, { "main.step": 8n });
    expect(await accepts(wrap, input, { "main.step": 7n })).toBe(true);
  });

  it("refuses another value for a signal the O2 system replaced by a linear combination", async () => {
    await forge(wrapO2, input, { "main.lin": 14n });
    expect(await accepts(wrapO2, input, { "main.lin": 13n })).toBe(true);
  });

  it("accepts any value for a signal in no constraint, so forge reports it", async () => {
    expect(await accepts(wrap, input, { "main.spare": 5n })).toBe(true);
    await expect(forge(wrap, input, { "main.spare": 5n })).rejects.toThrow(
      /accept the forged witness/,
    );
  });

  it("reports a forgery that changes nothing and a name the .sym file lacks", async () => {
    await expect(
      forge(wrap, input, { "main.p.inv": inverse(3n) }),
    ).rejects.toThrow(/accept the forged witness/);
    await expect(accepts(wrap, input, { "main.nope": 1n })).rejects.toThrow(
      /no such signal/,
    );
  });
});

const OPTS = { root: ROOT, include: [path.join(FIXTURE, "test-only")] };

plantedFaults("harness", {
  ...OPTS,
  faultsFile: path.join(FIXTURE, "faults.json"),
});

describe("checkFault refuses a fault that proves nothing", () => {
  const base: Fault = {
    id: "control",
    target: "probe.circom",
    find: "    inv * in === 1;\n",
    replace: "",
    template: "Wrap",
    input: { in: "3", flag: "1", spare: "0" },
    forged: { "main.p.inv": "7", "main.out": "7" },
  };

  it("when the forgery breaks more than the removed check", async () => {
    await expect(
      checkFault(
        { ...base, id: "control-inconsistent", forged: { "main.p.inv": "7" } },
        OPTS,
      ),
    ).rejects.toThrow(/mutant refuses/);
  });

  it("when the real template accepts the forged witness", async () => {
    await expect(
      checkFault({ ...base, id: "control-harmless", forged: {} }, OPTS),
    ).rejects.toThrow(/real template accepts/);
  });

  it("when the edit does not match exactly once", async () => {
    await expect(
      checkFault(
        { ...base, id: "control-twice", find: "signal input flag;" },
        OPTS,
      ),
    ).rejects.toThrow(/matches 2 times/);
    await expect(
      checkFault(
        { ...base, id: "control-never", find: "not in the file" },
        OPTS,
      ),
    ).rejects.toThrow(/matches 0 times/);
  });

  it("when the input is not honest or a forged name is unknown", async () => {
    await expect(
      checkFault(
        {
          ...base,
          id: "control-input",
          input: { in: "0", flag: "1", spare: "0" },
        },
        OPTS,
      ),
    ).rejects.toThrow();
    await expect(
      checkFault(
        { ...base, id: "control-name", forged: { "main.nope": "1" } },
        OPTS,
      ),
    ).rejects.toThrow(/no such signal/);
  });
});
