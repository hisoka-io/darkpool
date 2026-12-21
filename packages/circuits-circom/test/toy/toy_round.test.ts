import { Circomkit, type WitnessTester } from "circomkit";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";

const PKG = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

// BLS12-381 scalar field order r.
const R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
// BN254 scalar field order, to show the witness is not computed in the default field.
const BN254_R =
  0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const RC = [1n, 2n, 3n];
const MIX = [
  [2n, 1n, 1n],
  [1n, 2n, 1n],
  [1n, 1n, 3n],
];

const mod = (x: bigint, m: bigint): bigint => ((x % m) + m) % m;
const pow5 = (x: bigint, m: bigint): bigint => {
  const sq = mod(x * x, m);
  return mod(mod(sq * sq, m) * x, m);
};
function model(
  domain: bigint,
  secret: [bigint, bigint],
  m: bigint = R,
): [bigint, bigint] {
  const s = [domain, secret[0], secret[1]].map((x, i) =>
    pow5(mod(x + RC[i], m), m),
  );
  const out = MIX.map((row) =>
    mod(
      row.reduce((acc, k, j) => acc + k * s[j], 0n),
      m,
    ),
  );
  return [out[0], out[1]];
}

const circomkit = new Circomkit({
  prime: "bls12381",
  version: "2.2.3",
  circomPath: process.env.CIRCOM ?? path.join(PKG, ".tools", "circom"),
  circuits: path.join(PKG, "build", "circomkit", "circuits.json"),
  dirCircuits: path.join(PKG, "test", "toy"),
  dirInputs: path.join(PKG, "build", "circomkit", "inputs"),
  dirBuild: path.join(PKG, "build", "circomkit"),
  logLevel: "silent",
  verbose: false,
});

describe("ToyHash on the BLS12-381 scalar field", () => {
  let tester: WitnessTester<["domain", "secret"], ["digest"]>;

  beforeAll(async () => {
    tester = await circomkit.WitnessTester("toy_hash", {
      file: "toy_round",
      template: "ToyHash",
      pubs: ["domain"],
      dir: "../../build/circomkit/main",
    });
  });

  it("has the expected constraint count at O1", async () => {
    await tester.expectConstraintCount(16, true);
  });

  it("matches the bigint model on small inputs", async () => {
    await tester.expectPass(
      { domain: 7n, secret: [11n, 13n] },
      { digest: model(7n, [11n, 13n]) },
    );
  });

  it("reduces modulo the BLS12-381 order, not BN254", async () => {
    const input = {
      domain: R - 1n,
      secret: [BN254_R, R - 3n] as [bigint, bigint],
    };
    const expected = model(input.domain, input.secret);
    expect(expected).not.toEqual(model(input.domain, input.secret, BN254_R));
    await tester.expectPass(input, { digest: expected });
  });

  it("refuses secret[0] = 0 at witness time", async () => {
    await tester.expectFail({ domain: 7n, secret: [0n, 13n] });
  });

  it("rejects a witness with a tampered digest", async () => {
    const input = { domain: 5n, secret: [6n, 8n] as [bigint, bigint] };
    const witness = await tester.calculateWitness(input);
    await tester.expectConstraintPass(witness);
    const [d0] = model(input.domain, input.secret);
    const forged = await tester.editWitness(witness, {
      "main.digest[0]": mod(d0 + 1n, R),
    });
    await tester.expectConstraintFail(forged);
  });

  it("rejects a witness with a tampered S-box intermediate", async () => {
    const input = { domain: 1n, secret: [2n, 3n] as [bigint, bigint] };
    const witness = await tester.calculateWitness(input);
    const forged = await tester.editWitness(witness, {
      "main.round.sbox[1].sq": 0n,
    });
    await tester.expectConstraintFail(forged);
  });
});
