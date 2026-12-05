// Writes two-term MSM-probe witnesses the ACVM solver refuses to produce, so only barretenberg's own MULTI_SCALAR_MUL
// constraints stand between each forgery and a verifying proof. Two witnesses are consistent (honest, and an
// honest witness re-patched to another scalar): they must verify, which shows the patching itself is sound and
// the four rejections are load-bearing.
//   node forge-witnesses.mjs <compiled circuit json> <out dir>
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Noir, acvm } from "@noir-lang/noir_js";

const TWO_POW_128 = 1n << 128n;
// Grumpkin group order (= the BN254 base field modulus).
const GRUMPKIN_ORDER =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;
// Arbitrary in-range limbs; distinct from each other and from every curve coordinate, so a value match locates
// exactly one witness.
const LO = 0x1d2c3b4a5968778695a4b3c2d1e0f0e1n;
const HI = 0x0f1e2d3c4b5a69788796a5b4c3d2e1f0n;
const SCALAR = LO + HI * TWO_POW_128;
// The honest second term: a fixed scalar on 3G, the signature check's variable base.
const E_LO = 0x2a3b4c5d6e7f8091a2b3c4d5e6f70819n;
const E_HI = 0x0102030405060708090a0b0c0d0e0f10n;
const BASE = {
  x: 0x2941b0928df1b9480273773b36397da3e495430a2a7a3857661bc7a446c94f4dn,
  y: 0x13ae7e938c892308bef0f45ee7386daa2d3b447349a7d0a11b5aa4cfbe69072cn,
};

const [circuitPath, outDir] = process.argv.slice(2);
if (!circuitPath || !outDir) {
  console.error(
    "usage: node forge-witnesses.mjs <compiled circuit json> <out dir>",
  );
  process.exit(2);
}
const noir = new Noir(JSON.parse(readFileSync(circuitPath, "utf8")));
const hex = (v) => "0x" + v.toString(16).padStart(64, "0");

function canonicalLimbs(s) {
  if (s < 0n || s >= GRUMPKIN_ORDER) {
    throw new Error(`scalar ${hex(s)} is outside [0, q)`);
  }
  return { lo: s % TWO_POW_128, hi: s / TWO_POW_128 };
}

async function honest(s) {
  const limbs = canonicalLimbs(s);
  const { witness, returnValue } = await noir.execute({
    lo: hex(limbs.lo),
    hi: hex(limbs.hi),
    e_lo: hex(E_LO),
    e_hi: hex(E_HI),
    base: { x: hex(BASE.x), y: hex(BASE.y) },
  });
  if (!Array.isArray(returnValue) || returnValue.length !== 2) {
    throw new Error(
      `probe returned ${JSON.stringify(returnValue)}, want [x, y]`,
    );
  }
  return {
    ...limbs,
    x: BigInt(returnValue[0]),
    y: BigInt(returnValue[1]),
    witness,
  };
}

function patched(base, limbs, point) {
  const stack = acvm.decompressWitnessStack(base.witness);
  const w = stack[0].witness;
  const swap = (from, to, label, exact) => {
    const hits = [...w].filter(([, v]) => BigInt(v) === from).map(([i]) => i);
    const ok = exact === undefined ? hits.length > 0 : hits.length === exact;
    if (!ok) {
      throw new Error(
        `${label}: ${hits.length} witnesses hold ${hex(from)}, want ${exact ?? "at least 1"}; the probe's ACIR layout moved`,
      );
    }
    for (const i of hits) w.set(i, hex(to));
  };
  swap(base.lo, limbs.lo, "lo limb", 1);
  swap(base.hi, limbs.hi, "hi limb", 1);
  swap(base.x, point.x, "output x");
  swap(base.y, point.y, "output y");
  return acvm.compressWitnessStack(stack);
}

const base = await honest(SCALAR);
const next = await honest(SCALAR + 1n);
const wrapped = await honest(
  (SCALAR + TWO_POW_128 * TWO_POW_128) % GRUMPKIN_ORDER,
);
const aboveQ = SCALAR + GRUMPKIN_ORDER;
if (aboveQ / TWO_POW_128 >= TWO_POW_128)
  throw new Error("s + q does not fit two 128-bit limbs");

const cases = {
  // Consistent: must verify.
  honest: base.witness,
  "control-repatched": patched(base, next, next),
  // lo >= 2^128 with hi lowered by one: the same integer, so an unranged limb would alias the true product.
  "forged-lo-limb": patched(base, { lo: LO + TWO_POW_128, hi: HI - 1n }, base),
  // hi >= 2^128: the point an unranged limb would yield, (s + 2^256 mod q) * G plus the honest second term.
  "forged-hi-limb": patched(base, { lo: LO, hi: HI + TWO_POW_128 }, wrapped),
  // Both limbs below 2^128 but the scalar is s + q, which is s again on the curve.
  "forged-scalar-ge-q": patched(
    base,
    { lo: aboveQ % TWO_POW_128, hi: aboveQ / TWO_POW_128 },
    base,
  ),
  // Honest limbs, but the claimed output is (s + 1) * G plus the honest second term.
  "forged-output": patched(base, base, next),
};

mkdirSync(outDir, { recursive: true });
for (const [name, bytes] of Object.entries(cases)) {
  writeFileSync(join(outDir, `${name}.gz`), bytes);
  console.log(`wrote ${name}.gz`);
}
