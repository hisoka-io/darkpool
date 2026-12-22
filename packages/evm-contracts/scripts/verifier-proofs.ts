/**
 * Proves one honest statement per key of packages/circuits-circom and writes test/fixtures/verifier-proofs.json, which
 * the verifier suites read. Run it after every setup of that package: a proof belongs to one key. The statements are
 * the key-owner vectors of the prover's circuit tests, the first vector of the kage_side circuit test, and for
 * compliance_key the posting vector's compliance key; every proof must carry its vector's public words.
 *
 * Usage: npx tsx scripts/verifier-proofs.ts
 */

import * as fs from "fs";
import * as path from "path";
import { generateProof, type CircomInput } from "@hisoka/prover";
import { loadCircuitKeys, requireVerifierKey } from "./circuit-keys";

const ROOT = path.join(__dirname, "..");
const PROOFS = path.join(ROOT, "test/fixtures/verifier-proofs.json");
const PROVER_VECTORS = path.join(
  ROOT,
  "../prover/src/__tests__/fixtures/vectors",
);
const CIRCUITS = path.join(ROOT, "../circuits-circom");

// Field order of the structs a circuit takes as one array.
const STRUCTS = [
  ["x", "y"],
  [
    "note_version",
    "asset_id",
    "note_type",
    "conditions_hash",
    "value",
    "owner",
    "psi",
    "parents",
    "c_mint_x",
  ],
  [
    "account_id",
    "version",
    "spend_commit",
    "recovery_commit",
    "pending_commit",
    "pending_eta",
  ],
];

type Word = string | number | boolean;
type Json = Word | readonly Word[] | { readonly [field: string]: Json };
type Fields = { readonly [field: string]: Json };
type Signal = CircomInput[string];

interface Vector {
  readonly inputs: Fields;
  readonly circom: Fields;
  readonly public: readonly string[];
}

const read = <T>(file: string): T =>
  JSON.parse(fs.readFileSync(file, "utf8")) as T;

function vectorOf(circuit: string): Vector {
  if (circuit === "kage_side")
    return read<{ vectors: Vector[] }>(
      path.join(CIRCUITS, "test/vectors/kage_side.json"),
    ).vectors[0];
  const own = circuit === "compliance_key" ? "posting" : circuit;
  const vector = read<{ key: Vector }>(
    path.join(PROVER_VECTORS, `${own}.json`),
  ).key;
  return circuit === "compliance_key"
    ? { ...vector, public: vector.public.slice(1, 3) }
    : vector;
}

const word = (w: Word): string | number =>
  typeof w === "boolean" ? Number(w) : w;

const isList = (v: Json): v is readonly Word[] => Array.isArray(v);

function* signals(name: string, v: Json): Generator<readonly [string, Signal]> {
  if (typeof v !== "object") yield [name, word(v)];
  else if (isList(v)) yield [name, v.map(word)];
  else {
    const order = STRUCTS.find(
      (o) => o.length === Object.keys(v).length && o.every((k) => k in v),
    );
    if (order !== undefined) yield [name, order.map((k) => word(v[k] as Word))];
    else
      for (const [field, inner] of Object.entries(v))
        yield* signals(`${name}_${field}`, inner);
  }
}

/** The signals the main component declares, from its symbol file. */
function mainSignals(symbols: string): ReadonlySet<string> {
  return new Set(
    [...symbols.matchAll(/,main\.([A-Za-z0-9_]+)(?:\[\d+\])*$/gm)].map(
      (m) => m[1],
    ),
  );
}

/** A statement prefix word enters as `<word>_in`. A parameter the circuit takes in another form is left out here, and
 *  the witness calculator refuses an input set with a gap. */
function circomInput(
  vector: Vector,
  declared: ReadonlySet<string>,
): CircomInput {
  const input: Record<string, Signal> = {};
  for (const group of [vector.inputs, vector.circom])
    for (const [name, v] of Object.entries(group))
      for (const [signal, value] of signals(name, v)) {
        if (declared.has(`${signal}_in`)) input[`${signal}_in`] = value;
        else if (declared.has(signal)) input[signal] = value;
      }
  return input;
}

async function main(): Promise<void> {
  const keys = loadCircuitKeys(ROOT);
  const proofs: Record<string, unknown> = {};
  for (const circuit of [...keys.keys()].sort()) {
    const { contract, verifier } = keys.get(circuit)!;
    const { r1cs, vkHash } = requireVerifierKey(
      ROOT,
      { source: verifier.file, contract, name: contract, circuit },
      keys,
    );
    const symbols = path.join(ROOT, r1cs.file).replace(/\.r1cs$/, ".sym");
    const vector = vectorOf(circuit);
    const { proof, publicInputs } = await generateProof(
      circuit,
      circomInput(vector, mainSignals(fs.readFileSync(symbols, "utf8"))),
      CIRCUITS,
    );
    if (
      publicInputs.length !== vector.public.length ||
      publicInputs.some((w, i) => BigInt(w) !== BigInt(vector.public[i]))
    )
      throw new Error(
        `${circuit}: the proof does not carry its vector's public words`,
      );
    proofs[circuit] = {
      vkHash,
      proof: `0x${Buffer.from(proof).toString("hex")}`,
      publicInputs,
    };
    console.log(`${circuit}: ${publicInputs.length} words proved`);
  }
  fs.mkdirSync(path.dirname(PROOFS), { recursive: true });
  fs.writeFileSync(PROOFS, `${JSON.stringify(proofs, null, 2)}\n`);
}

main().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
