// SPDX-License-Identifier: Apache-2.0
// Builds a circom input from a second-opinion vector: its Noir-shaped "inputs" plus its "circom" extras.
import fs from "node:fs";
import path from "node:path";
import { field, type Json, type JsonSignal, PKG } from "./harness";

export type Obj = { [key: string]: Json };
export type Signals = { [signal: string]: JsonSignal };

const NOTE = [
  "note_version",
  "asset_id",
  "note_type",
  "conditions_hash",
  "value",
  "owner",
  "psi",
  "parents",
  "c_mint_x",
];
const KS_LEAF = [
  "account_id",
  "version",
  "spend_commit",
  "recovery_commit",
  "pending_commit",
  "pending_eta",
];
const KS_WORDS = ["is_account", "slot", "acc_secret", "blind"];
const MINT_PREFIX = [
  "bound_params_hash",
  "compliance_pubkey_x",
  "compliance_pubkey_y",
];
const SPEND_PREFIX = [
  "bound_params_hash",
  "time_word",
  "ks_root",
  "hook_root",
  "compliance_pubkey_x",
  "compliance_pubkey_y",
];
/** Statement words that are public inputs of the Noir main: each arrives as the private input `<word>_in`. */
const PREFIX: { [circuit: string]: string[] } = {
  deposit: MINT_PREFIX,
  withdraw: [...SPEND_PREFIX, "recipient", "withdraw_value"],
  transfer: SPEND_PREFIX,
};

/** Folder of the vectors copied from the second opinion: <circuit>/<owner>-<seed>.json and faults/NNN-<circuit>-<case>.json. */
export const STORED = path.join(PKG, "test", "vectors", "second_opinion");

export function obj(v: Json | undefined): Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v))
    throw new Error(
      `expected an object, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v;
}

export function word(v: Json | undefined): number | string {
  if (typeof v === "boolean") return v ? 1 : 0;
  if (typeof v !== "number" && typeof v !== "string")
    throw new Error(`expected a word, got ${JSON.stringify(v)?.slice(0, 60)}`);
  return v;
}

export function words(v: Json | undefined): (number | string)[] {
  if (!Array.isArray(v))
    throw new Error(
      `expected an array, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v.map(word);
}

function point(v: Json | undefined): JsonSignal {
  const p = obj(v);
  return [word(p.x), word(p.y)];
}

function pick(v: Json | undefined, names: string[]): JsonSignal {
  const o = obj(v);
  return names.map((k) => word(o[k]));
}

function isObject(v: Json): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Maps a vector to the input signals of its circom entry template, names per the ruling on input names:
 * a prefix word `w` becomes `w_in`; a scalar `s` is dropped for the bits of its word, `s_bits`; a point becomes [x, y];
 * a note becomes its 9 words; the keystore witness becomes `keystore_*`; every `<point>_eighth` of the circom part is
 * added; `sig_r` is taken from the circom part, which signs under the circom challenge. `alt` replaces circom parts.
 */
export function vectorInput(record: Obj, alt: Obj = {}): Signals {
  const circuit = String(record.circuit);
  const prefix = PREFIX[circuit];
  if (!prefix)
    throw new Error(
      `vectorInput: no prefix words known for circuit ${circuit}`,
    );
  const noir = obj(record.inputs);
  const extra = { ...obj(record.circom), ...alt };
  const used = new Set<string>();
  const input: Signals = {};
  for (const w of prefix) {
    if (!(w in noir))
      throw new Error(`vectorInput: ${circuit} vector has no word ${w}`);
  }
  for (const [name, v] of Object.entries(noir)) {
    if (prefix.includes(name)) {
      input[`${name}_in`] = word(v);
    } else if (`${name}_bits` in extra) {
      input[`${name}_bits`] = words(extra[`${name}_bits`]);
      used.add(`${name}_bits`);
      used.add(name);
    } else if (name === "keystore") {
      const keystore = obj(v);
      for (const k of KS_WORDS) input[`keystore_${k}`] = word(keystore[k]);
      input.keystore_leaf = pick(keystore.leaf, KS_LEAF);
      input.keystore_path = words(keystore.path);
    } else if (name in extra) {
      input[name] = point(extra[name]);
      used.add(name);
    } else if (Array.isArray(v)) {
      input[name] = words(v);
    } else if (isObject(v) && "note_version" in v) {
      input[name] = pick(v, NOTE);
    } else if (isObject(v)) {
      input[name] = point(v);
    } else {
      input[name] = word(v);
    }
  }
  for (const [name, v] of Object.entries(extra)) {
    if (name.endsWith("_eighth")) {
      input[name] = point(v);
      used.add(name);
    }
  }
  const stray = Object.keys(extra).filter((k) => !used.has(k));
  if (stray.length)
    throw new Error(
      `vectorInput: circom parts ${stray.join(", ")} of the ${circuit} vector match no input`,
    );
  return input;
}

/** The statement words a vector expects, in order. */
export function publicOf(record: Obj): bigint[] {
  return words(record.public).map(field);
}

function read(file: string): Obj {
  return obj(JSON.parse(fs.readFileSync(file, "utf8")));
}

/** The stored vector of `circuit` for `seed` and owner `kind` ("key" or "account"). */
export function storedVector(circuit: string, seed: number, kind: string): Obj {
  return read(path.join(STORED, circuit, `${kind}-${seed}.json`));
}

/** The stored fault vectors of `circuit`, by their three-digit number. */
export function storedFaults(circuit: string): Map<string, Obj> {
  const dir = path.join(STORED, "faults");
  const found = new Map<string, Obj>();
  for (const file of fs.readdirSync(dir).sort()) {
    const m = /^(\d{3})-(.+)$/.exec(file);
    if (m && m[2].startsWith(`${circuit}-`))
      found.set(m[1], read(path.join(dir, file)));
  }
  return found;
}

/** The stored vectors of `circuit` in `folder` ("rules" or "edges"), by file name without the circuit and ".json". */
export function storedSet(
  folder: "rules" | "edges",
  circuit: string,
): Map<string, Obj> {
  const dir = path.join(STORED, folder);
  const found = new Map<string, Obj>();
  for (const file of fs.readdirSync(dir).sort()) {
    if (file.startsWith(`${circuit}-`))
      found.set(
        file.slice(circuit.length + 1, -".json".length),
        read(path.join(dir, file)),
      );
  }
  return found;
}
