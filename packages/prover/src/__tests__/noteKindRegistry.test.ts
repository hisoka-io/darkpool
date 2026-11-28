/**
 * Note-kind registry. A kind is (note_type, conditions_hash, note_version); this table lists, for every note slot
 * of every compiled circuit, the note types that slot accepts (always with conditions_hash 0 and version 1). Each
 * slot is re-executed with every other note type, with a nonzero conditions_hash and with version 2, and must be
 * refused with a kind error before any later check. A kind consumed by another kind's circuit would let that
 * circuit spend a note under rules it never checks.
 *
 * Multisig witnesses reuse the standard vectors with the spender's key as the account gpk and a dummy signature:
 * every kind check precedes the FROST check, so the honest multisig witness fails exactly there. The multisig
 * join re-seats its two inputs as the two leaves of a fresh tree, since retyping them moves their leaves.
 * swap_settle executes under the ACVM, which leaves the recursive intent-proof check to the prover backend, so
 * its maker slots are reached with an honest bb.js intent proof.
 */
import { describe, it, expect, beforeAll } from "vitest";
import { readFileSync } from "node:fs";
import { join as joinPath, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Fr } from "@aztec/foundation/fields";
import { Noir, type CompiledCircuit, type InputMap } from "@noir-lang/noir_js";
import { leaf, publicKey, pubkeyOwner, type Note } from "@hisoka/wallets";
import { circuit as deposit } from "../generated/deposit_circuit.js";
import { circuit as withdraw } from "../generated/withdraw_circuit.js";
import { circuit as transfer } from "../generated/transfer_circuit.js";
import { circuit as split } from "../generated/split_circuit.js";
import { circuit as join } from "../generated/join_circuit.js";
import { circuit as public_claim } from "../generated/public_claim_circuit.js";
import { circuit as withdraw_multisig } from "../generated/withdraw_multisig_circuit.js";
import { circuit as transfer_multisig } from "../generated/transfer_multisig_circuit.js";
import { circuit as split_multisig } from "../generated/split_multisig_circuit.js";
import { circuit as join_multisig } from "../generated/join_multisig_circuit.js";
import { circuit as swap_intent } from "../generated/swap_intent_circuit.js";
import { circuit as swap_settle } from "../generated/swap_settle_circuit.js";
import { proveSwapIntent } from "../provers/kage/swapIntent.js";
import { marshalNote, marshalU128, pointHex } from "../marshal.js";
import { EXPECTED_RETURN, swapFixture } from "./fixtures/kageSwap.js";

const STANDARD = 0n;
const MULTISIG = 1n;
// 2 is the reserved CONDITIONAL type; 3 is a type no circuit defines.
const NOTE_TYPES = [0n, 1n, 2n, 3n];

const SPEND_ERRORS = [
  "unexpected note type",
  "unexpected note version",
  "unexpected note conditions_hash",
];
const MINT_ERRORS = [
  "note_type not in {STANDARD, MULTISIG}",
  "self note must be STANDARD",
  "multisig self note must be MULTISIG",
  "incoming memo note_type must be STANDARD or MULTISIG",
  "unexpected note version",
  "note conditions_hash must be zero",
];
const FROST_INVALID = "FROST signature invalid";

type Witness = Record<string, unknown>;
interface Slot {
  note: string;
  accepts: bigint[];
}
interface Entry {
  circuit: CompiledCircuit;
  witness: Witness;
  spends: Slot[];
  mints: Slot[];
  multisig: boolean;
}

const VECTORS = joinPath(
  dirname(fileURLToPath(import.meta.url)),
  "../../tx-vectors.json",
);
const vectors = JSON.parse(readFileSync(VECTORS, "utf8")) as Record<
  string,
  { witness: Witness }
>;

function vector(name: string): Witness {
  const v = vectors[name];
  if (!v) throw new Error(`tx-vectors.json has no ${name} vector`);
  return structuredClone(v.witness);
}

function noteAt(w: Witness, key: string): Witness {
  const n = w[key];
  if (typeof n !== "object" || n === null || Array.isArray(n)) {
    throw new Error(`witness field ${key} is not a note struct`);
  }
  return n as Witness;
}

const hex = (v: bigint): string => "0x" + v.toString(16).padStart(64, "0");

function asNote(n: Witness): Note {
  const f = (k: string): Fr => new Fr(BigInt(n[k] as string));
  return {
    noteVersion: f("note_version"),
    assetId: f("asset_id"),
    noteType: f("note_type"),
    conditionsHash: f("conditions_hash"),
    value: f("value").toBigInt(),
    owner: f("owner"),
    psi: f("psi"),
    parents: f("parents"),
  };
}

/** The spender's key becomes the account gpk, so the vector's owner hash is already Poseidon2(gpk). */
async function asMultisig(
  w: Witness,
  scalarKey: string,
  notes: string[],
): Promise<Witness> {
  const scalar = w[scalarKey];
  if (typeof scalar !== "string") {
    throw new Error(`witness field ${scalarKey} is not a scalar`);
  }
  const gpk = publicKey(new Fr(BigInt(scalar)));
  const owner = (await pubkeyOwner(gpk)).toBigInt();
  for (const key of notes) {
    const n = noteAt(w, key);
    if (BigInt(n.owner as string) !== owner) {
      throw new Error(
        `${key} is not owned by the spender, so it cannot stand in for a gpk note`,
      );
    }
    n.note_type = hex(MULTISIG);
  }
  delete w[scalarKey];
  const g = pointHex(gpk);
  return { ...w, gpk: g, frost_r: g, frost_z: hex(1n) };
}

async function swapIntentWitness(): Promise<Witness> {
  const { intentInputs: i } = await swapFixture();
  const c = pointHex(i.compliancePk);
  return {
    compliance_pubkey_x: c.x,
    compliance_pubkey_y: c.y,
    note_in: marshalNote("swap_intent", i.noteIn),
    spend_scalar: i.spendScalar.toString(),
    index_in: i.indexIn.toString(),
    path_in: i.pathIn.map((p) => p.toString()),
    change_note: marshalNote("swap_intent", i.changeNote),
    change_eph: i.changeEph.toString(),
    received_note: marshalNote("swap_intent", i.receivedNote),
    received_eph: i.receivedEph.toString(),
    to_asset: i.toAsset.toString(),
    from_amount: marshalU128("swap_intent", "from_amount", i.fromAmount),
    expiry: i.expiry.toString(),
  };
}

async function swapSettleWitness(): Promise<Witness> {
  const fixture = await swapFixture();
  const intent = await proveSwapIntent(fixture.intentInputs);
  const m = await fixture.maker(EXPECTED_RETURN);
  const c = pointHex(m.compliancePk);
  return {
    compliance_pubkey_x: c.x,
    compliance_pubkey_y: c.y,
    current_timestamp: m.currentTimestamp.toString(),
    verification_key: intent.vkAsFields,
    intent_proof: intent.proofAsFields,
    intent_public_inputs: intent.publicInputs,
    maker_note_in: marshalNote("swap_settle", m.makerNoteIn),
    maker_spend_scalar: m.makerSpendScalar.toString(),
    maker_index: m.makerIndex.toString(),
    maker_path: m.makerPath.map((p) => p.toString()),
    maker_received: marshalNote("swap_settle", m.makerReceived),
    maker_received_eph: m.makerReceivedEph.toString(),
    maker_change: marshalNote("swap_settle", m.makerChange),
    maker_change_eph: m.makerChangeEph.toString(),
  };
}

async function registry(): Promise<Record<string, Entry>> {
  const w = vector("withdraw");
  const wMs = await asMultisig(vector("withdraw"), "spend_scalar", [
    "old_note",
    "change_note",
  ]);
  wMs.recipient = wMs._recipient;
  wMs.intent_hash = wMs._intent_hash;
  delete wMs._recipient;
  delete wMs._intent_hash;

  const joinMs = await asMultisig(vector("join"), "spend_scalar_a", [
    "note_a",
    "note_b",
    "note_out",
  ]);
  delete joinMs.spend_scalar_b;
  const onlySibling = async (key: string): Promise<string[]> => [
    (await leaf(asNote(noteAt(joinMs, key)))).toString(),
    ...Array<string>(31).fill(hex(0n)),
  ];
  joinMs.index_a = hex(0n);
  joinMs.index_b = hex(1n);
  joinMs.path_a = await onlySibling("note_b");
  joinMs.path_b = await onlySibling("note_a");
  noteAt(joinMs, "note_out").parents = hex(1n << 32n);

  const std = (note: string, accepts = [STANDARD]): Slot => ({ note, accepts });
  const ms = (note: string): Slot => ({ note, accepts: [MULTISIG] });
  const memo = std("memo_note", [STANDARD, MULTISIG]);
  return {
    deposit: {
      circuit: deposit as CompiledCircuit,
      witness: vector("deposit"),
      spends: [],
      mints: [std("note", [STANDARD, MULTISIG])],
      multisig: false,
    },
    withdraw: {
      circuit: withdraw as CompiledCircuit,
      witness: w,
      spends: [std("old_note")],
      mints: [std("change_note")],
      multisig: false,
    },
    transfer: {
      circuit: transfer as CompiledCircuit,
      witness: vector("transfer"),
      spends: [std("old_note")],
      mints: [memo, std("change_note")],
      multisig: false,
    },
    split: {
      circuit: split as CompiledCircuit,
      witness: vector("split"),
      spends: [std("note_in")],
      mints: [std("note_out_1"), std("note_out_2")],
      multisig: false,
    },
    join: {
      circuit: join as CompiledCircuit,
      witness: vector("join"),
      spends: [std("note_a"), std("note_b")],
      mints: [std("note_out")],
      multisig: false,
    },
    public_claim: {
      circuit: public_claim as CompiledCircuit,
      witness: vector("public_claim"),
      spends: [],
      mints: [std("note_out")],
      multisig: false,
    },
    swap_intent: {
      circuit: swap_intent as CompiledCircuit,
      witness: await swapIntentWitness(),
      spends: [std("note_in")],
      mints: [std("change_note"), std("received_note")],
      multisig: false,
    },
    swap_settle: {
      circuit: swap_settle as CompiledCircuit,
      witness: await swapSettleWitness(),
      spends: [std("maker_note_in")],
      mints: [std("maker_received"), std("maker_change")],
      multisig: false,
    },
    withdraw_multisig: {
      circuit: withdraw_multisig as CompiledCircuit,
      witness: wMs,
      spends: [ms("old_note")],
      mints: [ms("change_note")],
      multisig: true,
    },
    transfer_multisig: {
      circuit: transfer_multisig as CompiledCircuit,
      witness: await asMultisig(vector("transfer"), "spend_scalar", [
        "old_note",
        "change_note",
      ]),
      spends: [ms("old_note")],
      mints: [memo, ms("change_note")],
      multisig: true,
    },
    split_multisig: {
      circuit: split_multisig as CompiledCircuit,
      witness: await asMultisig(vector("split"), "spend_scalar", [
        "note_in",
        "note_out_1",
        "note_out_2",
      ]),
      spends: [ms("note_in")],
      mints: [ms("note_out_1"), ms("note_out_2")],
      multisig: true,
    },
    join_multisig: {
      circuit: join_multisig as CompiledCircuit,
      witness: joinMs,
      spends: [ms("note_a"), ms("note_b")],
      mints: [ms("note_out")],
      multisig: true,
    },
  };
}

/** The circuit's refusal message, or null when the witness executes. */
async function refusal(
  circuit: CompiledCircuit,
  w: Witness,
): Promise<string | null> {
  try {
    await new Noir(circuit).execute(w as InputMap);
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

interface Mutation {
  label: string;
  field: "note_type" | "conditions_hash" | "note_version";
  value: bigint;
}

function foreignKinds(slot: Slot): Mutation[] {
  return [
    ...NOTE_TYPES.filter((t) => !slot.accepts.includes(t)).map((t) => ({
      label: `note_type ${t}`,
      field: "note_type" as const,
      value: t,
    })),
    { label: "conditions_hash 1", field: "conditions_hash", value: 1n },
    { label: "note_version 2", field: "note_version", value: 2n },
  ];
}

const CIRCUIT_NAMES = [
  "deposit",
  "withdraw",
  "transfer",
  "split",
  "join",
  "public_claim",
  "swap_intent",
  "swap_settle",
  "withdraw_multisig",
  "transfer_multisig",
  "split_multisig",
  "join_multisig",
] as const;

describe("note-kind registry: no circuit consumes or mints a kind outside its row", () => {
  let table: Record<string, Entry>;
  beforeAll(async () => {
    table = await registry();
  }, 300_000);

  it("covers every compiled circuit with a note slot", () => {
    expect(Object.keys(table).sort()).toEqual([...CIRCUIT_NAMES].sort());
  });

  for (const name of CIRCUIT_NAMES) {
    it(`${name}: the honest kinds pass every kind check`, async () => {
      const e = table[name];
      const got = await refusal(e.circuit, e.witness);
      if (e.multisig) {
        expect(got).toContain(FROST_INVALID);
      } else {
        expect(got).toBeNull();
      }
    }, 60_000);

    it(`${name}: every slot refuses every kind its row does not list`, async () => {
      const e = table[name];
      const slots = [
        ...e.spends.map((s) => ({ ...s, errors: SPEND_ERRORS })),
        ...e.mints.map((s) => ({ ...s, errors: MINT_ERRORS })),
      ];
      expect(slots.length).toBeGreaterThan(0);
      for (const slot of slots) {
        for (const m of foreignKinds(slot)) {
          const w = structuredClone(e.witness);
          noteAt(w, slot.note)[m.field] = hex(m.value);
          const got = await refusal(e.circuit, w);
          const where = `${name}.${slot.note} with ${m.label}`;
          expect(got, `${where} executed`).not.toBeNull();
          expect(
            slot.errors.some((msg) => got?.includes(msg)),
            `${where} was refused for a reason other than its kind: ${got}`,
          ).toBe(true);
        }
      }
    }, 120_000);
  }
});
