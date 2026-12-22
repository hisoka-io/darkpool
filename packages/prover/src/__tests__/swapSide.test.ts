import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { complianceKeyInputs, swapSideInputs } from "../circom/inputs.js";
import { CIRCUITS_DIR } from "../config.js";
import { ProofError, ProofInputError } from "../errors.js";
import { generateProof, verifyProof } from "../prover-base.js";
import {
  SWAP_SIDE_LAYOUT as AT,
  SWAP_SETTLE_CIRCUIT_ID,
  SWAP_SIDE_WORDS,
} from "../provers/kage/layout.js";
import { proveSwapSide } from "../provers/kage/swapSide.js";
import type { ProofData } from "../types.js";
import {
  MSG_SWAP_SIDE,
  SWAP_LEG,
  swapSides,
  type SwapSideFixture,
} from "./fixtures/swapSides.js";
import { VectorReader, expansions, vector } from "./fixtures/vectors.js";

const PROVE_TIMEOUT_MS = 300_000;
const CIRCUIT = "kage_side";

let taker: SwapSideFixture;
let maker: SwapSideFixture;
beforeAll(async () => {
  ({ taker, maker } = await swapSides());
});

describe("swap side statement layout", () => {
  // The public outputs are wires 1 to 34 of the compiled circuit, in statement order.
  const names = (): string[] => {
    const sym = readFileSync(
      join(CIRCUITS_DIR, "build", CIRCUIT, `${CIRCUIT}.sym`),
      "utf8",
    );
    const byWire = new Map<number, string>();
    for (const line of sym.split("\n")) {
      const [, wire, , name] = line.split(",");
      if (name === undefined || !/^main\.[a-z_0-9]+(\[\d+\])?$/.test(name))
        continue;
      const w = Number(wire);
      if (w >= 1 && w <= SWAP_SIDE_WORDS && !byWire.has(w))
        byWire.set(w, name.slice("main.".length));
    }
    return Array.from(
      { length: SWAP_SIDE_WORDS },
      (_, i) => byWire.get(i + 1) ?? "",
    );
  };
  const note = (at: { leaf: number; ephX: number; ciphertext: number }) => [
    at.leaf,
    at.ephX,
    at.ciphertext,
  ];

  it("names every word where the compiled circuit puts it", () => {
    const at = names();
    expect({
      bound: at[AT.bound],
      timeWord: at[AT.timeWord],
      ksRoot: at[AT.ksRoot],
      hookRoot: at[AT.hookRoot],
      complianceX: at[AT.complianceX],
      complianceY: at[AT.complianceY],
      nullifier: at[AT.nullifier],
      root: at[AT.root],
      giveLeg: at[AT.giveLeg],
      wantLeg: at[AT.wantLeg],
      partner: at[AT.partner],
      feeTag: at[AT.feeTag],
      feeCekWrap: at[AT.feeCekWrap],
      change: note(AT.change).map((i) => at[i]),
      received: note(AT.received).map((i) => at[i]),
      fee: note(AT.fee).map((i) => at[i]),
    }).toEqual({
      bound: "bound_params_hash",
      timeWord: "time_word",
      ksRoot: "ks_root",
      hookRoot: "hook_root",
      complianceX: "compliance_pubkey_x",
      complianceY: "compliance_pubkey_y",
      nullifier: "nullifier",
      root: "root",
      giveLeg: "give_leg",
      wantLeg: "want_leg",
      partner: "partner",
      feeTag: "fee_tag",
      feeCekWrap: "fee_cek_wrap",
      change: ["change_leaf", "change_eph_x", "change_ct[0]"],
      received: ["received_leaf", "received_eph_x", "received_ct[0]"],
      fee: ["fee_leaf", "fee_eph_x", "fee_ct[0]"],
    });
  });

  it("covers the 34 words once, ending with the fee's ciphertext", () => {
    const outputs = [AT.change, AT.received, AT.fee];
    const words = [
      AT.bound,
      AT.timeWord,
      AT.ksRoot,
      AT.hookRoot,
      AT.complianceX,
      AT.complianceY,
      AT.nullifier,
      AT.root,
      AT.giveLeg,
      AT.wantLeg,
      AT.partner,
      AT.feeTag,
      AT.feeCekWrap,
    ];
    expect(Object.keys(AT)).toHaveLength(words.length + outputs.length);
    const starts = [
      ...words,
      ...outputs.flatMap((o) => [
        o.leaf,
        o.ephX,
        ...Array.from({ length: 5 }, (_, k) => o.ciphertext + k),
      ]),
    ];
    expect(starts.sort((a, b) => a - b)).toEqual(
      Array.from({ length: SWAP_SIDE_WORDS }, (_, i) => i),
    );
  });

  it("uses the statement id and the two tags the contracts and the circuit declare", () => {
    const ids = readFileSync(
      join(CIRCUITS_DIR, "../evm-contracts/contracts/libraries/CircuitIds.sol"),
      "utf8",
    );
    const id = /CIRCUIT_SWAP_SETTLE\s*=\s*(\d+)\s*;/.exec(ids);
    expect(BigInt(id?.[1] ?? -1)).toBe(SWAP_SETTLE_CIRCUIT_ID);
    const tags = readFileSync(
      join(CIRCUITS_DIR, "circuits/lib/tags.circom"),
      "utf8",
    ).replace(/\/\/[^\n]*/g, "");
    const tag = (fn: string) => {
      const m = new RegExp(
        `function ${fn}\\(\\)\\s*\\{\\s*return\\s+(\\w+)\\s*;`,
      ).exec(tags);
      return BigInt(m?.[1] ?? -1);
    };
    expect(tag("tagSwapLeg")).toBe(SWAP_LEG);
    expect(tag("tagMsgSwapSide")).toBe(MSG_SWAP_SIDE);
  });
});

describe("swap side inputs", () => {
  for (const owner of ["key", "account"] as const)
    it(`expands a trader's scalars and keys as the model does (${owner} owner)`, () => {
      const v = vector("swap_intent", owner);
      const r = new VectorReader(v);
      const spender = r.spender();
      const input = r.input("note_in", "index_in", "path_in");
      const mapped = swapSideInputs({
        context: r.context(),
        spend: {
          ...spender,
          noteIn: input.note,
          index: input.index,
          path: input.path,
        },
        giveValue: r.word("give_value"),
        salt: 1n,
        partner: 0n,
        change: r.change(),
        received: r.output("received_note", "received_eph", "received_blind"),
        fee: taker.inputs.fee,
      });
      const want = expansions(v);
      expect([...want.keys()].sort()).toEqual([
        "ak_eighth",
        "c_mint_eighth",
        "change_eph_bits",
        "compliance_pk_eighth",
        "nk_bits",
        "received_eph_bits",
        "sig_r",
        "sig_z_bits",
      ]);
      for (const [name, words] of want)
        expect((mapped[name] as bigint[]).map(BigInt), name).toEqual(words);
    });

  it("refuses inputs no circuit could take before any prove", async () => {
    const i = taker.inputs;
    const refused = [
      [{ ...i, giveValue: 1n << 128n }, /give_value does not fit in u128/],
      [
        { ...i, spend: { ...i.spend, path: i.spend.path.slice(1) } },
        /path has 31 siblings, the circuit takes 32/,
      ],
      [{ ...i, salt: 0n }, /salt is zero/],
    ] as const;
    for (const [bad, reason] of refused) {
      const attempt = proveSwapSide(bad);
      await expect(attempt).rejects.toBeInstanceOf(ProofInputError);
      await expect(attempt).rejects.toThrow(reason);
    }
  });
});

describe("two proven sides of one swap", () => {
  let scratch: string;
  let a: ProofData;
  let b: ProofData;
  const savedTmp = process.env.TMPDIR;

  beforeAll(async () => {
    // The prover's secret scratch lands here, so the suite can check nothing was left behind.
    scratch = mkdtempSync(join(tmpdir(), "swap-side-scratch-"));
    process.env.TMPDIR = scratch;
    a = await proveSwapSide(taker.inputs);
    b = await proveSwapSide(maker.inputs);
  }, PROVE_TIMEOUT_MS);
  afterAll(() => {
    if (savedTmp === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = savedTmp;
    rmSync(scratch, { recursive: true, force: true });
  });

  it("states the words the wallet primitives compute, and the two sides match", () => {
    expect(a.publicInputs).toEqual(taker.words);
    expect(b.publicInputs).toEqual(maker.words);
    expect(a.publicInputs[AT.giveLeg]).toBe(b.publicInputs[AT.wantLeg]);
    expect(b.publicInputs[AT.giveLeg]).toBe(a.publicInputs[AT.wantLeg]);
    expect(b.publicInputs[AT.partner]).toBe(a.publicInputs[AT.nullifier]);
    expect(a.publicInputs[AT.nullifier]).not.toBe(b.publicInputs[AT.nullifier]);
    expect(readdirSync(scratch)).toEqual([]);
  });

  it(
    "verifies as sent and refuses any one of the 34 words from the other side",
    async () => {
      expect(await verifyProof(CIRCUIT, a)).toBe(true);
      const differs = a.publicInputs.flatMap((w, i) =>
        w === b.publicInputs[i] ? [] : [i],
      );
      // Only the keystore root, the compliance key, the note root and the fee tag are the same for both traders.
      expect(differs).toHaveLength(SWAP_SIDE_WORDS - 5);
      for (const i of differs) {
        const publicInputs = a.publicInputs.map((w, j) =>
          j === i ? b.publicInputs[i] : w,
        );
        expect(await verifyProof(CIRCUIT, { ...a, publicInputs }), `${i}`).toBe(
          false,
        );
      }
      expect(await verifyProof(CIRCUIT, { ...a, proof: b.proof })).toBe(false);
    },
    PROVE_TIMEOUT_MS,
  );

  it(
    "refuses a received amount above the signed leg, and a proof of another circuit",
    async () => {
      const i = taker.inputs;
      const cheat = proveSwapSide({
        ...i,
        received: {
          ...i.received,
          note: { ...i.received.note, value: 51n },
        },
      });
      await expect(cheat).rejects.toBeInstanceOf(ProofError);
      await expect(cheat).rejects.toThrow(/a constraint does not hold/);
      const other = await generateProof(
        "compliance_key",
        complianceKeyInputs(i.context.compliancePk),
      );
      expect(await verifyProof("compliance_key", other)).toBe(true);
      expect(
        await verifyProof(CIRCUIT, {
          proof: other.proof,
          publicInputs: a.publicInputs,
        }),
      ).toBe(false);
      expect(readdirSync(scratch)).toEqual([]);
    },
    PROVE_TIMEOUT_MS,
  );
});
