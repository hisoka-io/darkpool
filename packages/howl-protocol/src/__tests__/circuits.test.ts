import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { parseProofEnvelope, type ProofEnvelope } from "../index.js";
import {
  CIRCUIT_IDS,
  parseCircuitId,
  type CircuitId,
} from "../proving/index.js";

const field = (value: bigint): string =>
  `0x${value.toString(16).padStart(64, "0")}`;

const PUBLIC_INPUT_WIDTHS = {
  deposit: 12,
  withdraw: 18,
  transfer: 26,
  join: 16,
  split: 22,
  posting: 10,
  kage_side: 34,
  keystore_register: 6,
  keystore_rotate: 12,
  compliance_key: 2,
} as const satisfies Readonly<Record<CircuitId, number>>;

const VERIFIER_SOURCES = {
  deposit: "DepositVerifier.sol",
  withdraw: "WithdrawVerifier.sol",
  transfer: "TransferVerifier.sol",
  join: "JoinVerifier.sol",
  split: "SplitVerifier.sol",
  posting: "PostingVerifier.sol",
  kage_side: "KageSideVerifier.sol",
  keystore_register: "KeystoreRegisterVerifier.sol",
  keystore_rotate: "KeystoreRotateVerifier.sol",
  compliance_key: "ComplianceKeyVerifier.sol",
} as const satisfies Readonly<Record<CircuitId, string>>;

function hostileCircuitValue() {
  const invocations = {
    primitive: 0,
    toString: 0,
    valueOf: 0,
  };
  return {
    invocations,
    value: {
      [Symbol.toPrimitive]: () => {
        invocations.primitive += 1;
        throw new Error("coercion ran");
      },
      toString: () => {
        invocations.toString += 1;
        throw new Error("toString ran");
      },
      valueOf: () => {
        invocations.valueOf += 1;
        throw new Error("valueOf ran");
      },
    },
  };
}

function runtimeCircuit<T extends CircuitId>(value: unknown): T {
  return value as T;
}

function rawProofEnvelope(
  circuit: CircuitId,
  width: number,
  proof = "0x00",
  firstPublicInput = 1n,
) {
  return {
    circuit_id: circuit,
    proof,
    public_inputs: Array.from({ length: width }, (_, index) =>
      field(firstPublicInput + BigInt(index)),
    ),
  };
}

const PROOF_JSON_FIXTURES = CIRCUIT_IDS.map(
  (circuit, i) =>
    [
      circuit,
      JSON.stringify(
        rawProofEnvelope(
          circuit,
          PUBLIC_INPUT_WIDTHS[circuit],
          `0x0${i}`,
          BigInt(i + 1),
        ),
      ),
    ] as const,
);

describe("circuit vocabulary", () => {
  it("pins every verified circuit in protocol order", () => {
    expect(CIRCUIT_IDS).toEqual([
      "deposit",
      "withdraw",
      "transfer",
      "join",
      "split",
      "posting",
      "kage_side",
      "keystore_register",
      "keystore_rotate",
      "compliance_key",
    ]);
  });

  it("keeps the exported circuit vocabulary immutable at runtime", () => {
    expect(Reflect.set(CIRCUIT_IDS, "0", "tampered")).toBe(false);
    expect(parseCircuitId("deposit")).toBe("deposit");
  });

  it.each(CIRCUIT_IDS)("parses circuit id %s", (circuit: CircuitId) => {
    expect(parseCircuitId(circuit)).toBe(circuit);
  });

  it.each([
    "",
    "Deposit",
    "public_claim",
    "swap_intent",
    "swap_settle",
    "unknown",
    0,
    null,
  ])("rejects invalid circuit id %#", (circuit: unknown) => {
    expect(() => parseCircuitId(circuit)).toThrowError(
      expect.objectContaining({ code: "INVALID_CIRCUIT_ID", path: "$" }),
    );
  });
});

describe("proof envelope parsing", () => {
  it.each(PROOF_JSON_FIXTURES)(
    "parses the literal %s proof envelope",
    (circuit: CircuitId, json: string) => {
      const parsed = parseProofEnvelope(circuit, JSON.parse(json) as unknown);
      const typed: ProofEnvelope<typeof circuit> = parsed;
      expect(new Set(Object.keys(typed))).toEqual(
        new Set(["circuit_id", "proof", "public_inputs"]),
      );
      expect(typed.circuit_id).toBe(circuit);
      expect(typed.public_inputs).toHaveLength(PUBLIC_INPUT_WIDTHS[circuit]);
      expect(
        parseProofEnvelope(
          circuit,
          JSON.parse(JSON.stringify(typed)) as unknown,
        ),
      ).toEqual(typed);
    },
  );

  it("rejects unsupported and hostile circuit values without coercion", () => {
    const depositEnvelope = rawProofEnvelope(
      "deposit",
      PUBLIC_INPUT_WIDTHS.deposit,
    );
    expect(() =>
      parseProofEnvelope("bogus" as CircuitId, {
        ...depositEnvelope,
        circuit_id: "bogus",
      }),
    ).toThrowError(
      expect.objectContaining({ code: "INVALID_CIRCUIT_ID", path: "$" }),
    );

    const expectedHostile = hostileCircuitValue();
    expect(() =>
      parseProofEnvelope(
        runtimeCircuit<CircuitId>(expectedHostile.value),
        depositEnvelope,
      ),
    ).toThrowError(
      expect.objectContaining({ code: "INVALID_CIRCUIT_ID", path: "$" }),
    );
    expect(expectedHostile.invocations).toEqual({
      primitive: 0,
      toString: 0,
      valueOf: 0,
    });

    const discriminatorHostile = hostileCircuitValue();
    expect(() =>
      parseProofEnvelope("deposit", {
        ...depositEnvelope,
        circuit_id: discriminatorHostile.value,
      }),
    ).toThrowError(
      expect.objectContaining({
        code: "INVALID_CIRCUIT_ID",
        path: "$.circuit_id",
      }),
    );
    expect(discriminatorHostile.invocations).toEqual({
      primitive: 0,
      toString: 0,
      valueOf: 0,
    });
  });

  it("enforces every canonical circuit public-input width", () => {
    const repositoryRoot = fileURLToPath(
      new URL("../../../../", import.meta.url),
    );
    const sourceWidths: Partial<Record<CircuitId, number>> = {};
    for (const [circuit, filename] of Object.entries(VERIFIER_SOURCES)) {
      const source = readFileSync(
        `${repositoryRoot}packages/evm-contracts/contracts/verifiers/${filename}`,
        "utf8",
      );
      const match = /\bN_PUBLIC\s*=\s*(\d+);/.exec(source);
      if (match?.[1] === undefined) {
        throw new Error(`${filename} has no public-input width`);
      }
      sourceWidths[circuit as CircuitId] = Number(match[1]);
    }
    expect(sourceWidths).toEqual(PUBLIC_INPUT_WIDTHS);

    for (const circuit of CIRCUIT_IDS) {
      const width = sourceWidths[circuit];
      if (width === undefined) {
        throw new Error(`${circuit} has no canonical public-input width`);
      }
      expect(() =>
        parseProofEnvelope(circuit, rawProofEnvelope(circuit, width)),
      ).not.toThrow();
      expect(() =>
        parseProofEnvelope(circuit, rawProofEnvelope(circuit, width - 1)),
      ).toThrowError(
        expect.objectContaining({
          code: "INVALID_OBJECT",
          path: "$.public_inputs",
        }),
      );
      expect(() =>
        parseProofEnvelope(circuit, rawProofEnvelope(circuit, width + 1)),
      ).toThrowError(
        expect.objectContaining({
          code: "INVALID_OBJECT",
          path: "$.public_inputs",
        }),
      );
    }
  });

  it("rejects another circuit and a verified property", () => {
    const envelope = JSON.parse(PROOF_JSON_FIXTURES[0][1]) as Record<
      string,
      unknown
    >;
    envelope["circuit_id"] = "withdraw";
    expect(() => parseProofEnvelope("deposit", envelope)).toThrowError(
      expect.objectContaining({
        code: "INVALID_CIRCUIT_ID",
        path: "$.circuit_id",
      }),
    );

    envelope["circuit_id"] = "deposit";
    envelope["verified"] = true;
    expect(() => parseProofEnvelope("deposit", envelope)).toThrowError(
      expect.objectContaining({
        code: "UNEXPECTED_PROPERTY",
        path: "$.verified",
      }),
    );
  });

  it("rejects inherited, accessor, trapped, and revoked envelopes", () => {
    const canonical = JSON.parse(PROOF_JSON_FIXTURES[0][1]) as Record<
      string,
      unknown
    >;
    const inherited = Object.assign(
      Object.create({ inherited: true }) as object,
      canonical,
    );
    expect(() => parseProofEnvelope("deposit", inherited)).toThrowError(
      expect.objectContaining({ code: "INVALID_OBJECT", path: "$" }),
    );

    let invoked = false;
    const accessor = { ...canonical };
    Object.defineProperty(accessor, "proof", {
      enumerable: true,
      get: () => {
        invoked = true;
        return "0x00";
      },
    });
    expect(() => parseProofEnvelope("deposit", accessor)).toThrowError(
      expect.objectContaining({ code: "INVALID_OBJECT", path: "$.proof" }),
    );
    expect(invoked).toBe(false);

    const trapped = new Proxy(canonical, {
      ownKeys: () => {
        throw new Error("hostile envelope trap");
      },
    });
    expect(() => parseProofEnvelope("deposit", trapped)).toThrowError(
      expect.objectContaining({ code: "INVALID_OBJECT", path: "$" }),
    );

    const { proxy, revoke } = Proxy.revocable(canonical, {});
    revoke();
    expect(() => parseProofEnvelope("deposit", proxy)).toThrowError(
      expect.objectContaining({ code: "INVALID_OBJECT", path: "$" }),
    );
  });

  it("rejects malformed proof bytes and indexed public inputs", () => {
    const malformedProof = JSON.parse(PROOF_JSON_FIXTURES[0][1]) as Record<
      string,
      unknown
    >;
    malformedProof["proof"] = "0x0";
    expect(() => parseProofEnvelope("deposit", malformedProof)).toThrowError(
      expect.objectContaining({
        code: "INVALID_BYTES_HEX",
        path: "$.proof",
      }),
    );

    const malformedInput = JSON.parse(PROOF_JSON_FIXTURES[0][1]) as Record<
      string,
      unknown
    >;
    const malformedPublicInputs = Array.from(
      { length: PUBLIC_INPUT_WIDTHS.deposit },
      (_, index) => field(BigInt(index + 1)),
    );
    malformedPublicInputs[1] = "0x01";
    malformedInput["public_inputs"] = malformedPublicInputs;
    expect(() => parseProofEnvelope("deposit", malformedInput)).toThrowError(
      expect.objectContaining({
        code: "INVALID_FIELD_HEX",
        path: "$.public_inputs[1]",
      }),
    );
  });

  it("rejects accessor and trapped public-input arrays", () => {
    const accessorEnvelope = JSON.parse(PROOF_JSON_FIXTURES[0][1]) as Record<
      string,
      unknown
    >;
    const accessorInputs = Array.from(
      { length: PUBLIC_INPUT_WIDTHS.deposit },
      (_, index) => field(BigInt(index + 1)),
    );
    let invoked = false;
    Object.defineProperty(accessorInputs, "0", {
      enumerable: true,
      get: () => {
        invoked = true;
        return field(1n);
      },
    });
    accessorEnvelope["public_inputs"] = accessorInputs;
    expect(() => parseProofEnvelope("deposit", accessorEnvelope)).toThrowError(
      expect.objectContaining({
        code: "INVALID_OBJECT",
        path: "$.public_inputs[0]",
      }),
    );
    expect(invoked).toBe(false);

    const trappedEnvelope = JSON.parse(PROOF_JSON_FIXTURES[0][1]) as Record<
      string,
      unknown
    >;
    trappedEnvelope["public_inputs"] = new Proxy(
      Array.from({ length: PUBLIC_INPUT_WIDTHS.deposit }, (_, index) =>
        field(BigInt(index + 1)),
      ),
      {
        ownKeys: () => {
          throw new Error("hostile public input trap");
        },
      },
    );
    expect(() => parseProofEnvelope("deposit", trappedEnvelope)).toThrowError(
      expect.objectContaining({
        code: "INVALID_OBJECT",
        path: "$.public_inputs",
      }),
    );
  });

  it("rejects sparse public-input arrays before walking advertised length", () => {
    const envelope = JSON.parse(PROOF_JSON_FIXTURES[0][1]) as Record<
      string,
      unknown
    >;
    envelope["public_inputs"] = new Array(0xffffffff);

    expect(() => parseProofEnvelope("deposit", envelope)).toThrowError(
      expect.objectContaining({
        code: "INVALID_OBJECT",
        path: "$.public_inputs",
      }),
    );
  });

  it("rejects oversized dense public inputs before reflecting entries", () => {
    const envelope = rawProofEnvelope("deposit", PUBLIC_INPUT_WIDTHS.deposit);
    envelope.public_inputs = Array.from({ length: 1_000_000 }, () => field(1n));
    expect(() => parseProofEnvelope("deposit", envelope)).toThrowError(
      expect.objectContaining({
        code: "INVALID_OBJECT",
        path: "$.public_inputs",
      }),
    );

    let ownKeyCalls = 0;
    let entryDescriptorCalls = 0;
    const target = Array.from({ length: PUBLIC_INPUT_WIDTHS.deposit + 1 }, () =>
      field(1n),
    );
    envelope.public_inputs = new Proxy(target, {
      ownKeys: () => {
        ownKeyCalls += 1;
        return Reflect.ownKeys(target);
      },
      getOwnPropertyDescriptor: (array, key) => {
        if (key !== "length") {
          entryDescriptorCalls += 1;
        }
        return Reflect.getOwnPropertyDescriptor(array, key);
      },
    });
    expect(() => parseProofEnvelope("deposit", envelope)).toThrowError(
      expect.objectContaining({ code: "INVALID_OBJECT" }),
    );
    expect(ownKeyCalls).toBe(0);
    expect(entryDescriptorCalls).toBe(0);
  });
});
