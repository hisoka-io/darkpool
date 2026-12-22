import { describe, expect, it } from "vitest";
import { circuitArtifacts } from "../circom/artifacts.js";
import {
  depositInputs,
  joinInputs,
  keystoreRegisterInputs,
  keystoreRotateInputs,
  postingInputs,
  ruleDepositInputs,
  ruleWithdrawInputs,
  splitInputs,
  transferInputs,
  withdrawInputs,
} from "../circom/inputs.js";
import {
  CircomWitnessCalculator,
  type CircomInput,
} from "../circom/witness.js";
import {
  VectorReader,
  expansions,
  vector,
  type Owner,
} from "./fixtures/vectors.js";

const MAPPERS: Record<string, (r: VectorReader) => CircomInput> = {
  deposit: (r) => depositInputs(r.deposit()),
  posting: (r) => postingInputs(r.deposit()),
  rule_deposit: (r) => ruleDepositInputs(r.deposit(), r.words("rule_words")),
  withdraw: (r) => withdrawInputs(r.withdraw()),
  rule_withdraw: (r) => ruleWithdrawInputs(r.withdraw(), r.words("rule_words")),
  transfer: (r) => transferInputs(r.transfer()),
  split: (r) => splitInputs(r.split()),
  join: (r) => joinInputs(r.join()),
  keystore_register: (r) => keystoreRegisterInputs(r.register()),
  keystore_rotate: (r) => keystoreRotateInputs(r.rotate()),
};
const KEY_ONLY = ["keystore_register", "keystore_rotate"];
// Register hashes its two keys and proves nothing about them, so it takes no eighth points.
const HASHED_ONLY = ["spend_key_eighth", "recovery_key_eighth"];

const CASES: [string, Owner][] = Object.keys(MAPPERS).flatMap((circuit) =>
  (KEY_ONLY.includes(circuit) ? ["key"] : ["key", "account"]).map(
    (owner): [string, Owner] => [circuit, owner as Owner],
  ),
);

const flat = (v: unknown): bigint[] =>
  Array.isArray(v) ? v.map((x) => BigInt(x as bigint)) : [BigInt(v as bigint)];

describe("wallet witness to circuit inputs", () => {
  for (const [circuit, owner] of CASES) {
    it(`${circuit} (${owner} owner): the mapper's scalar words and eighth points are the model's`, () => {
      const v = vector(circuit, owner);
      const mapped = MAPPERS[circuit](new VectorReader(v));
      const want = expansions(v);
      for (const name of HASHED_ONLY) want.delete(name);
      for (const [name, words] of want)
        expect(flat(mapped[name]), name).toEqual(words);
      const derived = Object.keys(mapped).filter((n) =>
        /_(bits|eighth)$/.test(n),
      );
      expect(derived.filter((n) => !want.has(n))).toEqual([]);
    });

    it(`${circuit} (${owner} owner): the circuit takes the mapped inputs and computes the model's public words`, async () => {
      const v = vector(circuit, owner);
      const files = await circuitArtifacts(circuit);
      const calculator = await CircomWitnessCalculator.load(files.wasm);
      const { values } = await calculator.calculate(
        MAPPERS[circuit](new VectorReader(v)),
      );
      expect(files.publicWords).toBe(v.public.length);
      expect(values.slice(1, 1 + files.publicWords)).toEqual(
        v.public.map(BigInt),
      );
    });
  }
});
