/**
 * The pool's verifier table, computed from contracts/libraries/CircuitIds.sol, the file DarkPool, DarkPoolAdmin and
 * the VerifierRegistry compile against. Nothing here lists circuit ids by hand: a circuit is an id below
 * CIRCUIT_COUNT with a non-zero statement length, its name is the CIRCUIT_* constant holding that id, and its
 * verifier is the generated contracts/verifiers/<Name>Verifier.sol. A rule id starts held shut, and an id in
 * EMPTY_AT_GENESIS (the second-proof slot) starts empty, so neither is wired to a verifier at genesis. The compliance
 * key proof's verifier is a row like the others: CIRCUIT_COMPLIANCE_KEY, live from genesis. deploy.ts compares every
 * row with the deployed registry's own answers before it goes on.
 */

import * as fs from "fs";
import * as path from "path";
import type { BaseContract } from "ethers";

export const CIRCUIT_IDS_SOURCE = "contracts/libraries/CircuitIds.sol";
const VERIFIERS_DIR = "contracts/verifiers";
const COMPLIANCE_KEY_CONSTANT = "CIRCUIT_COMPLIANCE_KEY";

export class CircuitTableError extends Error {
  constructor(detail: string) {
    super(`${CIRCUIT_IDS_SOURCE}: ${detail}`);
    this.name = "CircuitTableError";
  }
}

const UINT256_MAX = (1n << 256n) - 1n;

/** Reads every file-level `uint256 constant NAME = <expr>;` with comments removed. */
function constantExpressions(source: string): Map<string, string> {
  const code = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  const found = new Map<string, string>();
  const re = /\buint256\s+constant\s+([A-Z][A-Z0-9_]*)\s*=\s*([^;]+);/g;
  for (const m of code.matchAll(re)) {
    if (found.has(m[1]))
      throw new CircuitTableError(`${m[1]} is declared twice`);
    found.set(m[1], m[2].trim());
  }
  return found;
}

/**
 * Evaluates the expression grammar CircuitIds.sol uses: decimal and hex integers, earlier constants,
 * `type(uint256).max`, parentheses, `<<` and `|` (shift binds tighter, as in Solidity). Anything else is refused.
 */
function evaluate(
  name: string,
  expr: string,
  lookup: (ref: string) => bigint,
): bigint {
  const tokens = expr
    .replace(/type\s*\(\s*uint256\s*\)\s*\.\s*max/g, " __UINT256_MAX__ ")
    .match(/0x[0-9a-fA-F]+|[0-9]+|[A-Za-z_][A-Za-z0-9_]*|<<|\||\(|\)|\S/g);
  if (tokens === null) throw new CircuitTableError(`${name} has no value`);
  let at = 0;
  const peek = (): string | undefined => tokens[at];
  const take = (): string => {
    const t = tokens[at++];
    if (t === undefined)
      throw new CircuitTableError(`${name} = ${expr} ends early`);
    return t;
  };
  const primary = (): bigint => {
    const t = take();
    if (t === "(") {
      const v = orExpr();
      if (take() !== ")")
        throw new CircuitTableError(
          `${name} = ${expr}: unbalanced parentheses`,
        );
      return v;
    }
    if (t === "__UINT256_MAX__") return UINT256_MAX;
    if (/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(t)) return BigInt(t);
    if (/^[A-Z][A-Z0-9_]*$/.test(t)) return lookup(t);
    throw new CircuitTableError(
      `${name} = ${expr}: token "${t}" is outside the grammar this table reads`,
    );
  };
  const shiftExpr = (): bigint => {
    let v = primary();
    while (peek() === "<<") {
      take();
      v = (v << primary()) & UINT256_MAX;
    }
    return v;
  };
  const orExpr = (): bigint => {
    let v = shiftExpr();
    while (peek() === "|") {
      take();
      v |= shiftExpr();
    }
    return v;
  };
  const value = orExpr();
  if (at !== tokens.length) {
    throw new CircuitTableError(
      `${name} = ${expr}: unexpected "${tokens[at]}" after the value`,
    );
  }
  return value;
}

/** Every file-level uint256 constant of CircuitIds.sol, by name. */
export function circuitConstants(source: string): ReadonlyMap<string, bigint> {
  const exprs = constantExpressions(source);
  const values = new Map<string, bigint>();
  const resolving = new Set<string>();
  const resolve = (name: string): bigint => {
    const known = values.get(name);
    if (known !== undefined) return known;
    const expr = exprs.get(name);
    if (expr === undefined)
      throw new CircuitTableError(`constant ${name} is not declared`);
    if (resolving.has(name))
      throw new CircuitTableError(`constant ${name} refers to itself`);
    resolving.add(name);
    const value = evaluate(name, expr, resolve);
    resolving.delete(name);
    values.set(name, value);
    return value;
  };
  for (const name of exprs.keys()) resolve(name);
  return values;
}

export interface VerifierArtifact {
  /** Solidity source path relative to packages/evm-contracts. */
  readonly source: string;
  /** Contract name inside the source (generatedVerifierContract). */
  readonly contract: string;
  /** Contract file name without .sol, used as the record's verifier label. */
  readonly name: string;
  /** Circuit name in packages/circuits-circom: its build folder and its entry in the key manifest. */
  readonly circuit: string;
}

export interface CircuitSlot {
  readonly circuitId: number;
  /** The CIRCUIT_* constant holding this id. */
  readonly constant: string;
  readonly statementLength: number;
  readonly exit: boolean;
  readonly rule: boolean;
  /** The generated verifier installed at genesis; null for a slot held shut (every rule id). */
  readonly verifier: VerifierArtifact | null;
}

export interface CircuitTable {
  readonly circuitCount: number;
  readonly ruleBit: number;
  readonly exitMask: bigint;
  readonly slots: readonly CircuitSlot[];
  readonly constants: ReadonlyMap<string, bigint>;
}

function pascal(snake: string): string {
  return snake
    .toLowerCase()
    .split("_")
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join("");
}

/** The contract a generated verifier source declares: the verifier generator names it after its file. */
export function generatedVerifierContract(fileStem: string): string {
  return fileStem;
}

/** Hardhat's fully qualified name of the generated verifier `fileStem`, by default one of contracts/verifiers. */
export function generatedVerifierName(
  fileStem: string,
  dir: string = VERIFIERS_DIR,
): string {
  return `${dir}/${fileStem}.sol:${generatedVerifierContract(fileStem)}`;
}

export function generatedVerifier(
  root: string,
  fileStem: string,
  circuit: string,
): VerifierArtifact | null {
  const source = `${VERIFIERS_DIR}/${fileStem}.sol`;
  if (!fs.existsSync(path.join(root, source))) return null;
  return {
    source,
    contract: generatedVerifierContract(fileStem),
    name: fileStem,
    circuit,
  };
}

function requireConstant(
  constants: ReadonlyMap<string, bigint>,
  name: string,
): bigint {
  const v = constants.get(name);
  if (v === undefined) throw new CircuitTableError(`${name} is missing`);
  return v;
}

/**
 * The table for `source` (the text of CircuitIds.sol); `root` is packages/evm-contracts, where the generated
 * verifiers live. Throws when a plain circuit has no generated verifier or an id is named twice.
 */
export function circuitTable(source: string, root: string): CircuitTable {
  const constants = circuitConstants(source);
  const count = requireConstant(constants, "CIRCUIT_COUNT");
  const ruleBit = requireConstant(constants, "RULE_BIT");
  const lengths = requireConstant(constants, "STATEMENT_LENGTHS");
  const exitMask = requireConstant(constants, "EXIT_CIRCUITS");
  const emptyMask = requireConstant(constants, "EMPTY_AT_GENESIS");
  if (count > 256n)
    throw new CircuitTableError(
      `CIRCUIT_COUNT ${count} exceeds one byte table`,
    );
  const named = new Map<number, string>();
  for (const [name, value] of constants) {
    if (!name.startsWith("CIRCUIT_") || name === "CIRCUIT_COUNT") continue;
    if (value >= count) continue;
    const id = Number(value);
    const other = named.get(id);
    if (other !== undefined)
      throw new CircuitTableError(
        `id ${id} is named by both ${other} and ${name}`,
      );
    named.set(id, name);
  }
  const slots: CircuitSlot[] = [];
  for (let id = 0; id < Number(count); id++) {
    const statementLength = Number((lengths >> BigInt(8 * id)) & 0xffn);
    if (statementLength === 0) continue;
    const constant = named.get(id);
    if (constant === undefined)
      throw new CircuitTableError(
        `circuit id ${id} has a statement length but no CIRCUIT_* name`,
      );
    const rule = (BigInt(id) & ruleBit) !== 0n;
    const exit = ((exitMask >> BigInt(id)) & 1n) === 1n;
    const empty = ((emptyMask >> BigInt(id)) & 1n) === 1n;
    if (empty && exit)
      throw new CircuitTableError(
        `${constant} (id ${id}) is an exit circuit and cannot start empty`,
      );
    const suffix = constant.slice("CIRCUIT_".length);
    let verifier: VerifierArtifact | null = null;
    if (!rule && !empty) {
      verifier = generatedVerifier(
        root,
        `${pascal(suffix)}Verifier`,
        suffix.toLowerCase(),
      );
      if (verifier === null)
        throw new CircuitTableError(
          `${constant} (id ${id}) is a circuit with no generated verifier ${VERIFIERS_DIR}/${pascal(suffix)}Verifier.sol`,
        );
    }
    slots.push({
      circuitId: id,
      constant,
      statementLength,
      exit,
      rule,
      verifier,
    });
  }
  return {
    circuitCount: Number(count),
    ruleBit: Number(ruleBit),
    exitMask,
    slots,
    constants,
  };
}

export function loadCircuitTable(
  root: string = path.join(__dirname, ".."),
): CircuitTable {
  return circuitTable(
    fs.readFileSync(path.join(root, CIRCUIT_IDS_SOURCE), "utf8"),
    root,
  );
}

/** The row of the compliance key proof's verifier, which the pool asks about every new compliance key. */
export function complianceKeySlot(
  table: CircuitTable,
): CircuitSlot & { verifier: VerifierArtifact } {
  const slot = table.slots.find(
    (s): s is CircuitSlot & { verifier: VerifierArtifact } =>
      s.constant === COMPLIANCE_KEY_CONSTANT && s.verifier !== null,
  );
  if (slot === undefined)
    throw new CircuitTableError(
      `${COMPLIANCE_KEY_CONSTANT} is no live row of the table, so no verifier would check a compliance key`,
    );
  return slot;
}

/** The DarkPool InitParams field a plain circuit's genesis verifier fills: CIRCUIT_DEPOSIT -> depositVerifier. */
export function initFieldOf(slot: CircuitSlot): string {
  const p = pascal(slot.constant.slice("CIRCUIT_".length));
  return `${p.charAt(0).toLowerCase()}${p.slice(1)}Verifier`;
}

/** The registry's statement length for `circuitId`; 0 for an id it refuses as no circuit (UnknownCircuitId). */
export async function registryStatementLength(
  registry: BaseContract,
  circuitId: number,
): Promise<number> {
  try {
    return Number(await registry.getFunction("statementLength")(circuitId));
  } catch (e) {
    if (revertName(registry, e) === "UnknownCircuitId") return 0;
    throw e;
  }
}

/** The custom error a failed call reverted with, decoded by `contract`'s ABI; null when none decodes. Hardhat puts the
 *  revert data on `data`, anvil on `error.data` or `info.error.data`. */
export function revertName(contract: BaseContract, e: unknown): string | null {
  const err = e as {
    revert?: { name?: string };
    data?: unknown;
    error?: { data?: unknown };
    info?: { error?: { data?: unknown } };
  };
  if (typeof err?.revert?.name === "string") return err.revert.name;
  for (const data of [err?.data, err?.error?.data, err?.info?.error?.data]) {
    if (typeof data !== "string" || !data.startsWith("0x")) continue;
    const parsed = contract.interface.parseError(data);
    if (parsed !== null) return parsed.name;
  }
  return null;
}
