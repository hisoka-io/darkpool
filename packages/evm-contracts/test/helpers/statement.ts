import { ethers } from "hardhat";
import type { DarkPool, Keystore } from "../../typechain-types";

// The pool's statement layouts (contracts/libraries/CircuitIds.sol and the DarkPool entrypoint NatSpec) and the
// bound-parameters hash (docs/design/note-format.md section 7), rebuilt here independently of NoteLib so a test
// compares two implementations.

/** BLS12-381 scalar field order, the modulus of every statement word. */
export const FR =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

export const CIRCUIT = {
  DEPOSIT: 0,
  WITHDRAW: 1,
  TRANSFER: 2,
  JOIN: 3,
  SPLIT: 4,
} as const;
export type CircuitId = (typeof CIRCUIT)[keyof typeof CIRCUIT];

export const STATEMENT_LENGTH: Record<CircuitId, number> = {
  [CIRCUIT.DEPOSIT]: 12,
  [CIRCUIT.WITHDRAW]: 18,
  [CIRCUIT.TRANSFER]: 26,
  [CIRCUIT.JOIN]: 16,
  [CIRCUIT.SPLIT]: 22,
};

/** The posting circuit: a partial note's core and ciphertext, [bound, C.x, C.y, core, eph_x, ct x5]. */
export const CIRCUIT_POSTING = 5;
export const POSTING_LENGTH = 10;

/** The second-proof slot: a second proof system's verifier over one word, filled by governance after deployment. */
export const CIRCUIT_DUAL_PROOF = 6;

/** The compliance key proof's slot: the verifier of the statement [x, y] the pool asks about every new key. */
export const CIRCUIT_COMPLIANCE_KEY = 7;
export const COMPLIANCE_KEY_LENGTH = 2;

/** Where each spend statement keeps its note root. */
export const ROOT_INDEX: Record<Exclude<CircuitId, 0>, number> = {
  [CIRCUIT.WITHDRAW]: 9,
  [CIRCUIT.TRANSFER]: 7,
  [CIRCUIT.JOIN]: 8,
  [CIRCUIT.SPLIT]: 7,
};

/** The keystore window every test keystore runs with: a superseded root stays spendable this long. */
export const KEYSTORE_WINDOW = 6n * 60n * 60n;

const abi = ethers.AbiCoder.defaultAbiCoder();
export const BOUND_DOMAIN = ethers.id("hisoka.howl.bound");
export const ACTION_WITHDRAW = ethers.id("hisoka.howl.action.withdraw");
export const ACTION_FEE = ethers.id("hisoka.howl.action.fee");
export const FEE_DOMAIN = ethers.id("hisoka.howl.fee");

/** CircuitIds.sol RULE_BIT: a family's rule id is its plain id with this bit set, under the family's action_params. */
export const RULE_BIT = 8;

/** action_params of the actions with no parameters of their own: keccak256(abi.encode(ACTION_<kind>)). */
export const PLAIN_ACTION_PARAMS: Readonly<Record<number, string>> = {
  0: ethers.keccak256(
    abi.encode(["bytes32"], [ethers.id("hisoka.howl.action.deposit")]),
  ),
  2: ethers.keccak256(
    abi.encode(["bytes32"], [ethers.id("hisoka.howl.action.transfer")]),
  ),
  3: ethers.keccak256(
    abi.encode(["bytes32"], [ethers.id("hisoka.howl.action.join")]),
  ),
  4: ethers.keccak256(
    abi.encode(["bytes32"], [ethers.id("hisoka.howl.action.split")]),
  ),
};

export interface BoundContext {
  submitter: string;
  expiry: bigint;
  record: [bigint, bigint];
}

/** Anyone may submit, no expiry, an all-zero sender record. */
export const OPEN_CONTEXT: BoundContext = {
  submitter: ethers.ZeroAddress,
  expiry: 0n,
  record: [0n, 0n],
};

export const b32 = (v: bigint): string =>
  ethers.zeroPadValue(ethers.toBeHex(v), 32);

/** data_hash of a sender record with no rule blob. */
export function dataHash(record: readonly [bigint, bigint]): string {
  return ethers.keccak256(abi.encode(["uint256", "uint256"], record));
}

export interface BoundInputs {
  chainId: bigint;
  pool: string;
  circuitId: number;
  ctx: BoundContext;
  /** Defaults to the circuit's plain action parameters for deposit, transfer, join and split, otherwise zero. */
  actionParams?: string;
}

export function boundParamsHash(p: BoundInputs): bigint {
  const encoded = abi.encode(
    [
      "bytes32",
      "uint256",
      "address",
      "uint256",
      "address",
      "uint64",
      "bytes32",
      "bytes32",
    ],
    [
      BOUND_DOMAIN,
      p.chainId,
      p.pool,
      p.circuitId,
      p.ctx.submitter,
      p.ctx.expiry,
      p.actionParams ??
        PLAIN_ACTION_PARAMS[p.circuitId & ~RULE_BIT] ??
        ethers.ZeroHash,
      dataHash(p.ctx.record),
    ],
  );
  return BigInt(ethers.keccak256(encoded)) % FR;
}

export function withdrawActionParams(
  recipient: string,
  intent: string,
): string {
  return ethers.keccak256(
    abi.encode(
      ["bytes32", "address", "bytes32"],
      [ACTION_WITHDRAW, recipient, intent],
    ),
  );
}

export function feeActionParams(adapter: string, intent: string): string {
  return ethers.keccak256(
    abi.encode(
      ["bytes32", "address", "bytes32"],
      [ACTION_FEE, adapter, intent],
    ),
  );
}

/** intent_hash of a fee withdraw: the paired action's bound hash and pairing key, and the payment id. */
export function feeIntentHash(
  pairedBoundHash: bigint,
  pairedKey: bigint,
  paymentId: string,
): string {
  return ethers.keccak256(
    abi.encode(
      ["bytes32", "uint256", "uint256", "bytes32"],
      [FEE_DOMAIN, pairedBoundHash, pairedKey, paymentId],
    ),
  );
}

/** asset_id of an ERC-20: token + chain_id * 2^160 (kind 0). */
export function assetId(token: string, chainId: bigint): bigint {
  return BigInt(token) | (chainId << 160n);
}

export function timeWord(proofNow: bigint, rootTime: bigint): bigint {
  return proofNow | (rootTime << 64n);
}

export interface SpendWords {
  chainId: bigint;
  pool: string;
  ctx: BoundContext;
  actionParams?: string;
  timeWord: bigint;
  ksRoot: string;
  hookRoot: bigint;
  compliance: readonly [bigint, bigint];
  root: string;
}

/**
 * The pool's current context for a spend: the latest checkpoint root with its stamp as root_time, the latest block
 * time as proofNow, the keystore's current root and the pool's current hook root.
 */
export async function currentSpendWords(
  pool: DarkPool,
  keystore: Keystore,
  ctx: BoundContext = OPEN_CONTEXT,
): Promise<SpendWords> {
  const [root] = await pool.latestCheckpoint();
  const [savedAt] = await pool.rootStamp(root);
  const block = await ethers.provider.getBlock("latest");
  if (block === null) throw new Error("no latest block on the test chain");
  const [, hook] = await pool.spendContext();
  const [cx, cy] = await pool.complianceKey();
  return {
    chainId: (await ethers.provider.getNetwork()).chainId,
    pool: await pool.getAddress(),
    ctx,
    timeWord: timeWord(BigInt(block.timestamp), savedAt),
    ksRoot: await keystore.currentRoot(),
    hookRoot: hook,
    compliance: [cx, cy],
    root,
  };
}

let nextWord = 0x5eed00n;
/** A fresh field word, so every stub statement spends new nullifiers and inserts new leaves. */
export function freshWord(): bigint {
  nextWord += 1n;
  return BigInt(ethers.keccak256(b32(nextWord))) % FR;
}

/**
 * A spend statement for `circuitId` over `w`: the six-word prefix, the root at its index, fresh nullifiers and
 * output words, and on withdraw `recipient`, `value` and `asset` at [6], [7] and [10].
 */
export function spendStatement(
  circuitId: Exclude<CircuitId, 0>,
  w: SpendWords,
  withdraw?: {
    recipient: string;
    value: bigint;
    asset: bigint;
    intent: string;
  },
): string[] {
  const pi: string[] = Array.from({ length: STATEMENT_LENGTH[circuitId] }, () =>
    b32(freshWord()),
  );
  let actionParams = w.actionParams;
  if (circuitId === CIRCUIT.WITHDRAW) {
    if (withdraw === undefined)
      throw new Error("a withdraw statement needs its recipient words");
    pi[6] = b32(BigInt(withdraw.recipient));
    pi[7] = b32(withdraw.value);
    pi[10] = b32(withdraw.asset);
    actionParams ??= withdrawActionParams(withdraw.recipient, withdraw.intent);
  }
  pi[0] = b32(
    boundParamsHash({
      chainId: w.chainId,
      pool: w.pool,
      circuitId,
      ctx: w.ctx,
      actionParams,
    }),
  );
  pi[1] = b32(w.timeWord);
  pi[2] = w.ksRoot;
  pi[3] = b32(w.hookRoot);
  pi[4] = b32(w.compliance[0]);
  pi[5] = b32(w.compliance[1]);
  pi[ROOT_INDEX[circuitId]] = w.root;
  return pi;
}

/** A deposit statement minting `leaf` for `value` of `token`, bound to `ctx` at `pool`. */
export async function depositStatement(
  pool: DarkPool,
  token: string,
  value: bigint,
  leaf: string = b32(freshWord()),
  ctx: BoundContext = OPEN_CONTEXT,
): Promise<string[]> {
  const chainId = (await ethers.provider.getNetwork()).chainId;
  const [cx, cy] = await pool.complianceKey();
  const pi: string[] = Array.from({ length: 12 }, () => b32(freshWord()));
  pi[0] = b32(
    boundParamsHash({
      chainId,
      pool: await pool.getAddress(),
      circuitId: CIRCUIT.DEPOSIT,
      ctx,
    }),
  );
  pi[1] = b32(cx);
  pi[2] = b32(cy);
  pi[3] = leaf;
  pi[5] = b32(value);
  pi[6] = b32(assetId(token, chainId));
  return pi;
}

/** A settlement module's registered layout: spent notes, output notes, module words. */
export interface ModuleLayout {
  k: number;
  m: number;
  e: number;
}

/** CircuitIds.moduleStatementLength: a spend context per spent note, the module words, nullifiers, root, outputs. */
export function moduleStatementLength({ k, m, e }: ModuleLayout): number {
  return 3 + 5 * k + e + 7 * m;
}

/** Where party p's spend words start: the six-word prefix for the first party, four words for each other. */
export function moduleContextIndex(party: number): number {
  return party === 0 ? 0 : 2 + 4 * party;
}

export function moduleNullifierIndex(layout: ModuleLayout): number {
  return moduleContextIndex(layout.k) + layout.e;
}

export function moduleRootIndex(layout: ModuleLayout): number {
  return moduleNullifierIndex(layout) + layout.k;
}

/** Party p's spend words where they differ from the shared `SpendWords`. */
export interface PartyWords {
  timeWord?: bigint;
  ksRoot?: string;
  hookRoot?: bigint;
}

/**
 * A module statement over `w` that passes every check the pool makes before verifying: every party's time word,
 * keystore root and hook root from `w` unless `parties` overrides them, the compliance key and root from `w`, and
 * fresh bound hashes, module words, nullifiers and outputs.
 */
export function moduleStatement(
  layout: ModuleLayout,
  w: SpendWords,
  parties: readonly PartyWords[] = [],
): string[] {
  const pi: string[] = Array.from(
    { length: moduleStatementLength(layout) },
    () => b32(freshWord()),
  );
  for (let p = 0; p < layout.k; p++) {
    const at = moduleContextIndex(p);
    const own = parties[p] ?? {};
    pi[at + 1] = b32(own.timeWord ?? w.timeWord);
    pi[at + 2] = own.ksRoot ?? w.ksRoot;
    pi[at + 3] = b32(own.hookRoot ?? w.hookRoot);
  }
  pi[4] = b32(w.compliance[0]);
  pi[5] = b32(w.compliance[1]);
  pi[moduleRootIndex(layout)] = w.root;
  return pi;
}
