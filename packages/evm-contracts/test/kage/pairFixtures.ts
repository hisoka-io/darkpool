import { ethers, upgrades } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type {
  DarkPool,
  KeyHashVerifier,
  Keystore,
  MockERC20,
  PairControllerHarness,
  StatementHashVerifier,
  StubVerifier,
} from "../../typechain-types";
import {
  KEY_7G,
  keyProof,
  proofOf,
  type JubjubKey,
} from "../helpers/complianceKey";
import { FR } from "../helpers/statement";

// The side statement of a pair settlement (CircuitIds.sol PAIR_SIDE_WORDS) and the pool it settles on, rebuilt here
// from the statement's word list so a test compares two descriptions of one layout.

export { FR };
export {
  KEY_11G,
  KEY_5G,
  KEY_7G,
  KEY_MIXED_ORDER,
  proofOf,
} from "../helpers/complianceKey";

export const SIDE_WORDS = 34;
export const SIDE = {
  bound: 0,
  timeWord: 1,
  ksRoot: 2,
  hookRoot: 3,
  keyX: 4,
  keyY: 5,
  nullifier: 6,
  root: 7,
  give: 8,
  want: 9,
  partner: 10,
  feeTag: 11,
  feeCekWrap: 12,
  change: 13,
  received: 20,
  fee: 27,
} as const;
/** The pair module layout: two nullifiers, six notes, and the marker in place of a module word count. */
export const PAIR_LAYOUT = [2, 6, 255] as const;
export const SETTLE_ID = 32n;
export const NO_BOUND = 2n ** 32n - 1n;
export const KEYSTORE_WINDOW = 6n * 60n * 60n;

const abi = ethers.AbiCoder.defaultAbiCoder();

export const b32 = (v: bigint): string =>
  ethers.zeroPadValue(ethers.toBeHex(v), 32);

let nextWord = 0x9a1700n;
/** A fresh field word. */
export function freshWord(): bigint {
  nextWord += 1n;
  return BigInt(ethers.keccak256(b32(nextWord))) % FR;
}

export interface SidePair {
  proof: string;
  publicInputs: string[];
}

/** A statement with its StatementHashVerifier proof, made after every edit to the words. */
export function proven(publicInputs: readonly string[]): SidePair {
  return { proof: proofOf(publicInputs), publicInputs: [...publicInputs] };
}

export interface PairPool {
  darkPool: DarkPool;
  stub: StubVerifier;
  hashVerifier: StatementHashVerifier;
  keyVerifier: KeyHashVerifier;
  keystore: Keystore;
  token: MockERC20;
  libraries: Record<string, string>;
  admin: HardhatEthersSigner;
  pauser: HardhatEthersSigner;
  upgrader: HardhatEthersSigner;
  user: HardhatEthersSigner;
  hardPauser: HardhatEthersSigner;
}

/** The pool's linked libraries, deployed and linked here so this fixture depends on no shared deploy helper. */
export async function deployPoolLibraries(): Promise<Record<string, string>> {
  const address = async (name: string, libraries?: Record<string, string>) => {
    const c = await (
      await ethers.getContractFactory(name, { libraries })
    ).deploy();
    await c.waitForDeployment();
    return c.getAddress();
  };
  const Poseidon2 = await address("Poseidon2");
  const OutflowLedger = await address("OutflowLedger");
  const DarkPoolAdmin = await address("DarkPoolAdmin", {
    Poseidon2,
    OutflowLedger,
  });
  const DarkPoolModules = await address("DarkPoolModules", { Poseidon2 });
  return { Poseidon2, DarkPoolAdmin, DarkPoolModules, OutflowLedger };
}

export interface PoolOptions {
  complianceKey?: JubjubKey;
  keyProof?: string;
  keyVerifier?: string;
  registry?: string;
  hardPauser?: string;
  circuitVerifiers?: readonly string[];
}

/**
 * DarkPool with every circuit on an accept-all StubVerifier, the compliance key under a KeyHashVerifier proof of
 * [x, y], a StatementHashVerifier in no slot for the suites that register a module on it, and a fresh Keystore. The upgrader also holds the registry role unless `registry` is given.
 */
export async function deployPairPool(
  options: PoolOptions = {},
): Promise<PairPool> {
  const [admin, pauser, upgrader, user, hardPauser] = await ethers.getSigners();
  const libraries = await deployPoolLibraries();
  const stub = (await (
    await ethers.getContractFactory("StubVerifier")
  ).deploy()) as unknown as StubVerifier;
  const stubAddr = await stub.getAddress();
  const hashVerifier = (await (
    await ethers.getContractFactory("StatementHashVerifier")
  ).deploy()) as unknown as StatementHashVerifier;
  const keyVerifier = (await (
    await ethers.getContractFactory("KeyHashVerifier")
  ).deploy()) as unknown as KeyHashVerifier;
  const keystore = (await (
    await ethers.getContractFactory("Keystore")
  ).deploy(stubAddr, stubAddr, KEYSTORE_WINDOW)) as unknown as Keystore;
  const key = options.complianceKey ?? KEY_7G;
  const circuits = options.circuitVerifiers ?? Array<string>(6).fill(stubAddr);
  const params: DarkPool.InitParamsStruct = {
    depositVerifier: circuits[0],
    withdrawVerifier: circuits[1],
    transferVerifier: circuits[2],
    joinVerifier: circuits[3],
    splitVerifier: circuits[4],
    postingVerifier: circuits[5],
    keystore: await keystore.getAddress(),
    compliancePkX: key[0],
    compliancePkY: key[1],
    initialAdminDelay: 0,
    initialAdmin: admin.address,
    pauser: pauser.address,
    upgrader: upgrader.address,
    verifierRegistry: options.registry ?? upgrader.address,
    hardPauser: options.hardPauser ?? hardPauser.address,
    complianceKeyVerifier:
      options.keyVerifier ?? (await keyVerifier.getAddress()),
    complianceKeyProof: options.keyProof ?? keyProof(key),
  };
  const darkPool = (await upgrades.deployProxy(
    await ethers.getContractFactory("DarkPool", {
      libraries: {
        Poseidon2: libraries.Poseidon2,
        DarkPoolAdmin: libraries.DarkPoolAdmin,
        DarkPoolModules: libraries.DarkPoolModules,
        OutflowLedger: libraries.OutflowLedger,
      },
    }),
    [params],
    {
      kind: "uups",
      initializer: "initialize",
      unsafeAllow: ["external-library-linking"],
    },
  )) as unknown as DarkPool;
  const token = (await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("Seed", "SEED", 18)) as unknown as MockERC20;
  await token.mint(admin.address, 10n ** 24n);
  await token.approve(await darkPool.getAddress(), ethers.MaxUint256);
  return {
    darkPool,
    stub,
    hashVerifier,
    keyVerifier,
    keystore,
    token,
    libraries,
    admin,
    pauser,
    upgrader,
    user,
    hardPauser,
  };
}

export async function deployPairController(
  darkPool: DarkPool,
): Promise<PairControllerHarness> {
  return (await (
    await ethers.getContractFactory("PairControllerHarness")
  ).deploy(await darkPool.getAddress())) as unknown as PairControllerHarness;
}

/** bound_params_hash (docs/design/note-format.md section 7) over the BLS12-381 scalar field. */
export function boundHash(b: {
  chainId: bigint;
  pool: string;
  circuitId: bigint;
  submitter: string;
  expiry: bigint;
  actionParams: string;
  record: readonly [bigint, bigint];
}): bigint {
  return (
    BigInt(
      ethers.keccak256(
        abi.encode(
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
            ethers.id("hisoka.howl.bound"),
            b.chainId,
            b.pool,
            b.circuitId,
            b.submitter,
            b.expiry,
            b.actionParams,
            ethers.keccak256(abi.encode(["uint256", "uint256"], b.record)),
          ],
        ),
      ),
    ) % FR
  );
}

/** A deposit statement the accept-all deposit verifier takes: it inserts `leaf` so the next checkpoint has a new root. */
export async function depositWords(
  f: PairPool,
  value: bigint,
): Promise<string[]> {
  const chainId = (await ethers.provider.getNetwork()).chainId;
  const [cx, cy] = await f.darkPool.complianceKey();
  const pi = Array.from({ length: 12 }, () => b32(freshWord()));
  pi[0] = b32(
    boundHash({
      chainId,
      pool: await f.darkPool.getAddress(),
      circuitId: 0n,
      submitter: ethers.ZeroAddress,
      expiry: 0n,
      actionParams: ethers.keccak256(
        abi.encode(["bytes32"], [ethers.id("hisoka.howl.action.deposit")]),
      ),
      record: [0n, 0n],
    }),
  );
  pi[1] = b32(cx);
  pi[2] = b32(cy);
  pi[5] = b32(value);
  pi[6] = b32(BigInt(await f.token.getAddress()) | (chainId << 160n));
  return pi;
}

export const OPEN_CONTEXT = {
  submitter: ethers.ZeroAddress,
  expiry: 0n,
  record: [0n, 0n] as [bigint, bigint],
};

export interface SpendWords {
  timeWord: bigint;
  ksRoot: string;
  hookRoot: bigint;
  key: readonly [bigint, bigint];
  root: string;
}

/** The pool's current spend context: latest checkpoint root and its stamp, latest block time, keystore root, hook root. */
export async function spendWords(f: PairPool): Promise<SpendWords> {
  const [root] = await f.darkPool.latestCheckpoint();
  const [savedAt] = await f.darkPool.rootStamp(root);
  const block = await ethers.provider.getBlock("latest");
  if (block === null) throw new Error("no latest block on the test chain");
  const [, hookRoot] = await f.darkPool.spendContext();
  const [cx, cy] = await f.darkPool.complianceKey();
  return {
    timeWord: BigInt(block.timestamp) | (savedAt << 64n),
    ksRoot: await f.keystore.currentRoot(),
    hookRoot,
    key: [cx, cy],
    root,
  };
}

/** One side statement over `w`: fresh bound hash, nullifier, legs, fee words and notes, and a zero partner. */
export function sideWords(w: SpendWords): string[] {
  const pi = Array.from({ length: SIDE_WORDS }, () => b32(freshWord()));
  pi[SIDE.timeWord] = b32(w.timeWord);
  pi[SIDE.ksRoot] = w.ksRoot;
  pi[SIDE.hookRoot] = b32(w.hookRoot);
  pi[SIDE.keyX] = b32(w.key[0]);
  pi[SIDE.keyY] = b32(w.key[1]);
  pi[SIDE.root] = w.root;
  pi[SIDE.partner] = b32(0n);
  return pi;
}

/**
 * Two side statements of one swap over `wa` and `wb`: each side's give leg is the other's want leg. `edit` changes
 * words before the proofs are made, so both proofs stay valid for what is submitted.
 */
export function pairWords(
  wa: SpendWords,
  wb: SpendWords = wa,
  edit?: (a: string[], b: string[]) => void,
): [SidePair, SidePair] {
  const a = sideWords(wa);
  const b = sideWords(wb);
  b[SIDE.want] = a[SIDE.give];
  b[SIDE.give] = a[SIDE.want];
  edit?.(a, b);
  return [proven(a), proven(b)];
}
