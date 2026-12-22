import { ethers, upgrades } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type {
  DarkPool,
  Keystore,
  MockERC20,
  PairControllerHarness,
  StatementHashVerifier,
  StubVerifier,
} from "../../typechain-types";

// The side statement of a pair settlement (CircuitIds.sol PAIR_SIDE_WORDS) and the pool it settles on, rebuilt here
// from the statement's word list so a test compares two descriptions of one layout.

/** BLS12-381 scalar field order. */
export const FR =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

/** 7*G, 5*G and 11*G on Jubjub as (x, y) = (Edwards y, Edwards x): prime-order keys. */
export const KEY_7G: readonly [bigint, bigint] = [
  0x3c493c78419c7cc5d07721405a8f736de62e21a0d9c877a44c7e8f7a53d069f0n,
  0x6a9c4646e21b0090f82894e77a4c05ea9da9580b66996c272cc133e42099381fn,
];
export const KEY_5G: readonly [bigint, bigint] = [
  0x52e89296dc23c170390ee73c5f00ef2f532943fe9f7869cebf2cd7ba4585569en,
  0x58bb4d87a7f00b0af420f3f879c5e8f9d2187a0e5caf4a9cda29c3b6a63f70aen,
];
export const KEY_11G: readonly [bigint, bigint] = [
  0x2456b44ce4d259a923ca6786f5cc79154f13317bb2b59a2e9156037daca9f604n,
  0x12c49b6a863295c8697d153bea9ba9923d2f812c5211cae487a72ae19a000b41n,
];
/** On the curve and outside the prime-order subgroup: 7*G plus a point of order 8. */
export const KEY_MIXED_ORDER: readonly [bigint, bigint] = [
  0x0afc4e2140fd225bef3c49f38e9df7d1abb25bd8985898518eba5c1450b98646n,
  0x32df6d2a933480e7ff36cdee3a8437a286bcdb514191288e98e84a439b60c27an,
];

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

/** StatementHashVerifier's proof of a statement: the hash of its packed words. */
export function proofOf(statement: readonly string[]): string {
  return ethers.keccak256(ethers.concat([...statement]));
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
  complianceKey?: readonly [bigint, bigint];
  keyProof?: string;
  keyVerifier?: string;
  registry?: string;
  hardPauser?: string;
  circuitVerifiers?: readonly string[];
}

/**
 * DarkPool with every circuit on an accept-all StubVerifier, the compliance key under a StatementHashVerifier proof
 * of [x, y], and a fresh Keystore. The upgrader also holds the registry role unless `registry` is given.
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
      options.keyVerifier ?? (await hashVerifier.getAddress()),
    complianceKeyProof: options.keyProof ?? proofOf([b32(key[0]), b32(key[1])]),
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
