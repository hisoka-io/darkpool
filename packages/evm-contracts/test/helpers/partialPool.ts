import { ethers, upgrades } from "hardhat";
import type { Log, TransactionReceipt } from "ethers";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { COMPLIANCE_PK } from "./fixtures";
import type {
  PartialCompletionHarness,
  PartialNoteHash,
  PartialSwapAdaptor,
  PartialActionBundle,
  Poseidon2,
  MockERC20,
} from "../../typechain-types";
import {
  type NoteFields,
  assetIdOf,
  coreOf,
  encrypt,
  leafOf,
  plaintextOf,
} from "./partialNote";

// A pool with partial-note completion, every circuit on an accept-all verifier, and a scripted adaptor holding the
// output tokens. Shared by the completion tests and the completion gas bench.

export const CHAIN_ID = 31337n;
export const PAY = 0;
export const COMPLETE = 1;
export const CALL = 2;
export const NO_CORE = ethers.ZeroHash;

export const b32 = (v: bigint): string => ethers.toBeHex(v, 32);

export type Step = PartialSwapAdaptor.StepStruct;
const step = (
  op: number,
  token: string,
  amount: bigint,
  core: string,
  target: string,
  data: string,
): Step => ({ op, token, amount, core, target, data });
export const pay = (token: string, amount: bigint): Step =>
  step(PAY, token, amount, NO_CORE, ethers.ZeroAddress, "0x");
export const complete = (token: string, core: bigint): Step =>
  step(COMPLETE, token, 0n, b32(core), ethers.ZeroAddress, "0x");
export const call = (
  target: string,
  data: string,
  approveToken = ethers.ZeroAddress,
  approveAmount = 0n,
): Step => step(CALL, approveToken, approveAmount, NO_CORE, target, data);

export const CEK = 0x1c0ffee5eedn;
export const NK_X = 0x0bead5n;
export const MEMO: [bigint, bigint] = [0x6d656d6f31n, 0x6d656d6f32n];
export const EPH_X =
  0x0e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9en;

export async function deployPartialPool() {
  const [deployer, alice, hardPauser] = await ethers.getSigners();
  const poseidon2 = (await (
    await ethers.getContractFactory("Poseidon2")
  ).deploy()) as unknown as Poseidon2;
  const noteHash = (await (
    await ethers.getContractFactory("PartialNoteHash")
  ).deploy()) as unknown as PartialNoteHash;
  const stub = await (await ethers.getContractFactory("StubVerifier")).deploy();
  const libs = await deployDarkPoolLibraries(await poseidon2.getAddress());
  const factory = await ethers.getContractFactory("PartialCompletionHarness", {
    libraries: { ...libs, PartialNoteHash: await noteHash.getAddress() },
  });
  const s = await stub.getAddress();
  const pool = (await upgrades.deployProxy(
    factory,
    [
      [
        s,
        s,
        s,
        s,
        s,
        s,
        s,
        s,
        s,
        s,
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        0,
        deployer.address,
        deployer.address,
        deployer.address,
        deployer.address,
        hardPauser.address,
      ],
    ],
    { kind: "uups", unsafeAllow: ["external-library-linking"] },
  )) as unknown as PartialCompletionHarness;
  await pool.waitForDeployment();
  const poolAddr = await pool.getAddress();

  const erc20 = await ethers.getContractFactory("MockERC20");
  const deployToken = async (name: string, symbol: string) =>
    (await erc20.deploy(name, symbol, 18)) as unknown as MockERC20;
  const tokenIn = await deployToken("In", "IN");
  const tokenOut = await deployToken("Out", "OUT");
  const tokenOther = await deployToken("Other", "OTH");
  const adaptor = (await (
    await ethers.getContractFactory("PartialSwapAdaptor")
  ).deploy(poolAddr)) as unknown as PartialSwapAdaptor;
  const adaptorAddr = await adaptor.getAddress();
  await tokenIn.mint(poolAddr, 10n ** 24n);
  await tokenOut.mint(adaptorAddr, 1n << 130n);
  await tokenOther.mint(adaptorAddr, 10n ** 24n);
  const bundle = (await (
    await ethers.getContractFactory("PartialActionBundle")
  ).deploy()) as unknown as PartialActionBundle;
  return {
    pool,
    poolAddr,
    poseidon2,
    noteHash,
    tokenIn,
    tokenOut,
    tokenOther,
    tokenOutAddr: await tokenOut.getAddress(),
    tokenOtherAddr: await tokenOther.getAddress(),
    adaptor,
    adaptorAddr,
    bundle,
    alice,
  };
}

export type Fixture = Awaited<ReturnType<typeof deployPartialPool>>;

export interface Prepared {
  note: NoteFields;
  core: bigint;
  leaf: bigint;
  ctFull: bigint[];
  ctPartial: bigint[];
}

export async function prepareNote(
  token: string,
  value: bigint,
): Promise<Prepared> {
  const note: NoteFields = {
    noteVersion: 1n,
    noteType: 0n,
    conditionsHash: 0n,
    parents: 3n + 5n * (1n << 32n),
    cMintX: 0x3333n,
    owner: 0x0a11ce0000000000000000000000000000000000000000000000000000000001n,
    psi: 0x05e1n,
    assetId: assetIdOf(token, CHAIN_ID),
    value,
  };
  const core = await coreOf(note);
  const leaf = await leafOf(core, note.assetId, value);
  const ctFull = await encrypt(CEK, core, plaintextOf(note, NK_X, MEMO));
  const ctPartial = await encrypt(
    CEK,
    core,
    plaintextOf({ ...note, assetId: 0n, value: 0n }, NK_X, MEMO),
  );
  return { note, core, leaf, ctFull, ctPartial };
}

/** Mint `p` through the production deposit path (accept-all verifier), the reference a completion must match. */
export async function depositNote(
  f: Fixture,
  p: Prepared,
  token: string,
  value: bigint,
): Promise<TransactionReceipt> {
  const erc20 = token === f.tokenOutAddr ? f.tokenOut : f.tokenOther;
  await erc20.mint(f.alice.address, value);
  await erc20.connect(f.alice).approve(f.poolAddr, value);
  const inputs = [
    b32(COMPLIANCE_PK[0]),
    b32(COMPLIANCE_PK[1]),
    b32(p.leaf),
    b32(EPH_X),
    b32(value),
    ethers.zeroPadValue(token, 32),
    ...p.ctFull.map(b32),
  ];
  const receipt = await (
    await f.pool.connect(f.alice).deposit("0x", inputs)
  ).wait();
  if (receipt === null) throw new Error("deposit produced no receipt");
  return receipt;
}

export function output(
  p: Prepared,
  token: string,
  minValue: bigint,
): PartialCompletionHarness.PartialOutputStruct {
  return {
    core: b32(p.core),
    asset: token,
    minValue,
    ephX: EPH_X,
    ciphertext: p.ctPartial.map(b32),
  };
}

export function runData(f: Fixture, steps: Step[]): string {
  return f.adaptor.interface.encodeFunctionData("run", [steps]);
}

export async function spend(
  f: Fixture,
  steps: Step[],
  outputs: PartialCompletionHarness.PartialOutputStruct[],
  selfComplete = false,
): Promise<TransactionReceipt> {
  const fn = selfComplete
    ? f.pool.spendIntoAdaptorSelfComplete
    : f.pool.spendIntoAdaptor;
  const tx = await fn(
    await f.tokenIn.getAddress(),
    100n,
    f.adaptorAddr,
    runData(f, steps),
    outputs,
  );
  const receipt = await tx.wait();
  if (receipt === null) throw new Error("spend produced no receipt");
  return receipt;
}

export function poolLogs(f: Fixture, receipt: TransactionReceipt): Log[] {
  return receipt.logs.filter(
    (l) => l.address.toLowerCase() === f.poolAddr.toLowerCase(),
  );
}

export function newNoteLogs(f: Fixture, receipt: TransactionReceipt): Log[] {
  const topic = f.pool.interface.getEvent("NewNote").topicHash;
  return poolLogs(f, receipt).filter((l) => l.topics[0] === topic);
}
