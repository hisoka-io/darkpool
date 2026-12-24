import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { proveSwapSide, type SelfOutput, type SwapFee } from "@hisoka/prover";
import { Fr } from "@hisoka/wallets";
import { fixedBase, taggedHash, type AffinePoint } from "@hisoka/wallets/note";
import type {
  KageSettlement,
  MockERC20,
  TimelockController,
  VerifierRegistry,
} from "../../typechain-types";
import { GROTH16_PROOF_SYSTEM } from "../../scripts/circuit-keys";
import type { PairPreflight } from "../../scripts/deploy";
import { NO_BOUND } from "../helpers/settlementFixtures";
import {
  CIRCUIT_COMPLIANCE_KEY,
  assetId as assetIdOf,
  boundParamsHash,
  type BoundContext,
} from "../helpers/statement";
import {
  PARENTS_HIDDEN,
  freshEph,
  keySpender,
  noteLeaf,
  outputNote,
  packParents,
  selfOutput,
  spendNullifier,
  type Owned,
  type Spender,
} from "../helpers/noteActions";
import { unlimitedOutflow } from "../helpers/poolGuards";
import { REAL_KEYSTORE_WINDOW, RealProofPool } from "../helpers/realProofPool";
import {
  deployVerifierAddress,
  fixtureProof,
  verifierKeyHash,
} from "../helpers/verifiers";
import { SETTLE_ID, SIDE } from "./pairFixtures";

// One pool on the generated verifiers, wired to a verifier registry under a timelocked governor, with the Kage
// settlement module and its generated verifier, and the real-proof swap builder the Kage suites share: each trader
// proves the one side statement about its own note, and the legs, the signed message and the bound hash are rebuilt
// here from the statement's word list (CircuitIds.sol).

/** The governor's delay floor, which every registry addition waits. */
export const GOVERNOR_DELAY = 3600;
/** The generated verifier of a Kage side proof. */
export const KAGE_VERIFIER = "KageSideVerifier";
const POOL_VERIFIERS = [
  "DepositVerifier",
  "WithdrawVerifier",
  "TransferVerifier",
  "JoinVerifier",
  "SplitVerifier",
  "PostingVerifier",
];

export interface KageChain {
  rp: RealProofPool;
  registry: VerifierRegistry;
  timelock: TimelockController;
  gov: HardhatEthersSigner;
  settlement: KageSettlement;
  kageVerifier: string;
  tokenB: MockERC20;
  assetB: bigint;
}

export async function deployKageChain(
  complianceSecret: bigint,
): Promise<KageChain> {
  const [admin, pauser, upgrader, council, guardian, gov] =
    await ethers.getSigners();
  const timelock = (await (
    await ethers.getContractFactory("TimelockController")
  ).deploy(
    GOVERNOR_DELAY,
    [gov.address],
    [gov.address],
    ethers.ZeroAddress,
  )) as unknown as TimelockController;
  const heldShut = await (
    await (await ethers.getContractFactory("RevertingVerifier")).deploy()
  ).getAddress();
  let registry: VerifierRegistry | undefined;
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser: council,
    complianceSecret,
    registryFor: async (verifiers, complianceKeyVerifier) => {
      const genesis = (verifier: string, circuitId: number, name: string) => ({
        verifier,
        circuitId,
        statementVersion: 1,
        proofSystem: GROTH16_PROOF_SYSTEM,
        keyHash: verifierKeyHash(name),
        kindMask: 0,
      });
      registry = (await (
        await ethers.getContractFactory("VerifierRegistry")
      ).deploy(
        await timelock.getAddress(),
        GOVERNOR_DELAY,
        guardian.address,
        council.address,
        heldShut,
        [
          ...verifiers.map((verifier, circuitId) =>
            genesis(verifier, circuitId, POOL_VERIFIERS[circuitId]),
          ),
          genesis(
            complianceKeyVerifier,
            CIRCUIT_COMPLIANCE_KEY,
            "ComplianceKeyVerifier",
          ),
        ],
      )) as unknown as VerifierRegistry;
      return registry.getAddress();
    },
  });
  if (registry === undefined) throw new Error("the registry was not deployed");
  await registry.bindPool(rp.addresses.pool);
  const tokenB = (await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("Want", "WANT", 18)) as unknown as MockERC20;
  await tokenB.mint(admin.address, 10n ** 24n);
  await tokenB.connect(admin).approve(rp.addresses.pool, 10n ** 24n);
  await unlimitedOutflow(rp.pool, await tokenB.getAddress(), upgrader.address);
  const kageVerifier = await deployVerifierAddress(KAGE_VERIFIER);
  const settlement = (await (
    await ethers.getContractFactory("KageSettlement")
  ).deploy(rp.addresses.pool)) as unknown as KageSettlement;
  return {
    rp,
    registry,
    timelock,
    gov,
    settlement,
    kageVerifier,
    tokenB,
    assetB: assetIdOf(await tokenB.getAddress(), rp.chainId),
  };
}

async function scheduled(chain: KageChain, data: string) {
  const target = await chain.registry.getAddress();
  const salt = ethers.hexlify(ethers.randomBytes(32));
  await chain.timelock
    .connect(chain.gov)
    .schedule(target, 0, data, ethers.ZeroHash, salt, GOVERNOR_DELAY);
  await time.increase(GOVERNOR_DELAY);
  return [target, 0, data, ethers.ZeroHash, salt] as const;
}

/** The governor's call to the registry, through the timelock after its delay. */
export async function govern(chain: KageChain, data: string) {
  const call = await scheduled(chain, data);
  return chain.timelock.connect(chain.gov).execute(...call);
}

/**
 * The same call simulated once its delay has passed. A node that mines a failing transaction (anvil) returns no
 * revert data for it, so a refusal is checked here, where the timelock passes the registry's error through.
 */
export async function governStatic(chain: KageChain, data: string) {
  const call = await scheduled(chain, data);
  return chain.timelock.connect(chain.gov).execute.staticCall(...call);
}

/**
 * The registry call that registers the Kage module with `swap` as the pair its preflight checks; the side of another
 * swap is the honest proof held for the verifier's key.
 */
export async function registerKageCall(
  chain: KageChain,
  swap: Pick<RealSwap, "taker" | "maker">,
): Promise<string> {
  const { a, b, other } = pairPreflight(swap);
  return chain.registry.interface.encodeFunctionData("registerPairModule", [
    await chain.settlement.getAddress(),
    chain.kageVerifier,
    NO_BOUND,
    NO_BOUND,
    a,
    b,
    other,
  ]);
}

/** The registry's pair preflight from a real swap. */
export function pairPreflight(
  swap: Pick<RealSwap, "taker" | "maker">,
): PairPreflight & Record<"a" | "b" | "other", { publicInputs: string[] }> {
  const side = ({ proof, publicInputs }: ProvenSide) => ({
    proof,
    publicInputs,
  });
  return {
    a: side(swap.taker),
    b: side(swap.maker),
    other: fixtureProof("kage_side"),
  };
}

/** One side as `settleSwap` takes it. */
export interface ProvenSide {
  proof: string;
  publicInputs: string[];
  expiry: bigint;
  record: [bigint, bigint];
}

export interface RealSwap {
  taker: ProvenSide;
  maker: ProvenSide;
  /** Taker change, received and fee, then maker change, received and fee, as the pool inserts them. */
  outputs: Owned[];
}

/** A solver: the spender a fee note is owned by, and the view key the fee's CEK is wrapped to. */
export interface Payee {
  spender: Spender;
  viewSecret: bigint;
  view: AffinePoint;
}

export async function payee(ask: bigint, nk: bigint): Promise<Payee> {
  const viewSecret = 0x71e3n + nk;
  return {
    spender: await keySpender(ask, nk),
    viewSecret,
    view: await fixedBase(viewSecret),
  };
}

/** A wallet's own words for a side (its seed-derived ephemerals and sender record), in place of fresh ones. */
export interface OwnSideWords {
  ephs: { change: bigint; received: bigint; fee: bigint };
  record: [bigint, bigint];
}

export interface SideArgs {
  input: Owned;
  /** What the other side receives; the fee and the change come on top out of the input. */
  give: bigint;
  want: { assetId: bigint; value: bigint };
  fee: bigint;
  solver: Payee;
  /** Shared by both sides of one swap: it hides the legs. */
  salt: bigint;
  /** The one nullifier this side settles with, or zero for anyone's. */
  partner: bigint;
  /** The side's expiry, in seconds after its proof time. */
  life: bigint;
  own?: OwnSideWords;
}

const LOW_64 = (1n << 64n) - 1n;
/** A capacity tag: the first 8 bytes of keccak256 of its label. */
const tag = (label: string): bigint =>
  BigInt(ethers.dataSlice(ethers.id(label), 0, 8));
const SWAP_LEG = tag("hisoka.howl.swap.leg");
const MSG_SWAP_SIDE = tag("hisoka.howl.msg.swap.side");
const SWAP_ACTION_PARAMS = ethers.keccak256(
  ethers.AbiCoder.defaultAbiCoder().encode(
    ["bytes32"],
    [ethers.id("hisoka.howl.action.swap")],
  ),
);

const hash = async (t: bigint, words: readonly bigint[]): Promise<bigint> =>
  (
    await taggedHash(
      t,
      words.map((w) => new Fr(w)),
    )
  ).toBigInt();

async function feeLeg(
  c: AffinePoint,
  assetId: bigint,
  value: bigint,
  to: Payee,
  eph: bigint = freshEph(),
): Promise<SwapFee> {
  return {
    note: await outputNote({
      c,
      eph,
      owner: to.spender.owner,
      assetId,
      value,
      parents: PARENTS_HIDDEN,
    }),
    eph,
    payeeIsAccount: false,
    payeeAk: to.spender.ak,
    payeeHandle: 0n,
    payeeNkX: to.spender.nkPub.x,
    payeeOwnerTag: to.spender.ownerTag,
    payeeView: to.view,
  };
}

/** Proves one trader's side against the pool's current root, bound to this chain, the pool, the side statement id and
 *  the module as the only submitter. Its change and what it receives are self notes; its fee goes to the solver. */
export async function proveSide(
  { rp, settlement }: Pick<KageChain, "rp" | "settlement">,
  s: SideArgs,
): Promise<{ side: ProvenSide; outputs: Owned[] }> {
  const who = s.input.owner;
  const { assetId, value } = s.input.note;
  const parents = packParents(s.input.index, 0n);
  const self = (asset: bigint, amount: bigint, eph?: bigint) =>
    selfOutput(who, rp.c, asset, amount, parents, undefined, eph);
  const change: SelfOutput = await self(
    assetId,
    value - s.give - s.fee,
    s.own?.ephs.change,
  );
  const received = await self(
    s.want.assetId,
    s.want.value,
    s.own?.ephs.received,
  );
  const fee = await feeLeg(rp.c, assetId, s.fee, s.solver, s.own?.ephs.fee);

  const context = await rp.context(0n);
  const record: [bigint, bigint] = s.own?.record ?? [
    BigInt(ethers.id(`record ${who.owner}`)) >> 8n,
    BigInt(ethers.id(`record ${s.input.index}`)) >> 8n,
  ];
  const ctx: BoundContext = {
    submitter: await settlement.getAddress(),
    expiry: (context.timeWord & LOW_64) + s.life,
    record,
  };
  const bound = boundParamsHash({
    chainId: rp.chainId,
    pool: rp.addresses.pool,
    circuitId: Number(SETTLE_ID),
    ctx,
    actionParams: SWAP_ACTION_PARAMS,
  });
  const giveLeg = await hash(SWAP_LEG, [assetId, s.give, s.salt]);
  const wantLeg = await hash(SWAP_LEG, [s.want.assetId, s.want.value, s.salt]);
  const message = await hash(MSG_SWAP_SIDE, [
    await spendNullifier(s.input, rp.c),
    await noteLeaf(change.note),
    await noteLeaf(received.note),
    await noteLeaf(fee.note),
    s.solver.view.x,
    giveLeg,
    wantLeg,
    s.partner,
    bound,
  ]);
  const input = rp.mirror.input(s.input);
  const proof = await proveSwapSide({
    context: { ...context, boundParamsHash: bound },
    spend: {
      ...(await rp.spender(who, message)),
      noteIn: input.note,
      index: input.index,
      path: input.path,
    },
    giveValue: s.give,
    salt: s.salt,
    partner: s.partner,
    change,
    received,
    fee,
  });
  const owned = (note: Owned["note"], owner: Spender): Owned => ({
    note,
    index: -1n,
    owner,
  });
  return {
    side: {
      proof: ethers.hexlify(proof.proof),
      publicInputs: proof.publicInputs,
      expiry: ctx.expiry,
      record,
    },
    outputs: [
      owned(change.note, who),
      owned(received.note, who),
      owned(fee.note, s.solver.spender),
    ],
  };
}

export interface SwapTermsArgs {
  taker: Owned;
  maker: Owned;
  /** Everything the taker parts with, its fee included. */
  giveValue: bigint;
  receivedValue: bigint;
  /** The solver fee each side pays in the asset it gives (0 when omitted) and the payee both name. */
  takerFee?: bigint;
  makerFee?: bigint;
  solver?: Payee;
  /** Each side's expiry, in seconds after its proof time; the keystore window when omitted, the most it may be. */
  life?: bigint;
  /** Seconds the chain advances between the taker's proof and the maker's: a resting order. */
  makerAfter?: bigint;
  own?: { taker: OwnSideWords; maker: OwnSideWords };
}

/** Both sides of `s` as the arguments of proveSide: the taker open to anyone, the maker naming the taker's note. */
export async function swapSides(
  chain: Pick<KageChain, "rp">,
  s: SwapTermsArgs,
): Promise<{ taker: SideArgs; maker: SideArgs }> {
  const shared = {
    solver: s.solver ?? (await payee(0x501e7n, 0x8501e7n)),
    salt: BigInt(ethers.id(`salt ${s.taker.index} ${s.maker.index}`)) >> 8n,
    life: s.life ?? REAL_KEYSTORE_WINDOW,
  };
  const takerFee = s.takerFee ?? 0n;
  const passed = s.giveValue - takerFee;
  return {
    taker: {
      ...shared,
      input: s.taker,
      give: passed,
      want: { assetId: s.maker.note.assetId, value: s.receivedValue },
      fee: takerFee,
      partner: 0n,
      own: s.own?.taker,
    },
    maker: {
      ...shared,
      input: s.maker,
      give: s.receivedValue,
      want: { assetId: s.taker.note.assetId, value: passed },
      fee: s.makerFee ?? 0n,
      partner: await spendNullifier(s.taker, chain.rp.c),
      own: s.own?.maker,
    },
  };
}

/** Proves one swap, the taker first. */
export async function proveSwap(
  chain: Pick<KageChain, "rp" | "settlement">,
  s: SwapTermsArgs,
): Promise<RealSwap> {
  const args = await swapSides(chain, s);
  const taker = await proveSide(chain, args.taker);
  if (s.makerAfter !== undefined) await time.increase(s.makerAfter);
  const maker = await proveSide(chain, args.maker);
  return {
    taker: taker.side,
    maker: maker.side,
    outputs: [...taker.outputs, ...maker.outputs],
  };
}

/** Where the six output leaves sit, as (side, word), in the order the pool inserts them. */
export const OUTPUT_LEAVES = (["taker", "maker"] as const).flatMap((side) =>
  [SIDE.change, SIDE.received, SIDE.fee].map((at) => ({ side, at })),
);

/** The six outputs at the leaf indexes the settlement inserted them at. */
export function placed(swap: RealSwap, indexes: readonly number[]): Owned[] {
  if (indexes.length !== 6)
    throw new Error(`a settlement inserts six notes, saw ${indexes.length}`);
  return swap.outputs.map((o, i) => ({ ...o, index: BigInt(indexes[i]) }));
}
