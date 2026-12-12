import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import {
  SWAP_SETTLE_CIRCUIT_ID,
  proveSwapIntent,
  proveSwapSettle,
  swapBoundHash,
  type ProofData,
  type SwapFee,
  type SwapIntentProof,
} from "@hisoka/prover";
import {
  fixedBase,
  swapIntentMessage,
  swapSettleMessage,
  swapTerms,
  type AffinePoint,
} from "@hisoka/wallets/note";
import type {
  KageSettlement,
  MockERC20,
  TimelockController,
  VerifierRegistry,
} from "../../typechain-types";
import { NO_BOUND } from "../helpers/settlementFixtures";
import { assetId as assetIdOf, dataHash } from "../helpers/statement";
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

// One pool on the generated verifiers, wired to a verifier registry under a timelocked governor, with the Kage
// settlement module and its generated verifier, and the real-proof swap builder the Kage suites share: the taker's
// intent on bb.js, the maker's settle on native bb.

/** The governor's delay floor, which every registry addition waits. */
export const GOVERNOR_DELAY = 3600;
// The proof system and key hashes scripts/deploy.ts registers the generated verifiers under.
const ULTRAHONK_PROOF_SYSTEM = ethers.id("ultrahonk-zk-keccak");
const VK_HASHES = JSON.parse(
  readFileSync(
    resolve(process.cwd(), "contracts/verifiers/vk-hashes.json"),
    "utf8",
  ),
) as Record<string, string>;
const CIRCUIT_NAMES = [
  "deposit",
  "withdraw",
  "transfer",
  "join",
  "split",
  "posting",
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
    registryFor: async (verifiers) => {
      registry = (await (
        await ethers.getContractFactory("VerifierRegistry")
      ).deploy(
        await timelock.getAddress(),
        GOVERNOR_DELAY,
        guardian.address,
        council.address,
        heldShut,
        verifiers.map((verifier, circuitId) => ({
          verifier,
          circuitId,
          statementVersion: 1,
          proofSystem: ULTRAHONK_PROOF_SYSTEM,
          keyHash: VK_HASHES[CIRCUIT_NAMES[circuitId]],
          kindMask: 0,
        })),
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
  const kageVerifier = await (
    await (
      await ethers.getContractFactory(
        "contracts/verifiers/KageVerifier.sol:HonkVerifier",
      )
    ).deploy()
  ).getAddress();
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

/** The registry call that registers the Kage module, with `preflight` as the valid settle proof it checks. */
export async function registerKageCall(
  chain: KageChain,
  preflight: { proof: string; publicInputs: readonly string[] },
): Promise<string> {
  return chain.registry.interface.encodeFunctionData(
    "registerSettlementModule",
    [
      await chain.settlement.getAddress(),
      chain.kageVerifier,
      await chain.settlement.NULLIFIER_COUNT(),
      await chain.settlement.OUTPUT_COUNT(),
      await chain.settlement.EXTRA_COUNT(),
      NO_BOUND,
      NO_BOUND,
      preflight.proof,
      [...preflight.publicInputs],
    ],
  );
}

/** What `settleSwap` takes besides the proof: one side's expiry and sender record. */
export interface SwapSide {
  expiry: bigint;
  record: [bigint, bigint];
}

export interface RealSwap {
  intent: SwapIntentProof;
  settle: ProofData;
  proof: string;
  publicInputs: string[];
  maker: SwapSide;
  taker: SwapSide;
  /** Taker change, taker received, maker received, maker change, taker fee, maker fee, as the pool inserts them. */
  outputs: Owned[];
  /** The fee payees the settle actually paid, taker's first, with each one's view key. */
  payees: [Payee, Payee];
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

/** A fee leg the settle mints in place of the one a party signed. */
export interface FeeOverride {
  value?: bigint;
  payee?: Payee;
}

export interface SwapTermsArgs {
  taker: Owned;
  maker: Owned;
  /** Everything the taker parts with, its fee included. */
  giveValue: bigint;
  receivedValue: bigint;
  takerMinReturn: bigint;
  makerMinReturn: bigint;
  /** The solver fee each side signs (0 when omitted) and the payee both name. */
  takerFee?: bigint;
  makerFee?: bigint;
  solver?: Payee;
  /** What the maker's settle mints instead of the signed fee legs, for the refusal tests. */
  settleTakerFee?: FeeOverride;
  settleMakerFee?: FeeOverride;
  /** Each side's expiry, in seconds after its proof time; the keystore window at most. */
  life?: bigint;
  /** Seconds the chain advances between the taker's intent proof and the maker's settle proof: a resting order. */
  makerAfter?: bigint;
  /** A wallet's own words for both sides (each party's seed-derived ephemerals and sender record), in place of fresh
   *  ephemerals and placeholder records. */
  own?: {
    ephs: {
      takerChange: bigint;
      takerReceived: bigint;
      makerReceived: bigint;
      makerChange: bigint;
      takerFee: bigint;
      makerFee: bigint;
    };
    records: { taker: [bigint, bigint]; maker: [bigint, bigint] };
  };
}

const LOW_64 = (1n << 64n) - 1n;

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

/**
 * Proves one swap against the pool's current root: the taker gives `giveValue` of its note's asset (its fee included)
 * for `receivedValue` of the maker's, both sides bound to this chain, the pool, the settle id and the module as the
 * only submitter. The taker's change and received outputs and the maker's received output and change are self notes;
 * the settle mints each side's fee note, in the asset it gives, to the solver.
 */
export async function proveSwap(
  chain: Pick<KageChain, "rp" | "settlement">,
  s: SwapTermsArgs,
): Promise<RealSwap> {
  const { rp } = chain;
  const life = s.life ?? REAL_KEYSTORE_WINDOW;
  const giveAsset = s.taker.note.assetId;
  const wantAsset = s.maker.note.assetId;
  const settlementModule = await chain.settlement.getAddress();
  const settleCtx = {
    chainId: rp.chainId,
    pool: rp.addresses.pool,
    settleCircuitId: SWAP_SETTLE_CIRCUIT_ID,
    settlementModule,
    keystoreWindow: REAL_KEYSTORE_WINDOW,
  };
  const side = async (
    who: Spender,
    terms: bigint,
    own?: [bigint, bigint],
  ): Promise<{
    bound: bigint;
    side: SwapSide;
    context: Awaited<ReturnType<RealProofPool["context"]>>;
  }> => {
    const context = await rp.context(0n);
    const now = context.timeWord & LOW_64;
    const record: [bigint, bigint] = own ?? [
      BigInt(ethers.keccak256(ethers.toUtf8Bytes(`record ${who.owner}`))) >> 8n,
      BigInt(ethers.keccak256(ethers.toUtf8Bytes(`record ${terms}`))) >> 8n,
    ];
    const bound = swapBoundHash(settleCtx, {
      now,
      expiry: now + life,
      termsCommitment: terms,
      dataHash: dataHash(record),
    });
    return {
      bound,
      side: { expiry: now + life, record },
      context: { ...context, boundParamsHash: bound },
    };
  };

  const takerSalt = BigInt(ethers.id(`taker salt ${s.taker.index}`)) >> 8n;
  const makerSalt = BigInt(ethers.id(`maker salt ${s.maker.index}`)) >> 8n;
  const solver = s.solver ?? (await payee(0x501e7n, 0x8501e7n));
  const takerFee = s.takerFee ?? 0n;
  const makerFee = s.makerFee ?? 0n;
  const takerTerms = await swapTerms({
    giveAssetId: giveAsset,
    giveValue: s.giveValue,
    wantAssetId: wantAsset,
    minReturn: s.takerMinReturn,
    feeValue: takerFee,
    feePayeeOwner: solver.spender.owner,
    feePayeeTag: solver.view.x,
    salt: takerSalt,
  });
  const makerTerms = await swapTerms({
    giveAssetId: wantAsset,
    giveValue: s.receivedValue + makerFee,
    wantAssetId: giveAsset,
    minReturn: s.makerMinReturn,
    feeValue: makerFee,
    feePayeeOwner: solver.spender.owner,
    feePayeeTag: solver.view.x,
    salt: makerSalt,
  });
  const paidTaker = {
    value: s.settleTakerFee?.value ?? takerFee,
    payee: s.settleTakerFee?.payee ?? solver,
  };
  const paidMaker = {
    value: s.settleMakerFee?.value ?? makerFee,
    payee: s.settleMakerFee?.payee ?? solver,
  };

  const t = s.taker.owner;
  const takerParents = packParents(s.taker.index, 0n);
  const tChange = await selfOutput(
    t,
    rp.c,
    giveAsset,
    s.taker.note.value - s.giveValue,
    takerParents,
    undefined,
    s.own?.ephs.takerChange,
  );
  const tReceived = await selfOutput(
    t,
    rp.c,
    wantAsset,
    s.receivedValue,
    takerParents,
    undefined,
    s.own?.ephs.takerReceived,
  );
  const taker = await side(t, takerTerms, s.own?.records.taker);
  const takerMessage = await swapIntentMessage(
    await spendNullifier(s.taker, rp.c),
    await noteLeaf(tChange.note),
    await noteLeaf(tReceived.note),
    taker.bound,
  );
  const takerInput = rp.mirror.input(s.taker);
  const intent = await proveSwapIntent({
    context: taker.context,
    spend: {
      ...(await rp.spender(t, takerMessage)),
      noteIn: takerInput.note,
      index: takerInput.index,
      path: takerInput.path,
    },
    giveValue: s.giveValue,
    change: tChange,
    received: tReceived,
  });

  if (s.makerAfter !== undefined) await time.increase(s.makerAfter);
  const m = s.maker.owner;
  const makerParents = packParents(s.maker.index, 0n);
  const mReceived = await selfOutput(
    m,
    rp.c,
    giveAsset,
    s.giveValue - paidTaker.value,
    makerParents,
    undefined,
    s.own?.ephs.makerReceived,
  );
  const mChange = await selfOutput(
    m,
    rp.c,
    wantAsset,
    s.maker.note.value - s.receivedValue - paidMaker.value,
    makerParents,
    undefined,
    s.own?.ephs.makerChange,
  );
  const tFee = await feeLeg(
    rp.c,
    giveAsset,
    paidTaker.value,
    paidTaker.payee,
    s.own?.ephs.takerFee,
  );
  const mFee = await feeLeg(
    rp.c,
    wantAsset,
    paidMaker.value,
    paidMaker.payee,
    s.own?.ephs.makerFee,
  );
  const maker = await side(m, makerTerms, s.own?.records.maker);
  const makerMessage = await swapSettleMessage(
    await spendNullifier(s.maker, rp.c),
    await noteLeaf(mReceived.note),
    await noteLeaf(mChange.note),
    maker.bound,
  );
  const makerInput = rp.mirror.input(s.maker);
  const settle = await proveSwapSettle({
    context: maker.context,
    intent,
    takerMinReturn: s.takerMinReturn,
    takerSalt,
    takerFee: tFee,
    spend: {
      ...(await rp.spender(m, makerMessage)),
      noteIn: makerInput.note,
      index: makerInput.index,
      path: makerInput.path,
    },
    makerMinReturn: s.makerMinReturn,
    makerSalt,
    makerFee: mFee,
    received: mReceived,
    change: mChange,
  });

  const owned = (o: { note: Owned["note"] }, owner: Spender): Owned => ({
    note: o.note,
    index: -1n,
    owner,
  });
  return {
    intent,
    settle,
    proof: ethers.hexlify(settle.proof),
    publicInputs: settle.publicInputs,
    maker: maker.side,
    taker: taker.side,
    outputs: [
      owned(tChange, t),
      owned(tReceived, t),
      owned(mReceived, m),
      owned(mChange, m),
      owned(tFee, paidTaker.payee.spender),
      owned(mFee, paidMaker.payee.spender),
    ],
    payees: [paidTaker.payee, paidMaker.payee],
  };
}

/** The six outputs at the leaf indexes the settlement inserted them at. */
export function placed(swap: RealSwap, indexes: readonly number[]): Owned[] {
  if (indexes.length !== 6)
    throw new Error(`a settlement inserts six notes, saw ${indexes.length}`);
  return swap.outputs.map((o, i) => ({ ...o, index: BigInt(indexes[i]) }));
}
