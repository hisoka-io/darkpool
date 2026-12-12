import { expect } from "chai";
import { ethers } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { proveDeposit, provePosting, proveWithdraw } from "@hisoka/prover";
import { KeystoreTree } from "@hisoka/wallets/keystore";
import {
  addressGenerationKey,
  type AddressGenerationKey,
  incomingViewingKey,
  type IssuedAddress,
  SeedRoot,
  type SpendingKey,
} from "@hisoka/wallets/keys";
import {
  ComplianceKeyRing,
  DepositLane,
  InMemoryDepositCounters,
  issueAddress,
  noteTreeFromHistory,
  type PoolHistory,
  readPoolHistory,
  restoreSeed,
} from "@hisoka/wallets/state";
import {
  assembleAdaptorSpend,
  assembleDeposit,
  assemblePayeePosting,
  type AssembledPosting,
  type BoundContextWords,
  type OwnedNote,
  type PoolBinding,
  type SpendChainView,
} from "@hisoka/wallets/tx";
import type {
  DarkPool,
  MockERC20,
  ScriptedAdaptor,
} from "../../typechain-types";
import { assetId } from "../helpers/statement";
import { unlimitedOutflow } from "../helpers/poolGuards";
import { RealProofPool } from "../helpers/realProofPool";

// The wallet's own posting builders on a real pool with real proofs: a public payer's escrow into a posting the
// payee proved on its posting lane, and an adaptor spend whose completion the spender's postings prove. A wiped
// wallet gets both completed notes back from its seed and the pool's logs alone.

const PHRASE =
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const C_SECRET = 0x0c0ffee5eedn;
const LOG_SPAN = 64;
const ANSWER = ethers.id("onAdaptorSpend(address,uint256,bytes)").slice(0, 10);

const ctxOf = (c: BoundContextWords) => ({
  submitter: c.submitter,
  expiry: c.expiry,
  record: c.record,
});

const postingArg = async (p: AssembledPosting) => {
  const proof = await provePosting(p.witness);
  return {
    proof: proof.proof,
    publicInputs: proof.publicInputs,
    ctx: ctxOf(p.context),
  };
};

describe("Wallet posting builders on a real pool, restored from the seed", function () {
  this.timeout(1_800_000);

  let rp: RealProofPool;
  let pool: DarkPool;
  let payer: HardhatEthersSigner;
  let relayer: HardhatEthersSigner;
  let tokenOut: MockERC20;
  let adaptor: ScriptedAdaptor;
  let assetOut: bigint;
  let chainId: bigint;
  let at: PoolBinding;
  let seed: SeedRoot;
  let spending: SpendingKey;
  let gen: AddressGenerationKey;
  let startBlock: number;
  const postingLane = DepositLane.openPosting(
    new InMemoryDepositCounters(),
    0n,
    null,
  );
  const depositLane = DepositLane.open(new InMemoryDepositCounters(), 0n, null);

  async function history(): Promise<PoolHistory> {
    const toBlock = await ethers.provider.getBlockNumber();
    return readPoolHistory(ethers.provider, {
      chainId,
      pool: rp.addresses.pool,
      keystore: rp.addresses.keystore,
      fromBlock: startBlock,
      keystoreFromBlock: startBlock,
      toBlock,
      keystoreRoot: BigInt(
        await rp.keystore.currentRoot({ blockTag: toBlock }),
      ),
      maxBlockSpan: LOG_SPAN,
    });
  }

  /** The words a spend proves against, read from the pool's logs as a wallet reads them. */
  async function chainView(): Promise<SpendChainView> {
    const h = await history();
    const tree = await noteTreeFromHistory(h);
    if (
      BigInt((await pool.latestCheckpoint())[0]) !== tree.getRoot().toBigInt()
    )
      await (await pool.checkpoint()).wait();
    const [root] = await pool.latestCheckpoint();
    const [savedAt] = await pool.rootStamp(root);
    const block = await ethers.provider.getBlock("latest");
    if (block === null) throw new Error("no latest block");
    const ks = await KeystoreTree.fromEvents(
      h.keystore.events,
      BigInt(await rp.keystore.currentRoot()),
    );
    const [, hookRoot] = await pool.spendContext();
    const ring = ComplianceKeyRing.from(h.complianceKeys);
    return {
      root: BigInt(root),
      rootTime: savedAt,
      keystore: { root: ks.root(), currentAt: BigInt(block.timestamp) },
      hookRoot,
      compliance: ring.current().key,
      ring,
      path: (i) => tree.getMerklePath(Number(i)).map((f) => f.toBigInt()),
    };
  }

  const address = (d: bigint, highest: bigint | null): Promise<IssuedAddress> =>
    issueAddress(
      gen,
      spending.recovery(rp.addresses.pool),
      chainId,
      d,
      highest,
    );

  before(async function () {
    let admin: HardhatEthersSigner;
    let pauser: HardhatEthersSigner;
    let upgrader: HardhatEthersSigner;
    let hardPauser: HardhatEthersSigner;
    [admin, pauser, upgrader, relayer, hardPauser] = await ethers.getSigners();
    payer = admin;
    startBlock = await ethers.provider.getBlockNumber();
    rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    pool = rp.pool;
    chainId = rp.chainId;
    at = {
      chainId,
      pool: rp.addresses.pool,
      submitter: ethers.ZeroAddress,
      expiry: 0n,
    };
    tokenOut = (await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("Out", "OUT", 18)) as unknown as MockERC20;
    adaptor = (await (
      await ethers.getContractFactory("ScriptedAdaptor")
    ).deploy()) as unknown as ScriptedAdaptor;
    await tokenOut.mint(await adaptor.getAddress(), 10n ** 24n);
    await unlimitedOutflow(pool, await tokenOut.getAddress(), upgrader.address);
    assetOut = assetId(await tokenOut.getAddress(), chainId);
    seed = await SeedRoot.fromMnemonic(PHRASE);
    spending = await seed.account(0n, null);
    gen = addressGenerationKey(
      await incomingViewingKey(spending.fullViewingKey),
    );
  });

  it("a public payer pays the payee's own posting, and a wiped payee restores the completed note from its posting lane", async function () {
    const to = await address(0n, null);
    const reservation = await postingLane.reserve();
    const view = await chainView();
    const block = await ethers.provider.getBlock("latest");
    if (block === null) throw new Error("no latest block");
    const posting = await assemblePayeePosting({
      spending,
      at,
      compliance: view.compliance,
      to,
      keystore: null,
      reservation,
      assetId: rp.asset,
      minValue: 100n,
      refundTo: payer.address,
      expiry: BigInt(block.timestamp) + 86_400n,
    });
    const terms = {
      core: posting.terms.core,
      assetId: posting.terms.assetId,
      minValue: posting.terms.minValue,
      refundTo: posting.terms.refundTo,
      expiry: posting.terms.expiry,
    };
    await (await pool.connect(payer).payPosting(terms, 250n)).wait();
    await (
      await pool
        .connect(relayer)
        .completePosting(terms, 250n, await postingArg(posting))
    ).wait();
    await postingLane.landed(reservation);

    const [restored] = await restoreSeed(seed, await history());
    expect(restored.heldApart).to.deep.equal([]);
    const completed = restored.notes.filter((n) => n.origin === "completed");
    expect(
      completed.map((n) => [n.d, n.note.assetId, n.note.value]),
    ).to.deep.equal([[0n, rp.asset, 250n]]);
    expect(completed[0].note.owner).to.equal(to.owner);
    expect(restored.postingLanes).to.deep.equal([
      { lane: 0n, highestCounter: 0n },
    ]);
  });

  it("an adaptor spend completes the spender's postings, and a wiped wallet restores its change and the completed note", async function () {
    const to = await address(1n, 0n);
    const reservation = await depositLane.reserve();
    const dep = await assembleDeposit({
      spending,
      at,
      compliance: (await chainView()).compliance,
      to,
      keystore: null,
      reservation,
      assetId: rp.asset,
      value: 1_000n,
    });
    const depProof = await proveDeposit(dep.witness);
    const depReceipt = await (
      await pool
        .connect(payer)
        .deposit(depProof.proof, depProof.publicInputs, ctxOf(dep.context))
    ).wait();
    if (depReceipt === null) throw new Error("no deposit receipt");
    await depositLane.landed(reservation);
    const h = await history();
    const leafIndex = h.actions[h.actions.length - 1]?.outputs[0].leafIndex;
    if (leafIndex === undefined) throw new Error("no deposit row");
    const input: OwnedNote = {
      note: dep.output.output.note,
      leaf: dep.output.output.leaf,
      leafIndex,
      d: to.d,
      nkX: to.address.nkX,
      holder: dep.output.holder,
    };

    const data = ethers.AbiCoder.defaultAbiCoder().encode(
      ["address[]", "uint256[]", "bytes", "bytes4"],
      [[await tokenOut.getAddress()], [777n], "0x", ANSWER],
    );
    const spend = await assembleAdaptorSpend({
      spending,
      at,
      view: await chainView(),
      keystore: null,
      input,
      value: 300n,
      target: await adaptor.getAddress(),
      data,
      cores: [{ assetId: assetOut, minValue: 700n }],
      to,
      expiry: 0n,
    });
    const proof = await proveWithdraw(spend.witness);
    await (
      await pool.connect(relayer).withdrawToAdaptor(
        proof.proof,
        proof.publicInputs,
        ctxOf(spend.context),
        {
          data: spend.completion.data,
          cores: spend.completion.cores.map((c) => ({ ...c })),
          refund: spend.completion.refund,
          expiry: spend.completion.expiry,
        },
        await Promise.all(spend.postings.map(postingArg)),
      )
    ).wait();
    expect(await adaptor.lastValue()).to.equal(300n);

    const after = await history();
    expect(after.actions[after.actions.length - 1].circuit).to.equal("adaptor");
    const [restored] = await restoreSeed(seed, after);
    expect(restored.heldApart).to.deep.equal([]);
    const by = (origin: string) =>
      restored.notes
        .filter((n) => n.origin === origin && n.d === 1n)
        .map((n) => [n.note.assetId, n.note.value, n.spentIn]);
    expect(by("deposit")).to.deep.equal([
      [rp.asset, 1_000n, after.actions.length - 1],
    ]);
    expect(by("change")).to.deep.equal([[rp.asset, 700n, null]]);
    expect(by("completed")).to.deep.equal([[assetOut, 777n, null]]);
    expect(restored.nextAddress).to.equal(2n);
  });
});
