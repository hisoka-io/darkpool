import { expect } from "chai";
import { artifacts, ethers } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { ContractTransactionReceipt, Interface } from "ethers";
import {
  BUNDLE_EXECUTOR_INTERFACE,
  buildBundle,
  DARK_POOL_INTERFACE,
  decodeHowlPayment,
  encodeBundleExecute,
  encodeDepositETH,
  encodeWithdrawETH,
  HOWL_PAYMENT_PROFILE,
  HOWL_WITHDRAW_ACTION_GAS_LIMIT,
  howlCheckpointAction,
  howlPaymentGasLimit,
  howlPaymentSource,
  howlTreeAllowanceGas,
  KAGE_SETTLEMENT_INTERFACE,
  type PairedAction,
  pairedPoolAction,
  REWARD_POOL_INTERFACE,
  WETH_ROUTER_INTERFACE,
  wethUnwrapIntent,
} from "@hisoka/adaptors";
import { assetId, feeIntentHash } from "@hisoka/wallets/note";
import {
  JOIN_WORDS,
  type OwnedNote,
  SPLIT_WORDS,
  TRANSFER_WORDS,
  WITHDRAW_WORDS,
} from "@hisoka/wallets/tx";
import type {
  BundleExecutor,
  DarkPool,
  HowlPaymentAdapter,
  MockERC20,
  MockWETH9,
  NoxEntryPoint,
  NoxRewardPool,
  WethRouter,
} from "../../typechain-types";
import {
  callsOf,
  deployNoxPaymentStack,
  frameGiven,
  gasFrames,
} from "../helpers/noxStack";
import { unlimitedOutflow } from "../helpers/poolGuards";
import { PoolWallet, type Proven } from "../helpers/poolWallet";
import { RealProofPool } from "../helpers/realProofPool";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  currentSpendWords,
  depositStatement,
  OPEN_CONTEXT,
  spendStatement,
} from "../helpers/statement";

// The adaptors' builders against the compiled contracts: every call they encode is the call the contract declares,
// and a wallet's prove-only action with its fee withdraw settles through the real EntryPoint, payment adapter and pool
// with real proofs. The traced frames hold the payment profile's gas figures to this pool.

const USER = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const PAYEE =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const C_SECRET = 0xfee5eedn;
const EXIT_FEE = 3n;
const NETWORK_FEE = 1n;
const FEE = EXIT_FEE + NETWORK_FEE;
const FEE_NOTE_VALUE = 1_000n;
/** A profile figure is rounded up from its trace; one more than this above the trace is stale. */
const STALE_BPS = 1_500n;

const QUOTE_TYPES = {
  ExecutionQuote: [
    { name: "quoteVersion", type: "uint8" },
    { name: "chainId", type: "uint256" },
    { name: "entryPoint", type: "address" },
    { name: "exitAddress", type: "address" },
    { name: "clientIntentId", type: "bytes32" },
    { name: "paymentAdapter", type: "address" },
    { name: "paymentId", type: "bytes32" },
    { name: "feeAsset", type: "address" },
    { name: "exitFee", type: "uint256" },
    { name: "networkFee", type: "uint256" },
    { name: "paymentGasLimit", type: "uint256" },
    { name: "actionTarget", type: "address" },
    { name: "actionCalldataHash", type: "bytes32" },
    { name: "actionGasLimit", type: "uint256" },
    { name: "trackedAssetsHash", type: "bytes32" },
    { name: "maximumTransactionGas", type: "uint256" },
    { name: "maximumFeePerGas", type: "uint256" },
    { name: "returnDataLimit", type: "uint256" },
    { name: "validAfterUnix", type: "uint64" },
    { name: "validUntilUnix", type: "uint64" },
    { name: "quoteNonce", type: "uint256" },
  ],
};

const b32 = (v: bigint): string => ethers.toBeHex(v, 32);

describe("Adaptor calls are the calls the compiled contracts declare", function () {
  const compiled = async (name: string): Promise<Interface> =>
    new ethers.Interface((await artifacts.readArtifact(name)).abi);
  const CONTRACTS = [
    ["DarkPool", DARK_POOL_INTERFACE],
    ["BundleExecutor", BUNDLE_EXECUTOR_INTERFACE],
    ["WethRouter", WETH_ROUTER_INTERFACE],
    ["KageSettlement", KAGE_SETTLEMENT_INTERFACE],
  ] as const;

  it("every fragment the adaptors encode or decode is a function the compiled contract declares", async function () {
    for (const [name, ours] of [
      ...CONTRACTS,
      ["NoxRewardPool", REWARD_POOL_INTERFACE] as const,
    ]) {
      const theirs = await compiled(name);
      let checked = 0;
      ours.forEachFunction((f) => {
        const signature = f.format("sighash");
        const declared = theirs.getFunction(signature);
        expect(declared, `${name}.${signature}`).to.not.equal(null);
        expect(declared?.selector).to.equal(f.selector);
        expect(declared?.stateMutability, `${name}.${signature}`).to.equal(
          f.stateMutability,
        );
        checked += 1;
      });
      expect(checked).to.be.greaterThan(0);
    }
  });

  it("every compiled call that carries a statement is one the fee check reads or refuses by name", async function () {
    const poolAddr = "0x00000000000000000000000000000000000000b1";
    const noSpend = new Set(["completePosting"]);
    const source = howlPaymentSource({
      chainId: 31337n,
      pool: poolAddr,
      adapter: "0x00000000000000000000000000000000000000ad",
      feeAsset: "0x00000000000000000000000000000000000000fa",
      feeNoteNullifier: b32(0xfeen),
      feeNoteValue: 1n,
      paired: {
        target: poolAddr,
        call: DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
        boundHash: 1n,
        key: 2n,
      },
      pairedFrameGas: 1n,
      proveFeeWithdraw: () => Promise.reject(new Error("never proves")),
    });
    let carriers = 0;
    for (const [name] of CONTRACTS) {
      const iface = await compiled(name);
      iface.forEachFunction((f) => {
        if (!f.format("sighash").includes("bytes32[]")) return;
        if (noSpend.has(f.name)) return;
        carriers += 1;
        // Empty arguments never decode: a call the check knows is refused, an unknown one passes unread.
        expect(
          () => source.checkAction({ data: ethers.getBytes(f.selector) }),
          f.format("sighash"),
        ).to.throw(/arguments do not decode|module settlement/);
      });
    }
    expect(carriers).to.equal(13);
  });
});

describe("Howl payment source on the real EntryPoint, adapter and pool", function () {
  this.timeout(1_800_000);

  let rp: RealProofPool;
  let pool: DarkPool;
  let token: MockERC20;
  let entryPoint: NoxEntryPoint;
  let adapter: HowlPaymentAdapter;
  let rewardPool: NoxRewardPool;
  let holder: HardhatEthersSigner;
  let upgrader: HardhatEthersSigner;
  let exit: HardhatEthersSigner;
  let wallet: PoolWallet;
  let payee: PoolWallet;
  let poolAddr: string;
  let tokenAddr: string;
  let adapterAddr: string;
  let asset: bigint;
  let nonce = 0n;
  const traced: Record<string, bigint[]> = {};

  const note = (value: bigint): Promise<OwnedNote> =>
    wallet.deposit(holder, asset, value);

  function record(kind: string, gas: bigint): void {
    (traced[kind] ??= []).push(gas);
  }

  /** Settles `paired` and its fee from `feeNote` through the EntryPoint, as an exit would, and traces the frames. */
  async function pay(
    paired: PairedAction,
    feeNote: OwnedNote,
    pairedFrameGas?: bigint,
    leafCount?: bigint,
  ): Promise<{ receipt: ContractTransactionReceipt; fee: Proven }> {
    const feeNullifier = await wallet.nullifierOf(feeNote);
    const proved: { fee?: Proven } = {};
    const source = howlPaymentSource({
      ...(leafCount === undefined ? {} : { leafCount }),
      chainId: rp.chainId,
      pool: poolAddr,
      adapter: adapterAddr,
      feeAsset: tokenAddr,
      feeNoteNullifier: b32(feeNullifier),
      feeNoteValue: feeNote.note.value,
      paired,
      ...(pairedFrameGas === undefined ? {} : { pairedFrameGas }),
      proveFeeWithdraw: async (request) => {
        proved.fee = await wallet.proveFee(
          feeNote,
          request.amount,
          request.adapter,
          request.paired,
        );
        return proved.fee;
      },
    });
    const action = howlCheckpointAction(
      poolAddr,
      await pool.getNextLeafIndex(),
    );
    source.checkAction(action);
    // The fee is proven against a saved root; a quote is signed only once that root exists.
    await wallet.view();
    const block = await ethers.provider.getBlock("latest");
    if (block === null) throw new Error("no latest block");
    nonce += 1n;
    const quote = {
      quoteVersion: 1,
      chainId: rp.chainId,
      entryPoint: await entryPoint.getAddress(),
      exitAddress: exit.address,
      clientIntentId: ethers.id(`intent ${nonce}`),
      paymentAdapter: source.adapter,
      paymentId: ethers.hexlify(source.paymentId),
      feeAsset: source.feeAsset,
      exitFee: EXIT_FEE,
      networkFee: NETWORK_FEE,
      paymentGasLimit: source.gasLimit,
      actionTarget: action.target,
      actionCalldataHash: ethers.keccak256(action.data),
      actionGasLimit: action.gasLimit,
      trackedAssetsHash: ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(["address[]"], [[]]),
      ),
      maximumTransactionGas: source.gasLimit + action.gasLimit + 600_000n,
      maximumFeePerGas: ethers.parseUnits("100", "gwei"),
      returnDataLimit: 256n,
      validAfterUnix: BigInt(block.timestamp) - 1n,
      validUntilUnix: BigInt(block.timestamp) + 600n,
      quoteNonce: nonce,
    };
    const signature = await exit.signTypedData(
      {
        name: "NoxEntryPoint",
        version: "1",
        chainId: quote.chainId,
        verifyingContract: quote.entryPoint,
      },
      QUOTE_TYPES,
      quote,
    );
    const executionId = await entryPoint.executionId(quote);
    const paymentData = await source.buildPaymentData({
      executionId: ethers.getBytes(executionId),
      amount: FEE,
      feeAsset: tokenAddr,
    });
    const fee = proved.fee;
    if (fee === undefined) throw new Error("no fee was proven");
    expect(paymentData.length).to.equal(source.paymentDataLength);

    const sent = decodeHowlPayment(ethers.hexlify(paymentData));
    const intent = await adapter.feeIntent(
      sent.paired.boundHash,
      sent.paired.key,
      executionId,
    );
    expect(intent).to.equal(
      feeIntentHash(paired.boundHash, paired.key, executionId),
    );
    expect(sent.fee.context).to.eql(fee.context);
    expect(await adapter.feeBoundHash(intent, fee.context)).to.equal(
      fee.boundParamsHash,
    );
    expect(BigInt(await adapter.WITHDRAW_INPUTS())).to.equal(
      BigInt(WITHDRAW_WORDS.length),
    );

    const exitCredit = await rewardPool.claimableExit(exit.address, tokenAddr);
    const receipt = await (
      await entryPoint
        .connect(exit)
        .execute(quote, signature, action.data, [], paymentData, {
          gasLimit: quote.maximumTransactionGas,
        })
    ).wait();
    if (receipt === null) throw new Error("the paid execution was not mined");
    const settled = receipt.logs
      .map((l) => entryPoint.interface.parseLog(l))
      .find((l) => l?.name === "PaidExecutionSettled");
    expect(settled?.args.executionId).to.equal(executionId);
    expect(settled?.args.actionSuccess).to.equal(true);
    expect(await rewardPool.claimableExit(exit.address, tokenAddr)).to.equal(
      exitCredit + EXIT_FEE,
    );
    expect(await pool.isNullifierSpent(b32(feeNullifier))).to.equal(true);
    expect(await token.balanceOf(adapterAddr)).to.equal(0n);
    // The action saved the leaves the payment inserted.
    expect((await pool.latestCheckpoint())[1]).to.equal(
      await pool.getNextLeafIndex(),
    );

    // EntryPoint gives the adapter exactly the payment gas limit, and the adapter's calls are, in order, the paired
    // action, the pool's withdrawFee and the fee's transfer to EntryPoint. Both limits held: the execution settled
    // and its action succeeded.
    const payFrame = frameGiven(await gasFrames(receipt.hash), source.gasLimit);
    const [pairedFrame, feeFrame, forward, ...rest] = callsOf(payFrame);
    expect(rest).to.have.length(0);
    expect(forward.gasUsed).to.be.lessThan(feeFrame.gasUsed);
    record("pay", payFrame.gasUsed - pairedFrame.gasUsed);
    record(paired.call.slice(0, 10), pairedFrame.gasUsed);
    console.log(
      `[gas] paired=${paired.call.slice(0, 10)} leaves=${await pool.getNextLeafIndex()} pay=${payFrame.gasUsed}` +
        ` paired=${pairedFrame.gasUsed} fee=${feeFrame.gasUsed} total=${receipt.gasUsed}` +
        ` paymentData=${paymentData.length} limit=${source.gasLimit}`,
    );
    return { receipt, fee };
  }

  /** Each nullifier of `p` at the statement word its layout names, as the pool then spends it. */
  async function expectSpent(
    p: Proven,
    layout: { readonly nullifiers: readonly number[] },
  ): Promise<void> {
    expect(layout.nullifiers.map((w) => BigInt(p.publicInputs[w]))).to.eql([
      ...p.nullifiers,
    ]);
    for (const n of p.nullifiers)
      expect(await pool.isNullifierSpent(b32(n))).to.equal(true);
  }

  before(async function () {
    let pauser: HardhatEthersSigner;
    let hardPauser: HardhatEthersSigner;
    [holder, pauser, upgrader, hardPauser, exit] = await ethers.getSigners();
    const startBlock = await ethers.provider.getBlockNumber();
    rp = await RealProofPool.deploy({
      admin: holder,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    pool = rp.pool;
    token = rp.token;
    poolAddr = rp.addresses.pool;
    tokenAddr = await token.getAddress();
    asset = assetId(BigInt(tokenAddr), rp.chainId);
    const registry = await (
      await ethers.getContractFactory("MockNoxRegistry")
    ).deploy();
    ({ entryPoint, adapter, rewardPool } = await deployNoxPaymentStack({
      pool: poolAddr,
      feeAsset: tokenAddr,
      registry: await registry.getAddress(),
      admin: holder,
    }));
    adapterAddr = await adapter.getAddress();
    const site = {
      pool,
      keystore: rp.keystore,
      chainId: rp.chainId,
      startBlock,
    };
    wallet = await PoolWallet.open(USER, site);
    payee = await PoolWallet.open(PAYEE, site);
  });

  it("a private send the wallet only proved lands with its fee, and the payee's leaf is in the tree", async function () {
    const sendNote = await note(500n);
    const feeNote = await note(FEE_NOTE_VALUE);
    const send = await wallet.proveTransfer(
      sendNote,
      payee.own,
      120n,
      adapterAddr,
    );
    expect(await pool.isNullifierSpent(b32(send.nullifiers[0]))).to.equal(
      false,
    );
    const call = pool.interface.encodeFunctionData("privateTransfer", [
      send.proof,
      send.publicInputs,
      send.context,
    ]);
    const paired = pairedPoolAction(poolAddr, call);
    expect(paired.boundHash).to.equal(send.boundParamsHash);
    expect(paired.key).to.equal(send.nullifiers[0]);

    const leaves = await pool.getNextLeafIndex();
    const { receipt, fee } = await pay(paired, feeNote);
    await expectSpent(send, TRANSFER_WORDS);
    await expectSpent(fee, WITHDRAW_WORDS);
    expect(await wallet.leafIndexIn(receipt, send.leaves[0])).to.equal(leaves);
    expect(await wallet.leafIndexIn(receipt, send.leaves[1])).to.equal(
      leaves + 1n,
    );
    expect(await wallet.leafIndexIn(receipt, fee.leaves[0])).to.equal(
      leaves + 2n,
    );
    expect(BigInt(fee.publicInputs[WITHDRAW_WORDS.changeLeaf])).to.equal(
      fee.leaves[0],
    );
  });

  it("a withdraw the wallet only proved pays its recipient with its fee", async function () {
    const spend = await note(300n);
    const feeNote = await note(FEE_NOTE_VALUE);
    const recipient = ethers.Wallet.createRandom().address;
    const withdraw = await wallet.proveWithdraw(
      spend,
      75n,
      recipient,
      ethers.ZeroHash,
    );
    const call = pool.interface.encodeFunctionData("withdraw", [
      withdraw.proof,
      withdraw.publicInputs,
      withdraw.context,
      ethers.ZeroHash,
    ]);
    const paired = pairedPoolAction(poolAddr, call);
    expect(paired.key).to.equal(
      BigInt(withdraw.publicInputs[WITHDRAW_WORDS.nullifier]),
    );
    const { fee } = await pay(paired, feeNote);
    expect(await token.balanceOf(recipient)).to.equal(75n);
    expect(BigInt(withdraw.publicInputs[WITHDRAW_WORDS.value])).to.equal(75n);
    expect(BigInt(withdraw.publicInputs[WITHDRAW_WORDS.recipient])).to.equal(
      BigInt(recipient),
    );
    expect(BigInt(withdraw.publicInputs[WITHDRAW_WORDS.assetId])).to.equal(
      asset,
    );
    await expectSpent(withdraw, WITHDRAW_WORDS);
    await expectSpent(fee, WITHDRAW_WORDS);
    const frames = traced[pool.interface.getFunction("withdraw").selector];
    record("withdrawFrame", frames[frames.length - 1]);
  });

  it("a split and a join pair with a fee by their first nullifier", async function () {
    const whole = await note(90n);
    const split = await wallet.proveSplit(whole, 40n, adapterAddr);
    // Sized for the tree as it stands instead of a full one, the payment still fits its limit.
    const splitFee = await note(FEE_NOTE_VALUE);
    const leafCount = await pool.getNextLeafIndex();
    const splitFrame =
      HOWL_PAYMENT_PROFILE.pairedFrameGas[
        pool.interface.getFunction("split").format("sighash")
      ];
    expect(
      howlPaymentGasLimit(HOWL_PAYMENT_PROFILE, splitFrame, leafCount),
    ).to.be.lessThan(
      howlPaymentGasLimit(HOWL_PAYMENT_PROFILE, splitFrame) - 1_000_000n,
    );
    await pay(
      pairedPoolAction(
        poolAddr,
        pool.interface.encodeFunctionData("split", [
          split.proof,
          split.publicInputs,
          split.context,
        ]),
      ),
      splitFee,
      undefined,
      leafCount,
    );
    await expectSpent(split, SPLIT_WORDS);

    const a = await note(10n);
    const b = await note(20n);
    const join = await wallet.proveJoin([a, b]);
    await pay(
      pairedPoolAction(
        poolAddr,
        pool.interface.encodeFunctionData("join", [
          join.proof,
          join.publicInputs,
          join.context,
        ]),
      ),
      await note(FEE_NOTE_VALUE),
    );
    await expectSpent(join, JOIN_WORDS);
  });

  it("refuses to pair a fee with an action that spends the fee note, read from the compiled pool's own calldata", async function () {
    const only = await note(200n);
    const nullifier = await wallet.nullifierOf(only);
    const send = await wallet.proveTransfer(only, payee.own, 5n);
    const withdraw = await wallet.proveWithdraw(
      only,
      5n,
      holder.address,
      ethers.ZeroHash,
    );
    const split = await wallet.proveSplit(only, 5n);
    const calls: [string, string][] = [
      [
        "privateTransfer",
        pool.interface.encodeFunctionData("privateTransfer", [
          send.proof,
          send.publicInputs,
          send.context,
        ]),
      ],
      [
        "withdraw",
        pool.interface.encodeFunctionData("withdraw", [
          withdraw.proof,
          withdraw.publicInputs,
          withdraw.context,
          ethers.ZeroHash,
        ]),
      ],
      [
        "split",
        pool.interface.encodeFunctionData("split", [
          split.proof,
          split.publicInputs,
          split.context,
        ]),
      ],
    ];
    const checkpoint = howlCheckpointAction(poolAddr, 1n);
    for (const [name, call] of calls) {
      let proofs = 0;
      const source = howlPaymentSource({
        chainId: rp.chainId,
        pool: poolAddr,
        adapter: adapterAddr,
        feeAsset: tokenAddr,
        feeNoteNullifier: b32(nullifier),
        feeNoteValue: only.note.value,
        paired: pairedPoolAction(poolAddr, call),
        proveFeeWithdraw: () => {
          proofs += 1;
          return Promise.reject(new Error("the fee must not be proven"));
        },
      });
      expect(() => source.checkAction(checkpoint), name).to.throw(
        /Paired action spends the fee note through/,
      );
      let refusal = "";
      await source
        .buildPaymentData({
          executionId: ethers.getBytes(ethers.id("x")),
          amount: FEE,
          feeAsset: tokenAddr,
        })
        .catch((e: Error) => (refusal = e.message));
      expect(refusal, name).to.match(/Paired action spends the fee note/);
      expect(proofs).to.equal(0);
      // The same statement as the EntryPoint's own action is refused too.
      const other = howlPaymentSource({
        chainId: rp.chainId,
        pool: poolAddr,
        adapter: adapterAddr,
        feeAsset: tokenAddr,
        feeNoteNullifier: b32(nullifier),
        feeNoteValue: only.note.value,
        paired: {
          target: poolAddr,
          call: pool.interface.encodeFunctionData("checkpoint"),
          boundHash: 1n,
          key: 2n,
        },
        pairedFrameGas: 1n,
        proveFeeWithdraw: () => Promise.reject(new Error("never")),
      });
      expect(
        () => other.checkAction({ data: ethers.getBytes(call) }),
        name,
      ).to.throw(/Paid action spends the fee note through/);
    }
    // The wallet's own assembly refuses the same pairing before it signs.
    let assembly = "";
    await wallet
      .proveFee(only, FEE, adapterAddr, {
        boundHash: send.boundParamsHash,
        key: send.nullifiers[0],
        paymentId: ethers.id("x"),
      })
      .catch((e: Error) => (assembly = e.message));
    expect(assembly).to.match(
      /the fee note is a note the paired action spends/,
    );
  });

  it("a bundle's calldata runs on the real executor, alone and as a paired action", async function () {
    const executor = (await (
      await ethers.getContractFactory("BundleExecutor")
    ).deploy(poolAddr)) as unknown as BundleExecutor;
    const executorAddr = await executor.getAddress();
    const carol = ethers.Wallet.createRandom().address;
    const bundleFor = async (amount: bigint) => {
      const block = await ethers.provider.getBlock("latest");
      if (block === null) throw new Error("no latest block");
      return buildBundle(
        { chainId: rp.chainId, executor: executorAddr, darkPool: poolAddr },
        [
          {
            target: tokenAddr,
            data: token.interface.encodeFunctionData("transfer", [
              carol,
              amount,
            ]),
            value: 0n,
            requireSuccess: true,
            approveToken: ethers.ZeroAddress,
            approveAmount: 0n,
            gasLimit: 100_000n,
            returnDataLimit: 32n,
          },
        ],
        BigInt(block.timestamp) + 3_000n,
        [tokenAddr],
        [carol],
      );
    };

    const first = await bundleFor(6n);
    expect(
      await executor.intentHashOf(
        first.boundCalls,
        first.deadline,
        first.trackedAssets,
        first.recipients,
      ),
    ).to.equal(first.intentHash.toBigInt());
    const pull = await wallet.proveWithdraw(
      await note(50n),
      6n,
      executorAddr,
      first.intentHash.toString(),
      executorAddr,
    );
    const calldata = encodeBundleExecute(first, pull);
    expect(calldata).to.equal(
      executor.interface.encodeFunctionData("execute", [
        pull.proof,
        pull.publicInputs,
        pull.context,
        first.boundCalls,
        first.deadline,
        first.trackedAssets,
        first.recipients,
      ]),
    );
    const sent = await (
      await holder.sendTransaction({ to: executorAddr, data: calldata })
    ).wait();
    if (sent === null) throw new Error("the bundle was not mined");
    expect(await token.balanceOf(carol)).to.equal(6n);
    await expectSpent(pull, WITHDRAW_WORDS);
    // The executor's first call is its pull from the pool.
    const [poolPull] = callsOf(await gasFrames(sent.hash));
    record("withdrawFrame", poolPull.gasUsed);

    const second = await bundleFor(9n);
    const pairedPull = await wallet.proveWithdraw(
      await note(50n),
      9n,
      executorAddr,
      second.intentHash.toString(),
      executorAddr,
    );
    const paired = pairedPoolAction(
      executorAddr,
      encodeBundleExecute(second, pairedPull),
    );
    expect(paired.key).to.equal(pairedPull.nullifiers[0]);
    await pay(paired, await note(FEE_NOTE_VALUE), 900_000n);
    expect(await token.balanceOf(carol)).to.equal(15n);
    await expectSpent(pairedPull, WITHDRAW_WORDS);

    const refused = await wallet.proveWithdraw(
      await note(50n),
      9n,
      executorAddr,
      second.intentHash.toString(),
      executorAddr,
    );
    expect(() => encodeBundleExecute(first, refused)).to.throw(
      /not bound to this bundle/,
    );
    await expect(
      holder.sendTransaction({
        to: executorAddr,
        data: executor.interface.encodeFunctionData("execute", [
          refused.proof,
          refused.publicInputs,
          refused.context,
          first.boundCalls,
          first.deadline,
          first.trackedAssets,
          first.recipients,
        ]),
      }),
    ).to.be.revertedWithCustomError(pool, "BoundParamsMismatch");
  });

  it("the WETH router's calldata wraps ether in and unwraps it out", async function () {
    const weth = (await (
      await ethers.getContractFactory("MockWETH9")
    ).deploy()) as unknown as MockWETH9;
    const wethAddr = await weth.getAddress();
    const router = (await (
      await ethers.getContractFactory("WethRouter")
    ).deploy(poolAddr, wethAddr)) as unknown as WethRouter;
    const routerAddr = await router.getAddress();
    await unlimitedOutflow(pool, wethAddr, upgrader.address);
    const wethAsset = assetId(BigInt(wethAddr), rp.chainId);

    const deposit = await wallet.proveDeposit(wethAsset, 1_000n, routerAddr);
    const depositData = encodeDepositETH(deposit);
    expect(depositData).to.equal(
      router.interface.encodeFunctionData("depositETH", [
        deposit.proof,
        deposit.publicInputs,
        deposit.context,
      ]),
    );
    const landed = await (
      await holder.sendTransaction({
        to: routerAddr,
        data: depositData,
        value: 1_000n,
      })
    ).wait();
    expect(await weth.balanceOf(poolAddr)).to.equal(1_000n);
    const held = deposit.held(
      await wallet.leafIndexIn(landed, deposit.leaves[0]),
    );

    const payeeAddr = ethers.Wallet.createRandom().address;
    const intent = await wethUnwrapIntent(payeeAddr);
    expect(await router.unwrapIntent(payeeAddr)).to.equal(intent.toBigInt());
    const withdraw = await wallet.proveWithdraw(
      held,
      400n,
      routerAddr,
      intent.toString(),
      routerAddr,
    );
    const withdrawData = encodeWithdrawETH(withdraw, payeeAddr);
    expect(withdrawData).to.equal(
      router.interface.encodeFunctionData("withdrawETH", [
        withdraw.proof,
        withdraw.publicInputs,
        withdraw.context,
        payeeAddr,
      ]),
    );
    await (
      await holder.sendTransaction({ to: routerAddr, data: withdrawData })
    ).wait();
    expect(await ethers.provider.getBalance(payeeAddr)).to.equal(400n);
    await expectSpent(withdraw, WITHDRAW_WORDS);
    const paired = pairedPoolAction(routerAddr, withdrawData);
    expect(paired.key).to.equal(withdraw.nullifiers[0]);
    expect(paired.boundHash).to.equal(withdraw.boundParamsHash);
  });

  // After every traced payment: one more note here would move the leaf index, and so the tree's share, of each.
  it("the wallet refuses a fee note that the paired action spends as its second input", async function () {
    const first = await note(30n);
    const feeNote = await note(200n);
    const join = await wallet.proveJoin([first, feeNote]);
    const feeNullifier = await wallet.nullifierOf(feeNote);
    expect(join.nullifiers[1]).to.equal(feeNullifier);
    const paired = pairedPoolAction(
      poolAddr,
      pool.interface.encodeFunctionData("join", [
        join.proof,
        join.publicInputs,
        join.context,
      ]),
    );
    expect(paired.key).to.equal(join.nullifiers[0]);

    // The payment source hands the wallet every nullifier it read from the paired call.
    const asked: (readonly bigint[])[] = [];
    await howlPaymentSource({
      chainId: rp.chainId,
      pool: poolAddr,
      adapter: adapterAddr,
      feeAsset: tokenAddr,
      feeNoteNullifier: b32(0xfeen),
      feeNoteValue: FEE_NOTE_VALUE,
      paired,
      proveFeeWithdraw: (request) => {
        asked.push(request.paired.spends);
        return Promise.reject(new Error("stop before the proof"));
      },
    })
      .buildPaymentData({
        executionId: ethers.getBytes(ethers.id("x")),
        amount: FEE,
        feeAsset: tokenAddr,
      })
      .catch(() => undefined);
    expect(asked).to.eql([[...join.nullifiers]]);

    const pairing = {
      boundHash: paired.boundHash,
      key: paired.key,
      paymentId: ethers.id("x"),
    };
    let assembly = "";
    await wallet
      .proveFee(feeNote, FEE, adapterAddr, {
        ...pairing,
        spends: join.nullifiers,
      })
      .catch((e: Error) => (assembly = e.message));
    expect(assembly).to.match(
      /the fee note is a note the paired action spends/,
    );
    // Told only the pairing key, the wallet cannot see the second input: the fee is proven, and the pool refuses it.
    const blind = await wallet.proveFee(feeNote, FEE, adapterAddr, pairing);
    expect(blind.nullifiers).to.eql([feeNullifier]);
  });

  it("every traced frame is within its profile figure, and no figure is stale", function () {
    const profile = HOWL_PAYMENT_PROFILE;
    const PAIRED = ["withdraw", "privateTransfer", "split", "join"] as const;
    type Paired = (typeof PAIRED)[number];
    const selector = (name: Paired) =>
      pool.interface.getFunction(name).selector;
    const signature = (name: Paired) =>
      pool.interface.getFunction(name).format("sighash");
    const figures: [string, string, bigint][] = [
      ["pay frame without its paired action", "pay", profile.payFrameGas],
      ["withdraw frame", "withdrawFrame", profile.withdrawFrameGas],
      ...PAIRED.map((name): [string, string, bigint] => [
        `paired ${name}`,
        selector(name),
        profile.pairedFrameGas[signature(name)],
      ]),
    ];
    expect(Object.keys(profile.pairedFrameGas).sort()).to.eql(
      PAIRED.map(signature).sort(),
    );
    for (const [what, kind, figure] of figures) {
      const seen = traced[kind] ?? [];
      expect(seen.length, `${what} was never traced`).to.be.greaterThan(0);
      const highest = seen.reduce((m, g) => (g > m ? g : m));
      console.log(`[gas] ${what}: traced ${seen.join(", ")}; figure ${figure}`);
      expect(highest, `${what} passed its figure`).to.be.lessThanOrEqual(
        figure,
      );
      expect(
        figure * 10_000n,
        `${what} figure is stale: highest traced ${highest}`,
      ).to.be.lessThanOrEqual(highest * (10_000n + STALE_BPS));
    }
    expect(profile.proofBytes).to.equal(512);
    expect(HOWL_WITHDRAW_ACTION_GAS_LIMIT).to.be.greaterThan(
      profile.withdrawFrameGas,
    );
  });
});

describe("The payment's tree allowance against the pool's tree at its dearest indices", function () {
  this.timeout(600_000);

  // DarkPool's ERC-7201 tree and checkpoint storage: the frontier's side nodes by level, the leaf count, and the
  // latest checkpoint packed as (saved at << 64) | leaf count.
  const TREE_LOCATION =
    0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200n;
  const CHECKPOINTS_LOCATION =
    0x567c86e44c5f6ec2ea48aa9ce1a1104ff6b89037fe32404c4305b9cb240e7900n;
  const TREE_LEVELS = 32n;
  /** The last index a transfer may start at: the pool keeps its last 2^24 leaves for exits. */
  const LAST_ENTRY_INDEX = (1n << 32n) - (1n << 24n) - 2n;

  it("covers a transfer and a withdraw with a checkpoint due, for a full tree and for a quoted leaf count", async function () {
    const { darkPool, keystore, token } = await deployStubbedPool();
    const poolAddr = await darkPool.getAddress();
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const setWord = (slot: bigint | string, value: bigint) =>
      ethers.provider.send("hardhat_setStorageAt", [
        poolAddr,
        typeof slot === "bigint" ? b32(slot) : slot,
        b32(value),
      ]);
    await (
      await darkPool.deposit(
        "0x",
        await depositStatement(darkPool, await token.getAddress(), 1n),
        OPEN_CONTEXT,
      )
    ).wait();
    await (await darkPool.checkpoint()).wait();
    for (let level = 0n; level <= TREE_LEVELS; level++)
      await setWord(
        ethers.keccak256(
          ethers.AbiCoder.defaultAbiCoder().encode(
            ["uint256", "uint256"],
            [level, TREE_LOCATION + 1n],
          ),
        ),
        0x1234n + level,
      );

    /** The tree at `leaves` leaves, with a checkpoint due at the next action or none. */
    async function treeAt(leaves: bigint, due: boolean): Promise<void> {
      await setWord(TREE_LOCATION + 2n, leaves);
      const block = await ethers.provider.getBlock("latest");
      if (block === null) throw new Error("no latest block");
      const now = BigInt(block.timestamp);
      await setWord(
        CHECKPOINTS_LOCATION,
        due ? ((now - 5_000n) << 64n) | (leaves - 1n) : (now << 64n) | leaves,
      );
    }

    /** Gas of one `kind` at the tree as set, and whether it saved a checkpoint. */
    async function run(
      kind: "transfer" | "withdraw",
    ): Promise<{ gas: bigint; saved: boolean }> {
      const words = await currentSpendWords(darkPool, keystore);
      const before = await darkPool.getNextLeafIndex();
      const checkpointed = (await darkPool.latestCheckpoint())[1];
      const sent =
        kind === "transfer"
          ? await darkPool.privateTransfer(
              "0x",
              spendStatement(CIRCUIT.TRANSFER, words),
              OPEN_CONTEXT,
            )
          : await darkPool.withdraw(
              "0x",
              spendStatement(CIRCUIT.WITHDRAW, words, {
                recipient: ethers.Wallet.createRandom().address,
                value: 0n,
                asset: assetId(BigInt(await token.getAddress()), chainId),
                intent: ethers.ZeroHash,
              }),
              OPEN_CONTEXT,
              ethers.ZeroHash,
            );
      const receipt = await sent.wait();
      if (receipt === null) throw new Error(`the ${kind} was not mined`);
      expect(await darkPool.getNextLeafIndex()).to.equal(
        before + (kind === "transfer" ? 2n : 1n),
      );
      return {
        gas: receipt.gasUsed,
        saved: (await darkPool.latestCheckpoint())[1] !== checkpointed,
      };
    }
    async function added(
      kind: "transfer" | "withdraw",
      leaves: bigint,
      base: bigint,
    ): Promise<bigint> {
      await treeAt(leaves, true);
      const { gas, saved } = await run(kind);
      expect(saved, `${kind} at leaf ${leaves} saved no checkpoint`).to.equal(
        true,
      );
      return gas - base;
    }

    // The frames of the profile were traced at leaf counts like these, with no checkpoint due.
    await treeAt(3n, false);
    const transferBase = await run("transfer");
    await treeAt(5n, false);
    const withdrawBase = await run("withdraw");
    expect(transferBase.saved).to.equal(false);
    expect(withdrawBase.saved).to.equal(false);

    const top = (bits: bigint) => (1n << bits) - 1n;
    const bounds: [string, bigint | undefined, bigint][] = [
      ["a full tree", undefined, 32n],
      ["1 leaf at the quote", 1n, 2n],
      ["20 leaves at the quote", 20n, 6n],
      ["1,000 leaves at the quote", 1_000n, 11n],
      ["2^20 leaves at the quote", 1n << 20n, 22n],
    ];
    for (const [what, leafCount, bits] of bounds) {
      const allowance = howlTreeAllowanceGas(leafCount);
      // Every index below 2^bits is covered: all bits set, and all but one with the first leaf closing a subtree.
      const indices = [top(bits), top(bits) - 2n, top(bits - 1n)];
      const dearest = { transfer: 0n, withdraw: 0n };
      for (const index of indices) {
        if (index < 1n) continue;
        if (index <= LAST_ENTRY_INDEX) {
          const gas = await added("transfer", index, transferBase.gas);
          if (gas > dearest.transfer) dearest.transfer = gas;
        }
        if (index < top(32n)) {
          const gas = await added("withdraw", index, withdrawBase.gas);
          if (gas > dearest.withdraw) dearest.withdraw = gas;
        }
      }
      console.log(
        `[gas] tree allowance for ${what}: ${allowance}; a transfer adds up to ${dearest.transfer}, a withdraw ${dearest.withdraw}`,
      );
      for (const kind of ["transfer", "withdraw"] as const) {
        expect(dearest[kind], `${kind}, ${what}`).to.be.greaterThan(0n);
        expect(
          dearest[kind],
          `${kind}, ${what}: the tree adds more than the allowance`,
        ).to.be.lessThanOrEqual(allowance);
      }
    }
  });
});
