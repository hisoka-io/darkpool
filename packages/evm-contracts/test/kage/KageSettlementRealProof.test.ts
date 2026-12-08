import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { anyValue } from "@nomicfoundation/hardhat-chai-matchers/withArgs";
import type { ContractTransactionResponse } from "ethers";
import { SETTLE_LAYOUT } from "@hisoka/prover";
import { openNote, unwrapCek } from "@hisoka/wallets/note";
import { b32 } from "../helpers/statement";
import { deployController } from "../helpers/settlementFixtures";
import { keySpender, noteLeaf, type Owned } from "../helpers/noteActions";
import { REAL_KEYSTORE_WINDOW } from "../helpers/realProofPool";
import {
  deployKageChain,
  govern,
  governStatic,
  payee,
  placed,
  proveSwap,
  registerKageCall,
  type FeeOverride,
  type KageChain,
  type Payee,
  type RealSwap,
} from "./kageChain";

// A private swap end to end with real proofs: two notes in two assets, the taker's intent on bb.js, the maker's settle
// on native bb, the module registered through the verifier registry with that settle proof as its preflight, then
// the settlement, its refusals, and both parties spending what they received. Runs on hardhat and on a local anvil;
// anvil mines a failing transaction and returns its hash, so every expected refusal is checked as a simulated call,
// and a send can return before its block is mined, so events are read once the receipt is in. Each side pays a solver
// fee it signed into its terms (taker 2 of the give asset, maker 3 of the want asset); the settle mints both fee notes.

const C_SECRET = 0x6b616765n;
// The generated verifiers revert with raw selectors (the `*_SELECTOR` constants in contracts/verifiers/*.sol).
const SUMCHECK_FAILED = "0x9fc3a218";
const VERIFIER_ERRORS = new Set([
  "0xeb73e0bd",
  "0x607be13e",
  "0x20a33589",
  SUMCHECK_FAILED,
  "0xa5d82e8a",
  "0x59895a53",
  "0xfa066593",
  "0xf442f163",
  "0xa2a2ac83",
  "0x835eb8f7",
]);

// A failed eth_call carries its return data on `data` (hardhat) or `error.data` (a JSON-RPC node such as anvil).
function revertData(e: unknown): string | undefined {
  if (!(e instanceof Error)) return undefined;
  const r = e as Error & { data?: unknown; error?: { data?: unknown } };
  const d = r.data ?? r.error?.data;
  if (typeof d === "string") return d;
  if (typeof d === "object" && d !== null && "data" in d)
    return typeof d.data === "string" ? d.data : undefined;
  return undefined;
}

function corrupt(proof: string): string {
  const bytes = ethers.getBytesCopy(proof);
  bytes[64] ^= 0x01;
  return ethers.hexlify(bytes);
}

describe("Kage settlement with real proofs", function () {
  this.timeout(1_800_000);

  let chain: KageChain;
  let swap: RealSwap;
  let solver: Payee;
  let settled: Owned[];
  let settleTx: Promise<ContractTransactionResponse>;
  const balances = { a: 0n, b: 0n };

  // A fresh pair of notes swapped with the fees each side signs, while the settle mints `taker` and `maker` instead.
  async function tamperedSwap(
    label: string,
    fees: { taker?: FeeOverride; maker?: FeeOverride },
  ): Promise<RealSwap> {
    const t = await keySpender(BigInt(ethers.id(`${label} t`)) >> 8n, 0x1n);
    const m = await keySpender(BigInt(ethers.id(`${label} m`)) >> 8n, 0x2n);
    return proveSwap(chain, {
      taker: await chain.rp.landDeposit(`${label} taker`, t, 100n),
      maker: await chain.rp.landDeposit(`${label} maker`, m, 80n, chain.assetB),
      giveValue: 60n,
      receivedValue: 50n,
      takerMinReturn: 45n,
      makerMinReturn: 55n,
      takerFee: 2n,
      makerFee: 3n,
      solver,
      settleTakerFee: fees.taker,
      settleMakerFee: fees.maker,
    });
  }

  const kageVerify = async () =>
    (
      await ethers.getContractAt(
        "contracts/verifiers/KageVerifier.sol:HonkVerifier",
        chain.kageVerifier,
      )
    ).getFunction("verify");

  before(async function () {
    chain = await deployKageChain(C_SECRET);
    solver = await payee(0x5011e5n, 0x85011e5n);
    const taker = await keySpender(0x7a6e4n, 0x87a6e4n);
    const maker = await keySpender(0x6d616b6n, 0x86d616b6n);
    const takerNote = await chain.rp.landDeposit("taker deposit", taker, 100n);
    const makerNote = await chain.rp.landDeposit(
      "maker deposit",
      maker,
      80n,
      chain.assetB,
    );
    swap = await proveSwap(chain, {
      taker: takerNote,
      maker: makerNote,
      giveValue: 60n,
      receivedValue: 50n,
      takerMinReturn: 45n,
      makerMinReturn: 55n,
      takerFee: 2n,
      makerFee: 3n,
      solver,
      makerAfter: 60n,
    });
    const pool = chain.rp.addresses.pool;
    balances.a = await chain.rp.token.balanceOf(pool);
    balances.b = await chain.tokenB.balanceOf(pool);
  });

  it("the settle proof's words are the statement the module and the pool read", async function () {
    const pi = swap.publicInputs;
    expect(pi.length).to.equal(61);
    for (const at of [SETTLE_LAYOUT.takerFeeTag, SETTLE_LAYOUT.makerFeeTag])
      expect(BigInt(pi[at])).to.equal(solver.view.x);
    expect(pi.slice(6, 10)).to.deep.equal(swap.intent.publicInputs.slice(0, 4));
    // The maker proved a minute later, so the pool's party-1 checks read the taker's own time word.
    expect(BigInt(pi[7]) - BigInt(pi[1])).to.equal(-60n);
    expect(pi[SETTLE_LAYOUT.takerNullifier]).to.equal(
      swap.intent.publicInputs[6],
    );
    expect(pi[SETTLE_LAYOUT.root]).to.equal(b32(chain.rp.mirror.root()));
    const leaves = await Promise.all(
      swap.outputs.map(async (o) => b32(await noteLeaf(o.note))),
    );
    expect(SETTLE_LAYOUT.outputs.map((o) => pi[o.leaf])).to.deep.equal(leaves);
  });

  it("registers only through the verifier registry: the pool refuses a direct call, the registry the governor's call before its delay and a preflight the verifier rejects", async function () {
    const [, , upgrader] = await ethers.getSigners();
    const module = await chain.settlement.getAddress();
    await expect(
      chain.rp.pool
        .connect(upgrader)
        .registerSettlementModule.staticCall(
          module,
          chain.kageVerifier,
          2,
          6,
          6,
          0,
          0,
        ),
    ).to.be.revertedWithCustomError(
      chain.rp.pool,
      "AccessControlUnauthorizedAccount",
    );
    const call = await registerKageCall(chain, swap);
    await expect(
      chain.gov.call({ to: await chain.registry.getAddress(), data: call }),
    )
      .to.be.revertedWithCustomError(chain.registry, "NotGovernor")
      .withArgs(chain.gov.address);

    const wrongStatement = [...swap.publicInputs];
    wrongStatement[SETTLE_LAYOUT.root] = b32(
      BigInt(wrongStatement[SETTLE_LAYOUT.root]) + 1n,
    );
    await expect(
      governStatic(
        chain,
        await registerKageCall(chain, {
          proof: swap.proof,
          publicInputs: wrongStatement,
        }),
      ),
    )
      .to.be.revertedWithCustomError(chain.registry, "PreflightRejectedValid")
      .withArgs(chain.kageVerifier);
    expect((await chain.rp.pool.settlementModule(module)).verifier).to.equal(
      ethers.ZeroAddress,
    );

    const registration = govern(chain, call);
    await (await registration).wait();
    await expect(registration)
      .to.emit(chain.rp.pool, "ModuleRegistered")
      .withArgs(module, chain.kageVerifier, 2, 6, 6, 0xffffffffn, 0xffffffffn);
  });

  it("binds every public word and the proof: a corrupted proof and each one-word change are refused", async function () {
    const settle = (proof: string, pi: string[]) =>
      chain.settlement.settleSwap.staticCall(proof, pi, swap.maker, swap.taker);
    await settle(swap.proof, swap.publicInputs);
    // Only the proof bytes differ from the call above, so the revert is the verifier's.
    await expect(settle(corrupt(swap.proof), swap.publicInputs)).to.be.reverted;
    for (let i = 0; i < swap.publicInputs.length; i++) {
      const pi = [...swap.publicInputs];
      pi[i] = b32(BigInt(pi[i]) + 1n);
      await expect(settle(swap.proof, pi), `public input [${i}]`).to.be
        .reverted;
    }
  });

  it("the pool refuses the real settle proof from an EOA and from an unregistered controller", async function () {
    const [, , , , , stranger] = await ethers.getSigners();
    const pool = chain.rp.pool;
    await expect(
      pool.connect(stranger).settle.staticCall(swap.proof, swap.publicInputs),
    )
      .to.be.revertedWithCustomError(pool, "UnknownModule")
      .withArgs(stranger.address);
    const unregistered = await deployController(pool);
    await expect(unregistered.settle.staticCall(swap.proof, swap.publicInputs))
      .to.be.revertedWithCustomError(pool, "UnknownModule")
      .withArgs(await unregistered.getAddress());
  });

  it("the generated verifier itself refuses each one-word change and a corrupted proof, with its own error", async function () {
    const verify = (
      await ethers.getContractAt(
        "contracts/verifiers/KageVerifier.sol:HonkVerifier",
        chain.kageVerifier,
      )
    ).getFunction("verify");
    const refusal = async (proof: string, pi: string[]): Promise<string> => {
      try {
        return (await verify.staticCall(proof, pi)) === true
          ? "accepted"
          : "returned false";
      } catch (e) {
        const data = revertData(e);
        if (data === undefined) throw e;
        return data.slice(0, 10);
      }
    };
    expect(await refusal(swap.proof, swap.publicInputs)).to.equal("accepted");
    expect(VERIFIER_ERRORS).to.include(
      await refusal(corrupt(swap.proof), swap.publicInputs),
    );
    for (let i = 0; i < swap.publicInputs.length; i++) {
      const pi = [...swap.publicInputs];
      pi[i] = b32(BigInt(pi[i]) + 1n);
      expect(await refusal(swap.proof, pi), `public input [${i}]`).to.equal(
        SUMCHECK_FAILED,
      );
    }
  });

  it("settles the swap landed by an unrelated sender: both nullifiers spent, the six outputs inserted in statement order, both sender records, no token moved", async function () {
    const pi = swap.publicInputs;
    const [, , , , , , , copier] = await ethers.getSigners();
    const tx = chain.settlement
      .connect(copier)
      .settleSwap(swap.proof, pi, swap.maker, swap.taker);
    settleTx = tx;
    const indexes = await chain.rp.land("settleSwap", tx);
    settled = placed(swap, indexes);
    await expect(tx)
      .to.emit(chain.settlement, "KageSwapSettled")
      .withArgs(
        pi[SETTLE_LAYOUT.takerNullifier],
        pi[SETTLE_LAYOUT.makerNullifier],
      );
    expect(
      indexes.map((i) => {
        const row = chain.rp.mirror.rows.get(i);
        return (
          row && [b32(row.leaf), b32(row.ephX), ...row.ciphertext.map(b32)]
        );
      }),
    ).to.deep.equal(
      SETTLE_LAYOUT.outputs.map((o) =>
        pi.slice(o.leaf, o.ciphertext + 5).map((w) => b32(BigInt(w))),
      ),
    );
    const receipt = await (await tx).wait();
    const records = (receipt?.logs ?? [])
      .map((log) => chain.settlement.interface.parseLog(log))
      .filter((e) => e?.name === "SenderRecord")
      .map((e) => [e?.args.record0, e?.args.record1]);
    expect(records).to.deep.equal([swap.maker.record, swap.taker.record]);
    for (const w of [
      SETTLE_LAYOUT.takerNullifier,
      SETTLE_LAYOUT.makerNullifier,
    ])
      expect(await chain.rp.pool.isNullifierSpent(pi[w])).to.equal(true);
    expect(chain.rp.mirror.root()).to.equal(
      BigInt(await chain.rp.pool.getCurrentRoot()),
    );
    const pool = chain.rp.addresses.pool;
    expect(await chain.rp.token.balanceOf(pool)).to.equal(balances.a);
    expect(await chain.tokenB.balanceOf(pool)).to.equal(balances.b);
    console.log(`      settleSwap gas: ${chain.rp.gas.settleSwap}`);
  });

  it("a copied settlement still pays the original payee: the solver finds both fee notes by its tag, opens them with its view key and withdraws them", async function () {
    const receipt = await (await settleTx).wait();
    const fees = (receipt?.logs ?? [])
      .filter((log) => log.address === (chain.settlement.target as string))
      .map((log) => chain.settlement.interface.parseLog(log))
      .filter((e) => e?.name === "SolverFeeNote")
      .map((e) => ({
        tag: e!.args.tag as bigint,
        leaf: BigInt(e!.args.leaf as string),
        cekWrap: e!.args.cekWrap as bigint,
      }));
    expect(fees.map((f) => f.tag)).to.deep.equal([
      solver.view.x,
      solver.view.x,
    ]);
    const feeNotes = settled.slice(4);
    const assets = [chain.rp.asset, chain.assetB];
    for (let i = 0; i < 2; i++) {
      const row = [...chain.rp.mirror.rows.values()].find(
        (r) => r.leaf === fees[i].leaf,
      );
      expect(row, `fee note ${i} inserted`).to.not.equal(undefined);
      const cek = await unwrapCek(
        fees[i].cekWrap,
        solver.viewSecret,
        row!.ephX,
      );
      const opened = await openNote(
        cek,
        chain.rp.c.x,
        { ciphertext: [...row!.ciphertext], leaf: row!.leaf },
        solver.spender.nkPub.x,
      );
      expect(opened.note.owner).to.equal(solver.spender.owner);
      expect(opened.note.assetId).to.equal(assets[i]);
      expect(opened.note.value).to.equal([2n, 3n][i]);
      expect(opened.note).to.deep.equal(feeNotes[i].note);
    }
    const to = ethers.Wallet.createRandom().address;
    for (const note of feeNotes) {
      const { proof } = await chain.rp.withdrawProof({
        input: note,
        value: note.note.value,
        recipient: to,
      });
      await chain.rp.land(
        "withdraw fee",
        chain.rp.pool.withdraw(
          proof.proof,
          proof.publicInputs,
          { submitter: ethers.ZeroAddress, expiry: 0n, record: [0n, 0n] },
          ethers.ZeroHash,
        ),
      );
    }
    expect(await chain.rp.token.balanceOf(to)).to.equal(2n);
    expect(await chain.tokenB.balanceOf(to)).to.equal(3n);
  });

  it("refuses the same settlement again: NoteAlreadySpent for the taker's note", async function () {
    await expect(
      chain.settlement.settleSwap.staticCall(
        swap.proof,
        swap.publicInputs,
        swap.maker,
        swap.taker,
      ),
    )
      .to.be.revertedWithCustomError(chain.settlement, "NoteAlreadySpent")
      .withArgs(swap.publicInputs[SETTLE_LAYOUT.takerNullifier]);
  });

  it("the outputs are notes like any other: the taker withdraws the 50 it received and the maker the 58 it received, with real proofs", async function () {
    const [takerChange, takerReceived, makerReceived, makerChange] = settled;
    expect(
      [takerChange, takerReceived, makerReceived, makerChange].map(
        (o) => o.note.value,
      ),
    ).to.deep.equal([40n, 50n, 58n, 27n]);
    const takerTo = ethers.Wallet.createRandom().address;
    const makerTo = ethers.Wallet.createRandom().address;
    for (const [note, to] of [
      [takerReceived, takerTo],
      [makerReceived, makerTo],
    ] as const) {
      const { proof } = await chain.rp.withdrawProof({
        input: note,
        value: note.note.value,
        recipient: to,
      });
      await chain.rp.land(
        "withdraw",
        chain.rp.pool.withdraw(
          proof.proof,
          proof.publicInputs,
          { submitter: ethers.ZeroAddress, expiry: 0n, record: [0n, 0n] },
          ethers.ZeroHash,
        ),
      );
    }
    expect(await chain.tokenB.balanceOf(takerTo)).to.equal(50n);
    expect(await chain.rp.token.balanceOf(makerTo)).to.equal(58n);
  });

  // Each tampered settle below is a valid proof the generated verifier accepts; only the party's signed bound hash,
  // which commits to its fee and payee, refuses it.
  for (const [label, fees, side] of [
    [
      "pays the taker's fee to another payee",
      { taker: { payee: "maker" } },
      "taker",
    ],
    ["pays only part of the taker's fee", { taker: { value: 1n } }, "taker"],
    ["drops the taker's fee leg", { taker: { value: 0n } }, "taker"],
    [
      "pays the maker's fee to another payee",
      { maker: { payee: "maker" } },
      "maker",
    ],
    ["pays only part of the maker's fee", { maker: { value: 1n } }, "maker"],
    ["drops the maker's fee leg", { maker: { value: 0n } }, "maker"],
  ] as const) {
    it(`a settle that ${label} is refused SwapBoundMismatch on the ${side}'s bound hash`, async function () {
      const thief = await payee(0x7417e5n, 0x87417e5n);
      const override = (o?: {
        payee?: string;
        value?: bigint;
      }): FeeOverride | undefined =>
        o === undefined
          ? undefined
          : { value: o.value, payee: o.payee ? thief : undefined };
      const bad = await tamperedSwap(label, {
        taker: override("taker" in fees ? fees.taker : undefined),
        maker: override("maker" in fees ? fees.maker : undefined),
      });
      expect(
        await (await kageVerify()).staticCall(bad.proof, bad.publicInputs),
      ).to.equal(true);
      const at =
        side === "taker" ? SETTLE_LAYOUT.takerBound : SETTLE_LAYOUT.makerBound;
      await expect(
        chain.settlement.settleSwap.staticCall(
          bad.proof,
          bad.publicInputs,
          bad.maker,
          bad.taker,
        ),
      )
        .to.be.revertedWithCustomError(chain.settlement, "SwapBoundMismatch")
        .withArgs(anyValue, BigInt(bad.publicInputs[at]));
    });
  }

  it("a swap proved now cannot settle once the keystore window has passed: the maker's side is refused first", async function () {
    const taker = await keySpender(0x7a6e5n, 0x87a6e5n);
    const maker = await keySpender(0x6d616b7n, 0x86d616b7n);
    const late = await proveSwap(chain, {
      taker: await chain.rp.landDeposit("late taker", taker, 10n),
      maker: await chain.rp.landDeposit("late maker", maker, 10n, chain.assetB),
      giveValue: 5n,
      receivedValue: 5n,
      takerMinReturn: 5n,
      makerMinReturn: 5n,
    });
    const settle = () =>
      chain.settlement.settleSwap.staticCall(
        late.proof,
        late.publicInputs,
        late.maker,
        late.taker,
      );
    await settle();
    await time.increase(REAL_KEYSTORE_WINDOW + 1n);
    await expect(settle())
      .to.be.revertedWithCustomError(chain.settlement, "SwapExpired")
      .withArgs(late.publicInputs[0], late.maker.expiry);
  });

  it("a resting intent past 6 h is refused: a maker who proves the settle after the keystore window cannot land it", async function () {
    const taker = await keySpender(0x7a6e7n, 0x87a6e7n);
    const maker = await keySpender(0x6d616b9n, 0x86d616b9n);
    const resting = await proveSwap(chain, {
      taker: await chain.rp.landDeposit("resting taker", taker, 10n),
      maker: await chain.rp.landDeposit("late maker", maker, 10n, chain.assetB),
      giveValue: 5n,
      receivedValue: 5n,
      takerMinReturn: 5n,
      makerMinReturn: 5n,
      makerAfter: REAL_KEYSTORE_WINDOW + 1n,
    });
    const pi = resting.publicInputs;
    const low64 = (w: string) => BigInt(w) & ((1n << 64n) - 1n);
    expect(
      low64(pi[SETTLE_LAYOUT.makerTimeWord]) -
        low64(pi[SETTLE_LAYOUT.takerTimeWord]),
    ).to.be.greaterThan(REAL_KEYSTORE_WINDOW);
    await expect(
      chain.settlement.settleSwap.staticCall(
        resting.proof,
        pi,
        resting.maker,
        resting.taker,
      ),
    )
      .to.be.revertedWithCustomError(chain.settlement, "SwapExpired")
      .withArgs(pi[SETTLE_LAYOUT.takerBound], resting.taker.expiry);
  });
});
