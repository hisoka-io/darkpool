import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { anyValue } from "@nomicfoundation/hardhat-chai-matchers/withArgs";
import type { ContractTransactionResponse } from "ethers";
import { openNote, unwrapCek } from "@hisoka/wallets/note";
import { generatedVerifierName } from "../../scripts/circuit-table";
import { b32 } from "../helpers/statement";
import {
  keySpender,
  noteLeaf,
  spendNullifier,
  type Owned,
} from "../helpers/noteActions";
import { REAL_KEYSTORE_WINDOW } from "../helpers/realProofPool";
import { PAIR_LAYOUT, SIDE, SIDE_WORDS, NO_BOUND } from "./pairFixtures";
import {
  KAGE_VERIFIER,
  OUTPUT_LEAVES,
  deployKageChain,
  govern,
  governStatic,
  payee,
  placed,
  proveSide,
  proveSwap,
  registerKageCall,
  swapSides,
  type KageChain,
  type Payee,
  type ProvenSide,
  type RealSwap,
  type SideArgs,
} from "./kageChain";

// A private swap end to end with real proofs: two notes in two assets, each trader's side of the one side statement,
// the module registered through the verifier registry with that pair as its preflight, then the settlement, its
// refusals, and both parties spending what they received. Every expected refusal is a simulated call, because anvil
// mines a failing transaction and returns its hash, and events are read once the receipt is in. The taker gives 58 and
// pays a fee of 2 from 100 of the first asset; the maker gives 50 and pays a fee of 3 from 80 of the second.

const C_SECRET = 0x6b616765n;
const NAMES = ["taker", "maker"] as const;
type Name = (typeof NAMES)[number];

function corrupt(proof: string): string {
  const bytes = ethers.getBytesCopy(proof);
  bytes[bytes.length - 1] ^= 0x01;
  return ethers.hexlify(bytes);
}

const bumped = (pi: readonly string[], at: number): string[] =>
  pi.map((w, i) => (i === at ? b32(BigInt(w) + 1n) : w));

describe("Kage settlement with real proofs", function () {
  this.timeout(1_800_000);

  let chain: KageChain;
  let swap: RealSwap;
  let solver: Payee;
  let settled: Owned[];
  let settleTx: Promise<ContractTransactionResponse>;
  const balances = { a: 0n, b: 0n };

  const settleStatic = (taker: ProvenSide, maker: ProvenSide) =>
    chain.settlement.settleSwap.staticCall(taker, maker);

  /** A fresh pair of notes and the honest sides over them. */
  async function freshSides(label: string) {
    const key = (n: string) => BigInt(ethers.id(`${label} ${n}`)) >> 8n;
    const taker = await chain.rp.landDeposit(
      `${label} taker`,
      await keySpender(key("t"), 0x1n),
      100n,
    );
    const maker = await chain.rp.landDeposit(
      `${label} maker`,
      await keySpender(key("m"), 0x2n),
      80n,
      chain.assetB,
    );
    return swapSides(chain, {
      taker,
      maker,
      giveValue: 60n,
      receivedValue: 50n,
      takerFee: 2n,
      makerFee: 3n,
      solver,
    });
  }

  const kageVerify = async () =>
    (
      await ethers.getContractAt(
        generatedVerifierName(KAGE_VERIFIER),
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
      takerFee: 2n,
      makerFee: 3n,
      solver,
      makerAfter: 60n,
    });
    const pool = chain.rp.addresses.pool;
    balances.a = await chain.rp.token.balanceOf(pool);
    balances.b = await chain.tokenB.balanceOf(pool);
  });

  it("the two side proofs' words are the statements the module and the pool read", async function () {
    const { taker, maker } = swap;
    for (const side of NAMES) {
      const pi = swap[side].publicInputs;
      expect(pi.length).to.equal(SIDE_WORDS);
      expect(BigInt(pi[SIDE.feeTag])).to.equal(solver.view.x);
      expect(pi[SIDE.root]).to.equal(b32(chain.rp.mirror.root()));
    }
    expect(taker.publicInputs[SIDE.give]).to.equal(
      maker.publicInputs[SIDE.want],
    );
    expect(maker.publicInputs[SIDE.give]).to.equal(
      taker.publicInputs[SIDE.want],
    );
    expect(BigInt(taker.publicInputs[SIDE.partner])).to.equal(0n);
    expect(maker.publicInputs[SIDE.partner]).to.equal(
      taker.publicInputs[SIDE.nullifier],
    );
    // The maker proved a minute later, so each side carries its own time word.
    expect(
      BigInt(maker.publicInputs[SIDE.timeWord]) -
        BigInt(taker.publicInputs[SIDE.timeWord]),
    ).to.equal(60n);
    const leaves = await Promise.all(
      swap.outputs.map(async (o) => b32(await noteLeaf(o.note))),
    );
    expect(
      OUTPUT_LEAVES.map(({ side, at }) => swap[side].publicInputs[at]),
    ).to.deep.equal(leaves);
  });

  it("registers only through the verifier registry's pair preflight: the pool refuses a direct call, the registry the governor's call before its delay and a side its verifier rejects", async function () {
    const [, , upgrader] = await ethers.getSigners();
    const module = await chain.settlement.getAddress();
    await expect(
      chain.rp.pool
        .connect(upgrader)
        .registerSettlementModule.staticCall(
          module,
          chain.kageVerifier,
          ...PAIR_LAYOUT,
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
    await expect(
      governStatic(
        chain,
        await registerKageCall(chain, {
          ...swap,
          maker: {
            ...swap.maker,
            publicInputs: bumped(swap.maker.publicInputs, SIDE.root),
          },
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
      .withArgs(module, chain.kageVerifier, ...PAIR_LAYOUT, NO_BOUND, NO_BOUND);
  });

  it("binds every public word and the proof of each side: a corrupted proof and each one-word change are refused", async function () {
    await settleStatic(swap.taker, swap.maker);
    for (const side of NAMES) {
      const change = (edit: Partial<ProvenSide>) =>
        settleStatic(
          { ...swap.taker, ...(side === "taker" ? edit : {}) },
          { ...swap.maker, ...(side === "maker" ? edit : {}) },
        );
      // A flipped proof byte is all that differs from the call above, so the revert is the verifier's.
      await expect(
        change({ proof: corrupt(swap[side].proof) }),
        `${side} proof`,
      ).to.be.reverted;
      for (let i = 0; i < SIDE_WORDS; i++)
        await expect(
          change({ publicInputs: bumped(swap[side].publicInputs, i) }),
          `${side} word ${i}`,
        ).to.be.reverted;
    }
  });

  it("the generated verifier itself refuses each one-word change and a corrupted proof, and takes a lone side", async function () {
    const verify = await kageVerify();
    const { proof, publicInputs } = swap.taker;
    expect(await verify.staticCall(proof, publicInputs)).to.equal(true);
    expect(await verify.staticCall(corrupt(proof), publicInputs)).to.equal(
      false,
    );
    for (let i = 0; i < SIDE_WORDS; i++)
      expect(
        await verify.staticCall(proof, bumped(publicInputs, i)),
        `public input [${i}]`,
      ).to.equal(false);
  });

  it("the pool refuses the real pair from an EOA, and a side standing for both", async function () {
    const [, , , , , stranger] = await ethers.getSigners();
    const pool = await ethers.getContractAt(
      "IDarkPoolPairSettlement",
      chain.rp.addresses.pool,
    );
    await expect(
      pool.connect(stranger).settlePair.staticCall(swap.taker, swap.maker),
    )
      .to.be.revertedWithCustomError(chain.rp.pool, "UnknownModule")
      .withArgs(stranger.address);
    for (const side of NAMES)
      await expect(settleStatic(swap[side], swap[side]))
        .to.be.revertedWithCustomError(chain.rp.pool, "PairNullifierRepeated")
        .withArgs(swap[side].publicInputs[SIDE.nullifier]);
  });

  for (const side of NAMES)
    it(`a submitter cannot move the ${side}'s expiry or rewrite its sender record: SwapBoundMismatch`, async function () {
      const honest = swap[side];
      for (const edit of [
        { expiry: honest.expiry - 1n },
        { record: [honest.record[0], honest.record[1] + 1n] },
      ] as Partial<ProvenSide>[]) {
        const sides = { ...swap, [side]: { ...honest, ...edit } };
        await expect(settleStatic(sides.taker, sides.maker))
          .to.be.revertedWithCustomError(chain.settlement, "SwapBoundMismatch")
          .withArgs(anyValue, BigInt(honest.publicInputs[SIDE.bound]));
      }
    });

  it("settles the swap landed by an unrelated sender: both nullifiers spent, the six outputs inserted in statement order, both sender records, no token moved", async function () {
    const [, , , , , , , copier] = await ethers.getSigners();
    const tx = chain.settlement
      .connect(copier)
      .settleSwap(swap.taker, swap.maker);
    settleTx = tx;
    const indexes = await chain.rp.land("settleSwap", tx);
    settled = placed(swap, indexes);
    const nullifiers = NAMES.map((n) => swap[n].publicInputs[SIDE.nullifier]);
    await expect(tx)
      .to.emit(chain.settlement, "KageSwapSettled")
      .withArgs(...nullifiers);
    expect(
      indexes.map((i) => {
        const row = chain.rp.mirror.rows.get(i);
        return (
          row && [b32(row.leaf), b32(row.ephX), ...row.ciphertext.map(b32)]
        );
      }),
    ).to.deep.equal(
      OUTPUT_LEAVES.map(({ side, at }) =>
        swap[side].publicInputs.slice(at, at + 7),
      ),
    );
    const receipt = await (await tx).wait();
    const records = (receipt?.logs ?? [])
      .map((log) => chain.settlement.interface.parseLog(log))
      .filter((e) => e?.name === "SenderRecord")
      .map((e) => [e?.args.record0, e?.args.record1]);
    expect(records).to.deep.equal([swap.taker.record, swap.maker.record]);
    for (const nf of nullifiers)
      expect(await chain.rp.pool.isNullifierSpent(nf)).to.equal(true);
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
    const feeNotes = [settled[2], settled[5]];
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
    for (const note of feeNotes) await withdrawAll(note, to);
    expect(await chain.rp.token.balanceOf(to)).to.equal(2n);
    expect(await chain.tokenB.balanceOf(to)).to.equal(3n);
  });

  async function withdrawAll(note: Owned, to: string): Promise<void> {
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

  it("refuses the same settlement again in either order: NoteAlreadySpent for the first side's note", async function () {
    for (const [first, second] of [NAMES, [...NAMES].reverse() as Name[]])
      await expect(settleStatic(swap[first], swap[second]))
        .to.be.revertedWithCustomError(chain.settlement, "NoteAlreadySpent")
        .withArgs(swap[first].publicInputs[SIDE.nullifier]);
  });

  it("the outputs are notes like any other: the taker withdraws the 50 it received and the maker the 58 it received, with real proofs", async function () {
    expect(settled.map((o) => o.note.value)).to.deep.equal([
      40n,
      50n,
      2n,
      27n,
      58n,
      3n,
    ]);
    const takerTo = ethers.Wallet.createRandom().address;
    const makerTo = ethers.Wallet.createRandom().address;
    await withdrawAll(settled[1], takerTo);
    await withdrawAll(settled[4], makerTo);
    expect(await chain.tokenB.balanceOf(takerTo)).to.equal(50n);
    expect(await chain.rp.token.balanceOf(makerTo)).to.equal(58n);
  });

  // Every side below is a valid proof the generated verifier accepts; only the pool's comparison of the two refuses it.
  const cheats: readonly [
    string,
    Name,
    (s: SideArgs) => Partial<SideArgs>,
    string,
  ][] = [
    [
      "the taker gives one less than the maker wants",
      "taker",
      (s) => ({ give: s.give - 1n }),
      "PairLegMismatch",
    ],
    [
      "the maker gives one less than the taker wants",
      "maker",
      (s) => ({ give: s.give - 1n }),
      "PairLegMismatch",
    ],
    [
      "the taker mints itself one more than the maker gives",
      "taker",
      (s) => ({ want: { ...s.want, value: s.want.value + 1n } }),
      "PairLegMismatch",
    ],
    [
      "the maker mints itself another asset than the taker gives",
      "maker",
      (s) => ({ want: { ...s.want, assetId: s.want.assetId ^ 1n } }),
      "PairLegMismatch",
    ],
    [
      "the maker signed the same amounts under another salt",
      "maker",
      (s) => ({ salt: s.salt + 1n }),
      "PairLegMismatch",
    ],
    [
      "the maker named another counterparty",
      "maker",
      (s) => ({ partner: s.partner + 1n }),
      "PairPartnerMismatch",
    ],
  ];
  for (const [label, side, edit, error] of cheats)
    it(`refused ${error} when ${label}`, async function () {
      const args = await freshSides(label);
      const sides = {
        taker: args.taker,
        maker: args.maker,
        [side]: { ...args[side], ...edit(args[side]) },
      };
      const taker = (await proveSide(chain, sides.taker)).side;
      const maker = (await proveSide(chain, sides.maker)).side;
      const verify = await kageVerify();
      for (const s of [taker, maker])
        expect(await verify.staticCall(s.proof, s.publicInputs)).to.equal(true);
      await expect(settleStatic(taker, maker)).to.be.revertedWithCustomError(
        chain.rp.pool,
        error,
      );
      expect(BigInt(taker.publicInputs[SIDE.nullifier])).to.equal(
        await spendNullifier(sides.taker.input, chain.rp.c),
      );
    });

  it("a swap proved now cannot settle once the keystore window has passed: the first side is refused", async function () {
    const taker = await keySpender(0x7a6e5n, 0x87a6e5n);
    const maker = await keySpender(0x6d616b7n, 0x86d616b7n);
    const late = await proveSwap(chain, {
      taker: await chain.rp.landDeposit("late taker", taker, 10n),
      maker: await chain.rp.landDeposit("late maker", maker, 10n, chain.assetB),
      giveValue: 5n,
      receivedValue: 5n,
    });
    await settleStatic(late.taker, late.maker);
    await time.increase(REAL_KEYSTORE_WINDOW + 1n);
    await expect(settleStatic(late.taker, late.maker))
      .to.be.revertedWithCustomError(chain.settlement, "SwapExpired")
      .withArgs(late.taker.publicInputs[SIDE.bound], late.taker.expiry);
  });

  it("a resting side past 6 h is refused: a maker who proves after the keystore window cannot land it", async function () {
    const taker = await keySpender(0x7a6e7n, 0x87a6e7n);
    const maker = await keySpender(0x6d616b9n, 0x86d616b9n);
    const resting = await proveSwap(chain, {
      taker: await chain.rp.landDeposit("resting taker", taker, 10n),
      maker: await chain.rp.landDeposit("late maker", maker, 10n, chain.assetB),
      giveValue: 5n,
      receivedValue: 5n,
      makerAfter: REAL_KEYSTORE_WINDOW + 1n,
    });
    const proofTime = (s: ProvenSide) =>
      BigInt(s.publicInputs[SIDE.timeWord]) & ((1n << 64n) - 1n);
    expect(
      proofTime(resting.maker) - proofTime(resting.taker),
    ).to.be.greaterThan(REAL_KEYSTORE_WINDOW);
    await expect(settleStatic(resting.taker, resting.maker))
      .to.be.revertedWithCustomError(chain.settlement, "SwapExpired")
      .withArgs(resting.taker.publicInputs[SIDE.bound], resting.taker.expiry);
  });
});
