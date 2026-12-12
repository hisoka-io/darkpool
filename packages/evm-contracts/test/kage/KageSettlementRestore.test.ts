import { expect } from "chai";
import { ethers } from "hardhat";
import {
  addressGenerationKey,
  addressNullifierScalar,
  addressViewingKey,
  depositEphemeral,
  incomingViewingKey,
  indexOf,
  type IssuedAddress,
  SeedRoot,
} from "@hisoka/wallets/keys";
import { fixedBase, pointFromX } from "@hisoka/wallets/note";
import { ownedNullifier, settleSide } from "@hisoka/wallets/tx";
import {
  issueAddress,
  readPoolHistory,
  restoreSeed,
} from "@hisoka/wallets/state";
import { noteLeaf, packParents, type Spender } from "../helpers/noteActions";
import {
  deployKageChain,
  govern,
  placed,
  proveSwap,
  registerKageCall,
  type Payee,
} from "./kageChain";

// One wallet is the taker, the maker and the solver of a real Kage settlement. Every note of it comes from the wallet's
// seed: both deposits on its lane, each party's two notes and fee under the nullifier of the note that party spends,
// and each party's sender record naming the fee's payee. Wiped, the wallet reads the pool's and the module's logs and
// gets every note back from the seed and the chain alone.

const C_SECRET = 0x6b616766n;
const PHRASE =
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const LOG_SPAN = 1_000;

describe("Kage settlement restored from the seed and the chain", function () {
  this.timeout(1_800_000);

  it("one wallet as taker, maker and solver gets back its four settlement notes, both fee notes and both sent fees", async function () {
    const startBlock = await ethers.provider.getBlockNumber();
    const chain = await deployKageChain(C_SECRET);
    const rp = chain.rp;
    const seed = await SeedRoot.fromMnemonic(PHRASE);
    const spending = await seed.account(0n, null);
    const fvk = spending.fullViewingKey;
    const ivk = await incomingViewingKey(fvk);
    const gen = addressGenerationKey(ivk);
    const words = spending.recovery(rp.addresses.pool);
    const address = (d: bigint) =>
      issueAddress(gen, words, rp.chainId, d, null);
    const spenderOf = async (issued: IssuedAddress): Promise<Spender> => {
      const at = indexOf(issued);
      const nk = await addressNullifierScalar(fvk, at);
      return {
        ak: issued.address.authority,
        nk,
        nkPub: await fixedBase(nk),
        ownerTag: issued.ownerTag,
        owner: issued.owner,
        signer: async (m) => {
          const sig = await spending.sign(m, { at });
          return { r: sig.R, z: sig.z };
        },
      };
    };
    const [a0, a1, a2] = await Promise.all([0n, 1n, 2n].map(address));
    const taker = await spenderOf(a0);
    const maker = await spenderOf(a1);
    const solver: Payee = {
      spender: await spenderOf(a2),
      viewSecret: (await addressViewingKey(ivk, a2)).vd,
      view: await pointFromX(a2.address.viewX),
    };

    const deposit = async (
      label: string,
      who: Spender,
      issued: IssuedAddress,
      value: bigint,
      asset: bigint,
      counter: bigint,
    ) =>
      rp
        .landDeposit(
          label,
          who,
          value,
          asset,
          await depositEphemeral(fvk, rp.chainId, 0n, counter),
        )
        .then((o) => ({ owned: o, issued }));
    const t = await deposit("taker deposit", taker, a0, 100n, rp.asset, 0n);
    const m = await deposit("maker deposit", maker, a1, 80n, chain.assetB, 1n);

    const owned = async (x: typeof t) => ({
      note: x.owned.note,
      leaf: await noteLeaf(x.owned.note),
      leafIndex: x.owned.index,
      d: x.issued.d,
      nkX: x.issued.address.nkX,
      holder: { kind: "key" as const },
    });
    const side = async (
      x: typeof t,
      role: "taker" | "maker",
      amounts: {
        change: bigint;
        received: bigint;
        fee: bigint;
        give: bigint;
        want: bigint;
      },
    ) =>
      settleSide({
        fvk,
        role,
        nullifier: await ownedNullifier(fvk, rp.chainId, await owned(x), rp.c),
        spender: await owned(x),
        compliance: rp.c,
        parents: packParents(x.owned.index, 0n),
        change: { assetId: amounts.give, value: amounts.change },
        received: { assetId: amounts.want, value: amounts.received },
        solver: a2.address,
        at: { chainId: rp.chainId, pool: rp.addresses.pool, now: 0n },
        fee: { assetId: amounts.give, value: amounts.fee },
      });
    const takerSide = await side(t, "taker", {
      change: 40n,
      received: 50n,
      fee: 2n,
      give: rp.asset,
      want: chain.assetB,
    });
    const makerSide = await side(m, "maker", {
      change: 27n,
      received: 58n,
      fee: 3n,
      give: chain.assetB,
      want: rp.asset,
    });

    const swap = await proveSwap(chain, {
      taker: t.owned,
      maker: m.owned,
      giveValue: 60n,
      receivedValue: 50n,
      takerMinReturn: 45n,
      makerMinReturn: 55n,
      takerFee: 2n,
      makerFee: 3n,
      solver,
      own: {
        ephs: {
          takerChange: takerSide.change.output.eph,
          takerReceived: takerSide.received.output.eph,
          makerReceived: makerSide.received.output.eph,
          makerChange: makerSide.change.output.eph,
          takerFee: takerSide.fee.eph,
          makerFee: makerSide.fee.eph,
        },
        records: { taker: takerSide.record, maker: makerSide.record },
      },
    });
    expect(swap.outputs.map((o) => o.note)).to.deep.equal([
      takerSide.change.output.note,
      takerSide.received.output.note,
      makerSide.received.output.note,
      makerSide.change.output.note,
      takerSide.fee.note,
      makerSide.fee.note,
    ]);
    await (
      await govern(
        chain,
        await registerKageCall(chain, {
          proof: swap.proof,
          publicInputs: swap.publicInputs,
        }),
      )
    ).wait();
    const indexes = await rp.land(
      "settleSwap",
      chain.settlement.settleSwap(
        swap.proof,
        swap.publicInputs,
        swap.maker,
        swap.taker,
      ),
    );
    const settled = placed(swap, indexes);

    const toBlock = await ethers.provider.getBlockNumber();
    const history = await readPoolHistory(ethers.provider, {
      chainId: rp.chainId,
      pool: rp.addresses.pool,
      keystore: await rp.keystore.getAddress(),
      fromBlock: startBlock,
      keystoreFromBlock: startBlock,
      toBlock,
      keystoreRoot: BigInt(
        await rp.keystore.currentRoot({ blockTag: toBlock }),
      ),
      maxBlockSpan: LOG_SPAN,
    });
    const settle = history.actions[history.actions.length - 1];
    expect(settle.circuit).to.equal("settle");
    expect(settle.moduleRecords).to.deep.equal([
      makerSide.record,
      takerSide.record,
    ]);
    expect(settle.outputs.map((o) => o.kind)).to.deep.equal([
      "self",
      "self",
      "self",
      "self",
      "fee",
      "fee",
    ]);

    const [restored] = await restoreSeed(seed, history);
    expect(restored.heldApart).to.deep.equal([]);
    const at = (origin: string) =>
      restored.notes
        .filter((n) => n.origin === origin)
        .map((n) => [n.leafIndex, n.note]);
    expect(at("deposit")).to.deep.equal([
      [t.owned.index, t.owned.note],
      [m.owned.index, m.owned.note],
    ]);
    expect(
      restored.notes
        .filter((n) => n.origin === "deposit")
        .map((n) => n.spentIn),
    ).to.deep.equal([history.actions.length - 1, history.actions.length - 1]);
    expect(at("settlement")).to.deep.equal(
      settled.slice(0, 4).map((o) => [o.index, o.note]),
    );
    expect(at("received")).to.deep.equal(
      settled.slice(4).map((o) => [o.index, o.note]),
    );
    expect(
      restored.sent.map((x) => [
        x.leafIndex,
        x.payeeViewX,
        x.opened.note.value,
      ]),
    ).to.deep.equal([
      [settled[4].index, a2.address.viewX, 2n],
      [settled[5].index, a2.address.viewX, 3n],
    ]);
    expect(restored.nextAddress).to.equal(3n);
  });
});
