import { expect } from "chai";
import { ethers } from "hardhat";
import {
  proveDeposit,
  proveKeystoreRegister,
  proveSwapIntent,
  proveSwapSettle,
  SWAP_SETTLE_CIRCUIT_ID,
} from "@hisoka/prover";
import { KeystoreTree } from "@hisoka/wallets/keystore";
import {
  addressGenerationKey,
  addressNullifierScalar,
  addressViewingKey,
  depositEphemeral,
  incomingViewingKey,
  indexOf,
  type IssuedAddress,
  registerKeystoreAccount,
  SeedRoot,
} from "@hisoka/wallets/keys";
import { fixedBase, pointFromX } from "@hisoka/wallets/note";
import {
  assembleDeposit,
  assembleSwapSide,
  type BoundContextWords,
  type KeystoreView,
  type OwnedNote,
  ownedNullifier,
  settleSide,
  type SpendChainView,
} from "@hisoka/wallets/tx";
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
import { REAL_KEYSTORE_WINDOW } from "../helpers/realProofPool";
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

  it("a keystore account is the taker: the wallet's own assemblers prove both sides, and a wiped wallet restores the account's settlement notes", async function () {
    const startBlock = await ethers.provider.getBlockNumber();
    const chain = await deployKageChain(C_SECRET);
    const rp = chain.rp;
    const [payer] = await ethers.getSigners();
    const seed = await SeedRoot.fromMnemonic(PHRASE);
    const spending = await seed.account(0n, null);
    const fvk = spending.fullViewingKey;
    const gen = addressGenerationKey(await incomingViewingKey(fvk));
    const words = spending.recovery(rp.addresses.pool);
    const ksAddress = rp.addresses.keystore;

    const history = async (): Promise<PoolHistory> => {
      const toBlock = await ethers.provider.getBlockNumber();
      return readPoolHistory(ethers.provider, {
        chainId: rp.chainId,
        pool: rp.addresses.pool,
        keystore: ksAddress,
        fromBlock: startBlock,
        keystoreFromBlock: startBlock,
        toBlock,
        keystoreRoot: BigInt(
          await rp.keystore.currentRoot({ blockTag: toBlock }),
        ),
        maxBlockSpan: LOG_SPAN,
      });
    };
    const chainView = async (): Promise<{
      view: SpendChainView;
      ks: KeystoreTree;
    }> => {
      const h = await history();
      const tree = await noteTreeFromHistory(h);
      if (
        BigInt((await rp.pool.latestCheckpoint())[0]) !==
        tree.getRoot().toBigInt()
      )
        await (await rp.pool.checkpoint()).wait();
      const [root] = await rp.pool.latestCheckpoint();
      const [savedAt] = await rp.pool.rootStamp(root);
      const block = await ethers.provider.getBlock("latest");
      if (block === null) throw new Error("no latest block");
      const ks = await KeystoreTree.fromEvents(
        h.keystore.events,
        BigInt(await rp.keystore.currentRoot()),
      );
      const [, hookRoot] = await rp.pool.spendContext();
      const ring = ComplianceKeyRing.from(h.complianceKeys);
      return {
        ks,
        view: {
          root: BigInt(root),
          rootTime: savedAt,
          keystore: { root: ks.root(), currentAt: BigInt(block.timestamp) },
          hookRoot,
          compliance: ring.current().key,
          ring,
          path: (i) => tree.getMerklePath(Number(i)).map((f) => f.toBigInt()),
        },
      };
    };
    const ctxOf = (c: BoundContextWords) => ({
      submitter: c.submitter,
      expiry: c.expiry,
      record: c.record,
    });

    const slot = 41n;
    const reg = await registerKeystoreAccount(
      spending,
      { chainId: rp.chainId, keystore: ksAddress, n: 0n, slot },
      null,
    );
    const before = await chainView();
    const registered = await proveKeystoreRegister({
      slot,
      path: before.ks.path(slot),
      accSecret: await spending.keystoreSecret(rp.chainId, ksAddress, 0n),
      spendKey: fvk.AK,
    });
    await (
      await rp.keystore.register(registered.proof, registered.publicInputs)
    ).wait();
    const held = (ks: KeystoreTree): KeystoreView => ({
      account: () => ({
        registeredAt: ksAddress,
        n: 0n,
        slot,
        leaf: reg.leaf,
        path: ks.path(slot),
      }),
    });

    const onAccount = await issueAddress(
      gen,
      words,
      rp.chainId,
      0n,
      null,
      reg.ref,
    );
    const makerAt = await issueAddress(gen, words, rp.chainId, 1n, 0n);
    const solverAt = await issueAddress(gen, words, rp.chainId, 2n, 1n);
    const lane = DepositLane.open(new InMemoryDepositCounters(), 0n, null);
    const deposit = async (
      to: IssuedAddress,
      assetId: bigint,
      value: bigint,
    ): Promise<OwnedNote> => {
      const reservation = await lane.reserve();
      const { view, ks } = await chainView();
      const a = await assembleDeposit({
        spending,
        at: {
          chainId: rp.chainId,
          pool: rp.addresses.pool,
          submitter: ethers.ZeroAddress,
          expiry: 0n,
        },
        compliance: view.compliance,
        to,
        keystore: held(ks),
        reservation,
        assetId,
        value,
      });
      const proof = await proveDeposit(a.witness);
      await (
        await rp.pool
          .connect(payer)
          .deposit(proof.proof, proof.publicInputs, ctxOf(a.context))
      ).wait();
      await lane.landed(reservation);
      const landed = (await history()).actions;
      const leafIndex = landed[landed.length - 1]?.outputs[0].leafIndex;
      if (leafIndex === undefined) throw new Error("no deposit row");
      return {
        note: a.output.output.note,
        leaf: a.output.output.leaf,
        leafIndex,
        d: to.d,
        nkX: to.address.nkX,
        holder: a.output.holder,
      };
    };
    const takerNote = await deposit(onAccount, rp.asset, 100n);
    const makerNote = await deposit(makerAt, chain.assetB, 80n);

    const settlement = {
      chainId: rp.chainId,
      pool: rp.addresses.pool,
      settleCircuitId: SWAP_SETTLE_CIRCUIT_ID,
      settlementModule: await chain.settlement.getAddress(),
      keystoreWindow: REAL_KEYSTORE_WINDOW,
    };
    const { view, ks } = await chainView();
    const side = (
      role: "taker" | "maker",
      input: OwnedNote,
      t: {
        give: bigint;
        want: bigint;
        received: bigint;
        min: bigint;
        fee: bigint;
        salt: bigint;
      },
    ) =>
      assembleSwapSide({
        spending,
        settlement,
        view,
        keystore: held(ks),
        role,
        input,
        giveValue: t.give,
        wantAssetId: t.want,
        receivedValue: t.received,
        minReturn: t.min,
        feeValue: t.fee,
        solver: solverAt.address,
        salt: t.salt,
        life: REAL_KEYSTORE_WINDOW,
      });
    const taker = await side("taker", takerNote, {
      give: 60n,
      want: chain.assetB,
      received: 50n,
      min: 45n,
      fee: 2n,
      salt: 0x7a1e5a17n,
    });
    const maker = await side("maker", makerNote, {
      give: 53n,
      want: rp.asset,
      received: 58n,
      min: 55n,
      fee: 3n,
      salt: 0x3a1e5a17n,
    });
    expect(taker.spend.keystore.isAccount).to.equal(true);
    const intent = await proveSwapIntent({
      context: taker.context,
      spend: taker.spend,
      giveValue: taker.giveValue,
      change: taker.change,
      received: taker.received,
    });
    const settle = await proveSwapSettle({
      context: maker.context,
      intent,
      takerMinReturn: taker.minReturn,
      takerSalt: taker.salt,
      takerFee: taker.fee,
      spend: maker.spend,
      makerMinReturn: maker.minReturn,
      makerSalt: maker.salt,
      makerFee: maker.fee,
      received: maker.received,
      change: maker.change,
    });
    const proof = ethers.hexlify(settle.proof);
    await (
      await govern(
        chain,
        await registerKageCall(chain, {
          proof,
          publicInputs: settle.publicInputs,
        }),
      )
    ).wait();
    await (
      await chain.settlement.settleSwap(
        proof,
        settle.publicInputs,
        { expiry: maker.expiry, record: [...maker.record] },
        { expiry: taker.expiry, record: [...taker.record] },
      )
    ).wait();

    const after = await history();
    const settleAction = after.actions.length - 1;
    expect(after.actions[settleAction].circuit).to.equal("settle");
    const [restored] = await restoreSeed(seed, after);
    expect(restored.heldApart).to.deep.equal([]);
    expect(
      restored.keystoreAccounts.map((a) => [a.slot, a.leaf.accountId]),
    ).to.deep.equal([[slot, reg.leaf.accountId]]);
    const settled = restored.notes.filter((n) => n.origin === "settlement");
    expect(settled.map((n) => n.note)).to.deep.equal([
      taker.side.change.output.note,
      taker.side.received.output.note,
      maker.side.received.output.note,
      maker.side.change.output.note,
    ]);
    for (const n of settled.slice(0, 2)) {
      if (n.holder.kind !== "account")
        throw new Error("a taker note left the account");
      expect(n.holder.accountId).to.equal(reg.leaf.accountId);
      expect(n.holder.ownerTag).to.equal(onAccount.ownerTag);
    }
    expect(settled.slice(2).map((n) => n.holder.kind)).to.deep.equal([
      "key",
      "key",
    ]);
    expect(
      restored.notes
        .filter((n) => n.origin === "deposit")
        .map((n) => n.spentIn),
    ).to.deep.equal([settleAction, settleAction]);
    expect(
      restored.notes
        .filter((n) => n.origin === "received")
        .map((n) => [n.d, n.note.value]),
    ).to.deep.equal([
      [2n, 2n],
      [2n, 3n],
    ]);
    expect(restored.sent.map((x) => x.opened.note.value)).to.deep.equal([
      2n,
      3n,
    ]);
  });
});
