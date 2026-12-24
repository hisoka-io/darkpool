import { expect } from "chai";
import { ethers } from "hardhat";
import {
  proveDeposit,
  proveKeystoreRegister,
  proveSwapSide,
  SWAP_SETTLE_CIRCUIT_ID,
} from "@hisoka/prover";
import { Fr } from "@hisoka/wallets";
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
import { fixedBase, pointFromX, taggedHash } from "@hisoka/wallets/note";
import {
  type AssembledSwapSide,
  assembleDeposit,
  assembleSwapSide,
  type BoundContextWords,
  type KeystoreView,
  type OwnedNote,
  ownedNullifier,
  settleSide,
  type SettleSide,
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
  type OwnSideWords,
  type Payee,
  type ProvenSide,
} from "./kageChain";
import { SIDE } from "./pairFixtures";

// One wallet is the taker, the maker and the solver of a real Kage settlement of two side proofs. Every note of it
// comes from the wallet's seed: both deposits on its lane, each party's change, received and fee notes under the
// nullifier of the note that party spends and at their places in that party's own statement, and each party's sender
// record naming the fee's payee. Wiped, the wallet reads the pool's and the module's logs and gets every note back
// from the seed and the chain alone, whichever side the submitter gave first.

const C_SECRET = 0x6b616766n;
const PHRASE =
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const SOLVER_PHRASE =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const LOG_SPAN = 1_000;

const ownWords = (s: SettleSide): OwnSideWords => ({
  ephs: {
    change: s.change.output.eph,
    received: s.received.output.eph,
    fee: s.fee.eph,
  },
  record: [s.record[0], s.record[1]],
});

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
          await depositEphemeral(
            fvk,
            rp.chainId,
            rp.addresses.pool,
            0n,
            counter,
          ),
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
        nullifier: await ownedNullifier(
          fvk,
          { chainId: rp.chainId, pool: rp.addresses.pool },
          await owned(x),
          rp.c,
        ),
        spender: await owned(x),
        compliance: rp.c,
        parents: packParents(x.owned.index, 0n),
        change: { assetId: amounts.give, value: amounts.change },
        received: { assetId: amounts.want, value: amounts.received },
        solver: a2.address,
        at: { chainId: rp.chainId, pool: rp.addresses.pool, now: 0n },
        fee: { assetId: amounts.give, value: amounts.fee },
      });
    const takerSide = await side(t, {
      change: 40n,
      received: 50n,
      fee: 2n,
      give: rp.asset,
      want: chain.assetB,
    });
    const makerSide = await side(m, {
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
      takerFee: 2n,
      makerFee: 3n,
      solver,
      own: {
        taker: ownWords(takerSide),
        maker: ownWords(makerSide),
      },
    });
    expect(swap.outputs.map((o) => o.note)).to.deep.equal([
      takerSide.change.output.note,
      takerSide.received.output.note,
      takerSide.fee.note,
      makerSide.change.output.note,
      makerSide.received.output.note,
      makerSide.fee.note,
    ]);
    await (await govern(chain, await registerKageCall(chain, swap))).wait();
    const indexes = await rp.land(
      "settleSwap",
      chain.settlement.settleSwap(swap.taker, swap.maker),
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
      takerSide.record,
      makerSide.record,
    ]);
    expect(settle.outputs.map((o) => o.kind)).to.deep.equal([
      "self",
      "self",
      "fee",
      "self",
      "self",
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
      [0, 1, 3, 4].map((i) => [settled[i].index, settled[i].note]),
    );
    expect(at("received")).to.deep.equal(
      [2, 5].map((i) => [settled[i].index, settled[i].note]),
    );
    expect(
      restored.sent.map((x) => [
        x.leafIndex,
        x.payeeViewX,
        x.opened.note.value,
      ]),
    ).to.deep.equal([
      [settled[2].index, a2.address.viewX, 2n],
      [settled[5].index, a2.address.viewX, 3n],
    ]);
    expect(restored.nextAddress).to.equal(3n);
  });

  it("a keystore account is the taker and the maker's side is submitted first: the wallet's own assembler builds both sides, and a wiped wallet restores every settlement note", async function () {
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
    const solverSeed = await SeedRoot.fromMnemonic(SOLVER_PHRASE);
    const solverKey = await solverSeed.account(0n, null);
    const solverAt = await issueAddress(
      addressGenerationKey(await incomingViewingKey(solverKey.fullViewingKey)),
      solverKey.recovery(rp.addresses.pool),
      rp.chainId,
      0n,
      null,
    );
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
    const common = {
      spending,
      settlement,
      view,
      keystore: held(ks),
      solver: solverAt.address,
      issued: { highestUsedAddress: 1n, accounts: [reg.ref] },
      life: REAL_KEYSTORE_WINDOW,
    };
    let refused: unknown;
    try {
      await assembleSwapSide({
        ...common,
        solver: makerAt.address,
        input: takerNote,
        terms: {
          role: "taker",
          giveValue: 58n,
          wantAssetId: chain.assetB,
          wantValue: 50n,
        },
        feeValue: 0n,
      });
    } catch (err) {
      refused = err;
    }
    expect(String(refused)).to.match(
      /the solver address is this wallet's own address 1 \(key form\)/,
    );
    const taker = await assembleSwapSide({
      ...common,
      input: takerNote,
      terms: {
        role: "taker",
        giveValue: 58n,
        wantAssetId: chain.assetB,
        wantValue: 50n,
      },
      feeValue: 2n,
    });
    const maker = await assembleSwapSide({
      ...common,
      input: makerNote,
      terms: { role: "maker", order: taker.order },
      feeValue: 3n,
    });
    expect(taker.witness.spend.keystore.isAccount).to.equal(true);
    expect(maker.witness.spend.keystore.isAccount).to.equal(false);
    const proven = async (x: AssembledSwapSide): Promise<ProvenSide> => {
      const proof = await proveSwapSide(x.witness);
      return {
        proof: ethers.hexlify(proof.proof),
        publicInputs: proof.publicInputs,
        expiry: x.expiry,
        record: [x.record[0], x.record[1]],
      };
    };
    const takerProof = await proven(taker);
    const makerProof = await proven(maker);

    // The legs from the statement's word list, not from the wallet: 58 of the taker's asset against 50 of the maker's.
    const leg = async (assetId: bigint, value: bigint) =>
      ethers.toBeHex(
        (
          await taggedHash(
            BigInt(ethers.dataSlice(ethers.id("hisoka.howl.swap.leg"), 0, 8)),
            [assetId, value, taker.order.salt].map((w) => new Fr(w)),
          )
        ).toBigInt(),
        32,
      );
    const legA = await leg(rp.asset, 58n);
    const legB = await leg(chain.assetB, 50n);
    const at = (x: ProvenSide, i: number) => x.publicInputs[i];
    expect([
      at(takerProof, SIDE.give),
      at(takerProof, SIDE.want),
    ]).to.deep.equal([legA, legB]);
    expect([
      at(makerProof, SIDE.give),
      at(makerProof, SIDE.want),
    ]).to.deep.equal([legB, legA]);
    expect(BigInt(at(takerProof, SIDE.partner))).to.equal(0n);
    expect(at(makerProof, SIDE.partner)).to.equal(
      at(takerProof, SIDE.nullifier),
    );
    expect(BigInt(at(takerProof, SIDE.nullifier))).to.equal(taker.nullifier);
    expect(BigInt(at(makerProof, SIDE.nullifier))).to.equal(maker.nullifier);

    await (
      await govern(
        chain,
        await registerKageCall(chain, { taker: takerProof, maker: makerProof }),
      )
    ).wait();
    // No proof carries a role: the submitter gives the maker's side first, and the pool mints its notes first.
    await (await chain.settlement.settleSwap(makerProof, takerProof)).wait();

    const after = await history();
    const settleAction = after.actions.length - 1;
    expect(after.actions[settleAction].circuit).to.equal("settle");
    expect(after.actions[settleAction].nullifiers).to.deep.equal([
      maker.nullifier,
      taker.nullifier,
    ]);
    expect(after.actions[settleAction].moduleRecords).to.deep.equal([
      maker.record,
      taker.record,
    ]);
    const [restored] = await restoreSeed(seed, after);
    expect(restored.heldApart).to.deep.equal([]);
    expect(
      restored.keystoreAccounts.map((a) => [a.slot, a.leaf.accountId]),
    ).to.deep.equal([[slot, reg.leaf.accountId]]);
    const settled = restored.notes.filter((n) => n.origin === "settlement");
    expect(settled.map((n) => n.note)).to.deep.equal([
      maker.side.change.output.note,
      maker.side.received.output.note,
      taker.side.change.output.note,
      taker.side.received.output.note,
    ]);
    expect(settled.map((n) => [n.note.assetId, n.note.value])).to.deep.equal([
      [chain.assetB, 27n],
      [rp.asset, 58n],
      [rp.asset, 40n],
      [chain.assetB, 50n],
    ]);
    expect(settled.slice(0, 2).map((n) => n.holder.kind)).to.deep.equal([
      "key",
      "key",
    ]);
    for (const n of settled.slice(2)) {
      if (n.holder.kind !== "account")
        throw new Error("a taker note left the account");
      expect(n.holder.accountId).to.equal(reg.leaf.accountId);
      expect(n.holder.ownerTag).to.equal(onAccount.ownerTag);
    }
    expect(
      restored.notes
        .filter((n) => n.origin === "deposit")
        .map((n) => n.spentIn),
    ).to.deep.equal([settleAction, settleAction]);
    expect(restored.notes.filter((n) => n.origin === "received")).to.deep.equal(
      [],
    );
    const [solverRestored] = await restoreSeed(solverSeed, after);
    expect(solverRestored.heldApart).to.deep.equal([]);
    expect(
      solverRestored.notes.map((n) => [
        n.origin,
        n.d,
        n.note.assetId,
        n.note.value,
      ]),
    ).to.deep.equal([
      ["received", 0n, chain.assetB, 3n],
      ["received", 0n, rp.asset, 2n],
    ]);
    expect(
      restored.sent.map((x) => [x.position, x.opened.note.value]),
    ).to.deep.equal([
      [2n, 3n],
      [2n, 2n],
    ]);
  });
});
