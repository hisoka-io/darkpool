import { expect } from "chai";
import { ethers } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import {
  proveDeposit,
  proveJoin,
  proveKeystoreRegister,
  proveSplit,
  proveTransfer,
  proveWithdraw,
} from "@hisoka/prover";
import { GRUMPKIN_ORDER, FR_MODULUS } from "@hisoka/wallets/note";
import { KeystoreTree, leafHash, NOW_GRID } from "@hisoka/wallets/keystore";
import {
  addressGenerationKey,
  addressOwner,
  addressTweaks,
  type AddressGenerationKey,
  incomingViewingKey,
  InMemoryPaymentAttempts,
  type IssuedAddress,
  PaymentAttemptLog,
  registerKeystoreAccount,
  SCAN_GAP,
  SeedRoot,
  type SpendingKey,
} from "@hisoka/wallets/keys";
import {
  ComplianceKeyRing,
  DepositLane,
  InMemoryDepositCounters,
  issueAddress,
  laneAfterSeedRestore,
  noteTreeFromHistory,
  type PoolHistory,
  readPoolHistory,
  type NoteOrigin,
  type RestoredAccount,
  restoreSeed,
} from "@hisoka/wallets/state";
import {
  assembleDeposit,
  assembleJoin,
  assembleSplit,
  assembleTransfer,
  assembleWithdraw,
  type BoundContextWords,
  type KeystoreView,
  type NoteHolder,
  type OwnedNote,
  type PoolBinding,
  type SpendChainView,
} from "@hisoka/wallets/tx";
import type { DarkPool, Keystore, MockERC20 } from "../../typechain-types";
import { RealProofPool } from "../helpers/realProofPool";

// The wallet on a real pool with real proofs: a payment to an address whose nullifier scalar wraps past q, spent
// with the scalar reduced mod q; then a history of deposits on two lanes, payments both ways, a keystore account and
// every spend circuit, after which both wallets are wiped and restored from their seeds and the chain's logs alone
// (no PSS, no saved state). Every proof, every landed action and every restored row comes from the wallet's own code.

const ALICE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const C_SECRET = 0x0c0ffee5eedn;
const LOG_SPAN = 64;
const ZERO_INTENT = ethers.ZeroHash;

type Origin = NoteOrigin;

interface LiveNote extends OwnedNote {
  readonly origin: Origin;
  readonly mintedIn: number;
  spentIn: number | null;
  readonly memo: readonly [bigint, bigint] | null;
}

interface LiveSent {
  readonly action: number;
  readonly leafIndex: bigint;
  readonly payee: IssuedAddress;
  readonly value: bigint;
  readonly memo: readonly [bigint, bigint];
}

/** What a wallet knows while it runs; a restore from the seed must rebuild all of it. */
class LiveWallet {
  readonly notes = new Map<bigint, LiveNote>();
  readonly sent: LiveSent[] = [];
  readonly issued = new Map<string, IssuedAddress>();
  readonly counters = new InMemoryDepositCounters();
  readonly attempts = new PaymentAttemptLog(new InMemoryPaymentAttempts());
  readonly keystoreAccounts: {
    n: bigint;
    slot: bigint;
    leaf: Awaited<ReturnType<typeof registerKeystoreAccount>>["leaf"];
  }[] = [];
  highestAddress: bigint | null = null;
  highestLane: bigint | null = null;

  private constructor(
    readonly spending: SpendingKey,
    readonly gen: AddressGenerationKey,
    readonly pool: string,
  ) {}

  static async of(phrase: string, pool: string): Promise<LiveWallet> {
    const spending = await (
      await SeedRoot.fromMnemonic(phrase)
    ).account(0n, null);
    return new LiveWallet(
      spending,
      addressGenerationKey(await incomingViewingKey(spending.fullViewingKey)),
      pool,
    );
  }

  async address(
    chainId: bigint,
    d: bigint,
    accountId?: bigint,
  ): Promise<IssuedAddress> {
    const issued = await issueAddress(
      this.gen,
      this.spending.recovery(this.pool),
      chainId,
      d,
      this.highestAddress,
      accountId === undefined ? undefined : { accountId },
    );
    return issued;
  }

  /** Records that a note landed on `issued`, which makes the address used. */
  use(issued: IssuedAddress): void {
    this.issued.set(
      `${issued.d}:${issued.account?.accountId ?? "key"}`,
      issued,
    );
    if (this.highestAddress === null || issued.d > this.highestAddress)
      this.highestAddress = issued.d;
  }

  keep(
    leafIndex: bigint,
    minted: { note: OwnedNote["note"]; leaf: bigint },
    at: { d: bigint; nkX: bigint; holder: NoteHolder },
    origin: Origin,
    action: number,
    memo: readonly [bigint, bigint] | null = null,
  ): LiveNote {
    const n: LiveNote = {
      note: minted.note,
      leaf: minted.leaf,
      leafIndex,
      ...at,
      origin,
      mintedIn: action,
      spentIn: null,
      memo,
    };
    this.notes.set(leafIndex, n);
    return n;
  }

  noteAt(leafIndex: bigint): LiveNote {
    const n = this.notes.get(leafIndex);
    if (n === undefined) throw new Error(`no live note at leaf ${leafIndex}`);
    return n;
  }
}

function view(w: { notes: ReadonlyMap<bigint, LiveNote> } | RestoredAccount) {
  const list = "account" in w ? [...w.notes] : [...w.notes.values()];
  return list
    .sort((a, b) => (a.leafIndex < b.leafIndex ? -1 : 1))
    .map((n) => ({
      leafIndex: n.leafIndex,
      note: n.note,
      d: n.d,
      nkX: n.nkX,
      holder: n.holder,
      origin: n.origin,
      mintedIn: n.mintedIn,
      spentIn: n.spentIn,
      memo: n.memo,
    }));
}

describe("Wallet on a real pool: payment past q and a seed-only restore", function () {
  this.timeout(1_800_000);

  let rp: RealProofPool;
  let pool: DarkPool;
  let keystore: Keystore;
  let token: MockERC20;
  let depositor: HardhatEthersSigner;
  let relayer: HardhatEthersSigner;
  let chainId: bigint;
  let at: PoolBinding;
  let alice: LiveWallet;
  let bob: LiveWallet;
  let actions = 0;
  let startBlock: number;
  let restoredAlice: RestoredAccount;
  let restoredBob: RestoredAccount;
  let wrapped: IssuedAddress;
  let wrappedPayment: bigint;

  async function history(): Promise<PoolHistory> {
    const toBlock = await ethers.provider.getBlockNumber();
    return readPoolHistory(ethers.provider, {
      chainId,
      pool: await pool.getAddress(),
      keystore: await keystore.getAddress(),
      fromBlock: startBlock,
      keystoreFromBlock: startBlock,
      toBlock,
      keystoreRoot: BigInt(await keystore.currentRoot({ blockTag: toBlock })),
      maxBlockSpan: LOG_SPAN,
    });
  }

  /** The words a spend proves against, read the way a wallet reads them: the pool's history from its logs, the note
   *  tree rebuilt from it at a checkpoint, the keystore tree from its events with the block time it was read at (the
   *  assembly rounds it down to the hour grid), the pool's hook root and root stamp. */
  async function chainView(): Promise<{
    view: SpendChainView;
    ks: KeystoreTree;
  }> {
    const h = await history();
    const tree = await noteTreeFromHistory(h);
    if (
      BigInt((await pool.latestCheckpoint())[0]) !== tree.getRoot().toBigInt()
    )
      await (await pool.checkpoint()).wait();
    const [root, leafCount] = await pool.latestCheckpoint();
    if (
      BigInt(root) !== tree.getRoot().toBigInt() ||
      leafCount !== BigInt(tree.nextLeafIndex)
    )
      throw new Error(
        "the pool's checkpoint is not the tree read from its logs",
      );
    const [savedAt] = await pool.rootStamp(root);
    const block = await ethers.provider.getBlock("latest");
    if (block === null) throw new Error("no latest block");
    const ks = await KeystoreTree.fromEvents(
      h.keystore.events,
      BigInt(await keystore.currentRoot()),
    );
    const [, hookRoot] = await pool.spendContext();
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
  }

  function keystoreOf(w: LiveWallet, ks: KeystoreTree): KeystoreView {
    return {
      account: (accountId) => {
        const held = w.keystoreAccounts.find(
          (a) => a.leaf.accountId === accountId,
        );
        if (held === undefined)
          throw new Error(`no keystore account 0x${accountId.toString(16)}`);
        return {
          ...held,
          registeredAt: rp.addresses.keystore,
          path: ks.path(held.slot),
        };
      },
    };
  }

  /** A spend's time word carries the hour grid's now, never the block's exact second. */
  const onGrid = (w: { context: { timeWord: bigint } }) =>
    expect((w.context.timeWord % (1n << 64n)) % NOW_GRID).to.equal(0n);

  const ctxOf = (c: BoundContextWords) => ({
    submitter: c.submitter,
    expiry: c.expiry,
    record: c.record,
  });

  /** Lands one action; returns the new leaf indexes in statement order. */
  async function land(
    tx: Promise<{ wait(): Promise<unknown> }>,
    leaves: number,
  ): Promise<{ action: number; leaves: bigint[] }> {
    const h0 = (await history()).actions.length;
    await (await tx).wait();
    const h = await history();
    expect(h.actions.length).to.equal(h0 + 1);
    const action = h.actions.length - 1;
    expect(action).to.equal(actions);
    actions += 1;
    const rows = h.actions[action].outputs.map((o) => o.leafIndex);
    expect(rows.length).to.equal(leaves);
    return { action, leaves: rows };
  }

  async function deposit(
    w: LiveWallet,
    to: IssuedAddress,
    lane: bigint,
    value: bigint,
  ): Promise<LiveNote> {
    const l = DepositLane.open(w.counters, lane, w.highestLane);
    const reservation = await l.reserve();
    const { view: cv, ks } = await chainView();
    const a = await assembleDeposit({
      spending: w.spending,
      at,
      compliance: cv.compliance,
      to,
      keystore: keystoreOf(w, ks),
      reservation,
      assetId: rp.asset,
      value,
    });
    const proof = await proveDeposit(a.witness);
    const { action, leaves } = await land(
      pool
        .connect(depositor)
        .deposit(proof.proof, proof.publicInputs, ctxOf(a.context)),
      1,
    );
    await l.landed(reservation);
    if (w.highestLane === null || lane > w.highestLane) w.highestLane = lane;
    w.use(to);
    return w.keep(
      leaves[0],
      a.output.output,
      { d: to.d, nkX: to.address.nkX, holder: a.output.holder },
      "deposit",
      action,
    );
  }

  async function transfer(
    w: LiveWallet,
    input: LiveNote,
    payee: { wallet: LiveWallet; to: IssuedAddress },
    value: bigint,
    memo: [bigint, bigint],
  ): Promise<{ payment: LiveNote; change: LiveNote }> {
    const { view: v, ks } = await chainView();
    const a = await assembleTransfer({
      spending: w.spending,
      at,
      view: v,
      keystore: keystoreOf(w, ks),
      input,
      payee: payee.to.address,
      value,
      memo,
      attempts: w.attempts,
    });
    onGrid(a.witness);
    const proof = await proveTransfer(a.witness);
    const { action, leaves } = await land(
      pool
        .connect(relayer)
        .privateTransfer(proof.proof, proof.publicInputs, ctxOf(a.context)),
      2,
    );
    input.spentIn = action;
    w.sent.push({ action, leafIndex: leaves[0], payee: payee.to, value, memo });
    payee.wallet.use(payee.to);
    const payment = payee.wallet.keep(
      leaves[0],
      a.payment,
      {
        d: payee.to.d,
        nkX: payee.to.address.nkX,
        holder:
          payee.to.account === null || payee.to.blind === null
            ? { kind: "key" }
            : {
                kind: "account",
                accountId: payee.to.account.accountId,
                blind: payee.to.blind,
                ownerTag: payee.to.ownerTag,
              },
      },
      "received",
      action,
      memo,
    );
    const change = w.keep(
      leaves[1],
      a.change.output,
      { d: input.d, nkX: input.nkX, holder: a.change.holder },
      "change",
      action,
    );
    return { payment, change };
  }

  async function withdraw(
    w: LiveWallet,
    input: LiveNote,
    value: bigint,
  ): Promise<LiveNote> {
    const { view: v, ks } = await chainView();
    const recipient = ethers.Wallet.createRandom().address;
    const a = await assembleWithdraw({
      spending: w.spending,
      at,
      view: v,
      keystore: keystoreOf(w, ks),
      input,
      value,
      recipient,
      intentHash: ZERO_INTENT,
    });
    onGrid(a.witness);
    const proof = await proveWithdraw(a.witness);
    const { action, leaves } = await land(
      pool
        .connect(relayer)
        .withdraw(
          proof.proof,
          proof.publicInputs,
          ctxOf(a.context),
          ZERO_INTENT,
        ),
      1,
    );
    expect(await token.balanceOf(recipient)).to.equal(value);
    input.spentIn = action;
    return w.keep(
      leaves[0],
      a.change.output,
      { d: input.d, nkX: input.nkX, holder: a.change.holder },
      "change",
      action,
    );
  }

  async function split(
    w: LiveWallet,
    input: LiveNote,
    first: bigint,
  ): Promise<[LiveNote, LiveNote]> {
    const { view: v, ks } = await chainView();
    const a = await assembleSplit({
      spending: w.spending,
      at,
      view: v,
      keystore: keystoreOf(w, ks),
      input,
      first,
    });
    onGrid(a.witness);
    const proof = await proveSplit(a.witness);
    const { action, leaves } = await land(
      pool
        .connect(relayer)
        .split(proof.proof, proof.publicInputs, ctxOf(a.context)),
      2,
    );
    input.spentIn = action;
    const keep = (i: 0 | 1) =>
      w.keep(
        leaves[i],
        a.outputs[i].output,
        { d: input.d, nkX: input.nkX, holder: a.outputs[i].holder },
        "change",
        action,
      );
    return [keep(0), keep(1)];
  }

  async function join(
    w: LiveWallet,
    x: LiveNote,
    y: LiveNote,
  ): Promise<LiveNote> {
    const { view: v, ks } = await chainView();
    const a = await assembleJoin({
      spending: w.spending,
      at,
      view: v,
      keystore: keystoreOf(w, ks),
      inputs: [x, y],
    });
    onGrid(a.witness);
    const proof = await proveJoin(a.witness);
    const { action, leaves } = await land(
      pool
        .connect(relayer)
        .join(proof.proof, proof.publicInputs, ctxOf(a.context)),
      1,
    );
    x.spentIn = action;
    y.spentIn = action;
    return w.keep(
      leaves[0],
      a.output.output,
      { d: x.d, nkX: x.nkX, holder: a.output.holder },
      "change",
      action,
    );
  }

  async function register(w: LiveWallet, n: bigint, slot: bigint) {
    const { ks } = await chainView();
    const reg = await registerKeystoreAccount(
      w.spending,
      { chainId, keystore: rp.addresses.keystore, n, slot },
      w.keystoreAccounts.reduce<bigint | null>(
        (high, a) => (high === null || a.n > high ? a.n : high),
        null,
      ),
    );
    const proof = await proveKeystoreRegister({
      slot,
      path: ks.path(slot),
      accSecret: await w.spending.keystoreSecret(
        chainId,
        rp.addresses.keystore,
        n,
      ),
      spendKey: w.spending.fullViewingKey.AK,
    });
    await (await keystore.register(proof.proof, proof.publicInputs)).wait();
    expect(BigInt(await keystore.currentRoot())).to.not.equal(ks.root());
    const account = { n, slot, leaf: reg.leaf };
    w.keystoreAccounts.push(account);
    const events = (await history()).keystore.events;
    expect(events[events.length - 1].leaf).to.equal(await leafHash(reg.leaf));
    return reg.ref;
  }

  before(async function () {
    let pauser: HardhatEthersSigner;
    let upgrader: HardhatEthersSigner;
    let hardPauser: HardhatEthersSigner;
    [depositor, pauser, upgrader, relayer, hardPauser] =
      await ethers.getSigners();
    startBlock = await ethers.provider.getBlockNumber();
    rp = await RealProofPool.deploy({
      admin: depositor,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    ({ pool, keystore, token, chainId } = rp);
    at = {
      chainId,
      pool: rp.addresses.pool,
      submitter: ethers.ZeroAddress,
      expiry: 0n,
    };
    alice = await LiveWallet.of(ALICE, await pool.getAddress());
    bob = await LiveWallet.of(BOB, await pool.getAddress());
  });

  it("pays an address whose nullifier scalar wraps past q, and the payee spends it with the scalar reduced mod q", async function () {
    let dw = 0n;
    const keyAt = (d: bigint) => ({ chainId, d, account: null });
    for (; dw < SCAN_GAP.address; dw++) {
      const { rn } = await addressTweaks(
        bob.spending.fullViewingKey.dk,
        keyAt(dw),
      );
      if (bob.spending.fullViewingKey.nk + rn >= GRUMPKIN_ORDER) break;
    }
    expect(dw < SCAN_GAP.address, "a wrapping address inside the gap").to.equal(
      true,
    );
    wrapped = await bob.address(chainId, dw);
    const { rn } = await addressTweaks(
      bob.spending.fullViewingKey.dk,
      keyAt(dw),
    );
    const sum = bob.spending.fullViewingKey.nk + rn;

    const a0 = await alice.address(chainId, 0n);
    const funds = await deposit(alice, a0, 0n, 1_000n);
    const { payment } = await transfer(
      alice,
      funds,
      { wallet: bob, to: wrapped },
      300n,
      [0x6d656d6fn, 1n],
    );
    expect(payment.note.owner).to.equal(await addressOwner(wrapped.address));
    wrappedPayment = payment.leafIndex;

    const { view: v } = await chainView();
    const a = await assembleWithdraw({
      spending: bob.spending,
      at,
      view: v,
      keystore: null,
      input: payment,
      value: 120n,
      recipient: ethers.Wallet.createRandom().address,
      intentHash: ZERO_INTENT,
    });
    const reduced = sum - GRUMPKIN_ORDER;
    expect(a.witness.spender.nk).to.equal(
      reduced < FR_MODULUS ? reduced : GRUMPKIN_ORDER - reduced,
    );
    expect(a.witness.spender.nk).to.not.equal(sum % FR_MODULUS);
    await withdraw(bob, payment, 120n);
    expect(
      await pool.isNullifierSpent(
        ethers.zeroPadValue(ethers.toBeHex(a.nullifiers[0]), 32),
      ),
    ).to.equal(true);
  });

  it("builds a history of deposits on two lanes, payments both ways, a keystore account and every spend circuit", async function () {
    const accountRef = await register(alice, 0n, 5n);
    const a1 = await alice.address(chainId, 1n);
    const a2 = await alice.address(chainId, 2n, accountRef.accountId);
    const onAccount = await deposit(alice, a2, 0n, 500n);
    await deposit(alice, a1, 2n, 30n);

    const bobChange = [...bob.notes.values()].find(
      (n) => n.origin === "change" && n.spentIn === null,
    );
    if (bobChange === undefined) throw new Error("bob has no change");
    await transfer(bob, bobChange, { wallet: alice, to: a1 }, 50n, [2n, 3n]);

    const b1 = await bob.address(chainId, wrapped.d + 1n);
    const accountChange = (
      await transfer(alice, onAccount, { wallet: bob, to: b1 }, 200n, [4n, 5n])
    ).change;
    expect(accountChange.holder.kind).to.equal("account");

    const keyChange = [...alice.notes.values()].find(
      (n) => n.origin === "change" && n.spentIn === null && n.d === 0n,
    );
    if (keyChange === undefined) throw new Error("alice has no key change");
    const [p, q] = await split(alice, keyChange, 400n);
    await join(alice, p, q);
    await withdraw(alice, accountChange, 100n);
    expect(actions).to.equal(10);
  });

  describe("wiped and restored from the seed and the chain alone", function () {
    before(async function () {
      const h = await history();
      restoredAlice = (
        await restoreSeed(await SeedRoot.fromMnemonic(ALICE), h)
      )[0];
      restoredBob = (await restoreSeed(await SeedRoot.fromMnemonic(BOB), h))[0];
    });

    it("recovers every received note with its memo", function () {
      for (const [live, got] of [
        [alice, restoredAlice],
        [bob, restoredBob],
      ] as const) {
        const want = view(live).filter((n) => n.origin === "received");
        expect(view(got).filter((n) => n.origin === "received")).to.deep.equal(
          want,
        );
        expect(want.length).to.be.greaterThan(0);
      }
      const past = view(restoredBob).find(
        (n) => n.leafIndex === wrappedPayment,
      );
      expect(past?.d).to.equal(wrapped.d);
      expect(past?.origin).to.equal("received");
    });

    it("recovers every change note, the account change under its seed-derived blind", function () {
      for (const [live, got] of [
        [alice, restoredAlice],
        [bob, restoredBob],
      ] as const)
        expect(view(got).filter((n) => n.origin === "change")).to.deep.equal(
          view(live).filter((n) => n.origin === "change"),
        );
      expect(
        view(restoredAlice).some(
          (n) => n.origin === "change" && n.holder.kind === "account",
        ),
      ).to.equal(true);
    });

    it("recovers every deposit and the highest counter of each lane", async function () {
      expect(
        view(restoredAlice).filter((n) => n.origin === "deposit"),
      ).to.deep.equal(view(alice).filter((n) => n.origin === "deposit"));
      expect(restoredAlice.depositLanes).to.deep.equal([
        { lane: 0n, highestCounter: 1n },
        { lane: 2n, highestCounter: 0n },
      ]);
      expect(
        await DepositLane.open(alice.counters, 0n, alice.highestLane).state(),
      ).to.deep.equal({ kind: "deposit", next: 2n, landedHigh: 1n });
      // A device whose counter store survived resumes the restored lane past what the chain shows; a seed-only
      // restore enrols one past every restored lane.
      const resumed = DepositLane.open(new InMemoryDepositCounters(), 0n, 2n);
      await resumed.resume(restoredAlice.depositLanes[0]);
      expect(await resumed.state()).to.deep.equal({
        kind: "deposit",
        next: 2n,
        landedHigh: 1n,
      });
      expect(laneAfterSeedRestore(restoredAlice.depositLanes)).to.equal(3n);
    });

    it("recovers every sent payment with its payee, value and memo", async function () {
      for (const [live, got] of [
        [alice, restoredAlice],
        [bob, restoredBob],
      ] as const) {
        expect(got.sent.map((s) => s.leafIndex)).to.deep.equal(
          live.sent.map((s) => s.leafIndex),
        );
        for (const [i, s] of live.sent.entries()) {
          const r = got.sent[i];
          expect(r.action).to.equal(s.action);
          expect(r.payeeViewX).to.equal(s.payee.address.viewX);
          expect(r.opened.note.owner).to.equal(
            await addressOwner(s.payee.address),
          );
          expect(r.opened.nkX).to.equal(s.payee.address.nkX);
          expect(r.opened.note.value).to.equal(s.value);
          expect(r.opened.memo).to.deep.equal(s.memo);
        }
      }
      expect(restoredAlice.sent.length).to.equal(2);
      expect(restoredBob.sent.length).to.equal(1);
    });

    it("recovers which notes are spent and by which action", function () {
      for (const [live, got] of [
        [alice, restoredAlice],
        [bob, restoredBob],
      ] as const)
        expect(view(got).map((n) => [n.leafIndex, n.spentIn])).to.deep.equal(
          view(live).map((n) => [n.leafIndex, n.spentIn]),
        );
    });

    it("recovers every issued address a note landed on and the next address index", function () {
      const key = (a: IssuedAddress) =>
        `${a.d}:${a.account?.accountId ?? "key"}`;
      for (const [live, got] of [
        [alice, restoredAlice],
        [bob, restoredBob],
      ] as const) {
        expect(got.addresses.map(key).sort()).to.deep.equal(
          [...live.issued.keys()].sort(),
        );
        expect(got.nextAddress).to.equal((live.highestAddress ?? -1n) + 1n);
      }
    });

    it("recovers every keystore account with its current leaf", function () {
      expect(
        restoredAlice.keystoreAccounts.map(({ n, slot, leaf }) => ({
          n,
          slot,
          leaf,
        })),
      ).to.deep.equal(alice.keystoreAccounts);
      for (const a of restoredAlice.keystoreAccounts) {
        expect(a.keystore).to.equal(rp.addresses.keystore);
        expect(a.seedKey).to.deep.equal({ stored: true, scheduled: null });
      }
      expect(restoredBob.keystoreAccounts).to.deep.equal([]);
    });

    it("holds nothing apart and spends a restored note with a real proof", async function () {
      expect(restoredAlice.heldApart).to.deep.equal([]);
      expect(restoredBob.heldApart).to.deep.equal([]);
      const restored = restoredBob.notes.find(
        (n) => n.spentIn === null && n.origin === "received",
      );
      if (restored === undefined) throw new Error("bob has no unspent payment");
      const fresh = await LiveWallet.of(BOB, await pool.getAddress());
      const live = fresh.keep(
        restored.leafIndex,
        restored,
        { d: restored.d, nkX: restored.nkX, holder: restored.holder },
        restored.origin,
        restored.mintedIn,
        restored.memo,
      );
      await withdraw(fresh, live, restored.note.value);
    });
  });
});
