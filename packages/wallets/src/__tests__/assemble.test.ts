import { Fr } from "../crypto/fields";
import { getAddress, keccak256 } from "ethers";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { newSeededTree } from "../merkle/genesis";
import type { LeanIMT } from "../merkle/LeanIMT";
import {
  boundParamsHash,
  completionActionParams,
  feeActionParams,
  feeIntentHash,
  postingActionParams,
  timeWord,
  withdrawActionParams,
} from "../note/bound";
import { taggedHash } from "../note/sponge";
import { NOW_GRID } from "../keystore/constants";
import {
  fixedBase,
  FR_MODULUS,
  GRUMPKIN_ORDER,
  schnorrVerify,
} from "../note/grumpkin";
import {
  joinMessage,
  splitMessage,
  transferMessage,
  withdrawMessage,
} from "../note/message";
import {
  accountOwner,
  addressHandle,
  keyOwner,
  noteCore,
  NOTE_VERSION,
} from "../note/note";
import { dataHash } from "../note/record";
import { KeystoreTree } from "../keystore/tree";
import {
  keyCommit,
  leafHash,
  nextLeaf,
  type KeystoreLeaf,
} from "../keystore/leaf";
import { KeystoreOp } from "../keystore/constants";
import { deriveAddress } from "../keys/account";
import {
  addressGenerationKey,
  addressTweaks,
  addressViewingKey,
  decodeAddress,
  decodeInvoice,
  encodeAddress,
  encodeInvoice,
  incomingViewingKey,
  InMemoryPaymentAttempts,
  invoiceMemo,
  type IssuedAddress,
  issuedAddressWithTag,
  type IssuedWindow,
  matchInvoice,
  MemoChangeError,
  openPayment,
  type PaymentAddress,
  PaymentAttemptLog,
  readSenderRecord,
  registerKeystoreAccount,
  SeedRoot,
  signInvoice,
  SpendingKey,
  throwawayPayee,
  verifyInvoice,
} from "../keys";
import {
  ComplianceKeyRing,
  DepositLane,
  InMemoryDepositCounters,
} from "../state";
import {
  assembleAdaptorSpend,
  type AssembledSwapSide,
  assembleDeposit,
  assembleFeeWithdraw,
  assembleJoin,
  assemblePayeePosting,
  assembleSwapSide,
  assembleSplit,
  assembleTransfer,
  assembleWithdraw,
  AssemblyError,
  assertSwapOrder,
  assertWitnessDelegable,
  CIRCUIT_ID,
  DelegationError,
  DEPOSIT_WORDS,
  depositStatement,
  type KeystoreView,
  type OwnedNote,
  type PoolBinding,
  type SpendChainView,
  type SwapFill,
  type SwapOpening,
  type SwapOrder,
  type SwapReproof,
  SwapOrderError,
  WITHDRAW_WORDS,
  withdrawStatement,
} from "../tx";
import {
  adaptorPostingEphemeral,
  changeEphemeral,
  payeePostingEphemeral,
  paymentEphemeral,
  transactionSecrets,
} from "../keys/ephemeral";

// Calls through, unless a test makes one payment ephemeral collide.
vi.mock("../keys/ephemeral", async (original) => {
  const real = await original<typeof import("../keys/ephemeral")>();
  return { ...real, paymentEphemeral: vi.fn(real.paymentEphemeral) };
});

const ALICE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const CHAIN = 31337n;
const POOL = "0x00000000000000000000000000000000000000b1";
const KEYSTORE = "0x00000000000000000000000000000000000000a5";
const STANDBY = "0x00000000000000000000000000000000000000a6";
const ASSET = 0xa11cen + CHAIN * (1n << 160n);
// On the hour grid, so the assembly's now is NOW itself.
const NOW = 1_800_000_000n;
const AT: PoolBinding = {
  chainId: CHAIN,
  pool: POOL,
  submitter: "0x0000000000000000000000000000000000000000",
  expiry: 0n,
};

/** The first address index whose sum nk + rn_d passes r: its witness is the sum mod q, and the sum mod r is wrong. */
async function wrappedIndex(s: SpendingKey): Promise<bigint> {
  for (let d = 0n; d < 64n; d++) {
    const { rn } = await addressTweaks(s.fullViewingKey.dk, {
      chainId: CHAIN,
      pool: POOL,
      d,
      account: null,
    });
    if (s.fullViewingKey.nk + rn >= FR_MODULUS) return d;
  }
  throw new Error("no wrapping address in the first 64 indexes");
}

class Chain {
  private constructor(
    readonly tree: LeanIMT,
    readonly ks: KeystoreTree,
    readonly ring: ComplianceKeyRing,
  ) {}
  static async create(c: bigint): Promise<Chain> {
    return new Chain(
      await newSeededTree(CHAIN),
      await KeystoreTree.create(),
      ComplianceKeyRing.from([{ version: 1n, key: await fixedBase(c) }]),
    );
  }
  async insert(leaf: bigint): Promise<bigint> {
    const index = BigInt(this.tree.nextLeafIndex);
    await this.tree.insert(new Fr(leaf));
    return index;
  }
  view(currentAt = NOW): SpendChainView {
    return {
      root: this.tree.getRoot().toBigInt(),
      rootTime: NOW - 60n,
      keystore: { root: this.ks.root(), currentAt },
      hookRoot: 0n,
      compliance: this.ring.current().key,
      ring: this.ring,
      path: (i) => this.tree.getMerklePath(Number(i)).map((f) => f.toBigInt()),
    };
  }
}

describe("spend assembly", () => {
  let alice: SpendingKey;
  let bob: SpendingKey;
  let chain: Chain;
  let a0: IssuedAddress;
  let bWrap: IssuedAddress;
  let deposited: OwnedNote;

  const lanes = new Map<SpendingKey, DepositLane>();
  const laneOf = (s: SpendingKey): DepositLane => {
    const lane =
      lanes.get(s) ?? DepositLane.open(new InMemoryDepositCounters(), 0n, null);
    lanes.set(s, lane);
    return lane;
  };

  function registeredOn(
    leaf: KeystoreLeaf,
    n: bigint,
    slot: bigint,
  ): KeystoreView {
    return {
      account: () => ({
        registeredAt: KEYSTORE,
        n,
        slot,
        leaf,
        path: chain.ks.path(slot),
      }),
    };
  }

  async function depositTo(
    s: SpendingKey,
    to: IssuedAddress,
    value: bigint,
    keystore: KeystoreView | null = null,
    assetId: bigint = ASSET,
  ): Promise<OwnedNote> {
    const reservation = await laneOf(s).reserve();
    const dep = await assembleDeposit({
      spending: s,
      at: AT,
      compliance: chain.ring.current().key,
      to,
      keystore,
      reservation,
      assetId,
      value,
    });
    const index = await chain.insert(dep.output.output.leaf);
    await laneOf(s).landed(reservation);
    return {
      note: dep.output.output.note,
      leaf: dep.output.output.leaf,
      leafIndex: index,
      d: to.d,
      nkX: to.address.nkX,
      holder: dep.output.holder,
    };
  }

  beforeAll(async () => {
    alice = await (await SeedRoot.fromMnemonic(ALICE)).account(0n, null);
    bob = await (await SeedRoot.fromMnemonic(BOB)).account(0n, null);
    chain = await Chain.create(0xc0ffeen);
    const gen = async (s: SpendingKey) =>
      addressGenerationKey(await incomingViewingKey(s.fullViewingKey));
    a0 = await deriveAddress(await gen(alice), alice.recovery(POOL), CHAIN, 0n);
    bWrap = await deriveAddress(
      await gen(bob),
      bob.recovery(POOL),
      CHAIN,
      await wrappedIndex(bob),
    );
    deposited = await depositTo(alice, a0, 1_000n);
  }, 60_000);

  it("a deposit witness mints the note the circuit mints, bound to its own sender record", async () => {
    const dep = await assembleDeposit({
      spending: alice,
      at: AT,
      compliance: chain.ring.current().key,
      to: a0,
      keystore: null,
      reservation: await laneOf(alice).reserve(),
      assetId: ASSET,
      value: 5n,
    });
    const w = dep.witness;
    expect(w.ownerTag).toBe(a0.ownerTag);
    expect(w.note.owner).toBe(await keyOwner(w.ak, w.nkPub.x, w.ownerTag));
    expect(w.nkPub.x).toBe(a0.address.nkX);
    expect((await fixedBase(w.eph)).x).toBe(dep.output.output.ephX);
    expect(w.note.noteVersion).toBe(NOTE_VERSION);
    expect(w.boundParamsHash).toBe(
      boundParamsHash({
        chainId: CHAIN,
        pool: POOL,
        circuitId: CIRCUIT_ID.deposit,
        submitter: AT.submitter,
        expiry: 0n,
        dataHash: dataHash(dep.context.record),
      }),
    );
    expect(dep.nullifiers).toEqual([]);
    expect(w.isAccount).toBe(false);
    expect(w.handle).toBe(0n);
  });

  it("pays an address whose nullifier scalar wraps past r; the payee spends it with the scalar reduced mod q", async () => {
    const view = chain.view();
    const memo: [bigint, bigint] = [0x6d656d6fn, 1n];
    const t = await assembleTransfer({
      spending: alice,
      at: AT,
      view,
      keystore: null,
      input: deposited,
      payee: bWrap.address,
      value: 300n,
      memo,
      attempts: new PaymentAttemptLog(new InMemoryPaymentAttempts()),
    });
    const w = t.witness;
    const nf = t.nullifiers[0];
    const m = await transferMessage(
      nf,
      t.payment.leaf,
      bWrap.address.viewX,
      memo,
      t.change.output.leaf,
      t.boundParamsHash,
    );
    expect(await schnorrVerify(w.spender.ak, w.spender.signature, m)).toBe(
      true,
    );
    expect(
      await keyOwner(
        w.spender.ak,
        (await fixedBase(w.spender.nk)).x,
        w.spender.ownerTag,
      ),
    ).toBe(deposited.note.owner);
    expect(w.context.boundParamsHash).toBe(t.boundParamsHash);
    expect(w.payment.payeeNkX).toBe(bWrap.address.nkX);
    expect(w.payment.payeeView.x).toBe(bWrap.address.viewX);
    expect(
      await readSenderRecord(
        alice.fullViewingKey,
        { kind: "spend", firstNullifier: nf, firstOutputLeaf: t.payment.leaf },
        t.payment.leaf,
        t.context.record,
      ),
    ).toEqual({ kind: "payment", payeeViewX: bWrap.address.viewX });

    const payIndex = await chain.insert(t.payment.leaf);
    await chain.insert(t.change.output.leaf);
    const avk = await addressViewingKey(
      await incomingViewingKey(bob.fullViewingKey),
      bWrap,
    );
    const got = await openPayment(
      avk,
      { ...t.payment, cMintX: t.payment.note.cMintX },
      bWrap.d,
    );
    expect(got.opened.memo).toEqual(memo);
    const received: OwnedNote = {
      note: got.opened.note,
      leaf: t.payment.leaf,
      leafIndex: payIndex,
      d: bWrap.d,
      nkX: bWrap.address.nkX,
      holder: { kind: "key" },
    };

    const { rn } = await addressTweaks(bob.fullViewingKey.dk, {
      chainId: CHAIN,
      pool: POOL,
      d: bWrap.d,
      account: null,
    });
    const sum = bob.fullViewingKey.nk + rn;
    expect(sum >= FR_MODULUS).toBe(true);
    const out = await assembleWithdraw({
      spending: bob,
      at: AT,
      view: chain.view(),
      keystore: null,
      input: received,
      value: 300n,
      recipient: "0x00000000000000000000000000000000000000c3",
      intentHash: `0x${"00".repeat(32)}`,
    });
    expect(out.witness.spender.nk).toBe(sum % GRUMPKIN_ORDER);
    expect((await fixedBase(out.witness.spender.nk)).x).toBe(bWrap.address.nkX);
    expect((await fixedBase(sum % FR_MODULUS)).x).not.toBe(bWrap.address.nkX);
    expect(out.witness.spender.ak).toEqual(bWrap.address.authority);
    const wm = await withdrawMessage(
      out.nullifiers[0],
      out.change.output.leaf,
      300n,
      ASSET,
      out.boundParamsHash,
    );
    expect(
      await schnorrVerify(
        out.witness.spender.ak,
        out.witness.spender.signature,
        wm,
      ),
    ).toBe(true);
    expect(out.boundParamsHash).toBe(
      boundParamsHash({
        chainId: CHAIN,
        pool: POOL,
        circuitId: CIRCUIT_ID.withdraw,
        submitter: AT.submitter,
        expiry: 0n,
        actionParams: withdrawActionParams(
          "0x00000000000000000000000000000000000000c3",
          `0x${"00".repeat(32)}`,
        ),
        dataHash: dataHash(out.context.record),
      }),
    );
    expect(out.change.output.note.value).toBe(0n);
  });

  it("pays a verified invoice with its id in the memo, and the payee's opened payment matches it", async () => {
    const note = await depositTo(alice, a0, 70n);
    const text = await encodeInvoice(
      await signInvoice(bob, bWrap, {
        assetId: ASSET,
        value: 40n,
        expiry: NOW + 3_600n,
      }),
    );
    const { invoice, ...signature } = await decodeInvoice(text);
    await verifyInvoice({ invoice, ...signature }, CHAIN, POOL, NOW);
    const t = await assembleTransfer({
      spending: alice,
      at: AT,
      view: chain.view(),
      keystore: null,
      input: note,
      payee: invoice.address,
      value: invoice.value,
      memo: invoiceMemo(invoice, 3n),
      attempts: new PaymentAttemptLog(new InMemoryPaymentAttempts()),
    });
    const avk = await addressViewingKey(
      await incomingViewingKey(bob.fullViewingKey),
      bWrap,
    );
    const { opened } = await openPayment(
      avk,
      { ...t.payment, cMintX: t.payment.note.cMintX },
      bWrap.d,
    );
    if (opened.memo === null) throw new Error("a payment carries a memo");
    expect(opened.memo).toEqual([invoice.id, 3n]);
    expect(
      await matchInvoice(invoice, {
        owner: opened.note.owner,
        assetId: opened.note.assetId,
        value: opened.note.value,
        memo: opened.memo,
        landedAt: NOW + 12n,
      }),
    ).toBe("PAID");
  });

  it("splits and joins under the spender's own owner, signing what the circuits check", async () => {
    const note = await depositTo(alice, a0, 90n);
    const s = await assembleSplit({
      spending: alice,
      at: AT,
      view: chain.view(),
      keystore: null,
      input: note,
      first: 40n,
    });
    const [o1, o2] = s.outputs;
    expect(o1.output.note.owner).toBe(note.note.owner);
    expect(o2.output.note.value).toBe(50n);
    expect(
      await schnorrVerify(
        s.witness.spender.ak,
        s.witness.spender.signature,
        await splitMessage(
          s.nullifiers[0],
          o1.output.leaf,
          o2.output.leaf,
          s.boundParamsHash,
        ),
      ),
    ).toBe(true);
    const owned = async (
      o: (typeof s.outputs)[number],
    ): Promise<OwnedNote> => ({
      note: o.output.note,
      leaf: o.output.leaf,
      leafIndex: await chain.insert(o.output.leaf),
      d: note.d,
      nkX: note.nkX,
      holder: o.holder,
    });
    const x = await owned(o1);
    const y = await owned(o2);
    const j = await assembleJoin({
      spending: alice,
      at: AT,
      view: chain.view(),
      keystore: null,
      inputs: [y, x],
    });
    expect(j.witness.inputs.map((i) => i.index)).toEqual([
      x.leafIndex,
      y.leafIndex,
    ]);
    expect(j.output.output.note.value).toBe(90n);
    expect(
      await schnorrVerify(
        j.witness.spender.ak,
        j.witness.spender.signature,
        await joinMessage(
          j.nullifiers[0],
          j.nullifiers[1],
          j.output.output.leaf,
          j.boundParamsHash,
        ),
      ),
    ).toBe(true);
  });

  it("an account-held note spends with the keystore leaf, the seed's acc_secret and its handle blind", async () => {
    const reg = await registerKeystoreAccount(
      alice,
      { chainId: CHAIN, keystore: KEYSTORE, n: 0n, slot: 17n },
      null,
    );
    await chain.ks.set(17n, await leafHash(reg.leaf));
    const gen = addressGenerationKey(
      await incomingViewingKey(alice.fullViewingKey),
    );
    const onAccount = await deriveAddress(
      gen,
      alice.recovery(POOL),
      CHAIN,
      3n,
      reg.ref,
    );
    const held: KeystoreView = {
      account: () => ({
        registeredAt: KEYSTORE,
        n: 0n,
        slot: 17n,
        leaf: reg.leaf,
        path: chain.ks.path(17n),
      }),
    };
    const dep = await assembleDeposit({
      spending: alice,
      at: AT,
      compliance: chain.ring.current().key,
      to: onAccount,
      keystore: held,
      reservation: await laneOf(alice).reserve(),
      assetId: ASSET,
      value: 1n,
    });
    expect(dep.witness.isAccount).toBe(true);
    expect(dep.witness.handle).toBe(onAccount.address.handle);
    const note = await depositTo(alice, onAccount, 60n, held);
    const out = await assembleWithdraw({
      spending: alice,
      at: AT,
      view: chain.view(),
      keystore: held,
      input: note,
      value: 10n,
      recipient: "0x00000000000000000000000000000000000000c3",
      intentHash: `0x${"00".repeat(32)}`,
    });
    const ks = out.witness.spender.keystore;
    expect(ks.isAccount).toBe(true);
    expect(ks.accSecret).toBe(await alice.keystoreSecret(CHAIN, KEYSTORE, 0n));
    expect(ks.blind).toBe(onAccount.blind);
    expect(out.witness.spender.ak).toEqual(alice.fullViewingKey.AK);
    expect(await keyCommit(reg.leaf.accountId, out.witness.spender.ak)).toBe(
      reg.leaf.spendCommit,
    );
    const holder = out.change.holder;
    if (holder.kind !== "account") throw new Error("change left the account");
    expect(out.change.output.note.owner).toBe(
      await accountOwner(
        await addressHandle(reg.leaf.accountId, holder.blind),
        onAccount.address.nkX,
        onAccount.ownerTag,
      ),
    );
    expect(out.witness.change.blind).toBe(holder.blind);

    await expect(
      assembleWithdraw({
        spending: alice,
        at: AT,
        view: chain.view(),
        keystore: null,
        input: note,
        value: 10n,
        recipient: "0x00000000000000000000000000000000000000c3",
        intentHash: `0x${"00".repeat(32)}`,
      }),
    ).rejects.toThrow(/pass the keystore view/);
    const withLeaf = (
      slot: bigint,
      leaf: typeof reg.leaf,
      n = 0n,
      registeredAt = KEYSTORE,
    ): KeystoreView => ({
      account: () => ({
        registeredAt,
        n,
        slot,
        leaf,
        path: chain.ks.path(slot),
      }),
    });
    const spendAt = (keystore: KeystoreView | null, input: OwnedNote) =>
      assembleWithdraw({
        spending: alice,
        at: AT,
        view: chain.view(),
        keystore,
        input,
        value: 10n,
        recipient: "0x00000000000000000000000000000000000000c3",
        intentHash: `0x${"00".repeat(32)}`,
      });
    // The key form of an index is another address: its NK_d.x differs from the account form's.
    await expect(
      spendAt(withLeaf(17n, reg.leaf), { ...note, holder: { kind: "key" } }),
    ).rejects.toThrow(/address 3 gives NK_d.x/);
    await expect(
      spendAt(null, {
        ...deposited,
        note: { ...deposited.note, owner: deposited.note.owner + 1n },
      }),
    ).rejects.toThrow(/not owned by the key form of address 0/);
    if (note.holder.kind !== "account") throw new Error("not account-held");
    await expect(
      spendAt(withLeaf(17n, reg.leaf), {
        ...note,
        holder: { ...note.holder, blind: note.holder.blind + 1n },
      }),
    ).rejects.toThrow(/under its blind/);
    const foreignLeaf = { ...reg.leaf, accountId: reg.leaf.accountId + 1n };
    await expect(spendAt(withLeaf(17n, foreignLeaf), note)).rejects.toThrow(
      /holds account 0x[0-9a-f]+, not 0x/,
    );
    await expect(
      spendAt(
        {
          account: () => ({
            registeredAt: KEYSTORE,
            n: 0n,
            slot: 17n,
            leaf: reg.leaf,
            path: chain.ks.path(17n).slice(1),
          }),
        },
        note,
      ),
    ).rejects.toThrow(/keystore path has 19 siblings/);
    await expect(
      spendAt(
        withLeaf(17n, { ...reg.leaf, spendCommit: reg.leaf.spendCommit + 1n }),
        note,
      ),
    ).rejects.toThrow(/does not fold to ks_root/);

    // acc_secret derives from the registration deployment and number; the circuit opens the leaf's account id with it.
    await expect(
      spendAt(withLeaf(17n, reg.leaf, 0n, STANDBY), note),
    ).rejects.toThrow(
      /registration 0 on keystore .* at slot 17 does not open account/,
    );
    await expect(spendAt(withLeaf(17n, reg.leaf, 1n), note)).rejects.toThrow(
      /registration 1 on keystore .* does not open account/,
    );

    const device = await registerKeystoreAccount(
      alice,
      { chainId: CHAIN, keystore: KEYSTORE, n: 1n, slot: 18n },
      0n,
      { spendKey: await fixedBase(0xde71cen) },
    );
    await chain.ks.set(18n, await leafHash(device.leaf));
    const onDevice = await depositTo(
      alice,
      await deriveAddress(gen, alice.recovery(POOL), CHAIN, 4n, device.ref),
      30n,
      registeredOn(device.leaf, 1n, 18n),
    );
    await expect(
      spendAt(withLeaf(18n, device.leaf, 1n), onDevice),
    ).rejects.toThrow(/live keystore key .* is not this wallet's spending key/);
  });

  it("after a failover to a keystore seeded with the same leaves, an account spends with the secret of its registration deployment", async () => {
    const reg = await registerKeystoreAccount(
      alice,
      { chainId: CHAIN, keystore: KEYSTORE, n: 2n, slot: 21n },
      1n,
    );
    await chain.ks.set(21n, await leafHash(reg.leaf));
    const gen = addressGenerationKey(
      await incomingViewingKey(alice.fullViewingKey),
    );
    const note = await depositTo(
      alice,
      await deriveAddress(gen, alice.recovery(POOL), CHAIN, 6n, reg.ref),
      40n,
      registeredOn(reg.leaf, 2n, 21n),
    );
    const standby = await KeystoreTree.fromCheckpoint(chain.ks.checkpoint(0n));
    const view = chain.view();
    const out = await assembleWithdraw({
      spending: alice,
      at: AT,
      view: { ...view, keystore: { root: standby.root(), currentAt: NOW } },
      keystore: {
        account: () => ({
          registeredAt: KEYSTORE,
          n: 2n,
          slot: 21n,
          leaf: reg.leaf,
          path: standby.path(21n),
        }),
      },
      input: note,
      value: 1n,
      recipient: "0x00000000000000000000000000000000000000c3",
      intentHash: `0x${"00".repeat(32)}`,
    });
    expect(out.witness.spender.keystore.accSecret).toBe(
      await alice.keystoreSecret(CHAIN, KEYSTORE, 2n),
    );
    expect(out.witness.spender.keystore.accSecret).not.toBe(
      await alice.keystoreSecret(CHAIN, STANDBY, 2n),
    );
  });

  it("one ks_root and grid now for both owner kinds, from the synced root; a scheduled key spends only from the grid time at or after its eta", async () => {
    const reg = await registerKeystoreAccount(
      alice,
      { chainId: CHAIN, keystore: KEYSTORE, n: 3n, slot: 22n },
      2n,
    );
    await chain.ks.set(22n, await leafHash(reg.leaf));
    const gen = addressGenerationKey(
      await incomingViewingKey(alice.fullViewingKey),
    );
    const onAccount = await depositTo(
      alice,
      await deriveAddress(gen, alice.recovery(POOL), CHAIN, 7n, reg.ref),
      30n,
      registeredOn(reg.leaf, 3n, 22n),
    );
    const keyOwned = await depositTo(alice, a0, 30n);
    const held = (leaf: typeof reg.leaf): KeystoreView => ({
      account: () => ({
        registeredAt: KEYSTORE,
        n: 3n,
        slot: 22n,
        leaf,
        path: chain.ks.path(22n),
      }),
    });
    const spend = (
      input: OwnedNote,
      currentAt: bigint,
      k: KeystoreView | null,
    ) =>
      assembleSplit({
        spending: alice,
        at: AT,
        view: chain.view(currentAt),
        keystore: k,
        input,
        first: 10n,
      });
    const offGrid = NOW + 1_234n;
    const a = await spend(onAccount, offGrid, held(reg.leaf));
    const k = await spend(keyOwned, offGrid, null);
    expect(a.witness.context.timeWord).toBe(k.witness.context.timeWord);
    expect(a.witness.context.ksRoot).toBe(k.witness.context.ksRoot);
    expect(a.witness.context.timeWord).toBe(timeWord(NOW, NOW - 60n));
    expect((a.witness.context.timeWord % (1n << 64n)) % NOW_GRID).toBe(0n);

    // A key scheduled with an eta inside the hour does not spend before the next grid time.
    const eta = NOW + 600n;
    const scheduled = nextLeaf(
      KeystoreOp.Schedule,
      reg.leaf,
      eta - 172_800n,
      await keyCommit(reg.leaf.accountId, await fixedBase(0x5eedn)),
    );
    await chain.ks.set(22n, await leafHash(scheduled));
    await spend(onAccount, eta + 60n, held(scheduled));
    await expect(
      spend(onAccount, NOW + NOW_GRID, held(scheduled)),
    ).rejects.toThrow(/live keystore key .* is not this wallet's spending key/);
    await chain.ks.set(22n, await leafHash(reg.leaf));
  });

  it("deposits only to an address its spending key issued", async () => {
    const seed = await SeedRoot.fromMnemonic(ALICE);
    const second = await seed.account(1n, 0n);
    const toOther = await deriveAddress(
      addressGenerationKey(await incomingViewingKey(second.fullViewingKey)),
      second.recovery(POOL),
      CHAIN,
      0n,
    );
    const toBob = await deriveAddress(
      addressGenerationKey(await incomingViewingKey(bob.fullViewingKey)),
      bob.recovery(POOL),
      CHAIN,
      0n,
    );
    for (const to of [toOther, toBob, { ...a0, d: 1n }])
      await expect(
        assembleDeposit({
          spending: alice,
          at: AT,
          compliance: chain.ring.current().key,
          to,
          keystore: null,
          reservation: await laneOf(alice).reserve(),
          assetId: ASSET,
          value: 5n,
        }),
      ).rejects.toThrow(/was not issued by this spending key/);
    await expect(
      assembleDeposit({
        spending: alice,
        at: { ...AT, chainId: CHAIN + 1n },
        compliance: chain.ring.current().key,
        to: a0,
        keystore: null,
        reservation: await laneOf(alice).reserve(),
        assetId: ASSET,
        value: 5n,
      }),
    ).rejects.toThrow(/was not issued by this spending key/);
    const otherPool = "0x00000000000000000000000000000000000000b2";
    const onOtherPool = await deriveAddress(
      addressGenerationKey(await incomingViewingKey(alice.fullViewingKey)),
      alice.recovery(otherPool),
      CHAIN,
      a0.d,
    );
    const mislabelled = {
      ...a0,
      address: { ...a0.address, pool: getAddress(otherPool) },
    };
    for (const [at, to] of [
      [{ ...AT, pool: otherPool }, a0],
      [AT, onOtherPool],
      [AT, mislabelled],
    ] as const)
      await expect(
        assembleDeposit({
          spending: alice,
          at,
          compliance: chain.ring.current().key,
          to,
          keystore: null,
          reservation: await laneOf(alice).reserve(),
          assetId: ASSET,
          value: 5n,
        }),
      ).rejects.toThrow(/was not issued by this spending key for that pool/);
    await expect(
      assembleDeposit({
        spending: alice,
        at: AT,
        compliance: chain.ring.current().key,
        to: a0,
        keystore: null,
        reservation: await DepositLane.openPosting(
          new InMemoryDepositCounters(),
          0n,
          null,
        ).reserve(),
        assetId: ASSET,
        value: 5n,
      }),
    ).rejects.toThrow(/takes a deposit lane's counter, not a posting lane's/);
    const reg = await registerKeystoreAccount(
      alice,
      { chainId: CHAIN, keystore: KEYSTORE, n: 0n, slot: 17n },
      null,
    );
    const gen = addressGenerationKey(
      await incomingViewingKey(alice.fullViewingKey),
    );
    const stranger = { ...reg.leaf, accountId: reg.leaf.accountId + 1n };
    const onStranger = await deriveAddress(
      gen,
      alice.recovery(POOL),
      CHAIN,
      3n,
      {
        accountId: stranger.accountId,
      },
    );
    const viewOf = (leaf: typeof reg.leaf): KeystoreView => ({
      account: () => ({
        registeredAt: KEYSTORE,
        n: 0n,
        slot: 17n,
        leaf,
        path: [],
      }),
    });
    const depositOn = async (
      to: IssuedAddress,
      keystore: KeystoreView | null,
    ) =>
      assembleDeposit({
        spending: alice,
        at: AT,
        compliance: chain.ring.current().key,
        to,
        keystore,
        reservation: await laneOf(alice).reserve(),
        assetId: ASSET,
        value: 5n,
      });
    await expect(depositOn(onStranger, null)).rejects.toThrow(
      /belongs to keystore account .*pass the keystore view/,
    );
    await expect(depositOn(onStranger, viewOf(reg.leaf))).rejects.toThrow(
      /holds account 0x[0-9a-f]+, not 0x/,
    );
    await expect(depositOn(onStranger, viewOf(stranger))).rejects.toThrow(
      /does not open account/,
    );
    const own = await deriveAddress(
      gen,
      alice.recovery(POOL),
      CHAIN,
      3n,
      reg.ref,
    );
    expect((await depositOn(own, viewOf(reg.leaf))).witness.isAccount).toBe(
      true,
    );
  });

  it("refuses to pay an expired address, and binds a payment to an expiring address to land before it", async () => {
    const note = await depositTo(alice, a0, 20n);
    const pay = (expiry: bigint | null, landBy: bigint) =>
      assembleTransfer({
        spending: alice,
        at: { ...AT, expiry: landBy },
        view: chain.view(),
        keystore: null,
        input: note,
        payee: { ...bWrap.address, expiry },
        value: 1n,
        memo: [0n, 0n],
        attempts: new PaymentAttemptLog(new InMemoryPaymentAttempts()),
      });
    await expect(pay(NOW, NOW)).rejects.toThrow(
      /payee refused \(EXPIRED\): payment address: address expired/,
    );
    await expect(pay(NOW + 600n, 0n)).rejects.toThrow(
      /expires at .*; bind the action to an expiry at or before it/,
    );
    await expect(pay(NOW + 600n, NOW + 601n)).rejects.toThrow(
      /bind the action to an expiry at or before it/,
    );
    await pay(NOW + 600n, NOW + 600n);
    await pay(null, 0n);
  });

  it("a witness leaves for another prover only with a bounded expiry, and an account-held one only with explicit consent", async () => {
    const reg = await registerKeystoreAccount(
      alice,
      { chainId: CHAIN, keystore: KEYSTORE, n: 4n, slot: 23n },
      3n,
    );
    await chain.ks.set(23n, await leafHash(reg.leaf));
    const gen = addressGenerationKey(
      await incomingViewingKey(alice.fullViewingKey),
    );
    const onAccount = await depositTo(
      alice,
      await deriveAddress(gen, alice.recovery(POOL), CHAIN, 8n, reg.ref),
      30n,
      registeredOn(reg.leaf, 4n, 23n),
    );
    const keyOwned = await depositTo(alice, a0, 30n);
    const view: KeystoreView = {
      account: () => ({
        registeredAt: KEYSTORE,
        n: 4n,
        slot: 23n,
        leaf: reg.leaf,
        path: chain.ks.path(23n),
      }),
    };
    const window = 21_600n;
    const split = (input: OwnedNote, expiry: bigint) =>
      assembleSplit({
        spending: alice,
        at: { ...AT, expiry },
        view: chain.view(),
        keystore: view,
        input,
        first: 10n,
      });
    const unbounded = await split(keyOwned, 0n);
    expect(() => assertWitnessDelegable(unbounded, NOW, window)).toThrow(
      /non-zero expiry/,
    );
    const late = await split(keyOwned, NOW + window + 1n);
    expect(() => assertWitnessDelegable(late, NOW, window)).toThrow(
      DelegationError,
    );
    const keyHeld = await split(keyOwned, NOW + 600n);
    expect(() => assertWitnessDelegable(keyHeld, NOW, window)).not.toThrow();
    const accountHeld = await split(onAccount, NOW + 600n);
    expect(accountHeld.witness.spender.keystore.accSecret).not.toBe(0n);
    expect(() => assertWitnessDelegable(accountHeld, NOW, window)).toThrow(
      /carries its acc_secret/,
    );
    expect(() =>
      assertWitnessDelegable(accountHeld, NOW, window, {
        revealAccountSecret: true,
      }),
    ).not.toThrow();
    const registration = {
      slot: 23n,
      path: chain.ks.path(23n),
      accSecret: await alice.keystoreSecret(CHAIN, KEYSTORE, 4n),
      spendKey: alice.fullViewingKey.AK,
    };
    expect(() => assertWitnessDelegable(registration, NOW, window)).toThrow(
      /registration at keystore slot 23 carries the account's acc_secret/,
    );
    expect(() =>
      assertWitnessDelegable(registration, NOW, window, {
        revealAccountSecret: true,
      }),
    ).not.toThrow();
  });

  it("refuses a stale root, a foreign note, a memo change, and joins across addresses, keys or holders", async () => {
    const note = await depositTo(alice, a0, 20n);
    const base = {
      spending: alice,
      at: AT,
      keystore: null,
      input: note,
      value: 5n,
      recipient: "0x00000000000000000000000000000000000000c3",
      intentHash: `0x${"00".repeat(32)}`,
    };
    await expect(
      assembleWithdraw({ ...base, view: { ...chain.view(), root: 1n } }),
    ).rejects.toThrow(/does not fold to the proven root/);
    await expect(
      assembleWithdraw({ ...base, spending: bob, view: chain.view() }),
    ).rejects.toThrow(AssemblyError);
    await expect(
      assembleWithdraw({
        ...base,
        input: { ...note, d: 1n },
        view: chain.view(),
      }),
    ).rejects.toThrow(/gives NK_d.x/);
    await expect(
      assembleWithdraw({
        ...base,
        recipient: "0x0000000000000000000000000000000000000000",
        view: chain.view(),
      }),
    ).rejects.toThrow(/recipient must be non-zero/);
    await expect(
      assembleWithdraw({ ...base, value: 21n, view: chain.view() }),
    ).rejects.toThrow(/exceeds the note's 20/);
    await expect(
      assembleWithdraw({
        ...base,
        at: { ...AT, expiry: 1n << 64n },
        view: chain.view(),
      }),
    ).rejects.toThrow(/^withdraw assembly: expiry \d+ must fit uint64$/);

    const attempts = new PaymentAttemptLog(new InMemoryPaymentAttempts());
    const pay = (memo: [bigint, bigint]) =>
      assembleTransfer({
        spending: alice,
        at: AT,
        view: chain.view(),
        keystore: null,
        input: note,
        payee: bWrap.address,
        value: 1n,
        memo,
        attempts,
      });
    await pay([1n, 2n]);
    await pay([1n, 2n]);
    await expect(
      assembleTransfer({
        spending: alice,
        at: AT,
        view: chain.view(),
        keystore: null,
        input: note,
        payee: { ...bWrap.address, chainId: CHAIN + 1n },
        value: 1n,
        memo: [1n, 2n],
        attempts,
      }),
    ).rejects.toThrow(
      /payee refused \(WRONG_CHAIN\): payment address: address is for chain 31338, the pool is on chain 31337/,
    );
    await expect(
      assembleTransfer({
        spending: alice,
        at: AT,
        view: chain.view(),
        keystore: null,
        input: note,
        payee: {
          ...bWrap.address,
          pool: "0x00000000000000000000000000000000000000B2",
        },
        value: 1n,
        memo: [1n, 2n],
        attempts,
      }),
    ).rejects.toThrow(
      /payee refused \(WRONG_POOL\): payment address: address is for pool 0x0/,
    );
    await expect(pay([1n, 3n])).rejects.toThrow(MemoChangeError);

    const other = await depositTo(
      alice,
      await deriveAddress(
        addressGenerationKey(await incomingViewingKey(alice.fullViewingKey)),
        alice.recovery(POOL),
        CHAIN,
        1n,
      ),
      5n,
    );
    const join = (inputs: [OwnedNote, OwnedNote]) =>
      assembleJoin({
        spending: alice,
        at: AT,
        view: chain.view(),
        keystore: null,
        inputs,
      });
    await expect(join([note, other])).rejects.toThrow(/one address/);
    await expect(
      join([note, { ...deposited, note: { ...deposited.note, cMintX: 5n } }]),
    ).rejects.toThrow(/two compliance keys/);
    await expect(
      join([
        note,
        {
          ...deposited,
          holder: { kind: "account", accountId: 1n, blind: 2n, ownerTag: 3n },
        },
      ]),
    ).rejects.toThrow(/two holders/);
    await expect(
      join([
        {
          ...note,
          holder: { kind: "account", accountId: 1n, blind: 2n, ownerTag: 3n },
        },
        {
          ...deposited,
          holder: { kind: "account", accountId: 3n, blind: 2n, ownerTag: 3n },
        },
      ]),
    ).rejects.toThrow(/two holders/);
  });

  it("refuses amounts, paths, memos and join inputs the circuits would refuse", async () => {
    const note = await depositTo(alice, a0, 50n);
    const spend = {
      spending: alice,
      at: AT,
      keystore: null,
      input: note,
    };
    await expect(
      assembleDeposit({
        spending: alice,
        at: AT,
        compliance: chain.ring.current().key,
        to: a0,
        keystore: null,
        reservation: await laneOf(alice).reserve(),
        assetId: ASSET,
        value: 0n,
      }),
    ).rejects.toThrow(/deposit value must be non-zero/);
    await expect(
      assembleWithdraw({
        ...spend,
        view: chain.view(),
        value: 1n << 128n,
        recipient: "0x00000000000000000000000000000000000000c3",
        intentHash: `0x${"00".repeat(32)}`,
      }),
    ).rejects.toThrow(/does not fit u128/);
    const short = chain.view();
    await expect(
      assembleSplit({
        ...spend,
        view: { ...short, path: (i) => short.path(i).slice(1) },
        first: 1n,
      }),
    ).rejects.toThrow(/has 31 siblings, want 32/);
    await expect(
      assembleSplit({ ...spend, view: chain.view(), first: 51n }),
    ).rejects.toThrow(/first output 51 must be in \[0, 50\]/);
    const pay = (value: bigint, memo: [bigint, bigint]) =>
      assembleTransfer({
        ...spend,
        view: chain.view(),
        payee: bWrap.address,
        value,
        memo,
        attempts: new PaymentAttemptLog(new InMemoryPaymentAttempts()),
      });
    await expect(pay(0n, [0n, 0n])).rejects.toThrow(
      /payment value 0 must be in \[1, 50\]/,
    );
    await expect(pay(1n, [FR_MODULUS, 0n])).rejects.toThrow(
      /memo words must be field elements/,
    );
    const join = (inputs: [OwnedNote, OwnedNote]) =>
      assembleJoin({ ...spend, view: chain.view(), inputs });
    await expect(join([note, note])).rejects.toThrow(/one note/);
    await expect(
      join([note, { ...deposited, note: { ...deposited.note, assetId: 7n } }]),
    ).rejects.toThrow(/two assets/);
  });

  it("a payee posting proves a partial note to its own address under its posting lane's ephemeral, over the payer's terms", async () => {
    const lane = DepositLane.openPosting(
      new InMemoryDepositCounters(),
      0n,
      null,
    );
    const reservation = await lane.reserve();
    const refundTo = "0x00000000000000000000000000000000000000cc";
    const posting = await assemblePayeePosting({
      spending: alice,
      at: AT,
      compliance: chain.ring.current().key,
      to: a0,
      keystore: null,
      reservation,
      assetId: ASSET,
      minValue: 25n,
      refundTo,
      expiry: NOW + 3_600n,
    });
    const w = posting.witness;
    expect(w.note.assetId).toBe(0n);
    expect(w.note.value).toBe(0n);
    expect(w.note.parents).toBe(0n);
    expect(w.note.owner).toBe(a0.owner);
    expect(w.ownerTag).toBe(a0.ownerTag);
    expect(w.eph).toBe(
      await payeePostingEphemeral(alice.fullViewingKey, CHAIN, POOL, 0n, 0n),
    );
    expect(posting.terms.core).toBe(await noteCore(w.note));
    expect(w.boundParamsHash).toBe(
      boundParamsHash({
        chainId: CHAIN,
        pool: POOL,
        circuitId: CIRCUIT_ID.posting,
        submitter: AT.submitter,
        expiry: 0n,
        actionParams: postingActionParams(
          posting.terms.core,
          ASSET,
          25n,
          refundTo,
          NOW + 3_600n,
        ),
        dataHash: dataHash(posting.context.record),
      }),
    );
    const base = {
      spending: alice,
      at: AT,
      compliance: chain.ring.current().key,
      to: a0,
      keystore: null,
      assetId: ASSET,
      minValue: 25n,
      refundTo,
      expiry: NOW + 3_600n,
    };
    await expect(
      assemblePayeePosting({
        ...base,
        reservation: await laneOf(alice).reserve(),
      }),
    ).rejects.toThrow(/takes a posting lane's counter, not a deposit lane's/);
    const otherPool = getAddress("0x00000000000000000000000000000000000000b2");
    for (const [at, to] of [
      [{ ...AT, pool: otherPool }, a0],
      [AT, { ...a0, address: { ...a0.address, pool: otherPool } }],
    ] as const)
      await expect(
        assemblePayeePosting({ ...base, at, to, reservation }),
      ).rejects.toThrow(/was not issued by this spending key for that pool/);
    await expect(
      assemblePayeePosting({
        ...base,
        reservation: await lane.reserve(),
        refundTo: "0x0000000000000000000000000000000000000000",
      }),
    ).rejects.toThrow(/refund address must be non-zero/);
    await expect(
      assemblePayeePosting({
        ...base,
        reservation: await lane.reserve(),
        refundTo: "0x12",
      }),
    ).rejects.toThrow(/refund address 0x12 is not an EVM address/);
    await expect(
      assemblePayeePosting({
        ...base,
        reservation: await lane.reserve(),
        expiry: 0n,
      }),
    ).rejects.toThrow(/needs an expiry/);
    await expect(
      assemblePayeePosting({
        ...base,
        reservation: await lane.reserve(),
        to: bWrap,
      }),
    ).rejects.toThrow(
      /was not issued by this spending key for that pool; post only/,
    );
  });

  it("an adaptor spend posts each core to the spender's own address under the spend's posting ephemerals, bound by its completion", async () => {
    const target = "0x00000000000000000000000000000000000000a9";
    const data = "0x1234";
    const OTHER = ASSET + 1n;
    const spend = await assembleAdaptorSpend({
      spending: alice,
      at: AT,
      view: chain.view(),
      keystore: null,
      input: deposited,
      value: 400n,
      target,
      data,
      cores: [
        { assetId: OTHER, minValue: 7n },
        { assetId: ASSET, minValue: 0n },
      ],
      to: a0,
      expiry: 0n,
    });
    const tx = await transactionSecrets(
      alice.fullViewingKey,
      spend.nullifiers[0],
    );
    for (const [k, p] of spend.postings.entries()) {
      expect(p.witness.eph).toBe(await adaptorPostingEphemeral(tx, BigInt(k)));
      expect(p.witness.note.owner).toBe(a0.owner);
      expect(p.terms.refundTo).toBe(
        "0x0000000000000000000000000000000000000000",
      );
      expect(p.context.record).not.toEqual(spend.context.record);
    }
    expect(spend.completion.cores.map((c) => c.assetId)).toEqual([
      OTHER,
      ASSET,
    ]);
    expect(spend.witness.recipient).toBe(BigInt(target));
    expect(spend.witness.change.eph).toBe(await changeEphemeral(tx, 0n));
    expect(spend.witness.change.note.value).toBe(deposited.note.value - 400n);
    const b = boundParamsHash({
      chainId: CHAIN,
      pool: POOL,
      circuitId: CIRCUIT_ID.withdraw,
      submitter: AT.submitter,
      expiry: 0n,
      actionParams: completionActionParams(
        target,
        keccak256(data),
        [...spend.completion.cores],
        "0x0000000000000000000000000000000000000000",
        0n,
      ),
      dataHash: dataHash(spend.context.record),
    });
    expect(spend.boundParamsHash).toBe(b);
    const m = await withdrawMessage(
      spend.nullifiers[0],
      spend.change.output.leaf,
      400n,
      ASSET,
      b,
    );
    expect(
      await schnorrVerify(
        spend.witness.spender.ak,
        {
          r: spend.witness.spender.signature.r,
          z: spend.witness.spender.signature.z,
        },
        m,
      ),
    ).toBe(true);
    const base = {
      spending: alice,
      at: AT,
      view: chain.view(),
      keystore: null,
      input: deposited,
      value: 1n,
      target,
      data,
      to: a0,
      expiry: 0n,
    };
    await expect(assembleAdaptorSpend({ ...base, cores: [] })).rejects.toThrow(
      /takes 1 to 4 cores, got 0/,
    );
    await expect(
      assembleAdaptorSpend({
        ...base,
        cores: [1n, 2n, 3n, 4n, 5n].map((assetId) => ({
          assetId,
          minValue: 0n,
        })),
      }),
    ).rejects.toThrow(/takes 1 to 4 cores, got 5/);
    await expect(
      assembleAdaptorSpend({
        ...base,
        cores: [
          { assetId: ASSET, minValue: 0n },
          { assetId: ASSET, minValue: 1n },
        ],
      }),
    ).rejects.toThrow(/two cores name one asset/);
    await expect(
      assembleAdaptorSpend({
        ...base,
        cores: [{ assetId: ASSET, minValue: 0n }],
        to: bWrap,
      }),
    ).rejects.toThrow(/an adaptor posting goes to the spender's own address/);
  });

  it("a fee withdraw pays the adapter under the fee action, bound to the paired action and the payment id", async () => {
    const adapter = "0x00000000000000000000000000000000000000fe";
    const paymentId = `0x${"5a".repeat(32)}`;
    // A chain and a lane of its own, so the notes of the tests around it stay where they are.
    const own = await Chain.create(0xc0ffeen);
    const lane = DepositLane.open(new InMemoryDepositCounters(), 0n, null);
    const mint = async (value: bigint): Promise<OwnedNote> => {
      const dep = await assembleDeposit({
        spending: alice,
        at: AT,
        compliance: own.ring.current().key,
        to: a0,
        keystore: null,
        reservation: await lane.reserve(),
        assetId: ASSET,
        value,
      });
      return {
        note: dep.output.output.note,
        leaf: dep.output.output.leaf,
        leafIndex: await own.insert(dep.output.output.leaf),
        d: a0.d,
        nkX: a0.address.nkX,
        holder: dep.output.holder,
      };
    };
    const paid = await mint(40n);
    const feeNote = await mint(90n);
    const view = own.view();
    const action = await assembleWithdraw({
      spending: alice,
      at: AT,
      view,
      keystore: null,
      input: paid,
      value: 15n,
      recipient: "0x00000000000000000000000000000000000000c3",
      intentHash: `0x${"00".repeat(32)}`,
    });
    const paired = {
      boundHash: action.boundParamsHash,
      key: action.nullifiers[0],
      paymentId,
    };
    const fee = await assembleFeeWithdraw({
      spending: alice,
      at: AT,
      view,
      keystore: null,
      input: feeNote,
      value: 7n,
      adapter,
      paired,
    });
    const intent = feeIntentHash(paired.boundHash, paired.key, paymentId);
    expect(fee.intentHash).toBe(intent);
    expect(fee.boundParamsHash).toBe(
      boundParamsHash({
        chainId: CHAIN,
        pool: POOL,
        circuitId: CIRCUIT_ID.withdraw,
        submitter: AT.submitter,
        expiry: 0n,
        actionParams: feeActionParams(adapter, intent),
        dataHash: dataHash(fee.context.record),
      }),
    );
    expect(fee.boundParamsHash).not.toBe(
      boundParamsHash({
        chainId: CHAIN,
        pool: POOL,
        circuitId: CIRCUIT_ID.withdraw,
        submitter: AT.submitter,
        expiry: 0n,
        actionParams: withdrawActionParams(adapter, intent),
        dataHash: dataHash(fee.context.record),
      }),
    );
    expect(fee.witness.recipient).toBe(BigInt(adapter));
    expect(fee.witness.withdrawValue).toBe(7n);
    expect(fee.change.output.note.value).toBe(83n);
    expect(
      await schnorrVerify(
        fee.witness.spender.ak,
        fee.witness.spender.signature,
        await withdrawMessage(
          fee.nullifiers[0],
          fee.change.output.leaf,
          7n,
          ASSET,
          fee.boundParamsHash,
        ),
      ),
    ).toBe(true);

    const words = withdrawStatement(fee, view.root);
    expect(words).toHaveLength(WITHDRAW_WORDS.length);
    expect(words[WITHDRAW_WORDS.recipient]).toBe(BigInt(adapter));
    expect(words[WITHDRAW_WORDS.value]).toBe(7n);
    expect(words[WITHDRAW_WORDS.nullifier]).toBe(fee.nullifiers[0]);
    expect(WITHDRAW_WORDS.nullifiers.map((i) => words[i])).toEqual(
      fee.nullifiers,
    );
    expect(words[WITHDRAW_WORDS.pairingKey]).toBe(fee.nullifiers[0]);
    expect(words[WITHDRAW_WORDS.root]).toBe(view.root);
    expect(words[WITHDRAW_WORDS.assetId]).toBe(ASSET);
    expect(words[WITHDRAW_WORDS.changeLeaf]).toBe(fee.change.output.leaf);

    await expect(
      assembleFeeWithdraw({
        spending: alice,
        at: AT,
        view,
        keystore: null,
        input: paid,
        value: 7n,
        adapter,
        paired,
      }),
    ).rejects.toThrow(/the fee note is a note the paired action spends/);
    // A paired action can spend more than its key, and a refused fee is never signed.
    const feeNullifier = fee.nullifiers[0];
    const signed = vi.spyOn(alice, "sign");
    try {
      await expect(
        assembleFeeWithdraw({
          spending: alice,
          at: AT,
          view,
          keystore: null,
          input: feeNote,
          value: 7n,
          adapter,
          paired: { ...paired, spends: [paired.key, feeNullifier] },
        }),
      ).rejects.toThrow(/the fee note is a note the paired action spends/);
      await expect(
        assembleFeeWithdraw({
          spending: alice,
          at: AT,
          view,
          keystore: null,
          input: paid,
          value: 7n,
          adapter,
          paired,
        }),
      ).rejects.toThrow(/the fee note is a note the paired action spends/);
      expect(signed).not.toHaveBeenCalled();
      expect(
        (
          await assembleFeeWithdraw({
            spending: alice,
            at: AT,
            view,
            keystore: null,
            input: feeNote,
            value: 7n,
            adapter,
            paired: { ...paired, spends: [paired.key] },
          })
        ).nullifiers,
      ).toEqual([feeNullifier]);
      expect(signed).toHaveBeenCalledTimes(1);
    } finally {
      signed.mockRestore();
    }
    await expect(
      assembleFeeWithdraw({
        spending: alice,
        at: AT,
        view,
        keystore: null,
        input: feeNote,
        value: 7n,
        adapter,
        paired: { ...paired, key: FR_MODULUS },
      }),
    ).rejects.toThrow(AssemblyError);
    await expect(
      assembleFeeWithdraw({
        spending: alice,
        at: AT,
        view,
        keystore: null,
        input: feeNote,
        value: 7n,
        adapter: "0x0000000000000000000000000000000000000000",
        paired,
      }),
    ).rejects.toThrow(/the recipient must be non-zero/);
  });

  it("a deposit statement keeps its leaf, value and asset where the layout names them", async () => {
    const dep = await assembleDeposit({
      spending: alice,
      at: AT,
      compliance: chain.ring.current().key,
      to: a0,
      keystore: null,
      reservation: await DepositLane.open(
        new InMemoryDepositCounters(),
        0n,
        null,
      ).reserve(),
      assetId: ASSET,
      value: 11n,
    });
    const words = depositStatement(dep);
    expect(words).toHaveLength(DEPOSIT_WORDS.length);
    expect(words[DEPOSIT_WORDS.leaf]).toBe(dep.output.output.leaf);
    expect(words[DEPOSIT_WORDS.pairingKey]).toBe(dep.output.output.leaf);
    expect(words[DEPOSIT_WORDS.value]).toBe(11n);
    expect(words[DEPOSIT_WORDS.assetId]).toBe(ASSET);
  });

  describe("a swap side", () => {
    const MSG_SWAP_SIDE = 0xace46c4a768ee045n;
    // The first 8 bytes of keccak256("hisoka.howl.swap.leg"), from cast.
    const SWAP_LEG = 0xe097b4267f60e501n;
    // keccak256(abi.encode(keccak256("hisoka.howl.action.swap"))), from cast.
    const SWAP_ACTION =
      "0x414cb6a30eeb7c3731d2bb7dc4bede099145e6b3077d7e22ca0c9bd8cee1ab50";
    const WANT = ASSET + 9n;
    const SALT = 0x5a17n;
    // H(SWAP_LEG, [ASSET, 58, SALT]) and H(SWAP_LEG, [WANT, 40, SALT]) from the Python model's sponge.
    const LEG_ASSET_58 =
      0x12324efdd29be65262f505e9d7c7b31be5a51679152558ea26302279aed22872n;
    const LEG_WANT_40 =
      0x27486d06db7104e78eb048892a5ceae18c8386635dcc2ea875b96389dc533d9en;
    const settlement = {
      chainId: CHAIN,
      pool: POOL,
      settleCircuitId: 32n,
      settlementModule: "0x00000000000000000000000000000000000000d7",
      keystoreWindow: 21_600n,
    };
    let held: KeystoreView;
    let solver: IssuedAddress;
    let onAccount: IssuedAddress;
    let accountId: bigint;
    let takerNote: OwnedNote;
    let makerNote: OwnedNote;

    const sideMessage = (
      x: AssembledSwapSide,
      legs: [bigint, bigint],
      partner: bigint,
      bound: bigint,
    ) =>
      taggedHash(
        MSG_SWAP_SIDE,
        [
          x.nullifier,
          x.side.change.output.leaf,
          x.side.received.output.leaf,
          x.side.fee.leaf,
          solver.address.viewX,
          ...legs,
          partner,
          bound,
        ].map((w) => new Fr(w)),
      ).then((m) => m.toBigInt());
    const boundOf = (x: AssembledSwapSide, expiry: bigint) =>
      boundParamsHash({
        chainId: CHAIN,
        pool: POOL,
        circuitId: 32n,
        submitter: settlement.settlementModule,
        expiry,
        actionParams: SWAP_ACTION,
        dataHash: dataHash(x.record),
      });
    const signed = (x: AssembledSwapSide, m: bigint) =>
      schnorrVerify(x.witness.spend.ak, x.witness.spend.signature, m);
    const open = (over: Partial<SwapOpening> = {}): SwapOpening => ({
      role: "taker",
      giveValue: 58n,
      wantAssetId: WANT,
      wantValue: 40n,
      ...over,
    });
    const legOf = (assetId: bigint, value: bigint, salt: bigint) =>
      taggedHash(
        SWAP_LEG,
        [assetId, value, salt].map((w) => new Fr(w)),
      ).then((h) => h.toBigInt());
    const takerSide = (
      over: {
        terms?: SwapOpening | SwapReproof;
        partner?: bigint;
        feeValue?: bigint;
        life?: bigint;
        keystore?: KeystoreView | null;
        keystoreWindow?: bigint;
        solver?: PaymentAddress;
        issued?: IssuedWindow;
      } = {},
    ) =>
      assembleSwapSide({
        spending: alice,
        settlement: {
          ...settlement,
          keystoreWindow: over.keystoreWindow ?? settlement.keystoreWindow,
        },
        view: chain.view(),
        keystore: over.keystore === undefined ? held : over.keystore,
        input: takerNote,
        terms: over.terms ?? open(),
        ...(over.partner === undefined ? {} : { partner: over.partner }),
        feeValue: over.feeValue ?? 2n,
        solver: over.solver ?? solver.address,
        issued: over.issued ?? {
          highestUsedAddress: onAccount.d,
          accounts: [{ accountId }],
        },
        life: over.life ?? 3_600n,
      });
    const makerSide = (
      order: SwapOrder,
      over: {
        partner?: bigint;
        input?: OwnedNote;
        feeValue?: bigint;
        life?: bigint;
        view?: SpendChainView;
        solver?: PaymentAddress;
      } = {},
    ) =>
      assembleSwapSide({
        spending: bob,
        settlement,
        view: over.view ?? chain.view(),
        keystore: null,
        input: over.input ?? makerNote,
        terms: { role: "maker", order },
        ...(over.partner === undefined ? {} : { partner: over.partner }),
        feeValue: over.feeValue ?? 3n,
        solver: over.solver ?? solver.address,
        issued: { highestUsedAddress: bWrap.d, accounts: [] },
        life: over.life ?? 1_800n,
      });
    // The taker's order under the salt the pinned legs were made with, proved as an order it already handed on.
    const pinnedSide = async () => {
      const { order } = await takerSide();
      return takerSide({
        terms: { role: "taker", order: { ...order, salt: SALT } },
      });
    };

    beforeAll(async () => {
      const carol = await SpendingKey.derive(0xca401n, 0n);
      solver = await deriveAddress(
        addressGenerationKey(await incomingViewingKey(carol.fullViewingKey)),
        carol.recovery(POOL),
        CHAIN,
        0n,
      );
      const reg = await registerKeystoreAccount(
        alice,
        { chainId: CHAIN, keystore: KEYSTORE, n: 3n, slot: 29n },
        2n,
      );
      await chain.ks.set(29n, await leafHash(reg.leaf));
      accountId = reg.leaf.accountId;
      onAccount = await deriveAddress(
        addressGenerationKey(await incomingViewingKey(alice.fullViewingKey)),
        alice.recovery(POOL),
        CHAIN,
        6n,
        reg.ref,
      );
      held = {
        account: () => ({
          registeredAt: KEYSTORE,
          n: 3n,
          slot: 29n,
          leaf: reg.leaf,
          path: chain.ks.path(29n),
        }),
      };
      takerNote = await depositTo(alice, onAccount, 90n, held);
      const b0 = await deriveAddress(
        addressGenerationKey(await incomingViewingKey(bob.fullViewingKey)),
        bob.recovery(POOL),
        CHAIN,
        0n,
      );
      makerNote = await depositTo(bob, b0, 70n, null, WANT);
    }, 60_000);

    it("a taker on a keystore account: its three notes at their places in its own statement, an open order, both legs and the signed side", async () => {
      const taker = await pinnedSide();
      const w = taker.witness;
      expect(taker.role).toBe("taker");
      expect(w.spend.keystore.isAccount).toBe(true);
      expect(w.spend.keystore.accSecret).toBe(
        await alice.keystoreSecret(CHAIN, KEYSTORE, 3n),
      );
      expect(w.spend.ownerTag).toBe(onAccount.ownerTag);
      for (const [o, out] of [
        [taker.side.change, w.change],
        [taker.side.received, w.received],
      ] as const) {
        if (o.holder.kind !== "account") throw new Error("left the account");
        expect(o.holder.ownerTag).toBe(onAccount.ownerTag);
        expect(out.blind).toBe(o.holder.blind);
        expect(out.note.owner).toBe(
          await accountOwner(
            await addressHandle(accountId, o.holder.blind),
            onAccount.address.nkX,
            onAccount.ownerTag,
          ),
        );
      }
      expect(w.giveValue).toBe(58n);
      expect(w.change.note).toMatchObject({ assetId: ASSET, value: 30n });
      expect(w.received.note).toMatchObject({ assetId: WANT, value: 40n });
      expect(w.fee.note).toMatchObject({
        assetId: ASSET,
        value: 2n,
        owner: solver.owner,
      });
      const tx = await transactionSecrets(
        alice.fullViewingKey,
        taker.nullifier,
      );
      expect(w.change.eph).toBe(await changeEphemeral(tx, 0n));
      expect(w.received.eph).toBe(await changeEphemeral(tx, 1n));
      expect(w.fee.eph).toBe(
        await paymentEphemeral(tx, 2n, solver.address.viewX),
      );
      expect(new Set([w.change.eph, w.received.eph, w.fee.eph]).size).toBe(3);
      expect(
        await readSenderRecord(
          alice.fullViewingKey,
          {
            kind: "spend",
            firstNullifier: taker.nullifier,
            firstOutputLeaf: taker.side.fee.leaf,
          },
          taker.side.fee.leaf,
          taker.record,
        ),
      ).toEqual({ kind: "payment", payeeViewX: solver.address.viewX });

      expect(taker.expiry).toBe(NOW + 3_600n);
      expect(taker.order).toEqual({
        giveAssetId: ASSET,
        giveValue: 58n,
        wantAssetId: WANT,
        wantValue: 40n,
        salt: SALT,
        expiry: NOW + 3_600n,
        takerNullifier: taker.nullifier,
        complianceX: chain.view().compliance.x,
      });
      expect([taker.giveLeg, taker.wantLeg]).toEqual([
        LEG_ASSET_58,
        LEG_WANT_40,
      ]);
      expect(w.salt).toBe(SALT);
      expect([w.partner, taker.partner]).toEqual([0n, 0n]);
      const bound = boundOf(taker, NOW + 3_600n);
      expect(taker.boundParamsHash).toBe(bound);
      expect(w.context.boundParamsHash).toBe(bound);
      expect(
        await signed(
          taker,
          await sideMessage(taker, [LEG_ASSET_58, LEG_WANT_40], 0n, bound),
        ),
      ).toBe(true);
      // One changed word of the message, each in turn, is another message.
      for (const [legs, partner] of [
        [[LEG_WANT_40, LEG_ASSET_58], 0n],
        [[LEG_ASSET_58, LEG_WANT_40], 1n],
      ] as [[bigint, bigint], bigint][])
        expect(
          await signed(taker, await sideMessage(taker, legs, partner, bound)),
        ).toBe(false);
      expect(
        await signed(
          taker,
          await sideMessage(taker, [LEG_ASSET_58, LEG_WANT_40], 0n, bound + 1n),
        ),
      ).toBe(false);
    });

    it("a maker fills the order: crossed legs under the order's salt, the taker's nullifier as its partner by default", async () => {
      const taker = await pinnedSide();
      const maker = await makerSide(taker.order);
      const w = maker.witness;
      expect(maker.role).toBe("maker");
      expect(maker.order).toEqual(taker.order);
      expect(w.giveValue).toBe(40n);
      expect(w.salt).toBe(SALT);
      expect(w.change.note).toMatchObject({ assetId: WANT, value: 27n });
      expect(w.received.note).toMatchObject({ assetId: ASSET, value: 58n });
      expect(w.fee.note).toMatchObject({ assetId: WANT, value: 3n });
      expect([maker.giveLeg, maker.wantLeg]).toEqual([
        LEG_WANT_40,
        LEG_ASSET_58,
      ]);
      expect([maker.giveLeg, maker.wantLeg]).toEqual([
        taker.wantLeg,
        taker.giveLeg,
      ]);
      expect(maker.partner).toBe(taker.nullifier);
      expect(w.partner).toBe(taker.nullifier);
      expect(maker.nullifier).not.toBe(taker.nullifier);
      expect(maker.expiry).toBe(NOW + 1_800n);
      const tx = await transactionSecrets(bob.fullViewingKey, maker.nullifier);
      expect(w.change.eph).toBe(await changeEphemeral(tx, 0n));
      expect(w.received.eph).toBe(await changeEphemeral(tx, 1n));
      expect(w.fee.eph).toBe(
        await paymentEphemeral(tx, 2n, solver.address.viewX),
      );
      const bound = boundOf(maker, NOW + 1_800n);
      expect(maker.boundParamsHash).toBe(bound);
      expect(
        await signed(
          maker,
          await sideMessage(
            maker,
            [LEG_WANT_40, LEG_ASSET_58],
            taker.nullifier,
            bound,
          ),
        ),
      ).toBe(true);
      expect(
        await signed(
          maker,
          await sideMessage(maker, [LEG_WANT_40, LEG_ASSET_58], 0n, bound),
        ),
      ).toBe(false);

      const anyone = await makerSide(taker.order, { partner: 0n });
      expect(anyone.witness.partner).toBe(0n);
      const named = await takerSide({ partner: maker.nullifier });
      expect(named.witness.partner).toBe(maker.nullifier);
      expect(
        await signed(
          named,
          await sideMessage(
            named,
            [named.giveLeg, named.wantLeg],
            maker.nullifier,
            boundOf(named, NOW + 3_600n),
          ),
        ),
      ).toBe(true);
    });

    it("refuses an order that is not one: a zero or wide salt, a zero or wide amount, one asset on both legs, a dead order, a word that is no bigint", async () => {
      const { order } = await takerSide();
      const bad: [Partial<Record<keyof SwapOrder, unknown>>, RegExp][] = [
        [{ salt: 0n }, /salt is zero/],
        [{ salt: FR_MODULUS }, /salt 0x[0-9a-f]+ is not a canonical field/],
        [{ salt: -1n }, /not a canonical field/],
        [{ giveValue: 0n }, /giveValue 0 must be in \[1, 2\^128\)/],
        [{ giveValue: 1n << 128n }, /giveValue \d+ must be in/],
        [{ wantValue: 0n }, /wantValue 0 must be in/],
        [{ wantValue: 1n << 128n }, /wantValue \d+ must be in/],
        [{ giveAssetId: 0n }, /giveAssetId 0 must be in \[1, 2\^232\)/],
        [{ wantAssetId: 1n << 232n }, /wantAssetId \d+ must be in/],
        [{ giveAssetId: WANT }, /gives and wants one asset/],
        [{ takerNullifier: 0n }, /takerNullifier 0x0 is not a non-zero/],
        [{ takerNullifier: FR_MODULUS }, /takerNullifier 0x[0-9a-f]+ is not/],
        [{ expiry: NOW }, /the order expired at 1800000000/],
        [{ expiry: 1n << 64n }, /expiry \d+ must fit uint64/],
        [{ salt: "0x5a17" }, /salt is string, not a bigint/],
        [{ giveValue: 58 }, /giveValue is number, not a bigint/],
        [{ expiry: undefined }, /expiry is undefined, not a bigint/],
        [{ complianceX: 0n }, /complianceX 0x0 is not a non-zero/],
        [{ complianceX: FR_MODULUS }, /complianceX 0x[0-9a-f]+ is not/],
        [{ complianceX: undefined }, /complianceX is undefined, not a big/],
      ];
      for (const [over, message] of bad) {
        const broken = { ...order, ...over } as SwapOrder;
        expect(() => assertSwapOrder(broken, NOW)).toThrow(SwapOrderError);
        expect(() => assertSwapOrder(broken, NOW)).toThrow(message);
        await expect(makerSide(broken)).rejects.toThrow(AssemblyError);
      }
      for (const none of [null, undefined, "order", 7n]) {
        const broken = none as unknown as SwapOrder;
        expect(() => assertSwapOrder(broken, NOW)).toThrow(SwapOrderError);
        expect(() => assertSwapOrder(broken, NOW)).toThrow(/is no order/);
        await expect(makerSide(broken)).rejects.toThrow(AssemblyError);
      }
      expect(() => assertSwapOrder(order, NOW)).not.toThrow();
      expect(() => assertSwapOrder(order, order.expiry - 1n)).not.toThrow();
      expect(() => assertSwapOrder(order, order.expiry)).toThrow(/expired/);
    });

    it("refuses a side the pool or the circuit would refuse", async () => {
      const { order: handed } = await takerSide();
      await expect(
        takerSide({ terms: { role: "taker", order: { ...handed, salt: 0n } } }),
      ).rejects.toThrow(/swap assembly: swap order: salt is zero/);
      await expect(
        takerSide({ terms: open({ wantAssetId: ASSET }) }),
      ).rejects.toThrow(/gives and wants one asset/);
      await expect(
        takerSide({ terms: open({ giveValue: 0n }) }),
      ).rejects.toThrow(/giveValue 0 must be in/);
      await expect(
        takerSide({ terms: open({ wantValue: 0n }) }),
      ).rejects.toThrow(/wantValue 0 must be in/);
      await expect(
        takerSide({ terms: open({ giveValue: 89n }) }),
      ).rejects.toThrow(/give value 89 and fee 2 exceed the input note's 90/);
      await expect(takerSide({ feeValue: -1n })).rejects.toThrow(
        /fee value -1 does not fit u128/,
      );
      const exact = await takerSide({ terms: open({ giveValue: 88n }) });
      expect(exact.witness.change.note.value).toBe(0n);
      await expect(takerSide({ life: 21_601n })).rejects.toThrow(
        /life 21601 s must be in \(0, keystore window 21600 s\]/,
      );
      expect((await takerSide({ life: 21_600n })).expiry).toBe(NOW + 21_600n);
      await expect(takerSide({ life: 0n })).rejects.toThrow(/life 0 s/);
      await expect(takerSide({ keystoreWindow: 0n, life: 1n })).rejects.toThrow(
        /life 1 s must be in \(0, keystore window 0 s\]/,
      );
      await expect(takerSide({ keystore: null })).rejects.toThrow(
        /pass the keystore view/,
      );
      await expect(takerSide({ partner: FR_MODULUS })).rejects.toThrow(
        /partner 0x[0-9a-f]+ is not a canonical field element/,
      );

      const taker = await takerSide();
      await expect(takerSide({ partner: taker.nullifier })).rejects.toThrow(
        /a side cannot name its own input/,
      );
      await expect(
        makerSide(taker.order, { partner: taker.nullifier + 1n }),
      ).rejects.toThrow(/is not the order's taker note/);
      // The maker's note holds WANT; an order that wants ASSET asks it for an asset it does not hold.
      await expect(
        makerSide({
          ...taker.order,
          giveAssetId: WANT,
          wantAssetId: ASSET,
        }),
      ).rejects.toThrow(/the order asks for asset \d+, the input note holds/);
      await expect(
        makerSide({ ...taker.order, wantValue: 68n }),
      ).rejects.toThrow(/give value 68 and fee 3 exceed the input note's 70/);
      const own = await makerSide(taker.order);
      await expect(
        makerSide({ ...taker.order, takerNullifier: own.nullifier }),
      ).rejects.toThrow(/one note cannot stand behind both sides/);
    });

    it("draws each order's salt itself: two orders on one note and one set of terms share no leg", async () => {
      const [x, y] = [await takerSide(), await takerSide()];
      for (const side of [x, y]) {
        const { salt } = side.order;
        // A uniform salt falls below 2^128 once in 2^127 orders.
        expect(salt > 1n << 128n && salt < FR_MODULUS).toBe(true);
        expect(side.witness.salt).toBe(salt);
        expect([side.giveLeg, side.wantLeg]).toEqual([
          await legOf(ASSET, 58n, salt),
          await legOf(WANT, 40n, salt),
        ]);
      }
      expect(new Set([x.giveLeg, x.wantLeg, y.giveLeg, y.wantLeg]).size).toBe(
        4,
      );
      // A salt a caller slips in past the types is not used.
      const slipped = { ...open(), salt: SALT };
      expect((await takerSide({ terms: slipped })).order.salt).not.toBe(SALT);
    });

    it("a taker proves an order it handed on again: the same legs and notes, for the maker's fill it already has, and no other note's order", async () => {
      const first = await takerSide();
      const fill = await makerSide(first.order);
      const again = await takerSide({
        terms: { role: "taker", order: first.order },
        life: 21_600n,
      });
      expect(again.order).toEqual(first.order);
      expect([again.giveLeg, again.wantLeg]).toEqual([
        fill.wantLeg,
        fill.giveLeg,
      ]);
      expect(again.nullifier).toBe(fill.partner);
      expect(again.witness.change.note).toEqual(first.witness.change.note);
      expect(again.witness.received.note).toEqual(first.witness.received.note);
      // Never past the expiry the maker was told.
      expect(again.expiry).toBe(first.order.expiry);
      const shorter = await takerSide({
        terms: { role: "taker", order: first.order },
        life: 60n,
      });
      expect(shorter.expiry).toBe(NOW + 60n);
      await expect(
        takerSide({
          terms: {
            role: "taker",
            order: { ...first.order, takerNullifier: fill.nullifier },
          },
        }),
      ).rejects.toThrow(/the order was opened on another note/);
    });

    it("a maker's side never outlives the order it fills", async () => {
      const { order } = await takerSide({ life: 600n });
      const maker = await makerSide(order, { life: 21_600n });
      expect(maker.expiry).toBe(NOW + 600n);
      expect(maker.boundParamsHash).toBe(boundOf(maker, NOW + 600n));
      expect((await makerSide(order, { life: 599n })).expiry).toBe(NOW + 599n);
      await expect(makerSide(order, { life: 21_601n })).rejects.toThrow(
        /life 21601 s must be in/,
      );
    });

    it("both sides of an order mint under the compliance key it names", async () => {
      const { order } = await takerSide();
      const rotated = await fixedBase(0xb0b5n);
      const ring = ComplianceKeyRing.from([
        { version: 1n, key: chain.view().compliance },
        { version: 2n, key: rotated },
      ]);
      const after = { ...chain.view(), compliance: rotated, ring };
      const terms: SwapFill = { role: "maker", order };
      await expect(makerSide(terms.order, { view: after })).rejects.toThrow(
        /the order is under compliance key 0x[0-9a-f]+, this side under 0x/,
      );
      // The overlap: the pool still takes the key before, and the maker mints under it.
      const followed = await makerSide(order, {
        view: { ...after, compliance: ring.byX(order.complianceX) },
      });
      expect(followed.witness.fee.note.cMintX).toBe(order.complianceX);
    });

    it("refuses a solver address the spending key issued, in either form, and takes a throwaway payee for a zero fee", async () => {
      const gen = addressGenerationKey(
        await incomingViewingKey(alice.fullViewingKey),
      );
      const words = alice.recovery(POOL);
      const sign = vi.spyOn(alice, "sign");
      for (const own of [
        a0,
        onAccount,
        await deriveAddress(gen, words, CHAIN, onAccount.d + 20n),
        await deriveAddress(gen, words, CHAIN, 3n, { accountId }),
      ])
        await expect(
          takerSide({ solver: own.address, feeValue: 0n }),
        ).rejects.toThrow(
          new RegExp(
            `the solver address is this wallet's own address ${own.d} \\(${own.account === null ? "key form" : "account 0x"}`,
          ),
        );
      await expect(
        makerSide((await takerSide()).order, { solver: bWrap.address }),
      ).rejects.toThrow(/the solver address is this wallet's own address/);
      expect(sign).toHaveBeenCalledTimes(1);
      sign.mockRestore();
      // Another pool's address 0 of the same key is another address: it is refused as unpayable here, not as own.
      const elsewhere = await deriveAddress(
        gen,
        alice.recovery("0x00000000000000000000000000000000000000b2"),
        CHAIN,
        0n,
      );
      await expect(takerSide({ solver: elsewhere.address })).rejects.toThrow(
        /address is for pool/,
      );
      const nobody = await throwawayPayee(CHAIN, POOL);
      const other = await throwawayPayee(CHAIN, POOL);
      expect(nobody.viewX).not.toBe(other.viewX);
      expect(nobody.nkX).not.toBe(other.nkX);
      expect(nobody.recovery).not.toBe(other.recovery);
      expect(await decodeAddress(await encodeAddress(nobody))).toEqual(nobody);
      const side = await takerSide({ solver: nobody, feeValue: 0n });
      expect(side.side.fee.tag).toBe(nobody.viewX);
      expect(side.witness.fee.note.value).toBe(0n);
      expect(side.witness.change.note.value).toBe(90n - 58n);
    });

    it("finds an own address by its tag within the issue window, in the forms it is given, and nothing past it", async () => {
      const fvk = alice.fullViewingKey;
      const at = { chainId: CHAIN, pool: POOL };
      const gen = addressGenerationKey(await incomingViewingKey(fvk));
      const words = alice.recovery(POOL);
      const last = await deriveAddress(gen, words, CHAIN, 120n, { accountId });
      const window = { highestUsedAddress: 100n, accounts: [{ accountId }] };
      expect(
        await issuedAddressWithTag(fvk, at, last.address.viewX, window),
      ).toEqual({
        chainId: CHAIN,
        pool: POOL,
        d: 120n,
        account: { accountId },
      });
      const past = await deriveAddress(gen, words, CHAIN, 121n);
      expect(
        await issuedAddressWithTag(fvk, at, past.address.viewX, window),
      ).toBeNull();
      expect(
        await issuedAddressWithTag(fvk, at, last.address.viewX, {
          ...window,
          accounts: [],
        }),
      ).toBeNull();
      expect(
        await issuedAddressWithTag(fvk, at, solver.address.viewX, window),
      ).toBeNull();
      expect(
        await issuedAddressWithTag(
          fvk,
          {
            chainId: CHAIN,
            pool: "0x00000000000000000000000000000000000000b2",
          },
          last.address.viewX,
          window,
        ),
      ).toBeNull();
    });

    it("refuses two notes of one side under one ephemeral or its negative, before anything is signed", async () => {
      const sign = vi.spyOn(alice, "sign");
      const { witness } = await takerSide();
      sign.mockClear();
      for (const shared of [
        witness.change.eph,
        witness.received.eph,
        GRUMPKIN_ORDER - (witness.received.eph % GRUMPKIN_ORDER),
      ]) {
        vi.mocked(paymentEphemeral).mockResolvedValueOnce(shared);
        await expect(takerSide()).rejects.toThrow(/share one CEK/);
      }
      expect(sign).not.toHaveBeenCalled();
      sign.mockRestore();
    });

    it("lets a side leave for a remote prover only as any other spend: short-lived, and an account's secret by consent", async () => {
      const accountHeld = await takerSide({ life: 600n });
      expect(() => assertWitnessDelegable(accountHeld, NOW, 599n)).toThrow(
        DelegationError,
      );
      expect(() => assertWitnessDelegable(accountHeld, NOW, 600n)).toThrow(
        /carries its acc_secret/,
      );
      expect(() =>
        assertWitnessDelegable(accountHeld, NOW, 600n, {
          revealAccountSecret: true,
        }),
      ).not.toThrow();
      const keyHeld = await makerSide(accountHeld.order);
      expect(() => assertWitnessDelegable(keyHeld, NOW, 600n)).not.toThrow();
    });
  });
});
