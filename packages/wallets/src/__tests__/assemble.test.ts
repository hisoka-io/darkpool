import { Fr } from "@aztec/foundation/fields";
import { beforeAll, describe, expect, it } from "vitest";
import { newSeededTree } from "../merkle/genesis";
import type { LeanIMT } from "../merkle/LeanIMT";
import { boundParamsHash, timeWord, withdrawActionParams } from "../note/bound";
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
  NOTE_VERSION,
} from "../note/note";
import { dataHash } from "../note/record";
import { KeystoreTree } from "../keystore/tree";
import { keyCommit, leafHash } from "../keystore/leaf";
import {
  addressGenerationKey,
  addressTweaks,
  addressViewingKey,
  decodeInvoice,
  deriveAddress,
  encodeInvoice,
  incomingViewingKey,
  invoiceMemo,
  type IssuedAddress,
  matchInvoice,
  MemoChangeError,
  openPayment,
  PaymentAttemptLog,
  readSenderRecord,
  registerKeystoreAccount,
  SeedRoot,
  signInvoice,
  type SpendingKey,
  verifyInvoice,
} from "../keys";
import { ComplianceKeyRing } from "../state";
import {
  assembleDeposit,
  assembleJoin,
  assembleSplit,
  assembleTransfer,
  assembleWithdraw,
  AssemblyError,
  CIRCUIT_ID,
  type KeystoreView,
  type OwnedNote,
  type PoolBinding,
  type SpendChainView,
} from "../tx";

const ALICE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const CHAIN = 31337n;
const POOL = "0x00000000000000000000000000000000000000b1";
const KEYSTORE = "0x00000000000000000000000000000000000000a5";
const ASSET = 0xa11cen + CHAIN * (1n << 160n);
const NOW = 1_800_000_000n;
const AT: PoolBinding = {
  chainId: CHAIN,
  pool: POOL,
  submitter: "0x0000000000000000000000000000000000000000",
  expiry: 0n,
};

/** The first address index whose nullifier scalar nk + rn_d passes q, so the witness is its reduction mod q. */
async function wrappedIndex(s: SpendingKey): Promise<bigint> {
  for (let d = 0n; d < 64n; d++) {
    const { rn } = await addressTweaks(s.fullViewingKey.dk, d);
    if (s.fullViewingKey.nk + rn >= GRUMPKIN_ORDER) return d;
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
  view(): SpendChainView {
    return {
      root: this.tree.getRoot().toBigInt(),
      timeWord: timeWord(NOW, NOW - 60n),
      ksRoot: this.ks.root(),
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

  async function depositTo(
    s: SpendingKey,
    to: IssuedAddress,
    counter: bigint,
    value: bigint,
  ): Promise<OwnedNote> {
    const dep = await assembleDeposit({
      spending: s,
      at: AT,
      compliance: chain.ring.current().key,
      to,
      lane: 0n,
      counter,
      assetId: ASSET,
      value,
    });
    const index = await chain.insert(dep.output.output.leaf);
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
    alice = await (await SeedRoot.fromMnemonic(ALICE)).account(0n);
    bob = await (await SeedRoot.fromMnemonic(BOB)).account(0n);
    chain = await Chain.create(0xc0ffeen);
    const gen = async (s: SpendingKey) =>
      addressGenerationKey(await incomingViewingKey(s.fullViewingKey));
    a0 = await deriveAddress(await gen(alice), CHAIN, 0n);
    bWrap = await deriveAddress(await gen(bob), CHAIN, await wrappedIndex(bob));
    deposited = await depositTo(alice, a0, 0n, 1_000n);
  }, 60_000);

  it("a deposit witness mints the note the circuit mints, bound to its own sender record", async () => {
    const dep = await assembleDeposit({
      spending: alice,
      at: AT,
      compliance: chain.ring.current().key,
      to: a0,
      lane: 0n,
      counter: 7n,
      assetId: ASSET,
      value: 5n,
    });
    const w = dep.witness;
    expect(w.note.owner).toBe(await keyOwner(w.ak, w.nkPub.x));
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

  it("pays an address whose nullifier scalar wraps past q; the payee spends it with the scalar reduced mod q", async () => {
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
      attempts: new PaymentAttemptLog(),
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
      await keyOwner(w.spender.ak, (await fixedBase(w.spender.nk)).x),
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

    const { rn } = await addressTweaks(bob.fullViewingKey.dk, bWrap.d);
    const sum = bob.fullViewingKey.nk + rn;
    expect(sum >= GRUMPKIN_ORDER).toBe(true);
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
    const reduced = sum - GRUMPKIN_ORDER;
    expect(out.witness.spender.nk).toBe(
      reduced < FR_MODULUS ? reduced : GRUMPKIN_ORDER - reduced,
    );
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
    const note = await depositTo(alice, a0, 9n, 70n);
    const text = await encodeInvoice(
      await signInvoice(bob, bWrap, {
        assetId: ASSET,
        value: 40n,
        id: 0x1d5n,
        expiry: NOW + 3_600n,
      }),
    );
    const { invoice, ...signature } = await decodeInvoice(text);
    await verifyInvoice({ invoice, ...signature }, CHAIN, NOW);
    const t = await assembleTransfer({
      spending: alice,
      at: AT,
      view: chain.view(),
      keystore: null,
      input: note,
      payee: invoice.address,
      value: invoice.value,
      memo: invoiceMemo(invoice, 3n),
      attempts: new PaymentAttemptLog(),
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
    expect(opened.memo).toEqual([0x1d5n, 3n]);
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
    const note = await depositTo(alice, a0, 1n, 90n);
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
    const reg = await registerKeystoreAccount(alice, {
      chainId: CHAIN,
      keystore: KEYSTORE,
      n: 0n,
      slot: 17n,
    });
    await chain.ks.set(17n, await leafHash(reg.leaf));
    const gen = addressGenerationKey(
      await incomingViewingKey(alice.fullViewingKey),
    );
    const onAccount = await deriveAddress(gen, CHAIN, 3n, reg.ref);
    const dep = await assembleDeposit({
      spending: alice,
      at: AT,
      compliance: chain.ring.current().key,
      to: onAccount,
      lane: 1n,
      counter: 0n,
      assetId: ASSET,
      value: 1n,
    });
    expect(dep.witness.isAccount).toBe(true);
    expect(dep.witness.handle).toBe(onAccount.address.handle);
    const note = await depositTo(alice, onAccount, 2n, 60n);
    const held: KeystoreView = {
      address: KEYSTORE,
      account: () => ({
        n: 0n,
        slot: 17n,
        leaf: reg.leaf,
        path: chain.ks.path(17n),
      }),
    };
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
    ): KeystoreView => ({
      address: KEYSTORE,
      account: () => ({ n, slot, leaf, path: chain.ks.path(slot) }),
    });
    const spendAt = (keystore: KeystoreView, input: OwnedNote) =>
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
    await expect(
      spendAt(withLeaf(17n, reg.leaf), { ...note, holder: { kind: "key" } }),
    ).rejects.toThrow(/not owned by the key form of address 3/);
    if (note.holder.kind !== "account") throw new Error("not account-held");
    await expect(
      spendAt(withLeaf(17n, reg.leaf), {
        ...note,
        holder: { ...note.holder, blind: note.holder.blind + 1n },
      }),
    ).rejects.toThrow(/under its blind/);
    const foreignLeaf = { ...reg.leaf, accountId: reg.leaf.accountId + 1n };
    await expect(spendAt(withLeaf(17n, foreignLeaf), note)).rejects.toThrow(
      /holds account .*, not the note's/,
    );
    await expect(
      spendAt(
        {
          address: KEYSTORE,
          account: () => ({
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

    const device = await registerKeystoreAccount(
      alice,
      { chainId: CHAIN, keystore: KEYSTORE, n: 1n, slot: 18n },
      { spendKey: await fixedBase(0xde71cen) },
    );
    await chain.ks.set(18n, await leafHash(device.leaf));
    const onDevice = await depositTo(
      alice,
      await deriveAddress(gen, CHAIN, 4n, device.ref),
      5n,
      30n,
    );
    await expect(
      spendAt(withLeaf(18n, device.leaf, 1n), onDevice),
    ).rejects.toThrow(/live keystore key .* is not this wallet's spending key/);
  });

  it("refuses a stale root, a foreign note, a memo change, and joins across addresses, keys or holders", async () => {
    const note = await depositTo(alice, a0, 3n, 20n);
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

    const attempts = new PaymentAttemptLog();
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
    ).rejects.toThrow(/for chain 31338, the action for 31337/);
    await expect(pay([1n, 3n])).rejects.toThrow(MemoChangeError);

    const other = await depositTo(
      alice,
      await deriveAddress(
        addressGenerationKey(await incomingViewingKey(alice.fullViewingKey)),
        CHAIN,
        1n,
      ),
      4n,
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
          holder: { kind: "account", accountId: 1n, blind: 2n },
        },
      ]),
    ).rejects.toThrow(/two holders/);
    await expect(
      join([
        { ...note, holder: { kind: "account", accountId: 1n, blind: 2n } },
        {
          ...deposited,
          holder: { kind: "account", accountId: 3n, blind: 2n },
        },
      ]),
    ).rejects.toThrow(/two holders/);
  });

  it("refuses amounts, paths, memos and join inputs the circuits would refuse", async () => {
    const note = await depositTo(alice, a0, 6n, 50n);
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
        lane: 0n,
        counter: 8n,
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
        attempts: new PaymentAttemptLog(),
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
});
