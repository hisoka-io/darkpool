import { describe, expect, it } from "vitest";
import {
  cekFor,
  encryptWords,
  openNote,
  paymentPlaintext,
  selfPlaintext,
  wrapCek,
} from "../note/cipher";
import {
  fixedBase,
  FR_MODULUS,
  GRUMPKIN_ORDER,
  pointFromX,
} from "../note/grumpkin";
import {
  accountOwner,
  addressHandle,
  NOTE_TYPE_SINGLE,
  NOTE_VERSION,
  type Note,
  noteLeaf,
  PARENTS_HIDDEN,
  psiFromCek,
} from "../note/note";
import { SenderRecordError } from "../note/record";
import {
  assertDelegable,
  type BoundParams,
  BoundParamsError,
} from "../note/bound";
import { deriveAddress } from "../keys/account";
import {
  AddressMismatchError,
  addressGenerationKey,
  addressOwner,
  addressViewingKey,
  assertDistinctCeks,
  changeBlind,
  changeEphemeral,
  depositEphemeral,
  payeePostingEphemeral,
  incomingViewingKey,
  type IssuedAddress,
  AttemptsLostError,
  InMemoryPaymentAttempts,
  MemoChangeError,
  openPayment,
  PaymentAttemptLog,
  paymentEphemeral,
  readSenderRecord,
  recoverSentPayment,
  SentHistoryError,
  SpendingKey,
  transactionSecrets,
  writeSenderRecord,
} from "../keys";
import { TEST_POOL } from "./helpers/pool";

const CHAIN = 31337n;
const ASSET = 0x1234n + CHAIN * (1n << 160n);
const C_SECRET = 0xc0ffeen;
const ACCOUNT_ID = 0x0a11ce5n;
const NF0 = 0x1234n;

async function wallet(seed: bigint) {
  const spending = await SpendingKey.derive(seed, 0n);
  const fvk = spending.fullViewingKey;
  const ivk = await incomingViewingKey(fvk);
  return { spending, fvk, ivk, gen: addressGenerationKey(ivk) };
}

// What the transfer circuit mints for a payment output: leaf, eph_pub.x, tag, cek_wrap and seven words.
async function mintPayment(
  payee: IssuedAddress,
  eph: bigint,
  value: bigint,
  memo: [bigint, bigint],
) {
  const C = await fixedBase(C_SECRET);
  const cek = await cekFor(eph, C);
  const note: Note = {
    noteVersion: NOTE_VERSION,
    assetId: ASSET,
    noteType: NOTE_TYPE_SINGLE,
    conditionsHash: 0n,
    value,
    owner: payee.owner,
    psi: await psiFromCek(cek),
    parents: PARENTS_HIDDEN,
    cMintX: C.x,
  };
  const leaf = await noteLeaf(note);
  return {
    note,
    cek,
    row: {
      tag: payee.address.viewX,
      leaf,
      ephX: (await fixedBase(eph)).x,
      cekWrap: await wrapCek(cek, eph, await pointFromX(payee.address.viewX)),
      ciphertext: await encryptWords(
        cek,
        { leaf },
        paymentPlaintext(note, payee.address.nkX, memo),
      ),
      cMintX: C.x,
    },
  };
}

describe("payments, change and sent history", () => {
  it("a payee opens a payment to its key or account address with its address viewing key", async () => {
    const payer = await wallet(1n);
    const payee = await wallet(2n);
    const tx = await transactionSecrets(payer.fvk, NF0);
    for (const account of [undefined, { accountId: ACCOUNT_ID }]) {
      const issued = await deriveAddress(
        payee.gen,
        payee.spending.recovery(TEST_POOL),
        CHAIN,
        7n,
        account,
      );
      const eph = await paymentEphemeral(tx, 0n, issued.address.viewX);
      const { note, row, cek } = await mintPayment(issued, eph, 500n, [1n, 2n]);
      const avk = await addressViewingKey(payee.ivk, issued);
      const received = await openPayment(avk, row, issued.d);
      expect(received.opened.note).toEqual(note);
      expect(received.opened.memo).toEqual([1n, 2n]);
      expect(received.cek).toBe(cek);
      const other = await addressViewingKey(
        payee.ivk,
        await deriveAddress(
          payee.gen,
          payee.spending.recovery(TEST_POOL),
          CHAIN,
          8n,
          account,
        ),
      );
      await expect(openPayment(other, row, 8n)).rejects.toThrow(/tag/);
    }
  });

  it("refuses a payment whose word 4 or owner is not the address's (the Janus check)", async () => {
    const payer = await wallet(1n);
    const payee = await wallet(2n);
    const tx = await transactionSecrets(payer.fvk, NF0);
    const a0 = await deriveAddress(
      payee.gen,
      payee.spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const a1 = await deriveAddress(
      payee.gen,
      payee.spending.recovery(TEST_POOL),
      CHAIN,
      1n,
    );
    const crossed: IssuedAddress = { ...a0, owner: a1.owner };
    const eph = await paymentEphemeral(tx, 0n, a0.address.viewX);
    const { row } = await mintPayment(crossed, eph, 5n, [0n, 0n]);
    const avk0 = await addressViewingKey(payee.ivk, a0);
    await expect(openPayment(avk0, row, 0n)).rejects.toBeInstanceOf(
      AddressMismatchError,
    );
    const honest = await mintPayment(a0, eph, 5n, [0n, 0n]);
    const altered = {
      ...honest.row,
      ciphertext: honest.row.ciphertext.map((w, i) =>
        i === 4 ? (w + 1n) % FR_MODULUS : w,
      ),
    };
    await expect(openPayment(avk0, altered, 0n)).rejects.toThrow(/word 4 NK.x/);
  });

  it("ephemerals are keyed by the first nullifier and the payee: a rebuild to another payee gets another CEK", async () => {
    const payer = await wallet(1n);
    const payee = await wallet(2n);
    const bob = await deriveAddress(
      payee.gen,
      payee.spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const carol = await deriveAddress(
      payee.gen,
      payee.spending.recovery(TEST_POOL),
      CHAIN,
      1n,
    );
    const tx = await transactionSecrets(payer.fvk, NF0);
    expect(await transactionSecrets(payer.fvk, NF0)).toEqual(tx);
    const other = await transactionSecrets(payer.fvk, NF0 + 1n);
    expect(other.out).not.toBe(tx.out);
    expect(other.int).not.toBe(tx.int);
    expect(tx.out).not.toBe(tx.int);
    const C = await fixedBase(C_SECRET);
    const toBob = await paymentEphemeral(tx, 0n, bob.address.viewX);
    const toCarol = await paymentEphemeral(tx, 0n, carol.address.viewX);
    expect(await cekFor(toBob, C)).not.toBe(await cekFor(toCarol, C));
    expect(await paymentEphemeral(tx, 0n, bob.address.viewX)).toBe(toBob);
    const all = [
      toBob,
      toCarol,
      await paymentEphemeral(tx, 1n, bob.address.viewX),
      await changeEphemeral(tx, 0n),
      await changeEphemeral(tx, 1n),
      await paymentEphemeral(other, 0n, bob.address.viewX),
      await depositEphemeral(payer.fvk, CHAIN, TEST_POOL, 0n, 0n),
      await depositEphemeral(payer.fvk, CHAIN, TEST_POOL, 0n, 1n),
      await depositEphemeral(payer.fvk, CHAIN, TEST_POOL, 1n, 0n),
    ];
    expect(new Set(all).size).toBe(all.length);
    expect(() => assertDistinctCeks(all)).not.toThrow();
    expect(() => assertDistinctCeks([toBob, GRUMPKIN_ORDER - toBob])).toThrow(
      /share one CEK/,
    );
    expect(() => assertDistinctCeks([toBob, toBob])).toThrow(/share one CEK/);
    // Unreduced ephemerals: equal or opposite residues modulo the group order share one CEK too.
    for (const twin of [
      (toBob % GRUMPKIN_ORDER) + GRUMPKIN_ORDER,
      2n * GRUMPKIN_ORDER - (toBob % GRUMPKIN_ORDER),
    ]) {
      expect(twin).not.toBe(toBob % GRUMPKIN_ORDER);
      expect(await cekFor(twin, C)).toBe(await cekFor(toBob, C));
      expect(() => assertDistinctCeks([toBob % GRUMPKIN_ORDER, twin])).toThrow(
        /share one CEK/,
      );
    }
  });

  it("a deposit lane and counter on two chains give two ephemerals, so deposits on two chains share no self tag", async () => {
    const { fvk } = await wallet(1n);
    const here = await depositEphemeral(fvk, CHAIN, TEST_POOL, 0n, 0n);
    const there = await depositEphemeral(fvk, CHAIN + 1n, TEST_POOL, 0n, 0n);
    expect(here).not.toBe(there);
    expect((await fixedBase(here)).x).not.toBe((await fixedBase(there)).x);
    expect(await depositEphemeral(fvk, CHAIN, TEST_POOL, 0n, 0n)).toBe(here);
  });

  it("a deposit lane and counter on two pools of one chain give two ephemerals, for deposits and for payee postings", async () => {
    const { fvk } = await wallet(1n);
    const other = "0x00000000000000000000000000000000000000b2";
    for (const derive of [depositEphemeral, payeePostingEphemeral]) {
      const here = await derive(fvk, CHAIN, TEST_POOL, 0n, 0n);
      const there = await derive(fvk, CHAIN, other, 0n, 0n);
      expect(here).not.toBe(there);
      expect((await fixedBase(here)).x).not.toBe((await fixedBase(there)).x);
      expect(await derive(fvk, CHAIN, TEST_POOL.toLowerCase(), 0n, 0n)).toBe(
        here,
      );
    }
  });

  it("change under the internal key: its ephemeral and account blind come back from the seed", async () => {
    const owner = await wallet(3n);
    const issued = await deriveAddress(
      owner.gen,
      owner.spending.recovery(TEST_POOL),
      CHAIN,
      4n,
      {
        accountId: ACCOUNT_ID,
      },
    );
    const tx = await transactionSecrets(owner.fvk, NF0);
    const blind = await changeBlind(tx, 1n);
    const changeOwner = await accountOwner(
      await addressHandle(ACCOUNT_ID, blind),
      issued.address.nkX,
      issued.ownerTag,
    );
    const restored = await wallet(3n);
    const again = await transactionSecrets(restored.fvk, NF0);
    expect(await changeBlind(again, 1n)).toBe(blind);
    expect(await changeEphemeral(again, 1n)).toBe(
      await changeEphemeral(tx, 1n),
    );
    expect(changeOwner).not.toBe(issued.owner);
    expect(blind).not.toBe(issued.blind);
    expect(blind).not.toBe(await changeEphemeral(tx, 1n));
    const ivkOnly = await incomingViewingKey(owner.fvk);
    expect(Object.values(ivkOnly)).not.toContain(owner.fvk.int);
    expect(await changeBlind(tx, 0n)).not.toBe(blind);
  });

  it("a different memo means a different first input: a memo-only retry repeats the stream and is refused", async () => {
    const payer = await wallet(1n);
    const payee = await wallet(2n);
    const bob = await deriveAddress(
      payee.gen,
      payee.spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const tx = await transactionSecrets(payer.fvk, NF0);
    const eph = await paymentEphemeral(tx, 0n, bob.address.viewX);
    const first = await mintPayment(bob, eph, 9n, [100n, 7n]);
    const retry = await mintPayment(bob, eph, 9n, [130n, 7n]);
    expect(retry.row.leaf).toBe(first.row.leaf);
    const delta = (i: number) =>
      (retry.row.ciphertext[i] - first.row.ciphertext[i] + FR_MODULUS) %
      FR_MODULUS;
    expect(delta(5)).toBe(30n);
    expect([0, 1, 2, 3, 4, 6].map(delta)).toEqual([0n, 0n, 0n, 0n, 0n, 0n]);

    const store = new InMemoryPaymentAttempts();
    const log = new PaymentAttemptLog(store);
    const attempt = {
      firstNullifier: NF0,
      firstInputLeaf: 7n,
      output: 0n,
      payeeViewX: bob.address.viewX,
      memo: [100n, 7n] as const,
    };
    await log.record(attempt);
    await log.record(attempt);
    await expect(log.record({ ...attempt, memo: [130n, 7n] })).rejects.toThrow(
      MemoChangeError,
    );
    await log.record({
      ...attempt,
      firstNullifier: NF0 + 1n,
      memo: [130n, 7n],
    });
    const carol = await deriveAddress(
      payee.gen,
      payee.spending.recovery(TEST_POOL),
      CHAIN,
      1n,
    );
    await log.record({
      ...attempt,
      payeeViewX: carol.address.viewX,
      memo: [5n, 5n],
    });
  });

  it("the memo rule holds across a restart and a second device over one durable store, and after a seed-only restore", async () => {
    const payee = await wallet(2n);
    const bob = await deriveAddress(
      payee.gen,
      payee.spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const attempt = {
      firstNullifier: NF0,
      firstInputLeaf: 7n,
      output: 0n,
      payeeViewX: bob.address.viewX,
      memo: [100n, 7n] as const,
    };
    const store = new InMemoryPaymentAttempts();
    await new PaymentAttemptLog(store).record(attempt);
    const restarted = new PaymentAttemptLog(store);
    await expect(
      restarted.record({ ...attempt, memo: [130n, 7n] }),
    ).rejects.toThrow(MemoChangeError);
    await restarted.record(attempt);

    const afterRestore = new PaymentAttemptLog(new InMemoryPaymentAttempts(), {
      lostThroughLeaf: 7n,
    });
    await expect(afterRestore.record(attempt)).rejects.toThrow(
      AttemptsLostError,
    );
    await afterRestore.record({
      ...attempt,
      firstNullifier: NF0 + 9n,
      firstInputLeaf: 8n,
    });
  });

  it("the sender record names the payee for the wallet alone and recovers the sent note from seed and chain", async () => {
    const payer = await wallet(1n);
    const payee = await wallet(2n);
    const bob = await deriveAddress(
      payee.gen,
      payee.spending.recovery(TEST_POOL),
      CHAIN,
      3n,
      {
        accountId: ACCOUNT_ID,
      },
    );
    const tx = await transactionSecrets(payer.fvk, NF0);
    const eph = await paymentEphemeral(tx, 0n, bob.address.viewX);
    const { note, row } = await mintPayment(bob, eph, 77n, [3n, 4n]);
    const anchor = {
      kind: "spend" as const,
      firstNullifier: NF0,
      firstOutputLeaf: row.leaf,
    };
    const record = await writeSenderRecord(payer.fvk, anchor, {
      leaf: row.leaf,
      payeeViewX: bob.address.viewX,
    });
    const restored = await wallet(1n);
    const C = await fixedBase(C_SECRET);
    const sent = await recoverSentPayment(
      restored.fvk,
      NF0,
      0n,
      { leaf: row.leaf, ephX: row.ephX, ciphertext: row.ciphertext },
      record,
      C,
    );
    expect(sent?.opened.note).toEqual(note);
    expect(sent?.opened.nkX).toBe(bob.address.nkX);
    expect(sent?.opened.memo).toEqual([3n, 4n]);
    expect(sent?.payeeViewX).toBe(bob.address.viewX);
    expect(sent?.opened.note.owner).toBe(await addressOwner(bob.address));

    const filler = await writeSenderRecord(payer.fvk, anchor, null);
    expect(await readSenderRecord(payer.fvk, anchor, null, filler)).toEqual({
      kind: "filler",
    });
    expect(await readSenderRecord(payee.fvk, anchor, row.leaf, record)).toEqual(
      { kind: "foreign" },
    );
    await expect(
      recoverSentPayment(payee.fvk, NF0, 0n, row, record, C),
    ).rejects.toBeInstanceOf(SentHistoryError);
    await expect(
      readSenderRecord(payer.fvk, anchor, row.leaf, [
        record[0],
        record[1] + FR_MODULUS,
      ]),
    ).rejects.toBeInstanceOf(SenderRecordError);
    await expect(
      writeSenderRecord(
        payer.fvk,
        { kind: "deposit", leaf: row.leaf },
        {
          leaf: row.leaf,
          payeeViewX: bob.address.viewX,
        },
      ),
    ).rejects.toThrow(/pays no one/);
    for (const a of [
      { kind: "deposit" as const, leaf: row.leaf },
      { kind: "posting" as const, core: 0x5eedn },
    ]) {
      const r = await writeSenderRecord(payer.fvk, a, null);
      expect(await readSenderRecord(payer.fvk, a, null, r)).toEqual({
        kind: "filler",
      });
    }
    const wrongEph = { ...row, ephX: (await fixedBase(eph + 1n)).x };
    await expect(
      recoverSentPayment(payer.fvk, NF0, 0n, wrongEph, record, C),
    ).rejects.toThrow(/not minted under this wallet's ephemeral/);
  });

  it("a self output's CEK comes back from the seed, and the note opens under it", async () => {
    const owner = await wallet(4n);
    const issued = await deriveAddress(
      owner.gen,
      owner.spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const tx = await transactionSecrets(owner.fvk, NF0);
    const C = await fixedBase(C_SECRET);
    const cek = await cekFor(await changeEphemeral(tx, 1n), C);
    const note: Note = {
      noteVersion: NOTE_VERSION,
      assetId: ASSET,
      noteType: NOTE_TYPE_SINGLE,
      conditionsHash: 0n,
      value: 3n,
      owner: issued.owner,
      psi: await psiFromCek(cek),
      parents: 1n,
      cMintX: C.x,
    };
    const leaf = await noteLeaf(note);
    const words = await encryptWords(
      cek,
      { leaf },
      selfPlaintext(note, issued.address.nkX),
    );
    const restored = await wallet(4n);
    const again = await cekFor(
      await changeEphemeral(await transactionSecrets(restored.fvk, NF0), 1n),
      C,
    );
    expect(again).toBe(cek);
    const opened = await openNote(
      again,
      C.x,
      { ciphertext: words, leaf },
      issued.address.nkX,
    );
    expect(opened.note).toEqual(note);
    const foreign = await cekFor(await changeEphemeral(tx, 0n), C);
    await expect(
      openNote(foreign, C.x, { ciphertext: words, leaf }),
    ).rejects.toThrow(/does not open/);
  });

  it("a witness handed to another prover carries a non-zero expiry inside the keystore window", () => {
    const params: BoundParams = {
      chainId: CHAIN,
      pool: "0x00000000000000000000000000000000000000b0",
      circuitId: 2n,
      submitter: "0x00000000000000000000000000000000000000c0",
      expiry: 0n,
      dataHash: `0x${"00".repeat(32)}`,
    };
    const now = 1_000_000n;
    const window = 21_600n;
    expect(() => assertDelegable(params, now, window)).toThrow(
      /non-zero expiry/,
    );
    expect(() =>
      assertDelegable({ ...params, expiry: now }, now, window),
    ).toThrow(BoundParamsError);
    expect(() =>
      assertDelegable({ ...params, expiry: now + window + 1n }, now, window),
    ).toThrow(/more than 21600 s/);
    expect(() =>
      assertDelegable({ ...params, expiry: now + window }, now, window),
    ).not.toThrow();
  });
});
