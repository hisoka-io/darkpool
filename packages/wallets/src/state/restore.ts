/**
 * Seed-only restore: every note, address, deposit lane, keystore account and sent payment of an account, rebuilt from
 * the seed and the pool's public history alone (no PSS, no contact book, no saved state).
 *
 * - Keystore accounts: every keystore the pool trusted (the one set at initialize and each failover keystore, a seeded
 *   one continuing its predecessor's tree) replayed from the empty root (each emitted root checked), then per
 *   registration deployment `acc_secret` for `n = 0, 1, ...` (gap `keystoreRegistration`) matched against each
 *   REGISTER event it emitted; the slot's last event in each tree holding the registration is the leaf there.
 * - Deposits and public payments: the deposit ephemeral and the payee posting ephemeral of each lane and counter
 *   (gaps `depositLane`, `depositCounter`) matched against every deposit row and every completed public-payment row
 *   with that `eph_pub.x`; a counter is used when either matched, even when the row does not open, and two rows under
 *   one ephemeral (two devices on one lane) both restore.
 * - Addresses: `d = 0, 1, ...` (gap `address`), each in its key form and in the form of every keystore account found;
 *   an index is used when a payment row carries a form's tag or a found deposit carries a form's `NK_d.x`. Payments
 *   open with that form's `v_d`, and every note's owner must be that form's owner (the Janus check); a note that is
 *   not is held apart.
 * - Spends: each found note's nullifier; for an action this wallet spent first, its change opens from `tau_int` and
 *   its payment from the sender record (`recoverSentPayment`), its completed notes from the posting ephemeral of
 *   each core index, and the change joins the notes to check. A module settlement is read once per nullifier of it
 *   that is the wallet's, whichever side the submitter put first: the rows that party minted
 *   (`settlementPartyRows`), its self notes under its own `tau_int` at their places in its own statement, its fee
 *   through the module's party records; a settlement in which none of them opens is held apart.
 *   A fee note paid to one of the wallet's addresses is found under its tag like any payment.
 *
 * `restoreViewing` runs the same restore from a full viewing key and a source of recovery words, with the keystore
 * part skipped (a viewing key derives no `acc_secret`): a viewing tier with its recovery table, or a group from its
 * viewing secrets and closed words. A note found at an index the words do not cover is held apart as unconfirmed, and
 * its spends are still followed (the nullifier needs only `nk` and the address index): every output of such a spend is
 * held apart, its change as unconfirmed and followed in turn, so a gap in the words never hides a spend.
 */
import { getAddress } from "ethers";
import {
  cekFor,
  NoteDecryptError,
  type OpenedNote,
  unwrapCek,
} from "../note/cipher.js";
import { type AffinePoint, fixedBase } from "../note/grumpkin.js";
import { accountOwner, addressHandle, nullifier } from "../note/note.js";
import {
  accountId as keystoreAccountId,
  keyCommit,
  type KeystoreLeaf,
  leafHash,
} from "../keystore/leaf.js";
import {
  type AddressIndex,
  addressGenerationKey,
  addressNullifierScalar,
  addressAt,
  type AddressPoints,
  addressPoints,
  addressViewScalar,
  type FullViewingKey,
  incomingViewingKey,
  type IssuedAddress,
  type KeystoreAccountRef,
  type RecoveryWords,
  type SpendingKey,
} from "../keys/account.js";
import {
  RecoveryWordMissingError,
  RecoveryWordTable,
} from "../keys/recoveryTable.js";
import {
  adaptorPostingEphemeral,
  changeBlind,
  changeEphemeral,
  depositEphemeral,
  payeePostingEphemeral,
  transactionSecrets,
} from "../keys/ephemeral.js";
import type { KeystoreAccountClaim } from "../keys/exports.js";
import { scanToGap } from "../keys/scan.js";
import type { SeedRoot } from "../keys/seed.js";
import {
  readSenderRecord,
  recoverSentPayment,
  SentHistoryError,
} from "../keys/sent.js";
import type { SenderRecord } from "../note/record.js";
import {
  holderOf,
  type NoteHolder,
  type OwnedNote,
  ownedNullifier,
} from "../tx/outputs.js";
import { ComplianceKeyRing } from "./complianceKeys.js";
import {
  replayTrusted,
  type TrustedKeystore,
  trustedKeystores,
} from "./keystores.js";
import type { RestoredDepositLane } from "./depositLanes.js";
import {
  assertPoolHistory,
  type CompletedOutputRow,
  type FeeOutputRow,
  KEYSTORE_OP_REGISTER,
  type KeystoreLeafWritten,
  MAX_COMPLETION_CORES,
  type OutputRow,
  type PaymentOutputRow,
  type PoolHistory,
  PoolHistoryError,
  type SelfOutputRow,
  settlementPartyRows,
} from "./history.js";

export type NoteOrigin =
  | "received"
  | "deposit"
  | "change"
  | "completed"
  | "settlement";

export interface RestoredNote extends OwnedNote {
  readonly origin: NoteOrigin;
  /** The action that minted it and the action that spent it (null while unspent), as indexes into the history. */
  readonly mintedIn: number;
  readonly spentIn: number | null;
  readonly memo: readonly [bigint, bigint] | null;
  /** The note's content key: with the leaf index it is the note's per-note disclosure (`exportNote`). */
  readonly cek: bigint;
}

export interface RestoredSentPayment {
  readonly action: number;
  /** The payment's place in the statement of the spend that paid it: what `exportTransaction` names a payee by. */
  readonly position: bigint;
  readonly leafIndex: bigint;
  readonly payeeViewX: bigint;
  readonly opened: OpenedNote;
}

/** `PARTIAL_NOTE`: a note this wallet's adaptor spend completed whose posting ephemeral is none the seed derives
 *  for that spend's cores (a posting another tool proved), so its leaf is found and held here. `SETTLEMENT_OUTPUT`:
 *  an output of a module settlement that spent one of this wallet's notes, when none of the action's notes opens under
 *  that note's own seed-derived ephemerals (a party that did not derive them): every output no other note of this
 *  wallet accounts for is held, so the spent input never reads as a silent loss. `OWNER_UNCONFIRMED`: a note found at
 *  an address whose recovery word the restore was not given (a viewing tier's table does not cover it), so its owner
 *  cannot be checked: found, never counted.
 *  `UNCONFIRMED_SPEND_OUTPUT`: an output of a spend of an `OWNER_UNCONFIRMED` note that is not its own change (a
 *  payment, a fee, a completed note; in a settlement the other party's notes too when none of its own opens): the
 *  restore cannot place it, so it is held. */
export type HeldApartReason =
  | "OWNER_NOT_THIS_ADDRESS"
  | "OWNER_UNCONFIRMED"
  | "DOES_NOT_OPEN"
  | "PARTIAL_NOTE"
  | "SETTLEMENT_OUTPUT"
  | "UNCONFIRMED_SPEND_OUTPUT";

/** A row found under one of the wallet's tags or ephemerals that is not a plain note of it: a payer crossing tags
 *  (the Janus check), a row that does not open, or a note to an account the restore did not find. Never shown as a
 *  balance; the user may act on it explicitly. */
export interface HeldApartRow {
  readonly action: number;
  readonly position: bigint;
  readonly leafIndex: bigint;
  readonly d: bigint | null;
  readonly reason: HeldApartReason;
  /** For an `OWNER_UNCONFIRMED` note the restore found spent: the action that spent it. */
  readonly spentIn?: number;
}

/**
 * A keystore account as one keystore tree the pool trusted holds it. An account registered before a failover to a
 * keystore seeded past that registration appears once per tree holding it, each with that tree's current leaf: a
 * spend takes the row whose `heldIn` is the keystore the pool reads at that time.
 */
export interface RestoredKeystoreAccount {
  /** The keystore deployment the account registered on, whose address its `acc_secret` absorbs. */
  readonly keystore: string;
  /** The keystore whose tree holds `leaf`: the registration deployment, or a keystore seeded from it. */
  readonly heldIn: string;
  readonly n: bigint;
  readonly slot: bigint;
  /** The account's leaf after the slot's last event in `heldIn`'s tree. */
  readonly leaf: KeystoreLeaf;
  /**
   * Whether the leaf's stored key and its scheduled key (null: none scheduled) are this seed's spending key. After a
   * SCHEDULE or RECOVER to a key the seed does not derive (another device's, a guardian's choice), the account's
   * notes spend only with that key once it is live: the seed restores them, and they need that key, wherever it lives.
   */
  readonly seedKey: {
    readonly stored: boolean;
    readonly scheduled: boolean | null;
  };
}

export interface RestoredAccount {
  readonly account: bigint;
  /** The last leaf index the history holds (0: the genesis leaf only); a payment attempt log opened after this
   *  restore takes it as `lostThroughLeaf`. */
  readonly throughLeaf: bigint;
  /** Every address form a note was found under, by index; indexes below `nextAddress` and unused stay derivable. */
  readonly addresses: readonly IssuedAddress[];
  readonly nextAddress: bigint;
  readonly notes: readonly RestoredNote[];
  readonly sent: readonly RestoredSentPayment[];
  readonly heldApart: readonly HeldApartRow[];
  readonly keystoreAccounts: readonly RestoredKeystoreAccount[];
  readonly depositLanes: readonly RestoredDepositLane[];
  /** Posting lanes with a paid posting, each with its highest paid counter. */
  readonly postingLanes: readonly RestoredDepositLane[];
}

interface Located<R> {
  readonly action: number;
  readonly row: R;
}

interface FoundNote {
  readonly opened: OpenedNote;
  readonly cek: bigint;
  readonly at: Located<
    SelfOutputRow | PaymentOutputRow | CompletedOutputRow | FeeOutputRow
  >;
  readonly origin: NoteOrigin;
}

// Every trusted keystore's REGISTER events from `deployment`, by slot.
function registrationsFrom(
  trusted: readonly TrustedKeystore[],
  deployment: string,
): Map<bigint, KeystoreLeafWritten> {
  const bySlot = new Map<bigint, KeystoreLeafWritten>();
  for (const t of trusted)
    t.events.forEach((e, i) => {
      if (e.op === KEYSTORE_OP_REGISTER && t.emitters[i] === deployment)
        bySlot.set(e.slot, e);
    });
  return bySlot;
}

// The account `id` registered by REGISTER event `e` from `deployment`: one row per trusted keystore whose tree holds
// that registration, each with the slot's last leaf there; empty when `e` is not its registration. `seedAK` is the
// account's base key, which the stored and scheduled commitments are checked against.
async function registeredAccount(
  trusted: readonly TrustedKeystore[],
  deployment: string,
  e: KeystoreLeafWritten,
  id: bigint,
  n: bigint,
  seedAK: AffinePoint,
): Promise<RestoredKeystoreAccount[]> {
  const registered = await leafHash({
    accountId: id,
    version: e.version,
    spendCommit: e.spendCommit,
    recoveryCommit: e.recoveryCommit,
    pendingCommit: e.pendingCommit,
    pendingEta: e.pendingEta,
  });
  if (registered !== e.leaf) return [];
  const seedCommit = await keyCommit(id, seedAK);
  const rows: RestoredKeystoreAccount[] = [];
  for (const t of trusted) {
    const holds = t.events.some(
      (x, i) =>
        t.emitters[i] === deployment &&
        x.op === KEYSTORE_OP_REGISTER &&
        x.slot === e.slot &&
        x.leaf === e.leaf,
    );
    if (!holds) continue;
    const last = t.events.filter((x) => x.slot === e.slot).at(-1) ?? e;
    const leaf: KeystoreLeaf = {
      accountId: id,
      version: last.version,
      spendCommit: last.spendCommit,
      recoveryCommit: last.recoveryCommit,
      pendingCommit: last.pendingCommit,
      pendingEta: last.pendingEta,
    };
    if ((await leafHash(leaf)) !== last.leaf)
      throw new PoolHistoryError(
        `keystore ${t.address} slot ${e.slot}: the last event's words do not hash to its leaf`,
      );
    rows.push({
      keystore: deployment,
      heldIn: t.address,
      n,
      slot: e.slot,
      leaf,
      seedKey: {
        stored: leaf.spendCommit === seedCommit,
        scheduled:
          leaf.pendingCommit === 0n ? null : leaf.pendingCommit === seedCommit,
      },
    });
  }
  return rows;
}

// The keystores the history trusted, each replayed from the empty root to its root.
async function replayedKeystores(
  history: PoolHistory,
): Promise<TrustedKeystore[]> {
  const trusted = trustedKeystores(history);
  for (const t of trusted) await replayTrusted(t);
  return trusted;
}

async function restoreKeystoreAccounts(
  spending: SpendingKey,
  history: PoolHistory,
): Promise<RestoredKeystoreAccount[]> {
  const trusted = await replayedKeystores(history);
  const found: RestoredKeystoreAccount[] = [];
  const deployments = [...new Set(trusted.flatMap((t) => t.emitters))];
  for (const deployment of deployments) {
    const registrations = registrationsFrom(trusted, deployment);
    await scanToGap("keystoreRegistration", async (n) => {
      const secret = await spending.keystoreSecret(
        history.chainId,
        deployment,
        n,
      );
      let used = false;
      for (const e of registrations.values()) {
        const rows = await registeredAccount(
          trusted,
          deployment,
          e,
          await keystoreAccountId(e.slot, secret),
          n,
          spending.fullViewingKey.AK,
        );
        if (rows.length === 0) continue;
        found.push(...rows);
        used = true;
      }
      return used;
    });
  }
  return found;
}

/**
 * The keystore accounts `claims` name on the keystores the history trusted, each with its slot's current leaf in every
 * trusted tree holding it (the rows a seed restore finds), rebuilt without `acc_secret`. A claim on a deployment no
 * trusted keystore's events came from, or one no REGISTER event carries, names no account here.
 */
export async function viewKeystoreAccounts(
  AK: AffinePoint,
  claims: readonly KeystoreAccountClaim[],
  history: PoolHistory,
): Promise<RestoredKeystoreAccount[]> {
  const trusted = await replayedKeystores(history);
  const deployments = new Set(trusted.flatMap((t) => t.emitters));
  const found: RestoredKeystoreAccount[] = [];
  for (const claim of claims) {
    const deployment = getAddress(claim.keystore);
    if (!deployments.has(deployment)) continue;
    for (const e of registrationsFrom(trusted, deployment).values())
      found.push(
        ...(await registeredAccount(
          trusted,
          deployment,
          e,
          claim.accountId,
          claim.n,
          AK,
        )),
      );
  }
  return found;
}

/** What reading one account needs: its full viewing key and the recovery words of its addresses on the history's
 *  pool. No signing key, keystore secret or recovery secret. */
export interface AccountView {
  readonly account: bigint;
  readonly fvk: FullViewingKey;
  readonly words: RecoveryWords;
}

/** What a viewing restore reads the history under: the number it reports as `account` (a seed account, or a group's
 *  copy key index), the recovery words of its addresses on the history's pool, and the keystore accounts whose address
 *  forms it scans. */
export interface ViewingScope {
  readonly account: bigint;
  readonly words: RecoveryWords;
  readonly accounts: readonly KeystoreAccountRef[];
}

/** An address form the scan tests: a recovery word costs thousands of hashes, so an unused form never gets one. */
interface TestedForm {
  readonly at: AddressIndex;
  readonly points: AddressPoints;
}

/** A form at a used index: its index and points, and the issued address when its recovery word is known. */
interface ScannedForm {
  readonly at: AddressIndex;
  readonly nkX: bigint;
  readonly viewX: bigint;
  readonly issued: IssuedAddress | null;
}

// The words a restore reads `history` under must name its pool, and a recovery table its chain.
function assertWordsFor(words: RecoveryWords, history: PoolHistory): void {
  assertPoolHistory(history);
  if (getAddress(words.pool) !== getAddress(history.pool))
    throw new PoolHistoryError(
      `the recovery words belong to pool ${getAddress(words.pool)}, the history to pool ${getAddress(history.pool)}`,
    );
  if (
    words instanceof RecoveryWordTable &&
    words.scope.chainId !== history.chainId
  )
    throw new PoolHistoryError(
      `the recovery table covers chain ${words.scope.chainId}, the history is of chain ${history.chainId}`,
    );
}

function scopeOf(
  account: bigint,
  words: RecoveryWords,
  keystoreAccounts: readonly RestoredKeystoreAccount[],
): ViewingScope {
  return {
    account,
    words,
    accounts: [...new Set(keystoreAccounts.map((k) => k.leaf.accountId))].map(
      (accountId) => ({ accountId }),
    ),
  };
}

export async function restoreAccount(
  spending: SpendingKey,
  history: PoolHistory,
): Promise<RestoredAccount> {
  const words = spending.recovery(history.pool);
  assertWordsFor(words, history);
  const keystoreAccounts = await restoreKeystoreAccounts(spending, history);
  return restoreNotes(
    spending.fullViewingKey,
    scopeOf(spending.account, words, keystoreAccounts),
    history,
    keystoreAccounts,
  );
}

/**
 * Every note, address, deposit lane, sent payment and spend of one account, read with its full viewing key, the
 * recovery words of its addresses and its keystore accounts: what `restoreAccount` reads, minus discovering keystore
 * accounts, which needs `acc_secret`.
 */
export async function restoreFromView(
  view: AccountView,
  keystoreAccounts: readonly RestoredKeystoreAccount[],
  history: PoolHistory,
): Promise<RestoredAccount> {
  assertWordsFor(view.words, history);
  return restoreNotes(
    view.fvk,
    scopeOf(view.account, view.words, keystoreAccounts),
    history,
    keystoreAccounts,
  );
}

/**
 * The restore of `restoreAccount` from a full viewing key: notes, addresses, deposit and posting lanes and sent
 * payments, with no keystore accounts. `scope.words` must name the history's pool.
 */
export async function restoreViewing(
  fvk: FullViewingKey,
  scope: ViewingScope,
  history: PoolHistory,
): Promise<RestoredAccount> {
  assertWordsFor(scope.words, history);
  return restoreNotes(fvk, scope, history, []);
}

async function restoreNotes(
  fvk: FullViewingKey,
  scope: ViewingScope,
  history: PoolHistory,
  keystoreAccounts: readonly RestoredKeystoreAccount[],
): Promise<RestoredAccount> {
  const ring = ComplianceKeyRing.from(history.complianceKeys);
  const ivk = await incomingViewingKey(fvk);
  const gen = addressGenerationKey(ivk);

  const paymentsByTag = new Map<
    bigint,
    Located<PaymentOutputRow | FeeOutputRow>[]
  >();
  const depositsByEphX = new Map<bigint, Located<SelfOutputRow>[]>();
  const publicPaymentsByEphX = new Map<bigint, Located<CompletedOutputRow>[]>();
  const spentBy = new Map<bigint, number>();
  history.actions.forEach((a, i) => {
    a.nullifiers.forEach((n) => spentBy.set(n, i));
    for (const row of a.outputs) {
      if (row.kind === "payment" || row.kind === "fee") {
        const list = paymentsByTag.get(row.tag) ?? [];
        list.push({ action: i, row });
        paymentsByTag.set(row.tag, list);
      } else if (a.circuit === "deposit" && row.kind === "self") {
        const list = depositsByEphX.get(row.ephX) ?? [];
        list.push({ action: i, row });
        depositsByEphX.set(row.ephX, list);
      } else if (a.circuit === "publicPayment" && row.kind === "completed") {
        const list = publicPaymentsByEphX.get(row.ephX) ?? [];
        list.push({ action: i, row });
        publicPaymentsByEphX.set(row.ephX, list);
      }
    }
  });

  const heldApart: HeldApartRow[] = [];
  const hold = (
    at: Located<OutputRow>,
    d: bigint | null,
    reason: HeldApartReason,
  ) =>
    heldApart.push({
      action: at.action,
      position: at.row.position,
      leafIndex: at.row.leafIndex,
      d,
      reason,
    });

  const deposits: FoundNote[] = [];
  const depositLanes: RestoredDepositLane[] = [];
  await scanToGap("depositLane", async (lane) => {
    const counters = await scanToGap("depositCounter", async (counter) => {
      const eph = await depositEphemeral(
        fvk,
        history.chainId,
        history.pool,
        lane,
        counter,
      );
      const rows = depositsByEphX.get((await fixedBase(eph)).x) ?? [];
      for (const at of rows) {
        const opened = await ring.open((key) => cekFor(eph, key), at.row);
        if (opened === null) hold(at, null, "DOES_NOT_OPEN");
        else deposits.push({ ...opened, at, origin: "deposit" });
      }
      return rows.length > 0;
    });
    if (counters.highest !== null)
      depositLanes.push({ lane, highestCounter: counters.highest });
    return counters.highest !== null;
  });
  const postingLanes: RestoredDepositLane[] = [];
  await scanToGap("postingLane", async (lane) => {
    const counters = await scanToGap("postingCounter", async (counter) => {
      const posted = await payeePostingEphemeral(
        fvk,
        history.chainId,
        history.pool,
        lane,
        counter,
      );
      const paid = publicPaymentsByEphX.get((await fixedBase(posted)).x) ?? [];
      for (const at of paid) {
        const opened = await ring.open((key) => cekFor(posted, key), at.row);
        if (opened === null) hold(at, null, "DOES_NOT_OPEN");
        else deposits.push({ ...opened, at, origin: "completed" });
      }
      return paid.length > 0;
    });
    if (counters.highest !== null)
      postingLanes.push({ lane, highestCounter: counters.highest });
    return counters.highest !== null;
  });

  const depositNkX = new Set(deposits.map((f) => f.opened.nkX));
  const formOf = async (
    d: bigint,
    ref?: KeystoreAccountRef,
  ): Promise<TestedForm> => {
    const at: AddressIndex = {
      chainId: history.chainId,
      pool: scope.words.pool,
      d,
      account: ref ?? null,
    };
    scope.words.assertReaches?.(at);
    return { at, points: await addressPoints(gen, at) };
  };
  const issue = async ({ at, points }: TestedForm): Promise<ScannedForm> => {
    const form = { at, nkX: points.nkX, viewX: points.viewX };
    try {
      return { ...form, issued: await addressAt(points, scope.words, at) };
    } catch (err) {
      if (!(err instanceof RecoveryWordMissingError)) throw err;
      return { ...form, issued: null };
    }
  };
  const formsAt = new Map<bigint, ScannedForm[]>();
  const addressScan = await scanToGap("address", async (d) => {
    const forms = [
      await formOf(d),
      ...(await Promise.all(scope.accounts.map((ref) => formOf(d, ref)))),
    ];
    const used = forms.some(
      ({ points }) =>
        paymentsByTag.has(points.viewX) || depositNkX.has(points.nkX),
    );
    if (used) formsAt.set(d, await Promise.all(forms.map(issue)));
    return used;
  });

  const notes: RestoredNote[] = [];
  const formsSeen = new Map<string, IssuedAddress>();
  const accept = (
    found: FoundNote,
    d: bigint,
    form: IssuedAddress | null,
    holder: NoteHolder,
  ): RestoredNote => {
    if (form !== null)
      formsSeen.set(`${d}:${form.account?.accountId ?? "key"}`, form);
    const note: RestoredNote = {
      note: found.opened.note,
      leaf: found.at.row.leaf,
      leafIndex: found.at.row.leafIndex,
      d,
      nkX: found.opened.nkX,
      holder,
      origin: found.origin,
      mintedIn: found.at.action,
      spentIn: null,
      memo: found.opened.memo,
      cek: found.cek,
    };
    notes.push(note);
    return note;
  };

  const unconfirmed: { found: FoundNote; form: ScannedForm }[] = [];
  for (const d of addressScan.used) {
    for (const form of formsAt.get(d) ?? []) {
      const issued = form.issued;
      const place = (found: FoundNote) => {
        if (issued === null) {
          hold(found.at, d, "OWNER_UNCONFIRMED");
          unconfirmed.push({ found, form });
        } else if (found.opened.note.owner !== issued.owner)
          hold(found.at, d, "OWNER_NOT_THIS_ADDRESS");
        else accept(found, d, issued, holderOf(issued));
      };
      const payments = paymentsByTag.get(form.viewX) ?? [];
      if (payments.length > 0) {
        const vd = await addressViewScalar(ivk, form.at);
        for (const at of payments) {
          const cek = await unwrapCek(at.row.cekWrap, vd, at.row.ephX);
          const opened = await ring.open(async () => cek, at.row, form.nkX);
          if (opened === null) hold(at, d, "DOES_NOT_OPEN");
          else place({ ...opened, at, origin: "received" });
        }
      }
      for (const found of deposits)
        if (found.opened.nkX === form.nkX) place(found);
    }
  }
  const placedDeposits = new Set(notes.map((n) => n.leafIndex));
  for (const found of deposits)
    if (
      !placedDeposits.has(found.at.row.leafIndex) &&
      !heldApart.some((h) => h.leafIndex === found.at.row.leafIndex)
    )
      hold(found.at, null, "OWNER_NOT_THIS_ADDRESS");

  const sent: RestoredSentPayment[] = [];
  const spentIn = new Map<bigint, number>();
  const processed = new Set<string>();
  const settledRows = new Set<bigint>();
  const placed = (leafIndex: bigint) =>
    notes.some((n) => n.leafIndex === leafIndex) ||
    sent.some((x) => x.leafIndex === leafIndex) ||
    heldApart.some((h) => h.leafIndex === leafIndex);

  // A self output of the spend of `spender` keyed by `tx`: "foreign" when its ephemeral is not the one the spend's
  // `tau_int` gives `position`, its place in the spender's statement.
  const ownSelf = async (
    i: number,
    row: SelfOutputRow,
    position: bigint,
    tx: Awaited<ReturnType<typeof transactionSecrets>>,
    spender: RestoredNote,
    origin: NoteOrigin,
  ): Promise<"mine" | "foreign"> => {
    const at = { action: i, row };
    const eph = await changeEphemeral(tx, position);
    if ((await fixedBase(eph)).x !== row.ephX) return "foreign";
    const found = await ring.open((key) => cekFor(eph, key), row, spender.nkX);
    if (found === null) {
      hold(at, spender.d, "DOES_NOT_OPEN");
      return "mine";
    }
    const { opened } = found;
    let holder: NoteHolder | null = null;
    if (spender.holder.kind === "key") {
      if (opened.note.owner === spender.note.owner) holder = spender.holder;
    } else {
      const blind = await changeBlind(tx, position);
      const owner = await accountOwner(
        await addressHandle(spender.holder.accountId, blind),
        spender.nkX,
        spender.holder.ownerTag,
      );
      if (opened.note.owner === owner) holder = { ...spender.holder, blind };
    }
    if (holder === null) hold(at, spender.d, "OWNER_NOT_THIS_ADDRESS");
    else accept({ ...found, at, origin }, spender.d, null, holder);
    return "mine";
  };

  // A payment or fee the spend whose nullifier is `nf` paid at `position` of its statement: "foreign" when none of
  // `records` names this row under the wallet's ovk. A record that names it and does not rebuild the note holds the
  // row apart.
  const ownSent = async (
    i: number,
    row: PaymentOutputRow | FeeOutputRow,
    position: bigint,
    nf: bigint,
    records: readonly SenderRecord[],
    d: bigint,
  ): Promise<"mine" | "foreign"> => {
    const at = { action: i, row };
    const anchor = {
      kind: "spend" as const,
      firstNullifier: nf,
      firstOutputLeaf: row.leaf,
    };
    for (const record of records) {
      const reading = await readSenderRecord(fvk, anchor, row.leaf, record);
      if (reading.kind === "foreign") continue;
      let recovered: Awaited<ReturnType<typeof recoverSentPayment>> = null;
      for (const { key } of ring.epochs) {
        try {
          recovered = await recoverSentPayment(
            fvk,
            nf,
            position,
            { ...row, ciphertext: [...row.ciphertext] },
            record,
            key,
          );
          break;
        } catch (err) {
          if (err instanceof SentHistoryError) break;
          if (!(err instanceof NoteDecryptError)) throw err;
        }
      }
      if (recovered === null) hold(at, d, "DOES_NOT_OPEN");
      else
        sent.push({
          action: i,
          position,
          leafIndex: row.leafIndex,
          payeeViewX: recovered.payeeViewX,
          opened: recovered.opened,
        });
      return "mine";
    }
    return "foreign";
  };

  // Settlements where a spent note's own ephemerals open nothing: held once every other side has claimed its rows.
  const unopenedSides: { i: number; d: bigint }[] = [];
  for (let next = 0; next < notes.length; next++) {
    const spender = notes[next];
    const nf = await ownedNullifier(
      fvk,
      history,
      spender,
      ring.byX(spender.note.cMintX),
    );
    const i = spentBy.get(nf);
    if (i === undefined) continue;
    spentIn.set(spender.leafIndex, i);
    const action = history.actions[i];
    const tx = await transactionSecrets(fvk, nf);

    if (action.circuit === "settle") {
      // Every party of a settlement derives its notes from its own nullifier and their places in its own statement.
      if (processed.has(`${i}:${nf}`)) continue;
      processed.add(`${i}:${nf}`);
      let mine = 0;
      const unopened: OutputRow[] = [];
      for (const { row, position } of settlementPartyRows(action, nf)) {
        if (settledRows.has(row.leafIndex)) continue;
        let found: "mine" | "foreign" = "foreign";
        if (row.kind === "self")
          found = await ownSelf(i, row, position, tx, spender, "settlement");
        else if (row.kind === "fee")
          found = await ownSent(
            i,
            row,
            position,
            nf,
            action.moduleRecords ?? [],
            spender.d,
          );
        if (found === "mine") {
          mine++;
          settledRows.add(row.leafIndex);
        } else unopened.push(row);
      }
      if (mine === 0) unopenedSides.push({ i, d: spender.d });
      else
        for (const row of unopened)
          if (!placed(row.leafIndex))
            hold({ action: i, row }, spender.d, "DOES_NOT_OPEN");
      continue;
    }

    if (action.nullifiers[0] !== nf || processed.has(`${i}`)) continue;
    processed.add(`${i}`);
    for (const row of action.outputs) {
      const at = { action: i, row };
      if (row.kind === "completed") {
        const form = (formsAt.get(spender.d) ?? []).find(
          (f) =>
            (f.at.account?.accountId ?? null) ===
            (spender.holder.kind === "account"
              ? spender.holder.accountId
              : null),
        )?.issued;
        let posted: bigint | null = null;
        for (let k = 0n; k < BigInt(MAX_COMPLETION_CORES); k++) {
          const eph = await adaptorPostingEphemeral(tx, k);
          if ((await fixedBase(eph)).x === row.ephX) posted = eph;
        }
        if (posted === null || form === undefined) {
          hold(at, spender.d, "PARTIAL_NOTE");
          continue;
        }
        if (form === null) {
          hold(at, spender.d, "OWNER_UNCONFIRMED");
          continue;
        }
        const eph = posted;
        const completed = await ring.open(
          (key) => cekFor(eph, key),
          row,
          form.address.nkX,
        );
        if (completed === null) hold(at, spender.d, "DOES_NOT_OPEN");
        else if (completed.opened.note.owner !== form.owner)
          hold(at, spender.d, "OWNER_NOT_THIS_ADDRESS");
        else
          accept(
            { ...completed, at, origin: "completed" },
            spender.d,
            form,
            holderOf(form),
          );
        continue;
      }
      const found =
        row.kind === "self"
          ? await ownSelf(i, row, row.position, tx, spender, "change")
          : await ownSent(
              i,
              row,
              row.position,
              nf,
              action.record === null ? [] : [action.record],
              spender.d,
            );
      if (found === "foreign") hold(at, spender.d, "DOES_NOT_OPEN");
    }
  }

  const heldSpentIn = new Map<bigint, number>();
  // A spend another input leads, or a settlement none of whose own rows opened: once every queued note is followed the
  // rows left unplaced are held.
  const ledByAnother: { i: number; d: bigint }[] = [];
  for (let next = 0; next < unconfirmed.length; next++) {
    const { found, form } = unconfirmed[next];
    const d = form.at.d;
    const nf = await nullifier(
      await addressNullifierScalar(fvk, form.at),
      ring.byX(found.opened.note.cMintX),
      found.opened.note.psi,
      found.at.row.leafIndex,
    );
    const i = spentBy.get(nf);
    if (i === undefined) continue;
    heldSpentIn.set(found.at.row.leafIndex, i);
    const action = history.actions[i];
    const settle = action.circuit === "settle";
    if (!settle && action.nullifiers[0] !== nf) {
      ledByAnother.push({ i, d });
      continue;
    }
    const tx = await transactionSecrets(fvk, nf);
    const rest: OutputRow[] = [];
    let own = 0;
    const partyPosition = new Map(
      settlementPartyRows(action, nf).map((p) => [p.row.leafIndex, p.position]),
    );
    for (const row of action.outputs) {
      if (placed(row.leafIndex)) continue;
      const position = settle ? partyPosition.get(row.leafIndex) : row.position;
      if (row.kind === "self" && position !== undefined) {
        const eph = await changeEphemeral(tx, position);
        if ((await fixedBase(eph)).x === row.ephX) {
          const at = { action: i, row };
          const change = await ring.open(
            (key) => cekFor(eph, key),
            row,
            form.nkX,
          );
          own++;
          if (change === null) hold(at, d, "DOES_NOT_OPEN");
          else {
            hold(at, d, "OWNER_UNCONFIRMED");
            unconfirmed.push({
              found: {
                ...change,
                at,
                origin: settle ? "settlement" : "change",
              },
              form,
            });
          }
          continue;
        }
      }
      rest.push(row);
    }
    if (settle && own === 0) {
      ledByAnother.push({ i, d });
      continue;
    }
    // Once one of the party's own rows opened, the rows outside its statement are the other party's.
    for (const row of rest)
      if (!settle || partyPosition.has(row.leafIndex))
        hold({ action: i, row }, d, "UNCONFIRMED_SPEND_OUTPUT");
  }
  for (const { i, d } of unopenedSides)
    for (const row of history.actions[i].outputs)
      if (!placed(row.leafIndex))
        hold({ action: i, row }, d, "SETTLEMENT_OUTPUT");
  for (const { i, d } of ledByAnother)
    for (const row of history.actions[i].outputs)
      if (!placed(row.leafIndex))
        hold({ action: i, row }, d, "UNCONFIRMED_SPEND_OUTPUT");

  const byLeaf = (a: { leafIndex: bigint }, b: { leafIndex: bigint }) =>
    a.leafIndex < b.leafIndex ? -1 : a.leafIndex > b.leafIndex ? 1 : 0;
  const lastOutput = history.actions.flatMap((a) => a.outputs).at(-1);
  return {
    account: scope.account,
    throughLeaf: lastOutput?.leafIndex ?? 0n,
    addresses: [...formsSeen.values()].sort((a, b) =>
      a.d < b.d ? -1 : a.d > b.d ? 1 : 0,
    ),
    nextAddress: (addressScan.highest ?? -1n) + 1n,
    notes: notes
      .map((n) => ({ ...n, spentIn: spentIn.get(n.leafIndex) ?? null }))
      .sort(byLeaf),
    sent: sent.sort(byLeaf),
    heldApart: heldApart
      .map((h) => {
        const spent = heldSpentIn.get(h.leafIndex);
        return spent === undefined || h.reason !== "OWNER_UNCONFIRMED"
          ? h
          : { ...h, spentIn: spent };
      })
      .sort(byLeaf),
    keystoreAccounts: [...keystoreAccounts],
    depositLanes,
    postingLanes,
  };
}

function hasActivity(r: RestoredAccount): boolean {
  return (
    r.notes.length > 0 ||
    r.heldApart.length > 0 ||
    r.keystoreAccounts.length > 0 ||
    r.depositLanes.length > 0 ||
    r.postingLanes.length > 0 ||
    r.nextAddress > 0n
  );
}

/** Restores accounts 0, 1, ... until one shows no activity (gap `account`); account 0 is always returned. */
export async function restoreSeed(
  seed: SeedRoot,
  history: PoolHistory,
): Promise<RestoredAccount[]> {
  const accounts: RestoredAccount[] = [];
  let highest: bigint | null = null;
  const scan = await scanToGap("account", async (k) => {
    const restored = await restoreAccount(
      await seed.account(k, highest),
      history,
    );
    accounts.push(restored);
    if (!hasActivity(restored)) return false;
    highest = k;
    return true;
  });
  return accounts.slice(0, Number(scan.highest ?? 0n) + 1);
}
