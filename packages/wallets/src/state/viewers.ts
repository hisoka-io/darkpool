/**
 * Read-only viewers for the auditor exports (`keys/exports.ts`). Each takes one export and the pool's public history,
 * and shows exactly the export's scope: nothing signs, and a viewer derives no key its export does not carry.
 *
 * Revocation is a fresh account plus a sweep (`planRevocation`): the old account's exports keep what they already
 * covered, as in every viewing-key system, and the wallet issues new addresses from the fresh account, which no old
 * export reads. A payer who still holds an old address can pay it, and the old exports read that payment.
 */
import { getAddress } from "ethers";
import { cekFor, unwrapCek } from "../note/cipher.js";
import { fixedBase } from "../note/grumpkin.js";
import type { Note } from "../note/note.js";
import {
  addressGenerationKey,
  addressViewingKey,
  deriveAddress,
  incomingViewingKey,
  type IssuedAddress,
  type SpendingKey,
} from "../keys/account.js";
import { addressOwner, addressTag } from "../keys/address.js";
import { restoreWindowEnd } from "../keys/scan.js";
import {
  adaptorPostingEphemeral,
  changeEphemeral,
  paymentEphemeral,
} from "../keys/ephemeral.js";
import {
  type AddressViewingExport,
  type FullViewingExport,
  type IncomingViewingExport,
  type NoteExport,
  recoveryWordsFromTable,
  type TransactionExport,
} from "../keys/exports.js";
import type { SeedRoot } from "../keys/seed.js";
import { ComplianceKeyRing } from "./complianceKeys.js";
import {
  assertPoolHistory,
  type FeeOutputRow,
  MAX_COMPLETION_CORES,
  type OutputRow,
  type PaymentOutputRow,
  type PoolHistory,
  settlementPartyRows,
} from "./history.js";
import {
  type HeldApartRow,
  type RestoredAccount,
  type RestoredNote,
  restoreFromView,
  viewKeystoreAccounts,
} from "./restore.js";

export class ExportScopeError extends Error {
  constructor(message: string) {
    super(`auditor export: ${message}`);
    this.name = "ExportScopeError";
  }
}

/** A note one of the narrower viewers opened: where it sits, what it holds, and the address index it was found under
 *  when the viewer knows it. `position` is its place in the action, and from `viewTransaction` its place in the
 *  exporting party's statement. */
export interface ViewedNote {
  readonly action: number;
  readonly position: bigint;
  readonly leafIndex: bigint;
  readonly leaf: bigint;
  readonly note: Note;
  readonly nkX: bigint;
  readonly memo: readonly [bigint, bigint] | null;
  readonly d: bigint | null;
  readonly accountId: bigint | null;
}

export interface ScopedView {
  readonly notes: readonly ViewedNote[];
  readonly heldApart: readonly HeldApartRow[];
}

/** What an incoming viewer covered: payments from `startLeaf` to address indexes below `addressesBelow`, in the key form
 *  and in the form of each keystore account in `accountIds`. */
export interface IncomingCoverage {
  readonly startLeaf: bigint;
  readonly addressesBelow: bigint;
  readonly accountIds: readonly bigint[];
}

export interface IncomingView extends ScopedView {
  readonly coverage: IncomingCoverage;
}

function assertDeployment(
  chainId: bigint,
  pool: string,
  history: PoolHistory,
): void {
  if (chainId !== history.chainId)
    throw new ExportScopeError(
      `the export is for chain ${chainId}, the history was read from chain ${history.chainId}`,
    );
  if (getAddress(pool) !== getAddress(history.pool))
    throw new ExportScopeError(
      `the export is for pool ${getAddress(pool)}, the history was read from ${getAddress(history.pool)}`,
    );
}

interface Located<R> {
  readonly action: number;
  readonly row: R;
}

function paymentsByTag(
  history: PoolHistory,
): Map<bigint, Located<PaymentOutputRow | FeeOutputRow>[]> {
  const byTag = new Map<bigint, Located<PaymentOutputRow | FeeOutputRow>[]>();
  history.actions.forEach((a, action) => {
    for (const row of a.outputs)
      if (row.kind === "payment" || row.kind === "fee") {
        const list = byTag.get(row.tag) ?? [];
        list.push({ action, row });
        byTag.set(row.tag, list);
      }
  });
  return byTag;
}

function byLeaf<T extends { leafIndex: bigint }>(a: T, b: T): number {
  return a.leafIndex < b.leafIndex ? -1 : a.leafIndex > b.leafIndex ? 1 : 0;
}

/**
 * Everything the account's full viewing key reads: every note with its spend, every sent payment, its addresses,
 * keystore accounts and deposit lanes, the same as a seed-only restore of the account. It reads no group secret
 * (group copy keys sit beside the accounts, under no viewing key), no other account and no recovery secret.
 */
export async function viewFull(
  exp: FullViewingExport,
  history: PoolHistory,
): Promise<RestoredAccount> {
  assertDeployment(exp.chainId, exp.pool, history);
  return restoreFromView(
    {
      account: exp.account,
      fvk: exp.fvk,
      words: recoveryWordsFromTable(exp.recovery, exp.pool),
    },
    await viewKeystoreAccounts(exp.fvk.AK, exp.keystoreAccounts, history),
    history,
  );
}

async function openPayments(
  ring: ComplianceKeyRing,
  rows: readonly Located<PaymentOutputRow | FeeOutputRow>[],
  vd: bigint,
  issued: {
    readonly address: IssuedAddress["address"];
    readonly owner: bigint;
  },
  where: { readonly d: bigint | null; readonly accountId: bigint | null },
  notes: ViewedNote[],
  heldApart: HeldApartRow[],
): Promise<void> {
  for (const at of rows) {
    const cek = await unwrapCek(at.row.cekWrap, vd, at.row.ephX);
    const found = await ring.open(
      () => Promise.resolve(cek),
      at.row,
      issued.address.nkX,
    );
    const held = (reason: HeldApartRow["reason"]) =>
      heldApart.push({
        action: at.action,
        position: at.row.position,
        leafIndex: at.row.leafIndex,
        d: where.d,
        reason,
      });
    if (found === null) held("DOES_NOT_OPEN");
    else if (found.opened.note.owner !== issued.owner)
      held("OWNER_NOT_THIS_ADDRESS");
    else
      notes.push({
        action: at.action,
        position: at.row.position,
        leafIndex: at.row.leafIndex,
        leaf: at.row.leaf,
        note: found.opened.note,
        nkX: found.opened.nkX,
        memo: found.opened.memo,
        ...where,
      });
  }
}

/**
 * Payments to the account's addresses from the export's start leaf: each address below the export's window, in the key
 * form and in the form of each keystore account it names, found under the address's tag, opened with its `v_d` and
 * kept only when its owner is the address's (the Janus check; anything else is held apart). It scans on past the
 * window the way a seed-only restore does (a gap of unused indexes after the highest paid one), so a payment to an
 * address the account issued after the export throws `ExportWindowError` instead of going unreported. It sees no
 * change, deposit, completed partial note or sent payment (those are keyed by `int` and `ovk`, which it lacks), and no
 * spend unless a nullifier scalar `w_d` of the account is public (`exportIncomingViewing`).
 */
export async function viewIncoming(
  exp: IncomingViewingExport,
  history: PoolHistory,
): Promise<IncomingView> {
  assertPoolHistory(history);
  assertDeployment(exp.chainId, exp.pool, history);
  const ring = ComplianceKeyRing.from(history.complianceKeys);
  const gen = addressGenerationKey(exp.ivk);
  const words = recoveryWordsFromTable(exp.recovery, exp.pool);
  const byTag = paymentsByTag(history);
  const notes: ViewedNote[] = [];
  const heldApart: HeldApartRow[] = [];
  let highestPaid: bigint | null = null;
  for (
    let d = 0n;
    d < exp.recovery.window || d < restoreWindowEnd("address", highestPaid);
    d++
  ) {
    for (const accountId of [null, ...exp.recovery.accountIds]) {
      const issued = await deriveAddress(
        gen,
        words,
        exp.chainId,
        d,
        accountId === null ? undefined : { accountId },
      );
      const tagged = byTag.get(addressTag(issued.address)) ?? [];
      if (tagged.length > 0) highestPaid = d;
      const rows = tagged.filter((at) => at.row.leafIndex >= exp.startLeaf);
      if (rows.length === 0) continue;
      const { vd } = await addressViewingKey(exp.ivk, issued);
      await openPayments(
        ring,
        rows,
        vd,
        issued,
        { d, accountId },
        notes,
        heldApart,
      );
    }
  }
  return {
    notes: notes.sort(byLeaf),
    heldApart: heldApart.sort(byLeaf),
    coverage: {
      startLeaf: exp.startLeaf,
      addressesBelow: exp.recovery.window,
      accountIds: [...exp.recovery.accountIds],
    },
  };
}

/** Payments to the one address the export names, under its tag, kept only when their owner is the address's. */
export async function viewAddress(
  exp: AddressViewingExport,
  history: PoolHistory,
): Promise<ScopedView> {
  assertPoolHistory(history);
  const { address, vd } = exp.key;
  assertDeployment(address.chainId, address.pool, history);
  const ring = ComplianceKeyRing.from(history.complianceKeys);
  const notes: ViewedNote[] = [];
  const heldApart: HeldApartRow[] = [];
  await openPayments(
    ring,
    paymentsByTag(history).get(addressTag(address)) ?? [],
    vd,
    { address, owner: await addressOwner(address) },
    { d: null, accountId: null },
    notes,
    heldApart,
  );
  return { notes: notes.sort(byLeaf), heldApart: heldApart.sort(byLeaf) };
}

/**
 * The outputs of the one transaction the export names, found by its anchor nullifier: each self output whose
 * ephemeral `tau_int` gives at its position, each completed partial note under a posting ephemeral of the spend, and
 * each payment to a payee the export names. `tau_out` also opens any other payment of the transaction for a holder who
 * adds its payee's address, so the export's scope is every output of the transaction. An output that does not open is
 * held apart, so the viewer never shows a transaction as smaller than it is; in a settlement that covers the exporting
 * party's outputs, and the other party's are left out.
 */
export async function viewTransaction(
  exp: TransactionExport,
  history: PoolHistory,
): Promise<ScopedView> {
  assertPoolHistory(history);
  assertDeployment(exp.chainId, exp.pool, history);
  const ring = ComplianceKeyRing.from(history.complianceKeys);
  const action = history.actions.findIndex(
    (a) =>
      (a.circuit === "settle" || a.nullifiers[0] === exp.anchor) &&
      a.nullifiers.includes(exp.anchor),
  );
  if (action < 0)
    throw new ExportScopeError(
      `no action in the history spends 0x${exp.anchor.toString(16)} as its anchor; read the history through the transaction's block`,
    );
  const settle = history.actions[action].circuit === "settle";
  const partyPosition = new Map(
    settlementPartyRows(history.actions[action], exp.anchor).map((p) => [
      p.row.leafIndex,
      p.position,
    ]),
  );
  // A row's place in the exporting party's statement: in a settlement, only among the rows that party minted.
  const positionOf = (row: OutputRow): bigint | undefined =>
    settle ? partyPosition.get(row.leafIndex) : row.position;
  const ephemeralsOf = async (row: OutputRow): Promise<bigint[]> => {
    const position = positionOf(row);
    if (position === undefined) return [];
    switch (row.kind) {
      case "self":
        return [await changeEphemeral(exp.secrets, position)];
      case "completed":
        return Promise.all(
          Array.from({ length: MAX_COMPLETION_CORES }, (_, k) =>
            adaptorPostingEphemeral(exp.secrets, BigInt(k)),
          ),
        );
      case "payment":
      case "fee":
        return Promise.all(
          exp.payees
            .filter((p) => p.position === position)
            .map((p) =>
              paymentEphemeral(exp.secrets, p.position, p.payeeViewX),
            ),
        );
      default: {
        const unknown: never = row;
        throw new ExportScopeError(`unknown output ${String(unknown)}`);
      }
    }
  };
  const notes: ViewedNote[] = [];
  const heldApart: HeldApartRow[] = [];
  for (const row of history.actions[action].outputs) {
    let eph: bigint | null = null;
    for (const candidate of await ephemeralsOf(row))
      if ((await fixedBase(candidate)).x === row.ephX) eph = candidate;
    const found =
      eph === null ? null : await ring.open((key) => cekFor(eph, key), row);
    if (found === null) {
      if (
        !settle ||
        partyPosition.size === 0 ||
        partyPosition.has(row.leafIndex)
      )
        heldApart.push({
          action,
          position: positionOf(row) ?? row.position,
          leafIndex: row.leafIndex,
          d: null,
          reason: "DOES_NOT_OPEN",
        });
      continue;
    }
    notes.push({
      action,
      position: positionOf(row) ?? row.position,
      leafIndex: row.leafIndex,
      leaf: row.leaf,
      note: found.opened.note,
      nkX: found.opened.nkX,
      memo: found.opened.memo,
      d: null,
      accountId: null,
    });
  }
  return { notes, heldApart };
}

/** The one note the export names, opened with its content key at its leaf index. */
export async function viewNote(
  exp: NoteExport,
  history: PoolHistory,
): Promise<ViewedNote> {
  assertPoolHistory(history);
  assertDeployment(exp.chainId, exp.pool, history);
  const ring = ComplianceKeyRing.from(history.complianceKeys);
  for (const [action, a] of history.actions.entries())
    for (const row of a.outputs) {
      if (row.leafIndex !== exp.leafIndex) continue;
      const found = await ring.open(() => Promise.resolve(exp.cek), row);
      if (found === null)
        throw new ExportScopeError(
          `the content key does not open leaf ${exp.leafIndex}; the export was made for another note or pool`,
        );
      return {
        action,
        position: row.position,
        leafIndex: row.leafIndex,
        leaf: row.leaf,
        note: found.opened.note,
        nkX: found.opened.nkX,
        memo: found.opened.memo,
        d: null,
        accountId: null,
      };
    }
  throw new ExportScopeError(
    `the history holds no leaf ${exp.leafIndex}; read it through the block that minted the note`,
  );
}

/** A revocation: the fresh account that takes the revoked account's place, the address the sweep pays, and the notes
 *  to sweep there (every unspent note the restore found; a note held apart is not the account's to spend). */
export interface RevocationPlan {
  readonly fresh: SpendingKey;
  readonly sweepTo: IssuedAddress;
  readonly sweep: readonly RestoredNote[];
}

/**
 * Plans the move away from account `restored.account`, whose exports are to be revoked: the next unused account of the
 * seed and a sweep of every unspent note to its address 0. The old account's full viewing key reads the sweep's
 * payments through its sent history (their values and that address), and nothing that lands at the fresh account's
 * other addresses or spends from it. The caller keeps address 0 of the fresh account for sweeps, issues payer addresses
 * from index 1, and stops issuing addresses of the old account. A payer who already holds an old address can still pay
 * it; the old exports read such a payment, and the wallet sweeps it the same way.
 */
export async function planRevocation(
  seed: SeedRoot,
  restored: RestoredAccount,
  params: {
    readonly highestActiveAccount: bigint;
    readonly chainId: bigint;
    readonly pool: string;
  },
): Promise<RevocationPlan> {
  if (restored.account > params.highestActiveAccount)
    throw new ExportScopeError(
      `account ${restored.account} is above the highest active account ${params.highestActiveAccount}`,
    );
  const fresh = await seed.account(
    params.highestActiveAccount + 1n,
    params.highestActiveAccount,
  );
  const sweepTo = await deriveAddress(
    addressGenerationKey(await incomingViewingKey(fresh.fullViewingKey)),
    fresh.recovery(params.pool),
    params.chainId,
    0n,
  );
  return {
    fresh,
    sweepTo,
    sweep: restored.notes.filter((n) => n.spentIn === null),
  };
}
