/**
 * Auditor exports: five scoped read keys, each with its own string. None of them signs, registers a keystore account,
 * opens a hash exit or derives another account (key-tree.md section 2, "Key tiers"; section 15).
 *
 * - full: the account's full viewing key, its keystore accounts and the recovery words of its addresses. Reads every
 *   note, spend and sent payment of the account.
 * - incoming: the account's incoming viewing key from a start leaf. Reads payments to the account's addresses below its
 *   recovery word window, and refuses a history in which the account's addresses reach past it.
 * - address: one address's viewing key. Reads payments to that address.
 * - transaction: one transaction's two secrets and its payees. Reads that transaction's self outputs, and each payment
 *   whose payee address the holder knows, named in the export or added by the holder.
 * - note: one note's content key and leaf index. Reads that note.
 *
 * Each string is bech32m (BIP 350, no length limit) over `version || fields`, in lower case, under its own prefix, so a
 * string of one kind never decodes as another kind or as a payment address, and each export has exactly one string.
 */
import { getAddress } from "ethers";
import {
  type AffinePoint,
  FR_MODULUS,
  fixedBase,
  GRUMPKIN_ORDER,
  GrumpkinError,
} from "../note/grumpkin.js";
import {
  type AddressIndex,
  type FullViewingKey,
  type IncomingViewingKey,
  incomingViewingKey,
  type IssuedAddress,
  addressViewingKey,
  type AddressViewingKey,
  type RecoveryWords,
  type SpendingKey,
} from "./account.js";
import {
  compressPoint,
  decodeAddress,
  decompressPoint,
  encodeAddress,
} from "./address.js";
import { Bech32mError, decodeBech32m, encodeBech32m } from "./bech32m.js";
import { transactionSecrets, type TransactionSecrets } from "./ephemeral.js";
import { restoreWindowEnd } from "./scan.js";

export const EXPORT_VERSION = 2;

export const EXPORT_PREFIX = {
  full: "hisofvk",
  incoming: "hisoivk",
  address: "hisoavk",
  transaction: "hisotxk",
  note: "hisonotek",
} as const;

export type ExportKind = keyof typeof EXPORT_PREFIX;

/** Keystore accounts one export may name, and addresses below its window per form: a bound on the string's size. */
export const MAX_EXPORT_ACCOUNTS = 16;
export const MAX_EXPORT_WINDOW = 4096n;
export const MAX_EXPORT_PAYEES = 16;

export type ExportFailure =
  | "PREFIX"
  | "ENCODING"
  | "VERSION"
  | "LENGTH"
  | "FIELD"
  | "POINT"
  | "MISMATCH"
  | "RECIPIENT_PROVES"
  | "BOUND";

export class ExportError extends Error {
  constructor(
    readonly reason: ExportFailure,
    message: string,
  ) {
    super(`auditor export: ${message}`);
    this.name = "ExportError";
  }
}

/** An address the export's recovery word table does not cover: an index at or past its window (the account issued
 *  addresses after the export was made), or the form of a keystore account the export does not name. Export again. */
export class ExportWindowError extends Error {
  constructor(
    readonly d: bigint,
    readonly accountId: bigint | null,
    readonly window: bigint,
  ) {
    super(
      `auditor export: ${
        accountId !== null && window === 0n
          ? `keystore account 0x${accountId.toString(16)} is not named in this export`
          : `address ${d}${accountId === null ? "" : ` of keystore account 0x${accountId.toString(16)}`} is outside this export, which covers addresses below ${window}`
      }; ask the account holder for a fresh export`,
    );
    this.name = "ExportWindowError";
  }
}

/** A keystore account as a full viewing export names it: public to its guardians, and what the full viewing key cannot
 *  derive (the account id needs `acc_secret`). */
export interface KeystoreAccountClaim {
  readonly keystore: string;
  readonly n: bigint;
  readonly accountId: bigint;
}

/**
 * The recovery words `R_d` of the account's addresses below `window` on one pool, in the key form and in the form of
 * each account in `accountIds`. A word is public (every address string carries it) and is a hash of one-time public
 * keys, so it opens no exit; no viewing tier can derive it, so a viewer needs it to check a note's owner.
 * `words[d * (1 + accountIds.length) + f]` is form `f` (0: the key form) of address `d`.
 */
export interface ExportWordWindow {
  readonly window: bigint;
  readonly accountIds: readonly bigint[];
  readonly words: readonly bigint[];
}

/** Who receives an export, as the caller declares it. A party that also proves for the account sees each spend's `w_d`,
 *  which with `dk` gives `nk`; an incoming viewing export is refused to a recipient the caller marks as proving. */
export interface ExportRecipient {
  readonly provesForAccount: boolean;
}

export interface FullViewingExport {
  readonly kind: "full";
  readonly chainId: bigint;
  readonly pool: string;
  readonly account: bigint;
  readonly fvk: FullViewingKey;
  readonly keystoreAccounts: readonly KeystoreAccountClaim[];
  readonly recovery: ExportWordWindow;
}

export interface IncomingViewingExport {
  readonly kind: "incoming";
  readonly chainId: bigint;
  readonly pool: string;
  readonly account: bigint;
  readonly ivk: IncomingViewingKey;
  /** The first leaf the export covers: a viewer shows no payment below it. */
  readonly startLeaf: bigint;
  readonly recovery: ExportWordWindow;
}

export interface AddressViewingExport {
  readonly kind: "address";
  readonly key: AddressViewingKey;
}

/** A payment output of the transaction: its statement position and its payee's `V_d.x`. */
export interface TransactionPayee {
  readonly position: bigint;
  readonly payeeViewX: bigint;
}

export interface TransactionExport {
  readonly kind: "transaction";
  readonly chainId: bigint;
  readonly pool: string;
  /** The nullifier the transaction's ephemerals are keyed by: its first input's, or a settlement party's own. */
  readonly anchor: bigint;
  readonly secrets: TransactionSecrets;
  readonly payees: readonly TransactionPayee[];
}

export interface NoteExport {
  readonly kind: "note";
  readonly chainId: bigint;
  readonly pool: string;
  readonly leafIndex: bigint;
  readonly cek: bigint;
}

export type AuditorExport =
  | FullViewingExport
  | IncomingViewingExport
  | AddressViewingExport
  | TransactionExport
  | NoteExport;

function assertScalar(name: string, v: bigint): void {
  if (v < 0n || v >= FR_MODULUS || v % GRUMPKIN_ORDER === 0n)
    throw new ExportError(
      "FIELD",
      `${name} must be an element of Fr that is non-zero modulo the group order`,
    );
}

const FIELD_BYTES = 32;
const U64_BYTES = 8;
const POOL_BYTES = 20;
const COUNT_BYTES = 1;
const WINDOW_BYTES = 4;
const TEXT_LENGTH_BYTES = 2;
const U64_LIMIT = 1n << 64n;

function assertField(name: string, v: bigint, nonZero: boolean): void {
  if (v < 0n || v >= FR_MODULUS || (nonZero && v === 0n))
    throw new ExportError(
      "FIELD",
      `${name} must be ${nonZero ? "a non-zero" : "an"} element of Fr`,
    );
}

function canonicalPool(pool: string): string {
  let canonical: string;
  try {
    canonical = getAddress(pool);
  } catch {
    throw new ExportError("FIELD", `pool '${pool}' is not an EVM address`);
  }
  if (BigInt(canonical) === 0n)
    throw new ExportError("FIELD", "pool is the zero address");
  return canonical;
}

class Writer {
  readonly #parts: Uint8Array[] = [];

  bytes(value: Uint8Array): void {
    this.#parts.push(value);
  }

  uint(value: bigint, bytes: number, name: string): void {
    if (value < 0n || value >= 1n << BigInt(8 * bytes))
      throw new ExportError("FIELD", `${name} does not fit ${bytes} bytes`);
    const out = new Uint8Array(bytes);
    let v = value;
    for (let i = bytes - 1; i >= 0; i--) {
      out[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    this.bytes(out);
  }

  field(name: string, v: bigint, nonZero = true): void {
    assertField(name, v, nonZero);
    this.uint(v, FIELD_BYTES, name);
  }

  scalar(name: string, v: bigint): void {
    assertScalar(name, v);
    this.uint(v, FIELD_BYTES, name);
  }

  point(name: string, p: AffinePoint): void {
    this.bytes(compressPoint(p, name));
  }

  pool(pool: string): void {
    this.uint(BigInt(canonicalPool(pool)), POOL_BYTES, "pool");
  }

  done(): Uint8Array {
    const total = this.#parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let at = 0;
    for (const p of this.#parts) {
      out.set(p, at);
      at += p.length;
    }
    return out;
  }
}

class Reader {
  #at = 0;

  constructor(private readonly payload: Uint8Array) {}

  take(bytes: number, name: string): Uint8Array {
    if (this.#at + bytes > this.payload.length)
      throw new ExportError("LENGTH", `the string ends before ${name}`);
    const out = this.payload.slice(this.#at, this.#at + bytes);
    this.#at += bytes;
    return out;
  }

  uint(bytes: number, name: string): bigint {
    let v = 0n;
    for (const b of this.take(bytes, name)) v = (v << 8n) | BigInt(b);
    return v;
  }

  field(name: string, nonZero = true): bigint {
    const v = this.uint(FIELD_BYTES, name);
    assertField(name, v, nonZero);
    return v;
  }

  scalar(name: string): bigint {
    const v = this.uint(FIELD_BYTES, name);
    assertScalar(name, v);
    return v;
  }

  async point(name: string): Promise<AffinePoint> {
    try {
      return await decompressPoint(this.take(FIELD_BYTES, name));
    } catch (err) {
      if (err instanceof GrumpkinError)
        throw new ExportError(
          "POINT",
          `${name} is not a Jubjub point: ${err.message}`,
        );
      throw err;
    }
  }

  pool(): string {
    return canonicalPool(
      `0x${this.uint(POOL_BYTES, "pool")
        .toString(16)
        .padStart(2 * POOL_BYTES, "0")}`,
    );
  }

  end(): void {
    if (this.#at !== this.payload.length)
      throw new ExportError(
        "LENGTH",
        `${this.payload.length - this.#at} bytes follow the last field`,
      );
  }
}

function writeChainAndPool(w: Writer, chainId: bigint, pool: string): void {
  if (chainId <= 0n || chainId >= U64_LIMIT)
    throw new ExportError("FIELD", "chain id must be a non-zero u64");
  w.uint(chainId, U64_BYTES, "chain id");
  w.pool(pool);
}

function readChainAndPool(r: Reader): { chainId: bigint; pool: string } {
  const chainId = r.uint(U64_BYTES, "chain id");
  if (chainId === 0n) throw new ExportError("FIELD", "chain id is zero");
  return { chainId, pool: r.pool() };
}

function assertDistinctIds(accountIds: readonly bigint[]): void {
  if (new Set(accountIds).size !== accountIds.length)
    throw new ExportError("MISMATCH", "an account id repeats");
}

function formsOf(table: ExportWordWindow): number {
  return 1 + table.accountIds.length;
}

function writeTable(w: Writer, table: ExportWordWindow): void {
  if (table.accountIds.length > MAX_EXPORT_ACCOUNTS)
    throw new ExportError(
      "BOUND",
      `${table.accountIds.length} keystore accounts; an export names at most ${MAX_EXPORT_ACCOUNTS}`,
    );
  if (table.window <= 0n || table.window > MAX_EXPORT_WINDOW)
    throw new ExportError(
      "BOUND",
      `window ${table.window} is outside 1..${MAX_EXPORT_WINDOW}`,
    );
  assertDistinctIds(table.accountIds);
  if (BigInt(table.words.length) !== table.window * BigInt(formsOf(table)))
    throw new ExportError(
      "MISMATCH",
      `${table.words.length} recovery words for a window of ${table.window} in ${formsOf(table)} forms`,
    );
  w.uint(BigInt(table.accountIds.length), COUNT_BYTES, "account count");
  table.accountIds.forEach((id, i) => w.field(`account id ${i}`, id));
  w.uint(table.window, WINDOW_BYTES, "window");
  table.words.forEach((word, i) => w.field(`recovery word ${i}`, word));
}

function readTable(r: Reader): ExportWordWindow {
  const count = Number(r.uint(COUNT_BYTES, "account count"));
  if (count > MAX_EXPORT_ACCOUNTS)
    throw new ExportError(
      "BOUND",
      `${count} keystore accounts; an export names at most ${MAX_EXPORT_ACCOUNTS}`,
    );
  const accountIds = Array.from({ length: count }, (_, i) =>
    r.field(`account id ${i}`),
  );
  assertDistinctIds(accountIds);
  const window = r.uint(WINDOW_BYTES, "window");
  if (window === 0n || window > MAX_EXPORT_WINDOW)
    throw new ExportError(
      "BOUND",
      `window ${window} is outside 1..${MAX_EXPORT_WINDOW}`,
    );
  const words = Array.from({ length: Number(window) * (1 + count) }, (_, i) =>
    r.field(`recovery word ${i}`),
  );
  return { window, accountIds, words };
}

function tableRow(table: ExportWordWindow, at: AddressIndex): number {
  const accountId = at.account?.accountId ?? null;
  const form = accountId === null ? 0 : table.accountIds.indexOf(accountId) + 1;
  if (form === 0 && accountId !== null)
    throw new ExportWindowError(at.d, accountId, 0n);
  if (at.d < 0n || at.d >= table.window)
    throw new ExportWindowError(at.d, accountId, table.window);
  return Number(at.d) * formsOf(table) + form;
}

/** The recovery words a viewer derives addresses with: a lookup in the table, which refuses an index past it. */
export function recoveryWordsFromTable(
  table: ExportWordWindow,
  pool: string,
): RecoveryWords {
  return {
    pool: canonicalPool(pool),
    assertReaches: (at) => {
      tableRow(table, at);
    },
    async recoveryWord(at: AddressIndex): Promise<bigint> {
      return table.words[tableRow(table, at)];
    },
  };
}

async function wordTable(
  spending: SpendingKey,
  chainId: bigint,
  pool: string,
  accountIds: readonly bigint[],
  highestUsedAddress: bigint | null,
): Promise<ExportWordWindow> {
  assertDistinctIds(accountIds);
  const window = restoreWindowEnd("address", highestUsedAddress);
  if (window > MAX_EXPORT_WINDOW)
    throw new ExportError(
      "BOUND",
      `the account uses addresses up to ${highestUsedAddress}; an export covers fewer than ${MAX_EXPORT_WINDOW}`,
    );
  const words = spending.recovery(pool);
  const table: bigint[] = [];
  for (let d = 0n; d < window; d++) {
    const at = { chainId, pool: words.pool, d };
    table.push(await words.recoveryWord({ ...at, account: null }));
    for (const accountId of accountIds)
      table.push(await words.recoveryWord({ ...at, account: { accountId } }));
  }
  return { window, accountIds: [...accountIds], words: table };
}

/**
 * The account's full viewing export: its full viewing key, every keystore account it holds (`keystoreAccounts`, from
 * the wallet's restore) and the recovery words of every address a restore of it reaches today
 * (`highestUsedAddress`: the highest address index the chain shows used, null when none).
 */
export async function exportFullViewing(
  spending: SpendingKey,
  params: {
    readonly chainId: bigint;
    readonly pool: string;
    readonly keystoreAccounts: readonly KeystoreAccountClaim[];
    readonly highestUsedAddress: bigint | null;
  },
): Promise<FullViewingExport> {
  return {
    kind: "full",
    chainId: params.chainId,
    pool: canonicalPool(params.pool),
    account: spending.account,
    fvk: spending.fullViewingKey,
    keystoreAccounts: params.keystoreAccounts.map((k) => ({
      keystore: canonicalPool(k.keystore),
      n: k.n,
      accountId: k.accountId,
    })),
    recovery: await wordTable(
      spending,
      params.chainId,
      params.pool,
      params.keystoreAccounts.map((k) => k.accountId),
      params.highestUsedAddress,
    ),
  };
}

/**
 * The account's incoming viewing export from `startLeaf`: payments to the account's addresses below the recovery word
 * window, in the key form and in the form of each keystore account in `accountIds`.
 *
 * The export carries `dk`, so with any one nullifier scalar `w_d` of the account it gives `nk`, and with it the spend
 * status of every note of the account (key-tree.md section 3, known limits). A party that proves for the account sees
 * `w_d`, so the export is refused to a recipient the caller marks as proving. A hash exit publishes `w_d` in its
 * calldata, so once any address of the account takes the hash exit, every holder of this export reads the account's
 * spends: revoke (`planRevocation`) before a hash exit of an account with an incoming export outstanding.
 */
export async function exportIncomingViewing(
  spending: SpendingKey,
  params: {
    readonly chainId: bigint;
    readonly pool: string;
    readonly startLeaf: bigint;
    readonly accountIds: readonly bigint[];
    readonly highestUsedAddress: bigint | null;
    readonly recipient: ExportRecipient;
  },
): Promise<IncomingViewingExport> {
  if (params.recipient.provesForAccount)
    throw new ExportError(
      "RECIPIENT_PROVES",
      "a party that proves for the account sees each spend's nullifier scalar, which with the incoming viewing key's dk gives the account's nk; give it address viewing, transaction or note exports instead",
    );
  if (params.startLeaf < 0n || params.startLeaf >= U64_LIMIT)
    throw new ExportError("FIELD", "start leaf must be a u64");
  return {
    kind: "incoming",
    chainId: params.chainId,
    pool: canonicalPool(params.pool),
    account: spending.account,
    ivk: await incomingViewingKey(spending.fullViewingKey),
    startLeaf: params.startLeaf,
    recovery: await wordTable(
      spending,
      params.chainId,
      params.pool,
      params.accountIds,
      params.highestUsedAddress,
    ),
  };
}

/** The one view scalar an address export carries: `v_d` and `q - v_d` open the same `V_d.x`, and the export writes the
 *  smaller, so each address has exactly one export string. */
export function canonicalViewScalar(vd: bigint): bigint {
  const negated = GRUMPKIN_ORDER - vd;
  return negated < vd ? negated : vd;
}

/** One address's viewing export: its view scalar and the address. Never carries `dk`, which with `v_d` gives the
 *  account's `v`. */
export async function exportAddressViewing(
  ivk: IncomingViewingKey,
  issued: IssuedAddress,
): Promise<AddressViewingExport> {
  const key = await addressViewingKey(ivk, issued);
  return {
    kind: "address",
    key: { address: key.address, vd: canonicalViewScalar(key.vd) },
  };
}

/** One transaction's disclosure: `tau_out` and `tau_int` keyed by `anchor` (its first input's nullifier, or a
 *  settlement party's own) and the payee of each payment output, which the wallet reads from its sent history.
 *  `tau_out` opens every payment of the transaction to a holder who knows its payee's address, named or not; to
 *  disclose fewer payments, give note exports instead. */
export async function exportTransaction(
  fvk: FullViewingKey,
  params: {
    readonly chainId: bigint;
    readonly pool: string;
    readonly anchor: bigint;
    readonly payees: readonly TransactionPayee[];
  },
): Promise<TransactionExport> {
  assertField("anchor", params.anchor, true);
  if (params.payees.length > MAX_EXPORT_PAYEES)
    throw new ExportError(
      "BOUND",
      `${params.payees.length} payees; a transaction export names at most ${MAX_EXPORT_PAYEES}`,
    );
  return {
    kind: "transaction",
    chainId: params.chainId,
    pool: canonicalPool(params.pool),
    anchor: params.anchor,
    secrets: await transactionSecrets(fvk, params.anchor),
    payees: params.payees.map((p) => ({ ...p })),
  };
}

/** One note's disclosure: its content key and leaf index (the ZIP 311 shape). */
export function exportNote(params: {
  readonly chainId: bigint;
  readonly pool: string;
  readonly leafIndex: bigint;
  readonly cek: bigint;
}): NoteExport {
  assertField("content key", params.cek, true);
  return {
    kind: "note",
    chainId: params.chainId,
    pool: canonicalPool(params.pool),
    leafIndex: params.leafIndex,
    cek: params.cek,
  };
}

/** The export's string. */
export async function encodeExport(exp: AuditorExport): Promise<string> {
  const w = new Writer();
  w.uint(BigInt(EXPORT_VERSION), 1, "version");
  switch (exp.kind) {
    case "full":
      writeChainAndPool(w, exp.chainId, exp.pool);
      w.uint(exp.account, U64_BYTES, "account");
      w.point("AK", exp.fvk.AK);
      w.scalar("nk", exp.fvk.nk);
      w.scalar("v", exp.fvk.v);
      w.field("dk", exp.fvk.dk, false);
      w.field("int", exp.fvk.int, false);
      w.field("ovk", exp.fvk.ovk, false);
      if (
        exp.keystoreAccounts.length !== exp.recovery.accountIds.length ||
        exp.keystoreAccounts.some(
          (k, i) => k.accountId !== exp.recovery.accountIds[i],
        )
      )
        throw new ExportError(
          "MISMATCH",
          "the recovery word table's account forms must be the export's keystore accounts, in order",
        );
      writeTable(w, exp.recovery);
      for (const k of exp.keystoreAccounts) {
        w.pool(k.keystore);
        w.uint(k.n, U64_BYTES, "registration number");
      }
      break;
    case "incoming":
      writeChainAndPool(w, exp.chainId, exp.pool);
      w.uint(exp.account, U64_BYTES, "account");
      w.uint(exp.startLeaf, U64_BYTES, "start leaf");
      w.point("AK", exp.ivk.AK);
      w.point("NK", exp.ivk.NK);
      w.scalar("v", exp.ivk.v);
      w.field("dk", exp.ivk.dk, false);
      writeTable(w, exp.recovery);
      break;
    case "address": {
      if (exp.key.vd !== canonicalViewScalar(exp.key.vd))
        throw new ExportError(
          "FIELD",
          "v_d is the larger of the two scalars that open the address; write q - v_d",
        );
      w.scalar("v_d", exp.key.vd);
      const text = new TextEncoder().encode(
        await encodeAddress(exp.key.address),
      );
      w.uint(BigInt(text.length), TEXT_LENGTH_BYTES, "address length");
      w.bytes(text);
      break;
    }
    case "transaction":
      writeChainAndPool(w, exp.chainId, exp.pool);
      w.field("anchor", exp.anchor);
      w.field("tau_out", exp.secrets.out, false);
      w.field("tau_int", exp.secrets.int, false);
      if (exp.payees.length > MAX_EXPORT_PAYEES)
        throw new ExportError(
          "BOUND",
          `${exp.payees.length} payees; at most ${MAX_EXPORT_PAYEES}`,
        );
      w.uint(BigInt(exp.payees.length), COUNT_BYTES, "payee count");
      for (const p of exp.payees) {
        w.uint(p.position, U64_BYTES, "payee position");
        w.field("payee V_d.x", p.payeeViewX);
      }
      break;
    case "note":
      writeChainAndPool(w, exp.chainId, exp.pool);
      w.uint(exp.leafIndex, U64_BYTES, "leaf index");
      w.field("content key", exp.cek);
      break;
    default: {
      const unknown: never = exp;
      throw new ExportError("PREFIX", `unknown export ${String(unknown)}`);
    }
  }
  return encodeBech32m(EXPORT_PREFIX[exp.kind], w.done());
}

function kindOfPrefix(hrp: string): ExportKind {
  const kind = (Object.keys(EXPORT_PREFIX) as ExportKind[]).find(
    (k) => EXPORT_PREFIX[k] === hrp,
  );
  if (kind === undefined)
    throw new ExportError(
      "PREFIX",
      `prefix '${hrp}' is none of ${Object.values(EXPORT_PREFIX).join(", ")}`,
    );
  return kind;
}

/** Parses an export string, refusing anything its encoder would not write. */
export async function decodeExport(text: string): Promise<AuditorExport> {
  if (text !== text.toLowerCase())
    throw new ExportError(
      "ENCODING",
      "an export string is written in lower case",
    );
  let decoded: { hrp: string; payload: Uint8Array };
  try {
    decoded = decodeBech32m(text);
  } catch (err) {
    if (err instanceof Bech32mError)
      throw new ExportError("ENCODING", err.message);
    throw err;
  }
  const kind = kindOfPrefix(decoded.hrp);
  const r = new Reader(decoded.payload);
  const version = r.uint(1, "version");
  if (version !== BigInt(EXPORT_VERSION))
    throw new ExportError(
      "VERSION",
      `version ${version}; this wallet reads version ${EXPORT_VERSION}`,
    );
  let exp: AuditorExport;
  switch (kind) {
    case "full": {
      const { chainId, pool } = readChainAndPool(r);
      const account = r.uint(U64_BYTES, "account");
      const fvk: FullViewingKey = {
        AK: await r.point("AK"),
        nk: r.scalar("nk"),
        v: r.scalar("v"),
        dk: r.field("dk", false),
        int: r.field("int", false),
        ovk: r.field("ovk", false),
      };
      const recovery = readTable(r);
      const keystoreAccounts = recovery.accountIds.map((accountId) => ({
        keystore: r.pool(),
        n: r.uint(U64_BYTES, "registration number"),
        accountId,
      }));
      exp = {
        kind,
        chainId,
        pool,
        account,
        fvk,
        keystoreAccounts,
        recovery,
      };
      break;
    }
    case "incoming": {
      const { chainId, pool } = readChainAndPool(r);
      const account = r.uint(U64_BYTES, "account");
      const startLeaf = r.uint(U64_BYTES, "start leaf");
      const AK = await r.point("AK");
      const NK = await r.point("NK");
      const v = r.scalar("v");
      const dk = r.field("dk", false);
      exp = {
        kind,
        chainId,
        pool,
        account,
        startLeaf,
        ivk: { AK, NK, V: await fixedBase(v), v, dk },
        recovery: readTable(r),
      };
      break;
    }
    case "address": {
      const vd = r.scalar("v_d");
      if (vd !== canonicalViewScalar(vd))
        throw new ExportError(
          "FIELD",
          "v_d is the larger of the two scalars that open the address",
        );
      const length = Number(r.uint(TEXT_LENGTH_BYTES, "address length"));
      const addressText = new TextDecoder().decode(r.take(length, "address"));
      const address = await decodeAddress(addressText);
      if ((await encodeAddress(address)) !== addressText)
        throw new ExportError(
          "MISMATCH",
          "the address is not written as its encoder writes it",
        );
      if ((await fixedBase(vd)).x !== address.viewX)
        throw new ExportError(
          "MISMATCH",
          "the view scalar does not open the address's V_d.x",
        );
      exp = { kind, key: { address, vd } };
      break;
    }
    case "transaction": {
      const { chainId, pool } = readChainAndPool(r);
      const anchor = r.field("anchor");
      const secrets = {
        out: r.field("tau_out", false),
        int: r.field("tau_int", false),
      };
      const count = Number(r.uint(COUNT_BYTES, "payee count"));
      if (count > MAX_EXPORT_PAYEES)
        throw new ExportError(
          "BOUND",
          `${count} payees; at most ${MAX_EXPORT_PAYEES}`,
        );
      const payees = Array.from({ length: count }, () => ({
        position: r.uint(U64_BYTES, "payee position"),
        payeeViewX: r.field("payee V_d.x"),
      }));
      exp = { kind, chainId, pool, anchor, secrets, payees };
      break;
    }
    case "note": {
      const { chainId, pool } = readChainAndPool(r);
      exp = {
        kind,
        chainId,
        pool,
        leafIndex: r.uint(U64_BYTES, "leaf index"),
        cek: r.field("content key"),
      };
      break;
    }
    default: {
      const unknown: never = kind;
      throw new ExportError("PREFIX", `unknown export kind ${String(unknown)}`);
    }
  }
  r.end();
  return exp;
}
