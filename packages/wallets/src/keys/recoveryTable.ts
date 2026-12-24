/**
 * Recovery-word tables for the viewing and address-generation tiers. No public value derives an address's recovery
 * word `R_d`, and no tier holds a recovery secret, so the spending wallet computes the words a tier's scope needs and
 * hands them over as a table: an address-generation tier gets the indexes it may issue (from the first unused index
 * to one scan gap ahead), a viewing tier every index a seed-only restore reaches (every issued index plus one gap). A
 * word is a hash of the address's public recovery key, already printed in the address, so a table holds no secret and
 * gives no tier the hash door. An index outside the table has no word: deriving its address refuses with
 * `RecoveryWordMissingError`, and a restore holds a note found there apart as unconfirmed, never counted.
 *
 * A tier cannot recompute a word, so a table carries a tag: a keyed chain of Poseidon2 calls over its pool, scope and
 * words under the account's `dk`, which the spending wallet and both tiers hold and a channel or store carrying the
 * table does not. A tier imports a table only through `fromJSON` with its own key, which refuses a table whose tag
 * does not match, so a substituted word never reaches an owner check.
 */
import { getAddress, getBytes, toBeHex } from "ethers";
import { FR_MODULUS } from "../note/grumpkin.js";
import {
  type AddressIndex,
  KeyTreeError,
  type RecoveryWords,
  type SpendingKey,
} from "./account.js";
import { constantTimeEqual } from "./constantTime.js";
import { kdf, KEY_LABELS, poolWord } from "./labels.js";
import { restoreWindowEnd } from "./scan.js";

export class RecoveryWordMissingError extends KeyTreeError {
  constructor(
    readonly at: AddressIndex,
    pool: string,
  ) {
    super(
      `no recovery word for address ${at.d} (${at.account === null ? "key form" : `account 0x${at.account.accountId.toString(16)}`}) on chain ${at.chainId}, pool ${pool}: the tier's table does not cover it; ask the spending wallet for a refilled table`,
    );
    this.name = "RecoveryWordMissingError";
  }
}

/** The address forms a table covers on one chain: indexes `[from, end)`, each in its key form and in the form of
 *  every keystore account listed. */
export interface RecoveryTableScope {
  readonly chainId: bigint;
  readonly from: bigint;
  readonly end: bigint;
  readonly accounts: readonly bigint[];
}

/** The key a table is tagged under: the account's `dk` (a generation key, an incoming or a full viewing key). */
export interface RecoveryTableKey {
  readonly dk: bigint;
}

/** A table whose tag is missing or is not the tag of its contents under the importing tier's key. */
export class RecoveryTableAuthError extends KeyTreeError {
  constructor(message: string) {
    super(`recovery table: ${message}`);
    this.name = "RecoveryTableAuthError";
  }
}

export interface RecoveryTableEntry {
  readonly d: bigint;
  /** Null for the key form. */
  readonly accountId: bigint | null;
  readonly word: bigint;
}

/** Most entries one table carries: the address gap times a generous account count, so a corrupt export cannot make a
 *  tier allocate without bound. */
export const MAX_RECOVERY_TABLE_ENTRIES = 4096;

const formId = (d: bigint, accountId: bigint | null) =>
  `${d}:${accountId ?? "key"}`;

const hex = (v: bigint) => `0x${v.toString(16)}`;

function word(value: unknown, where: string): bigint {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]+$/.test(value))
    throw new KeyTreeError(`recovery table ${where} is not a hex word`);
  return BigInt(value);
}

/** The scope's form count, refused past the bound before any word is derived or read. */
function formCount(scope: RecoveryTableScope): bigint {
  if (scope.from < 0n || scope.end < scope.from)
    throw new KeyTreeError(
      `recovery table range [${scope.from}, ${scope.end}) is not a range of address indexes`,
    );
  if (new Set(scope.accounts).size !== scope.accounts.length)
    throw new KeyTreeError("recovery table names an account twice");
  for (const a of scope.accounts)
    if (a <= 0n || a >= FR_MODULUS)
      throw new KeyTreeError(
        `recovery table account 0x${a.toString(16)} is not a non-zero field element`,
      );
  if (scope.chainId <= 0n || scope.end >= FR_MODULUS)
    throw new KeyTreeError(
      `recovery table chain ${scope.chainId} or range end ${scope.end} is out of range`,
    );
  const forms = (scope.end - scope.from) * BigInt(1 + scope.accounts.length);
  if (forms > BigInt(MAX_RECOVERY_TABLE_ENTRIES))
    throw new KeyTreeError(
      `recovery table covers ${forms} forms, more than ${MAX_RECOVERY_TABLE_ENTRIES}; split the scope into tables of at most that many`,
    );
  return forms;
}

/** The table's tag: a head over pool and scope, then one step per account and per word in `entries()` order, each a
 *  PRF call keyed by `dk`. The head fixes the counts, so no two tables absorb the same sequence. */
async function tableTag(
  key: RecoveryTableKey,
  pool: string,
  scope: RecoveryTableScope,
  entries: readonly RecoveryTableEntry[],
): Promise<bigint> {
  let acc = await kdf(KEY_LABELS.RECOVERY_TABLE_HEAD, [
    key.dk,
    scope.chainId,
    BigInt(pool),
    scope.from,
    scope.end,
    BigInt(scope.accounts.length),
  ]);
  for (const a of scope.accounts)
    acc = await kdf(KEY_LABELS.RECOVERY_TABLE_STEP, [key.dk, acc, a]);
  for (const e of entries)
    acc = await kdf(KEY_LABELS.RECOVERY_TABLE_STEP, [key.dk, acc, e.word]);
  return acc;
}

const tagBytes = (v: bigint) => getBytes(toBeHex(v, 32));

export class RecoveryWordTable implements RecoveryWords {
  readonly pool: string;
  readonly scope: RecoveryTableScope;
  /** The tag over pool, scope and words under the issuing account's `dk`. */
  readonly tag: bigint;
  readonly #words: ReadonlyMap<string, bigint>;

  private constructor(
    pool: string,
    scope: RecoveryTableScope,
    words: ReadonlyMap<string, bigint>,
    tag: bigint,
  ) {
    this.pool = pool;
    this.scope = scope;
    this.#words = words;
    this.tag = tag;
  }

  /** Computes the words of every form in `scope` from `source` (the spending key's words for one pool) and tags
   *  them under `key`. */
  static async of(
    source: RecoveryWords,
    scope: RecoveryTableScope,
    key: RecoveryTableKey,
  ): Promise<RecoveryWordTable> {
    formCount(scope);
    const entries: RecoveryTableEntry[] = [];
    for (let d = scope.from; d < scope.end; d++)
      for (const accountId of [null, ...scope.accounts])
        entries.push({
          d,
          accountId,
          word: await source.recoveryWord({
            chainId: scope.chainId,
            pool: source.pool,
            d,
            account: accountId === null ? null : { accountId },
          }),
        });
    return RecoveryWordTable.fromEntries(source.pool, scope, entries, key);
  }

  /** A table from its entries, tagged under `key`: exactly one word for each form of `scope`, each a non-zero field
   *  element. The issuer's constructor; a tier imports through `fromJSON`. */
  static async fromEntries(
    pool: string,
    scope: RecoveryTableScope,
    entries: readonly RecoveryTableEntry[],
    key: RecoveryTableKey,
  ): Promise<RecoveryWordTable> {
    const checked = RecoveryWordTable.#checked(pool, scope, entries);
    return new RecoveryWordTable(
      checked.pool,
      checked.scope,
      checked.words,
      await tableTag(key, checked.pool, checked.scope, checked.entries),
    );
  }

  static #checked(
    pool: string,
    scope: RecoveryTableScope,
    entries: readonly RecoveryTableEntry[],
  ): {
    pool: string;
    scope: RecoveryTableScope;
    words: Map<string, bigint>;
    entries: RecoveryTableEntry[];
  } {
    const forms = formCount(scope);
    if (BigInt(entries.length) !== forms)
      throw new KeyTreeError(
        `recovery table carries ${entries.length} words for ${forms} forms`,
      );
    const words = new Map<string, bigint>();
    for (const e of entries) {
      if (
        e.d < scope.from ||
        e.d >= scope.end ||
        (e.accountId !== null && !scope.accounts.includes(e.accountId))
      )
        throw new KeyTreeError(
          `recovery table entry for address ${e.d} is outside its scope`,
        );
      if (e.word === 0n)
        throw new KeyTreeError(
          `recovery table entry for address ${e.d} is zero`,
        );
      if (e.word >= FR_MODULUS)
        throw new KeyTreeError(
          `recovery table entry for address ${e.d} is not a field element`,
        );
      const id = formId(e.d, e.accountId);
      if (words.has(id))
        throw new KeyTreeError(
          `recovery table carries address ${e.d} twice in one form`,
        );
      words.set(id, e.word);
    }
    const copy = { ...scope, accounts: [...scope.accounts] };
    const ordered: RecoveryTableEntry[] = [];
    for (let d = copy.from; d < copy.end; d++)
      for (const accountId of [null, ...copy.accounts]) {
        const w = words.get(formId(d, accountId));
        if (w !== undefined) ordered.push({ d, accountId, word: w });
      }
    return { pool: getAddress(pool), scope: copy, words, entries: ordered };
  }

  #onDeployment(at: AddressIndex): boolean {
    return (
      at.chainId === this.scope.chainId &&
      poolWord(at.pool) === poolWord(this.pool)
    );
  }

  covers(at: AddressIndex): boolean {
    return (
      this.#onDeployment(at) &&
      this.#words.has(formId(at.d, at.account?.accountId ?? null))
    );
  }

  recoveryWord(at: AddressIndex): Promise<bigint> {
    const w = this.#onDeployment(at)
      ? this.#words.get(formId(at.d, at.account?.accountId ?? null))
      : undefined;
    if (w === undefined)
      return Promise.reject(new RecoveryWordMissingError(at, this.pool));
    return Promise.resolve(w);
  }

  entries(): RecoveryTableEntry[] {
    const out: RecoveryTableEntry[] = [];
    for (let d = this.scope.from; d < this.scope.end; d++)
      for (const accountId of [null, ...this.scope.accounts]) {
        const w = this.#words.get(formId(d, accountId));
        if (w !== undefined) out.push({ d, accountId, word: w });
      }
    return out;
  }

  /** The export a tier is handed: public words only, and their tag. */
  toJSON(): {
    pool: string;
    chainId: string;
    from: string;
    end: string;
    accounts: string[];
    words: { d: string; accountId: string | null; word: string }[];
    tag: string;
  } {
    return {
      pool: this.pool,
      chainId: hex(this.scope.chainId),
      from: hex(this.scope.from),
      end: hex(this.scope.end),
      accounts: this.scope.accounts.map(hex),
      words: this.entries().map((e) => ({
        d: hex(e.d),
        accountId: e.accountId === null ? null : hex(e.accountId),
        word: hex(e.word),
      })),
      tag: hex(this.tag),
    };
  }

  /** Imports a table a tier was handed, refusing it unless its tag is the tag of its contents under `key`. */
  static async fromJSON(
    text: string,
    key: RecoveryTableKey,
  ): Promise<RecoveryWordTable> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new KeyTreeError("recovery table is not JSON");
    }
    if (parsed === null || typeof parsed !== "object")
      throw new KeyTreeError("recovery table is not an object");
    const t = parsed as Record<string, unknown>;
    if (typeof t.pool !== "string")
      throw new KeyTreeError("recovery table names no pool");
    if (!Array.isArray(t.accounts) || !Array.isArray(t.words))
      throw new KeyTreeError("recovery table lists no accounts or words");
    const scope: RecoveryTableScope = {
      chainId: word(t.chainId, "chainId"),
      from: word(t.from, "from"),
      end: word(t.end, "end"),
      accounts: t.accounts.map((a, i) => word(a, `account ${i}`)),
    };
    const entries = t.words.map((e: unknown, i): RecoveryTableEntry => {
      if (e === null || typeof e !== "object")
        throw new KeyTreeError(`recovery table word ${i} is not an object`);
      const r = e as Record<string, unknown>;
      return {
        d: word(r.d, `word ${i} d`),
        accountId:
          r.accountId === null ? null : word(r.accountId, `word ${i} account`),
        word: word(r.word, `word ${i}`),
      };
    });
    let pool: string;
    try {
      pool = getAddress(t.pool);
    } catch {
      throw new KeyTreeError(`recovery table pool ${t.pool} is not an address`);
    }
    if (t.tag === undefined)
      throw new RecoveryTableAuthError(
        "carries no tag; ask the spending wallet for a tagged export",
      );
    const claimed = word(t.tag, "tag");
    if (claimed >= 1n << 256n)
      throw new RecoveryTableAuthError("tag is wider than 32 bytes");
    const checked = RecoveryWordTable.#checked(pool, scope, entries);
    const tag = await tableTag(
      key,
      checked.pool,
      checked.scope,
      checked.entries,
    );
    if (!constantTimeEqual(tagBytes(tag), tagBytes(claimed)))
      throw new RecoveryTableAuthError(
        `the tag does not match its words under this tier's key (pool ${checked.pool}, chain ${checked.scope.chainId}, addresses [${checked.scope.from}, ${checked.scope.end})): the table was altered or issued for another account`,
      );
    return new RecoveryWordTable(
      checked.pool,
      checked.scope,
      checked.words,
      tag,
    );
  }
}

/** A viewing tier's table: every index a seed-only restore reaches past `highestUsed` (the highest address index with
 *  a landed note, null: none), in the key form and each listed account's form. */
export function viewingRecoveryTable(
  spending: SpendingKey,
  pool: string,
  chainId: bigint,
  highestUsed: bigint | null,
  accounts: readonly bigint[],
): Promise<RecoveryWordTable> {
  return RecoveryWordTable.of(
    spending.recovery(pool),
    {
      chainId,
      from: 0n,
      end: restoreWindowEnd("address", highestUsed),
      accounts,
    },
    spending.fullViewingKey,
  );
}

/** An address-generation tier's table: the indexes it may issue, from the first unused one to one scan gap ahead.
 *  Refilled with a new table as addresses land. */
export function generationRecoveryTable(
  spending: SpendingKey,
  pool: string,
  chainId: bigint,
  highestUsed: bigint | null,
  accounts: readonly bigint[],
): Promise<RecoveryWordTable> {
  return RecoveryWordTable.of(
    spending.recovery(pool),
    {
      chainId,
      from: (highestUsed ?? -1n) + 1n,
      end: restoreWindowEnd("address", highestUsed),
      accounts,
    },
    spending.fullViewingKey,
  );
}
