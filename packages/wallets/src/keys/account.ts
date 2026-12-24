import { getAddress } from "ethers";
import {
  type AffinePoint,
  challenge,
  FR_MODULUS,
  GRUMPKIN_ORDER,
  add,
  assertValidKey,
  fixedBase,
} from "../note/grumpkin.js";
import {
  accountNullifierScalar,
  addressHandle,
  recoveryWord,
} from "../note/note.js";
import {
  type PaymentAddress,
  addressOwner,
  addressOwnerTag,
} from "./address.js";
import { modOrder, mulBaseModOrder, xOnlyScalar } from "./curve.js";
import { kdf, KEY_LABELS, poolWord } from "./labels.js";
import { restoreWindowEnd } from "./scan.js";
import {
  recoveryKeyOfRoot,
  WOTS_KEYS_PER_ADDRESS,
  wotsKeyPath,
  wotsKeyRoot,
  wotsPublicKey,
  wotsSign,
} from "./wots.js";

export class KeyTreeError extends Error {
  constructor(message: string) {
    super(`key tree: ${message}`);
    this.name = "KeyTreeError";
  }
}

function nonZero(value: bigint, role: string): bigint {
  if (value === 0n) throw new KeyTreeError(`${role} derived to zero`);
  return value;
}

// A scalar is a key only when it is non-zero modulo the group order: L, 2L, ... 8L are below r and act as zero.
function nonZeroScalar(value: bigint, role: string): bigint {
  if (modOrder(value) === 0n)
    throw new KeyTreeError(`${role} derived to zero modulo the group order`);
  return value;
}

/**
 * Reads every note of the account, sees its spends (holds `nk`) and its sent history (holds `ovk`); cannot sign.
 * Every tier below is a plain object holding exactly its listed fields: nothing that signs (`ask`), registers a
 * keystore account (`acc_secret`) or derives another account.
 */
export interface FullViewingKey {
  readonly AK: AffinePoint;
  readonly nk: bigint;
  readonly v: bigint;
  readonly dk: bigint;
  readonly int: bigint;
  readonly ovk: bigint;
}

/** Finds and opens payments to every address of the account; sees no change, no spends, no sent history. */
export interface IncomingViewingKey {
  readonly AK: AffinePoint;
  readonly NK: AffinePoint;
  readonly V: AffinePoint;
  readonly v: bigint;
  readonly dk: bigint;
}

/** Makes addresses; reads, finds, nullifies and spends nothing. */
export interface AddressGenerationKey {
  readonly AK: AffinePoint;
  readonly NK: AffinePoint;
  readonly V: AffinePoint;
  readonly dk: bigint;
}

/** Opens payments to one address only: its view scalar (reduced mod q) and the address itself. Never
 *  handed out with `dk`, which together with `vd` gives the account's `v`. */
export interface AddressViewingKey {
  readonly address: PaymentAddress;
  readonly vd: bigint;
}

/** What makes an address an account address: the keystore account its handle commits to. Public to guardians. */
export interface KeystoreAccountRef {
  readonly accountId: bigint;
}

export interface AddressTweaks {
  readonly ra: bigint;
  readonly rn: bigint;
  readonly rv: bigint;
}

/**
 * Where an address sits in the account: its chain, its pool deployment, its index `d` and the keystore account it
 * belongs to (null for a key address). Every per-address tweak and blind absorbs all four, so the key form and each
 * account form of one index, one index on two chains and one index on two pools of one chain are unrelated addresses.
 */
export interface AddressIndex {
  readonly chainId: bigint;
  readonly pool: string;
  readonly d: bigint;
  readonly account: KeystoreAccountRef | null;
}

/** An address the wallet issued: its index and, for an account address, the account and the blind its handle opens
 *  with. `ownerTag` is the owner's third word (`R_d` or `W_d`), computed from the wallet's own recovery word. */
export interface IssuedAddress {
  readonly d: bigint;
  readonly address: PaymentAddress;
  readonly owner: bigint;
  readonly ownerTag: bigint;
  readonly account: KeystoreAccountRef | null;
  readonly blind: bigint | null;
}

export function indexOf(issued: IssuedAddress): AddressIndex {
  return {
    chainId: issued.address.chainId,
    pool: issued.address.pool,
    d: issued.d,
    account: issued.account,
  };
}

function indexWords(key: bigint, at: AddressIndex): bigint[] {
  if (at.d < 0n) throw new KeyTreeError(`address index ${at.d} is negative`);
  return [
    key,
    at.chainId,
    poolWord(at.pool),
    at.d,
    at.account?.accountId ?? 0n,
  ];
}

// A word derived for one pool is never handed out under another pool's name.
function assertIndexOnPool(at: AddressIndex, pool: string): void {
  if (poolWord(at.pool) !== poolWord(pool))
    throw new KeyTreeError(
      `address index ${at.d} is on pool ${at.pool}, the recovery words are of pool ${getAddress(pool)}`,
    );
}

export async function addressTweaks(
  dk: bigint,
  at: AddressIndex,
): Promise<AddressTweaks> {
  const words = indexWords(dk, at);
  return {
    ra: nonZeroScalar(await kdf(KEY_LABELS.DIV_AK, words), "ra_d"),
    rn: nonZeroScalar(await kdf(KEY_LABELS.DIV_NK, words), "rn_d"),
    rv: nonZeroScalar(await kdf(KEY_LABELS.DIV_V, words), "rv_d"),
  };
}

/**
 * Where an address's recovery word `R_d` comes from. The spending key derives it from its recovery branch for one
 * pool deployment (`SpendingKey.recovery`); a group's viewing key derives the group's closed word. No viewing or
 * generation tier holds a recovery secret, so a tier that makes addresses is handed the words it needs.
 */
export interface RecoveryWords {
  /** The pool deployment the words belong to, checksummed: every address made from them names it. */
  readonly pool: string;
  recoveryWord(at: AddressIndex): Promise<bigint>;
  /** Throws for an index these words refuse, without deriving a word: a scan asks it at every index it tests, and for
   *  the word only where the chain shows a note. Absent when no index is refused up front. */
  assertReaches?(at: AddressIndex): void;
}

/**
 * The public half of an address's hash-only recovery key on one pool deployment: the WOTS+ public seed, the four
 * one-time public keys, `rk_d` (their keccak root mod p) and `R_d = H_RECOVERY([rk_d, 0])`. All of it is revealed at
 * the address's first hash exit; none of it opens a chain below its top.
 */
export interface RecoveryKey {
  readonly pubSeed: bigint;
  readonly publicKeys: readonly bigint[];
  readonly rk: bigint;
  readonly word: bigint;
}

/**
 * The durable record of the one message each one-time recovery key has signed, injected like the deposit counters'
 * store (PSS or a device store supplies it). `claim` must be durable before it resolves: a second, different digest
 * under one key reveals chain positions a forger can sign with, even when that transaction never mines.
 */
export interface RecoveryKeyUses {
  /** Stores `digest` as the message of key `use` unless one is stored already, and resolves the stored message. */
  claim(use: string, digest: bigint): Promise<bigint>;
}

/** A reference record for tests and single-process wallets; it forgets everything on restart. */
export class InMemoryRecoveryKeyUses implements RecoveryKeyUses {
  readonly #signed = new Map<string, bigint>();

  claim(use: string, digest: bigint): Promise<bigint> {
    const stored = this.#signed.get(use);
    if (stored !== undefined) return Promise.resolve(stored);
    this.#signed.set(use, digest);
    return Promise.resolve(digest);
  }
}

/** One one-time signature by an address's recovery key, with the path that folds its public key to `rk_d`. */
export interface RecoverySignature {
  readonly pubSeed: bigint;
  readonly key: number;
  readonly keyPath: readonly [bigint, bigint];
  readonly words: readonly bigint[];
}

/**
 * A group address's closed recovery word: `rk_d = H_GROUP_RECOVERY([dk_g, chainId, pool, d, 0])` is a hash output
 * that is no signature key, so nobody, members included, opens the hash exit for a group note; anyone holding the
 * group's `dk` rebuilds the owner. Groups have no account form.
 */
export function groupRecoveryWords(
  viewing: {
    readonly dk: bigint;
  },
  pool: string,
): RecoveryWords {
  return {
    pool: getAddress(pool),
    async recoveryWord(at: AddressIndex): Promise<bigint> {
      if (at.account !== null)
        throw new KeyTreeError("a group address has no account form");
      assertIndexOnPool(at, pool);
      const rk = nonZero(
        await kdf(KEY_LABELS.GROUP_RECOVERY, indexWords(viewing.dk, at)),
        "group rk_d",
      );
      return recoveryWord(rk, 0n);
    },
  };
}

export async function addressBlind(
  dk: bigint,
  at: AddressIndex,
): Promise<bigint> {
  return nonZero(
    await kdf(KEY_LABELS.DIV_BLIND, indexWords(dk, at)),
    "blind_d",
  );
}

async function tweak(base: AffinePoint, r: bigint, role: string) {
  assertValidKey(base, "address base key");
  return add(base, await mulBaseModOrder(r, role));
}

/** The points of the address at `at` without its recovery word: what a payment's tag (`V_d.x`) and a self note's
 *  `NK_d.x` are matched against, and all a tier can compute for an index its recovery table does not cover. */
export interface AddressPoints {
  readonly authority: AffinePoint;
  readonly nkX: bigint;
  readonly viewX: bigint;
  /** `H_HANDLE([account_id, blind_d])` of an account form, null for the key form. */
  readonly handle: bigint | null;
  readonly blind: bigint | null;
}

export async function addressPoints(
  gen: AddressGenerationKey,
  at: AddressIndex,
): Promise<AddressPoints> {
  const t = await addressTweaks(gen.dk, at);
  const blind = at.account === null ? null : await addressBlind(gen.dk, at);
  return {
    authority: await tweak(gen.AK, t.ra, "ra_d"),
    nkX: (await tweak(gen.NK, t.rn, "rn_d")).x,
    viewX: (await tweak(gen.V, t.rv, "rv_d")).x,
    handle:
      at.account === null || blind === null
        ? null
        : await addressHandle(at.account.accountId, blind),
    blind,
  };
}

/**
 * Address `d` in form A: `AK_d = AK + ra_d*G`, `NK_d = NK + rn_d*G`, `V_d = V + rv_d*G` with independent tweaks
 * from `dk`, the chain, the pool of `words` and the form, so no point and no difference of points repeats across
 * addresses, forms, chains or pools. An account address adds `handle_d = H_HANDLE([account_id, blind_d])` with its
 * own blind and the owner commits to it instead of `AK_d`. Every address carries its recovery word `R_d` from
 * `words`. Internal to the package: a wallet issues through `issueAddress`, which refuses an index a seed-only
 * restore would not reach.
 */
export async function deriveAddress(
  gen: AddressGenerationKey,
  words: RecoveryWords,
  chainId: bigint,
  d: bigint,
  account?: KeystoreAccountRef,
): Promise<IssuedAddress> {
  const at: AddressIndex = {
    chainId,
    pool: words.pool,
    d,
    account: account ?? null,
  };
  return addressAt(await addressPoints(gen, at), words, at);
}

/** The address at `at` from its points, which `addressPoints` derived for the same index. */
export async function addressAt(
  points: AddressPoints,
  words: RecoveryWords,
  at: AddressIndex,
): Promise<IssuedAddress> {
  assertIndexOnPool(at, words.pool);
  const address: PaymentAddress = {
    chainId: at.chainId,
    authority: points.authority,
    nkX: points.nkX,
    viewX: points.viewX,
    handle: points.handle,
    recovery: await words.recoveryWord(at),
    pool: getAddress(words.pool),
    expiry: null,
    ignoredItems: [],
  };
  return {
    d: at.d,
    address,
    owner: await addressOwner(address),
    ownerTag: await addressOwnerTag(address),
    account: at.account,
    blind: points.blind,
  };
}

/** `AK_d` of the address at `at`: the key a key-owned note there is signed under (`SpendingKey.sign` with `at`). */
export async function addressAuthority(
  key: { readonly AK: AffinePoint; readonly dk: bigint },
  at: AddressIndex,
): Promise<AffinePoint> {
  return tweak(key.AK, (await addressTweaks(key.dk, at)).ra, "ra_d");
}

/** The nullifier scalar a spend of a note at `at` proves: `nk + rn_d mod q` (`accountNullifierScalar`, the one witness
 *  rule for both owner kinds). */
export async function addressNullifierScalar(
  fvk: FullViewingKey,
  at: AddressIndex,
): Promise<bigint> {
  const { rn } = await addressTweaks(fvk.dk, at);
  return accountNullifierScalar(fvk.nk, rn);
}

/** `v_d` of the address at `at`, reduced mod q: what unwraps a payment's CEK under its tag. */
export async function addressViewScalar(
  ivk: { readonly v: bigint; readonly dk: bigint },
  at: AddressIndex,
): Promise<bigint> {
  const { rv } = await addressTweaks(ivk.dk, at);
  return xOnlyScalar(ivk.v + rv, "v_d");
}

/** What a wallet has issued on one pool, as far as its own state shows. */
export interface IssuedWindow {
  /** The highest address index with a note on chain, null when none: `issueAddress` hands out nothing at or past
   *  the restore window that follows it. */
  readonly highestUsedAddress: bigint | null;
  /** The keystore accounts whose address forms the wallet issues. */
  readonly accounts: readonly KeystoreAccountRef[];
}

/**
 * The wallet's own address that carries the discovery tag `viewX` on `pool`, or null when it issued none: every index
 * below the restore window's end, in the key form and in each listed account form. An address carries no index, so
 * this is a scan: one keyed hash and one fixed-base multiplication per form.
 */
export async function issuedAddressWithTag(
  ivk: { readonly v: bigint; readonly dk: bigint },
  pool: { readonly chainId: bigint; readonly pool: string },
  viewX: bigint,
  issued: IssuedWindow,
): Promise<AddressIndex | null> {
  const end = restoreWindowEnd("address", issued.highestUsedAddress);
  for (let d = 0n; d < end; d++)
    for (const account of [null, ...issued.accounts]) {
      const at: AddressIndex = {
        chainId: pool.chainId,
        pool: pool.pool,
        d,
        account,
      };
      const rv = nonZeroScalar(
        await kdf(KEY_LABELS.DIV_V, indexWords(ivk.dk, at)),
        "rv_d",
      );
      if ((await mulBaseModOrder(ivk.v + rv, "v_d")).x === viewX) return at;
    }
  return null;
}

export async function addressViewingKey(
  ivk: IncomingViewingKey,
  issued: IssuedAddress,
): Promise<AddressViewingKey> {
  const vd = await addressViewScalar(ivk, indexOf(issued));
  if ((await fixedBase(vd)).x !== issued.address.viewX)
    throw new KeyTreeError(
      `address ${issued.d} was not issued by this incoming viewing key`,
    );
  return { address: issued.address, vd };
}

export async function incomingViewingKey(
  fvk: FullViewingKey,
): Promise<IncomingViewingKey> {
  return {
    AK: fvk.AK,
    NK: await fixedBase(fvk.nk),
    V: await fixedBase(fvk.v),
    v: fvk.v,
    dk: fvk.dk,
  };
}

export function addressGenerationKey(
  ivk: IncomingViewingKey,
): AddressGenerationKey {
  return { AK: ivk.AK, NK: ivk.NK, V: ivk.V, dk: ivk.dk };
}

/**
 * Janus check: a payment found under an address's tag is a payment to that address only if its decrypted owner is
 * the address's owner, computed with the wallet's own recovery word. A mismatch is a payer crossing one address's tag
 * with another's owner, or planting its own owner tag; the wallet holds such a note apart, never counts or spends it
 * (it never takes an owner tag from a note, a memo or a payer), and never acknowledges it.
 */
export class AddressMismatchError extends Error {
  constructor(d: bigint) {
    super(
      `note found under address ${d} carries another owner; hold it apart and do not acknowledge it`,
    );
    this.name = "AddressMismatchError";
  }
}

export function assertNoteMatchesAddress(
  issued: IssuedAddress,
  decryptedOwner: bigint,
): void {
  if (decryptedOwner !== issued.owner) throw new AddressMismatchError(issued.d);
}

export interface SpendSignature {
  readonly AK: AffinePoint;
  readonly R: AffinePoint;
  readonly z: bigint;
}

const MAX_SIGN_ATTEMPTS = 64n;

function freshAuxRand(): bigint {
  const bytes = new Uint8Array(64);
  globalThis.crypto.getRandomValues(bytes);
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v % FR_MODULUS;
}

async function deriveFullViewingKey(
  accountRoot: bigint,
  AK: AffinePoint,
): Promise<FullViewingKey> {
  return {
    AK,
    nk: nonZeroScalar(await kdf(KEY_LABELS.NK, [accountRoot]), "nk"),
    v: nonZeroScalar(await kdf(KEY_LABELS.IVK, [accountRoot]), "v"),
    dk: await kdf(KEY_LABELS.DK, [accountRoot]),
    int: await kdf(KEY_LABELS.INT, [accountRoot]),
    ovk: await kdf(KEY_LABELS.OVK, [accountRoot]),
  };
}

/**
 * The spending key of one account: the only object that signs, and the only one that derives a keystore account's
 * `acc_secret`. Its secrets sit in `#private` fields, so spreading, `Object.keys`, `structuredClone` and JSON never
 * reach them.
 */
export class SpendingKey {
  #accountRoot: bigint;
  #ask: bigint;
  #recoveryRoot: bigint;
  readonly #recoveryKeys = new Map<string, Promise<RecoveryKey>>();
  readonly account: bigint;
  readonly fullViewingKey: FullViewingKey;

  private constructor(
    account: bigint,
    accountRoot: bigint,
    ask: bigint,
    recoveryRoot: bigint,
    fvk: FullViewingKey,
  ) {
    this.account = account;
    this.#accountRoot = accountRoot;
    this.#ask = ask;
    this.#recoveryRoot = recoveryRoot;
    this.fullViewingKey = fvk;
  }

  /** Account `k` of the root secret: `account_k = H_ACCOUNT([sk_root, k])`, each key a keyed hash below it. */
  static async derive(skRoot: bigint, account: bigint): Promise<SpendingKey> {
    const root = await kdf(KEY_LABELS.ACCOUNT, [skRoot, account]);
    const ask = nonZeroScalar(await kdf(KEY_LABELS.ASK, [root]), "ask");
    const recoveryRoot = await kdf(KEY_LABELS.RECOVERY_ROOT, [root]);
    const fvk = await deriveFullViewingKey(root, await fixedBase(ask));
    return new SpendingKey(account, root, ask, recoveryRoot, fvk);
  }

  /**
   * The WOTS+ secret seed of the address at `at` on pool `pool`:
   * `rs_d = H_DIV_RECOVERY([rs_root, chainId, pool, d, accountId])`, from the recovery root beside `ask`. The key form
   * and each account form of one index, one index on two chains and one index on two deployments of one chain get
   * unrelated seeds, so no one-time key ever signs for two payout domains. Hashes only: no curve value derives from
   * it, so a discrete log on the key curve does not reach it.
   */
  async #recoverySeed(pool: string, at: AddressIndex): Promise<bigint> {
    assertIndexOnPool(at, pool);
    return nonZero(
      await kdf(KEY_LABELS.DIV_RECOVERY, indexWords(this.#recoveryRoot, at)),
      "rs_d",
    );
  }

  /**
   * The recovery key of the address at `at` on pool `pool`: the WOTS+ public seed `H_RECOVERY_SEED([rs_d])`, the four
   * one-time public keys under it, `rk_d` = their key root mod p and `R_d = H_RECOVERY([rk_d, 0])`. Only the spending
   * key holds the recovery root, so no viewing tier can open an address's hash exit.
   */
  async recoveryKey(pool: string, at: AddressIndex): Promise<RecoveryKey> {
    const id = `${getAddress(pool)}:${at.chainId}:${at.d}:${at.account?.accountId ?? "key"}`;
    let key = this.#recoveryKeys.get(id);
    if (key === undefined) {
      key = this.#deriveRecoveryKey(pool, at);
      this.#recoveryKeys.set(id, key);
      key.catch(() => this.#recoveryKeys.delete(id));
    }
    return key;
  }

  async #deriveRecoveryKey(
    pool: string,
    at: AddressIndex,
  ): Promise<RecoveryKey> {
    const rs = await this.#recoverySeed(pool, at);
    const pubSeed = nonZero(
      await kdf(KEY_LABELS.RECOVERY_SEED, [rs]),
      "recovery public seed",
    );
    const publicKeys = Array.from({ length: WOTS_KEYS_PER_ADDRESS }, (_, j) =>
      wotsPublicKey(rs, pubSeed, j),
    );
    const rk = nonZero(recoveryKeyOfRoot(wotsKeyRoot(publicKeys)), "rk_d");
    return { pubSeed, publicKeys, rk, word: await recoveryWord(rk, 0n) };
  }

  /** The recovery words of every address on one pool deployment, as `deriveAddress` takes them. */
  recovery(pool: string): RecoveryWords {
    return {
      pool: getAddress(pool),
      recoveryWord: async (at) => (await this.recoveryKey(pool, at)).word,
    };
  }

  /**
   * Signs `digest` with one-time key `key` of the address at `at` on pool `pool`. Each key signs one message in its
   * life (the exit records which keys an address used and refuses a lower one): `uses` records the message first and
   * refuses a different one under the same key, while the same message signs again after a lost transaction.
   */
  async signRecovery(
    pool: string,
    at: AddressIndex,
    key: number,
    digest: bigint,
    uses: RecoveryKeyUses,
  ): Promise<RecoverySignature> {
    const rs = await this.#recoverySeed(pool, at);
    const { pubSeed, publicKeys } = await this.recoveryKey(pool, at);
    const keyPath = wotsKeyPath(publicKeys, key);
    const use = `${getAddress(pool)}:${at.chainId}:${at.d}:${at.account?.accountId ?? "key"}:${key}`;
    const signed = await uses.claim(use, digest);
    if (signed !== digest)
      throw new KeyTreeError(
        `one-time recovery key ${key} of address ${at.d} on pool ${getAddress(pool)} already signed another message; sign with the next unused key`,
      );
    return {
      pubSeed,
      key,
      keyPath,
      words: wotsSign(rs, pubSeed, key, digest),
    };
  }

  /**
   * A keystore account's secret, fresh per chain, keystore deployment and registration number `n`, so a slot
   * taken by someone else is answered by `n + 1` and no secret repeats across chains. Outside every viewing tier:
   * whoever holds it with a slot and the live key spends account-owned notes.
   */
  async keystoreSecret(
    chainId: bigint,
    keystore: string,
    n: bigint,
  ): Promise<bigint> {
    return nonZero(
      await kdf(KEY_LABELS.KEYSTORE_SECRET, [
        this.#accountRoot,
        chainId,
        BigInt(getAddress(keystore)),
        n,
      ]),
      "acc_secret",
    );
  }

  /**
   * Signs `message` under `AK_d` of the address at `at`, or under the account's base `AK` when `at` is omitted (the key
   * an account registers in its keystore leaf). The signer derives `AK_d` itself from the index, never takes a public
   * key from its caller, so no caller can pair one nonce with two challenge keys (the double-public-key oracle of
   * MystenLabs/ed25519-unsafe-libs). The nonce is hedged as in BIP 340: it absorbs the secret, `AK_d`, the message
   * and fresh randomness.
   */
  async sign(
    message: bigint,
    options: { at?: AddressIndex; auxRand?: bigint } = {},
  ): Promise<SpendSignature> {
    if (message < 0n || message >= FR_MODULUS)
      throw new KeyTreeError("signed message must be an element of Fr");
    const askD =
      options.at === undefined
        ? modOrder(this.#ask)
        : modOrder(
            this.#ask +
              (await addressTweaks(this.fullViewingKey.dk, options.at)).ra,
          );
    const AK = await mulBaseModOrder(askD, "ask_d");
    const auxRand = options.auxRand ?? freshAuxRand();
    for (let attempt = 0n; attempt < MAX_SIGN_ATTEMPTS; attempt++) {
      const nonce = nonZeroScalar(
        await kdf(KEY_LABELS.SIGN_NONCE, [
          askD,
          AK.x,
          AK.y,
          message,
          auxRand,
          attempt,
        ]),
        "signing nonce",
      );
      const R = await fixedBase(nonce);
      const e = await challenge(R, AK, message);
      const z = (nonce + e * askD) % GRUMPKIN_ORDER;
      if (z !== 0n) return { AK, R, z };
    }
    throw new KeyTreeError(
      `no non-zero response in ${MAX_SIGN_ATTEMPTS} attempts`,
    );
  }

  toJSON(): never {
    throw new KeyTreeError("refusing to serialise a spending key");
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return `SpendingKey(account ${this.account}) <redacted>`;
  }
}

/** FROST signing under address `d`: the quorum answers for the group key with the challenge over `AK_d`, and the
 *  aggregator adds `e * ra_d` (the BIP 341 tweak applied to RFC 9591 FROST). Safe only with RFC 9591 round-one
 *  nonces, committed before the challenge exists and used once; a single-key signer uses `SpendingKey.sign`. Null
 *  when the response is zero modulo the group order, which the circuit refuses: sign again. Refuses a zero
 *  tweak: the quorum never answers for the raw group key, which has no address viewing or nullifier key of its own,
 *  so no payment request, posting or spend is ever authorised under it and no public payer is led to pay it. */
export function tweakResponse(z: bigint, e: bigint, ra: bigint): bigint | null {
  if (modOrder(ra) === 0n)
    throw new KeyTreeError(
      "refusing to sign for the raw group key: sign under an issued address's AK_d",
    );
  const zd = modOrder(z + e * ra);
  return zd !== 0n ? zd : null;
}

const FIELD_BYTES = 32;
const TOP_BYTE_MASK = 0x7f;
const MAX_SAMPLE_ATTEMPTS = 64;

function sampleBelowP(what: string): bigint {
  for (let attempt = 0; attempt < MAX_SAMPLE_ATTEMPTS; attempt++) {
    const bytes = globalThis.crypto.getRandomValues(
      new Uint8Array(FIELD_BYTES),
    );
    bytes[0] &= TOP_BYTE_MASK;
    let candidate = 0n;
    for (const b of bytes) candidate = (candidate << 8n) | BigInt(b);
    if (candidate !== 0n && candidate < FR_MODULUS) return candidate;
  }
  throw new KeyTreeError(
    `no ${what} below r in ${MAX_SAMPLE_ATTEMPTS} draws; the random source is broken`,
  );
}

/** A fresh uniform group secret below r, by rejection sampling. Each group, and each re-key after a member leaves,
 *  starts from one drawn by a member who stays; it never derives from anyone's seed. */
export function newGroupSecret(): bigint {
  return sampleBelowP("group secret");
}

/** A fresh uniform id in [1, p) for a payment request or an invoice. Drawn by the signer, never chosen by its caller:
 *  ids that count up would let two payers who compare them link two addresses to one payee. */
export function newRequestId(): bigint {
  return sampleBelowP("request id");
}

/**
 * A payee nobody holds, for a zero fee: three fresh random points and a fresh random recovery word, so its tag is
 * seen once and no key opens or spends a note sent to it. A swap side without a solver names one, since a side always
 * publishes its fee's tag; any value paid to it is lost.
 */
export async function throwawayPayee(
  chainId: bigint,
  pool: string,
): Promise<PaymentAddress> {
  poolWord(pool);
  const point = (role: string) =>
    mulBaseModOrder(nonZeroScalar(sampleBelowP(role), role), role);
  return {
    chainId,
    authority: await point("throwaway authority"),
    nkX: (await point("throwaway nullifier key")).x,
    viewX: (await point("throwaway view key")).x,
    handle: null,
    recovery: sampleBelowP("throwaway recovery word"),
    pool: getAddress(pool),
    expiry: null,
    ignoredItems: [],
  };
}

/** A fresh uniform salt in [1, p) for a swap order. Drawn by the wallet, never chosen by its caller: a small or reused
 *  salt lets anyone find the order's assets and amounts by trying them against its two published legs. */
export function newSwapSalt(): bigint {
  return sampleBelowP("swap salt");
}

/** A group's viewing secrets: keyed by the group's fresh random secret and bound to its key `gpk`, never derived from
 *  a member's seed, so no personal viewing key opens a group. */
export async function deriveGroupViewing(
  groupSecret: bigint,
  gpk: AffinePoint,
): Promise<FullViewingKey> {
  const root = await kdf(KEY_LABELS.GROUP_ACCOUNT, [
    nonZero(groupSecret, "group secret"),
    gpk.x,
    gpk.y,
  ]);
  return deriveFullViewingKey(root, gpk);
}
