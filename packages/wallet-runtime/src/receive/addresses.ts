import type { Point } from "@zk-kit/baby-jubjub";
import {
  PersistentEphemeralCounterStore,
  encodeHisokaAddress,
  encodeHisokaPublicAddress,
  isEvenY,
  publicKey,
  ratchetCounter,
  type CounterPersistence,
  type CounterSnapshot,
  type EphemeralCounterStore,
  type IDarkAccount,
} from "@hisoka/wallets";
import type { ParsedStatePayload } from "@hisoka/pss-client";
import { PUBLIC_MEMO_INDEX_WINDOW } from "../config.js";
import { DISCOVERY_LOOKAHEAD } from "../discovery/sync.js";
import { WalletRuntimeError, describeCause } from "../errors.js";
import type { CounterPayloadPort } from "../pss/counterStore.js";

/** Counter scope of the private (`hiso_`) receiving family, held in `incomingIssueHighwater`. */
export const INCOMING_ADDRESS_SCOPE = "incoming";
/** Counter scope of the public (`hisopub_`) receiving family, held in `publicIssueHighwater`. */
export const PUBLIC_ADDRESS_SCOPE = "public";

type AddressScope = typeof INCOMING_ADDRESS_SCOPE | typeof PUBLIC_ADDRESS_SCOPE;
type CounterField = "incomingIssueHighwater" | "publicIssueHighwater";

const FIELD: Readonly<Record<AddressScope, CounterField>> = {
  [INCOMING_ADDRESS_SCOPE]: "incomingIssueHighwater",
  [PUBLIC_ADDRESS_SCOPE]: "publicIssueHighwater",
};

/** Bounds the odd-y skip loop; each private index is even-y with probability about 1/2. */
const MAX_INCOMING_RESERVATIONS = 256;

function fieldOf(scope: string): CounterField {
  const field = FIELD[scope as AddressScope] as CounterField | undefined;
  if (field === undefined) {
    throw new WalletRuntimeError(
      "ADDRESS_ISSUE_FAILED",
      `no PSS address counter for scope ${scope}; the scopes are ${INCOMING_ADDRESS_SCOPE} and ${PUBLIC_ADDRESS_SCOPE}`,
      { scope },
    );
  }
  return field;
}

function withCounter(
  payload: ParsedStatePayload,
  field: CounterField,
  next: number,
): ParsedStatePayload {
  return { known: { ...payload.known, [field]: next }, extra: payload.extra };
}

/** Binds the two receiving-address counters to the fields the PSS state payload already carries. */
export function pssAddressCounterPersistence(
  port: CounterPayloadPort,
): CounterPersistence {
  return {
    read: (): CounterSnapshot => {
      const known = port.current().known;
      return {
        [INCOMING_ADDRESS_SCOPE]: known.incomingIssueHighwater,
        [PUBLIC_ADDRESS_SCOPE]: known.publicIssueHighwater,
      };
    },
    reserve: (scope, span) => {
      const field = fieldOf(scope);
      return port.mutateAsWriterDurably((payload) => {
        const base = payload.known[field];
        const next = base + span;
        if (!Number.isSafeInteger(next)) {
          throw new WalletRuntimeError(
            "ADDRESS_ISSUE_FAILED",
            `address counter ${field} at ${base} plus span ${span} exceeds the safe integer range`,
            { scope, base: String(base), span: String(span) },
          );
        }
        return { payload: withCounter(payload, field, next), value: base };
      });
    },
  };
}

function checkedIndex(
  scope: AddressScope,
  highest: number | undefined,
): number | undefined {
  if (highest === undefined) return undefined;
  if (!Number.isSafeInteger(highest) || highest < 0) {
    throw new WalletRuntimeError(
      "ADDRESS_ISSUE_FAILED",
      `discovered ${scope} index ${highest} is not a non-negative integer`,
      { scope, highest: String(highest) },
    );
  }
  return highest;
}

export interface IssuedPaymentAddress {
  /** The `hiso_` string to hand to exactly one counterparty. */
  readonly address: string;
  readonly index: number;
  readonly inPub: Point<bigint>;
}

export interface IssuedPublicAddress {
  /** The `hisopub_` string for exactly one public transfer or swap round trip. */
  readonly address: string;
  readonly index: number;
  readonly ownerPub: Point<bigint>;
}

/** Highest index of each receiving family that discovery found in use on chain. */
export interface DiscoveredIndices {
  readonly incoming?: number;
  readonly public?: number;
}

/**
 * Hands out receiving addresses from durable PSS counters, a fresh one on every call.
 *
 * A payment's discovery tag is the payee address key's x, so every payment to one address is countable
 * and linkable by anyone holding the string; handing each counterparty its own address keeps them apart.
 * An index is reserved durably (remote compare-and-swap) before its address is derived, so a crash or a
 * restart burns an index and never reissues one.
 */
export class AddressIssuer {
  readonly #account: Pick<
    IDarkAccount,
    "getIncomingKey" | "canonicalPublicAddress"
  >;
  readonly #counters: EphemeralCounterStore;

  constructor(
    account: Pick<IDarkAccount, "getIncomingKey" | "canonicalPublicAddress">,
    port: CounterPayloadPort,
  ) {
    this.#account = account;
    this.#counters = new PersistentEphemeralCounterStore(
      pssAddressCounterPersistence(port),
    );
  }

  /** A private payment address no counterparty has been given before. */
  async nextPaymentAddress(): Promise<IssuedPaymentAddress> {
    for (let attempt = 0; attempt < MAX_INCOMING_RESERVATIONS; attempt++) {
      const index = await this.#reserve(INCOMING_ADDRESS_SCOPE);
      const inPub = publicKey(
        await this.#account.getIncomingKey(BigInt(index)),
      );
      // An odd-y index stays reserved and is skipped: discovery never derives a tag for it.
      if (!isEvenY(inPub)) continue;
      return { address: encodeHisokaAddress({ inPub }), index, inPub };
    }
    throw new WalletRuntimeError(
      "ADDRESS_ISSUE_FAILED",
      `no even-y incoming key within ${MAX_INCOMING_RESERVATIONS} reservations`,
      { scope: INCOMING_ADDRESS_SCOPE },
    );
  }

  /** A public receiving address no memo or swap has used before. */
  async nextPublicAddress(): Promise<IssuedPublicAddress> {
    const index = await this.#reserve(PUBLIC_ADDRESS_SCOPE);
    const { pub } = await this.#account.canonicalPublicAddress(BigInt(index));
    return {
      address: encodeHisokaPublicAddress({
        ownerPub: pub,
        index: BigInt(index),
      }),
      index,
      ownerPub: pub,
    };
  }

  /** The issue high-water of each family, for discovery's gap-limited windows. */
  async highWater(): Promise<{
    readonly incoming: number;
    readonly public: number;
  }> {
    return {
      incoming: await this.#counters.highWater(INCOMING_ADDRESS_SCOPE),
      public: await this.#counters.highWater(PUBLIC_ADDRESS_SCOPE),
    };
  }

  /**
   * Call after discovery on restore. A counter at or below an index already used on chain is provably
   * stale (its writes were lost), so it may also miss addresses that were issued but never paid. It is
   * raised so the next address issued is the last one a seed-only restore still scans (the window past the
   * highest used index), which skips every address the stale counter could have issued inside that reach.
   * For the private family that is the highest even-y index in the window, since odd-y indices are never
   * issued. A counter above every used index is the durable record and is left alone.
   */
  async floorPastDiscovered(found: DiscoveredIndices): Promise<void> {
    const incoming = checkedIndex(INCOMING_ADDRESS_SCOPE, found.incoming);
    if (incoming !== undefined)
      await this.#floor(
        INCOMING_ADDRESS_SCOPE,
        incoming,
        await this.#lastEvenYInWindow(incoming),
      );
    const publicHighest = checkedIndex(PUBLIC_ADDRESS_SCOPE, found.public);
    if (publicHighest !== undefined)
      await this.#floor(
        PUBLIC_ADDRESS_SCOPE,
        publicHighest,
        publicHighest + PUBLIC_MEMO_INDEX_WINDOW,
      );
  }

  async #lastEvenYInWindow(highest: number): Promise<number> {
    for (let index = highest + DISCOVERY_LOOKAHEAD; index > highest; index--) {
      const inPub = publicKey(
        await this.#account.getIncomingKey(BigInt(index)),
      );
      if (isEvenY(inPub)) return index;
    }
    return highest + 1;
  }

  async #floor(
    scope: AddressScope,
    highest: number,
    nextIndex: number,
  ): Promise<void> {
    if ((await this.#counters.highWater(scope)) > highest) return;
    await ratchetCounter(this.#counters, scope, nextIndex);
  }

  async #reserve(scope: AddressScope): Promise<number> {
    try {
      const reservation = await this.#counters.reserve(scope, 1);
      await reservation.commit(reservation.base);
      return reservation.base;
    } catch (cause) {
      if (cause instanceof WalletRuntimeError) throw cause;
      throw new WalletRuntimeError(
        "ADDRESS_ISSUE_FAILED",
        `could not reserve a ${scope} address index through PSS: ${describeCause(cause)}`,
        { scope },
        cause,
      );
    }
  }
}
