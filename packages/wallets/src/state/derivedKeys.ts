import {
  type AddressGenerationKey,
  type AddressIndex,
  addressNullifierScalar,
  type AddressPoints,
  addressPoints,
  addressViewScalar,
  type FullViewingKey,
  type IssuedAddress,
} from "../keys/account.js";
import { depositEphemeral, payeePostingEphemeral } from "../keys/ephemeral.js";
import { fixedBase } from "../note/grumpkin.js";

/** An ephemeral a counter gives, and the `eph_pub.x` its row carries on chain. */
export interface CounterEphemeral {
  readonly eph: bigint;
  readonly ephX: bigint;
}

class Memo<T> {
  readonly #values = new Map<string, Promise<T>>();

  get(id: string, derive: () => Promise<T>): Promise<T> {
    let value = this.#values.get(id);
    if (value === undefined) {
      value = derive();
      this.#values.set(id, value);
      value.catch(() => this.#values.delete(id));
    }
    return value;
  }
}

const indexId = (at: AddressIndex): string =>
  `${at.chainId}:${at.d}:${at.account?.accountId ?? "key"}`;

/**
 * What a full viewing key derives for a counter or an address index, each worked out once per key object: a sync scans
 * the lanes and addresses of the sync before it again. Only values the key and the index fix are kept, never a row of
 * the chain, and they go when the key object does.
 */
export class DerivedKeys {
  static readonly #byKey = new WeakMap<FullViewingKey, DerivedKeys>();
  readonly #fvk: FullViewingKey;
  readonly #ephemerals = new Memo<CounterEphemeral>();
  readonly #points = new Memo<AddressPoints>();
  readonly #viewScalars = new Memo<bigint>();
  readonly #nullifierScalars = new Memo<bigint>();
  readonly #issued = new Memo<IssuedAddress>();

  private constructor(fvk: FullViewingKey) {
    this.#fvk = fvk;
  }

  static of(fvk: FullViewingKey): DerivedKeys {
    let keys = DerivedKeys.#byKey.get(fvk);
    if (keys === undefined) {
      keys = new DerivedKeys(fvk);
      DerivedKeys.#byKey.set(fvk, keys);
    }
    return keys;
  }

  deposit(
    chainId: bigint,
    lane: bigint,
    counter: bigint,
  ): Promise<CounterEphemeral> {
    return this.#counter("deposit", depositEphemeral, chainId, lane, counter);
  }

  posting(
    chainId: bigint,
    lane: bigint,
    counter: bigint,
  ): Promise<CounterEphemeral> {
    return this.#counter(
      "posting",
      payeePostingEphemeral,
      chainId,
      lane,
      counter,
    );
  }

  #counter(
    kind: string,
    derive: typeof depositEphemeral,
    chainId: bigint,
    lane: bigint,
    counter: bigint,
  ): Promise<CounterEphemeral> {
    return this.#ephemerals.get(
      `${kind}:${chainId}:${lane}:${counter}`,
      async () => {
        const eph = await derive(this.#fvk, chainId, lane, counter);
        return { eph, ephX: (await fixedBase(eph)).x };
      },
    );
  }

  /** `gen` must be this key's own generation key. */
  points(gen: AddressGenerationKey, at: AddressIndex): Promise<AddressPoints> {
    return this.#points.get(indexId(at), () => addressPoints(gen, at));
  }

  viewScalar(at: AddressIndex): Promise<bigint> {
    return this.#viewScalars.get(indexId(at), () =>
      addressViewScalar(this.#fvk, at),
    );
  }

  nullifierScalar(at: AddressIndex): Promise<bigint> {
    return this.#nullifierScalars.get(indexId(at), () =>
      addressNullifierScalar(this.#fvk, at),
    );
  }

  /** The address at `at` on `pool`, whose words must be the ones this key's own spending key derives. */
  issued(
    pool: string,
    at: AddressIndex,
    derive: () => Promise<IssuedAddress>,
  ): Promise<IssuedAddress> {
    return this.#issued.get(`${pool}:${indexId(at)}`, derive);
  }
}
