/**
 * Every keystore a pool's spends have read: the keystore set at initialize, then each keystore the pool failed over to
 * (`KeystoreFailover`) or adopted (`KeystoreAdopted`). A successor that is a SeededKeystore continues its predecessor's
 * tree from `seedRoot`,
 * so its tree is the predecessor's events up to the one that wrote that root, then its own events. Accounts keep their
 * slot and leaf across that continuation; an account registered on the successor exists there alone.
 */
import { getAddress } from "ethers";
import { EMPTY_ROOT } from "../keystore/constants.js";
import { KeystoreInputError } from "../keystore/errors.js";
import { KeystoreTree } from "../keystore/tree.js";
import {
  type KeystoreLeafWritten,
  type PoolHistory,
  PoolHistoryError,
} from "./history.js";

/** One keystore the pool trusted, with the full event list its tree replays from the empty root. */
export interface TrustedKeystore {
  readonly address: string;
  /** The keystore's `currentRoot` at the history's last block. */
  readonly root: bigint;
  /** The events its tree replays: a seeded keystore's predecessor prefix, then its own. */
  readonly events: readonly KeystoreLeafWritten[];
  /** Index into `events` of the first event this keystore emitted itself. */
  readonly ownFrom: number;
  /** The keystore that emitted each event of `events`: a registration's `acc_secret` absorbs that address. */
  readonly emitters: readonly string[];
}

/**
 * The keystores the history trusted, in the order the pool first named them: the keystore set at initialize, then each
 * failover or adopted keystore. Refuses a failover keystore seeded from a keystore the pool never trusted, or from a root its
 * predecessor never wrote, since its tree could not be rebuilt from the history.
 */
export function trustedKeystores(history: PoolHistory): TrustedKeystore[] {
  const out: TrustedKeystore[] = [
    {
      address: getAddress(history.keystore.address),
      root: history.keystore.root,
      events: history.keystore.events,
      ownFrom: 0,
      emitters: history.keystore.events.map(() =>
        getAddress(history.keystore.address),
      ),
    },
  ];
  for (const k of history.failoverKeystores ?? []) {
    const address = getAddress(k.address);
    let prefix: readonly KeystoreLeafWritten[] = [];
    let prefixEmitters: readonly string[] = [];
    if (k.seededFrom !== null) {
      const predecessor = getAddress(k.seededFrom.predecessor);
      const from = out.find((t) => t.address === predecessor);
      if (from === undefined)
        throw new PoolHistoryError(
          `failover keystore ${address} is seeded from ${predecessor}, a keystore the pool never named before it; its tree cannot be rebuilt from this history`,
        );
      if (k.seededFrom.root !== EMPTY_ROOT) {
        const at = from.events.findIndex(
          (e) => e.newRoot === k.seededFrom?.root,
        );
        if (at < 0)
          throw new PoolHistoryError(
            `failover keystore ${address} is seeded from root 0x${k.seededFrom.root.toString(16)}, which ${predecessor} never wrote in this history`,
          );
        prefix = from.events.slice(0, at + 1);
        prefixEmitters = from.emitters.slice(0, at + 1);
      }
    }
    out.push({
      address,
      root: k.root,
      events: [...prefix, ...k.events],
      ownFrom: prefix.length,
      emitters: [...prefixEmitters, ...k.events.map(() => address)],
    });
  }
  return out;
}

/** The keystore the pool's spends read outside a failover at the history's last block: the last one it adopted, else
 *  the one set at initialize. */
export function baseKeystore(history: PoolHistory): string {
  return getAddress(
    history.adoptedKeystores?.at(-1) ?? history.keystore.address,
  );
}

/** The tree of `keystore` at the history's last block, checked against its root: the path source for a spend while
 *  the pool reads that keystore. */
export async function keystoreTreeOf(
  history: PoolHistory,
  keystore: string,
): Promise<KeystoreTree> {
  const address = getAddress(keystore);
  const trusted = trustedKeystores(history).find((t) => t.address === address);
  if (trusted === undefined)
    throw new PoolHistoryError(
      `keystore ${address} is none the pool's spends read in this history`,
    );
  return replayTrusted(trusted);
}

/** Replays a trusted keystore's events from the empty root to its root, so a dropped or reordered event fails. */
export async function replayTrusted(
  trusted: TrustedKeystore,
): Promise<KeystoreTree> {
  try {
    return await KeystoreTree.fromEvents(trusted.events, trusted.root);
  } catch (err) {
    if (!(err instanceof KeystoreInputError)) throw err;
    throw new PoolHistoryError(
      `keystore ${trusted.address}: its events do not replay from the empty root to its root at the history's last block (${err.message}); read it from its own deployment block to that block`,
    );
  }
}
