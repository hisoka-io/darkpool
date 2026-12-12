import { NoteDecryptError, openNote, type OpenedNote } from "../note/cipher.js";
import { type AffinePoint, assertValidPoint } from "../note/grumpkin.js";

export class ComplianceKeyError extends Error {
  constructor(message: string) {
    super(`compliance keys: ${message}`);
    this.name = "ComplianceKeyError";
  }
}

/** One compliance key the pool announced (`ComplianceKeyRotated`), version 1 at initialisation. */
export interface ComplianceKeyEpoch {
  readonly version: bigint;
  readonly key: AffinePoint;
}

/**
 * Every compliance key the pool has used, oldest first. A note names its key only by `C_mint.x` (word 6 of its core),
 * and a spend needs the whole point for the nullifier, so the wallet keeps the full history: a rotation never makes
 * an older note unreadable or unspendable.
 */
export class ComplianceKeyRing {
  readonly #epochs: readonly ComplianceKeyEpoch[];
  readonly #byX: ReadonlyMap<bigint, AffinePoint>;

  private constructor(epochs: readonly ComplianceKeyEpoch[]) {
    this.#epochs = epochs;
    this.#byX = new Map(epochs.map((e) => [e.key.x, e.key]));
  }

  /** Versions must run 1, 2, 3, ... with no gap, every key on Grumpkin and no x repeated: a missing announcement
   *  would leave the notes minted under it unopenable and unspendable, so it is refused here. */
  static from(epochs: readonly ComplianceKeyEpoch[]): ComplianceKeyRing {
    if (epochs.length === 0)
      throw new ComplianceKeyError(
        "the pool announces version 1 at initialisation; got no key",
      );
    const seen = new Set<bigint>();
    epochs.forEach((e, i) => {
      if (e.version !== BigInt(i + 1))
        throw new ComplianceKeyError(
          `entry ${i} has version ${e.version}, expected ${i + 1}: an announcement is missing or out of order`,
        );
      assertValidPoint(e.key, `compliance key version ${e.version}`);
      if (seen.has(e.key.x))
        throw new ComplianceKeyError(
          `version ${e.version} repeats the x of an earlier key`,
        );
      seen.add(e.key.x);
    });
    return new ComplianceKeyRing(
      epochs.map((e) => ({ version: e.version, key: { ...e.key } })),
    );
  }

  get epochs(): readonly ComplianceKeyEpoch[] {
    return this.#epochs;
  }

  current(): ComplianceKeyEpoch {
    return this.#epochs[this.#epochs.length - 1];
  }

  /** The key a note was minted under, from its `C_mint.x`. */
  byX(cMintX: bigint): AffinePoint {
    const key = this.#byX.get(cMintX);
    if (key === undefined)
      throw new ComplianceKeyError(
        `no announced key has x 0x${cMintX.toString(16)}; sync the pool's compliance key history first`,
      );
    return key;
  }

  /**
   * Opens a minted row under each announced key in turn, with the content key `cekOf` gives for that key; null when
   * it opens under none. A completed partial note also carries its `core`, the stream seed its completion names.
   */
  async open(
    cekOf: (key: AffinePoint) => Promise<bigint>,
    row: {
      readonly ciphertext: readonly bigint[];
      readonly leaf: bigint;
      readonly core?: bigint;
    },
    expectNkX?: bigint,
  ): Promise<{ opened: OpenedNote; cek: bigint } | null> {
    for (const { key } of this.#epochs) {
      const cek = await cekOf(key);
      try {
        const opened = await openNote(
          cek,
          key.x,
          {
            ciphertext: [...row.ciphertext],
            leaf: row.leaf,
            ...(row.core === undefined ? {} : { core: row.core }),
          },
          expectNkX,
        );
        return { opened, cek };
      } catch (err) {
        if (!(err instanceof NoteDecryptError)) throw err;
      }
    }
    return null;
  }
}
