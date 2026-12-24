import { Fr } from "../crypto/fields.js";
import { getAddress, keccak256, toUtf8Bytes } from "ethers";
import { FR_MODULUS } from "../note/grumpkin.js";
import { taggedHash } from "../note/sponge.js";

export class KeyLabelError extends Error {
  constructor(message: string) {
    super(`key label: ${message}`);
    this.name = "KeyLabelError";
  }
}

/** One registered derivation: its label, the number of words it absorbs and its 64-bit capacity tag. A KDF call
 *  takes a KeyLabel, never a string, so every derivation of the key tree is listed here and checked for
 *  distinctness against itself and against the note format's tags. */
export interface KeyLabel {
  readonly name: string;
  readonly label: string;
  readonly arity: number;
  readonly tag: bigint;
}

/** The top 8 bytes of keccak256(label), the tag convention of the note format (note/tags.ts). */
export function tagOf(label: string): bigint {
  return BigInt(keccak256(toUtf8Bytes(label)).slice(0, 18));
}

function entry(name: string, label: string, arity: number): KeyLabel {
  return { name, label, arity, tag: tagOf(label) };
}

export const KEY_LABELS = {
  SEED_ROOT: entry("SEED_ROOT", "hisoka.howl.key.seed", 3),
  SIGNER_ROOT: entry("SIGNER_ROOT", "hisoka.howl.key.signer", 3),
  STATE: entry("STATE", "hisoka.howl.key.state", 1),
  GROUP_COPY: entry("GROUP_COPY", "hisoka.howl.key.group.copy", 2),
  ACCOUNT: entry("ACCOUNT", "hisoka.howl.key.account", 2),
  ASK: entry("ASK", "hisoka.howl.key.ask", 1),
  NK: entry("NK", "hisoka.howl.key.nk", 1),
  IVK: entry("IVK", "hisoka.howl.key.ivk", 1),
  DK: entry("DK", "hisoka.howl.key.dk", 1),
  INT: entry("INT", "hisoka.howl.key.int", 1),
  OVK: entry("OVK", "hisoka.howl.key.ovk", 1),
  KEYSTORE_SECRET: entry("KEYSTORE_SECRET", "hisoka.howl.key.keystore", 4),
  DIV_AK: entry("DIV_AK", "hisoka.howl.div.ak", 5),
  DIV_NK: entry("DIV_NK", "hisoka.howl.div.nk", 5),
  DIV_V: entry("DIV_V", "hisoka.howl.div.v", 5),
  DIV_BLIND: entry("DIV_BLIND", "hisoka.howl.div.blind", 5),
  RECOVERY_ROOT: entry("RECOVERY_ROOT", "hisoka.howl.key.recovery", 1),
  DIV_RECOVERY: entry("DIV_RECOVERY", "hisoka.howl.div.recovery.2", 5),
  RECOVERY_SEED: entry("RECOVERY_SEED", "hisoka.howl.key.recovery.seed", 1),
  GROUP_RECOVERY: entry("GROUP_RECOVERY", "hisoka.howl.group.recovery", 5),
  RECOVERY_TABLE_HEAD: entry(
    "RECOVERY_TABLE_HEAD",
    "hisoka.howl.recovery.table.head",
    6,
  ),
  RECOVERY_TABLE_STEP: entry(
    "RECOVERY_TABLE_STEP",
    "hisoka.howl.recovery.table.step",
    3,
  ),
  TX_OUT: entry("TX_OUT", "hisoka.howl.tx.out", 2),
  TX_INT: entry("TX_INT", "hisoka.howl.tx.int", 2),
  OUT_EPH: entry("OUT_EPH", "hisoka.howl.eph.out", 3),
  INT_EPH: entry("INT_EPH", "hisoka.howl.eph.int", 2),
  INT_BLIND: entry("INT_BLIND", "hisoka.howl.blind.int", 2),
  DEPOSIT_EPH: entry("DEPOSIT_EPH", "hisoka.howl.eph.deposit", 5),
  ADAPTOR_POSTING_EPH: entry(
    "ADAPTOR_POSTING_EPH",
    "hisoka.howl.eph.posting.adaptor",
    2,
  ),
  PAYEE_POSTING_EPH: entry(
    "PAYEE_POSTING_EPH",
    "hisoka.howl.eph.posting.payee",
    5,
  ),
  SIGN_NONCE: entry("SIGN_NONCE", "hisoka.howl.sign.nonce", 6),
  REQUEST: entry("REQUEST", "hisoka.howl.request", 11),
  INVOICE: entry("INVOICE", "hisoka.howl.invoice", 9),
  GROUP_ACCOUNT: entry("GROUP_ACCOUNT", "hisoka.howl.group.account", 3),
  GROUP_SECRET: entry("GROUP_SECRET", "hisoka.howl.group.secret", 3),
  GROUP_COPIES: entry("GROUP_COPIES", "hisoka.howl.group.copies", 3),
  GROUP_COPY_PAD: entry("GROUP_COPY_PAD", "hisoka.howl.group.copy.pad", 3),
  GROUP_BIND: entry("GROUP_BIND", "hisoka.howl.group.bind", 13),
  GROUP_ACK: entry("GROUP_ACK", "hisoka.howl.group.ack", 2),
} as const;

export type KeyLabelName = keyof typeof KEY_LABELS;

/** A pool deployment as the word a per-pool derivation absorbs. A zero or malformed address is refused: a key
 *  derived for no pool would be shared by every caller that forgot to name one. */
export function poolWord(pool: string): bigint {
  let word: bigint;
  try {
    word = BigInt(getAddress(pool));
  } catch {
    throw new KeyLabelError(`'${pool}' is not a pool address`);
  }
  if (word === 0n)
    throw new KeyLabelError("the zero address is not a pool address");
  return word;
}

/** `H_label(words)`: the note format's tagged sponge under a key label, used as a PRF keyed by its first word. */
export async function kdf(key: KeyLabel, words: bigint[]): Promise<bigint> {
  if (words.length !== key.arity) {
    throw new KeyLabelError(
      `${key.name} absorbs ${key.arity} words, got ${words.length}`,
    );
  }
  words.forEach((w, i) => {
    if (w < 0n || w >= FR_MODULUS)
      throw new KeyLabelError(
        `${key.name} word ${i} (0x${w.toString(16)}) is not a canonical field element`,
      );
  });
  return (
    await taggedHash(
      key.tag,
      words.map((w) => new Fr(w)),
    )
  ).toBigInt();
}
