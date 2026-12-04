import { tagOf, taggedHash } from "./sponge.js";

export class KeyLabelError extends Error {
  constructor(message: string) {
    super(`key label: ${message}`);
  }
}

/** One registered derivation: its label, the number of words it absorbs, and its 64-bit capacity tag. A KDF call
 *  takes a KeyLabel, never a string, so every derivation in the tree is listed here and checked for distinctness. */
export interface KeyLabel {
  readonly name: string;
  readonly label: string;
  readonly arity: number;
  readonly tag: bigint;
}

function entry(name: string, label: string, arity: number): KeyLabel {
  return { name, label, arity, tag: tagOf(label) };
}

export const KEY_LABELS = {
  ACCOUNT: entry("ACCOUNT", "hisoka.howl.key.account", 2),
  ASK: entry("ASK", "hisoka.howl.key.ask", 1),
  NK: entry("NK", "hisoka.howl.key.nk", 1),
  IVK: entry("IVK", "hisoka.howl.key.ivk", 1),
  DK: entry("DK", "hisoka.howl.key.dk", 1),
  INT: entry("INT", "hisoka.howl.key.int", 1),
  OVK: entry("OVK", "hisoka.howl.key.ovk", 1),
  DIV_AK: entry("DIV_AK", "hisoka.howl.div.ak", 2),
  DIV_NK: entry("DIV_NK", "hisoka.howl.div.nk", 2),
  DIV_V: entry("DIV_V", "hisoka.howl.div.v", 2),
  PAY_TAG: entry("PAY_TAG", "hisoka.howl.tag.payment", 3),
  TX_OUT: entry("TX_OUT", "hisoka.howl.tx.out", 2),
  TX_INT: entry("TX_INT", "hisoka.howl.tx.int", 2),
  OUT_EPH: entry("OUT_EPH", "hisoka.howl.eph.out", 3),
  INT_EPH: entry("INT_EPH", "hisoka.howl.eph.int", 2),
  DEPOSIT_EPH: entry("DEPOSIT_EPH", "hisoka.howl.eph.deposit", 3),
  SIGN_NONCE: entry("SIGN_NONCE", "hisoka.howl.sign.nonce", 6),
  GROUP_ACCOUNT: entry("GROUP_ACCOUNT", "hisoka.howl.group.account", 3),
} as const;

/** Tags the note format already owns (docs/design/note-format.md section 3); a key label must never reuse one. */
export const NOTE_FORMAT_TAGS: ReadonlyArray<{ label: string; tag: bigint }> = [
  { label: "hisoka.howl.leaf", tag: 0x450c025ae6a1c343n },
  { label: "hisoka.howl.owner", tag: 0x665812e0bacdba9an },
  { label: "hisoka.howl.nf", tag: 0xf70de79c250c01e8n },
  { label: "hisoka.howl.psi", tag: 0x210fd2280b370d7en },
  { label: "hisoka.howl.enc", tag: 0x92ce6d9c6c1cfd4an },
  { label: "hisoka.howl.wrap", tag: 0xca6ffa3c88fc3286n },
  { label: "hisoka.howl.rule", tag: 0x615ec4df74acccddn },
  { label: "hisoka.howl.msg.withdraw", tag: 0x313f6ed0970287c4n },
  { label: "hisoka.howl.msg.transfer", tag: 0x27393155388e0b0fn },
  { label: "hisoka.howl.msg.join", tag: 0x8743ab6d1ae821ban },
  { label: "hisoka.howl.msg.split", tag: 0xca3ae47ef40f9257n },
  { label: "hisoka.howl.keystore", tag: 0x9fa29e27d12b83d3n },
  { label: "hisoka.howl.tree.rollover", tag: 0xbfc2872d8c7a7a87n },
];

function noteFormatTag(label: string): bigint {
  const found = NOTE_FORMAT_TAGS.find((t) => t.label === label);
  if (found === undefined) {
    throw new KeyLabelError(`the note format owns no tag "${label}"`);
  }
  return found.tag;
}

export const OWNER_TAG = noteFormatTag("hisoka.howl.owner");

export async function kdf(key: KeyLabel, input: bigint[]): Promise<bigint> {
  if (input.length !== key.arity) {
    throw new KeyLabelError(
      `${key.name} absorbs ${key.arity} words, got ${input.length}`,
    );
  }
  return taggedHash(key.tag, input);
}
