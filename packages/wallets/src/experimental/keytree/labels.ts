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
  ACCOUNT: entry("ACCOUNT", "hisoka.v2.key.account", 2),
  ASK: entry("ASK", "hisoka.v2.key.ask", 1),
  NK: entry("NK", "hisoka.v2.key.nk", 1),
  IVK: entry("IVK", "hisoka.v2.key.ivk", 1),
  DK: entry("DK", "hisoka.v2.key.dk", 1),
  INT: entry("INT", "hisoka.v2.key.int", 1),
  OVK: entry("OVK", "hisoka.v2.key.ovk", 1),
  DIV_AK: entry("DIV_AK", "hisoka.v2.div.ak", 2),
  DIV_NK: entry("DIV_NK", "hisoka.v2.div.nk", 2),
  DIV_V: entry("DIV_V", "hisoka.v2.div.v", 2),
  PAY_TAG: entry("PAY_TAG", "hisoka.v2.tag.payment", 3),
  TX_OUT: entry("TX_OUT", "hisoka.v2.tx.out", 2),
  TX_INT: entry("TX_INT", "hisoka.v2.tx.int", 2),
  OUT_EPH: entry("OUT_EPH", "hisoka.v2.eph.out", 3),
  INT_EPH: entry("INT_EPH", "hisoka.v2.eph.int", 2),
  DEPOSIT_EPH: entry("DEPOSIT_EPH", "hisoka.v2.eph.deposit", 3),
  SIGN_NONCE: entry("SIGN_NONCE", "hisoka.v2.sign.nonce", 6),
  GROUP_ACCOUNT: entry("GROUP_ACCOUNT", "hisoka.v2.group.account", 3),
} as const;

/** Tags the version 2 note format already owns (its section 3); a key label must never reuse one. */
export const NOTE_FORMAT_TAGS: ReadonlyArray<{ label: string; tag: bigint }> = [
  { label: "hisoka.v2.leaf", tag: 0xddaee50636190e9dn },
  { label: "hisoka.v2.owner", tag: 0x4d3bcac56a0adbe2n },
  { label: "hisoka.v2.nf", tag: 0x22c86df82a7a0ceen },
  { label: "hisoka.v2.psi", tag: 0xc7496539f1eda418n },
  { label: "hisoka.v2.enc", tag: 0x88d76369f45c8f3cn },
  { label: "hisoka.v2.wrap", tag: 0xdd0202ce10b5cce7n },
  { label: "hisoka.v2.rule", tag: 0x67f772f8047896c2n },
  { label: "hisoka.v2.msg.withdraw", tag: 0x4cb1956973735754n },
  { label: "hisoka.v2.msg.transfer", tag: 0x3e3b36879d5da013n },
  { label: "hisoka.v2.msg.join", tag: 0xd8f9b548f113319bn },
  { label: "hisoka.v2.msg.split", tag: 0xb14cb2f2166af0can },
  { label: "hisoka.v2.keystore", tag: 0x03b7d6d6d31e9da1n },
  { label: "hisoka.v2.tree.rollover", tag: 0x50f185f66f42c068n },
];

function noteFormatTag(label: string): bigint {
  const found = NOTE_FORMAT_TAGS.find((t) => t.label === label);
  if (found === undefined) {
    throw new KeyLabelError(`the note format owns no tag "${label}"`);
  }
  return found.tag;
}

export const OWNER_TAG = noteFormatTag("hisoka.v2.owner");

/** Labels of the version 1 tree (untagged Poseidon2 over a hashed label); kept so a v2 label never repeats one. */
export const V1_LABELS: ReadonlyArray<string> = [
  "hisoka.mnemonic",
  "hisoka.root",
  "hisoka.pss.state",
  "hisoka.view",
  "hisoka.inKey",
  "hisoka.selfEph",
  "hisoka.selfSpend",
  "hisoka.pubIn",
  "hisoka.msView",
  "hisoka.msInKey",
  "hisoka.msSelfEph",
  "hisoka.darkpool.genesis",
  "hisoka.tss.pedersen.h",
];

export async function kdf(key: KeyLabel, input: bigint[]): Promise<bigint> {
  if (input.length !== key.arity) {
    throw new KeyLabelError(
      `${key.name} absorbs ${key.arity} words, got ${input.length}`,
    );
  }
  return taggedHash(key.tag, input);
}
