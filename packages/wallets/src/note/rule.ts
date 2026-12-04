import { Fr } from "@aztec/foundation/fields";
import { FR_MODULUS } from "./grumpkin.js";
import { taggedHash } from "./sponge.js";
import { TAG } from "./tags.js";

// The rule slot: conditions_hash = H_RULE([kind, w0, ..., w7]), unused words 0. MUST match Noir shared/src/rule.nr
// and evm-contracts NoteLib.ruleHash. Kind numbers are provisional until the first rule circuit ships and are never
// reused; numbers 10 and 11 are held for parked kinds and have no constant here.
export const RULE_WORDS = 8;

export const RULE_KIND = {
  TIMELOCK: 1n,
  HTLC: 2n,
  INHERIT: 3n,
  CLAWBACK: 4n,
  VESTING: 5n,
  POLICY: 6n,
  CIRCLE: 7n,
  ESCROW: 8n,
  ORDER: 9n,
  ALL_OF: 12n,
} as const;

export type RuleKind = (typeof RULE_KIND)[keyof typeof RULE_KIND];

export class RuleFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RuleFormatError";
  }
}

const KINDS: ReadonlySet<bigint> = new Set(Object.values(RULE_KIND));

export async function ruleHash(
  kind: RuleKind,
  words: readonly bigint[],
): Promise<bigint> {
  if (!KINDS.has(kind))
    throw new RuleFormatError(`rule kind ${kind} is not in the registry`);
  if (words.length > RULE_WORDS)
    throw new RuleFormatError(
      `a rule has at most ${RULE_WORDS} words, got ${words.length}`,
    );
  for (const w of words) {
    if (w < 0n || w >= FR_MODULUS)
      throw new RuleFormatError(
        `rule word 0x${w.toString(16)} is not a canonical field element`,
      );
  }
  const padded = [
    ...words,
    ...Array<bigint>(RULE_WORDS - words.length).fill(0n),
  ];
  return (
    await taggedHash(
      TAG.RULE,
      [kind, ...padded].map((v) => new Fr(v)),
    )
  ).toBigInt();
}
