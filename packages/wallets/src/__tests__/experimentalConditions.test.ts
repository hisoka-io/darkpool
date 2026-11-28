import { describe, it, expect } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import {
  ConditionsError,
  KIND_HTLC,
  NOTE_TYPE_CONDITIONAL,
  conditionsHash,
  htlcLockHash,
  htlcRefundFiller,
  htlcReveal,
  htlcRule,
  openHtlc,
  recoverHtlcPreimage,
} from "../experimental/conditions";
import { leaf, packParents } from "../note/note";
import { LeanIMT } from "../merkle/LeanIMT";
import { poseidon2 } from "../tss/hashToScalar";
import { publicKey, pubkeyOwner } from "../note/keys";

// Pinned in packages/circuits-experimental/htlc_spend/src/tests.nr; a drift here is a TS/Noir parity break.
const CLAIM_OWNER =
  0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785n;
const REFUND_OWNER =
  0x2c032008127acb719f8f2a62494ff55b9aa9b4afe21dd672e18ae6476efa162dn;
const PREIMAGE = 0x5ec2e7n;
const HASHLOCK =
  0x0645555933c00b64a494f2a9fafa1ad6994af2c147d710af45bed103caebfb56n;
const TIMEOUT = 1800000000n;
const RULE_HASH =
  0x12b5fc397285bde71910ae19d40b042d582e610fbd39db06a2e41bf34e6c2958n;
const HTLC_PSI =
  0x0981a88f9e119b057498a4ab99ed5379a1ea91c642454fc0c07aacc1f5cd5731n;
const REVEAL =
  0x0470acef1eb9038bd5163f5d500b5df693ef157457496de86de983f966042315n;
const HTLC_LEAF =
  0x021bcf38d8ebe9e540203a00655b9f7d9a8e0551ff164fe4278c7c34e8382de4n;
const ASSET = 0x1234567890123456789012345678901234567890n;
// The leaf-three KAT in tests.nr: the HTLC leaf at index 3 behind leaves 0x11, 0x22, 0x33.
const LEAF3_SIBLING1 =
  0x0f1280f3755ec9fc46504af889f29826bf412349b9a71013930ae2ed92f71810n;
const LEAF3_ROOT =
  0x2297d904a5cbe12bbc8fb2660d52b9a9df3dc31c17891f9f9982d9f227edd5b0n;
const LEAF3_NULLIFIER =
  0x1eca4b9cfaf0e91cfc6c67cd79be1d3627c5c9bca9df6918f02d39aaa5457c97n;
const LEAF3_CHANGE_LEAF =
  0x1725120ad42cd7d4ef690abb7fd937e8067951564a4d91a282099c0688bfa152n;
const CHANGE_PSI =
  0x094cb623c946044df25c471166b70569c57b22e5b6af36baeb1349c48a4ba160n;
const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const terms = {
  hashlock: HASHLOCK,
  refundOwner: REFUND_OWNER,
  timeout: TIMEOUT,
};

async function reason(p: Promise<unknown> | (() => unknown)): Promise<string> {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    if (e instanceof ConditionsError) return e.reason;
    throw e;
  }
  return "NO_ERROR";
}

describe("experimental conditions: TS/Noir parity goldens", () => {
  it("owner keys match the Noir fixtures", async () => {
    expect((await pubkeyOwner(publicKey(new Fr(789n)))).toBigInt()).toBe(
      CLAIM_OWNER,
    );
    expect((await pubkeyOwner(publicKey(new Fr(42n)))).toBigInt()).toBe(
      REFUND_OWNER,
    );
  });

  it("lock hash, rule hash and reveal match the Noir KAT", async () => {
    expect(await htlcLockHash(PREIMAGE)).toBe(HASHLOCK);
    expect(await conditionsHash(htlcRule(terms))).toBe(RULE_HASH);
    expect(await htlcReveal(PREIMAGE, HTLC_PSI)).toBe(REVEAL);
  });

  it("a CONDITIONAL note's leaf through the production TS leaf() matches Noir", async () => {
    const l = await leaf({
      noteVersion: new Fr(1n),
      assetId: new Fr(ASSET),
      noteType: new Fr(NOTE_TYPE_CONDITIONAL),
      conditionsHash: new Fr(RULE_HASH),
      value: 100n,
      owner: new Fr(CLAIM_OWNER),
      psi: new Fr(HTLC_PSI),
      parents: new Fr(0n),
    });
    expect(l.toBigInt()).toBe(HTLC_LEAF);
  });

  it("a spend at leaf three: LeanIMT root, nullifier and change leaf match the Noir KAT", async () => {
    const tree = new LeanIMT(32);
    for (const l of [0x11n, 0x22n, 0x33n]) await tree.insert(new Fr(l));
    expect((await tree.insert(new Fr(HTLC_LEAF))).toBigInt()).toBe(LEAF3_ROOT);
    expect(await poseidon2([0x11n, 0x22n, 0n])).toBe(LEAF3_SIBLING1);
    expect(await poseidon2([HTLC_PSI, 3n])).toBe(LEAF3_NULLIFIER);
    const change = await leaf({
      noteVersion: new Fr(1n),
      assetId: new Fr(ASSET),
      noteType: new Fr(0n),
      conditionsHash: new Fr(0n),
      value: 60n,
      owner: new Fr(CLAIM_OWNER),
      psi: new Fr(CHANGE_PSI),
      parents: packParents([{ leafIndex: 3 }, { leafIndex: 0 }]),
    });
    expect(change.toBigInt()).toBe(LEAF3_CHANGE_LEAF);
  });
});

describe("experimental conditions: HTLC preimage recovery", () => {
  it("the counterparty recovers the preimage from a claim's reveal", async () => {
    expect(await recoverHtlcPreimage(REVEAL, HTLC_PSI, HASHLOCK)).toBe(
      PREIMAGE,
    );
  });

  it("recovery wraps mod r when the pad exceeds the reveal", async () => {
    const preimage = BN254_FR - 5n;
    const reveal = await htlcReveal(preimage, HTLC_PSI);
    expect(reveal).toBeLessThan(BN254_FR);
    expect(
      await recoverHtlcPreimage(reveal, HTLC_PSI, await htlcLockHash(preimage)),
    ).toBe(preimage);
  });

  it("a reveal unmasked with the wrong psi is refused", async () => {
    expect(
      await reason(recoverHtlcPreimage(REVEAL, HTLC_PSI + 1n, HASHLOCK)),
    ).toBe("REVEAL_MISMATCH");
  });

  it("the refund filler is a fresh uniform field element", async () => {
    const draws = Array.from({ length: 64 }, () => htlcRefundFiller());
    expect(new Set(draws).size).toBe(draws.length);
    for (const d of draws) {
      expect(d >= 0n && d < BN254_FR).toBe(true);
    }
    expect(draws.some((d) => d >= 1n << 253n)).toBe(true);
    expect(
      await reason(recoverHtlcPreimage(draws[0], HTLC_PSI, HASHLOCK)),
    ).toBe("REVEAL_MISMATCH");
  });

  it("a refund's filler word is refused, not read as a preimage", async () => {
    expect(await reason(recoverHtlcPreimage(0x1234n, HTLC_PSI, HASHLOCK))).toBe(
      "REVEAL_MISMATCH",
    );
  });
});

describe("experimental conditions: rule validation mirrors the circuit", () => {
  it("openHtlc inverts htlcRule", () => {
    expect(openHtlc(htlcRule(terms))).toEqual(terms);
  });

  it("refuses a timeout outside u64", async () => {
    expect(await reason(() => htlcRule({ ...terms, timeout: 1n << 64n }))).toBe(
      "TIMEOUT_RANGE",
    );
    expect(await reason(() => htlcRule({ ...terms, timeout: -1n }))).toBe(
      "TIMEOUT_RANGE",
    );
    expect(
      openHtlc(htlcRule({ ...terms, timeout: (1n << 64n) - 1n })).timeout,
    ).toBe((1n << 64n) - 1n);
  });

  it("refuses a zero refund owner", async () => {
    expect(await reason(() => htlcRule({ ...terms, refundOwner: 0n }))).toBe(
      "ZERO_REFUND_OWNER",
    );
  });

  it("refuses another kind, a set padding word and a wrong word count", async () => {
    const words = htlcRule(terms).words;
    expect(await reason(() => openHtlc({ kind: 1n, words }))).toBe(
      "KIND_MISMATCH",
    );
    expect(
      await reason(() =>
        openHtlc({ kind: KIND_HTLC, words: [...words.slice(0, 5), 1n] }),
      ),
    ).toBe("RULE_SHAPE");
    expect(
      await reason(
        conditionsHash({ kind: KIND_HTLC, words: words.slice(0, 5) }),
      ),
    ).toBe("RULE_SHAPE");
  });

  it("refuses a non-field word before hashing", async () => {
    const words = [...htlcRule(terms).words];
    words[0] = BN254_FR;
    expect(await reason(conditionsHash({ kind: KIND_HTLC, words }))).toBe(
      "FIELD_RANGE",
    );
  });
});
