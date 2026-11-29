import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Fr } from "@aztec/foundation/fields";
import { Base8, mulPointEscalar, Point } from "@zk-kit/baby-jubjub";
import { Poseidon } from "../crypto/Poseidon";
import { deriveCek } from "../crypto/kem";
import { DEM_FIELDS } from "../crypto/dem";
import { PSI_DOMAIN } from "../crypto/constants";
import { computePsi } from "../note/nullifier";
import { leaf, NOTE_VERSION, type Note } from "../note/note";
import { mintIncomingNote, mintSelfNote } from "../note/mint";
import { isEvenY, publicKey } from "../note/keys";
import { asDerivedEph } from "../types/ephemeral";

// A commitment over only guessable fields (asset, value, owner) lets anyone test a guess against the leaf.
// Every note version the circuits accept must therefore commit to a secret no public word determines.
// Adding a note version means adding its row here, naming the preimage field that carries that secret.
const HIDING_SECRET_BY_VERSION: Record<string, keyof Note> = {
  "1": "psi",
};

const NOTE_NR = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../circuits/shared/src/common/note.nr",
);

const COMPLIANCE_SK = 987654321n;
const COMPLIANCE_PK: Point<bigint> = mulPointEscalar(Base8, COMPLIANCE_SK);
const ASSET = new Fr(0xc0ffeen);
const OWNER_KEY = new Fr(4242n);

function guessable(psi: Fr): Note {
  return {
    noteVersion: NOTE_VERSION,
    assetId: ASSET,
    noteType: new Fr(0n),
    conditionsHash: new Fr(0n),
    value: 1_000_000n,
    owner: new Fr(77n),
    psi,
    parents: new Fr(0n),
  };
}

describe("note hiding per version", () => {
  it("every version the circuits accept has a hiding row, and the TS and Noir versions agree", () => {
    const noir = /pub global NOTE_VERSION: Field = (\d+);/.exec(
      readFileSync(NOTE_NR, "utf8"),
    );
    expect(noir, "NOTE_VERSION global in note.nr").not.toBeNull();
    expect(BigInt(noir![1])).toBe(NOTE_VERSION.toBigInt());
    expect(Object.keys(HIDING_SECRET_BY_VERSION)).toEqual([
      NOTE_VERSION.toBigInt().toString(),
    ]);
  });

  it("v1: the leaf moves with psi alone, so fixing every guessable field does not fix the leaf", async () => {
    expect(HIDING_SECRET_BY_VERSION["1"]).toBe("psi");
    const leaves = new Set<string>();
    for (let seed = 1n; seed <= 16n; seed++) {
      const cek = deriveCek(new Fr(seed), COMPLIANCE_PK);
      leaves.add((await leaf(guessable(await computePsi(cek)))).toString());
    }
    expect(leaves.size).toBe(16);
  });

  it("v1: psi is the ECDH secret both ends derive, and never a word a third party sees", async () => {
    let seed = 31337n;
    while (!isEvenY(publicKey(new Fr(seed)))) seed++;
    const eph = asDerivedEph(new Fr(seed));
    const minted = await mintSelfNote(
      eph,
      500n,
      OWNER_KEY,
      ASSET,
      COMPLIANCE_PK,
      new Fr(0n),
    );
    const ephPub = publicKey(eph);
    const complianceSide = new Fr(mulPointEscalar(ephPub, COMPLIANCE_SK)[0]);
    expect(minted.cek.equals(complianceSide)).toBe(true);
    expect(minted.psi.equals(await computePsi(minted.cek))).toBe(true);

    const publicWords = [
      new Fr(ephPub[0]),
      new Fr(ephPub[1]),
      new Fr(COMPLIANCE_PK[0]),
      new Fr(COMPLIANCE_PK[1]),
      minted.commitment,
      minted.tag,
    ];
    for (const w of publicWords) {
      expect(minted.psi.equals(w)).toBe(false);
      expect(
        minted.psi.equals(await Poseidon.hash([w, new Fr(PSI_DOMAIN)])),
      ).toBe(false);
    }
  });

  it("v1: psi is the one leaf word the DEM does not transmit", async () => {
    const eph = new Fr(271828n);
    const inKey = new Fr(1618033n);
    const memo = await mintIncomingNote(
      eph,
      900n,
      publicKey(inKey),
      inKey,
      ASSET,
      COMPLIANCE_PK,
      new Fr(0n),
    );
    const n = memo.note;
    const transmitted = [
      n.noteVersion,
      n.assetId,
      n.noteType,
      n.conditionsHash,
      n.value,
      n.owner,
      n.parents,
    ];
    expect(transmitted).toHaveLength(DEM_FIELDS);
    for (const w of transmitted) expect(w.equals(memo.psi)).toBe(false);
    expect(memo.cekWrap?.equals(memo.psi)).toBe(false);
    expect(
      (
        await Poseidon.hash([...transmitted.slice(0, 6), memo.psi, n.parents])
      ).equals(memo.commitment),
    ).toBe(true);
  });
});
