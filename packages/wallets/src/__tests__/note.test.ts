import { describe, it, expect } from "vitest";
import { poseidon2Hash } from "@aztec/foundation/crypto";
import { Fr } from "@aztec/foundation/fields";
import { keccak256, toUtf8Bytes } from "ethers";
import {
  CORE_WIDTH,
  GENERATOR,
  GRUMPKIN_ORDER,
  FR_MODULUS,
  LEAF_WIDTH,
  Note,
  NoteDecryptError,
  NoteFormatError,
  NoteRow,
  PARENTS_HIDDEN,
  PARENTS_RESERVED,
  SCHNORR_DOMAIN,
  SpongeTagError,
  TAG,
  TAG_LABELS,
  TagName,
  assetId,
  challenge,
  corePreimage,
  decryptWords,
  ecdhX,
  encryptWords,
  fixedBase,
  isOnCurve,
  joinMessage,
  keystream,
  leafOf,
  noteCore,
  noteLeaf,
  mintPsi,
  negate,
  nullifier,
  nullifierFromCompliance,
  accountOwner,
  authorityWord,
  keyOwner,
  openNote,
  recoveryWord,
  pointFromX,
  packParents,
  packedHead,
  paymentPlaintext,
  schnorrSign,
  schnorrVerify,
  selfPlaintext,
  splitMessage,
  swapIntentMessage,
  swapSettleMessage,
  taggedHash,
  transferMessage,
  unpackHead,
  unwrapCek,
  withdrawMessage,
  wrapCek,
} from "../note/index.js";

// Golden values pinned in Noir (shared sponge.nr and note.nr, withdraw, transfer and join tests.nr).
const fr = (v: bigint): Fr => new Fr(v);
const COMPLIANCE_SECRET = 0x0c0ffeen;
const SPENDER_ASK = 1n;
const SPENDER_NK = 8n;
const PAYEE_ASK = 11n;
const PAYEE_NK = 13n;
const PAYEE_VIEW = 17n;
// Owner tags of the circuit fixtures (fixtures/src/lib.nr): free words to the circuit.
const SPENDER_TAG = 0x5e0001n;
const PAYEE_TAG = 0x5e0002n;
const ASSET = 0x11234567890123456789012345678901234567890n;
const BOUND = 0x0b0bn;
const NONCE = 0x0d0dn;
const INPUT_PSI = 0x0a11cen;
const CHANGE_EPH = 0x0e0en;
const PAYMENT_EPH = 0x0f0fn;
const SIBLING = 0x5151n;
const MEMO: [bigint, bigint] = [
  0x1686900000000000000000000000000000000000000000000000000000000n,
  0n,
];

function note(
  value: bigint,
  owner: bigint,
  psi: bigint,
  parents: bigint,
  cMintX: bigint,
): Note {
  return {
    noteVersion: 1n,
    assetId: ASSET,
    noteType: 0n,
    conditionsHash: 0n,
    value,
    owner,
    psi,
    parents,
    cMintX,
  };
}

async function node3(l: bigint, r: bigint, level: bigint): Promise<bigint> {
  return (await poseidon2Hash([fr(l), fr(r), fr(level)])).toBigInt();
}

describe("note sponge and tags", () => {
  it("derives every tag from its keccak label", () => {
    for (const name of Object.keys(TAG) as TagName[]) {
      const top8 = BigInt(
        keccak256(toUtf8Bytes(TAG_LABELS[name])).slice(0, 18),
      );
      expect(TAG[name]).toBe(top8);
    }
    expect(SCHNORR_DOMAIN).toBe(
      BigInt(keccak256(toUtf8Bytes("hisoka.frost.grumpkin"))) % FR_MODULUS,
    );
    expect(new Set(Object.values(TAG)).size).toBe(Object.keys(TAG).length);
  });

  it("equals plain Poseidon2 at tag zero for every length up to 9", async () => {
    for (let n = 1; n <= 9; n++) {
      const xs = Array.from({ length: n }, (_, i) => fr(BigInt(i + 1)));
      expect((await taggedHash(0n, xs)).toBigInt()).toBe(
        (await poseidon2Hash(xs)).toBigInt(),
      );
    }
    expect((await taggedHash(0n, [fr(1n), fr(2n), fr(3n)])).toBigInt()).toBe(
      0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8n,
    );
  });

  it("reproduces the Noir tagged-hash and keystream KATs", async () => {
    expect(
      (await taggedHash(TAG.OWNER, [fr(1n), fr(2n), fr(3n)])).toBigInt(),
    ).toBe(0x2723b1593a32d96db4717f1dc00dce386bb20f0becaaa3c59d14c360663cdae3n);
    const nine = Array.from({ length: 9 }, (_, i) => fr(BigInt(i + 1)));
    expect((await taggedHash(TAG.LEAF, nine)).toBigInt()).toBe(
      0x169bc29474b1ae36ab4361da8cd70d66d9afa93ce2466cb08685f2feac2273b1n,
    );
    expect((await taggedHash(TAG.PSI, [fr(7n)])).toBigInt()).toBe(
      0x20c32287e7d68992157f9888eaaed4939a6a3a2198f2bac95f5c30c04ba2837cn,
    );
    const ks = (await keystream(TAG.ENC, fr(0x1234n), fr(0x5678n), 7)).map(
      (k) => k.toBigInt(),
    );
    expect([ks[0], ks[3], ks[6]]).toEqual([
      0x240839361ed919639c510b0d03079755f06e139dfb2aed736d54df85a7810961n,
      0x070cd56652aa849ad96cafbec1d0c0c3d676fd1f27a65b639101d9f92c2f1a26n,
      0x1d08578cd3fa7d8302934ca1b570e51bff62d59a9e65cf094fb54cf1eb8621bfn,
    ]);
    const core = (
      await keystream(TAG.ENC_CORE, fr(0x1234n), fr(0x5678n), 7)
    ).map((k) => k.toBigInt());
    expect([core[0], core[6]]).toEqual([
      0x29a691c705e295e590eabb4402064fafbf63574d3e482d4c8cdae5602780a79fn,
      0x0978953440adfa11f8076a4f35d2374c8dcb9daf8203f1f64870e45f8a35f4e1n,
    ]);
  });

  it("gives every Poseidon2 call site its own capacity word", () => {
    // [tag, input count] as in Noir tags.nr SITES; count 0 is a keyed stream (capacity = the bare tag); tag 0 rows
    // are the untagged Merkle node of both trees and the Schnorr challenge.
    const sites: [bigint, bigint][] = [
      [TAG.CORE, 7n],
      [TAG.LEAF, 3n],
      [TAG.OWNER, 3n],
      [TAG.HANDLE, 2n],
      [TAG.OWNER_ACCOUNT, 2n],
      [TAG.NF, 3n],
      [TAG.PSI, 1n],
      [TAG.WRAP, 1n],
      [TAG.MSG_WITHDRAW, 5n],
      [TAG.MSG_TRANSFER, 7n],
      [TAG.MSG_JOIN, 4n],
      [TAG.MSG_SPLIT, 4n],
      [TAG.MSG_SWAP_INTENT, 4n],
      [TAG.MSG_SWAP_SETTLE, 4n],
      [TAG.SWAP_TERMS, 8n],
      [TAG.ENC, 0n],
      [TAG.ENC_CORE, 0n],
      [TAG.OUT, 0n],
      [TAG.RULE, 9n],
      [TAG.KS_ACCOUNT, 2n],
      [TAG.KS_KEY, 3n],
      [TAG.KS_RECOVERY, 3n],
      [TAG.KS_LEAF, 6n],
      [TAG.MSG_KEYSTORE, 5n],
      [0n, 3n],
      [0n, 6n],
    ];
    const ivs = sites.map(([tag, n]) => n * (1n << 64n) + tag);
    expect(new Set(ivs).size).toBe(sites.length);
  });

  it("signs each side of a swap under its own tag, as Noir message.nr does", async () => {
    expect(await swapIntentMessage(1n, 2n, 3n, 4n)).toBe(
      0x0be85e5494fb1983eeae3ac172be56386efd5e8d779b322afb99eede6a81f8dan,
    );
    expect(await swapSettleMessage(1n, 2n, 3n, 4n)).toBe(
      0x04587548a8331f4c8ebe0797194351e0582ffd6feb1ce62258cb54b45d30ca4bn,
    );
  });

  it("refuses a tag at or above 2^64", async () => {
    await expect(taggedHash(1n << 64n, [fr(1n)])).rejects.toBeInstanceOf(
      SpongeTagError,
    );
  });

  it("round-trips the cipher and garbles under a wrong key or seed", async () => {
    const pt = [1n, 2n, 3n, 4n, 5n, 6n, 7n];
    const ct = await encryptWords(0x1234n, { leaf: 0x5678n }, pt);
    expect(await decryptWords(0x1234n, { leaf: 0x5678n }, ct)).toEqual(pt);
    for (const [cek, seed] of [
      [0x1235n, { leaf: 0x5678n }],
      [0x1234n, { leaf: 0x5679n }],
      [0x1234n, { core: 0x5678n }],
    ] as const) {
      expect((await decryptWords(cek, seed, ct))[0]).not.toBe(1n);
    }
  });
});

describe("note leaf and packing", () => {
  const kat = note(100n, 0x11n, 0x22n, 0x400000002n, 0x33n);

  it("reproduces the Noir core, leaf and head KATs", async () => {
    expect(await noteCore(kat)).toBe(KAT_CORE);
    expect(await noteLeaf(kat)).toBe(
      0x17eef6ad7d0372bddde44726362c8d7200746a5a3c3b38d52bae26eb8a65aaben,
    );
    expect(packedHead(kat)).toEqual([
      0x1000000000000000000011234567890123456789012345678901234567890n,
      0x40000000200000000000000000000000000000064n,
    ]);
  });

  it("pins the core at seven fields and the leaf at three", async () => {
    expect(CORE_WIDTH).toBe(7);
    expect(LEAF_WIDTH).toBe(3);
    expect(corePreimage(kat)).toEqual([
      1n,
      0n,
      0n,
      0x11n,
      0x22n,
      0x400000002n,
      0x33n,
    ]);
    expect(
      (
        await taggedHash(
          TAG.CORE,
          [1n, 0n, 0n, 0x11n, 0x22n, 0x400000002n, 0x33n].map(fr),
        )
      ).toBigInt(),
    ).toBe(KAT_CORE);
    expect(
      (await taggedHash(TAG.LEAF, [KAT_CORE, ASSET, 100n].map(fr))).toBigInt(),
    ).toBe(await noteLeaf(kat));
  });

  it("never gives a leaf equal to a Merkle node or a core", async () => {
    const core = await noteCore(kat);
    for (let level = 0n; level < 4n; level++) {
      const leaf = await leafOf(core, ASSET, level);
      expect(leaf).not.toBe(await node3(core, ASSET, level));
      expect(leaf).not.toBe(
        (
          await taggedHash(
            TAG.CORE,
            [core, ASSET, level, 0n, 0n, 0n, 0n].map(fr),
          )
        ).toBigInt(),
      );
    }
    expect(await noteLeaf(kat)).not.toBe(core);
    expect(await leafOf(1n, 2n, 3n)).not.toBe(await node3(1n, 2n, 3n));
  });

  it("refuses a leaf over a value or asset id no circuit can carry", async () => {
    const core = await noteCore(kat);
    await leafOf(core, (1n << 232n) - 1n, (1n << 128n) - 1n);
    await expect(leafOf(core, ASSET, 1n << 128n)).rejects.toThrow(
      NoteFormatError,
    );
    await expect(leafOf(core, ASSET, -1n)).rejects.toThrow(NoteFormatError);
    await expect(leafOf(core, 1n << 232n, 1n)).rejects.toThrow(
      "must be below 2^232",
    );
  });

  it("unpacks what it packs, including the hidden-parents sentinel", () => {
    for (const parents of [0n, 0x400000002n, PARENTS_HIDDEN]) {
      const [w0, w1] = packedHead({
        ...kat,
        parents,
        noteType: 1n,
        value: (1n << 128n) - 1n,
      });
      expect(unpackHead(w0, w1)).toEqual({
        noteVersion: 1n,
        noteType: 1n,
        assetId: ASSET,
        value: (1n << 128n) - 1n,
        parents,
      });
    }
    expect(() => unpackHead(2n << 240n, 0n)).toThrow(
      "unsupported note version 2 (expected 1)",
    );
    expect(() => packParents(1n << 32n, 0n)).toThrow("u32");
    expect(() => unpackHead(1n << 240n, (PARENTS_HIDDEN + 1n) << 128n)).toThrow(
      "is unassigned",
    );
  });

  it("refuses parents at and above 2^65, reserved for a later payload version", () => {
    expect(PARENTS_RESERVED).toBe(2n * PARENTS_HIDDEN);
    const head = (parents: bigint) => () =>
      unpackHead(1n << 240n, (parents << 128n) + 7n);
    expect(head(PARENTS_HIDDEN)()).toMatchObject({ parents: PARENTS_HIDDEN });
    expect(head(PARENTS_RESERVED - 1n)).toThrow("is unassigned");
    expect(head(PARENTS_RESERVED)).toThrow(
      "is reserved for a later payload version",
    );
    expect(head((FR_MODULUS - 1n) >> 128n)).toThrow(
      "is reserved for a later payload version",
    );
  });

  it("packs a chain id only from [1, 2^64)", () => {
    const token = ASSET & ((1n << 160n) - 1n);
    expect(assetId(token, (1n << 64n) - 1n)).toBe(
      token + (((1n << 64n) - 1n) << 160n),
    );
    expect(() => assetId(token, 0n)).toThrow("chain id must be in [1, 2^64)");
    expect(() => assetId(token, 1n << 64n)).toThrow(
      "chain id must be in [1, 2^64)",
    );
  });
});

describe("note cipher: keyed by the CEK and the leaf, or the core for a partial note", () => {
  async function minted(
    value: bigint,
    owner: bigint,
    parents: bigint,
    eph: bigint,
  ) {
    const c = await fixedBase(COMPLIANCE_SECRET);
    const { leafPsi, cek, ephX } = await mintPsi(eph, c);
    const n = note(value, owner, leafPsi, parents, c.x);
    return { n, cek, ephX, leaf: await noteLeaf(n) };
  }

  const spenderOwner = async () =>
    keyOwner(
      await fixedBase(SPENDER_ASK),
      (await fixedBase(SPENDER_NK)).x,
      SPENDER_TAG,
    );
  const payeeOwner = async () =>
    keyOwner(
      await fixedBase(PAYEE_ASK),
      (await fixedBase(PAYEE_NK)).x,
      PAYEE_TAG,
    );

  // The payment output of the transfer fixture, and its partial form under the core seed.
  async function payment() {
    const pay = await minted(
      40n,
      await payeeOwner(),
      PARENTS_HIDDEN,
      PAYMENT_EPH,
    );
    const nkX = (await fixedBase(PAYEE_NK)).x;
    const core = await noteCore(pay.n);
    const empty: Note = { ...pay.n, assetId: 0n, value: 0n };
    return { ...pay, nkX, core, empty };
  }

  // Compliance holds c and reads eph_x, the leaf or the posted core, and the ciphertext from the chain.
  async function complianceOpens(ephX: bigint, row: NoteRow) {
    const c = await fixedBase(COMPLIANCE_SECRET);
    const cek = await ecdhX(COMPLIANCE_SECRET, await pointFromX(ephX));
    return openNote(cek, c.x, row);
  }

  it("lets compliance open every output kind from public data and c", async () => {
    const spender = await spenderOwner();
    const spenderNkX = (await fixedBase(SPENDER_NK)).x;
    const selfOutputs = [
      await minted(100n, spender, 0n, CHANGE_EPH),
      await minted(60n, spender, packParents(1n, 0n), CHANGE_EPH),
      await minted(30n, spender, packParents(1n, 0n), CHANGE_EPH),
      await minted(70n, spender, packParents(1n, 0n), PAYMENT_EPH),
      await minted(100n, spender, packParents(1n, 2n), CHANGE_EPH),
    ];
    for (const o of selfOutputs) {
      const ciphertext = await encryptWords(
        o.cek,
        { leaf: o.leaf },
        selfPlaintext(o.n, spenderNkX),
      );
      expect(
        await complianceOpens(o.ephX, { ciphertext, leaf: o.leaf }),
      ).toEqual({ note: o.n, nkX: spenderNkX, memo: null, seed: "leaf" });
    }

    const pay = await payment();
    const payCt = await encryptWords(
      pay.cek,
      { leaf: pay.leaf },
      paymentPlaintext(pay.n, pay.nkX, MEMO),
    );
    expect(
      await complianceOpens(pay.ephX, { ciphertext: payCt, leaf: pay.leaf }),
    ).toEqual({ note: pay.n, nkX: pay.nkX, memo: MEMO, seed: "leaf" });

    const posted = await encryptWords(
      pay.cek,
      { core: pay.core },
      selfPlaintext(pay.empty, pay.nkX),
    );
    expect(
      await complianceOpens(pay.ephX, { ciphertext: posted, core: pay.core }),
    ).toEqual({ note: pay.empty, nkX: pay.nkX, memo: null, seed: "core" });
    const completed = [
      (posted[0] + ASSET) % FR_MODULUS,
      (posted[1] + 40n) % FR_MODULUS,
      ...posted.slice(2),
    ];
    expect(
      await complianceOpens(pay.ephX, {
        ciphertext: completed,
        leaf: pay.leaf,
        core: pay.core,
      }),
    ).toEqual({ note: pay.n, nkX: pay.nkX, memo: null, seed: "core" });
  });

  it("lets the payee open its payment through the wrapped CEK", async () => {
    const pay = await payment();
    const ciphertext = await encryptWords(
      pay.cek,
      { leaf: pay.leaf },
      paymentPlaintext(pay.n, pay.nkX, MEMO),
    );
    const wrap = await wrapCek(
      pay.cek,
      PAYMENT_EPH,
      await fixedBase(PAYEE_VIEW),
    );
    const cek = await unwrapCek(wrap, PAYEE_VIEW, pay.ephX);
    expect(
      await openNote(cek, pay.n.cMintX, { ciphertext, leaf: pay.leaf }),
    ).toEqual({ note: pay.n, nkX: pay.nkX, memo: MEMO, seed: "leaf" });
  });

  it("gives a retry that changes only the amount a new stream in every word", async () => {
    const owner = await payeeOwner();
    const nkX = (await fixedBase(PAYEE_NK)).x;
    const a = await minted(40n, owner, PARENTS_HIDDEN, PAYMENT_EPH);
    const b = await minted(41n, owner, PARENTS_HIDDEN, PAYMENT_EPH);
    expect(a.cek).toBe(b.cek);
    const ctA = await encryptWords(
      a.cek,
      { leaf: a.leaf },
      paymentPlaintext(a.n, nkX, MEMO),
    );
    const ctB = await encryptWords(
      b.cek,
      { leaf: b.leaf },
      paymentPlaintext(b.n, nkX, MEMO),
    );
    for (let i = 0; i < ctA.length; i++) expect(ctA[i]).not.toBe(ctB[i]);
  });

  it("completes a partial note by adding asset and value to its core-keyed ciphertext", async () => {
    const pay = await payment();
    expect(await noteCore(pay.empty)).toBe(pay.core);
    const partial = await encryptWords(
      pay.cek,
      { core: pay.core },
      selfPlaintext(pay.empty, pay.nkX),
    );
    const full = await encryptWords(
      pay.cek,
      { core: pay.core },
      selfPlaintext(pay.n, pay.nkX),
    );
    expect(partial.slice(0, 2)).toEqual([
      0x08e3cd31a30f20d87953f232189770027497ee96bf39fa292d36f5ddadcdbfd2n,
      0x2234c7e443ac1dc3b457af47988c749e62cc22608862bc0ac1a0c5993f9d9ee2n,
    ]);
    expect(full.slice(0, 2)).toEqual([
      0x08e3cd31a30f20d87953f2332acbc67b04aa22ed37ca0c5d83af85efe2243862n,
      0x2234c7e443ac1dc3b457af47988c749e62cc22608862bc0ac1a0c5993f9d9f0an,
    ]);
    expect((partial[0] + ASSET) % FR_MODULUS).toBe(full[0]);
    expect((partial[1] + 40n) % FR_MODULUS).toBe(full[1]);
    expect(partial.slice(2)).toEqual(full.slice(2));
  });

  it("refuses every wrong seed through the leaf check and never returns noise", async () => {
    const pay = await payment();
    const cMintX = pay.n.cMintX;
    const pt = selfPlaintext(pay.n, pay.nkX);
    const leafKeyed = await encryptWords(pay.cek, { leaf: pay.leaf }, pt);
    const coreKeyed = await encryptWords(pay.cek, { core: pay.core }, pt);
    const refused: [bigint, bigint, NoteRow][] = [
      [pay.cek, cMintX, { ciphertext: coreKeyed, leaf: pay.leaf }],
      [pay.cek, cMintX, { ciphertext: leafKeyed, core: pay.core }],
      [
        pay.cek,
        cMintX,
        { ciphertext: coreKeyed, leaf: pay.leaf, core: pay.core + 1n },
      ],
      [pay.cek, cMintX + 1n, { ciphertext: leafKeyed, leaf: pay.leaf }],
      [pay.cek + 1n, cMintX, { ciphertext: leafKeyed, leaf: pay.leaf }],
      [
        pay.cek,
        cMintX,
        {
          ciphertext: [leafKeyed[0], leafKeyed[1] + 1n, ...leafKeyed.slice(2)],
          leaf: pay.leaf,
        },
      ],
      [
        pay.cek,
        cMintX,
        {
          ciphertext: [
            ...coreKeyed.slice(0, 2),
            coreKeyed[2] + 1n,
            ...coreKeyed.slice(3),
          ],
          core: pay.core,
        },
      ],
    ];
    for (const [cek, x, row] of refused) {
      await expect(openNote(cek, x, row)).rejects.toBeInstanceOf(
        NoteDecryptError,
      );
    }
    await expect(
      openNote(pay.cek, cMintX, {
        ciphertext: leafKeyed.slice(1),
        leaf: pay.leaf,
      }),
    ).rejects.toThrow("a note has 5 or 7");
    await expect(
      openNote(pay.cek, cMintX, { ciphertext: leafKeyed }),
    ).rejects.toThrow("needs its leaf, its core or both");
    const both = { leaf: pay.leaf, core: pay.core };
    expect(
      (await openNote(pay.cek, cMintX, { ciphertext: leafKeyed, ...both }))
        .seed,
    ).toBe("leaf");
    expect(
      (await openNote(pay.cek, cMintX, { ciphertext: coreKeyed, ...both }))
        .seed,
    ).toBe("core");
  });

  it("refuses a row altered in the words its leaf or core leaves open", async () => {
    const pay = await payment();
    const cMintX = pay.n.cMintX;
    const posted = await encryptWords(
      pay.cek,
      { core: pay.core },
      selfPlaintext(pay.empty, pay.nkX),
    );
    const head = (ct: bigint[], asset: bigint, value: bigint) => [
      (ct[0] + asset) % FR_MODULUS,
      (ct[1] + value) % FR_MODULUS,
      ...ct.slice(2),
    ];
    for (const [asset, value] of [
      [0xdeadn, 1_000_000n],
      [ASSET, 0n],
      [0n, 1n],
    ])
      await expect(
        openNote(pay.cek, cMintX, {
          ciphertext: head(posted, asset, value),
          core: pay.core,
        }),
      ).rejects.toThrow("a row with no leaf opens with asset id");
    const minted = await encryptWords(
      pay.cek,
      { leaf: pay.leaf },
      paymentPlaintext(pay.n, pay.nkX, MEMO),
    );
    const shifted = [...minted.slice(0, 4), minted[4] + 1n, ...minted.slice(5)];
    expect(
      (await openNote(pay.cek, cMintX, { ciphertext: shifted, leaf: pay.leaf }))
        .nkX,
    ).toBe(pay.nkX + 1n);
    await expect(
      openNote(
        pay.cek,
        cMintX,
        { ciphertext: shifted, leaf: pay.leaf },
        pay.nkX,
      ),
    ).rejects.toThrow("word 4 NK.x");
    expect(
      await openNote(
        pay.cek,
        cMintX,
        { ciphertext: minted, leaf: pay.leaf },
        pay.nkX,
      ),
    ).toEqual({ note: pay.n, nkX: pay.nkX, memo: MEMO, seed: "leaf" });
  });

  it("keeps asset alone in the low bits of word 0 and value in word 1", () => {
    const n = note(100n, 0x11n, 0x22n, 0x400000002n, 0x33n);
    const [w0, w1] = packedHead(n);
    const [e0, e1] = packedHead({ ...n, assetId: 0n, value: 0n });
    expect(w0 - e0).toBe(ASSET);
    expect(w1 - e1).toBe(100n);
    expect(e0).toBe(1n << 240n);
    expect(e1).toBe(0x400000002n << 128n);
  });
});

describe("note Grumpkin keys and signatures", () => {
  it("matches the barretenberg generator and rejects the identity encoding", () => {
    expect(GENERATOR).toEqual({
      x: 1n,
      y: 17631683881184975370165255887551781615748388533673675138860n,
    });
    expect(isOnCurve({ x: 0n, y: 0n })).toBe(false);
    expect(GRUMPKIN_ORDER > FR_MODULUS).toBe(true);
  });

  it("computes one nullifier from the owner side and the compliance side, and the twin gives the same", async () => {
    const c = await fixedBase(COMPLIANCE_SECRET);
    const nk = await fixedBase(SPENDER_NK);
    const byOwner = await nullifier(SPENDER_NK, c, 0x77n, 5n);
    expect(
      await nullifierFromCompliance(COMPLIANCE_SECRET, nk, 0x77n, 5n),
    ).toBe(byOwner);
    expect(
      await nullifierFromCompliance(COMPLIANCE_SECRET, negate(nk), 0x77n, 5n),
    ).toBe(byOwner);
    expect(await nullifier(SPENDER_NK, negate(c), 0x77n, 5n)).toBe(byOwner);
    expect(await nullifier(7n, negate(c), 0x77n, 5n)).toBe(
      await nullifier(7n, c, 0x77n, 5n),
    );
  });

  it("signs natively with ask = 1 exactly as the Noir fixture does", async () => {
    const m = 0x1234n;
    const sig = await schnorrSign(SPENDER_ASK, 5n, m);
    const e = await challenge(sig.r, GENERATOR, m);
    expect(sig.z).toBe(5n + e);
    expect(await schnorrVerify(GENERATOR, sig, m)).toBe(true);
  });

  it("rejects the z values that only an x-only comparison would accept", async () => {
    const m = 0x1234n;
    const k = 5n;
    const r = await fixedBase(k);
    const e = await challenge(r, GENERATOR, m);
    expect(await schnorrVerify(GENERATOR, { r, z: e - k }, m)).toBe(false);
    const zTwin = GRUMPKIN_ORDER - k - e;
    expect(zTwin < FR_MODULUS).toBe(true);
    expect(await schnorrVerify(GENERATOR, { r, z: zTwin }, m)).toBe(false);
  });

  it("verifies a general signature and rejects every tampering", async () => {
    const ask =
      0x2b9f4d7e61c3a5082f6e4d1c9b7a5e3f1d2c4b6a8e0f9d7c5b3a1e2f4d6c8b0an %
      FR_MODULUS;
    const ak = await fixedBase(ask);
    const m = 0x0abcn;
    const sig = await schnorrSign(ask, 0x5eedn, m);
    expect(await schnorrVerify(ak, sig, m)).toBe(true);
    expect(await schnorrVerify(ak, sig, m + 1n)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, z: sig.z + 1n }, m)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, r: negate(sig.r) }, m)).toBe(
      false,
    );
    expect(await schnorrVerify(negate(ak), sig, m)).toBe(false);
    expect(sig).toEqual(TS_SIGNATURE);
  });
});

// Signed by the TS signer above; Noir fixtures.nr verifies these exact literals.
const TS_SIGNATURE = {
  r: {
    x: 0x22e54a7c1a5efb19e67dcdff2f7ba984022d228207b79572804432a58dab1a6n,
    y: 0x2eb8db9a3b266a86023434a0a2bb5c83d727138a8f22a0082f8e8c867795932an,
  },
  z: 0x10f685bbf0362095eeecd6b563e294c962648d8fd741c6eb055d959a9c3c10ebn,
};

describe("note circuit golden vectors", () => {
  async function spender() {
    const c = await fixedBase(COMPLIANCE_SECRET);
    const ak = await fixedBase(SPENDER_ASK);
    const nk = await fixedBase(SPENDER_NK);
    return { c, ak, nkX: nk.x, owner: await keyOwner(ak, nk.x, SPENDER_TAG) };
  }

  async function changeNote(
    value: bigint,
    owner: bigint,
    parents: bigint,
    eph: bigint,
  ) {
    const c = await fixedBase(COMPLIANCE_SECRET);
    const { leafPsi } = await mintPsi(eph, c);
    return note(value, owner, leafPsi, parents, c.x);
  }

  it("withdraw: nullifier, root, change leaf and ciphertext", async () => {
    const s = await spender();
    const old = note(100n, s.owner, INPUT_PSI, 0n, s.c.x);
    expect(await ecdhX(SPENDER_NK, s.c)).toBe(
      0x0e6e4bcbb2eb51b119313ed5b8f81c0d22b1a67c915b50bb23a4170dc04732c2n,
    );
    const nf = await nullifier(SPENDER_NK, s.c, INPUT_PSI, 1n);
    expect(nf).toBe(
      0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4n,
    );
    expect(await node3(SIBLING, await noteLeaf(old), 0n)).toBe(
      0x14cf41c7cd9c034ebee7e77c9e89279c1ac85f61776fa0b12643f24958532e90n,
    );
    const change = await changeNote(
      60n,
      s.owner,
      packParents(1n, 0n),
      CHANGE_EPH,
    );
    const changeLeaf = await noteLeaf(change);
    expect(changeLeaf).toBe(
      0x06b89ddfc3a12ebec1c82342970aecc9de93172e8c00400dd0ad879bcd52cee9n,
    );
    const cek = await ecdhX(CHANGE_EPH, s.c);
    const ct = await encryptWords(
      cek,
      { leaf: changeLeaf },
      selfPlaintext(change, s.nkX),
    );
    expect([ct[0], ct[4]]).toEqual([
      0x1656c2c7586c30ac79a42bacfb1b7b316bca6059a42a955054b42da17b14979bn,
      0x2ed6b69879e45cdacad8e910a2c14b65da42ef5f9fbd3061cf950c1b8a622380n,
    ]);
    const m = await withdrawMessage(nf, changeLeaf, 40n, ASSET, BOUND);
    const sig = await schnorrSign(SPENDER_ASK, NONCE, m);
    expect(await schnorrVerify(s.ak, sig, m)).toBe(true);
  });

  it("transfer: payment leaf, wrap, memo words and the payee's view", async () => {
    const s = await spender();
    const payeeAk = await fixedBase(PAYEE_ASK);
    const payeeNk = await fixedBase(PAYEE_NK);
    const view = await fixedBase(PAYEE_VIEW);
    const payment = await changeNote(
      40n,
      await keyOwner(payeeAk, payeeNk.x, PAYEE_TAG),
      PARENTS_HIDDEN,
      PAYMENT_EPH,
    );
    const paymentLeaf = await noteLeaf(payment);
    expect(paymentLeaf).toBe(
      0x222a28a4b053771ebbfc8109a03d8dc8b519a78e8b3d5696e848b24b082c2d42n,
    );
    const cek = await ecdhX(PAYMENT_EPH, s.c);
    const wrap = await wrapCek(cek, PAYMENT_EPH, view);
    expect(wrap).toBe(
      0x06968438cfa3b83f544af27f20bd8b27fe1d68e3b2a5a0c197cd4af19117b576n,
    );
    const ct = await encryptWords(
      cek,
      { leaf: paymentLeaf },
      paymentPlaintext(payment, payeeNk.x, MEMO),
    );
    expect([ct[0], ct[6]]).toEqual([
      0x1fc53e3357e2cb91d07e045606e180b1f4953199fce850bc68173bd533de1d04n,
      0x05449c3777243b43b23d1883c142af46ac634adc984843c2fc79e7cb18815747n,
    ]);
    const ephX = (await fixedBase(PAYMENT_EPH)).x;
    const recovered = await unwrapCek(wrap, PAYEE_VIEW, ephX);
    expect(recovered).toBe(cek);
    const pt = await decryptWords(recovered, { leaf: paymentLeaf }, ct);
    expect(pt.slice(5)).toEqual(MEMO);
    expect(pt[4]).toBe(payeeNk.x);
    expect(
      await noteLeaf({
        ...payment,
        ...unpackHead(pt[0], pt[1]),
        conditionsHash: pt[2],
        owner: pt[3],
      }),
    ).toBe(paymentLeaf);
    const change = await changeNote(
      60n,
      s.owner,
      packParents(1n, 0n),
      CHANGE_EPH,
    );
    const m = await transferMessage(
      await nullifier(SPENDER_NK, s.c, INPUT_PSI, 1n),
      paymentLeaf,
      view.x,
      MEMO,
      await noteLeaf(change),
      BOUND,
    );
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
  });

  it("join under one compliance key", async () => {
    const s = await spender();
    const a = note(30n, s.owner, 0x0a11cen, 0n, s.c.x);
    const b = note(70n, s.owner, 0x0b0b1en, 0n, s.c.x);
    const nfA = await nullifier(SPENDER_NK, s.c, a.psi, 1n);
    const nfB = await nullifier(SPENDER_NK, s.c, b.psi, 2n);
    expect(nfA).toBe(
      0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4n,
    );
    expect(nfB).toBe(
      0x0090adae1941ac0605a397aad74e032f8a6f81ddcf72890b4bbd07fa706ba2a4n,
    );
    const n0 = await node3(SIBLING, await noteLeaf(a), 0n);
    expect(await node3(n0, await noteLeaf(b), 1n)).toBe(
      0x0eb3b17f146a4922c917d687b65bf7e3d29e999f03f59e402c923b9009c7bf58n,
    );
    const out = await changeNote(
      100n,
      s.owner,
      packParents(1n, 2n),
      CHANGE_EPH,
    );
    const outLeaf = await noteLeaf(out);
    expect(outLeaf).toBe(
      0x0c9e8d0f7927d0a45cc6a620faef4eee6e31f75b375a643208d3ade864f4788fn,
    );
    const cek = await ecdhX(CHANGE_EPH, s.c);
    expect(cek).toBe(
      0x0e4a6160bbcdd5e1dca7158a7c928f11dc8914765bedd73deb0f0f6d2ceceaf2n,
    );
    expect(
      (
        await encryptWords(cek, { leaf: outLeaf }, selfPlaintext(out, s.nkX))
      )[4],
    ).toBe(0x0851b449b72c1e32da91712688bf770438d401f24e3ecf0bc940b43cf53380c4n);
    const m = await joinMessage(nfA, nfB, await noteLeaf(out), BOUND);
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
  });

  it("deposit and split: leaves and ciphertexts match the Noir KATs", async () => {
    const s = await spender();
    const self = async (n: Note, eph: bigint) =>
      encryptWords(
        await ecdhX(eph, s.c),
        { leaf: await noteLeaf(n) },
        selfPlaintext(n, s.nkX),
      );
    const deposit = await changeNote(100n, s.owner, 0n, CHANGE_EPH);
    expect(await noteLeaf(deposit)).toBe(
      0x030f7e7769f5732e8833acd1f9ea6be98a2cc677cc3c355c934551ea8fa2b870n,
    );
    const out1 = await changeNote(
      30n,
      s.owner,
      packParents(1n, 0n),
      CHANGE_EPH,
    );
    const out2 = await changeNote(
      70n,
      s.owner,
      packParents(1n, 0n),
      PAYMENT_EPH,
    );
    expect(await noteLeaf(out1)).toBe(
      0x2d5c47b4b2b42d8cda650146700e88d14c470d74f7fe6a415871083362827eaen,
    );
    expect(await noteLeaf(out2)).toBe(
      0x2e07390ba28e5bdf45fb41361816c8cdb220ab197820a569403a01d029f2f04bn,
    );
    const depositCt = await self(deposit, CHANGE_EPH);
    expect([depositCt[0], depositCt[4]]).toEqual([
      0x187e84ebcf8d6d1e22101a3e0389416c99e87d025bc9f1a11ec66bc59c2b57fen,
      0x239f8846f2ff952d9604192f371b1906aeda691c7a84821f350ed087dfcb8e72n,
    ]);
    expect((await self(out1, CHANGE_EPH))[0]).toBe(
      0x1db0b131061e6c4b7b47045d9ef0311c5fa1a8284938546f4b74e02a8a7f383bn,
    );
    expect((await self(out2, PAYMENT_EPH))[0]).toBe(
      0x19ce178582ce83491a828650b0fabe47cf7908eda91920f9b8372709b3318cffn,
    );
    const nf = await nullifier(SPENDER_NK, s.c, INPUT_PSI, 1n);
    const m = await splitMessage(
      nf,
      await noteLeaf(out1),
      await noteLeaf(out2),
      BOUND,
    );
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
  });
  it("posting: the posted core, its compliance ciphertext and its completion", async () => {
    const s = await spender();
    const posted = await changeNote(0n, s.owner, 0n, CHANGE_EPH);
    const empty: Note = { ...posted, assetId: 0n };
    const core = await noteCore(empty);
    expect(core).toBe(KAT_POSTING_CORE);
    const cek = await ecdhX(CHANGE_EPH, s.c);
    const ct = await encryptWords(cek, { core }, selfPlaintext(empty, s.nkX));
    expect(ct).toEqual(KAT_POSTING_CT);
    const full: Note = { ...empty, assetId: ASSET, value: 100n };
    const leaf = await leafOf(core, ASSET, 100n);
    expect(leaf).toBe(await noteLeaf(full));
    expect(leaf).toBe(KAT_DEPOSIT_LEAF);
    const complianceCek = await ecdhX(
      COMPLIANCE_SECRET,
      await pointFromX((await fixedBase(CHANGE_EPH)).x),
    );
    expect(
      await openNote(complianceCek, s.c.x, { ciphertext: ct, core }),
    ).toEqual({ note: empty, nkX: s.nkX, memo: null, seed: "core" });
    const completed = [
      (ct[0] + ASSET) % FR_MODULUS,
      (ct[1] + 100n) % FR_MODULUS,
      ...ct.slice(2),
    ];
    expect(completed.slice(0, 2)).toEqual(KAT_POSTING_COMPLETED_HEAD);
    expect(
      await openNote(complianceCek, s.c.x, {
        ciphertext: completed,
        leaf,
        core,
      }),
    ).toEqual({ note: full, nkX: s.nkX, memo: null, seed: "core" });
  });

  it("contract vectors: the owner matches NoteLib", async () => {
    const r = await recoveryWord(KAT_RK, 0n);
    expect(r).toBe(KAT_RECOVERY);
    const nkX = (await fixedBase(SPENDER_NK)).x;
    expect(await keyOwner(await fixedBase(SPENDER_ASK), nkX, r)).toBe(
      KAT_KEY_OWNER,
    );
  });
});

const KAT_CORE =
  0x15a902478071f70c9d4a62584831a0c955e50d6abc2570830179d8a5f4227ad4n;
// Noir posting tests.nr: the deposit fixture's note with asset and value left to the pool.
const KAT_POSTING_CORE =
  0x2852ba3d7eb240b45e753a59dfdb8959196d42f9fbe1bd3b560fe1fb88f6300an;
const KAT_POSTING_CT = [
  0x21b4318d9dbc8555ac9f69c73ebbf31556a82d3ca6cf3d826e8dcdce9fcaded2n,
  0x26a1ed892b1807663af7b62cb20a7654b8f73167136bbdb20b0a0b8b33c79909n,
  0x0546ce5326382f4f3d5af29998c5fada2ef1a6412b91d9f1c3e658545b3d751an,
  0x0afd4df2936e2d748a0665583b965eadf0307fad5ce19cacdd5d0f9d964e8799n,
  0x01d9245e652460de989f8fa463a3ce432b2d3e3ed27a613dc6372dd821887597n,
];
// Same literals in evm note-lib.test.ts (NoteLib.completeCiphertextHead with ASSET and 100).
const KAT_POSTING_COMPLETED_HEAD = [
  0x21b4318d9dbc8555ac9f69c850f0498de6ba61931f5f4fb6c5065de0d4215762n,
  0x26a1ed892b1807663af7b62cb20a7654b8f73167136bbdb20b0a0b8b33c7996dn,
];
const KAT_DEPOSIT_LEAF =
  0x030f7e7769f5732e8833acd1f9ea6be98a2cc677cc3c355c934551ea8fa2b870n;
const KAT_KEY_OWNER =
  0x218595f2a66cc4fabc57e3898e10ce00add660e30ceccc089dc888bb5d4df0c1n;

// Noir keys.nr recovery_and_authority_known_answers and the owner known answers; the same literals in evm
// note-lib.test.ts.
const KAT_RK = 0x7e5c0en;
const KAT_RECOVERY =
  0x221b8757ee2cae023850ade2621e292302adc3a68359d1db9487eee6ae6838bcn;
const KAT_AUTHORITY =
  0x10202cc6c4e6b6240ef63455d7190343c0d178c9476085f14d3607afbc433855n;
const KAT_ACCOUNT_HANDLE =
  0x11b602deb9dc0447a72666ea32c80cbaa1f502aa581b7e318c75cbde95984267n;
const KAT_ACCOUNT_OWNER =
  0x24cc0676b03f534315144c53a24d5fd82cc9e5ea8f505266032b47c4c876a6d2n;

describe("owner tag", () => {
  it("R, W and both owner forms reproduce the Noir known answers", async () => {
    const r = await recoveryWord(KAT_RK, 0n);
    expect(r).toBe(KAT_RECOVERY);
    expect(r).toBe(
      (await taggedHash(TAG.RECOVERY, [fr(KAT_RK), fr(0n)])).toBigInt(),
    );
    const akD = await fixedBase(3n);
    const w = await authorityWord(akD, r);
    expect(w).toBe(KAT_AUTHORITY);
    expect(
      await accountOwner(KAT_ACCOUNT_HANDLE, (await fixedBase(42n)).x, w),
    ).toBe(KAT_ACCOUNT_OWNER);
    expect(
      await keyOwner(await fixedBase(1n), (await fixedBase(8n)).x, r),
    ).toBe(KAT_KEY_OWNER);
  });

  it("a key owner commits to AK.x only, and the tag moves both owner forms", async () => {
    const ak = await fixedBase(3n);
    const nkX = (await fixedBase(8n)).x;
    const owner = await keyOwner(ak, nkX, KAT_RECOVERY);
    expect(await keyOwner(negate(ak), nkX, KAT_RECOVERY)).toBe(owner);
    expect(await keyOwner(ak, nkX, KAT_RECOVERY + 1n)).not.toBe(owner);
    expect(await accountOwner(0x11n, nkX, KAT_AUTHORITY)).not.toBe(
      await accountOwner(0x11n, nkX, KAT_AUTHORITY + 1n),
    );
  });

  it("refuses a zero tag, a zero recovery word under W, a zero rk and an over-wide payout", async () => {
    const ak = await fixedBase(3n);
    const nkX = (await fixedBase(8n)).x;
    await expect(keyOwner(ak, nkX, 0n)).rejects.toThrow(NoteFormatError);
    await expect(accountOwner(0x11n, nkX, 0n)).rejects.toThrow(NoteFormatError);
    await expect(authorityWord(ak, 0n)).rejects.toThrow(
      /account recovery word R/,
    );
    await expect(recoveryWord(0n, 0n)).rejects.toThrow(NoteFormatError);
    await expect(recoveryWord(KAT_RK, 1n << 160n)).rejects.toThrow(
      /160-bit address/,
    );
    expect(await recoveryWord(KAT_RK, (1n << 160n) - 1n)).not.toBe(
      KAT_RECOVERY,
    );
  });
});
