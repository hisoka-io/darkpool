import { describe, it, expect } from "vitest";
import { poseidon2Hash } from "../crypto/Poseidon.js";
import { Fr } from "../crypto/fields.js";
import { keccak256, toUtf8Bytes } from "ethers";
import {
  CORE_WIDTH,
  GENERATOR,
  GRUMPKIN_ORDER,
  FR_MODULUS,
  LEAF_WIDTH,
  NOTE_VERSION,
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
  swapLeg,
  swapSideMessage,
  taggedHash,
  transferMessage,
  unpackHead,
  unwrapCek,
  withdrawMessage,
  wrapCek,
} from "../note/index.js";

const fr = (v: bigint): Fr => new Fr(v);
// The challenge domain keeps the value the circuits pin: its label reduced by the BN254 scalar field modulus.
const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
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
    noteVersion: NOTE_VERSION,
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
      BigInt(keccak256(toUtf8Bytes("hisoka.frost.grumpkin"))) % BN254_FR,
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
      0x2d7646f06bef55390756551de81098ad1871b4a3362bc898c1e82bf3d3d7dbefn,
    );
  });

  it("reproduces the Noir tagged-hash and keystream KATs", async () => {
    expect(
      (await taggedHash(TAG.OWNER, [fr(1n), fr(2n), fr(3n)])).toBigInt(),
    ).toBe(0x3be55bc8f3e3c8498ac5bccc3600b7303c9ddcdf8a13991960ff6b7d9e194a8an);
    const nine = Array.from({ length: 9 }, (_, i) => fr(BigInt(i + 1)));
    expect((await taggedHash(TAG.LEAF, nine)).toBigInt()).toBe(
      0x5de38faab1f9614b3a267e3993036f7e6bbbcf3fb275d96c927fbe1cbc1343dbn,
    );
    expect((await taggedHash(TAG.PSI, [fr(7n)])).toBigInt()).toBe(
      0x5e969d26914a3aefa4b31427f9a26afda0cc8bd7f469f35ba080e41f6b349affn,
    );
    const ks = (await keystream(TAG.ENC, fr(0x1234n), fr(0x5678n), 7)).map(
      (k) => k.toBigInt(),
    );
    expect([ks[0], ks[3], ks[6]]).toEqual([
      0x227e2dbaa88023402a54c72cba701623a724e373d9e10decb6675e40fcfdbc9cn,
      0x056ffe21dbe70aa1bc3bf1596ad8551ee21d872883b6ecf79a82efde880253c2n,
      0x4c67c82c5ff471fa598d8de7b2f1be29a82b80041cfd7631203460af5d395cfen,
    ]);
    const core = (
      await keystream(TAG.ENC_CORE, fr(0x1234n), fr(0x5678n), 7)
    ).map((k) => k.toBigInt());
    expect([core[0], core[6]]).toEqual([
      0x6b3f9048c9539968657b813bddc4947a879aae034c203ca25aee1caf3a4b67d0n,
      0x3041b0fbc969bd964260ce69913cb5a790c8120f5f87e34af760be6225f1b73bn,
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
      [TAG.MSG_SWAP_SIDE, 9n],
      [TAG.SWAP_LEG, 3n],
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

  // Expected words from the Python model's sponge (howl_model.py) under the two swap tags.
  it("seals a swap leg and signs a swap side as kage_side.circom does", async () => {
    expect(await swapLeg(1n, 2n, 3n)).toBe(
      0x19aa3e135a3b1c97603ddea525ed932739a28e26f0befa46b9a7a59b46f37eaan,
    );
    expect(await swapLeg(7n, 60n, 0x5a17n)).toBe(
      0x180782c77fea43cfa746ebb274e4324976639f6621e25f2625cd1610fd5569f0n,
    );
    expect(
      await swapSideMessage({
        nullifier: 1n,
        changeLeaf: 2n,
        receivedLeaf: 3n,
        feeLeaf: 4n,
        feeTag: 5n,
        giveLeg: 6n,
        wantLeg: 7n,
        partner: 8n,
        boundParamsHash: 9n,
      }),
    ).toBe(0x30e8113098b80b311035badf7d173589a2e4687110ac44a616aea72cc6ac6343n);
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

  it("reproduces the core, leaf and head known answers of the circuit model", async () => {
    expect(await noteCore(kat)).toBe(KAT_CORE);
    expect(await noteLeaf(kat)).toBe(
      0x411f924bad29d46ecccc8c65ef23cef1c59135f75a12b8722e2cc66ecbb41251n,
    );
    expect(packedHead(kat)).toEqual([
      0x2000000000000000000011234567890123456789012345678901234567890n,
      0x40000000200000000000000000000000000000064n,
    ]);
  });

  it("pins the core at seven fields and the leaf at three", async () => {
    expect(CORE_WIDTH).toBe(7);
    expect(LEAF_WIDTH).toBe(3);
    expect(corePreimage(kat)).toEqual([
      NOTE_VERSION,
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
          [NOTE_VERSION, 0n, 0n, 0x11n, 0x22n, 0x400000002n, 0x33n].map(fr),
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
        noteVersion: NOTE_VERSION,
        noteType: 1n,
        assetId: ASSET,
        value: (1n << 128n) - 1n,
        parents,
      });
    }
    for (const other of [NOTE_VERSION - 1n, NOTE_VERSION + 1n]) {
      expect(() => unpackHead(other << 240n, 0n)).toThrow(
        `unsupported note version ${other} (expected ${NOTE_VERSION})`,
      );
    }
    expect(() => packParents(1n << 32n, 0n)).toThrow("u32");
    expect(() =>
      unpackHead(NOTE_VERSION << 240n, (PARENTS_HIDDEN + 1n) << 128n),
    ).toThrow("is unassigned");
  });

  it("refuses parents at and above 2^65, reserved for a later payload version", () => {
    expect(PARENTS_RESERVED).toBe(2n * PARENTS_HIDDEN);
    const head = (parents: bigint) => () =>
      unpackHead(NOTE_VERSION << 240n, (parents << 128n) + 7n);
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
      0x32179fa6022bcc4897b3df855dc339f3276d62ded5b1c3718566a44035e150b2n,
      0x161d34e9ef629c05a984ec2721fe638175eca00a9c623e5fe40780bb511317ddn,
    ]);
    expect(full.slice(0, 2)).toEqual([
      0x32179fa6022bcc4897b3df866ff7906bb77f97354e41d5a5dbdf34526a37c942n,
      0x161d34e9ef629c05a984ec2721fe638175eca00a9c623e5fe40780bb51131805n,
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
    expect(e0).toBe(NOTE_VERSION << 240n);
    expect(e1).toBe(0x400000002n << 128n);
  });
});

describe("note Grumpkin keys and signatures", () => {
  it("matches the Jubjub generator, stored as (Edwards y, Edwards x), and keeps the subgroup order below the field", () => {
    expect(GENERATOR).toEqual({
      x: 0x1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aan,
      y: 0x11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122bn,
    });
    expect(isOnCurve({ x: 0n, y: 0n })).toBe(false);
    expect(isOnCurve({ x: 1n, y: 0n })).toBe(true);
    expect(GRUMPKIN_ORDER < FR_MODULUS).toBe(true);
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

// The same key, nonce and message signed by the Python model under the 252-bit challenge word.
const TS_SIGNATURE = {
  r: {
    x: 0x1890cedb363a6381369d717903c2153fdbe00090c2ef999bc282ecfa61e4b505n,
    y: 0x3c0cb7f2614227fd0ab677fd6ccd20ef8578c2aed49d52ed4aa1a0d7d8777598n,
  },
  z: 0x0becb0a7bd7f48b0cf745608b46f19712365b98c1e3f150c2dee91191987e3e3n,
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
      0x6736d0a49f85300a932d476d6bc5b21b9cffb5a0e6ba2bdb91eba9c95e9e31ban,
    );
    const nf = await nullifier(SPENDER_NK, s.c, INPUT_PSI, 1n);
    expect(nf).toBe(
      0x0d849eeec678c38e3d84e1dfbba9e65f85cbad2be1dfb63b3b5c0ddbc5441610n,
    );
    expect(await node3(SIBLING, await noteLeaf(old), 0n)).toBe(
      0x35450301a6400a21b94eb18edb39bf879f12d1d148bda79cf2d5d53aec8115d8n,
    );
    const change = await changeNote(
      60n,
      s.owner,
      packParents(1n, 0n),
      CHANGE_EPH,
    );
    const changeLeaf = await noteLeaf(change);
    expect(changeLeaf).toBe(
      0x2983c63adfaed8cd88fadddf60ad189d6fc9c0e0fcbf13baa6be38eafd6d6bbcn,
    );
    const cek = await ecdhX(CHANGE_EPH, s.c);
    const ct = await encryptWords(
      cek,
      { leaf: changeLeaf },
      selfPlaintext(change, s.nkX),
    );
    expect([ct[0], ct[4]]).toEqual([
      0x2157ba75e948f11e7ada9e038f0f025945cb0513cf7a022851b53b272856d234n,
      0x28eecd633ce72980f0e821ca7523a620a03a3b0712400874b7ee03c46394ef68n,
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
      0x61a6caff33e4e624bfb20cb1da0057782e7e10cdb46a6b52632d79c9ea18ab73n,
    );
    const cek = await ecdhX(PAYMENT_EPH, s.c);
    const wrap = await wrapCek(cek, PAYMENT_EPH, view);
    expect(wrap).toBe(
      0x6413231757465ed3dd8cce3527a8b7650e6e7e9f515f77ca3aab06cf027e4604n,
    );
    const ct = await encryptWords(
      cek,
      { leaf: paymentLeaf },
      paymentPlaintext(payment, payeeNk.x, MEMO),
    );
    expect([ct[0], ct[6]]).toEqual([
      0x4e61a774c401419d732fc59dff4723a9d92d774615bd6e74aa2d0b8386b02164n,
      0x0a86658052c9308b9bd0ec537b8c52ba0a628a100231e2e574881150e0573a35n,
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
      0x0d849eeec678c38e3d84e1dfbba9e65f85cbad2be1dfb63b3b5c0ddbc5441610n,
    );
    expect(nfB).toBe(
      0x5ab4cfa5e420b2f00438036868cb499138bc53d6e6d747e273aca1f53e1d943en,
    );
    const n0 = await node3(SIBLING, await noteLeaf(a), 0n);
    expect(await node3(n0, await noteLeaf(b), 1n)).toBe(
      0x6338bb3185d5b42966aadf364e60262fae93f59e0b9638774412d0db88ce892an,
    );
    const out = await changeNote(
      100n,
      s.owner,
      packParents(1n, 2n),
      CHANGE_EPH,
    );
    const outLeaf = await noteLeaf(out);
    expect(outLeaf).toBe(
      0x139e14a9c424acadbc5f1140c5757fa0f21db2612758ed838a22a2923d63949dn,
    );
    const cek = await ecdhX(CHANGE_EPH, s.c);
    expect(cek).toBe(
      0x1a6f71cfcaeb53c0a14fffbc0539e611de07e9a59deba22e49f67b6c3dbf24a9n,
    );
    expect(
      (
        await encryptWords(cek, { leaf: outLeaf }, selfPlaintext(out, s.nkX))
      )[4],
    ).toBe(0x35c600121a4d5106f8400b190f20b0a0829ba9d4b6ed78bca83f67eb49897398n);
    const m = await joinMessage(nfA, nfB, await noteLeaf(out), BOUND);
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
  });

  it("deposit and split: leaves and ciphertexts match the circuit model's known answers", async () => {
    const s = await spender();
    const self = async (n: Note, eph: bigint) =>
      encryptWords(
        await ecdhX(eph, s.c),
        { leaf: await noteLeaf(n) },
        selfPlaintext(n, s.nkX),
      );
    const deposit = await changeNote(100n, s.owner, 0n, CHANGE_EPH);
    expect(await noteLeaf(deposit)).toBe(
      0x54eba09eb814936960b7e9b06d346f549c44a15fedc347853eb65a256789771an,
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
      0x65216b238869b8617838b45f848de09a88cdbb6304ff76eabbba6ba884a09acan,
    );
    expect(await noteLeaf(out2)).toBe(
      0x0159fef8f622fb1424c8893c5b9bcae92664a03246c987327764bf871a9e7212n,
    );
    const depositCt = await self(deposit, CHANGE_EPH);
    expect([depositCt[0], depositCt[4]]).toEqual([
      0x4a5a84406df105f41a2291f432d4f48995a0da7431c934e943024b0340f9f058n,
      0x1c29131733f3ec8efcda84a33d8aa2737cac61efc9ee0515011b4a9743804bedn,
    ]);
    expect((await self(out1, CHANGE_EPH))[0]).toBe(
      0x292a381112e37b6bac91e25a6e0fa8cca96a9166206934e4b74bbece7ecd8de8n,
    );
    expect((await self(out2, PAYMENT_EPH))[0]).toBe(
      0x692aae2248f1867b32ea819e108b09bdc7d6025d9ac4a71885161d90342344bfn,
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
  0x3ba0abc4b28e1440a7f72f5dd7aba366bbfde9a82937bd2f0bdbc878cc75bd1dn;
// The deposit fixture's note with asset and value left to the pool, as the circuit model gives it.
const KAT_POSTING_CORE =
  0x56856eea934a49964736cb9341b49d43c99c6c173f565c515d8e6bb9e65ae793n;
const KAT_POSTING_CT = [
  0x1c1574d3abc55c3714c3c1c3d8ed7851522335d6e577cecc9a3863e6d6f99370n,
  0x0cafff74ee3f46ce400b00f236a8638f1eab28c9d81882e42000cb27b5da6063n,
  0x008b3efdd436845b4972a4ec9b3303507a65648293df471680d9ee2540f9e2c3n,
  0x3cb1fdb4d4b9d667bbfaddd6d4171223a4f0527b9398dbba995127c7d0d44a31n,
  0x3efb1d32958ae45907c93b9cdb5a5ef5c8e04de581c9994f5736c2db7303078an,
];
// Same literals in evm note-lib.test.ts (NoteLib.completeCiphertextHead with ASSET and 100).
const KAT_POSTING_COMPLETED_HEAD = [
  0x1c1574d3abc55c3714c3c1c4eb21cec9e2356a2d5e07e100f0b0f3f90b500c00n,
  0x0cafff74ee3f46ce400b00f236a8638f1eab28c9d81882e42000cb27b5da60c7n,
];
const KAT_DEPOSIT_LEAF =
  0x54eba09eb814936960b7e9b06d346f549c44a15fedc347853eb65a256789771an;
const KAT_KEY_OWNER =
  0x1914e410d28f3e654643aa7a5abf0df909e3be9b8834641dce85f99dcd10d925n;

// Noir keys.nr recovery_and_authority_known_answers and the owner known answers; the same literals in evm
// note-lib.test.ts.
const KAT_RK = 0x7e5c0en;
const KAT_RECOVERY =
  0x5e3fcbd8f92a058d638d6992c5b9a655b88f28811eddf2865991694816117ff2n;
const KAT_AUTHORITY =
  0x155b0d033a11cec5e928bb5dd5e4ce174bc255d16af53a15bbef9ca55128048an;
const KAT_ACCOUNT_HANDLE =
  0x0a27439021492fb5f86a2f1cfb0e82d3533ca427071dfb54dc8f40e3ac6c383bn;
const KAT_ACCOUNT_OWNER =
  0x0780aa41a8f6f88751d4ab9d6fb1a9a751269882f4cf89a79a443018d352d5d0n;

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
