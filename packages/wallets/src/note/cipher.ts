import { Fr } from "@aztec/foundation/fields";
import {
  AffinePoint,
  FR_MODULUS,
  GrumpkinError,
  ecdhX,
  fixedBase,
} from "./grumpkin.js";
import {
  Note,
  NoteFormatError,
  leafOf,
  noteCore,
  packedHead,
  psiFromCek,
  unpackHead,
} from "./note.js";
import { decrypt, encrypt, taggedHash } from "./sponge.js";
import { TAG } from "./tags.js";

// Ciphertext: 5 words for a self output, 7 for a payment output (two memo words). MUST match Noir mint.nr.
export const SELF_WORDS = 5;
export const PAYMENT_WORDS = 7;

const fr = (v: bigint): Fr => new Fr(v);

export function selfPlaintext(note: Note, nkX: bigint): bigint[] {
  const [w0, w1] = packedHead(note);
  return [w0, w1, note.conditionsHash, note.owner, nkX];
}

export function paymentPlaintext(
  note: Note,
  nkX: bigint,
  memo: [bigint, bigint],
): bigint[] {
  return [...selfPlaintext(note, nkX), memo[0], memo[1]];
}

export async function cekFor(
  eph: bigint,
  compliancePk: AffinePoint,
): Promise<bigint> {
  return ecdhX(eph, compliancePk);
}

// The keystream seed: a minted note's public leaf, or a partial note's public core (its circuit never sees asset or
// value, and the pool adds both at completion). MUST match Noir mint.nr.
export type KeystreamSeed = { leaf: bigint } | { core: bigint };

function seedOf(seed: KeystreamSeed): [bigint, Fr] {
  return "leaf" in seed
    ? [TAG.ENC, fr(seed.leaf)]
    : [TAG.ENC_CORE, fr(seed.core)];
}

export async function encryptWords(
  cek: bigint,
  seed: KeystreamSeed,
  words: bigint[],
): Promise<bigint[]> {
  const [tag, word] = seedOf(seed);
  return (await encrypt(tag, fr(cek), word, words.map(fr))).map((w) =>
    w.toBigInt(),
  );
}

export async function decryptWords(
  cek: bigint,
  seed: KeystreamSeed,
  words: bigint[],
): Promise<bigint[]> {
  const [tag, word] = seedOf(seed);
  return (await decrypt(tag, fr(cek), word, words.map(fr))).map((w) =>
    w.toBigInt(),
  );
}

export class NoteDecryptError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NoteDecryptError";
  }
}

// One on-chain output as a decryptor sees it. A minted note carries its leaf. A posted partial note carries its
// core and no leaf yet. A completed partial note carries its leaf and the core its completion references.
export interface NoteRow {
  ciphertext: bigint[];
  leaf?: bigint;
  core?: bigint;
}

export interface OpenedNote {
  note: Note;
  nkX: bigint;
  memo: [bigint, bigint] | null;
  seed: "leaf" | "core";
}

function noteFromPlaintext(
  pt: bigint[],
  psi: bigint,
  cMintX: bigint,
): Note | null {
  try {
    const head = unpackHead(pt[0], pt[1]);
    return {
      noteVersion: head.noteVersion,
      assetId: head.assetId,
      noteType: head.noteType,
      conditionsHash: pt[2],
      value: head.value,
      owner: pt[3],
      psi,
      parents: head.parents,
      cMintX,
    };
  } catch (err) {
    if (err instanceof NoteFormatError) return null;
    throw err;
  }
}

// Seed selection: a row with a leaf is tried under the leaf seed first, then under the core seed when the row also
// carries a core; a row with only a core is tried under the core seed. An attempt is accepted only when the
// decrypted note hashes back to the row's leaf and, under the core seed, to its core. A wrong seed decrypts to
// field noise, so it fails that check and is never returned. cMintX is the x of the compliance key the note was
// minted under.
// The leaf and core authenticate words 0 to 3 and psi. A core does not cover asset and value, so a row with no leaf
// opens only with both 0, as every posting proves them. Word 4 (NK.x) and the memo words are covered only by the
// event they were read from; an owner or payee passes its own NK.x as expectNkX to refuse an altered word 4.
export async function openNote(
  cek: bigint,
  cMintX: bigint,
  row: NoteRow,
  expectNkX?: bigint,
): Promise<OpenedNote> {
  const n = row.ciphertext.length;
  if (n !== SELF_WORDS && n !== PAYMENT_WORDS)
    throw new NoteDecryptError(
      `ciphertext has ${n} words; a note has ${SELF_WORDS} or ${PAYMENT_WORDS}`,
    );
  if (row.leaf === undefined && row.core === undefined)
    throw new NoteDecryptError("a row needs its leaf, its core or both");
  const psi = await psiFromCek(cek);
  const seeds: KeystreamSeed[] = [];
  if (row.leaf !== undefined) seeds.push({ leaf: row.leaf });
  if (row.core !== undefined) seeds.push({ core: row.core });
  for (const seed of seeds) {
    const pt = await decryptWords(cek, seed, row.ciphertext);
    const note = noteFromPlaintext(pt, psi, cMintX);
    if (note === null) continue;
    const core = await noteCore(note);
    if ("core" in seed && core !== seed.core) continue;
    if (
      row.leaf !== undefined &&
      (await leafOf(core, note.assetId, note.value)) !== row.leaf
    )
      continue;
    if (row.leaf === undefined && (note.assetId !== 0n || note.value !== 0n))
      throw new NoteDecryptError(
        `a row with no leaf opens with asset id 0x${note.assetId.toString(16)} and value ${note.value}; a posting carries neither, so the row was altered`,
      );
    if (expectNkX !== undefined && pt[4] !== expectNkX)
      throw new NoteDecryptError(
        `word 4 NK.x 0x${pt[4].toString(16)} is not the expected 0x${expectNkX.toString(16)}, so the row was altered`,
      );
    return {
      note,
      nkX: pt[4],
      memo: n === PAYMENT_WORDS ? [pt[5], pt[6]] : null,
      seed: "leaf" in seed ? "leaf" : "core",
    };
  }
  throw new NoteDecryptError(
    `ciphertext does not open to ${
      row.leaf !== undefined ? `leaf 0x${row.leaf.toString(16)}` : ""
    }${row.leaf !== undefined && row.core !== undefined ? " or " : ""}${
      row.core !== undefined ? `core 0x${row.core.toString(16)}` : ""
    } under this content key and C_mint.x 0x${cMintX.toString(16)}`,
  );
}

async function wrapPad(shared: bigint): Promise<bigint> {
  return (await taggedHash(TAG.WRAP, [fr(shared)])).toBigInt();
}

export async function wrapCek(
  cek: bigint,
  eph: bigint,
  payeeView: AffinePoint,
): Promise<bigint> {
  return (cek + (await wrapPad(await ecdhX(eph, payeeView)))) % FR_MODULUS;
}

// Either square root works: the shared x does not depend on the sign of eph_pub.y.
export async function pointFromX(x: bigint): Promise<AffinePoint> {
  const rhs = (((x * x * x - 17n) % FR_MODULUS) + FR_MODULUS) % FR_MODULUS;
  const y = await new Fr(rhs).sqrt();
  if (y === null)
    throw new GrumpkinError(
      `x = 0x${x.toString(16)} is not the x of a Grumpkin point`,
    );
  return { x, y: y.toBigInt() };
}

export async function unwrapCek(
  cekWrap: bigint,
  viewKey: bigint,
  ephX: bigint,
): Promise<bigint> {
  const pad = await wrapPad(await ecdhX(viewKey, await pointFromX(ephX)));
  return (((cekWrap - pad) % FR_MODULUS) + FR_MODULUS) % FR_MODULUS;
}

export interface MintedOutput {
  leafPsi: bigint;
  ephX: bigint;
  cek: bigint;
}

// psi and eph_pub.x for an output minted under eph: what the circuit asserts against the leaf.
export async function mintPsi(
  eph: bigint,
  compliancePk: AffinePoint,
): Promise<MintedOutput> {
  const cek = await cekFor(eph, compliancePk);
  return {
    leafPsi: await psiFromCek(cek),
    ephX: (await fixedBase(eph)).x,
    cek,
  };
}
