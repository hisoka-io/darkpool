import { Fr } from "@aztec/foundation/fields";
import {
  AffinePoint,
  FR_MODULUS,
  GrumpkinError,
  ecdhX,
  fixedBase,
} from "./grumpkin.js";
import { Note, packedHead, psiFromCek } from "./note.js";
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

export async function encryptWords(
  cek: bigint,
  words: bigint[],
): Promise<bigint[]> {
  return (await encrypt(fr(cek), words.map(fr))).map((w) => w.toBigInt());
}

export async function decryptWords(
  cek: bigint,
  words: bigint[],
): Promise<bigint[]> {
  return (await decrypt(fr(cek), words.map(fr))).map((w) => w.toBigInt());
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
