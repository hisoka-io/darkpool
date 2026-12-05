import {
  type AffinePoint,
  add,
  fixedBase,
  FR_MODULUS,
  GRUMPKIN_ORDER,
  GrumpkinError,
  negate,
  pointFromX,
} from "../note/grumpkin.js";

// Key-tree scalars live mod q (Grumpkin's group order) while the note library's fixedBase takes a non-zero element of
// Fr (p < q). A scalar s in [p, q) is applied as -((q - s) * G), which is the same point.
export function modOrder(s: bigint): bigint {
  const r = s % GRUMPKIN_ORDER;
  return r < 0n ? r + GRUMPKIN_ORDER : r;
}

export async function mulBaseModOrder(
  scalar: bigint,
  role: string,
): Promise<AffinePoint> {
  const s = modOrder(scalar);
  if (s === 0n)
    throw new GrumpkinError(`${role} is zero modulo the group order`);
  return s < FR_MODULUS
    ? fixedBase(s)
    : negate(await fixedBase(GRUMPKIN_ORDER - s));
}

// The scalar below p whose point has the same x as s * G: s itself, or q - s when s lies in [p, q). Where only x is
// read (ECDH, NK.x in an owner, the nullifier), the two are interchangeable.
export function xOnlyScalar(s: bigint, role: string): bigint {
  const r = modOrder(s);
  if (r === 0n)
    throw new GrumpkinError(`${role} is zero modulo the group order`);
  return r < FR_MODULUS ? r : GRUMPKIN_ORDER - r;
}

export async function subPoints(
  a: AffinePoint,
  b: AffinePoint,
): Promise<AffinePoint> {
  return add(a, negate(b));
}

export async function isGrumpkinX(x: bigint): Promise<boolean> {
  try {
    await pointFromX(x);
    return true;
  } catch (err) {
    if (err instanceof GrumpkinError) return false;
    throw err;
  }
}

export function samePoint(a: AffinePoint, b: AffinePoint): boolean {
  return a.x === b.x && a.y === b.y;
}
