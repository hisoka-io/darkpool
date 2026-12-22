import {
  type AffinePoint,
  add,
  assertValidKey,
  fixedBase,
  GRUMPKIN_ORDER,
  GrumpkinError,
  negate,
  pointFromX,
} from "../note/grumpkin.js";

export function modOrder(s: bigint): bigint {
  const r = s % GRUMPKIN_ORDER;
  return r < 0n ? r + GRUMPKIN_ORDER : r;
}

function nonZeroResidue(s: bigint, role: string): bigint {
  const r = modOrder(s);
  if (r === 0n)
    throw new GrumpkinError(`${role} is zero modulo the group order`);
  return r;
}

export async function mulBaseModOrder(
  scalar: bigint,
  role: string,
): Promise<AffinePoint> {
  return fixedBase(nonZeroResidue(scalar, role));
}

export function xOnlyScalar(s: bigint, role: string): bigint {
  return nonZeroResidue(s, role);
}

export async function subPoints(
  a: AffinePoint,
  b: AffinePoint,
): Promise<AffinePoint> {
  assertValidKey(a, "minuend");
  assertValidKey(b, "subtrahend");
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
