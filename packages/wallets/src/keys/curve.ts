import {
  type AffinePoint,
  add,
  assertValidKey,
  fixedBase,
  JUBJUB_ORDER,
  JubjubError,
  negate,
  pointFromX,
} from "../note/jubjub.js";

export function modOrder(s: bigint): bigint {
  const r = s % JUBJUB_ORDER;
  return r < 0n ? r + JUBJUB_ORDER : r;
}

function nonZeroResidue(s: bigint, role: string): bigint {
  const r = modOrder(s);
  if (r === 0n) throw new JubjubError(`${role} is zero modulo the group order`);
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

export async function isJubjubX(x: bigint): Promise<boolean> {
  try {
    await pointFromX(x);
    return true;
  } catch (err) {
    if (err instanceof JubjubError) return false;
    throw err;
  }
}

export function samePoint(a: AffinePoint, b: AffinePoint): boolean {
  return a.x === b.x && a.y === b.y;
}
