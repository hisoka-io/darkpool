import { type AffinePoint, FR_MODULUS } from "../../note/grumpkin.js";

/** The point of order 2: on the curve, outside the prime-order subgroup. */
export const ORDER_TWO: AffinePoint = { x: FR_MODULUS - 1n, y: 0n };

/** `p` plus the point of order 2: on the curve, and in the prime-order subgroup only if `p` is not. */
export function offSubgroup(p: AffinePoint): AffinePoint {
  return { x: FR_MODULUS - p.x, y: (FR_MODULUS - p.y) % FR_MODULUS };
}
