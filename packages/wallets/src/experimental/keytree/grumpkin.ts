import { Field } from "@noble/curves/abstract/modular";
import {
  type ProjPointType,
  weierstrassPoints,
} from "@noble/curves/abstract/weierstrass";

/** Grumpkin, the curve embedded in BN254 (barretenberg `ecc/curves/grumpkin`): y^2 = x^3 - 17 over the BN254
 *  scalar field P, prime order Q (the BN254 base field modulus), cofactor 1, generator (1, sqrt(-16)). */
export const GRUMPKIN_P =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const GRUMPKIN_Q =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const GENERATOR_Y =
  17631683881184975370165255887551781615748388533673675138860n;

const Fp = Field(GRUMPKIN_P);
const { ProjectivePoint } = weierstrassPoints({
  Fp,
  a: 0n,
  b: Fp.neg(17n),
  n: GRUMPKIN_Q,
  h: 1n,
  Gx: 1n,
  Gy: GENERATOR_Y,
});

type Projective = ProjPointType<bigint>;

export interface GrumpkinPoint {
  readonly x: bigint;
  readonly y: bigint;
}

export class GrumpkinError extends Error {
  constructor(message: string) {
    super(`grumpkin: ${message}`);
  }
}

function toAffine(point: Projective, context: string): GrumpkinPoint {
  if (point.equals(ProjectivePoint.ZERO)) {
    throw new GrumpkinError(`${context} is the identity`);
  }
  const { x, y } = point.toAffine();
  return { x, y };
}

function fromAffine(point: GrumpkinPoint, context: string): Projective {
  const projective = ProjectivePoint.fromAffine({ x: point.x, y: point.y });
  try {
    projective.assertValidity();
  } catch (cause) {
    throw new GrumpkinError(
      `${context} (${point.x}, ${point.y}) is not a Grumpkin point: ${String(cause)}`,
    );
  }
  return projective;
}

function scalarModQ(scalar: bigint, context: string): bigint {
  const reduced = ((scalar % GRUMPKIN_Q) + GRUMPKIN_Q) % GRUMPKIN_Q;
  if (reduced === 0n) {
    throw new GrumpkinError(`${context} is zero modulo the group order`);
  }
  return reduced;
}

export const GENERATOR: GrumpkinPoint = { x: 1n, y: GENERATOR_Y };

export function mulBase(scalar: bigint, context = "scalar"): GrumpkinPoint {
  return toAffine(
    ProjectivePoint.BASE.multiply(scalarModQ(scalar, context)),
    `${context} * G`,
  );
}

export function mul(
  point: GrumpkinPoint,
  scalar: bigint,
  context = "scalar",
): GrumpkinPoint {
  return toAffine(
    fromAffine(point, context).multiply(scalarModQ(scalar, context)),
    `${context} * P`,
  );
}

export function add(a: GrumpkinPoint, b: GrumpkinPoint): GrumpkinPoint {
  return toAffine(fromAffine(a, "a").add(fromAffine(b, "b")), "a + b");
}

export function sub(a: GrumpkinPoint, b: GrumpkinPoint): GrumpkinPoint {
  return toAffine(fromAffine(a, "a").subtract(fromAffine(b, "b")), "a - b");
}

export function assertOnCurve(point: GrumpkinPoint, context: string): void {
  fromAffine(point, context);
}

export function equalPoints(a: GrumpkinPoint, b: GrumpkinPoint): boolean {
  return a.x === b.x && a.y === b.y;
}
