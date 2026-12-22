import { Field, FpLegendre } from "@noble/curves/abstract/modular";
import { getAddress } from "ethers";

const MODULUS =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const HEX_DIGITS = 64;
const Fp = Field(MODULUS);

/** An element of the BLS12-381 scalar field. */
export class Fr {
  static readonly MODULUS = MODULUS;
  static readonly ZERO = new Fr(0n);

  private readonly value: bigint;

  constructor(value: bigint | number | boolean) {
    if (
      typeof value !== "bigint" &&
      typeof value !== "number" &&
      typeof value !== "boolean"
    ) {
      throw new Error(
        `Type '${typeof value}' with value '${String(value)}' passed to Fr ctor.`,
      );
    }
    const v = BigInt(value);
    if (v >= MODULUS) {
      throw new Error(
        `Value 0x${v.toString(16)} is greater or equal to field modulus.`,
      );
    }
    if (v < 0n) throw new Error(`Value 0x${v.toString(16)} is negative.`);
    this.value = v;
  }

  toBigInt(): bigint {
    return this.value;
  }

  toString(): string {
    return `0x${this.value.toString(16).padStart(HEX_DIGITS, "0")}`;
  }

  toJSON(): string {
    return this.toString();
  }

  equals(rhs: Fr): boolean {
    return this.value === rhs.value;
  }

  isZero(): boolean {
    return this.value === 0n;
  }

  add(rhs: Fr): Fr {
    return new Fr((this.value + rhs.value) % MODULUS);
  }

  sub(rhs: Fr): Fr {
    const d = this.value - rhs.value;
    return new Fr(d < 0n ? d + MODULUS : d);
  }

  mul(rhs: Fr): Fr {
    return new Fr((this.value * rhs.value) % MODULUS);
  }

  negate(): Fr {
    return new Fr(this.value === 0n ? 0n : MODULUS - this.value);
  }

  async sqrt(): Promise<Fr | null> {
    if (FpLegendre(Fp, this.value) === -1) return null;
    return new Fr(Fp.sqrt(this.value));
  }
}

export function toFr(value: bigint | number | string): Fr {
  return new Fr(BigInt(value));
}

/** Validates and checksums the address before conversion. */
export function addressToFr(address: string): Fr {
  return toFr(getAddress(address));
}

/** Wide-reduce mod BLS12-381 Fr; for >32-byte inputs (seed, signature) that would otherwise throw. */
export function toReducedFr(value: bigint | number | string): Fr {
  return new Fr(BigInt(value) % Fr.MODULUS);
}
