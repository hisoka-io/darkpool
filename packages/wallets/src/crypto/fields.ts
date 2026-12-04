import { Fr } from "@aztec/foundation/fields";
import { getAddress } from "ethers";

export { Fr };

export function toFr(value: bigint | number | string): Fr {
  return new Fr(BigInt(value));
}

/** Validates and checksums the address before conversion. */
export function addressToFr(address: string): Fr {
  return toFr(getAddress(address));
}

/** Wide-reduce mod BN254 Fr; for >32-byte inputs (seed, signature) that would otherwise throw. */
export function toReducedFr(value: bigint | number | string): Fr {
  return new Fr(BigInt(value) % Fr.MODULUS);
}
