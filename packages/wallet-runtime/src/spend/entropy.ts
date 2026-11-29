export interface EntropyPort {
  randomBytes(n: number): Uint8Array;
}

export const cryptoEntropy: EntropyPort = {
  randomBytes(n) {
    const out = new Uint8Array(n);
    globalThis.crypto.getRandomValues(out);
    return out;
  },
};

function toHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** A fresh plan id. */
export function newPlanId(entropy: EntropyPort): string {
  return `0x${toHex(entropy.randomBytes(16))}`;
}
