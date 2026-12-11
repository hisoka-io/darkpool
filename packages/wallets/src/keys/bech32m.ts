// Bech32m (BIP 350), ported from the reference implementation sipa/bech32 ref/python/segwit_addr.py. As in ZIP 316's
// unified addresses, the 90-character limit of BIP 173 is lifted: a payment address carries about 110 bytes.

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST = 0x2bc830a3;
const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const CHECKSUM_LENGTH = 6;

export type Bech32mFailure =
  | "CASE"
  | "SEPARATOR"
  | "CHARACTER"
  | "CHECKSUM"
  | "PADDING";

export class Bech32mError extends Error {
  constructor(
    readonly reason: Bech32mFailure,
    message: string,
  ) {
    super(`bech32m: ${message}`);
    this.name = "Bech32mError";
  }
}

function polymod(values: readonly number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= GENERATOR[i];
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const codes = Array.from(hrp, (c) => c.charCodeAt(0));
  return [...codes.map((c) => c >> 5), 0, ...codes.map((c) => c & 31)];
}

function checksum(hrp: string, data: readonly number[]): number[] {
  const mod =
    polymod([...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST;
  return Array.from(
    { length: CHECKSUM_LENGTH },
    (_, i) => (mod >>> (5 * (5 - i))) & 31,
  );
}

function regroup(
  data: readonly number[],
  from: number,
  to: number,
  pad: boolean,
): number[] {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  const maxv = (1 << to) - 1;
  for (const value of data) {
    acc = ((acc << from) | value) & 0xffffff;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv) !== 0) {
    throw new Bech32mError(
      "PADDING",
      "the data part does not end on a whole byte with zero padding",
    );
  }
  return out;
}

export function encodeBech32m(hrp: string, payload: Uint8Array): string {
  const data = regroup(Array.from(payload), 8, 5, true);
  return `${hrp}1${[...data, ...checksum(hrp, data)].map((d) => CHARSET[d]).join("")}`;
}

/** Decodes a lower- or upper-case string; a mixed-case string is refused, as BIP 173 requires. */
export function decodeBech32m(text: string): {
  hrp: string;
  payload: Uint8Array;
} {
  if (text !== text.toLowerCase() && text !== text.toUpperCase())
    throw new Bech32mError("CASE", "the string mixes upper and lower case");
  const lower = text.toLowerCase();
  const sep = lower.lastIndexOf("1");
  if (sep < 1 || sep + CHECKSUM_LENGTH + 1 > lower.length)
    throw new Bech32mError(
      "SEPARATOR",
      "no human-readable part, separator and checksum",
    );
  const hrp = lower.slice(0, sep);
  for (const c of hrp) {
    const code = c.charCodeAt(0);
    if (code < 33 || code > 126)
      throw new Bech32mError(
        "CHARACTER",
        `character code ${code} in the human-readable part`,
      );
  }
  const data: number[] = [];
  for (const c of lower.slice(sep + 1)) {
    const d = CHARSET.indexOf(c);
    if (d < 0)
      throw new Bech32mError(
        "CHARACTER",
        `'${c}' is outside the bech32 character set`,
      );
    data.push(d);
  }
  if (polymod([...hrpExpand(hrp), ...data]) !== BECH32M_CONST)
    throw new Bech32mError(
      "CHECKSUM",
      "the checksum does not match: the string was mistyped or corrupted",
    );
  return {
    hrp,
    payload: Uint8Array.from(
      regroup(data.slice(0, -CHECKSUM_LENGTH), 5, 8, false),
    ),
  };
}
