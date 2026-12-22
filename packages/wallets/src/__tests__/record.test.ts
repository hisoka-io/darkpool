import { describe, it, expect } from "vitest";
import { AbiCoder, keccak256, toUtf8Bytes } from "ethers";
import {
  FR_MODULUS,
  SenderRecord,
  SenderRecordError,
  dataHash,
  fixedBase,
  openSenderRecord,
  senderRecord,
} from "../note/index.js";

// ovk 0x0a0b, anchor = the withdraw fixture's nullifier, out_leaf = a fixed word, payee V = 17 * G.
const OVK = 0x0a0bn;
const ANCHOR =
  0x0d849eeec678c38e3d84e1dfbba9e65f85cbad2be1dfb63b3b5c0ddbc5441610n;
const OUT_LEAF =
  0x19d577e4b52c55ff4b6a781d516651e69fd8370dcbca9c505ecb53d9016e1ef8n;
const KAT_RECORD: SenderRecord = [
  0x183c55cbe502a01d1b5970632b749894d7bdfe0d5c272844bb38bd7dc641ded3n,
  0x247dbf8635c56aa62aa76e39a90e7e10eccc6d886e71792571c3f45368627e25n,
];
const KAT_FILLER: SenderRecord = [
  KAT_RECORD[0],
  0x70b5cd529f30d8a19513cc244d41f849bca80fa38a8aa186493c92abc28049cbn,
];

// A rule blob of two words: the timelock rule hash of rule.test.ts and 7 (same vector in evm note-lib.test.ts).
const KAT_RULE_BLOB = [
  0x5df36978a49771ef95b2a8b6172d9c194d6fcb5519e34beee7a2e48b9bd10620n,
  7n,
];
const KAT_BLOB_DATA_HASH =
  "0x5b86d5a5d1035e50fe76d96a3af00998beda1dd1f14345ecf258ccc931d2dff9";

const field = (label: string): bigint =>
  BigInt(keccak256(toUtf8Bytes(label))) % FR_MODULUS;

describe("sender record", () => {
  it("writes the pinned record and filler and reads both back only with ovk", async () => {
    const payeeX = (await fixedBase(17n)).x;
    expect(await senderRecord(OVK, ANCHOR, OUT_LEAF, payeeX)).toEqual(
      KAT_RECORD,
    );
    expect(await senderRecord(OVK, ANCHOR, OUT_LEAF, null)).toEqual(KAT_FILLER);
    expect(dataHash(KAT_RECORD)).toBe(
      "0x7a3815143c85b0e242e19821c54f2135de624560320d599d8b767264bb6b06c4",
    );
    expect(dataHash(KAT_FILLER)).toBe(
      "0x0ba3e9225e1d6f495d9626f8ef189020439d6d4384c9a73ebb6fa538a80aac2d",
    );
    expect(await openSenderRecord(OVK, ANCHOR, OUT_LEAF, KAT_RECORD)).toEqual({
      payeeX,
    });
    expect(await openSenderRecord(OVK, ANCHOR, OUT_LEAF, KAT_FILLER)).toEqual({
      payeeX: null,
    });
    for (const [ovk, anchor, leaf] of [
      [OVK + 1n, ANCHOR, OUT_LEAF],
      [OVK, ANCHOR + 1n, OUT_LEAF],
      [OVK, ANCHOR, OUT_LEAF + 1n],
    ]) {
      expect(await openSenderRecord(ovk, anchor, leaf, KAT_RECORD)).toBe(
        "foreign",
      );
    }
  });

  it("makes a filler that cannot be told from a record without ovk", async () => {
    const samples = 256;
    const real: bigint[] = [];
    const filler: bigint[] = [];
    for (let i = 0; i < samples; i++) {
      const ovk = field(`ovk ${i}`);
      const anchor = field(`anchor ${i}`);
      const leaf = field(`leaf ${i}`);
      const payeeX = field(`payee ${i}`);
      const r = await senderRecord(ovk, anchor, leaf, payeeX);
      const f = await senderRecord(ovk, anchor, leaf, null);
      for (const half of [...r, ...f]) {
        expect(half >= 0n && half < FR_MODULUS).toBe(true);
        expect([anchor, leaf, payeeX]).not.toContain(half);
      }
      expect((r[1] - payeeX + FR_MODULUS) % FR_MODULUS).not.toBe(0n);
      real.push(...r);
      filler.push(...f);
    }
    // Each half is a Poseidon2 output or a field sum with one, so both kinds follow the uniform distribution on
    // [0, p): half of them above p / 2, and bit 252 set in the exact share of [0, p) that has it (about 0.45 for
    // BLS12-381). Raw 32-byte filler would sit at or above p about 55% of the time and fail the canonical check above.
    const share = (xs: bigint[], pick: (x: bigint) => boolean) =>
      xs.filter(pick).length / xs.length;
    const bitShare = (p: bigint, bit: bigint): number => {
      const block = 1n << (bit + 1n);
      const half = 1n << bit;
      const rest = p % block > half ? (p % block) - half : 0n;
      return Number((((p / block) * half + rest) * 1000n) / p) / 1000;
    };
    const checks: [(x: bigint) => boolean, number][] = [
      [(x) => x > FR_MODULUS / 2n, 0.5],
      [(x) => ((x >> 252n) & 1n) === 1n, bitShare(FR_MODULUS, 252n)],
    ];
    for (const [pick, expected] of checks) {
      expect(Math.abs(share(real, pick) - expected)).toBeLessThan(0.1);
      expect(Math.abs(share(filler, pick) - expected)).toBeLessThan(0.1);
    }
  });

  it("binds data_hash to the exact 64 bytes and refuses what no wallet writes", async () => {
    expect(dataHash([KAT_RECORD[0], KAT_RECORD[1] + 1n])).not.toBe(
      dataHash(KAT_RECORD),
    );
    expect(dataHash([KAT_RECORD[1], KAT_RECORD[0]])).not.toBe(
      dataHash(KAT_RECORD),
    );
    expect(() => dataHash([FR_MODULUS, 0n])).toThrow(SenderRecordError);
    expect(() => dataHash([0n, FR_MODULUS + KAT_RECORD[1]])).toThrow(
      "sender record half 1",
    );
    await expect(senderRecord(OVK, ANCHOR, OUT_LEAF, 0n)).rejects.toThrow(
      "filler marker",
    );
    await expect(
      senderRecord(OVK, ANCHOR, OUT_LEAF, FR_MODULUS),
    ).rejects.toBeInstanceOf(SenderRecordError);
    await expect(
      senderRecord(FR_MODULUS, ANCHOR, OUT_LEAF, null),
    ).rejects.toThrow("ovk");
  });

  it("extends data_hash with a rule blob after the 64 record bytes and keeps the record-only hash", () => {
    expect(dataHash(KAT_RECORD, [])).toBe(dataHash(KAT_RECORD));
    expect(dataHash(KAT_RECORD, KAT_RULE_BLOB)).toBe(KAT_BLOB_DATA_HASH);
    expect(
      keccak256(
        AbiCoder.defaultAbiCoder().encode(Array(4).fill("uint256"), [
          ...KAT_RECORD,
          ...KAT_RULE_BLOB,
        ]),
      ),
    ).toBe(KAT_BLOB_DATA_HASH);
    expect(dataHash(KAT_RECORD, [0n])).not.toBe(dataHash(KAT_RECORD));
    expect(dataHash(KAT_RECORD, KAT_RULE_BLOB.slice(0, 1))).not.toBe(
      KAT_BLOB_DATA_HASH,
    );
    expect(() => dataHash(KAT_RECORD, [7n, FR_MODULUS])).toThrow(
      "rule blob word 1",
    );
  });
});
