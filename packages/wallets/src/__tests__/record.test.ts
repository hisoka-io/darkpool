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

// Same vectors in Noir shared sponge.nr and evm note-lib.test.ts: ovk 0x0a0b, anchor = the withdraw fixture's
// nullifier, out_leaf = the transfer fixture's payment leaf, payee V = 17 * G.
const OVK = 0x0a0bn;
const ANCHOR =
  0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4n;
const OUT_LEAF =
  0x19d577e4b52c55ff4b6a781d516651e69fd8370dcbca9c505ecb53d9016e1ef8n;
const KAT_RECORD: SenderRecord = [
  0x2f53708a143c4188d3e0a0ff9d55120e0de25a48ba1557408df7d093a55406aen,
  0x05d0beb4eb1a7ad5df0bab8df7ff66a7ac27763d5a7157bcb13f5abe596e0c52n,
];
const KAT_FILLER: SenderRecord = [
  KAT_RECORD[0],
  0x27ad5f3c87ce4859d40e798dca3a760d9eea0cdcdec28887c58c48f04a5419a6n,
];

// A rule blob of two words: the timelock rule hash of rule.test.ts and 7 (same vector in evm note-lib.test.ts).
const KAT_RULE_BLOB = [
  0x1403beee5af1d04509a9463e56d956a64b11b420d52cff8e062410828d6ccc29n,
  7n,
];
const KAT_BLOB_DATA_HASH =
  "0xdb02d3febab33bccd1897e92a7cc7c446ad87226934852fd91c82bc917e8db9b";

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
      "0x6710460ea6891edb14f1c81acbc2a36bbbb50ea4d816210e461bb5a9a2aad9d2",
    );
    expect(dataHash(KAT_FILLER)).toBe(
      "0x437966bd3eda9fe780888822265ad27c89e69905411eef85ee63178ef984790f",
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
    // [0, p): half of them above p / 2, and a share (p - 2^253) / p (about 0.34) with bit 252 set. Raw 32-byte filler
    // would sit above p about 81% of the time and fail the canonical check above.
    const share = (xs: bigint[], pick: (x: bigint) => boolean) =>
      xs.filter(pick).length / xs.length;
    const checks: [(x: bigint) => boolean, number][] = [
      [(x) => x > FR_MODULUS / 2n, 0.5],
      [
        (x) => ((x >> 252n) & 1n) === 1n,
        Number(((FR_MODULUS - (1n << 253n)) * 1000n) / FR_MODULUS) / 1000,
      ],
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
