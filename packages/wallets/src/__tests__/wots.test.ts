import { describe, expect, it } from "vitest";
import { id, keccak256, concat, toBeHex } from "ethers";
import {
  recoveryKeyOfRoot,
  WOTS_LEN,
  wotsDigits,
  wotsKeyPath,
  wotsKeyRoot,
  wotsPublicKey,
  wotsRecover,
  wotsSign,
} from "../keys/wots";

// Known answers computed by the Solidity reference verifier written for the exit (its publicKey and chainStep) and its
// test helpers for the secret, the public key, the signature and the key root, under skSeed 0x5eed01 and pubSeed
// 0x5eed02.
// The wallet must reproduce them byte for byte, or an exit signature it makes recovers to another key.
const SK_SEED = 0x5eed01n;
const PUB_SEED = 0x5eed02n;
const KAT = {
  pk: [
    0xaf229c2b5563a4d897cfeb49ab9e751e677639c21f16b7b776f5eabf202a5045n,
    0xec983fbe30c256de8de61f486a8c94e214ddc449369d15d600b6292dd7a6cb9dn,
    0xdc59fc5e89c388bf35ea4bbca84ca3fabfa56a1301578dff62ab2589e9fda718n,
    0x48c237abec4970831fa798f14f5a89da9781c87a116b9dede8a65a4f996a78bcn,
  ],
  root: 0xafd114996292c156a268da18a52add01745c99f47b50ef80c0b9b17fd572ac49n,
  rk: 0x3be36d4638f5440e6f2f02109b8904fc209ef5f17b529381c0b9b180d572ac48n,
  digest: 0x7fbabe403486fe7df3d37adc835c049e919dca264211e56e4b865720e081166an,
  sig0: 0x16f227ccd9f4c6822d26d42301fe30902e3bb5253d4a123ca2ea8d5cc39e3e02n,
  sig66: 0x41e7c9ec4d20cc685e135a89b7a2c342a616038edfdf2a9fc181a2b11b939119n,
  sigHash: 0xf50fb328f001661406af384820aca66016947d07b16104b8971971131c36d333n,
};

describe("WOTS+ over keccak", () => {
  it("reproduces the exit contract's public keys, key root, signature and recovery", () => {
    const pks = [0, 1, 2, 3].map((j) => wotsPublicKey(SK_SEED, PUB_SEED, j));
    expect(pks).toEqual(KAT.pk);
    expect(wotsKeyRoot(pks)).toBe(KAT.root);
    expect(recoveryKeyOfRoot(KAT.root)).toBe(KAT.rk);
    expect(BigInt(id("hisoka wots kat"))).toBe(KAT.digest);
    const sig = wotsSign(SK_SEED, PUB_SEED, 1, KAT.digest);
    expect(sig.length).toBe(WOTS_LEN);
    expect(sig[0]).toBe(KAT.sig0);
    expect(sig[66]).toBe(KAT.sig66);
    expect(BigInt(keccak256(concat(sig.map((w) => toBeHex(w, 32)))))).toBe(
      KAT.sigHash,
    );
    expect(wotsRecover(PUB_SEED, 1, KAT.digest, sig)).toBe(KAT.pk[1]);
  });

  it("a signature recovers another key for another digest, another key index or another public seed", () => {
    const sig = wotsSign(SK_SEED, PUB_SEED, 2, KAT.digest);
    expect(wotsRecover(PUB_SEED, 2, KAT.digest, sig)).toBe(KAT.pk[2]);
    expect(wotsRecover(PUB_SEED, 2, KAT.digest - 1n, sig)).not.toBe(KAT.pk[2]);
    expect(wotsRecover(PUB_SEED, 3, KAT.digest, sig)).not.toBe(KAT.pk[2]);
    expect(wotsRecover(PUB_SEED + 1n, 2, KAT.digest, sig)).not.toBe(KAT.pk[2]);
  });

  it("signs the FIPS 205 checksum digits, so raising a message digit lowers a checksum digit", () => {
    const zero = wotsDigits(0n);
    expect(zero.slice(0, 64).every((d) => d === 0)).toBe(true);
    // checksum 64 * 15 = 960 = 0x3c0, shifted left by 4 and read as three base-16 digits from the top
    expect(zero.slice(64)).toEqual([3, 12, 0]);
    const top = wotsDigits((1n << 256n) - 1n);
    expect(top.slice(64)).toEqual([0, 0, 0]);
  });

  it("folds each key's two-word path to the key root", () => {
    for (const j of [0, 1, 2, 3]) {
      const [sibling, uncle] = wotsKeyPath(KAT.pk, j);
      const pair = (a: bigint, b: bigint) =>
        BigInt(keccak256(concat([toBeHex(a, 32), toBeHex(b, 32)])));
      const level1 =
        j % 2 === 0 ? pair(KAT.pk[j], sibling) : pair(sibling, KAT.pk[j]);
      expect(j < 2 ? pair(level1, uncle) : pair(uncle, level1)).toBe(KAT.root);
    }
  });

  it("refuses a key index outside the four keys and a signature of the wrong length", () => {
    expect(() => wotsPublicKey(SK_SEED, PUB_SEED, 4)).toThrow(/outside 0..3/);
    expect(() => wotsSign(SK_SEED, PUB_SEED, -1, 1n)).toThrow(/outside 0..3/);
    expect(() => wotsRecover(PUB_SEED, 0, 1n, [1n])).toThrow(/67 words/);
    expect(() => wotsKeyRoot(KAT.pk.slice(0, 3))).toThrow(/4 public keys/);
  });
});
