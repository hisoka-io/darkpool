import { describe, expect, it } from "vitest";
import { poseidon2Hash, poseidon2Permutation } from "../crypto/Poseidon";
import { Fr } from "../crypto/fields";
import {
  SpongeTagError,
  decrypt,
  encrypt,
  keystream,
  taggedHash,
} from "../note/sponge";
import { TAG } from "../note/tags";
import { BASE_VECTORS } from "./helpers/baseVectors";

const fr = (hex: string | bigint): Fr => new Fr(BigInt(hex));
const TWO_POW_64 = 1n << 64n;

describe("tagged sponge on BLS12-381 Fr", () => {
  it("matches the model for every tag and arity, a hash of three under two owner tags included", async () => {
    const tags = new Set(BASE_VECTORS.sponge.map((v) => BigInt(v.tag)));
    for (const tag of [0n, TAG.OWNER, TAG.OWNER_ACCOUNT, TAG.LEAF, TAG.CORE])
      expect(tags.has(tag)).toBe(true);
    for (const v of BASE_VECTORS.sponge) {
      const got = await taggedHash(BigInt(v.tag), v.inputs.map(fr));
      expect(got.toString()).toBe(v.hash);
    }
  });

  it("puts length * 2^64 + tag in the capacity word", async () => {
    const [a, b, c] = [fr(11n), fr(22n), fr(33n)];
    const one = await poseidon2Permutation([
      a,
      b,
      c,
      fr(3n * TWO_POW_64 + TAG.LEAF),
    ]);
    expect((await taggedHash(TAG.LEAF, [a, b, c])).equals(one[0])).toBe(true);
    const short = await poseidon2Permutation([
      a,
      b,
      Fr.ZERO,
      fr(2n * TWO_POW_64 + TAG.LEAF),
    ]);
    expect((await taggedHash(TAG.LEAF, [a, b])).equals(short[0])).toBe(true);
    expect(short[0].equals(one[0])).toBe(false);
  });

  it("equals the untagged hash at tag zero for every length up to 9", async () => {
    for (let n = 0; n <= 9; n++) {
      const xs = Array.from({ length: n }, (_, i) => fr(BigInt(i + 1)));
      expect((await taggedHash(0n, xs)).toBigInt()).toBe(
        (await poseidon2Hash(xs)).toBigInt(),
      );
    }
  });

  it("refuses a tag outside [0, 2^64)", async () => {
    await expect(taggedHash(TWO_POW_64, [fr(1n)])).rejects.toBeInstanceOf(
      SpongeTagError,
    );
    await expect(taggedHash(-1n, [fr(1n)])).rejects.toBeInstanceOf(
      SpongeTagError,
    );
    await expect(
      keystream(TWO_POW_64, fr(1n), fr(2n), 3),
    ).rejects.toBeInstanceOf(SpongeTagError);
  });
});

describe("keystream and add-pad cipher on BLS12-381 Fr", () => {
  it("matches the model's keystream, S_0 = perm([cek, seed, 0, tag])", async () => {
    for (const v of BASE_VECTORS.keystream) {
      const ks = await keystream(
        BigInt(v.tag),
        fr(v.cek),
        fr(v.seed),
        v.words.length,
      );
      expect(ks.map((w) => w.toString())).toEqual(v.words);
    }
    const first = BASE_VECTORS.keystream[0];
    const block = await poseidon2Permutation([
      fr(first.cek),
      fr(first.seed),
      Fr.ZERO,
      fr(first.tag),
    ]);
    expect(block.slice(0, 3).map((w) => w.toString())).toEqual(
      first.words.slice(0, 3),
    );
    expect(BigInt(first.tag)).toBe(TAG.ENC);
  });

  it("encrypts to the model's ciphertext and decrypts back, across the modulus", async () => {
    for (const v of BASE_VECTORS.encrypt) {
      const [tag, cek, seed] = [BigInt(v.tag), fr(v.cek), fr(v.seed)];
      const ct = await encrypt(tag, cek, seed, v.plaintext.map(fr));
      expect(ct.map((w) => w.toString())).toEqual(v.ciphertext);
      const pt = await decrypt(tag, cek, seed, ct);
      expect(pt.map((w) => w.toString())).toEqual(v.plaintext);
    }
  });

  it("gives another stream under another key, seed or tag", async () => {
    const base = await keystream(TAG.ENC, fr(1n), fr(2n), 4);
    for (const other of [
      await keystream(TAG.ENC, fr(3n), fr(2n), 4),
      await keystream(TAG.ENC, fr(1n), fr(3n), 4),
      await keystream(TAG.ENC_CORE, fr(1n), fr(2n), 4),
    ]) {
      for (let i = 0; i < 4; i++) expect(other[i].equals(base[i])).toBe(false);
    }
  });
});
