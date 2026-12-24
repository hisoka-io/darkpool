import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import {
  impersonateAccount,
  setBalance,
} from "@nomicfoundation/hardhat-network-helpers";
import {
  Keystore__factory,
  NoteLibHarness,
  NoteLibHarness__factory,
  Poseidon2Harness,
  Poseidon2Harness__factory,
  type DarkPool,
  type Keystore,
  type VerifierRegistry,
} from "../typechain-types";
import { NOTE_VERSION } from "@hisoka/wallets/note";
import { keyGate } from "./helpers/complianceKey";
import { deployDarkPoolLibraries } from "../scripts/darkpool-libraries";

// Golden values over the BLS12-381 scalar field. A point is (x, y) = (Edwards y, Edwards x) on Jubjub: G is the
// generator and NK8 = 8 * G.
const FR = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const G = {
  x: 0x1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aan,
  y: 0x11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122bn,
};
const NK8 = {
  x: 0x1a95e7a9d0b0e85316bee41f6642267bbf09bc00fdaf722f733550a41524ba69n,
  y: 0x73c4cd5b80651a4469bbd50bab74cb2c4756284a06eb7b059a16ca306eda7648n,
};
// On the curve, but no key: the identity, the points of order 2, 4 and 8, and 3 * G plus the point of order 8.
const NOT_KEYS = [
  { x: 1n, y: 0n },
  { x: FR - 1n, y: 0n },
  {
    x: 0n,
    y: 0x73eda753299d7d47a5e80b39939ed33467baa40089fb5bfefffeffff00000001n,
  },
  {
    x: 0x2a94e9a11036e51a1c98a7d25c54659ec2b6b5720c79b75d00f2df96100b6924n,
    y: 0x0218c81a6eff03d4488ef781683bbf33d919893ec24fd67c26d19585d8dff2ben,
  },
  {
    x: 0x4bd58567adc33202e06215c047d3a9dfff2036ef0757120a3ff942c15fd047e5n,
    y: 0x16c2fb979b58d950557f89e6a8b846ab01d58c4518ca46a1911230d4370a7654n,
  },
];
const TAG = {
  CORE: 0xa9d4f7b128b7a98an,
  OWNER: 0x665812e0bacdba9an,
  LEAF: 0x450c025ae6a1c343n,
  NF: 0xf70de79c250c01e8n,
  PSI: 0x210fd2280b370d7en,
};
const TOKEN = "0x1234567890123456789012345678901234567890";
const ASSET = 0x11234567890123456789012345678901234567890n;
// R = H_RECOVERY([0x7e5c0e, 0]), W = H_OWNER_AUTHORITY([3G.x, 3G.y, R]) and the key owner of AK = G, nk = 8 under R.
const KAT_RK = 0x7e5c0en;
const KAT_RECOVERY =
  0x5e3fcbd8f92a058d638d6992c5b9a655b88f28811eddf2865991694816117ff2n;
const KAT_AUTHORITY =
  0x155b0d033a11cec5e928bb5dd5e4ce174bc255d16af53a15bbef9ca55128048an;
const G3 = {
  x: 0x3f42d97086bbf60795d64ee198cde129b76256cc29f3881177ecc5045084519dn,
  y: 0x652d7e33d516d7b1227104a74ef543849906dfb3de4f5131396f8b6b7811cc53n,
};
const SPENDER_OWNER =
  0x1914e410d28f3e654643aa7a5abf0df909e3be9b8834641dce85f99dcd10d925n;
// Bound params vectors.
const POOL = "0x000000000000000000000000000000000000dEaD";
const SUBMITTER = "0x00000000000000000000000000000000000000b0";
const RECIPIENT = "0x00000000000000000000000000000000000000c0";
const REFUND = "0x00000000000000000000000000000000000000d0";
const TARGET = "0x00000000000000000000000000000000000000a0";
const ADAPTER = "0x00000000000000000000000000000000000000e0";
const EXPIRY = 1_900_000_000n;
const INTENT = `0x${"11".repeat(32)}`;
const NOX_PAYMENT_ID = `0x${"22".repeat(32)}`;
const RECORD_DATA_HASH =
  "0x6710460ea6891edb14f1c81acbc2a36bbbb50ea4d816210e461bb5a9a2aad9d2";
const FILLER_DATA_HASH =
  "0x437966bd3eda9fe780888822265ad27c89e69905411eef85ee63178ef984790f";
const WITHDRAW_NF =
  0x0d849eeec678c38e3d84e1dfbba9e65f85cbad2be1dfb63b3b5c0ddbc5441610n;
const VAULT_SHARE_TOKEN = "0x5a1e000000000000000000000000000000005a1e";
const VAULT_SHARE_ASSET =
  0x0000000000000000000000015a1e000000000000000000000000000000005a1en;
const WITHDRAW_ACTION_PARAMS =
  "0x23eb7642fdcf05c35d80e5f55ade2ff24b70e89cc6d79bfba116eb3a646a11cd";
const BOUND_PARAMS =
  0x14a0f2d65bc8367e5fbee5965b642aa25c8e17d8485e6e5f768685dd993c172dn;
const PAIRED_TRANSFER_BOUND =
  0x0873b861b48039f9ecfc53e09ea270993aadebadc6151cac4c64b8be891f8979n;
const FEE_INTENT_NULLIFIER =
  "0x6381d75ae6cbe07fd9b10131e589a1584b5b16aa4966267edea48fac6df070a7";
const POSTING_ACTION_PARAMS =
  "0xc6a7a1d1dec235a06763398848cfa979ccd90562da72132b025e23d304ebb2fc";
const PAIRED_DEPOSIT_BOUND =
  0x1523a45c17469747233d9dbeea03347a49e81c89e0e1491413d0c56eb4bf829fn;
const FEE_INTENT_LEAF =
  "0x01d7f43717e3568eaf636067fa21cbd587c8a7674194cbf00044b17e543a4054";
const PAIRED_POSTING_BOUND =
  0x301fc07604a3e4184bfee36e330e2ff55ee2fff5b38d0416e06a788f8b7cf5a6n;
const FEE_INTENT_POSTING =
  "0x9e8f882da1ddb32ceef432886394a194f7acdffd815bf03afeae0644b8ea8a99";
const FEE_ACTION_PARAMS =
  "0xff059e37264f31ff86e97ef389d11f76f07bac67b8656fecc308608e7eda278f";
const FEE_WITHDRAW_BOUND =
  0x176cc7d62299978d9a80dd88187b5969e596b4f4206e016b0323a241d860553en;
// keccak256(abi.encode(ACTION_<kind>)) for deposit (0), transfer (2), join (3) and split (4).
const PLAIN_ACTION_PARAMS: [bigint, string][] = [
  [0n, "0x73628b2642be8ca66cb88fce7536c1429c59b9bfe314e63eedc304688cadd152"],
  [2n, "0x75a3b47868c923b1033dece840b1c34ee48caa95379016574503ce6123924cbf"],
  [3n, "0x3119c5c49713e656b10a25615c026c785942d9f31412c91c5a5941a90a66d524"],
  [4n, "0xc8839dddef3a63a04b18798f0224e50c26689d0b024f335483d35aa134edbf0f"],
];
const COMPLETION_ACTION_PARAMS =
  "0x8e60c06fe4c39053ad08b73741ba7fea6105c4e034bced818772fa8989fbb273";
// A canonical word standing for a taker's salted terms commitment.
const SWAP_TERMS =
  0x28abb7867d04f8b4c1a9244cc15c4e73f7ede820bdb07e5ddb1241cd05660007n;
const SWAP_ACTION_PARAMS =
  "0x61a9655f5f0ad2786dc4657049f4a7c4dfb2cb84a79cb13a1cc0ad601325beb6";
const TIME_WORD = 0x713fa4f000000000713fb300n;
const ZERO = ethers.ZeroHash;
// The KAT note: type 0, no rule, owner 0x11, psi 0x22, parents 0x400000002, c_mint_x 0x33.
const KAT_CORE_PREIMAGE = [
  NOTE_VERSION,
  0n,
  0n,
  0x11n,
  0x22n,
  0x400000002n,
  0x33n,
] as const;
const KAT_CORE =
  0x3ba0abc4b28e1440a7f72f5dd7aba366bbfde9a82937bd2f0bdbc878cc75bd1dn;
const KAT_LEAF =
  0x411f924bad29d46ecccc8c65ef23cef1c59135f75a12b8722e2cc66ecbb41251n;

describe("NoteLib (note format, contract side)", () => {
  let lib: NoteLibHarness;
  let poseidon: Poseidon2Harness;

  before(async () => {
    const F = (await ethers.getContractFactory(
      "NoteLibHarness",
    )) as unknown as NoteLibHarness__factory;
    lib = await F.deploy();
    const P = (await ethers.getContractFactory(
      "Poseidon2Harness",
    )) as unknown as Poseidon2Harness__factory;
    poseidon = await P.deploy();
  });

  it("accepts Jubjub points in the note format's coordinate order and rejects off-curve, swapped and non-canonical encodings", async () => {
    expect(await lib.isOnJubjub(G.x, G.y)).to.equal(true);
    expect(await lib.isOnJubjub(G.x, FR - G.y)).to.equal(true);
    expect(await lib.isOnJubjub(NK8.x, NK8.y)).to.equal(true);
    expect(await lib.isOnJubjub(G.x, G.y + 1n)).to.equal(false);
    expect(await lib.isOnJubjub(G.x + 1n, G.y)).to.equal(false);
    expect(await lib.isOnJubjub(G.y, G.x)).to.equal(false);
    expect(await lib.isOnJubjub(NK8.y, NK8.x)).to.equal(false);
    expect(await lib.isOnJubjub(0n, 0n)).to.equal(false);
    expect(await lib.isOnJubjub(G.x + FR, G.y)).to.equal(false);
    expect(await lib.isOnJubjub(G.x, G.y + FR)).to.equal(false);
    expect(await lib.isOnJubjub(1n + FR, 0n)).to.equal(false);
    expect(await lib.isOnJubjub(1n, FR)).to.equal(false);
  });

  it("checks curve membership only: the identity, small-order points and a point outside the prime-order subgroup pass", async () => {
    for (const p of NOT_KEYS)
      expect(await lib.isOnJubjub(p.x, p.y), `(${p.x}, ${p.y})`).to.equal(true);
    await lib.authorityWord(NOT_KEYS[0].x, NOT_KEYS[0].y, KAT_RECOVERY);
  });

  it("equals plain Poseidon2 at tag zero for every length up to 9", async () => {
    for (let n = 1; n <= 9; n++) {
      const xs = Array.from({ length: n }, (_, i) => BigInt(i + 1));
      expect(await lib.taggedHash(0n, xs)).to.equal(
        await poseidon.hashArray(xs),
        `length ${n}`,
      );
    }
    expect(await lib.taggedHash(0n, [1n, 2n, 3n])).to.equal(
      0x2d7646f06bef55390756551de81098ad1871b4a3362bc898c1e82bf3d3d7dbefn,
    );
  });

  // taggedHash adds each input to the state unreduced, Poseidon2Lib with addmod; a state word at or above the
  // modulus would overflow the first and not the second.
  it("absorbs full-width words over several permutations as the addmod sponge does", async () => {
    let counter = 0n;
    const word = () =>
      BigInt(
        ethers.solidityPackedKeccak256(
          ["string", "uint256"],
          ["note-lib sponge", counter++],
        ),
      ) % FR;
    for (let sample = 0; sample < 60; sample++) {
      const xs = Array.from({ length: 4 + (sample % 6) }, word);
      expect(await lib.taggedHash(0n, xs)).to.equal(
        await poseidon.hashArray(xs),
        `sample ${sample}`,
      );
    }
    const top = Array<bigint>(9).fill(FR - 1n);
    expect(await lib.taggedHash(0n, top)).to.equal(
      await poseidon.hashArray(top),
    );
    expect(await lib.noteCore(Array<bigint>(7).fill(FR - 1n))).to.equal(
      0x6d6ad8c5b1b1422d68ce663fd8ff8ee1924751a0cda47d40750dfcc2f0680b55n,
    );
    expect(
      await lib.ruleHash(FR - 1n, Array<bigint>(8).fill(FR - 1n)),
    ).to.equal(
      0x66a9b671ec187988b87ac6a50c14c398128fb63afb67779509a0eee6783ceaf2n,
    );
  });

  it("reproduces the pinned tagged-hash KATs", async () => {
    expect(await lib.taggedHash(TAG.OWNER, [1n, 2n, 3n])).to.equal(
      0x3be55bc8f3e3c8498ac5bccc3600b7303c9ddcdf8a13991960ff6b7d9e194a8an,
    );
    expect(
      await lib.taggedHash(
        TAG.LEAF,
        Array.from({ length: 9 }, (_, i) => BigInt(i + 1)),
      ),
    ).to.equal(
      0x5de38faab1f9614b3a267e3993036f7e6bbbcf3fb275d96c927fbe1cbc1343dbn,
    );
    expect(await lib.taggedHash(TAG.PSI, [7n])).to.equal(
      0x5e969d26914a3aefa4b31427f9a26afda0cc8bd7f469f35ba080e41f6b349affn,
    );
  });

  it("computes the model's note core and leaf", async () => {
    expect(await lib.noteCore([...KAT_CORE_PREIMAGE])).to.equal(KAT_CORE);
    expect(await lib.taggedHash(TAG.CORE, [...KAT_CORE_PREIMAGE])).to.equal(
      KAT_CORE,
    );
    expect(await lib.noteLeaf(KAT_CORE, ASSET, 100n)).to.equal(KAT_LEAF);
    expect(await lib.taggedHash(TAG.LEAF, [KAT_CORE, ASSET, 100n])).to.equal(
      KAT_LEAF,
    );
  });

  it("never gives a leaf equal to a Merkle node or a core", async () => {
    for (let level = 0n; level < 4n; level++) {
      const leaf = await lib.noteLeaf(KAT_CORE, ASSET, level);
      expect(leaf).to.not.equal(
        await poseidon.hashArray([KAT_CORE, ASSET, level]),
      );
      expect(leaf).to.not.equal(
        await lib.noteCore([KAT_CORE, ASSET, level, 0n, 0n, 0n, 0n]),
      );
    }
    expect(KAT_LEAF).to.not.equal(KAT_CORE);
  });

  it("refuses a leaf over a value or asset id no circuit can carry", async () => {
    const max128 = (1n << 128n) - 1n;
    const max232 = (1n << 232n) - 1n;
    await lib.noteLeaf(KAT_CORE, max232, max128);
    await expect(lib.noteLeaf(KAT_CORE, ASSET, max128 + 1n))
      .to.be.revertedWithCustomError(lib, "NoteValueOutOfRange")
      .withArgs(max128 + 1n);
    await expect(lib.noteLeaf(KAT_CORE, max232 + 1n, 1n))
      .to.be.revertedWithCustomError(lib, "AssetIdOutOfRange")
      .withArgs(max232 + 1n);
    await expect(lib.noteLeaf(FR, ASSET, 1n))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
  });

  it("completes a partial ciphertext head into the completed note's", async () => {
    // A payment output as a partial note, encrypted under its core with asset and value at zero, and the same
    // note's ciphertext with ASSET and 40.
    const partial = [
      0x21464f6b1bc25881084f71038d2e7ac953f3fa1789dc22e7ba2ae2b00cf492dbn,
      0x010372bb6bda25150aceb54f642a37751a2755bded8e9b3deda24b7eccc13bbdn,
    ] as const;
    const full = [
      0x21464f6b1bc25881084f71049f62d141e4062e6e026c351c10a372c2414b0b6bn,
      0x010372bb6bda25150aceb54f642a37751a2755bded8e9b3deda24b7eccc13be5n,
    ];
    expect(
      await lib.completeCiphertextHead(partial[0], partial[1], ASSET, 40n),
    ).to.deep.equal(full);
    expect(
      await lib.completeCiphertextHead(FR - 1n, FR - 2n, 1n, 3n),
    ).to.deep.equal([0n, 1n]);
    await expect(lib.completeCiphertextHead(FR, partial[1], ASSET, 40n))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
    await expect(lib.completeCiphertextHead(partial[0], FR, ASSET, 40n))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
    await expect(
      lib.completeCiphertextHead(partial[0], partial[1], ASSET, 1n << 128n),
    )
      .to.be.revertedWithCustomError(lib, "NoteValueOutOfRange")
      .withArgs(1n << 128n);
    await expect(
      lib.completeCiphertextHead(partial[0], partial[1], 1n << 232n, 40n),
    )
      .to.be.revertedWithCustomError(lib, "AssetIdOutOfRange")
      .withArgs(1n << 232n);
  });

  it("completes the ciphertext head a posting proof outputs", async () => {
    // Words 0 and 1 of a posted note's ciphertext (no parents, asset and value at zero), completed with ASSET and
    // 100.
    expect(
      await lib.completeCiphertextHead(
        0x5511267fc18033a4e12aba68cb095b2fc52850f19f778de3227a478160c02c59n,
        0x5dc3e3621d59a556534e613dc749a32328c5727c9314e68b0e317eeac382073an,
        ASSET,
        100n,
      ),
    ).to.deep.equal([
      0x5511267fc18033a4e12aba69dd3db1a8553a85481807a01778f2d7939516a4e9n,
      0x5dc3e3621d59a556534e613dc749a32328c5727c9314e68b0e317eeac382079en,
    ]);
  });

  it("hashes a rule slot to the model's rule hash", async () => {
    // A timelock until 1,900,000,000 and an HTLC.
    const pad = (w: bigint[]) => [
      ...w,
      ...Array<bigint>(8 - w.length).fill(0n),
    ];
    expect(await lib.ruleHash(1n, pad([1_900_000_000n]))).to.equal(
      0x5df36978a49771ef95b2a8b6172d9c194d6fcb5519e34beee7a2e48b9bd10620n,
    );
    expect(
      await lib.ruleHash(2n, pad([0x0an, 0x0bn, 1_900_000_000n])),
    ).to.equal(
      0x445fe153d7b8f4338a1eb06899df07c5be1a1e8b39a74954a97aa44cbebc3f0cn,
    );
    expect(await lib.ruleHash(8n, [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n])).to.equal(
      0x32d652b19be57dd255db5fc73d7da554c2b58729e3a48ce925f4df49f35d188fn,
    );
    await expect(lib.ruleHash(1n, pad([FR])))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
  });

  it("hashes a sender record into the model's data_hash", async () => {
    // Two canonical words stand for a sender record, and two for a filler sharing its first word.
    const record = [
      0x2f53708a143c4188d3e0a0ff9d55120e0de25a48ba1557408df7d093a55406aen,
      0x05d0beb4eb1a7ad5df0bab8df7ff66a7ac27763d5a7157bcb13f5abe596e0c52n,
    ] as const;
    const filler = [
      record[0],
      0x27ad5f3c87ce4859d40e798dca3a760d9eea0cdcdec28887c58c48f04a5419a6n,
    ] as const;
    expect(await lib.dataHash(record[0], record[1], [])).to.equal(
      "0x6710460ea6891edb14f1c81acbc2a36bbbb50ea4d816210e461bb5a9a2aad9d2",
    );
    expect(await lib.dataHash(filler[0], filler[1], [])).to.equal(
      "0x437966bd3eda9fe780888822265ad27c89e69905411eef85ee63178ef984790f",
    );
    await expect(lib.dataHash(FR, record[1], []))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
    await expect(lib.dataHash(record[0], FR + record[1], []))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR + record[1]);
    // A rule blob follows the 64 record bytes: the timelock rule hash and 7.
    const blob = [
      0x5df36978a49771ef95b2a8b6172d9c194d6fcb5519e34beee7a2e48b9bd10620n,
      7n,
    ];
    expect(await lib.dataHash(record[0], record[1], blob)).to.equal(
      "0x3a56a1c04c3d09f1743bb9157cde0dd2fc130b00a9abfecb04fe47cc8742b0f6",
    );
    expect(await lib.dataHash(FR - 1n, FR - 1n, [FR - 1n])).to.equal(
      "0x4ec5adc57f73ae1236007e20ac660731ee79bdd0d12878988e00b3969f912907",
    );
    expect(await lib.dataHash(record[0], record[1], [0n])).to.not.equal(
      "0x6710460ea6891edb14f1c81acbc2a36bbbb50ea4d816210e461bb5a9a2aad9d2",
    );
    await expect(lib.dataHash(record[0], record[1], [7n, FR]))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
  });

  it("hashes the model's nullifier", async () => {
    // nf = H_NF([(nk * C_mint).x, psi, leaf_index]) for nk = 8, C = 0x0c0ffee * G, psi 0x0a11ce, index 1; the
    // shared x comes from the Jubjub multiplication the contract never performs.
    const sharedX =
      0x6736d0a49f85300a932d476d6bc5b21b9cffb5a0e6ba2bdb91eba9c95e9e31ban;
    expect(await lib.taggedHash(TAG.NF, [sharedX, 0x0a11cen, 1n])).to.equal(
      WITHDRAW_NF,
    );
  });

  it("rejects a non-canonical sponge input", async () => {
    await expect(lib.taggedHash(TAG.OWNER, [1n, FR + 2n, 3n]))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR + 2n);
  });

  it("computes the model's recovery word and account owner tag", async () => {
    expect(await lib.recoveryWord(KAT_RK, 0n)).to.equal(KAT_RECOVERY);
    expect(await lib.authorityWord(G3.x, G3.y, KAT_RECOVERY)).to.equal(
      KAT_AUTHORITY,
    );
    expect(await lib.recoveryWord(KAT_RK, (1n << 160n) - 1n)).to.not.equal(
      KAT_RECOVERY,
    );
    await expect(lib.recoveryWord(0n, 0n))
      .to.be.revertedWithCustomError(lib, "RecoveryKeyOutOfRange")
      .withArgs(0n);
    await expect(lib.recoveryWord(FR, 0n))
      .to.be.revertedWithCustomError(lib, "RecoveryKeyOutOfRange")
      .withArgs(FR);
    await expect(lib.recoveryWord(KAT_RK, 1n << 160n))
      .to.be.revertedWithCustomError(lib, "RecoveryPayoutOutOfRange")
      .withArgs(1n << 160n);
    await expect(lib.authorityWord(G3.x, G3.y, 0n))
      .to.be.revertedWithCustomError(lib, "OwnerTagOutOfRange")
      .withArgs(0n);
    await expect(lib.authorityWord(G3.x, G3.y + 1n, KAT_RECOVERY))
      .to.be.revertedWithCustomError(lib, "InvalidJubjubPoint")
      .withArgs(G3.x, G3.y + 1n);
  });

  it("computes the owner hash from validated keys and the recovery word, over AK.x only", async () => {
    expect(await lib.owner(G.x, G.y, NK8.x, NK8.y, KAT_RECOVERY)).to.equal(
      SPENDER_OWNER,
    );
    expect(
      await lib.owner(G.x, FR - G.y, NK8.x, FR - NK8.y, KAT_RECOVERY),
    ).to.equal(SPENDER_OWNER);
    expect(
      await lib.owner(G.x, G.y, NK8.x, NK8.y, KAT_RECOVERY + 1n),
    ).to.not.equal(SPENDER_OWNER);
    await expect(lib.owner(G.x, G.y + 1n, NK8.x, NK8.y, KAT_RECOVERY))
      .to.be.revertedWithCustomError(lib, "InvalidJubjubPoint")
      .withArgs(G.x, G.y + 1n);
    await expect(lib.owner(G.x, G.y, NK8.x, NK8.y + 1n, KAT_RECOVERY))
      .to.be.revertedWithCustomError(lib, "InvalidJubjubPoint")
      .withArgs(NK8.x, NK8.y + 1n);
    for (const bad of [0n, FR])
      await expect(lib.owner(G.x, G.y, NK8.x, NK8.y, bad))
        .to.be.revertedWithCustomError(lib, "OwnerTagOutOfRange")
        .withArgs(bad);
  });

  // The account owner of the account id of slot 777 and secret 0x0a11ce5ec2e7, blind 0x0b11d, address point 42 * G.
  it("computes the model's account owner", async () => {
    const account =
      0x55757fe75866befdab7da9dd77ddb2ebd96a664e56b7972e3c4f3a6539a85346n;
    const NK42 = {
      x: 0x726eb0a6a771cf64c0b79a42d52455b162dddb409b6c8b93005234544faa05dan,
      y: 0x48febc5259778138337a4af3532032c6f39839eafc782a91f24af1efd6f051d6n,
    };
    const handle = await lib.handle(account, 0x0b11dn);
    expect(handle).to.equal(
      0x0a27439021492fb5f86a2f1cfb0e82d3533ca427071dfb54dc8f40e3ac6c383bn,
    );
    const expected =
      0x0780aa41a8f6f88751d4ab9d6fb1a9a751269882f4cf89a79a443018d352d5d0n;
    const w = await lib.authorityWord(G3.x, G3.y, KAT_RECOVERY);
    expect(await lib.accountOwner(handle, NK42.x, NK42.y, w)).to.equal(
      expected,
    );
    expect(await lib.accountOwner(handle, NK42.x, FR - NK42.y, w)).to.equal(
      expected,
    );
    expect(await lib.accountOwner(handle, NK42.x, NK42.y, w)).to.not.equal(
      await lib.owner(G.x, G.y, NK42.x, NK42.y, w),
    );
    await expect(lib.accountOwner(handle, NK42.x, NK42.y + 1n, w))
      .to.be.revertedWithCustomError(lib, "InvalidJubjubPoint")
      .withArgs(NK42.x, NK42.y + 1n);
    await expect(lib.accountOwner(handle, NK42.x, NK42.y, 0n))
      .to.be.revertedWithCustomError(lib, "OwnerTagOutOfRange")
      .withArgs(0n);
  });

  // The keystore KAT: slot 777, secret 0x0a11ce5ec2e7, spend key 2 * G, recovery key 5 * G, then a SCHEDULE of
  // 3 * G at now 1,795,000,000 on chain 31337.
  it("computes the model's keystore account, commitments, leaves, roots and message", async () => {
    const KS = {
      ACCOUNT: 0xd926b887a7deee12n,
      KEY: 0xf84bee3bae687162n,
      RECOVERY: 0x8661e8681e71af35n,
      LEAF: 0x37b307f3a336d4d7n,
      MSG: 0x1a54c96f63ad84e3n,
    };
    const G2 = {
      x: 0x010605562d77b78bc4b7ca1ea62681c850b71e55c81be7bdb8c9285cc60c9d31n,
      y: 0x422aa5019e2b74d23b9f975158ab150bc4cc70d281a909df8a8a9a5debe99dcdn,
    };
    const G5 = {
      x: 0x52e89296dc23c170390ee73c5f00ef2f532943fe9f7869cebf2cd7ba4585569en,
      y: 0x58bb4d87a7f00b0af420f3f879c5e8f9d2187a0e5caf4a9cda29c3b6a63f70aen,
    };
    const slot = 777n;
    const now = 1_795_000_000n;
    const account = await lib.taggedHash(KS.ACCOUNT, [slot, 0x0a11ce5ec2e7n]);
    expect(account).to.equal(
      0x55757fe75866befdab7da9dd77ddb2ebd96a664e56b7972e3c4f3a6539a85346n,
    );
    const spend = await lib.taggedHash(KS.KEY, [account, G2.x, G2.y]);
    expect(spend).to.equal(
      0x36af227c5797f877e6dc892d09a64a746d4fb7a4a827095805431c0715aa66b4n,
    );
    const recovery = await lib.taggedHash(KS.RECOVERY, [account, G5.x, G5.y]);
    expect(recovery).to.equal(
      0x57d32250119411b9934b2b45721d2a751f920f4dc9b7a9c0a8c9028638692554n,
    );
    const next = await lib.taggedHash(KS.KEY, [account, G3.x, G3.y]);
    expect(next).to.equal(
      0x47d1dd367c4fcb7b43c8b026a142e97615a1c6601e3e0baa6a4a1a441613934fn,
    );
    const registered = await lib.taggedHash(KS.LEAF, [
      account,
      1n,
      spend,
      recovery,
      0n,
      0n,
    ]);
    expect(registered).to.equal(
      0x4fc4d453e7b1a2a2087fb08db5a9a7b789adccd0cd1775119408f95b40cb7365n,
    );
    const scheduled = await lib.taggedHash(KS.LEAF, [
      account,
      2n,
      spend,
      recovery,
      next,
      now + 172_800n,
    ]);
    expect(scheduled).to.equal(
      0x36caa7d01d294d253343f69b43a6295133981f40da406a5d1474a79adb9bd00cn,
    );
    expect(
      await lib.taggedHash(KS.MSG, [31337n, 0n, slot, registered, scheduled]),
    ).to.equal(
      0x56c753414dd9155453ad291d74ebdbf58f3087e4a61d9dd284bd6b9ab6f453b6n,
    );

    // The sparse tree's node is untagged Poseidon2([left, right, level]); a lone leaf's siblings are empty subtrees.
    const empty: bigint[] = [0n];
    for (let i = 0n; i < 20n; i++) {
      const z = empty[empty.length - 1];
      empty.push(await lib.taggedHash(0n, [z, z, i]));
    }
    expect(empty[20]).to.equal(
      0x1855bba4cb537fe17de67c011bc7ec7e1df765bb8cd3f75c9ee3c20d672f1f7fn,
    );
    const keystore = await (
      (await ethers.getContractFactory(
        "Keystore",
      )) as unknown as Keystore__factory
    ).deploy(await lib.getAddress(), await lib.getAddress(), 900n);
    expect(await keystore.EMPTY_ROOT()).to.equal(ethers.toBeHex(empty[20], 32));
    expect(await keystore.currentRoot()).to.equal(
      ethers.toBeHex(empty[20], 32),
    );
    const rootOf = async (leaf: bigint): Promise<bigint> => {
      let node = leaf;
      for (let i = 0n; i < 20n; i++) {
        const sibling = empty[Number(i)];
        node =
          (slot >> i) & 1n
            ? await lib.taggedHash(0n, [sibling, node, i])
            : await lib.taggedHash(0n, [node, sibling, i]);
      }
      return node;
    };
    expect(await rootOf(registered)).to.equal(
      0x184319a7446c34a33c49371138b9ca7b7b4194f579e4f20ea60ac92d91c28b16n,
    );
    expect(await rootOf(scheduled)).to.equal(
      0x0d48a7534bee2176635a2ab902a0aef05f5998f75e64b75de10e14a26f9a3ae7n,
    );
  });

  it("packs the asset id and rejects a zero token or an out-of-range chain id", async () => {
    expect(await lib.assetId(TOKEN, 1n)).to.equal(ASSET);
    await expect(
      lib.assetId(ethers.ZeroAddress, 1n),
    ).to.be.revertedWithCustomError(lib, "TokenZero");
    await expect(lib.assetId(TOKEN, 0n))
      .to.be.revertedWithCustomError(lib, "ChainIdOutOfRange")
      .withArgs(0n);
    await expect(lib.assetId(TOKEN, 1n << 64n))
      .to.be.revertedWithCustomError(lib, "ChainIdOutOfRange")
      .withArgs(1n << 64n);
  });

  it("decodes only an ERC-20 asset id of this chain", async () => {
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const local = await lib.assetId(TOKEN, chainId);
    expect(await lib.localToken(local)).to.equal(TOKEN);
    await expect(lib.localToken(ASSET))
      .to.be.revertedWithCustomError(lib, "AssetChainMismatch")
      .withArgs(1n, chainId);
    await expect(lib.localToken(local + (1n << 224n)))
      .to.be.revertedWithCustomError(lib, "AssetKindUnsupported")
      .withArgs(1n);
    await expect(lib.localToken(local + (1n << 232n)))
      .to.be.revertedWithCustomError(lib, "AssetIdOutOfRange")
      .withArgs(local + (1n << 232n));
    await expect(lib.localToken(chainId << 160n)).to.be.revertedWithCustomError(
      lib,
      "TokenZero",
    );
  });

  it("recomputes the model's bound params hash", async () => {
    const action = await lib.withdrawActionParams(RECIPIENT, INTENT);
    expect(action).to.equal(WITHDRAW_ACTION_PARAMS);
    const args = [7n, SUBMITTER, EXPIRY, action, RECORD_DATA_HASH] as const;
    expect(await lib.boundParamsHashFor(1n, POOL, ...args)).to.equal(
      BOUND_PARAMS,
    );
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const pool = await lib.getAddress();
    expect(await lib.boundParamsHash(...args)).to.equal(
      await lib.boundParamsHashFor(chainId, pool, ...args),
    );
    expect(
      await lib.boundParamsHashFor(
        1n,
        POOL,
        7n,
        SUBMITTER,
        EXPIRY,
        action,
        FILLER_DATA_HASH,
      ),
    ).to.not.equal(BOUND_PARAMS);
    expect(
      await lib.boundParamsHash(8n, args[1], args[2], args[3], args[4]),
    ).to.not.equal(await lib.boundParamsHash(...args));
    expect(await lib.boundParamsHashFor(1n, ADAPTER, ...args)).to.not.equal(
      BOUND_PARAMS,
    );
  });

  it("hashes every action's parameters under its own domain word", async () => {
    expect(
      await lib.completionActionParams(
        TARGET,
        `0x${"33".repeat(32)}`,
        [
          { core: KAT_CORE, assetId: ASSET, minValue: 40n },
          { core: 0x1406cae8n, assetId: VAULT_SHARE_ASSET, minValue: 1n },
        ],
        REFUND,
        EXPIRY,
      ),
    ).to.equal(COMPLETION_ACTION_PARAMS);
    expect(
      await lib.postingActionParams(KAT_CORE, ASSET, 100n, REFUND, EXPIRY),
    ).to.equal(POSTING_ACTION_PARAMS);
    expect(await lib.swapActionParams(SWAP_TERMS)).to.equal(SWAP_ACTION_PARAMS);
    expect(await lib.feeActionParams(ADAPTER, INTENT)).to.not.equal(
      await lib.withdrawActionParams(ADAPTER, INTENT),
    );
  });

  it("refuses action parameters the wallet refuses", async () => {
    const core = (c: bigint, assetId: bigint, minValue: bigint) => [
      { core: c, assetId, minValue },
    ];
    await expect(
      lib.completionActionParams(TARGET, INTENT, [], REFUND, EXPIRY),
    ).to.be.revertedWithCustomError(lib, "CompletionWithoutCores");
    await expect(
      lib.completionActionParams(
        TARGET,
        INTENT,
        core(FR, ASSET, 1n),
        REFUND,
        EXPIRY,
      ),
    )
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
    await expect(
      lib.completionActionParams(
        TARGET,
        INTENT,
        core(KAT_CORE, 1n << 232n, 1n),
        REFUND,
        EXPIRY,
      ),
    )
      .to.be.revertedWithCustomError(lib, "AssetIdOutOfRange")
      .withArgs(1n << 232n);
    await expect(
      lib.completionActionParams(
        TARGET,
        INTENT,
        core(KAT_CORE, ASSET, 1n << 128n),
        REFUND,
        EXPIRY,
      ),
    )
      .to.be.revertedWithCustomError(lib, "NoteValueOutOfRange")
      .withArgs(1n << 128n);
    await expect(lib.postingActionParams(FR, ASSET, 1n, REFUND, EXPIRY))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
    await expect(
      lib.postingActionParams(KAT_CORE, 1n << 232n, 1n, REFUND, EXPIRY),
    )
      .to.be.revertedWithCustomError(lib, "AssetIdOutOfRange")
      .withArgs(1n << 232n);
    await expect(
      lib.postingActionParams(KAT_CORE, ASSET, 1n << 128n, REFUND, EXPIRY),
    )
      .to.be.revertedWithCustomError(lib, "NoteValueOutOfRange")
      .withArgs(1n << 128n);
    await expect(lib.swapActionParams(FR))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
  });

  it("gives deposit, transfer, join and split their own domain word as action parameters, and no other circuit one", async () => {
    for (const [id, params] of PLAIN_ACTION_PARAMS)
      expect(await lib.plainActionParams(id)).to.equal(params);
    for (const id of [1n, 5n, 32n])
      await expect(lib.plainActionParams(id))
        .to.be.revertedWithCustomError(lib, "ActionParamsRequired")
        .withArgs(id);
  });

  it("binds a fee withdraw to its paired action's bound hash and its first nullifier, deposit leaf or completed leaf", async () => {
    expect(
      await lib.boundParamsHashFor(
        1n,
        POOL,
        2n,
        SUBMITTER,
        EXPIRY,
        await lib.plainActionParams(2n),
        RECORD_DATA_HASH,
      ),
    ).to.equal(PAIRED_TRANSFER_BOUND);
    const intent = await lib.feeIntentHash(
      PAIRED_TRANSFER_BOUND,
      WITHDRAW_NF,
      NOX_PAYMENT_ID,
    );
    expect(intent).to.equal(FEE_INTENT_NULLIFIER);
    const feeAction = await lib.feeActionParams(ADAPTER, intent);
    expect(feeAction).to.equal(FEE_ACTION_PARAMS);
    expect(
      await lib.boundParamsHashFor(
        1n,
        POOL,
        7n,
        SUBMITTER,
        EXPIRY,
        feeAction,
        FILLER_DATA_HASH,
      ),
    ).to.equal(FEE_WITHDRAW_BOUND);
    // The plain withdraw entrypoint recomputes another bound hash, so a fee proof never verifies there.
    expect(
      await lib.boundParamsHashFor(
        1n,
        POOL,
        7n,
        SUBMITTER,
        EXPIRY,
        await lib.withdrawActionParams(ADAPTER, intent),
        FILLER_DATA_HASH,
      ),
    ).to.not.equal(FEE_WITHDRAW_BOUND);
    expect(
      await lib.feeIntentHash(
        PAIRED_TRANSFER_BOUND,
        WITHDRAW_NF + 1n,
        NOX_PAYMENT_ID,
      ),
    ).to.not.equal(intent);
    expect(
      await lib.boundParamsHashFor(
        1n,
        POOL,
        0n,
        SUBMITTER,
        EXPIRY,
        await lib.plainActionParams(0n),
        FILLER_DATA_HASH,
      ),
    ).to.equal(PAIRED_DEPOSIT_BOUND);
    expect(
      await lib.feeIntentHash(PAIRED_DEPOSIT_BOUND, KAT_LEAF, NOX_PAYMENT_ID),
    ).to.equal(FEE_INTENT_LEAF);
    expect(
      await lib.boundParamsHashFor(
        1n,
        POOL,
        6n,
        SUBMITTER,
        EXPIRY,
        POSTING_ACTION_PARAMS,
        FILLER_DATA_HASH,
      ),
    ).to.equal(PAIRED_POSTING_BOUND);
    expect(
      await lib.feeIntentHash(PAIRED_POSTING_BOUND, KAT_LEAF, NOX_PAYMENT_ID),
    ).to.equal(FEE_INTENT_POSTING);
    await expect(lib.feeIntentHash(FR, WITHDRAW_NF, NOX_PAYMENT_ID))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
    await expect(lib.feeIntentHash(PAIRED_TRANSFER_BOUND, FR, NOX_PAYMENT_ID))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
  });

  it("packs and splits the time word the spend statements carry", async () => {
    expect(await lib.timeWord(EXPIRY, EXPIRY - 3600n)).to.equal(TIME_WORD);
    const [proofNow, rootTime] = await lib.splitTimeWord(TIME_WORD);
    expect([proofNow, rootTime]).to.deep.equal([EXPIRY, EXPIRY - 3600n]);
    const max = (1n << 64n) - 1n;
    expect(await lib.splitTimeWord((1n << 128n) - 1n)).to.deep.equal([
      max,
      max,
    ]);
    await expect(lib.splitTimeWord(1n << 128n))
      .to.be.revertedWithCustomError(lib, "TimeWordOutOfRange")
      .withArgs(1n << 128n);
  });

  it("encodes a vault share as a plain ERC-20 asset id and commits it like any asset", async () => {
    expect(await lib.assetId(VAULT_SHARE_TOKEN, 1n)).to.equal(
      VAULT_SHARE_ASSET,
    );
    expect(await lib.noteLeaf(KAT_CORE, VAULT_SHARE_ASSET, 100n)).to.equal(
      0x545dbddaf3b194d184aca80bfcd1ffae2709b300313da0c52f2f25b5ca6d99c4n,
    );
  });

  it("enforces the bound submitter and expiry", async () => {
    const [me, other] = await ethers.getSigners();
    const now = BigInt(
      (await ethers.provider.getBlock("latest"))?.timestamp ?? 0,
    );
    await lib.requireBoundContext(ethers.ZeroAddress, 0n);
    await lib.connect(me).requireBoundContext(me.address, now + 1000n);
    await expect(lib.connect(other).requireBoundContext(me.address, 0n))
      .to.be.revertedWithCustomError(lib, "SubmitterMismatch")
      .withArgs(me.address, other.address);
    await expect(
      lib.requireBoundContext(ethers.ZeroAddress, now - 1n),
    ).to.be.revertedWithCustomError(lib, "BoundParamsExpired");
  });

  it("reports the gas of each check", async () => {
    const gas = {
      isOnJubjub: await lib.isOnJubjub.estimateGas(G.x, G.y),
      owner: await lib.owner.estimateGas(G.x, G.y, NK8.x, NK8.y, KAT_RECOVERY),
      localToken: await lib.localToken.estimateGas(
        await lib.assetId(TOKEN, (await ethers.provider.getNetwork()).chainId),
      ),
      boundParamsHash: await lib.boundParamsHash.estimateGas(
        7n,
        ethers.ZeroAddress,
        0n,
        ZERO,
        RECORD_DATA_HASH,
      ),
    };
    console.log("NoteLib call gas (incl. 21k base and calldata):", gas);
    for (const g of Object.values(gas)) expect(g > 21_000n).to.equal(true);
  });
});

// The keystore, the verifier registry and the pool each keep their own copy of the modulus. FR - 1 in every free
// word passes the gate and FR in any one word is refused, which pins each copy from both sides.
describe("Canonical-word gates of the keystore, the verifier registry and the pool", () => {
  const word = (v: bigint): string => ethers.toBeHex(v, 32);
  const TOP = word(FR - 1n);
  const withFieldOrderAt = (words: readonly string[], at: number): string[] =>
    words.map((w, i) => (i === at ? word(FR) : w));
  const deployed = async (
    name: string,
    args: unknown[] = [],
  ): Promise<string> => {
    const contract = await (
      await ethers.getContractFactory(name)
    ).deploy(...args);
    await contract.waitForDeployment();
    return contract.getAddress();
  };
  const keystoreAt = async (verifier: string): Promise<Keystore> =>
    (await (
      (await ethers.getContractFactory(
        "Keystore",
      )) as unknown as Keystore__factory
    ).deploy(verifier, verifier, 6n * 60n * 60n)) as unknown as Keystore;

  it("Keystore.register and Keystore.rotate", async () => {
    const keystore = await keystoreAt(await deployed("StubVerifier"));
    const chainId = (await ethers.provider.getNetwork()).chainId;

    const registerTop = Array<string>(6).fill(TOP);
    await expect(keystore.register("0x", registerTop))
      .to.be.revertedWithCustomError(keystore, "StaleKeystoreRoot")
      .withArgs(TOP, await keystore.EMPTY_ROOT());
    for (let at = 0; at < registerTop.length; at++)
      await expect(
        keystore.register("0x", withFieldOrderAt(registerTop, at)),
      ).to.be.revertedWithCustomError(keystore, "NonCanonicalField");

    const rotateTop = Array<string>(12).fill(TOP);
    await expect(keystore.rotate("0x", rotateTop))
      .to.be.revertedWithCustomError(keystore, "WrongChain")
      .withArgs(FR - 1n, chainId);
    for (let at = 0; at < rotateTop.length; at++)
      await expect(
        keystore.rotate("0x", withFieldOrderAt(rotateTop, at)),
      ).to.be.revertedWithCustomError(keystore, "NonCanonicalField");
  });

  it("VerifierRegistry.register", async () => {
    const [, guardian, council] = await ethers.getSigners();
    const governor = await deployed("StubVerifier");
    const registry = (await ethers.getContractAt(
      "VerifierRegistry",
      await deployed("VerifierRegistry", [
        governor,
        0n,
        guardian.address,
        council.address,
        await deployed("RevertingVerifier"),
        [],
      ]),
    )) as unknown as VerifierRegistry;
    await impersonateAccount(governor);
    await setBalance(governor, ethers.parseEther("1"));
    const asGovernor = registry.connect(await ethers.getSigner(governor));

    // A deposit statement is 12 words; the verifier accepts exactly this proof and statement.
    const proof = ethers.ZeroHash;
    const top = Array<string>(12).fill(TOP);
    const verifier = await deployed("PinnedProofVerifier", [
      ethers.keccak256(proof),
      ethers.keccak256(ethers.concat(top)),
    ]);
    const registration = {
      verifier,
      circuitId: 0,
      statementVersion: 1,
      proofSystem: ethers.id("pinned"),
      keyHash: ethers.id("pinned key"),
      kindMask: 0n,
    };
    for (let at = 0; at < top.length; at++)
      await expect(
        asGovernor.register(registration, proof, withFieldOrderAt(top, at)),
      ).to.be.revertedWithCustomError(registry, "NonCanonicalField");
    // Word 0 is FR - 1, so the tampered statement of the preflight is the one with word 0 at zero.
    await asGovernor.register(registration, proof, top);
    expect((await registry.entry(verifier)).status).to.equal(1n);
  });

  it("DarkPool.deposit", async () => {
    const [admin, pauser, upgrader, , hardPauser] = await ethers.getSigners();
    const lib = (await ethers.getContractAt(
      "NoteLibHarness",
      await deployed("NoteLibHarness"),
    )) as unknown as NoteLibHarness;
    const stub = await deployed("StubVerifier");
    const keystore = await keystoreAt(stub);
    const Factory = await ethers.getContractFactory("DarkPool", {
      libraries: await deployDarkPoolLibraries(await deployed("Poseidon2")),
    });
    const pool = (await upgrades.deployProxy(
      Factory,
      [
        [
          ...Array<string>(6).fill(stub),
          await keystore.getAddress(),
          G.x,
          G.y,
          0,
          admin.address,
          pauser.address,
          upgrader.address,
          upgrader.address,
          hardPauser.address,
          ...(await keyGate([G.x, G.y])),
        ],
      ],
      {
        kind: "uups",
        initializer: "initialize",
        unsafeAllow: ["external-library-linking"],
      },
    )) as unknown as DarkPool;

    const open = {
      submitter: ethers.ZeroAddress,
      expiry: 0n,
      record: [0n, 0n] as [bigint, bigint],
    };
    const bound = await lib.boundParamsHashFor(
      (await ethers.provider.getNetwork()).chainId,
      await pool.getAddress(),
      0n,
      open.submitter,
      open.expiry,
      await lib.plainActionParams(0n),
      ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["uint256", "uint256"],
          open.record,
        ),
      ),
    );
    // [0] bound hash and [1, 2] the compliance key are checked against state before the gate; [5] value is zero so
    // the call stops at ValueZero, after the gate and the verifier.
    const top = [
      word(bound),
      word(G.x),
      word(G.y),
      TOP,
      TOP,
      word(0n),
      word(0n),
      ...Array<string>(5).fill(TOP),
    ];
    await expect(pool.deposit("0x", top, open)).to.be.revertedWithCustomError(
      pool,
      "ValueZero",
    );
    for (let at = 3; at < top.length; at++)
      await expect(
        pool.deposit("0x", withFieldOrderAt(top, at), open),
      ).to.be.revertedWithCustomError(pool, "NonCanonicalField");
  });
});
