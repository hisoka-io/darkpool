import { expect } from "chai";
import { ethers } from "hardhat";
import {
  NoteLibHarness,
  NoteLibHarness__factory,
  Poseidon2Harness,
  Poseidon2Harness__factory,
} from "../typechain-types";

// Golden values pinned in the Noir circuits and wallets note.test.ts.
const FR = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const G = { x: 1n, y: 0x2cf135e7506a45d632d270d45f1181294833fc48d823f272cn };
const NK8 = {
  x: 0x259a6ddd9348fb5332b09c7bc0b9b840d7f6669f143c2f6c1ee17278f3e2a139n,
  y: 0x2e9519702bc81432441f53c82cf1dc3971cbdab9e0734ac87e7470dfbd03acb4n,
};
const TAG = {
  CORE: 0xa9d4f7b128b7a98an,
  OWNER: 0x665812e0bacdba9an,
  LEAF: 0x450c025ae6a1c343n,
  NF: 0xf70de79c250c01e8n,
  PSI: 0x210fd2280b370d7en,
};
const TOKEN = "0x1234567890123456789012345678901234567890";
const ASSET = 0x11234567890123456789012345678901234567890n;
// Noir keys.nr recovery_and_authority_known_answers and owner_known_answer: R = H_RECOVERY([0x7e5c0e, 0]),
// W = H_OWNER_AUTHORITY([3G.x, 3G.y, R]) and the key owner of AK = G, nk = 8 under R; same literals in wallets
// note.test.ts.
const KAT_RK = 0x7e5c0en;
const KAT_RECOVERY =
  0x221b8757ee2cae023850ade2621e292302adc3a68359d1db9487eee6ae6838bcn;
const KAT_AUTHORITY =
  0x10202cc6c4e6b6240ef63455d7190343c0d178c9476085f14d3607afbc433855n;
const G3 = {
  x: 0x2941b0928df1b9480273773b36397da3e495430a2a7a3857661bc7a446c94f4dn,
  y: 0x13ae7e938c892308bef0f45ee7386daa2d3b447349a7d0a11b5aa4cfbe69072cn,
};
const SPENDER_OWNER =
  0x218595f2a66cc4fabc57e3898e10ce00add660e30ceccc089dc888bb5d4df0c1n;
// Bound params vectors, the same literals as wallets bound.test.ts.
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
  0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4n;
const VAULT_SHARE_TOKEN = "0x5a1e000000000000000000000000000000005a1e";
const VAULT_SHARE_ASSET =
  0x0000000000000000000000015a1e000000000000000000000000000000005a1en;
const WITHDRAW_ACTION_PARAMS =
  "0x23eb7642fdcf05c35d80e5f55ade2ff24b70e89cc6d79bfba116eb3a646a11cd";
const BOUND_PARAMS =
  0x27c5fd43c302737322583231620351ed5fe3eb4a54e9e93beec29ab4b93c172cn;
const PAIRED_TRANSFER_BOUND =
  0x1b98c2cf1bba76eeaf95a07ba54197e43e03bf1fd2a09788c4a0cd95a91f8978n;
const FEE_INTENT_NULLIFIER =
  "0x8047b0101f3a329f27e810c8f6c5915b3d98b926a52f839114d8a9216f41713c";
const POSTING_ACTION_PARAMS =
  "0x52b62c9ccb5bc5e59544cd4526eb68915ef71b3d2fc0d595534f421f9bf7d8f3";
const PAIRED_DEPOSIT_BOUND =
  0x1523a45c17469747233d9dbeea03347a49e81c89e0e1491413d0c56eb4bf829fn;
const FEE_INTENT_LEAF =
  "0x68f6f2dd33cc5d38a64cfe9929ee518440a37273c61f912418b34c7f11acf419";
const PAIRED_POSTING_BOUND =
  0x2271d28881b6aeaa82a1a96db965a0f764c86a8d023471f239204ceeef106c38n;
const FEE_INTENT_CORE =
  "0xa3642e87b2fc476b6e299b2c66e5760e49967a0dcc54c7d37a3dd7e1a7e1e44b";
const FEE_ACTION_PARAMS =
  "0xcbed44d4f4b44ec5ee934ae9017cdf1ca8b384526fefb1f52a64971fd30add4f";
const FEE_WITHDRAW_BOUND =
  0x1e9c22f73fd7cb2294b40f3f892b48071c9a2fcf9e76e0840439acbcaeeffe9en;
// keccak256(abi.encode(ACTION_<kind>)) for deposit (0), transfer (2), join (3) and split (4).
const PLAIN_ACTION_PARAMS: [bigint, string][] = [
  [0n, "0x73628b2642be8ca66cb88fce7536c1429c59b9bfe314e63eedc304688cadd152"],
  [2n, "0x75a3b47868c923b1033dece840b1c34ee48caa95379016574503ce6123924cbf"],
  [3n, "0x3119c5c49713e656b10a25615c026c785942d9f31412c91c5a5941a90a66d524"],
  [4n, "0xc8839dddef3a63a04b18798f0224e50c26689d0b024f335483d35aa134edbf0f"],
];
const COMPLETION_ACTION_PARAMS =
  "0x5de752f2796c0a487666fbbde030c6d86f1132403d2c03367adf4d2fa1d1a48a";
// The Kage fixture taker's salted terms (Noir kage_lib terms, wallets swapTerms).
const SWAP_TERMS =
  0x28abb7867d04f8b4c1a9244cc15c4e73f7ede820bdb07e5ddb1241cd05660007n;
const SWAP_ACTION_PARAMS =
  "0x61a9655f5f0ad2786dc4657049f4a7c4dfb2cb84a79cb13a1cc0ad601325beb6";
const TIME_WORD = 0x713fa4f000000000713fb300n;
const ZERO = ethers.ZeroHash;
// The Noir note.nr KAT note: version 1, type 0, no rule, owner 0x11, psi 0x22, parents 0x400000002, c_mint_x 0x33.
const KAT_CORE_PREIMAGE = [
  1n,
  0n,
  0n,
  0x11n,
  0x22n,
  0x400000002n,
  0x33n,
] as const;
const KAT_CORE =
  0x15a902478071f70c9d4a62584831a0c955e50d6abc2570830179d8a5f4227ad4n;
const KAT_LEAF =
  0x17eef6ad7d0372bddde44726362c8d7200746a5a3c3b38d52bae26eb8a65aaben;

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

  it("accepts Grumpkin points and rejects off-curve, identity and non-canonical encodings", async () => {
    expect(await lib.isOnGrumpkin(G.x, G.y)).to.equal(true);
    expect(await lib.isOnGrumpkin(G.x, FR - G.y)).to.equal(true);
    expect(await lib.isOnGrumpkin(NK8.x, NK8.y)).to.equal(true);
    expect(await lib.isOnGrumpkin(G.x, G.y + 1n)).to.equal(false);
    expect(await lib.isOnGrumpkin(0n, 0n)).to.equal(false);
    expect(await lib.isOnGrumpkin(G.x + FR, G.y)).to.equal(false);
    expect(await lib.isOnGrumpkin(G.x, G.y + FR)).to.equal(false);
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
      0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8n,
    );
  });

  it("reproduces the Noir and TS tagged-hash KATs", async () => {
    expect(await lib.taggedHash(TAG.OWNER, [1n, 2n, 3n])).to.equal(
      0x2723b1593a32d96db4717f1dc00dce386bb20f0becaaa3c59d14c360663cdae3n,
    );
    expect(
      await lib.taggedHash(
        TAG.LEAF,
        Array.from({ length: 9 }, (_, i) => BigInt(i + 1)),
      ),
    ).to.equal(
      0x169bc29474b1ae36ab4361da8cd70d66d9afa93ce2466cb08685f2feac2273b1n,
    );
    expect(await lib.taggedHash(TAG.PSI, [7n])).to.equal(
      0x20c32287e7d68992157f9888eaaed4939a6a3a2198f2bac95f5c30c04ba2837cn,
    );
  });

  it("computes the note core and leaf the circuits and the wallet commit", async () => {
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
    // The transfer fixture's payment output as a partial note: encrypted under its core with asset and value at
    // zero (Noir mint.nr, wallets note.test.ts).
    const partial = [
      0x08e3cd31a30f20d87953f232189770027497ee96bf39fa292d36f5ddadcdbfd2n,
      0x2234c7e443ac1dc3b457af47988c749e62cc22608862bc0ac1a0c5993f9d9ee2n,
    ] as const;
    const full = [
      0x08e3cd31a30f20d87953f2332acbc67b04aa22ed37ca0c5d83af85efe2243862n,
      0x2234c7e443ac1dc3b457af47988c749e62cc22608862bc0ac1a0c5993f9d9f0an,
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
    // Words 0 and 1 of the posting fixture's ciphertext (Noir posting tests.nr), completed with ASSET and 100 into
    // the deposit fixture's note; wallets note.test.ts opens the same completed words.
    expect(
      await lib.completeCiphertextHead(
        0x21b4318d9dbc8555ac9f69c73ebbf31556a82d3ca6cf3d826e8dcdce9fcaded2n,
        0x26a1ed892b1807663af7b62cb20a7654b8f73167136bbdb20b0a0b8b33c79909n,
        ASSET,
        100n,
      ),
    ).to.deep.equal([
      0x21b4318d9dbc8555ac9f69c850f0498de6ba61931f5f4fb6c5065de0d4215762n,
      0x26a1ed892b1807663af7b62cb20a7654b8f73167136bbdb20b0a0b8b33c7996dn,
    ]);
  });

  it("hashes a rule slot the circuits and the wallet compute", async () => {
    // A timelock until 1,900,000,000 and an HTLC (Noir rule.nr, wallets rule.test.ts).
    const pad = (w: bigint[]) => [
      ...w,
      ...Array<bigint>(8 - w.length).fill(0n),
    ];
    expect(await lib.ruleHash(1n, pad([1_900_000_000n]))).to.equal(
      0x1403beee5af1d04509a9463e56d956a64b11b420d52cff8e062410828d6ccc29n,
    );
    expect(
      await lib.ruleHash(2n, pad([0x0an, 0x0bn, 1_900_000_000n])),
    ).to.equal(
      0x2f25c6e44f5f27a145c49a310c0bec9db620a0502bb332716b11f9c5375811e7n,
    );
    expect(await lib.ruleHash(8n, [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n])).to.equal(
      0x266d1d0f3e6f9cb0c7d9c32a2504ea7b38a9d9690d73953a5570bd0ca557eae0n,
    );
    await expect(lib.ruleHash(1n, pad([FR])))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
  });

  it("hashes the sender record the wallet writes into data_hash", async () => {
    // ovk 0x0a0b, anchor = the withdraw fixture's nullifier, out_leaf = the transfer fixture's payment leaf, payee
    // V = 17 * G (Noir sponge.nr, wallets record.test.ts).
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
    // A rule blob follows the 64 record bytes (wallets record.test.ts): the timelock rule hash and 7.
    const blob = [
      0x1403beee5af1d04509a9463e56d956a64b11b420d52cff8e062410828d6ccc29n,
      7n,
    ];
    expect(await lib.dataHash(record[0], record[1], blob)).to.equal(
      "0xdb02d3febab33bccd1897e92a7cc7c446ad87226934852fd91c82bc917e8db9b",
    );
    expect(await lib.dataHash(record[0], record[1], [0n])).to.not.equal(
      "0x6710460ea6891edb14f1c81acbc2a36bbbb50ea4d816210e461bb5a9a2aad9d2",
    );
    await expect(lib.dataHash(record[0], record[1], [7n, FR]))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
  });

  it("hashes the nullifier the circuits and the wallet derive", async () => {
    // nf = H_NF([(nk * C_mint).x, psi, leaf_index]) for nk = 8, C = 0x0c0ffee * G, psi 0x0a11ce, index 1; the
    // shared x comes from the Grumpkin multiplication the contract never performs.
    const sharedX =
      0x0e6e4bcbb2eb51b119313ed5b8f81c0d22b1a67c915b50bb23a4170dc04732c2n;
    expect(await lib.taggedHash(TAG.NF, [sharedX, 0x0a11cen, 1n])).to.equal(
      0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4n,
    );
  });

  it("rejects a non-canonical sponge input", async () => {
    await expect(lib.taggedHash(TAG.OWNER, [1n, FR + 2n, 3n]))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR + 2n);
  });

  it("computes the recovery word and the account owner tag both other languages compute", async () => {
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
      .to.be.revertedWithCustomError(lib, "InvalidGrumpkinPoint")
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
      .to.be.revertedWithCustomError(lib, "InvalidGrumpkinPoint")
      .withArgs(G.x, G.y + 1n);
    await expect(lib.owner(G.x, G.y, NK8.x, NK8.y + 1n, KAT_RECOVERY))
      .to.be.revertedWithCustomError(lib, "InvalidGrumpkinPoint")
      .withArgs(NK8.x, NK8.y + 1n);
    for (const bad of [0n, FR])
      await expect(lib.owner(G.x, G.y, NK8.x, NK8.y, bad))
        .to.be.revertedWithCustomError(lib, "OwnerTagOutOfRange")
        .withArgs(bad);
  });

  // The circuit fixtures' account owner (Noir keys.nr account_owner_known_answer, wallets keystore.test.ts):
  // account id of slot 777 and secret 0x0a11ce5ec2e7, blind 0x0b11d, address point 42 * G.
  it("computes the account owner both other languages compute", async () => {
    const account =
      0x21b9c44680b6eb7fa9bd25aeafc5636ad23a0ee6173258a93a8581e0b15c0800n;
    const NK42 = {
      x: 0x1043dd984b697ba6c4861b6e33bd8bad627385a2598c7f669879663d8b521addn,
      y: 0x127804e7e5bfe71f1bcee05d237daa28340c90e1bd439dc978fe2b84cc127d8bn,
    };
    const handle = await lib.handle(account, 0x0b11dn);
    expect(handle).to.equal(
      0x11b602deb9dc0447a72666ea32c80cbaa1f502aa581b7e318c75cbde95984267n,
    );
    const expected =
      0x24cc0676b03f534315144c53a24d5fd82cc9e5ea8f505266032b47c4c876a6d2n;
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
      .to.be.revertedWithCustomError(lib, "InvalidGrumpkinPoint")
      .withArgs(NK42.x, NK42.y + 1n);
    await expect(lib.accountOwner(handle, NK42.x, NK42.y, 0n))
      .to.be.revertedWithCustomError(lib, "OwnerTagOutOfRange")
      .withArgs(0n);
  });

  // The keystore KAT of the Noir keystore crates and wallets keystore.test.ts: slot 777, secret 0x0a11ce5ec2e7,
  // spend key 2 * G, recovery key 5 * G, then a SCHEDULE of 3 * G at now 1,795,000,000 on chain 31337.
  it("computes the keystore account, commitments, leaves, roots and message the circuits compute", async () => {
    const KS = {
      ACCOUNT: 0xd926b887a7deee12n,
      KEY: 0xf84bee3bae687162n,
      RECOVERY: 0x8661e8681e71af35n,
      LEAF: 0x37b307f3a336d4d7n,
      MSG: 0x1a54c96f63ad84e3n,
    };
    const G2 = {
      x: 0x06ce1b0827aafa85ddeb49cdaa36306d19a74caa311e13d46d8bc688cdbffffen,
      y: 0x1c122f81a3a14964909ede0ba2a6855fc93faf6fa1a788bf467be7e7a43f80acn,
    };
    const G3 = {
      x: 0x2941b0928df1b9480273773b36397da3e495430a2a7a3857661bc7a446c94f4dn,
      y: 0x13ae7e938c892308bef0f45ee7386daa2d3b447349a7d0a11b5aa4cfbe69072cn,
    };
    const G5 = {
      x: 0x1b0986d603033be6321c1804f6f8b4b14aef014e65a64d9544a6430582694387n,
      y: 0x1abea81d71f73426f65a8c459264a01ac86750c6d8f6f4eae608fe0c8e2d982dn,
    };
    const slot = 777n;
    const now = 1_795_000_000n;
    const account = await lib.taggedHash(KS.ACCOUNT, [slot, 0x0a11ce5ec2e7n]);
    expect(account).to.equal(
      0x21b9c44680b6eb7fa9bd25aeafc5636ad23a0ee6173258a93a8581e0b15c0800n,
    );
    const spend = await lib.taggedHash(KS.KEY, [account, G2.x, G2.y]);
    expect(spend).to.equal(
      0x1a6831f03ec9cc96834ec1f3e8871b5912487c97acaaa7254c4be3343f660b7en,
    );
    const recovery = await lib.taggedHash(KS.RECOVERY, [account, G5.x, G5.y]);
    expect(recovery).to.equal(
      0x211ee7eeaf15d3d146fb9f766685c6bc0e1162cf91bba78380acfcff5a0bcc11n,
    );
    const next = await lib.taggedHash(KS.KEY, [account, G3.x, G3.y]);
    expect(next).to.equal(
      0x22b2f922731b03c283d3fa0dc3b748650b6213fd1a70560be7d8e51f9138e32bn,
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
      0x277a98efba272d91abc4fea100bce63c9202026916820f700728aa57ef41e90fn,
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
      0x1c9e295d8942f1ba06c8f4a0e34499acc36155ab80ed56b5f37c3df40f37c569n,
    );
    expect(
      await lib.taggedHash(KS.MSG, [31337n, 0n, slot, registered, scheduled]),
    ).to.equal(
      0x0c53e2688f38e10ec5a20ae34b274b3d4e95fba802546fd17525fce08f630a7bn,
    );

    // The sparse tree's node is untagged Poseidon2([left, right, level]); a lone leaf's siblings are empty subtrees.
    const empty: bigint[] = [0n];
    for (let i = 0n; i < 20n; i++) {
      const z = empty[empty.length - 1];
      empty.push(await lib.taggedHash(0n, [z, z, i]));
    }
    expect(empty[20]).to.equal(
      0x16c0adee9d5bf5bf207a2a661b1e17b61c21079db759db2db4981ceeffc711e4n,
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
      0x0413f75f596aa8e0794d90fb8342c085b75132569bf0fc4af3c35598d36a880dn,
    );
    expect(await rootOf(scheduled)).to.equal(
      0x2981e7a9ccf9e2b2fdf1c345823b57f9acc2dc311d9b97123ec42e2a301a76cen,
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

  it("recomputes the bound params hash the TS wallet signs", async () => {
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

  it("binds a fee withdraw to its paired action's bound hash and its first nullifier, deposit leaf or posted core", async () => {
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
      await lib.feeIntentHash(PAIRED_POSTING_BOUND, KAT_CORE, NOX_PAYMENT_ID),
    ).to.equal(FEE_INTENT_CORE);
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
      0x21b3675fd1aafc18ff36fa8bcb8fd616d5916d417c5a38929b21555b0c02e848n,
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
      isOnGrumpkin: await lib.isOnGrumpkin.estimateGas(G.x, G.y),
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
