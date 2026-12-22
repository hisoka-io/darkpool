import { expect } from "chai";
import { ethers } from "hardhat";
import type * as Wallets from "@hisoka/wallets";
import type * as WalletNote from "@hisoka/wallets/note";
import {
  Poseidon2,
  Poseidon2__factory,
  Poseidon2Harness,
  Poseidon2Harness__factory,
} from "../typechain-types";

const R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const MAX_WORD = (1n << 256n) - 1n;
const TAG_LEAF = 0x450c025ae6a1c343n;

// HorizenLabs/poseidon2 POSEIDON2_BLS_4_PARAMS (t = 4, d = 5, RF = 8, RP = 56), written out a second time so the
// reference below shares no constant with the contract.
const DIAG = [
  0x07564ad691bf01c8601d68757a561d224f00f313ada673ab83e6255fb4fd5b3dn,
  0x6184e3be38549f7c0850cd069b32f6decbfde312dd4b8c18349b1b3776a6eaa4n,
  0x419289088178ad742be6f78425c0156b6546a18fd338f0169937dea46cfb64d2n,
  0x3244cdec173b71a4659e2529b499362dac10cb2fd17562860c8bb9d0fd45b787n,
];
const RC_FULL = [
  [
    0x1a3bdcbfc11dabfb6ed0dd5f5a9b38191488bce9eecd811c10f9378b32db8c61n,
    0x52b733e857912fdd2248dc9638dd79b1ce18b285b27792238b44c2b23c0f5d5fn,
    0x47d6df02d73e6c78ced550ec8df1a459ac41f318d8b904a37652b581b2b766b8n,
    0x11ec284726dddcf3cbb2b81862c9cd95e9de81ce0317302e1ef432d59b913388n,
  ],
  [
    0x19e21d749905904f3e10cd57f7817c2564c06ec1b1e229def2129e79a7a77738n,
    0x6eeecf4c83e1ec164217f3c00956d83c3bd845bee2d86b263cf3bf89a345e5e1n,
    0x10d5808ab47295f7a950dc72f968398b9c67426a217811b9bd7e97f2a261992fn,
    0x25d334fbadcbfd26449c4ce1472f961f7d401a3ddf40a70af5c10ac9176d151bn,
  ],
  [
    0x3ef8a46ec07ee551ecba60b1601cbf6e3664418331a254729b7c6a5c3d13a6c6n,
    0x30d373e298c09d2a6efe661d708fcfa6163dc61ae1eb103d98cf88c63e482125n,
    0x18769839949b2dda9ef3f111acd86e10250ffad4c4c4263ea970e4f4726cfad7n,
    0x2c941286d1534ff3be3a66f9dd59833e65b1fa67db23511f7b4b2ae3b3d66bc9n,
  ],
  [
    0x08b6d9c90b4139ea70497ac8a22b30fb9b76b8ceabf70449d282b57d98c60dddn,
    0x3a8a2dd917222a71ca678b5c0a803a43c62de2f2c9fe37931b5b2a017fe64638n,
    0x2dc17308abd0e731b3cffafd296cc3e6e2403dc563baa1c797a68da9754dd207n,
    0x1d04e542f54431c23f9d1812392a0c87203144e343c459d3ee640b04e203be6cn,
  ],
  [
    0x6af270d408f492402b7271432b6c443abbd1f0e220888d73f47498d59044d7ccn,
    0x3d5b5310e7b6be63be8f12594ecd68108f4b3f6266683b13178d0c80d8530c2fn,
    0x5f69d748d06e22916088bd21fb472334ddbe5223ff494b6c0dcdf62db69d43acn,
    0x6c1fd7dbb3298da86dfe5d0435b26e0a91fe6ad6aa25b9407d5da544e6b9cd27n,
  ],
  [
    0x37172dd49bf14ebca52e1c31b60f31de8213644e330bcf2cc59684606e62537dn,
    0x509cf829b68e58861c3d6bce6046ac1b6e9c065378fe9556348c0c1814808e20n,
    0x529d5dd132f5cb4b71994ae6b330b7944f0fd8ba319582d2414b9b10768b7448n,
    0x5d251391abee228833dbd24be99d163ba9f8c92a2cf73a4e1f8a87e9c4ca97ban,
  ],
  [
    0x1abe1d77226f2eff6f1a6bfc6c8d9e00dde1da9d67858e6984e53bc2aceba535n,
    0x4ca74ba72baea6d84fa8f2a05e387a1c41a5a1b2f1a479fb11bbf9d5e09bd01an,
    0x232bfa6a3120224814967315ebf3d8c88b2eb0ea8c20c79ce854f90aec7a9b91n,
    0x109f5bd722c8cf28ab6a3852970bcb665f398a8dc9d331958dc291d49a1ba9b4n,
  ],
  [
    0x4a181a5de6c79a05c02533350ab51deee24b8f5b9154c5cf09ba5e25862ae176n,
    0x6e063b99c16028df94b1eb719164ae8c8336894791516ca2c37c5a1a394bb0d7n,
    0x6bbd2d3a643d301d25a8cf156542165abee3039068fecf501e9d39f313ca2a87n,
    0x04690fe1be7c7b8c10c81e63f5e508fe93853c61f0435f81eabc9997fa3b99f3n,
  ],
];
const RC_PARTIAL = [
  0x500760e2ef6bf463fdecbf7b47f4adaa8214c797e59359439d63169e1cdb9dfbn,
  0x61f36faac1c12d756dcc3b5491f2b22565409a4e952b8f8e726ee126c0e1c0e6n,
  0x49e72db524a48243849fea068e58d0c078b0c738cd482a2e2160602657456ccbn,
  0x4a74677fff94821e97b20b86063c36d35c6a2908c0a19a9f130edde9c8ceb6b5n,
  0x62d27fd5080b44a436e13066ce1c80ddef2af086c2a4806bd99fa02de9726dedn,
  0x15a26c92fc51dd285a61c2c1379f6731377aeb29c62696aa6a9c109c2991f200n,
  0x1db900a5e9b2685be9f8f02498123ac71bd7bfa40b6853ab527a8d2512b9aefbn,
  0x6ff755d237742498e0b78829cd8358bdb831e96fef08eb192b7e334123080afan,
  0x1595447e5b94a64c8b3681f57068e19ee3696440ef785e35123886311f48cd1en,
  0x2b0eabc08eef3abae3304cbb2efc67e7b437bd96b6f7d175daed6da5a2144e8bn,
  0x3a345ee8e715f3226e52838652219202efb4e6d4f057f904d69d3fbd781e39f5n,
  0x49eb2a07b5da81b57b7aa4fab19e691f9a684baef4cfb5afb6f46d23cbf1a9cdn,
  0x3051663ef7de7674506f2c873409725363849564815b8bd291f00b9c60b4daf0n,
  0x041a632a7bc167f67ca9c3825021a05b13f81f814ee101d37716e12efec3121fn,
  0x6a5ae006b70bfebc1a485eed2c078654dc0f10514e8c739ca2a7019f42444ce5n,
  0x0f3dba730b64dda2bc2eaa50ede0fcaa86a37c74c3a17be97a9d969fca21fb37n,
  0x6d6c02004f2a4cbb965f9e73799041fafb49f61aee66232f45ae09972af08e86n,
  0x60391f436a32fdb0eeba8578313579c04c48c126f4eb6a0c49e249ff1c1fbf4an,
  0x570a30710a42539d4440ce9a2cc7d9ac102409a188960d0fbd249fc4352bf3e5n,
  0x35cb6ce55352599332471ad8be46ddc0cf598e0e36b8a8fa5fae6f26277b318en,
  0x48a8116b254b171052251f353c93ca3816734e4e0baeea10b4269bbab9a2be55n,
  0x126258211a4bb2035121c7ca129eae719d4ddfefa99921a8befb7a160e0f845fn,
  0x5bf6985473bc5500f140844f5b66cea85815772cce03596eda60e6c7dcb4ebbdn,
  0x5af46d3dd02261d893c418582188d328a8a84ff8f6ac6c1997d3aaadf64220d9n,
  0x5e3c84925609016da58df82c1f2b51590e3b91e5502dca2eba13d8354916ddben,
  0x410e6fb4390379a8b726cfb22a9eaab7232bc4b60eaddb629a4aacfc7dcdbfcfn,
  0x2ca5debb9de1c4bbfa0204543dd9757241611cd28b5eac2d7f37baa293fa2618n,
  0x4a1554023154a99b4572572ccd5d89fa8745c117a2a85e5786ef6ef39410d611n,
  0x2ca75fb22881b238b6c96da6b908f922da8b54f909237051775c64fec8d5920cn,
  0x546ea8ad3dffe14c4c96e4d6d8c43c644212fb663486165b34cb26ddd717f341n,
  0x6b168ee87f2c532efdb378116dfe462f632a18eccf1e9bcfc740d35e535b2735n,
  0x4cf917a780b850292f44502b80865d3664d75213f89e8ae5861dbcb52aa95e76n,
  0x02e8dfe9046d8b951532466bdf1b62571b85e551b34c8bbfb1ccd3216271b73dn,
  0x4a34d2abd01f09f743cc56a3f87febd60ae5d88e224918d840656da973d9252en,
  0x0a3fad26c6318d471fa376fbaf02d341e41e687db6f3da88266de21c7157e940n,
  0x131c9df7176eadb9af3a14f0f53a9b87196ef60bbb89b3630142ff8d9d69137bn,
  0x5753682a8120106b42241c86deee879263d81fe8e3423e01f567316d9524647en,
  0x5ed9725af6a91090027acfc12100733a9dea89771048aa2dfe40daea9546645bn,
  0x2c7b7a87f31ebd2464be9f211d41719b453939d53ff7be07a2cc21741d48b467n,
  0x118159eb07353fef60e9733077cc82f92a6e2bd361c88d8122e9a292217757e0n,
  0x5b4626e787d4a4b00ba4693fd7900ecaa19624be9f2fee6b9c3b538d4f896b8an,
  0x18cad22ae06bb0e8d043f7928477219e4d38ac544ce81c4c685267089e4c7003n,
  0x0511149594758e789b440ce534b52b6c508ae1881669d1fa4a7e551ef84e4dc4n,
  0x428b8532efa194a7f5cbf4c296786346ddfcfe8f2bab26f25321f5d984dfc307n,
  0x00fd035cc129e91eac66d841e2864989d1ff4853662166143535603bf9460621n,
  0x2c167565114475412c76f0df1961eaca9deb17622c9fb6f5ac8a89a29f42df69n,
  0x10cac3ff02125419ac84ff80295589d1124a1e65a94e8d9b63a411317c7f5728n,
  0x7213c2f17aec536d0a5196e877d1626a63d7db5b4e3bd77327eb3617b932aee7n,
  0x1b86ee2e45fbcd59fa43edee6630dda5cb3b894eb4701eff5fd53967abad2666n,
  0x0b941850091bd16875f408f183fb93d250c538e5ee1e8979e960b5b499b2f070n,
  0x031f75d53bdd5ac603c252925148a74fa5f3bf5d9ffabe64c6e932be904204ecn,
  0x55296a48dd399c65798cdbda11e89f26f998f2d33cf328e87a1c364e05be492bn,
  0x191175ec337e64a48785a083559176168bcea3db2822630c48f1d497d03e1e35n,
  0x33200b518e6b1a1e96ba214cad18929e7f5b4e3336e522c5fa1febf69c0818c6n,
  0x2f989e24f97dc06c075bb53404e3eaaae32a1b6d89d9e09acdeee65712aa4216n,
  0x0de4b77163f1572bbaa325f48bde7a429b6b0f803ade45a0e72cd2bdbd84680cn,
];
const pow5 = (x: bigint): bigint => {
  const x1 = x % R;
  const x2 = (x1 * x1) % R;
  return (((x2 * x2) % R) * x1) % R;
};

function externalMatrix(s: bigint[]): bigint[] {
  const t0 = s[0] + s[1];
  const t1 = s[2] + s[3];
  const t2 = 2n * s[1] + t1;
  const t3 = 2n * s[3] + t0;
  const t4 = 4n * t1 + t3;
  const t5 = 4n * t0 + t2;
  return [t3 + t5, t5, t2 + t4, t4].map((x) => x % R);
}

function permute(state: bigint[]): bigint[] {
  let s = externalMatrix(state.map((x) => x % R));
  for (let round = 0; round < 64; round++) {
    if (round >= 4 && round < 60) {
      s[0] = pow5(s[0] + RC_PARTIAL[round - 4]);
      const sum = s[0] + s[1] + s[2] + s[3];
      s = s.map((x, i) => (x * DIAG[i] + sum) % R);
    } else {
      const rc = RC_FULL[round < 4 ? round : round - 56];
      s = externalMatrix(s.map((x, i) => pow5(x + rc[i])));
    }
  }
  return s;
}

// Poseidon2Lib's sponge: rate 3, capacity word = length * 2^64, a variable-length message ends with a 1.
function sponge(inputs: bigint[], variableLength = false): bigint {
  const words = variableLength ? [...inputs, 1n] : inputs;
  let s = [0n, 0n, 0n, BigInt(inputs.length) << 64n];
  for (let i = 0; i < Math.max(words.length, 1); i += 3) {
    words.slice(i, i + 3).forEach((x, j) => {
      s[j] = (s[j] + x) % R;
    });
    s = permute(s);
  }
  return s[0];
}

function wordStream(seed: string): () => bigint {
  let counter = 0n;
  return () =>
    BigInt(
      ethers.solidityPackedKeccak256(["string", "uint256"], [seed, counter++]),
    );
}

async function deployPoseidon(): Promise<[Poseidon2, Poseidon2Harness]> {
  const Factory = (await ethers.getContractFactory(
    "Poseidon2",
  )) as unknown as Poseidon2__factory;
  const HarnessFactory = (await ethers.getContractFactory(
    "Poseidon2Harness",
  )) as unknown as Poseidon2Harness__factory;
  return [await Factory.deploy(), await HarnessFactory.deploy()];
}

describe("Poseidon2 (Yul-backed) vs pinned answers and a slow reference", () => {
  let lib: Poseidon2;
  let harness: Poseidon2Harness;

  before(async () => {
    [lib, harness] = await deployPoseidon();
  });

  async function expectPermutations(states: bigint[][]): Promise<void> {
    const BATCH = 20;
    for (let at = 0; at < states.length; at += BATCH) {
      const batch = states.slice(at, at + BATCH);
      const got = await harness.permuteMany(
        batch.map((s) => [s[0], s[1], s[2], s[3]]),
      );
      batch.forEach((state, i) => {
        const out = [...got[i]];
        expect(out, `state ${at + i}: ${state}`).to.deep.equal(permute(state));
        for (const word of out) expect(word < R).to.equal(true);
      });
    }
  }

  it("permutes [0, 1, 2, 3] to the reference implementation's known answer", async () => {
    const KNOWN = [
      0x28ff6c4edf9768c08ae26290487e93449cc8bc155fc2fad92a344adceb3ada6dn,
      0x0e56f2b6fad25075aa93560185b70e2b180ed7e269159c507c288b6747a0db2dn,
      0x6d8196f28da6006bb89b3df94600acdc03d0ba7c2b0f3f4409a54c1db6bf30d0n,
      0x07cfb49540ee456cce38b8a7d1a930a57ffc6660737f6589ef184c5e15334e36n,
    ];
    expect(permute([0n, 1n, 2n, 3n])).to.deep.equal(KNOWN);
    const [out] = await harness.permuteMany([[0n, 1n, 2n, 3n]]);
    expect([...out]).to.deep.equal(KNOWN);
  });

  // The bulk sweep (thousands of fuzzed states) is test/invariant/Poseidon2Differential.t.sol.
  it("matches the slow reference on 100 random states", async () => {
    const next = wordStream("poseidon2 states");
    const states = Array.from({ length: 100 }, () =>
      Array.from({ length: 4 }, () => next() % R),
    );
    await expectPermutations(states);
  });

  it("matches the slow reference with r - 1, with 2^256 - 1 and with unreduced words in every slot", async () => {
    const corners = (lo: bigint, hi: bigint) =>
      Array.from({ length: 16 }, (_, mask) =>
        Array.from({ length: 4 }, (_, slot) => ((mask >> slot) & 1 ? hi : lo)),
      );
    const next = wordStream("poseidon2 unreduced states");
    const states = [
      ...corners(0n, R - 1n),
      ...corners(R - 1n, MAX_WORD),
      ...corners(R, R - 2n),
      ...Array.from({ length: 200 }, () =>
        Array.from({ length: 4 }, () => next()),
      ),
    ];
    expect(states).to.deep.include([R - 1n, R - 1n, R - 1n, R - 1n]);
    await expectPermutations(states);
  });

  it("hashes the pinned arity vectors through both Solidity paths", async () => {
    const KATS: [bigint[], bigint][] = [
      [
        [1n],
        0x58bf39f97f7aa85e1c843bfb9fd74a94352d19380215048ab3887dd9c5256e5fn,
      ],
      [
        [1n, 2n],
        0x36f15456730b29e21716878440f9c9abaacd6e52930aac437d214b060b3956aan,
      ],
      [
        [1n, 2n, 0n],
        0x0aad48870dfb0cfdc099b1c042644dce7105773b71cfa0762fc4c756a8e0d339n,
      ],
      [
        [1n, 2n, 0n, 0n, 0n, 0n, 0n, 0n],
        0x0bf1e3d3890bfc108b1ebc2d747a7b9fa404551b3e123e5012f5885a526ed53en,
      ],
      [
        [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n],
        0x431d994570c1897f8fd689c601421083d43312713c084b4bfa3bdde94bdd1c03n,
      ],
      [
        [R - 1n, R - 1n, R - 1n],
        0x505f7f7b4778db5270f58c356eb5bed57a59f16c9ba13c4d2b76f1bf6a751930n,
      ],
      [
        Array<bigint>(7).fill(R - 1n),
        0x034808360ed2a1dd8a75184653f55a961b7c0ae40ea3b9f7b346aa3573c0e440n,
      ],
    ];
    for (const [inputs, want] of KATS) {
      expect(sponge(inputs)).to.equal(want);
      expect(await lib["hash(uint256[])"](inputs)).to.equal(want);
      expect(await harness.hashArray(inputs)).to.equal(want);
    }
    expect(await lib.hash_1(1n)).to.equal(KATS[0][1]);
    expect(await lib.hash_2(1n, 2n)).to.equal(KATS[1][1]);
    expect(await lib.hash_3(1n, 2n, 0n)).to.equal(KATS[2][1]);
    expect(await lib.hash_3(1n, 2n, 3n)).to.equal(
      0x2d7646f06bef55390756551de81098ad1871b4a3362bc898c1e82bf3d3d7dbefn,
    );
  });

  it("hash_1, hash_2 and hash_3 match the slow reference", async () => {
    const next = wordStream("poseidon2 fixed arity");
    const words = [0n, 1n, 2n, 42n, 1n << 200n, R - 1n];
    for (let i = 0; i < 24; i++) words.push(next() % R);
    for (let i = 0; i + 2 < words.length; i++) {
      const [x, y, z] = words.slice(i, i + 3);
      expect(await lib.hash_1(x)).to.equal(sponge([x]), `hash_1(${x})`);
      expect(await lib.hash_2(x, y)).to.equal(
        sponge([x, y]),
        `hash_2(${x},${y})`,
      );
      expect(await lib.hash_3(x, y, z)).to.equal(
        sponge([x, y, z]),
        `hash_3(${x},${y},${z})`,
      );
    }
  });

  it("variable-length hash matches the slow reference for lengths 1..10 through both Solidity paths", async () => {
    const next = wordStream("poseidon2 sponge");
    for (let n = 1; n <= 10; n++) {
      for (const inputs of [
        Array.from({ length: n }, (_, i) => BigInt(i + 1)),
        Array.from({ length: n }, () => next() % R),
        Array<bigint>(n).fill(R - 1n),
      ]) {
        const want = sponge(inputs);
        expect(await lib["hash(uint256[])"](inputs)).to.equal(
          want,
          `hash(len=${n})`,
        );
        expect(await harness.hashArray(inputs)).to.equal(
          want,
          `harness.hashArray(len=${n})`,
        );
      }
    }
  });

  it("is_variable_length=true appends the `1` domain separator", async () => {
    const inputs = [1n, 2n, 3n];
    const fixed = await harness.hashFixed(inputs);
    const variable = await harness.hashVariable(inputs);
    expect(fixed).to.not.equal(variable);
    expect(variable).to.equal(
      0x031b810cb19af970afd9537a01664aeb80fa82c7a0c96eb3256d4bcc3e14f896n,
    );
    for (let n = 1; n <= 7; n++) {
      const xs = Array.from({ length: n }, (_, i) => BigInt(10 * n + i));
      expect(await harness.hashVariable(xs)).to.equal(sponge(xs, true));
    }
  });

  // Golden KAT: a 6-field Poseidon2 over (value, asset, timelock, ownerX, ownerY, salt)-shaped words.
  it("a 6-field Poseidon2 matches its golden value", async () => {
    const value = 100n;
    const asset = 0x1234567890123456789012345678901234567890n;
    const timelock = 0n;
    const ownerX =
      0x2a39f6a9afe8c569977ec299af985e30142d18ee451008ffd13fc0a2a36cf54en;
    const ownerY =
      0x1d5a43dc73fe0493cce521cc92a4d34d4837214ce47871c587c567d2d0c72c8fn;
    const salt =
      0x004996117eaf098d97b6a42a8ec9c27b5ec30cdca90ffbdb6792eb4733c982d4n;
    const EXPECTED =
      0x0c0f0f73b08b9f157c71915c5d05041853116dd1b05d72c2be722889f3fab32en;

    const digest = await lib["hash(uint256[])"]([
      value,
      asset,
      timelock,
      ownerX,
      ownerY,
      salt,
    ]);
    expect(digest).to.equal(EXPECTED);
  });

  // The pool completes a partial note with hash_3_tagged(TAG_LEAF, ...): one permutation of
  // (core, asset, value, 3 * 2^64 + tag).
  it("hash_3_tagged under the leaf tag gives the pinned note leaves", async () => {
    const cases: [bigint, bigint, bigint, bigint][] = [
      [
        1n,
        2n,
        3n,
        0x688926461116fecf7565e5f12602d7e66fb70cc59132752958af579834460bden,
      ],
      [
        0x1d5a43dc73fe0493cce521cc92a4d34d4837214ce47871c587c567d2d0c72c8fn,
        (31337n << 160n) | 0x1234567890123456789012345678901234567890n,
        (1n << 128n) - 1n,
        0x7384a999e3a756840e646ce15c55787017511d9399035bccce993c1b9aa70993n,
      ],
    ];
    for (const [core, asset, value, want] of cases) {
      expect(permute([core, asset, value, (3n << 64n) + TAG_LEAF])[0]).to.equal(
        want,
      );
      expect(await lib.hash_3_tagged(TAG_LEAF, core, asset, value)).to.equal(
        want,
      );
    }
  });
});

describe("Poseidon2 parity (Yul-backed) vs TypeScript reference", () => {
  let lib: Poseidon2;
  let harness: Poseidon2Harness;
  let TsPoseidon: typeof Wallets.Poseidon;
  let toFr: typeof Wallets.toFr;
  let note: typeof WalletNote;

  // Loaded here, not at the top, so the suite above runs without the wallet build.
  before(async () => {
    ({ Poseidon: TsPoseidon, toFr } = await import("@hisoka/wallets"));
    note = await import("@hisoka/wallets/note");
    [lib, harness] = await deployPoseidon();
  });

  it("hash_1 matches TS Poseidon.hash([x])", async () => {
    for (const x of [1n, 2n, 42n, 1n << 200n]) {
      const ts = (await TsPoseidon.hash([toFr(x)])).toBigInt();
      const sol = await lib.hash_1(x);
      expect(sol).to.equal(ts, `hash_1(${x})`);
    }
  });

  it("hash_2 matches TS Poseidon.hash([x,y])", async () => {
    for (const [x, y] of [
      [0n, 0n],
      [1n, 2n],
      [3n, 4n],
      [12345n, 67890n],
    ] as [bigint, bigint][]) {
      const ts = (await TsPoseidon.hash([toFr(x), toFr(y)])).toBigInt();
      const sol = await lib.hash_2(x, y);
      expect(sol).to.equal(ts, `hash_2(${x},${y})`);
    }
  });

  it("hash_3 matches TS Poseidon.hash([x,y,z])", async () => {
    for (const [x, y, z] of [
      [1n, 2n, 3n],
      [0n, 0n, 0n],
      [11n, 22n, 33n],
    ] as [bigint, bigint, bigint][]) {
      const ts = (
        await TsPoseidon.hash([toFr(x), toFr(y), toFr(z)])
      ).toBigInt();
      const sol = await lib.hash_3(x, y, z);
      expect(sol).to.equal(ts, `hash_3(${x},${y},${z})`);
    }
  });

  it("variable-length hash matches TS reference for lengths 1..10", async () => {
    for (let n = 1; n <= 10; n++) {
      const inputs = Array.from({ length: n }, (_, i) => BigInt(i + 1));
      const ts = (await TsPoseidon.hash(inputs.map((v) => toFr(v)))).toBigInt();
      const sol = await lib["hash(uint256[])"](inputs);
      expect(sol).to.equal(ts, `hash(len=${n})`);
    }
  });

  it("variable-length hash matches via the Poseidon2Lib internal path", async () => {
    for (const inputs of [
      [1n],
      [1n, 2n, 3n, 4n, 5n, 6n, 7n],
      [9n, 8n, 7n, 6n, 5n, 4n],
      Array.from({ length: 8 }, (_, i) => BigInt(100 + i)),
    ]) {
      const ts = (await TsPoseidon.hash(inputs.map((v) => toFr(v)))).toBigInt();
      const sol = await harness.hashArray(inputs);
      expect(sol).to.equal(ts, `harness.hashArray(len=${inputs.length})`);
    }
  });

  // The pool completes a partial note with hash_3_tagged(TAG_LEAF, ...); it must equal the leaf the wallet computes.
  it("hash_3_tagged under the leaf tag equals the note leaf", async () => {
    const cases: [bigint, bigint, bigint][] = [
      [1n, 2n, 3n],
      [
        0x1d5a43dc73fe0493cce521cc92a4d34d4837214ce47871c587c567d2d0c72c8fn,
        (31337n << 160n) | 0x1234567890123456789012345678901234567890n,
        (1n << 128n) - 1n,
      ],
    ];
    for (const [core, asset, value] of cases) {
      expect(
        await lib.hash_3_tagged(note.TAG.LEAF, core, asset, value),
      ).to.equal(await note.leafOf(core, asset, value));
    }
  });
});
