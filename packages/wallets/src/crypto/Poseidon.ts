import { Fr } from "./fields.js";

// Poseidon2 (eprint 2023/323) over BLS12-381 Fr: t = 4, d = 5, 8 full and 56 partial rounds. Constants are the
// HorizenLabs/poseidon2 instance POSEIDON2_BLS_4_PARAMS (poseidon2_instance_bls12.rs: MAT_DIAG4_M_1, RC4).
const R = Fr.MODULUS;
const WIDTH = 4;
const RATE = 3;
const HALF_FULL_ROUNDS = 4;
const LENGTH_SHIFT = 64n;

const DIAG_M_1: readonly bigint[] = [
  0x07564ad691bf01c8601d68757a561d224f00f313ada673ab83e6255fb4fd5b3dn,
  0x6184e3be38549f7c0850cd069b32f6decbfde312dd4b8c18349b1b3776a6eaa4n,
  0x419289088178ad742be6f78425c0156b6546a18fd338f0169937dea46cfb64d2n,
  0x3244cdec173b71a4659e2529b499362dac10cb2fd17562860c8bb9d0fd45b787n,
];

const RC_FULL: readonly (readonly bigint[])[] = [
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

const RC_PARTIAL: readonly bigint[] = [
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

export class Poseidon2StateError extends Error {
  constructor(width: number) {
    super(`Poseidon2 state has ${width} words, expected ${WIDTH}`);
    this.name = "Poseidon2StateError";
  }
}

function externalLayer(s: readonly bigint[]): bigint[] {
  const t0 = s[0] + s[1];
  const t1 = s[2] + s[3];
  const t2 = 2n * s[1] + t1;
  const t3 = 2n * s[3] + t0;
  const t4 = 4n * t1 + t3;
  const t5 = 4n * t0 + t2;
  return [(t3 + t5) % R, t5 % R, (t2 + t4) % R, t4 % R];
}

function sbox(x: bigint): bigint {
  const x2 = (x * x) % R;
  return (((x2 * x2) % R) * x) % R;
}

function fullRound(s: readonly bigint[], rc: readonly bigint[]): bigint[] {
  return externalLayer(s.map((x, i) => sbox(x + rc[i])));
}

function permute(input: readonly bigint[]): bigint[] {
  let s = externalLayer(input);
  for (let r = 0; r < HALF_FULL_ROUNDS; r++) s = fullRound(s, RC_FULL[r]);
  for (const rc of RC_PARTIAL) {
    s[0] = sbox(s[0] + rc);
    const sum = s[0] + s[1] + s[2] + s[3];
    s = s.map((x, i) => (x * DIAG_M_1[i] + sum) % R);
  }
  for (let r = HALF_FULL_ROUNDS; r < 2 * HALF_FULL_ROUNDS; r++)
    s = fullRound(s, RC_FULL[r]);
  return s;
}

export async function poseidon2Permutation(state: Fr[]): Promise<Fr[]> {
  if (state.length !== WIDTH) throw new Poseidon2StateError(state.length);
  return permute(state.map((w) => w.toBigInt())).map((w) => new Fr(w));
}

// Rate-3 sponge: the capacity word starts at `iv`, each block of three is added into the rate and permuted (an
// empty input still takes one permutation), and the hash is word 0.
export function sponge(iv: Fr, inputs: readonly Fr[]): Fr {
  let state = [0n, 0n, 0n, iv.toBigInt()];
  const full = Math.floor(inputs.length / RATE);
  for (let c = 0; c < full; c++) {
    for (let i = 0; i < RATE; i++) state[i] += inputs[c * RATE + i].toBigInt();
    state = permute(state);
  }
  const rem = inputs.length % RATE;
  if (inputs.length === 0 || rem !== 0) {
    for (let j = 0; j < rem; j++)
      state[j] += inputs[full * RATE + j].toBigInt();
    state = permute(state);
  }
  return new Fr(state[0]);
}

// IV = input count * 2^64, the length-only capacity word of the untagged hash.
export async function poseidon2Hash(inputs: Fr[]): Promise<Fr> {
  return sponge(new Fr(BigInt(inputs.length) << LENGTH_SHIFT), inputs);
}

export class Poseidon {
  public static async hash(inputs: Fr[]): Promise<Fr> {
    if (!inputs || inputs.length === 0) {
      throw new Error("Poseidon hash requires at least one input.");
    }
    return poseidon2Hash(inputs);
  }

  public static async hashScalar(input: Fr): Promise<Fr> {
    return this.hash([input]);
  }
}
