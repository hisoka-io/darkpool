// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {LibPoseidon2Yul} from "../../contracts/Poseidon/LibPoseidon2Yul.sol";

/// @dev Poseidon2 (eprint 2023/323) for BLS12-381, t = 4, written as loops with every step reduced. Its constants
///      are a second copy of HorizenLabs/poseidon2 POSEIDON2_BLS_4_PARAMS, so it shares none with the Yul library.
library SlowPoseidon2 {
    uint256 internal constant R =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    function fullRound(uint256 i) private pure returns (uint256[4] memory) {
        if (i == 0)
            return [
                uint256(
                    0x1a3bdcbfc11dabfb6ed0dd5f5a9b38191488bce9eecd811c10f9378b32db8c61
                ),
                0x52b733e857912fdd2248dc9638dd79b1ce18b285b27792238b44c2b23c0f5d5f,
                0x47d6df02d73e6c78ced550ec8df1a459ac41f318d8b904a37652b581b2b766b8,
                0x11ec284726dddcf3cbb2b81862c9cd95e9de81ce0317302e1ef432d59b913388
            ];
        if (i == 1)
            return [
                uint256(
                    0x19e21d749905904f3e10cd57f7817c2564c06ec1b1e229def2129e79a7a77738
                ),
                0x6eeecf4c83e1ec164217f3c00956d83c3bd845bee2d86b263cf3bf89a345e5e1,
                0x10d5808ab47295f7a950dc72f968398b9c67426a217811b9bd7e97f2a261992f,
                0x25d334fbadcbfd26449c4ce1472f961f7d401a3ddf40a70af5c10ac9176d151b
            ];
        if (i == 2)
            return [
                uint256(
                    0x3ef8a46ec07ee551ecba60b1601cbf6e3664418331a254729b7c6a5c3d13a6c6
                ),
                0x30d373e298c09d2a6efe661d708fcfa6163dc61ae1eb103d98cf88c63e482125,
                0x18769839949b2dda9ef3f111acd86e10250ffad4c4c4263ea970e4f4726cfad7,
                0x2c941286d1534ff3be3a66f9dd59833e65b1fa67db23511f7b4b2ae3b3d66bc9
            ];
        if (i == 3)
            return [
                uint256(
                    0x08b6d9c90b4139ea70497ac8a22b30fb9b76b8ceabf70449d282b57d98c60ddd
                ),
                0x3a8a2dd917222a71ca678b5c0a803a43c62de2f2c9fe37931b5b2a017fe64638,
                0x2dc17308abd0e731b3cffafd296cc3e6e2403dc563baa1c797a68da9754dd207,
                0x1d04e542f54431c23f9d1812392a0c87203144e343c459d3ee640b04e203be6c
            ];
        if (i == 4)
            return [
                uint256(
                    0x6af270d408f492402b7271432b6c443abbd1f0e220888d73f47498d59044d7cc
                ),
                0x3d5b5310e7b6be63be8f12594ecd68108f4b3f6266683b13178d0c80d8530c2f,
                0x5f69d748d06e22916088bd21fb472334ddbe5223ff494b6c0dcdf62db69d43ac,
                0x6c1fd7dbb3298da86dfe5d0435b26e0a91fe6ad6aa25b9407d5da544e6b9cd27
            ];
        if (i == 5)
            return [
                uint256(
                    0x37172dd49bf14ebca52e1c31b60f31de8213644e330bcf2cc59684606e62537d
                ),
                0x509cf829b68e58861c3d6bce6046ac1b6e9c065378fe9556348c0c1814808e20,
                0x529d5dd132f5cb4b71994ae6b330b7944f0fd8ba319582d2414b9b10768b7448,
                0x5d251391abee228833dbd24be99d163ba9f8c92a2cf73a4e1f8a87e9c4ca97ba
            ];
        if (i == 6)
            return [
                uint256(
                    0x1abe1d77226f2eff6f1a6bfc6c8d9e00dde1da9d67858e6984e53bc2aceba535
                ),
                0x4ca74ba72baea6d84fa8f2a05e387a1c41a5a1b2f1a479fb11bbf9d5e09bd01a,
                0x232bfa6a3120224814967315ebf3d8c88b2eb0ea8c20c79ce854f90aec7a9b91,
                0x109f5bd722c8cf28ab6a3852970bcb665f398a8dc9d331958dc291d49a1ba9b4
            ];
        return [
            uint256(
                0x4a181a5de6c79a05c02533350ab51deee24b8f5b9154c5cf09ba5e25862ae176
            ),
            0x6e063b99c16028df94b1eb719164ae8c8336894791516ca2c37c5a1a394bb0d7,
            0x6bbd2d3a643d301d25a8cf156542165abee3039068fecf501e9d39f313ca2a87,
            0x04690fe1be7c7b8c10c81e63f5e508fe93853c61f0435f81eabc9997fa3b99f3
        ];
    }

    function partialRound(uint256 i) private pure returns (uint256) {
        uint256[56] memory c = [
            uint256(
                0x500760e2ef6bf463fdecbf7b47f4adaa8214c797e59359439d63169e1cdb9dfb
            ),
            0x61f36faac1c12d756dcc3b5491f2b22565409a4e952b8f8e726ee126c0e1c0e6,
            0x49e72db524a48243849fea068e58d0c078b0c738cd482a2e2160602657456ccb,
            0x4a74677fff94821e97b20b86063c36d35c6a2908c0a19a9f130edde9c8ceb6b5,
            0x62d27fd5080b44a436e13066ce1c80ddef2af086c2a4806bd99fa02de9726ded,
            0x15a26c92fc51dd285a61c2c1379f6731377aeb29c62696aa6a9c109c2991f200,
            0x1db900a5e9b2685be9f8f02498123ac71bd7bfa40b6853ab527a8d2512b9aefb,
            0x6ff755d237742498e0b78829cd8358bdb831e96fef08eb192b7e334123080afa,
            0x1595447e5b94a64c8b3681f57068e19ee3696440ef785e35123886311f48cd1e,
            0x2b0eabc08eef3abae3304cbb2efc67e7b437bd96b6f7d175daed6da5a2144e8b,
            0x3a345ee8e715f3226e52838652219202efb4e6d4f057f904d69d3fbd781e39f5,
            0x49eb2a07b5da81b57b7aa4fab19e691f9a684baef4cfb5afb6f46d23cbf1a9cd,
            0x3051663ef7de7674506f2c873409725363849564815b8bd291f00b9c60b4daf0,
            0x041a632a7bc167f67ca9c3825021a05b13f81f814ee101d37716e12efec3121f,
            0x6a5ae006b70bfebc1a485eed2c078654dc0f10514e8c739ca2a7019f42444ce5,
            0x0f3dba730b64dda2bc2eaa50ede0fcaa86a37c74c3a17be97a9d969fca21fb37,
            0x6d6c02004f2a4cbb965f9e73799041fafb49f61aee66232f45ae09972af08e86,
            0x60391f436a32fdb0eeba8578313579c04c48c126f4eb6a0c49e249ff1c1fbf4a,
            0x570a30710a42539d4440ce9a2cc7d9ac102409a188960d0fbd249fc4352bf3e5,
            0x35cb6ce55352599332471ad8be46ddc0cf598e0e36b8a8fa5fae6f26277b318e,
            0x48a8116b254b171052251f353c93ca3816734e4e0baeea10b4269bbab9a2be55,
            0x126258211a4bb2035121c7ca129eae719d4ddfefa99921a8befb7a160e0f845f,
            0x5bf6985473bc5500f140844f5b66cea85815772cce03596eda60e6c7dcb4ebbd,
            0x5af46d3dd02261d893c418582188d328a8a84ff8f6ac6c1997d3aaadf64220d9,
            0x5e3c84925609016da58df82c1f2b51590e3b91e5502dca2eba13d8354916ddbe,
            0x410e6fb4390379a8b726cfb22a9eaab7232bc4b60eaddb629a4aacfc7dcdbfcf,
            0x2ca5debb9de1c4bbfa0204543dd9757241611cd28b5eac2d7f37baa293fa2618,
            0x4a1554023154a99b4572572ccd5d89fa8745c117a2a85e5786ef6ef39410d611,
            0x2ca75fb22881b238b6c96da6b908f922da8b54f909237051775c64fec8d5920c,
            0x546ea8ad3dffe14c4c96e4d6d8c43c644212fb663486165b34cb26ddd717f341,
            0x6b168ee87f2c532efdb378116dfe462f632a18eccf1e9bcfc740d35e535b2735,
            0x4cf917a780b850292f44502b80865d3664d75213f89e8ae5861dbcb52aa95e76,
            0x02e8dfe9046d8b951532466bdf1b62571b85e551b34c8bbfb1ccd3216271b73d,
            0x4a34d2abd01f09f743cc56a3f87febd60ae5d88e224918d840656da973d9252e,
            0x0a3fad26c6318d471fa376fbaf02d341e41e687db6f3da88266de21c7157e940,
            0x131c9df7176eadb9af3a14f0f53a9b87196ef60bbb89b3630142ff8d9d69137b,
            0x5753682a8120106b42241c86deee879263d81fe8e3423e01f567316d9524647e,
            0x5ed9725af6a91090027acfc12100733a9dea89771048aa2dfe40daea9546645b,
            0x2c7b7a87f31ebd2464be9f211d41719b453939d53ff7be07a2cc21741d48b467,
            0x118159eb07353fef60e9733077cc82f92a6e2bd361c88d8122e9a292217757e0,
            0x5b4626e787d4a4b00ba4693fd7900ecaa19624be9f2fee6b9c3b538d4f896b8a,
            0x18cad22ae06bb0e8d043f7928477219e4d38ac544ce81c4c685267089e4c7003,
            0x0511149594758e789b440ce534b52b6c508ae1881669d1fa4a7e551ef84e4dc4,
            0x428b8532efa194a7f5cbf4c296786346ddfcfe8f2bab26f25321f5d984dfc307,
            0x00fd035cc129e91eac66d841e2864989d1ff4853662166143535603bf9460621,
            0x2c167565114475412c76f0df1961eaca9deb17622c9fb6f5ac8a89a29f42df69,
            0x10cac3ff02125419ac84ff80295589d1124a1e65a94e8d9b63a411317c7f5728,
            0x7213c2f17aec536d0a5196e877d1626a63d7db5b4e3bd77327eb3617b932aee7,
            0x1b86ee2e45fbcd59fa43edee6630dda5cb3b894eb4701eff5fd53967abad2666,
            0x0b941850091bd16875f408f183fb93d250c538e5ee1e8979e960b5b499b2f070,
            0x031f75d53bdd5ac603c252925148a74fa5f3bf5d9ffabe64c6e932be904204ec,
            0x55296a48dd399c65798cdbda11e89f26f998f2d33cf328e87a1c364e05be492b,
            0x191175ec337e64a48785a083559176168bcea3db2822630c48f1d497d03e1e35,
            0x33200b518e6b1a1e96ba214cad18929e7f5b4e3336e522c5fa1febf69c0818c6,
            0x2f989e24f97dc06c075bb53404e3eaaae32a1b6d89d9e09acdeee65712aa4216,
            0x0de4b77163f1572bbaa325f48bde7a429b6b0f803ade45a0e72cd2bdbd84680c
        ];
        return c[i];
    }

    function diagonal() private pure returns (uint256[4] memory) {
        return [
            uint256(
                0x07564ad691bf01c8601d68757a561d224f00f313ada673ab83e6255fb4fd5b3d
            ),
            0x6184e3be38549f7c0850cd069b32f6decbfde312dd4b8c18349b1b3776a6eaa4,
            0x419289088178ad742be6f78425c0156b6546a18fd338f0169937dea46cfb64d2,
            0x3244cdec173b71a4659e2529b499362dac10cb2fd17562860c8bb9d0fd45b787
        ];
    }

    function pow5(uint256 x) private pure returns (uint256) {
        uint256 x2 = mulmod(x, x, R);
        return mulmod(mulmod(x2, x2, R), x, R);
    }

    function external4(
        uint256[4] memory s
    ) private pure returns (uint256[4] memory o) {
        uint256 t0 = addmod(s[0], s[1], R);
        uint256 t1 = addmod(s[2], s[3], R);
        uint256 t2 = addmod(mulmod(2, s[1], R), t1, R);
        uint256 t3 = addmod(mulmod(2, s[3], R), t0, R);
        uint256 t4 = addmod(mulmod(4, t1, R), t3, R);
        uint256 t5 = addmod(mulmod(4, t0, R), t2, R);
        o[0] = addmod(t3, t5, R);
        o[1] = t5;
        o[2] = addmod(t2, t4, R);
        o[3] = t4;
    }

    function permute(
        uint256[4] memory s
    ) internal pure returns (uint256[4] memory) {
        for (uint256 i; i < 4; ++i) s[i] %= R;
        s = external4(s);
        uint256[4] memory d = diagonal();
        for (uint256 round; round < 64; ++round) {
            if (round >= 4 && round < 60) {
                s[0] = pow5(addmod(s[0], partialRound(round - 4), R));
                uint256 sum = addmod(
                    addmod(s[0], s[1], R),
                    addmod(s[2], s[3], R),
                    R
                );
                for (uint256 i; i < 4; ++i)
                    s[i] = addmod(mulmod(s[i], d[i], R), sum, R);
            } else {
                uint256[4] memory c = fullRound(round < 4 ? round : round - 56);
                for (uint256 i; i < 4; ++i) s[i] = pow5(addmod(s[i], c[i], R));
                s = external4(s);
            }
        }
        return s;
    }
}

contract Poseidon2Differential {
    uint256 private constant R = SlowPoseidon2.R;

    function _requireSame(uint256[4] memory s) private pure {
        (uint256 a, uint256 b, uint256 c, uint256 d) = LibPoseidon2Yul
            .permutation(s[0], s[1], s[2], s[3]);
        require(
            a < R && b < R && c < R && d < R,
            "an output word is not below r"
        );
        uint256[4] memory want = SlowPoseidon2.permute(s);
        require(
            a == want[0] && b == want[1] && c == want[2] && d == want[3],
            "differs from the slow reference"
        );
    }

    function test_knownAnswerOfTheReferenceImplementation() public pure {
        uint256[4] memory want = SlowPoseidon2.permute([uint256(0), 1, 2, 3]);
        require(
            want[0] ==
                0x28ff6c4edf9768c08ae26290487e93449cc8bc155fc2fad92a344adceb3ada6d &&
                want[1] ==
                0x0e56f2b6fad25075aa93560185b70e2b180ed7e269159c507c288b6747a0db2d &&
                want[2] ==
                0x6d8196f28da6006bb89b3df94600acdc03d0ba7c2b0f3f4409a54c1db6bf30d0 &&
                want[3] ==
                0x07cfb49540ee456cce38b8a7d1a930a57ffc6660737f6589ef184c5e15334e36,
            "slow reference misses the known answer"
        );
        _requireSame([uint256(0), 1, 2, 3]);
    }

    /// forge-config: default.fuzz.runs = 4096
    function test_reducedStatesMatchTheSlowReference(
        uint256 a,
        uint256 b,
        uint256 c,
        uint256 d
    ) public pure {
        _requireSame([a % R, b % R, c % R, d % R]);
    }

    /// forge-config: default.fuzz.runs = 1024
    function test_unreducedStatesMatchTheSlowReference(
        uint256 a,
        uint256 b,
        uint256 c,
        uint256 d
    ) public pure {
        _requireSame([a, b, c, d]);
    }

    /// @dev External, so each state of the corner sweep starts with fresh memory.
    function requireSame(uint256[4] memory s) external pure {
        _requireSame(s);
    }

    function test_cornerStatesMatchTheSlowReference() public view {
        uint256[4] memory corner = [0, R - 1, R, type(uint256).max];
        for (uint256 m; m < 256; ++m)
            this.requireSame(
                [
                    corner[m & 3],
                    corner[(m >> 2) & 3],
                    corner[(m >> 4) & 3],
                    corner[m >> 6]
                ]
            );
    }
}
