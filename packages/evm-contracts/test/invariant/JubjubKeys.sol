// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @dev Multiples of the Jubjub generator (k = 1, 2, 3, 5) as (x, y) = (Edwards y, Edwards x): valid compliance keys a
///      role holder may rotate between. The fixtures put the key verifier on StubVerifier, so any proof passes.
library JubjubKeys {
    uint256 internal constant G_X =
        0x1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aa;
    uint256 internal constant G_Y =
        0x11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122b;

    function x(uint256 i) internal pure returns (uint256) {
        if (i == 0) return G_X;
        if (i == 1)
            return
                0x010605562d77b78bc4b7ca1ea62681c850b71e55c81be7bdb8c9285cc60c9d31;
        if (i == 2)
            return
                0x3f42d97086bbf60795d64ee198cde129b76256cc29f3881177ecc5045084519d;
        return
            0x52e89296dc23c170390ee73c5f00ef2f532943fe9f7869cebf2cd7ba4585569e;
    }

    function y(uint256 i) internal pure returns (uint256) {
        if (i == 0) return G_Y;
        if (i == 1)
            return
                0x422aa5019e2b74d23b9f975158ab150bc4cc70d281a909df8a8a9a5debe99dcd;
        if (i == 2)
            return
                0x652d7e33d516d7b1227104a74ef543849906dfb3de4f5131396f8b6b7811cc53;
        return
            0x58bb4d87a7f00b0af420f3f879c5e8f9d2187a0e5caf4a9cda29c3b6a63f70ae;
    }
}
