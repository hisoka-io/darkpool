// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../DarkPool.sol";

/// @notice Test-only implementation upgrade that repoints the pool's keystore, the way a planned repoint ships.
/// @custom:oz-upgrades-unsafe-allow missing-initializer
contract DarkPoolRepointMock is DarkPool {
    function repointKeystore(address keystore) external reinitializer(3) {
        _contextStorage().keystore = keystore;
    }
}
