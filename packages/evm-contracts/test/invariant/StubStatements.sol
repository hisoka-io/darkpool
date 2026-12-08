// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {Keystore} from "../../contracts/keystore/Keystore.sol";
import {IDarkPool} from "../../contracts/interfaces/IDarkPool.sol";
import {NoteLib} from "../../contracts/libraries/NoteLib.sol";

/**
 * @dev Statement words a stub-verified pool accepts: the bound hash for the open context (anyone, no expiry, an
 *      all-zero sender record), and on a spend the time word over the latest checkpoint, the keystore's current
 *      root and the pool's hook root. The fuzzer then varies only the words under test.
 */
library StubStatements {
    function openContext()
        internal
        pure
        returns (IDarkPool.BoundContext memory ctx)
    {
        return ctx;
    }

    /// @dev A zero `actionParams` stands for the circuit's plain parameters, as the pool reads it.
    function bound(
        DarkPool pool,
        uint256 circuitId,
        bytes32 actionParams
    ) internal view returns (bytes32) {
        if (actionParams == bytes32(0))
            actionParams = NoteLib.plainActionParams(circuitId);
        return
            bytes32(
                NoteLib.boundParamsHashFor(
                    block.chainid,
                    address(pool),
                    circuitId,
                    address(0),
                    0,
                    actionParams,
                    keccak256(abi.encode(uint256(0), uint256(0)))
                )
            );
    }

    function assetId(address token) internal view returns (bytes32) {
        return bytes32(NoteLib.assetId(token, block.chainid));
    }

    /// @dev [0] bound, [1,2] compliance key.
    function mint(
        DarkPool pool,
        bytes32[] memory pi,
        uint256 circuitId
    ) internal view {
        (uint256 cx, uint256 cy, ) = pool.complianceKey();
        pi[0] = bound(pool, circuitId, bytes32(0));
        pi[1] = bytes32(cx);
        pi[2] = bytes32(cy);
    }

    /// @dev [0] bound, [1] time word, [2] ks_root, [3] hook root, [4,5] compliance key, the latest root at rootIndex.
    function spend(
        DarkPool pool,
        bytes32[] memory pi,
        uint256 circuitId,
        bytes32 actionParams,
        uint256 rootIndex
    ) internal view {
        (bytes32 root, , ) = pool.latestCheckpoint();
        spendAt(pool, pi, circuitId, actionParams, rootIndex, root);
    }

    /// @dev As `spend`, against `root`; root_time is its stamp (0 for a root the pool never saved).
    function spendAt(
        DarkPool pool,
        bytes32[] memory pi,
        uint256 circuitId,
        bytes32 actionParams,
        uint256 rootIndex,
        bytes32 root
    ) internal view {
        (uint64 savedAt, ) = pool.rootStamp(root);
        (address keystore, uint256 hook, , ) = pool.spendContext();
        (uint256 cx, uint256 cy, ) = pool.complianceKey();
        pi[0] = bound(pool, circuitId, actionParams);
        pi[1] = bytes32(NoteLib.timeWord(uint64(block.timestamp), savedAt));
        pi[2] = Keystore(keystore).currentRoot();
        pi[3] = bytes32(hook);
        pi[4] = bytes32(cx);
        pi[5] = bytes32(cy);
        pi[rootIndex] = root;
    }
}
