// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IProofVerifier} from "../interfaces/IProofVerifier.sol";
import {Keystore} from "./Keystore.sol";

/**
 * @title SeededKeystore
 * @notice A successor keystore that starts from a root its predecessor still vouches for, so every account
 *         registered there keeps its slot and its keys here. The verifier registry holds one as the standby the
 *         security council may fail the pool over to; an empty standby would let anyone holding an account's
 *         `acc_secret` register that slot first.
 * @dev The seed is a snapshot: a mutation the predecessor applies after it is absent here, so the verifier registry
 *      fails the pool over only to a standby whose seed the predecessor still holds as recent, and the registry's
 *      refresh replaces the standby with one seeded at the predecessor's current root. Readers rebuild this tree from
 *      the predecessor's LeafWritten events up to `seedRoot`, then from this contract's own.
 */
contract SeededKeystore is Keystore {
    /// @notice The keystore whose tree this one continues.
    Keystore public immutable predecessor;
    /// @notice The predecessor's root this keystore starts from.
    bytes32 public immutable seedRoot;

    event SeededFrom(address indexed predecessor, bytes32 seedRoot);

    error ZeroPredecessor();
    error SeedRootNotRecent(address predecessor, bytes32 seedRoot);

    constructor(
        IProofVerifier registerVerifier_,
        IProofVerifier rotateVerifier_,
        uint256 rootWindow_,
        Keystore predecessor_,
        bytes32 seedRoot_
    ) Keystore(registerVerifier_, rotateVerifier_, rootWindow_) {
        if (address(predecessor_) == address(0)) revert ZeroPredecessor();
        if (!predecessor_.isRecentRoot(seedRoot_))
            revert SeedRootNotRecent(address(predecessor_), seedRoot_);
        predecessor = predecessor_;
        seedRoot = seedRoot_;
        currentRoot = seedRoot_;
        emit SeededFrom(address(predecessor_), seedRoot_);
    }
}
