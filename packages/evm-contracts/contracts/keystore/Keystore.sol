// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IProofVerifier} from "../interfaces/IProofVerifier.sol";
import {IKeystore} from "../interfaces/IKeystore.sol";

/**
 * @title Keystore
 * @notice Account keys for Howl. Each account owns one leaf of a sparse depth-20 tree holding commitments to its
 *         spend key, its recovery key and any scheduled key. Only proofs mutate the tree; the slot a mutation
 *         rewrites is public, the account's notes are not.
 * @dev Nothing here can freeze an account: no owner, no pause, no upgrade path, immutable verifiers and window,
 *      and the current root never expires. Mutations are serial: a proof names the root it rewrites, so a racing
 *      mutation forces a re-prove, never a loss of state. Every mutation emits the leaf's mutable fields, so a
 *      holder of the account statics can always open the current leaf.
 *      Monitoring: a wallet watches LeafWritten for its slot. op 1 (RECOVER) with a pendingEta it did not request
 *      is a recovery the owner can still CANCEL (op 2); a CANCEL that lands before pendingEta - NOW_TOLERANCE stops
 *      the recovered key from ever spending. LeafWritten across all slots, one per block over a sustained run while
 *      the wallet's own mutation reverts with StaleKeystoreRoot, is contention on the global root: it delays account
 *      control only, since spends and exits accept the current root and recent ones.
 */
contract Keystore is IKeystore {
    /// @notice Root of the all-zero depth-20 tree under the untagged node Poseidon2([left, right, level]); the same
    ///         constant is pinned in circuits shared/src/keystore.nr and wallets keystore/constants.ts.
    bytes32 public constant EMPTY_ROOT =
        0x16c0adee9d5bf5bf207a2a661b1e17b61c21079db759db2db4981ceeffc711e4;
    /// @notice A rotation proof's time may differ from the chain by this much either way; a spend proof's only ahead.
    uint256 public constant NOW_TOLERANCE = 15 minutes;
    /// @notice The rotate circuit's ROTATION_DELAY (shared/src/keystore.nr), the wait of every SCHEDULE and RECOVER and the ceiling of `rootWindow`:
    ///         W <= T keeps the hand-over overlap (eta - NOW_TOLERANCE to eta + W) no longer than the delay itself.
    uint256 public constant ROTATION_DELAY = 48 hours;
    /// @notice LeafWritten op for a registration; 0 to 3 are the rotate circuit's SCHEDULE, RECOVER, CANCEL and
    ///         SET_RECOVERY.
    uint8 public constant OP_REGISTER = 4;

    uint256 private constant BN254_FR =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    uint256 private constant REGISTER_INPUTS = 6;
    uint256 private constant R_SLOT = 0;
    uint256 private constant R_OLD_ROOT = 1;
    uint256 private constant R_NEW_ROOT = 2;
    uint256 private constant R_LEAF = 3;
    uint256 private constant R_SPEND = 4;
    uint256 private constant R_RECOVERY = 5;

    uint256 private constant ROTATE_INPUTS = 12;
    uint256 private constant M_CHAIN = 0;
    uint256 private constant M_SLOT = 1;
    uint256 private constant M_NOW = 2;
    uint256 private constant M_OP = 3;
    uint256 private constant M_OLD_ROOT = 4;
    uint256 private constant M_NEW_ROOT = 5;
    uint256 private constant M_LEAF = 6;
    uint256 private constant M_VERSION = 7;
    uint256 private constant M_SPEND = 8;
    uint256 private constant M_RECOVERY = 9;
    uint256 private constant M_PENDING = 10;
    uint256 private constant M_ETA = 11;

    IProofVerifier public immutable registerVerifier;
    IProofVerifier public immutable rotateVerifier;
    /// @notice How long a superseded root stays accepted: the longest a proof may wait for inclusion, and how long
    ///         the key a rotation or recovery replaces can still spend after the eta.
    uint256 public immutable rootWindow;

    bytes32 public currentRoot;
    /// @notice When each superseded root stopped being current. A root is superseded once: leaf versions only grow,
    ///         so a root never returns.
    mapping(bytes32 => uint256) public supersededAt;

    event LeafWritten(
        uint256 indexed slot,
        uint8 op,
        bytes32 leaf,
        uint256 version,
        bytes32 spendCommit,
        bytes32 recoveryCommit,
        bytes32 pendingCommit,
        uint256 pendingEta,
        bytes32 newRoot
    );

    error ZeroVerifier();
    error RootWindowOutOfRange(uint256 window, uint256 min, uint256 max);
    error PublicInputCount(uint256 got, uint256 want);
    error NonCanonicalField();
    error WrongChain(uint256 proven, uint256 actual);
    error ProofTimeOutOfRange(uint256 proofNow, uint256 blockTime);
    error StaleKeystoreRoot(bytes32 proven, bytes32 current);
    error KeystoreRootNotRecent(bytes32 root);
    error ProofAfterRootSuperseded(
        bytes32 root,
        uint256 proofNow,
        uint256 supersededAt
    );
    error InvalidProof();

    constructor(
        IProofVerifier registerVerifier_,
        IProofVerifier rotateVerifier_,
        uint256 rootWindow_
    ) {
        if (
            address(registerVerifier_) == address(0) ||
            address(rotateVerifier_) == address(0)
        ) revert ZeroVerifier();
        if (rootWindow_ < NOW_TOLERANCE || rootWindow_ > ROTATION_DELAY)
            revert RootWindowOutOfRange(
                rootWindow_,
                NOW_TOLERANCE,
                ROTATION_DELAY
            );
        registerVerifier = registerVerifier_;
        rotateVerifier = rotateVerifier_;
        rootWindow = rootWindow_;
        currentRoot = EMPTY_ROOT;
    }

    /// @notice Write an account's first leaf into an empty slot (keystore_register).
    /// @param publicInputs [slot, old_root, new_root, leaf, spend_commit, recovery_commit].
    function register(
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external {
        _requireShape(publicInputs, REGISTER_INPUTS);
        _advance(
            registerVerifier,
            proof,
            publicInputs,
            publicInputs[R_OLD_ROOT],
            publicInputs[R_NEW_ROOT]
        );
        emit LeafWritten(
            uint256(publicInputs[R_SLOT]),
            OP_REGISTER,
            publicInputs[R_LEAF],
            1,
            publicInputs[R_SPEND],
            publicInputs[R_RECOVERY],
            0,
            0,
            publicInputs[R_NEW_ROOT]
        );
    }

    /// @notice Apply one signed SCHEDULE, RECOVER, CANCEL or SET_RECOVERY to an account's leaf (keystore_rotate).
    /// @param publicInputs [chain_id, slot, now, op, old_root, new_root, leaf, version, spend_commit,
    ///        recovery_commit, pending_commit, pending_eta].
    function rotate(
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external {
        _requireShape(publicInputs, ROTATE_INPUTS);
        uint256 chain = uint256(publicInputs[M_CHAIN]);
        if (chain != block.chainid) revert WrongChain(chain, block.chainid);
        // Symmetric: a backdated time would shorten the delay before a scheduled key activates.
        uint256 t = uint256(publicInputs[M_NOW]);
        if (_outside(t, NOW_TOLERANCE, NOW_TOLERANCE))
            revert ProofTimeOutOfRange(t, block.timestamp);
        _advance(
            rotateVerifier,
            proof,
            publicInputs,
            publicInputs[M_OLD_ROOT],
            publicInputs[M_NEW_ROOT]
        );
        emit LeafWritten(
            uint256(publicInputs[M_SLOT]),
            // The circuit constrains op to 0..3.
            uint8(uint256(publicInputs[M_OP])),
            publicInputs[M_LEAF],
            uint256(publicInputs[M_VERSION]),
            publicInputs[M_SPEND],
            publicInputs[M_RECOVERY],
            publicInputs[M_PENDING],
            uint256(publicInputs[M_ETA]),
            publicInputs[M_NEW_ROOT]
        );
    }

    /// @inheritdoc IKeystore
    function isRecentRoot(bytes32 root) public view returns (bool) {
        if (root == currentRoot) return true;
        uint256 at = supersededAt[root];
        return at != 0 && block.timestamp - at < rootWindow;
    }

    /// @inheritdoc IKeystore
    function requireSpendable(bytes32 root, uint256 proofNow) external view {
        if (_outside(proofNow, rootWindow, NOW_TOLERANCE))
            revert ProofTimeOutOfRange(proofNow, block.timestamp);
        if (root == currentRoot) return;
        uint256 at = supersededAt[root];
        if (at == 0 || block.timestamp - at >= rootWindow)
            revert KeystoreRootNotRecent(root);
        // A root vouches only for the times it was current, so a schedule cancelled or replaced before its eta
        // never goes live from the root that still held it.
        if (proofNow > at + NOW_TOLERANCE)
            revert ProofAfterRootSuperseded(root, proofNow, at);
    }

    function _advance(
        IProofVerifier verifier,
        bytes calldata proof,
        bytes32[] calldata publicInputs,
        bytes32 oldRoot,
        bytes32 newRoot
    ) private {
        bytes32 current = currentRoot;
        if (oldRoot != current) revert StaleKeystoreRoot(oldRoot, current);
        if (!verifier.verify(proof, publicInputs)) revert InvalidProof();
        supersededAt[current] = block.timestamp;
        currentRoot = newRoot;
    }

    /// @dev `t` comes from a proof and may be near 2^254, so the bounds use subtraction only.
    function _outside(
        uint256 t,
        uint256 maxPast,
        uint256 maxFuture
    ) private view returns (bool) {
        if (t > block.timestamp) return t - block.timestamp > maxFuture;
        return block.timestamp - t > maxPast;
    }

    /// @dev Roots key storage, so a verifier that reduced its inputs must not let one root become two keys.
    function _requireShape(
        bytes32[] calldata publicInputs,
        uint256 want
    ) private pure {
        if (publicInputs.length != want)
            revert PublicInputCount(publicInputs.length, want);
        uint256 nonCanonical;
        // The ABI decoder already bounded offset + 32 * length by calldatasize, so the reads stay in range.
        assembly ("memory-safe") {
            let end := add(publicInputs.offset, shl(5, publicInputs.length))
            for {
                let word := publicInputs.offset
            } lt(word, end) {
                word := add(word, 0x20)
            } {
                nonCanonical := or(
                    nonCanonical,
                    iszero(lt(calldataload(word), BN254_FR))
                )
            }
        }
        if (nonCanonical != 0) revert NonCanonicalField();
    }
}
