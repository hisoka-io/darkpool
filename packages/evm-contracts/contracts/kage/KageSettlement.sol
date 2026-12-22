// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IDarkPoolPairSettlement} from "../interfaces/IDarkPoolPairSettlement.sol";
// solhint-disable-next-line max-line-length
import {CIRCUIT_SWAP_SETTLE, PAIR_MODULE, PAIR_NOTES, PAIR_NULLIFIER, PAIR_NULLIFIERS, PAIR_OUTPUTS, PAIR_SIDE_WORDS, MODULE_OUTPUT_WORDS} from "../libraries/CircuitIds.sol";
import {NoteLib} from "../libraries/NoteLib.sol";

/// @notice The pool reads this module makes besides `settlePair`.
interface IKagePool is IDarkPoolPairSettlement {
    function isNullifierSpent(
        bytes32 nullifierHash
    ) external view returns (bool);

    function spendContext()
        external
        view
        returns (
            address keystore,
            uint256 hookRoot,
            uint256 previousHookRoot,
            uint64 previousHookRootExpiresAt
        );
}

/// @notice The keystore's proof-time window, the longest a spend proof stays usable.
interface IKeystoreWindow {
    function rootWindow() external view returns (uint256);
}

/**
 * @title KageSettlement
 * @notice DarkPool settlement module for private in-pool swaps. Each trader proves the same side statement about its
 *         own note: what it gives and wants as two salted legs, its own change, received and solver fee notes, and
 *         a partner word that is zero or the one nullifier it may settle with. Anyone may submit two side proofs: each
 *         party signed, inside its own proof, its notes, its legs, its partner and a bound hash that names this module
 *         as the only submitter, the side statement id, its own expiry and its sender record, so a submitter can
 *         neither redirect nor reshape a swap, and a copied settlement lands the same swap. This contract rebuilds
 *         both bound hashes, checks both expiries and publishes each fee note's discovery words. DarkPool.settlePair
 *         verifies both proofs under the one verifier it holds for this module, requires each side's give leg to equal
 *         the other's want leg, and checks each party's spend context under its own root.
 * @dev Stateless and not upgradeable: a fix is a new instance registered as a new module through the verifier
 *      registry. Replay protection is DarkPool's nullifier set. Both nullifiers are checked before forwarding, so a
 *      settlement that lost the race for a note reverts before DarkPool spends gas on proof verification. Taker and
 *      maker name the order the sides are given in, nothing else: no proof carries a role, so the submitter chooses
 *      it. A relayer fee submitted next pairs with the first side's bound hash and nullifier.
 *      Side statement (CircuitIds.PAIR_SIDE_WORDS): [0] bound hash; [1] time word; [2] ks_root; [3] hook_root;
 *      [4, 5] compliance key; [6] nullifier; [7] root; [8] give leg; [9] want leg; [10] partner; [11, 12] fee tag and
 *      cek_wrap; [13..33] change, received and fee notes (7 words each).
 */
contract KageSettlement {
    /// @notice The bound hash id both parties sign.
    uint256 public constant SETTLE_CIRCUIT_ID = CIRCUIT_SWAP_SETTLE;
    /// @notice The module layout DarkPool registers this contract with: a pair module.
    uint8 public constant NULLIFIER_COUNT = PAIR_NULLIFIERS;
    uint8 public constant OUTPUT_COUNT = PAIR_OUTPUTS;
    uint8 public constant EXTRA_COUNT = PAIR_MODULE;

    uint256 private constant FEE_TAG = 11;
    uint256 private constant FEE_LEAF = PAIR_NOTES + 2 * MODULE_OUTPUT_WORDS;

    /// @notice One party's side proof and statement, with the two words of its bound hash that are not in the
    ///         statement: its expiry and its 64-byte sender record.
    struct SwapSide {
        bytes proof;
        bytes32[] publicInputs;
        uint64 expiry;
        uint256[2] record;
    }

    IKagePool public immutable DARK_POOL;

    /// @notice The sender record of one party, taker first, as DarkPool emits one for every other action.
    event SenderRecord(uint256 record0, uint256 record1);
    /// @notice One solver fee note, taker's first: `tag` is the payee's view key x and `cekWrap` its wrapped CEK, so
    ///         the payee finds and opens the pool's NewNote whose commitment is `leaf`.
    event SolverFeeNote(uint256 indexed tag, bytes32 leaf, uint256 cekWrap);
    event KageSwapSettled(bytes32 takerNullifier, bytes32 makerNullifier);

    error ZeroAddress();
    error PoolHasNoCode();
    error SwapStatementLength(uint256 length);
    error SwapBoundMismatch(uint256 expected, uint256 proven);
    error SwapExpired(uint256 bound, uint64 expiry);
    error SwapExpiryPastWindow(uint256 bound, uint64 expiry, uint256 window);
    error NoteAlreadySpent(bytes32 nullifier);

    constructor(IKagePool pool) {
        if (address(pool) == address(0)) revert ZeroAddress();
        if (address(pool).code.length == 0) revert PoolHasNoCode();
        DARK_POOL = pool;
    }

    /// @notice Settle a swap from its two side proofs, in either order; the side given first is the taker.
    function settleSwap(
        SwapSide calldata taker,
        SwapSide calldata maker
    ) external {
        (address keystore, , , ) = DARK_POOL.spendContext();
        uint256 window = IKeystoreWindow(keystore).rootWindow();
        _requireSide(taker, window);
        _requireSide(maker, window);
        bytes32 takerNullifier = taker.publicInputs[PAIR_NULLIFIER];
        bytes32 makerNullifier = maker.publicInputs[PAIR_NULLIFIER];
        _requireUnspent(takerNullifier);
        _requireUnspent(makerNullifier);

        DARK_POOL.settlePair(
            IDarkPoolPairSettlement.Side(taker.proof, taker.publicInputs),
            IDarkPoolPairSettlement.Side(maker.proof, maker.publicInputs)
        );

        _emitFeeNote(taker.publicInputs);
        _emitFeeNote(maker.publicInputs);
        emit KageSwapSettled(takerNullifier, makerNullifier);
    }

    /// @dev One party's statement length, then its bound hash rebuilt from this chain, the pool, the side statement
    ///      id, this module as submitter, the side's expiry, the swap action and its record; its expiry not past and
    ///      at most the keystore window after its proof time (the low 64 bits of its time word), since the pool
    ///      refuses that proof any later. The swap's terms are the legs the party signed beside this hash.
    function _requireSide(SwapSide calldata side, uint256 window) private {
        bytes32[] calldata pi = side.publicInputs;
        if (pi.length != PAIR_SIDE_WORDS) revert SwapStatementLength(pi.length);
        uint256 proven = uint256(pi[0]);
        uint256 expected = NoteLib.boundParamsHashFor(
            block.chainid,
            address(DARK_POOL),
            SETTLE_CIRCUIT_ID,
            address(this),
            side.expiry,
            keccak256(abi.encode(NoteLib.ACTION_SWAP)),
            NoteLib.dataHash(side.record[0], side.record[1], new uint256[](0))
        );
        if (expected != proven) revert SwapBoundMismatch(expected, proven);
        if (block.timestamp > side.expiry)
            revert SwapExpired(proven, side.expiry);
        if (side.expiry > uint256(uint64(uint256(pi[1]))) + window)
            revert SwapExpiryPastWindow(proven, side.expiry, window);
        emit SenderRecord(side.record[0], side.record[1]);
    }

    function _emitFeeNote(bytes32[] calldata pi) private {
        emit SolverFeeNote(
            uint256(pi[FEE_TAG]),
            pi[FEE_LEAF],
            uint256(pi[FEE_TAG + 1])
        );
    }

    function _requireUnspent(bytes32 nullifier) private view {
        if (DARK_POOL.isNullifierSpent(nullifier))
            revert NoteAlreadySpent(nullifier);
    }
}
