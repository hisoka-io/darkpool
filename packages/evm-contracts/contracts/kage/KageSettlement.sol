// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IDarkPoolSettlement} from "../interfaces/IDarkPoolSettlement.sol";
import {CIRCUIT_SWAP_SETTLE} from "../libraries/CircuitIds.sol";
import {NoteLib} from "../libraries/NoteLib.sol";

/// @notice The pool reads this module makes besides `settle`.
interface IKagePool is IDarkPoolSettlement {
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
 * @notice DarkPool settlement module for private in-pool swaps. Anyone may submit a swap_settle proof: each party
 *         signed, inside its own proof, a bound hash that names this module as the only submitter, the settle
 *         statement id, its own expiry and its salted swap terms, solver fee and fee payee included, and each party
 *         mints only its own two notes, so a submitter can neither redirect nor reshape a swap. The proof also mints
 *         one fee note per party to the payee its terms name, so a settlement that lacks a fee leg, or pays one to
 *         another payee or for less, does not match the bound hash that party signed; a copied settlement pays the
 *         same payees. This contract rebuilds both bound hashes, checks both expiries and publishes each fee note's
 *         discovery words; DarkPool checks each party's spend context (root time, keystore root, hook root) and
 *         verifies the proof with the verifier it holds for this module.
 * @dev Stateless and not upgradeable: a fix is a new instance registered as a new module through the verifier
 *      registry. Replay protection is DarkPool's nullifier set. Both nullifiers are checked before forwarding, so a
 *      settlement that lost the race for a note reverts before DarkPool spends gas on proof verification.
 *      Statement (kage_lib settle): [0..5] maker bound, time word, ks_root, hook_root, compliance key; [6..9] taker
 *      bound, time word, ks_root, hook_root; [10] taker terms; [11] maker terms; [12, 13] taker fee tag and
 *      cek_wrap; [14, 15] maker fee tag and cek_wrap; [16] taker nullifier; [17] maker nullifier; [18] root;
 *      [19..60] taker change, taker received, maker received, maker change, taker fee, maker fee (7 words each).
 */
contract KageSettlement {
    /// @notice The bound hash id both parties sign.
    uint256 public constant SETTLE_CIRCUIT_ID = CIRCUIT_SWAP_SETTLE;
    /// @notice The module layout DarkPool registers this contract with.
    uint8 public constant NULLIFIER_COUNT = 2;
    uint8 public constant OUTPUT_COUNT = 6;
    uint8 public constant EXTRA_COUNT = 6;

    uint256 private constant STATEMENT_LENGTH = 61;
    uint256 private constant MAKER_BOUND = 0;
    uint256 private constant TAKER_BOUND = 6;
    uint256 private constant TAKER_TERMS = 10;
    uint256 private constant MAKER_TERMS = 11;
    uint256 private constant TAKER_FEE_TAG = 12;
    uint256 private constant MAKER_FEE_TAG = 14;
    uint256 private constant TAKER_NULLIFIER = 16;
    uint256 private constant MAKER_NULLIFIER = 17;
    uint256 private constant TAKER_FEE_LEAF = 47;
    uint256 private constant MAKER_FEE_LEAF = 54;

    /// @notice What one party's bound hash commits to beside its terms: its expiry and its 64-byte sender record.
    struct SwapSide {
        uint64 expiry;
        uint256[2] record;
    }

    IKagePool public immutable DARK_POOL;

    /// @notice The sender record of one party, maker first, as DarkPool emits one for every other action.
    event SenderRecord(uint256 record0, uint256 record1);
    /// @notice One solver fee note, taker's first: `tag` is the payee's view key x and `cekWrap` its wrapped CEK, so the
    ///         payee finds and opens the pool's NewNote whose commitment is `leaf`.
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

    /// @notice Settle a swap. `maker` and `taker` carry each party's expiry and sender record, the two words of its
    ///         bound hash that are not in the statement.
    function settleSwap(
        bytes calldata proof,
        bytes32[] calldata publicInputs,
        SwapSide calldata maker,
        SwapSide calldata taker
    ) external {
        if (publicInputs.length != STATEMENT_LENGTH)
            revert SwapStatementLength(publicInputs.length);
        (address keystore, , , ) = DARK_POOL.spendContext();
        uint256 window = IKeystoreWindow(keystore).rootWindow();
        _requireSide(
            publicInputs,
            MAKER_BOUND,
            publicInputs[MAKER_TERMS],
            maker,
            window
        );
        _requireSide(
            publicInputs,
            TAKER_BOUND,
            publicInputs[TAKER_TERMS],
            taker,
            window
        );
        _requireUnspent(publicInputs[TAKER_NULLIFIER]);
        _requireUnspent(publicInputs[MAKER_NULLIFIER]);

        DARK_POOL.settle(proof, publicInputs);

        _emitFeeNote(publicInputs, TAKER_FEE_TAG, TAKER_FEE_LEAF);
        _emitFeeNote(publicInputs, MAKER_FEE_TAG, MAKER_FEE_LEAF);
        emit KageSwapSettled(
            publicInputs[TAKER_NULLIFIER],
            publicInputs[MAKER_NULLIFIER]
        );
    }

    /// @dev One party's bound hash rebuilt from this chain, the pool, the settle id, this module as submitter, the
    ///      side's expiry, its terms commitment and its record; its expiry not past and at most the keystore window
    ///      after its proof time (the low 64 bits of its time word), since the pool refuses that proof any later.
    function _requireSide(
        bytes32[] calldata pi,
        uint256 at,
        bytes32 terms,
        SwapSide calldata side,
        uint256 window
    ) private {
        uint256 proven = uint256(pi[at]);
        uint256 expected = NoteLib.boundParamsHashFor(
            block.chainid,
            address(DARK_POOL),
            SETTLE_CIRCUIT_ID,
            address(this),
            side.expiry,
            NoteLib.swapActionParams(uint256(terms)),
            NoteLib.dataHash(side.record[0], side.record[1], new uint256[](0))
        );
        if (expected != proven) revert SwapBoundMismatch(expected, proven);
        if (block.timestamp > side.expiry)
            revert SwapExpired(proven, side.expiry);
        if (side.expiry > uint256(uint64(uint256(pi[at + 1]))) + window)
            revert SwapExpiryPastWindow(proven, side.expiry, window);
        emit SenderRecord(side.record[0], side.record[1]);
    }

    function _emitFeeNote(
        bytes32[] calldata pi,
        uint256 tagAt,
        uint256 leafAt
    ) private {
        emit SolverFeeNote(
            uint256(pi[tagAt]),
            pi[leafAt],
            uint256(pi[tagAt + 1])
        );
    }

    function _requireUnspent(bytes32 nullifier) private view {
        if (DARK_POOL.isNullifierSpent(nullifier))
            revert NoteAlreadySpent(nullifier);
    }
}
