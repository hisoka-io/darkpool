// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice The settlement entrypoint a registered pair module calls on DarkPool, and the pair check behind it.
interface IDarkPoolPairSettlement {
    /// @notice One side of a swap: a proof of the side statement (CircuitIds.PAIR_SIDE_WORDS) and that statement.
    struct Side {
        bytes proof;
        bytes32[] publicInputs;
    }

    /// @notice Settle two side proofs as one swap. Both verify under the caller's registered pair verifier, each
    ///         side's give leg equals the other's want leg, the nullifiers differ and are unspent, both carry one
    ///         compliance key the pool accepts, each side passes the spend checks under its own root, and each partner
    ///         word is zero or the other side's nullifier. Spends `a`'s nullifier then `b`'s, and inserts `a`'s
    ///         change, received and fee notes, then `b`'s. Reverts unless `msg.sender` is an active module
    ///         registered for pairs.
    function settlePair(Side calldata a, Side calldata b) external;

    /// @notice Reverts unless `settlePair` would take these two sides under `pairVerifier`, as far as the statements
    ///         and proofs alone decide: lengths, distinct nullifiers, crossed legs, one compliance key, partner words,
    ///         canonical words and both proofs. Reads no pool state; the verifier registry runs a pair verifier
    ///         against it before the verifier may serve a module. DarkPool serves it through its fallback.
    function checkPair(
        address pairVerifier,
        Side calldata a,
        Side calldata b
    ) external view;
}
