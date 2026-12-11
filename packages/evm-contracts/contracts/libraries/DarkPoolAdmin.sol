// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../DarkPool.sol";
// solhint-disable-next-line max-line-length
import {CIRCUIT_DEPOSIT, CIRCUIT_WITHDRAW, CIRCUIT_TRANSFER, CIRCUIT_JOIN, CIRCUIT_SPLIT, CIRCUIT_POSTING, KEYSTORE_SLOT, RULE_BIT, isCircuit, isExitCircuit, moduleContextIndex, moduleStatementLength, pairingKeyWord, proofWindow, statementLength, MODULE_OUTPUT_WORDS} from "./CircuitIds.sol";
// solhint-disable-next-line max-line-length
import {ExitControls, HARD_PAUSE_COOLDOWN, HARD_PAUSE_DURATION, HATCH_WINDOW, HATCH_RATE_BPS, BPS} from "../exit/ExitControls.sol";
import {NoteLib} from "./NoteLib.sol";
import {IDarkPool} from "../interfaces/IDarkPool.sol";
import {IKeystore} from "../interfaces/IKeystore.sol";
import {IAssetPolicy} from "../interfaces/IAssetPolicy.sol";
import {IAdaptor} from "../interfaces/IAdaptor.sol";
import {IProofVerifier} from "../interfaces/IProofVerifier.sol";
import {IWithdrawRecipient} from "../interfaces/IWithdrawRecipient.sol";
import {Delegation} from "./Delegation.sol";
import {NO_BOUND} from "../interfaces/IDarkPoolSettlement.sol";
import {MerkleTreeLib} from "./MerkleTreeLib.sol";
import {Poseidon2} from "../Poseidon/Poseidon2.sol";
import {Field} from "../Poseidon/Field.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @notice The two registry reads the pool makes before it lets the registry's word decide an exit switch.
interface IExitSwitchRegistry {
    function securityCouncil() external view returns (address);

    function liveVerifier(uint256 circuitId) external view returns (address);
}

/**
 * @title DarkPoolAdmin
 * @notice DarkPool's cold code: initialization, verifier-slot writes, settlement-module
 *         and asset-policy administration, compliance-key and hook-root rotation, the exit hatch's outflow meter, the
 *         hard-pause bookkeeping and the kernel freeze; and the per-action statement checks every entrypoint shares
 *         (bound parameters, root time, keystore root, hook root). Kept out of the pool's runtime code for EIP-170
 *         room.
 * @dev A linked public library: DarkPool delegatecalls it from entrypoints that have already checked the caller's
 *      role, so it writes the pool's own namespaced storage, keeps the caller's msg.sender, and its events and
 *      errors come from the pool's address with the pool's declarations. It holds no state and no owner; a change
 *      ships only as a new DarkPool implementation through the upgrade path.
 */
library DarkPoolAdmin {
    using MerkleTreeLib for MerkleTreeLib.Tree;
    using SafeERC20 for IERC20;

    uint256 private constant MAX_MODULE_NULLIFIERS = 16;
    uint256 private constant MAX_MODULE_OUTPUTS = 16;
    uint256 private constant MAX_MODULE_EXTRAS = 8;
    /// @dev Cores one adaptor spend may complete: each one costs a posting proof, and its asset a balance read.
    uint256 private constant MAX_COMPLETION_CORES = 4;

    /// @dev How long after its expiry an open escrow stays the payee's alone. A closure episode lasts at most
    ///      HARD_PAUSE_DURATION and the next starts no sooner than HARD_PAUSE_COOLDOWN after it, so any span this long
    ///      holds at least HARD_PAUSE_COOLDOWN (>= HARD_PAUSE_DURATION) of open completion time, wherever the
    ///      closures fall.
    uint256 internal constant REFUND_DELAY =
        HARD_PAUSE_DURATION + HARD_PAUSE_COOLDOWN;
    bytes32 private constant ESCROW_CLOSED = bytes32(uint256(1));
    bytes32 private constant ESCROW_OPEN = bytes32(uint256(2));

    uint32 private constant MERKLE_TREE_DEPTH = 32;
    bytes32 private constant GENESIS_DOMAIN_TAG =
        keccak256("hisoka.darkpool.genesis");

    /// @dev `encodedParams` is the ABI encoding of DarkPool.InitParams. Wires the six circuit verifiers and the
    ///      keystore, seeds compliance key version 1, then initializes the tree, seeds the genesis leaf at index 0 and
    ///      saves the first checkpoint. The hook root starts at zero.
    function initializePool(
        bytes calldata encodedParams,
        DarkPool.VerifierStorage storage v,
        DarkPool.ComplianceStorage storage c,
        DarkPool.ContextStorage storage ctx,
        MerkleTreeLib.Tree storage tree,
        MerkleTreeLib.Checkpoint storage cp,
        uint64 overlap,
        uint256 rootEpoch
    ) external {
        DarkPool.InitParams memory p = abi.decode(
            encodedParams,
            (DarkPool.InitParams)
        );
        if (p.pauser == address(0)) revert ExitControls.ZeroPauser();
        if (p.hardPauser == address(0)) revert ExitControls.ZeroHardPauser();
        if (p.upgrader == address(0)) revert DarkPool.ZeroUpgrader();
        if (p.verifierRegistry == address(0))
            revert DarkPool.ZeroVerifierRegistry();
        _setVerifier(v, CIRCUIT_DEPOSIT, p.depositVerifier);
        _setVerifier(v, CIRCUIT_WITHDRAW, p.withdrawVerifier);
        _setVerifier(v, CIRCUIT_TRANSFER, p.transferVerifier);
        _setVerifier(v, CIRCUIT_JOIN, p.joinVerifier);
        _setVerifier(v, CIRCUIT_SPLIT, p.splitVerifier);
        _setVerifier(v, CIRCUIT_POSTING, p.postingVerifier);
        if (p.keystore == address(0)) revert DarkPool.ZeroAddress();
        if (p.keystore.code.length == 0) revert DarkPool.KeystoreHasNoCode();
        ctx.keystore = p.keystore;

        v.registry = p.verifierRegistry;
        // A registry that names a council gets it as the one hard pauser, so bindPool's check that the council holds
        // the role also proves nobody else does. A registry that cannot answer leaves every later grant refused.
        (bool named, address council) = _tryReadRegistry(
            p.verifierRegistry,
            abi.encodeCall(IExitSwitchRegistry.securityCouncil, ())
        );
        if (named && p.hardPauser != council)
            revert ExitControls.HardPauserNotCouncil(p.hardPauser, council);
        rotateComplianceKey(c, p.compliancePkX, p.compliancePkY, overlap);

        tree.init(MERKLE_TREE_DEPTH);
        bytes32 genesis = _genesisLeaf();
        tree.insert(genesis);
        tree.checkpoint(cp, rootEpoch);
        emit DarkPool.GenesisSeeded(block.chainid, genesis);
    }

    /// @dev The zero address suspends an exit circuit. Any other write to an exit circuit's slot must be the
    ///      calling registry's live verifier for it, which refuses a registry that holds an exit shut by swapping in
    ///      a reverting verifier on its own clock. Such a write to a suspended exit circuit (the registry's lift or a
    ///      replacement's activation) reopens it, and ends the episode when that was the last closure running in it.
    function setVerifier(
        DarkPool.VerifierStorage storage v,
        ExitControls.ExitStorage storage $,
        DarkPool.ContextStorage storage c,
        uint256 circuitId,
        address newVerifier
    ) external {
        if (circuitId == KEYSTORE_SLOT) {
            _adoptKeystore($, c, newVerifier);
            return;
        }
        if (newVerifier == address(0)) {
            _suspendExit($, circuitId);
            return;
        }
        if (isExitCircuit(circuitId)) {
            address live = _readRegistry(
                msg.sender,
                abi.encodeCall(IExitSwitchRegistry.liveVerifier, (circuitId))
            );
            if (newVerifier != live)
                revert ExitControls.ExitVerifierNotLive(
                    circuitId,
                    newVerifier,
                    live
                );
        }
        _setVerifier(v, circuitId, newVerifier);
        uint256 mask = $.suspendedExits;
        if ((mask >> circuitId) & 1 == 0 || block.timestamp >= $.closureEndsAt)
            return;
        mask &= ~(uint256(1) << circuitId);
        $.suspendedExits = uint16(mask);
        emit ExitControls.ExitCircuitReopened(circuitId);
        if (
            mask == 0 &&
            block.timestamp >= $.hardPausedUntil &&
            $.failoverKeystore == address(0)
        ) _endClosure($);
    }

    /// @dev After the kernel freeze only: before it the keystore changes through an implementation upgrade. Ends a
    ///      running failover, and the closure episode with it when the failover was all that kept the episode open, as
    ///      a lift does.
    function _adoptKeystore(
        ExitControls.ExitStorage storage $,
        DarkPool.ContextStorage storage c,
        address successor
    ) private {
        if (!$.kernelFrozen) revert ExitControls.KernelNotFrozen();
        if (successor.code.length == 0) revert DarkPool.KeystoreHasNoCode();
        c.keystore = successor;
        emit ExitControls.KeystoreAdopted(successor);
        if ($.failoverKeystore == address(0)) return;
        $.failoverKeystore = address(0);
        if (
            block.timestamp < $.closureEndsAt &&
            $.suspendedExits == 0 &&
            block.timestamp >= $.hardPausedUntil
        ) _endClosure($);
    }

    /// @dev Only the exit circuits: a suspension of any other would spend the closure budget and shut nothing.
    function _suspendExit(
        ExitControls.ExitStorage storage $,
        uint256 circuitId
    ) private {
        if (!isExitCircuit(circuitId))
            revert ExitControls.NotExitCircuit(circuitId);
        uint256 until = _openClosure($);
        $.suspendedExits |= uint16(1 << circuitId);
        emit ExitControls.ExitCircuitSuspended(circuitId, until);
    }

    /// @dev Rebuilds bound_params_hash from this chain, the pool (address(this) under delegatecall), `circuitId`, the
    ///      context the submitter sent and the action's parameters; enforces its submitter and expiry; emits its
    ///      sender record. data_hash is NoteLib.dataHash with no rule blob, which no action carries yet.
    function _requireBound(
        bytes32 proven,
        uint256 circuitId,
        IDarkPool.BoundContext memory ctx,
        bytes32 actionParams
    ) private returns (uint256) {
        uint256 r0 = ctx.record[0];
        uint256 r1 = ctx.record[1];
        if (r0 >= NoteLib.FR || r1 >= NoteLib.FR)
            revert DarkPool.NonCanonicalField();
        bytes32 dataHash = keccak256(abi.encode(r0, r1));
        uint256 expected = NoteLib.boundParamsHash(
            circuitId,
            ctx.submitter,
            ctx.expiry,
            actionParams,
            dataHash
        );
        if (expected != uint256(proven)) {
            uint256 ruleId = circuitId | RULE_BIT;
            if (
                !isCircuit(ruleId) ||
                NoteLib.boundParamsHash(
                    ruleId,
                    ctx.submitter,
                    ctx.expiry,
                    actionParams,
                    dataHash
                ) !=
                uint256(proven)
            ) revert DarkPool.BoundParamsMismatch(expected, uint256(proven));
            circuitId = ruleId;
        }
        NoteLib.requireBoundContext(ctx.submitter, ctx.expiry);
        emit DarkPool.SenderRecord(r0, r1);
        return circuitId;
    }

    /// @dev A statement's context words and compliance key against this pool's state. Word [0] is always
    ///      bound_params_hash. A mint statement (`rootIndex` 0: it reads no root) continues [1,2] the compliance key.
    ///      A spend statement continues [1] time word, [2] ks_root, [3] hook_root, [4,5] the compliance key, and its
    ///      note root sits at `rootIndex`. The time word is proofNow + root_time * 2^64: root_time must be the stamp
    ///      of that root (so a rule reading it reads a time this pool vouched for), and the keystore checks proofNow
    ///      against its window and `ks_root` at `keystore` (the pool's spend keystore). The hook root is the current
    ///      one, or the previous one inside its overlap. A zero `actionParams` stands for the circuit's plain
    ///      parameters (NoteLib.plainActionParams), which only deposit, transfer, join and split have. The bound hash
    ///      names the circuit: the entrypoint's plain id, or that family's rule id under the family's action
    ///      parameters, whose verifier then checks the proof. Returns the bound hash and the fee pairing key, which the
    ///      pool holds in transient storage until its next action, so a relayer fee can pay only right after the action
    ///      it names, and the circuit id.
    function requireContext(
        bytes32[] calldata pi,
        uint256 circuitId,
        IDarkPool.BoundContext calldata ctx,
        bytes32 actionParams,
        uint256 rootIndex,
        MerkleTreeLib.Tree storage tree,
        DarkPool.ContextStorage storage c,
        DarkPool.ComplianceStorage storage cs,
        address keystore
    ) external returns (uint256, uint256, uint256) {
        if (actionParams == 0)
            actionParams = NoteLib.plainActionParams(circuitId);
        circuitId = _requireBound(pi[0], circuitId, ctx, actionParams);
        if (rootIndex == 0) {
            requireComplianceKey(cs, pi[1], pi[2]);
        } else {
            _requireSpendWords(pi, rootIndex, circuitId, tree, c, keystore);
            requireComplianceKey(cs, pi[4], pi[5]);
        }
        return (
            uint256(pi[0]),
            uint256(pi[pairingKeyWord(circuitId)]),
            circuitId
        );
    }

    /// @dev A circuit with a proof-time window (CircuitIds.PROOF_WINDOW_MINUTES) takes a proof time that is not after
    ///      this block and at most the window before it. Both sides use subtraction only.
    function _requireProofWindow(
        uint256 circuitId,
        uint64 proofNow
    ) private view {
        uint256 window = proofWindow(circuitId);
        if (
            window != 0 &&
            (proofNow > block.timestamp || block.timestamp - proofNow > window)
        ) revert DarkPool.ProofTimeOutsideWindow(circuitId, proofNow);
    }

    function _requireSpendWords(
        bytes32[] calldata pi,
        uint256 rootIndex,
        uint256 circuitId,
        MerkleTreeLib.Tree storage tree,
        DarkPool.ContextStorage storage c,
        address keystore
    ) private view {
        _requirePartyWords(pi, 0, pi[rootIndex], tree, c, keystore);
        _requireProofWindow(circuitId, uint64(uint256(pi[1])));
    }

    /// @dev One party's time word, ks_root and hook_root, at `at + 1`, `at + 2` and `at + 3`, over `root`.
    function _requirePartyWords(
        bytes32[] calldata pi,
        uint256 at,
        bytes32 root,
        MerkleTreeLib.Tree storage tree,
        DarkPool.ContextStorage storage c,
        address keystore
    ) private view {
        uint256 stamp = tree.rootStamps[root];
        if (stamp == 0) revert DarkPool.InvalidRoot();
        uint256 timeWord = uint256(pi[at + 1]);
        if (
            timeWord >> 128 != 0 ||
            timeWord >> 64 != stamp >> MerkleTreeLib.STAMP_TIME_SHIFT
        ) revert DarkPool.RootTimeMismatch(root, timeWord);

        IKeystore(keystore).requireSpendable(pi[at + 2], uint64(timeWord));

        uint256 hook = uint256(pi[at + 3]);
        if (
            hook != c.hookRoot &&
            (hook != c.previousHookRoot ||
                block.timestamp >= c.previousHookRootExpiresAt)
        ) revert DarkPool.HookRootStale(c.hookRoot);
    }

    /// @dev The intent a fee proof must commit to: the fee intent over the pool's last action in this transaction.
    function feeIntent(
        uint256 lastBoundHash,
        uint256 lastPairingKey,
        bytes32 paymentId
    ) external pure returns (bytes32) {
        if (lastBoundHash == 0) revert DarkPool.FeeNotPaired();
        return NoteLib.feeIntentHash(lastBoundHash, lastPairingKey, paymentId);
    }

    /// @dev The current compliance key, or the previous one inside its overlap.
    function requireComplianceKey(
        DarkPool.ComplianceStorage storage c,
        bytes32 px,
        bytes32 py
    ) public view {
        if (uint256(px) == c.pkX && uint256(py) == c.pkY) return;
        if (
            block.timestamp < c.previousExpiresAt &&
            uint256(px) == c.previousX &&
            uint256(py) == c.previousY
        ) return;
        revert DarkPool.ComplianceKeyStale(c.version, c.pkX, c.pkY);
    }

    /// @dev A module statement against this pool's state (layout: CircuitIds.moduleStatementLength): its length, then
    ///      for every party the spend words a spend statement carries (root time, keystore root and hook root over
    ///      the one note root) and the module's rule on that party's proof time, and the compliance key at [4,5].
    ///      The bound hashes are the module's to check: it alone knows the actions they commit to. Returns where the
    ///      nullifiers start. The proof times come from the prover and may be near 2^64, so the bounds use
    ///      subtraction only.
    function _requireModuleStatement(
        bytes32[] calldata pi,
        DarkPool.SettlementModule memory m,
        MerkleTreeLib.Tree storage tree,
        DarkPool.ContextStorage storage c,
        DarkPool.ComplianceStorage storage cs,
        address keystore
    ) private view returns (uint256 nullifiers) {
        uint256 k = m.nullifierCount;
        if (pi.length != moduleStatementLength(k, m.outputCount, m.extraCount))
            revert DarkPool.InvalidInputsLength();
        nullifiers = moduleContextIndex(k) + m.extraCount;
        bytes32 root = pi[nullifiers + k];
        for (uint256 p; p < k; ++p) {
            uint256 at = moduleContextIndex(p);
            _requirePartyWords(pi, at, root, tree, c, keystore);
            uint256 ts = uint64(uint256(pi[at + 1]));
            if (
                m.maxPast != NO_BOUND &&
                ts < block.timestamp &&
                block.timestamp - ts > m.maxPast
            ) revert DarkPool.TimestampInvalid();
            if (
                m.maxFuture != NO_BOUND &&
                ts > block.timestamp &&
                ts - block.timestamp > m.maxFuture
            ) revert DarkPool.TimestampInvalid();
        }
        requireComplianceKey(cs, pi[4], pi[5]);
    }

    /// @dev A contract recipient must affirm THIS pull. Proving it is merely the caller is not enough: an adaptor
    ///      induced to call the pool with attacker calldata satisfies that weaker test while pulling a withdraw it
    ///      never asked for. Failing to implement the interface is a rejection, by design. A recipient without code
    ///      takes only a zero intent. An EOA running delegated code (EIP-7702 or EIP-7851) is paid like an EOA on a
    ///      zero intent, so moving an account to delegated or ECDSA-disabled code keeps its plain withdraws; its
    ///      delegate affirms any nonzero intent.
    function requireRecipientAccepts(
        address recipient,
        bytes32 nullifierHash,
        bytes32 intentHash
    ) external {
        if (recipient.code.length == 0) {
            if (intentHash != bytes32(0)) revert DarkPool.UnusedIntentHash();
            return;
        }
        if (intentHash == bytes32(0) && Delegation.isDelegatedEoa(recipient))
            return;
        try
            IWithdrawRecipient(recipient).acceptWithdraw(
                nullifierHash,
                uint256(intentHash)
            )
        returns (bytes4 magic) {
            if (magic != IWithdrawRecipient.acceptWithdraw.selector)
                revert DarkPool.RecipientRejectedWithdraw(recipient);
        } catch {
            revert DarkPool.RecipientCannotAcceptWithdraw(recipient);
        }
    }

    /// @dev The completion and postings of an adaptor spend, decoded from the pool's own call arguments, which the
    ///      pool forwards whole: one bytes copy in the pool instead of re-encoding two nested arrays.
    function _completionArgs(
        bytes calldata args
    )
        private
        pure
        returns (IDarkPool.Completion memory c, IDarkPool.Posting[] memory p)
    {
        (, , , c, p) = abi.decode(
            args,
            (
                bytes,
                bytes32[],
                IDarkPool.BoundContext,
                IDarkPool.Completion,
                IDarkPool.Posting[]
            )
        );
    }

    /// @dev DarkPool.settle for the module `msg.sender` controls: its registration, its statement's context
    ///      (_requireModuleStatement), canonical words and proof, then the nullifiers from the first, then each output
    ///      note (leaf, eph_pub.x, 5-word ciphertext) after the root, then ModuleSettled. Returns the bound hash and
    ///      pairing key the pool keeps as its last action.
    function settle(
        bytes calldata proof,
        bytes32[] calldata pi,
        DarkPool.SettlementStorage storage s,
        MerkleTreeLib.Tree storage tree,
        DarkPool.NullifierStorage storage nf,
        DarkPool.ContextStorage storage c,
        DarkPool.ComplianceStorage storage cs,
        address keystore
    ) external returns (uint256, uint256) {
        DarkPool.SettlementModule memory m = s.modules[msg.sender];
        if (m.verifier == address(0)) revert DarkPool.UnknownModule(msg.sender);
        if (!m.active) revert DarkPool.ModuleNotActive(msg.sender);
        uint256 first = _requireModuleStatement(pi, m, tree, c, cs, keystore);
        _verifyCanonical(m.verifier, proof, pi);

        _settleEffects(pi, first, m.nullifierCount, m.outputCount, tree, nf);
        return (uint256(pi[0]), uint256(pi[first]));
    }

    function _settleEffects(
        bytes32[] calldata pi,
        uint256 first,
        uint256 nullifierCount,
        uint256 outputCount,
        MerkleTreeLib.Tree storage tree,
        DarkPool.NullifierStorage storage nf
    ) private {
        uint256 rootIndex = first + nullifierCount;
        for (uint256 i = first; i < rootIndex; ++i) {
            bytes32 nullifier = pi[i];
            if (nf.isNullifierSpent[nullifier])
                revert DarkPool.NullifierAlreadySpent();
            nf.isNullifierSpent[nullifier] = true;
            emit DarkPool.NullifierSpent(nullifier);
        }
        uint256 firstLeafIndex = tree.nextLeafIndex;
        uint256 end = rootIndex + 1 + MODULE_OUTPUT_WORDS * outputCount;
        for (uint256 b = rootIndex + 1; b < end; b += MODULE_OUTPUT_WORDS) {
            bytes32 leaf = pi[b];
            bytes32[5] memory ct = [
                pi[b + 2],
                pi[b + 3],
                pi[b + 4],
                pi[b + 5],
                pi[b + 6]
            ];
            emit DarkPool.NewNote(
                tree.insert(leaf),
                leaf,
                uint256(pi[b + 1]),
                ct
            );
        }
        emit DarkPool.ModuleSettled(msg.sender, firstLeafIndex, outputCount);
    }

    /// @dev DarkPool._verifyProof: every word a BN254 field element, then the verifier's answer.
    function _verifyCanonical(
        address verifier,
        bytes memory proof,
        bytes32[] memory pi
    ) private view {
        for (uint256 w; w < pi.length; ++w) {
            if (uint256(pi[w]) >= NoteLib.FR)
                revert DarkPool.NonCanonicalField();
        }
        if (!IProofVerifier(verifier).verify(proof, pi))
            revert DarkPool.InvalidProof();
    }

    /// @dev The adaptor a withdraw statement names at [6] and the action parameters its proof must carry. Refuses a
    ///      word above 160 bits, a target without code, a refund address (a completion that cannot complete reverts
    ///      and escrows nothing), a lapsed expiry, no cores or more than MAX_COMPLETION_CORES, and two cores of one
    ///      asset, whose balance gain would be counted for both. Then checks one posting per core, in core order.
    ///      Runs before the withdraw's own check, which reads the parameters, so the pool's last-action record ends
    ///      as the withdraw's. `args` is the pool's withdrawToAdaptor arguments.
    function requireCompletion(
        bytes calldata args,
        bytes32 recipientWord,
        DarkPool.VerifierStorage storage v,
        DarkPool.ComplianceStorage storage cs
    ) external returns (address target, bytes32 actionParams) {
        target = _adaptorOf(recipientWord);
        actionParams = _requireCompletion(args, target, v, cs);
    }

    function _adaptorOf(bytes32 word) private view returns (address target) {
        if (uint256(word) >> 160 != 0) revert DarkPool.NonCanonicalRecipient();
        target = address(uint160(uint256(word)));
        if (target.code.length == 0) revert DarkPool.AdaptorHasNoCode(target);
    }

    /// @dev Returns the withdraw's action parameters after checking the completion and one posting per core.
    function _requireCompletion(
        bytes calldata args,
        address target,
        DarkPool.VerifierStorage storage v,
        DarkPool.ComplianceStorage storage cs
    ) private returns (bytes32 actionParams) {
        (
            IDarkPool.Completion memory c,
            IDarkPool.Posting[] memory postings
        ) = _completionArgs(args);
        if (c.refund != address(0))
            revert DarkPool.CompletionRefundSet(c.refund);
        NoteLib.requireBoundContext(address(0), c.expiry);
        uint256 n = c.cores.length;
        if (n == 0 || n > MAX_COMPLETION_CORES)
            revert DarkPool.CompletionCoreCount(n);
        for (uint256 k = 1; k < n; ++k) {
            for (uint256 j; j < k; ++j) {
                if (c.cores[j].assetId == c.cores[k].assetId)
                    revert DarkPool.CompletionAssetRepeated(c.cores[k].assetId);
            }
        }
        actionParams = NoteLib.completionActionParams(
            target,
            keccak256(c.data),
            c.cores,
            c.refund,
            c.expiry
        );
        if (postings.length != n)
            revert DarkPool.PostingCountMismatch(n, postings.length);
        address verifier = v.verifiers[CIRCUIT_POSTING];
        if (verifier == address(0))
            revert DarkPool.VerifierUnset(CIRCUIT_POSTING);
        for (uint256 k; k < n; ++k) {
            NoteLib.CoreBound memory b = c.cores[k];
            _requirePosting(
                NoteLib.postingActionParams(
                    b.core,
                    b.assetId,
                    b.minValue,
                    c.refund,
                    c.expiry
                ),
                b.core,
                postings[k],
                k,
                verifier,
                cs
            );
        }
    }

    /// @dev A core's posting: its statement length, its bound hash over `params` (the core's terms), its compliance
    ///      key, its core, canonical words and its proof.
    function _requirePosting(
        bytes32 params,
        uint256 core,
        IDarkPool.Posting memory p,
        uint256 k,
        address verifier,
        DarkPool.ComplianceStorage storage cs
    ) private {
        bytes32[] memory pi = p.publicInputs;
        if (pi.length != statementLength(CIRCUIT_POSTING))
            revert DarkPool.InvalidInputsLength();
        _requireBound(pi[0], CIRCUIT_POSTING, p.ctx, params);
        requireComplianceKey(cs, pi[1], pi[2]);
        if (uint256(pi[3]) != core)
            revert DarkPool.PostingCoreMismatch(k, bytes32(core), pi[3]);
        _verifyCanonical(verifier, p.proof, pi);
    }

    /// @dev The one token-entry path, for deposits and escrows: the asset policy, then an exact pull from the caller. A
    ///      policy revert, out-of-gas included, refuses this entry and nothing else; no spend or exit reaches it.
    function pullEntry(
        DarkPool.AssetPolicyStorage storage policy,
        address asset,
        uint256 value
    ) public {
        address p = policy.policy;
        if (p != address(0)) IAssetPolicy(p).checkEntry(asset, value);
        uint256 bal0 = IERC20(asset).balanceOf(address(this));
        IERC20(asset).safeTransferFrom(msg.sender, address(this), value);
        if (IERC20(asset).balanceOf(address(this)) - bal0 != value)
            revert DarkPool.FeeOnTransferUnsupported();
    }

    /// @dev An escrow's leaf H_LEAF([core, asset_id, value]) (value below 2^128, asset id below 2^232), the posting's
    ///      action parameters over the terms (which also refuse a non-canonical core), and its key over both.
    function _escrow(
        IDarkPool.PostingTerms memory t,
        uint256 value
    ) private pure returns (bytes32 id, bytes32 leaf, bytes32 params) {
        params = NoteLib.postingActionParams(
            t.core,
            t.assetId,
            t.minValue,
            t.refundTo,
            t.expiry
        );
        if (value >> 128 != 0) revert NoteLib.NoteValueOutOfRange(value);
        leaf = bytes32(
            Poseidon2.hash_3_tagged(NoteLib.TAG_LEAF, t.core, t.assetId, value)
        );
        id = keccak256(abi.encode(leaf, params));
    }

    /// @dev Decodes the terms and value every public-payer entrypoint starts with, then requires the escrow open.
    function _openEscrow(
        bytes calldata args,
        DarkPool.PostingStorage storage $
    )
        private
        view
        returns (
            IDarkPool.PostingTerms memory t,
            uint256 value,
            bytes32 id,
            bytes32 leaf,
            bytes32 params
        )
    {
        (t, value) = abi.decode(args, (IDarkPool.PostingTerms, uint256));
        (id, leaf, params) = _escrow(t, value);
        if ($.escrows[id] != ESCROW_OPEN) revert DarkPool.PostingNotOpen(id);
    }

    /// @dev DarkPool.payPosting. `args` is (PostingTerms, value). Refuses a zero refund address, an expiry not in the
    ///      future, a value of zero or below the minimum, and a leaf that ever escrowed on these terms; then pulls like
    ///      a deposit.
    function payPosting(
        bytes calldata args,
        DarkPool.PostingStorage storage $,
        DarkPool.AssetPolicyStorage storage policy
    ) external {
        (IDarkPool.PostingTerms memory t, uint256 value) = abi.decode(
            args,
            (IDarkPool.PostingTerms, uint256)
        );
        if (t.refundTo == address(0)) revert DarkPool.PostingRefundUnset();
        if (t.expiry <= block.timestamp)
            revert DarkPool.PostingExpiryPassed(t.expiry);
        if (value == 0) revert DarkPool.ValueZero();
        if (value < t.minValue)
            revert DarkPool.CompletionBelowMinimum(
                bytes32(t.core),
                value,
                t.minValue
            );
        (bytes32 id, bytes32 leaf, ) = _escrow(t, value);
        if ($.escrows[id] != 0) revert DarkPool.PostingEscrowUsed(id);
        $.escrows[id] = ESCROW_OPEN;
        pullEntry(policy, NoteLib.localToken(t.assetId), value);
        emit DarkPool.PostingPaid(
            id,
            leaf,
            bytes32(t.core),
            t.assetId,
            value,
            t.minValue,
            t.refundTo,
            t.expiry
        );
    }

    /// @dev DarkPool.completePosting. `args` is (PostingTerms, value, Posting). Closes the escrow, checks the posting
    ///      over the escrow's own terms, then completes and inserts the leaf. Returns the posting's bound hash and its
    ///      core, the record a relayer fee pairs with.
    function completePosting(
        bytes calldata args,
        DarkPool.PostingStorage storage $,
        MerkleTreeLib.Tree storage tree,
        DarkPool.VerifierStorage storage v,
        DarkPool.ComplianceStorage storage cs
    ) external returns (uint256, uint256) {
        (
            IDarkPool.PostingTerms memory t,
            uint256 value,
            bytes32 id,
            bytes32 leaf,
            bytes32 params
        ) = _openEscrow(args, $);
        $.escrows[id] = ESCROW_CLOSED;
        (, , IDarkPool.Posting memory p) = abi.decode(
            args,
            (IDarkPool.PostingTerms, uint256, IDarkPool.Posting)
        );
        address verifier = v.verifiers[CIRCUIT_POSTING];
        if (verifier == address(0))
            revert DarkPool.VerifierUnset(CIRCUIT_POSTING);
        _requirePosting(params, t.core, p, 0, verifier, cs);
        _completeOne(tree, leaf, t.core, t.assetId, p.publicInputs, value);
        return (uint256(p.publicInputs[0]), t.core);
    }

    /// @dev DarkPool.refundPosting. `args` is (PostingTerms, value). Pays the escrowed value of the escrowed asset to
    ///      the terms' refund address once, from REFUND_DELAY after the expiry.
    function refundPosting(
        bytes calldata args,
        DarkPool.PostingStorage storage $
    ) external {
        (
            IDarkPool.PostingTerms memory t,
            uint256 value,
            bytes32 id,
            bytes32 leaf,

        ) = _openEscrow(args, $);
        uint256 opensAt = uint256(t.expiry) + REFUND_DELAY;
        if (block.timestamp < opensAt)
            revert DarkPool.PostingRefundNotOpen(id, opensAt);
        $.escrows[id] = ESCROW_CLOSED;
        IERC20(NoteLib.localToken(t.assetId)).safeTransfer(t.refundTo, value);
        emit DarkPool.PostingRefunded(id, leaf, t.refundTo, value);
    }

    /// @dev The adaptor window, after the pool paid `value` of `asset` to `target`: mark each core asset's balance,
    ///      call the adaptor, then complete core k with its asset's gain over its mark. A completion is an entry that
    ///      has already arrived, so the asset policy checks it against the balance it ends at; a value of 2^128 or more
    ///      is refused. A core whose least value is zero and whose
    ///      asset gained nothing completes no leaf. `args` is the pool's withdrawToAdaptor arguments.
    function runAdaptor(
        bytes calldata args,
        MerkleTreeLib.Tree storage tree,
        DarkPool.AssetPolicyStorage storage policy,
        address target,
        address asset,
        uint256 value
    ) external {
        (
            IDarkPool.Completion memory c,
            IDarkPool.Posting[] memory postings
        ) = _completionArgs(args);
        uint256 n = c.cores.length;
        uint256[] memory marks = new uint256[](n);
        for (uint256 k; k < n; ++k) {
            marks[k] = IERC20(NoteLib.localToken(c.cores[k].assetId)).balanceOf(
                address(this)
            );
        }
        if (
            IAdaptor(target).onAdaptorSpend(asset, value, c.data) !=
            IAdaptor.onAdaptorSpend.selector
        ) revert DarkPool.AdaptorRejectedSpend(target);
        for (uint256 k; k < n; ++k) {
            NoteLib.CoreBound memory b = c.cores[k];
            address token = NoteLib.localToken(b.assetId);
            uint256 balance = IERC20(token).balanceOf(address(this));
            if (balance < marks[k])
                revert DarkPool.CompletionBalanceFell(token, marks[k], balance);
            uint256 gain = balance - marks[k];
            if (gain < b.minValue)
                revert DarkPool.CompletionBelowMinimum(
                    bytes32(b.core),
                    gain,
                    b.minValue
                );
            if (gain == 0) continue;
            if (policy.policy != address(0))
                IAssetPolicy(policy.policy).checkCompletion(token, gain);
            _completeOne(
                tree,
                bytes32(
                    Poseidon2.hash_3_tagged(
                        NoteLib.TAG_LEAF,
                        b.core,
                        b.assetId,
                        gain
                    )
                ),
                b.core,
                b.assetId,
                postings[k].publicInputs,
                gain
            );
        }
    }

    /// @dev Posting layout: [3] core, [4] eph_pub.x, [5..9] ciphertext. `leaf` is H_LEAF([core, asset_id, value]) as
    ///      NoteLib.noteLeaf computes it, through the linked Poseidon2 so the permutation is not copied in here;
    ///      completeCiphertextHead range-checks asset id and value.
    function _completeOne(
        MerkleTreeLib.Tree storage tree,
        bytes32 leaf,
        uint256 core,
        uint256 assetId,
        bytes32[] memory pi,
        uint256 value
    ) private {
        (uint256 w0, uint256 w1) = NoteLib.completeCiphertextHead(
            uint256(pi[5]),
            uint256(pi[6]),
            assetId,
            value
        );
        bytes32[5] memory ct = [bytes32(w0), bytes32(w1), pi[7], pi[8], pi[9]];
        uint256 at = tree.insert(leaf);
        emit DarkPool.NewNote(at, leaf, uint256(pi[4]), ct);
        emit DarkPool.NoteCompleted(at, bytes32(core));
    }

    /// @dev A transfer's payment output: leaf, eph_x, tag, cek_wrap and the 7-word ciphertext at [8..18] of its
    ///      statement, whose length the pool has checked.
    function insertMemo(
        bytes32[] calldata pi,
        MerkleTreeLib.Tree storage tree
    ) external {
        bytes32 leaf = pi[8];
        bytes32[7] memory ct = [
            pi[12],
            pi[13],
            pi[14],
            pi[15],
            pi[16],
            pi[17],
            pi[18]
        ];
        emit DarkPool.NewPrivateMemo(
            tree.insert(leaf),
            leaf,
            uint256(pi[10]),
            uint256(pi[9]),
            uint256(pi[11]),
            ct
        );
    }

    /// @dev Opens or joins the closure episode, so the failover counts in the shared exit budget with every hard pause
    ///      and suspension of that episode, and lapses with it. The registry passes only its governor-set standby; a
    ///      later call in the same episode replaces the successor. Before the kernel freeze the base keystore changes
    ///      only through an implementation upgrade; after it, through the registry's standby adoption.
    function failoverKeystore(
        ExitControls.ExitStorage storage $,
        address successor
    ) external {
        if (successor.code.length == 0) revert DarkPool.KeystoreHasNoCode();
        uint256 until = _openClosure($);
        $.failoverKeystore = successor;
        emit ExitControls.KeystoreFailover(successor, until);
    }

    /// @dev Refuses unless `account` is the bound registry's security council. A registry that is unset (a pool
    ///      upgraded in place from before the binding) or does not answer refuses every grant.
    function requireSecurityCouncil(
        DarkPool.VerifierStorage storage v,
        address account
    ) external view {
        address council = _readRegistry(
            v.registry,
            abi.encodeCall(IExitSwitchRegistry.securityCouncil, ())
        );
        if (account != council)
            revert ExitControls.HardPauserNotCouncil(account, council);
    }

    /// @dev One address-returning view call; anything but a clean 32-byte address answer fails closed.
    function _readRegistry(
        address registry,
        bytes memory call
    ) private view returns (address) {
        (bool ok, address answer) = _tryReadRegistry(registry, call);
        if (!ok) revert ExitControls.RegistryUnreadable(registry);
        return answer;
    }

    function _tryReadRegistry(
        address registry,
        bytes memory call
    ) private view returns (bool, address) {
        (bool ok, bytes memory ret) = registry.staticcall(call);
        if (!ok || ret.length != 32) return (false, address(0));
        uint256 word = abi.decode(ret, (uint256));
        if (word > type(uint160).max) return (false, address(0));
        return (true, address(uint160(word)));
    }

    /// @dev `encodedArgs` is the ABI encoding of DarkPool.registerSettlementModule's arguments.
    function registerSettlementModule(
        DarkPool.SettlementStorage storage s,
        bytes calldata encodedArgs
    ) external {
        (
            address controller,
            address moduleVerifier,
            uint8 nullifierCount,
            uint8 outputCount,
            uint8 extraCount,
            uint32 maxPast,
            uint32 maxFuture
        ) = abi.decode(
                encodedArgs,
                (address, address, uint8, uint8, uint8, uint32, uint32)
            );
        if (controller == address(0)) revert DarkPool.ZeroAddress();
        // An EOA controller would reduce the module gate to whoever holds that key.
        if (controller.code.length == 0) revert DarkPool.ControllerHasNoCode();
        if (s.modules[controller].verifier != address(0))
            revert DarkPool.ModuleAlreadyRegistered(controller);
        requireVerifierCode(moduleVerifier);
        // A module that consumes no note would be a pure mint.
        if (
            nullifierCount == 0 ||
            nullifierCount > MAX_MODULE_NULLIFIERS ||
            outputCount == 0 ||
            outputCount > MAX_MODULE_OUTPUTS ||
            extraCount > MAX_MODULE_EXTRAS
        ) revert DarkPool.InvalidModuleLayout();

        s.modules[controller] = DarkPool.SettlementModule({
            verifier: moduleVerifier,
            nullifierCount: nullifierCount,
            outputCount: outputCount,
            extraCount: extraCount,
            maxPast: maxPast,
            maxFuture: maxFuture,
            active: true
        });
        emit DarkPool.ModuleRegistered(
            controller,
            moduleVerifier,
            nullifierCount,
            outputCount,
            extraCount,
            maxPast,
            maxFuture
        );
    }

    function setModuleVerifier(
        DarkPool.SettlementStorage storage s,
        address controller,
        address newVerifier
    ) external {
        DarkPool.SettlementModule storage m = _registeredModule(s, controller);
        requireVerifierCode(newVerifier);
        m.verifier = newVerifier;
        emit DarkPool.ModuleVerifierUpdated(controller, newVerifier);
    }

    function disableModule(
        DarkPool.SettlementStorage storage s,
        address controller
    ) external {
        DarkPool.SettlementModule storage m = _registeredModule(s, controller);
        if (!m.active) revert DarkPool.ModuleAlreadyDisabled(controller);
        m.active = false;
        emit DarkPool.ModuleDisabled(controller, msg.sender);
    }

    function enableModule(
        DarkPool.SettlementStorage storage s,
        address controller
    ) external {
        DarkPool.SettlementModule storage m = _registeredModule(s, controller);
        if (m.active) revert DarkPool.ModuleAlreadyEnabled(controller);
        m.active = true;
        emit DarkPool.ModuleEnabled(controller);
    }

    /// @dev Also seeds version 1 at initialize, where the fresh namespace holds version 0. Public so
    ///      initializePool reaches it with a jump.
    function rotateComplianceKey(
        DarkPool.ComplianceStorage storage c,
        uint256 newX,
        uint256 newY,
        uint64 overlap
    ) public {
        if (!NoteLib.isOnGrumpkin(newX, newY))
            revert DarkPool.InvalidComplianceKeyPoint();
        if (block.timestamp < c.previousExpiresAt)
            revert DarkPool.ComplianceKeyOverlapActive(c.previousExpiresAt);
        uint256 oldVersion = c.version;
        uint256 newVersion = oldVersion + 1;
        // initialize seeds version 1 through here; with no previous key there is no overlap to open.
        if (oldVersion != 0) {
            c.previousX = c.pkX;
            c.previousY = c.pkY;
            c.previousExpiresAt = uint64(block.timestamp) + overlap;
        }
        c.pkX = newX;
        c.pkY = newY;
        c.version = newVersion;
        emit DarkPool.ComplianceKeyRotated(oldVersion, newVersion, newX, newY);
    }

    /// @dev The previous root stays accepted for `overlap`; a change while an overlap runs is refused, so two roots
    ///      are the most a spend ever has to choose between.
    function setHookRoot(
        DarkPool.ContextStorage storage ctx,
        uint256 newRoot,
        uint64 overlap
    ) external {
        if (newRoot >= NoteLib.FR) revert DarkPool.NonCanonicalField();
        uint256 current = ctx.hookRoot;
        if (newRoot == current) revert DarkPool.HookRootUnchanged();
        uint64 expiresAt = ctx.previousHookRootExpiresAt;
        if (block.timestamp < expiresAt)
            revert DarkPool.HookRootOverlapActive(expiresAt);
        expiresAt = uint64(block.timestamp) + overlap;
        ctx.previousHookRoot = current;
        ctx.previousHookRootExpiresAt = expiresAt;
        ctx.hookRoot = newRoot;
        emit DarkPool.HookRootChanged(current, newRoot, expiresAt);
    }

    function revokePreviousComplianceKey(
        DarkPool.ComplianceStorage storage c
    ) external {
        if (block.timestamp >= c.previousExpiresAt)
            revert DarkPool.NoComplianceKeyOverlap();
        c.previousExpiresAt = uint64(block.timestamp);
        emit DarkPool.PreviousComplianceKeyRevoked(c.version - 1);
    }

    function setAssetPolicy(
        DarkPool.AssetPolicyStorage storage a,
        address newPolicy
    ) external {
        if (newPolicy != address(0) && newPolicy.code.length == 0)
            revert DarkPool.AssetPolicyHasNoCode();
        emit DarkPool.AssetPolicyUpdated(a.policy, newPolicy);
        a.policy = newPolicy;
    }

    /// @dev ExitControls calls this only while soft-paused, after `whenHatchOpen`.
    function meterHatchOutflow(
        ExitControls.ExitStorage storage $,
        address asset,
        uint256 value
    ) external {
        (uint256 base, uint256 used, uint256 cap) = _hatchFlow($, asset);
        uint256 window = block.timestamp / HATCH_WINDOW;
        uint256 total = used + value;
        if (total > cap)
            revert ExitControls.HatchOutflowCapped(
                asset,
                cap - used,
                (window + 1) * HATCH_WINDOW
            );
        $.flows[asset] = ExitControls.HatchFlow({
            base: base,
            used: total,
            epoch: $.pauseEpoch,
            window: uint64(window)
        });
    }

    /// @dev ExitControls calls this only while soft-paused and not hard-paused.
    function hatchRemaining(
        ExitControls.ExitStorage storage $,
        address asset
    ) external view returns (uint256) {
        (, uint256 used, uint256 cap) = _hatchFlow($, asset);
        return cap - used;
    }

    /// @dev ExitControls has set the soft pause when the pool was not paused; a revert here undoes it.
    function startHardPause(
        ExitControls.ExitStorage storage $,
        bool wasPaused
    ) external {
        if (block.timestamp < $.hardPausedUntil)
            revert ExitControls.HardPauseCoolingDown($.nextHardPauseAt);
        uint256 until = _openClosure($);
        $.softPauseLapses = !wasPaused;
        $.hardPausedUntil = uint64(until);
        emit ExitControls.HardPaused(msg.sender, until);
    }

    function liftHardPause(ExitControls.ExitStorage storage $) external {
        if (block.timestamp >= $.hardPausedUntil)
            revert ExitControls.NotHardPaused();
        $.hardPausedUntil = uint64(block.timestamp);
        if ($.suspendedExits == 0 && $.failoverKeystore == address(0))
            _endClosure($);
        emit ExitControls.HardPauseLifted(msg.sender);
    }

    /// @dev Joins the running closure episode, or starts one once the cooldown after the last has passed. The start
    ///      clears suspension bits and a failover keystore left from an earlier episode.
    function _openClosure(
        ExitControls.ExitStorage storage $
    ) private returns (uint256 until) {
        until = $.closureEndsAt;
        if (block.timestamp < until) return until;
        uint256 next = $.nextHardPauseAt;
        if (block.timestamp < next)
            revert ExitControls.HardPauseCoolingDown(next);
        until = block.timestamp + HARD_PAUSE_DURATION;
        $.closureEndsAt = uint64(until);
        $.nextHardPauseAt = uint64(until + HARD_PAUSE_COOLDOWN);
        $.suspendedExits = 0;
        $.failoverKeystore = address(0);
    }

    /// @dev Nothing in the episode runs any more: it ends now and the cooldown restarts from now.
    function _endClosure(ExitControls.ExitStorage storage $) private {
        $.closureEndsAt = uint64(block.timestamp);
        $.nextHardPauseAt = uint64(block.timestamp + HARD_PAUSE_COOLDOWN);
    }

    function freezeKernel(ExitControls.ExitStorage storage $) external {
        uint256 sunset = $.kernelSunsetAt;
        if (sunset == 0 || block.timestamp < sunset)
            revert ExitControls.KernelSunsetNotReached(sunset);
        if ($.kernelFrozen) revert ExitControls.KernelUpgradesFrozen();
        $.kernelFrozen = true;
        emit ExitControls.KernelFrozen(msg.sender);
    }

    function requireVerifierCode(address candidate) internal view {
        if (candidate == address(0)) revert DarkPool.ZeroAddress();
        if (candidate.code.length == 0) revert DarkPool.VerifierHasNoCode();
    }

    function _setVerifier(
        DarkPool.VerifierStorage storage v,
        uint256 circuitId,
        address newVerifier
    ) private {
        if (!isCircuit(circuitId)) revert DarkPool.UnknownCircuitId();
        requireVerifierCode(newVerifier);
        address previousVerifier = v.verifiers[circuitId];
        v.verifiers[circuitId] = newVerifier;
        emit DarkPool.VerifierUpdated(circuitId, previousVerifier, newVerifier);
    }

    /// @dev Poseidon2(domain, chainid) chain-binds every root against cross-chain replay, and is a
    /// non-spendable sentinel so a spend with packed parents 0 is unambiguously a deposit.
    function _genesisLeaf() private view returns (bytes32) {
        uint256 domain = uint256(GENESIS_DOMAIN_TAG) % Field.PRIME;
        Field.Type[] memory inputs = new Field.Type[](2);
        inputs[0] = Field.toField(domain);
        inputs[1] = Field.toField(block.chainid);
        return Field.toBytes32(Poseidon2.hash(inputs));
    }

    /// @dev The flow as of now: a new episode (or an unset base) re-snapshots the balance, a new window resets `used`.
    ///      A base too small to yield a nonzero share releases in full, so dust never stays behind.
    function _hatchFlow(
        ExitControls.ExitStorage storage $,
        address asset
    ) private view returns (uint256 base, uint256 used, uint256 cap) {
        ExitControls.HatchFlow storage f = $.flows[asset];
        if (f.base != 0 && f.epoch == $.pauseEpoch) {
            base = f.base;
            if (f.window == block.timestamp / HATCH_WINDOW) used = f.used;
        } else {
            base = IERC20(asset).balanceOf(address(this));
        }
        cap =
            (base / BPS) *
            HATCH_RATE_BPS +
            ((base % BPS) * HATCH_RATE_BPS) /
            BPS;
        if (cap == 0) cap = base;
    }

    function _registeredModule(
        DarkPool.SettlementStorage storage s,
        address controller
    ) private view returns (DarkPool.SettlementModule storage m) {
        m = s.modules[controller];
        if (m.verifier == address(0)) revert DarkPool.UnknownModule(controller);
    }
}
