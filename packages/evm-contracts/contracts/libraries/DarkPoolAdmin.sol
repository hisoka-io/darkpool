// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../DarkPool.sol";
// solhint-disable-next-line max-line-length
import {RULE_BIT, isCircuit, proofWindow, CIRCUIT_DEPOSIT, CIRCUIT_WITHDRAW, CIRCUIT_TRANSFER, CIRCUIT_JOIN, CIRCUIT_SPLIT, KEYSTORE_SLOT, isExitCircuit, moduleContextIndex, moduleStatementLength, pairingKeyWord} from "./CircuitIds.sol";
// solhint-disable-next-line max-line-length
import {ExitControls, HARD_PAUSE_COOLDOWN, HARD_PAUSE_DURATION, HATCH_WINDOW, HATCH_RATE_BPS, BPS} from "../exit/ExitControls.sol";
import {NoteLib} from "./NoteLib.sol";
import {IDarkPool} from "../interfaces/IDarkPool.sol";
import {IKeystore} from "../interfaces/IKeystore.sol";
import {IWithdrawRecipient} from "../interfaces/IWithdrawRecipient.sol";
import {NO_BOUND} from "../interfaces/IDarkPoolSettlement.sol";
import {MerkleTreeLib} from "./MerkleTreeLib.sol";
import {Poseidon2} from "../Poseidon/Poseidon2.sol";
import {Field} from "../Poseidon/Field.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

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

    uint256 private constant MAX_MODULE_NULLIFIERS = 16;
    uint256 private constant MAX_MODULE_OUTPUTS = 16;
    uint256 private constant MAX_MODULE_EXTRAS = 8;

    uint32 private constant MERKLE_TREE_DEPTH = 32;
    bytes32 private constant GENESIS_DOMAIN_TAG =
        keccak256("hisoka.darkpool.genesis");

    /// @dev `encodedParams` is the ABI encoding of DarkPool.InitParams. Wires the five circuit verifiers and the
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
        IDarkPool.BoundContext calldata ctx,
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
    ///      one, or the previous one inside its overlap. The bound hash names the circuit: the entrypoint's plain id, or
    ///      that family's rule id, whose verifier then checks the proof. Returns the bound hash and the fee pairing
    ///      key, which the pool holds in transient storage until its next action, so a relayer fee can pay only right
    ///      after the action it names, and the circuit id.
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
    function requireModuleStatement(
        bytes32[] calldata pi,
        DarkPool.SettlementModule calldata m,
        MerkleTreeLib.Tree storage tree,
        DarkPool.ContextStorage storage c,
        DarkPool.ComplianceStorage storage cs,
        address keystore
    ) external view returns (uint256 nullifiers) {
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
    ///      takes only a zero intent.
    function requireRecipientAccepts(
        address recipient,
        bytes32 nullifierHash,
        bytes32 intentHash
    ) external {
        if (recipient.code.length == 0) {
            if (intentHash != bytes32(0)) revert DarkPool.UnusedIntentHash();
            return;
        }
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
