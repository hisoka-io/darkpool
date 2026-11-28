// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../DarkPool.sol";
import {BabyJubJub} from "./BabyJubJub.sol";

/**
 * @title DarkPoolAdmin
 * @notice DarkPool's settlement-module administration and compliance-key rotation, kept out of the pool's
 *         runtime code for EIP-170 room.
 * @dev A linked public library: DarkPool delegatecalls it from entrypoints that have already checked the caller's
 *      role, so it writes the pool's own namespaced storage, keeps the caller's msg.sender, and its events and
 *      errors come from the pool's address with the pool's declarations. It holds no state and no owner; a change
 *      ships only as a new DarkPool implementation through the upgrade path.
 */
library DarkPoolAdmin {
    uint256 private constant MAX_MODULE_NULLIFIERS = 16;
    uint256 private constant MAX_MODULE_OUTPUTS = 16;
    uint256 private constant MAX_MODULE_EXTRAS = 8;

    function registerSettlementModule(
        DarkPool.SettlementStorage storage s,
        address controller,
        address moduleVerifier,
        uint8 nullifierCount,
        uint8 outputCount,
        uint8 extraCount,
        uint32 maxPast,
        uint32 maxFuture
    ) external {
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

    /// @dev Also seeds version 1 at initialize, where the fresh namespace holds version 0.
    function rotateComplianceKey(
        DarkPool.ComplianceStorage storage c,
        uint256 newX,
        uint256 newY,
        uint64 overlap
    ) external {
        if (!BabyJubJub.isValidPoint(newX, newY))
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

    /// @dev Internal, so DarkPool's circuit-verifier path inlines the same check without a delegatecall.
    function requireVerifierCode(address candidate) internal view {
        if (candidate == address(0)) revert DarkPool.ZeroAddress();
        if (candidate.code.length == 0) revert DarkPool.VerifierHasNoCode();
    }

    function _registeredModule(
        DarkPool.SettlementStorage storage s,
        address controller
    ) private view returns (DarkPool.SettlementModule storage m) {
        m = s.modules[controller];
        if (m.verifier == address(0)) revert DarkPool.UnknownModule(controller);
    }
}
