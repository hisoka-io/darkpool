// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
// solhint-disable-next-line max-line-length
import {AccessControlDefaultAdminRules} from "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {IAssetPolicy} from "../interfaces/IAssetPolicy.sol";

/**
 * @title AssetEntryPolicy
 * @notice Launch asset list and per-asset deposit caps for the shielded pool. The pool consults it only when tokens
 *         enter (a deposit, an escrowed payment, an adaptor spend's return), never on a plain spend or an exit, so no
 *         answer here can hold value already inside the pool.
 * @dev A cap bounds the pool's own balance of the asset in raw token units, so no price oracle sits in the entry
 *      path. A denial wins over an allowlisting in both modes. The guardian can only restrict; everything that
 *      loosens entry is admin-only.
 */
contract AssetEntryPolicy is IAssetPolicy, AccessControlDefaultAdminRules {
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    enum EntryMode {
        Allowlist,
        Denylist
    }

    /// @dev One slot per asset. `cap` is the most the pool may hold of the asset after an entry; 0 is uncapped.
    struct AssetRule {
        bool allowed;
        bool denied;
        uint128 cap;
    }

    mapping(address => AssetRule) private _rules;
    EntryMode public mode;
    bool public capsLifted;

    error ZeroGuardian();
    error ZeroAsset();
    error NotGuardianOrAdmin(address account);
    error CapsAlreadyLifted();
    error EntryDenied(address asset);
    error EntryNotAllowlisted(address asset);
    error EntryCapExceeded(
        address asset,
        uint256 cap,
        uint256 held,
        uint256 amount
    );

    event AssetAllowed(address indexed asset, uint128 cap);
    event AssetDisallowed(address indexed asset, address by);
    event AssetDenied(address indexed asset, address by);
    event AssetUndenied(address indexed asset);
    event AssetCapSet(address indexed asset, uint128 cap);
    event EntryModeSet(EntryMode mode);
    event CapsLifted();

    modifier onlyGuardianOrAdmin() {
        if (
            !hasRole(GUARDIAN_ROLE, msg.sender) &&
            !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)
        ) revert NotGuardianOrAdmin(msg.sender);
        _;
    }

    constructor(
        uint48 initialAdminDelay,
        address admin,
        address guardian,
        EntryMode initialMode
    ) AccessControlDefaultAdminRules(initialAdminDelay, admin) {
        if (guardian == address(0)) revert ZeroGuardian();
        _grantRole(GUARDIAN_ROLE, guardian);
        mode = initialMode;
        emit EntryModeSet(initialMode);
    }

    /// @inheritdoc IAssetPolicy
    /// @dev The held balance is the caller's, so the check is meaningful only when the pool itself calls.
    function checkEntry(address asset, uint256 amount) external view {
        _check(asset, amount, false);
    }

    /// @inheritdoc IAssetPolicy
    /// @dev The caller's balance already holds `amount`, so the cap bounds that balance as it stands.
    function checkCompletion(address asset, uint256 amount) external view {
        _check(asset, amount, true);
    }

    /// @dev `held` is the caller's balance; `received` says whether it already includes `amount`.
    function _check(address asset, uint256 amount, bool received) private view {
        AssetRule memory r = _rules[asset];
        if (r.denied) revert EntryDenied(asset);
        if (mode == EntryMode.Allowlist && !r.allowed)
            revert EntryNotAllowlisted(asset);
        if (r.cap == 0 || capsLifted) return;
        uint256 held = IERC20(asset).balanceOf(msg.sender);
        if (amount > r.cap || held > (received ? r.cap : r.cap - amount))
            revert EntryCapExceeded(asset, r.cap, held, amount);
    }

    /// @notice Put `asset` on the allowlist with a pool-balance cap in raw token units (0 = uncapped).
    function allowAsset(
        address asset,
        uint128 cap
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (asset == address(0)) revert ZeroAsset();
        AssetRule storage r = _rules[asset];
        r.allowed = true;
        r.cap = cap;
        emit AssetAllowed(asset, cap);
    }

    /// @notice Take `asset` off the allowlist. Restrict-only: in denylist mode it changes nothing.
    function disallowAsset(address asset) external onlyGuardianOrAdmin {
        _rules[asset].allowed = false;
        emit AssetDisallowed(asset, msg.sender);
    }

    /// @notice Refuse every entry of `asset` in either mode. Restrict-only, so the guardian may call it.
    function denyAsset(address asset) external onlyGuardianOrAdmin {
        _rules[asset].denied = true;
        emit AssetDenied(asset, msg.sender);
    }

    /// @notice Lift a denial.
    function undenyAsset(address asset) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _rules[asset].denied = false;
        emit AssetUndenied(asset);
    }

    /// @notice Set the pool-balance cap of `asset` in raw token units (0 = uncapped).
    function setCap(
        address asset,
        uint128 cap
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (asset == address(0)) revert ZeroAsset();
        _rules[asset].cap = cap;
        emit AssetCapSet(asset, cap);
    }

    /// @notice Switch between the allowlist and the denylist; denials hold in both.
    function setMode(EntryMode newMode) external onlyRole(DEFAULT_ADMIN_ROLE) {
        mode = newMode;
        emit EntryModeSet(newMode);
    }

    /// @notice End the guarded launch: every cap stops applying, for good.
    function liftCaps() external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (capsLifted) revert CapsAlreadyLifted();
        capsLifted = true;
        emit CapsLifted();
    }

    /// @notice The stored rule of `asset`; an asset never configured reads all-zero.
    function ruleOf(address asset) external view returns (AssetRule memory) {
        return _rules[asset];
    }
}
