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
 *         answer here can hold value already inside the pool. List one address per token, and only tokens whose
 *         balances move by transfers alone (docs/design/guards.md, section 2).
 * @dev Two caps per asset in raw token units, so no price oracle sits in the entry path: the most one entry may bring
 *      in (it bounds one entry, never one depositor, who can make many), and the most the pool may hold after an
 *      entry. A denial wins over an allowlisting in both modes. The guardian can only restrict: it denies, disallows
 *      and lowers caps at once; everything that loosens entry is admin-only, and the admin is the timelock, so every
 *      step up of the published cap schedule is public for the whole timelock delay before it applies.
 */
contract AssetEntryPolicy is IAssetPolicy, AccessControlDefaultAdminRules {
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    enum EntryMode {
        Allowlist,
        Denylist
    }

    /// @dev Caps apply only once `capped` is set, so an asset never configured stays uncapped in denylist mode; a cap
    ///      of zero refuses every entry of the asset.
    struct AssetRule {
        bool allowed;
        bool denied;
        bool capped;
        uint128 depositCap;
        uint128 poolCap;
    }

    mapping(address => AssetRule) private _rules;
    EntryMode public mode;
    bool public capsLifted;

    error ZeroGuardian();
    error ZeroAsset();
    error NotGuardianOrAdmin(address account);
    error CapsAlreadyLifted();
    error CapRaiseRefused(address asset, uint256 depositCap, uint256 poolCap);
    error EntryDenied(address asset);
    error EntryNotAllowlisted(address asset);
    error CompletionNeedsAllowlist(uint256 cores);
    error EntryAboveDepositCap(address asset, uint256 cap, uint256 amount);
    error EntryCapExceeded(
        address asset,
        uint256 cap,
        uint256 held,
        uint256 amount
    );

    event AssetAllowed(address indexed asset);
    event AssetDisallowed(address indexed asset, address by);
    event AssetDenied(address indexed asset, address by);
    event AssetUndenied(address indexed asset);
    event AssetCapsSet(
        address indexed asset,
        uint128 depositCap,
        uint128 poolCap,
        address by
    );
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
    /// @dev The caller's balance already holds `amount`, so the pool cap bounds that balance as it stands; the
    ///      completion counts once, as one entry, against the deposit cap.
    ///      A spend of more than one core completes only in allowlist mode, where every asset it returns is listed.
    function checkCompletion(
        address asset,
        uint256 amount,
        uint256 cores
    ) external view {
        if (cores > 1 && mode != EntryMode.Allowlist)
            revert CompletionNeedsAllowlist(cores);
        _check(asset, amount, true);
    }

    /// @dev `held` is the caller's balance; `received` says whether it already includes `amount`.
    function _check(address asset, uint256 amount, bool received) private view {
        AssetRule memory r = _rules[asset];
        if (r.denied) revert EntryDenied(asset);
        if (mode == EntryMode.Allowlist && !r.allowed)
            revert EntryNotAllowlisted(asset);
        if (!r.capped || capsLifted) return;
        if (amount > r.depositCap)
            revert EntryAboveDepositCap(asset, r.depositCap, amount);
        uint256 held = IERC20(asset).balanceOf(msg.sender);
        if (
            amount > r.poolCap ||
            held > (received ? r.poolCap : r.poolCap - amount)
        ) revert EntryCapExceeded(asset, r.poolCap, held, amount);
    }

    /// @notice Put `asset` on the allowlist. Its caps are set apart (setCaps), so listing never loosens them.
    function allowAsset(address asset) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (asset == address(0)) revert ZeroAsset();
        _rules[asset].allowed = true;
        emit AssetAllowed(asset);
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

    /// @notice Set both caps of `asset` in raw token units, up or down: a step of the published cap schedule.
    function setCaps(
        address asset,
        uint128 depositCap,
        uint128 poolCap
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setCaps(asset, depositCap, poolCap);
    }

    /// @notice Lower the caps of `asset` at once. Each new cap must be at most the one in force (any value is lower
    ///         than an uncapped asset's), so this only restricts and the guardian may call it.
    function lowerCaps(
        address asset,
        uint128 depositCap,
        uint128 poolCap
    ) external onlyGuardianOrAdmin {
        AssetRule storage r = _rules[asset];
        if (r.capped && (depositCap > r.depositCap || poolCap > r.poolCap))
            revert CapRaiseRefused(asset, depositCap, poolCap);
        _setCaps(asset, depositCap, poolCap);
    }

    function _setCaps(
        address asset,
        uint128 depositCap,
        uint128 poolCap
    ) private {
        if (asset == address(0)) revert ZeroAsset();
        AssetRule storage r = _rules[asset];
        r.capped = true;
        r.depositCap = depositCap;
        r.poolCap = poolCap;
        emit AssetCapsSet(asset, depositCap, poolCap, msg.sender);
    }

    /// @notice Switch between the allowlist and the denylist; denials hold in both. In denylist mode a completion of
    ///         more than one core is refused.
    function setMode(EntryMode newMode) external onlyRole(DEFAULT_ADMIN_ROLE) {
        mode = newMode;
        emit EntryModeSet(newMode);
    }

    /// @notice End the guarded launch: every cap stops applying, for good. Denials and the list still apply.
    function liftCaps() external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (capsLifted) revert CapsAlreadyLifted();
        capsLifted = true;
        emit CapsLifted();
    }

    /// @notice The stored rule of `asset`; an asset never configured reads all-zero and uncapped.
    function ruleOf(address asset) external view returns (AssetRule memory) {
        return _rules[asset];
    }
}
