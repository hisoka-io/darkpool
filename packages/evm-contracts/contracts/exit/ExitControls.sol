// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

// solhint-disable-next-line max-line-length
import {AccessControlDefaultAdminRulesUpgradeable} from "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/**
 * @title ExitControls
 * @notice The pool's two pause levels, its withdraw hatch and the kernel freeze switch. Every instant power here only
 *         restricts: none moves, freezes or redirects a note's funds, and none keeps the hatch shut longer than
 *         HARD_PAUSE_DURATION at a time.
 * @dev Soft pause (PAUSER_ROLE) halts every `whenNotPaused` entrypoint; the hatch (`whenHatchOpen`) stays open, with
 *      each asset's outflow capped per HATCH_WINDOW. Hard pause (HARD_PAUSER_ROLE, a separate higher-threshold holder)
 *      also shuts the hatch, ends by itself after HARD_PAUSE_DURATION, and cannot start again until
 *      HARD_PAUSE_COOLDOWN after it ends. A hard pause started on an unpaused pool ends unpaused: the soft pause it
 *      sets lapses with it unless the pauser adopts it. An entrypoint that must stay outside every pause (a root
 *      checkpoint the hatch depends on, keystore recovery after a key theft) carries neither modifier.
 */
abstract contract ExitControls is
    AccessControlDefaultAdminRulesUpgradeable,
    PausableUpgradeable
{
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant HARD_PAUSER_ROLE = keccak256("HARD_PAUSER_ROLE");

    uint256 internal constant HARD_PAUSE_DURATION = 72 hours;
    /// @dev At least HARD_PAUSE_DURATION, so the hatch is open at least half of any span of back-to-back hard pauses.
    uint256 internal constant HARD_PAUSE_COOLDOWN = 72 hours;
    uint256 internal constant HATCH_WINDOW = 1 hours;
    /// @dev Share of a pause episode's opening balance the hatch releases per window: the pool empties in 10 windows.
    uint256 internal constant HATCH_RATE_BPS = 1_000;
    uint256 private constant BPS = 10_000;
    /// @dev Earliest freeze, counted from initialize; the freeze itself still needs a timelocked governance call.
    uint256 internal constant KERNEL_SUNSET_DELAY = 730 days;

    error ZeroPauser();
    error ZeroHardPauser();
    error HardPauserIsPauser();
    error HardPauseActive(uint256 hardPausedUntil);
    error HardPauseCoolingDown(uint256 nextHardPauseAt);
    error NotHardPaused();
    error HatchOutflowCapped(
        address asset,
        uint256 remaining,
        uint256 nextWindowAt
    );
    error KernelSunsetNotReached(uint256 kernelSunsetAt);
    error KernelUpgradesFrozen();

    event HardPaused(address indexed by, uint256 until);
    event HardPauseLifted(address indexed by);
    event KernelFrozen(address indexed by);

    /// @dev `base` is the asset's pool balance at the first hatch withdraw of pause episode `epoch`; `used` is what
    ///      left in window `window`.
    struct HatchFlow {
        uint256 base;
        uint256 used;
        uint64 epoch;
        uint64 window;
    }

    /// @custom:storage-location erc7201:hisoka.darkpool.exit
    struct ExitStorage {
        uint64 hardPausedUntil;
        uint64 nextHardPauseAt;
        uint64 pauseEpoch;
        uint64 kernelSunsetAt;
        bool kernelFrozen;
        bool softPauseLapses;
        mapping(address => HatchFlow) flows;
    }

    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.exit")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant EXIT_LOCATION =
        0xe56f879965d8f3588420e15bd3a69e1f1f7a422f8848a47068e934c2acdd9500;

    function _exitStorage() private pure returns (ExitStorage storage $) {
        assembly {
            $.slot := EXIT_LOCATION
        }
    }

    /// @dev A running hard pause implies the soft pause (hardPause sets it, `_unpause` refuses while it runs), so an
    ///      unpaused pool skips the hard-pause read.
    modifier whenHatchOpen() {
        if (paused()) _requireNotHardPaused();
        _;
    }

    // solhint-disable-next-line func-name-mixedcase
    function __ExitControls_init(
        address pauser,
        address hardPauser
    ) internal onlyInitializing {
        if (pauser == address(0)) revert ZeroPauser();
        if (hardPauser == address(0)) revert ZeroHardPauser();
        __Pausable_init();
        _grantRole(PAUSER_ROLE, pauser);
        _grantRole(HARD_PAUSER_ROLE, hardPauser);
        _exitStorage().kernelSunsetAt = uint64(
            block.timestamp + KERNEL_SUNSET_DELAY
        );
    }

    /// @notice Soft pause: halt deposits, transfers, splits, joins, public memo posting and settlement. Withdraw and
    ///         memo claims stay open. During a hard pause it adopts the soft pause, which then outlives the hard pause.
    function pause() external onlyRole(PAUSER_ROLE) {
        ExitStorage storage $ = _exitStorage();
        if ($.softPauseLapses && block.timestamp < $.hardPausedUntil) {
            $.softPauseLapses = false;
            emit Paused(msg.sender);
            return;
        }
        _pause();
    }

    /// @notice Lift the soft pause. Refused while a hard pause runs, so the two levels end in order.
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    /// @notice Hard pause: also shut withdraw and memo claims, for an exploit in those paths. Ends by itself after
    ///         HARD_PAUSE_DURATION in the pause state it started from; refused until HARD_PAUSE_COOLDOWN after the
    ///         last one.
    function hardPause() external onlyRole(HARD_PAUSER_ROLE) {
        ExitStorage storage $ = _exitStorage();
        uint256 next = $.nextHardPauseAt;
        if (block.timestamp < next) revert HardPauseCoolingDown(next);
        bool wasPaused = paused();
        if (!wasPaused) _pause();
        $.softPauseLapses = !wasPaused;
        uint256 until = block.timestamp + HARD_PAUSE_DURATION;
        $.hardPausedUntil = uint64(until);
        $.nextHardPauseAt = uint64(until + HARD_PAUSE_COOLDOWN);
        emit HardPaused(msg.sender, until);
    }

    /// @notice End a running hard pause early; the cooldown restarts from now.
    function liftHardPause() external onlyRole(HARD_PAUSER_ROLE) {
        ExitStorage storage $ = _exitStorage();
        if (block.timestamp >= $.hardPausedUntil) revert NotHardPaused();
        $.hardPausedUntil = uint64(block.timestamp);
        $.nextHardPauseAt = uint64(block.timestamp + HARD_PAUSE_COOLDOWN);
        emit HardPauseLifted(msg.sender);
    }

    /// @notice Freeze the kernel: no implementation upgrade is ever authorized again. Only after kernelSunsetAt, and
    ///         only through DEFAULT_ADMIN (the timelock), whose queued call is the public ratification.
    function freezeKernel() external onlyRole(DEFAULT_ADMIN_ROLE) {
        ExitStorage storage $ = _exitStorage();
        uint256 sunset = $.kernelSunsetAt;
        if (sunset == 0 || block.timestamp < sunset)
            revert KernelSunsetNotReached(sunset);
        if ($.kernelFrozen) revert KernelUpgradesFrozen();
        $.kernelFrozen = true;
        emit KernelFrozen(msg.sender);
    }

    /// @notice Pause and freeze state: hard pause end, earliest next hard pause, soft-pause episode counter, earliest
    ///         kernel freeze, and whether the kernel is frozen.
    function exitState()
        external
        view
        returns (
            uint256 hardPausedUntil,
            uint256 nextHardPauseAt,
            uint256 pauseEpoch,
            uint256 kernelSunsetAt,
            bool kernelFrozen
        )
    {
        ExitStorage storage $ = _exitStorage();
        return (
            $.hardPausedUntil,
            $.nextHardPauseAt,
            $.pauseEpoch,
            $.kernelSunsetAt,
            $.kernelFrozen
        );
    }

    /// @notice What `asset` can still leave through the hatch in the current window: unlimited when not paused, zero
    ///         while hard-paused.
    function hatchRemaining(address asset) external view returns (uint256) {
        if (block.timestamp < _exitStorage().hardPausedUntil) return 0;
        if (!paused()) return type(uint256).max;
        (, uint256 used, uint256 cap) = _hatchFlow(asset);
        return cap - used;
    }

    /// @notice True under a soft pause, and under the soft pause a running hard pause set on an unpaused pool.
    function paused() public view override returns (bool) {
        if (!super.paused()) return false;
        ExitStorage storage $ = _exitStorage();
        return !$.softPauseLapses || block.timestamp < $.hardPausedUntil;
    }

    /// @dev Bumps the pause episode, so the next hatch withdraw of each asset snapshots a fresh base.
    function _pause() internal override {
        super._pause();
        ExitStorage storage $ = _exitStorage();
        $.softPauseLapses = false;
        unchecked {
            ++$.pauseEpoch;
        }
    }

    /// @dev Keeps a running hard pause inside a soft pause on every unpause path.
    function _unpause() internal override {
        _requireNotHardPaused();
        super._unpause();
    }

    /// @dev A no-op unless soft-paused; the caller has already passed `whenHatchOpen`.
    function _meterHatchOutflow(address asset, uint256 value) internal {
        if (!paused()) return;
        (uint256 base, uint256 used, uint256 cap) = _hatchFlow(asset);
        uint256 window = block.timestamp / HATCH_WINDOW;
        uint256 total = used + value;
        if (total > cap)
            revert HatchOutflowCapped(
                asset,
                cap - used,
                (window + 1) * HATCH_WINDOW
            );
        ExitStorage storage $ = _exitStorage();
        $.flows[asset] = HatchFlow({
            base: base,
            used: total,
            epoch: $.pauseEpoch,
            window: uint64(window)
        });
    }

    /// @dev The flow as of now: a new episode (or an unset base) re-snapshots the balance, a new window resets `used`.
    ///      A base too small to yield a nonzero share releases in full, so dust never stays behind.
    function _hatchFlow(
        address asset
    ) private view returns (uint256 base, uint256 used, uint256 cap) {
        ExitStorage storage $ = _exitStorage();
        HatchFlow storage f = $.flows[asset];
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

    /// @dev One holder never carries both pause levels, at initialize or through any later grant.
    function _grantRole(
        bytes32 role,
        address account
    ) internal virtual override returns (bool) {
        if (
            (role == HARD_PAUSER_ROLE && hasRole(PAUSER_ROLE, account)) ||
            (role == PAUSER_ROLE && hasRole(HARD_PAUSER_ROLE, account))
        ) revert HardPauserIsPauser();
        return super._grantRole(role, account);
    }

    function _requireNotHardPaused() private view {
        uint256 until = _exitStorage().hardPausedUntil;
        if (block.timestamp < until) revert HardPauseActive(until);
    }

    function _requireKernelNotFrozen() internal view {
        if (_exitStorage().kernelFrozen) revert KernelUpgradesFrozen();
    }
}
