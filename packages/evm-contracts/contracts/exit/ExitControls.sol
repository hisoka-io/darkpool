// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

// solhint-disable-next-line max-line-length
import {AccessControlDefaultAdminRulesUpgradeable} from "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {DarkPoolAdmin} from "../libraries/DarkPoolAdmin.sol";

/// @dev The exit-closure budget: every hard pause and exit suspension of an episode ends by its start plus this.
uint256 constant HARD_PAUSE_DURATION = 72 hours;
/// @dev At least HARD_PAUSE_DURATION, so exits are open at least half of any span of back-to-back closure episodes.
uint256 constant HARD_PAUSE_COOLDOWN = 72 hours;
uint256 constant HATCH_WINDOW = 1 hours;
/// @dev Share of a pause episode's opening balance the hatch releases per window: the pool empties in 10 windows.
uint256 constant HATCH_RATE_BPS = 1_000;
uint256 constant BPS = 10_000;

/**
 * @title ExitControls
 * @notice The pool's two pause levels, its withdraw hatch, exit-verifier suspensions and the kernel freeze switch.
 *         Every instant power here only restricts: none moves, freezes or redirects a note's funds, and together they
 *         keep no exit shut longer than HARD_PAUSE_DURATION per closure episode.
 * @dev Soft pause (PAUSER_ROLE) halts every `whenNotPaused` entrypoint; the hatch (`whenHatchOpen`) stays open, with
 *      each asset's outflow capped per HATCH_WINDOW. Hard pause (HARD_PAUSER_ROLE, a separate higher-threshold holder)
 *      also shuts the hatch. The hard pause and the verifier registry's exit suspensions share one closure episode:
 *      the first to close an exit starts it, every later one joins it, and all of them end by themselves at its end,
 *      HARD_PAUSE_DURATION after its start. The episode ends early once nothing in it still runs, and no new one
 *      starts until HARD_PAUSE_COOLDOWN after it ends. A hard pause started on an unpaused pool ends unpaused: the
 *      soft pause it sets lapses with it unless the pauser adopts it. An entrypoint that must stay outside every
 *      pause (a root checkpoint the hatch depends on, keystore recovery after a key theft) carries neither modifier.
 *      The outflow meter, the closure-episode bookkeeping and the kernel freeze run in the linked DarkPoolAdmin
 *      library on this storage.
 */
abstract contract ExitControls is
    AccessControlDefaultAdminRulesUpgradeable,
    PausableUpgradeable
{
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant HARD_PAUSER_ROLE = keccak256("HARD_PAUSER_ROLE");

    /// @dev Earliest freeze, counted from initialize; the freeze itself still needs a timelocked governance call.
    uint256 internal constant KERNEL_SUNSET_DELAY = 730 days;

    error ZeroPauser();
    error ZeroHardPauser();
    error HardPauserIsPauser();
    error HardPauseActive(uint256 hardPausedUntil);
    error HardPauseCoolingDown(uint256 nextHardPauseAt);
    error NotHardPaused();
    error ExitSuspended(uint256 circuitId, uint256 until);
    error NotExitCircuit(uint256 circuitId);
    error HatchOutflowCapped(
        address asset,
        uint256 remaining,
        uint256 nextWindowAt
    );
    error HardPauserNotCouncil(address account, address securityCouncil);
    error ExitVerifierNotLive(
        uint256 circuitId,
        address verifier,
        address liveVerifier
    );
    error RegistryUnreadable(address registry);
    error KernelSunsetNotReached(uint256 kernelSunsetAt);
    error KernelUpgradesFrozen();

    event HardPaused(address indexed by, uint256 until);
    event HardPauseLifted(address indexed by);
    event KernelFrozen(address indexed by);
    event ExitCircuitSuspended(uint256 indexed circuitId, uint256 until);
    event ExitCircuitReopened(uint256 indexed circuitId);
    event KeystoreFailover(address successor, uint256 until);

    /// @dev `base` is the asset's pool balance at the first hatch withdraw of pause episode `epoch`; `used` is what
    ///      left in window `window`.
    struct HatchFlow {
        uint256 base;
        uint256 used;
        uint64 epoch;
        uint64 window;
    }

    /// @dev `nextHardPauseAt` is the earliest start of the next closure episode, by hard pause or suspension alike;
    ///      `closureEndsAt` is the end of the running or last episode; bit c of `suspendedExits` holds exit circuit c
    ///      shut until `closureEndsAt`; `failoverKeystore`, when set, answers every spend's keystore check until then.
    /// @custom:storage-location erc7201:hisoka.darkpool.exit
    struct ExitStorage {
        uint64 hardPausedUntil;
        uint64 nextHardPauseAt;
        uint64 pauseEpoch;
        uint64 kernelSunsetAt;
        bool kernelFrozen;
        bool softPauseLapses;
        mapping(address => HatchFlow) flows;
        uint64 closureEndsAt;
        uint16 suspendedExits;
        address failoverKeystore;
    }

    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.exit")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant EXIT_LOCATION =
        0xe56f879965d8f3588420e15bd3a69e1f1f7a422f8848a47068e934c2acdd9500;

    function _exitStorage() internal pure returns (ExitStorage storage $) {
        assembly {
            $.slot := EXIT_LOCATION
        }
    }

    modifier whenHatchOpen(uint256 circuitId) {
        _requireExitOpen(circuitId);
        _;
    }

    // solhint-disable-next-line func-name-mixedcase
    function __ExitControls_init(
        address pauser,
        address hardPauser
    ) internal onlyInitializing {
        __Pausable_init();
        _grantRole(PAUSER_ROLE, pauser);
        _grantRole(HARD_PAUSER_ROLE, hardPauser);
        _exitStorage().kernelSunsetAt = uint64(
            block.timestamp + KERNEL_SUNSET_DELAY
        );
    }

    /// @notice Soft pause: halt deposits, transfers, splits, joins, public memo posting and settlement. Withdraw stays
    ///         open. During a hard pause it adopts the soft pause, which then outlives the hard pause.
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

    /// @notice Hard pause: also shut withdraw, for an exploit in that path. Ends by itself at the end
    ///         of the closure episode it starts or joins, in the pause state it started from; refused while one runs
    ///         and until HARD_PAUSE_COOLDOWN after the last episode.
    function hardPause() external onlyRole(HARD_PAUSER_ROLE) {
        bool wasPaused = paused();
        if (!wasPaused) _pause();
        DarkPoolAdmin.startHardPause(_exitStorage(), wasPaused);
    }

    /// @notice End a running hard pause early; with no exit suspension left running the episode ends now and the
    ///         cooldown restarts from now.
    function liftHardPause() external onlyRole(HARD_PAUSER_ROLE) {
        DarkPoolAdmin.liftHardPause(_exitStorage());
    }

    /// @notice Keystore failover: spends read `successor` instead of the keystore set at initialize until the end of
    ///         the closure episode this starts or joins, so a keystore that holds spends (a reverting or forged
    ///         instance) is answered inside the shared exit budget, never past it. The successor cannot authorize a
    ///         spend on its own: every spend still needs the owner's keys. A permanent repoint is an implementation
    ///         upgrade, which the timelock announces before the episode ends. Not stopped by any pause or the freeze.
    function failoverKeystore(
        address successor
    ) external onlyRole(HARD_PAUSER_ROLE) {
        DarkPoolAdmin.failoverKeystore(_exitStorage(), successor);
    }

    /// @notice Freeze the kernel: no implementation upgrade is ever authorized again. Only after kernelSunsetAt, and
    ///         only through DEFAULT_ADMIN (the timelock), whose queued call is the public ratification.
    function freezeKernel() external onlyRole(DEFAULT_ADMIN_ROLE) {
        DarkPoolAdmin.freezeKernel(_exitStorage());
    }

    /// @notice Pause and freeze state: hard pause end, earliest next closure episode (hard pause or exit suspension),
    ///         soft-pause episode counter, earliest kernel freeze, whether the kernel is frozen, the end of the running
    ///         or last closure episode, and the exit circuits suspended in it (bit c is circuit c).
    function exitState()
        external
        view
        returns (
            uint256 hardPausedUntil,
            uint256 nextHardPauseAt,
            uint256 pauseEpoch,
            uint256 kernelSunsetAt,
            bool kernelFrozen,
            uint256 closureEndsAt,
            uint256 suspendedExits
        )
    {
        ExitStorage storage $ = _exitStorage();
        return (
            $.hardPausedUntil,
            $.nextHardPauseAt,
            $.pauseEpoch,
            $.kernelSunsetAt,
            $.kernelFrozen,
            $.closureEndsAt,
            $.suspendedExits
        );
    }

    /// @notice What `asset` can still leave through the hatch in the current window: unlimited when not paused, zero
    ///         while hard-paused.
    function hatchRemaining(address asset) external view returns (uint256) {
        if (block.timestamp < _exitStorage().hardPausedUntil) return 0;
        if (!paused()) return type(uint256).max;
        return DarkPoolAdmin.hatchRemaining(_exitStorage(), asset);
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
        DarkPoolAdmin.meterHatchOutflow(_exitStorage(), asset, value);
    }

    /// @dev One holder never carries both pause levels, at initialize or through any later grant, and the hard pause
    ///      goes only to the bound registry's security council: checked here after initialize, and for the initial
    ///      holder by DarkPoolAdmin.initializePool. A reinitializer skips this check, so it must not grant the role.
    function _grantRole(
        bytes32 role,
        address account
    ) internal virtual override returns (bool) {
        if (role == HARD_PAUSER_ROLE) {
            if (hasRole(PAUSER_ROLE, account)) revert HardPauserIsPauser();
            if (!_isInitializing()) _requireSecurityCouncil(account);
        } else if (role == PAUSER_ROLE && hasRole(HARD_PAUSER_ROLE, account))
            revert HardPauserIsPauser();
        return super._grantRole(role, account);
    }

    /// @dev Refuses unless `account` is the bound verifier registry's security council.
    function _requireSecurityCouncil(address account) internal view virtual;

    /// @dev A running hard pause implies the soft pause (hardPause sets it, `_unpause` refuses while it runs), so an
    ///      unpaused pool skips the hard-pause read.
    function _requireExitOpen(uint256 circuitId) private view {
        if (paused()) _requireNotHardPaused();
        ExitStorage storage $ = _exitStorage();
        uint256 until = $.closureEndsAt;
        if (($.suspendedExits >> circuitId) & 1 != 0 && block.timestamp < until)
            revert ExitSuspended(circuitId, until);
    }

    function _requireNotHardPaused() private view {
        uint256 until = _exitStorage().hardPausedUntil;
        if (block.timestamp < until) revert HardPauseActive(until);
    }

    function _requireKernelNotFrozen() internal view {
        if (_exitStorage().kernelFrozen) revert KernelUpgradesFrozen();
    }
}
