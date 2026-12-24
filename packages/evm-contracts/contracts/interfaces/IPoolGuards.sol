// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice The guard calls DarkPool serves through its fallback: the freeze, the second proof records, the outflow
///         ledger's settings and views and the exit views (OutflowLedger.dispatch), and the compliance key verifier
///         (DarkPoolModules.read).
///         Their errors and events are declared on DarkPool and ExitControls, whose address raises and emits them.
interface IPoolGuards {
    /// @notice Raise a freeze for FREEZE_WINDOW: deposits, transfers, splits, joins, settlements and escrowed payments
    ///         stop as under a soft pause, and exits and escrow completions are held only inside the shared closure
    ///         episode, which this opens or joins. It lapses by itself. Refused after the power's sunset, before the
    ///         spacing after the last freeze ends, and while one runs. FREEZER_ROLE only (the freeze Safe), and never
    ///         a holder of PAUSER_ROLE or HARD_PAUSER_ROLE.
    /// @param trigger The published trigger condition this freeze answers.
    /// @param evidenceHash keccak256 of the evidence bundle the trigger note names.
    function freeze(bytes32 trigger, bytes32 evidenceHash) external;

    /// @notice First step of a freeze raised by a one-time secret, from any sender: commit to
    ///         keccak256(abi.encode(shareOne, shareTwo, trigger, evidenceHash)). A repeated commitment keeps its first
    ///         block.
    function commitFreeze(bytes32 commitment) external;

    /// @notice Second step, at least one block after the commitment: reveal both shares, their Merkle proof against
    ///         the freeze key root (leaf keccak256(bytes.concat(keccak256(abi.encode(shareOne, shareTwo)))), sorted
    ///         pairs), and the committed trigger and evidence hash. A secret that passes is spent for good, and raises
    ///         the freeze when one may start now.
    function revealFreeze(
        bytes32 shareOne,
        bytes32 shareTwo,
        bytes32[] calldata proof,
        bytes32 trigger,
        bytes32 evidenceHash
    ) external;

    /// @notice End the running freeze now. FREEZER_ROLE: the next freeze may start FREEZE_SPACING later. Governance
    ///         (UPGRADER_ROLE, the timelock): the next may start at once. A running exit hold keeps to its episode end.
    function unfreeze() external;

    /// @notice Set the freeze power's sunset: at most FREEZE_POWER_LIFETIME from now the first time, then only
    ///         earlier, never zero. Governance only (UPGRADER_ROLE, the timelock). Until the first call the sunset is
    ///         zero and no freeze can be raised.
    function setFreezeSunset(uint64 sunsetAt) external;

    /// @notice Set the Merkle root of the two-share one-time freeze secrets. Governance only (UPGRADER_ROLE).
    function setFreezeKeyRoot(bytes32 keyRoot) external;

    /// @notice The verifier of the compliance_key statement, the pool's slot CIRCUIT_COMPLIANCE_KEY: every new
    ///         compliance key comes with a proof under it. Replaced only through the verifier registry, and by nothing
    ///         once the kernel is frozen.
    function complianceKeyVerifier() external view returns (address);

    /// @notice The running or last freeze's end, the earliest next freeze, the power's sunset, and the secrets' root.
    function freezeState()
        external
        view
        returns (
            uint64 frozenUntil,
            uint64 nextFreezeAt,
            uint64 sunsetAt,
            bytes32 keyRoot
        );

    /// @notice Record a second proof, from any sender: the live second verifier (CIRCUIT_DUAL_PROOF slot) must accept
    ///         `proof` for the one-word statement `word`. A booked payout whose statement has this word consumes it.
    ///         Refused while no second verifier is live and while the council's suspension of it runs.
    function recordSecondProof(bytes32 word, bytes calldata proof) external;

    /// @notice The second verifier that recorded `word`, or zero. A record counts only while that verifier is live.
    function secondProof(bytes32 word) external view returns (address);

    /// @notice keccak256(abi.encode(circuitId, publicInputs)) mod the BLS12-381 scalar field: the word a second proof
    ///         of that exit attests.
    function secondProofWord(
        uint256 circuitId,
        bytes32[] calldata publicInputs
    ) external view returns (bytes32);

    /// @notice Set `asset`'s instant budget and daily limit, in raw token units per UTC day of net outflow. Each is
    ///         raised to its floor share of the asset's pool balance at the window's first touch when it is lower; zero
    ///         leaves the floors alone in force. Governance only (UPGRADER_ROLE, the timelock).
    function setOutflowLimits(
        address asset,
        uint128 instantBudget,
        uint128 dailyLimit
    ) external;

    /// @notice Point later bookings at `queue`, a queue bound to this pool whose delay is at most ExitQueue.MAX_DELAY.
    ///         Earlier bookings stay where they are. Governance only (UPGRADER_ROLE, the timelock); the pool cannot
    ///         check the queue's code, so this call carries the trust of an implementation upgrade.
    function setExitQueue(address queue) external;

    /// @notice The configured instant budget and daily limit of `asset`; zero means the floor alone.
    function outflowLimits(
        address asset
    ) external view returns (uint128 instantBudget, uint128 dailyLimit);

    /// @notice The queue later bookings go to; zero until governance sets one.
    function exitQueue() external view returns (address);

    /// @notice What `asset` can still leave in the current window: at once, in total (at once plus booked), and when
    ///         the next window starts (unix seconds).
    function outflowRemaining(
        address asset
    )
        external
        view
        returns (uint256 instant, uint256 total, uint256 nextWindowAt);

    /// @notice What `asset` can still leave through the hatch in the current window: unlimited when not paused, zero
    ///         while hard-paused.
    function hatchRemaining(address asset) external view returns (uint256);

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
        );

    /// @notice Hold the main door once the verifier registry has declared a cryptographic emergency: the soft pause
    ///         stands while the hold does, and proof-verified exits wait to the end of the shared closure episode this
    ///         opens or joins (none while the episode's cooldown runs). Anyone may call it; one hold per declaration,
    ///         and a call while that declaration's hold runs changes nothing.
    function holdMainDoor() external;

    /// @notice End the main-door hold. Governance only (UPGRADER_ROLE, the timelock). A soft pause the hold set lifts,
    ///         or lapses with a hard pause or freeze still running; a running exit hold keeps to its episode end.
    function releaseMainDoor() external;

    /// @notice The main-door hold: since when it runs (0 while not held), the declaration it was last raised for, and
    ///         whether it set the soft pause.
    function mainDoorHold()
        external
        view
        returns (uint256 since, uint256 declaredAt, bool pausedByHold);
}
