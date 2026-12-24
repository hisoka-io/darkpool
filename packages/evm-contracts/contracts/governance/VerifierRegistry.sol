// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IProofVerifier} from "../interfaces/IProofVerifier.sol";
import {IPoolGuards} from "../interfaces/IPoolGuards.sol";
import {IDarkPoolPairSettlement} from "../interfaces/IDarkPoolPairSettlement.sol";
import {Keystore} from "../keystore/Keystore.sol";
import {SeededKeystore} from "../keystore/SeededKeystore.sol";
// solhint-disable-next-line max-line-length
import {CIRCUIT_DUAL_PROOF, CIRCUIT_COMPLIANCE_KEY, CIRCUIT_RULE_WITHDRAW, RULE_BIT, isCircuit as poolIsCircuit, proofWindow as poolProofWindow, CIRCUIT_COUNT as POOL_CIRCUIT_COUNT, EXIT_CIRCUITS as POOL_EXIT_CIRCUITS, KEYSTORE_SLOT, STATEMENT_LENGTHS as POOL_STATEMENT_LENGTHS, isExitCircuit as poolExitCircuit, isSuspendable as poolSuspendable, moduleStatementLength, statementLength as poolStatementLength, PAIR_SIDE_WORDS, PAIR_NULLIFIERS, PAIR_OUTPUTS, PAIR_MODULE} from "../libraries/CircuitIds.sol";

/// @dev DarkPool.SettlementModule, as the pool returns it.
struct SettlementModuleView {
    address verifier;
    uint8 nullifierCount;
    uint8 outputCount;
    uint8 extraCount;
    uint32 maxPast;
    uint32 maxFuture;
    bool active;
}

/// @notice The pool surface the registry drives: one live verifier slot per circuit, and the settlement modules.
interface IVerifierSlots {
    /// @dev DarkPool's errors of the same names, the two refusals the pair preflight looks for.
    error PairNullifierRepeated(bytes32 nullifier);
    error PairLegMismatch(bytes32 give, bytes32 want);

    /// @dev The zero address suspends an exit circuit until the end of the pool's closure episode.
    function setVerifier(uint256 circuitId, address newVerifier) external;

    function verifier(uint256 circuitId) external view returns (address);

    function hasRole(
        bytes32 role,
        address account
    ) external view returns (bool);

    function registerSettlementModule(
        address controller,
        address moduleVerifier,
        uint8 nullifierCount,
        uint8 outputCount,
        uint8 extraCount,
        uint32 maxPast,
        uint32 maxFuture
    ) external;

    function setModuleVerifier(
        address controller,
        address newVerifier
    ) external;

    function enableModule(address controller) external;

    function failoverKeystore(address successor) external;

    function spendContext()
        external
        view
        returns (
            address keystore,
            uint256 hookRoot,
            uint256 previousHookRoot,
            uint64 previousHookRootExpiresAt
        );

    function settlementModule(
        address controller
    ) external view returns (SettlementModuleView memory);

    function checkPair(
        address pairVerifier,
        IDarkPoolPairSettlement.Side calldata a,
        IDarkPoolPairSettlement.Side calldata b
    ) external view;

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
}

/// @notice The one read the registry makes of its governor: OpenZeppelin TimelockController's minimum delay.
interface IGovernorDelay {
    function getMinDelay() external view returns (uint256);
}

/**
 * @title VerifierRegistry
 * @notice The only writer of DarkPool's per-circuit verifier slots. Each verifier is an entry (circuit id, proof
 *         system, key hash, statement version, status); a circuit may hold several entries and exactly one of them
 *         is live, the one in the pool's slot. The governor (the Timelock) adds and activates entries, and a new
 *         entry must take its circuit's statement length, accept a valid proof and reject two tampered copies of it.
 *         The guardian restricts instantly without closing an exit: it removes an entry for good (a removed live
 *         entry leaves its circuit held shut, which an exit circuit's live entry refuses). The security council,
 *         which also holds the pool's hard pause, alone closes an exit: it suspends an exit circuit's live verifier,
 *         once per verifier, inside the pool's one closure episode, which it shares with the hard pause: every
 *         suspension and hard pause of an episode ends by itself at the episode's end, at most EXIT_SUSPENSION after
 *         its start, and none starts a new episode during the pool's cooldown. Nobody can remove an exit circuit's
 *         live verifier; the governor replaces it through `activate` and its delay. The compliance key proof's slot
 *         (CIRCUIT_COMPLIANCE_KEY) is an entry like any other for registration and activation until the pool's kernel
 *         is frozen, and takes neither after it. It stands outside both instant powers: nobody removes its live
 *         entry, the governor alone removes a standby of it, and the council cannot suspend it. Only the governor's
 *         delayed replacement changes which verifier a compliance key rotation asks.
 *         Circuit id, key hash and statement version are governance's assertion: under the no-allowlist rule the
 *         registry pins no expected key per circuit, so a verifier for another circuit of the same statement length
 *         is caught only off chain. The
 *         preflight shows a verifier is not trivial, never that it accepts every honest proof. `burnLaunchControl`
 *         ends the guardian's instant powers and every emergency declaration for good; the governor keeps its
 *         delayed removal and replacement, and the council its suspension, bounded like the hard pause. Settlement
 *         modules arrive, change and resume only here too, under the same delay floors and preflight. Once the pool's
 *         kernel is frozen, every addition must have been announced here at least POST_FREEZE_MIN_DELAY earlier, on
 *         this contract's clock, so raising the governor's delay in the same batch cannot shorten the notice. The
 *         council's keystore failover switches the pool only to the standby keystore the governor set here under the
 *         same rules, or to a refresh of it, never to a contract of the council's choosing, and only while that
 *         standby continues the pool's own keystore. The council keeps a refreshable standby current with
 *         `refreshStandbyKeystore` outside every incident; after the freeze the governor may adopt the standby for
 *         good, as an announced addition. A settle verifier serves one settlement module at most. A pair module's
 *         verifier, whose proofs the pool takes only two at a time, is admitted only after the pool's own pair check
 *         accepted a good pair of its proofs and refused one of them standing for both sides and two of them whose
 *         legs do not cross.
 *         A rule verifier declares the rule kinds it opens or mints. It goes live only for kinds the live rule withdraw
 *         opens, and the rule withdraw is replaced only by one that opens every kind the live one opens, so every rule
 *         note a live verifier can mint keeps its exit.
 * @dev Not upgradeable, holds no funds and sits outside the spend path: the pool calls its live verifier directly.
 *      Replay protection stays in the pool, where one tree and one nullifier set serve every verifier and a
 *      nullifier spends once whatever proof bytes carried it.
 */
contract VerifierRegistry {
    enum Status {
        None,
        Active,
        Removed
    }

    struct Entry {
        Status status;
        uint8 circuitId;
        uint16 statementVersion;
        bytes32 proofSystem;
        bytes32 keyHash;
        uint256 kindMask;
    }

    /// @param keyHash The hash of the verifying key the verifier was generated from (its `VK_HASH`).
    /// @param statementVersion The public-input layout the verifier checks; must equal POOL_STATEMENT_VERSION.
    /// @param kindMask Bit k set for each rule kind k the verifier opens or mints: non-zero for a rule id, with bit 0
    ///        (no rule) clear, and zero for a plain id. Governance's assertion, like the key hash: it keeps a rule note
    ///        from being minted with a kind the live rule withdraw does not open, never a verifier that lies about it.
    struct Registration {
        address verifier;
        uint8 circuitId;
        uint16 statementVersion;
        bytes32 proofSystem;
        bytes32 keyHash;
        uint256 kindMask;
    }

    /// @dev DarkPool's circuit id space (libraries/CircuitIds.sol), the one source the pool reads too. An id is a
    ///      circuit when it has a statement length; the others are reserved and refused.
    uint256 public constant CIRCUIT_COUNT = POOL_CIRCUIT_COUNT;
    /// @dev The circuits funds leave through, whose live verifier no removal may take away: withdraw (1) and the
    ///      rule withdraw (9).
    uint256 public constant EXIT_CIRCUITS = POOL_EXIT_CIRCUITS;
    /// @dev The public-input layout version DarkPool's entrypoints parse. Declared by the registration, so it guards
    ///      against a governance mistake, never against a verifier that lies about its layout.
    uint16 public constant POOL_STATEMENT_VERSION = 1;
    /// @dev Byte c is the public-input count DarkPool requires of circuit c (its InvalidInputsLength checks).
    uint256 public constant STATEMENT_LENGTHS = POOL_STATEMENT_LENGTHS;
    /// @notice The notice every addition (a verifier entry, its activation, a settlement module, a module verifier, a
    ///         module's re-enable or the standby keystore) needs once the pool's kernel is frozen: it executes at least
    ///         this long after its announcement.
    uint256 public constant POST_FREEZE_MIN_DELAY = 30 days;
    /// @notice The longest an exit circuit stays suspended: the pool's closure budget, shared with its hard pause.
    uint256 public constant EXIT_SUSPENSION = 72 hours;
    /// @dev Equal to DarkPool.VERIFIER_REGISTRY_ROLE.
    bytes32 public constant VERIFIER_REGISTRY_ROLE =
        keccak256("VERIFIER_REGISTRY_ROLE");
    /// @dev Equal to DarkPool.HARD_PAUSER_ROLE: the council's other switch.
    bytes32 public constant HARD_PAUSER_ROLE = keccak256("HARD_PAUSER_ROLE");
    /// @dev BLS12-381 scalar field order.
    uint256 private constant FR =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    address public immutable governor;
    /// @notice Governor actions that add verifiers refuse while the governor's minimum delay is below this floor.
    uint256 public immutable minGovernorDelay;
    /// @notice Installed in a circuit's slot when its live verifier is removed; it rejects every proof.
    address public immutable heldShutVerifier;
    address private immutable binder;

    IVerifierSlots public pool;
    address public guardian;
    /// @notice The one holder of every exit-closing switch here; set by the governor, never the guardian.
    address public securityCouncil;
    bool public launchControlBurned;
    /// @notice When a cryptographic emergency was declared; zero if never. A declaration is never withdrawn.
    uint64 public cryptographicEmergencySince;
    /// @notice The verifier the pool calls for each circuit; zero while the circuit is held shut.
    mapping(uint256 => address) public liveVerifier;
    mapping(address => Entry) private entries;
    /// @notice When an exit circuit's suspension ends at the latest; zero while it is not suspended.
    mapping(uint256 => uint64) public suspendedUntil;
    /// @notice Whether a verifier has used its one suspension.
    mapping(address => bool) public suspensionUsed;
    /// @notice The keystore the security council may switch the pool's spends to for one closure episode; zero if none.
    address public standbyKeystore;
    /// @notice Whether the council's refresh may replace the standby: set by the governor with the standby, true for
    ///         every standby a refresh made. A standby the governor set with this false (a root it chose) stays until
    ///         the governor replaces it.
    bool public standbyRefreshable;
    /// @dev The keystore the last failover switched the pool's spends to, and the end of the closure episode it holds;
    ///      both cleared by an adoption. While that episode runs the pool reports the successor as its spend keystore,
    ///      and the successor's predecessor is the pool's own keystore. A later episode never matches, so a pool
    ///      repointed to the successor by an upgrade is read as it is.
    address private failoverSuccessor;
    uint64 private failoverEpisodeEndsAt;
    /// @notice When the governor announced an addition, keyed by keccak256 of the addition's calldata; zero if not.
    mapping(bytes32 => uint256) public announcedAt;
    /// @notice The settlement module a verifier serves, disabled modules included; zero if none. The pool reads no
    ///         bound hash, expiry or submitter from a module statement, so a second module on one verifier could land
    ///         the first module's proofs without its own checks.
    mapping(address => address) public settlementModuleOf;
    /// @dev The code hash of every circuit entry ever recorded. A pair module's verifier must have none of them: the
    ///      pool refuses its code in every slot for good, so a standby of the same code could never go live.
    mapping(bytes32 => bool) private entryCode;

    error ZeroAddress();
    error NoCode(address account);
    error NotGovernor(address caller);
    error NotGuardianOrGovernor(address caller);
    error NotSecurityCouncil(address caller);
    error CouncilNotSeparate(address account);
    error CouncilNotHardPauser(address council);
    error CouncilStillHardPauser(address council);
    error GuardianIsHardPauser(address guardian);
    error NotBinder(address caller);
    error PoolAlreadyBound();
    error PoolNotBound();
    error RegistryRoleMissing(address pool);
    error PoolSlotMismatch(uint256 circuitId, address expected, address actual);
    error GovernorDelayTooShort(uint256 delay, uint256 floor);
    error UnknownCircuitId(uint256 circuitId);
    error InvalidMetadata(address verifier);
    error StatementVersionMismatch(uint16 version);
    error HeldShutVerifierNotRegistrable();
    error AlreadyRegistered(address verifier);
    error GenesisCircuitTaken(uint256 circuitId);
    error NotActive(address verifier);
    error AlreadyLive(address verifier);
    /// @dev A rule verifier other than the rule withdraw goes live only after the rule withdraw, so no rule note can
    ///      be made or moved before its exit exists.
    error RuleExitNotLive(uint256 circuitId);
    /// @dev A rule verifier goes live only for kinds the live rule withdraw opens, and a rule withdraw replacement
    ///      opens every kind the one it replaces opened, so every rule note a live verifier can mint has an exit.
    error KindsNotOpenable(
        uint256 circuitId,
        uint256 kindMask,
        uint256 exitKindMask
    );
    error RuleExitNarrows(uint256 liveKindMask, uint256 kindMask);
    error InvalidKindMask(uint256 circuitId, uint256 kindMask);
    error ExitVerifierProtected(uint256 circuitId, address verifier);
    error KeyProofVerifierProtected(address verifier);
    error KeyProofSlotFrozen();
    error StatementLengthMismatch(
        uint256 circuitId,
        uint256 length,
        uint256 expected
    );
    error NotExitCircuit(uint256 circuitId);
    error ModuleStatementLengthMismatch(uint256 length, uint256 expected);
    error NotLive(address verifier);
    error SuspensionAlreadyUsed(address verifier);
    error NotSuspended(uint256 circuitId);
    error SuspensionRunning(uint256 circuitId, uint64 until);
    error SuspensionOutOfBounds(uint256 circuitId, uint256 until);
    error LaunchControlIsBurned();
    error EmergencyAlreadyDeclared(uint64 since);
    error NonCanonicalField();
    error PreflightInputTooShort();
    error PreflightRejectedValid(address verifier);
    error PreflightAcceptedTamperedStatement(address verifier);
    error PreflightAcceptedTamperedProof(address verifier);
    error PreflightOutOfGas(address verifier);
    error NoStandbyKeystore();
    error AdditionNotAnnounced(bytes32 operation);
    error AdditionNotReady(bytes32 operation, uint256 readyAt);
    error ModuleVerifierTaken(address verifier, address module);
    /// @dev A pair module and its verifier take the pair preflight: registerPairModule, replacePairModuleVerifier.
    error PairModuleNeedsPairPreflight();
    error NotPairModule(address controller);
    error PairPreflightRejectedValid(address verifier, bytes4 refusal);
    error PairPreflightAcceptedLoneSide(address verifier, bytes4 refusal);
    error PairPreflightAcceptedUnequalLegs(address verifier, bytes4 refusal);
    error NotStandbyKeystore(address keystore, address standby);
    error StandbyRefreshDuringClosure(uint256 closureEndsAt);
    error StandbyRefreshDuringFreeze(uint256 frozenUntil);
    error StandbyRefreshAfterEmergency(uint64 declaredAt);
    error StandbyKeystorePinned(address keystore);
    error StandbyKeystoreNotSeeded(address keystore);
    error StandbyKeystoreSeededElsewhere(
        address keystore,
        address predecessor,
        address poolKeystore
    );

    event PoolBound(address indexed pool);
    event VerifierRegistered(
        address indexed verifier,
        uint8 indexed circuitId,
        bytes32 proofSystem,
        bytes32 keyHash,
        uint16 statementVersion,
        uint256 kindMask
    );
    event VerifierActivated(
        uint8 indexed circuitId,
        address indexed verifier,
        address previous
    );
    event VerifierRemoved(
        address indexed verifier,
        uint8 indexed circuitId,
        bool wasLive,
        address by
    );
    event VerifierSuspended(
        uint8 indexed circuitId,
        address indexed verifier,
        uint64 until,
        address by
    );
    event SuspensionLifted(
        uint8 indexed circuitId,
        address indexed verifier,
        address by
    );
    event GuardianChanged(address previous, address guardian);
    event SecurityCouncilChanged(address previous, address securityCouncil);
    event LaunchControlBurned(address by);
    event CryptographicEmergencyDeclared(address by);
    event SettlementModuleRegistered(
        address indexed controller,
        address indexed verifier
    );
    event SettlementModuleVerifierReplaced(
        address indexed controller,
        address indexed verifier
    );
    event SettlementModuleEnabled(address indexed controller);
    event StandbyKeystoreSet(address keystore);
    event StandbyKeystoreAdopted(address keystore);
    event AdditionAnnounced(bytes32 indexed operation, uint256 readyAt);

    modifier onlyGovernor() {
        if (msg.sender != governor) revert NotGovernor(msg.sender);
        _;
    }

    modifier onlySecurityCouncil() {
        if (msg.sender != securityCouncil)
            revert NotSecurityCouncil(msg.sender);
        _;
    }

    modifier onlyGuardianOrGovernor() {
        if (msg.sender != governor && msg.sender != guardian)
            revert NotGuardianOrGovernor(msg.sender);
        _;
    }

    /// @param securityCouncil_ The pool's hard pauser: the same holder for every switch that can close an exit.
    /// @param genesis The verifiers DarkPool.initialize installs, recorded live without a preflight; every circuit
    ///        not listed must hold `heldShut_` in the pool, which `bindPool` checks.
    constructor(
        address governor_,
        uint256 minGovernorDelay_,
        address guardian_,
        address securityCouncil_,
        address heldShut_,
        Registration[] memory genesis
    ) {
        if (
            governor_ == address(0) ||
            guardian_ == address(0) ||
            securityCouncil_ == address(0)
        ) revert ZeroAddress();
        if (securityCouncil_ == guardian_ || securityCouncil_ == governor_)
            revert CouncilNotSeparate(securityCouncil_);
        _requireCode(governor_);
        _requireCode(heldShut_);
        governor = governor_;
        minGovernorDelay = minGovernorDelay_;
        heldShutVerifier = heldShut_;
        binder = msg.sender;
        guardian = guardian_;
        emit GuardianChanged(address(0), guardian_);
        securityCouncil = securityCouncil_;
        emit SecurityCouncilChanged(address(0), securityCouncil_);
        _requireGovernorDelay();

        for (uint256 i; i < genesis.length; ++i) {
            Registration memory r = genesis[i];
            _requireRegistrable(r);
            if (liveVerifier[r.circuitId] != address(0))
                revert GenesisCircuitTaken(r.circuitId);
            _record(r);
            liveVerifier[r.circuitId] = r.verifier;
            emit VerifierActivated(r.circuitId, r.verifier, address(0));
        }
        for (uint256 c = RULE_BIT; c < CIRCUIT_COUNT; ++c) {
            address v = liveVerifier[c];
            if (v != address(0)) _requireKindsOpenable(uint8(c), v);
        }
    }

    /// @notice Bind the pool once, after its initialize granted this registry VERIFIER_REGISTRY_ROLE and the
    ///         council the hard pause. Every slot must already hold what the registry records, so the two never start
    ///         out of step.
    function bindPool(IVerifierSlots pool_) external {
        if (msg.sender != binder) revert NotBinder(msg.sender);
        if (address(pool) != address(0)) revert PoolAlreadyBound();
        _requireCode(address(pool_));
        if (!pool_.hasRole(VERIFIER_REGISTRY_ROLE, address(this)))
            revert RegistryRoleMissing(address(pool_));
        if (!pool_.hasRole(HARD_PAUSER_ROLE, securityCouncil))
            revert CouncilNotHardPauser(securityCouncil);
        if (pool_.hasRole(HARD_PAUSER_ROLE, guardian))
            revert GuardianIsHardPauser(guardian);
        for (uint256 c; c < CIRCUIT_COUNT; ++c) {
            if (!poolIsCircuit(c)) continue;
            address expected = _slotValue(c);
            address actual = pool_.verifier(c);
            if (
                actual != expected &&
                !(actual == address(0) && liveVerifier[c] == address(0))
            ) revert PoolSlotMismatch(c, expected, actual);
        }
        pool = pool_;
        emit PoolBound(address(pool_));
    }

    /// @notice Add a verifier as a standby entry. `validStatement` must have its circuit's length, and the verifier
    ///         must accept `validProof` for it and reject the same statement with word 0 incremented and the same
    ///         proof with one bit of word 0 flipped. Refused for the compliance key proof's slot once the pool's
    ///         kernel is frozen.
    function register(
        Registration calldata r,
        bytes calldata validProof,
        bytes32[] calldata validStatement
    ) external onlyGovernor {
        _requireGovernorDelay(r.circuitId);
        _requireRegistrable(r);
        uint256 expected = statementLength(r.circuitId);
        if (validStatement.length != expected)
            revert StatementLengthMismatch(
                r.circuitId,
                validStatement.length,
                expected
            );
        _preflight(r.verifier, validProof, validStatement);
        _record(r);
    }

    /// @notice Make an active entry its circuit's live verifier, ending any suspension of that circuit. The entry it
    ///         replaces stays active as a standby. Refused for the compliance key proof's slot once the pool's kernel
    ///         is frozen: the verifier live at the freeze stays.
    function activate(address verifier) external onlyGovernor {
        _requireGovernorDelay(entries[verifier].circuitId);
        Entry storage e = entries[verifier];
        if (e.status != Status.Active) revert NotActive(verifier);
        uint8 c = e.circuitId;
        address previous = liveVerifier[c];
        if (previous == verifier) revert AlreadyLive(verifier);
        _requireKindsOpenable(c, verifier);
        IVerifierSlots p = _boundPool();
        liveVerifier[c] = verifier;
        suspendedUntil[c] = 0;
        emit VerifierActivated(c, verifier, previous);
        p.setVerifier(c, verifier);
    }

    /// @notice Remove an entry for good. A live entry leaves its circuit held shut; an exit circuit's live entry
    ///         cannot be removed, only suspended or replaced through `activate`. The second proof's live entry is
    ///         removed by the governor only, under the same delay rules as an activation, since its removal relaxes
    ///         a check: the pool's slot empties, any suspension of it ends, and no second proof is required. The
    ///         compliance key proof's live entry cannot be removed either, only replaced through `activate`, and a
    ///         standby of it is removed by the governor only.
    function remove(address verifier) external onlyGuardianOrGovernor {
        Entry storage e = entries[verifier];
        if (e.status != Status.Active) revert NotActive(verifier);
        uint8 c = e.circuitId;
        bool wasLive = liveVerifier[c] == verifier;
        if (wasLive && isExitCircuit(c))
            revert ExitVerifierProtected(c, verifier);
        if (c == CIRCUIT_COMPLIANCE_KEY) {
            if (wasLive) revert KeyProofVerifierProtected(verifier);
            if (msg.sender != governor) revert NotGovernor(msg.sender);
        }
        if (wasLive && c == CIRCUIT_DUAL_PROOF) {
            if (msg.sender != governor) revert NotGovernor(msg.sender);
            _requireGovernorDelay();
        }
        e.status = Status.Removed;
        emit VerifierRemoved(verifier, c, wasLive, msg.sender);
        if (wasLive) {
            IVerifierSlots p = _boundPool();
            liveVerifier[c] = address(0);
            suspendedUntil[c] = 0;
            p.setVerifier(c, heldShutVerifier);
        }
    }

    /// @notice Register `controller` as a settlement module on the pool, verified by `moduleVerifier` with the given
    ///         layout and timestamp rule. `validStatement` must have the layout's length, and the verifier must pass
    ///         the same preflight as a circuit verifier.
    function registerSettlementModule(
        address controller,
        address moduleVerifier,
        uint8 nullifierCount,
        uint8 outputCount,
        uint8 extraCount,
        uint32 maxPast,
        uint32 maxFuture,
        bytes calldata validProof,
        bytes32[] calldata validStatement
    ) external onlyGovernor {
        _requireGovernorDelay();
        IVerifierSlots p = _boundPool();
        if (extraCount == PAIR_MODULE) revert PairModuleNeedsPairPreflight();
        _requireModuleStatement(
            moduleVerifier,
            moduleStatementLength(nullifierCount, outputCount, extraCount),
            validProof,
            validStatement
        );
        _claimModuleVerifier(controller, moduleVerifier);
        emit SettlementModuleRegistered(controller, moduleVerifier);
        p.registerSettlementModule(
            controller,
            moduleVerifier,
            nullifierCount,
            outputCount,
            extraCount,
            maxPast,
            maxFuture
        );
    }

    /// @notice Point a registered module at a new verifier, which must pass the preflight on the module's layout.
    function replaceSettlementModuleVerifier(
        address controller,
        address newVerifier,
        bytes calldata validProof,
        bytes32[] calldata validStatement
    ) external onlyGovernor {
        _requireGovernorDelay();
        IVerifierSlots p = _boundPool();
        SettlementModuleView memory m = p.settlementModule(controller);
        if (m.extraCount == PAIR_MODULE) revert PairModuleNeedsPairPreflight();
        _requireModuleStatement(
            newVerifier,
            moduleStatementLength(
                m.nullifierCount,
                m.outputCount,
                m.extraCount
            ),
            validProof,
            validStatement
        );
        _claimModuleVerifier(controller, newVerifier);
        if (m.verifier != newVerifier) delete settlementModuleOf[m.verifier];
        emit SettlementModuleVerifierReplaced(controller, newVerifier);
        p.setModuleVerifier(controller, newVerifier);
    }

    /// @notice Register `controller` as a pair module on the pool: it settles two proofs of the side statement at a
    ///         time through the pool's pair entry, both under `pairVerifier`. `a` and `b` are the two sides of one
    ///         swap, and `other` a side of another swap whose want leg is not `a`'s give leg. Each must pass the
    ///         preflight of a circuit verifier on its own; then the pool's pair check must accept (`a`, `b`), refuse
    ///         `a` standing for both sides, and refuse (`a`, `other`) for its legs. The pool then refuses this
    ///         verifier's address and code for good in `settle` and in every circuit slot, so a one-proof module whose
    ///         verifier has the same code stops settling: check the code hashes of the registered modules first. A
    ///         verifier with the code of any circuit entry here, live, standby or retired, is refused. Deploy every
    ///         verifier as its own code: two behind one proxy or clone bytecode count as one verifier.
    function registerPairModule(
        address controller,
        address pairVerifier,
        uint32 maxPast,
        uint32 maxFuture,
        IDarkPoolPairSettlement.Side calldata a,
        IDarkPoolPairSettlement.Side calldata b,
        IDarkPoolPairSettlement.Side calldata other
    ) external onlyGovernor {
        _requireGovernorDelay();
        IVerifierSlots p = _boundPool();
        _pairPreflight(p, pairVerifier, a, b, other);
        _claimPairVerifier(controller, pairVerifier);
        emit SettlementModuleRegistered(controller, pairVerifier);
        p.registerSettlementModule(
            controller,
            pairVerifier,
            PAIR_NULLIFIERS,
            PAIR_OUTPUTS,
            PAIR_MODULE,
            maxPast,
            maxFuture
        );
    }

    /// @notice Point a registered pair module at a new verifier, which must pass the pair preflight.
    function replacePairModuleVerifier(
        address controller,
        address newVerifier,
        IDarkPoolPairSettlement.Side calldata a,
        IDarkPoolPairSettlement.Side calldata b,
        IDarkPoolPairSettlement.Side calldata other
    ) external onlyGovernor {
        _requireGovernorDelay();
        IVerifierSlots p = _boundPool();
        SettlementModuleView memory m = p.settlementModule(controller);
        if (m.extraCount != PAIR_MODULE) revert NotPairModule(controller);
        _pairPreflight(p, newVerifier, a, b, other);
        _claimPairVerifier(controller, newVerifier);
        if (m.verifier != newVerifier) delete settlementModuleOf[m.verifier];
        emit SettlementModuleVerifierReplaced(controller, newVerifier);
        p.setModuleVerifier(controller, newVerifier);
    }

    /// @notice Resume a module the guardian disabled; a re-enable is an addition, under the same floors.
    function enableSettlementModule(address controller) external onlyGovernor {
        _requireGovernorDelay();
        IVerifierSlots p = _boundPool();
        emit SettlementModuleEnabled(controller);
        p.enableModule(controller);
    }

    /// @notice Set the keystore the security council may fail the pool over to. An addition: it waits the delay
    ///         floors, and after the kernel freeze its announcement. The zero address withdraws the standby.
    /// @param refreshable Whether the council's refresh may replace it: true for a template the council keeps current,
    ///        false for a standby seeded at a root the governor chose, such as the last honest root of a forgery.
    function setStandbyKeystore(
        address keystore,
        bool refreshable
    ) external onlyGovernor {
        _requireGovernorDelay();
        if (keystore != address(0)) _requireCode(keystore);
        standbyKeystore = keystore;
        standbyRefreshable = refreshable && keystore != address(0);
        emit StandbyKeystoreSet(keystore);
    }

    /// @notice Replace a refreshable standby with a SeededKeystore this registry deploys: the standby's verifiers and
    ///         root window, continuing the pool's keystore from the root it holds now. The council's alone, with no
    ///         delay; it chooses no code and no root. Refused while a closure episode or a freeze runs and once a
    ///         cryptographic emergency is declared, when the keystore's newest roots may be forged: from then on only
    ///         the governor sets the standby.
    function refreshStandbyKeystore()
        external
        onlySecurityCouncil
        returns (address successor)
    {
        address standby = standbyKeystore;
        if (standby == address(0)) revert NoStandbyKeystore();
        if (!standbyRefreshable) revert StandbyKeystorePinned(standby);
        uint64 declaredAt = cryptographicEmergencySince;
        if (declaredAt != 0) revert StandbyRefreshAfterEmergency(declaredAt);
        successor = _reseeded(_boundPool(), standby);
        standbyKeystore = successor;
        emit StandbyKeystoreSet(successor);
    }

    /// @dev A SeededKeystore with `standby`'s verifiers and window, at the root the pool's keystore holds now. Refused
    ///      while a closure episode or a freeze runs, when that root may be a forged one; no failover runs outside an
    ///      episode, so the spend keystore is then the pool's own.
    function _reseeded(
        IVerifierSlots p,
        address standby
    ) private returns (address) {
        (, , , , , uint256 closureEndsAt, ) = p.exitState();
        if (block.timestamp < closureEndsAt)
            revert StandbyRefreshDuringClosure(closureEndsAt);
        (uint64 frozenUntil, , , ) = IPoolGuards(address(p)).freezeState();
        if (block.timestamp < frozenUntil)
            revert StandbyRefreshDuringFreeze(frozenUntil);
        (address base, , , ) = p.spendContext();
        Keystore template = Keystore(standby);
        return
            address(
                new SeededKeystore(
                    template.registerVerifier(),
                    template.rotateVerifier(),
                    template.rootWindow(),
                    Keystore(base),
                    Keystore(base).currentRoot()
                )
            );
    }

    /// @notice Switch the pool's spends to the standby keystore until the end of the closure episode this starts or
    ///         joins, inside the shared exit budget. The council's alone. Refused unless the standby is a
    ///         SeededKeystore continuing the pool's keystore; its seed may be of any age. Key mutations the keystore
    ///         landed after the seed are absent from the standby: for the rest of the episode a schedule, recovery,
    ///         cancel or recovery-key change since the seed is undone, so the council refreshes the standby as routine.
    function failoverKeystore() external onlySecurityCouncil {
        address standby = standbyKeystore;
        if (standby == address(0)) revert NoStandbyKeystore();
        IVerifierSlots p = _boundPool();
        _requireContinuingStandby(_poolKeystore(p), standby);
        p.failoverKeystore(standby);
        (, , , , , uint256 closureEndsAt, ) = p.exitState();
        failoverSuccessor = standby;
        failoverEpisodeEndsAt = uint64(closureEndsAt);
    }

    /// @notice After the pool's kernel freeze, make the standby keystore the pool's spend keystore for good, ending any
    ///         failover, and withdraw it as the standby. An addition: its calldata, which names the standby, is
    ///         announced POST_FREEZE_MIN_DELAY ahead. A refreshable standby is adopted at the root the pool's keystore
    ///         holds when this executes: the registry deploys a successor with its verifiers and window there, so
    ///         every key change and registration made during the notice stays; it takes only the standby's verifiers
    ///         and window, not its code, its predecessor or its seed. While a closure episode or a freeze runs that
    ///         adoption is refused, and the same call executes after it. The named contract itself is adopted, at its
    ///         own root and also during an episode or a freeze, when the governor pinned it, when it has served a
    ///         failover, and once a cryptographic emergency is declared. A refresh of the standby during the notice
    ///         makes this call revert until the new standby is announced.
    ///         Before the freeze the keystore changes only through an implementation upgrade. The one exception to
    ///         the shared 72 h exit budget after the freeze: the time from a keystore fault to the council's failover,
    ///         and the cooldowns between failover episodes until the adoption executes.
    function adoptStandbyKeystore(address keystore) external onlyGovernor {
        _requireGovernorDelay();
        address standby = standbyKeystore;
        if (keystore == address(0) || keystore != standby)
            revert NotStandbyKeystore(keystore, standby);
        IVerifierSlots p = _boundPool();
        // One that served a failover holds the key changes landed on it then, and the keystore it stood in for may be
        // the faulty one between two episodes too.
        if (
            standbyRefreshable &&
            standby != failoverSuccessor &&
            cryptographicEmergencySince == 0
        ) keystore = _reseeded(p, standby);
        standbyKeystore = address(0);
        standbyRefreshable = false;
        failoverSuccessor = address(0);
        failoverEpisodeEndsAt = 0;
        emit StandbyKeystoreSet(address(0));
        emit StandbyKeystoreAdopted(keystore);
        p.setVerifier(KEYSTORE_SLOT, keystore);
    }

    /// @notice Start the post-freeze notice of an addition. `operation` is keccak256 of the calldata the governor will
    ///         send this registry; it executes no earlier than POST_FREEZE_MIN_DELAY from now, once.
    function announce(bytes32 operation) external onlyGovernor {
        announcedAt[operation] = block.timestamp;
        emit AdditionAnnounced(
            operation,
            block.timestamp + POST_FREEZE_MIN_DELAY
        );
    }

    function _claimModuleVerifier(address controller, address v) private {
        address holder = settlementModuleOf[v];
        if (holder != address(0) && holder != controller)
            revert ModuleVerifierTaken(v, holder);
        if (entries[v].status != Status.None) revert AlreadyRegistered(v);
        settlementModuleOf[v] = controller;
    }

    function _claimPairVerifier(address controller, address v) private {
        if (entryCode[v.codehash]) revert AlreadyRegistered(v);
        _claimModuleVerifier(controller, v);
    }

    function _requireModuleStatement(
        address moduleVerifier,
        uint256 expected,
        bytes calldata validProof,
        bytes32[] calldata validStatement
    ) private view {
        if (moduleVerifier == heldShutVerifier)
            revert HeldShutVerifierNotRegistrable();
        _requireCode(moduleVerifier);
        if (validStatement.length != expected)
            revert ModuleStatementLengthMismatch(
                validStatement.length,
                expected
            );
        _preflight(moduleVerifier, validProof, validStatement);
    }

    /// @dev A lone side proof verifies on the verifier itself, so the verifier's own answers cannot show that its
    ///      proofs are safe to accept; the pool's pair check must. Every refusal is matched by its error, so a call
    ///      that fails for any other reason, out of gas included, never counts as the refusal looked for.
    function _pairPreflight(
        IVerifierSlots p,
        address v,
        IDarkPoolPairSettlement.Side calldata a,
        IDarkPoolPairSettlement.Side calldata b,
        IDarkPoolPairSettlement.Side calldata other
    ) private view {
        _requireModuleStatement(v, PAIR_SIDE_WORDS, a.proof, a.publicInputs);
        _requireModuleStatement(v, PAIR_SIDE_WORDS, b.proof, b.publicInputs);
        _requireModuleStatement(
            v,
            PAIR_SIDE_WORDS,
            other.proof,
            other.publicInputs
        );
        bytes4 refusal = _pairRefusal(p, v, a, b);
        if (refusal != 0) revert PairPreflightRejectedValid(v, refusal);
        refusal = _pairRefusal(p, v, a, a);
        if (refusal != IVerifierSlots.PairNullifierRepeated.selector)
            revert PairPreflightAcceptedLoneSide(v, refusal);
        refusal = _pairRefusal(p, v, a, other);
        if (refusal != IVerifierSlots.PairLegMismatch.selector)
            revert PairPreflightAcceptedUnequalLegs(v, refusal);
    }

    /// @dev Zero when the pool's pair check takes (`x`, `y`) under `v`; otherwise the selector it reverted with, or
    ///      all ones for a revert that carries none.
    function _pairRefusal(
        IVerifierSlots p,
        address v,
        IDarkPoolPairSettlement.Side calldata x,
        IDarkPoolPairSettlement.Side calldata y
    ) private view returns (bytes4) {
        try p.checkPair(v, x, y) {
            return 0;
        } catch (bytes memory reason) {
            return reason.length < 4 ? bytes4(0xffffffff) : bytes4(reason);
        }
    }

    /// @notice Hold an exit circuit shut while its live verifier is replaced, until the end of the pool's closure
    ///         episode this starts or joins. The pool refuses during its cooldown, and so does this call. Each verifier
    ///         can be suspended once, by the security council only. A suspension of the second proof holds only
    ///         outflow above the instant budget.
    function suspend(address verifier) external onlySecurityCouncil {
        Entry storage e = entries[verifier];
        if (e.status != Status.Active) revert NotActive(verifier);
        uint8 c = e.circuitId;
        if (!poolSuspendable(c)) revert NotExitCircuit(c);
        if (liveVerifier[c] != verifier) revert NotLive(verifier);
        if (suspensionUsed[verifier]) revert SuspensionAlreadyUsed(verifier);
        IVerifierSlots p = _boundPool();
        suspensionUsed[verifier] = true;
        p.setVerifier(c, address(0));
        (, , , , , uint256 until, ) = p.exitState();
        if (
            until <= block.timestamp ||
            until > block.timestamp + EXIT_SUSPENSION
        ) revert SuspensionOutOfBounds(c, until);
        suspendedUntil[c] = uint64(until);
        emit VerifierSuspended(c, verifier, uint64(until), msg.sender);
    }

    /// @notice Clear a suspension: the governor or the security council at any time, which reopens the circuit
    ///         early, and anyone once it has ended, when the pool has already reopened the circuit by itself.
    /// @dev The pool reads a zero write as a suspension. A suspended circuit's live verifier is never zero (`suspend`
    ///      needs it live, `remove` refuses an exit circuit's live entry and clears the suspension of the second
    ///      proof's), so this write only reopens.
    function liftSuspension(uint256 circuitId) external {
        if (circuitId >= CIRCUIT_COUNT) revert UnknownCircuitId(circuitId);
        uint64 until = suspendedUntil[circuitId];
        if (until == 0) revert NotSuspended(circuitId);
        if (
            msg.sender != governor &&
            msg.sender != securityCouncil &&
            block.timestamp < until
        ) revert SuspensionRunning(circuitId, until);
        address live = liveVerifier[circuitId];
        suspendedUntil[circuitId] = 0;
        emit SuspensionLifted(uint8(circuitId), live, msg.sender);
        _boundPool().setVerifier(circuitId, live);
    }

    /// @notice Hand the instant powers to a new guardian; refused once launch control is burned.
    function setGuardian(address guardian_) external onlyGovernor {
        if (launchControlBurned) revert LaunchControlIsBurned();
        if (guardian_ == address(0)) revert ZeroAddress();
        if (guardian_ == securityCouncil) revert CouncilNotSeparate(guardian_);
        IVerifierSlots p = pool;
        if (address(p) != address(0) && p.hasRole(HARD_PAUSER_ROLE, guardian_))
            revert GuardianIsHardPauser(guardian_);
        emit GuardianChanged(guardian, guardian_);
        guardian = guardian_;
    }

    /// @notice Hand the exit-closing switches to a new security council, never the guardian or the governor. The
    ///         old council must no longer hold the pool's HARD_PAUSER_ROLE, and the pool grants that role to the
    ///         council alone, so one governance batch revokes it from the old council, calls this, then grants it to
    ///         the new one, and no other account holds the hard pause at any step.
    function setSecurityCouncil(address council) external onlyGovernor {
        if (council == address(0)) revert ZeroAddress();
        if (council == guardian || council == governor)
            revert CouncilNotSeparate(council);
        address previous = securityCouncil;
        if (_boundPool().hasRole(HARD_PAUSER_ROLE, previous))
            revert CouncilStillHardPauser(previous);
        emit SecurityCouncilChanged(previous, council);
        securityCouncil = council;
    }

    /// @notice End the guardian's instant powers and every emergency declaration for good. After this the governor
    ///         alone removes and replaces, through its delay; the council's bounded suspension stays.
    function burnLaunchControl() external onlyGuardianOrGovernor {
        if (launchControlBurned) revert LaunchControlIsBurned();
        launchControlBurned = true;
        emit GuardianChanged(guardian, address(0));
        guardian = address(0);
        emit LaunchControlBurned(msg.sender);
    }

    /// @notice Record that a proof system may be broken. The break-glass exit reads this; it is never withdrawn, and
    ///         nobody may declare once launch control is burned.
    function declareCryptographicEmergency() external onlyGuardianOrGovernor {
        if (launchControlBurned) revert LaunchControlIsBurned();
        uint64 since = cryptographicEmergencySince;
        if (since != 0) revert EmergencyAlreadyDeclared(since);
        cryptographicEmergencySince = uint64(block.timestamp);
        emit CryptographicEmergencyDeclared(msg.sender);
    }

    /// @notice Check `proof` for `statement` against an active entry, with the pool's canonical-field rule.
    function verify(
        address verifierId,
        bytes32[] calldata statement,
        bytes calldata proof
    ) external view returns (bool) {
        if (entries[verifierId].status != Status.Active)
            revert NotActive(verifierId);
        _requireCanonical(statement);
        return IProofVerifier(verifierId).verify(proof, statement);
    }

    /// @notice The registry's record of `verifier`; status None if never registered.
    function entry(address verifier) external view returns (Entry memory) {
        return entries[verifier];
    }

    /// @notice The public-input count DarkPool requires of `circuitId`.
    function statementLength(uint256 circuitId) public pure returns (uint256) {
        if (!poolIsCircuit(circuitId)) revert UnknownCircuitId(circuitId);
        return poolStatementLength(circuitId);
    }

    /// @notice How far before the block a proof of `circuitId` may be timed, in seconds; 0 when only the keystore's
    ///         window applies. A circuit with a window also refuses a proof timed after the block.
    function proofWindow(uint256 circuitId) external pure returns (uint256) {
        if (!poolIsCircuit(circuitId)) revert UnknownCircuitId(circuitId);
        return poolProofWindow(circuitId);
    }

    function isExitCircuit(uint256 circuitId) public pure returns (bool) {
        return poolExitCircuit(circuitId);
    }

    function _record(Registration memory r) private {
        entries[r.verifier] = Entry({
            status: Status.Active,
            circuitId: r.circuitId,
            statementVersion: r.statementVersion,
            proofSystem: r.proofSystem,
            keyHash: r.keyHash,
            kindMask: r.kindMask
        });
        entryCode[r.verifier.codehash] = true;
        emit VerifierRegistered(
            r.verifier,
            r.circuitId,
            r.proofSystem,
            r.keyHash,
            r.statementVersion,
            r.kindMask
        );
    }

    /// @dev For a rule id, `verifier` may go live at `circuitId`: the rule withdraw only if it opens every kind the
    ///      live one opens, any other rule id only for kinds the live rule withdraw opens. A plain id passes.
    function _requireKindsOpenable(
        uint8 circuitId,
        address verifier
    ) private view {
        if (circuitId & RULE_BIT == 0) return;
        uint256 mask = entries[verifier].kindMask;
        address exit = liveVerifier[CIRCUIT_RULE_WITHDRAW];
        if (circuitId == CIRCUIT_RULE_WITHDRAW) {
            if (exit == address(0) || exit == verifier) return;
            uint256 liveMask = entries[exit].kindMask;
            if (liveMask & ~mask != 0) revert RuleExitNarrows(liveMask, mask);
            return;
        }
        if (exit == address(0)) revert RuleExitNotLive(circuitId);
        uint256 exitMask = entries[exit].kindMask;
        if (mask & ~exitMask != 0)
            revert KindsNotOpenable(circuitId, mask, exitMask);
    }

    function _requireRegistrable(Registration memory r) private view {
        if (!poolIsCircuit(r.circuitId)) revert UnknownCircuitId(r.circuitId);
        if (r.verifier == address(0)) revert ZeroAddress();
        if (r.verifier == heldShutVerifier)
            revert HeldShutVerifierNotRegistrable();
        _requireCode(r.verifier);
        if (r.proofSystem == bytes32(0) || r.keyHash == bytes32(0))
            revert InvalidMetadata(r.verifier);
        if (r.statementVersion != POOL_STATEMENT_VERSION)
            revert StatementVersionMismatch(r.statementVersion);
        if (
            r.circuitId & RULE_BIT == 0
                ? r.kindMask != 0
                : r.kindMask == 0 || r.kindMask & 1 != 0
        ) revert InvalidKindMask(r.circuitId, r.kindMask);
        if (entries[r.verifier].status != Status.None)
            revert AlreadyRegistered(r.verifier);
        address module = settlementModuleOf[r.verifier];
        if (module != address(0))
            revert ModuleVerifierTaken(r.verifier, module);
    }

    /// @dev Two tampered copies, derived here so a vacuous invalid case (say, a blob of the wrong length that every
    ///      verifier refuses) cannot stand in: one changes only the statement, one changes only the proof.
    function _preflight(
        address v,
        bytes calldata proof,
        bytes32[] calldata statement
    ) private view {
        if (statement.length == 0 || proof.length < 32)
            revert PreflightInputTooShort();
        _requireCanonical(statement);
        bytes memory validProof = proof;
        bytes32[] memory validStatement = statement;
        if (!_accepts(v, validProof, validStatement))
            revert PreflightRejectedValid(v);

        bytes32 word0 = validStatement[0];
        validStatement[0] = bytes32(addmod(uint256(word0), 1, FR));
        if (_accepts(v, validProof, validStatement))
            revert PreflightAcceptedTamperedStatement(v);
        validStatement[0] = word0;

        validProof[31] ^= 0x01;
        if (_accepts(v, validProof, validStatement))
            revert PreflightAcceptedTamperedProof(v);
    }

    /// @dev A revert counts as a rejection unless the call ran out of gas: an executor that under-funds the call
    ///      must not turn "accepts a tampered proof" into a caught revert. The check sees only the verifier's own
    ///      frame: a verifier that answers an out-of-gas inside a nested call (a precompile, an adapter) with a
    ///      revert or with false reads as a rejection, so the executor must fund the registration fully. The
    ///      generated verifiers answer false, and give each curve precompile exactly its EIP-2537 price: on a chain
    ///      that prices one higher they refuse every proof.
    function _accepts(
        address v,
        bytes memory proof,
        bytes32[] memory statement
    ) private view returns (bool) {
        uint256 gasBefore = gasleft();
        try IProofVerifier(v).verify(proof, statement) returns (bool ok) {
            return ok;
        } catch {
            if (gasleft() <= gasBefore / 64) revert PreflightOutOfGas(v);
            return false;
        }
    }

    function _requireCanonical(bytes32[] calldata statement) private pure {
        for (uint256 i; i < statement.length; ++i) {
            if (uint256(statement[i]) >= FR) revert NonCanonicalField();
        }
    }

    function _requireGovernorDelay() private {
        _requireGovernorDelay(CIRCUIT_COUNT);
    }

    /// @dev The governor's delay must be at least minGovernorDelay. Once the bound pool's kernel is frozen, this call's
    ///      own calldata must also have been announced at least POST_FREEZE_MIN_DELAY ago; the announcement is used up.
    ///      The clock is this contract's, because a timelock checks its delay only when an operation is scheduled.
    ///      `circuitId` is the circuit of the entry the call adds or makes live, CIRCUIT_COUNT for any other call: the
    ///      compliance key proof's slot takes neither once the kernel is frozen, announced or not.
    function _requireGovernorDelay(uint256 circuitId) private {
        uint256 floor = minGovernorDelay;
        if (floor != 0) {
            uint256 delay = IGovernorDelay(governor).getMinDelay();
            if (delay < floor) revert GovernorDelayTooShort(delay, floor);
        }
        IVerifierSlots p = pool;
        if (address(p) == address(0)) return;
        (, , , , bool frozen, , ) = p.exitState();
        if (!frozen) return;
        if (circuitId == CIRCUIT_COMPLIANCE_KEY) revert KeyProofSlotFrozen();
        bytes32 operation = keccak256(msg.data);
        uint256 at = announcedAt[operation];
        if (at == 0) revert AdditionNotAnnounced(operation);
        uint256 readyAt = at + POST_FREEZE_MIN_DELAY;
        if (block.timestamp < readyAt)
            revert AdditionNotReady(operation, readyAt);
        delete announcedAt[operation];
    }

    /// @dev The keystore the pool's spends read outside a failover. While a failover this registry made holds the
    ///      running episode, the pool reports that successor instead, so its predecessor answers.
    function _poolKeystore(
        IVerifierSlots p
    ) private view returns (address keystore) {
        (keystore, , , ) = p.spendContext();
        (, , , , , uint256 closureEndsAt, ) = p.exitState();
        if (
            block.timestamp < closureEndsAt &&
            closureEndsAt == failoverEpisodeEndsAt &&
            keystore == failoverSuccessor &&
            keystore != address(0)
        ) keystore = address(SeededKeystore(keystore).predecessor());
    }

    function _requireContinuingStandby(
        address poolKeystore,
        address standby
    ) private view {
        Keystore predecessor;
        try SeededKeystore(standby).predecessor() returns (Keystore k) {
            predecessor = k;
        } catch {
            revert StandbyKeystoreNotSeeded(standby);
        }
        if (address(predecessor) != poolKeystore)
            revert StandbyKeystoreSeededElsewhere(
                standby,
                address(predecessor),
                poolKeystore
            );
    }

    function _boundPool() private view returns (IVerifierSlots p) {
        p = pool;
        if (address(p) == address(0)) revert PoolNotBound();
    }

    function _slotValue(uint256 circuitId) private view returns (address) {
        address live = liveVerifier[circuitId];
        return live == address(0) ? heldShutVerifier : live;
    }

    function _requireCode(address account) private view {
        if (account.code.length == 0) revert NoCode(account);
    }
}
