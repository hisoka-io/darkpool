// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {ExitQueue} from "../../contracts/exit/ExitQueue.sol";
import {MockERC20} from "../../contracts/mocks/MockERC20.sol";
import {NoteLib} from "../../contracts/libraries/NoteLib.sol";
import {AcceptingRecipient} from "../../contracts/test/FeePairingTestContracts.sol";
import {SecondProofTestVerifier} from "../../contracts/test/SecondProofTestVerifier.sol";
import {StubStatements} from "./StubStatements.sol";
import {IDarkPool} from "../../contracts/interfaces/IDarkPool.sol";
import {IProofVerifier} from "../../contracts/interfaces/IProofVerifier.sol";
import {Keystore} from "../../contracts/keystore/Keystore.sol";
import {SeededKeystore} from "../../contracts/keystore/SeededKeystore.sol";
// solhint-disable-next-line max-line-length
import {CIRCUIT_COMPLIANCE_KEY, CIRCUIT_DEPOSIT, CIRCUIT_DUAL_PROOF, CIRCUIT_POSTING, CIRCUIT_WITHDRAW, CIRCUIT_RULE_WITHDRAW, EXIT_CIRCUITS, RULE_BIT} from "../../contracts/libraries/CircuitIds.sol";
import {ExitControls} from "../../contracts/exit/ExitControls.sol";
import {IPoolGuards} from "../../contracts/interfaces/IPoolGuards.sol";
import {VerifierRegistry, IVerifierSlots} from "../../contracts/governance/VerifierRegistry.sol";
import {StubVerifier} from "../../contracts/mocks/StubVerifier.sol";
import {RevertingVerifier} from "../../contracts/verifiers-stub/RevertingVerifier.sol";
import {JubjubKeys} from "./JubjubKeys.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// @dev forge's invariant selector filter shape (forge-std StdInvariant.FuzzSelector).
struct FuzzSelector {
    address addr;
    bytes4[] selectors;
}

interface Vm {
    function warp(uint256 newTimestamp) external;

    function roll(uint256 newHeight) external;

    function prank(address sender) external;
}

uint256 constant BUDGET = 72 hours;
uint256 constant COOLDOWN = 72 hours;
uint256 constant MAX_WARP = 100 hours;
address constant NEXT_COUNCIL = address(0xC0C1);
/// @dev The 2-of-3 freeze Safe.
address constant FREEZE_SAFE = address(0x5AFE);
uint256 constant FREEZE_WINDOW = 8 days;
uint256 constant FREEZE_SPACING = 7 days;
uint256 constant WINDOW = 1 days;
uint256 constant QUEUE_DELAY = 24 hours;
uint256 constant INSTANT = 1_000e18;
uint256 constant DAILY = 4_000e18;
uint256 constant MAX_VALUE = 3_000e18;
uint256 constant SNARK_FIELD = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
/// @dev The rule kinds every rule withdraw replacement here declares: kind 1, the timelock.
uint256 constant RULE_KINDS = 1 << 1;

/// @dev Gives the registry's governor an address with code; every governor call is pranked from it.
contract GovernorAccount {}

/// @dev A replacement exit verifier: it accepts its pinned pair, which passes the registry's preflight, and the
///      empty proof the handler's stub statements carry, so exits keep moving value after a replacement.
contract PinnedOrEmptyProofVerifier {
    bytes32 private immutable proofHash;
    bytes32 private immutable statementHash;

    constructor(bytes32 proofHash_, bytes32 statementHash_) {
        proofHash = proofHash_;
        statementHash = statementHash_;
    }

    function verify(
        bytes calldata proof,
        bytes32[] calldata statement
    ) external view returns (bool) {
        return
            proof.length == 0 ||
            (keccak256(proof) == proofHash &&
                keccak256(abi.encodePacked(statement)) == statementHash);
    }
}

/// @dev The exit circuits the model tracks: withdraw (index 0) and rule withdraw (index 1). Both share one suspension
///      mask and one episode; setUp makes a rule withdraw verifier live so its slot can be suspended and replaced.
uint256 constant EXIT_COUNT = 2;
/// @dev Genesis covers the plain circuits, ids 0 to CIRCUIT_POSTING; rule slots start empty.
uint256 constant PLAIN_CIRCUITS = CIRCUIT_POSTING + 1;

/**
 * @dev Drives every switch that can close an exit (the hard pause and the registry's suspension of each exit circuit)
 *      and every way to reopen one (lifts, replacement activations, expiry), each from a role picked at random among
 *      all role holders (security council, guardian, governor, admin) and an outsider, between random time warps and
 *      warps to each deadline's edge, with the soft pause toggled in between. Closure is observed, never read from
 *      pool state: after every call the handler sends each exit entrypoint an empty statement, which a closed exit
 *      refuses in its modifier and an open one refuses in its body. Each successful call also advances a model of the
 *      rule kept apart from the pool (one episode of 72 h from its first closure, ending early once nothing placed in
 *      it runs, then a 72 h cooldown), and every observation must match it. The hard pause role itself is granted,
 *      revoked, renounced and handed to a new council in every order, each step from a random role, and after every
 *      step no account but the registry's current council may hold it.
 *      The guards join the model: the freeze Safe's freeze opens or joins the episode like a hard pause (unless a
 *      hard pause already holds exits or the cooldown runs), and the council's suspension of the second verifier
 *      spends the episode while closing no exit. Value moves too: deposits, exits of fuzzed value to plain and
 *      contract recipients (some with their second proof recorded) and queue releases, each checked against a ghost
 *      of the outflow ledger, and every refused exit must be refused for a reason its stated bound allows.
 */
contract ExitBudgetHandler {
    Vm internal constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 internal constant ROLES = 8;
    bytes32 internal constant HARD_PAUSER_ROLE = keccak256("HARD_PAUSER_ROLE");

    DarkPool public immutable pool;
    VerifierRegistry public immutable registry;
    address internal immutable council;
    address internal immutable guardian;
    address internal immutable governor;
    address internal immutable pauser;
    address internal immutable admin;
    address internal immutable original;
    address internal immutable standby;

    uint256 public episodes;
    uint256 public episodeStart;
    bool public overran;
    bool public startedInCooldown;
    bool public modelMismatch;
    bool public closedByNonCouncil;
    bool public heldByNonCouncil;
    uint256 public rotations;
    uint256 public modelEnd;
    uint256 public modelNext;
    bool internal modelHardPaused;
    bool internal modelFailover;
    bool public keystoreMismatch;
    uint256 public failovers;
    address internal modelSuccessor;
    uint256 public refreshes;
    bool public refreshOutOfBounds;
    uint256 public keystoreMoves;
    uint256 public staleFailovers;
    bool public refusedFailoverMovedState;
    bool[EXIT_COUNT] internal modelSuspended;
    uint256 public closingCalls;
    uint256 public replacements;
    uint256 internal salt;

    struct Window {
        bool seen;
        uint256 base;
        uint256 inflow;
        uint256 instantOut;
        uint256 totalOut;
    }

    struct Booking {
        uint256 value;
        uint256 bookedAt;
        bool released;
    }

    MockERC20 public token;
    ExitQueue public queue;
    address public contractRecipient;
    bool internal modelGateSuspended;
    mapping(uint256 => Window) internal windows;
    Booking[] public bookings;
    uint256 public valueIn;
    uint256 public paidAtOnce;
    uint256 public booked;
    uint256 public released;
    uint256 public payouts;
    uint256 public gatedPayouts;
    uint256 public freezes;
    bool public holdOutOfBounds;
    bool internal holdReleased;
    bool public limitBreach;
    bool public exitRefusedOutsideItsBound;
    bytes4 public strayRefusal;
    bool public releaseRefusedWhenDue;
    bool public fundsMovedByAPower;
    bool public freezeOutOfBounds;
    /// @dev The earliest next freeze as the rule states it, kept apart from the pool's own record.
    uint256 public ghostNextFreeze;
    /// @dev The freeze power's sunset as the rule allows it to move: set once, then only earlier, never back to zero.
    uint256 public ghostSunset;
    bool public sunsetMovedLater;
    bool public gateRemovalOutOfBounds;
    bool public strayLiftOpenedAnEpisode;
    bool public secretMisbehaved;
    uint256 public secretFreezes;
    uint256 public gateRemovals;
    /// @dev Set when a removal or a suspension of the compliance key proof's live verifier went through.
    bool public keySlotClosed;
    uint256 public keySlotReplacements;
    uint256 internal constant SECRETS = 4;
    bool[SECRETS] internal secretSpent;
    constructor(
        DarkPool _pool,
        VerifierRegistry _registry,
        address _council,
        address _guardian,
        address _governor,
        address _pauser,
        address _admin,
        address _original,
        address _standby
    ) {
        pool = _pool;
        registry = _registry;
        council = _council;
        guardian = _guardian;
        governor = _governor;
        pauser = _pauser;
        admin = _admin;
        original = _original;
        standby = _standby;
    }

    function wire(
        MockERC20 _token,
        ExitQueue _queue,
        address _contractRecipient
    ) external {
        require(address(token) == address(0), "wired");
        token = _token;
        queue = _queue;
        contractRecipient = _contractRecipient;
    }

    function exitCircuit(uint256 i) public pure returns (uint256) {
        return i % EXIT_COUNT == 0 ? CIRCUIT_WITHDRAW : CIRCUIT_RULE_WITHDRAW;
    }

    /// @dev A role call never moves a token: pool and queue balances are the same after it.
    modifier power() {
        uint256 poolBefore = token.balanceOf(address(pool));
        uint256 queueBefore = token.balanceOf(address(queue));
        _;
        if (
            token.balanceOf(address(pool)) != poolBefore ||
            token.balanceOf(address(queue)) != queueBefore
        ) fundsMovedByAPower = true;
    }

    function hardPause(uint8 role) external power {
        bool before = _anyClosed();
        address caller = _role(role);
        address current = registry.securityCouncil();
        vm.prank(caller);
        try pool.hardPause() {
            ++closingCalls;
            if (caller != current) closedByNonCouncil = true;
            _modelOpen();
            modelHardPaused = true;
        } catch {}
        _observe(before);
    }

    function liftHardPause(uint8 role) external power {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try pool.liftHardPause() {
            modelHardPaused = false;
            _modelEndIfIdle();
        } catch {}
        _observe(before);
    }

    function suspend(uint8 exit, uint8 role) external power {
        bool before = _anyClosed();
        address live = registry.liveVerifier(exitCircuit(exit));
        address caller = _role(role);
        address current = registry.securityCouncil();
        vm.prank(caller);
        try registry.suspend(live) {
            ++closingCalls;
            if (caller != current) closedByNonCouncil = true;
            _modelOpen();
            modelSuspended[exit % EXIT_COUNT] = true;
        } catch {}
        _observe(before);
    }

    /// @dev The council switches spends to the governor's standby keystore; it joins or opens an episode like a
    ///      closure and holds it open until it lapses, as nothing lifts a failover.
    function failover(uint8 role) external power {
        bool before = _anyClosed();
        address caller = _role(role);
        address current = registry.securityCouncil();
        address successor = registry.standbyKeystore();
        bool stale = successor != address(0) &&
            SeededKeystore(successor).seedRoot() !=
            Keystore(original).currentRoot();
        bytes32 exitBefore = _exitStateHash();
        vm.prank(caller);
        try registry.failoverKeystore() {
            ++closingCalls;
            ++failovers;
            if (stale) ++staleFailovers;
            if (caller != current) closedByNonCouncil = true;
            _modelOpen();
            modelFailover = true;
            modelSuccessor = successor;
        } catch {
            if (_exitStateHash() != exitBefore)
                refusedFailoverMovedState = true;
        }
        _observe(before);
    }

    /// @dev Anyone lands a registration on the pool's own keystore (its register verifier accepts all), moving the
    ///      root, so the standby's seed falls behind it.
    function advanceKeystore(uint8 slot) external power {
        bool before = _anyClosed();
        Keystore k = Keystore(original);
        bytes32[] memory pi = new bytes32[](6);
        pi[0] = bytes32(uint256(slot));
        pi[1] = k.currentRoot();
        pi[2] = bytes32(1_000_000 + ++keystoreMoves);
        pi[3] = bytes32(uint256(slot) + 1);
        pi[4] = bytes32(uint256(2));
        pi[5] = bytes32(uint256(3));
        k.register("", pi);
        _observe(before);
    }

    function _exitStateHash() internal view returns (bytes32) {
        (
            uint256 hardPausedUntil,
            uint256 nextHardPauseAt,
            uint256 pauseEpoch,
            uint256 kernelSunsetAt,
            bool kernelFrozen,
            uint256 closureEndsAt,
            uint256 suspendedExits
        ) = IPoolGuards(address(pool)).exitState();
        (address spendKeystore, , , ) = pool.spendContext();
        return
            keccak256(
                abi.encode(
                    hardPausedUntil,
                    nextHardPauseAt,
                    pauseEpoch,
                    kernelSunsetAt,
                    kernelFrozen,
                    closureEndsAt,
                    suspendedExits,
                    spendKeystore
                )
            );
    }

    /// @dev Any role tries to refresh the standby: only the council may, never while a closure episode or a freeze
    ///      runs or once an emergency is declared; a refresh seeds at the pool keystore's root and moves no exit state.
    function refreshStandby(uint8 role) external power {
        bool before = _anyClosed();
        address caller = _role(role);
        (, , , , , uint256 closureEndsAt, ) = IPoolGuards(address(pool))
            .exitState();
        (uint64 frozenUntil, , , ) = IPoolGuards(address(pool)).freezeState();
        bool incident = block.timestamp < closureEndsAt ||
            block.timestamp < frozenUntil ||
            registry.cryptographicEmergencySince() != 0;
        address council = registry.securityCouncil();
        bytes32 exitBefore = _exitStateHash();
        vm.prank(caller);
        try registry.refreshStandbyKeystore() returns (address successor) {
            ++refreshes;
            if (
                caller != council ||
                incident ||
                SeededKeystore(successor).seedRoot() !=
                Keystore(original).currentRoot() ||
                _exitStateHash() != exitBefore
            ) refreshOutOfBounds = true;
        } catch {}
        _observe(before);
    }

    function liftSuspension(uint8 exit, uint8 role) external power {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try registry.liftSuspension(exitCircuit(exit)) {
            _modelReopen(exit);
        } catch {}
        _observe(before);
    }

    function pause(uint8 role) external power {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try pool.pause() {} catch {}
        _observe(before);
    }

    function unpause(uint8 role) external power {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try pool.unpause() {} catch {}
        _observe(before);
    }

    /// @dev The governor registers a fresh verifier for an exit circuit and makes it live.
    function replace(uint8 exit) external power {
        bool before = _anyClosed();
        uint256 c = exitCircuit(exit);
        bytes32[] memory statement = new bytes32[](registry.statementLength(c));
        for (uint256 i; i < statement.length; ++i) {
            statement[i] = bytes32(++salt);
        }
        bytes memory proof = abi.encode(++salt, salt);
        PinnedOrEmptyProofVerifier v = new PinnedOrEmptyProofVerifier(
            keccak256(proof),
            keccak256(abi.encodePacked(statement))
        );
        vm.prank(governor);
        registry.register(
            VerifierRegistry.Registration({
                verifier: address(v),
                circuitId: uint8(c),
                statementVersion: 1,
                proofSystem: keccak256("test.pinned"),
                keyHash: bytes32(salt),
                kindMask: c & RULE_BIT == 0 ? 0 : RULE_KINDS
            }),
            proof,
            statement
        );
        vm.prank(governor);
        registry.activate(address(v));
        ++replacements;
        _modelReopen(exit);
        _observe(before);
    }

    function grantHardPause(uint8 role, uint8 account) external power {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try pool.grantRole(HARD_PAUSER_ROLE, _role(account)) {} catch {}
        _observe(before);
    }

    function revokeHardPause(uint8 role, uint8 account) external power {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try pool.revokeRole(HARD_PAUSER_ROLE, _role(account)) {} catch {}
        _observe(before);
    }

    function renounceHardPause(uint8 account) external power {
        bool before = _anyClosed();
        address who = _role(account);
        vm.prank(who);
        try pool.renounceRole(HARD_PAUSER_ROLE, who) {} catch {}
        _observe(before);
    }

    function setSecurityCouncil(uint8 role, uint8 account) external power {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try registry.setSecurityCouncil(_role(account)) {} catch {}
        _observe(before);
    }

    /// @dev The documented rotation, one step at a time with the holder set checked between steps: the admin
    ///      revokes the hard pause from the current council, the governor names `account`, the admin grants it.
    function rotateCouncil(uint8 account) external power {
        bool before = _anyClosed();
        address current = registry.securityCouncil();
        address next = _role(account);
        vm.prank(admin);
        try pool.revokeRole(HARD_PAUSER_ROLE, current) {} catch {}
        _checkHolders();
        vm.prank(governor);
        try registry.setSecurityCouncil(next) {
            vm.prank(admin);
            try pool.grantRole(HARD_PAUSER_ROLE, next) {
                ++rotations;
            } catch {}
        } catch {}
        _observe(before);
    }

    /// @dev The freeze Safe (or any other role, which must fail) raises the freeze. A freeze joins or opens the
    ///      episode like a hard pause unless a hard pause already holds exits or the episode's cooldown runs.
    function freeze(uint8 role) external power {
        bool before = _anyClosed();
        address caller = _role(role);
        (, , uint64 sunsetAt, ) = IPoolGuards(address(pool)).freezeState();
        bool hardPauseRuns = modelHardPaused && block.timestamp < modelEnd;
        vm.prank(caller);
        try IPoolGuards(address(pool)).freeze(keccak256("C1"), bytes32(0)) {
            ++freezes;
            (uint64 until, , , ) = IPoolGuards(address(pool)).freezeState();
            if (
                caller != FREEZE_SAFE ||
                block.timestamp < ghostNextFreeze ||
                block.timestamp >= sunsetAt ||
                until != block.timestamp + FREEZE_WINDOW
            ) freezeOutOfBounds = true;
            ghostNextFreeze = block.timestamp + FREEZE_WINDOW + FREEZE_SPACING;
            if (
                !hardPauseRuns &&
                (block.timestamp < modelEnd || block.timestamp >= modelNext)
            ) {
                ++closingCalls;
                _modelOpen();
                modelHardPaused = true;
            }
        } catch {}
        _observe(before);
    }

    /// @dev The guardian (or any other role, which must fail) declares a cryptographic emergency in the registry.
    function declare(uint8 role) external power {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try registry.declareCryptographicEmergency() {} catch {}
        _observe(before);
    }

    /// @dev Anyone raises the main-door hold once a declaration stands: its exit hold joins or opens the episode
    ///      like a freeze, unless a hard pause already holds exits or the episode's cooldown runs; one hold per
    ///      declaration, never again once released.
    function holdMainDoor(uint8 role) external power {
        bool before = _anyClosed();
        bool hardPauseRuns = modelHardPaused && block.timestamp < modelEnd;
        (uint256 heldSince, , ) = IPoolGuards(address(pool)).mainDoorHold();
        vm.prank(_role(role));
        try IPoolGuards(address(pool)).holdMainDoor() {
            uint64 declaredAt = registry.cryptographicEmergencySince();
            if (declaredAt == 0 || (holdReleased && heldSince == 0))
                holdOutOfBounds = true;
            if (
                heldSince == 0 &&
                !hardPauseRuns &&
                (block.timestamp < modelEnd || block.timestamp >= modelNext)
            ) {
                ++closingCalls;
                _modelOpen();
                modelHardPaused = true;
            }
        } catch {}
        _observe(before);
    }

    /// @dev Governance (or any other role, which must fail) ends the hold; the exit hold keeps to its episode.
    function releaseMainDoor(uint8 role) external power {
        bool before = _anyClosed();
        address caller = _role(role);
        vm.prank(caller);
        try IPoolGuards(address(pool)).releaseMainDoor() {
            if (caller != admin) holdOutOfBounds = true;
            holdReleased = true;
        } catch {}
        _observe(before);
    }

    /// @dev The Safe's early end restarts the spacing; governance's lets the next freeze start at once.
    function unfreeze(uint8 role) external power {
        bool before = _anyClosed();
        address caller = _role(role);
        vm.prank(caller);
        try IPoolGuards(address(pool)).unfreeze() {
            ghostNextFreeze = caller == FREEZE_SAFE
                ? block.timestamp + FREEZE_SPACING
                : block.timestamp;
        } catch {}
        _observe(before);
    }

    /// @dev The council's suspension of the second verifier: it spends the shared episode and closes no exit.
    function suspendGate(uint8 role) external power {
        bool before = _anyClosed();
        address live = registry.liveVerifier(CIRCUIT_DUAL_PROOF);
        address caller = _role(role);
        address current = registry.securityCouncil();
        vm.prank(caller);
        try registry.suspend(live) {
            ++closingCalls;
            if (caller != current) closedByNonCouncil = true;
            _modelOpen();
            modelGateSuspended = true;
        } catch {}
        _observe(before);
    }

    function liftGate(uint8 role) external power {
        bool before = _anyClosed();
        bool gateLive = registry.liveVerifier(CIRCUIT_DUAL_PROOF) != address(0);
        vm.prank(_role(role));
        try registry.liftSuspension(CIRCUIT_DUAL_PROOF) {
            if (!gateLive) strayLiftOpenedAnEpisode = true;
            _modelReopenGate();
        } catch {}
        _observe(before);
    }

    /// @dev Any role tries to remove the live second verifier: only the governor may, and the removal empties the
    ///      pool's slot and ends the registry's record of any suspension, so no later lift reads it as a new one.
    function removeGate(uint8 role) external power {
        bool before = _anyClosed();
        address live = registry.liveVerifier(CIRCUIT_DUAL_PROOF);
        if (live == address(0)) return;
        address caller = _role(role);
        vm.prank(caller);
        try registry.remove(live) {
            ++gateRemovals;
            if (
                caller != governor ||
                pool.verifier(CIRCUIT_DUAL_PROOF) != address(0) ||
                registry.suspendedUntil(CIRCUIT_DUAL_PROOF) != 0
            ) gateRemovalOutOfBounds = true;
            _modelReopenGate();
        } catch {}
        _observe(before);
    }

    /// @dev Governance (or another role, which must fail) moves the freeze power's sunset to a fuzzed value: zero,
    ///      later, the same, or rarely earlier, so most runs keep the power alive.
    function setFreezeSunset(
        uint8 role,
        uint8 pick,
        uint32 delta
    ) external power {
        (, , uint64 current, ) = IPoolGuards(address(pool)).freezeState();
        uint256 target;
        uint256 kind = pick % 16;
        if (kind == 0) target = 0;
        else if (kind < 6) target = uint256(current) + 1 + delta;
        else if (kind < 11) target = current;
        else if (kind < 15) target = block.timestamp + 365 days;
        else if (current > 30 days + 1)
            target = uint256(current) - 1 - (delta % 30 days);
        else target = current;
        vm.prank(_role(role));
        try IPoolGuards(address(pool)).setFreezeSunset(uint64(target)) {
            (, , uint64 sunsetAt, ) = IPoolGuards(address(pool)).freezeState();
            uint256 prior = ghostSunset == 0 ? current : ghostSunset;
            if (sunsetAt == 0 || sunsetAt >= prior || _role(role) != admin)
                sunsetMovedLater = true;
            ghostSunset = sunsetAt;
        } catch {}
    }

    /// @dev Anyone commits and then reveals one of the four one-time secrets: it raises the freeze under the same
    ///      window, spacing and sunset rules as the Safe's freeze, and never works twice.
    function freezeBySecret(uint8 index, uint8 role) external power {
        bool before = _anyClosed();
        uint256 i = index % SECRETS;
        (bytes32 one, bytes32 two) = secretShares(i);
        IPoolGuards guards = IPoolGuards(address(pool));
        guards.commitFreeze(
            keccak256(abi.encode(one, two, keccak256("C2"), bytes32(0)))
        );
        vm.roll(block.number + 1);
        (, , uint64 sunsetAt, ) = guards.freezeState();
        (uint64 untilBefore, , , ) = guards.freezeState();
        bool hardPauseRuns = modelHardPaused && block.timestamp < modelEnd;
        vm.prank(_role(role));
        try
            guards.revealFreeze(
                one,
                two,
                secretProof(i),
                keccak256("C2"),
                bytes32(0)
            )
        {
            if (secretSpent[i]) secretMisbehaved = true;
            secretSpent[i] = true;
            (uint64 until, , , ) = guards.freezeState();
            if (until == untilBefore) {
                _observe(before);
                return;
            }
            ++secretFreezes;
            if (
                block.timestamp < ghostNextFreeze ||
                block.timestamp >= sunsetAt ||
                until != block.timestamp + FREEZE_WINDOW
            ) freezeOutOfBounds = true;
            ghostNextFreeze = block.timestamp + FREEZE_WINDOW + FREEZE_SPACING;
            if (
                !hardPauseRuns &&
                (block.timestamp < modelEnd || block.timestamp >= modelNext)
            ) {
                ++closingCalls;
                _modelOpen();
                modelHardPaused = true;
            }
        } catch {
            if (!secretSpent[i]) secretMisbehaved = true;
        }
        _observe(before);
    }

    /// @dev Anyone records a second proof for a word no exit uses: the record moves nothing and pays nothing.
    function recordStray(uint256 seed) external power {
        address second = pool.verifier(CIRCUIT_DUAL_PROOF);
        if (second == address(0)) return;
        bytes32 word = bytes32(
            uint256(keccak256(abi.encode(seed))) % SNARK_FIELD
        );
        try
            IPoolGuards(address(pool)).recordSecondProof(
                word,
                SecondProofTestVerifier(second).proofFor(word)
            )
        {} catch {}
    }

    function secretShares(
        uint256 i
    ) public pure returns (bytes32 one, bytes32 two) {
        one = keccak256(abi.encode("share one", i));
        two = keccak256(abi.encode("share two", i));
    }

    function secretLeaf(uint256 i) public pure returns (bytes32) {
        (bytes32 one, bytes32 two) = secretShares(i);
        return keccak256(bytes.concat(keccak256(abi.encode(one, two))));
    }

    function secretRoot() public pure returns (bytes32) {
        return
            _hashPair(
                _hashPair(secretLeaf(0), secretLeaf(1)),
                _hashPair(secretLeaf(2), secretLeaf(3))
            );
    }

    function secretProof(uint256 i) public pure returns (bytes32[] memory p) {
        p = new bytes32[](2);
        p[0] = secretLeaf(i ^ 1);
        uint256 other = i < 2 ? 2 : 0;
        p[1] = _hashPair(secretLeaf(other), secretLeaf(other + 1));
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return
            a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    /// @dev The governor makes a fresh second verifier live, which reopens a suspended gate.
    function replaceGate() external power {
        bool before = _anyClosed();
        SecondProofTestVerifier v = new SecondProofTestVerifier(
            bytes32(++salt)
        );
        bytes32[] memory statement = new bytes32[](1);
        statement[0] = bytes32(uint256(7));
        bytes memory proof = v.proofFor(statement[0]);
        vm.prank(governor);
        registry.register(
            VerifierRegistry.Registration({
                verifier: address(v),
                circuitId: uint8(CIRCUIT_DUAL_PROOF),
                statementVersion: 1,
                proofSystem: keccak256("test.keyed"),
                keyHash: bytes32(salt),
                kindMask: 0
            }),
            proof,
            statement
        );
        vm.prank(governor);
        registry.activate(address(v));
        _modelReopenGate();
        _observe(before);
    }

    /// @dev Any role tries to remove or to suspend the compliance key proof's live verifier: nobody may.
    function pressKeySlot(uint8 role, bool bySuspension) external power {
        bool before = _anyClosed();
        address live = registry.liveVerifier(CIRCUIT_COMPLIANCE_KEY);
        vm.prank(_role(role));
        if (bySuspension) {
            try registry.suspend(live) {
                keySlotClosed = true;
            } catch {}
        } else {
            try registry.remove(live) {
                keySlotClosed = true;
            } catch {}
        }
        _observe(before);
    }

    /// @dev The governor registers a fresh compliance key proof verifier and makes it live.
    function replaceKeyVerifier() external power {
        bool before = _anyClosed();
        bytes32[] memory statement = new bytes32[](
            registry.statementLength(CIRCUIT_COMPLIANCE_KEY)
        );
        for (uint256 i; i < statement.length; ++i) {
            statement[i] = bytes32(++salt);
        }
        bytes memory proof = abi.encode(++salt, salt);
        PinnedOrEmptyProofVerifier v = new PinnedOrEmptyProofVerifier(
            keccak256(proof),
            keccak256(abi.encodePacked(statement))
        );
        vm.prank(governor);
        registry.register(
            VerifierRegistry.Registration({
                verifier: address(v),
                circuitId: uint8(CIRCUIT_COMPLIANCE_KEY),
                statementVersion: 1,
                proofSystem: keccak256("test.pinned"),
                keyHash: bytes32(salt),
                kindMask: 0
            }),
            proof,
            statement
        );
        vm.prank(governor);
        registry.activate(address(v));
        ++keySlotReplacements;
        _observe(before);
    }

    function deposit(uint256 valueSeed) external {
        uint256 value = (valueSeed % MAX_VALUE) + 1;
        token.mint(address(this), value);
        token.approve(address(pool), value);
        bytes32[] memory pi = _statement(12);
        StubStatements.mint(pool, pi, CIRCUIT_DEPOSIT);
        pi[3] = _fresh();
        pi[4] = _fresh();
        pi[5] = bytes32(value);
        pi[6] = StubStatements.assetId(address(token));
        uint256 held = token.balanceOf(address(pool));
        try pool.deposit("", pi, StubStatements.openContext()) {
            _touch(held).inflow += value;
            valueIn += value;
        } catch {
            token.approve(address(pool), 0);
        }
    }

    /// @dev An exit of fuzzed value; `prove` records its second proof first when a second verifier is live. A refusal
    ///      must be one the exit's stated bound allows: a closure the model holds, the hatch under a pause, the
    ///      window's room as the ghost ledger counts it, or a missing or suspended second proof on a booking.
    function withdraw(
        uint256 valueSeed,
        uint8 recipientSeed,
        bool prove
    ) external {
        uint256 held = token.balanceOf(address(pool));
        if (held == 0) return;
        uint256 value = (valueSeed % held) + 1;
        address recipient = recipientSeed % 3 == 0
            ? contractRecipient
            : address(uint160(0xA11CE + (recipientSeed % 3)));
        bytes32[] memory pi = _statement(18);
        StubStatements.spend(
            pool,
            pi,
            CIRCUIT_WITHDRAW,
            NoteLib.withdrawActionParams(recipient, bytes32(0)),
            9
        );
        pi[6] = bytes32(uint256(uint160(recipient)));
        pi[7] = bytes32(value);
        pi[8] = _fresh();
        pi[10] = StubStatements.assetId(address(token));
        pi[11] = _fresh();
        pi[12] = _fresh();
        address second = pool.verifier(CIRCUIT_DUAL_PROOF);
        bool recorded;
        if (prove && second != address(0)) {
            bytes32 word = IPoolGuards(address(pool)).secondProofWord(
                CIRCUIT_WITHDRAW,
                pi
            );
            try
                IPoolGuards(address(pool)).recordSecondProof(
                    word,
                    SecondProofTestVerifier(second).proofFor(word)
                )
            {
                recorded = true;
            } catch {}
        }
        Window memory w = _peek(held);
        uint256 count = queue.payoutCount();
        (bool ok, bytes memory ret) = address(pool).call(
            abi.encodeCall(
                DarkPool.withdraw,
                ("", pi, StubStatements.openContext(), bytes32(0))
            )
        );
        if (ok) {
            _paid(held, value, recipient, count, second != address(0));
            return;
        }
        _checkRefusal(ret, w, value, recipient, second, recorded);
    }

    function release(uint256 idSeed) external {
        uint256 n = bookings.length;
        if (n == 0) return;
        uint256 id = idSeed % n;
        Booking storage b = bookings[id];
        bool due = block.timestamp >= b.bookedAt + QUEUE_DELAY;
        try queue.release(id) {
            b.released = true;
            released += b.value;
        } catch {
            if (due && !b.released) releaseRefusedWhenDue = true;
        }
    }

    function bookingCount() external view returns (uint256) {
        return bookings.length;
    }

    function _paid(
        uint256 held,
        uint256 value,
        address recipient,
        uint256 count,
        bool gateLive
    ) internal {
        Window storage w = _touch(held);
        w.totalOut += value;
        payouts += 1;
        if (queue.payoutCount() == count + 1) {
            bookings.push(Booking(value, block.timestamp, false));
            booked += value;
            if (recipient.code.length != 0) limitBreach = true;
            if (gateLive) gatedPayouts += 1;
        } else {
            w.instantOut += value;
            paidAtOnce += value;
            if (w.instantOut > _cap(INSTANT, 200, w)) limitBreach = true;
        }
        if (w.totalOut > _cap(DAILY, 1_000, w)) limitBreach = true;
    }

    function _checkRefusal(
        bytes memory ret,
        Window memory w,
        uint256 value,
        address recipient,
        address second,
        bool recorded
    ) internal {
        bytes4 sel = ret.length < 4 ? bytes4(0) : bytes4(ret);
        bool books = w.instantOut + value > _capOf(INSTANT, 200, w);
        bool allowed;
        if (
            sel == ExitControls.HardPauseActive.selector ||
            sel == ExitControls.ExitSuspended.selector
        ) allowed = modelClosed(0);
        else if (sel == ExitControls.HatchOutflowCapped.selector)
            allowed = pool.paused();
        else if (sel == DarkPool.DailyOutflowLimitReached.selector)
            allowed = w.totalOut + value > _mainDoorDaily(w);
        else if (sel == DarkPool.InstantOutflowSpent.selector)
            allowed = recipient.code.length != 0 && books;
        else if (sel == DarkPool.SecondProofRequired.selector)
            allowed = second != address(0) && books && !recorded;
        else if (sel == DarkPool.SecondProofSuspended.selector)
            allowed =
                second != address(0) &&
                books &&
                modelGateSuspended &&
                block.timestamp < modelEnd;
        if (!allowed) {
            exitRefusedOutsideItsBound = true;
            strayRefusal = sel;
        }
    }

    function _touch(uint256 balanceBefore) internal returns (Window storage w) {
        w = windows[block.timestamp / WINDOW];
        if (!w.seen) {
            w.seen = true;
            w.base = balanceBefore;
        }
    }

    function _peek(uint256 balance) internal view returns (Window memory w) {
        w = windows[block.timestamp / WINDOW];
        if (!w.seen) w.base = balance;
    }

    function _cap(
        uint256 configured,
        uint256 floorBps,
        Window storage w
    ) internal view returns (uint256) {
        uint256 floor = (w.base * floorBps) / 10_000;
        return (configured > floor ? configured : floor) + w.inflow;
    }

    /// @dev The daily cap a proof-verified payout meets: the whole cap, less the hash exits' reserved half while a
    ///      main-door hold stands.
    function _mainDoorDaily(Window memory w) internal view returns (uint256) {
        uint256 cap = _capOf(DAILY, 1_000, w);
        (uint256 since, , ) = IPoolGuards(address(pool)).mainDoorHold();
        return since == 0 ? cap : cap - (cap * 5_000) / 10_000;
    }

    function _capOf(
        uint256 configured,
        uint256 floorBps,
        Window memory w
    ) internal pure returns (uint256) {
        uint256 floor = (w.base * floorBps) / 10_000;
        return (configured > floor ? configured : floor) + w.inflow;
    }

    function _fresh() internal returns (bytes32) {
        salt += 1;
        return
            bytes32(
                (uint256(keccak256(abi.encode("exit budget", salt))) %
                    (SNARK_FIELD - 1)) + 1
            );
    }

    function _statement(
        uint256 length
    ) internal pure returns (bytes32[] memory pi) {
        pi = new bytes32[](length);
        for (uint256 i = 0; i < length; i++) pi[i] = bytes32(i + 1);
    }

    function warp(uint32 dt) external {
        bool before = _anyClosed();
        vm.warp(block.timestamp + 1 + (uint256(dt) % MAX_WARP));
        _observe(before);
    }

    /// @dev Lands one second either side of a deadline: the episode end, the cooldown end, the hard pause end or a
    ///      circuit's recorded suspension end.
    function warpToEdge(uint8 which, uint8 offset) external {
        bool before = _anyClosed();
        (
            uint256 hardPausedUntil,
            uint256 nextClosureAt,
            ,
            ,
            ,
            uint256 closureEndsAt,

        ) = IPoolGuards(address(pool)).exitState();
        (uint64 frozenUntil, uint64 nextFreezeAt, , ) = IPoolGuards(
            address(pool)
        ).freezeState();
        uint256 k = which % 8;
        uint256 target = k == 0
            ? closureEndsAt
            : k == 1
                ? nextClosureAt
                : k == 2
                    ? hardPausedUntil
                    : k == 6
                        ? frozenUntil
                        : k == 7
                            ? nextFreezeAt
                            : registry.suspendedUntil(exitCircuit(k));
        target = target + (offset % 3);
        if (target > block.timestamp + 1) vm.warp(target - 1);
        _observe(before);
    }

    /// @dev A closing call succeeded: it joins the model's running episode, or starts one, which the rule allows
    ///      only once the cooldown after the model's last episode end has passed.
    function _modelOpen() internal {
        if (block.timestamp < modelEnd) return;
        if (block.timestamp < modelNext) startedInCooldown = true;
        modelEnd = block.timestamp + BUDGET;
        modelNext = modelEnd + COOLDOWN;
        modelHardPaused = false;
        modelFailover = false;
        modelGateSuspended = false;
        for (uint256 i; i < EXIT_COUNT; ++i) modelSuspended[i] = false;
    }

    /// @dev A lift or an activation reopened the second verifier, ending the episode if nothing else runs in it.
    function _modelReopenGate() internal {
        if (block.timestamp >= modelEnd || !modelGateSuspended) return;
        modelGateSuspended = false;
        _modelEndIfIdle();
    }

    /// @dev A lift or an activation reopened exit `exit`, ending the episode if nothing placed in it still runs.
    function _modelReopen(uint8 exit) internal {
        uint256 i = exit % EXIT_COUNT;
        if (block.timestamp >= modelEnd || !modelSuspended[i]) return;
        modelSuspended[i] = false;
        _modelEndIfIdle();
    }

    function _modelEndIfIdle() internal {
        if (
            block.timestamp >= modelEnd ||
            modelHardPaused ||
            modelFailover ||
            modelGateSuspended
        ) return;
        for (uint256 i; i < EXIT_COUNT; ++i) {
            if (modelSuspended[i]) return;
        }
        modelEnd = block.timestamp;
        modelNext = block.timestamp + COOLDOWN;
    }

    /// @dev Every withdraw passes the plain withdraw's exit check before dispatch, so a suspended plain withdraw also
    ///      shuts the rule withdraw, inside the same episode.
    function modelClosed(uint256 i) public view returns (bool) {
        uint256 k = i % EXIT_COUNT;
        return
            block.timestamp < modelEnd &&
            (modelHardPaused ||
                modelSuspended[0] ||
                (k == 1 && modelSuspended[1]));
    }

    function _checkHolders() internal {
        address current = registry.securityCouncil();
        address[8] memory everyone = [
            council,
            NEXT_COUNCIL,
            guardian,
            governor,
            pauser,
            admin,
            FREEZE_SAFE,
            address(0xBAD)
        ];
        for (uint256 i; i < everyone.length; ++i) {
            address a = everyone[i];
            if (a != current && pool.hasRole(HARD_PAUSER_ROLE, a))
                heldByNonCouncil = true;
        }
    }

    /// @dev The keystore spends read: the standby exactly while a failover placed in the running episode holds it.
    function modelKeystore() public view returns (address) {
        return
            block.timestamp < modelEnd && modelFailover
                ? modelSuccessor
                : original;
    }

    function _observe(bool closedBefore) internal {
        _checkHolders();
        (address spendKeystore, , , ) = pool.spendContext();
        if (spendKeystore != modelKeystore()) keystoreMismatch = true;
        bool anyClosed;
        for (uint256 i; i < EXIT_COUNT; ++i) {
            bool closed = isClosed(exitCircuit(i));
            if (closed != modelClosed(i)) modelMismatch = true;
            anyClosed = anyClosed || closed;
        }
        if (!anyClosed) return;
        if (!closedBefore) {
            episodeStart = block.timestamp;
            ++episodes;
        }
        if (block.timestamp >= episodeStart + BUDGET) overran = true;
    }

    function _anyClosed() internal returns (bool) {
        for (uint256 i; i < EXIT_COUNT; ++i) {
            if (isClosed(exitCircuit(i))) return true;
        }
        return false;
    }

    /// @dev Probes the withdraw entrypoint with an empty statement. A rule withdraw passes the same entry check and
    ///      then the exit check for its own id after dispatch, which needs a proof bound to a live root and keystore,
    ///      so that second check is read from `exitState`, the two values `_requireExitOpen` reads.
    function isClosed(uint256 c) public returns (bool) {
        if (_entryClosed()) return true;
        if (c != CIRCUIT_RULE_WITHDRAW) return false;
        (, , , , , uint256 closureEndsAt, uint256 suspendedExits) = IPoolGuards(
            address(pool)
        ).exitState();
        return
            (suspendedExits >> c) & 1 != 0 && block.timestamp < closureEndsAt;
    }

    function _entryClosed() internal returns (bool) {
        bytes32[] memory empty = new bytes32[](0);
        IDarkPool.BoundContext memory ctx;
        bytes memory data = abi.encodeCall(
            DarkPool.withdraw,
            ("", empty, ctx, bytes32(0))
        );
        (bool ok, bytes memory ret) = address(pool).call(data);
        if (ok || ret.length < 4) return false;
        bytes4 selector = bytes4(ret);
        return
            selector == ExitControls.HardPauseActive.selector ||
            selector == ExitControls.ExitSuspended.selector;
    }

    /// @dev Role 0 is whoever the registry names as council now; role 5 is the original council once rotated away;
    ///      role 6 is the freeze Safe.
    function _role(uint8 role) internal view returns (address) {
        uint256 r = role % ROLES;
        if (r == 0) return registry.securityCouncil();
        if (r == 1) return guardian;
        if (r == 2) return governor;
        if (r == 3) return pauser;
        if (r == 4) return admin;
        if (r == 5)
            return
                registry.securityCouncil() == council ? NEXT_COUNCIL : council;
        if (r == 6) return FREEZE_SAFE;
        return address(0xBAD);
    }
}

/**
 * @dev One 72 h budget across the hard pause, every exit-verifier suspension, the freeze's exit hold, the
 *      main-door hold's exit hold and the second verifier's suspension. No exit is seen closed at or after
 *      its episode's start plus 72 h, no episode starts within HARD_PAUSE_COOLDOWN of the last episode's end (its
 *      expiry, or the moment its last closure was lifted), and an exit is seen closed exactly while a hard pause or
 *      a suspension of that circuit placed in the running episode holds it.
 */
contract ExitBudgetInvariant {
    Vm internal constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    ExitBudgetHandler internal handler;
    DarkPool internal pool;
    MockERC20 internal token;
    ExitQueue internal queue;
    VerifierRegistry internal registry;
    address internal heldShut;
    address internal original;
    address internal standby;

    address internal constant COUNCIL = address(0xBEEF);
    address internal constant GUARDIAN = address(0x6A2D);

    function setUp() public {
        address governor = address(new GovernorAccount());
        heldShut = address(new RevertingVerifier());
        original = address(
            new Keystore(
                IProofVerifier(address(new StubVerifier())),
                IProofVerifier(heldShut),
                6 hours
            )
        );
        standby = address(
            new SeededKeystore(
                IProofVerifier(heldShut),
                IProofVerifier(heldShut),
                6 hours,
                Keystore(original),
                Keystore(original).currentRoot()
            )
        );
        VerifierRegistry.Registration[]
            memory genesis = new VerifierRegistry.Registration[](
                PLAIN_CIRCUITS + 1
            );
        address[PLAIN_CIRCUITS] memory v;
        for (uint256 c; c < PLAIN_CIRCUITS; ++c) {
            v[c] = address(new StubVerifier());
            genesis[c] = VerifierRegistry.Registration({
                verifier: v[c],
                circuitId: uint8(c),
                statementVersion: 1,
                proofSystem: keccak256("test.stub"),
                keyHash: bytes32(c + 1),
                kindMask: 0
            });
        }
        address keyVerifier = address(new StubVerifier());
        genesis[PLAIN_CIRCUITS] = VerifierRegistry.Registration({
            verifier: keyVerifier,
            circuitId: uint8(CIRCUIT_COMPLIANCE_KEY),
            statementVersion: 1,
            proofSystem: keccak256("test.stub"),
            keyHash: bytes32(CIRCUIT_COMPLIANCE_KEY + 1),
            kindMask: 0
        });
        registry = new VerifierRegistry(
            governor,
            0,
            GUARDIAN,
            COUNCIL,
            heldShut,
            genesis
        );
        DarkPool.InitParams memory p = DarkPool.InitParams({
            depositVerifier: v[0],
            withdrawVerifier: v[1],
            transferVerifier: v[2],
            joinVerifier: v[3],
            splitVerifier: v[4],
            postingVerifier: v[5],
            keystore: original,
            compliancePkX: JubjubKeys.G_X,
            compliancePkY: JubjubKeys.G_Y,
            initialAdminDelay: 0,
            initialAdmin: address(this),
            pauser: GUARDIAN,
            upgrader: address(this),
            verifierRegistry: address(registry),
            hardPauser: COUNCIL,
            complianceKeyVerifier: keyVerifier,
            complianceKeyProof: ""
        });
        pool = DarkPool(
            address(
                new ERC1967Proxy(
                    address(new DarkPool()),
                    abi.encodeCall(DarkPool.initialize, (p))
                )
            )
        );
        registry.bindPool(IVerifierSlots(address(pool)));
        vm.prank(governor);
        registry.setStandbyKeystore(standby, true);
        handler = new ExitBudgetHandler(
            pool,
            registry,
            COUNCIL,
            GUARDIAN,
            governor,
            GUARDIAN,
            address(this),
            original,
            standby
        );
        token = new MockERC20("T", "T", 18);
        queue = new ExitQueue(address(pool), QUEUE_DELAY);
        IPoolGuards(address(pool)).setExitQueue(address(queue));
        IPoolGuards(address(pool)).setOutflowLimits(
            address(token),
            uint128(INSTANT),
            uint128(DAILY)
        );
        pool.grantRole(keccak256("FREEZER_ROLE"), FREEZE_SAFE);
        IPoolGuards(address(pool)).setFreezeSunset(
            uint64(block.timestamp + 300 days)
        );
        IPoolGuards(address(pool)).setFreezeKeyRoot(handler.secretRoot());
        handler.wire(token, queue, address(new AcceptingRecipient()));
        handler.replace(1);
        require(
            registry.liveVerifier(CIRCUIT_RULE_WITHDRAW) != address(0),
            "rule withdraw not live"
        );
        handler.replaceGate();
        require(
            pool.verifier(CIRCUIT_DUAL_PROOF) != address(0),
            "second verifier not live"
        );
        handler.deposit(MAX_VALUE - 1);
        handler.deposit(MAX_VALUE - 1);
        handler.deposit(MAX_VALUE - 1);
        vm.warp(block.timestamp + 1 days);
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    /// @dev `wire` runs once in setUp and refuses every later call, so fuzzing it only wastes calls.
    function excludeSelectors()
        public
        view
        returns (FuzzSelector[] memory excluded)
    {
        excluded = new FuzzSelector[](1);
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = ExitBudgetHandler.wire.selector;
        excluded[0] = FuzzSelector(address(handler), selectors);
    }

    function invariant_noExitClosedPastItsEpisodeBudget() public view {
        require(
            !handler.overran(),
            "an exit stayed closed at or after its episode's start plus 72 h"
        );
    }

    function invariant_noEpisodeStartsInsideACooldown() public view {
        require(
            !handler.startedInCooldown(),
            "a closure episode started within the cooldown after the last one"
        );
    }

    /// @dev Of the role holders, the guardian, which also holds the soft pause, the governor and the admin never
    ///      close an exit through a suspension. The freeze Safe and anyone holding a freeze secret close exits only
    ///      through the shared episode, which the episode model and the freeze invariant check.
    function invariant_onlyTheCouncilOrTheFreezeSafeClosesAnExit() public view {
        require(
            !handler.closedByNonCouncil(),
            "a caller other than the security council or the freeze Safe closed an exit"
        );
    }

    /// @dev Every payout keeps the window's net outflow within the instant budget (paid at once) and the daily
    ///      limit (in total), each raised to its floor over the window's base, plus the window's entries.
    function invariant_outflowPerWindowWithinItsBudget() public view {
        require(!handler.limitBreach(), "a window's outflow passed its budget");
    }

    /// @dev Every refused exit is refused for a reason the model allows at that moment: a closure inside the
    ///      episode, the hatch under a pause, the window's room, or a missing or suspended second proof on a booking;
    ///      and every booking pays once its fixed delay has passed. This bounds why an exit waits, not how long: the
    ///      wait follows from these reasons as docs/design/guards.md section 3 derives it, and a missing second
    ///      proof waits for whoever produces one.
    function invariant_everyExitRefusalHasAnAllowedReason() public view {
        require(
            !handler.exitRefusedOutsideItsBound(),
            "an exit was refused for a reason outside its bound"
        );
        require(
            !handler.releaseRefusedWhenDue(),
            "a due booking did not release"
        );
    }

    /// @dev No role call (pauses, suspensions, the freeze, failover, the gate, grants) moves a token, and every
    ///      token is in the pool, owed by the queue, or paid out through the ledger.
    function invariant_noInstantPowerMovesFunds() public view {
        require(!handler.fundsMovedByAPower(), "a role call moved funds");
        require(
            token.balanceOf(address(pool)) ==
                handler.valueIn() - handler.paidAtOnce() - handler.booked(),
            "the pool balance left the ledger's count"
        );
        require(
            token.balanceOf(address(queue)) ==
                handler.booked() - handler.released(),
            "the queue holds other than what it owes"
        );
    }

    /// @dev The main-door hold rises only on a standing declaration, once per declaration, and only governance ends
    ///      it; its exit hold stays inside the shared episode, which the episode invariants check.
    function invariant_mainDoorHoldKeyedOnTheDeclaration() public view {
        require(
            !handler.holdOutOfBounds(),
            "a main-door hold outside its rules"
        );
    }

    /// @dev A standing main-door hold keeps the pool paused: no unpause ends it, only the release.
    function invariant_aStandingHoldKeepsThePoolPaused() public view {
        (uint256 since, , ) = IPoolGuards(address(pool)).mainDoorHold();
        require(
            since == 0 || pool.paused(),
            "a standing hold with the pool unpaused"
        );
    }

    /// @dev Only the freeze Safe or a revealed secret freezes, never before the spacing or after the sunset, always
    ///      for FREEZE_WINDOW; each secret works once.
    function invariant_freezeKeepsItsWindowSpacingAndSunset() public view {
        require(
            !handler.freezeOutOfBounds(),
            "a freeze broke its window, spacing, sunset or holder"
        );
        require(
            !handler.secretMisbehaved(),
            "a freeze secret worked twice or a fresh one was refused"
        );
    }

    /// @dev Only governance moves the sunset, and only earlier: never later, never back to zero.
    function invariant_freezeSunsetOnlyMovesEarlier() public view {
        require(
            !handler.sunsetMovedLater(),
            "the freeze sunset moved later, returned to zero or moved by another holder"
        );
        uint256 ghost = handler.ghostSunset();
        (, , uint64 sunsetAt, ) = IPoolGuards(address(pool)).freezeState();
        require(
            ghost == 0 || sunsetAt == ghost,
            "the pool's sunset left the ghost's"
        );
    }

    /// @dev Only the governor removes the live second verifier; the removal empties the slot and clears the
    ///      registry's suspension record, and no lift ever succeeds with no live second verifier.
    function invariant_gateRemovalEndsItsSuspension() public view {
        require(
            !handler.gateRemovalOutOfBounds(),
            "a gate removal left its slot, its suspension or was made by another holder"
        );
        require(
            !handler.strayLiftOpenedAnEpisode(),
            "a lift with no live second verifier passed"
        );
    }

    /// @dev Checked after every handler step, including between the steps of a rotation.
    function invariant_onlyTheCouncilHoldsTheHardPause() public view {
        require(
            !handler.heldByNonCouncil(),
            "an account other than the security council held HARD_PAUSER_ROLE"
        );
    }

    function invariant_exitsMatchTheEpisodeModel() public view {
        require(
            !handler.modelMismatch(),
            "an exit was open or closed against the episode model"
        );
    }

    /// @dev Only the council refreshes the standby, at the pool keystore's root, and never during an incident.
    function invariant_standbyRefreshOnlyByCouncilOutsideAnIncident()
        public
        view
    {
        require(
            !handler.refreshOutOfBounds(),
            "a refresh landed from another role, during an incident or at another root"
        );
    }

    /// @dev A failover the registry refuses, a stale standby included, opens no episode and moves no exit state.
    function invariant_refusedFailoverMovesNoExitState() public view {
        require(
            !handler.refusedFailoverMovedState(),
            "a refused failover changed the pool's exit state"
        );
    }

    /// @dev A failover answers spends only inside the episode it opened or joined, inside the shared 72 h.
    function invariant_failoverKeystoreOnlyInsideItsEpisode() public view {
        require(
            !handler.keystoreMismatch(),
            "spends read a keystore against the episode model"
        );
    }

    /// @dev A suspension holds an exit shut in the pool's clock, never by swapping its slot.
    function invariant_exitSlotsAlwaysHoldTheLiveVerifier() public view {
        require(
            EXIT_CIRCUITS ==
                (1 << CIRCUIT_WITHDRAW) | (1 << CIRCUIT_RULE_WITHDRAW),
            "exit set moved"
        );
        for (uint256 i; i < EXIT_COUNT; ++i) {
            uint256 c = handler.exitCircuit(i);
            address slot = pool.verifier(c);
            require(
                slot == registry.liveVerifier(c) && slot != heldShut,
                "an exit circuit's slot left its live verifier"
            );
        }
    }

    /// @dev No removal and no suspension reaches the compliance key proof's slot, whoever calls and whatever else is
    ///      closed: the pool's slot is the registry's live entry, never empty and never the held-shut verifier.
    function invariant_keyProofSlotAlwaysHoldsItsLiveVerifier() public view {
        require(
            !handler.keySlotClosed(),
            "the key proof's live verifier was removed or suspended"
        );
        address slot = pool.verifier(CIRCUIT_COMPLIANCE_KEY);
        require(
            slot != address(0) &&
                slot != heldShut &&
                slot == registry.liveVerifier(CIRCUIT_COMPLIANCE_KEY) &&
                registry.suspendedUntil(CIRCUIT_COMPLIANCE_KEY) == 0,
            "the key proof's slot left its live verifier"
        );
    }

    /// @dev Every role presses the key proof's slot by removal and by suspension, before and after the governor
    ///      replaces its verifier and during a hard pause, and the replacement lands in the pool's slot.
    function test_handlerCannotCloseTheKeyProofSlot() public {
        address genesis = pool.verifier(CIRCUIT_COMPLIANCE_KEY);
        for (uint8 role; role < 8; ++role) {
            handler.pressKeySlot(role, false);
            handler.pressKeySlot(role, true);
        }
        handler.replaceKeyVerifier();
        address replacement = pool.verifier(CIRCUIT_COMPLIANCE_KEY);
        require(
            replacement != genesis &&
                replacement == registry.liveVerifier(CIRCUIT_COMPLIANCE_KEY),
            "the governor's replacement did not land"
        );
        handler.hardPause(0);
        for (uint8 role; role < 8; ++role) {
            handler.pressKeySlot(role, false);
            handler.pressKeySlot(role, true);
        }
        require(
            !handler.keySlotClosed() &&
                handler.keySlotReplacements() == 1 &&
                pool.verifier(CIRCUIT_COMPLIANCE_KEY) == replacement,
            "a role closed the key proof's slot"
        );
        invariant_keyProofSlotAlwaysHoldsItsLiveVerifier();
    }

    /// @dev Drives the governance paths of the freeze and the gate once each, so the fuzzed runs are known to reach
    ///      them: the sunset refused at zero and later and accepted earlier, a secret raise and its refused reuse, the
    ///      gate suspended, its removal refused to the guardian and made by the governor, and a stray lift refused.
    function test_handlerDrivesTheSunsetTheSecretAndTheGateRemoval() public {
        (, , uint64 sunsetBefore, ) = IPoolGuards(address(pool)).freezeState();
        handler.setFreezeSunset(4, 0, 0);
        handler.setFreezeSunset(4, 1, 1);
        handler.setFreezeSunset(4, 11, 0);
        handler.setFreezeSunset(1, 15, 1);
        handler.setFreezeSunset(4, 15, 1);
        (, , uint64 sunsetAfter, ) = IPoolGuards(address(pool)).freezeState();
        require(
            handler.ghostSunset() == sunsetAfter &&
                sunsetAfter == sunsetBefore - 2,
            "only governance's earlier sunset landed"
        );
        handler.freezeBySecret(0, 7);
        handler.freezeBySecret(0, 1);
        require(
            handler.secretFreezes() == 1 && handler.isClosed(CIRCUIT_WITHDRAW),
            "a secret raise did not hold exits, or worked twice"
        );
        vm.warp(block.timestamp + FREEZE_WINDOW + 1);
        handler.suspendGate(0);
        handler.removeGate(1);
        handler.removeGate(2);
        handler.liftGate(7);
        handler.recordStray(1);
        require(
            handler.gateRemovals() == 1 &&
                pool.verifier(CIRCUIT_DUAL_PROOF) == address(0),
            "the governor's removal did not empty the gate"
        );
        require(
            !handler.sunsetMovedLater() &&
                !handler.secretMisbehaved() &&
                !handler.gateRemovalOutOfBounds() &&
                !handler.strayLiftOpenedAnEpisode() &&
                !handler.freezeOutOfBounds() &&
                !handler.modelMismatch() &&
                !handler.fundsMovedByAPower(),
            "a governance path broke its rule"
        );
    }

    function test_handlerSeesTheRuleExitAndTheWithdrawCoupling() public {
        handler.suspend(1, 0);
        require(
            handler.isClosed(CIRCUIT_RULE_WITHDRAW) &&
                !handler.isClosed(CIRCUIT_WITHDRAW),
            "a rule withdraw suspension missed its exit or shut withdraw"
        );
        handler.replace(1);
        require(
            !handler.isClosed(CIRCUIT_RULE_WITHDRAW),
            "a rule withdraw replacement left its exit shut"
        );
        vm.warp(block.timestamp + COOLDOWN + 1);
        handler.suspend(0, 0);
        require(
            handler.isClosed(CIRCUIT_WITHDRAW) &&
                handler.isClosed(CIRCUIT_RULE_WITHDRAW),
            "a withdraw suspension left the rule withdraw open"
        );
        require(
            !handler.modelMismatch() && handler.episodes() == 2,
            "the model drifted from the pool"
        );
    }

    function test_handlerHoldsTheMainDoorOnADeclaration() public {
        handler.holdMainDoor(7);
        require(!handler.isClosed(1), "a hold without a declaration");
        handler.declare(7);
        handler.declare(1);
        handler.holdMainDoor(7);
        require(handler.isClosed(1), "the hold left withdraw open");
        require(handler.episodes() == 1, "the hold opened no episode");
        handler.releaseMainDoor(1);
        handler.releaseMainDoor(4);
        require(handler.isClosed(1), "release ended the episode early");
        vm.warp(handler.episodeStart() + BUDGET);
        require(!handler.isClosed(1), "the hold outlived its episode");
        handler.holdMainDoor(3);
        require(!handler.holdOutOfBounds(), "a hold outside its rules");
    }

    function test_handlerSeesAClosureAndItsEnd() public {
        handler.suspend(0, 1);
        handler.hardPause(1);
        handler.suspend(0, 2);
        require(
            !handler.isClosed(1) && handler.episodes() == 0,
            "a guardian or governor closed an exit"
        );
        handler.suspend(0, 0);
        require(handler.isClosed(1), "a council suspension left withdraw open");
        require(
            handler.episodes() == 1,
            "the handler missed the episode start"
        );
        handler.hardPause(0);
        require(handler.isClosed(1), "a hard pause left withdraw open");
        vm.warp(handler.episodeStart() + BUDGET - 1);
        require(handler.isClosed(1), "the hard pause ended early");
        vm.warp(handler.episodeStart() + BUDGET);
        for (uint256 i; i < EXIT_COUNT; ++i) {
            require(
                !handler.isClosed(handler.exitCircuit(i)),
                "an exit stayed closed at the episode end"
            );
        }
        // A fresh live verifier has its one suspension unused, so only the cooldown refuses the next one.
        handler.replace(0);
        handler.suspend(0, 0);
        require(
            !handler.isClosed(1),
            "a suspension started inside the cooldown"
        );
        require(
            !handler.overran() &&
                !handler.startedInCooldown() &&
                !handler.modelMismatch() &&
                !handler.closedByNonCouncil(),
            "the handler flagged a run that kept the budget"
        );
    }

    function test_handlerStaleStandbyIsTakenByTheFailover() public {
        handler.advanceKeystore(1);
        vm.warp(block.timestamp + 7 hours);
        handler.failover(0);
        require(
            handler.failovers() == 1 && handler.staleFailovers() == 1,
            "the failover refused a standby seeded behind the pool's keystore"
        );
        (address k, , , ) = pool.spendContext();
        require(k == standby, "the failover did not reach the standby");
        require(
            !handler.refusedFailoverMovedState() && !handler.keystoreMismatch(),
            "the handler flagged the failover against the model"
        );
    }

    function test_handlerRefreshesTheStandbyOnlyByTheCouncilOutsideAnEpisode()
        public
    {
        handler.advanceKeystore(1);
        handler.refreshStandby(1);
        handler.refreshStandby(2);
        handler.refreshStandby(6);
        require(
            handler.refreshes() == 0,
            "the guardian, governor or freezer refreshed"
        );
        handler.refreshStandby(0);
        require(handler.refreshes() == 1, "the council's refresh did not land");
        address refreshed = registry.standbyKeystore();
        require(refreshed != standby, "the refresh kept the old standby");
        require(
            address(SeededKeystore(refreshed).predecessor()) == original &&
                SeededKeystore(refreshed).seedRoot() ==
                Keystore(original).currentRoot(),
            "the refresh is not seeded at the pool keystore's root"
        );
        handler.failover(0);
        (address k, , , ) = pool.spendContext();
        require(
            k == refreshed,
            "the failover did not reach the refreshed standby"
        );
        handler.refreshStandby(0);
        require(
            handler.refreshes() == 1,
            "a refresh landed inside the episode"
        );
        require(
            !handler.keystoreMismatch() && !handler.refreshOutOfBounds(),
            "the handler flagged a refresh or failover against the model"
        );
    }

    function test_handlerRefreshIsRefusedDuringAFreezeAndAfterAnEmergency()
        public
    {
        handler.freeze(6);
        (, , , , , uint256 closureEndsAt, ) = IPoolGuards(address(pool))
            .exitState();
        (uint64 frozenUntil, , , ) = IPoolGuards(address(pool)).freezeState();
        require(closureEndsAt < frozenUntil, "the freeze outlasts no episode");
        vm.warp(closureEndsAt);
        handler.refreshStandby(0);
        require(handler.refreshes() == 0, "a refresh landed during the freeze");
        vm.warp(frozenUntil);
        handler.refreshStandby(0);
        require(
            handler.refreshes() == 1,
            "the refresh after the freeze did not land"
        );
        handler.declare(1);
        require(
            registry.cryptographicEmergencySince() != 0,
            "no emergency declared"
        );
        handler.refreshStandby(0);
        require(
            handler.refreshes() == 1,
            "a refresh landed after the declaration"
        );
        require(!handler.refreshOutOfBounds(), "the handler flagged a refresh");
    }

    function test_handlerFailoverHoldsTheEpisodeAndLapses() public {
        handler.failover(1);
        handler.failover(2);
        require(handler.failovers() == 0, "a guardian or governor failed over");
        handler.failover(0);
        (address k, , , ) = pool.spendContext();
        require(k == standby, "the council's failover did not switch spends");
        handler.hardPause(0);
        (, , , , , uint256 endsAt, ) = IPoolGuards(address(pool)).exitState();
        handler.liftHardPause(0);
        (, , , , , uint256 afterLift, ) = IPoolGuards(address(pool))
            .exitState();
        require(
            afterLift == endsAt,
            "a lift ended an episode a failover holds"
        );
        vm.warp(endsAt - 1);
        (k, , , ) = pool.spendContext();
        require(k == standby, "the failover lapsed early");
        vm.warp(endsAt);
        (k, , , ) = pool.spendContext();
        require(k == original, "the failover outlived its episode");
        handler.failover(0);
        (k, , , ) = pool.spendContext();
        require(k == original, "a failover started inside the cooldown");
        require(
            !handler.keystoreMismatch() &&
                !handler.startedInCooldown() &&
                !handler.closedByNonCouncil(),
            "the handler flagged a run that kept the budget"
        );
    }

    /// @dev The handler swallows reverts, so the value invariants would hold vacuously if exits stopped landing:
    ///      one run shows an instant exit, a booking with its second proof, a refused unproven booking, a freeze that
    ///      holds exits only to its episode end, and the booking's release after the fixed delay.
    function test_handlerMovesValueThroughTheFreezeAndTheGate() public {
        handler.withdraw(500e18 - 1, 1, false);
        handler.withdraw(1_500e18 - 1, 2, false);
        require(
            handler.payouts() == 1 && !handler.exitRefusedOutsideItsBound(),
            "an unproven booking passed or an instant exit failed"
        );
        handler.withdraw(1_500e18 - 1, 2, true);
        require(
            handler.payouts() == 2 && handler.gatedPayouts() == 1,
            "a proven booking did not land"
        );
        handler.freeze(6);
        require(
            handler.freezes() == 1 && handler.isClosed(1),
            "the freeze Safe did not hold exits"
        );
        uint256 start = handler.episodeStart();
        vm.warp(start + BUDGET);
        handler.withdraw(100e18 - 1, 1, false);
        require(
            handler.payouts() == 3 && !handler.isClosed(1),
            "an exit stayed held past the freeze's episode"
        );
        handler.release(0);
        require(
            handler.released() == 1_500e18,
            "the booking did not release after its delay"
        );
        require(
            !handler.exitRefusedOutsideItsBound() &&
                !handler.limitBreach() &&
                !handler.fundsMovedByAPower() &&
                !handler.modelMismatch() &&
                !handler.freezeOutOfBounds(),
            "the handler flagged a run that kept every bound"
        );
    }

    function test_handlerRotatesTheCouncilAndRefusesOtherHolders() public {
        handler.grantHardPause(4, 6);
        handler.grantHardPause(4, 5);
        handler.setSecurityCouncil(2, 5);
        require(
            handler.rotations() == 0,
            "a refused step counted as a rotation"
        );
        handler.rotateCouncil(5);
        require(handler.rotations() == 1, "the documented rotation failed");
        require(
            registry.securityCouncil() == NEXT_COUNCIL &&
                pool.hasRole(pool.HARD_PAUSER_ROLE(), NEXT_COUNCIL) &&
                !pool.hasRole(pool.HARD_PAUSER_ROLE(), COUNCIL),
            "the rotation left the hard pause with the wrong holder"
        );
        handler.hardPause(5);
        require(!handler.isClosed(1), "the old council still closed an exit");
        handler.hardPause(0);
        require(handler.isClosed(1), "the new council could not hard pause");
        require(
            !handler.heldByNonCouncil() && !handler.closedByNonCouncil(),
            "the handler flagged a run that kept the holder rule"
        );
    }
}
