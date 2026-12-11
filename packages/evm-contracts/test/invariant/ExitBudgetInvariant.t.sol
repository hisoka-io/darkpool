// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {IDarkPool} from "../../contracts/interfaces/IDarkPool.sol";
import {IProofVerifier} from "../../contracts/interfaces/IProofVerifier.sol";
import {Keystore} from "../../contracts/keystore/Keystore.sol";
// solhint-disable-next-line max-line-length
import {CIRCUIT_POSTING, CIRCUIT_WITHDRAW, CIRCUIT_RULE_WITHDRAW, EXIT_CIRCUITS, RULE_BIT} from "../../contracts/libraries/CircuitIds.sol";
import {ExitControls} from "../../contracts/exit/ExitControls.sol";
import {IPoolGuards} from "../../contracts/interfaces/IPoolGuards.sol";
import {VerifierRegistry, IVerifierSlots} from "../../contracts/governance/VerifierRegistry.sol";
import {StubVerifier} from "../../contracts/mocks/StubVerifier.sol";
import {RevertingVerifier} from "../../contracts/verifiers-stub/RevertingVerifier.sol";
import {PinnedProofVerifier} from "../../contracts/test/RegistryTestVerifiers.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;

    function prank(address sender) external;
}

uint256 constant BUDGET = 72 hours;
uint256 constant COOLDOWN = 72 hours;
uint256 constant MAX_WARP = 100 hours;
address constant NEXT_COUNCIL = address(0xC0C1);
/// @dev The rule kinds every rule withdraw replacement here declares: kind 1, the timelock.
uint256 constant RULE_KINDS = 1 << 1;

/// @dev Gives the registry's governor an address with code; every governor call is pranked from it.
contract GovernorAccount {}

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
 */
contract ExitBudgetHandler {
    Vm internal constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 internal constant ROLES = 7;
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
    bool[EXIT_COUNT] internal modelSuspended;
    uint256 public closingCalls;
    uint256 public replacements;
    uint256 internal salt;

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

    function exitCircuit(uint256 i) public pure returns (uint256) {
        return i % EXIT_COUNT == 0 ? CIRCUIT_WITHDRAW : CIRCUIT_RULE_WITHDRAW;
    }

    function hardPause(uint8 role) external {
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

    function liftHardPause(uint8 role) external {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try pool.liftHardPause() {
            modelHardPaused = false;
            _modelEndIfIdle();
        } catch {}
        _observe(before);
    }

    function suspend(uint8 exit, uint8 role) external {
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
    function failover(uint8 role) external {
        bool before = _anyClosed();
        address caller = _role(role);
        address current = registry.securityCouncil();
        vm.prank(caller);
        try registry.failoverKeystore() {
            ++closingCalls;
            ++failovers;
            if (caller != current) closedByNonCouncil = true;
            _modelOpen();
            modelFailover = true;
        } catch {}
        _observe(before);
    }

    function liftSuspension(uint8 exit, uint8 role) external {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try registry.liftSuspension(exitCircuit(exit)) {
            _modelReopen(exit);
        } catch {}
        _observe(before);
    }

    function pause(uint8 role) external {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try pool.pause() {} catch {}
        _observe(before);
    }

    function unpause(uint8 role) external {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try pool.unpause() {} catch {}
        _observe(before);
    }

    /// @dev The governor registers a fresh verifier for an exit circuit and makes it live.
    function replace(uint8 exit) external {
        bool before = _anyClosed();
        uint256 c = exitCircuit(exit);
        bytes32[] memory statement = new bytes32[](registry.statementLength(c));
        for (uint256 i; i < statement.length; ++i) {
            statement[i] = bytes32(++salt);
        }
        bytes memory proof = abi.encode(++salt, salt);
        PinnedProofVerifier v = new PinnedProofVerifier(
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

    function grantHardPause(uint8 role, uint8 account) external {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try pool.grantRole(HARD_PAUSER_ROLE, _role(account)) {} catch {}
        _observe(before);
    }

    function revokeHardPause(uint8 role, uint8 account) external {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try pool.revokeRole(HARD_PAUSER_ROLE, _role(account)) {} catch {}
        _observe(before);
    }

    function renounceHardPause(uint8 account) external {
        bool before = _anyClosed();
        address who = _role(account);
        vm.prank(who);
        try pool.renounceRole(HARD_PAUSER_ROLE, who) {} catch {}
        _observe(before);
    }

    function setSecurityCouncil(uint8 role, uint8 account) external {
        bool before = _anyClosed();
        vm.prank(_role(role));
        try registry.setSecurityCouncil(_role(account)) {} catch {}
        _observe(before);
    }

    /// @dev The documented rotation, one step at a time with the holder set checked between steps: the admin
    ///      revokes the hard pause from the current council, the governor names `account`, the admin grants it.
    function rotateCouncil(uint8 account) external {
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
        uint256 k = which % 6;
        uint256 target = k == 0
            ? closureEndsAt
            : k == 1
                ? nextClosureAt
                : k == 2
                    ? hardPausedUntil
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
        for (uint256 i; i < EXIT_COUNT; ++i) modelSuspended[i] = false;
    }

    /// @dev A lift or an activation reopened exit `exit`, ending the episode if nothing placed in it still runs.
    function _modelReopen(uint8 exit) internal {
        uint256 i = exit % EXIT_COUNT;
        if (block.timestamp >= modelEnd || !modelSuspended[i]) return;
        modelSuspended[i] = false;
        _modelEndIfIdle();
    }

    function _modelEndIfIdle() internal {
        if (block.timestamp >= modelEnd || modelHardPaused || modelFailover)
            return;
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
        address[7] memory everyone = [
            council,
            NEXT_COUNCIL,
            guardian,
            governor,
            pauser,
            admin,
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
        return block.timestamp < modelEnd && modelFailover ? standby : original;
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

    /// @dev Role 0 is whoever the registry names as council now; role 5 is the original council once rotated away.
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
        return address(0xBAD);
    }
}

/**
 * @dev One 72 h budget across the hard pause and every exit-verifier suspension. No exit is seen closed at or after
 *      its episode's start plus 72 h, no episode starts within HARD_PAUSE_COOLDOWN of the last episode's end (its
 *      expiry, or the moment its last closure was lifted), and an exit is seen closed exactly while a hard pause or
 *      a suspension of that circuit placed in the running episode holds it.
 */
contract ExitBudgetInvariant {
    Vm internal constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    ExitBudgetHandler internal handler;
    DarkPool internal pool;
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
                IProofVerifier(heldShut),
                IProofVerifier(heldShut),
                6 hours
            )
        );
        standby = address(
            new Keystore(
                IProofVerifier(heldShut),
                IProofVerifier(heldShut),
                6 hours
            )
        );
        VerifierRegistry.Registration[]
            memory genesis = new VerifierRegistry.Registration[](
                PLAIN_CIRCUITS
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
            compliancePkX: 1,
            compliancePkY: 17631683881184975370165255887551781615748388533673675138860,
            initialAdminDelay: 0,
            initialAdmin: address(this),
            pauser: GUARDIAN,
            upgrader: address(this),
            verifierRegistry: address(registry),
            hardPauser: COUNCIL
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
        registry.setStandbyKeystore(standby);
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
        handler.replace(1);
        require(
            registry.liveVerifier(CIRCUIT_RULE_WITHDRAW) != address(0),
            "rule withdraw not live"
        );
        vm.warp(block.timestamp + 1 days);
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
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

    /// @dev The guardian, which also holds the soft pause, the governor and the admin never close an exit.
    function invariant_onlyTheCouncilClosesAnExit() public view {
        require(
            !handler.closedByNonCouncil(),
            "a caller other than the security council closed an exit"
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
