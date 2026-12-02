// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {ExitControls} from "../../contracts/exit/ExitControls.sol";
import {MockERC20} from "../../contracts/mocks/MockERC20.sol";
import {StubVerifier} from "../../contracts/mocks/StubVerifier.sol";
import {RevertingVerifier} from "../../contracts/verifiers-stub/RevertingVerifier.sol";
import {SettlementControllerHarness} from "../../contracts/test/SettlementHarness.sol";
import {NO_BOUND} from "../../contracts/interfaces/IDarkPoolSettlement.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
}

uint256 constant FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
uint256 constant CIRCUIT_WITHDRAW = 1;
uint256 constant EXIT_BOUND = 72 hours;
uint256 constant ASSETS = 2;

/// @dev Multiples of BabyJubJub Base8 (k = 1, 2, 3, 5): valid compliance keys a role holder may rotate between.
library BjjPoints {
    function x(uint256 i) internal pure returns (uint256) {
        if (i == 0)
            return
                5299619240641551281634865583518297030282874472190772894086521144482721001553;
        if (i == 1)
            return
                10031262171927540148667355526369034398030886437092045105752248699557385197826;
        if (i == 2)
            return
                2763488322167937039616325905516046217694264098671987087929565332380420898366;
        return
            11480966271046430430613841218147196773252373073876138147006741179837832100836;
    }

    function y(uint256 i) internal pure returns (uint256) {
        if (i == 0)
            return
                16950150798460657717958625567821834550301663161624707787222815936182638968203;
        if (i == 1)
            return
                633281375905621697187330766174974863687049529291089048651929454608812697683;
        if (i == 2)
            return
                15305195750036305661220525648961313310481046260814497672243197092298550508693;
        return
            15148236048131954717802795400425086368006776860859772698778589175317365693546;
    }
}

/// @dev A UUPS-valid implementation with no pool functions: upgrading to it is the bluntest implementation swap.
contract EmptyImplementation is UUPSUpgradeable {
    // solhint-disable-next-line no-empty-blocks
    function _authorizeUpgrade(address) internal override {}
}

/**
 * @dev Users deposit and exit in two assets; every role holder (admin, pauser, upgrader in one actor) uses every
 *      power that is not an upgrade (a verifier or implementation swap, pinned by the S7 tripwires) and not a
 *      pause (pinned by the S5 test). Behind an accepting verifier the proof is out of scope, so what is
 *      measured is what the contract lets a role do to a user who holds a valid proof. Two user paths:
 *      `honestExit` proves and submits in one call (zero proving latency), and `prepareExit` / `submitPreparedExit`
 *      hold a proof across later calls, so any role action can land between proving and submitting.
 */
contract RoleHolderHandler {
    uint256 internal constant MAX_VALUE = 1e21;

    address internal constant RECIPIENT_A = address(0xA11CE);
    address internal constant RECIPIENT_B = address(0xB0B);

    DarkPool public immutable pool;
    MockERC20 public immutable tokenA;
    MockERC20 public immutable tokenB;
    SettlementControllerHarness public immutable module;

    struct OpenNote {
        uint256 id;
        uint256 value;
        address recipient;
        uint256 asset;
    }

    struct PreparedExit {
        uint256 noteId;
        bytes32[] publicInputs;
    }

    OpenNote[] internal open;
    uint256 internal nextNullifier = 1;
    uint256 internal nextNoteId = 1;
    PreparedExit internal prepared;

    uint256[ASSETS] public deposited;
    uint256[ASSETS] public withdrawn;
    mapping(address => mapping(uint256 => uint256)) public credited;
    uint256 public honestExits;
    bool public honestExitBlocked;
    bool public inFlightExitBlocked;
    uint256 public inFlightExitsRetiredByRotation;
    bytes public lastBlockedReason;

    constructor(
        DarkPool _pool,
        MockERC20 _tokenA,
        MockERC20 _tokenB,
        SettlementControllerHarness _module
    ) {
        pool = _pool;
        tokenA = _tokenA;
        tokenB = _tokenB;
        module = _module;
    }

    function token(uint256 asset) public view returns (MockERC20) {
        return asset == 0 ? tokenA : tokenB;
    }

    function deposit(uint256 valueSeed, bool toB, bool inB) external {
        uint256 asset = inB ? 1 : 0;
        uint256 value = (valueSeed % MAX_VALUE) + 1;
        token(asset).mint(address(this), value);
        token(asset).approve(address(pool), value);
        (uint256 cx, uint256 cy, ) = pool.complianceKey();
        bytes32[] memory pi = _base(13);
        pi[0] = bytes32(cx);
        pi[1] = bytes32(cy);
        pi[2] = _leaf(valueSeed);
        pi[3] = _leaf(valueSeed + 1);
        pi[4] = bytes32(value);
        pi[5] = bytes32(uint256(uint160(address(token(asset)))));
        pool.deposit("", pi);
        deposited[asset] += value;
        open.push(
            OpenNote(
                nextNoteId++,
                value,
                toB ? RECIPIENT_B : RECIPIENT_A,
                asset
            )
        );
    }

    /// @dev Spends one open note in full with a fresh nullifier, under the current compliance key and root,
    ///      i.e. exactly what an honest prover would submit. Any revert is a blocked exit.
    function honestExit(uint256 which) external {
        if (open.length == 0) return;
        uint256 i = which % open.length;
        bytes32[] memory pi = _exitInputs(open[i], which);
        try pool.withdraw("", pi) {
            _settle(i);
        } catch (bytes memory reason) {
            honestExitBlocked = true;
            lastBlockedReason = reason;
        }
    }

    /// @dev Proves an exit now (current key, current root) and holds it for `submitPreparedExit`.
    function prepareExit(uint256 which) external {
        if (open.length == 0 || prepared.noteId != 0) return;
        OpenNote memory n = open[which % open.length];
        prepared.noteId = n.id;
        prepared.publicInputs = _exitInputs(n, which);
    }

    /// @dev Submits the held proof. A root that went historical must still verify; the one role power allowed
    ///      to retire a held proof is a compliance-key rotation once the previous-key overlap has ended (see the S4 rotation test).
    function submitPreparedExit() external {
        uint256 id = prepared.noteId;
        if (id == 0) return;
        bytes32[] memory pi = prepared.publicInputs;
        delete prepared;
        uint256 i = _indexOf(id);
        if (i == type(uint256).max) return;
        try pool.withdraw("", pi) {
            _settle(i);
        } catch (bytes memory reason) {
            lastBlockedReason = reason;
            if (_retiredByRotation(reason, pi)) {
                inFlightExitsRetiredByRotation++;
            } else {
                inFlightExitBlocked = true;
            }
        }
    }

    function acceptAdmin() external {
        if (pool.defaultAdmin() == address(this)) return;
        pool.acceptDefaultAdminTransfer();
    }

    function rotateComplianceKey(uint256 seed) external {
        uint256 i = seed % 4;
        pool.rotateComplianceKey(BjjPoints.x(i), BjjPoints.y(i));
    }

    function toggleModule() external {
        if (pool.settlementModule(address(module)).active)
            pool.disableModule(address(module));
        else pool.enableModule(address(module));
    }

    function grantAndRevokePauser(address who) external {
        if (who == address(0)) return;
        bytes32 role = pool.PAUSER_ROLE();
        pool.grantRole(role, who);
        if (who != address(this)) pool.revokeRole(role, who);
    }

    function _exitInputs(
        OpenNote memory n,
        uint256 which
    ) internal returns (bytes32[] memory pi) {
        (uint256 cx, uint256 cy, ) = pool.complianceKey();
        pi = _base(17);
        pi[0] = bytes32(n.value);
        pi[1] = bytes32(uint256(uint160(n.recipient)));
        pi[2] = bytes32(0);
        pi[3] = bytes32(cx);
        pi[4] = bytes32(cy);
        pi[5] = bytes32(nextNullifier++);
        pi[6] = pool.getCurrentRoot();
        pi[7] = bytes32(uint256(uint160(address(token(n.asset)))));
        pi[8] = _leaf(which + 7);
        pi[9] = _leaf(which + 8);
    }

    function _settle(uint256 i) internal {
        OpenNote memory n = open[i];
        withdrawn[n.asset] += n.value;
        credited[n.recipient][n.asset] += n.value;
        honestExits++;
        open[i] = open[open.length - 1];
        open.pop();
    }

    function _retiredByRotation(
        bytes memory reason,
        bytes32[] memory pi
    ) internal view returns (bool) {
        if (
            reason.length < 4 ||
            bytes4(reason) != DarkPool.ComplianceKeyStale.selector
        ) return false;
        (uint256 cx, uint256 cy, ) = pool.complianceKey();
        return uint256(pi[3]) != cx || uint256(pi[4]) != cy;
    }

    function _indexOf(uint256 id) internal view returns (uint256) {
        for (uint256 i = 0; i < open.length; i++) {
            if (open[i].id == id) return i;
        }
        return type(uint256).max;
    }

    function _leaf(uint256 seed) internal pure returns (bytes32) {
        return
            bytes32((uint256(keccak256(abi.encode(seed))) % (FIELD - 1)) + 1);
    }

    function _base(uint256 length) internal pure returns (bytes32[] memory pi) {
        pi = new bytes32[](length);
        for (uint256 i = 0; i < length; i++) {
            pi[i] = bytes32(uint256(i) + 1);
        }
    }
}

/**
 * @dev Security requirements at the contract layer:
 *      S1 per asset, no value is created or destroyed; S2 no note is spent twice (DarkPoolInvariant.t.sol);
 *      S3 value leaves only to the recipient a withdraw names (spend authority itself is a circuit property);
 *      S4 no party can freeze or redirect funds; S5 an exit is never blocked longer than EXIT_BOUND;
 *      S6 a single broken proof system cannot drain the pool; S7 every upgrade leaves an exit window.
 *      The `test_known*` tests pin a requirement today's contract does NOT meet; each must be inverted in the
 *      change that meets it.
 */
contract SecurityRequirementsInvariant {
    Vm internal constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    RoleHolderHandler internal handler;
    DarkPool internal pool;
    MockERC20 internal tokenA;
    MockERC20 internal tokenB;
    StubVerifier internal stub;
    /// @dev This contract is the pool's verifier registry; an exit-slot write must be the one it reports live.
    mapping(uint256 => address) public liveVerifier;

    function setUp() public {
        tokenA = new MockERC20("A", "A", 18);
        tokenB = new MockERC20("B", "B", 6);
        stub = new StubVerifier();
        address s = address(stub);
        DarkPool.InitParams memory p = DarkPool.InitParams({
            depositVerifier: s,
            withdrawVerifier: s,
            transferVerifier: s,
            joinVerifier: s,
            splitVerifier: s,
            publicClaimVerifier: s,
            withdrawMultisigVerifier: s,
            transferMultisigVerifier: s,
            splitMultisigVerifier: s,
            joinMultisigVerifier: s,
            compliancePkX: BjjPoints.x(0),
            compliancePkY: BjjPoints.y(0),
            initialAdminDelay: 0,
            initialAdmin: address(this),
            pauser: address(this),
            upgrader: address(this),
            verifierRegistry: address(this),
            hardPauser: address(0xBEEF)
        });
        pool = DarkPool(
            address(
                new ERC1967Proxy(
                    address(new DarkPool()),
                    abi.encodeCall(DarkPool.initialize, (p))
                )
            )
        );
        SettlementControllerHarness module = new SettlementControllerHarness(
            pool
        );
        pool.registerSettlementModule(
            address(module),
            s,
            2,
            4,
            0,
            300,
            NO_BOUND
        );
        handler = new RoleHolderHandler(pool, tokenA, tokenB, module);

        pool.grantRole(pool.UPGRADER_ROLE(), address(handler));
        pool.grantRole(pool.PAUSER_ROLE(), address(handler));
        pool.beginDefaultAdminTransfer(address(handler));
        vm.warp(block.timestamp + 1);
        handler.acceptAdmin();
        require(
            pool.defaultAdmin() == address(handler),
            "handler did not take the admin role"
        );
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    /// @dev S1: for each asset, what the pool holds is exactly what came in minus what left.
    function invariant_S1_poolHoldsDepositsMinusExitsPerAsset() public view {
        for (uint256 a = 0; a < ASSETS; a++) {
            require(
                handler.token(a).balanceOf(address(pool)) ==
                    handler.deposited(a) - handler.withdrawn(a),
                "S1: an asset's pool balance diverged from its deposits minus exits"
            );
        }
    }

    /// @dev S3 and S4 (redirect, confiscate): value leaves only to the recipient a withdraw names, in the asset
    ///      the note holds, never to a role.
    function invariant_S3_S4_valueLeavesOnlyToTheNamedRecipient() public view {
        for (uint256 a = 0; a < ASSETS; a++) {
            MockERC20 t = handler.token(a);
            require(
                t.balanceOf(address(0xA11CE)) ==
                    handler.credited(address(0xA11CE), a) &&
                    t.balanceOf(address(0xB0B)) ==
                    handler.credited(address(0xB0B), a),
                "S3: a recipient holds other than what its withdraws named"
            );
            require(
                t.balanceOf(address(this)) == 0 &&
                    t.balanceOf(address(handler)) == 0,
                "S4: a role holder received pool funds"
            );
        }
    }

    /// @dev S4 (freeze), zero proving latency: no role power short of a pause or an upgrade makes a freshly
    ///      proved exit revert.
    function invariant_S4_noRolePowerBlocksAFreshExit() public view {
        require(
            !handler.honestExitBlocked(),
            "S4: a role holder's action blocked an honest exit"
        );
    }

    /// @dev S4 (freeze), proof held across role actions: a root going historical never retires it, and no role
    ///      power short of a pause, an upgrade or a compliance-key rotation makes it revert.
    function invariant_S4_heldExitFailsOnlyOnKeyRotation() public view {
        require(
            !handler.inFlightExitBlocked(),
            "S4: a role holder's action blocked an exit proved earlier"
        );
    }

    function test_honestExitVectorExits() public {
        handler.deposit(41, false, false);
        handler.honestExit(0);
        require(
            handler.honestExits() == 1 && !handler.honestExitBlocked(),
            "the honest exit vector was rejected"
        );
        require(
            tokenA.balanceOf(address(0xA11CE)) == 42,
            "the honest exit paid the wrong amount"
        );
    }

    function test_heldExitSurvivesNewRootsAndPaysItsOwnAsset() public {
        handler.deposit(41, false, true);
        handler.prepareExit(0);
        handler.deposit(7, true, false);
        handler.deposit(9, true, true);
        handler.submitPreparedExit();
        require(
            handler.honestExits() == 1 && !handler.inFlightExitBlocked(),
            "an exit proved under a historical root was rejected"
        );
        require(
            tokenB.balanceOf(address(0xA11CE)) == 42 &&
                tokenA.balanceOf(address(0xA11CE)) == 0,
            "the held exit paid the wrong asset or amount"
        );
    }

    /// @dev S4 against a key rotation: the pool keeps accepting the previous key for COMPLIANCE_KEY_OVERLAP, so an
    ///      exit proved under the old key just before a rotation still lands inside the overlap.
    function test_S4_heldExitSurvivesARotationInsideTheOverlap() public {
        handler.deposit(41, false, false);
        handler.prepareExit(0);
        pool.rotateComplianceKey(BjjPoints.x(1), BjjPoints.y(1));
        handler.submitPreparedExit();
        require(
            handler.inFlightExitsRetiredByRotation() == 0 &&
                !handler.inFlightExitBlocked(),
            "an exit proved under the previous key was refused inside the overlap"
        );
        require(
            handler.honestExits() == 1 &&
                tokenA.balanceOf(address(0xA11CE)) == 42,
            "the held exit did not pay out inside the overlap"
        );
    }

    /// @dev S5 under a soft pause: the pause no longer refuses exits (the hatch stays open); a withdraw is bounded
    ///      only by the hatch outflow meter, so a single exit of the whole pool balance is metered, never paused.
    function test_S5_softPauseLeavesTheHatchOpenUnderItsOutflowMeter() public {
        handler.deposit(41, false, false);
        pool.pause();
        vm.warp(block.timestamp + EXIT_BOUND + 1 hours);
        handler.honestExit(0);
        require(
            bytes4(handler.lastBlockedReason()) !=
                PausableUpgradeable.EnforcedPause.selector,
            "a soft pause refused an exit"
        );
        require(
            handler.honestExits() == 1 ||
                bytes4(handler.lastBlockedReason()) ==
                ExitControls.HatchOutflowCapped.selector,
            "exit under a soft pause blocked by something other than the outflow meter"
        );
    }

    /// @dev S6 is NOT met today: one verifier gates every exit, so a broken proof system drains the pool. Invert
    ///      when a second, independent proof guards exits above a size.
    function test_knownGap_S6_oneAcceptingVerifierDrainsThePool() public {
        handler.deposit(999, false, false);
        uint256 held = tokenA.balanceOf(address(pool));
        (uint256 cx, uint256 cy, ) = pool.complianceKey();
        bytes32[] memory pi = new bytes32[](17);
        for (uint256 i = 0; i < 17; i++) pi[i] = bytes32(i + 1);
        pi[0] = bytes32(held);
        pi[1] = bytes32(uint256(uint160(address(0xBAD))));
        pi[2] = bytes32(0);
        pi[3] = bytes32(cx);
        pi[4] = bytes32(cy);
        pi[5] = bytes32(uint256(0xdead));
        pi[6] = pool.getCurrentRoot();
        pi[7] = bytes32(uint256(uint160(address(tokenA))));
        pool.withdraw("", pi);
        require(
            tokenA.balanceOf(address(pool)) == 0,
            "S6 now holds: invert this test"
        );
    }

    /// @dev S7 is NOT met inside the contract: a verifier swap takes effect in the same block, so the exit window
    ///      rests entirely on the deployment's timelock holding UPGRADER_ROLE. Invert when the contract itself
    ///      delays a swap.
    function test_knownGap_S7_verifierSwapIsInstantInContract() public {
        handler.deposit(41, false, false);
        address reverting = address(new RevertingVerifier());
        liveVerifier[CIRCUIT_WITHDRAW] = reverting;
        pool.setVerifier(CIRCUIT_WITHDRAW, reverting);
        handler.honestExit(0);
        require(
            handler.honestExitBlocked(),
            "S7 now holds in-contract: invert this test"
        );
        require(
            bytes4(handler.lastBlockedReason()) ==
                RevertingVerifier.VerifierNotConfigured.selector,
            "exit blocked by something other than the swapped verifier"
        );
    }

    /// @dev S7 is NOT met inside the contract for implementation upgrades either: `upgradeToAndCall` takes effect
    ///      in the same block, so an exit proved before it can revert at once. Invert when the contract itself
    ///      delays an upgrade.
    function test_knownGap_S7_implementationUpgradeIsInstantInContract()
        public
    {
        handler.deposit(41, false, false);
        handler.prepareExit(0);
        pool.upgradeToAndCall(address(new EmptyImplementation()), "");
        handler.submitPreparedExit();
        require(
            handler.inFlightExitBlocked(),
            "S7 now holds in-contract for upgrades: invert this test"
        );
        require(
            handler.lastBlockedReason().length == 0,
            "exit blocked by something other than the missing implementation"
        );
    }
}
