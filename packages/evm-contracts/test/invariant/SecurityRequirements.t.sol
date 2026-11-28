// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {MockERC20} from "../../contracts/mocks/MockERC20.sol";
import {StubVerifier} from "../../contracts/mocks/StubVerifier.sol";
import {RevertingVerifier} from "../../contracts/verifiers-stub/RevertingVerifier.sol";
import {SettlementControllerHarness} from "../../contracts/test/SettlementHarness.sol";
import {NO_BOUND} from "../../contracts/interfaces/IDarkPoolSettlement.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
}

uint256 constant FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
uint256 constant CIRCUIT_WITHDRAW = 1;
uint256 constant EXIT_BOUND = 72 hours;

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

/**
 * @dev Users deposit and exit; every role holder (admin, pauser, upgrader in one actor) uses every power that
 *      is not an upgrade (a verifier or implementation swap, covered by S7) and not a pause (covered by S5).
 *      Behind an accepting verifier the proof is out of scope, so what is measured is what the contract lets a
 *      role do to a user who holds a valid proof: an honest exit must never fail, and value may leave only to
 *      the recipient a withdraw names.
 */
contract RoleHolderHandler {
    uint256 internal constant MAX_VALUE = 1e21;

    address internal constant RECIPIENT_A = address(0xA11CE);
    address internal constant RECIPIENT_B = address(0xB0B);

    DarkPool public immutable pool;
    MockERC20 public immutable token;
    SettlementControllerHarness public immutable module;

    struct OpenNote {
        uint256 value;
        address recipient;
    }

    OpenNote[] internal open;
    uint256 internal nextNullifier = 1;

    uint256 public deposited;
    uint256 public withdrawn;
    mapping(address => uint256) public credited;
    uint256 public honestExits;
    bool public honestExitBlocked;
    bytes public lastBlockedReason;

    constructor(
        DarkPool _pool,
        MockERC20 _token,
        SettlementControllerHarness _module
    ) {
        pool = _pool;
        token = _token;
        module = _module;
    }

    function deposit(uint256 valueSeed, bool toB) external {
        uint256 value = (valueSeed % MAX_VALUE) + 1;
        token.mint(address(this), value);
        token.approve(address(pool), value);
        (uint256 cx, uint256 cy, ) = pool.complianceKey();
        bytes32[] memory pi = _base(13);
        pi[0] = bytes32(cx);
        pi[1] = bytes32(cy);
        pi[2] = _leaf(valueSeed);
        pi[3] = _leaf(valueSeed + 1);
        pi[4] = bytes32(value);
        pi[5] = bytes32(uint256(uint160(address(token))));
        pool.deposit("", pi);
        deposited += value;
        open.push(OpenNote(value, toB ? RECIPIENT_B : RECIPIENT_A));
    }

    /// @dev The user side: spends one open note in full with a fresh nullifier, under the current compliance key
    ///      and root, i.e. exactly what an honest prover would submit. Any revert is a blocked exit.
    function honestExit(uint256 which) external {
        if (open.length == 0) return;
        uint256 i = which % open.length;
        OpenNote memory n = open[i];
        (uint256 cx, uint256 cy, ) = pool.complianceKey();
        bytes32[] memory pi = _base(17);
        pi[0] = bytes32(n.value);
        pi[1] = bytes32(uint256(uint160(n.recipient)));
        pi[2] = bytes32(0);
        pi[3] = bytes32(cx);
        pi[4] = bytes32(cy);
        pi[5] = bytes32(nextNullifier++);
        pi[6] = pool.getCurrentRoot();
        pi[7] = bytes32(uint256(uint160(address(token))));
        pi[8] = _leaf(which + 7);
        pi[9] = _leaf(which + 8);
        try pool.withdraw("", pi) {
            withdrawn += n.value;
            credited[n.recipient] += n.value;
            honestExits++;
            open[i] = open[open.length - 1];
            open.pop();
        } catch (bytes memory reason) {
            honestExitBlocked = true;
            lastBlockedReason = reason;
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

/// @dev Security requirements S1-S7 at the contract layer. The three `test_known*` tests pin a requirement
///      today's contract does NOT meet; each must be inverted in the change that meets it.
contract SecurityRequirementsInvariant {
    Vm internal constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    RoleHolderHandler internal handler;
    DarkPool internal pool;
    MockERC20 internal token;
    StubVerifier internal stub;

    function setUp() public {
        token = new MockERC20("A", "A", 18);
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
            upgrader: address(this)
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
        handler = new RoleHolderHandler(pool, token, module);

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

    /// @dev S1 at the contract layer: per asset, what the pool holds is exactly what came in minus what left.
    function invariant_S1_poolHoldsDepositsMinusExits() public view {
        require(
            token.balanceOf(address(pool)) ==
                handler.deposited() - handler.withdrawn(),
            "S1: pool balance diverged from deposits minus exits"
        );
    }

    /// @dev S3 and S4 (redirect, confiscate): value leaves only to the recipient a withdraw names, never to a role.
    function invariant_S3_S4_valueLeavesOnlyToTheNamedRecipient() public view {
        require(
            token.balanceOf(address(0xA11CE)) ==
                handler.credited(address(0xA11CE)) &&
                token.balanceOf(address(0xB0B)) ==
                handler.credited(address(0xB0B)),
            "S3: a recipient holds other than what its withdraws named"
        );
        require(
            token.balanceOf(address(this)) == 0 &&
                token.balanceOf(address(handler)) == 0,
            "S4: a role holder received pool funds"
        );
    }

    /// @dev S4 (freeze): no role power short of a pause or an upgrade makes an honest exit revert.
    function invariant_S4_noRolePowerBlocksAnHonestExit() public view {
        require(
            !handler.honestExitBlocked(),
            "S4: a role holder's action blocked an honest exit"
        );
    }

    function test_honestExitVectorExits() public {
        handler.deposit(41, false);
        handler.honestExit(0);
        require(
            handler.honestExits() == 1 && !handler.honestExitBlocked(),
            "the honest exit vector was rejected"
        );
        require(
            token.balanceOf(address(0xA11CE)) == 42,
            "the honest exit paid the wrong amount"
        );
    }

    /// @dev S5 is NOT met today: a pause has no time bound and blocks every exit. Invert when an exit stays
    ///      open (or the pause lapses) within EXIT_BOUND of a pause.
    function test_knownViolation_S5_pauseBlocksExitsPast72Hours() public {
        handler.deposit(41, false);
        pool.pause();
        vm.warp(block.timestamp + EXIT_BOUND + 1 hours);
        handler.honestExit(0);
        require(handler.honestExitBlocked(), "S5 now holds: invert this test");
        require(
            bytes4(handler.lastBlockedReason()) ==
                PausableUpgradeable.EnforcedPause.selector,
            "exit blocked by something other than the pause"
        );
    }

    /// @dev S6 is NOT met today: one verifier gates every exit, so a broken proof system drains the pool. Invert
    ///      when a second, independent proof guards exits above a size.
    function test_knownGap_S6_oneAcceptingVerifierDrainsThePool() public {
        handler.deposit(999, false);
        uint256 held = token.balanceOf(address(pool));
        (uint256 cx, uint256 cy, ) = pool.complianceKey();
        bytes32[] memory pi = new bytes32[](17);
        for (uint256 i = 0; i < 17; i++) pi[i] = bytes32(i + 1);
        pi[0] = bytes32(held);
        pi[1] = bytes32(uint256(uint160(address(0xBAD))));
        pi[3] = bytes32(cx);
        pi[4] = bytes32(cy);
        pi[5] = bytes32(uint256(0xdead));
        pi[6] = pool.getCurrentRoot();
        pi[7] = bytes32(uint256(uint160(address(token))));
        pool.withdraw("", pi);
        require(
            token.balanceOf(address(pool)) == 0,
            "S6 now holds: invert this test"
        );
    }

    /// @dev S7 is NOT met inside the contract: a verifier swap takes effect in the same block, so the exit window
    ///      rests entirely on the deployment's timelock holding UPGRADER_ROLE. Invert when the contract itself
    ///      delays a swap.
    function test_knownGap_S7_verifierSwapIsInstantInContract() public {
        handler.deposit(41, false);
        pool.setVerifier(CIRCUIT_WITHDRAW, address(new RevertingVerifier()));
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
}
