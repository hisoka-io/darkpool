// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {IProofVerifier} from "../../contracts/interfaces/IProofVerifier.sol";
import {IPoolGuards} from "../../contracts/interfaces/IPoolGuards.sol";
import {Keystore} from "../../contracts/keystore/Keystore.sol";
import {ExitQueue} from "../../contracts/exit/ExitQueue.sol";
import {VerifierRegistry, IVerifierSlots} from "../../contracts/governance/VerifierRegistry.sol";
import {StubVerifier} from "../../contracts/mocks/StubVerifier.sol";
import {MockERC20} from "../../contracts/mocks/MockERC20.sol";
import {RevertingVerifier} from "../../contracts/verifiers-stub/RevertingVerifier.sol";
import {SecondProofTestVerifier} from "../../contracts/test/SecondProofTestVerifier.sol";
import {NoteLib} from "../../contracts/libraries/NoteLib.sol";
import {CIRCUIT_COMPLIANCE_KEY, CIRCUIT_DEPOSIT, CIRCUIT_DUAL_PROOF, CIRCUIT_POSTING, CIRCUIT_WITHDRAW} from "../../contracts/libraries/CircuitIds.sol";
import {StubStatements} from "./StubStatements.sol";
import {JubjubKeys} from "./JubjubKeys.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

interface GuardsVm {
    function warp(uint256 newTimestamp) external;

    function roll(uint256 newHeight) external;

    function prank(address sender) external;

    function expectEmit(address emitter) external;
}

/// @dev Gives the registry's governor an address with code; every governor call is pranked from it.
contract GuardsGovernor {}

/**
 * @dev A stub-verified pool bound to a real verifier registry, with one token, an exit queue, outflow limits, the
 *      freeze power (a freeze Safe, a sunset, a key root of two-share secrets) and helpers that build statements the
 *      pool accepts. Instant budget INSTANT and daily limit DAILY per window; the queue delay is QUEUE_DELAY.
 */
abstract contract GuardsFixture {
    GuardsVm internal constant vm =
        GuardsVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 internal constant FIELD =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 internal constant QUEUE_DELAY = 24 hours;
    uint256 internal constant INSTANT = 1_000e18;
    uint256 internal constant DAILY = 4_000e18;
    uint256 internal constant SECRETS = 4;

    address internal constant COUNCIL = address(0xBEEF);
    address internal constant GUARDIAN = address(0x6A2D);
    address internal constant SAFE = address(0x5AFE);
    address internal constant EOA = address(0xA11CE);
    bytes32 internal constant FREEZER_ROLE = keccak256("FREEZER_ROLE");

    DarkPool internal pool;
    IPoolGuards internal guards;
    VerifierRegistry internal registry;
    MockERC20 internal token;
    ExitQueue internal queue;
    address internal governor;
    address internal heldShut;
    uint256 internal nonce;

    bytes32[SECRETS] internal shareOne;
    bytes32[SECRETS] internal shareTwo;
    bytes32[SECRETS] internal leaves;
    bytes32 internal keyRoot;

    function setUp() public virtual {
        governor = address(new GuardsGovernor());
        heldShut = address(new RevertingVerifier());
        address stub = address(new StubVerifier());
        VerifierRegistry.Registration[]
            memory genesis = new VerifierRegistry.Registration[](
                CIRCUIT_POSTING + 2
            );
        address[CIRCUIT_POSTING + 1] memory v;
        for (uint256 c; c <= CIRCUIT_POSTING; ++c) {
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
        genesis[CIRCUIT_POSTING + 1] = VerifierRegistry.Registration({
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
            keystore: address(
                new Keystore(
                    IProofVerifier(stub),
                    IProofVerifier(stub),
                    6 hours
                )
            ),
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
        guards = IPoolGuards(address(pool));
        token = new MockERC20("T", "T", 18);
        queue = new ExitQueue(address(pool), QUEUE_DELAY);
        guards.setExitQueue(address(queue));
        guards.setOutflowLimits(
            address(token),
            uint128(INSTANT),
            uint128(DAILY)
        );
        pool.grantRole(FREEZER_ROLE, SAFE);
        if (freezePower())
            guards.setFreezeSunset(uint64(block.timestamp + 300 days));
        for (uint256 i; i < SECRETS; ++i) {
            shareOne[i] = keccak256(abi.encode("share one", i));
            shareTwo[i] = keccak256(abi.encode("share two", i));
            leaves[i] = secretLeaf(shareOne[i], shareTwo[i]);
        }
        keyRoot = hashPair(
            hashPair(leaves[0], leaves[1]),
            hashPair(leaves[2], leaves[3])
        );
        guards.setFreezeKeyRoot(keyRoot);
        vm.warp(block.timestamp + 1 days);
    }

    /// @dev Whether setUp gives the freeze power a sunset; without one no freeze can be raised.
    function freezePower() internal pure virtual returns (bool) {
        return true;
    }

    function secretLeaf(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(a, b))));
    }

    /// @dev OpenZeppelin MerkleProof's commutative pair hash.
    function hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return
            a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    function secretProof(
        uint256 i
    ) internal view returns (bytes32[] memory proof) {
        proof = new bytes32[](2);
        proof[0] = leaves[i ^ 1];
        uint256 other = i < 2 ? 2 : 0;
        proof[1] = hashPair(leaves[other], leaves[other + 1]);
    }

    function commitment(
        uint256 i,
        bytes32 trigger,
        bytes32 evidence
    ) internal view returns (bytes32) {
        return
            keccak256(abi.encode(shareOne[i], shareTwo[i], trigger, evidence));
    }

    function deposit(uint256 value) internal {
        token.mint(address(this), value);
        token.approve(address(pool), value);
        bytes32[] memory pi = _base(12);
        StubStatements.mint(pool, pi, CIRCUIT_DEPOSIT);
        pi[3] = fresh();
        pi[4] = fresh();
        pi[5] = bytes32(value);
        pi[6] = StubStatements.assetId(address(token));
        pool.deposit("", pi, StubStatements.openContext());
    }

    function tryDeposit(uint256 value) internal returns (bytes memory err) {
        token.mint(address(this), value);
        token.approve(address(pool), value);
        bytes32[] memory pi = _base(12);
        StubStatements.mint(pool, pi, CIRCUIT_DEPOSIT);
        pi[3] = fresh();
        pi[4] = fresh();
        pi[5] = bytes32(value);
        pi[6] = StubStatements.assetId(address(token));
        (bool ok, bytes memory ret) = address(pool).call(
            abi.encodeCall(
                DarkPool.deposit,
                ("", pi, StubStatements.openContext())
            )
        );
        if (!ok) {
            token.approve(address(pool), 0);
            return ret;
        }
    }

    function withdrawStatement(
        address recipient,
        uint256 value
    ) internal returns (bytes32[] memory) {
        return withdrawStatement(recipient, value, bytes32(0));
    }

    function withdrawStatement(
        address recipient,
        uint256 value,
        bytes32 intent
    ) internal returns (bytes32[] memory pi) {
        pi = _base(18);
        StubStatements.spend(
            pool,
            pi,
            CIRCUIT_WITHDRAW,
            NoteLib.withdrawActionParams(recipient, intent),
            9
        );
        pi[6] = bytes32(uint256(uint160(recipient)));
        pi[7] = bytes32(value);
        pi[8] = fresh();
        pi[10] = StubStatements.assetId(address(token));
        pi[11] = fresh();
        pi[12] = fresh();
    }

    /// @dev Empty on success, else the revert data.
    function tryWithdraw(bytes32[] memory pi) internal returns (bytes memory) {
        return tryWithdraw(pi, bytes32(0));
    }

    function tryWithdraw(
        bytes32[] memory pi,
        bytes32 intent
    ) internal returns (bytes memory err) {
        (bool ok, bytes memory ret) = address(pool).call(
            abi.encodeCall(
                DarkPool.withdraw,
                ("", pi, StubStatements.openContext(), intent)
            )
        );
        if (!ok) {
            require(ret.length >= 4, "a withdraw reverted without a reason");
            return ret;
        }
    }

    function withdrawErr(
        address recipient,
        uint256 value
    ) internal returns (bytes memory) {
        return tryWithdraw(withdrawStatement(recipient, value));
    }

    function selectorOf(bytes memory err) internal pure returns (bytes4) {
        return err.length < 4 ? bytes4(0) : bytes4(err);
    }

    function fresh() internal returns (bytes32) {
        nonce += 1;
        return
            bytes32(
                (uint256(keccak256(abi.encode("guards", nonce))) %
                    (FIELD - 1)) + 1
            );
    }

    function _base(uint256 length) internal pure returns (bytes32[] memory pi) {
        pi = new bytes32[](length);
        for (uint256 i = 0; i < length; i++) pi[i] = bytes32(i + 1);
    }

    /// @dev Registers a fresh keyed second verifier through the governor and makes it live.
    function activateSecondVerifier(
        bytes32 key
    ) internal returns (SecondProofTestVerifier second) {
        second = new SecondProofTestVerifier(key);
        bytes32[] memory statement = new bytes32[](1);
        statement[0] = bytes32(uint256(7));
        bytes memory proof = second.proofFor(statement[0]);
        vm.prank(governor);
        registry.register(
            VerifierRegistry.Registration({
                verifier: address(second),
                circuitId: uint8(CIRCUIT_DUAL_PROOF),
                statementVersion: 1,
                proofSystem: keccak256("test.keyed"),
                keyHash: key,
                kindMask: 0
            }),
            proof,
            statement
        );
        vm.prank(governor);
        registry.activate(address(second));
    }
}
