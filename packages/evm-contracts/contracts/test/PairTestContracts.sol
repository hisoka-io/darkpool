// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IDarkPoolSettlement} from "../interfaces/IDarkPoolSettlement.sol";
import {IDarkPoolPairSettlement} from "../interfaces/IDarkPoolPairSettlement.sol";

interface IModulePool is IDarkPoolSettlement, IDarkPoolPairSettlement {}

/// @notice Test-only verifier whose proof of a statement is the keccak256 hash of its packed words: it accepts any
///         statement proven as it stands and no statement changed after proving.
contract StatementHashVerifier {
    function verify(
        bytes calldata proof,
        bytes32[] calldata statement
    ) external pure returns (bool) {
        return
            proof.length == 32 &&
            bytes32(proof) == keccak256(abi.encodePacked(statement));
    }
}

/// @notice Test-only compliance key verifier: StatementHashVerifier's rule for a statement of two words, under code
///         of its own, so a pool holds it in the key proof's slot beside a pair module on StatementHashVerifier.
contract KeyHashVerifier {
    function verify(
        bytes calldata proof,
        bytes32[] calldata statement
    ) external pure returns (bool) {
        return
            statement.length == 2 &&
            proof.length == 32 &&
            bytes32(proof) == keccak256(abi.encodePacked(statement));
    }
}

/// @notice Test-only module controller: forwards one proof or a pair to the pool with no gate of its own.
contract PairControllerHarness {
    IModulePool public immutable POOL;

    constructor(IModulePool pool) {
        POOL = pool;
    }

    function settle(
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external {
        POOL.settle(proof, publicInputs);
    }

    function settlePair(
        IDarkPoolPairSettlement.Side calldata a,
        IDarkPoolPairSettlement.Side calldata b
    ) external {
        POOL.settlePair(a, b);
    }
}

/// @notice Test-only token whose `transferFrom` calls a pair controller, so a deposit's token pull re-enters the pool
///         through `settlePair` while the deposit holds the reentrancy lock.
contract PairReentrantToken {
    PairControllerHarness public immutable CONTROLLER;
    IDarkPoolPairSettlement.Side private _a;
    IDarkPoolPairSettlement.Side private _b;

    constructor(PairControllerHarness controller) {
        CONTROLLER = controller;
    }

    function setPair(
        IDarkPoolPairSettlement.Side calldata a,
        IDarkPoolPairSettlement.Side calldata b
    ) external {
        _a = a;
        _b = b;
    }

    function balanceOf(address) external pure returns (uint256) {
        return 0;
    }

    function transferFrom(address, address, uint256) external returns (bool) {
        CONTROLLER.settlePair(_a, _b);
        return true;
    }
}

/// @notice Test-only stand-in for the pool surface the verifier registry drives, whose pair check a test sets:
///         accept everything, refuse only a side given twice, or revert without data on a side given twice.
contract PairCheckPoolMock {
    error PairNullifierRepeated(bytes32 nullifier);

    struct Module {
        address verifier;
        uint8 nullifierCount;
        uint8 outputCount;
        uint8 extraCount;
        uint32 maxPast;
        uint32 maxFuture;
        bool active;
    }

    uint8 public constant ACCEPT_ALL = 0;
    uint8 public constant REFUSE_REPEATED = 1;
    uint8 public constant REVERT_EMPTY = 2;

    address public immutable COUNCIL;
    uint8 public mode;
    mapping(address => Module) private _modules;

    constructor(address council) {
        COUNCIL = council;
    }

    function setMode(uint8 mode_) external {
        mode = mode_;
    }

    function hasRole(
        bytes32 role,
        address account
    ) external view returns (bool) {
        return
            role == keccak256("VERIFIER_REGISTRY_ROLE") || account == COUNCIL;
    }

    function verifier(uint256) external pure returns (address) {
        return address(0);
    }

    function exitState()
        external
        pure
        returns (uint256, uint256, uint256, uint256, bool, uint256, uint256)
    {
        return (0, 0, 0, 0, false, 0, 0);
    }

    function registerSettlementModule(
        address controller,
        address moduleVerifier,
        uint8 nullifierCount,
        uint8 outputCount,
        uint8 extraCount,
        uint32 maxPast,
        uint32 maxFuture
    ) external {
        _modules[controller] = Module(
            moduleVerifier,
            nullifierCount,
            outputCount,
            extraCount,
            maxPast,
            maxFuture,
            true
        );
    }

    function settlementModule(
        address controller
    ) external view returns (Module memory) {
        return _modules[controller];
    }

    function checkPair(
        address,
        IDarkPoolPairSettlement.Side calldata a,
        IDarkPoolPairSettlement.Side calldata b
    ) external view {
        if (mode == ACCEPT_ALL) return;
        if (keccak256(a.proof) != keccak256(b.proof)) return;
        if (mode == REFUSE_REPEATED)
            revert PairNullifierRepeated(a.publicInputs[6]);
        // solhint-disable-next-line reason-string, gas-custom-errors
        revert();
    }
}
