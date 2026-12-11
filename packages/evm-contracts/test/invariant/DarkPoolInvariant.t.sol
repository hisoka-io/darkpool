// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {MockERC20} from "../../contracts/mocks/MockERC20.sol";
import {MockFeeOnTransferERC20} from "../../contracts/mocks/MockFeeOnTransferERC20.sol";
import {StubVerifier} from "../../contracts/mocks/StubVerifier.sol";
import {SettlementControllerHarness} from "../../contracts/test/SettlementHarness.sol";
import {NO_BOUND} from "../../contracts/interfaces/IDarkPoolSettlement.sol";
import {IProofVerifier} from "../../contracts/interfaces/IProofVerifier.sol";
import {Keystore} from "../../contracts/keystore/Keystore.sol";
import {NoteLib} from "../../contracts/libraries/NoteLib.sol";
import {IDarkPool} from "../../contracts/interfaces/IDarkPool.sol";
// solhint-disable-next-line max-line-length
import {CIRCUIT_DEPOSIT, CIRCUIT_WITHDRAW, CIRCUIT_TRANSFER, CIRCUIT_JOIN, CIRCUIT_SPLIT, CIRCUIT_POSTING} from "../../contracts/libraries/CircuitIds.sol";
import {StubStatements} from "./StubStatements.sol";
import {IPoolGuards} from "../../contracts/interfaces/IPoolGuards.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

uint256 constant FEE_TOKEN_BPS = 50;
uint128 constant MAX128 = type(uint128).max;

interface PoolVm {
    function warp(uint256 newTimestamp) external;
}

PoolVm constant VM = PoolVm(
    address(uint160(uint256(keccak256("hevm cheat code"))))
);

/**
 * @dev Drives every DarkPool entry point that moves value or burns a nullifier, behind a verifier that accepts
 *      unconditionally. Per-note value conservation is a circuit property and is therefore out of reach here;
 *      what is in reach is the contract's own ledger discipline, so the handler mirrors the ERC20 sites
 *      (deposit and escrow in, withdraw and refund out) into ghost totals the invariants reconcile against the real
 *      token balance. Escrows draw their core from a small space so payments collide on a leaf, and time warps
 *      carry them past their refund opening.
 */
contract DarkPoolHandler {
    uint256 internal constant FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    // Nullifiers are drawn from a deliberately tiny space so the fuzzer collides inside a single
    // run; a wide space would make a replay attempt statistically unreachable and the double-spend invariants
    // vacuous.
    uint256 internal constant NULLIFIER_SPACE = 48;
    uint256 internal constant MAX_VALUE = 1e21;
    uint256 internal constant MIN_FEE_VALUE = 10_000 / FEE_TOKEN_BPS;

    address internal constant RECIPIENT_A = address(0xA11CE);
    address internal constant RECIPIENT_B = address(0xB0B);
    address internal constant RECIPIENT_C = address(0xCA11);

    DarkPool public immutable pool;
    MockERC20 public immutable tokenA;
    MockERC20 public immutable tokenB;
    MockFeeOnTransferERC20 public immutable feeToken;
    SettlementControllerHarness public immutable settlementModule;

    mapping(address => uint256) public valueIn;
    mapping(address => uint256) public valueOut;

    bytes32[] public spentNullifiers;
    mapping(bytes32 => bool) internal nullifierRecorded;
    bool public doubleSpendObserved;

    uint256 internal constant CORE_SPACE = 4;
    uint256 internal constant ESCROW_TERM = 1 days;
    uint256 internal constant MAX_WARP = 200 hours;

    enum EscrowState {
        Open,
        Completed,
        Refunded
    }

    struct Escrow {
        IDarkPool.PostingTerms terms;
        uint256 value;
        address token;
        EscrowState state;
    }

    Escrow[] internal escrows;
    /// @dev Escrowed value per token not yet completed or refunded, by the handler's own count.
    mapping(address => uint256) public escrowOpen;
    /// @dev Set if an escrow closed twice, a payment, completion or refund moved other than its exact value, or a
    ///      completion ran under a refunded escrow.
    bool public escrowBreach;

    uint256 public feeTokenDepositsAccepted;
    uint256 public settlesAccepted;
    /// @dev Accepted calls per circuit id, so a test can show each handler vector lands.
    mapping(uint256 => uint256) public accepted;

    constructor(
        DarkPool _pool,
        MockERC20 _tokenA,
        MockERC20 _tokenB,
        MockFeeOnTransferERC20 _feeToken,
        SettlementControllerHarness _settlementModule
    ) {
        pool = _pool;
        tokenA = _tokenA;
        tokenB = _tokenB;
        feeToken = _feeToken;
        settlementModule = _settlementModule;
    }

    function deposit(
        uint256 valueSeed,
        uint256 leafSeed,
        bool useTokenB
    ) external {
        MockERC20 token = useTokenB ? tokenB : tokenA;
        uint256 value = (valueSeed % MAX_VALUE) + 1;
        token.mint(address(this), value);
        token.approve(address(pool), value);

        bytes32[] memory pi = _depositStatement(
            address(token),
            value,
            leafSeed
        );

        try pool.deposit("", pi, StubStatements.openContext()) {
            accepted[CIRCUIT_DEPOSIT] += 1;
            valueIn[address(token)] += value;
        } catch {
            token.approve(address(pool), 0);
        }
    }

    /// @dev Floored at MIN_FEE_VALUE so `value * feeBps / 10000` never rounds to zero; below that floor the mock
    ///      charges no fee and the deposit is a legitimate full-value transfer, not a guard bypass.
    function depositFeeOnTransfer(
        uint256 valueSeed,
        uint256 leafSeed
    ) external {
        uint256 value = (valueSeed % MAX_VALUE) + MIN_FEE_VALUE;
        feeToken.mint(address(this), value);
        feeToken.approve(address(pool), value);

        bytes32[] memory pi = _depositStatement(
            address(feeToken),
            value,
            leafSeed
        );

        try pool.deposit("", pi, StubStatements.openContext()) {
            feeTokenDepositsAccepted += 1;
            valueIn[address(feeToken)] += value;
        } catch {
            feeToken.approve(address(pool), 0);
        }
    }

    function withdraw(
        uint256 valueSeed,
        uint256 nullifierSeed,
        uint256 leafSeed,
        uint256 recipientSeed,
        bool useTokenB
    ) external {
        MockERC20 token = useTokenB ? tokenB : tokenA;
        uint256 held = token.balanceOf(address(pool));
        // Half the draws exceed the pool balance so the over-withdraw path is exercised, not just the happy one.
        uint256 value = valueSeed % (held * 2 + 1);
        bytes32 nullifier = _nullifier(nullifierSeed);

        address recipient = _recipient(recipientSeed);
        bytes32[] memory pi = _base(18);
        StubStatements.spend(
            pool,
            pi,
            CIRCUIT_WITHDRAW,
            NoteLib.withdrawActionParams(recipient, bytes32(0)),
            9
        );
        pi[6] = bytes32(uint256(uint160(recipient)));
        pi[7] = bytes32(value);
        pi[8] = nullifier;
        pi[10] = StubStatements.assetId(address(token));
        pi[11] = _leaf(leafSeed);
        pi[12] = _leaf(leafSeed + 1);

        try pool.withdraw("", pi, StubStatements.openContext(), bytes32(0)) {
            accepted[CIRCUIT_WITHDRAW] += 1;
            valueOut[address(token)] += value;
            _recordNullifier(nullifier);
        } catch {} // solhint-disable-line no-empty-blocks
    }

    function privateTransfer(uint256 nullifierSeed, uint256 leafSeed) external {
        bytes32 nullifier = _nullifier(nullifierSeed);

        bytes32[] memory pi = _base(26);
        StubStatements.spend(pool, pi, CIRCUIT_TRANSFER, bytes32(0), 7);
        pi[6] = nullifier;
        pi[8] = _leaf(leafSeed);
        pi[9] = _leaf(leafSeed + 1);
        pi[19] = _leaf(leafSeed + 2);
        pi[20] = _leaf(leafSeed + 3);

        try pool.privateTransfer("", pi, StubStatements.openContext()) {
            accepted[CIRCUIT_TRANSFER] += 1;
            _recordNullifier(nullifier);
        } catch {} // solhint-disable-line no-empty-blocks
    }

    function split(uint256 nullifierSeed, uint256 leafSeed) external {
        bytes32 nullifier = _nullifier(nullifierSeed);

        bytes32[] memory pi = _base(22);
        StubStatements.spend(pool, pi, CIRCUIT_SPLIT, bytes32(0), 7);
        pi[6] = nullifier;
        pi[8] = _leaf(leafSeed);
        pi[9] = _leaf(leafSeed + 1);
        pi[15] = _leaf(leafSeed + 2);
        pi[16] = _leaf(leafSeed + 3);

        try pool.split("", pi, StubStatements.openContext()) {
            accepted[CIRCUIT_SPLIT] += 1;
            _recordNullifier(nullifier);
        } catch {} // solhint-disable-line no-empty-blocks
    }

    function join(
        uint256 nullifierSeedA,
        uint256 nullifierSeedB,
        uint256 leafSeed
    ) external {
        bytes32 nullifierA = _nullifier(nullifierSeedA);
        bytes32 nullifierB = _nullifier(nullifierSeedB);

        bytes32[] memory pi = _base(16);
        StubStatements.spend(pool, pi, CIRCUIT_JOIN, bytes32(0), 8);
        pi[6] = nullifierA;
        pi[7] = nullifierB;
        pi[9] = _leaf(leafSeed);
        pi[10] = _leaf(leafSeed + 1);

        try pool.join("", pi, StubStatements.openContext()) {
            accepted[CIRCUIT_JOIN] += 1;
            _recordNullifier(nullifierA);
            _recordNullifier(nullifierB);
        } catch {} // solhint-disable-line no-empty-blocks
    }

    /// @dev A registered two-in, four-out module with two module words (the Kage layout) settling through the hook:
    ///      [0..5] the first party's spend words, [6..9] the second's, [10,11] module words, [12,13] nullifiers,
    ///      [14] root, outputs from 15.
    function settle(
        uint256 nullifierSeedA,
        uint256 nullifierSeedB,
        uint256 leafSeed
    ) external {
        bytes32 takerNullifier = _nullifier(nullifierSeedA);
        bytes32 makerNullifier = _nullifier(nullifierSeedB);

        bytes32[] memory pi = _base(43);
        StubStatements.spend(pool, pi, 0, bytes32(0), 14);
        for (uint256 i = 0; i < 4; i++) pi[6 + i] = pi[i];
        pi[12] = takerNullifier;
        pi[13] = makerNullifier;
        for (uint256 j = 0; j < 4; j++) {
            pi[15 + 7 * j] = _leaf(leafSeed + 2 * j);
            pi[16 + 7 * j] = _leaf(leafSeed + 2 * j + 1);
        }

        try settlementModule.settle("", pi) {
            settlesAccepted += 1;
            _recordNullifier(takerNullifier);
            _recordNullifier(makerNullifier);
        } catch {} // solhint-disable-line no-empty-blocks
    }

    function payPosting(
        uint256 coreSeed,
        uint256 valueSeed,
        uint256 refundSeed,
        bool useTokenB
    ) external {
        MockERC20 token = useTokenB ? tokenB : tokenA;
        // A few values only, so two payments into one core collide on a leaf.
        uint256 value = (valueSeed % 3) + 1;
        token.mint(address(this), value);
        token.approve(address(pool), value);
        IDarkPool.PostingTerms memory t = IDarkPool.PostingTerms({
            core: uint256(_leaf(coreSeed % CORE_SPACE)),
            assetId: uint256(StubStatements.assetId(address(token))),
            minValue: 1,
            refundTo: _recipient(refundSeed),
            expiry: uint64(block.timestamp + ESCROW_TERM)
        });
        uint256 held = token.balanceOf(address(pool));
        try pool.payPosting(t, value) {
            accepted[CIRCUIT_POSTING] += 1;
            if (token.balanceOf(address(pool)) != held + value)
                escrowBreach = true;
            escrows.push(Escrow(t, value, address(token), EscrowState.Open));
            valueIn[address(token)] += value;
            escrowOpen[address(token)] += value;
        } catch {
            token.approve(address(pool), 0);
        }
    }

    function completePosting(uint256 indexSeed) external {
        if (escrows.length == 0) return;
        Escrow storage e = escrows[indexSeed % escrows.length];
        uint256 held = MockERC20(e.token).balanceOf(address(pool));
        try pool.completePosting(e.terms, e.value, _posting(e.terms)) {
            if (
                e.state != EscrowState.Open ||
                MockERC20(e.token).balanceOf(address(pool)) != held
            ) escrowBreach = true;
            e.state = EscrowState.Completed;
            escrowOpen[e.token] -= e.value;
        } catch {} // solhint-disable-line no-empty-blocks
    }

    function refundPosting(uint256 indexSeed) external {
        if (escrows.length == 0) return;
        Escrow storage e = escrows[indexSeed % escrows.length];
        MockERC20 token = MockERC20(e.token);
        uint256 before = token.balanceOf(e.terms.refundTo);
        try pool.refundPosting(e.terms, e.value) {
            if (
                e.state != EscrowState.Open ||
                block.timestamp < uint256(e.terms.expiry) + 144 hours ||
                token.balanceOf(e.terms.refundTo) != before + e.value
            ) escrowBreach = true;
            e.state = EscrowState.Refunded;
            escrowOpen[e.token] -= e.value;
            valueOut[e.token] += e.value;
        } catch {} // solhint-disable-line no-empty-blocks
    }

    function warp(uint256 seed) external {
        VM.warp(block.timestamp + (seed % MAX_WARP));
    }

    function escrowCount() external view returns (uint256) {
        return escrows.length;
    }

    function escrowState(uint256 i) external view returns (EscrowState) {
        return escrows[i].state;
    }

    /// @dev [0] bound over the terms, [1,2] compliance key, [3] core, [4] eph_x, [5..9] canonical cipher words.
    function _posting(
        IDarkPool.PostingTerms memory t
    ) internal view returns (IDarkPool.Posting memory p) {
        bytes32[] memory pi = _base(10);
        (uint256 cx, uint256 cy, ) = pool.complianceKey();
        pi[1] = bytes32(cx);
        pi[2] = bytes32(cy);
        pi[0] = StubStatements.bound(
            pool,
            CIRCUIT_POSTING,
            NoteLib.postingActionParams(
                t.core,
                t.assetId,
                t.minValue,
                t.refundTo,
                t.expiry
            )
        );
        pi[3] = bytes32(t.core);
        p.publicInputs = pi;
        p.ctx = StubStatements.openContext();
    }

    function spentNullifierCount() external view returns (uint256) {
        return spentNullifiers.length;
    }

    function _recordNullifier(bytes32 nullifier) internal {
        if (nullifierRecorded[nullifier]) {
            doubleSpendObserved = true;
            return;
        }
        nullifierRecorded[nullifier] = true;
        spentNullifiers.push(nullifier);
    }

    /// @dev Non-zero and in-field: MerkleTreeLib rejects the zero leaf and Field.toField rejects >= FIELD, so a
    ///      raw seed would revert at the tree instead of reaching the effects under test.
    function _leaf(uint256 seed) internal pure returns (bytes32) {
        return
            bytes32((uint256(keccak256(abi.encode(seed))) % (FIELD - 1)) + 1);
    }

    function _nullifier(uint256 seed) internal pure returns (bytes32) {
        return bytes32((seed % NULLIFIER_SPACE) + 1);
    }

    function _recipient(uint256 seed) internal pure returns (address) {
        uint256 which = seed % 3;
        if (which == 0) return RECIPIENT_A;
        if (which == 1) return RECIPIENT_B;
        return RECIPIENT_C;
    }

    function _depositStatement(
        address token,
        uint256 value,
        uint256 leafSeed
    ) internal view returns (bytes32[] memory pi) {
        pi = _base(12);
        StubStatements.mint(pool, pi, CIRCUIT_DEPOSIT);
        pi[3] = _leaf(leafSeed);
        pi[4] = _leaf(leafSeed + 1);
        pi[5] = bytes32(value);
        pi[6] = StubStatements.assetId(token);
    }

    function _base(uint256 length) internal pure returns (bytes32[] memory pi) {
        pi = new bytes32[](length);
        for (uint256 i = 0; i < length; i++) {
            pi[i] = bytes32(uint256(i) + 1);
        }
    }
}

contract DarkPoolInvariant {
    uint256 internal constant GEN_X = 1;
    uint256 internal constant GEN_Y =
        17631683881184975370165255887551781615748388533673675138860;

    DarkPoolHandler internal handler;
    DarkPool internal pool;
    MockERC20 internal tokenA;
    MockERC20 internal tokenB;
    MockFeeOnTransferERC20 internal feeToken;

    function setUp() public {
        tokenA = new MockERC20("A", "A", 18);
        tokenB = new MockERC20("B", "B", 6);
        feeToken = new MockFeeOnTransferERC20("F", "F", 18, FEE_TOKEN_BPS);

        address stub = address(new StubVerifier());
        DarkPool.InitParams memory p = DarkPool.InitParams({
            depositVerifier: stub,
            withdrawVerifier: stub,
            transferVerifier: stub,
            joinVerifier: stub,
            splitVerifier: stub,
            postingVerifier: stub,
            keystore: address(
                new Keystore(
                    IProofVerifier(stub),
                    IProofVerifier(stub),
                    6 hours
                )
            ),
            compliancePkX: GEN_X,
            compliancePkY: GEN_Y,
            initialAdminDelay: 0,
            initialAdmin: address(this),
            pauser: address(this),
            upgrader: address(this),
            verifierRegistry: address(this),
            hardPauser: address(0xBEEF)
        });

        address impl = address(new DarkPool());
        pool = DarkPool(
            address(
                new ERC1967Proxy(impl, abi.encodeCall(DarkPool.initialize, (p)))
            )
        );
        SettlementControllerHarness module = new SettlementControllerHarness(
            pool
        );
        pool.registerSettlementModule(
            address(module),
            stub,
            2,
            4,
            2,
            300,
            NO_BOUND
        );
        // This suite reconciles the pool's token sites; the outflow ledger's own invariants are OutflowLedgerInvariant.
        IPoolGuards guards = IPoolGuards(address(pool));
        guards.setOutflowLimits(address(tokenA), MAX128, MAX128);
        guards.setOutflowLimits(address(tokenB), MAX128, MAX128);
        guards.setOutflowLimits(address(feeToken), MAX128, MAX128);
        handler = new DarkPoolHandler(pool, tokenA, tokenB, feeToken, module);
    }

    /// @dev The tokens expose a permissionless mint(), so the fuzzer must be confined to the handler or it would
    ///      credit the pool behind the ledger's back and the balance equality below would be meaningless.
    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function invariant_poolSolvency() public view {
        _assertSolvent(address(tokenA));
        _assertSolvent(address(tokenB));
        _assertSolvent(address(feeToken));
    }

    function invariant_noValueMint() public view {
        require(
            handler.valueOut(address(tokenA)) <=
                handler.valueIn(address(tokenA)),
            "tokenA paid out more than came in"
        );
        require(
            handler.valueOut(address(tokenB)) <=
                handler.valueIn(address(tokenB)),
            "tokenB paid out more than came in"
        );
        require(
            handler.valueOut(address(feeToken)) <=
                handler.valueIn(address(feeToken)),
            "feeToken paid out more than came in"
        );
    }

    function invariant_noNullifierDoubleSpend() public view {
        require(
            !handler.doubleSpendObserved(),
            "a spent nullifier was accepted twice"
        );
        uint256 n = handler.spentNullifierCount();
        for (uint256 i = 0; i < n; i++) {
            require(
                pool.isNullifierSpent(handler.spentNullifiers(i)),
                "a spent nullifier was un-marked"
            );
        }
    }

    /// @dev Every escrow closes once, by completion or by refund from REFUND_DELAY after its expiry, and moves exactly
    ///      its value: in at payment, nothing at completion, out to its refund address at refund.
    function invariant_escrowsCloseOnceForTheirExactValue() public view {
        require(!handler.escrowBreach(), "an escrow moved or closed wrongly");
    }

    function invariant_feeOnTransferNeverCredited() public view {
        require(
            handler.feeTokenDepositsAccepted() == 0,
            "fee-on-transfer deposit was credited"
        );
    }

    /// @dev The handler swallows every revert, so the ledger invariants hold vacuously if a guard starts rejecting
    ///      the handler's statements. One deterministic call per entrypoint proves each statement lands.
    function test_handlerStatementsLand() public {
        handler.deposit(1e18, 3, false);
        handler.withdraw(5, 9, 11, 0, false);
        handler.privateTransfer(12, 13);
        handler.split(14, 15);
        handler.join(16, 17, 18);
        handler.payPosting(1, 2, 0, false);
        handler.payPosting(1, 2, 1, false);
        handler.completePosting(0);
        handler.warp(1 days + 144 hours);
        handler.refundPosting(1);
        handler.refundPosting(0);
        require(
            handler.accepted(CIRCUIT_DEPOSIT) == 1 &&
                handler.accepted(CIRCUIT_WITHDRAW) == 1 &&
                handler.accepted(CIRCUIT_TRANSFER) == 1 &&
                handler.accepted(CIRCUIT_SPLIT) == 1 &&
                handler.accepted(CIRCUIT_JOIN) == 1 &&
                handler.accepted(CIRCUIT_POSTING) == 2,
            "a handler statement was rejected"
        );
        require(
            handler.escrowState(0) == DarkPoolHandler.EscrowState.Completed &&
                handler.escrowState(1) ==
                DarkPoolHandler.EscrowState.Refunded &&
                !handler.escrowBreach() &&
                handler.escrowOpen(address(tokenA)) == 0,
            "the escrow vector did not complete one and refund the other"
        );
    }

    /// @dev The handler swallows every settle revert, so the settle invariants hold vacuously if a guard starts
    ///      rejecting the handler's vector. One deterministic call proves the vector settles.
    function test_handlerSettleVectorSettles() public {
        uint256 leavesBefore = pool.getNextLeafIndex();
        handler.settle(1, 2, 7);
        require(
            handler.settlesAccepted() == 1,
            "handler settle vector was rejected"
        );
        require(
            pool.getNextLeafIndex() == leavesBefore + 4,
            "settle did not insert four outputs"
        );
        require(
            pool.isNullifierSpent(handler.spentNullifiers(0)) &&
                pool.isNullifierSpent(handler.spentNullifiers(1)),
            "settle did not spend both nullifiers"
        );
    }

    function _assertSolvent(address token) internal view {
        require(
            MockERC20(token).balanceOf(address(pool)) ==
                handler.valueIn(token) - handler.valueOut(token),
            "pool balance diverged from the deposited-minus-withdrawn ledger"
        );
    }
}
