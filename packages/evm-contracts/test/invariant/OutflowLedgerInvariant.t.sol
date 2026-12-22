// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {IDarkPool} from "../../contracts/interfaces/IDarkPool.sol";
import {OutflowLedger} from "../../contracts/libraries/OutflowLedger.sol";
import {ExitQueue} from "../../contracts/exit/ExitQueue.sol";
import {IPoolGuards} from "../../contracts/interfaces/IPoolGuards.sol";
import {MockERC20} from "../../contracts/mocks/MockERC20.sol";
import {StubVerifier} from "../../contracts/mocks/StubVerifier.sol";
import {AcceptingRecipient} from "../../contracts/test/FeePairingTestContracts.sol";
import {IProofVerifier} from "../../contracts/interfaces/IProofVerifier.sol";
import {Keystore} from "../../contracts/keystore/Keystore.sol";
import {NoteLib} from "../../contracts/libraries/NoteLib.sol";
import {CIRCUIT_DEPOSIT, CIRCUIT_WITHDRAW} from "../../contracts/libraries/CircuitIds.sol";
import {StubStatements} from "./StubStatements.sol";
import {JubjubKeys} from "./JubjubKeys.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// @dev The pool with the hash exit's pay path exposed, so the ledger's invariants see the hash-exit share of a window.
///      The exit's own checks live in DarkPoolHashExitHarness; here only its payout through the guards runs.
contract HashExitPayerPool is DarkPool {
    // DarkPool's private OUTFLOW_LOCATION, recomputed by the same ERC-7201 rule.
    bytes32 private constant POOL_OUTFLOW_LOCATION =
        0xf1873f010b3f36d1b9166501a06a32c3ea42fdfeb791e092060305378d8c3d00;

    function payHashExit(
        address token,
        address to,
        uint256 amount
    ) external returns (uint256) {
        DarkPool.OutflowStorage storage o;
        assembly {
            o.slot := POOL_OUTFLOW_LOCATION
        }
        return
            OutflowLedger.payHashExit(
                o,
                _exitStorage(),
                token,
                to,
                amount,
                msg.sender,
                0
            );
    }
}

interface LedgerVm {
    function warp(uint256 newTimestamp) external;

    function prank(address sender) external;
}

LedgerVm constant LEDGER_VM = LedgerVm(
    address(uint160(uint256(keccak256("hevm cheat code"))))
);

uint256 constant LEDGER_FIELD = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

/**
 * @dev Drives deposits, withdraws to plain and contract recipients, queue releases, limit changes and time against a
 *      stub-verified pool with an exit queue, and checks every successful payout against the ledger's rule as it stood
 *      at that payout: net outflow at once within the instant cap, in total within the daily cap, both over the
 *      window's base and entries. The ghosts mirror the ledger from outside, so a change to the ledger's arithmetic
 *      shows as a breach.
 */
contract OutflowLedgerHandler {
    uint256 internal constant WINDOW = 1 days;
    uint256 internal constant MAX_VALUE = 5_000e18;
    uint256 internal constant MAX_WARP = 30 hours;
    address internal constant EOA_A = address(0xA11CE);
    address internal constant EOA_B = address(0xB0B);

    DarkPool public immutable pool;
    MockERC20 public immutable token;
    ExitQueue public immutable queue;
    address public immutable contractRecipient;

    struct Window {
        bool seen;
        uint256 base;
        uint256 inflow;
        uint256 instantOut;
        uint256 totalOut;
    }

    struct Booking {
        address recipient;
        uint256 value;
        uint256 bookedAt;
        bool released;
    }

    mapping(uint256 => Window) internal windows;
    Booking[] public bookings;

    uint256 public instantLimit;
    uint256 public dailyLimit;

    uint256 public valueIn;
    uint256 public paidAtOnce;
    uint256 public booked;
    uint256 public released;

    bool public limitBreach;
    bool public contractBooked;
    bool public releaseRefusedWhenDue;
    bool public releasedEarly;
    bool public outsiderMovedFunds;
    uint256 public payouts;
    uint256 public hashExitsPaid;
    uint256 public refunds;
    uint256 internal nonce;

    struct Escrow {
        IDarkPool.PostingTerms terms;
        uint256 value;
        bool closed;
    }

    Escrow[] internal escrows;

    constructor(
        DarkPool _pool,
        MockERC20 _token,
        ExitQueue _queue,
        address _contractRecipient,
        uint256 _instant,
        uint256 _daily
    ) {
        pool = _pool;
        token = _token;
        queue = _queue;
        contractRecipient = _contractRecipient;
        instantLimit = _instant;
        dailyLimit = _daily;
    }

    function deposit(uint256 valueSeed) external {
        uint256 value = (valueSeed % MAX_VALUE) + 1;
        token.mint(address(this), value);
        token.approve(address(pool), value);
        bytes32[] memory pi = _base(12);
        StubStatements.mint(pool, pi, CIRCUIT_DEPOSIT);
        pi[3] = _fresh();
        pi[4] = _fresh();
        pi[5] = bytes32(value);
        pi[6] = StubStatements.assetId(address(token));
        uint256 before = token.balanceOf(address(pool));
        try pool.deposit("", pi, StubStatements.openContext()) {
            Window storage w = _touch(before);
            w.inflow += value;
            valueIn += value;
        } catch {
            token.approve(address(pool), 0);
        }
    }

    function withdraw(uint256 valueSeed, uint8 recipientSeed) external {
        uint256 held = token.balanceOf(address(pool));
        if (held == 0) return;
        uint256 value = (valueSeed % held) + 1;
        address recipient = recipientSeed % 3 == 0
            ? contractRecipient
            : (recipientSeed % 3 == 1 ? EOA_A : EOA_B);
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
        pi[8] = _fresh();
        pi[10] = StubStatements.assetId(address(token));
        pi[11] = _fresh();
        pi[12] = _fresh();
        uint256 count = queue.payoutCount();
        try pool.withdraw("", pi, StubStatements.openContext(), bytes32(0)) {
            bool wasBooked = queue.payoutCount() == count + 1;
            _account(
                held,
                recipient,
                wasBooked ? 0 : value,
                wasBooked ? value : 0
            );
            if (wasBooked && recipient.code.length != 0) contractBooked = true;
        } catch {} // solhint-disable-line no-empty-blocks
    }

    /// @dev A public payer escrows for a partial note: an entry the window credits, refundable after its delay.
    function payPosting(uint256 valueSeed, uint8 refundSeed) external {
        uint256 value = (valueSeed % MAX_VALUE) + 1;
        token.mint(address(this), value);
        token.approve(address(pool), value);
        IDarkPool.PostingTerms memory t = IDarkPool.PostingTerms({
            core: uint256(_fresh()),
            assetId: uint256(StubStatements.assetId(address(token))),
            minValue: 1,
            refundTo: refundSeed % 2 == 0 ? EOA_A : EOA_B,
            expiry: uint64(block.timestamp + 1 hours)
        });
        uint256 before = token.balanceOf(address(pool));
        try pool.payPosting(t, value) {
            Window storage w = _touch(before);
            w.inflow += value;
            valueIn += value;
            escrows.push(Escrow(t, value, false));
        } catch {
            token.approve(address(pool), 0);
        }
    }

    /// @dev An escrow refund pays through the same ledger as a withdraw, with no proof behind it.
    function refundPosting(uint256 indexSeed) external {
        if (escrows.length == 0) return;
        Escrow storage e = escrows[indexSeed % escrows.length];
        uint256 held = token.balanceOf(address(pool));
        uint256 count = queue.payoutCount();
        try pool.refundPosting(e.terms, e.value) {
            if (e.closed) limitBreach = true;
            e.closed = true;
            bool wasBooked = queue.payoutCount() == count + 1;
            _account(
                held,
                e.terms.refundTo,
                wasBooked ? 0 : e.value,
                wasBooked ? e.value : 0
            );
            refunds += 1;
        } catch {} // solhint-disable-line no-empty-blocks
    }

    /// @dev A hash exit's payout through the guards: part at once, part booked, the rest left owed. Never more than
    ///      asked, and the at-once and booked parts are what the payout and the queue received.
    function hashExit(uint256 valueSeed, uint8 recipientSeed) external {
        uint256 held = token.balanceOf(address(pool));
        if (held == 0) return;
        uint256 value = (valueSeed % held) + 1;
        address recipient = recipientSeed % 2 == 0 ? EOA_A : EOA_B;
        uint256 count = queue.payoutCount();
        uint256 before = token.balanceOf(recipient);
        uint256 paid = HashExitPayerPool(payable(address(pool))).payHashExit(
            address(token),
            recipient,
            value
        );
        uint256 atOnce = token.balanceOf(recipient) - before;
        uint256 inQueue = queue.payoutCount() == count + 1
            ? queue.payout(count).value
            : 0;
        if (paid > value || paid != atOnce + inQueue) limitBreach = true;
        if (paid == 0) return;
        _account(held, recipient, atOnce, inQueue);
        hashExitsPaid += paid;
    }

    /// @dev Mirrors one payout into the window's ghost and checks it against the caps in force.
    function _account(
        uint256 held,
        address recipient,
        uint256 atOnce,
        uint256 inQueue
    ) internal {
        Window storage w = _touch(held);
        w.totalOut += atOnce + inQueue;
        if (inQueue != 0) {
            bookings.push(Booking(recipient, inQueue, block.timestamp, false));
            booked += inQueue;
        }
        if (atOnce != 0) {
            w.instantOut += atOnce;
            paidAtOnce += atOnce;
            if (w.instantOut > _cap(instantLimit, 200, w)) limitBreach = true;
        }
        if (w.totalOut > _cap(dailyLimit, 1_000, w)) limitBreach = true;
        payouts += 1;
    }

    function release(uint256 idSeed) external {
        uint256 n = bookings.length;
        if (n == 0) return;
        uint256 id = idSeed % n;
        Booking storage b = bookings[id];
        bool due = block.timestamp >= b.bookedAt + queue.delay();
        try queue.release(id) {
            if (!due || b.released) releasedEarly = true;
            b.released = true;
            released += b.value;
        } catch {
            if (due && !b.released) releaseRefusedWhenDue = true;
        }
    }

    function setLimits(uint256 instantSeed, uint256 dailySeed) external {
        uint256 daily = dailySeed % (2 * MAX_VALUE);
        uint256 instant = instantSeed % (daily + 1);
        IPoolGuards(address(pool)).setOutflowLimits(
            address(token),
            uint128(instant),
            uint128(daily)
        );
        instantLimit = instant;
        dailyLimit = daily;
    }

    /// @dev A caller without UPGRADER_ROLE tries every guard setter; none may land or move a token.
    function outsiderTries(uint256 seed) external {
        uint256 poolBefore = token.balanceOf(address(pool));
        uint256 queueBefore = token.balanceOf(address(queue));
        address outsider = address(
            uint160(uint256(keccak256(abi.encode(seed))))
        );
        LEDGER_VM.prank(outsider);
        try
            IPoolGuards(address(pool)).setOutflowLimits(
                address(token),
                type(uint128).max,
                type(uint128).max
            )
        {
            outsiderMovedFunds = true;
        } catch {} // solhint-disable-line no-empty-blocks
        LEDGER_VM.prank(outsider);
        try IPoolGuards(address(pool)).setExitQueue(address(queue)) {
            outsiderMovedFunds = true;
        } catch {} // solhint-disable-line no-empty-blocks
        if (
            token.balanceOf(address(pool)) != poolBefore ||
            token.balanceOf(address(queue)) != queueBefore
        ) outsiderMovedFunds = true;
    }

    function warp(uint256 seed) external {
        LEDGER_VM.warp(block.timestamp + (seed % MAX_WARP));
    }

    function bookingCount() external view returns (uint256) {
        return bookings.length;
    }

    function unreleased() external view returns (uint256) {
        return booked - released;
    }

    /// @dev The ledger's own first touch of a window: its base is the balance before the action that opened it.
    function _touch(uint256 balanceBefore) internal returns (Window storage w) {
        w = windows[block.timestamp / WINDOW];
        if (!w.seen) {
            w.seen = true;
            w.base = balanceBefore;
        }
    }

    function _cap(
        uint256 configured,
        uint256 floorBps,
        Window storage w
    ) internal view returns (uint256) {
        uint256 floor = (w.base * floorBps) / 10_000;
        return (configured > floor ? configured : floor) + w.inflow;
    }

    function _fresh() internal returns (bytes32) {
        nonce += 1;
        return
            bytes32(
                (uint256(keccak256(abi.encode("ledger", nonce))) %
                    (LEDGER_FIELD - 1)) + 1
            );
    }

    function _base(uint256 length) internal pure returns (bytes32[] memory pi) {
        pi = new bytes32[](length);
        for (uint256 i = 0; i < length; i++) pi[i] = bytes32(i + 1);
    }
}

contract OutflowLedgerInvariant {
    uint256 internal constant QUEUE_DELAY = 24 hours;
    uint256 internal constant INSTANT = 1_000e18;
    uint256 internal constant DAILY = 4_000e18;

    OutflowLedgerHandler internal handler;
    DarkPool internal pool;
    MockERC20 internal token;
    ExitQueue internal queue;

    function setUp() public {
        token = new MockERC20("A", "A", 18);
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
            compliancePkX: JubjubKeys.G_X,
            compliancePkY: JubjubKeys.G_Y,
            initialAdminDelay: 0,
            initialAdmin: address(this),
            pauser: address(this),
            upgrader: address(this),
            verifierRegistry: address(this),
            hardPauser: address(0xBEEF),
            complianceKeyVerifier: stub,
            complianceKeyProof: ""
        });
        pool = DarkPool(
            address(
                new ERC1967Proxy(
                    address(new HashExitPayerPool()),
                    abi.encodeCall(DarkPool.initialize, (p))
                )
            )
        );
        queue = new ExitQueue(address(pool), QUEUE_DELAY);
        IPoolGuards(address(pool)).setExitQueue(address(queue));
        IPoolGuards(address(pool)).setOutflowLimits(
            address(token),
            uint128(INSTANT),
            uint128(DAILY)
        );
        handler = new OutflowLedgerHandler(
            pool,
            token,
            queue,
            address(new AcceptingRecipient()),
            INSTANT,
            DAILY
        );
        pool.grantRole(pool.UPGRADER_ROLE(), address(handler));
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function invariant_everyPayoutWithinTheLimitInForce() public view {
        require(!handler.limitBreach(), "a payout passed the ledger's caps");
    }

    function invariant_contractRecipientNeverBooked() public view {
        require(!handler.contractBooked(), "a recipient with code was booked");
    }

    function invariant_duePayoutsReleaseAndNoneEarly() public view {
        require(
            !handler.releaseRefusedWhenDue(),
            "a due payout did not release"
        );
        require(!handler.releasedEarly(), "a payout released before its time");
    }

    function invariant_noOutsiderSetsAGuardOrMovesFunds() public view {
        require(
            !handler.outsiderMovedFunds(),
            "an outsider set a guard or moved funds"
        );
    }

    /// @dev Every token is either in the pool, owed by the queue, or paid out: nothing leaves around the ledger.
    function invariant_poolAndQueueConserveValue() public view {
        require(
            token.balanceOf(address(pool)) ==
                handler.valueIn() - handler.paidAtOnce() - handler.booked(),
            "the pool balance left the ledger's count"
        );
        require(
            token.balanceOf(address(queue)) == handler.unreleased() &&
                queue.owed(address(token)) == handler.unreleased(),
            "the queue holds other than what it owes"
        );
    }

    /// @dev Bookings never change: recipient, value and release time stay as booked, release time is the booking time
    ///      plus the fixed delay.
    function invariant_bookingsAreImmutable() public view {
        uint256 n = handler.bookingCount();
        require(queue.payoutCount() == n, "a booking the handler did not make");
        for (uint256 i = 0; i < n; i++) {
            (
                address recipient,
                uint256 value,
                uint256 bookedAt,
                bool wasReleased
            ) = handler.bookings(i);
            ExitQueue.Payout memory p = queue.payout(i);
            require(
                p.asset == address(token) &&
                    p.recipient == recipient &&
                    p.value == value &&
                    p.releaseAt == bookedAt + QUEUE_DELAY &&
                    p.released == wasReleased,
                "a booking changed"
            );
        }
    }

    /// @dev The handler swallows reverts, so the invariants hold vacuously if its statements stop landing: one
    ///      deterministic run shows a deposit, an instant exit, a booking, a refusal for a contract and a release.
    function test_handlerVectorsLand() public {
        handler.deposit(4_000e18 - 1);
        handler.warp(1 days);
        handler.withdraw(500e18 - 1, 1);
        handler.withdraw(1_500e18 - 1, 2);
        handler.withdraw(1_000e18 - 1, 0);
        handler.warp(QUEUE_DELAY);
        handler.release(0);
        require(
            handler.payouts() == 2 &&
                handler.bookingCount() == 1 &&
                handler.released() == 1_500e18 &&
                handler.paidAtOnce() == 500e18,
            "a handler vector did not land as expected"
        );
    }

    /// @dev The hash-exit and refund handlers land too: a hash exit at once, one split across the instant budget and
    ///      the queue, one booked whole once the instant budget is spent, and an escrow refund after its delay.
    function test_hashExitAndRefundVectorsLand() public {
        handler.deposit(4_000e18 - 1);
        handler.payPosting(100e18 - 1, 0);
        handler.warp(1 days);
        handler.hashExit(500e18 - 1, 0);
        handler.hashExit(1_500e18 - 1, 1);
        handler.hashExit(1_000e18 - 1, 0);
        require(
            handler.hashExitsPaid() == 3_000e18 &&
                handler.bookingCount() == 2 &&
                handler.booked() == 2_000e18,
            "a hash exit vector did not land as expected"
        );
        for (uint256 i; i < 6; ++i) handler.warp(25 hours);
        handler.refundPosting(0);
        require(handler.refunds() == 1, "the refund did not land");
    }

    /// @dev An adversary with notes worth B takes the whole daily limit at the start of every window and nothing
    ///      enters the pool; an honest exit of v to a plain address, retried each window, pays within
    ///      1 + floor(B / (L - v)) windows.
    function test_honestExitPaysWithinItsBound() public {
        uint256 adversary = 10_000e18;
        uint256 honest = 1_000e18;
        handler.deposit(5_000e18 - 1);
        handler.deposit(5_000e18 - 1);
        handler.deposit(honest - 1);
        require(
            token.balanceOf(address(pool)) == adversary + honest,
            "the pool does not hold the adversary's and the honest notes"
        );
        uint256 windows;
        while (true) {
            handler.warp(1 days);
            windows += 1;
            uint256 room = DAILY;
            uint256 left = token.balanceOf(address(pool)) - honest;
            if (left > 0) handler.withdraw((left < room ? left : room) - 1, 1);
            uint256 before = handler.payouts();
            handler.withdraw(honest - 1, 2);
            if (handler.payouts() == before + 1) break;
            require(windows < 16, "the honest exit never paid");
        }
        require(windows > 1, "the adversary never held the honest exit");
        require(
            windows <= 1 + adversary / (DAILY - honest),
            "the honest exit waited past its bound"
        );
    }
}
