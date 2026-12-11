// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

uint256 constant EXIT_QUEUE_MAX_DELAY = 72 hours;

/**
 * @title ExitQueue
 * @notice Holds the payouts the pool books past its instant outflow budget and pays each one to its recorded
 *         recipient `delay` after it was booked. Anyone may release a due payout. The contract has no owner, no
 *         admin and no upgrade path, so no power can change, cancel, hold or redirect a booking, and no upgrade of
 *         the pool reaches the tokens held here.
 * @dev The delay is fixed per queue, so release times follow booking order. Each payout releases on its own: one
 *      that its token refuses to pay (an issuer blocking its recipient) holds no other. The pool sends the tokens
 *      before it books, and a booking is accepted only while this contract's balance of the asset covers everything
 *      it owes in that asset.
 */
contract ExitQueue {
    using SafeERC20 for IERC20;

    /// @notice The longest delay a queue may carry: one closure episode.
    uint256 public constant MAX_DELAY = EXIT_QUEUE_MAX_DELAY;

    /// @notice The only contract that may book a payout.
    address public immutable pool;
    /// @notice How long after its booking a payout becomes releasable.
    uint256 public immutable delay;

    /// @dev `released` sits in the first slot beside the asset, so a release writes one warm slot.
    struct Payout {
        address asset;
        uint64 releaseAt;
        bool released;
        address recipient;
        uint256 value;
    }

    Payout[] private _payouts;
    /// @notice What the queue still owes per asset: the sum of every booked payout not yet released.
    mapping(address => uint256) public owed;

    error ZeroPool();
    error DelayAboveMax(uint256 delay, uint256 maxDelay);
    error NotPool(address caller);
    error ZeroPayout();
    error ZeroRecipient();
    error BookingUnfunded(address asset, uint256 held, uint256 owed);
    error UnknownPayout(uint256 id);
    error PayoutNotDue(uint256 id, uint256 releaseAt);
    error PayoutAlreadyReleased(uint256 id);

    event PayoutBooked(
        uint256 indexed id,
        address indexed asset,
        address indexed recipient,
        uint256 value,
        uint256 releaseAt
    );
    event PayoutReleased(
        uint256 indexed id,
        address indexed recipient,
        uint256 value,
        address by
    );

    constructor(address pool_, uint256 delay_) {
        if (pool_ == address(0)) revert ZeroPool();
        if (delay_ > MAX_DELAY) revert DelayAboveMax(delay_, MAX_DELAY);
        pool = pool_;
        delay = delay_;
    }

    /// @notice Book `value` of `asset` for `recipient`, releasable `delay` from now. Only the pool books, after it
    ///         has sent the tokens here.
    function book(
        address asset,
        address recipient,
        uint256 value
    ) external returns (uint256 id) {
        if (msg.sender != pool) revert NotPool(msg.sender);
        if (value == 0) revert ZeroPayout();
        if (recipient == address(0)) revert ZeroRecipient();
        uint256 due = owed[asset] + value;
        uint256 held = IERC20(asset).balanceOf(address(this));
        if (held < due) revert BookingUnfunded(asset, held, due);
        owed[asset] = due;
        id = _payouts.length;
        uint256 releaseAt = block.timestamp + delay;
        _payouts.push(
            Payout({
                asset: asset,
                releaseAt: uint64(releaseAt),
                released: false,
                recipient: recipient,
                value: value
            })
        );
        emit PayoutBooked(id, asset, recipient, value, releaseAt);
    }

    /// @notice Pay booked payout `id` to its recorded recipient, once, from its release time. Anyone may call it.
    function release(uint256 id) external {
        if (id >= _payouts.length) revert UnknownPayout(id);
        Payout storage p = _payouts[id];
        if (p.released) revert PayoutAlreadyReleased(id);
        if (block.timestamp < p.releaseAt) revert PayoutNotDue(id, p.releaseAt);
        p.released = true;
        uint256 value = p.value;
        owed[p.asset] -= value;
        IERC20(p.asset).safeTransfer(p.recipient, value);
        emit PayoutReleased(id, p.recipient, value, msg.sender);
    }

    /// @notice Booked payout `id` as recorded; it never changes after booking except for `released`.
    function payout(uint256 id) external view returns (Payout memory) {
        if (id >= _payouts.length) revert UnknownPayout(id);
        return _payouts[id];
    }

    /// @notice How many payouts were ever booked; ids run from 0 to this minus one.
    function payoutCount() external view returns (uint256) {
        return _payouts.length;
    }
}
