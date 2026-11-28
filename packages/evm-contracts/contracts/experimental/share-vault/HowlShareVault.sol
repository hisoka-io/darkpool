// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ERC4626} from "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";
import {IERC4626} from "@openzeppelin/contracts/interfaces/IERC4626.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/**
 * @title HowlShareVault
 * @notice One non-rebasing ERC-4626 share vault per asset over one ERC-4626 venue, with an idle buffer. Shares
 *         are an ordinary ERC-20, so a shielded note holds them like any other token.
 * @dev Only deposits can pause. Share transfers, withdraw, redeem and redeemInKind never pause, and
 *      redeemInKind needs no venue liquidity, so a holder always has a way out. The owner cannot move backing.
 *      The fee is a share of yield above a per-share high-water mark, minted as shares; it is never charged on
 *      deposit, mint, withdraw or redeem amounts. First-depositor inflation is closed twice: virtual shares
 *      (OpenZeppelin decimals offset) and dead shares seeded at construction.
 */
contract HowlShareVault is ERC4626, Ownable2Step, ReentrancyGuard {
    using Math for uint256;
    using SafeERC20 for IERC20;

    error ZeroAddress();
    error ZeroSeed();
    error ZeroShares();
    error VenueAssetMismatch(address venueAsset, address vaultAsset);
    error FeeAboveCap(uint256 requestedBps, uint256 capBps);
    error BufferAboveMax(uint256 requestedBps, uint256 maxBps);
    error NoPendingFee();
    error FeeIncreaseNotReady(uint256 eta, uint256 nowTs);
    error FeeIncreaseLapsed(uint256 lastAcceptable, uint256 nowTs);

    event FeeAccrued(
        address indexed recipient,
        uint256 feeShares,
        uint256 totalAssets
    );
    event FeeIncreaseProposed(uint256 feeBps, uint256 eta);
    event FeeSet(uint256 feeBps);
    event FeeRecipientSet(address recipient);
    event DepositsPausedSet(bool paused);
    event BufferSet(uint256 bufferBps);
    event Rebalanced(uint256 idleBefore, uint256 idleAfter);
    event RedeemedInKind(
        address indexed caller,
        address indexed receiver,
        address indexed owner,
        uint256 shares,
        uint256 assetsOut,
        uint256 venueSharesOut
    );

    uint8 private constant OFFSET = 6;
    uint256 private constant WAD = 1e18;
    uint256 private constant BPS = 10_000;

    /// @notice Code cap on the yield fee. No owner action can exceed it.
    uint256 public constant MAX_FEE_BPS = 1_500;
    /// @notice A fee increase waits this long, longer than the 72 h hard-pause bound, so holders can leave first.
    uint256 public constant FEE_INCREASE_DELAY = 7 days;
    /// @notice A scheduled increase not accepted within this window after its eta lapses and must be proposed again.
    uint256 public constant FEE_ACCEPT_WINDOW = 7 days;
    uint256 public constant MAX_BUFFER_BPS = BPS;
    address public constant DEAD_SHARES_HOLDER =
        0x000000000000000000000000000000000000dEaD;

    IERC4626 public immutable VENUE;

    address public feeRecipient;
    uint16 public feeBps;
    uint16 public pendingFeeBps;
    uint16 public bufferBps;
    bool public depositsPaused;
    uint256 public pendingFeeEta;
    /// @notice Assets per share, WAD-scaled, over virtual totals; yield is fee-bearing only above it.
    uint256 public highWaterMark;

    constructor(
        IERC20 asset_,
        IERC4626 venue_,
        string memory name_,
        string memory symbol_,
        address owner_,
        address feeRecipient_,
        uint16 feeBps_,
        uint16 bufferBps_,
        uint256 seedAssets_
    ) ERC4626(asset_) ERC20(name_, symbol_) Ownable(owner_) {
        if (address(venue_) == address(0) || feeRecipient_ == address(0))
            revert ZeroAddress();
        if (venue_.asset() != address(asset_))
            revert VenueAssetMismatch(venue_.asset(), address(asset_));
        if (feeBps_ > MAX_FEE_BPS) revert FeeAboveCap(feeBps_, MAX_FEE_BPS);
        if (bufferBps_ > MAX_BUFFER_BPS)
            revert BufferAboveMax(bufferBps_, MAX_BUFFER_BPS);
        if (seedAssets_ == 0) revert ZeroSeed();
        VENUE = venue_;
        feeRecipient = feeRecipient_;
        feeBps = feeBps_;
        bufferBps = bufferBps_;

        asset_.safeTransferFrom(msg.sender, address(this), seedAssets_);
        _mint(DEAD_SHARES_HOLDER, seedAssets_ * 10 ** OFFSET);
        highWaterMark = _pricePerShare(seedAssets_, totalSupply());
    }

    /// @notice Idle underlying plus the venue position valued at the venue's own rate.
    function totalAssets() public view override returns (uint256) {
        return
            IERC20(asset()).balanceOf(address(this)) +
            VENUE.convertToAssets(VENUE.balanceOf(address(this)));
    }

    function maxDeposit(
        address receiver
    ) public view override returns (uint256) {
        return depositsPaused ? 0 : super.maxDeposit(receiver);
    }

    function maxMint(address receiver) public view override returns (uint256) {
        return depositsPaused ? 0 : super.maxMint(receiver);
    }

    /// @notice Bounded by what can leave in cash now: idle plus what the venue releases. redeemInKind has no bound.
    function maxRedeem(address owner) public view override returns (uint256) {
        uint256 liquid = IERC20(asset()).balanceOf(address(this)) +
            VENUE.maxWithdraw(address(this));
        return
            Math.min(
                balanceOf(owner),
                _convertToShares(liquid, Math.Rounding.Floor)
            );
    }

    function deposit(
        uint256 assets,
        address receiver
    ) public override nonReentrant returns (uint256) {
        _accrueFee();
        return super.deposit(assets, receiver);
    }

    function mint(
        uint256 shares,
        address receiver
    ) public override nonReentrant returns (uint256) {
        _accrueFee();
        return super.mint(shares, receiver);
    }

    function withdraw(
        uint256 assets,
        address receiver,
        address owner
    ) public override nonReentrant returns (uint256) {
        _accrueFee();
        return super.withdraw(assets, receiver, owner);
    }

    function redeem(
        uint256 shares,
        address receiver,
        address owner
    ) public override nonReentrant returns (uint256) {
        _accrueFee();
        return super.redeem(shares, receiver, owner);
    }

    /// @notice Burn `shares` for their pro-rata slice of idle underlying and venue shares. Works with the venue
    ///         at full utilisation and while deposits are paused.
    function redeemInKind(
        uint256 shares,
        address receiver,
        address owner
    )
        external
        nonReentrant
        returns (uint256 assetsOut, uint256 venueSharesOut)
    {
        if (shares == 0) revert ZeroShares();
        if (receiver == address(0)) revert ZeroAddress();
        _accrueFee();
        uint256 supply = totalSupply() + 10 ** OFFSET;
        assetsOut = IERC20(asset()).balanceOf(address(this)).mulDiv(
            shares,
            supply
        );
        venueSharesOut = VENUE.balanceOf(address(this)).mulDiv(shares, supply);
        address caller = _msgSender();
        if (caller != owner) _spendAllowance(owner, caller, shares);
        _burn(owner, shares);
        if (assetsOut > 0) IERC20(asset()).safeTransfer(receiver, assetsOut);
        if (venueSharesOut > 0)
            IERC20(address(VENUE)).safeTransfer(receiver, venueSharesOut);
        emit RedeemedInKind(
            caller,
            receiver,
            owner,
            shares,
            assetsOut,
            venueSharesOut
        );
    }

    /// @notice Move idle underlying toward the buffer target. Permissionless; while deposits are paused it only
    ///         pulls from the venue, never pushes into it. A venue at its supply cap takes what it can.
    function rebalance() external nonReentrant {
        IERC20 underlying = IERC20(asset());
        uint256 idle = underlying.balanceOf(address(this));
        uint256 target = totalAssets().mulDiv(bufferBps, BPS);
        if (idle > target && !depositsPaused) {
            uint256 excess = Math.min(
                idle - target,
                VENUE.maxDeposit(address(this))
            );
            if (excess > 0) {
                underlying.forceApprove(address(VENUE), excess);
                VENUE.deposit(excess, address(this));
            }
        } else if (idle < target) {
            uint256 pull = Math.min(
                target - idle,
                VENUE.maxWithdraw(address(this))
            );
            if (pull > 0) VENUE.withdraw(pull, address(this), address(this));
        }
        emit Rebalanced(idle, underlying.balanceOf(address(this)));
    }

    /// @notice Pending fee shares at the current venue valuation, as accrual would mint them now.
    function pendingFeeShares() external view returns (uint256 feeShares) {
        (feeShares, ) = _pendingFee();
    }

    /// @notice Lower the fee now, or schedule an increase that takes effect after FEE_INCREASE_DELAY.
    function proposeFee(uint16 newFeeBps) external onlyOwner {
        if (newFeeBps > MAX_FEE_BPS) revert FeeAboveCap(newFeeBps, MAX_FEE_BPS);
        _accrueFee();
        if (newFeeBps <= feeBps) {
            feeBps = newFeeBps;
            pendingFeeBps = 0;
            pendingFeeEta = 0;
            emit FeeSet(newFeeBps);
            return;
        }
        pendingFeeBps = newFeeBps;
        pendingFeeEta = block.timestamp + FEE_INCREASE_DELAY;
        emit FeeIncreaseProposed(newFeeBps, pendingFeeEta);
    }

    /// @notice Apply a scheduled increase within its acceptance window. Yield earned before this call is charged at
    ///         the old rate.
    function acceptFee() external onlyOwner {
        if (pendingFeeEta == 0) revert NoPendingFee();
        if (block.timestamp > pendingFeeEta + FEE_ACCEPT_WINDOW)
            revert FeeIncreaseLapsed(
                pendingFeeEta + FEE_ACCEPT_WINDOW,
                block.timestamp
            );
        if (block.timestamp < pendingFeeEta)
            revert FeeIncreaseNotReady(pendingFeeEta, block.timestamp);
        _accrueFee();
        feeBps = pendingFeeBps;
        pendingFeeBps = 0;
        pendingFeeEta = 0;
        emit FeeSet(feeBps);
    }

    function setFeeRecipient(address recipient) external onlyOwner {
        if (recipient == address(0)) revert ZeroAddress();
        _accrueFee();
        feeRecipient = recipient;
        emit FeeRecipientSet(recipient);
    }

    function setDepositsPaused(bool paused) external onlyOwner {
        depositsPaused = paused;
        emit DepositsPausedSet(paused);
    }

    function setBufferBps(uint16 newBufferBps) external onlyOwner {
        if (newBufferBps > MAX_BUFFER_BPS)
            revert BufferAboveMax(newBufferBps, MAX_BUFFER_BPS);
        bufferBps = newBufferBps;
        emit BufferSet(newBufferBps);
    }

    function _decimalsOffset() internal pure override returns (uint8) {
        return OFFSET;
    }

    /// @dev Conversions price in the fee accrual would mint now, so previews match the call that follows.
    function _convertToShares(
        uint256 assets,
        Math.Rounding rounding
    ) internal view override returns (uint256) {
        (uint256 feeShares, uint256 total) = _pendingFee();
        return
            assets.mulDiv(
                totalSupply() + feeShares + 10 ** OFFSET,
                total + 1,
                rounding
            );
    }

    function _convertToAssets(
        uint256 shares,
        Math.Rounding rounding
    ) internal view override returns (uint256) {
        (uint256 feeShares, uint256 total) = _pendingFee();
        return
            shares.mulDiv(
                total + 1,
                totalSupply() + feeShares + 10 ** OFFSET,
                rounding
            );
    }

    /// @dev Pulls the cash shortfall from the venue; maxRedeem already refused anything the venue cannot release.
    function _transferOut(address to, uint256 assets) internal override {
        uint256 idle = IERC20(asset()).balanceOf(address(this));
        if (idle < assets)
            VENUE.withdraw(assets - idle, address(this), address(this));
        super._transferOut(to, assets);
    }

    function _accrueFee() private {
        (uint256 feeShares, uint256 total) = _pendingFee();
        if (feeShares > 0) {
            _mint(feeRecipient, feeShares);
            emit FeeAccrued(feeRecipient, feeShares, total);
        }
        uint256 price = _pricePerShare(total, totalSupply());
        if (price > highWaterMark) highWaterMark = price;
    }

    /// @dev Fee assets = feeBps of the gain above the mark; fee shares are sized so they are worth exactly that
    ///      after minting. Every step rounds down, toward the holders.
    function _pendingFee()
        private
        view
        returns (uint256 feeShares, uint256 total)
    {
        total = totalAssets();
        uint256 supply = totalSupply() + 10 ** OFFSET;
        uint256 price = (total + 1).mulDiv(WAD, supply);
        uint256 mark = highWaterMark;
        if (feeBps == 0 || price <= mark) return (0, total);
        uint256 feeAssets = (price - mark).mulDiv(supply, WAD).mulDiv(
            feeBps,
            BPS
        );
        if (feeAssets == 0) return (0, total);
        feeShares = feeAssets.mulDiv(supply, total + 1 - feeAssets);
    }

    function _pricePerShare(
        uint256 total,
        uint256 supply
    ) private pure returns (uint256) {
        return (total + 1).mulDiv(WAD, supply + 10 ** OFFSET);
    }
}
