// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ERC4626} from "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

interface IMintableERC20 {
    function mint(address to, uint256 amount) external;
}

/**
 * @dev Test-only ERC-4626 lending venue. `accrueInterest` mints underlying into the venue (yield), `realiseLoss`
 *      sends underlying away (bad debt), and `setLiquidity` caps what withdraw and redeem can release, the way
 *      100% utilisation does on a lending market, and `setSupplyCap` bounds deposits. Shares stay transferable at
 *      any utilisation.
 */
contract MockYieldVenue is ERC4626 {
    using SafeERC20 for IERC20;

    address private constant LOSS_SINK =
        0x000000000000000000000000000000000000BAd0;

    uint256 public liquidity = type(uint256).max;
    uint256 public supplyCap = type(uint256).max;

    constructor(
        IERC20 asset_
    ) ERC4626(asset_) ERC20("Mock Venue Share", "mvSHARE") {}

    function accrueInterest(uint256 amount) external {
        IMintableERC20(asset()).mint(address(this), amount);
    }

    function realiseLoss(uint256 amount) external {
        IERC20(asset()).safeTransfer(LOSS_SINK, amount);
    }

    function setLiquidity(uint256 cash) external {
        liquidity = cash;
    }

    function setSupplyCap(uint256 cap) external {
        supplyCap = cap;
    }

    function maxDeposit(address) public view override returns (uint256) {
        uint256 held = totalAssets();
        return supplyCap > held ? supplyCap - held : 0;
    }

    function maxWithdraw(address owner) public view override returns (uint256) {
        return Math.min(super.maxWithdraw(owner), liquidity);
    }

    function maxRedeem(address owner) public view override returns (uint256) {
        if (liquidity == type(uint256).max) return super.maxRedeem(owner);
        return
            Math.min(
                super.maxRedeem(owner),
                _convertToShares(liquidity, Math.Rounding.Floor)
            );
    }

    function _transferOut(address to, uint256 assets) internal override {
        liquidity = liquidity == type(uint256).max
            ? liquidity
            : liquidity - assets;
        super._transferOut(to, assets);
    }
}
