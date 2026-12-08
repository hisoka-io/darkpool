// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ISwapRouter} from "@uniswap/v3-periphery/contracts/interfaces/ISwapRouter.sol";
import {IAdaptor} from "../../interfaces/IAdaptor.sol";

/**
 * @title UniswapAdaptor
 * @notice The target of an adaptor spend that swaps on Uniswap v3. The pool pays it the spent value, calls
 *         `onAdaptorSpend` with the call data the spend proof bound, and completes the spend's partial notes from
 *         what this contract sends back: the swap output, and for an exact-output swap the unspent input.
 * @dev Holds nothing between calls: every token it receives in a call leaves in that call, to the router or back to
 *      the pool, and a balance that does not return to where it started reverts the spend.
 */
contract UniswapAdaptor is ReentrancyGuard, IAdaptor {
    using SafeERC20 for IERC20;

    error ZeroAddress();
    error AssetMismatch();
    error WithdrawAmountMismatch();
    error PathTooShort();
    error IntentExpired();
    error DeadlineTooFar();
    error ZeroSlippageBound();
    error NotTheDarkPool();

    address public immutable DARK_POOL;
    ISwapRouter public immutable UNISWAP_ROUTER;

    // Without a cap, a deadline decades out reintroduces the perpetual-option exposure it exists to close.
    uint256 public constant MAX_INTENT_LIFETIME = 1 hours;

    enum SwapType {
        ExactInputSingle,
        ExactInput,
        ExactOutputSingle,
        ExactOutput
    }

    struct ExactInputSingleParams {
        address assetIn;
        address assetOut;
        uint24 fee;
        uint256 amountOutMin;
    }
    struct ExactInputParams {
        bytes path;
        uint256 amountOutMin;
    }
    struct ExactOutputSingleParams {
        address assetIn;
        address assetOut;
        uint24 fee;
        uint256 amountOut;
        uint256 amountInMaximum;
    }
    struct ExactOutputParams {
        bytes path;
        uint256 amountOut;
        uint256 amountInMaximum;
    }

    constructor(address _darkPool, address _uniswapRouter) {
        if (_darkPool == address(0)) revert ZeroAddress();
        if (_uniswapRouter == address(0)) revert ZeroAddress();
        DARK_POOL = _darkPool;
        UNISWAP_ROUTER = ISwapRouter(_uniswapRouter);
    }

    /// @notice Swap `value` of `asset` as `data` says and send the proceeds back to the pool.
    /// @param data abi.encode(SwapType, encodedParams, deadline): the bytes the spend proof's call hash covers
    function onAdaptorSpend(
        address asset,
        uint256 value,
        bytes calldata data
    ) external nonReentrant returns (bytes4) {
        if (msg.sender != DARK_POOL) revert NotTheDarkPool();
        (SwapType swapType, bytes memory encodedParams, uint256 deadline) = abi
            .decode(data, (SwapType, bytes, uint256));
        if (block.timestamp > deadline) revert IntentExpired();
        if (deadline > block.timestamp + MAX_INTENT_LIFETIME)
            revert DeadlineTooFar();

        uint256 balPreSwap = IERC20(asset).balanceOf(address(this));

        address outAsset;
        uint256 outPreBal;
        if (swapType == SwapType.ExactInputSingle) {
            (outAsset, outPreBal) = _handleExactInputSingle(
                value,
                asset,
                encodedParams,
                deadline
            );
        } else if (swapType == SwapType.ExactInput) {
            (outAsset, outPreBal) = _handleExactInput(
                value,
                asset,
                encodedParams,
                deadline
            );
        } else if (swapType == SwapType.ExactOutputSingle) {
            (outAsset, outPreBal) = _handleExactOutputSingle(
                value,
                asset,
                encodedParams,
                deadline
            );
        } else {
            (outAsset, outPreBal) = _handleExactOutput(
                value,
                asset,
                encodedParams,
                deadline
            );
        }

        if (IERC20(asset).balanceOf(address(this)) != balPreSwap - value)
            revert AssetMismatch();
        // Skipped when output == input asset: the check above governs that balance and this would false-revert.
        if (
            outAsset != asset &&
            IERC20(outAsset).balanceOf(address(this)) != outPreBal
        ) revert AssetMismatch();
        return IAdaptor.onAdaptorSpend.selector;
    }

    function _handleExactInputSingle(
        uint256 amountIn,
        address withdrawnAsset,
        bytes memory encoded,
        uint256 deadline
    ) internal returns (address outAsset, uint256 outPreBal) {
        ExactInputSingleParams memory p = abi.decode(
            encoded,
            (ExactInputSingleParams)
        );
        if (p.assetIn != withdrawnAsset) revert AssetMismatch();
        if (p.amountOutMin == 0) revert ZeroSlippageBound();
        outAsset = p.assetOut;
        outPreBal = IERC20(outAsset).balanceOf(address(this));
        IERC20(p.assetIn).forceApprove(address(UNISWAP_ROUTER), amountIn);
        ISwapRouter.ExactInputSingleParams memory params = ISwapRouter
            .ExactInputSingleParams({
                tokenIn: p.assetIn,
                tokenOut: p.assetOut,
                fee: p.fee,
                recipient: address(this),
                deadline: deadline,
                amountIn: amountIn,
                amountOutMinimum: p.amountOutMin,
                sqrtPriceLimitX96: 0
            });
        uint256 amountOut = UNISWAP_ROUTER.exactInputSingle(params);
        _returnFunds(p.assetOut, amountOut);
    }

    function _handleExactInput(
        uint256 amountIn,
        address withdrawnAsset,
        bytes memory encoded,
        uint256 deadline
    ) internal returns (address outAsset, uint256 outPreBal) {
        ExactInputParams memory p = abi.decode(encoded, (ExactInputParams));
        address tokenIn = BytesLib.toAddress(p.path, 0);
        if (tokenIn != withdrawnAsset) revert AssetMismatch();
        if (p.amountOutMin == 0) revert ZeroSlippageBound();

        address tokenOut = _getLastToken(p.path);
        outAsset = tokenOut;
        outPreBal = IERC20(tokenOut).balanceOf(address(this));

        IERC20(tokenIn).forceApprove(address(UNISWAP_ROUTER), amountIn);
        ISwapRouter.ExactInputParams memory params = ISwapRouter
            .ExactInputParams({
                path: p.path,
                recipient: address(this),
                deadline: deadline,
                amountIn: amountIn,
                amountOutMinimum: p.amountOutMin
            });
        uint256 amountOut = UNISWAP_ROUTER.exactInput(params);
        _returnFunds(tokenOut, amountOut);
    }

    function _handleExactOutputSingle(
        uint256 amountInMax,
        address withdrawnAsset,
        bytes memory encoded,
        uint256 deadline
    ) internal returns (address outAsset, uint256 outPreBal) {
        ExactOutputSingleParams memory p = abi.decode(
            encoded,
            (ExactOutputSingleParams)
        );
        if (amountInMax != p.amountInMaximum) revert WithdrawAmountMismatch();
        if (p.assetIn != withdrawnAsset) revert AssetMismatch();
        outAsset = p.assetOut;
        outPreBal = IERC20(outAsset).balanceOf(address(this));
        IERC20(p.assetIn).forceApprove(address(UNISWAP_ROUTER), amountInMax);
        ISwapRouter.ExactOutputSingleParams memory params = ISwapRouter
            .ExactOutputSingleParams({
                tokenIn: p.assetIn,
                tokenOut: p.assetOut,
                fee: p.fee,
                recipient: address(this),
                deadline: deadline,
                amountOut: p.amountOut,
                amountInMaximum: amountInMax,
                sqrtPriceLimitX96: 0
            });
        uint256 amountInActual = UNISWAP_ROUTER.exactOutputSingle(params);
        IERC20(p.assetIn).forceApprove(address(UNISWAP_ROUTER), 0);
        _returnFunds(p.assetOut, p.amountOut);
        if (amountInActual < amountInMax) {
            _returnFunds(p.assetIn, amountInMax - amountInActual);
        }
    }

    function _handleExactOutput(
        uint256 amountInMax,
        address withdrawnAsset,
        bytes memory encoded,
        uint256 deadline
    ) internal returns (address outAsset, uint256 outPreBal) {
        ExactOutputParams memory p = abi.decode(encoded, (ExactOutputParams));
        if (amountInMax != p.amountInMaximum) revert WithdrawAmountMismatch();

        // An exactOutput path is reversed: TokenOut -> ... -> TokenIn.
        address tokenIn = _getLastToken(p.path);
        if (tokenIn != withdrawnAsset) revert AssetMismatch();
        address tokenOut = BytesLib.toAddress(p.path, 0);
        outAsset = tokenOut;
        outPreBal = IERC20(tokenOut).balanceOf(address(this));

        IERC20(tokenIn).forceApprove(address(UNISWAP_ROUTER), amountInMax);
        ISwapRouter.ExactOutputParams memory params = ISwapRouter
            .ExactOutputParams({
                path: p.path,
                recipient: address(this),
                deadline: deadline,
                amountOut: p.amountOut,
                amountInMaximum: amountInMax
            });
        uint256 amountInActual = UNISWAP_ROUTER.exactOutput(params);
        IERC20(tokenIn).forceApprove(address(UNISWAP_ROUTER), 0);
        _returnFunds(tokenOut, p.amountOut);
        if (amountInActual < amountInMax) {
            _returnFunds(tokenIn, amountInMax - amountInActual);
        }
    }

    function _returnFunds(address asset, uint256 amount) internal {
        if (amount != 0) IERC20(asset).safeTransfer(DARK_POOL, amount);
    }

    function _getLastToken(bytes memory path) internal pure returns (address) {
        uint256 len = path.length;
        if (len < 20) revert PathTooShort();
        address token;
        assembly {
            let ptr := add(add(path, 32), sub(len, 20))
            let loaded := mload(ptr)
            token := shr(96, loaded)
        }
        return token;
    }
}

library BytesLib {
    error PathOutOfBounds();

    function toAddress(
        bytes memory _bytes,
        uint256 _start
    ) internal pure returns (address) {
        if (_bytes.length < _start + 20) revert PathOutOfBounds();
        address tempAddress;
        assembly {
            let ptr := add(add(_bytes, 32), _start)
            let loaded := mload(ptr)
            tempAddress := shr(96, loaded)
        }
        return tempAddress;
    }
}
