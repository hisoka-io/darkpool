import { AbiCoder } from "ethers";
import { AdaptorError } from "../errors.js";
import { UniswapSwapParams, SwapType } from "./types.js";

const coder = AbiCoder.defaultAbiCoder();

/** The ABI encoding UniswapAdaptor decodes for each swap type. MUST match its params structs. */
export function encodeSwapParams(params: UniswapSwapParams): string {
  switch (params.type) {
    case SwapType.ExactInputSingle:
      return coder.encode(
        [
          "tuple(address assetIn, address assetOut, uint24 fee, uint256 amountOutMin)",
        ],
        [[params.assetIn, params.assetOut, params.fee, params.amountOutMin]],
      );
    case SwapType.ExactInput:
      return coder.encode(
        ["tuple(bytes path, uint256 amountOutMin)"],
        [[params.path, params.amountOutMin]],
      );
    case SwapType.ExactOutputSingle:
      return coder.encode(
        [
          "tuple(address assetIn, address assetOut, uint24 fee, uint256 amountOut, uint256 amountInMaximum)",
        ],
        [
          [
            params.assetIn,
            params.assetOut,
            params.fee,
            params.amountOut,
            params.amountInMaximum,
          ],
        ],
      );
    case SwapType.ExactOutput:
      return coder.encode(
        ["tuple(bytes path, uint256 amountOut, uint256 amountInMaximum)"],
        [[params.path, params.amountOut, params.amountInMaximum]],
      );
    default:
      throw new AdaptorError(
        `Unknown SwapType: ${(params as { type: number }).type}`,
      );
  }
}

/**
 * The call data the pool passes to UniswapAdaptor.onAdaptorSpend: abi.encode(swapType, encodedParams, deadline). An
 * adaptor spend's proof binds its keccak256 as the completion's call hash, so a relayer that alters any field makes
 * the pool refuse the proof. The adaptor caps the deadline at one hour ahead.
 */
export function encodeUniswapCall(
  params: UniswapSwapParams,
  deadline: bigint,
): string {
  if (deadline <= 0n)
    throw new AdaptorError(`swap deadline ${deadline} must be positive`);
  return coder.encode(
    ["uint8", "bytes", "uint256"],
    [params.type, encodeSwapParams(params), deadline],
  );
}
