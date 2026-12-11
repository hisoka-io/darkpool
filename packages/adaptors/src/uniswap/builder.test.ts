import { describe, it, expect } from "vitest";
import { AbiCoder } from "ethers";
import { encodeSwapParams, encodeUniswapCall } from "./builder.js";
import { encodePath } from "./path.js";
import { AdaptorError } from "../errors.js";
import { SwapType, type UniswapSwapParams } from "./types.js";

const DEADLINE = 1_800_000_000n;
const WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
const USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const WBTC = "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599";
const coder = AbiCoder.defaultAbiCoder();

// Each swap type with the tuple UniswapAdaptor decodes it as.
const cases: { params: UniswapSwapParams; tuple: string; fields: unknown[] }[] =
  [
    {
      params: {
        type: SwapType.ExactInputSingle,
        assetIn: WETH,
        assetOut: USDC,
        fee: 3000,
        amountOutMin: 990n,
      },
      tuple:
        "tuple(address assetIn, address assetOut, uint24 fee, uint256 amountOutMin)",
      fields: [WETH, USDC, 3000n, 990n],
    },
    {
      params: {
        type: SwapType.ExactInput,
        path: encodePath([WETH, USDC, WBTC], [500, 3000]),
        amountOutMin: 7n,
      },
      tuple: "tuple(bytes path, uint256 amountOutMin)",
      fields: [encodePath([WETH, USDC, WBTC], [500, 3000]).toLowerCase(), 7n],
    },
    {
      params: {
        type: SwapType.ExactOutputSingle,
        assetIn: WETH,
        assetOut: USDC,
        fee: 500,
        amountOut: 1000n,
        amountInMaximum: 1100n,
      },
      tuple:
        "tuple(address assetIn, address assetOut, uint24 fee, uint256 amountOut, uint256 amountInMaximum)",
      fields: [WETH, USDC, 500n, 1000n, 1100n],
    },
    {
      params: {
        type: SwapType.ExactOutput,
        path: encodePath([USDC, WETH], [3000]),
        amountOut: 5n,
        amountInMaximum: 9n,
      },
      tuple: "tuple(bytes path, uint256 amountOut, uint256 amountInMaximum)",
      fields: [encodePath([USDC, WETH], [3000]).toLowerCase(), 5n, 9n],
    },
  ];

describe("encodePath", () => {
  it("encodes a single hop as token, fee, token", () => {
    expect(encodePath([WETH, USDC], [3000]).toLowerCase()).toBe(
      "0x" +
        WETH.slice(2).toLowerCase() +
        "000bb8" +
        USDC.slice(2).toLowerCase(),
    );
  });

  it("refuses a token count other than fees plus one", () => {
    expect(() => encodePath([WETH, USDC], [3000, 500])).toThrow(AdaptorError);
  });
});

describe("encodeUniswapCall", () => {
  for (const c of cases) {
    it(`${SwapType[c.params.type]}: (type, params, deadline) round-trips through the adaptor's tuple`, () => {
      const [type, encoded, deadline] = coder.decode(
        ["uint8", "bytes", "uint256"],
        encodeUniswapCall(c.params, DEADLINE),
      );
      expect(type).toBe(BigInt(c.params.type));
      expect(deadline).toBe(DEADLINE);
      expect(encoded).toBe(encodeSwapParams(c.params));
      const [decoded] = coder.decode([c.tuple], encoded);
      expect(
        decoded
          .toArray()
          .map((v: unknown) => (typeof v === "string" ? v.toLowerCase() : v)),
      ).toEqual(
        c.fields.map((v) => (typeof v === "string" ? v.toLowerCase() : v)),
      );
    });
  }

  it("refuses a zero deadline", () => {
    expect(() => encodeUniswapCall(cases[0].params, 0n)).toThrow(AdaptorError);
  });
});
