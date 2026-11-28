export enum SwapType {
  ExactInputSingle = 0,
  ExactInput = 1,
  ExactOutputSingle = 2,
  ExactOutput = 3,
}

export interface RecipientIdentity {
  ownerX: bigint;
  ownerY: bigint;
}

export interface ExactInputSingleParams {
  type: SwapType.ExactInputSingle;
  assetIn: string;
  assetOut: string;
  fee: number;
  recipient: RecipientIdentity;
  amountOutMin: bigint;
  salt: bigint;
}

export interface ExactInputParams {
  type: SwapType.ExactInput;
  path: string;
  recipient: RecipientIdentity;
  amountOutMin: bigint;
  salt: bigint;
}

export interface ExactOutputSingleParams {
  type: SwapType.ExactOutputSingle;
  assetIn: string;
  assetOut: string;
  fee: number;
  recipient: RecipientIdentity;
  amountOut: bigint;
  amountInMaximum: bigint;
  salt: bigint;
}

export interface ExactOutputParams {
  type: SwapType.ExactOutput;
  path: string;
  recipient: RecipientIdentity;
  amountOut: bigint;
  amountInMaximum: bigint;
  salt: bigint;
}

export type UniswapSwapParams =
  | ExactInputSingleParams
  | ExactInputParams
  | ExactOutputSingleParams
  | ExactOutputParams;

type Unsalted<T> = Omit<T, "salt"> & { salt?: bigint };

export type UniswapSwapParamsInput =
  | Unsalted<ExactInputSingleParams>
  | Unsalted<ExactInputParams>
  | Unsalted<ExactOutputSingleParams>
  | Unsalted<ExactOutputParams>;

type Unowned<T> = Omit<T, "recipient" | "salt"> & { salt?: bigint };

/** Swap params for a round trip: the recipient owner is drawn fresh by the builder, never passed in. */
export type RoundTripSwapParamsInput =
  | Unowned<ExactInputSingleParams>
  | Unowned<ExactInputParams>
  | Unowned<ExactOutputSingleParams>
  | Unowned<ExactOutputParams>;
