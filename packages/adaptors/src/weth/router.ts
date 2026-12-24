import { Fr, Poseidon, addressToFr } from "@hisoka/wallets";
import { keccak256, toUtf8Bytes } from "ethers";
import { WETH_ROUTER_INTERFACE } from "../executor/abi.js";
import { contextTuple } from "../executor/statement.js";
import type { BoundProof } from "../executor/types.js";

/** keccak256("hisoka.router.weth.unwrap") reduced into the BLS12-381 scalar field; `WethRouter.UNWRAP_DOMAIN`. */
export const WETH_UNWRAP_DOMAIN =
  BigInt(keccak256(toUtf8Bytes("hisoka.router.weth.unwrap"))) % Fr.MODULUS;

/**
 * The withdraw intent hash that lets `WethRouter.withdrawETH` pay `payee` in ether. The withdraw proof names
 * the router as recipient and carries this hash, so the payee cannot be swapped after proving.
 */
export function wethUnwrapIntent(payee: string): Promise<Fr> {
  return Poseidon.hash([new Fr(WETH_UNWRAP_DOMAIN), addressToFr(payee)]);
}

/**
 * Calldata for `WethRouter.depositETH`; send it with the deposit value as `msg.value`. The pool sees the router as
 * the caller, so the deposit's context names the router or anyone as submitter.
 */
export function encodeDepositETH(deposit: BoundProof): string {
  return WETH_ROUTER_INTERFACE.encodeFunctionData("depositETH", [
    deposit.proof,
    deposit.publicInputs,
    contextTuple("WETH deposit", deposit.context),
  ]);
}

/**
 * Calldata for `WethRouter.withdrawETH`; any account may send it. The withdraw is bound to `wethUnwrapIntent(payee)`
 * and names the router as recipient.
 */
export function encodeWithdrawETH(withdraw: BoundProof, payee: string): string {
  return WETH_ROUTER_INTERFACE.encodeFunctionData("withdrawETH", [
    withdraw.proof,
    withdraw.publicInputs,
    contextTuple("WETH withdraw", withdraw.context),
    payee,
  ]);
}
