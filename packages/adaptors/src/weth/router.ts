import { Fr, Poseidon, addressToFr } from "@hisoka/wallets";
import { Interface, keccak256, toUtf8Bytes } from "ethers";

/** keccak256("hisoka.router.weth.unwrap.v1") reduced into the BN254 scalar field; `WethRouter.UNWRAP_DOMAIN`. */
export const WETH_UNWRAP_DOMAIN =
  BigInt(keccak256(toUtf8Bytes("hisoka.router.weth.unwrap.v1"))) % Fr.MODULUS;

const WETH_ROUTER_INTERFACE = new Interface([
  "function depositETH(bytes proof, bytes32[] publicInputs) payable",
  "function withdrawETH(bytes proof, bytes32[] publicInputs, address payee)",
]);

/**
 * The withdraw intent hash that lets `WethRouter.withdrawETH` pay `payee` in ether. The withdraw proof names
 * the router as recipient and carries this hash, so the payee cannot be swapped after proving.
 */
export function wethUnwrapIntent(payee: string): Promise<Fr> {
  return Poseidon.hash([new Fr(WETH_UNWRAP_DOMAIN), addressToFr(payee)]);
}

/** Calldata for `WethRouter.depositETH`; send it with the deposit value as `msg.value`. */
export function encodeDepositETH(
  proof: string,
  publicInputs: readonly string[],
): string {
  return WETH_ROUTER_INTERFACE.encodeFunctionData("depositETH", [
    proof,
    publicInputs,
  ]);
}

/** Calldata for `WethRouter.withdrawETH`; any account may send it. */
export function encodeWithdrawETH(
  proof: string,
  publicInputs: readonly string[],
  payee: string,
): string {
  return WETH_ROUTER_INTERFACE.encodeFunctionData("withdrawETH", [
    proof,
    publicInputs,
    payee,
  ]);
}
