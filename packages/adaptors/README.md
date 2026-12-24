# @hisoka/adaptors

Calldata builders for the contracts that act on the pool for a wallet. The package holds no key and sends nothing: a
caller brings proofs of `@hisoka/prover` over witnesses of `@hisoka/wallets/tx`, and gets calldata back. Statement
word positions come from `@hisoka/wallets/tx`, and the bundle and payment builders check a statement against that
layout before they encode it.

| Module                     | For                                                                                     |
| -------------------------- | --------------------------------------------------------------------------------------- |
| `uniswap/`                 | The swap parameters `UniswapAdaptor` takes for an adaptor spend on Uniswap v3           |
| `executor/bundle.ts`       | `BundleExecutor`: a withdraw to the executor and the calls it then runs with that value |
| `executor/checkpoint.ts`   | The gas a checkpoint can add to an action, and `howlCheckpointAction`                   |
| `executor/howl-payment.ts` | A Nox exit paid from a note through `HowlPaymentAdapter`                                |
| `weth/router.ts`           | `WethRouter`: native ether into and out of the pool                                     |

## Paying a Nox exit from a note

The pool pays a relayer fee only right after the action the fee names, in the same transaction
(`docs/design/note-format.md` section 7). So a paid execution always carries two proofs: the pool action the user wants,
and a fee withdraw from another note to the payment adapter.

1. The wallet proves its action, a transfer for example, with the adapter or anyone as submitter, and sends nothing.
   `pairedPoolAction` reads the action's bound hash and pairing key from its calldata.
2. `howlPaymentSource` takes that paired action, the fee note's nullifier and value, and a function that proves the fee.
   The Nox client asks it for the payment once it holds a quote.
3. The fee is proven for the quote's execution id and the paired action, so it pays for that quote and that action only.
4. On chain `HowlPaymentAdapter` runs the paired action, pulls the fee and hands it to the entry point. The entry
   point's own action runs after that. `howlCheckpointAction` is one that anyone may call and that never fails.

What the payment source refuses before the fee is proven: a paired action that spends the fee note, an entry point
action that spends the fee note or a note of the paired action, a paired call to the pool bound to another submitter,
a direct module settlement, whose spends it cannot read, arguments that do not decode, and bundles nested deeper than
four. A Kage swap is paid through `KageSettlement.settleSwap`. A payment the chain refuses reverts as a whole and
takes no fee.

**Gas limits.** `howlPaymentGasLimit` adds the traced frame of the payment, the traced frame of the paired action and
two allowances for tree work, and holds at every leaf index of the pool's tree. With `leafCount`, the pool's leaf
count when the quote is asked for, the limit and with it the fee are lower, and hold until the tree has at least
doubled. The traced figures are in `HOWL_PAYMENT_PROFILE`; `test/nox/HowlPaymentRealProof.test.ts` in
`packages/evm-contracts` traces them again and fails when one is passed.

`packages/evm-contracts/test/nox/run_mixnet_e2e.sh` runs the path through a local Nox mesh. It needs a checkout or
built binaries of [nox](https://github.com/hisoka-io/nox) and a checkout of
[nox-sdk](https://github.com/hisoka-io/nox-sdk). The wallet client of `@hisoka/wallet-runtime` takes this path when a
call names a fee (`payWithFee`, `cashOutWithFee`); `howlTreeOutgrew` tells it when a payment needs a new quote.

## Checks

```bash
bash scripts/ci/test-package.sh adaptors    # at the repository root
```
