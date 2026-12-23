/**
 * The Howl wallet client on the command line: @hisoka/wallet-runtime's client with @hisoka/prover proving locally.
 * Talks to any chain through the RPC URL it is given; it deploys nothing and holds no state between runs, so a run
 * on a wiped machine restores the wallet from the seed and the chain alone.
 *
 * Usage (from packages/evm-contracts, after `pnpm build` at the repo root):
 *   npx tsx scripts/howl-client.ts status --rpc <url> --pool <config.json> --seed-file <file> \
 *     (--signer-key-file <file> | --unlocked <address>)
 *   npx tsx scripts/howl-client.ts path --rpc <url> --pool <config.json> --seed-file <file> \
 *     (--signer-key-file <file> | --unlocked <address>) --token <erc20> --amount <raw units> \
 *     [--recipient <address>] [--payee <encoded address>] [--log-span <blocks>] [--account-depth <blocks>] \
 *     [--out <report.json>]
 *
 * Flags are described in packages/wallet-runtime/src/client/cli.ts.
 */
import {
  proveDeposit,
  proveJoin,
  proveKeystoreRegister,
  proveSplit,
  proveTransfer,
  proveWithdraw,
} from "@hisoka/prover";
import { runCli } from "@hisoka/wallet-runtime/cli";
import type { ClientProver } from "@hisoka/wallet-runtime/client";

export const LOCAL_PROVER = {
  runsOn: "device",
  deposit: proveDeposit,
  transfer: proveTransfer,
  split: proveSplit,
  join: proveJoin,
  withdraw: proveWithdraw,
  keystoreRegister: proveKeystoreRegister,
} satisfies ClientProver;

if (require.main === module) {
  runCli(process.argv.slice(2), LOCAL_PROVER).then(
    (code) => process.exit(code),
    (error: unknown) => {
      process.stderr.write(
        `howl-client: ${error instanceof Error ? error.message : String(error)}\n`,
      );
      process.exit(1);
    },
  );
}
