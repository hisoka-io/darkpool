/**
 * howl-client: one wallet on one pool, from an RPC URL, a pool config and a seed phrase. `runCli` takes the prover the
 * embedder wires in (packages/evm-contracts/scripts/howl-client.ts wires @hisoka/prover).
 *
 *   howl-client status --rpc <url> --pool <config.json> --seed-file <file> [signer] [--chain-id <id>]
 *                      [--log-span <blocks>] [--account-depth <blocks>] [--spare <url>]
 *   howl-client path   --rpc <url> --pool <config.json> --seed-file <file> [signer] [--chain-id <id>] --token <erc20>
 *                      --amount <raw> [--recipient <address>] [--payee <encoded address>] [--log-span <blocks>]
 *                      [--account-depth <blocks>] [--out <report.json>] [--spare <url>]
 *
 * --spare names a second node to read from when the first refuses or fails; what the account sends goes to --rpc.
 *
 * Any chain other than the local development chain (31337) needs --chain-id naming the pool config's chain, so a
 * public-chain config never runs by default.
 *
 * --account-depth is how many blocks deep a keystore registration must be before its account is paid, for a chain whose
 * RPC names no finalized block; without it that block is the depth on every chain but the local development chain.
 *
 * Signer (one of):
 *   --signer-key-file <file>  a file holding the sending account's 0x-prefixed private key (keep it mode 600, outside
 *                             any repository)
 *   --unlocked <address>      an account the node holds unlocked (a local development chain)
 *
 * The pool config is the deployment record deploy.ts writes, or { chainId, pool, keystore, startBlock }. The seed file
 * holds the BIP-39 phrase alone and, like the key file, is refused when other users can read it. Progress goes to
 * stderr; the JSON result to stdout or --out. A withdraw above what the pool still pays at once waits in its exit queue:
 * both name the queue, the payout's id, its value and the time from which anyone may release it.
 */
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { Agent as HttpAgent } from "node:http";
import { Agent as HttpsAgent } from "node:https";
import {
  FetchRequest,
  getAddress,
  isAddress,
  JsonRpcProvider,
  type Signer,
  Wallet,
} from "ethers";
import { SeedRoot } from "@hisoka/wallets/keys";
import { type ClientProver, HowlClient } from "./client.js";
import {
  type AccountDepth,
  DEFAULT_LOG_SPAN,
  defaultAccountDepth,
  LOCAL_CHAIN_ID,
  type PoolConfig,
  poolConfigFromJson,
} from "./config.js";
import { ClientError } from "./errors.js";
import { MIN_PATH_AMOUNT, runUserPath } from "./path.js";

/** How often and how long the client waits for a receipt. */
export const RECEIPT_POLL_MS = 1_000;
export const RECEIPT_TIMEOUT_MS = 300_000;

const COMMANDS = ["status", "path"] as const;
type Command = (typeof COMMANDS)[number];

export interface CliArgs {
  readonly command: Command;
  readonly flags: ReadonlyMap<string, string>;
}

const FLAGS = new Set([
  "rpc",
  "spare",
  "pool",
  "seed-file",
  "signer-key-file",
  "unlocked",
  "token",
  "amount",
  "recipient",
  "payee",
  "log-span",
  "account-depth",
  "out",
  "chain-id",
]);

export function parseArgs(argv: readonly string[]): CliArgs {
  const [command, ...rest] = argv;
  if (!COMMANDS.includes(command as Command))
    throw new ClientError(
      "CONFIG",
      `the first argument is the command: ${COMMANDS.join(" or ")}`,
      { got: String(command) },
    );
  const flags = new Map<string, string>();
  for (let i = 0; i < rest.length; i += 2) {
    const name = rest[i];
    const value = rest[i + 1];
    if (
      name === undefined ||
      !name.startsWith("--") ||
      !FLAGS.has(name.slice(2))
    )
      throw new ClientError("CONFIG", `unknown flag ${String(name)}`, {
        flag: String(name),
      });
    if (value === undefined || value.startsWith("--"))
      throw new ClientError("CONFIG", `${name} needs a value`, { flag: name });
    if (flags.has(name.slice(2)))
      throw new ClientError("CONFIG", `${name} is given twice`, { flag: name });
    flags.set(name.slice(2), value);
  }
  return { command: command as Command, flags };
}

function required(args: CliArgs, name: string): string {
  const value = args.flags.get(name);
  if (value === undefined)
    throw new ClientError(
      "CONFIG",
      `--${name} is required for ${args.command}`,
      {
        flag: name,
      },
    );
  return value;
}

function positiveInteger(name: string, text: string): bigint {
  if (!/^[0-9]+$/.test(text) || BigInt(text) === 0n)
    throw new ClientError("CONFIG", `--${name} must be a positive integer`, {
      flag: name,
      value: text,
    });
  return BigInt(text);
}

function addressFlag(name: string, text: string): string {
  if (!isAddress(text))
    throw new ClientError("CONFIG", `--${name} is not an address`, {
      flag: name,
      value: text,
    });
  return getAddress(text);
}

/** Reads a secret file, refusing one that users other than its owner can read. */
export function readOwnerOnlyFile(flag: string, file: string): string {
  if ((statSync(file).mode & 0o077) !== 0)
    throw new ClientError(
      "CONFIG",
      `${file} (--${flag}) is readable by other users; chmod 600 it`,
      { flag, file },
    );
  return readFileSync(file, "utf8").trim();
}

/** Refuses a pool config on any chain but the local development chain unless `--chain-id` names that chain. */
export function assertChainChosen(args: CliArgs, config: PoolConfig): void {
  const named = args.flags.get("chain-id");
  if (
    named !== undefined &&
    (!/^[0-9]+$/.test(named) || BigInt(named) !== config.chainId)
  )
    throw new ClientError(
      "CONFIG",
      `--chain-id ${named} is not the pool config's chain ${config.chainId}`,
      {
        flag: "chain-id",
        value: named,
        configChainId: config.chainId.toString(),
      },
    );
  if (config.chainId !== LOCAL_CHAIN_ID && named === undefined)
    throw new ClientError(
      "CONFIG",
      `the pool config names chain ${config.chainId}, not the local chain ${LOCAL_CHAIN_ID}; add --chain-id ${config.chainId} to act on it`,
      { configChainId: config.chainId.toString() },
    );
}

/** `--account-depth`, or the chain's default. */
export function accountDepthFrom(
  args: CliArgs,
  config: PoolConfig,
): AccountDepth {
  const text = args.flags.get("account-depth");
  return text === undefined
    ? defaultAccountDepth(config.chainId)
    : Number(positiveInteger("account-depth", text));
}

/** The sending account: a key file (refused when other users can read it) or a node-held account. */
export async function signerFrom(
  args: CliArgs,
  provider: JsonRpcProvider,
): Promise<Signer> {
  const keyFile = args.flags.get("signer-key-file");
  const unlocked = args.flags.get("unlocked");
  if ((keyFile === undefined) === (unlocked === undefined))
    throw new ClientError(
      "CONFIG",
      "name exactly one signer: --signer-key-file <file> or --unlocked <address>",
    );
  if (unlocked !== undefined)
    return provider.getSigner(addressFlag("unlocked", unlocked));
  const file = keyFile as string;
  const key = readOwnerOnlyFile("signer-key-file", file);
  if (!/^0x[0-9a-fA-F]{64}$/.test(key))
    throw new ClientError(
      "CONFIG",
      `${file} does not hold one 0x-prefixed 32-byte private key`,
      { file },
    );
  return new Wallet(key, provider);
}

const json = (value: unknown): string =>
  JSON.stringify(
    value,
    (_, v: unknown) => (typeof v === "bigint" ? v.toString() : v),
    2,
  );

/** Node's own agents give a new connection 5 seconds, less than a busy line takes. */
const CONNECT_TIMEOUT_MS = 60_000;

function nodeAt(url: string): JsonRpcProvider {
  const request = new FetchRequest(url);
  const agent = new (url.startsWith("https:") ? HttpsAgent : HttpAgent)({
    keepAlive: true,
    timeout: CONNECT_TIMEOUT_MS,
  });
  request.getUrlFunc = FetchRequest.createGetUrlFunc({ agent });
  return new JsonRpcProvider(request, undefined, { staticNetwork: false });
}

export async function runCli(
  argv: readonly string[],
  prover: ClientProver,
): Promise<number> {
  const log = (line: string) => process.stderr.write(`${line}\n`);
  const args = parseArgs(argv);
  const provider = nodeAt(required(args, "rpc"));
  const spareUrl = args.flags.get("spare");
  const spare = spareUrl === undefined ? undefined : nodeAt(spareUrl);
  const config = poolConfigFromJson(
    readFileSync(required(args, "pool"), "utf8"),
  );
  assertChainChosen(args, config);
  const phrase = readOwnerOnlyFile("seed-file", required(args, "seed-file"));
  const logSpanText = args.flags.get("log-span");
  const logSpan =
    logSpanText === undefined
      ? DEFAULT_LOG_SPAN
      : Number(positiveInteger("log-span", logSpanText));
  const accountDepth = accountDepthFrom(args, config);
  const signer = await signerFrom(args, provider);
  const open = async () =>
    HowlClient.open({
      provider,
      ...(spare === undefined ? {} : { spare }),
      signer,
      config,
      seed: await SeedRoot.fromMnemonic(phrase),
      prover,
      accountDepth,
      logSpan,
      receiptPollMs: RECEIPT_POLL_MS,
      receiptTimeoutMs: RECEIPT_TIMEOUT_MS,
      log,
    });
  const client = await open();
  let result: unknown;
  if (args.command === "status") {
    const state = await client.sync();
    result = {
      block: state.block,
      spendKeystore: state.spendKeystore,
      baseKeystore: state.baseKeystore,
      failoverUntil: state.failoverUntil,
      notes: HowlClient.unspent(state).map((n) => ({
        leafIndex: n.leafIndex,
        assetId: `0x${n.note.assetId.toString(16)}`,
        value: n.note.value,
        holder: n.holder.kind,
        origin: n.origin,
        spendableNow: HowlClient.spendableNow(state, n),
      })),
      keystoreAccounts: state.restored.keystoreAccounts.map((k) => ({
        keystore: k.keystore,
        heldIn: k.heldIn,
        slot: k.slot,
        n: k.n,
      })),
      nextAddress: state.restored.nextAddress,
    };
  } else {
    const amount = positiveInteger("amount", required(args, "amount"));
    if (amount < MIN_PATH_AMOUNT)
      throw new ClientError(
        "CONFIG",
        `--amount must be at least ${MIN_PATH_AMOUNT}`,
        { amount: amount.toString() },
      );
    const recipientText = args.flags.get("recipient");
    const payee = args.flags.get("payee");
    result = await runUserPath(
      client,
      open,
      {
        token: addressFlag("token", required(args, "token")),
        amount,
        recipient:
          recipientText === undefined
            ? client.sender
            : addressFlag("recipient", recipientText),
        ...(payee === undefined ? {} : { payee }),
      },
      log,
    );
  }
  const out = args.flags.get("out");
  if (out === undefined) process.stdout.write(`${json(result)}\n`);
  else writeFileSync(out, `${json(result)}\n`);
  if (args.command === "path") log("USER PATH PASSED");
  return 0;
}
