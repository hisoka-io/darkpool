#!/usr/bin/env node
/**
 * howl-relayer: lands private spends on the Sepolia test pool, or on a pool of a local development chain, and gives
 * test money.
 *
 *   howl-relayer            starts the service; the first start makes its key and prints its address
 *   howl-relayer address    prints the address to fund
 *   howl-relayer new-key    sets the key aside; the next start makes another
 *
 * Settings are environment variables; README.md lists them. An empty file named `pause` in the state folder stops
 * landing and test money until it is removed.
 */
import { configFromEnv } from "./config.js";
import { serve } from "./http.js";
import { openKey, retireKey } from "./key.js";
import { type Log, Relayer } from "./relayer.js";
import { assertChain, broadcast, rpcOver } from "./rpc.js";
import { Store } from "./store.js";

const TEND_MS = 6_000;

/** Counts and error names only: never an address, a hash or call data. */
const log: Log = (event) =>
  process.stdout.write(
    `${JSON.stringify({ at: new Date().toISOString(), ...event })}\n`,
  );

async function start(): Promise<void> {
  const config = configFromEnv(process.env);
  await assertChain(config.rpcUrls, config.pool, config.chainId);
  const wallet = openKey(config.stateDir);
  const relayer = new Relayer({
    config,
    wallet,
    store: new Store(config.stateDir),
    rpc: rpcOver(config.rpcUrls),
    broadcast: (raw) => broadcast(config.rpcUrls, raw),
    now: () => Date.now(),
    log,
  });
  const server = serve(relayer);
  server.listen(config.port, config.host, () =>
    process.stdout.write(
      `relayer ${relayer.address} listens on ${config.host}:${config.port}\n`,
    ),
  );
  const timer = setInterval(() => {
    relayer.tend().catch(() => log({ event: "upkeep", result: "trouble" }));
  }, TEND_MS);
  for (const signal of ["SIGINT", "SIGTERM"] as const)
    process.once(signal, () => {
      clearInterval(timer);
      server.close(() => process.exit(0));
      server.closeAllConnections();
    });
}

const stateDir = () => {
  const dir = process.env.RELAYER_STATE_DIR;
  if (!dir) throw new Error("RELAYER_STATE_DIR is not set");
  return dir;
};

async function main(command: string | undefined): Promise<void> {
  if (command === undefined) return start();
  if (command === "address")
    process.stdout.write(`${openKey(stateDir()).address}\n`);
  else if (command === "new-key")
    process.stdout.write(
      `the old key is set aside at ${retireKey(stateDir(), Date.now())}\n`,
    );
  else throw new Error("the commands are: address, new-key, or none to start");
}

main(process.argv[2]).catch((cause: unknown) => {
  process.stderr.write(
    `howl-relayer: ${cause instanceof Error ? cause.message : String(cause)}\n`,
  );
  process.exit(1);
});
