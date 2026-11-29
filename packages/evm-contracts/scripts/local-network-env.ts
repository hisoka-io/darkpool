/**
 * Environment switches hardhat.config.ts reads for the local development chain (anvil or `hardhat node`).
 */

const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  "127.0.0.1",
  "localhost",
  "[::1]",
]);
export const DEFAULT_LOCALHOST_RPC_URL = "http://127.0.0.1:8545";

export class LocalNetworkEnvError extends Error {}

/**
 * The URL of the `localhost` network. deploy.ts relaxes its launch rules on that network name, so the URL may only
 * name a loopback host.
 */
export function localhostRpcUrl(raw: string | undefined): string {
  const url = raw === undefined || raw === "" ? DEFAULT_LOCALHOST_RPC_URL : raw;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new LocalNetworkEnvError(
      `LOCALHOST_RPC_URL=${url} is not a URL; use http://127.0.0.1:<port>.`,
    );
  }
  if (parsed.protocol !== "http:") {
    throw new LocalNetworkEnvError(
      `LOCALHOST_RPC_URL=${url} must use http: the localhost network is an HTTP network and a local node serves no TLS.`,
    );
  }
  if (!LOOPBACK_HOSTS.has(parsed.hostname)) {
    throw new LocalNetworkEnvError(
      `LOCALHOST_RPC_URL=${url} must name a loopback host (127.0.0.1, localhost or [::1]).`,
    );
  }
  return url;
}

/**
 * SKIP_DOTENV=1 keeps packages/evm-contracts/.env out of the process, so a scripted local run sees only the
 * variables its caller set. Any other non-empty value is refused, so a typo cannot load the file silently.
 */
export function dotenvSkipped(raw: string | undefined): boolean {
  const value = (raw ?? "").trim();
  if (value !== "" && value !== "1") {
    throw new LocalNetworkEnvError(
      `SKIP_DOTENV=${value} must be "1" or unset.`,
    );
  }
  return value === "1";
}
