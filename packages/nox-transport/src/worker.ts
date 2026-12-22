import { AnonRpcWorker } from "@anon-rpc/browser-harness";
import { AbiCoder, id } from "ethers";

/** keccak-256 of the anon-rpc worker 0.5.0 bundle: the harness runs the served file only when it hashes to this. */
export const WORKER_HASH =
  "0x86e3a3c944cf3a27a8cfe97cd9845ff41bb4e54c78f4511ec0812a3435941cf1";

const HASH_SELECTOR = id("workerHash()").slice(0, 10);
const RESOLVERS_SELECTOR = id("workerResolvers()").slice(0, 10);

/**
 * The worker's own 5 s is short for a line that loses packets: with one packet in nine lost, four of four runs ran out
 * of exits, and one of four at 8 s. Three opens of 8 s still fit the 25 s a call has.
 */
export const OPEN_TIMEOUT_MS = 8_000;

/** Worker settings this package sets; every other one keeps the worker's default. */
export interface WorkerConfig {
  /** KPS addresses (`<ip>:<port>:<certhash>`). When set, the worker dials only these. */
  readonly bridges?: string[];
  /** How long an exit gets to answer an open, in milliseconds. */
  readonly tlsOpenTimeoutMs?: number;
  readonly logLevel?: "debug" | "info" | "warn" | "error";
}

/** The two reads the harness makes to learn a worker's hash and where its file is. */
interface SpecifierRead {
  readonly method: string;
  readonly params?: unknown[];
}

/**
 * Whether this browser runs on Safari's engine, which starts no blob worker in the harness's own frame on an isolated
 * page. Every browser on an iPhone or iPad does; Chrome and Edge elsewhere name the engine too, and add their own.
 */
export const onWebKit = (userAgent: string): boolean =>
  /AppleWebKit\//.test(userAgent) && !/Chrom(e|ium)\//.test(userAgent);

/**
 * Starts the worker from a file the page itself serves. The hash is pinned here, so the harness's two specifier reads
 * are answered from memory and the start contacts no RPC server and no other host than the page's own.
 */
export function startWorker(
  workerUrl: string,
  config: WorkerConfig = {},
  frameUrl?: string,
): AnonRpcWorker {
  const coder = AbiCoder.defaultAbiCoder();
  // A specifier address only names the worker's storage; deriving it from the hash keeps one name per bundle.
  const address = `0x${WORKER_HASH.slice(2, 42)}`;
  const answers = new Map([
    [HASH_SELECTOR, coder.encode(["bytes32"], [WORKER_HASH])],
    [RESOLVERS_SELECTOR, coder.encode(["string[]"], [[workerUrl]])],
  ]);
  return new AnonRpcWorker({
    address,
    config: { ...config },
    ...(frameUrl === undefined ? {} : { iframeUrl: frameUrl }),
    preExisting: {
      rpcProvider: {
        request: ({ method, params }: SpecifierRead) => {
          const call = params?.[0] as { readonly data?: string } | undefined;
          const answer = answers.get((call?.data ?? "").slice(0, 10));
          return method === "eth_call" && answer !== undefined
            ? Promise.resolve(answer)
            : Promise.reject(
                new Error(
                  `the harness asked for ${method}, which has no answer`,
                ),
              );
        },
      },
    },
  });
}
