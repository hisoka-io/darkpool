/**
 * The page of the browser check: two wallets on the wallet client, proving with BrowserProver. The driver
 * (check.mjs) calls `howlCheck` step by step and checks every proof on chain itself.
 */
import { JsonRpcProvider } from "ethers";
import {
  BrowserProver,
  PROVER_CACHE,
  type BrowserProofData,
  type ProverManifest,
  type ProverWorker,
  type ProverProgress,
} from "@hisoka/prover/browser";
import { decodeAddress, encodeAddress, SeedRoot } from "@hisoka/wallets/keys";
import {
  type ClientProver,
  type ClientProvider,
  HowlClient,
  type LandedAction,
} from "@hisoka/wallet-runtime/client";

interface Setup {
  readonly rpc: string;
  readonly config: {
    readonly chainId: string;
    readonly pool: string;
    readonly keystore: string;
    readonly startBlock: number;
  };
  readonly token: string;
  readonly alice: string;
  readonly bob: string;
  readonly files: string;
  readonly manifest: ProverManifest;
  readonly threads?: number;
}

interface Proved {
  readonly circuit: string;
  readonly proof: string;
  readonly publicInputs: readonly string[];
  readonly timings: BrowserProofData["timings"];
  readonly ms: number;
}

const ALICE_SEED = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const BOB_SEED =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const LOG_SPAN = 1_000;
const RECEIPT_POLL_MS = 50;
const RECEIPT_TIMEOUT_MS = 120_000;
type Call =
  | "deposit"
  | "transfer"
  | "split"
  | "join"
  | "withdraw"
  | "keystoreRegister";
const CIRCUIT_OF: Record<Call, string> = {
  deposit: "deposit",
  transfer: "transfer",
  split: "split",
  join: "join",
  withdraw: "withdraw",
  keystoreRegister: "keystore_register",
};

const hex = (bytes: Uint8Array): string =>
  `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
const unhex = (text: string): Uint8Array =>
  Uint8Array.from(text.slice(2).match(/../g) ?? [], (b) => parseInt(b, 16));

const proved: Proved[] = [];
const progress: ProverProgress[] = [];
const again = new Map<string, () => Promise<BrowserProofData>>();
let setup: Setup;
let prover: BrowserProver;
let alice: HowlClient;
let bob: HowlClient;

const newProver = (answerTimeoutMs?: number): BrowserProver =>
  new BrowserProver({
    files: setup.files,
    manifest: setup.manifest,
    threads: setup.threads,
    answerTimeoutMs,
    onProgress: (p) => progress.push(p),
  });

async function timed(
  circuit: string,
  prove: () => Promise<BrowserProofData>,
): Promise<BrowserProofData> {
  const start = performance.now();
  const made = await prove();
  proved.push({
    circuit,
    proof: hex(made.proof),
    publicInputs: made.publicInputs,
    timings: made.timings,
    ms: performance.now() - start,
  });
  return made;
}

/** The prover the wallets use: it keeps every proof for the driver and each circuit's last witness to prove again. */
function recording(): ClientProver {
  const record =
    <W>(call: Call) =>
    (witness: W): Promise<BrowserProofData> => {
      const prove = () =>
        (prover[call] as (w: W) => Promise<BrowserProofData>)(witness);
      again.set(CIRCUIT_OF[call], prove);
      return timed(CIRCUIT_OF[call], prove);
    };
  return {
    runsOn: prover.runsOn,
    deposit: record("deposit"),
    transfer: record("transfer"),
    split: record("split"),
    join: record("join"),
    withdraw: record("withdraw"),
    keystoreRegister: record("keystoreRegister"),
  };
}

const landed = (action: LandedAction) => {
  if (action.gasUsed === null)
    throw new Error(
      `the client names no gas for ${action.txHash}, as for an action a relayer sent; this check sends from the wallets' own accounts`,
    );
  return {
    txHash: action.txHash,
    blockNumber: action.blockNumber,
    gasUsed: action.gasUsed.toString(),
    minted: action.minted.map((m) => ({
      leaf: m.leaf.toString(),
      value: m.value.toString(),
    })),
  };
};

async function leafIndexOf(client: HowlClient, leaf: string): Promise<bigint> {
  const state = await client.sync();
  const note = HowlClient.unspent(state).find((n) => n.leaf === BigInt(leaf));
  if (note === undefined)
    throw new Error(`the wallet holds no unspent note with leaf ${leaf}`);
  return note.leafIndex;
}

const howlCheck = {
  async start(given: Setup) {
    setup = given;
    prover = newProver();
    const provider = new JsonRpcProvider(setup.rpc, undefined, {
      cacheTimeout: -1,
    });
    const open = async (address: string, seed: string) =>
      HowlClient.open({
        provider: provider as unknown as ClientProvider,
        signer: await provider.getSigner(address),
        config: { ...setup.config, chainId: BigInt(setup.config.chainId) },
        seed: await SeedRoot.fromMnemonic(seed),
        prover: recording(),
        logSpan: LOG_SPAN,
        receiptPollMs: RECEIPT_POLL_MS,
        receiptTimeoutMs: RECEIPT_TIMEOUT_MS,
        log: () => undefined,
      });
    alice = await open(setup.alice, ALICE_SEED);
    bob = await open(setup.bob, BOB_SEED);
    return {
      isolated: crossOriginIsolated,
      machineThreads: navigator.hardwareConcurrency,
      runsOn: prover.runsOn,
    };
  },

  async warmUp() {
    const start = performance.now();
    await prover.warmUp();
    return { ms: performance.now() - start };
  },

  async register() {
    const account = await alice.registerAccount();
    return { ...landed(account), slot: account.slot.toString() };
  },

  async shield(value: string) {
    return landed(await alice.deposit(setup.token, BigInt(value)));
  },

  async split(leaf: string, first: string) {
    return landed(
      await alice.split(await leafIndexOf(alice, leaf), BigInt(first)),
    );
  },

  async join(first: string, second: string) {
    return landed(
      await alice.join(
        await leafIndexOf(alice, first),
        await leafIndexOf(alice, second),
      ),
    );
  },

  async send(leaf: string, value: string) {
    const to = await bob.nextAddress(await bob.sync());
    const sent = await alice.transfer(
      await leafIndexOf(alice, leaf),
      await decodeAddress(await encodeAddress(to.address)),
      BigInt(value),
      [0n, 0n],
    );
    return { ...landed(sent), payment: sent.payment.leaf.toString() };
  },

  async withdraw(leaf: string, value: string, recipient: string) {
    return landed(
      await bob.withdraw(
        await leafIndexOf(bob, leaf),
        BigInt(value),
        recipient,
      ),
    );
  },

  async unspent(who: "alice" | "bob") {
    const state = await (who === "alice" ? alice : bob).sync();
    return HowlClient.unspent(state).map((n) => n.note.value.toString());
  },

  /** Proves the circuit's last witness once more. */
  async again(circuit: string) {
    const prove = again.get(circuit);
    if (prove === undefined) throw new Error(`${circuit} was not proved yet`);
    await timed(circuit, prove);
    return proved[proved.length - 1];
  },

  verify: (circuit: string, proof: string, publicInputs: string[]) =>
    prover.verify(circuit, { proof: unhex(proof), publicInputs }),

  /** A proof in hand when the prover is closed, then one more from the worker that takes its place. */
  async closeAndRestart(circuit: string) {
    const prove = again.get(circuit);
    if (prove === undefined) throw new Error(`${circuit} was not proved yet`);
    const inHand = prove().then(
      () => "a proof",
      (e: unknown) => (e instanceof Error ? e.message : String(e)),
    );
    await new Promise((resolve) => setTimeout(resolve, 50));
    await prover.close();
    const ended = await inHand;
    const next = await timed(circuit, prove);
    return { ended, verified: next.verified };
  },

  /** A worker that never answers its first proof, as one whose thread pool has trapped: the prover ends it after
   *  `ms` and the next proof comes from a new worker. */
  async pastDeadline(circuit: string, ms: number) {
    const prove = again.get(circuit);
    if (prove === undefined) throw new Error(`${circuit} was not proved yet`);
    let started = 0;
    let ended = 0;
    const main = prover;
    prover = new BrowserProver({
      files: setup.files,
      manifest: setup.manifest,
      threads: setup.threads,
      answerTimeoutMs: ms,
      startWorker: (url): ProverWorker => {
        const worker = new Worker(url, { type: "module" });
        const deaf = started++ === 0;
        return {
          get onmessage() {
            return worker.onmessage;
          },
          set onmessage(handler) {
            worker.onmessage = handler;
          },
          get onerror() {
            return worker.onerror;
          },
          set onerror(handler) {
            worker.onerror = handler;
          },
          postMessage: (request) => {
            if (!(deaf && request.command === "prove"))
              worker.postMessage(request);
          },
          terminate: () => {
            ended += 1;
            worker.terminate();
          },
        };
      },
    });
    try {
      await prover.warmUp();
      const start = performance.now();
      const silent = await prove().then(
        () => "a proof",
        (e: unknown) => (e instanceof Error ? e.message : String(e)),
      );
      const waitedMs = performance.now() - start;
      const endedByDeadline = ended;
      const next = await timed(circuit, prove);
      return {
        silent,
        waitedMs,
        endedByDeadline,
        started,
        verified: next.verified,
      };
    } finally {
      await prover.close();
      prover = main;
    }
  },

  /** A first visit: an empty cache and a new prover as a page makes it, which proves `circuit` at once, or for
   *  "none" only fetches. `witnessAt` is the time on the clock when the proof's witness was begun. */
  async firstVisit(circuit: string) {
    const prove = again.get(circuit);
    if (circuit !== "none" && prove === undefined)
      throw new Error(`${circuit} was not proved yet`);
    let witnessAt: number | null = null;
    const main = prover;
    await main.close();
    await caches.delete(PROVER_CACHE);
    prover = new BrowserProver({
      files: setup.files,
      manifest: setup.manifest,
      threads: setup.threads,
      onProgress: (p) => {
        if (p.stage === "witness") witnessAt ??= Date.now();
      },
    });
    try {
      const made = await prove?.();
      await prover.warmUp();
      return { witnessAt, verified: made?.verified ?? null };
    } finally {
      await prover.close();
      prover = main;
    }
  },

  proofs: () => proved,
  progress: () => progress,
};

Object.assign(globalThis, { howlCheck });
