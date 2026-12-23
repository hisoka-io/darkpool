import type {
  PoolCall,
  SubmissionContext,
  SubmissionOutcome,
  SubmitterPort,
} from "@hisoka/wallet-runtime";
import { keccak256 } from "ethers";
import { TransportError } from "./errors.js";
import { askJson, type RoadFetch } from "./road.js";
import type { ServerWatch, SpendState } from "./status.js";

/** `/v1/info`: who lands the spends, for which pool, within which limits. */
export interface RelayerInfo {
  readonly chainId: number;
  readonly pool: string;
  readonly relayer: string;
  readonly paused: string | null;
  readonly limits: {
    readonly maxGasPriceWei: string;
    readonly maxWeiPerDay: string;
    readonly maxSpendsPerHour: number;
  };
  readonly drip: {
    readonly token: string;
    readonly tokenAmount: string;
    readonly wei: string;
    readonly left: number;
  } | null;
}

/** `/v1/status/<hash>`: a transaction by its hash, or a submitted call by the keccak-256 of its call data. */
export type RelayedStatus =
  | { readonly state: "unknown" }
  | { readonly state: "pending"; readonly txHash: string | null }
  | {
      readonly state: "included" | "reverted";
      readonly txHash: string;
      readonly blockNumber: number;
    }
  | {
      readonly state: "refused";
      readonly error: string;
      readonly detail: string;
    };

/** The relayer said no: `error` is the pool's error name or the relayer's own word for it. */
export class RelayerRefusal extends Error {
  readonly name = "RelayerRefusal";
  constructor(
    readonly error: string,
    readonly detail: string,
    readonly httpStatus: number,
  ) {
    super(`${error}: ${detail}`);
  }
}

export interface RelayerClock {
  now(): number;
  sleep(ms: number): Promise<void>;
}

export interface RelayerDeps {
  readonly url: string;
  readonly spends: RoadFetch;
  /** Test money names the visitor's public address, so it never shares a road with a spend. */
  readonly account: RoadFetch;
  readonly watch: ServerWatch;
  /** Whether requests can leave, answered once the network has stopped connecting. */
  readonly roadSettled: () => Promise<boolean>;
  readonly paused: (paused: boolean) => void;
  readonly spend: (state: SpendState) => void;
  readonly clock: RelayerClock;
}

/** A spend's longest wait for the relayer's answer; past it the relayer is asked about the call instead. */
export const SUBMIT_TIMEOUT_MS = 25_000;
/** Room for three exits to open, like every call through the mixnet. */
const ASK_TIMEOUT_MS = 25_000;
const STATUS_POLL_MS = 3_000;
/** Time a submitted call gets to show up in a block. */
const LANDING_MS = 180_000;
/** Time the relayer gets to say what became of a call whose answer was lost. */
const LOST_MS = 60_000;

const nothingLeft = (detail: string): SubmissionOutcome => ({
  status: "not-sent",
  stage: "network",
  detail,
});

export class RelayerClient implements SubmitterPort {
  readonly sender = "relayer";

  #spends = 0;

  constructor(private readonly deps: RelayerDeps) {}

  async info(): Promise<RelayerInfo> {
    const info = (await this.#ask(
      this.deps.spends,
      "GET",
      "/v1/info",
    )) as RelayerInfo;
    this.deps.paused(info.paused !== null);
    return info;
  }

  /** Asks for test money for `address`; the relayer gives it once per address. */
  async drip(address: string): Promise<{ readonly txHashes: string[] }> {
    return (await this.#ask(this.deps.account, "POST", "/v1/drip", {
      address,
    })) as { txHashes: string[] };
  }

  async status(hash: string): Promise<RelayedStatus> {
    return (await this.#ask(
      this.deps.spends,
      "GET",
      `/v1/status/${hash}`,
    )) as RelayedStatus;
  }

  /**
   * Sends the call once, and once more only when the road says it never left. When the answer is lost the call is not sent again: the relayer is asked about it by the hash
   * of its call data until it names a transaction, or the outcome is `unknown`.
   */
  async submit(
    call: PoolCall,
    _context: SubmissionContext,
  ): Promise<SubmissionOutcome> {
    if (!(await this.deps.roadSettled()))
      return nothingLeft("the mixnet does not answer, so nothing was sent");
    this.#spends++;
    try {
      this.deps.spend("sending");
      // Opens the spends' own connection with a question, so a road that fails here has not carried the spend.
      try {
        await this.info();
      } catch (cause) {
        if (cause instanceof TransportError) return nothingLeft(cause.message);
      }
      for (let again = false; ; again = true) {
        try {
          const { txHash } = (await this.#ask(
            this.deps.spends,
            "POST",
            "/v1/submit",
            { to: call.to, data: call.data },
            SUBMIT_TIMEOUT_MS,
          )) as { txHash: string };
          return await this.#landed(txHash, true);
        } catch (cause) {
          if (cause instanceof RelayerRefusal) return refusal(cause);
          if (!(cause instanceof TransportError && cause.code === "unsent"))
            return await this.#landed(keccak256(call.data), false);
          if (again || !(await this.deps.roadSettled()))
            return nothingLeft(cause.message);
        }
      }
    } finally {
      if (--this.#spends === 0) this.deps.spend("idle");
    }
  }

  /**
   * Follows a spend whose outcome was `unknown`, by its transaction's hash or the keccak-256 of its call data. Sends
   * nothing but questions.
   */
  async outcome(hash: string): Promise<SubmissionOutcome> {
    this.#spends++;
    try {
      return await this.#landed(hash, false);
    } finally {
      if (--this.#spends === 0) this.deps.spend("idle");
    }
  }

  async #landed(hash: string, known: boolean): Promise<SubmissionOutcome> {
    const { clock, spend } = this.deps;
    const start = clock.now();
    spend(known ? "landing" : "checking");
    // Only a transaction's own hash: a wallet shows this one to its user.
    let token = known ? hash : null;
    let last = "";
    while (clock.now() - start < (known ? LANDING_MS : LOST_MS)) {
      try {
        const seen = await this.status(hash);
        if (seen.state === "included")
          return {
            status: "included",
            txHash: seen.txHash,
            blockNumber: seen.blockNumber,
          };
        if (seen.state === "reverted")
          return {
            status: "reverted",
            txHash: seen.txHash,
            blockNumber: seen.blockNumber,
            reason: "the pool refused the call when it landed",
          };
        if (seen.state === "refused")
          return refusal(new RelayerRefusal(seen.error, seen.detail, 422));
        if (seen.state === "pending") {
          token = seen.txHash ?? token;
          if (!known) spend("landing");
          known = true;
        }
        last = `the relayer last said ${seen.state}`;
      } catch (cause) {
        last = cause instanceof Error ? cause.message : String(cause);
        if (cause instanceof TransportError && cause.code === "closed") break;
      }
      await clock.sleep(STATUS_POLL_MS);
    }
    return {
      status: "unknown",
      detail: known
        ? `not in a block yet: ${last}`
        : `the relayer's answer was lost and it could not be asked: ${last}`,
      resumeToken: token,
    };
  }

  async #ask(
    road: RoadFetch,
    method: "GET" | "POST",
    path: string,
    body?: unknown,
    timeoutMs = ASK_TIMEOUT_MS,
  ): Promise<unknown> {
    const answer = await askJson(
      road,
      `${this.deps.url}${path}`,
      { method, body, tries: method === "GET" ? 2 : 1, timeoutMs },
      this.deps.watch,
    );
    if (answer.status < 400) {
      if (method === "POST") this.deps.paused(false);
      return answer.body;
    }
    const { error, detail } = answer.body as {
      error?: unknown;
      detail?: unknown;
    };
    if (typeof error !== "string")
      throw new TransportError(
        "refused",
        `the relayer answered HTTP ${answer.status}`,
        answer.status,
      );
    if (error === "paused") this.deps.paused(true);
    throw new RelayerRefusal(error, String(detail ?? ""), answer.status);
  }
}

/** Pool errors are Solidity names; the relayer's own words are lower case. */
const POOL_ERROR = /^[A-Z][A-Za-z0-9]*$/;

function refusal(cause: RelayerRefusal): SubmissionOutcome {
  return {
    status: "not-sent",
    stage: "relayer",
    detail: cause.message,
    ...(POOL_ERROR.test(cause.error) ? { errorName: cause.error } : {}),
  };
}
