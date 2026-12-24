import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  BrowserProver,
  type ProverWorker,
  ProofError,
  ProofInputError,
  ProverFileError,
  UnverifiedProofError,
} from "../browser.js";
import type {
  ProverProgress,
  WorkerReply,
  WorkerRequest,
} from "../browser/protocol.js";
import { Server, siteManifest } from "./fixtures/browserSite.js";
import { VectorReader, vector } from "./fixtures/vectors.js";

const FILES = "https://page.example/prover";
const PROOF = {
  proof: new Uint8Array(512).fill(9),
  publicInputs: ["0x01"],
  timings: { keyMs: 1, witnessMs: 2, proveMs: 3, verifyMs: 4 },
};

/** A worker that answers as `script` says; `null` keeps silent. */
class FakeWorker implements ProverWorker {
  onmessage: ProverWorker["onmessage"] = null;
  onerror: ProverWorker["onerror"] = null;
  readonly requests: WorkerRequest[] = [];
  terminated = false;

  constructor(
    readonly url: URL,
    private readonly script: (
      request: WorkerRequest,
      worker: FakeWorker,
    ) => WorkerReply | null,
  ) {}

  say(reply: WorkerReply): void {
    if (!this.terminated)
      this.onmessage?.({ data: reply } as MessageEvent<WorkerReply>);
  }

  postMessage(request: WorkerRequest): void {
    this.requests.push(request);
    const reply = this.script(request, this);
    if (reply !== null) queueMicrotask(() => this.say(reply));
  }

  terminate(): void {
    this.terminated = true;
  }
}

const honest = (request: WorkerRequest): WorkerReply =>
  request.command === "prove"
    ? { id: request.id, proof: PROOF }
    : request.command === "verify"
      ? { id: request.id, accepted: request.publicInputs.length === 1 }
      : { id: request.id, done: true };

function prover(
  scripts: ((
    request: WorkerRequest,
    worker: FakeWorker,
  ) => WorkerReply | null)[],
  options: {
    answerTimeoutMs?: number;
    fetch?: "all" | "used";
    mirrors?: readonly string[];
  } = {},
) {
  const workers: FakeWorker[] = [];
  const progress: ProverProgress[] = [];
  const p = new BrowserProver({
    files: FILES,
    manifest: siteManifest(new Server(), ["deposit", "withdraw"]),
    onProgress: (x) => progress.push(x),
    startWorker: (url) => {
      const worker = new FakeWorker(
        url,
        scripts[Math.min(workers.length, scripts.length - 1)],
      );
      workers.push(worker);
      return worker;
    },
    ...options,
  });
  return { p, workers, progress };
}

const deposit = () => new VectorReader(vector("deposit", "account")).deposit();

describe("the browser prover", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("runs on the device", () => {
    expect(prover([honest]).p.runsOn).toBe("device");
  });

  it("starts its worker from the files folder and asks for every key in a fixed order by default", async () => {
    const { p, workers } = prover([honest]);
    await p.warmUp();
    expect(workers).toHaveLength(1);
    expect(workers[0].url.href).toBe(`${FILES}/prover-worker.js`);
    const [start, fetchAll] = workers[0].requests;
    expect(start).toMatchObject({
      command: "start",
      options: {
        files: `${FILES}/`,
        mirrors: [],
        fetch: "all",
        stallMs: 15_000,
      },
    });
    expect(fetchAll.command).toBe("fetch");
  });

  it("names the further folders of the key files to its worker, each as a folder", async () => {
    const { p, workers } = prover([honest], {
      mirrors: ["https://keys.example/howl", "https://other.example/k/"],
    });
    await p.warmUp();
    expect(workers[0].requests[0]).toMatchObject({
      options: {
        files: `${FILES}/`,
        mirrors: ["https://keys.example/howl/", "https://other.example/k/"],
      },
    });
  });

  it("maps the witness to the circuit's inputs and returns the worker's proof as verified", async () => {
    const { p, workers } = prover([honest]);
    const proof = await p.deposit(deposit());
    expect(proof).toEqual({ ...PROOF, verified: true });
    const sent = workers[0].requests.at(-1);
    expect(sent).toMatchObject({ command: "prove", circuit: "deposit" });
    expect(
      Object.keys((sent as { input: object }).input).length,
    ).toBeGreaterThan(3);
    await p.deposit(deposit());
    expect(workers).toHaveLength(1);
  });

  it("asks the worker for its verdict on another party's proof", async () => {
    const { p, workers } = prover([honest]);
    const theirs = { proof: PROOF.proof, publicInputs: ["0x01"] };
    expect(await p.verify("deposit", theirs)).toBe(true);
    expect(await p.verify("deposit", { ...theirs, publicInputs: [] })).toBe(
      false,
    );
    expect(workers[0].requests.at(-1)).toMatchObject({
      command: "verify",
      circuit: "deposit",
    });
  });

  it("passes on what the worker reports", async () => {
    const report: ProverProgress = { stage: "prove", circuit: "deposit" };
    const { p, progress } = prover([
      (request, worker) => {
        if (request.command === "prove") worker.say({ progress: report });
        return honest(request);
      },
    ]);
    await p.deposit(deposit());
    expect(progress).toEqual([report]);
  });

  it("ends a worker that stays silent past the deadline and starts a new one for the next proof", async () => {
    const silentOnProve = (request: WorkerRequest): WorkerReply | null =>
      request.command === "prove" ? null : honest(request);
    const { p, workers } = prover([silentOnProve, honest], {
      answerTimeoutMs: 5_000,
    });
    const stuck = p.deposit(deposit());
    const failure = expect(stuck).rejects.toThrow(
      /deposit: the prover gave no sign for 5 s and was stopped/,
    );
    await vi.advanceTimersByTimeAsync(4_999);
    expect(workers[0].terminated).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    await failure;
    await expect(stuck).rejects.toBeInstanceOf(ProofError);
    expect(workers[0].terminated).toBe(true);

    expect(await p.deposit(deposit())).toMatchObject({ verified: true });
    expect(workers).toHaveLength(2);
    expect(workers[1].terminated).toBe(false);
  });

  it("counts the deadline from the worker's last sign", async () => {
    let held: { worker: FakeWorker; id: number } | undefined;
    const { p, workers } = prover(
      [
        (request, worker) => {
          if (request.command !== "prove") return honest(request);
          held = { worker, id: request.id };
          return null;
        },
      ],
      { answerTimeoutMs: 5_000 },
    );
    const slow = p.deposit(deposit());
    await vi.advanceTimersByTimeAsync(4_000);
    held?.worker.say({ progress: { stage: "prove", circuit: "deposit" } });
    await vi.advanceTimersByTimeAsync(4_000);
    expect(workers[0].terminated).toBe(false);
    held?.worker.say({ id: held.id, proof: PROOF });
    expect(await slow).toMatchObject({ verified: true });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(workers[0].terminated).toBe(false);
  });

  it("keeps an idle worker that still reports its downloads", async () => {
    const { p, workers } = prover([honest], { answerTimeoutMs: 5_000 });
    await p.deposit(deposit());
    workers[0].say({
      progress: {
        stage: "download",
        file: "keys/join.bundle",
        loaded: 1,
        total: 2,
      },
    });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(workers[0].terminated).toBe(false);
    await p.deposit(deposit());
    expect(workers).toHaveLength(1);
  });

  it("ends the worker on close, fails the proof in hand and starts again after", async () => {
    const { p, workers } = prover([
      (request) => (request.command === "prove" ? null : honest(request)),
      honest,
    ]);
    const inHand = p.deposit(deposit());
    const failure = expect(inHand).rejects.toThrow(/the prover was closed/);
    await vi.advanceTimersByTimeAsync(0);
    await p.close();
    await failure;
    expect(workers[0].terminated).toBe(true);
    await p.deposit(deposit());
    expect(workers).toHaveLength(2);
  });

  it("ends a worker whose script fails", async () => {
    const { p, workers } = prover([
      (request, worker) => {
        if (request.command === "prove")
          queueMicrotask(() =>
            worker.onerror?.({ message: "out of memory" } as ErrorEvent),
          );
        return request.command === "prove" ? null : honest(request);
      },
    ]);
    await expect(p.deposit(deposit())).rejects.toThrow(/out of memory/);
    expect(workers[0].terminated).toBe(true);
  });

  it.each<[WorkerReply, unknown]>([
    [
      {
        id: 0,
        failure: { kind: "file", file: "keys/deposit.vk", message: "m" },
      },
      ProverFileError,
    ],
    [
      { id: 0, failure: { kind: "input", circuit: "deposit", message: "m" } },
      ProofInputError,
    ],
    [
      {
        id: 0,
        failure: { kind: "unverified", circuit: "deposit", message: "m" },
      },
      UnverifiedProofError,
    ],
    [
      { id: 0, failure: { kind: "proof", circuit: "deposit", message: "m" } },
      ProofError,
    ],
  ])(
    "turns the worker's failure %# into its error",
    async (reply: WorkerReply, error: unknown) => {
      const { p } = prover([
        (request) =>
          request.command === "prove"
            ? ({ ...reply, id: request.id } as WorkerReply)
            : honest(request),
      ]);
      await expect(p.deposit(deposit())).rejects.toBeInstanceOf(error);
    },
  );

  it("tries a failed start again with a new worker", async () => {
    const { p, workers } = prover([
      (request) => ({
        id: request.id,
        failure: { kind: "file", file: "single/prover_bg.wasm", message: "m" },
      }),
      honest,
    ]);
    await expect(p.warmUp()).rejects.toBeInstanceOf(ProverFileError);
    expect(workers[0].terminated).toBe(true);
    await p.warmUp();
    expect(workers).toHaveLength(2);
  });

  it("refuses a thread count that is no count", () => {
    for (const threads of [0, -1, 1.5, Number.NaN])
      expect(
        () =>
          new BrowserProver({
            files: FILES,
            manifest: siteManifest(new Server(), ["deposit"]),
            threads,
          }),
      ).toThrow(RangeError);
  });

  it("refuses a manifest that pins nothing", () => {
    expect(
      () =>
        new BrowserProver({
          files: FILES,
          manifest: JSON.parse("{}") as never,
        }),
    ).toThrow(ProverFileError);
  });
});
