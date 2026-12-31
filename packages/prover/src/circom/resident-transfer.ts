import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { PROVER_TIMEOUT_MS } from "../config.js";
import { ownChild } from "../secretWorkdir.js";
import { parseProofJson, type Groth16Proof } from "./groth16.js";

interface Pin {
  readonly path: string;
  readonly sha256: string;
}

interface Reply {
  readonly type?: string;
  readonly version?: number;
  readonly circuit?: string;
  readonly public_words?: number;
  readonly max_requests?: number;
  readonly r1cs_sha256?: string;
  readonly pk_sha256?: string;
  readonly vk_sha256?: string;
  readonly result?: unknown;
}

const MAX_REQUESTS = 16;
const MAX_WITNESS_BYTES = 2 * 1024 * 1024;
const MAX_REPLY_BYTES = 8192;
const SHUTDOWN_TIMEOUT_MS = 2_000;

/** A pinned, single-transfer-circuit worker on inherited pipes. */
export class ResidentTransferWorker {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly receive: AsyncIterator<string>;
  private readonly exited: Promise<number | null>;
  private stderr = "";
  private replyBytes = 0;
  private stopping = false;
  private spawnError?: Error;

  readonly maxRequests = MAX_REQUESTS;

  get available(): boolean {
    return (
      !this.stopping &&
      this.child.exitCode === null &&
      this.child.signalCode === null
    );
  }

  private constructor(binary: string, pins: readonly Pin[]) {
    this.child = spawn(
      binary,
      [
        "resident-transfer",
        ...pins.flatMap(({ path, sha256 }) => [path, sha256]),
      ],
      {
        stdio: ["pipe", "pipe", "pipe"],
      },
    );
    this.child.on("error", (error) => {
      this.spawnError = error;
    });
    ownChild(this.child);
    // A pending write observes EPIPE through its callback.
    this.child.stdin.on("error", () => {});
    this.child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
      this.stderr = (this.stderr + chunk).slice(-4096);
    });
    this.exited = new Promise((resolve) => this.child.once("close", resolve));
    this.child.stdout.on("data", (chunk: Buffer) => {
      this.replyBytes += chunk.length;
      if (this.replyBytes > MAX_REPLY_BYTES) this.kill();
    });
    this.receive = createInterface({ input: this.child.stdout })[
      Symbol.asyncIterator
    ]();
  }

  static async open(
    binary: string,
    { r1cs, pk, vk }: Record<"r1cs" | "pk" | "vk", Pin>,
  ) {
    const worker = new ResidentTransferWorker(binary, [r1cs, pk, vk]);
    try {
      const reply = await worker.beforeTimeout(worker.read(), "startup");
      if (
        reply.type !== "ready" ||
        reply.version !== 1 ||
        reply.circuit !== "transfer" ||
        reply.public_words !== 26 ||
        reply.max_requests !== worker.maxRequests ||
        reply.r1cs_sha256 !== r1cs.sha256 ||
        reply.pk_sha256 !== pk.sha256 ||
        reply.vk_sha256 !== vk.sha256
      )
        throw new Error(
          "resident prover did not confirm the pinned transfer artifacts",
        );
      return worker;
    } catch (error) {
      worker.kill();
      await worker.exited;
      throw error;
    }
  }

  private async beforeTimeout<T>(
    result: Promise<T>,
    operation: string,
    timeoutMs = PROVER_TIMEOUT_MS,
  ): Promise<T> {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        result,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            this.kill();
            reject(new Error(`resident prover timed out during ${operation}`));
          }, timeoutMs);
          timer.unref();
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  private async read(): Promise<Reply> {
    const line = await this.receive.next();
    if (line.done) {
      await this.exited;
      throw (
        this.spawnError ??
        new Error(`resident prover closed: ${this.stderr.trim()}`)
      );
    }
    if (this.replyBytes > MAX_REPLY_BYTES)
      throw new Error("resident prover reply exceeds its size limit");
    this.replyBytes = 0;
    let reply: unknown;
    try {
      reply = JSON.parse(line.value);
    } catch {
      throw new Error("resident prover reply is not valid JSON");
    }
    if (typeof reply !== "object" || reply === null || Array.isArray(reply))
      throw new Error("resident prover reply is not an object");
    return reply as Reply;
  }

  private async request(witness: Uint8Array): Promise<Reply> {
    const header = Buffer.alloc(4);
    header.writeUInt32LE(witness.byteLength);
    try {
      this.child.stdin.write(header);
      await new Promise<void>((resolve, reject) => {
        this.child.stdin.write(witness, (error) =>
          error ? reject(error) : resolve(),
        );
      });
    } finally {
      // The write callback releases the last caller-owned buffer reference in the stream.
      witness.fill(0);
    }
    return this.read();
  }

  async prove(witness: Uint8Array): Promise<Groth16Proof> {
    if (!this.available) throw new Error("resident prover is closed");
    if (witness.byteLength === 0 || witness.byteLength > MAX_WITNESS_BYTES)
      throw new RangeError(
        "resident witness must be nonempty and at most 2 MiB",
      );
    let reply: Reply;
    try {
      reply = await this.beforeTimeout(this.request(witness), "proving");
      if (reply.type === "proof")
        return parseProofJson("prove", JSON.stringify(reply.result));
      if (reply.type === "fatal")
        throw new Error(
          "resident prover failed while producing or verifying a proof",
        );
      if (reply.type !== "error")
        throw new Error("unexpected resident prover reply");
    } catch (error) {
      this.kill();
      await this.exited;
      throw error;
    }
    throw new Error("resident prover rejected the witness");
  }

  private kill(): void {
    this.stopping = true;
    this.child.kill("SIGKILL");
  }

  async close(cancel = false): Promise<void> {
    if (cancel) {
      this.kill();
      await this.exited;
      return;
    }
    this.stopping = true;
    this.child.stdin.end();
    try {
      if (
        (await this.beforeTimeout(
          this.exited,
          "shutdown",
          SHUTDOWN_TIMEOUT_MS,
        )) !== 0
      )
        throw new Error(`resident prover failed: ${this.stderr.trim()}`);
    } finally {
      await this.exited;
    }
  }
}
