import { randomBytes } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";
import { keccak256, solidityPacked } from "ethers";

/** One transaction this service signed for a caller, kept so a repeat gets the same hash. */
export interface Sent {
  readonly txHash: string;
  /** The signed transaction, public once sent; kept until it has surely landed, so it can be sent out again. */
  raw: string | null;
  readonly nonce: number;
  readonly at: number;
  /** Gas money counted for it: a bound until it lands, then what it cost. */
  wei: string;
  readonly kind: "spend" | "upkeep" | "drip";
  state: "pending" | "included" | "reverted";
  blockNumber: number | null;
  /** When it was first seen in a block. */
  landedAt?: number;
  /** Which try of its note this is, when the ones before it reverted. */
  readonly tries?: number;
}

interface State {
  readonly salt: string;
  readonly sent: Record<string, Sent>;
  /** A call's hash, or a nullifier it spends, to the transaction that carries it. */
  readonly keys: Record<string, string>;
  /** Salted hashes of the addresses that had test money, with the time. */
  readonly drips: Record<string, number>;
}

const FILE = "state.json";
/** Landed transactions stay this long for repeats; proofs go stale sooner. */
const KEEP_MS = 7 * 24 * 3_600_000;

/** The service's memory on disk, written whole before anything it describes leaves the machine. */
export class Store {
  readonly #file: string;
  readonly #state: State;

  constructor(stateDir: string) {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    this.#file = join(stateDir, FILE);
    try {
      this.#state = JSON.parse(readFileSync(this.#file, "utf8")) as State;
    } catch (cause) {
      if ((cause as NodeJS.ErrnoException).code !== "ENOENT") throw cause;
      this.#state = {
        salt: `0x${randomBytes(32).toString("hex")}`,
        sent: {},
        keys: {},
        drips: {},
      };
    }
  }

  find(key: string): Sent | undefined {
    const { sent, keys } = this.#state;
    const id = key.toLowerCase();
    return sent[id] ?? sent[keys[id] ?? ""];
  }

  add(sent: Sent, keys: readonly string[]): void {
    for (const [hash, old] of Object.entries(this.#state.sent))
      if (old.state !== "pending" && sent.at - old.at > KEEP_MS)
        delete this.#state.sent[hash];
    for (const [key, hash] of Object.entries(this.#state.keys))
      if (this.#state.sent[hash] === undefined) delete this.#state.keys[key];
    this.#state.sent[sent.txHash] = sent;
    for (const key of keys) this.#state.keys[key.toLowerCase()] = sent.txHash;
    this.save();
  }

  /** Forgets a transaction every server refused, so its note can be sent again. */
  drop(txHash: string): void {
    delete this.#state.sent[txHash];
    this.save();
  }

  pending(): Sent[] {
    return Object.values(this.#state.sent).filter((s) => s.state === "pending");
  }

  /** Seen in a block and not yet followed long enough to be sure of it. */
  fresh(): Sent[] {
    return Object.values(this.#state.sent).filter(
      (s) => s.state !== "pending" && s.raw !== null,
    );
  }

  latest(kind: Sent["kind"]): Sent | undefined {
    return Object.values(this.#state.sent)
      .filter((s) => s.kind === kind)
      .sort((a, b) => b.at - a.at)[0];
  }

  weiSince(at: number): bigint {
    return Object.values(this.#state.sent)
      .filter((s) => s.at > at)
      .reduce((sum, s) => sum + BigInt(s.wei), 0n);
  }

  spendsSince(at: number): number {
    return Object.values(this.#state.sent).filter(
      (s) => s.kind === "spend" && s.at > at,
    ).length;
  }

  hadDrip(address: string): boolean {
    return this.#state.drips[this.#blind(address)] !== undefined;
  }

  addDrip(address: string, at: number): void {
    this.#state.drips[this.#blind(address)] = at;
    this.save();
  }

  /** Forgets an address nothing was sent to, so it can ask again. */
  dropDrip(address: string): void {
    delete this.#state.drips[this.#blind(address)];
    this.save();
  }

  dripsSince(at: number): number {
    return Object.values(this.#state.drips).filter((t) => t > at).length;
  }

  /** On the disk itself before the old record goes, so a power cut leaves one whole record or the other. */
  save(): void {
    const file = openSync(`${this.#file}.new`, "w", 0o600);
    try {
      writeSync(file, JSON.stringify(this.#state));
      fsyncSync(file);
    } finally {
      closeSync(file);
    }
    renameSync(`${this.#file}.new`, this.#file);
  }

  #blind(address: string): string {
    return keccak256(
      solidityPacked(["bytes32", "address"], [this.#state.salt, address]),
    );
  }
}
