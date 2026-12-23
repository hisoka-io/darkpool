import { randomBytes } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  writeFileSync,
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
  /** `filler`: a transfer of nothing in the place of a transaction given up. */
  readonly kind: "spend" | "upkeep" | "drip" | "filler";
  /** `gone`: its nonce is used and no server shows a receipt; it counts in the books and answers for no call. */
  state: "pending" | "included" | "reverted" | "gone";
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
  /** The same for a gift that reverted: its address may ask once more. */
  readonly failed: Record<string, number>;
}

const FILE = "state.json";
/** Landed transactions stay this long for repeats; proofs go stale sooner. */
const KEEP_MS = 7 * 24 * 3_600_000;

/** The service's memory on disk, written whole before anything it describes leaves the machine. */
export class Store {
  readonly #file: string;
  readonly #state: State;
  #failing = false;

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
        failed: {},
      };
    }
  }

  find(key: string): Sent | undefined {
    const { sent, keys } = this.#state;
    const id = key.toLowerCase();
    const one: Sent | undefined = sent[id] ?? sent[keys[id] ?? ""];
    return one?.state === "gone" ? undefined : one;
  }

  /**
   * Records transactions signed together, and the address they are a gift to. When the disk refuses, none of them is on
   * record and none may be sent.
   */
  add(together: readonly Sent[], keys: readonly string[], gift?: string): void {
    const { sent, keys: carriers } = this.#state;
    const now = together[0]?.at ?? 0;
    for (const [hash, old] of Object.entries(sent))
      if (old.state !== "pending" && now - old.at > KEEP_MS) delete sent[hash];
    for (const [key, hash] of Object.entries(carriers))
      if (sent[hash] === undefined) delete carriers[key];
    const before = keys.map(
      (key) => [key.toLowerCase(), carriers[key.toLowerCase()]] as const,
    );
    for (const one of together) {
      sent[one.txHash] = one;
      for (const [key] of before) carriers[key] = one.txHash;
    }
    const blind = gift === undefined ? null : this.#blind(gift);
    if (blind !== null) this.#state.drips[blind] = now;
    try {
      this.save();
    } catch (cause) {
      if (blind !== null) delete this.#state.drips[blind];
      for (const { txHash } of together) delete sent[txHash];
      for (const [key, hash] of before)
        if (hash === undefined) delete carriers[key];
        else carriers[key] = hash;
      throw cause;
    }
  }

  /** Forgets transactions so their notes can be sent again; `false` when the disk still holds them, so they stay. */
  drop(txHashes: readonly string[], gift?: string): boolean {
    const { sent, drips } = this.#state;
    const blind = gift === undefined ? null : this.#blind(gift);
    const at = blind === null ? undefined : drips[blind];
    if (blind !== null) delete drips[blind];
    const gone = txHashes.flatMap((hash) => sent[hash] ?? []);
    for (const { txHash } of gone) delete sent[txHash];
    try {
      this.save();
      return true;
    } catch {
      for (const one of gone) sent[one.txHash] = one;
      if (blind !== null && at !== undefined) drips[blind] = at;
      return false;
    }
  }

  /** Its nonce went to a transaction nobody shows a receipt for: its cost stays on the books. */
  close(one: Sent): void {
    one.state = "gone";
    one.raw = null;
    this.save();
  }

  /** Puts one transaction in the place of another, in one write. */
  replace(old: string, one: Sent): void {
    const { sent } = this.#state;
    const was = sent[old];
    delete sent[old];
    sent[one.txHash] = one;
    try {
      this.save();
    } catch (cause) {
      delete sent[one.txHash];
      if (was !== undefined) sent[old] = was;
      throw cause;
    }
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

  /** Forgets an address nothing was sent to, so it can ask again. */
  dropDrip(address: string): void {
    delete this.#state.drips[this.#blind(address)];
    this.save();
  }

  /** One more try for an address whose gift reverted, and no third. */
  giftFailed(address: string, at: number): void {
    const { drips, failed } = this.#state;
    const key = this.#blind(address);
    if (failed[key] !== undefined) return;
    failed[key] = at;
    delete drips[key];
    this.save();
  }

  dripsSince(at: number): number {
    const { drips, failed } = this.#state;
    return [...Object.values(drips), ...Object.values(failed)].filter(
      (t) => t > at,
    ).length;
  }

  /** The disk refused the last record, so nothing new may be signed. */
  get failing(): boolean {
    return this.#failing;
  }

  /** On the disk itself before the old record goes, so a power cut or a full disk leaves one whole record. */
  save(): void {
    this.#failing = true;
    const file = openSync(`${this.#file}.new`, "w", 0o600);
    try {
      writeFileSync(file, JSON.stringify(this.#state));
      fsyncSync(file);
    } finally {
      closeSync(file);
    }
    renameSync(`${this.#file}.new`, this.#file);
    this.#failing = false;
  }

  #blind(address: string): string {
    return keccak256(
      solidityPacked(["bytes32", "address"], [this.#state.salt, address]),
    );
  }
}
