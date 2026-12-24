import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ProverProgress, StartOptions } from "../browser/protocol.js";
import {
  ProverSession,
  SessionFailure,
  type ProverModule,
  type SessionDeps,
} from "../browser/session.js";
import {
  CircomWitnessCalculator,
  type CircomInput,
} from "../circom/witness.js";
import { CIRCUITS_DIR } from "../config.js";
import {
  BASE,
  Server,
  Store,
  bytes,
  routed,
  siteManifest,
} from "./fixtures/browserSite.js";
import { TOY, TOY_FILES, toyWords } from "./fixtures/toyCircuits.js";

const TOY_CALCULATOR = new Uint8Array(
  readFileSync(join(CIRCUITS_DIR, TOY_FILES.wasm)),
);
const INPUT = { domain: 7n, secret: [11n, 13n] };
const WORDS = toyWords(7n, [11n, 13n]);
const NAMES = ["deposit", TOY, "withdraw"];
const FILES_PER_CIRCUIT = 3;
/** Where a circom .wtns file of 32-byte values holds value 1. */
const FIRST_WORD_AT = 76 + 32;

interface Plant {
  /** The verifier's verdict. */
  accept: boolean;
  /** Changes the first public word the prover reports. */
  otherWord: boolean;
  /** The prover reports the statement without its last word. */
  fewerWords: boolean;
  /** The prover returns without wiping the witness file. */
  keepsWitness: boolean;
  fails: boolean;
}

/** A prover module that proves nothing: it reads the public words out of the witness file and wipes the file. */
function fakeModule(
  plant: Plant,
  seen: { witnessFiles: Uint8Array[]; pins: string[] },
) {
  const calls: string[] = [];
  const module: ProverModule = {
    default: async ({ module_or_path }) => {
      calls.push(
        `init ${new TextDecoder().decode(module_or_path as Uint8Array)}`,
      );
    },
    initThreadPool: async (threads) => {
      calls.push(`pool ${threads}`);
    },
    threadCount: () => 8,
    Prover: class {
      constructor(bundle: Uint8Array, sha256: string) {
        calls.push(`key ${new TextDecoder().decode(bundle)}`);
        seen.pins.push(sha256);
      }
      prove(wtns: Uint8Array) {
        seen.witnessFiles.push(wtns);
        const publicWords = new Uint8Array(96);
        for (let i = 0; i < 96; i++)
          publicWords[32 * Math.floor(i / 32) + 31 - (i % 32)] =
            wtns[FIRST_WORD_AT + i];
        if (plant.otherWord) publicWords[31] ^= 1;
        if (!plant.keepsWitness) wtns.fill(0);
        if (plant.fails) throw new Error("the prover trapped");
        return {
          proof: new Uint8Array(512).fill(5),
          publicWords: plant.fewerWords
            ? publicWords.subarray(0, 64)
            : publicWords,
          free() {},
        };
      }
      free() {
        calls.push("key freed");
      }
    },
    Verifier: class {
      constructor(_vk: Uint8Array, sha256: string) {
        seen.pins.push(sha256);
      }
      verify(proof: Uint8Array, words: Uint8Array) {
        if (proof.length !== 512) throw new Error("proof must be 512 bytes");
        calls.push(
          `verify ${words.length / 32} words, first ends ${words[31]}`,
        );
        return plant.accept;
      }
      free() {}
    },
  };
  return { module, calls };
}

function session(
  over: Partial<SessionDeps> = {},
  plant: Partial<Plant> = {},
  mirror?: Server,
) {
  const server = new Server();
  const manifest = siteManifest(server, NAMES, TOY_CALCULATOR);
  const progress: ProverProgress[] = [];
  const seen = { witnessFiles: [] as Uint8Array[], pins: [] as string[] };
  const store = new Store();
  const { module, calls } = fakeModule(
    {
      accept: true,
      otherWord: false,
      fewerWords: false,
      keepsWitness: false,
      fails: false,
      ...plant,
    },
    seen,
  );
  const imported: string[] = [];
  const s = new ProverSession({
    fetch: mirror === undefined ? server.fetch : routed(server, mirror),
    openStore: async () => store,
    importModule: async (url) => {
      imported.push(url);
      return module;
    },
    isolated: true,
    hardwareThreads: 16,
    now: () => 0,
    emit: (p) => progress.push(p),
    ...over,
  });
  const options: StartOptions = {
    manifest,
    files: BASE,
    mirrors: [],
    fetch: "all",
    stallMs: 1_000,
  };
  return {
    s,
    server,
    store,
    manifest,
    options,
    progress,
    calls,
    imported,
    seen,
  };
}

const keyFiles = (names: readonly string[]): string[] =>
  names.flatMap((n) => [`keys/${n}.wasm`, `keys/${n}.vk`, `keys/${n}.bundle`]);

/** The store's key of the file served at `path`. */
const storeKey = (store: Store, server: Server, path: string): string => {
  const body = server.files.get(path) as Uint8Array;
  const key = [...store.held].find(
    ([, kept]) => Buffer.compare(kept, body) === 0,
  )?.[0];
  if (key === undefined) throw new Error(`the store holds no ${path}`);
  return key;
};

describe("the prover's worker session", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("starts the threaded build on an isolated page, with 8 threads at most", async () => {
    const { s, options, calls, imported, progress, server } = session();
    await s.start(options);
    expect(imported).toEqual([`${BASE}threads/prover.js`]);
    expect(calls).toEqual(["init threads wasm", "pool 8"]);
    expect(server.asked).toEqual(["threads/prover_bg.wasm"]);
    expect(progress.at(-1)).toEqual({
      stage: "ready",
      build: "threads",
      threads: 8,
    });
  });

  it.each<[string, Partial<SessionDeps>, Partial<StartOptions>]>([
    ["a page that is not isolated", { isolated: false }, {}],
    ["one thread asked for", {}, { threads: 1 }],
    ["a machine with one thread", { hardwareThreads: 1 }, {}],
    [
      "a machine with one thread asked for 8",
      { hardwareThreads: 1 },
      { threads: 8 },
    ],
  ])(
    "starts the single build for %s",
    async (
      _what: string,
      deps: Partial<SessionDeps>,
      asked: Partial<StartOptions>,
    ) => {
      const { s, options, calls, imported } = session(deps);
      await s.start({ ...options, ...asked });
      expect(imported).toEqual([`${BASE}single/prover.js`]);
      expect(calls).toEqual(["init single wasm"]);
    },
  );

  it.each<[string, number, number | undefined, number]>([
    ["more threads than the limit", 16, 64, 8],
    ["more threads than the machine has", 4, 8, 4],
    ["fewer threads than both", 16, 3, 3],
    ["no count on a small machine", 4, undefined, 4],
  ])(
    "gives a page that asks for %s what the limit and the machine allow",
    async (
      _what: string,
      hardwareThreads: number,
      threads: number | undefined,
      pool: number,
    ) => {
      const { s, options, calls } = session({ hardwareThreads });
      await s.start({ ...options, threads });
      expect(calls).toEqual(["init threads wasm", `pool ${pool}`]);
    },
  );

  it("fetches every circuit's files in the manifest's order, whichever circuit is proved", async () => {
    const asked: string[][] = [];
    for (const first of [TOY, null]) {
      const { s, options, server } = session();
      await s.start(options);
      if (first === null) await s.fetchAll();
      else await s.prove(first, INPUT);
      await s.fetchAll();
      asked.push(server.asked);
      expect(server.mostOpen).toBe(1);
    }
    expect(asked[0]).toEqual(["threads/prover_bg.wasm", ...keyFiles(NAMES)]);
    expect(asked[1]).toEqual(asked[0]);
  });

  it.each<[string, "prove" | "verify"]>([
    ["loads no key and proves nothing", "prove"],
    ["loads no verifying key", "verify"],
  ])(
    "%s until the last circuit's files are in",
    async (_what: string, action: "prove" | "verify") => {
      const { s, options, server, calls, seen, progress } = session();
      await s.start(options);
      let release = (): void => undefined;
      server.held.set(
        `keys/${NAMES.at(-1)}.bundle`,
        new Promise((resolve) => (release = resolve)),
      );
      const acted =
        action === "prove"
          ? s.prove(TOY, INPUT)
          : s.verify(TOY, new Uint8Array(512), WORDS);
      const inHand = calls.length;
      await vi.waitFor(() =>
        expect(server.asked.at(-1)).toBe(`keys/${NAMES.at(-1)}.bundle`),
      );
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(calls).toHaveLength(inHand);
      expect(seen.pins).toEqual([]);
      expect(progress.some((p) => p.stage === "witness")).toBe(false);
      release();
      await acted;
      expect(seen.pins.length).toBeGreaterThan(0);
      expect(server.asked).toEqual([
        "threads/prover_bg.wasm",
        ...keyFiles(NAMES),
      ]);
    },
  );

  it("asks for no file again when the store refuses to keep any, whichever circuits are proved", async () => {
    const { s, options, server, store } = session();
    store.full = true;
    await s.start(options);
    await s.fetchAll();
    await s.prove(TOY, INPUT);
    await s.prove("deposit", INPUT);
    await s.prove(TOY, INPUT);
    expect(store.held.size).toBe(0);
    expect(server.asked).toEqual([
      "threads/prover_bg.wasm",
      ...keyFiles(NAMES),
    ]);
  });

  it.each<[string, string]>([
    ["bundle", `keys/${TOY}.bundle`],
    ["witness calculator", `keys/${TOY}.wasm`],
    ["verifying key", `keys/${TOY}.vk`],
    ["bundle, the last file of all,", `keys/${NAMES.at(-1)}.bundle`],
  ])(
    "fetches every circuit's files again, never one alone, when a kept %s has gone bad",
    async (_what: string, path: string) => {
      const { s, options, server, store } = session();
      await s.start(options);
      await s.fetchAll();
      store.held.set(storeKey(store, server, path), bytes("other bytes"));
      const circuit = path.slice("keys/".length, path.lastIndexOf("."));
      expect((await s.prove(circuit, INPUT)).publicInputs).toEqual(WORDS);
      expect(server.asked).toEqual([
        "threads/prover_bg.wasm",
        ...keyFiles(NAMES),
        ...keyFiles(NAMES),
      ]);
      expect(server.mostOpen).toBe(1);
    },
  );

  it("starts the whole sequence again when the fetch after a bad kept copy was cut short", async () => {
    const { s, options, server, store } = session();
    await s.start(options);
    await s.fetchAll();
    const last = `keys/${NAMES.at(-1)}.bundle`;
    store.held.set(storeKey(store, server, last), bytes("other bytes"));
    const body = server.files.get("keys/deposit.vk") as Uint8Array;
    server.files.delete("keys/deposit.vk");
    await expect(s.prove(NAMES.at(-1) as string, INPUT)).rejects.toThrow(
      /deposit\.vk.*answered 404/,
    );
    server.files.set("keys/deposit.vk", body);
    server.asked.length = 0;
    await s.prove(NAMES.at(-1) as string, INPUT);
    expect(server.asked).toEqual(keyFiles(NAMES));
  });

  it("goes on where a first visit was cut short, and fetches all again when a file between kept ones is missing", async () => {
    const first = session();
    await first.s.start(first.options);
    await first.s.fetchAll();
    const kept = (paths: readonly string[]) => {
      const store = new Store();
      for (const path of ["threads/prover_bg.wasm", ...paths]) {
        const key = storeKey(first.store, first.server, path);
        store.held.set(
          key,
          first.store.held.get(key) as Uint8Array<ArrayBuffer>,
        );
      }
      return store;
    };
    const all = keyFiles(NAMES);

    const resumed = session({ openStore: async () => kept(all.slice(0, 4)) });
    await resumed.s.start(resumed.options);
    await resumed.s.prove(TOY, INPUT);
    expect(resumed.server.asked).toEqual(all.slice(4));

    const holed = session({
      openStore: async () => kept(all.filter((_, i) => i !== 4)),
    });
    await holed.s.start(holed.options);
    await holed.s.prove(TOY, INPUT);
    expect(holed.server.asked).toEqual(all);
  });

  it("gives the bundle and the verifying key to the prover with their pins", async () => {
    const { s, options, seen, manifest } = session();
    await s.start(options);
    await s.prove(TOY, INPUT);
    expect(seen.pins).toEqual([
      manifest.circuits[1].bundle.sha256,
      manifest.circuits[1].vk.sha256,
    ]);
  });

  it("takes a key file from the next folder when the first does not serve it", async () => {
    const second = new Server("https://keys.example/howl/");
    const { s, options, server } = session({}, {}, second);
    for (const [path, body] of server.files) second.files.set(path, body);
    server.files.delete(`keys/${TOY}.bundle`);
    await s.start({ ...options, mirrors: [second.base] });
    expect((await s.prove(TOY, INPUT)).publicInputs).toEqual(WORDS);
    expect(server.asked).toEqual([
      "threads/prover_bg.wasm",
      ...keyFiles(NAMES),
    ]);
    expect(second.asked).toEqual([`keys/${TOY}.bundle`]);
  });

  it("fetches only the proved circuit's files when asked to", async () => {
    const { s, options, server } = session();
    await s.start({ ...options, fetch: "used" });
    await s.prove(TOY, INPUT);
    expect(server.asked).toEqual([
      "threads/prover_bg.wasm",
      ...keyFiles([TOY]),
    ]);
  });

  it("returns the proof with the witness's public words and reports each step and each download", async () => {
    const { s, options, progress, manifest } = session();
    await s.start(options);
    const proof = await s.prove(TOY, INPUT);
    expect(proof.proof).toEqual(new Uint8Array(512).fill(5));
    expect(proof.publicInputs).toEqual(WORDS);
    expect(progress.flatMap((p) => ("circuit" in p ? [p.stage] : []))).toEqual([
      "key",
      "witness",
      "prove",
      "verify",
    ]);
    await s.fetchAll();
    const downloads = progress.flatMap((p) =>
      p.stage === "download" ? [p] : [],
    );
    const total =
      manifest.threads.wasm.bytes +
      manifest.circuits
        .flatMap((c) => [c.calculator, c.vk, c.bundle])
        .reduce((sum, f) => sum + f.bytes, 0);
    expect(downloads.at(-1)).toMatchObject({ loaded: total, total });
    expect(new Set(downloads.map((d) => d.file)).size).toBe(
      1 + NAMES.length * FILES_PER_CIRCUIT,
    );
  });

  it.each<[string, Partial<Plant>]>([
    ["wipes it", {}],
    ["leaves it as it was", { keepsWitness: true }],
    ["fails", { keepsWitness: true, fails: true }],
  ])(
    "leaves no witness file behind when the prover %s",
    async (_what: string, plant: Partial<Plant>) => {
      const { s, options, seen } = session({}, plant);
      await s.start(options);
      await s.prove(TOY, INPUT).catch(() => undefined);
      const [file] = seen.witnessFiles;
      expect(file.length).toBeGreaterThan(FIRST_WORD_AT);
      expect(file.every((b) => b === 0)).toBe(true);
    },
  );

  it("leaves no witness value behind", async () => {
    const calculated: { values: readonly bigint[] }[] = [];
    const calculate = CircomWitnessCalculator.prototype.calculate;
    vi.spyOn(CircomWitnessCalculator.prototype, "calculate").mockImplementation(
      async function (this: CircomWitnessCalculator, input: CircomInput) {
        const witness = await calculate.call(this, input);
        expect(witness.values.some((v) => v > 1n)).toBe(true);
        calculated.push(witness);
        return witness;
      },
    );
    const { s, options } = session();
    await s.start(options);
    expect((await s.prove(TOY, INPUT)).publicInputs).toEqual(WORDS);
    expect(calculated).toHaveLength(1);
    expect(calculated[0].values.length).toBeGreaterThan(WORDS.length);
    expect(calculated[0].values.every((v) => v === 0n)).toBe(true);
  });

  it("keeps one key loaded and frees it for the next circuit", async () => {
    const { s, options, calls } = session();
    await s.start(options);
    await s.prove(TOY, INPUT);
    await s.prove(TOY, INPUT);
    expect(calls.filter((c) => c.startsWith("key"))).toEqual([
      `key ${TOY} bundle`,
    ]);
    await s.prove("deposit", INPUT);
    expect(calls.filter((c) => c.startsWith("key"))).toEqual([
      `key ${TOY} bundle`,
      "key freed",
      "key deposit bundle",
    ]);
  });

  it.each<[string, Partial<Plant>, string, RegExp]>([
    [
      "a proof its verifier refuses",
      { accept: false },
      "unverified",
      /does not verify/,
    ],
    [
      "public words the witness did not compute",
      { otherWord: true },
      "proof",
      /not the 3 words the witness computed/,
    ],
    [
      "fewer public words than the witness computed",
      { fewerWords: true },
      "proof",
      /the proof's 2 public words are not the 3 words the witness computed/,
    ],
  ])(
    "returns no proof for %s",
    async (
      _what: string,
      plant: Partial<Plant>,
      kind: string,
      message: RegExp,
    ) => {
      const { s, options } = session({}, plant);
      await s.start(options);
      const failure = await s.prove(TOY, INPUT).catch((e: unknown) => e);
      expect(failure).toBeInstanceOf(SessionFailure);
      expect((failure as SessionFailure).failure).toMatchObject({
        kind,
        circuit: TOY,
        message: expect.stringMatching(message),
      });
    },
  );

  it("names a constraint the input breaks, an input out of range and a circuit it does not hold", async () => {
    const { s, options } = session();
    await s.start(options);
    const kindOf = async (circuit: string, input: typeof INPUT) =>
      (
        (await s
          .prove(circuit, input)
          .catch((e: unknown) => e)) as SessionFailure
      ).failure.kind;
    expect(await kindOf(TOY, { ...INPUT, secret: [0n, 13n] })).toBe("proof");
    expect(await kindOf(TOY, { ...INPUT, domain: -1n })).toBe("input");
    expect(await kindOf("join", INPUT)).toBe("input");
  });

  it("gives the verdict of the circuit's verifier on another party's proof", async () => {
    const word = (last: string) => `0x${"0".repeat(62)}${last}`;
    const words = [word("2a"), word("01"), word("02")];
    const proof = new Uint8Array(512);
    for (const accept of [true, false]) {
      const { s, options, calls } = session({}, { accept });
      await s.start(options);
      expect(await s.verify(TOY, proof, words)).toBe(accept);
      expect(calls.at(-1)).toBe("verify 3 words, first ends 42");
      expect(calls.filter((c) => c.startsWith("key"))).toEqual([]);
      expect(await s.verify(TOY, proof.subarray(1), words)).toBe(false);
      expect(await s.verify(TOY, proof, words.slice(1))).toBe(false);
      expect(await s.verify(TOY, proof, ["0x2A", "0x1", "0x02"])).toBe(accept);
      expect(calls.at(-1)).toBe("verify 3 words, first ends 42");
      for (const bad of ["2a", "0x", "0xg1", `0x1${"0".repeat(64)}`]) {
        const failure = await s
          .verify(TOY, proof, [bad, ...words.slice(1)])
          .catch((e: unknown) => e);
        expect(failure).toBeInstanceOf(SessionFailure);
        expect((failure as SessionFailure).failure).toMatchObject({
          kind: "input",
          circuit: TOY,
          message: expect.stringMatching(/public word 0 is not a hex value/),
        });
      }
      await expect(s.verify("join", proof, words)).rejects.toThrow(
        /no such circuit/,
      );
    }
  });

  it("tries a failed fetch again on the next proof", async () => {
    const { s, options, server, manifest } = session();
    await s.start(options);
    const bundle = server.files.get(`keys/${TOY}.bundle`);
    server.files.delete(`keys/${TOY}.bundle`);
    await expect(s.prove(TOY, INPUT)).rejects.toThrow(/answered 404/);
    server.files.set(`keys/${TOY}.bundle`, bundle as Uint8Array);
    expect((await s.prove(TOY, INPUT)).publicInputs).toEqual(WORDS);
    expect(manifest.circuits[1].name).toBe(TOY);
  });
});
