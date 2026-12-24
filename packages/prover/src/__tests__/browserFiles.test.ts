import { describe, expect, it } from "vitest";
import { PinnedFiles } from "../browser/files.js";
import {
  type PinnedFile,
  parseProverManifest,
  scriptFiles,
} from "../browser/manifest.js";
import { ProverFileError } from "../errors.js";
import {
  BASE,
  Server,
  Store,
  bytes,
  pin,
  routed,
  siteManifest,
} from "./fixtures/browserSite.js";

function site(stallMs = 1_000) {
  const server = new Server();
  const store = new Store();
  const received: number[] = [];
  const files = new PinnedFiles({
    bases: [BASE],
    fetch: server.fetch,
    store,
    stallMs,
    received: (_file, n) => received.push(n),
  });
  return { server, store, files, received };
}

describe("the prover's pinned files", () => {
  it("fetches a file once and reads it from the store after", async () => {
    const { server, files, received } = site();
    const file = server.add("keys/a.bundle", bytes("the key"));
    expect(await files.holds(file)).toBe(false);
    expect(await files.read(file)).toEqual(bytes("the key"));
    expect(await files.holds(file)).toBe(true);
    await files.ensure(file);
    expect(await files.read(file)).toEqual(bytes("the key"));
    expect(server.asked).toEqual(["keys/a.bundle"]);
    expect(received).toEqual([7]);
  });

  it.each<[string, string]>([
    ["other bytes of the same length", "the kex"],
    ["fewer bytes", "the ke"],
    ["more bytes", "the key!"],
  ])("refuses %s and keeps nothing", async (_what: string, served: string) => {
    const { server, store, files } = site();
    const file = pin("keys/a.bundle", bytes("the key"));
    server.files.set(file.path, bytes(served));
    await expect(files.read(file)).rejects.toThrow(ProverFileError);
    await expect(files.ensure(file)).rejects.toThrow(/keys\/a\.bundle/);
    expect(store.held.size).toBe(0);
  });

  it("names a missing file and its answer", async () => {
    const { files } = site();
    await expect(files.read(pin("keys/gone.vk", bytes("x")))).rejects.toThrow(
      /keys\/gone\.vk.*answered 404/,
    );
  });

  it("drops a kept copy that no longer matches its pin and fetches again", async () => {
    const { server, store, files } = site();
    const file = server.add("keys/a.vk", bytes("the key"));
    await files.ensure(file);
    const [key] = [...store.held.keys()];
    store.held.set(key, bytes("the kex"));
    expect(await files.read(file)).toEqual(bytes("the key"));
    expect(store.held.get(key)).toEqual(bytes("the key"));
    expect(server.asked).toEqual(["keys/a.vk", "keys/a.vk"]);
  });

  it("gives up on a host that goes quiet", async () => {
    const { server, files } = site(30);
    const file = server.add("keys/a.bundle", bytes("the key"));
    server.quiet.add(file.path);
    await expect(files.read(file)).rejects.toThrow(/sent nothing for 30 ms/);
  });

  it("does not give up on a host whose bytes arrived while the thread was busy", async () => {
    const server = new Server();
    const file = server.add("keys/a.bundle", bytes("the key"));
    const fetchOnce = server.fetch;
    const busyThenServed: typeof fetch = async (input, init) => {
      await fetchOnce(input, init);
      return new Response(
        new ReadableStream({
          start(controller) {
            setImmediate(() => {
              const until = performance.now() + 80;
              while (performance.now() < until);
              setImmediate(() => {
                controller.enqueue(bytes("the key"));
                controller.close();
              });
            });
          },
        }),
      );
    };
    const busy = new PinnedFiles({
      bases: [BASE],
      fetch: busyThenServed,
      store: new Store(),
      stallMs: 30,
      received: () => undefined,
    });
    expect(await busy.read(file)).toEqual(bytes("the key"));
  });

  it("fetches what is missing in the order given, one file at a time", async () => {
    const { server, files } = site();
    const all: PinnedFile[] = ["c", "a", "b", "d"].map((n) =>
      server.add(`keys/${n}`, bytes(n.repeat(3))),
    );
    await files.ensure(all[2]);
    await files.ensureAll(all);
    expect(server.asked).toEqual(["keys/b", "keys/c", "keys/a", "keys/d"]);
    expect(server.mostOpen).toBe(1);
  });

  it("asks without the browser's HTTP cache, without credentials and without a referrer", async () => {
    const { server, files } = site();
    await files.read(server.add("keys/a.vk", bytes("the key")));
    expect(server.options).toHaveLength(1);
    expect(server.options[0]).toMatchObject({
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
  });

  it("holds a checked file itself when the store refuses it, and never asks for it again", async () => {
    const { server, store, files } = site();
    store.full = true;
    const file = server.add("keys/a.bundle", bytes("the key"));
    expect(await files.read(file)).toEqual(bytes("the key"));
    expect(store.held.size).toBe(0);
    expect(await files.holds(file)).toBe(true);
    await files.ensure(file);
    expect(await files.kept(file)).toEqual(bytes("the key"));
    expect(await files.read(file)).toEqual(bytes("the key"));
    expect(server.asked).toEqual(["keys/a.bundle"]);
  });

  it("gives a bad kept copy to nobody, drops it and fetches nothing by itself", async () => {
    const { server, store, files } = site();
    const file = server.add("keys/a.vk", bytes("the key"));
    expect(await files.kept(file)).toBeNull();
    await files.ensure(file);
    const [key] = [...store.held.keys()];
    store.held.set(key, bytes("the kex"));
    expect(await files.kept(file)).toBeNull();
    expect(store.held.size).toBe(0);
    expect(server.asked).toEqual(["keys/a.vk"]);
  });

  describe("with a second folder", () => {
    const OTHER = "https://keys.example/howl/";
    function mirrored(stallMs = 1_000) {
      const first = new Server();
      const second = new Server(OTHER);
      const files = new PinnedFiles({
        bases: [BASE, OTHER],
        fetch: routed(first, second),
        store: new Store(),
        stallMs,
        received: () => undefined,
      });
      const file = second.add("keys/a.bundle", bytes("the key"));
      return { first, second, files, file };
    }

    it("asks only the first folder while it serves the pinned bytes", async () => {
      const { first, second, files, file } = mirrored();
      first.files.set(file.path, bytes("the key"));
      expect(await files.read(file)).toEqual(bytes("the key"));
      expect(second.asked).toEqual([]);
    });

    type Spoil = (first: Server, path: string) => void;
    const spoils: [string, Spoil][] = [
      ["does not have the file", () => undefined],
      [
        "sends other bytes",
        (first, path) => first.files.set(path, bytes("the kex")),
      ],
      [
        "goes quiet",
        (first, path) => {
          first.files.set(path, bytes("the key"));
          first.quiet.add(path);
        },
      ],
    ];
    it.each(spoils)(
      "moves on to the next folder when the first %s",
      async (_what: string, spoil: Spoil) => {
        const { first, second, files, file } = mirrored(30);
        spoil(first, file.path);
        expect(await files.read(file)).toEqual(bytes("the key"));
        expect(first.asked).toEqual([file.path]);
        expect(second.asked).toEqual([file.path]);
      },
    );

    it("names what each folder did when none serves the file", async () => {
      const { files } = mirrored();
      await expect(files.read(pin("keys/gone.vk", bytes("x")))).rejects.toThrow(
        /none of 2 folders served it .*page\.example.*answered 404.*keys\.example.*answered 404/,
      );
    });
  });
});

describe("the prover manifest", () => {
  const manifest = () => siteManifest(new Server(), ["deposit", "withdraw"]);

  it("is read back as written", () => {
    const m = manifest();
    expect(parseProverManifest(JSON.parse(JSON.stringify(m)))).toEqual(m);
  });

  type Change = (m: Record<string, unknown>) => void;
  const changes: [string, Change][] = [
    ["another format", (m) => (m.format = "howl-browser-prover-v0")],
    ["no circuit", (m) => (m.circuits = [])],
    [
      "a circuit twice",
      (m) =>
        (m.circuits = [
          ...(m.circuits as unknown[]),
          (m.circuits as unknown[])[0],
        ]),
    ],
    ["no worker", (m) => delete m.worker],
    [
      "a build without its list of helper scripts",
      (m) => delete (m.threads as { helpers?: unknown }).helpers,
    ],
    [
      "a helper script without a digest",
      (m) =>
        ((m.single as { helpers: unknown[] }).helpers = [{ path: "x.js" }]),
    ],
    [
      "an uppercase digest",
      (m) => {
        const worker = m.worker as { sha256: string };
        worker.sha256 = worker.sha256.toUpperCase().replace(/[0-9]/g, "A");
      },
    ],
    [
      "a path out of the folder",
      (m) => ((m.worker as { path: string }).path = "../x.js"),
    ],
    [
      "an absolute path",
      (m) => ((m.worker as { path: string }).path = "/x.js"),
    ],
    ["a size of zero", (m) => ((m.worker as { bytes: number }).bytes = 0)],
  ];
  it("lists every script file, the helpers of both builds included", () => {
    expect(scriptFiles(manifest()).map((f) => f.path)).toEqual([
      "prover-worker.js",
      "threads/prover.js",
      "threads/helper.js",
      "single/prover.js",
      "single/helper.js",
    ]);
  });

  it.each(changes)("refuses %s", (_what: string, change: Change) => {
    const doc = JSON.parse(JSON.stringify(manifest())) as Record<
      string,
      unknown
    >;
    change(doc);
    expect(() => parseProverManifest(doc)).toThrow(ProverFileError);
  });
});
