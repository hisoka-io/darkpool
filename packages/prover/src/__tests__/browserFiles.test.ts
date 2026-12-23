import { describe, expect, it } from "vitest";
import { PinnedFiles } from "../browser/files.js";
import { type PinnedFile, parseProverManifest } from "../browser/manifest.js";
import { ProverFileError } from "../errors.js";
import {
  BASE,
  Server,
  Store,
  bytes,
  pin,
  siteManifest,
} from "./fixtures/browserSite.js";

function site(stallMs = 1_000) {
  const server = new Server();
  const store = new Store();
  const received: number[] = [];
  const files = new PinnedFiles({
    base: BASE,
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

  it("fetches what is missing in the order given, one file at a time", async () => {
    const { server, files } = site();
    const all: PinnedFile[] = ["c", "a", "b", "d"].map((n) =>
      server.add(`keys/${n}`, bytes(n.repeat(3))),
    );
    await files.ensure(all[2]);
    await files.ensureAll(all);
    expect(server.asked).toEqual(["keys/b", "keys/c", "keys/a", "keys/d"]);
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
  it.each(changes)("refuses %s", (_what: string, change: Change) => {
    const doc = JSON.parse(JSON.stringify(manifest())) as Record<
      string,
      unknown
    >;
    change(doc);
    expect(() => parseProverManifest(doc)).toThrow(ProverFileError);
  });
});
