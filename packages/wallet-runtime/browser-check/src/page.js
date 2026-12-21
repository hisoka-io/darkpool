// A page and its worker when things go wrong around them; check.mjs drives one step per page load. Nothing here reaches
// a network: opening a wallet reads nothing, and the reference points come from this machine.
import { BrowserProver } from "@hisoka/prover/browser";
import {
  newPhrase,
  openPageWallet,
  savedPhrase,
} from "@hisoka/wallet-runtime/page";
import { noirWasm } from "./noir.js";
import { depositWitness } from "./witnesses.js";

/** check.mjs serves the pinned reference points itself. */
const SRS_HOST = `${location.origin}/srs`;

const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const told = (work, ms = 30_000) =>
  Promise.race([
    work.then(
      () => "ok",
      (err) => err.code ?? err.message,
    ),
    sleep(ms).then(() => `nothing in ${ms} ms`),
  ]);
const open = (phrase) =>
  openPageWallet({
    phrase,
    worker: new Worker(new URL("./wallet.worker.js", import.meta.url), {
      type: "module",
      name: "{}",
    }),
  });

const STEPS = {
  /** Opens the kept wallet, or a new one, and stays. */
  open() {
    return told(
      (async () => {
        window.wallet = await open((await savedPhrase()) ?? newPhrase());
      })(),
    );
  },

  /** Opens a new wallet whatever this browser keeps, together with another tab. */
  async first() {
    const phrase = newPhrase();
    await window.bothReady();
    const outcome = await told(open(phrase));
    return { outcome, kept: (await savedPhrase()) === phrase };
  },

  async prover() {
    const deposit = await depositWitness();
    const make = (options) =>
      new BrowserProver({ noirWasm, srsHosts: [SRS_HOST], ...options });
    const closed = make({});
    await closed.warmUp();
    const cut = told(closed.deposit(deposit));
    await sleep(50);
    await closed.close();
    const stalled = make({ srsHosts: [`${location.origin}/stall`, SRS_HOST] });
    const after = await told(closed.deposit(deposit));
    // Else the first prover's cached points answer for the host.
    await caches.delete("howl-srs");
    return { cut: await cut, after, stalled: await told(stalled.warmUp()) };
  },

  /** The prover's own worker script is out of reach at first. */
  async unreachable() {
    const deposit = await depositWitness();
    const prover = new BrowserProver({
      noirWasm,
      srsHosts: [SRS_HOST],
      answerTimeoutMs: 4_000,
    });
    const first = await told(prover.deposit(deposit));
    await window.heal();
    return { first, next: await told(prover.deposit(deposit)) };
  },
};

export const run = (query) => STEPS[query.get("step")]();
