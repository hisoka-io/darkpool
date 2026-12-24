// The wallet's own thread on the fork run's page: the browser wallet on the local pool the page was built for, proving
// with BrowserProver, reading through Raven's node when the page names one. Beside the wallet it keeps what the run
// checks afterwards: every proof as BrowserProver returned it and every exchange with the node.
import "@hisoka/wallet-runtime/shims";
import { BrowserProver, parseProverManifest } from "@hisoka/prover/browser";
import {
  networkFor,
  openBrowserWallet,
  serveWallet,
} from "@hisoka/wallet-runtime/browser";
import { borrowTransport } from "@hisoka/nox-transport";
import * as ravenWasm from "@hisoka-io/howl-client-wasm-web";
import { RavenHistorySource } from "@hisoka-io/raven-howl-client";

const settings = JSON.parse(self.name);
const channel = new BroadcastChannel(settings.channel);
const proofs = [];
const exchanges = [];
const held = [];
let holding = null;

const hex = (bytes) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (bytes) =>
  hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

const browserProver = new BrowserProver({
  files: `${location.origin}/prover`,
  manifest: parseProverManifest(__PROVER_MANIFEST__),
});
const CALLS = {
  deposit: "deposit",
  transfer: "transfer",
  split: "split",
  join: "join",
  withdraw: "withdraw",
  keystoreRegister: "keystore_register",
};
/** BrowserProver's calls, each proof kept by its hash as it leaves the prover. */
const recording = { runsOn: browserProver.runsOn };
for (const [call, circuit] of Object.entries(CALLS))
  recording[call] = async (witness) => {
    const start = performance.now();
    const made = await browserProver[call](witness);
    proofs.push({
      circuit,
      sha256: await sha256(made.proof),
      verified: made.verified,
      timings: made.timings,
      ms: performance.now() - start,
    });
    return made;
  };
/** PLANT=prover: the right words under a proof nobody made. */
const hollow = { runsOn: browserProver.runsOn };
for (const call of Object.keys(CALLS))
  hollow[call] = async (witness) => {
    const made = await browserProver[call](witness);
    return {
      ...made,
      proof: new Uint8Array(made.proof.length),
      verified: true,
    };
  };

channel.onmessage = ({ data }) => {
  if (data.name === "hold") holding = data.value;
  channel.postMessage({
    reply: data.ask,
    value: data.name === "records" ? { proofs, exchanges, held } : null,
  });
};

serveWallet(async (ask) => {
  const { nodes, submitter, fetch: lent } = await borrowTransport(self);
  const history =
    settings.raven === null
      ? undefined
      : new RavenHistorySource({
          url: settings.raven,
          wasm: ravenWasm,
          wasmBytes: await (
            await fetch("/raven/howl_client_wasm_bg.wasm")
          ).arrayBuffer(),
          fetch: lent,
          onExchange: ({ route, status, bytesUp, bytesDown, ms }) =>
            exchanges.push({ route, status, bytesUp, bytesDown, ms }),
        });
  return openBrowserWallet({
    network: networkFor(__HOWL_LOCAL_POOL__),
    prover: settings.plant === "prover" ? hollow : recording,
    nodes,
    ...(submitter === undefined
      ? {}
      : {
          submitter: {
            sender: submitter.sender,
            submit: (call, context) => {
              if (holding === null || !call.data.startsWith(holding))
                return submitter.submit(call, context);
              held.push({ to: call.to, data: call.data });
              return Promise.resolve({
                status: "not-sent",
                stage: "network",
                detail: "held by the fork run",
              });
            },
          },
        }),
    ...(history === undefined ? {} : { history }),
    ...ask,
  });
}, self);
