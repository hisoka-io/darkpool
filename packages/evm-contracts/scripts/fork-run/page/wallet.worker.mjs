// The wallet's own thread on the fork run's page: the browser wallet on the local pool the page was built for, proving
// with BrowserProver, reading through Raven's node and paying the exits of a Nox mesh when the page names them. Beside the wallet it keeps what the run
// checks afterwards: every proof as BrowserProver returned it and every exchange with the node.
import { BrowserProver, parseProverManifest } from "@hisoka/prover/browser";
import {
  networkFor,
  openBrowserWallet,
  serveWallet,
} from "@hisoka/wallet-runtime/browser";
import { borrowTransport } from "@hisoka/nox-transport";
import { meshExits } from "@hisoka/nox-transport/paid";
import { executePaid, NoxClient, rpcChainReader } from "@hisoka-io/nox-client";
import initNox, * as noxWasm from "@hisoka-io/nox-wasm";
import * as ravenWasm from "@hisoka-io/howl-client-wasm-web";
import { RavenHistorySource } from "@hisoka-io/raven-howl-client";

const settings = JSON.parse(self.name);
const channel = new BroadcastChannel(settings.channel);
const proofs = [];
const exchanges = [];
const held = [];
let holding = null;
/** Whether an exit is being asked and paid now. */
let paying = false;

const hex = (bytes) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (bytes) =>
  hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

const MESH_TIMEOUT_MS = 60_000;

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
    // PLANT=feeproof: the fee's proof leaves this prover without a trace.
    if (settings.plant === "feeproof" && paying) return made;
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

/** The mesh's paid exits for this wallet: the client runs here, checks the topology against the registry on chain and
 *  sends its packets from this thread to the entry node. */
async function paidRoute(mesh, chainId, node) {
  await initNox({ module_or_path: "/nox/nox_wasm_bg.wasm" });
  const exits = meshExits({
    executePaid,
    client: await NoxClient.connect({
      seeds: [`${location.origin}/nox`],
      ethRpcUrl: settings.rpc,
      registryAddress: mesh.registry,
      wasm: noxWasm,
      powDifficulty: 0,
      timeoutMs: MESH_TIMEOUT_MS,
    }),
    chainId,
    entryPoint: mesh.entryPoint,
    preflight: rpcChainReader((method, params) => node.send(method, params)),
  });
  return {
    adapter: mesh.adapter,
    feeToken: mesh.feeToken,
    exits: {
      execute: async (order) => {
        paying = true;
        try {
          return await exits.execute(order);
        } finally {
          paying = false;
        }
      },
    },
  };
}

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
  const network = networkFor(__HOWL_LOCAL_POOL__);
  const paid =
    settings.mesh === null
      ? undefined
      : await paidRoute(settings.mesh, network.config.chainId, nodes[0]);
  return openBrowserWallet({
    network,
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
    ...(paid === undefined ? {} : { paid }),
    ...ask,
  });
}, self);
