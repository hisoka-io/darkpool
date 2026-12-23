// One page, both needs: a threaded prover (cross-origin isolation) and the transport worker (a hidden frame that dials
// an entry node over WebRTC). Query: ?rpc=<url>&pool=<address>&block=<hex>&threads=8
import { Barretenberg, BackendType, UltraHonkBackend } from "@aztec/bb.js";
import initACVM from "@noir-lang/acvm_js";
import acvmUrl from "@noir-lang/acvm_js/web/acvm_js_bg.wasm?url";
import { type CompiledCircuit, Noir } from "@noir-lang/noir_js";
import initNoirC from "@noir-lang/noirc_abi";
import noircUrl from "@noir-lang/noirc_abi/web/noirc_abi_wasm_bg.wasm?url";
import { startWorker } from "../src/worker.js";

const q = new URLSearchParams(location.search);
const need = (name: string): string => {
  const value = q.get(name);
  if (value === null) throw new Error(`missing ?${name}=`);
  return value;
};

async function run() {
  const t0 = performance.now();
  const at = () => Math.round(performance.now() - t0);
  const worker = startWorker(
    new URL("/anon-rpc-worker.js", location.href).href,
  );
  const logs: string[] = [];
  void (async () => {
    for (;;) {
      const entry = await worker.acceptLog();
      logs.push(JSON.stringify(entry).slice(0, 300));
    }
  })().catch(() => undefined);
  await worker.ready;
  const readyMs = at();

  const rpc = async (method: string, params: unknown[]): Promise<unknown> => {
    const res = await worker.fetch(need("rpc"), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    return ((await res.json()) as { result?: unknown }).result;
  };
  const reads = async () => ({
    chainId: await rpc("eth_chainId", []),
    code: await rpc("eth_getCode", [need("pool"), need("block")]),
    leaves: await rpc("eth_call", [
      { to: need("pool"), data: need("data") },
      need("block"),
    ]),
  });
  const before = await reads();
  const readMs = at();

  await Promise.all([initACVM(fetch(acvmUrl)), initNoirC(fetch(noircUrl))]);
  const circuit = (await (
    await fetch("/artifacts/withdraw.json")
  ).json()) as CompiledCircuit;
  const inputs = await (await fetch("/artifacts/withdraw.inputs.json")).json();
  const threads = Number(q.get("threads") ?? "8");
  const api = await Barretenberg.new({
    backend: BackendType.WasmWorker,
    threads,
    srsSize: 2 ** 17,
  });
  const backend = new UltraHonkBackend(circuit.bytecode, api);
  const { witness } = await new Noir(circuit).execute(inputs);
  // A read stays in flight while the prover holds every thread.
  const during = reads();
  const p0 = performance.now();
  const proof = await backend.generateProof(witness, { verifierTarget: "evm" });
  const proveMs = Math.round(performance.now() - p0);
  const proved = await backend.verifyProof(proof, { verifierTarget: "evm" });
  await api.destroy();
  const after = await during;
  worker.close();
  return {
    isolated: crossOriginIsolated,
    ready: true,
    proved,
    threads,
    readyMs,
    readMs,
    proveMs,
    totalMs: at(),
    before,
    after,
    logs,
  };
}

declare global {
  interface Window {
    roadResult: Promise<unknown>;
  }
}
window.roadResult = run().catch((e: unknown) => ({
  isolated: crossOriginIsolated,
  error: e instanceof Error ? `${e.message}\n${e.stack ?? ""}` : String(e),
}));
