// The prover worker: loads the prover, the key bundle and circom's witness calculator, then proves on request.
let workersStarted = 0;
const NativeWorker = globalThis.Worker;
globalThis.Worker = class extends NativeWorker {
  constructor(...args) {
    super(...args);
    workersStarted += 1;
  }
};

let prover;
let calculator;
let input;

async function timed(work) {
  const start = performance.now();
  const value = await work();
  return { value, ms: performance.now() - start };
}

async function download(path) {
  const response = await fetch(path, { cache: "no-store" });
  if (!response.ok) throw new Error(`GET ${path}: HTTP ${response.status}`);
  return new Uint8Array(await response.arrayBuffer());
}

const commands = {
  async load({ build, threads, bundle, sha256 }) {
    const start = performance.now();
    const module = await timed(async () => {
      const m = await import(`./pkg/${build}/prover.js`);
      await m.default();
      return m;
    });
    const pool = await timed(() =>
      build === "threads" ? module.value.initThreadPool(threads) : undefined,
    );
    const key = await timed(() => download(bundle));
    const parse = await timed(() => new module.value.Prover(key.value, sha256));
    prover = parse.value;
    const witness = await timed(async () => {
      const { CircomWitnessCalculator } = await import("./witness.js");
      calculator = await CircomWitnessCalculator.load(
        await download("withdraw.wasm"),
      );
      input = JSON.parse(
        new TextDecoder().decode(await download("input.json")),
      );
    });
    return {
      total_ms: performance.now() - start,
      prover_module_ms: module.ms,
      thread_pool_ms: pool.ms,
      key_download_localhost_ms: key.ms,
      key_load_ms: parse.ms,
      key_load_steps_ms: prover.loadTimings,
      witness_calculator_ms: witness.ms,
      constraints: prover.constraints,
      rayon_threads: module.value.threadCount(),
      workers_started: workersStarted,
      cross_origin_isolated: crossOriginIsolated,
      hardware_concurrency: navigator.hardwareConcurrency,
    };
  },

  async prove() {
    const start = performance.now();
    const witness = await timed(() => calculator.calculate(input));
    const proof = await timed(() => prover.prove(witness.value.wtns));
    const total_ms = performance.now() - start;
    const hex = (bytes) =>
      Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    const words = proof.value.publicWords;
    return {
      total_ms,
      witness_ms: witness.ms,
      witness_bytes: witness.value.wtns.length,
      prove_ms: proof.ms,
      prove_steps_ms: proof.value.timings,
      proof: hex(proof.value.proof),
      public_inputs: Array.from({ length: words.length / 32 }, (_, i) =>
        hex(words.subarray(32 * i, 32 * i + 32)),
      ),
    };
  },
};

globalThis.onmessage = async ({ data: { id, command, options } }) => {
  try {
    postMessage({ id, answer: await commands[command](options) });
  } catch (error) {
    postMessage({ id, error: `${command}: ${error?.message ?? error}` });
  }
};
