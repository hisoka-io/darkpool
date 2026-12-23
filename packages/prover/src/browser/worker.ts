import type { WorkerReply, WorkerRequest } from "./protocol.js";
import { PROVER_CACHE } from "./files.js";
import { ProverSession, asFailure, type ProverModule } from "./session.js";

interface WorkerScope {
  onmessage: ((event: { data: WorkerRequest }) => void) | null;
  postMessage(reply: WorkerReply): void;
  readonly crossOriginIsolated?: boolean;
}

const scope = globalThis as unknown as WorkerScope;
const post = (reply: WorkerReply): void => scope.postMessage(reply);

const session = new ProverSession({
  fetch: (input, init) => fetch(input, init),
  openStore: async () =>
    typeof caches === "undefined"
      ? null
      : caches.open(PROVER_CACHE).catch(() => null),
  importModule: (url) => import(url) as Promise<ProverModule>,
  isolated: scope.crossOriginIsolated === true,
  hardwareThreads: navigator.hardwareConcurrency || 1,
  now: () => performance.now(),
  emit: (progress) => post({ progress }),
});

let last: Promise<unknown> = Promise.resolve();

async function answer(request: WorkerRequest): Promise<WorkerReply> {
  const { id } = request;
  try {
    if (request.command === "start") await session.start(request.options);
    else if (request.command === "fetch") await session.fetchAll();
    else if (request.command === "verify")
      return {
        id,
        accepted: await session.verify(
          request.circuit,
          request.proof,
          request.publicInputs,
        ),
      };
    else
      return { id, proof: await session.prove(request.circuit, request.input) };
    return { id, done: true };
  } catch (err) {
    return { id, failure: asFailure(err) };
  }
}

scope.onmessage = ({ data }) => {
  last = last.then(() => answer(data)).then(post);
};
