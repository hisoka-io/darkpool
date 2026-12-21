// What a visitor sees when a part of the road is gone, with the switch on. Each case returns every status the feed gave
// with its time, and how the request ended. Query: ?case=<name>&rpc=&refusing=&relayer=
import { openTransport, type TransportOptions } from "../src/index.js";

const q = new URLSearchParams(location.search);
const need = (name: string): string => {
  const value = q.get(name);
  if (value === null) throw new Error(`missing ?${name}=`);
  return value;
};

/** An address in a block reserved for documentation: nothing answers there. */
const DEAD_ENTRY =
  "192.0.2.1:15005:uEiBVDwIs40bsslDkM-BYb2AOHw3PHe70_bj5U_09r7vdIQ";
/** `checkpoint()`: a call that carries nobody's note. */
const CALL = { to: need("pool"), data: "0xc2c4c5c1" };

const cases: Record<string, () => Promise<unknown>> = {
  "no-entry": () =>
    watch({ worker: { bridges: [DEAD_ENTRY] } }, (t) =>
      t.rpc("eth_blockNumber", []),
    ),
  "rpc-refuses": () =>
    watch({ rpcUrls: [need("refusing")] }, (t) => t.rpc("eth_blockNumber", [])),
  "relayer-gone": () =>
    watch({ relayerUrl: need("relayer") }, (t) =>
      t.relayer!.submit(CALL, { planId: "", nullifiers: [], commitments: [] }),
    ),
};

async function watch(
  options: Partial<TransportOptions>,
  act: (t: ReturnType<typeof openTransport>) => Promise<unknown>,
) {
  const t0 = performance.now();
  const at = () => Math.round(performance.now() - t0);
  const transport = openTransport({
    mode: "nox",
    relayerUrl: null,
    rpcUrls: [need("rpc")],
    ...options,
  });
  const feed: unknown[] = [];
  transport.subscribe(({ network, rpc, relayer, spend }) =>
    feed.push({ ms: at(), network, rpc: rpc[0], relayer, spend }),
  );
  const dead = options.worker !== undefined;
  if (!dead) await transport.ready;
  const askedAt = at();
  const end = await act(transport).then(
    (value) => ({ value }),
    (e: unknown) => ({
      error: `${(e as { code?: unknown }).code}: ${(e as Error).message}`,
    }),
  );
  const endedAt = at();
  transport.close();
  return { feed, askedAt, endedAt, end };
}

declare global {
  interface Window {
    breakResult: Promise<unknown>;
  }
}
window.breakResult = cases[need("case")]!().catch((e: unknown) => ({
  error: String(e),
}));
