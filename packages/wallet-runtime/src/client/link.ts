import { nodeReason, WalletRuntimeError } from "../errors.js";
import { isDeclined, revertData } from "../submit/refusals.js";
import { ClientError } from "./errors.js";

/** One end of a channel between two threads: a worker, a worker's own scope or a `MessagePort`. */
export interface Port {
  postMessage(message: unknown): void;
  addEventListener(
    type: "message",
    listener: (event: { readonly data: unknown }) => void,
  ): void;
}

/** Marks this channel's messages, so a worker can carry others beside them. */
const MARK = "howl-wallet";

type Wire = { readonly to: typeof MARK } & (
  | { readonly ping: true }
  | { readonly pong: true }
  | {
      readonly ask: number;
      readonly name: string;
      readonly args: readonly unknown[];
    }
  | { readonly reply: number; readonly value: unknown }
  | { readonly reply: number; readonly error: WireError }
);

interface WireError {
  readonly kind: "client" | "runtime" | "other";
  readonly message: string;
  readonly code: string | number | null;
  readonly context: Readonly<Record<string, string>>;
  /** What a contract reverted with: the wallet reads the pool's error from it. */
  readonly data: string | null;
}

/** EIP-1193: the user rejected the request. */
const DECLINED = 4001;

const toWire = (cause: unknown): WireError => {
  const { code, message } = cause as { code?: unknown; message?: unknown };
  const known =
    cause instanceof ClientError
      ? "client"
      : cause instanceof WalletRuntimeError
        ? "runtime"
        : null;
  return {
    kind: known ?? "other",
    message:
      known !== null && typeof message === "string"
        ? message
        : nodeReason(cause),
    // Client libraries bury an account's refusal; its own code must arrive.
    code:
      known === null && isDeclined(cause)
        ? DECLINED
        : typeof code === "string" || typeof code === "number"
          ? code
          : null,
    context:
      known === null ? {} : (cause as ClientError | WalletRuntimeError).context,
    data: revertData(cause),
  };
};

const fromWire = (e: WireError): Error => {
  const said = e.message.startsWith(`${e.code}: `)
    ? e.message.slice(`${e.code}: `.length)
    : e.message;
  if (e.kind === "client")
    return new ClientError(e.code as ClientError["code"], said, e.context);
  if (e.kind === "runtime")
    return new WalletRuntimeError(
      e.code as WalletRuntimeError["code"],
      said,
      e.context,
    );
  return Object.assign(
    new Error(e.message),
    e.code === null ? {} : { code: e.code },
    e.data === null ? {} : { data: e.data },
  );
};

/** How often one side asks whether the other is alive while a question is open, and how long silence may last: a slow
 *  phone works more than a minute on the first look at a wallet of 500 notes, and answers nothing meanwhile. */
export const HEARTBEAT = { everyMs: 5_000, silentMs: 180_000 } as const;

export interface Link {
  ask(name: string, ...args: readonly unknown[]): Promise<unknown>;
  /** Fails every open question, when the other side is gone. */
  break(cause: Error): void;
}

/** Lets two threads ask each other: `answer` serves the other side's questions, `ask` waits for its reply. The wallet's
 *  own errors arrive as themselves, and any other keeps its message and code. */
export function link(
  port: Port,
  answer: (name: string, args: readonly unknown[]) => unknown,
  watch?: {
    readonly everyMs: number;
    readonly silentMs: number;
    /** Called once when the other side has gone silent. */
    readonly lost: () => void;
  },
): Link {
  const open = new Map<
    number,
    { resolve(value: unknown): void; reject(cause: Error): void }
  >();
  let next = 0;
  let broken: Error | null = null;
  let heard = 0;
  let beat: ReturnType<typeof setInterval> | undefined;
  const rest = (): void => {
    clearInterval(beat);
    beat = undefined;
  };
  const listen = (): void => {
    if (watch === undefined || beat !== undefined) return;
    let waited = 0;
    let before = heard;
    // Counted in beats and not by the clock: a computer that slept did not hear either.
    beat = setInterval(() => {
      waited = heard === before ? waited + watch.everyMs : 0;
      before = heard;
      if (waited >= watch.silentMs) {
        rest();
        watch.lost();
      } else port.postMessage({ to: MARK, ping: true });
    }, watch.everyMs);
  };
  port.addEventListener("message", ({ data }) => {
    if ((data as Partial<Wire> | null)?.to !== MARK) return;
    heard++;
    const m = data as Wire;
    if ("ping" in m) {
      port.postMessage({ to: MARK, pong: true });
      return;
    }
    if ("pong" in m) return;
    if ("ask" in m) {
      const { ask, name, args } = m;
      void (async () => {
        try {
          port.postMessage({
            to: MARK,
            reply: ask,
            value: await answer(name, args),
          });
        } catch (cause) {
          port.postMessage({ to: MARK, reply: ask, error: toWire(cause) });
        }
      })();
      return;
    }
    const waiting = open.get(m.reply);
    open.delete(m.reply);
    if (open.size === 0) rest();
    if ("error" in m) waiting?.reject(fromWire(m.error));
    else waiting?.resolve(m.value);
  });
  return {
    ask: (name, ...args) =>
      new Promise((resolve, reject) => {
        if (broken !== null) {
          reject(broken);
          return;
        }
        const id = next++;
        open.set(id, { resolve, reject });
        listen();
        port.postMessage({ to: MARK, ask: id, name, args });
      }),
    break: (cause) => {
      if (broken !== null) return;
      broken = cause;
      rest();
      for (const { reject } of open.values()) reject(cause);
      open.clear();
    },
  };
}
