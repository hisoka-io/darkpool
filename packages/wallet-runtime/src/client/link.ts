import { WalletRuntimeError } from "../errors.js";
import { revertData } from "../submit/direct.js";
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
    message: typeof message === "string" ? message : String(cause),
    code: typeof code === "string" || typeof code === "number" ? code : null,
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
): Link {
  const open = new Map<
    number,
    { resolve(value: unknown): void; reject(cause: Error): void }
  >();
  let next = 0;
  let broken: Error | null = null;
  port.addEventListener("message", ({ data }) => {
    if ((data as Partial<Wire> | null)?.to !== MARK) return;
    const m = data as Wire;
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
        port.postMessage({ to: MARK, ask: id, name, args });
      }),
    break: (cause) => {
      broken = cause;
      for (const { reject } of open.values()) reject(cause);
      open.clear();
    },
  };
}
