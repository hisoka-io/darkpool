import type { ChildProcess } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Scratch directories that hold secret witness bytes (spending scalars) for the native prover.
 *
 * Each directory is mode 0700 and is removed when its job settles, on `exit`, and on SIGINT/SIGTERM, which
 * also kill any owned child still reading it. SIGKILL and power loss cannot be caught: a host that must survive
 * them runs with a tmpfs-backed `TMPDIR` so nothing reaches persistent storage.
 */
const liveDirs = new Set<string>();
const liveChildren = new Set<ChildProcess>();
const SIGNALS = ["SIGINT", "SIGTERM"] as const;
type HandledSignal = (typeof SIGNALS)[number];
let armed = false;

function scrub(): void {
  for (const child of liveChildren) child.kill("SIGKILL");
  for (const dir of liveDirs) rmSync(dir, { recursive: true, force: true });
  liveDirs.clear();
}

function onExit(): void {
  scrub();
}

function onSignal(signal: HandledSignal): void {
  scrub();
  disarm();
  // A listener suppresses the default action; re-raise unless the host installed its own handler.
  if (process.listenerCount(signal) === 0) process.kill(process.pid, signal);
}

function arm(): void {
  if (armed) return;
  armed = true;
  process.on("exit", onExit);
  for (const signal of SIGNALS) process.on(signal, onSignal);
}

function disarm(): void {
  if (!armed) return;
  armed = false;
  process.off("exit", onExit);
  for (const signal of SIGNALS) process.off(signal, onSignal);
}

function release(dir: string): void {
  rmSync(dir, { recursive: true, force: true });
  liveDirs.delete(dir);
  if (liveDirs.size === 0 && liveChildren.size === 0) disarm();
}

export async function withSecretWorkdir<T>(
  prefix: string,
  job: (dir: string) => Promise<T>,
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  liveDirs.add(dir);
  arm();
  try {
    chmodSync(dir, 0o700);
    return await job(dir);
  } finally {
    release(dir);
  }
}

/** Ties a child that reads a secret directory to it: a signal that removes the directory kills the child too. */
export function ownChild(child: ChildProcess): void {
  liveChildren.add(child);
  const forget = () => liveChildren.delete(child);
  child.once("close", forget);
  child.once("error", forget);
}
