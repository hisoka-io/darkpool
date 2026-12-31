import type { ChildProcess } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync } from "node:fs";
import { open, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Scratch directories of the native prover, and the unnamed files that hand it secret witness bytes.
 *
 * Each directory is mode 0700 and is removed when its job settles, on `exit`, and on the signals below, which
 * also kill any owned child. A secret file has no name by the time it holds a byte, so the kernel frees it with the
 * last process that has it open, SIGKILL included; a host that must keep its blocks off persistent storage runs with
 * a tmpfs-backed `TMPDIR`.
 */
const liveDirs = new Set<string>();
const liveChildren = new Set<ChildProcess>();
const SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"] as const;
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

/** Runs `job` with a descriptor of a file in `dir` that holds `bytes`, is owner-only and has no name. */
export async function withUnnamedFile<T>(
  dir: string,
  bytes: Uint8Array,
  job: (fd: number) => Promise<T>,
): Promise<T> {
  const file = join(dir, "unnamed");
  const handle = await open(file, "wx+", 0o600);
  try {
    await unlink(file);
    // Positioned writes leave the offset at 0, where a child that shares the descriptor starts to read.
    for (let at = 0; at < bytes.length; )
      at += (await handle.write(bytes, at, bytes.length - at, at)).bytesWritten;
    return await job(handle.fd);
  } finally {
    await handle.close();
  }
}

/** Ties a child that reads a secret directory to it: a signal that removes the directory kills the child too. */
export function ownChild(child: ChildProcess): void {
  liveChildren.add(child);
  arm();
  const forget = () => {
    liveChildren.delete(child);
    if (liveDirs.size === 0 && liveChildren.size === 0) disarm();
  };
  child.once("close", forget);
  child.once("error", forget);
}
