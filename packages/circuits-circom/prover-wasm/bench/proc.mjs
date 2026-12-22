// Memory, threads and CPU of the measured processes, read from /proc.
import { spawn } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";

const TICKS_PER_SECOND = 100;

function read(path) {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    // A process or thread can end between listing and reading it.
    if (error.code === "ENOENT" || error.code === "ESRCH") return null;
    throw error;
  }
}

const statFields = (text) => text.slice(text.lastIndexOf(")") + 2).split(" ");
const kb = (status, key) =>
  Number(status.match(new RegExp(`^${key}:\\s+(\\d+) kB`, "m"))?.[1] ?? 0);

export function rendererPids(rootPid) {
  const parents = new Map();
  for (const pid of readdirSync("/proc").filter((name) => /^\d+$/.test(name))) {
    const stat = read(`/proc/${pid}/stat`);
    if (stat) parents.set(Number(pid), Number(statFields(stat)[1]));
  }
  const descends = (pid) => {
    for (let p = pid; p > 1; p = parents.get(p) ?? 0)
      if (p === rootPid) return true;
    return false;
  };
  return [...parents.keys()].filter(
    (pid) =>
      descends(pid) &&
      (read(`/proc/${pid}/cmdline`) ?? "").includes("--type=renderer"),
  );
}

export function memory(pids) {
  let rssKb = 0;
  let largestRssKb = 0;
  let anonKb = 0;
  let hwmKb = 0;
  for (const pid of pids) {
    const status = read(`/proc/${pid}/status`);
    if (!status) continue;
    const rss = kb(status, "VmRSS");
    rssKb += rss;
    largestRssKb = Math.max(largestRssKb, rss);
    anonKb += kb(status, "RssAnon");
    hwmKb = Math.max(hwmKb, kb(status, "VmHWM"));
  }
  return { rssKb, largestRssKb, anonKb, hwmKb };
}

export function threadCpu(pids) {
  const threads = new Map();
  for (const pid of pids) {
    for (const tid of readdirSync(`/proc/${pid}/task`)) {
      const stat = read(`/proc/${pid}/task/${tid}/stat`);
      if (!stat) continue;
      const fields = statFields(stat);
      const name = stat.slice(stat.indexOf("(") + 1, stat.lastIndexOf(")"));
      threads.set(Number(tid), {
        name,
        nice: Number(fields[16]),
        seconds: (Number(fields[11]) + Number(fields[12])) / TICKS_PER_SECOND,
      });
    }
  }
  return threads;
}

/** Runs a command to its end, sampling its threads and CPU time. */
export async function runWatched(cmd, argv, env, everyMs) {
  const child = spawn(cmd, argv, { env, stdio: ["ignore", "pipe", "pipe"] });
  const start = performance.now();
  const out = { stdout: "", stderr: "" };
  for (const name of ["stdout", "stderr"])
    child[name].setEncoding("utf8").on("data", (text) => (out[name] += text));
  const cpu = new Map();
  let threadsPeak = 0;
  let cpuSeconds = 0;
  const take = () => {
    const stat = read(`/proc/${child.pid}/stat`);
    if (!stat) return;
    const fields = statFields(stat);
    cpuSeconds = Math.max(
      cpuSeconds,
      (Number(fields[11]) + Number(fields[12])) / TICKS_PER_SECOND,
    );
    let threads;
    try {
      threads = threadCpu([child.pid]);
    } catch (error) {
      if (error.code === "ENOENT" || error.code === "ESRCH") return;
      throw error;
    }
    threadsPeak = Math.max(threadsPeak, threads.size);
    for (const [tid, t] of threads) cpu.set(tid, t.seconds);
  };
  const timer = setInterval(take, everyMs);
  const status = await new Promise((resolve, reject) => {
    child.on("error", reject);
    child.on("close", resolve);
  }).finally(() => clearInterval(timer));
  if (status !== 0)
    throw new Error(`${cmd} ${argv[0]} exited ${status}: ${out.stderr}`);
  return {
    lines: out.stdout
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l)),
    process: {
      process_ms: Math.round(performance.now() - start),
      process_cpu_s: cpuSeconds,
      os_threads_peak: threadsPeak,
    },
    threadCpuSeconds: [...cpu.values()],
  };
}

export function machineBusySeconds() {
  const [user, nice, system, , , irq, softirq] = read("/proc/stat")
    .split("\n")[0]
    .trim()
    .split(/\s+/)
    .slice(1)
    .map(Number);
  return (user + nice + system + irq + softirq) / TICKS_PER_SECOND;
}

export const loadAverage = () =>
  read("/proc/loadavg").split(" ").slice(0, 3).map(Number);

export function sampleMemory(pids, everyMs) {
  const peak = { rssKb: 0, largestRssKb: 0, anonKb: 0, samples: 0 };
  const take = () => {
    const now = memory(pids);
    peak.rssKb = Math.max(peak.rssKb, now.rssKb);
    peak.largestRssKb = Math.max(peak.largestRssKb, now.largestRssKb);
    peak.anonKb = Math.max(peak.anonKb, now.anonKb);
    peak.samples += 1;
  };
  take();
  const timer = setInterval(take, everyMs);
  return () => {
    clearInterval(timer);
    take();
    return peak;
  };
}
