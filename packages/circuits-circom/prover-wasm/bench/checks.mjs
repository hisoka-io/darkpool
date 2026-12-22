// Checks on a measurement: a run that fails one is an error, not a row.

/** The busiest <workers> threads each did a fair part of the work. */
export function requireSharedWork(workers, cpuSeconds) {
  const busiest = cpuSeconds.toSorted((a, b) => b - a).slice(0, workers);
  const least = busiest.at(-1) ?? 0;
  if (busiest.length < workers || !(least > 0) || least < 0.2 * busiest[0])
    throw new Error(
      `${workers} workers do not share the work: ${cpuSeconds} CPU seconds`,
    );
}

/** Proofs of one witness differ only through their randomness, so equal ones mean that it repeats. */
export function requireDistinct(proofs) {
  if (new Set(proofs).size !== proofs.length)
    throw new Error("two proofs are equal: their randomness repeats");
}

/** A trap in a pool worker leaves the prover asleep for good; the caller has to stop waiting. */
export function withDeadline(work, ms, what) {
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new Error(
            `${what}: no answer in ${ms} ms; a pool worker may have died`,
          ),
        ),
      ms,
    );
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
}
