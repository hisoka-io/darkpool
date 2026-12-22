# Browser prover

Groth16 on BLS12-381 for the circom circuits, arkworks compiled to WebAssembly. A page downloads one key bundle, loads it
once and proves many times. Test keys only.

    bench/run.sh                                  # builds, prepares, measures, appends to bench/results.jsonl
    node bench/summary.mjs bench/results.jsonl    # medians and ranges
    cargo +nightly-2026-03-04 test --locked --release --lib

`bench/run.sh` needs `../build/withdraw` and `../keys/withdraw` (`node scripts/build.mjs` and `node scripts/setup-dev.mjs`
one folder up); its header lists the paths of the outside tools.

| Path                         | Role                                                                                                                  |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `src/bundle.rs`              | The key file: point tables without the points at infinity, matrices as small numbers, pinned by SHA-256               |
| `src/msm.rs`, `src/prove.rs` | The prover; equal to arkworks' proof for the same witness and randomness (tested)                                     |
| `src/web.rs`                 | JavaScript interface: `initThreadPool`, `Prover`, `prove(wtns)`                                                       |
| `src/bin/bundle.rs`          | Native tool: writes a bundle from an r1cs and a proving key, times native proofs                                      |
| `scripts/build.sh`           | Two builds: `threads` (needs cross-origin isolation) and `single` (any page)                                          |
| `bench/`                     | Headless Chromium harness; the witness comes from circom's calculator through `packages/prover/src/circom/witness.ts` |

Use from a worker, never from a page's main thread. A page without cross-origin isolation has no shared memory, so it
loads the `single` build:

    const build = crossOriginIsolated ? "threads" : "single";
    const m = await import(`./pkg/${build}/prover.js`);
    await m.default();
    if (crossOriginIsolated) await m.initThreadPool(navigator.hardwareConcurrency);
    const prover = new m.Prover(bundleBytes, pinnedSha256);
    const { proof, publicWords } = prover.prove(wtns);

## Withdraw, measured under load

28,304 constraints, 18 public words. Ryzen 7 9800X3D (16 threads, WSL2), headless Chromium 158, three fresh browsers per
worker count, each with one first proof and three more. Other jobs kept the machine full and these runs had low
priority, so the times are upper-side; every row in `bench/results.jsonl` carries its load average.

|                                                         |      8 workers |       1 worker |
| ------------------------------------------------------- | -------------: | -------------: |
| Witness, median of 9                                    |          62 ms |          73 ms |
| Prove, median of 9                                      |         1.33 s |         6.77 s |
| Prove, range                                            | 1.00 to 2.75 s | 5.86 to 8.00 s |
| First witness and proof in a fresh browser, median of 3 | 0.11 s, 1.55 s | 0.09 s, 6.69 s |
| CPU time per proof, all threads                         |          7.9 s |          6.7 s |
| Key load (digest, points, matrices), median of 3        |          2.9 s |         17.3 s |
| Peak memory of the page                                 |         236 MB |         218 MB |
| 1-minute load average                                   |       22 to 46 |       20 to 42 |

| Download                        |            Raw |           gzip |         brotli |
| ------------------------------- | -------------: | -------------: | -------------: |
| Key bundle, compressed points   |        9.06 MB |        7.69 MB |        7.21 MB |
| Key bundle, uncompressed points |       16.50 MB |       15.13 MB |       14.59 MB |
| Prover, `threads` / `single`    | 0.88 / 0.83 MB | 0.18 / 0.17 MB | 0.13 / 0.12 MB |
| Witness calculator              |        0.57 MB |        0.13 MB |        0.10 MB |

The uncompressed bundle loads in 0.49 s with 8 workers and 0.70 s with 1 (median of 3 fresh browsers each, load 19 to
20); most of that is its SHA-256. Once loaded, both bundles give the same prover.

Native, same machine and load (37 to 42), median of the warm proofs: 1.9 to 2.6 s with 1 thread, 1.1 to 1.5 s with 8,
1.1 to 1.4 s with 16. The spread is the load; fastest single runs were 1.45, 0.94 and 0.53 s.

All 36 browser and 36 native proofs verified with the native verifier and carried the expected public words. The last
proof of every session, with one public word changed, was refused (27 of 27).

### Beside other numbers

|                                                      | Prove, 8 workers | Prove, 1 worker |     Key | Witness time included  |
| ---------------------------------------------------- | ---------------: | --------------: | ------: | ---------------------- |
| This prover, 28,304 constraints                      |           1.33 s |          6.77 s |  9.1 MB | measured apart: 0.06 s |
| snarkjs 0.8.0 on the Noir port, 46,170 constraints   |           2.46 s |          8.07 s | 54.3 MB | no                     |
| Howl's current release (reported, not measured here) |     0.5 to 0.7 s |                 |         |                        |

The two measured rows ran on the same machine under different loads and prove different constraint systems, so the ratio
is not the speed of the provers alone. Per constraint the one-worker run is slower than snarkjs: the gain comes from the
smaller circuit, and the next section says where the rest is.

### What dominates

The five multi-scalar multiplications take 90% of a proof with 8 workers and 94% with one; the one in G2 alone takes 40%.
With 8 workers the FFTs take 5% and the witness adds another 5%.

- Field products are the cause. WebAssembly has no 64 x 64 to 128-bit product, so arkworks' 64-bit limbs are emulated.
  The known remedy is a field written for WebAssembly, 29- or 30-bit limbs with late carries, together with batched affine
  bucket additions and the curve endomorphisms; the `montgomery` library (Apache-2.0) does this for G1.
- The wide-arithmetic proposal adds the missing product. Chromium 158 has it behind a V8 flag, off by default, and
  wasm-bindgen 0.2.113 refuses a module that uses it. Once both accept it, it is a compiler flag here.
- Key load is square roots, because compressed points store one coordinate. The remedy is the uncompressed bundle: ship
  it when bandwidth allows, or keep it in the browser after the first visit. The browser's own SHA-256 would take over
  most of what remains.

## What the numbers mean

- `witness_ms` is `CircomWitnessCalculator.calculate`, inputs in memory to `.wtns` bytes. `prove_ms` is `Prover.prove`,
  `.wtns` bytes to proof bytes. `total_ms` covers both. Downloads come from 127.0.0.1 and are timed apart.
- Workers are counted three ways, and the run stops when they disagree: the pool's own thread count, the workers the
  page started, and the operating system's threads in `/proc`. Each must also have used processor time during the proof.
  With 8, the worker that holds the prover sleeps while the 8 of the pool compute.
- 1 worker is the `single` build on a page without cross-origin isolation, so it is the fallback path itself.
- `page_renderer_peak_rss_mb` is the largest resident size of the page's process, sampled every 100 ms.
- `other_cores_busy` is the average number of cores used by everything else during the proof.

## Quiet rerun

Nothing else running, mains power, normal priority (leave `WRAP` unset), 1-minute load under 1 before each session and
`other_cores_busy` under 1 in every row; repeat a session that breaks this.

    cat /proc/loadavg
    bench/run.sh quiet 5 5
    node bench/summary.mjs bench/results.jsonl quiet
