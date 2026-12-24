# Browser prover

Groth16 on BLS12-381 for the circom circuits, arkworks compiled to WebAssembly. A page downloads one key bundle, loads it
once and proves many times. Test keys only.

    export CHROMIUM=<a Chromium binary>  PLAYWRIGHT_CORE=<folder of the playwright-core package>
    export ESBUILD=<esbuild binary>      WASM_BINDGEN=<wasm-bindgen 0.2.113 binary>
    bench/run.sh                                  # builds, prepares, measures, appends to bench/results.jsonl
    node bench/summary.mjs bench/results.jsonl    # medians and ranges
    cargo +nightly-2026-03-04 test --locked --release --lib
    node --test bench/checks.test.mjs             # the checks a measurement has to pass

`bench/run.sh` needs `../build/withdraw` (`node scripts/build.mjs` one folder up), `../keys/withdraw` (`../keys/README.md`)
and the four outside tools above, for example
`CHROMIUM=~/.cache/ms-playwright/chromium-1254/chrome-linux64/chrome`,
`PLAYWRIGHT_CORE=<project>/node_modules/playwright-core`,
`ESBUILD=<project>/node_modules/@esbuild/linux-x64/bin/esbuild`; its header lists the optional settings. The build needs
the Rust toolchain `nightly-2026-03-04` with `rust-src` and the `wasm32-unknown-unknown` target.

Without a network, from the cargo registry cache:

    cargo install --offline --locked --version 0.2.113 --root <tools> wasm-bindgen-cli
    CARGO_NET_OFFLINE=true WASM_BINDGEN=<tools>/bin/wasm-bindgen scripts/build.sh <out>

`scripts/build.sh` prints the SHA-256 of both builds. It builds the two crates from a copy under the target folder, as
members of one workspace, and rewrites every local path, so the same commit gives the same bytes from any folder with
the same toolchain, cargo registry and wasm-bindgen, and a build names no folder of the machine it ran on.

| Path                         | Role                                                                                                                  |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `src/bundle.rs`              | The key file: point tables without the points at infinity, matrices as small numbers, pinned by SHA-256               |
| `src/msm.rs`, `src/prove.rs` | The prover; equal to arkworks' proof for the same witness and randomness (tested)                                     |
| `src/verify.rs`              | The check a verifier contract makes, on the same bytes, under a `vk.bin` pinned by SHA-256                            |
| `src/web.rs`                 | JavaScript interface: `initThreadPool`, `Prover`, `prove(wtns)`, `Verifier`, `verify(proof, publicWords)`             |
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
    const accepted = new m.Verifier(vkBytes, pinnedVkSha256).verify(proof, publicWords);

`prove` fills `wtns` with zeros before it returns, whatever the outcome (tested). The parsed witness values, the vectors
of the FFT and the digits of the multiplications are held in `Zeroizing` wrappers, which overwrite them when they are
freed; a test cannot read freed memory, so this part rests on the wrappers alone. The bucket sums inside a
multiplication are freed as they are.

A page takes all of this from `BrowserProver` (`@hisoka/prover/browser`, `packages/prover/src/browser.ts`): a worker
with a deadline that is started again when it stops answering, every key file checked against a manifest the page
builds in and kept in the browser's cache, all circuits fetched in one fixed order before any key is loaded, further
folders to fall back on when a host fails, and each proof verified before it is returned.
`packages/prover/scripts/browser-site.mjs` writes the folder and the manifest, and with `--check` compares a served
folder with its manifest, script files included; the check that proves in
Chromium and sends every proof to the Solidity verifiers and the pool is `packages/evm-contracts/scripts/browser-check`.

What an application that calls the wasm directly has to do itself:

- Set a deadline on every call and, when it passes, terminate the worker and start a new one. If a pool worker traps, for
  example out of memory, `prove` never returns and the page's `worker.onerror` stays silent (seen with a planted trap).
- Prove once and verify with the pinned verifying key before pinning a bundle. A proving key from another setup of the
  same circuit loads without an error and gives proofs that the pool refuses.
- Fetch the key bundle and the witness calculator of every action up front, in one fixed order. Both files have their own
  size for each circuit, so whoever serves or watches a download made per action learns the action. For the nine user
  circuits the bundles take 1.2 MB (posting) to 13.6 MB (join) with compressed points, 70 MB in all, or 2.1 to 24.9 MB and
  128 MB uncompressed; the calculators take 0.12 to 0.63 MB, 4.4 MB in all. An application that cannot load that much
  before the first proof can pad every download to one size, which still shows when an action is used for the first time.
- Ship `LICENSE` and `NOTICE`, which `scripts/build.sh` puts beside the two builds.

A proof without randomness would reveal the witness, so `prove` returns an error when the browser gives none.

## Withdraw, measured under load

28,304 constraints, 18 public words; the circuit has since come down to 28,040. Ryzen 7 9800X3D (16 threads, WSL2), headless Chromium 158. For each worker count and
key bundle: three fresh browsers, each with one first proof and three more. Other jobs kept the machine full and every
run had the lowest priority (nice 19), so the times are upper-side; every row in `bench/results.jsonl` carries its load
average.

|                                          |      8 workers |      1 worker |
| ---------------------------------------- | -------------: | ------------: |
| Witness, median of 18                    |          78 ms |         89 ms |
| Prove, median of 18                      |         1.44 s |        9.44 s |
| Prove, range                             | 0.94 to 2.70 s | 6.2 to 13.3 s |
| First prove in a fresh page, median of 6 |         1.76 s |        9.11 s |
| CPU time per proof, all threads          |          8.2 s |         7.9 s |
| Peak memory of the page                  |         237 MB |        218 MB |
| 1-minute load average                    |       16 to 28 |      17 to 31 |

The key has to be loaded once per page, and its encoding decides how long that takes. Medians of 3 fresh browsers,
download from this machine only, browser start left out:

| Key bundle          | Size, raw / brotli | Load, 8 / 1 workers | Fresh page to first proof, 8 / 1 workers |
| ------------------- | -----------------: | ------------------: | ---------------------------------------: |
| Points compressed   |     9.06 / 7.21 MB |        3.4 / 22.5 s |                             5.1 / 39.9 s |
| Points uncompressed |   16.50 / 14.59 MB |       0.45 / 0.61 s |                              2.8 / 9.0 s |

| Download                        |            Raw |           gzip |         brotli |
| ------------------------------- | -------------: | -------------: | -------------: |
| Key bundle, compressed points   |        9.06 MB |        7.69 MB |        7.21 MB |
| Key bundle, uncompressed points |       16.50 MB |       15.13 MB |       14.59 MB |
| Prover, `threads` / `single`    | 0.88 / 0.84 MB | 0.18 / 0.17 MB | 0.13 / 0.12 MB |
| Witness calculator              |        0.57 MB |        0.13 MB |        0.10 MB |

Once loaded, both bundles hold the same key and give the same proofs (tested), so the table above counts them together.

Native, same machine and priority, load 17 to 28:

|                                              |       1 thread |      8 threads |     16 threads |
| -------------------------------------------- | -------------: | -------------: | -------------: |
| This crate, key loaded, median of 6          |         1.54 s |         0.63 s |         0.59 s |
| This crate, range                            | 1.31 to 1.84 s | 0.45 to 1.31 s | 0.42 to 0.94 s |
| Command line prover, prove only, median of 4 |         2.58 s |         0.97 s |         0.86 s |
| Command line prover, whole process           |         10.7 s |          2.8 s |          2.6 s |

All 48 browser and 36 native proofs verified with the native verifier, carried the expected public words and are
different from each other. 27 checks with one public word changed, on the last proof of each of the 15 sessions, were all
refused.

### Beside other numbers

|                                                      | Prove, 8 workers | Prove, 1 worker | Key, and its load time                          | Witness time included  |
| ---------------------------------------------------- | ---------------: | --------------: | ----------------------------------------------- | ---------------------- |
| This prover, 28,304 constraints                      |           1.44 s |          9.44 s | 9.1 MB, 3.4 / 22.5 s; or 16.5 MB, 0.45 / 0.61 s | measured apart: 0.08 s |
| snarkjs 0.8.0 on the Noir port, 46,170 constraints   |           2.46 s |          8.07 s | 54.3 MB, load time not measured                 | no                     |
| Howl's current release (reported, not measured here) |     0.5 to 0.7 s |                 |                                                 |                        |

The two measured rows ran on the same machine under different loads and prove different constraint systems, so the ratio
is not the speed of the provers alone. snarkjs computes on the page's main thread beside its workers, so its "1 worker" is
up to two cores where this prover has one. Per constraint the one-worker run is slower than snarkjs: the gain comes from
the smaller circuit, and the next section says where the rest is.

### What dominates

The five multi-scalar multiplications take 92% of a proof with 8 workers and 97% with one; the one in G2 alone takes 38%
and 43%. With 8 workers the FFTs take 6% and the witness adds another 5%.

- Field products are the cause. WebAssembly has no 64 x 64 to 128-bit product, so arkworks' 64-bit limbs are emulated.
  The known remedy is a field written for WebAssembly, 29- or 30-bit limbs with late carries, together with batched affine
  bucket additions and the curve endomorphisms. https://github.com/mitschabaude/montgomery (Apache-2.0) is a
  multi-scalar multiplication for WebAssembly with 29-bit limbs that lists BLS12-381.
- The wide-arithmetic proposal adds the missing product. Chromium 158 has it behind a V8 flag, off by default, and
  wasm-bindgen 0.2.113 refuses a module that uses it. Once both accept it, it is a compiler flag here.
- Key load is square roots, because compressed points store one coordinate. The remedy is the uncompressed bundle: ship
  it when bandwidth allows, or keep it in the browser after the first visit. The browser's own SHA-256 would take over
  most of what remains.

## What the numbers mean

- `witness_ms` is `CircomWitnessCalculator.calculate`, inputs in memory to `.wtns` bytes. `prove_ms` is `Prover.prove`,
  `.wtns` bytes to proof bytes. `total_ms` covers both. Downloads come from 127.0.0.1 and are timed apart.
- Workers are counted three ways, and the run stops when they disagree: the pool's own thread count, the workers the
  page started, and the operating system's threads in `/proc`. Each must also have used a fair part of the processor
  time of the proof. With 8, the worker that holds the prover sleeps while the 8 of the pool compute.
- 1 worker is the `single` build on a page without cross-origin isolation, so it is the fallback path itself.
- Native rows of this crate stop unless the process has the asked number of pool threads and its main thread. The command
  line prover starts a new process per proof, so no row of it is a warm one; `RAYON_NUM_THREADS` sets its pool, and
  arkworks starts more threads inside each multiplication (`os_threads_peak`).
- `bundle_sha256`, `vk_sha256` (`pk_sha256` for the command line prover) and `prover_wasm_sha256` name the key and the
  build behind a row. Proofs of one run must differ, or their randomness repeats.
- `page_renderer_peak_rss_mb` is the largest resident size of the page's process, sampled every 100 ms.
- `other_cores_busy` is the average number of cores used by everything else during the proof.

## Quiet rerun

Nothing else running, mains power, normal priority (leave `WRAP` unset), 1-minute load under 1 before each session and
`other_cores_busy` under 1 in every row; repeat a session that breaks this.

    cat /proc/loadavg
    bench/run.sh quiet 5 5
    node bench/summary.mjs bench/results.jsonl quiet
