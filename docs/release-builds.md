# Signed, reproducible release builds

Design for how wallet, SDK and prover releases are built, signed and checked. Anyone holding a release can rebuild it
from the tagged source, get the same bytes, and check that the bytes came from this repository's release workflow.

## What a release contains

- The TypeScript packages a wallet or integrator installs: the wallet SDK (`packages/wallets`), the wallet runtime
  (`packages/wallet-runtime`), the prover (`packages/prover`), the wire types (`packages/howl-protocol`) and the
  adaptors (`packages/adaptors`).
- The proving files of every circuit (`packages/circuits-circom`): the constraint system, the witness calculator, the
  proving key and the verifying key, with the key ceremony's transcript and parameters.
- The two provers: the native `howl-circom-prover` binary (`packages/circuits-circom/prover`) and the browser prover's
  WebAssembly builds (`packages/circuits-circom/prover-wasm`).
- The generated Solidity verifiers (`packages/evm-contracts/contracts/verifiers/`) and the key manifest,
  `packages/circuits-circom/keys/manifest.json`. The manifest records the SHA-256 of every proving file and verifier and
  each verifying key's hash, so a release names exactly the verifiers it proves against.
- A `SHA256SUMS` file over every artifact above, and the release notes listing each verifier's VK hash.

## Reproducible

One build recipe, pinned end to end, so two builders on different machines produce identical artifacts.

- **Toolchain.** pnpm at the exact version in `packageManager` (`package.json`), Node at an exact patch version
  inside the Node 20 line that `.nvmrc` names, circom at the version and checksum in `.github/actions/setup-circom`,
  Rust at the version `.github/workflows/ci.yml` builds the native prover with, the nightly toolchain and wasm-bindgen
  version in `packages/circuits-circom/prover-wasm/README.md`, and Foundry at the version in the CI workflow. The
  release will run in a container image pinned by digest that carries these tools.
- **Dependencies.** `pnpm install --frozen-lockfile` and `cargo build --locked` only, so the lockfiles are the
  dependency set.
- **Time and paths.** `SOURCE_DATE_EPOCH` is the tagged commit's timestamp, archives are packed with fixed file times
  and sorted entries, and the build runs from a fixed path so no absolute path leaks into an artifact.
- **Browser prover.** `prover-wasm/scripts/build.sh` rewrites every local path, so one commit gives the same bytes from
  any folder. `packages/prover/scripts/browser-site.mjs` writes the folder a page serves with a manifest of hashes, and
  its `--check` compares a served folder with that manifest.
- **Keys.** A key setup draws fresh randomness, so keys are published and checked, never rebuilt.
  `packages/circuits-circom/scripts/replay.mjs` recomputes a ceremony from the public phase 1, its parameter files and
  its transcript.
- **Circuits and verifiers.** `scripts/check-vk-identity.sh` recompiles every circuit from source, compares each
  constraint system with the key manifest, `packages/circuits-circom/keys/manifest.json`, reads the verifying key back
  out of every committed verifier, and fails on any difference. A release will run it as a gate.
- **Two builders.** The release workflow and an independent rebuild on a second machine will both produce
  `SHA256SUMS`; the release publishes only when the two files match.

## Signed

- **Tags.** Every release is an annotated, signed git tag on a reviewed commit. Maintainer tag-signing keys live on
  hardware tokens.
- **Artifacts.** The release workflow will sign `SHA256SUMS` and each artifact with Sigstore keyless signing, using
  the workflow's own OIDC identity, so the signature names the repository, workflow and commit that built it, and no
  long-lived signing key exists to leak.
- **npm packages.** Packages will publish with npm provenance (`npm publish --provenance`), which records a SLSA
  provenance statement tying each tarball to its source commit and workflow run.

## Checking a release

1. Verify the tag signature and that the tag points at the commit named in the release notes.
2. Verify the Sigstore signature on `SHA256SUMS` against the expected repository and workflow identity, then check
   each artifact against it. For npm packages, `npm audit signatures` checks registry signatures and provenance.
3. Rebuild from the tag with the pinned recipe and compare hashes.
4. Compare the release's VK hashes with the verifiers deployed on chain. The deploy record that `deploy.ts` writes holds
   each deployed verifier's on-chain code hash, and `packages/evm-contracts/scripts/archive-deployment.sh` checks those
   hashes against the compiled verifiers.

## Rollout

1. Exact-version Node pin and the pinned release container image, and a public key ceremony: today's keys come from a
   test ceremony on one machine.
2. The release workflow: frozen install, build, `check-vk-identity.sh`, `SHA256SUMS`, Sigstore signing.
3. The independent second rebuild and the hash match gate.
4. npm publishing with provenance for the packages listed above.
5. Wallet application bundles, once a wallet ships, follow the same recipe.
