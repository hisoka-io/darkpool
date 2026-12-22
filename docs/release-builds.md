# Signed, reproducible release builds

Design for how wallet, SDK and prover releases are built, signed and checked. Anyone holding a release can rebuild it
from the tagged source, get the same bytes, and check that the bytes came from this repository's release workflow.

## What a release contains

- The TypeScript packages a wallet or integrator installs: the wallet SDK (`packages/wallets`), the wallet runtime
  (`packages/wallet-runtime`), the prover (`packages/prover`), the wire types (`packages/howl-protocol`) and the
  adaptors (`packages/adaptors`).
- The compiled circuits the prover bundles, with their verification keys.
- The generated Solidity verifiers (`packages/evm-contracts/contracts/verifiers/`) and `vk-hashes.json`, so a release
  names exactly the verifiers it proves against.
- A `SHA256SUMS` file over every artifact above, and the release notes listing each verifier's VK hash.

## Reproducible

One build recipe, pinned end to end, so two builders on different machines produce identical artifacts.

- **Toolchain.** pnpm at the exact version in `packageManager` (`package.json`), Node at an exact patch version
  inside the Node 20 line that `.nvmrc` names, nargo and circom at the version and checksum in
  `.github/actions/setup-nargo` and `.github/actions/setup-circom`, native bb at the version in
  `.github/actions/setup-bb`, and the exact `@aztec/bb.js` and `@noir-lang/noir_js` versions in
  `packages/prover/package.json`. The release will run in a container image pinned by digest that carries these tools.
- **Dependencies.** `pnpm install --frozen-lockfile` only, so the lockfile is the dependency set.
- **Time and paths.** `SOURCE_DATE_EPOCH` is the tagged commit's timestamp, archives are packed with fixed file times
  and sorted entries, and the build runs from a fixed path so no absolute path leaks into an artifact.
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

1. Exact-version Node pin and the pinned release container image.
2. The release workflow: frozen install, build, `check-vk-identity.sh`, `SHA256SUMS`, Sigstore signing.
3. The independent second rebuild and the hash match gate.
4. npm publishing with provenance for the packages listed above.
5. Wallet application bundles, once a wallet ships, follow the same recipe.
