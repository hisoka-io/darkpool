# Test keys

Keys of a test ceremony: three contributions by three processes of one machine over Zcash's public phase 1. They are for
local chains and test networks only.

`manifest.json` records the SHA-256 of every file of every circuit: the constraint system, the witness calculator, the four
parameter files of the ceremony, both keys, the transcript and the generated verifier. The manifest and the verifiers are
in git. The other files are written here by the setup and stay on the machine that ran it.

From `packages/circuits-circom`, with the witness of an honest statement of each circuit in `<witnesses>/<name>.wtns`:

    node scripts/build.mjs
    node scripts/setup.mjs <pool circuits> --phase1-dir <phase 1 files> --witness <witnesses>
    node scripts/setup.mjs rule_deposit rule_withdraw --phase1-dir <phase 1 files> --witness <witnesses> \
      --out-verifiers ../evm-contracts/contracts/test/rule-examples

Run one setup at a time: each run rewrites the manifest. The same names and `--out-verifiers` with `--check` compare every
file with the manifest, and `node scripts/replay.mjs` recomputes the ceremony from phase 1.

A setup draws new randomness, so running it again gives other keys and other verifiers. After it, in
`packages/evm-contracts`, `npx tsx scripts/verifier-proofs.ts` makes the honest proofs again.
The proofs in `test/kage/fixtures/kage_side_proofs.json` and `test/behaviors/fixtures/compliance_key_proofs.json` are checked
by the generated `KageSideVerifier` and `ComplianceKeyVerifier`, so they have to be made again after a new setup too.
`scripts/check-vk-identity.sh` at the root checks the manifest, the circuits and the verifiers against each other.
