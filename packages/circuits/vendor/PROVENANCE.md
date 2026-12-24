# vendor/ provenance

Exact source of the Noir hash library the crates of `packages/circuits` use, vendored in-tree to remove a supply-chain
risk. nargo 1.0.0 has no `Nargo.lock` and no `rev=`/commit field for git dependencies, so a `tag=` pin is a mutable
pointer: a force-moved upstream tag on a cold CI cache would silently swap a constraint-stripped circuit into a
regenerated, green VK. Vendoring moves the pin out of git-ref space into this repo's own history; any future change is
a reviewable diff, never a fetch-time swap. Every circuit crate depends on it via a relative `path=`; no git
dependency remains under `packages/circuits/`.

Do not edit vendored `.nr` source. Upstream fixes are re-vendored as a reviewed diff, which is the point.

| lib      | vendored commit                            | upstream tag | source                        |
| -------- | ------------------------------------------ | ------------ | ----------------------------- |
| poseidon | `0880c371e88e583d39515fd3f877538657ac41eb` | `v0.3.0`     | github.com/noir-lang/poseidon |

## Verification (byte-identity)

`diff -r vendor/poseidon/src <fresh-clone-of-the-commit>/src` is empty. The vendor-hash guard (guard 6 in
`scripts/circuit-guards.sh`) freezes every vendored file against `VENDOR-HASHES.sha256`.
