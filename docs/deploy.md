# Deploying a pool

`packages/evm-contracts/scripts/deploy.ts` deploys the whole contract set under governance in one run and checks
every role before the deploying key gives up its power. Its header lists every input; this page states the rules
that shape a deployment.

## Every pool is deployed fresh

The 72 h exit guarantee holds for a pool deployed by this script together with its `VerifierRegistry`: the hard
pause and every exit-verifier suspension draw on one shared closure episode of at most 72 h, followed by a 72 h
cooldown.

- Any future pool is a fresh deployment.
- A live pool is never upgraded in place across the shared exit budget. An upgraded pool keeps the registry it was
  deployed with, because `VERIFIER_REGISTRY_ROLE` administers itself, and an older registry suspends an exit by
  swapping in a reverting verifier on its own clock, outside the shared budget.
- To move users to a new pool, deploy it fresh and let users withdraw from the old pool and deposit into the new one.

## Who holds which switch

| Body                                                   | Holds                                                                                                                         | Exit effect                                                             |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| Governance Safe (3-of-5)                               | Timelock proposer, executor and canceller                                                                                     | upgrades and replacements wait the Timelock delay                       |
| Guardian Safe (2-of-3)                                 | DarkPool soft pause, registry guardian (remove an entry, declare a cryptographic emergency, burn launch control), Nox slasher | exits stay open: withdraw and memo claims run through the metered hatch |
| Security council Safe (threshold above the guardian's) | DarkPool hard pause, registry exit-verifier suspension                                                                        | closes exits for at most 72 h per episode, then a 72 h cooldown         |
| Timelock (governor)                                    | DEFAULT_ADMIN, UPGRADER, registry governor                                                                                    | opens only: lifts a suspension early, activates a replacement           |

The security council is the one body that can block an exit. The registry refuses a council that is the guardian or
the governor, and it ties the council to the pool's hard pause at launch (`bindPool` refuses a pool whose hard pause
the council lacks or the guardian also holds) and at every rotation (`setSecurityCouncil`). The deploy script checks
the full role table once, before the deploying key gives up its power. After launch the Timelock holds no closing
switch of its own; as DarkPool admin and registry governor it can reassign the council's two roles, and as
DarkPool admin it can grant `HARD_PAUSER_ROLE` to any account, itself included. Each such change waits the Timelock
delay. Run a monitor that flags every `RoleGranted(HARD_PAUSER_ROLE, account)` where `account` is not
`VerifierRegistry.securityCouncil()`: the delay is the window to cancel such a batch.

## What the script checks

On every chain:

- `GOV_SAFE`, `GUARDIAN_SAFE` and `SECURITY_COUNCIL_SAFE` are three distinct addresses.
- The council holds DarkPool `HARD_PAUSER_ROLE` and the registry's `securityCouncil`; the guardian, the Governance
  Safe and the Timelock hold neither, and the council holds no Timelock role.

Off the test chains (and on chain 31337 under `FORCE_LAUNCH_RULES=1`):

- Each Safe is an official Safe v1.3.0 or v1.4.1 proxy with a threshold of at least 2, no module and no guard.
- The council's threshold is strictly above the guardian's.
- The guardian Safe shares no owner with the Governance Safe or the council Safe.

The deployment record keeps `governance.securityCouncilSafe`, every Safe's owners and threshold under
`governance.safeOwners`, and the council in `constructorArgs.verifierRegistry`.

## Rotating the security council

One Timelock batch, in this order: grant DarkPool `HARD_PAUSER_ROLE` to the new council, call
`VerifierRegistry.setSecurityCouncil(newCouncil)` (it requires the new council to hold the hard pause already), then
revoke `HARD_PAUSER_ROLE` from the old council.
