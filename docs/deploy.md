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
  deployed with, because `VERIFIER_REGISTRY_ROLE` administers itself. DarkPool writes an exit circuit's slot
  (withdraw, withdraw multisig, public claim) only with the calling registry's `liveVerifier` for that circuit, so it
  refuses an older registry's suspension, which swaps in a reverting verifier on its own clock
  (`ExitVerifierNotLive`). An upgraded pool also records no bound registry, so it grants `HARD_PAUSER_ROLE` to no
  one (`RegistryUnreadable`).
- The council check on `HARD_PAUSER_ROLE` grants runs outside initializers. The one reinitializer,
  `initializeLazy`, grants no role, and any later reinitializer must also grant `HARD_PAUSER_ROLE` to no one; review
  each new reinitializer against this rule before it ships.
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
the council lacks or the guardian also holds). Initialize gives the hard pause to one account, and when the registry
names a council that account must be the council (`HardPauserNotCouncil`), so a bound pool starts with the council
as its only hard pauser. After initialize, DarkPool grants `HARD_PAUSER_ROLE` only to the
registry's current `securityCouncil()` (`HardPauserNotCouncil` for any other account) and refuses every grant when
the registry gives no clean answer (`RegistryUnreadable`); revoking and renouncing the role stay open. The registry
names a new council only once the old one no longer holds the role (`CouncilStillHardPauser`), so the hard pause
belongs to the council and to no other account at every step of a rotation. The deploy script checks the full role
table once, before the deploying key gives up its power. After launch the Timelock holds no closing switch of its
own; as registry governor and DarkPool admin it can rotate the council, after its delay. Run a monitor on the
Timelock's `CallScheduled` events for any call to `VerifierRegistry.setSecurityCouncil` or to DarkPool `grantRole` /
`revokeRole` with `HARD_PAUSER_ROLE`: the delay between scheduling and execution is the window to cancel such a
batch. `SecurityCouncilChanged` and `RoleGranted` then confirm the executed change.

## What the script checks

On every chain:

- `GOV_SAFE`, `GUARDIAN_SAFE` and `SECURITY_COUNCIL_SAFE` are three distinct addresses.
- The council holds DarkPool `HARD_PAUSER_ROLE` and the registry's `securityCouncil`; the guardian, the Governance
  Safe and the Timelock hold neither, and the council holds no Timelock role.

Off the test chains (and on chain 31337 under `FORCE_LAUNCH_RULES=1`):

- Each Safe is an official Safe v1.3.0 or v1.4.1 proxy with a threshold of at least 2, no module and no guard.
- The council's threshold is strictly above the guardian's.
- The three Safes have pairwise disjoint owners: the guardian Safe shares none with the Governance Safe or the
  council Safe, and the council Safe shares none with the Governance Safe. No Safe lists another of the three as an
  owner.

The deployment record keeps `governance.securityCouncilSafe`, every Safe's owners and threshold under
`governance.safeOwners`, and the council in `constructorArgs.verifierRegistry`.

## Manual Safe check before a launch deploy

The script hands every role to `GOV_SAFE`, `GUARDIAN_SAFE` and `SECURITY_COUNCIL_SAFE` in the same run, so this check
comes first. For each of the three Safes:

1. Read `getOwners()` and `getThreshold()` from the chain yourself (for example `cast call <safe> "getOwners()"`) and
   compare them with the intended signer list and threshold for that body.
2. Open the Safe's creation transaction and confirm its `setup` call passed `to` as the zero address and empty
   `data`.
3. Read `nonce()` and expect 0. For a Safe that has already executed transactions, review each one since creation
   and confirm every call used operation 0 (call), none operation 1 (delegatecall).
4. Confirm each owner is a key held by a member of that body. Where an owner is a contract (a nested Safe or another
   smart account), read its own signers and check them against the other two Safes the same way; no owner is one of
   the three Safes or the Timelock.

Record every result in the launch log. The script's own checks prove each Safe runs the official proxy over an
official singleton, and they read owners and threshold through the Safe's getters. Those getters read the storage the
Safe's `setup` call wrote, and `setup` can also run a delegatecall that writes owners or modules the getters do not
list, and so can a later delegatecall transaction. The script compares owner addresses, so a nested owner's signers
are checked by hand. The manual steps confirm the signer set, a plain setup and a plain history before any role
reaches the Safe.

## Rotating the security council

One Timelock batch, in this order: revoke DarkPool `HARD_PAUSER_ROLE` from the old council, call
`VerifierRegistry.setSecurityCouncil(newCouncil)` (it requires the old council to have lost the hard pause), then
grant `HARD_PAUSER_ROLE` to the new council (DarkPool grants it only to the registry's current council). The pool and
the registry refuse every other order.
