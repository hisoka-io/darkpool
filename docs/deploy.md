# Deploying a pool

`packages/evm-contracts/scripts/deploy.ts` deploys the whole contract set under governance in one run and checks
every role before the deploying key gives up its power. Its header lists what it deploys; this page states the rules
that shape a deployment.

## Inputs, target and signer

- Every network value sits in one file per network, `packages/evm-contracts/deploy-config/<network>.json`: role
  holders, delays, the compliance key source, entry caps, the Kage and Nox switches and gas limits.
  `scripts/deploy-config.ts` lists every input. A value still marked `[[JAY: ...]]` stops the run before its first
  transaction, and an input set in the environment instead of the file is refused. Run products, such as the Safes a
  local rehearsal creates or the compliance ceremony transcript, are named in the file as `{"fromEnv": "<VAR>"}`.
- A default run reaches the local chain 31337 only. Any other chain needs `DEPLOY_TO_CHAIN_ID=<that chain id>` and a
  signer supplied at run time: `DEPLOY_SIGNER_KEY_FILE` (a mode-600 file outside the repository) or
  `DEPLOY_SIGNER_RPC_URL` with `DEPLOY_SIGNER_ADDRESS` (an external signer such as a hardware-wallet bridge). The
  network's own hardhat accounts are refused, so no key for a public chain sits in any config file. The Sepolia
  test pool's signer is the deployer `0x8f5180dC1774d16777e8E2fbB124eCaAB0902f5C`, whose key the operator holds
  outside the repository and passes as `DEPLOY_SIGNER_KEY_FILE`.
- The connected chain must be the chain the network file names.
- The keys behind the verifiers decide where they go. `packages/circuits-circom/keys/manifest.json` holds keys of a test
  ceremony, and the script takes test keys on chain 31337 only, without `FORCE_LAUNCH_RULES=1`. A deploy to Sepolia or
  any other public chain takes the keys of a public ceremony, the next milestone.
- Before its first transaction the script checks that every verifier it deploys is the one the key manifest names, and
  proves that the compliance key has prime order. It therefore needs the native prover and the proving key of
  `compliance_key` on the machine that runs it. The verifiers call the EIP-2537 precompiles, so the target chain runs
  the Prague upgrade or later.
- Off the local chain every transaction carries the gas limit the file gives (`GAS_LIMITS`), never a node estimate.
  `sepolia.json` gives each large contract creation its own labelled limit, sized by read-only simulation on Sepolia.
- One network value sits outside the network file: the Sepolia endpoint, `SEPOLIA_RPC_URL` in `hardhat.config.ts`
  (a public keyless endpoint by default), so an operator can point the run at their own node.
- `deploy.ts` treats Sepolia as a test chain: the Safe threshold and owner-disjointness rules relax to warnings, a
  bare compliance public key is accepted in place of a ceremony transcript, and `ALLOW_SHORT_GOVERNANCE_DELAY` is
  honoured. The committed `sepolia.json` uses the ceremony transcript; the pre-deploy checklist pins every other
  relaxation as an explicit operator choice.
- `ENTRY_POLICY` chooses the pool's asset policy: `allowlist`, `denylist` or `off`. Adaptor actions that return more
  than one asset, every swap with an unspent-input note among them, complete only under `allowlist` with each returned
  asset in `ENTRY_CAPS`; under `denylist` or `off` the pool completes one asset per adaptor action. The committed
  `localhost.json` and `sepolia.json` use `allowlist`. Each asset passes the listing runbook in
  `docs/design/guards.md` section 2 before it enters `ENTRY_CAPS`.
- The guard inputs install the guards (`docs/design/guards.md`). `ENTRY_CAPS` gives each listed asset its pool cap
  and `GUARD_PER_DEPOSIT_CAPS` its per-deposit cap (raw units, at most the pool cap); `GUARD_OUTFLOW_LIMITS` gives
  each asset `"<instant budget>,<daily limit>"` in raw units; `GUARD_EXIT_QUEUE_DELAY_SECS` (at most 72 h) is the
  delay of the `ExitQueue` the deploy creates for the pool; `GUARD_FREEZE_SAFE` is the 2-of-3 freeze Safe (its own
  Safe, never a governance, guardian or council one), `GUARD_FREEZE_TRIGGERS` where the published triggers live,
  `GUARD_FREEZE_SUNSET_SECS` the freeze power's lifetime from the deploy (above the Timelock delay, at most 365
  days), and `GUARD_FREEZE_KEY_ROOT` the optional root of the one-time freeze secrets. Off the local chain every
  listed asset needs both caps and an outflow limit, and the freeze needs its Safe, triggers and sunset. The
  deploy queues every guard call in the opening batch (listings and caps, the exit queue, the outflow limits, the
  freeze grant, sunset and root) before the pool's unpause, and `scripts/funding-readiness.ts` checks each one on
  chain. The second-proof slot (`EMPTY_AT_GENESIS` in `CircuitIds.sol`) starts empty: governance fills it later.

## The verifier table and the keystore

- The circuit verifiers come from `contracts/libraries/CircuitIds.sol` (`scripts/circuit-table.ts`): every id with a
  statement length is a circuit; each plain circuit gets its generated verifier, and each rule id starts held shut.
  The script compares the table with the deployed registry's own answers for every id before it goes on.
- The compliance key proof's verifier is a row of that table (`CIRCUIT_COMPLIANCE_KEY`, id 7, two words). The script
  deploys the generated `ComplianceKeyVerifier`, lists it in the registry's genesis with its key hash, passes it to
  the pool as `InitParams.complianceKeyVerifier`, and verifies that the pool's slot, `complianceKeyVerifier()` and
  the registry's live entry name the same address. The opening batch carries no call for it: the slot is live from
  `initialize`. Until the kernel freeze a later replacement is a `register` and an `activate` on the registry through
  the Timelock; after the freeze the verifier live then stays. The guardian cannot remove its entries and the council
  cannot suspend it (`docs/design/kernel.md` sections 1 and 12).
- The pool spends through a `Keystore` on its two generated verifiers. A `SeededKeystore` starts from the root the
  live keystore holds and becomes the registry's standby, the only keystore the security council can fail over to;
  the governance batch sets it as refreshable. The verifier registry fails the pool over to a standby that continues
  the pool's own keystore, whatever the age of its seed, so an honest standby stays available however late a forged
  mutation is found. The standby carries every key mutation up to its seed. A schedule, recovery, cancel or
  recovery-key change the live keystore landed after the seed is absent from the standby for the rest of the closure
  episode, up to 72 h: a cancelled schedule whose eta falls in the episode goes live there, and a rotated-out key
  spends again. The readiness check below reports a standby whose seed the live keystore has moved past for a root
  window as stale.
- Keeping the standby current. The Security Council Safe calls `refreshStandbyKeystore()` as routine: the registry
  deploys a successor with the standby's verifiers and window, seeded at the live keystore's root at the call, so the
  council chooses no code and no root. A refresh takes no delay and no announcement, after the kernel freeze too, and
  its cadence bounds what a failover undoes: the key mutations since the last refresh. The registry refuses a refresh
  while a closure episode runs, while a freeze runs, and from a cryptographic emergency declaration on, the times the
  keystore's newest roots may be forged; from a declaration on the governor sets the standby.
- A standby the governor sets with `refreshable` false, such as one seeded at the last honest root of a forged
  keystore, stays until the governor replaces it: the council's refresh answers it with `StandbyKeystorePinned`. In
  an incident the council fails over and hard-pauses in either order; the failover joins the episode a hard pause
  opened.

## The Sepolia test pool

`deploy-config/sepolia.json` holds every value of the Ethereum Sepolia test pool; a later redeploy on another test
chain copies the file under that network's name and changes the addresses. Every key below is a testnet key held by
one person and serves this test pool only; mainnet names a separate holder per key.

| Role                                                | Safe v1.4.1                                  | Threshold | Owners                                                                                                                                                                                                                               |
| --------------------------------------------------- | -------------------------------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Governance (Timelock proposer, executor, canceller) | `0x8873E7c029287805C19BAA1b2B295926445FeBd1` | 3-of-5    | `0x938C3C66aDf5955DD14D494e9236cAf028A43FAF`, `0x6B969AF63611E6F2DC279A94936529BCC5f26C18`, `0x5534f4376DE1ad7EA703741Dc4849903044C86c2`, `0x65575Ac2Ae849Ba382833b65c62Abe776da89e2B`, `0x6f9Fc7A399eefB6Fb738F393552D51e48084363E` |
| Guardian                                            | `0x84e12d21Bc14418d7e09d44C5e726fB327446F53` | 2-of-3    | `0x600a0187c5386C905A50F16FdD879dc1E0d516D9`, `0x84ee95c196EDe7d9AF107EE06DB5c26D692a2D69`, `0x33F6E95c60a644F38AfE079B01E13d72b50051d0`                                                                                             |
| Security council                                    | `0x68CDD0EafeA847C823635Ab3d66519932123E4C9` | 3-of-5    | `0xf4ff4b801EBA22a7920e1A4ed14aCF2CB8f277D8`, `0xcB8C812C717E6142d5a94F14d05b6D11cA54A312`, `0xaBFC522097ed620a2B26C8667B840B638E721EfB`, `0xACbaadD955a28E40F44dAcF53f587Bc3aB173A28`, `0xe382942814422fd11a0c25Ef1BC501dC5A4Afb62` |
| Freeze                                              | `0x37871De5407cadAa2Efc3Ec63dD6DB026bbcAff6` | 2-of-3    | `0x3e85e9499c80A2B362dafeef897E8720604E5ef4`, `0x525eEf2e6c47289C184BB640FF2379a7309b0162`, `0xF6a6b7ef7946Daa624132F8aEB172fd783a12CB3`                                                                                             |

- The Safe addresses are the CREATE2 addresses `scripts/gov/create-safes.ts` gives these owner sets at salt nonce 0
  on the canonical Safe v1.4.1 deployments; the script creates each Safe there, or adopts one that already holds
  exactly that configuration. `test/deploy/DeployConfig.test.ts` recomputes all four.
- Test assets: two `HowlTestToken`s owned by the faucet key `0x07Fbc21f4297A498885d021CE0dCDCe5f5ce02bc`, created by
  the deployer as its first two transactions: hUSD (6 decimals) at `0x3EDc4CdE13C5A1784E7e2b427094C473210356c8`
  (nonce 0) and hETH (18 decimals) at `0x2426267d9458EA3BC88b01D23fB2A211A9da8E4A` (nonce 1). hUSD is also the Kage
  staking token. A deployer that has sent any other transaction first creates them elsewhere, and the config then
  takes the addresses it reports.
- Delays: Timelock and admin transfer 3,600 s (`ALLOW_SHORT_GOVERNANCE_DELAY`, honoured on test chains only); keystore
  root window 6 h.
- Caps (stage 0): hUSD 1,000 per deposit and 25,000 per pool; hETH 0.3 per deposit and 8 per pool.
- Outflow: instant budget P/20 and daily limit P/4 of each pool cap P (hUSD 1,250 and 6,250, hETH 0.4 and 2 per UTC
  day), exit queue delay 24 h.
- Freeze: the freeze Safe above, the published conditions C1 to C5 of `docs/freeze-triggers.md` (the config records
  its sha256), and a power sunset 180 days after the deploy. The test pool holds exits inside the shared 72 h
  episode only (`docs/design/guards.md` section 6).

## The governance batch after the deploy

Some additions belong to the governor alone and wait its delay: the registry's standby keystore, a settlement module
(registered through the registry with a valid proof as preflight), and the entry policy's listings and its
installation on the pool. The deploy writes them to the record as one Timelock batch with its operation id
(`governance.queue`), and the batch ends with the pool's `unpause`. Right after the deploy, before anything else, the
Guardian Safe soft-pauses the pool; the Governance Safe then schedules the batch. Between the deploy's last
transaction and that pause the pool admits any asset uncapped, so the pause is the first runbook step. The unpause
reverts on a pool that is not paused, so the batch executes only once the pause is in place, and the pool admits
entries again only when the batch has run: then the standby is set, the caps hold and the Kage module is live.
`scripts/check-kage-module.ts` builds the Kage registration from the record and a preflight settle proof, checks a
scheduled operation before it executes, and checks the registered module after.
`scripts/kage-preflight.ts` makes that preflight settle proof on a scratch pool on the in-process hardhat chain; the
registry checks it against the Kage verifier alone, so one proof serves any deployment.
`scripts/funding-readiness.ts` answers "may this pool take funds" from chain state against the record: the batch is
done, the registry holds a standby (the deploy's or a later replacement) that continues the live keystore from a
root that is still recent there and that the security council may refresh, every listed asset is admitted at its cap
and the Kage module is registered. Once accounts register and the live keystore moves past the seed for a root window,
the standby check reads stale until the council's next refresh lands.
Announce the pool only after every check holds.

## Every pool is deployed fresh

The 72 h exit guarantee holds for a pool deployed by this script together with its `VerifierRegistry`: the hard
pause and every exit-verifier suspension draw on one shared closure episode of at most 72 h, followed by a 72 h
cooldown.

- Any future pool is a fresh deployment.
- A live pool is never upgraded in place across the shared exit budget. An upgraded pool keeps the registry it was
  deployed with, because `VERIFIER_REGISTRY_ROLE` administers itself. DarkPool writes an exit circuit's slot
  (withdraw, rule withdraw) only with the calling registry's `liveVerifier` for that circuit, so it
  refuses an older registry's suspension, which swaps in a reverting verifier on its own clock
  (`ExitVerifierNotLive`). An upgraded pool also records no bound registry, so it grants `HARD_PAUSER_ROLE` to no
  one (`RegistryUnreadable`).
- The council check on `HARD_PAUSER_ROLE` grants runs outside initializers. The pool has one initializer and
  every root it saves carries its time; any reinitializer added later must grant `HARD_PAUSER_ROLE` to no one; review
  each new reinitializer against this rule before it ships.
- An implementation can only follow one with the same hash rules, since a pool's leaves, roots and escrows were all
  made with them. Two scripts check this, described under "What the upgrade scripts check". Both must pass before an
  upgrade is scheduled; nothing on chain asks for them.
- `IAssetPolicy.checkCompletion` takes the core count, so the pool's `DarkPoolAdmin` library and its asset policy come
  from one build. A fresh deploy installs both. Wherever an implementation with this library follows one without it,
  the upgrade and `setAssetPolicy` to a policy built from the same code go in one governance batch: between the two
  every adaptor completion reverts, one asset included, while deposits and plain withdraws go on.
- To move users to a new pool, deploy it fresh and let users withdraw from the old pool and deposit into the new one.

## What the upgrade scripts check

`pnpm --filter evm-contracts validate:upgrades` (`scripts/validate-upgrade-safety.ts`) judges this checkout alone, on
the in-process chain. CI runs it.

- It refuses a storage layout of DarkPool that does not extend the launch layout, an unapproved unsafe flag or source
  annotation, a change of the linked library set, and assembly, `delegatecall` or `selfdestruct` in the split libraries.
- It deploys a pool of this build and compares its hash rules with `.storage-layout/hash-rules.json`. Read from the
  pool itself: the genesis leaf, the roots of a tree growing to six leaves and of one that hashes at all 32 levels, the
  note leaf, the escrow key, the second proof's word, the freeze secret's leaf and the root its Merkle proof leads to,
  and the bound hash each entry point demands: deposit, transfer, join, split, withdraw, fee, an adaptor completion and
  its posting, and a public payer's posting. Each carries a non-zero sender record, a submitter and an expiry, and the
  fee's carries the intent over the deposit it pairs with. Read from the other contracts: the bound hash
  `KageSettlement` demands of a swap side, and the keystore's empty root. The note core is `NoteLib`'s, which no pool
  entry point computes. `test/upgrade/HashRules.test.ts` recomputes the pins with the wallet library.
- `scripts/pin-hash-rules.ts` rewrites the pins from the compiled contracts. A changed tree, leaf or escrow pin means a
  fresh pool: no pool filled under the old one can take the new build. A changed bound hash or second proof word leaves
  the notes as they are and refuses every proof built for the old one, so wallets and modules change with it. A changed
  freeze pin needs a new freeze key root.
- It does not see a live pool. It does not pin what no pool contract computes: the nullifier and the account leaf, which
  the circuits and the wallet compute; the owner and rule hashes of `NoteLib`, which `test/note-lib.test.ts` pins; the
  bound hash under a rule circuit's id, which `test/behaviors/RuleSlots.test.ts` checks; or the hashes of the adaptors
  and the payment adapter, which their own suites check.

`scripts/check-upgrade.ts` judges one deployed implementation against one live pool. It needs no key and sends nothing:

```
UPGRADE_POOL=<proxy> UPGRADE_IMPLEMENTATION=<implementation> \
  npx hardhat run scripts/check-upgrade.ts --network <net>
```

- It refuses unless the implementation and its four libraries run this checkout's compiled code, byte for byte.
- It refuses unless the pool was seeded with the genesis leaf of the implementation's hash library.
- It runs one fixed sequence on the live pool's state, inside an `eth_call` that is undone: a checkpoint over the leaves
  pending now, two deposits, a paid and completed posting, and an adaptor spend with a change note and a completion. It
  runs it under the live implementation, with the upgrade installed before the sequence, and with the upgrade installed
  between an escrow's payment and its completion, and repeats all three on a tree placed one leaf short of its left half.
  It refuses if one root, one leaf count or one step differs.
- It fails, and accepts nothing, when it cannot tell: the node takes no state overrides on `eth_call`, a circuit has no
  verifier, or the live implementation itself refuses a step.
- In that call accept-all code stands in for the verifiers, and stubs for the keystore, the asset policy and the token,
  and a pause or suspension is lifted. So it says nothing about verifiers, keys, limits, pauses, roles or storage layout,
  and does not exercise transfer, join, split, a plain or a fee withdraw, a settlement or a freeze secret: for those it
  relies on the code being this checkout's, whose rules the first script pins. It does not judge a reinitializer's
  calldata.
- It needs this checkout compiled with `contracts/test`: the probe and the stand-ins come from there, and their code
  exists only inside that call.
- It answers for the block it ran at. Run it again right before the upgrade is executed.

## Who holds which switch

| Body                                                   | Holds                                                                                                                         | Exit effect                                                                            |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| Governance Safe (3-of-5)                               | Timelock proposer, executor and canceller                                                                                     | upgrades and replacements wait the Timelock delay                                      |
| Guardian Safe (2-of-3)                                 | DarkPool soft pause, registry guardian (remove an entry, declare a cryptographic emergency, burn launch control), Nox slasher | exits stay open: withdraws run through the metered hatch, and escrow completions go on |
| Security council Safe (threshold above the guardian's) | DarkPool hard pause, registry exit-verifier suspension, keystore failover to the standby                                      | closes exits for at most 72 h per episode, then a 72 h cooldown                        |
| Freeze Safe (2-of-3)                                   | DarkPool freeze: raise it, end it early                                                                                       | holds exits inside the shared 72 h episode, the other actions for at most 8 days       |
| Timelock (governor)                                    | DEFAULT_ADMIN, UPGRADER, registry governor                                                                                    | opens only: lifts a suspension early, activates a replacement                          |

A freeze closes exits inside the same shared episode only (`docs/design/guards.md` section 6). The hard pause, the
exit suspensions and the failover belong to the security council alone. The registry refuses a council that is the
guardian or the governor, and it ties the council to the pool's hard pause at launch (`bindPool` refuses a pool whose
hard pause the council lacks or the guardian also holds). Initialize gives the hard pause to one account, and when the
registry names a council that account must be the council (`HardPauserNotCouncil`), so a bound pool starts with the
council as its only hard pauser. After initialize, DarkPool grants `HARD_PAUSER_ROLE` only to the registry's current
`securityCouncil()` (`HardPauserNotCouncil` for any other account) and refuses every grant when the registry gives no
clean answer (`RegistryUnreadable`); revoking and renouncing the role stay open. The registry names a new council only
once the old one no longer holds the role (`CouncilStillHardPauser`), so the hard pause belongs to the council and to
no other account at every step of a rotation. The deploy script checks the full role table once, before the deploying
key gives up its power. After launch the Timelock holds no closing switch of its own; as registry governor and
DarkPool admin it can rotate the council, after its delay. Run a monitor on the Timelock's `CallScheduled` events for
any call to `VerifierRegistry.setSecurityCouncil` or to DarkPool `grantRole` / `revokeRole` with `HARD_PAUSER_ROLE`:
the delay between scheduling and execution is the window to cancel such a batch. `SecurityCouncilChanged` and
`RoleGranted` then confirm the executed change.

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

The script hands every role to `GOV_SAFE`, `GUARDIAN_SAFE`, `SECURITY_COUNCIL_SAFE` and, with the freeze configured,
`GUARD_FREEZE_SAFE` in the same run, so this check comes first. For each of these Safes:

1. Read `getOwners()` and `getThreshold()` from the chain yourself (for example `cast call <safe> "getOwners()"`) and
   compare them with the intended signer list and threshold for that body.
2. Open the Safe's creation transaction and confirm its `setup` call passed `to` as the zero address and empty
   `data`.
3. Read `nonce()` and expect 0. For a Safe that has already executed transactions, review each one since creation
   and confirm every call used operation 0 (call), none operation 1 (delegatecall).
4. Read `getModulesPaginated(0x0000000000000000000000000000000000000001, 10)` and expect an empty list, and read the
   guard slot (`cast storage <safe> 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8`) and expect
   zero: a module or a guard acts outside the threshold.
5. Confirm each owner is a key held by a member of that body. Where an owner is a contract (a nested Safe or another
   smart account), read its own signers and check them against the other Safes the same way; no owner is one of the
   Safes above or the Timelock.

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
