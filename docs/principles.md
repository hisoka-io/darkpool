# Design principles

These principles decide every trade-off in Howl, the shielded pool in this repository.

## Priorities, in order

1. **Simplicity and safety of funds.** A rule that makes the pool harder to reason about has to buy more safety than it
   costs. The contract stays thin and the circuits carry the security: `DarkPool.sol` has no `msg.sender` ownership
   checks, so every constraint is load-bearing.
2. **Privacy.** Inside the pool, owners and amounts stay private. Deposit and withdraw amounts and assets are public
   at the edges, because tokens enter and leave through public ERC-20 transfers.
3. **Compliance, only inside the transaction and its proof.** Every note's content key is ECDH-derived to the
   compliance key in-circuit, so disclosure needs no registry, extra service or waiting room in the spend path. The
   compliance key reads notes and never grants spend authority.

When two goals conflict, the higher one wins.

## Staged trust

Howl launches with strong team control for safety and publishes a clear roadmap to trustlessness.

What the deployment script sets up today (`packages/evm-contracts/scripts/deploy.ts`):

- DarkPool is a UUPS proxy, and so are KageRegistry when the Kage module is deployed and NoxRegistry and
  NoxRewardPool when the Nox stack is. An OpenZeppelin `TimelockController` holds their default-admin and upgrader
  roles, with a seven-day minimum delay at launch (stage 0) off the test chains. The other contracts (the keystore and
  its seeded standby, the verifier registry, the exit queue, the asset policy, ComplianceRegistry, the bundle executor,
  the group board, KageSettlement and the Nox entry point and payment adapter) are fixed deployments; the timelock
  governs the verifier registry and administers ComplianceRegistry and the asset policy.
- A governance Safe, 3-of-5 in the Sepolia config, is the only proposer, executor and canceller on that timelock.
- A separate guardian Safe, 2-of-3 there, holds the powers that restrict: the DarkPool soft pause, the removal of a
  verifier entry and lower deposit caps. It also holds the NoxRegistry and KageRegistry slasher roles and the
  NoxRewardPool operational admin and reward-distributor roles. It cannot cancel timelock operations, so the pauser
  cannot veto its own unpause.
- A security council Safe holds the hard pause, the suspension of an exit verifier and the keystore failover, and a
  freeze Safe holds the freeze (`docs/freeze-triggers.md`). Whatever closes an exit draws on one budget of at most 72
  hours per episode (`docs/design/guards.md` section 1). Off the test chains the governance, guardian and council Safes
  share no owner.
- The deploying key renounces every role before the script exits.

The roadmap moves this control step by step from the team to a security council, and then to a kernel that nobody can
upgrade. The kernel freeze is in the code: from two years after the pool's initialization governance may call
`freezeKernel`, which ends implementation upgrades for good. Council size, later delays and the planned date ship with
the public roadmap.

## Cryptography roadmap

Howl uses today's pairing-based and elliptic-curve cryptography: Groth16 proofs over BLS12-381, keys on Jubjub, and
Poseidon2 over the BLS12-381 scalar field. The next step for the proofs is a public key ceremony in place of the test
ceremony, and then a second proof system for large exits (`docs/design/guards.md` section 7). If post-quantum
protection becomes urgent, it arrives as a separate pool once post-quantum proving tooling matures, so this pool keeps
one anonymity set and one kernel.
