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

What the deployment script enforces today (`packages/evm-contracts/scripts/deploy.ts`):

- DarkPool is a UUPS proxy, and so are KageRegistry when the Kage module is deployed and NoxRegistry and
  NoxRewardPool when the Nox stack is. An OpenZeppelin `TimelockController` holds their default-admin and upgrader
  roles, with a seven-day minimum delay at launch (stage 0) off the test chains. The other contracts (the keystore and
  its seeded standby, the verifier registry, ComplianceRegistry, the bundle executor, the group board, KageSettlement
  and the Nox entry point and payment adapter) are fixed deployments; the timelock administers ComplianceRegistry.
- A 3-of-5 governance Safe is the only proposer, executor and canceller on that timelock.
- A separate 2-of-3 guardian Safe holds the DarkPool pause role, the NoxRegistry and KageRegistry slasher roles, and
  the NoxRewardPool operational admin and reward-distributor roles. It cannot cancel timelock operations, so the
  pauser cannot veto its own unpause. Off the test chains the two Safes share no owner.
- The deploying key renounces every role before the script exits.

The roadmap moves this control step by step from the team to a security council, and then to a kernel that nobody can
upgrade, at a dated sunset. Council size, delays and the sunset date ship with the public roadmap.

## Cryptography roadmap

Howl's roadmap targets today's elliptic-curve stack: Poseidon2 over BN254, Grumpkin keys and UltraHonk proofs. If
post-quantum protection becomes urgent, it arrives as a separate pool once post-quantum proving tooling matures, so this
pool keeps one anonymity set and one kernel.
