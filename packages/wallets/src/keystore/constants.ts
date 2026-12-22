// MUST match the keystore circuits and Keystore.sol; the hashes use the note format's tagged sponge (note/tags.ts).

export const KS_DEPTH = 20;

/** Seconds from a SCHEDULE or RECOVER to the moment the scheduled key becomes the only spend key (48 h). */
export const ROTATION_DELAY = 172_800n;

export const KeystoreOp = {
  Schedule: 0,
  Recover: 1,
  Cancel: 2,
  SetRecovery: 3,
} as const;
export type KeystoreOp = (typeof KeystoreOp)[keyof typeof KeystoreOp];

/** Root of the empty tree: z_0 = 0, z_(i+1) = Poseidon2([z_i, z_i, i]) (the note tree's untagged node), z_20. */
export const EMPTY_ROOT =
  0x1855bba4cb537fe17de67c011bc7ec7e1df765bb8cd3f75c9ee3c20d672f1f7fn;

export const U64_MAX = (1n << 64n) - 1n;

/** Keystore.sol NOW_TOLERANCE: how far a proof's `now` may sit ahead of the chain, and how long past its
 *  supersession a root still vouches for a `now` (15 minutes). */
export const NOW_TOLERANCE = 900n;

/** The hour grid every wallet rounds a proof's `now` down to, so the time word shows only how long a proof waited. */
export const NOW_GRID = 3_600n;

/** How long before an unrequested key's eta a wallet whose CANCEL has not landed sweeps its account-owned notes. */
export const SWEEP_LEAD = 3_600n;
