/**
 * The user path a testnet user runs end to end, in this order: a deposit; a transfer to a diversified address (the
 * wallet's own next address unless a payee is named); a split of the change and a join of the halves; a withdraw; a
 * keystore-account spend (a note of an account the wallet already holds in the keystore the pool reads now, when it
 * has one, then a deposit to an account and a withdraw from it: a new account registered on the pool's own keystore,
 * or during a failover an account both keystores already hold, since the client registers no account on a failover
 * keystore the pool stops reading when the failover ends); then a wipe: a second client
 * opened from the seed alone restores the wallet from the chain, every note the session minted is checked against what
 * the assembly built, and a restored note is spent.
 */
import type { PaymentAddress } from "@hisoka/wallets/keys";
import { decodeAddress } from "@hisoka/wallets/keys";
import { ClientError } from "./errors.js";
import {
  type ClientState,
  HowlClient,
  type LandedAction,
  type MintedForWallet,
} from "./client.js";
import type { QueuedPayout } from "./rows.js";

export interface PathOptions {
  /** The ERC-20 the path deposits; the signer holds at least `amount` of it plus `amount / 4` for the account. */
  readonly token: string;
  readonly amount: bigint;
  /** Where withdraws pay out; an account without code. */
  readonly recipient: string;
  /** An encoded payment address to pay instead of the wallet's own next address. */
  readonly payee?: string;
}

export interface PathStep {
  readonly name: string;
  readonly txHash: string;
  readonly blockNumber: number;
  readonly gasUsed: string;
  /** A withdraw's alone; `unknown` when it landed and the payout could not be read. */
  readonly payout?: PathPayout | "unknown";
}

/** What a withdraw paid at once and what waits, with its amounts as decimal text; `releaseAt` is unix seconds. */
export interface PathPayout {
  readonly paid: string;
  readonly booked: {
    readonly queue: string;
    readonly id: string;
    readonly value: string;
    readonly releaseAt: string;
  } | null;
}

export interface PathReport {
  readonly chainId: string;
  readonly pool: string;
  readonly sender: string;
  readonly spendKeystore: string;
  readonly steps: readonly PathStep[];
  readonly checks: readonly string[];
  readonly restored: {
    readonly notes: number;
    readonly unspent: number;
    readonly keystoreAccounts: readonly {
      readonly keystore: string;
      readonly heldIn: string;
      readonly slot: string;
    }[];
  };
}

/** The smallest amount the path splits into its parts without a zero-value note. */
export const MIN_PATH_AMOUNT = 16n;

const payoutText = (
  value: bigint,
  booked: QueuedPayout | null | "unknown",
): PathPayout | "unknown" =>
  booked === "unknown"
    ? booked
    : booked === null
      ? { paid: value.toString(), booked }
      : {
          paid: (value - booked.value).toString(),
          booked: {
            queue: booked.queue,
            id: booked.id.toString(),
            value: booked.value.toString(),
            releaseAt: booked.releaseAt.toString(),
          },
        };

export async function runUserPath(
  client: HowlClient,
  reopen: () => Promise<HowlClient>,
  options: PathOptions,
  log: (line: string) => void,
): Promise<PathReport> {
  const { amount, recipient, token } = options;
  if (amount < MIN_PATH_AMOUNT)
    throw new ClientError(
      "NOTE_SELECTION",
      `the path amount must be at least ${MIN_PATH_AMOUNT} raw units, got ${amount}`,
      { amount: amount.toString() },
    );
  // Refused here rather than at step 5, once the earlier steps have landed.
  await client.settledBlock();
  const steps: PathStep[] = [];
  const checks: string[] = [];
  const minted = new Map<bigint, MintedForWallet>();
  const spent = new Set<bigint>();
  /** `out`: what a withdraw pays out. */
  const step = (name: string, landed: LandedAction, out?: bigint): void => {
    steps.push({
      name,
      txHash: landed.txHash,
      blockNumber: landed.blockNumber,
      gasUsed: landed.gasUsed?.toString() ?? "paid by the relayer",
      ...(out === undefined ? {} : { payout: payoutText(out, landed.payout) }),
    });
    for (const m of landed.minted) if (m.value > 0n) minted.set(m.leaf, m);
    log(`  ${name}: ${landed.txHash} (${landed.gasUsed ?? "relayed, no"} gas)`);
  };
  const leafIndexOf = async (leaf: bigint): Promise<bigint> => {
    const state = await client.sync();
    const note = state.restored.notes.find((n) => n.leaf === leaf);
    if (note === undefined)
      throw new ClientError(
        "RESTORE_MISMATCH",
        `the note 0x${leaf.toString(16)} the last action minted is not in the restored wallet`,
        { leaf: leaf.toString() },
      );
    return note.leafIndex;
  };
  const spend = async (leafIndex: bigint): Promise<void> => {
    const state = await client.sync();
    const note = state.restored.notes.find((n) => n.leafIndex === leafIndex);
    if (note !== undefined) spent.add(note.leaf);
  };
  const only = (landed: LandedAction): bigint => {
    const first = landed.minted[0];
    if (first === undefined)
      throw new ClientError(
        "RESTORE_MISMATCH",
        `${landed.action} minted no note for the wallet`,
      );
    return first.leaf;
  };

  log("1. deposit");
  const deposited = await client.deposit(token, amount);
  step("deposit", deposited);
  const d = await leafIndexOf(only(deposited));

  log("2. transfer to a diversified address");
  const payee: PaymentAddress =
    options.payee === undefined
      ? (await client.nextAddress(await client.sync())).address
      : await decodeAddress(options.payee);
  await spend(d);
  const paid = await client.transfer(d, payee, amount / 4n, [1n, 2n]);
  step("transfer", paid);
  if (options.payee === undefined) minted.set(paid.payment.leaf, paid.payment);
  const change = await leafIndexOf(only(paid));

  log("3. split, then join");
  await spend(change);
  const halves = await client.split(change, (amount - amount / 4n) / 2n);
  step("split", halves);
  const [h0, h1] = halves.minted;
  if (h0 === undefined || h1 === undefined)
    throw new ClientError("RESTORE_MISMATCH", "the split minted two notes");
  const x = await leafIndexOf(h0.leaf);
  const y = await leafIndexOf(h1.leaf);
  await spend(x);
  await spend(y);
  const joined = await client.join(x, y);
  step("join", joined);
  const j = await leafIndexOf(only(joined));

  log("4. withdraw");
  await spend(j);
  const out = await client.withdraw(j, amount / 8n, recipient);
  step("withdraw", out, amount / 8n);

  log("5. keystore-account spend");
  const before = await client.sync();
  const heldIds = new Set(
    HowlClient.accountsInSpendKeystore(before).map((a) => a.leaf.accountId),
  );
  const earlier = HowlClient.unspent(before).find(
    (n) => n.holder.kind === "account" && heldIds.has(n.holder.accountId),
  );
  if (earlier !== undefined) {
    log(
      `  an account note from an earlier session at leaf ${earlier.leafIndex}, spent under ${before.spendKeystore}`,
    );
    await spend(earlier.leafIndex);
    step(
      "withdraw from an earlier account",
      await client.withdraw(
        earlier.leafIndex,
        earlier.note.value / 2n,
        recipient,
      ),
      earlier.note.value / 2n,
    );
    checks.push(
      `spent account note ${earlier.leafIndex} under keystore ${before.spendKeystore}`,
    );
  }
  let account: { readonly accountId: bigint; readonly slot: bigint };
  if (before.failoverUntil === null) {
    const registered = await client.registerAccount();
    step("register account", registered);
    await client.settleAccount(registered.accountId);
    account = registered;
  } else {
    const held = HowlClient.durableAccounts(before)[0];
    if (held === undefined)
      throw new ClientError(
        "CHAIN_STATE",
        `the pool reads failover keystore ${before.spendKeystore} until ${new Date(Number(before.failoverUntil) * 1000).toISOString()}, and the wallet holds no account that keystore shares with the pool's own keystore ${before.baseKeystore}; run the path again after that time`,
        {
          failoverKeystore: before.spendKeystore,
          until: before.failoverUntil.toString(),
        },
      );
    log(
      `  the pool reads failover keystore ${before.spendKeystore} until ${new Date(Number(before.failoverUntil) * 1000).toISOString()}: no new account; using the account at slot ${held.slot}, which both keystores hold`,
    );
    account = { accountId: held.leaf.accountId, slot: held.slot };
  }
  const onAccount = await client.deposit(
    token,
    amount / 4n,
    await client.nextAddress(await client.sync(), account.accountId),
  );
  step("deposit to the account", onAccount);
  const a = await leafIndexOf(only(onAccount));
  await spend(a);
  step(
    "withdraw from the account",
    await client.withdraw(a, amount / 8n, recipient),
    amount / 8n,
  );

  log("6. wipe, then restore from the seed alone (no PSS, no saved state)");
  const fresh = await reopen();
  const state: ClientState = await fresh.sync();
  for (const [leaf, m] of minted) {
    const note = state.restored.notes.find((n) => n.leaf === leaf);
    if (
      note === undefined ||
      note.note.value !== m.value ||
      note.note.assetId !== m.assetId
    )
      throw new ClientError(
        "RESTORE_MISMATCH",
        `the restore lacks the note 0x${leaf.toString(16)} of value ${m.value} the session minted`,
        { leaf: leaf.toString() },
      );
    const wantSpent = spent.has(leaf);
    if ((note.spentIn !== null) !== wantSpent)
      throw new ClientError(
        "RESTORE_MISMATCH",
        `the restore reads note ${note.leafIndex} as ${note.spentIn === null ? "unspent" : "spent"}; the session ${wantSpent ? "spent" : "kept"} it`,
        { leafIndex: note.leafIndex.toString() },
      );
  }
  checks.push(
    `restore holds all ${minted.size} notes the session minted, ${spent.size} of them spent`,
  );
  const restoredAccount = state.restored.keystoreAccounts.find(
    (k) =>
      k.leaf.accountId === account.accountId &&
      k.heldIn === state.spendKeystore,
  );
  if (restoredAccount === undefined)
    throw new ClientError(
      "RESTORE_MISMATCH",
      `the restore lacks the keystore account registered at slot ${account.slot}`,
      { slot: account.slot.toString() },
    );
  checks.push(
    `restore holds the account at slot ${account.slot} in ${state.spendKeystore}`,
  );
  if (state.restored.heldApart.length > 0)
    throw new ClientError(
      "RESTORE_MISMATCH",
      `the restore holds ${state.restored.heldApart.length} rows apart`,
    );
  const keep = HowlClient.unspent(state).find(
    (n) => n.holder.kind === "key" && n.note.value >= 2n,
  );
  if (keep === undefined)
    throw new ClientError(
      "RESTORE_MISMATCH",
      "the restore holds no unspent key-owned note to spend",
    );
  step(
    "split a restored note",
    await fresh.split(keep.leafIndex, keep.note.value / 2n),
  );
  checks.push(`spent restored note ${keep.leafIndex} from the fresh client`);

  const last = await fresh.sync();
  return {
    chainId: last.history.chainId.toString(),
    pool: last.history.pool,
    sender: client.sender,
    spendKeystore: last.spendKeystore,
    steps,
    checks,
    restored: {
      notes: last.restored.notes.length,
      unspent: HowlClient.unspent(last).length,
      keystoreAccounts: last.restored.keystoreAccounts.map((k) => ({
        keystore: k.keystore,
        heldIn: k.heldIn,
        slot: k.slot.toString(),
      })),
    },
  };
}
