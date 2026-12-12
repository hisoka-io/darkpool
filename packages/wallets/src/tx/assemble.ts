/**
 * Spend assembly: the witness of each note circuit, its sender record and its bound context, built from the wallet's
 * keys, the notes it owns and the chain's current words. Every check the circuit makes on the wallet's side (owner
 * against the address, path against the root, keystore account id, path and live key, distinct CEKs) runs here first,
 * so a wallet never proves an action the pool would refuse for a reason it could have seen. The witness shapes are the
 * prover's inputs (`@hisoka/prover` `proveDeposit` .. `proveJoin`).
 */
import { Fr } from "@aztec/foundation/fields";
import { getAddress, ZeroAddress } from "ethers";
import {
  assertDelegable,
  BoundParamsError,
  boundParamsHash,
  timeWord,
  withdrawActionParams,
} from "../note/bound.js";
import { type AffinePoint, FR_MODULUS, pointFromX } from "../note/grumpkin.js";
import {
  joinMessage,
  splitMessage,
  transferMessage,
  withdrawMessage,
} from "../note/message.js";
import {
  accountOwner,
  addressHandle,
  authorityWord,
  keyOwner,
  type Note,
  packParents,
} from "../note/note.js";
import { dataHash, type SenderRecord } from "../note/record.js";
import { KS_DEPTH } from "../keystore/constants.js";
import {
  accountId,
  keyCommit,
  type KeystoreLeaf,
  leafHash,
} from "../keystore/leaf.js";
import { rootFromPath } from "../keystore/tree.js";
import {
  keystoreContext,
  type KeystoreSyncPoint,
  signingKeyAt,
} from "../keystore/wallet.js";
import {
  type AddressIndex,
  addressAuthority,
  addressGenerationKey,
  addressNullifierScalar,
  deriveAddress,
  incomingViewingKey,
  type IssuedAddress,
  KeyTreeError,
  type SpendingKey,
} from "../keys/account.js";
import {
  AddressDecodeError,
  addressOwnerTag,
  assertPayable,
  type PaymentAddress,
} from "../keys/address.js";
import { mulBaseModOrder } from "../keys/curve.js";
import {
  assertDistinctCeks,
  type PaymentAttemptLog,
} from "../keys/ephemeral.js";
import { writeSenderRecord } from "../keys/sent.js";
import { foldPath } from "../state/noteTree.js";
import type { ComplianceKeyRing } from "../state/complianceKeys.js";
import type { DepositReservation } from "../state/depositLanes.js";
import {
  depositOutput,
  type MintedOutput,
  type MintedPayment,
  type NoteHolder,
  type OwnedNote,
  ownedIndex,
  ownedNullifier,
  paymentOutputOf,
  selfOutputOf,
} from "./outputs.js";

/** DarkPool's verifier slots (evm-contracts CircuitIds.sol); each is a word of the bound hash. */
export const CIRCUIT_ID = {
  deposit: 0n,
  withdraw: 1n,
  transfer: 2n,
  join: 3n,
  split: 4n,
} as const;

/** The pool's note tree depth (Noir `TREE_DEPTH`): every input path has this many siblings. */
export const NOTE_PATH_DEPTH = 32;

const U128_MAX = (1n << 128n) - 1n;

export class AssemblyError extends Error {
  constructor(circuit: keyof typeof CIRCUIT_ID, message: string) {
    super(`${circuit} assembly: ${message}`);
    this.name = "AssemblyError";
  }
}

/** The pool and chain an action is bound to, and who may submit it until when (expiry 0: until the note is spent). */
export interface PoolBinding {
  readonly chainId: bigint;
  readonly pool: string;
  readonly submitter: string;
  readonly expiry: bigint;
}

/** The context an action lands with: the bound words the pool rebuilds the hash from. */
export interface BoundContextWords {
  readonly submitter: string;
  readonly expiry: bigint;
  readonly record: SenderRecord;
}

/**
 * The chain's words a spend proves against: the checkpointed note root and its stamp time `root_time`, the keystore
 * root the wallet last synced with the latest block time it saw that root current, the hook root, the current
 * compliance key every output is minted under, and the pool's key history that names each input's `C_mint`. The
 * assembly picks `ks_root` and `now` from the sync point by one rule that reads no owner kind (`keystoreContext`:
 * the synced root, and the time it was current rounded down to the hour grid), so a spend's time word shows only how
 * long its proof waited and never a time near a keystore account's public eta.
 */
export interface SpendChainView {
  readonly root: bigint;
  readonly rootTime: bigint;
  readonly keystore: KeystoreSyncPoint;
  readonly hookRoot: bigint;
  readonly compliance: AffinePoint;
  readonly ring: ComplianceKeyRing;
  /** Siblings of `leafIndex` in the tree whose root is `root`. */
  path(leafIndex: bigint): readonly bigint[];
}

/**
 * A keystore account as the wallet holds it: the keystore deployment it registered on and its registration number
 * there (its `acc_secret` derives from both), its slot, its current leaf and that leaf's path under the view's synced
 * keystore root. The registration deployment stays the same when the pool moves its spends to a standby or successor
 * keystore seeded with the same leaves; only the root and path come from the keystore the pool reads.
 */
export interface HeldKeystoreAccount {
  readonly registeredAt: string;
  readonly n: bigint;
  readonly slot: bigint;
  readonly leaf: KeystoreLeaf;
  readonly path: readonly bigint[];
}

export interface KeystoreView {
  account(accountId: bigint): HeldKeystoreAccount;
}

/** The keystore half of a spend witness. A key owner passes `KEY_OWNER_KEYSTORE`. */
export interface SpendKeystoreWitness {
  readonly isAccount: boolean;
  readonly slot: bigint;
  readonly accSecret: bigint;
  /** Blind of the input's handle. */
  readonly blind: bigint;
  readonly leaf: KeystoreLeaf;
  readonly path: readonly bigint[];
}

/** The words every spend statement opens with, in statement order. */
export interface SpendContextWitness {
  readonly boundParamsHash: bigint;
  readonly timeWord: bigint;
  readonly ksRoot: bigint;
  readonly hookRoot: bigint;
  readonly compliancePk: AffinePoint;
}

/** The spender: authority key, the input address's nullifier scalar and owner tag, the keystore witness and the
 *  signature. */
export interface SpenderWitness {
  readonly ak: AffinePoint;
  readonly nk: bigint;
  /** The input owner's third word: `R_d` for a key owner, `W_d` for an account owner. */
  readonly ownerTag: bigint;
  readonly keystore: SpendKeystoreWitness;
  /** The compliance key every input was minted under. */
  readonly cMint: AffinePoint;
  readonly signature: { readonly r: AffinePoint; readonly z: bigint };
}

export interface InputWitness {
  readonly note: Note;
  readonly index: bigint;
  readonly path: readonly bigint[];
}

export interface SelfOutputWitness {
  readonly note: Note;
  readonly eph: bigint;
  /** Handle blind of an account-owned output; ignored for a key owner. */
  readonly blind: bigint;
}

export interface PaymentOutputWitness {
  readonly note: Note;
  readonly eph: bigint;
  readonly payeeIsAccount: boolean;
  readonly payeeAk: AffinePoint;
  readonly payeeHandle: bigint;
  readonly payeeNkX: bigint;
  /** `R_d` (key address) or `W_d` (account address), read from the payee's address. */
  readonly payeeOwnerTag: bigint;
  readonly payeeView: AffinePoint;
  readonly memo: readonly [bigint, bigint];
}

export interface DepositWitness {
  readonly boundParamsHash: bigint;
  readonly compliancePk: AffinePoint;
  readonly note: Note;
  readonly isAccount: boolean;
  /** Read only for a key address. */
  readonly ak: AffinePoint;
  /** Read only for an account address. */
  readonly handle: bigint;
  readonly nkPub: AffinePoint;
  /** The address owner's third word: `R_d` for a key address, `W_d` for an account address. */
  readonly ownerTag: bigint;
  readonly eph: bigint;
}

export interface WithdrawWitness {
  readonly context: SpendContextWitness;
  readonly recipient: bigint;
  readonly withdrawValue: bigint;
  readonly spender: SpenderWitness;
  readonly input: InputWitness;
  readonly change: SelfOutputWitness;
}

export interface TransferWitness {
  readonly context: SpendContextWitness;
  readonly spender: SpenderWitness;
  readonly input: InputWitness;
  readonly payment: PaymentOutputWitness;
  readonly change: SelfOutputWitness;
}

export interface SplitWitness {
  readonly context: SpendContextWitness;
  readonly spender: SpenderWitness;
  readonly input: InputWitness;
  readonly outputs: readonly [SelfOutputWitness, SelfOutputWitness];
}

export interface JoinWitness {
  readonly context: SpendContextWitness;
  readonly spender: SpenderWitness;
  /** Strictly index-ordered: `inputs[0].index < inputs[1].index`. */
  readonly inputs: readonly [InputWitness, InputWitness];
  /** Handle blind of the second input (an account owner may hold the two under different handles). */
  readonly blindB: bigint;
  readonly output: SelfOutputWitness;
}

/** A self output the action mints, with the holder the wallet records for it once it lands. */
export interface AssembledSelfOutput {
  readonly output: MintedOutput;
  readonly holder: NoteHolder;
}

/** What one assembled action gives its caller: the witness to prove, the context to land it with, the nullifiers it
 *  spends and the rows it mints in statement order. */
export interface Assembled<W> {
  readonly witness: W;
  readonly context: BoundContextWords;
  readonly boundParamsHash: bigint;
  readonly nullifiers: readonly bigint[];
}

const ZERO_KEYSTORE_PATH: readonly bigint[] = Array.from(
  { length: KS_DEPTH },
  () => 0n,
);

/** A key owner's keystore witness: every word zero, which the circuit skips. */
export const KEY_OWNER_KEYSTORE: SpendKeystoreWitness = {
  isAccount: false,
  slot: 0n,
  accSecret: 0n,
  blind: 0n,
  leaf: {
    accountId: 0n,
    version: 0n,
    spendCommit: 0n,
    recoveryCommit: 0n,
    pendingCommit: 0n,
    pendingEta: 0n,
  },
  path: ZERO_KEYSTORE_PATH,
};

function bound(
  circuit: keyof typeof CIRCUIT_ID,
  at: PoolBinding,
  record: SenderRecord,
  actionParams?: string,
): { hash: bigint; context: BoundContextWords } {
  if (at.expiry < 0n || at.expiry >= 1n << 64n)
    throw new AssemblyError(circuit, `expiry ${at.expiry} must fit uint64`);
  const submitter = getAddress(at.submitter);
  return {
    hash: boundParamsHash({
      chainId: at.chainId,
      pool: getAddress(at.pool),
      circuitId: CIRCUIT_ID[circuit],
      submitter,
      expiry: at.expiry,
      actionParams,
      dataHash: dataHash(record),
    }),
    context: { submitter, expiry: at.expiry, record },
  };
}

/** The `ks_root` and grid `now` of one action, and its time word. */
interface SpendTime {
  readonly ksRoot: bigint;
  readonly now: bigint;
  readonly timeWord: bigint;
}

function spendTime(view: SpendChainView): SpendTime {
  const { ksRoot, now } = keystoreContext(view.keystore);
  return { ksRoot, now, timeWord: timeWord(now, view.rootTime) };
}

function contextWitness(
  view: SpendChainView,
  time: SpendTime,
  boundHash: bigint,
): SpendContextWitness {
  return {
    boundParamsHash: boundHash,
    timeWord: time.timeWord,
    ksRoot: time.ksRoot,
    hookRoot: view.hookRoot,
    compliancePk: view.compliance,
  };
}

function holderBlind(holder: NoteHolder): bigint {
  return holder.kind === "account" ? holder.blind : 0n;
}

function selfWitness(o: AssembledSelfOutput): SelfOutputWitness {
  return {
    note: o.output.note,
    eph: o.output.eph,
    blind: holderBlind(o.holder),
  };
}

async function inputWitness(
  circuit: keyof typeof CIRCUIT_ID,
  view: SpendChainView,
  owned: OwnedNote,
): Promise<InputWitness> {
  const path = view.path(owned.leafIndex);
  if (path.length !== NOTE_PATH_DEPTH)
    throw new AssemblyError(
      circuit,
      `the path of leaf ${owned.leafIndex} has ${path.length} siblings, want ${NOTE_PATH_DEPTH}`,
    );
  const folded = await foldPath(
    new Fr(owned.leaf),
    owned.leafIndex,
    path.map((s) => new Fr(s)),
  );
  if (folded.toBigInt() !== view.root)
    throw new AssemblyError(
      circuit,
      `leaf ${owned.leafIndex} does not fold to the proven root 0x${view.root.toString(16)}: resync the note tree`,
    );
  return { note: owned.note, index: owned.leafIndex, path };
}

/**
 * The keystore account `id` as this spending key holds it: the slot the view places it at holds `id`, and the
 * `acc_secret` the seed derives for its registration deployment and number opens it (`H(slot, acc_secret) == id`).
 */
async function openHeldAccount(
  circuit: keyof typeof CIRCUIT_ID,
  spending: SpendingKey,
  keystore: KeystoreView,
  id: bigint,
  chainId: bigint,
): Promise<{ held: HeldKeystoreAccount; accSecret: bigint }> {
  const held = keystore.account(id);
  if (held.leaf.accountId !== id)
    throw new AssemblyError(
      circuit,
      `keystore slot ${held.slot} holds account 0x${held.leaf.accountId.toString(16)}, not 0x${id.toString(16)}`,
    );
  const accSecret = await spending.keystoreSecret(
    chainId,
    held.registeredAt,
    held.n,
  );
  if ((await accountId(held.slot, accSecret)) !== held.leaf.accountId)
    throw new AssemblyError(
      circuit,
      `registration ${held.n} on keystore ${held.registeredAt} at slot ${held.slot} does not open account 0x${held.leaf.accountId.toString(16)}: check the registration deployment and number`,
    );
  return { held, accSecret };
}

/**
 * The spender of `owned`: the nullifier scalar of its address (`nk + rn_d mod q`, below p), the address's `AK_d` for a
 * key owner or the account's live keystore key for an account owner, and the owner both give, checked against the
 * note before anything is signed. For an account owner `acc_secret` derives from the registration deployment and must
 * open the leaf's account id, as the circuit checks. Returns the key that signs and the keystore witness.
 */
async function spenderParts(
  circuit: keyof typeof CIRCUIT_ID,
  spending: SpendingKey,
  owned: OwnedNote,
  time: SpendTime,
  keystore: KeystoreView | null,
  pool: PoolBinding,
): Promise<{
  nk: bigint;
  ownerTag: bigint;
  /** The address whose `AK_d` signs, or undefined for the account's base key. */
  signWith: AddressIndex | undefined;
  ak: AffinePoint;
  keystore: SpendKeystoreWitness;
}> {
  const fvk = spending.fullViewingKey;
  const { chainId } = pool;
  const at = ownedIndex(chainId, owned);
  const nk = await addressNullifierScalar(fvk, at);
  const NK = await mulBaseModOrder(nk, "address nullifier scalar");
  if (NK.x !== owned.nkX)
    throw new AssemblyError(
      circuit,
      `address ${owned.d} gives NK_d.x 0x${NK.x.toString(16)}, the note carries 0x${owned.nkX.toString(16)}`,
    );
  const recovery = (await spending.recoveryKey(pool.pool, at)).word;
  if (owned.holder.kind === "key") {
    const ak = await addressAuthority(fvk, at);
    if ((await keyOwner(ak, NK.x, recovery)) !== owned.note.owner)
      throw new AssemblyError(
        circuit,
        `leaf ${owned.leafIndex} is not owned by the key form of address ${owned.d} under this wallet's recovery word`,
      );
    return {
      nk,
      ownerTag: recovery,
      signWith: at,
      ak,
      keystore: KEY_OWNER_KEYSTORE,
    };
  }
  if (keystore === null)
    throw new AssemblyError(
      circuit,
      `leaf ${owned.leafIndex} is held by keystore account 0x${owned.holder.accountId.toString(16)}; pass the keystore view`,
    );
  const ownerTag = await authorityWord(
    await addressAuthority(fvk, at),
    recovery,
  );
  if (ownerTag !== owned.holder.ownerTag)
    throw new AssemblyError(
      circuit,
      `leaf ${owned.leafIndex} is recorded under another owner tag than address ${owned.d} of account 0x${owned.holder.accountId.toString(16)} gives`,
    );
  const owner = await accountOwner(
    await addressHandle(owned.holder.accountId, owned.holder.blind),
    NK.x,
    ownerTag,
  );
  if (owner !== owned.note.owner)
    throw new AssemblyError(
      circuit,
      `leaf ${owned.leafIndex} is not owned by account 0x${owned.holder.accountId.toString(16)} under its blind`,
    );
  const { held, accSecret } = await openHeldAccount(
    circuit,
    spending,
    keystore,
    owned.holder.accountId,
    chainId,
  );
  if (held.path.length !== KS_DEPTH)
    throw new AssemblyError(
      circuit,
      `keystore path has ${held.path.length} siblings, want ${KS_DEPTH}`,
    );
  const ksRoot = await rootFromPath(
    await leafHash(held.leaf),
    held.slot,
    held.path,
  );
  if (ksRoot !== time.ksRoot)
    throw new AssemblyError(
      circuit,
      `keystore leaf of slot ${held.slot} does not fold to ks_root 0x${time.ksRoot.toString(16)}: resync the keystore`,
    );
  const live =
    signingKeyAt(held.leaf, time.now) === "scheduled"
      ? held.leaf.pendingCommit
      : held.leaf.spendCommit;
  if ((await keyCommit(held.leaf.accountId, fvk.AK)) !== live)
    throw new AssemblyError(
      circuit,
      `the account's live keystore key at ${time.now} is not this wallet's spending key`,
    );
  return {
    nk,
    ownerTag,
    signWith: undefined,
    ak: fvk.AK,
    keystore: {
      isAccount: true,
      slot: held.slot,
      accSecret,
      blind: owned.holder.blind,
      leaf: held.leaf,
      path: held.path,
    },
  };
}

async function spenderWitness(
  spending: SpendingKey,
  parts: Awaited<ReturnType<typeof spenderParts>>,
  cMint: AffinePoint,
  message: bigint,
): Promise<SpenderWitness> {
  const sig = await spending.sign(
    message,
    parts.signWith === undefined ? {} : { at: parts.signWith },
  );
  if (sig.AK.x !== parts.ak.x || sig.AK.y !== parts.ak.y)
    throw new KeyTreeError(
      "the signer's key is not the key the owner was checked against",
    );
  return {
    ak: sig.AK,
    nk: parts.nk,
    ownerTag: parts.ownerTag,
    keystore: parts.keystore,
    cMint,
    signature: { r: sig.R, z: sig.z },
  };
}

function amount(
  circuit: keyof typeof CIRCUIT_ID,
  role: string,
  v: bigint,
): bigint {
  if (v < 0n || v > U128_MAX)
    throw new AssemblyError(circuit, `${role} ${v} does not fit u128`);
  return v;
}

/**
 * A deposit of `value` to the wallet's own address `to`, under a counter its device's deposit lane reserved
 * (`DepositLane.reserve`), so the deposit sits where a seed-only restore looks. `to` is re-derived from this spending
 * key first: a deposit to an address the key did not issue (another account of the seed, or a stranger's) would mint
 * a self note no restore of either side finds. An account address's account must be one this key holds (`keystore`
 * places it and the seed's `acc_secret` opens it): an account id is public, and a note under a foreign or stale
 * account would need that account's `acc_secret` to spend and no restore of this seed would derive its address.
 */
export async function assembleDeposit(args: {
  spending: SpendingKey;
  at: PoolBinding;
  compliance: AffinePoint;
  to: IssuedAddress;
  keystore: KeystoreView | null;
  reservation: DepositReservation;
  assetId: bigint;
  value: bigint;
}): Promise<Assembled<DepositWitness> & { output: AssembledSelfOutput }> {
  const fvk = args.spending.fullViewingKey;
  if (args.reservation.kind !== "deposit")
    throw new AssemblyError(
      "deposit",
      `a deposit takes a deposit lane's counter, not a ${args.reservation.kind} lane's (lane ${args.reservation.lane}, counter ${args.reservation.counter})`,
    );
  if (args.value === 0n)
    throw new AssemblyError("deposit", "a deposit value must be non-zero");
  amount("deposit", "value", args.value);
  const ours = await deriveAddress(
    addressGenerationKey(await incomingViewingKey(fvk)),
    args.spending.recovery(args.at.pool),
    args.at.chainId,
    args.to.d,
    args.to.account ?? undefined,
  );
  const same = (x: PaymentAddress, y: PaymentAddress) =>
    x.chainId === y.chainId &&
    x.authority.x === y.authority.x &&
    x.authority.y === y.authority.y &&
    x.nkX === y.nkX &&
    x.viewX === y.viewX &&
    x.handle === y.handle &&
    x.recovery === y.recovery;
  if (!same(ours.address, args.to.address))
    throw new AssemblyError(
      "deposit",
      `address ${args.to.d} on chain ${args.at.chainId} was not issued by this spending key; deposit only to the wallet's own addresses`,
    );
  if (ours.account !== null) {
    if (args.keystore === null)
      throw new AssemblyError(
        "deposit",
        `address ${args.to.d} belongs to keystore account 0x${ours.account.accountId.toString(16)}; pass the keystore view that holds it`,
      );
    await openHeldAccount(
      "deposit",
      args.spending,
      args.keystore,
      ours.account.accountId,
      args.at.chainId,
    );
  }
  const output = await depositOutput(
    fvk,
    args.reservation.lane,
    args.reservation.counter,
    ours,
    args.compliance,
    { assetId: args.assetId, value: args.value },
  );
  const record = await writeSenderRecord(
    fvk,
    { kind: "deposit", leaf: output.output.leaf },
    null,
  );
  const b = bound("deposit", args.at, record);
  return {
    witness: {
      boundParamsHash: b.hash,
      compliancePk: args.compliance,
      note: output.output.note,
      isAccount: ours.address.handle !== null,
      ak: ours.address.authority,
      handle: ours.address.handle ?? 0n,
      nkPub: await pointFromX(ours.address.nkX),
      ownerTag: ours.ownerTag,
      eph: output.output.eph,
    },
    context: b.context,
    boundParamsHash: b.hash,
    nullifiers: [],
    output,
  };
}

interface SpendArgs {
  spending: SpendingKey;
  at: PoolBinding;
  view: SpendChainView;
  keystore: KeystoreView | null;
}

/** Withdraws `value` of `input` to `recipient` and keeps the rest as change at position 0. */
export async function assembleWithdraw(
  args: SpendArgs & {
    input: OwnedNote;
    value: bigint;
    recipient: string;
    intentHash: string;
  },
): Promise<Assembled<WithdrawWitness> & { change: AssembledSelfOutput }> {
  const circuit = "withdraw";
  const { spending, view, input } = args;
  const fvk = spending.fullViewingKey;
  amount(circuit, "withdraw value", args.value);
  if (args.value > input.note.value)
    throw new AssemblyError(
      circuit,
      `withdraw value ${args.value} exceeds the note's ${input.note.value}`,
    );
  const recipient = getAddress(args.recipient);
  if (recipient === ZeroAddress)
    throw new AssemblyError(circuit, "the recipient must be non-zero");
  const cMint = view.ring.byX(input.note.cMintX);
  const time = spendTime(view);
  const parts = await spenderParts(
    circuit,
    spending,
    input,
    time,
    args.keystore,
    args.at,
  );
  const inWitness = await inputWitness(circuit, view, input);
  const nf = await ownedNullifier(fvk, args.at.chainId, input, cMint);
  const change = await selfOutputOf(
    fvk,
    nf,
    0n,
    input,
    view.compliance,
    packParents(input.leafIndex, 0n),
    { assetId: input.note.assetId, value: input.note.value - args.value },
  );
  const record = await writeSenderRecord(
    fvk,
    { kind: "spend", firstNullifier: nf, firstOutputLeaf: change.output.leaf },
    null,
  );
  const b = bound(
    circuit,
    args.at,
    record,
    withdrawActionParams(recipient, args.intentHash),
  );
  const message = await withdrawMessage(
    nf,
    change.output.leaf,
    args.value,
    input.note.assetId,
    b.hash,
  );
  return {
    witness: {
      context: contextWitness(view, time, b.hash),
      recipient: BigInt(recipient),
      withdrawValue: args.value,
      spender: await spenderWitness(spending, parts, cMint, message),
      input: inWitness,
      change: selfWitness(change),
    },
    context: b.context,
    boundParamsHash: b.hash,
    nullifiers: [nf],
    change,
  };
}

/** Pays `value` of `input` to `payee` (position 0) with `memo` and keeps the rest as change (position 1). */
export async function assembleTransfer(
  args: SpendArgs & {
    input: OwnedNote;
    payee: PaymentAddress;
    value: bigint;
    memo: [bigint, bigint];
    attempts: PaymentAttemptLog;
  },
): Promise<
  Assembled<TransferWitness> & {
    payment: MintedPayment;
    change: AssembledSelfOutput;
  }
> {
  const circuit = "transfer";
  const { spending, view, input, payee } = args;
  const fvk = spending.fullViewingKey;
  if (args.value === 0n || args.value > input.note.value)
    throw new AssemblyError(
      circuit,
      `payment value ${args.value} must be in [1, ${input.note.value}]`,
    );
  const time = spendTime(view);
  try {
    assertPayable(payee, args.at.chainId, args.at.pool, time.now);
  } catch (err) {
    if (err instanceof AddressDecodeError)
      throw new AssemblyError(
        circuit,
        `payee refused (${err.reason}): ${err.message}`,
      );
    throw err;
  }
  if (
    payee.expiry !== null &&
    (args.at.expiry === 0n || args.at.expiry > payee.expiry)
  )
    throw new AssemblyError(
      circuit,
      `the payee address expires at ${payee.expiry}; bind the action to an expiry at or before it (got ${args.at.expiry})`,
    );
  for (const m of args.memo)
    if (m < 0n || m >= FR_MODULUS)
      throw new AssemblyError(circuit, "memo words must be field elements");
  const cMint = view.ring.byX(input.note.cMintX);
  const parts = await spenderParts(
    circuit,
    spending,
    input,
    time,
    args.keystore,
    args.at,
  );
  const inWitness = await inputWitness(circuit, view, input);
  const nf = await ownedNullifier(fvk, args.at.chainId, input, cMint);
  await args.attempts.record({
    firstNullifier: nf,
    firstInputLeaf: input.leafIndex,
    output: 0n,
    payeeViewX: payee.viewX,
    memo: args.memo,
  });
  const payment = await paymentOutputOf(
    fvk,
    nf,
    0n,
    payee,
    view.compliance,
    { assetId: input.note.assetId, value: args.value },
    args.memo,
  );
  const change = await selfOutputOf(
    fvk,
    nf,
    1n,
    input,
    view.compliance,
    packParents(input.leafIndex, 0n),
    { assetId: input.note.assetId, value: input.note.value - args.value },
  );
  assertDistinctCeks([payment.eph, change.output.eph]);
  const record = await writeSenderRecord(
    fvk,
    { kind: "spend", firstNullifier: nf, firstOutputLeaf: payment.leaf },
    { leaf: payment.leaf, payeeViewX: payee.viewX },
  );
  const b = bound(circuit, args.at, record);
  const message = await transferMessage(
    nf,
    payment.leaf,
    payee.viewX,
    args.memo,
    change.output.leaf,
    b.hash,
  );
  return {
    witness: {
      context: contextWitness(view, time, b.hash),
      spender: await spenderWitness(spending, parts, cMint, message),
      input: inWitness,
      payment: {
        note: payment.note,
        eph: payment.eph,
        payeeIsAccount: payee.handle !== null,
        payeeAk: payee.authority,
        payeeHandle: payee.handle ?? 0n,
        payeeNkX: payee.nkX,
        payeeOwnerTag: await addressOwnerTag(payee),
        payeeView: await pointFromX(payee.viewX),
        memo: args.memo,
      },
      change: selfWitness(change),
    },
    context: b.context,
    boundParamsHash: b.hash,
    nullifiers: [nf],
    payment,
    change,
  };
}

/** Splits `input` into `first` (position 0) and the rest (position 1), both the spender's own. */
export async function assembleSplit(
  args: SpendArgs & { input: OwnedNote; first: bigint },
): Promise<
  Assembled<SplitWitness> & {
    outputs: readonly [AssembledSelfOutput, AssembledSelfOutput];
  }
> {
  const circuit = "split";
  const { spending, view, input } = args;
  const fvk = spending.fullViewingKey;
  if (args.first < 0n || args.first > input.note.value)
    throw new AssemblyError(
      circuit,
      `first output ${args.first} must be in [0, ${input.note.value}]`,
    );
  const cMint = view.ring.byX(input.note.cMintX);
  const time = spendTime(view);
  const parts = await spenderParts(
    circuit,
    spending,
    input,
    time,
    args.keystore,
    args.at,
  );
  const inWitness = await inputWitness(circuit, view, input);
  const nf = await ownedNullifier(fvk, args.at.chainId, input, cMint);
  const parents = packParents(input.leafIndex, 0n);
  const assetId = input.note.assetId;
  const o1 = await selfOutputOf(fvk, nf, 0n, input, view.compliance, parents, {
    assetId,
    value: args.first,
  });
  const o2 = await selfOutputOf(fvk, nf, 1n, input, view.compliance, parents, {
    assetId,
    value: input.note.value - args.first,
  });
  assertDistinctCeks([o1.output.eph, o2.output.eph]);
  const record = await writeSenderRecord(
    fvk,
    { kind: "spend", firstNullifier: nf, firstOutputLeaf: o1.output.leaf },
    null,
  );
  const b = bound(circuit, args.at, record);
  const message = await splitMessage(
    nf,
    o1.output.leaf,
    o2.output.leaf,
    b.hash,
  );
  return {
    witness: {
      context: contextWitness(view, time, b.hash),
      spender: await spenderWitness(spending, parts, cMint, message),
      input: inWitness,
      outputs: [selfWitness(o1), selfWitness(o2)],
    },
    context: b.context,
    boundParamsHash: b.hash,
    nullifiers: [nf],
    outputs: [o1, o2],
  };
}

/**
 * Joins two notes of one address under one compliance key into one (the join circuit takes both under one `nk`,
 * one owner kind and one `C_mint`); the lower leaf index is input a, as the circuit requires.
 */
export async function assembleJoin(
  args: SpendArgs & { inputs: readonly [OwnedNote, OwnedNote] },
): Promise<Assembled<JoinWitness> & { output: AssembledSelfOutput }> {
  const circuit = "join";
  const { spending, view } = args;
  const fvk = spending.fullViewingKey;
  const [x, y] = args.inputs;
  const [a, b] = x.leafIndex < y.leafIndex ? [x, y] : [y, x];
  if (a.leafIndex === b.leafIndex)
    throw new AssemblyError(circuit, "the two inputs are one note");
  if (a.d !== b.d || a.nkX !== b.nkX)
    throw new AssemblyError(
      circuit,
      `inputs sit at addresses ${a.d} and ${b.d}; a join spends two notes of one address`,
    );
  if (a.note.cMintX !== b.note.cMintX)
    throw new AssemblyError(
      circuit,
      "the inputs were minted under two compliance keys; split or self-transfer the older one first",
    );
  if (a.note.assetId !== b.note.assetId)
    throw new AssemblyError(circuit, "the inputs hold two assets");
  if (
    a.holder.kind !== b.holder.kind ||
    (a.holder.kind === "account" &&
      b.holder.kind === "account" &&
      a.holder.accountId !== b.holder.accountId)
  )
    throw new AssemblyError(
      circuit,
      "the inputs have two holders; a join spends under one key or one account",
    );
  const sum = amount(circuit, "joined value", a.note.value + b.note.value);
  const cMint = view.ring.byX(a.note.cMintX);
  const time = spendTime(view);
  const parts = await spenderParts(
    circuit,
    spending,
    a,
    time,
    args.keystore,
    args.at,
  );
  await spenderParts(circuit, spending, b, time, args.keystore, args.at);
  const inA = await inputWitness(circuit, view, a);
  const inB = await inputWitness(circuit, view, b);
  const nfA = await ownedNullifier(fvk, args.at.chainId, a, cMint);
  const nfB = await ownedNullifier(fvk, args.at.chainId, b, cMint);
  const output = await selfOutputOf(
    fvk,
    nfA,
    0n,
    a,
    view.compliance,
    packParents(a.leafIndex, b.leafIndex),
    { assetId: a.note.assetId, value: sum },
  );
  const record = await writeSenderRecord(
    fvk,
    { kind: "spend", firstNullifier: nfA, firstOutputLeaf: output.output.leaf },
    null,
  );
  const bd = bound(circuit, args.at, record);
  const message = await joinMessage(nfA, nfB, output.output.leaf, bd.hash);
  return {
    witness: {
      context: contextWitness(view, time, bd.hash),
      spender: await spenderWitness(spending, parts, cMint, message),
      inputs: [inA, inB],
      blindB: holderBlind(b.holder),
      output: selfWitness(output),
    },
    context: bd.context,
    boundParamsHash: bd.hash,
    nullifiers: [nfA, nfB],
    output,
  };
}

export class DelegationError extends Error {
  constructor(message: string) {
    super(`delegated proving: ${message}`);
    this.name = "DelegationError";
  }
}

/**
 * The check before a witness leaves the wallet for a prover it does not run (a remote prover, a hardware wallet's
 * host). Every spend witness gives that prover the input address's nullifier scalar `w_d` (with `dk`, which the
 * incoming viewing and address generation keys hold, `w_d` yields the account's `nk`) and the handle and self-output
 * blinds; an account-held input also gives it `acc_secret`, which with the account's live keystore key spends every
 * note of that account, so a stolen spend key or a hostile recovery that goes live no longer waits out the 48 h
 * window against that prover. The action must carry a non-zero expiry within `maxLifetime` of `now`, and an
 * account-held witness leaves only when the caller passes `revealAccountSecret: true`.
 */
export function assertWitnessDelegable(
  assembled: Assembled<
    | DepositWitness
    | WithdrawWitness
    | TransferWitness
    | SplitWitness
    | JoinWitness
  >,
  now: bigint,
  maxLifetime: bigint,
  consent: { readonly revealAccountSecret?: boolean } = {},
): void {
  try {
    assertDelegable({ expiry: assembled.context.expiry }, now, maxLifetime);
  } catch (err) {
    if (err instanceof BoundParamsError) throw new DelegationError(err.message);
    throw err;
  }
  const w = assembled.witness;
  if (
    "spender" in w &&
    w.spender.keystore.isAccount &&
    consent.revealAccountSecret !== true
  )
    throw new DelegationError(
      `the witness spends a note of keystore account 0x${w.spender.keystore.leaf.accountId.toString(16)} and carries its acc_secret; prove it on the wallet's own device, or pass revealAccountSecret to accept that the prover can spend the account's notes with its live key`,
    );
}
