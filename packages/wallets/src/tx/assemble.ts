/**
 * Spend assembly: the witness of each note circuit, its sender record and its bound context, built from the wallet's
 * keys, the notes it owns and the chain's current words. Every check the circuit makes on the wallet's side (owner
 * against the address, path against the root, keystore account id, path and live key, distinct CEKs) runs here first,
 * so a wallet never proves an action the pool would refuse for a reason it could have seen. The witness shapes are the
 * prover's inputs (`@hisoka/prover` `proveDeposit` .. `proveJoin`).
 */
import { Fr } from "../crypto/fields.js";
import { getAddress, keccak256, ZeroAddress } from "ethers";
import {
  assertDelegable,
  BoundParamsError,
  boundParamsHash,
  completionActionParams,
  type CoreBound,
  feeActionParams,
  feeIntentHash,
  postingActionParams,
  swapActionParams,
  timeWord,
  withdrawActionParams,
} from "../note/bound.js";
import { type AffinePoint, FR_MODULUS, pointFromX } from "../note/jubjub.js";
import {
  joinMessage,
  splitMessage,
  swapLeg,
  swapSideMessage,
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
  issuedAddressWithTag,
  type IssuedWindow,
  KeyTreeError,
  newSwapSalt,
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
import { MAX_COMPLETION_CORES } from "../state/history.js";
import {
  assertSwapOrder,
  type SettleSide,
  settleSide,
  type SwapOrder,
  SwapOrderError,
} from "./settle.js";
import {
  adaptorPostingOutput,
  depositOutput,
  type MintedPartial,
  payeePostingOutput,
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
  posting: 5n,
} as const;

/** The pool circuits and one side of a Kage swap (whose settle id the settlement context names). */
export type AssemblyCircuit = keyof typeof CIRCUIT_ID | "swap";

/** The pool's note tree depth (`LeanRoot(32)` in the circuits): every input path has this many siblings. */
export const NOTE_PATH_DEPTH = 32;

const U128_MAX = (1n << 128n) - 1n;

export class AssemblyError extends Error {
  constructor(circuit: AssemblyCircuit, message: string) {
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

/** A keystore registration's witness. It carries `acc_secret`, half of the spend authority over the account. */
export interface RegistrationWitness {
  readonly slot: bigint;
  /** Siblings of the empty slot under the keystore root the registration replaces. */
  readonly path: readonly bigint[];
  readonly accSecret: bigint;
  readonly spendKey: AffinePoint;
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
  circuit: AssemblyCircuit,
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
  circuit: AssemblyCircuit,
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
 * The spender of `owned`: the nullifier scalar of its address (`nk + rn_d mod q`), the address's `AK_d` for a
 * key owner or the account's live keystore key for an account owner, and the owner both give, checked against the
 * note before anything is signed. For an account owner `acc_secret` derives from the registration deployment and must
 * open the leaf's account id, as the circuit checks. Returns the key that signs and the keystore witness.
 */
async function spenderParts(
  circuit: AssemblyCircuit,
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
  const at = ownedIndex(pool, owned);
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
    pool.chainId,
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

function amount(circuit: AssemblyCircuit, role: string, v: bigint): bigint {
  if (v < 0n || v > U128_MAX)
    throw new AssemblyError(circuit, `${role} ${v} does not fit u128`);
  return v;
}

/**
 * `to` re-derived from this spending key, refused unless it is the address the key issues there: a self note minted
 * to an address the key did not issue (another account of the seed, or a stranger's) is a note no restore of either
 * side finds. An account address's account must be one this key holds (`keystore` places it and the seed's
 * `acc_secret` opens it).
 */
async function ownAddress(
  circuit: "deposit" | "posting",
  args: {
    spending: SpendingKey;
    at: PoolBinding;
    to: IssuedAddress;
    keystore: KeystoreView | null;
  },
): Promise<IssuedAddress> {
  const ours = await deriveAddress(
    addressGenerationKey(
      await incomingViewingKey(args.spending.fullViewingKey),
    ),
    args.spending.recovery(args.at.pool),
    args.at.chainId,
    args.to.d,
    args.to.account ?? undefined,
  );
  const same = (x: PaymentAddress, y: PaymentAddress) =>
    x.chainId === y.chainId &&
    getAddress(x.pool) === getAddress(y.pool) &&
    x.authority.x === y.authority.x &&
    x.authority.y === y.authority.y &&
    x.nkX === y.nkX &&
    x.viewX === y.viewX &&
    x.handle === y.handle &&
    x.recovery === y.recovery;
  if (!same(ours.address, args.to.address))
    throw new AssemblyError(
      circuit,
      `address ${args.to.d} on chain ${args.at.chainId}, pool ${args.at.pool}, was not issued by this spending key for that pool; ${circuit === "deposit" ? "deposit" : "post"} only to the wallet's own addresses on the pool the proof names`,
    );
  if (ours.account !== null) {
    if (args.keystore === null)
      throw new AssemblyError(
        circuit,
        `address ${args.to.d} belongs to keystore account 0x${ours.account.accountId.toString(16)}; pass the keystore view that holds it`,
      );
    await openHeldAccount(
      circuit,
      args.spending,
      args.keystore,
      ours.account.accountId,
      args.at.chainId,
    );
  }
  return ours;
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
  const ours = await ownAddress("deposit", args);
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
  return withdrawUnder(args, (recipient) =>
    withdrawActionParams(recipient, args.intentHash),
  );
}

/** The action a relayer fee pays for, and the payment it settles. */
export interface FeePairing {
  /** The paired action's bound_params_hash, as its proof carries it. */
  readonly boundHash: bigint;
  /** The paired action's first input nullifier; a deposit's output leaf; a completed posting's inserted leaf. */
  readonly key: bigint;
  /** The Nox execution id the fee settles. */
  readonly paymentId: string;
  /** Every nullifier the paired action spends, when it spends more than its key: a join's second input, the other
   *  side of a pair settlement, a bundle's bound calls. */
  readonly spends?: readonly bigint[];
}

/**
 * A relayer fee: withdraws `value` of `input` to the payment `adapter` under the fee action, bound to the paired
 * action and the payment id through `feeIntentHash`, and keeps the rest as change at position 0. The pool pays it only
 * right after the paired action in one transaction (`withdrawFee`), so the fee note must be another note than any
 * the paired action spends: one that is the pairing key or among `paired.spends` is refused before anything is
 * signed.
 */
export async function assembleFeeWithdraw(
  args: SpendArgs & {
    input: OwnedNote;
    value: bigint;
    adapter: string;
    paired: FeePairing;
  },
): Promise<
  Assembled<WithdrawWitness> & {
    change: AssembledSelfOutput;
    intentHash: string;
  }
> {
  let intentHash: string;
  try {
    intentHash = feeIntentHash(
      args.paired.boundHash,
      args.paired.key,
      args.paired.paymentId,
    );
  } catch (err) {
    if (err instanceof BoundParamsError)
      throw new AssemblyError("withdraw", err.message);
    throw err;
  }
  const fee = await withdrawUnder(
    { ...args, recipient: args.adapter },
    (adapter) => feeActionParams(adapter, intentHash),
    (feeNullifier) => {
      if (
        feeNullifier === args.paired.key ||
        args.paired.spends?.includes(feeNullifier) === true
      )
        throw new AssemblyError(
          "withdraw",
          "the fee note is a note the paired action spends; pay the fee from another note",
        );
    },
  );
  return { ...fee, intentHash };
}

async function withdrawUnder(
  args: SpendArgs & { input: OwnedNote; value: bigint; recipient: string },
  actionParams: (recipient: string) => string,
  /** Throws when the input's nullifier must not be spent by this withdraw; runs before the sender record and the
   *  signature are made. */
  refuseNullifier?: (nullifier: bigint) => void,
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
  const nf = await ownedNullifier(fvk, args.at, input, cMint);
  const change = await selfOutputOf(
    fvk,
    nf,
    0n,
    input,
    view.compliance,
    packParents(input.leafIndex, 0n),
    { assetId: input.note.assetId, value: input.note.value - args.value },
  );
  refuseNullifier?.(nf);
  const record = await writeSenderRecord(
    fvk,
    { kind: "spend", firstNullifier: nf, firstOutputLeaf: change.output.leaf },
    null,
  );
  const b = bound(circuit, args.at, record, actionParams(recipient));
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
  const nf = await ownedNullifier(fvk, args.at, input, cMint);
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
  const nf = await ownedNullifier(fvk, args.at, input, cMint);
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
  const nfA = await ownedNullifier(fvk, args.at, a, cMint);
  const nfB = await ownedNullifier(fvk, args.at, b, cMint);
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

/** The posting circuit takes a deposit's witness words: the partial note, its owner's keys and its ephemeral. */
export type PostingWitness = DepositWitness;

/** What a public payer escrows under and the payee's posting proves (IDarkPool.PostingTerms). */
export interface PostingTerms {
  readonly core: bigint;
  readonly assetId: bigint;
  readonly minValue: bigint;
  /** Who takes the escrow back once the refund opens; the zero address inside an adaptor spend's completion. */
  readonly refundTo: string;
  readonly expiry: bigint;
}

/** A posting proof to build (`witness`) and land with its context, the partial note it posts and its terms. */
export interface AssembledPosting extends Assembled<PostingWitness> {
  readonly output: { output: MintedPartial; holder: NoteHolder };
  readonly terms: PostingTerms;
}

async function postingOf(
  at: PoolBinding,
  fvk: SpendingKey["fullViewingKey"],
  compliance: AffinePoint,
  to: IssuedAddress,
  posted: { output: MintedPartial; holder: NoteHolder },
  terms: Omit<PostingTerms, "core">,
): Promise<AssembledPosting> {
  const core = posted.output.core;
  const record = await writeSenderRecord(fvk, { kind: "posting", core }, null);
  let params: string;
  try {
    params = postingActionParams(
      core,
      terms.assetId,
      terms.minValue,
      getAddress(terms.refundTo),
      terms.expiry,
    );
  } catch (err) {
    if (err instanceof BoundParamsError)
      throw new AssemblyError("posting", err.message);
    throw err;
  }
  const b = bound("posting", at, record, params);
  return {
    witness: {
      boundParamsHash: b.hash,
      compliancePk: compliance,
      note: posted.output.note,
      isAccount: to.address.handle !== null,
      ak: to.address.authority,
      handle: to.address.handle ?? 0n,
      nkPub: await pointFromX(to.address.nkX),
      ownerTag: to.ownerTag,
      eph: posted.output.eph,
    },
    context: b.context,
    boundParamsHash: b.hash,
    nullifiers: [],
    output: posted,
    terms: { ...terms, core, refundTo: getAddress(terms.refundTo) },
  };
}

/**
 * A payee's posting for a public payer: a partial note to the wallet's own address `to`, under a counter its posting
 * lane reserved (`DepositLane.openPosting`, then `reserve`), proven over the terms the payer escrows under: the asset,
 * the least value the payee accepts, the payer's refund address and the time the posting is due by. The payee hands
 * the payer the terms; the payer escrows (`payPosting`) and anyone lands the posting (`completePosting`). A seed-only
 * restore finds the completed note under the posting lane's ephemeral.
 */
export async function assemblePayeePosting(args: {
  spending: SpendingKey;
  at: PoolBinding;
  compliance: AffinePoint;
  to: IssuedAddress;
  keystore: KeystoreView | null;
  reservation: DepositReservation;
  assetId: bigint;
  minValue: bigint;
  refundTo: string;
  expiry: bigint;
}): Promise<AssembledPosting> {
  if (args.reservation.kind !== "posting")
    throw new AssemblyError(
      "posting",
      `a payee posting takes a posting lane's counter, not a ${args.reservation.kind} lane's (lane ${args.reservation.lane}, counter ${args.reservation.counter})`,
    );
  let refundTo: string;
  try {
    refundTo = getAddress(args.refundTo);
  } catch {
    throw new AssemblyError(
      "posting",
      `the refund address ${args.refundTo} is not an EVM address`,
    );
  }
  if (refundTo === ZeroAddress)
    throw new AssemblyError(
      "posting",
      "a public payer's refund address must be non-zero",
    );
  if (args.expiry === 0n)
    throw new AssemblyError(
      "posting",
      "a public payer's posting needs an expiry, after which the payer's refund opens",
    );
  const ours = await ownAddress("posting", args);
  const posted = await payeePostingOutput(
    args.spending.fullViewingKey,
    args.reservation,
    ours,
    args.compliance,
  );
  return postingOf(
    args.at,
    args.spending.fullViewingKey,
    args.compliance,
    ours,
    posted,
    {
      assetId: args.assetId,
      minValue: args.minValue,
      refundTo,
      expiry: args.expiry,
    },
  );
}

/** What `withdrawToAdaptor` takes besides the withdraw proof: the completion and one posting per core. */
export interface AdaptorCompletion {
  readonly data: string;
  readonly cores: readonly CoreBound[];
  readonly refund: string;
  readonly expiry: bigint;
}

/**
 * Withdraws `value` of `input` to the adaptor `target`, which `data` instructs, and completes one partial note per
 * entry of `cores` (in core order, each asset once) from what the adaptor returns, keeping the rest as change at
 * position 0. Core `k`'s posting goes to `to`, the address `input` sits at in its form, under the spend's posting
 * ephemeral `k`, so a seed-only restore opens every completed note. `expiry` bounds the completion (0: none). The
 * pool completes more than one core only under an asset policy in allowlist mode that lists every returned asset.
 */
export async function assembleAdaptorSpend(
  args: SpendArgs & {
    input: OwnedNote;
    value: bigint;
    target: string;
    data: string;
    cores: readonly { assetId: bigint; minValue: bigint }[];
    to: IssuedAddress;
    expiry: bigint;
  },
): Promise<
  Assembled<WithdrawWitness> & {
    change: AssembledSelfOutput;
    completion: AdaptorCompletion;
    postings: readonly AssembledPosting[];
  }
> {
  const circuit = "withdraw";
  const { spending, view, input } = args;
  const fvk = spending.fullViewingKey;
  amount(circuit, "withdraw value", args.value);
  if (args.value > input.note.value)
    throw new AssemblyError(
      circuit,
      `withdraw value ${args.value} exceeds the note's ${input.note.value}`,
    );
  const target = getAddress(args.target);
  if (target === ZeroAddress)
    throw new AssemblyError(circuit, "the adaptor must be non-zero");
  if (args.cores.length === 0 || args.cores.length > MAX_COMPLETION_CORES)
    throw new AssemblyError(
      circuit,
      `a completion takes 1 to ${MAX_COMPLETION_CORES} cores, got ${args.cores.length}`,
    );
  if (new Set(args.cores.map((c) => c.assetId)).size !== args.cores.length)
    throw new AssemblyError(
      circuit,
      "two cores name one asset, whose gain the pool would count for both",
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
  const nf = await ownedNullifier(fvk, args.at, input, cMint);
  const postings: AssembledPosting[] = [];
  for (const [k, c] of args.cores.entries())
    postings.push(
      await postingOf(
        args.at,
        fvk,
        view.compliance,
        args.to,
        await adaptorPostingOutput(
          fvk,
          nf,
          BigInt(k),
          input,
          args.to,
          view.compliance,
        ),
        {
          assetId: c.assetId,
          minValue: c.minValue,
          refundTo: ZeroAddress,
          expiry: args.expiry,
        },
      ),
    );
  const change = await selfOutputOf(
    fvk,
    nf,
    0n,
    input,
    view.compliance,
    packParents(input.leafIndex, 0n),
    { assetId: input.note.assetId, value: input.note.value - args.value },
  );
  assertDistinctCeks([
    change.output.eph,
    ...postings.map((p) => p.output.output.eph),
  ]);
  const completion: AdaptorCompletion = {
    data: args.data,
    cores: postings.map((p) => ({
      core: p.terms.core,
      assetId: p.terms.assetId,
      minValue: p.terms.minValue,
    })),
    refund: ZeroAddress,
    expiry: args.expiry,
  };
  let params: string;
  try {
    params = completionActionParams(
      target,
      keccak256(args.data),
      [...completion.cores],
      completion.refund,
      completion.expiry,
    );
  } catch (err) {
    if (err instanceof BoundParamsError)
      throw new AssemblyError(circuit, err.message);
    throw err;
  }
  const record = await writeSenderRecord(
    fvk,
    { kind: "spend", firstNullifier: nf, firstOutputLeaf: change.output.leaf },
    null,
  );
  const b = bound(circuit, args.at, record, params);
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
      recipient: BigInt(target),
      withdrawValue: args.value,
      spender: await spenderWitness(spending, parts, cMint, message),
      input: inWitness,
      change: selfWitness(change),
    },
    context: b.context,
    boundParamsHash: b.hash,
    nullifiers: [nf],
    change,
    completion,
    postings,
  };
}

/** What both sides of one Kage settlement sign alike. */
export interface SwapSettlementWords {
  readonly chainId: bigint;
  readonly pool: string;
  readonly settleCircuitId: bigint;
  /** The settlement module: the only submitter either side's bound hash names. */
  readonly settlementModule: string;
  /** Keystore.rootWindow in seconds: a side's expiry lies within it of its proof time. */
  readonly keystoreWindow: bigint;
}

/** A party's input and spend authority, signed over its side of the swap (the prover's `SwapSpend`). */
export interface SwapSpendWitness {
  readonly noteIn: Note;
  readonly ak: AffinePoint;
  readonly nk: bigint;
  readonly ownerTag: bigint;
  readonly keystore: SpendKeystoreWitness;
  readonly cMint: AffinePoint;
  readonly index: bigint;
  readonly path: readonly bigint[];
  readonly signature: { readonly r: AffinePoint; readonly z: bigint };
}

/** A side's solver fee as its own proof mints it (the prover's `SwapFee`). */
export type SwapFeeWitness = Omit<PaymentOutputWitness, "memo">;

/** The witness of one side statement (the prover's `SwapSideInputs`). */
export interface SwapSideWitness {
  readonly context: SpendContextWitness;
  readonly spend: SwapSpendWitness;
  /** What the other side receives; the fee and the change come on top of it out of the input note. */
  readonly giveValue: bigint;
  readonly salt: bigint;
  /** Zero for an open order, or the nullifier of the only side this one settles with. */
  readonly partner: bigint;
  readonly change: SelfOutputWitness;
  readonly received: SelfOutputWitness;
  readonly fee: SwapFeeWitness;
}

/** The taker opens an order; the maker fills one it was handed. Only the wallet knows which it is: the two prove the
 *  same statement and the pool takes them in either order. */
export type SwapRole = "taker" | "maker";

/** A taker's own terms: it gives `giveValue` of its input's asset and receives `wantValue` of `wantAssetId`. The
 *  assembler draws the order's salt. */
export interface SwapOpening {
  readonly role: "taker";
  readonly giveValue: bigint;
  readonly wantAssetId: bigint;
  readonly wantValue: bigint;
}

/** A taker's order proved again as it was handed on, on the same note: a fresh root or proof time for an order whose
 *  maker keeps the fill it already has. */
export interface SwapReproof {
  readonly role: "taker";
  readonly order: SwapOrder;
}

/** A maker's fill of the order a taker handed it: it gives what the order wants and receives what the order gives.
 *  The assembler sees one input note, so a wallet that also opens orders compares `order.takerNullifier` with its own
 *  notes before it fills: its own order handed back to it settles, and costs it both fees. */
export interface SwapFill {
  readonly role: "maker";
  readonly order: SwapOrder;
}

/**
 * One party's side of a Kage swap, from the wallet's own keys: the witness it proves, the words the settlement
 * module takes beside the proof (`expiry`, `record`), its notes (`side`, the same `settleSide` a restore re-derives),
 * the two legs and the partner word its statement publishes, and the order: the one a taker hands on, or the one a
 * maker filled.
 */
export interface AssembledSwapSide {
  readonly role: SwapRole;
  readonly witness: SwapSideWitness;
  readonly side: SettleSide;
  readonly order: SwapOrder;
  readonly nullifier: bigint;
  readonly giveLeg: bigint;
  readonly wantLeg: bigint;
  readonly partner: bigint;
  readonly boundParamsHash: bigint;
  readonly expiry: bigint;
  readonly record: SenderRecord;
}

/**
 * One party's side of a Kage swap. A taker gives `giveValue` of `input`'s asset and receives `wantValue` of
 * `wantAssetId`; a maker gives what the order wants out of `input` and receives what the order gives. The fee of
 * `feeValue` goes to `solver` in the input's asset, on top of what the side gives, and the rest of the input is the
 * change. Both legs are sealed with the order's salt, which must be non-zero. `partner` is the only nullifier this side
 * settles with: a taker's order is open to anyone who holds it unless it names one, and a maker's fill names the
 * order's taker unless `partner` is passed as zero, which leaves the fill usable against any later order with the same
 * terms and salt. `life` is how long the side stays valid after its proof time, at most the keystore window; a side
 * built from an order that was handed on never outlives that order, and mints under the compliance key the order names
 * (`view.compliance`, the current key or the one before it during its overlap). An account-held input spends under the
 * account's live keystore key, and its notes keep the account's owner tag under fresh blinds, as every self output of
 * an account spend does. A side publishes its fee's tag, the solver address's `V_d.x`, for a zero fee too, so `solver`
 * is refused when it is an address this spending key issued on the pool (`issued` bounds the search): a swap without a
 * solver pays its zero fee to a `throwawayPayee`. An address of another account of the phrase or of a group the
 * trader is a member of is not recognised here; a caller that holds those checks the solver against each.
 */
export async function assembleSwapSide(args: {
  spending: SpendingKey;
  settlement: SwapSettlementWords;
  view: SpendChainView;
  keystore: KeystoreView | null;
  input: OwnedNote;
  terms: SwapOpening | SwapReproof | SwapFill;
  partner?: bigint;
  feeValue: bigint;
  solver: PaymentAddress;
  issued: IssuedWindow;
  life: bigint;
}): Promise<AssembledSwapSide> {
  const circuit = "swap";
  const { spending, view, input, settlement, terms } = args;
  const fvk = spending.fullViewingKey;
  if (args.life <= 0n || args.life > settlement.keystoreWindow)
    throw new AssemblyError(
      circuit,
      `a side's life ${args.life} s must be in (0, keystore window ${settlement.keystoreWindow} s]`,
    );
  const at: PoolBinding = {
    chainId: settlement.chainId,
    pool: settlement.pool,
    submitter: settlement.settlementModule,
    expiry: 0n,
  };
  const cMint = view.ring.byX(input.note.cMintX);
  const time = spendTime(view);
  const parts = await spenderParts(
    circuit,
    spending,
    input,
    time,
    args.keystore,
    at,
  );
  const inWitness = await inputWitness(circuit, view, input);
  const nf = await ownedNullifier(fvk, settlement, input, cMint);
  const lifeEnd = time.now + args.life;
  const assetId = input.note.assetId;
  const order: SwapOrder =
    "order" in terms
      ? terms.order
      : {
          giveAssetId: assetId,
          giveValue: terms.giveValue,
          wantAssetId: terms.wantAssetId,
          wantValue: terms.wantValue,
          salt: newSwapSalt(),
          expiry: lifeEnd,
          takerNullifier: nf,
          complianceX: view.compliance.x,
        };
  try {
    assertSwapOrder(order, time.now);
  } catch (err) {
    if (err instanceof SwapOrderError)
      throw new AssemblyError(circuit, err.message);
    throw err;
  }
  if (order.complianceX !== view.compliance.x)
    throw new AssemblyError(
      circuit,
      `the order is under compliance key 0x${order.complianceX.toString(16)}, this side under 0x${view.compliance.x.toString(16)}; the pool takes a pair under one key, so mint under the order's key while the pool accepts it, or have the taker open a new order`,
    );
  const expiry = order.expiry < lifeEnd ? order.expiry : lifeEnd;
  const maker = terms.role === "maker";
  if (!maker && order.takerNullifier !== nf)
    throw new AssemblyError(
      circuit,
      "the order was opened on another note than this side's input",
    );
  if (maker && order.takerNullifier === nf)
    throw new AssemblyError(
      circuit,
      "the order's taker note is this side's input; one note cannot stand behind both sides",
    );
  const give = maker
    ? { assetId: order.wantAssetId, value: order.wantValue }
    : { assetId: order.giveAssetId, value: order.giveValue };
  const want = maker
    ? { assetId: order.giveAssetId, value: order.giveValue }
    : { assetId: order.wantAssetId, value: order.wantValue };
  if (give.assetId !== assetId)
    throw new AssemblyError(
      circuit,
      `the order asks for asset ${give.assetId}, the input note holds asset ${assetId}`,
    );
  amount(circuit, "fee value", args.feeValue);
  const own = await issuedAddressWithTag(
    fvk,
    settlement,
    args.solver.viewX,
    args.issued,
  );
  if (own !== null)
    throw new AssemblyError(
      circuit,
      `the solver address is this wallet's own address ${own.d} (${own.account === null ? "key form" : `account 0x${own.account.accountId.toString(16)}`}); the side would publish the tag every payment to that address carries, so pay the fee to the solver's address, or a zero fee to a throwaway payee when no solver takes part`,
    );
  if (give.value + args.feeValue > input.note.value)
    throw new AssemblyError(
      circuit,
      `give value ${give.value} and fee ${args.feeValue} exceed the input note's ${input.note.value}`,
    );
  const partner = args.partner ?? (maker ? order.takerNullifier : 0n);
  if (partner < 0n || partner >= FR_MODULUS)
    throw new AssemblyError(
      circuit,
      `partner 0x${partner.toString(16)} is not a canonical field element`,
    );
  if (partner === nf)
    throw new AssemblyError(circuit, "a side cannot name its own input");
  if (maker && partner !== 0n && partner !== order.takerNullifier)
    throw new AssemblyError(
      circuit,
      `partner 0x${partner.toString(16)} is not the order's taker note 0x${order.takerNullifier.toString(16)}; the pool would refuse the pair`,
    );
  let side: SettleSide;
  try {
    side = await settleSide({
      fvk,
      nullifier: nf,
      spender: input,
      compliance: view.compliance,
      parents: packParents(input.leafIndex, 0n),
      change: {
        assetId,
        value: input.note.value - give.value - args.feeValue,
      },
      received: want,
      solver: args.solver,
      fee: { assetId, value: args.feeValue },
      at: { chainId: settlement.chainId, pool: settlement.pool, now: time.now },
    });
  } catch (err) {
    if (err instanceof AddressDecodeError)
      throw new AssemblyError(circuit, err.message);
    throw err;
  }
  assertDistinctCeks([
    side.change.output.eph,
    side.received.output.eph,
    side.fee.eph,
  ]);
  let hash: bigint;
  try {
    hash = boundParamsHash({
      chainId: settlement.chainId,
      pool: getAddress(settlement.pool),
      circuitId: settlement.settleCircuitId,
      submitter: getAddress(settlement.settlementModule),
      expiry,
      actionParams: swapActionParams(),
      dataHash: dataHash(side.record),
    });
  } catch (err) {
    if (err instanceof BoundParamsError)
      throw new AssemblyError(circuit, err.message);
    throw err;
  }
  const giveLeg = await swapLeg(give.assetId, give.value, order.salt);
  const wantLeg = await swapLeg(want.assetId, want.value, order.salt);
  const message = await swapSideMessage({
    nullifier: nf,
    changeLeaf: side.change.output.leaf,
    receivedLeaf: side.received.output.leaf,
    feeLeaf: side.fee.leaf,
    feeTag: args.solver.viewX,
    giveLeg,
    wantLeg,
    partner,
    boundParamsHash: hash,
  });
  const signed = await spenderWitness(spending, parts, cMint, message);
  return {
    role: terms.role,
    witness: {
      context: contextWitness(view, time, hash),
      spend: {
        noteIn: inWitness.note,
        ak: signed.ak,
        nk: signed.nk,
        ownerTag: signed.ownerTag,
        keystore: signed.keystore,
        cMint: signed.cMint,
        index: inWitness.index,
        path: inWitness.path,
        signature: signed.signature,
      },
      giveValue: give.value,
      salt: order.salt,
      partner,
      change: selfWitness(side.change),
      received: selfWitness(side.received),
      fee: {
        note: side.fee.note,
        eph: side.fee.eph,
        payeeIsAccount: args.solver.handle !== null,
        payeeAk: args.solver.authority,
        payeeHandle: args.solver.handle ?? 0n,
        payeeNkX: args.solver.nkX,
        payeeOwnerTag: await addressOwnerTag(args.solver),
        payeeView: await pointFromX(args.solver.viewX),
      },
    },
    side,
    order,
    nullifier: nf,
    giveLeg,
    wantLeg,
    partner,
    boundParamsHash: hash,
    expiry,
    record: side.record,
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
 * account-held witness leaves only when the caller passes `revealAccountSecret: true`. A registration witness carries
 * `acc_secret` too and needs the same consent; its proof names the keystore root it replaces, so it has no expiry.
 */
export function assertWitnessDelegable(
  assembled:
    | Assembled<
        | DepositWitness
        | WithdrawWitness
        | TransferWitness
        | SplitWitness
        | JoinWitness
      >
    | AssembledSwapSide
    | RegistrationWitness,
  now: bigint,
  maxLifetime: bigint,
  consent: { readonly revealAccountSecret?: boolean } = {},
): void {
  if ("accSecret" in assembled) {
    if (consent.revealAccountSecret !== true)
      throw new DelegationError(
        `the registration at keystore slot ${assembled.slot} carries the account's acc_secret; prove it on the wallet's own device, or pass revealAccountSecret to accept that the prover can spend the account's notes with its live key`,
      );
    return;
  }
  try {
    const { expiry } = "context" in assembled ? assembled.context : assembled;
    assertDelegable({ expiry }, now, maxLifetime);
  } catch (err) {
    if (err instanceof BoundParamsError) throw new DelegationError(err.message);
    throw err;
  }
  const w = assembled.witness;
  const spend = "spender" in w ? w.spender : "spend" in w ? w.spend : undefined;
  if (
    spend?.keystore.isAccount === true &&
    consent.revealAccountSecret !== true
  )
    throw new DelegationError(
      `the witness spends a note of keystore account 0x${spend.keystore.leaf.accountId.toString(16)} and carries its acc_secret; prove it on the wallet's own device, or pass revealAccountSecret to accept that the prover can spend the account's notes with its live key`,
    );
}
