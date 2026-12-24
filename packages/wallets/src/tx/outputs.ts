/**
 * The outputs an action mints, computed off circuit exactly as the circuits mint them (circuits-circom
 * circuits/lib/mint.circom and each circuit's owner and parents rules), from the wallet's keys alone. A wallet builds
 * its witness from these and predicts every row its action will publish; a restored wallet rebuilds the same rows
 * from the seed.
 */
import {
  cekFor,
  encryptWords,
  paymentPlaintext,
  selfPlaintext,
  wrapCek,
} from "../note/cipher.js";
import { type AffinePoint, fixedBase, pointFromX } from "../note/jubjub.js";
import {
  accountOwner,
  addressHandle,
  type Note,
  NOTE_TYPE_SINGLE,
  NOTE_VERSION,
  noteCore,
  noteLeaf,
  nullifier,
  PARENTS_HIDDEN,
  psiFromCek,
} from "../note/note.js";
import {
  type AddressIndex,
  addressNullifierScalar,
  type FullViewingKey,
  type IssuedAddress,
} from "../keys/account.js";
import { type PaymentAddress, addressOwner } from "../keys/address.js";
import type { DepositReservation } from "../state/depositLanes.js";
import {
  adaptorPostingEphemeral,
  changeBlind,
  changeEphemeral,
  depositEphemeral,
  payeePostingEphemeral,
  paymentEphemeral,
  transactionSecrets,
} from "../keys/ephemeral.js";

export class OutputError extends Error {
  constructor(message: string) {
    super(`output: ${message}`);
    this.name = "OutputError";
  }
}

/** Who spends an owned note: the key of its address, or a keystore account under the handle blind its owner hides. */
export type NoteHolder =
  | { readonly kind: "key" }
  | {
      readonly kind: "account";
      readonly accountId: bigint;
      readonly blind: bigint;
      /** `W_d` of the address the note sits at: every self output of a spend of it keeps this tag. */
      readonly ownerTag: bigint;
    };

/** A note this wallet owns, with what a spend of it needs: its place in the tree and the address `d` whose
 *  `NK_d.x` it carries (the nullifier scalar is `nk + rn_d`). */
export interface OwnedNote {
  readonly note: Note;
  readonly leaf: bigint;
  readonly leafIndex: bigint;
  readonly d: bigint;
  readonly nkX: bigint;
  readonly holder: NoteHolder;
}

export interface MintedOutput {
  /** The mint's ephemeral scalar: a witness of the proof that mints this output, never published. */
  readonly eph: bigint;
  readonly note: Note;
  readonly leaf: bigint;
  readonly ephX: bigint;
  readonly cek: bigint;
  readonly ciphertext: bigint[];
}

export interface MintedPayment extends MintedOutput {
  readonly tag: bigint;
  readonly cekWrap: bigint;
}

export interface OutputValue {
  readonly assetId: bigint;
  readonly value: bigint;
}

async function mintedNote(
  eph: bigint,
  compliance: AffinePoint,
  owner: bigint,
  parents: bigint,
  { assetId, value }: OutputValue,
): Promise<{
  eph: bigint;
  note: Note;
  leaf: bigint;
  ephX: bigint;
  cek: bigint;
}> {
  if (owner === 0n) throw new OutputError("note owner must be non-zero");
  const cek = await cekFor(eph, compliance);
  const note: Note = {
    noteVersion: NOTE_VERSION,
    assetId,
    noteType: NOTE_TYPE_SINGLE,
    conditionsHash: 0n,
    value,
    owner,
    psi: await psiFromCek(cek),
    parents,
    cMintX: compliance.x,
  };
  return {
    eph,
    note,
    leaf: await noteLeaf(note),
    ephX: (await fixedBase(eph)).x,
    cek,
  };
}

/** A self output (deposit, change, split and join outputs): five words under the leaf-keyed stream. */
export async function mintSelfOutput(
  eph: bigint,
  compliance: AffinePoint,
  owner: bigint,
  nkX: bigint,
  parents: bigint,
  amount: OutputValue,
): Promise<MintedOutput> {
  const m = await mintedNote(eph, compliance, owner, parents, amount);
  return {
    ...m,
    ciphertext: await encryptWords(
      m.cek,
      { leaf: m.leaf },
      selfPlaintext(m.note, nkX),
    ),
  };
}

/** A payment output to `payee`: seven words, the CEK wrapped to `V_d` and tagged with `V_d.x`. */
export async function mintPaymentOutput(
  eph: bigint,
  compliance: AffinePoint,
  payee: PaymentAddress,
  amount: OutputValue,
  memo: [bigint, bigint],
): Promise<MintedPayment> {
  if (amount.value === 0n)
    throw new OutputError("a payment value must be non-zero");
  const m = await mintedNote(
    eph,
    compliance,
    await addressOwner(payee),
    PARENTS_HIDDEN,
    amount,
  );
  return {
    ...m,
    tag: payee.viewX,
    cekWrap: await wrapCek(m.cek, eph, await pointFromX(payee.viewX)),
    ciphertext: await encryptWords(
      m.cek,
      { leaf: m.leaf },
      paymentPlaintext(m.note, payee.nkX, memo),
    ),
  };
}

/** A deposit to one of the wallet's own addresses, under the device lane's counter. An account address's deposit
 *  is held under that address's blind. */
export async function depositOutput(
  fvk: FullViewingKey,
  lane: bigint,
  counter: bigint,
  to: IssuedAddress,
  compliance: AffinePoint,
  amount: OutputValue,
): Promise<{ output: MintedOutput; holder: NoteHolder }> {
  const output = await mintSelfOutput(
    await depositEphemeral(
      fvk,
      to.address.chainId,
      to.address.pool,
      lane,
      counter,
    ),
    compliance,
    to.owner,
    to.address.nkX,
    0n,
    amount,
  );
  return { output, holder: holderOf(to) };
}

/** A partial note as the posting circuit mints it: asset and value zero, no parents, the stream keyed by its core.
 *  The pool supplies asset and value at completion by adding them to ciphertext words 0 and 1. */
export interface MintedPartial {
  readonly eph: bigint;
  readonly note: Note;
  readonly core: bigint;
  readonly ephX: bigint;
  readonly cek: bigint;
  readonly ciphertext: bigint[];
}

async function mintPartial(
  eph: bigint,
  compliance: AffinePoint,
  to: IssuedAddress,
): Promise<{ output: MintedPartial; holder: NoteHolder }> {
  const m = await mintedNote(eph, compliance, to.owner, 0n, {
    assetId: 0n,
    value: 0n,
  });
  const core = await noteCore(m.note);
  return {
    output: {
      eph: m.eph,
      note: m.note,
      core,
      ephX: m.ephX,
      cek: m.cek,
      ciphertext: await encryptWords(
        m.cek,
        { core },
        selfPlaintext(m.note, to.address.nkX),
      ),
    },
    holder: holderOf(to),
  };
}

/**
 * The posting an adaptor spend names as core `coreIndex`, under the spend's `tau_int`, to `to`: the address `spender`
 * (the spend's first input) sits at, in the spender's form. A seed-only restore opens a completed note only at that
 * address, so any other address is refused.
 */
export async function adaptorPostingOutput(
  fvk: FullViewingKey,
  firstNullifier: bigint,
  coreIndex: bigint,
  spender: OwnedNote,
  to: IssuedAddress,
  compliance: AffinePoint,
): Promise<{ output: MintedPartial; holder: NoteHolder }> {
  const spenderAccount =
    spender.holder.kind === "account" ? spender.holder.accountId : null;
  const sameForm =
    spender.holder.kind === "account"
      ? to.ownerTag === spender.holder.ownerTag
      : to.owner === spender.note.owner;
  if (
    to.d !== spender.d ||
    (to.account?.accountId ?? null) !== spenderAccount ||
    !sameForm
  )
    throw new OutputError(
      `an adaptor posting goes to the spender's own address (d ${spender.d}, ${spenderAccount === null ? "key form" : `account ${spenderAccount}`}); address d ${to.d} in ${to.account === null ? "key form" : `account ${to.account.accountId}`} is another, which a seed-only restore would not open`,
    );
  return mintPartial(
    await adaptorPostingEphemeral(
      await transactionSecrets(fvk, firstNullifier),
      coreIndex,
    ),
    compliance,
    to,
  );
}

/** A payee's posting for a public payer, to its own address `to`, under a counter its device's posting lane
 *  reserved (`DepositLane.openPosting`, then `reserve`). */
export async function payeePostingOutput(
  fvk: FullViewingKey,
  reservation: DepositReservation,
  to: IssuedAddress,
  compliance: AffinePoint,
): Promise<{ output: MintedPartial; holder: NoteHolder }> {
  if (reservation.kind !== "posting")
    throw new OutputError(
      `a posting takes a posting lane's counter, not a ${reservation.kind} lane's (lane ${reservation.lane}, counter ${reservation.counter})`,
    );
  return mintPartial(
    await payeePostingEphemeral(
      fvk,
      to.address.chainId,
      to.address.pool,
      reservation.lane,
      reservation.counter,
    ),
    compliance,
    to,
  );
}

/** The holder an issued address gives a note sent or deposited to it. */
export function holderOf(issued: IssuedAddress): NoteHolder {
  if (issued.address.handle === null) return { kind: "key" };
  if (issued.blind === null || issued.account === null)
    throw new OutputError(
      `account address ${issued.d} is missing its account id or blind`,
    );
  return {
    kind: "account",
    accountId: issued.account.accountId,
    blind: issued.blind,
    ownerTag: issued.ownerTag,
  };
}

/**
 * A self output at statement position `position` of the action whose first input nullifier is `firstNullifier`,
 * owned as the circuit's `self_owner`: a key holder's own owner, or the spender's account under a fresh blind from
 * the internal key, with the spender's `NK_d.x` and owner tag.
 */
export async function selfOutputOf(
  fvk: FullViewingKey,
  firstNullifier: bigint,
  position: bigint,
  spender: OwnedNote,
  compliance: AffinePoint,
  parents: bigint,
  amount: OutputValue,
): Promise<{ output: MintedOutput; holder: NoteHolder }> {
  const tx = await transactionSecrets(fvk, firstNullifier);
  let owner: bigint;
  let holder: NoteHolder;
  if (spender.holder.kind === "key") {
    owner = spender.note.owner;
    holder = spender.holder;
  } else {
    const blind = await changeBlind(tx, position);
    owner = await accountOwner(
      await addressHandle(spender.holder.accountId, blind),
      spender.nkX,
      spender.holder.ownerTag,
    );
    holder = { ...spender.holder, blind };
  }
  const output = await mintSelfOutput(
    await changeEphemeral(tx, position),
    compliance,
    owner,
    spender.nkX,
    parents,
    amount,
  );
  return { output, holder };
}

/** A payment output at statement position `position` of the action whose first input nullifier is
 *  `firstNullifier`. */
export async function paymentOutputOf(
  fvk: FullViewingKey,
  firstNullifier: bigint,
  position: bigint,
  payee: PaymentAddress,
  compliance: AffinePoint,
  amount: OutputValue,
  memo: [bigint, bigint],
): Promise<MintedPayment> {
  const tx = await transactionSecrets(fvk, firstNullifier);
  return mintPaymentOutput(
    await paymentEphemeral(tx, position, payee.viewX),
    compliance,
    payee,
    amount,
    memo,
  );
}

/** One pool deployment: what every per-address and per-lane derivation is keyed by. */
export interface PoolRef {
  readonly chainId: bigint;
  readonly pool: string;
}

/** The address an owned note sits at on pool `at`: its index and, for an account holder, the account. */
export function ownedIndex(at: PoolRef, owned: OwnedNote): AddressIndex {
  return {
    chainId: at.chainId,
    pool: at.pool,
    d: owned.d,
    account:
      owned.holder.kind === "account"
        ? { accountId: owned.holder.accountId }
        : null,
  };
}

/** The nullifier a spend of `owned` on pool `at` publishes, under the compliance key the note was minted with. */
export async function ownedNullifier(
  fvk: FullViewingKey,
  at: PoolRef,
  owned: OwnedNote,
  cMint: AffinePoint,
): Promise<bigint> {
  if (cMint.x !== owned.note.cMintX)
    throw new OutputError(
      `compliance key x 0x${cMint.x.toString(16)} is not the note's C_mint.x 0x${owned.note.cMintX.toString(16)}`,
    );
  return nullifier(
    await addressNullifierScalar(fvk, ownedIndex(at, owned)),
    cMint,
    owned.note.psi,
    owned.leafIndex,
  );
}
