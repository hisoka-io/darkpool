/**
 * Wallets that hold nothing but a phrase, on the local rehearsal's deployment after its user and emergency flows, with
 * real proofs. Every phrase is drawn at random inside this process and written nowhere unless PHRASES_OUT asks for
 * it; every restore opens a new wallet from the phrase and the chain's logs.
 *   1. a payment request: a payee signs a request for its own posting, a payer checks the signature against the
 *      payee's address (a rewritten request refused), escrows, anyone completes, and the payee restored from its
 *      phrase holds the note and spends it,
 *   2. a Kage swap between two wallets with phrases of their own, the taker on a keystore account, a third wallet
 *      paid both fees: each wallet proves its own side from its own keys and the order that passed between them, the
 *      maker's side is submitted first, the settled pair is refused a second time, all three wallets are restored
 *      from their phrases and each trader spends a restored settlement note,
 *   3. a 2-of-3 group whose members hold phrases of their own: the creation posted on the deployed board, a payment to
 *      the group's address, each member's restore of the group's viewing key and note from phrase and chain (the
 *      signing shares stay in this process and the spends are built by the test helper), one member alone refused by
 *      the wallet and a withdraw signed with one share refused by the circuit, and a withdraw by each of two
 *      different quorums,
 *   4. a compliance key change through Gov Safe -> Timelock with a proof of the new key: refused without that proof
 *      and to the guardian, the previous key accepted during its overlap and refused after it, a second change refused
 *      inside the overlap, and notes minted under the previous key spent, one of them by a wallet restored from its
 *      phrase after the change.
 * At the end the pool's give-asset balance moved by exactly what these flows paid in and out. Every check throws on
 * the first mismatch. Run by scripts/rehearse-local.sh between the flows and the wallet client's path. Group keys and
 * signatures come from an in-process ceremony, for development chains only.
 *
 * Env:
 *   DEPLOYMENT_FILE  the record deploy.ts wrote
 *   OWNER_KEYS_FILE  the Safe owner keys (mode 600)
 *   TOKENS_FILE      the two rehearsal assets
 *   WALLETS_OUT      where the gas rows and the check list are written
 *   PHRASES_OUT      optional: where the phrases of the payee, both traders and the solver are written (mode 600) with
 *                    what each holds at the end, for a restore elsewhere
 *
 * Usage:
 *   DEPLOYMENT_FILE=.. OWNER_KEYS_FILE=.. TOKENS_FILE=.. WALLETS_OUT=.. \
 *     npx hardhat run scripts/rehearse-local-wallets.ts --network localhost
 */

import { ethers, network } from "hardhat";
import * as fs from "fs";
import type { ContractTransactionResponse } from "ethers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import {
  proveComplianceKey,
  provePosting,
  proveSwapSide,
  SWAP_SETTLE_CIRCUIT_ID,
} from "@hisoka/prover";
import {
  GroupError,
  acceptGroupPost,
  groupAddress,
  groupSpendKey,
  type GjkrKeyShare,
  type GroupMembership,
} from "@hisoka/wallets/frost";
import {
  addressGenerationKey,
  decodeAddress,
  encodeAddress,
  incomingViewingKey,
  PaymentRequestError,
  SeedRoot,
  signPaymentRequest,
  verifyPaymentRequest,
  type SignedPaymentRequest,
  type SpendingKey,
} from "@hisoka/wallets/keys";
import { fixedBase, pointFromX, schnorrSignHedged } from "@hisoka/wallets/note";
import {
  ComplianceKeyRing,
  DepositLane,
  groupCreation,
  InMemoryDepositCounters,
  issueAddress,
  noteTreeFromHistory,
  readGroupPosts,
  restoreGroupNotes,
  restoreSeed,
  type RestoredAccount,
  type RestoredNote,
} from "@hisoka/wallets/state";
import {
  assemblePayeePosting,
  assembleSwapSide,
  AssemblyError,
  decodeSwapOrder,
  encodeSwapOrder,
  SwapOrderDecodeError,
  ownedNullifier,
  selfOutputOf,
  type AssembledSwapSide,
  type BoundContextWords,
  type KeystoreView,
  type SpendChainView,
} from "@hisoka/wallets/tx";
import {
  localGroupSpendSign,
  runLocalGroupCreation,
} from "@hisoka/wallets/unsafe-sim";
import {
  HowlClient,
  poolConfigFromJson,
  type ClientProvider,
  type ClientState,
  type LandedAction,
} from "@hisoka/wallet-runtime/client";
import {
  keySpender,
  packParents,
  type Owned,
  type Spender,
} from "../test/helpers/noteActions";
import { RealProofPool } from "../test/helpers/realProofPool";
import { OPEN_CONTEXT, assetId as assetIdOf } from "../test/helpers/statement";
import type { ProvenSide } from "../test/kage/kageChain";
import {
  DarkPool__factory,
  GroupBoard__factory,
  KageSettlement__factory,
  Keystore__factory,
  MockERC20__factory,
} from "../typechain-types";
import { assertLocalChain } from "./gov/install-safe-stack";
import { loadOwnerKeys, readJsonObject, requireEnv } from "./gov/safe";
import { LOCAL_PROVER } from "./howl-client";
import {
  NOT_THE_SIGNER,
  RehearsalMismatch,
  chainNow,
  check,
  checks,
  circuitRefusal,
  mined,
  revertName,
  stringField,
  timed,
  timelockGovernor,
  warpTo,
  withCheckpoints,
  type GasRow,
} from "./rehearse-local-flows";

// scripts/rehearse-local-tokens.ts deploys both assets with 6 decimals; main() checks it on chain.
const TOKEN_DECIMALS = 6n;
const UNIT = 10n ** TOKEN_DECIMALS;
const DAY = 24n * 60n * 60n;
const LOG_SPAN = 1_000;
const RECEIPT_POLL_MS = 100;
const RECEIPT_TIMEOUT_MS = 120_000;
// Signer indices on the anvil development mnemonic, as scripts/rehearse-local-flows.ts names them.
const TAKER_SENDER = 15;
const MAKER_SENDER = 16;
const RELAYER = 17;
const PAYER = 18;

const REQUESTED = 20n * UNIT;
const REQUEST_PAID = 25n * UNIT;
const REQUEST_SPEND = 5n * UNIT;
const SWAP = {
  takerDeposit: 100n * UNIT,
  makerDeposit: 80n * UNIT,
  give: 58n * UNIT,
  want: 50n * UNIT,
  takerFee: 2n * UNIT,
  makerFee: 3n * UNIT,
} as const;
const TRADER_SPEND = 4n * UNIT;
const GROUP_FUNDING = 60n * UNIT;
const GROUP_PAYMENT = 40n * UNIT;
const GROUP_SPEND = 6n * UNIT;
const GROUP_CONTEXT = 0x67726f7570n;
const SIGNING_ROUNDS = 4;
const ROTATION_DEPOSIT = 10n * UNIT;
const ROTATION_SPEND = 1n * UNIT;
// Key scalars for the development chain only: the payer of the group, and the compliance keys the change goes to.
const GROUP_PAYER_KEYS = { ask: 0x9a7e5n, nk: 0x89a7e5n };
export const NEXT_COMPLIANCE_SECRET = 0x6e65787463n;
const OTHER_COMPLIANCE_SECRET = 0x6f7468657263n;

const newPhrase = (): string => {
  const { mnemonic } = ethers.Wallet.createRandom();
  if (mnemonic === null) throw new RehearsalMismatch("no phrase was drawn");
  return mnemonic.phrase;
};
const freshRecipient = (): string => ethers.Wallet.createRandom().address;
const ctxOf = (c: BoundContextWords) => ({
  submitter: c.submitter,
  expiry: c.expiry,
  record: c.record,
});

/** A keystore as an account's spend reads it, from the state a client restored. */
function keystoreView(state: ClientState): KeystoreView {
  return {
    account: (accountId) => {
      const held = HowlClient.accountsInSpendKeystore(state).find(
        (a) => a.leaf.accountId === accountId,
      );
      if (held === undefined)
        throw new RehearsalMismatch(
          `the restored wallet holds no account ${accountId} in ${state.spendKeystore}`,
        );
      return {
        registeredAt: held.keystore,
        n: held.n,
        slot: held.slot,
        leaf: held.leaf,
        path: state.keystoreTree.path(held.slot),
      };
    },
  };
}

const describeNote = (n: {
  assetId: bigint;
  value: bigint;
  owner: bigint;
  psi: bigint;
}): string => `${n.assetId}/${n.value}/${n.owner}/${n.psi}`;

function only<T>(label: string, found: readonly T[]): T {
  if (found.length !== 1)
    throw new RehearsalMismatch(`${label}: found ${found.length}, want one`);
  return found[0];
}

async function main(): Promise<void> {
  const chainId = (await ethers.provider.getNetwork()).chainId;
  assertLocalChain(network.name, chainId);
  const recordFile = requireEnv("DEPLOYMENT_FILE");
  const record = readJsonObject(recordFile, "DEPLOYMENT_FILE");
  const config = poolConfigFromJson(fs.readFileSync(recordFile, "utf8"));
  const keys = loadOwnerKeys(requireEnv("OWNER_KEYS_FILE"));
  const tokens = readJsonObject(requireEnv("TOKENS_FILE"), "TOKENS_FILE");
  const out = requireEnv("WALLETS_OUT");
  const gas: GasRow[] = [];

  const signers = await ethers.getSigners();
  const submitter = signers[0];
  const relayer = signers[RELAYER];
  const payer = signers[PAYER];
  const pool = DarkPool__factory.connect(config.pool, submitter);
  const iface = pool.interface;
  const give = MockERC20__factory.connect(String(tokens.give), submitter);
  const want = MockERC20__factory.connect(String(tokens.want), submitter);
  const giveAddr = await give.getAddress();
  const wantAddr = await want.getAddress();
  check("give asset decimals", await give.decimals(), TOKEN_DECIMALS);
  const poolGive = () => give.balanceOf(config.pool);
  const poolWant = () => want.balanceOf(config.pool);
  const giveAtStart = await poolGive();
  const wantAtStart = await poolWant();
  let givePaidIn = 0n;
  let givePaidOut = 0n;

  const openWallet = async (
    phrase: string,
    signer: HardhatEthersSigner,
  ): Promise<HowlClient> =>
    HowlClient.open({
      provider: ethers.provider as unknown as ClientProvider,
      signer,
      config,
      seed: await SeedRoot.fromMnemonic(phrase),
      prover: LOCAL_PROVER,
      logSpan: LOG_SPAN,
      receiptPollMs: RECEIPT_POLL_MS,
      receiptTimeoutMs: RECEIPT_TIMEOUT_MS,
      log: () => undefined,
    });
  const readHistory = async () =>
    (await (await openWallet(newPhrase(), submitter)).sync()).history;
  /** The wallet of `phrase` as its phrase and the chain give it back: no client, no saved state. */
  const restoredFrom = async (phrase: string): Promise<RestoredAccount> =>
    only(
      "accounts restored from the phrase",
      await restoreSeed(
        await SeedRoot.fromMnemonic(phrase),
        await readHistory(),
      ),
    );
  const spendingOf = async (phrase: string): Promise<SpendingKey> =>
    (await SeedRoot.fromMnemonic(phrase)).account(0n, null);
  const addressOf = async (phrase: string, d: bigint) => {
    const spending = await spendingOf(phrase);
    return issueAddress(
      addressGenerationKey(await incomingViewingKey(spending.fullViewingKey)),
      spending.recovery(config.pool),
      chainId,
      d,
      d === 0n ? null : d - 1n,
    );
  };
  const landed = (step: string, action: LandedAction): void => {
    if (action.gasUsed === null)
      throw new Error(
        `${step}: the client names no gas for ${action.txHash}, as for an action a relayer sent; the rehearsal sends from its own account`,
      );
    gas.push({
      step,
      gasUsed: action.gasUsed.toString(),
      txHash: action.txHash,
    });
  };
  const land = async (
    step: string,
    tx: Promise<ContractTransactionResponse>,
    proveMs?: number,
  ) => {
    const receipt = await mined(step, tx);
    gas.push({
      step,
      gasUsed: receipt.gasUsed.toString(),
      txHash: receipt.hash,
      ...(proveMs === undefined ? {} : { proveMs }),
    });
    return receipt;
  };
  /** A withdraw of the give asset by a wallet opened from its phrase, to an address nothing else pays. */
  const spendRestored = async (
    step: string,
    phrase: string,
    signer: HardhatEthersSigner,
    leafIndex: bigint,
    value: bigint,
  ): Promise<void> => {
    const recipient = freshRecipient();
    const wallet = await openWallet(phrase, signer);
    landed(step, await wallet.withdraw(leafIndex, value, recipient));
    givePaidOut += value;
    check(`${step}: paid out`, await give.balanceOf(recipient), value);
  };

  console.log("1. A signed payment request, paid, completed and restored");
  const payeePhrase = newPhrase();
  const payee = await spendingOf(payeePhrase);
  const payeeAt = await addressOf(payeePhrase, 0n);
  const payeeText = await encodeAddress(payeeAt.address);
  const lane = DepositLane.openPosting(new InMemoryDepositCounters(), 0n, null);
  const reservation = await lane.reserve();
  const askedAt = await chainNow();
  const posting = await assemblePayeePosting({
    spending: payee,
    at: {
      chainId,
      pool: config.pool,
      submitter: ethers.ZeroAddress,
      expiry: 0n,
    },
    compliance: ComplianceKeyRing.from(
      (await readHistory()).complianceKeys,
    ).current().key,
    to: payeeAt,
    keystore: null,
    reservation,
    assetId: assetIdOf(giveAddr, chainId),
    minValue: REQUESTED,
    refundTo: payer.address,
    expiry: askedAt + DAY,
  });
  const signed = await signPaymentRequest(
    payee,
    payeeAt,
    { chainId, ...posting.terms },
    askedAt,
  );
  const checkRequest = async (request: SignedPaymentRequest) =>
    verifyPaymentRequest(
      await decodeAddress(payeeText),
      request,
      config.pool,
      askedAt,
    );
  const requestVerdict = async (request: SignedPaymentRequest) => {
    try {
      await checkRequest(request);
    } catch (error) {
      if (error instanceof PaymentRequestError) return "refused";
      throw error;
    }
    return "accepted";
  };
  check(
    "the payer accepts the payee's request against its address string",
    await requestVerdict(signed),
    "accepted",
  );
  check(
    "a request naming another core under the same signature",
    await requestVerdict({
      ...signed,
      request: { ...signed.request, core: signed.request.core + 1n },
    }),
    "refused",
  );
  const terms = {
    core: signed.request.core,
    assetId: signed.request.assetId,
    minValue: signed.request.minValue,
    refundTo: signed.request.refundTo,
    expiry: signed.request.expiry,
  };
  await mined("mint", give.mint(payer.address, REQUEST_PAID));
  await mined(
    "approve",
    give.connect(payer).approve(config.pool, REQUEST_PAID),
  );
  const underpaid = await revertName(
    pool.connect(payer).payPosting.staticCall(terms, REQUESTED - 1n),
    iface,
  );
  check(
    "a payment below the requested value refused with",
    underpaid.name,
    "CompletionBelowMinimum",
  );
  await land(
    "payment request: payPosting",
    pool.connect(payer).payPosting(terms, REQUEST_PAID),
  );
  givePaidIn += REQUEST_PAID;
  const [postingProof, postingMs] = await timed(() =>
    provePosting(posting.witness),
  );
  await land(
    "payment request: completePosting",
    pool.connect(relayer).completePosting(terms, REQUEST_PAID, {
      proof: postingProof.proof,
      publicInputs: postingProof.publicInputs,
      ctx: ctxOf(posting.context),
    }),
    postingMs,
  );
  await lane.landed(reservation);
  const payeeRestored = await restoredFrom(payeePhrase);
  check(
    "payee restored from its phrase: rows held apart",
    payeeRestored.heldApart.length,
    0,
  );
  const requested = only("the payee's notes", payeeRestored.notes);
  check(
    "payee restored from its phrase: the request's note",
    `${requested.origin} ${requested.note.value} to ${requested.note.owner}`,
    `completed ${REQUEST_PAID} to ${payeeAt.owner}`,
  );
  await spendRestored(
    "payment request: withdraw by the restored payee",
    payeePhrase,
    relayer,
    requested.leafIndex,
    REQUEST_SPEND,
  );

  console.log("2. A Kage swap between two wallets, restored from both phrases");
  const takerPhrase = newPhrase();
  const makerPhrase = newPhrase();
  const solverPhrase = newPhrase();
  const takerSender = signers[TAKER_SENDER];
  const makerSender = signers[MAKER_SENDER];
  await mined("mint", give.mint(takerSender.address, SWAP.takerDeposit));
  await mined("mint", want.mint(makerSender.address, SWAP.makerDeposit));
  const takerWallet = await openWallet(takerPhrase, takerSender);
  const account = await takerWallet.registerAccount();
  landed("Kage taker: keystore register", account);
  landed(
    "Kage taker: deposit to its account",
    await takerWallet.deposit(
      giveAddr,
      SWAP.takerDeposit,
      await takerWallet.nextAddress(
        await takerWallet.sync(),
        account.accountId,
      ),
    ),
  );
  givePaidIn += SWAP.takerDeposit;
  const makerWallet = await openWallet(makerPhrase, makerSender);
  landed(
    "Kage maker: deposit",
    await makerWallet.deposit(wantAddr, SWAP.makerDeposit),
  );

  const settlement = KageSettlement__factory.connect(
    stringField(record, "kage", "settlement"),
    submitter,
  );
  const swapWords = {
    chainId,
    pool: config.pool,
    settleCircuitId: SWAP_SETTLE_CIRCUIT_ID,
    settlementModule: await settlement.getAddress(),
    keystoreWindow: await Keystore__factory.connect(
      config.keystore,
      ethers.provider,
    ).rootWindow(),
  };
  const solverText = await encodeAddress(
    (await addressOf(solverPhrase, 0n)).address,
  );
  /** What one trader reads for itself: its restored wallet, its one unspent note and the chain words it proves over. */
  const trader = async (wallet: HowlClient) => {
    const state = await wallet.sync();
    const tree = await noteTreeFromHistory(state.history);
    const treeRoot = tree.getRoot().toBigInt();
    if (BigInt((await pool.latestCheckpoint())[0]) !== treeRoot)
      await mined("checkpoint", pool.checkpoint());
    const [root] = await pool.latestCheckpoint();
    check("the trader's tree is the pool's checkpoint", BigInt(root), treeRoot);
    const [rootTime] = await pool.rootStamp(root);
    const [, hookRoot] = await pool.spendContext();
    const ring = ComplianceKeyRing.from(state.history.complianceKeys);
    const view: SpendChainView = {
      root: BigInt(root),
      rootTime,
      keystore: {
        root: state.keystoreTree.root(),
        currentAt: await chainNow(),
      },
      hookRoot,
      compliance: ring.current().key,
      ring,
      path: (i) => tree.getMerklePath(Number(i)).map((f) => f.toBigInt()),
    };
    return {
      settlement: swapWords,
      view,
      keystore: keystoreView(state),
      input: only("the trader's unspent notes", HowlClient.unspent(state)),
      solver: await decodeAddress(solverText),
      issued: {
        highestUsedAddress:
          state.restored.nextAddress === 0n
            ? null
            : state.restored.nextAddress - 1n,
        accounts: state.restored.keystoreAccounts.map((a) => ({
          accountId: a.leaf.accountId,
        })),
      },
      life: swapWords.keystoreWindow,
    };
  };
  const prove = async (
    x: AssembledSwapSide,
  ): Promise<{ side: ProvenSide; ms: number }> => {
    const [proof, ms] = await timed(() => proveSwapSide(x.witness));
    return {
      side: {
        proof: ethers.hexlify(proof.proof),
        publicInputs: proof.publicInputs,
        expiry: x.expiry,
        record: [x.record[0], x.record[1]],
      },
      ms,
    };
  };
  const takerReads = await trader(takerWallet);
  const makerReads = await trader(makerWallet);
  const taker = await assembleSwapSide({
    ...takerReads,
    spending: await spendingOf(takerPhrase),
    terms: {
      role: "taker",
      giveValue: SWAP.give,
      wantAssetId: assetIdOf(wantAddr, chainId),
      wantValue: SWAP.want,
    },
    feeValue: SWAP.takerFee,
  });
  // The taker hands the maker its order as one string; the maker reads it for this pool at its own proof time.
  const venue = { chainId, pool: config.pool };
  const orderText = await encodeSwapOrder(taker.order, venue);
  const makerNow = makerReads.view.keystore.currentAt;
  const orderRefusal = async (
    text: string,
    at: { chainId: bigint; pool: string; now: bigint },
  ): Promise<string> => {
    try {
      await decodeSwapOrder(text, at);
    } catch (error) {
      if (!(error instanceof SwapOrderDecodeError)) throw error;
      return error.reason;
    }
    return "accepted";
  };
  check(
    "the encoded order read for another pool",
    await orderRefusal(orderText, {
      chainId,
      pool: config.keystore,
      now: makerNow,
    }),
    "WRONG_POOL",
  );
  check(
    "the encoded order read after its expiry",
    await orderRefusal(orderText, { ...venue, now: taker.order.expiry }),
    "EXPIRED",
  );
  check(
    "the encoded order with one character changed",
    await orderRefusal(
      `${orderText.slice(0, -1)}${orderText.endsWith("q") ? "p" : "q"}`,
      { ...venue, now: makerNow },
    ),
    "CHECKSUM",
  );
  check(
    "a swap side whose solver is the trader's own address",
    await assembleSwapSide({
      ...takerReads,
      solver: (await addressOf(takerPhrase, 0n)).address,
      spending: await spendingOf(takerPhrase),
      terms: { role: "taker", order: taker.order },
      feeValue: SWAP.takerFee,
    }).then(
      () => "assembled",
      (error: unknown) =>
        error instanceof AssemblyError &&
        error.message.includes("this wallet's own address")
          ? "refused as the wallet's own address"
          : String(error),
    ),
    "refused as the wallet's own address",
  );
  const maker = await assembleSwapSide({
    ...makerReads,
    spending: await spendingOf(makerPhrase),
    terms: {
      role: "maker",
      order: await decodeSwapOrder(orderText, { ...venue, now: makerNow }),
    },
    feeValue: SWAP.makerFee,
  });
  check(
    "the taker spends as a keystore account, the maker as a key",
    `${taker.witness.spend.keystore.isAccount} ${maker.witness.spend.keystore.isAccount}`,
    "true false",
  );
  const takerProof = await prove(taker);
  const makerProof = await prove(maker);
  const giveBeforeSwap = await poolGive();
  const wantBeforeSwap = await poolWant();
  await land(
    "Kage settleSwap between two wallets",
    settlement.connect(relayer).settleSwap(makerProof.side, takerProof.side),
    takerProof.ms + makerProof.ms,
  );
  check("the swap moves no give asset", await poolGive(), giveBeforeSwap);
  check("the swap moves no want asset", await poolWant(), wantBeforeSwap);
  const replayed = await revertName(
    settlement
      .connect(relayer)
      .settleSwap.staticCall(makerProof.side, takerProof.side),
    settlement.interface,
  );
  check(
    "the settled pair refused a second time with",
    `${replayed.name} ${BigInt(replayed.args[0])}`,
    `NoteAlreadySpent ${maker.nullifier}`,
  );

  const restoredTrades: Record<string, RestoredNote[]> = {};
  for (const [name, phrase, side] of [
    ["taker", takerPhrase, taker],
    ["maker", makerPhrase, maker],
  ] as const) {
    const wallet = await restoredFrom(phrase);
    check(
      `${name} restored from its phrase: rows held apart`,
      wallet.heldApart.length,
      0,
    );
    const settled = wallet.notes.filter((n) => n.origin === "settlement");
    restoredTrades[name] = settled;
    check(
      `${name} restored from its phrase: its change and received notes, and no other`,
      settled.map((n) => describeNote(n.note)).join(" "),
      [side.side.change.output.note, side.side.received.output.note]
        .map(describeNote)
        .join(" "),
    );
    check(
      `${name} restored from its phrase: both settlement notes unspent, its deposit spent`,
      [
        ...settled,
        only(
          `${name} deposit`,
          wallet.notes.filter((n) => n.origin === "deposit"),
        ),
      ]
        .map((n) => (n.spentIn === null ? "unspent" : "spent"))
        .join(" "),
      "unspent unspent spent",
    );
    const fee = only(`${name} sent fees`, wallet.sent);
    check(
      `${name} restored from its phrase: the fee it sent, and to whom`,
      `${fee.opened.note.value} to ${fee.payeeViewX}`,
      `${side.side.fee.note.value} to ${(await decodeAddress(solverText)).viewX}`,
    );
  }
  check(
    "taker restored from its phrase: settlement notes stay on its keystore account",
    restoredTrades.taker
      .map((n) => n.holder.kind === "account" && n.holder.accountId)
      .join(" "),
    [account.accountId, account.accountId].join(" "),
  );
  const [takerChange, takerReceived] = restoredTrades.taker;
  const [makerChange, makerReceived] = restoredTrades.maker;
  const giveId = assetIdOf(giveAddr, chainId);
  const wantId = assetIdOf(wantAddr, chainId);
  check(
    "each side holds what the terms leave it, in the terms' assets",
    [takerChange, takerReceived, makerChange, makerReceived]
      .map((n) => `${n.note.value} of ${n.note.assetId}`)
      .join(", "),
    [
      `${SWAP.takerDeposit - SWAP.give - SWAP.takerFee} of ${giveId}`,
      `${SWAP.want} of ${wantId}`,
      `${SWAP.makerDeposit - SWAP.want - SWAP.makerFee} of ${wantId}`,
      `${SWAP.give} of ${giveId}`,
    ].join(", "),
  );
  const solverRestored = await restoredFrom(solverPhrase);
  check(
    "solver restored from its phrase: both fees, the maker's first",
    solverRestored.notes
      .map((n) => `${n.origin} ${n.note.assetId} ${n.note.value}`)
      .join(", "),
    [
      `received ${makerReads.input.note.assetId} ${SWAP.makerFee}`,
      `received ${takerReads.input.note.assetId} ${SWAP.takerFee}`,
    ].join(", "),
  );
  await spendRestored(
    "Kage taker: withdraw of its restored change",
    takerPhrase,
    takerSender,
    takerChange.leafIndex,
    TRADER_SPEND,
  );
  await spendRestored(
    "Kage maker: withdraw of its restored received note",
    makerPhrase,
    makerSender,
    makerReceived.leafIndex,
    TRADER_SPEND,
  );

  console.log(
    "3. A 2-of-3 group: created, paid, restored and spent by quorums",
  );
  const memberPhrases = [newPhrase(), newPhrase(), newPhrase()];
  const memberSeeds = await Promise.all(
    memberPhrases.map((p) => SeedRoot.fromMnemonic(p)),
  );
  const board = GroupBoard__factory.connect(
    stringField(record, "contracts", "groupBoard"),
    submitter,
  );
  const boardAddr = await board.getAddress();
  const groupAt = { chainId, board: BigInt(boardAddr) };
  const created = await runLocalGroupCreation({
    copyKeys: await Promise.all(
      memberSeeds.map((s) => s.groupCopyKey(0n, null)),
    ),
    threshold: 2,
    signers: [1n, 2n],
    at: groupAt,
    context: GROUP_CONTEXT,
  });
  await land("group creation post", board.post(groupCreation(created.post)));

  const rp = await RealProofPool.attach(pool, give, config.startBlock);
  const groupPayer = await keySpender(
    GROUP_PAYER_KEYS.ask,
    GROUP_PAYER_KEYS.nk,
  );
  const depositFor = async (step: string, value: bigint): Promise<Owned> => {
    await mined("mint", give.mint(submitter.address, value));
    await mined("approve", give.approve(config.pool, value));
    const [made, ms] = await timed(() => rp.depositProof(groupPayer, value));
    const receipt = await land(
      step,
      pool.deposit(made.proof.proof, made.proof.publicInputs, OPEN_CONTEXT),
      ms,
    );
    givePaidIn += value;
    const index = only(step, await rp.mirror.follow(receipt));
    return { note: made.note, index: BigInt(index), owner: groupPayer };
  };
  /** The group as one member's restore gives it, its spends signed by `quorum`. */
  const groupSpender = async (
    membership: GroupMembership,
    shares: readonly GjkrKeyShare[],
    quorum: bigint[],
  ): Promise<Spender> => {
    const key = await groupSpendKey(membership.viewing, config.pool, {
      chainId,
      pool: config.pool,
      d: 0n,
      account: null,
    });
    const issued = await groupAddress(
      membership.viewing,
      chainId,
      config.pool,
      0n,
    );
    return {
      ak: key.authority,
      nk: key.nk,
      nkPub: await fixedBase(key.nk),
      ownerTag: key.ownerTag,
      owner: key.owner,
      view: await pointFromX(issued.address.viewX),
      signer: async (m) => {
        for (let round = 0; round < SIGNING_ROUNDS; round++) {
          const signature = await localGroupSpendSign(
            shares,
            quorum,
            membership.post.threshold,
            key,
            m,
          );
          if (signature !== null) return signature;
        }
        throw new RehearsalMismatch(
          `no group signature after ${SIGNING_ROUNDS} rounds`,
        );
      },
    };
  };
  const membership = await acceptGroupPost(created.post, groupAt, {
    copyKeySecret: (await memberSeeds[0].groupCopyKey(0n, null)).secret,
  });
  const funding = await depositFor("group payer: deposit", GROUP_FUNDING);
  const [payment, paymentMs] = await timed(async () =>
    rp.transferProof(
      funding,
      await groupSpender(membership, created.keys, [1n, 2n]),
      GROUP_PAYMENT,
    ),
  );
  const paymentReceipt = await land(
    "transfer to a group",
    pool
      .connect(relayer)
      .privateTransfer(
        payment.proof.proof,
        payment.proof.publicInputs,
        OPEN_CONTEXT,
      ),
    paymentMs,
  );
  const [, payerChangeIndex] = await rp.mirror.follow(paymentReceipt);
  const payerChange: Owned = {
    note: payment.change.note,
    index: BigInt(payerChangeIndex),
    owner: groupPayer,
  };
  /** One member's restore from its phrase and the chain: the group it belongs to and the group's unspent note. */
  const memberRestores = async (member: number) => {
    const { groups, refused } = await restoreGroupNotes(
      await SeedRoot.fromMnemonic(memberPhrases[member]),
      await readGroupPosts(ethers.provider, {
        chainId,
        board: boardAddr,
        fromBlock: config.startBlock,
        toBlock: await ethers.provider.getBlockNumber(),
        maxBlockSpan: LOG_SPAN,
      }),
      groupAt,
      await readHistory(),
    );
    check(
      `group member ${member + 1} restored from its phrase: refused copies`,
      refused.length,
      0,
    );
    const group = only(`groups of member ${member + 1}`, groups);
    return {
      membership: group.membership,
      note: only(
        `unspent group notes of member ${member + 1}`,
        group.notes.notes.filter((n) => n.spentIn === null),
      ),
    };
  };
  for (const member of [0, 1, 2]) {
    const found = await memberRestores(member);
    check(
      `group member ${member + 1} restored from its phrase: the group's note`,
      describeNote(found.note.note),
      describeNote(payment.payNote),
    );
  }
  const lone = await groupSpendKey(membership.viewing, config.pool, {
    chainId,
    pool: config.pool,
    d: 0n,
    account: null,
  });
  let loneRefusal = "signed";
  try {
    await localGroupSpendSign(created.keys, [1n], 1, lone, GROUP_CONTEXT);
  } catch (error) {
    if (!(error instanceof GroupError)) throw error;
    loneRefusal = error.reason;
  }
  check("one member alone signing for the group", loneRefusal, "BAD_SIGNATURE");
  const loneNote = await memberRestores(0);
  check(
    "a withdraw of the group's note signed with one member's share",
    await circuitRefusal(async () =>
      rp.withdrawProof({
        input: {
          note: loneNote.note.note,
          index: loneNote.note.leafIndex,
          owner: {
            ...(await groupSpender(loneNote.membership, created.keys, [1n])),
            signer: (m) => schnorrSignHedged(created.keys[0].share, m),
          },
        },
        value: GROUP_SPEND,
        recipient: freshRecipient(),
      }),
    ),
    NOT_THE_SIGNER,
  );
  let groupLeft = GROUP_PAYMENT;
  for (const [member, quorum] of [
    [2, [1n, 3n]],
    [1, [2n, 3n]],
  ] as const) {
    const found = await memberRestores(member);
    const recipient = freshRecipient();
    const step = `group withdraw by members ${quorum.join(" and ")}`;
    // The change as the wallet derives it from the group's viewing keys, so every member's restore finds it.
    const { viewing } = found.membership;
    const { output: change } = await selfOutputOf(
      viewing,
      await ownedNullifier(
        viewing,
        { chainId, pool: config.pool },
        found.note,
        rp.c,
      ),
      0n,
      found.note,
      rp.c,
      packParents(found.note.leafIndex, 0n),
      { assetId: rp.asset, value: groupLeft - GROUP_SPEND },
    );
    const [spend, spendMs] = await timed(async () =>
      rp.withdrawProof({
        change: { eph: change.eph, blind: 0n, note: change.note },
        input: {
          note: found.note.note,
          index: found.note.leafIndex,
          owner: await groupSpender(found.membership, created.keys, [
            ...quorum,
          ]),
        },
        value: GROUP_SPEND,
        recipient,
      }),
    );
    await rp.mirror.follow(
      await land(
        step,
        pool
          .connect(relayer)
          .withdraw(
            spend.proof.proof,
            spend.proof.publicInputs,
            OPEN_CONTEXT,
            ethers.ZeroHash,
          ),
        spendMs,
      ),
    );
    givePaidOut += GROUP_SPEND;
    groupLeft -= GROUP_SPEND;
    check(`${step}: paid out`, await give.balanceOf(recipient), GROUP_SPEND);
  }
  check(
    "the group's change after both quorums",
    (await memberRestores(0)).note.note.value,
    groupLeft,
  );

  console.log("4. A compliance key change with a proof of the new key");
  const previousKey = rp.c;
  const nextKey = await fixedBase(NEXT_COMPLIANCE_SECRET);
  const otherKey = await fixedBase(OTHER_COMPLIANCE_SECRET);
  const [nextProof, nextMs] = await timed(() => proveComplianceKey(nextKey));
  const otherProof = await proveComplianceKey(otherKey);
  const timelock = stringField(record, "governance", "timelock");
  const govern = timelockGovernor({
    govSafe: stringField(record, "governance", "govSafe"),
    timelock,
    keys,
    submitter,
  });
  const rotateCall = (key: { x: bigint; y: bigint }, proof: Uint8Array) =>
    iface.encodeFunctionData("rotateComplianceKey", [key.x, key.y, proof]);
  const refusedRotation = async (from: string, data: string) =>
    (
      await revertName(
        ethers.provider.call({ from, to: config.pool, data }),
        iface,
      )
    ).name;
  const guardian = stringField(record, "governance", "guardianSafe");
  check(
    "a key change by the guardian refused with",
    await refusedRotation(guardian, rotateCall(nextKey, nextProof.proof)),
    "AccessControlUnauthorizedAccount",
  );
  check(
    "a key change without a proof refused with",
    await refusedRotation(timelock, rotateCall(nextKey, new Uint8Array())),
    "InvalidComplianceKeyProof",
  );
  check(
    "a key change with another key's proof refused with",
    await refusedRotation(timelock, rotateCall(nextKey, otherProof.proof)),
    "InvalidComplianceKeyProof",
  );
  // Both are proven under the key in force and submitted once it is the previous one: inside its overlap, and past it.
  const inFlight = await rp.depositProof(groupPayer, ROTATION_DEPOSIT);
  const late = await rp.depositProof(groupPayer, ROTATION_DEPOSIT);
  const [, , versionBefore] = await pool.complianceKey();
  const governed = await govern({
    label: "compliance key change",
    batch: {
      calls: [
        {
          to: config.pool,
          value: 0n,
          data: rotateCall(nextKey, nextProof.proof),
        },
      ],
      predecessor: ethers.ZeroHash,
      salt: ethers.id("local-rehearsal-compliance-key-change"),
    },
  });
  gas.push(
    ...governed.map((row, i) =>
      i === governed.length - 1 ? { ...row, proveMs: nextMs } : row,
    ),
  );
  check(
    "the pool's compliance key and version after the change",
    (await pool.complianceKey()).join(" "),
    [nextKey.x, nextKey.y, versionBefore + 1n].join(" "),
  );
  const [previousX, previousY, , overlapEnds] =
    await pool.previousComplianceKey();
  check(
    "the previous key stays named for its overlap",
    `${previousX} ${previousY}`,
    `${previousKey.x} ${previousKey.y}`,
  );
  await mined("mint", give.mint(submitter.address, 2n * ROTATION_DEPOSIT));
  await mined("approve", give.approve(config.pool, 2n * ROTATION_DEPOSIT));
  const sendDeposit = (made: typeof inFlight) =>
    [made.proof.proof, made.proof.publicInputs, OPEN_CONTEXT] as const;
  await rp.mirror.follow(
    await land(
      "deposit under the previous compliance key, in its overlap",
      pool.deposit(...sendDeposit(inFlight)),
    ),
  );
  givePaidIn += ROTATION_DEPOSIT;
  check(
    "a second key change inside the overlap refused with",
    await refusedRotation(timelock, rotateCall(otherKey, otherProof.proof)),
    "ComplianceKeyOverlapActive",
  );
  await warpTo(overlapEnds);
  check(
    "a deposit under the previous key past its overlap refused with",
    (await revertName(pool.deposit.staticCall(...sendDeposit(late)), iface))
      .name,
    "ComplianceKeyStale",
  );
  rp.c = nextKey;
  await depositFor("deposit under the new compliance key", ROTATION_DEPOSIT);
  const oldNoteRecipient = freshRecipient();
  const [oldSpend, oldSpendMs] = await timed(() =>
    rp.withdrawProof({
      input: payerChange,
      value: ROTATION_SPEND,
      recipient: oldNoteRecipient,
      cMint: previousKey,
    }),
  );
  await land(
    "withdraw of a note minted under the previous key",
    pool
      .connect(relayer)
      .withdraw(
        oldSpend.proof.proof,
        oldSpend.proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      ),
    oldSpendMs,
  );
  givePaidOut += ROTATION_SPEND;
  check(
    "the note of the previous key paid out",
    await give.balanceOf(oldNoteRecipient),
    ROTATION_SPEND,
  );
  const [keyNowX, keyNowY] = await pool.complianceKey();
  check(
    "its change is minted under the key the pool holds now",
    `${BigInt(oldSpend.proof.publicInputs[4])} ${BigInt(oldSpend.proof.publicInputs[5])}`,
    `${keyNowX} ${keyNowY}`,
  );
  const makerAfter = await restoredFrom(makerPhrase);
  const makerHeld = only(
    "the maker's unspent give-asset notes",
    makerAfter.notes.filter(
      (n) => n.spentIn === null && n.note.assetId === rp.asset,
    ),
  );
  check(
    "maker restored from its phrase after the change: the note is under the previous key",
    `${makerHeld.note.cMintX} ${makerHeld.note.value}`,
    `${previousKey.x} ${SWAP.give - TRADER_SPEND}`,
  );
  await spendRestored(
    "Kage maker: withdraw after the compliance key change",
    makerPhrase,
    makerSender,
    makerHeld.leafIndex,
    TRADER_SPEND,
  );

  console.log("Final accounting");
  check(
    "the pool's give asset moved by what these flows paid in and out",
    (await poolGive()) - giveAtStart,
    givePaidIn - givePaidOut,
  );
  check(
    "the pool's want asset moved by the maker's deposit",
    (await poolWant()) - wantAtStart,
    SWAP.makerDeposit,
  );
  fs.writeFileSync(
    out,
    JSON.stringify(
      { gas: await withCheckpoints(gas, config.pool), checks },
      null,
      2,
    ),
  );
  const phrasesOut = process.env.PHRASES_OUT;
  if (phrasesOut) {
    const wallets = [];
    for (const [name, phrase] of [
      ["payee", payeePhrase],
      ["taker", takerPhrase],
      ["maker", makerPhrase],
      ["solver", solverPhrase],
    ] as const) {
      const unspent = (await restoredFrom(phrase)).notes.filter(
        (n) => n.spentIn === null,
      );
      const held = (id: bigint): string =>
        unspent
          .filter((n) => n.note.assetId === id)
          .reduce((sum, n) => sum + n.note.value, 0n)
          .toString();
      wallets.push({
        name,
        phrase,
        holds: { [giveAddr]: held(giveId), [wantAddr]: held(wantId) },
      });
    }
    fs.writeFileSync(phrasesOut, JSON.stringify({ wallets }, null, 2), {
      mode: 0o600,
    });
  }
  console.log(`WALLETS PASSED (${checks.length} checks); ${out}`);
}

if (require.main === module) {
  main()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error(error);
      process.exit(1);
    });
}
