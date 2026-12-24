/**
 * One payment through the pool on a local chain, with real proofs and the generated verifiers. Alice shields 1,000,
 * sends 400 to Bob, Bob finds the payment with his viewing key and withdraws 150 to a fresh address, the compliance key
 * opens every note, and the pool's token balance and note tree are compared with the wallets' own totals. The notes are
 * key-owned: no keystore account is registered. Every verifier address the pool and its keystore hold must carry the
 * generated verifier's code, and each action is replayed on the block before it with one word raised by one, which the
 * pool must refuse.
 * SLICE_BREAK=amount|root|nullifier|replay changes that word of Bob's honest withdraw, or sends it twice, as a mined
 * transaction, and expects the pool to revert. scripts/slice-local.sh runs this and lists the exit codes.
 */
import { artifacts, ethers } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { Interface, TransactionReceipt } from "ethers";
import type { ProofData } from "@hisoka/prover";
import { proveComplianceKey } from "@hisoka/prover";
import { Fr, newSeededTree } from "@hisoka/wallets";
import {
  addressTag,
  addressViewingKey,
  decodeAddress,
  encodeAddress,
  type IncomingViewingKey,
  incomingViewingKey,
  type IssuedAddress,
  openPayment,
  SeedRoot,
} from "@hisoka/wallets/keys";
import { fixedBase } from "@hisoka/wallets/note";
import type { RestoredNote } from "@hisoka/wallets/state";
import {
  complianceNullifier,
  localComplianceEcdh,
  openRow,
  type ComplianceView,
} from "@hisoka/wallets/threshold";
import {
  type ClientProver,
  type ClientProvider,
  type ClientState,
  HowlClient,
  type LandedAction,
  type PoolConfig,
  type ProvedStatement,
} from "@hisoka/wallet-runtime/client";
import { RealProofPool } from "../test/helpers/realProofPool";
import { CIRCUIT, CIRCUIT_COMPLIANCE_KEY } from "../test/helpers/statement";
import {
  generatedVerifierName,
  loadCircuitTable,
  revertName,
} from "./circuit-table";
import { LOCAL_PROVER } from "./howl-client";

const SHIELD = ethers.parseEther("1000");
const SEND = ethers.parseEther("400");
const WITHDRAW = ethers.parseEther("150");
const TOKENS = (v: bigint): string => ethers.formatEther(v);

const ALICE_SEED = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const BOB_SEED =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const COMPLIANCE_SECRET = 0x0c0ffee5eedn;

const LOG_SPAN = 1_000;
const RECEIPT_POLL_MS = 50;
const RECEIPT_TIMEOUT_MS = 120_000;

/** Places of the statement words the slice reads or changes, in the pool's layouts of the three actions. */
const DEPOSIT_VALUE = 5;
const TRANSFER_PAYMENT_LEAF = 8;
const WITHDRAW_WORDS = { amount: 7, nullifier: 8, root: 9 } as const;

/** The error the pool must answer each break with. */
const BREAKS = {
  amount: "InvalidProof",
  root: "InvalidRoot",
  nullifier: "InvalidProof",
  replay: "NullifierAlreadySpent",
} as const;
type Break = keyof typeof BREAKS;

const EXIT = { pass: 0, reverted: 1, error: 3, accepted: 4 } as const;

class SliceError extends Error {
  constructor(
    message: string,
    readonly code: number = EXIT.error,
  ) {
    super(message);
    this.name = "SliceError";
  }
}

function check(label: string, got: unknown, want: unknown): void {
  if (String(got) !== String(want))
    throw new SliceError(`${label}: got ${String(got)}, want ${String(want)}`);
  console.log(`    ok  ${label}: ${String(got)}`);
}

function breakFromEnv(): Break | null {
  const raw = process.env.SLICE_BREAK ?? "";
  if (raw === "") return null;
  if (!Object.keys(BREAKS).includes(raw))
    throw new SliceError(
      `SLICE_BREAK=${raw} is none of ${Object.keys(BREAKS).join(", ")}`,
    );
  return raw as Break;
}

/** Runs each proof through `proveFn` and keeps the last one's duration. */
class ProofClock {
  lastMs = 0;

  timed<A extends unknown[], R>(
    proveFn: (...args: A) => Promise<R>,
  ): (...args: A) => Promise<R> {
    return async (...args) => {
      const start = performance.now();
      const proof = await proveFn(...args);
      this.lastMs = performance.now() - start;
      return proof;
    };
  }

  get seconds(): string {
    return `${(this.lastMs / 1000).toFixed(2)} s`;
  }
}

function timedProver(clock: ProofClock): ClientProver {
  const t = <W>(f: (witness: W) => Promise<ProvedStatement>) => clock.timed(f);
  return {
    runsOn: LOCAL_PROVER.runsOn,
    deposit: t(LOCAL_PROVER.deposit),
    transfer: t(LOCAL_PROVER.transfer),
    split: t(LOCAL_PROVER.split),
    join: t(LOCAL_PROVER.join),
    withdraw: t(LOCAL_PROVER.withdraw),
    keystoreRegister: t(LOCAL_PROVER.keystoreRegister),
  };
}

async function gasSince(block: number): Promise<bigint> {
  let gas = 0n;
  const head = await ethers.provider.getBlockNumber();
  for (let n = block + 1; n <= head; n++) {
    const b = await ethers.provider.getBlock(n);
    if (b === null) throw new SliceError(`the node has no block ${n}`);
    gas += b.gasUsed;
  }
  return gas;
}

const unspentTotal = (state: ClientState, asset: bigint): bigint =>
  HowlClient.unspent(state)
    .filter((n) => n.note.assetId === asset)
    .reduce((sum, n) => sum + n.note.value, 0n);

function unspentNote(state: ClientState, value: bigint): RestoredNote {
  const found = HowlClient.unspent(state).filter((n) => n.note.value === value);
  if (found.length !== 1)
    throw new SliceError(
      `the wallet holds ${found.length} unspent notes of ${TOKENS(value)}, not one`,
    );
  return found[0];
}

function report(landed: LandedAction, clock: ProofClock): void {
  console.log(`    gas ${landed.gasUsed}, proof ${clock.seconds}`);
}

const viewingKeyOf = async (seed: string): Promise<IncomingViewingKey> =>
  incomingViewingKey(
    (await (await SeedRoot.fromMnemonic(seed)).account(0n, null))
      .fullViewingKey,
  );

/** A scan as a viewing-only device runs it: the pool's payment events, a viewing key and an address it issued. */
async function scanWithViewingKey(
  rp: RealProofPool,
  ivk: IncomingViewingKey,
  address: IssuedAddress,
  startBlock: number,
): Promise<{ leafIndex: bigint; value: bigint; leaf: bigint }[]> {
  const key = await addressViewingKey(ivk, address);
  const memos = await rp.pool.queryFilter(
    rp.pool.filters.NewPrivateMemo(),
    startBlock,
  );
  const found = [];
  for (const { args } of memos) {
    if (args.tag !== addressTag(address.address)) continue;
    const leaf = BigInt(args.commitment);
    const { opened } = await openPayment(
      key,
      {
        tag: args.tag,
        leaf,
        ephX: args.ephemeralPK_x,
        cekWrap: args.cekWrap,
        ciphertext: args.packedCiphertext.map((w) => BigInt(w)),
        cMintX: rp.c.x,
      },
      address.d,
    );
    found.push({ leafIndex: args.leafIndex, value: opened.note.value, leaf });
  }
  return found;
}

async function complianceOpensAll(
  rp: RealProofPool,
  state: ClientState,
  known: ReadonlyMap<bigint, RestoredNote>,
): Promise<bigint> {
  const view: ComplianceView = {
    ecdh: localComplianceEcdh(COMPLIANCE_SECRET),
    keyXs: [rp.c.x],
  };
  const spent = new Set(state.history.actions.flatMap((a) => a.nullifiers));
  let unspent = 0n;
  let opened = 0;
  for (const row of state.history.actions.flatMap((a) => a.outputs)) {
    const note = await openRow(row, view);
    if (note === null)
      throw new SliceError(
        `the compliance key does not open leaf ${row.leafIndex}`,
      );
    const own = known.get(row.leafIndex);
    if (
      own === undefined ||
      own.note.value !== note.note.value ||
      own.note.owner !== note.note.owner
    )
      throw new SliceError(
        `leaf ${row.leafIndex}: the compliance key and the owner's wallet read different notes`,
      );
    const isSpent = spent.has(
      await complianceNullifier(note, Number(row.leafIndex), view),
    );
    if (!isSpent) unspent += note.note.value;
    opened++;
    console.log(
      `    leaf ${row.leafIndex}: ${TOKENS(note.note.value)}${isSpent ? ", spent" : ""}`,
    );
  }
  check(
    "notes opened by compliance",
    opened,
    (await rp.pool.getNextLeafIndex()) - 1n,
  );
  return unspent;
}

interface Call {
  from: string;
  /** Null creates a contract. */
  to: string | null;
  data: string;
  gasLimit?: bigint;
  blockTag?: number;
}

/** The error a call reverts with, or null when it succeeds. */
async function poolError(
  rp: RealProofPool,
  call: Call,
): Promise<string | null> {
  try {
    await ethers.provider.call(call);
    return null;
  } catch (e) {
    const name = revertName(rp.pool, e);
    if (name === null)
      throw new SliceError(
        `the pool reverted with no error its ABI names: ${String(e)}`,
      );
    return name;
  }
}

/** The error a mined transaction reverted with, read from its own trace. */
async function minedError(rp: RealProofPool, hash: string): Promise<string> {
  const trace = (await ethers.provider.send("debug_traceTransaction", [
    hash,
    { tracer: "callTracer" },
  ])) as { error?: string; output?: string };
  return (
    revertName(rp.pool, { data: trace.output }) ??
    `no error of the pool (${trace.error ?? "no reason"})`
  );
}

type Action = "deposit" | "privateTransfer" | "withdraw";

/** The statement of an action's call data, and that call data with one statement word replaced. */
function statementOf(rp: RealProofPool, action: Action, data: string) {
  const abi: Interface = rp.pool.interface;
  const args = abi.decodeFunctionData(action, data).toArray();
  const words = [...(args[1] as string[])];
  return {
    proof: args[0] as string,
    words,
    /** Raises word `at` by one after checking that it holds `value`. */
    raised(at: number, value: bigint): { words: string[]; data: string } {
      check(`word ${at} of the ${action}`, BigInt(words[at]), value);
      const changed = words.map((w, i) =>
        i === at ? ethers.toBeHex(value + 1n, 32) : w,
      );
      return {
        words: changed,
        data: abi.encodeFunctionData(action, [
          args[0],
          changed,
          ...args.slice(2),
        ]),
      };
    },
  };
}

async function requireTransaction(hash: string) {
  const tx = await ethers.provider.getTransaction(hash);
  if (tx === null || tx.blockNumber === null)
    throw new SliceError(`the node has no mined transaction ${hash}`);
  const { from, to, data, gasLimit, blockNumber } = tx;
  return { from, to, data, gasLimit, blockNumber };
}

/** Replays a landed action on the block before it: as sent it must pass, with word `at` raised by one it must not. */
async function refusesRaisedWord(
  rp: RealProofPool,
  action: Action,
  landed: LandedAction,
  at: number,
  value: bigint,
): Promise<void> {
  const tx = await requireTransaction(landed.txHash);
  const call = {
    from: tx.from,
    to: tx.to,
    data: tx.data,
    blockTag: tx.blockNumber - 1,
  };
  const { data } = statementOf(rp, action, tx.data).raised(at, value);
  check(
    `error of the ${action} as sent`,
    (await poolError(rp, call)) ?? "none",
    "none",
  );
  const error = await poolError(rp, { ...call, data });
  if (error === null)
    throw new SliceError(
      `the pool accepts the ${action} with word ${at} raised by one`,
      EXIT.accepted,
    );
  check(
    `error of the ${action} with word ${at} raised by one`,
    error,
    "InvalidProof",
  );
}

/** Every verifier address the pool and its keystore hold carries the code of the verifier generated for that slot. */
async function checkVerifiers(rp: RealProofPool): Promise<void> {
  const held: [string, string][] = [];
  const empty: number[] = [];
  for (const { circuitId, verifier } of loadCircuitTable().slots) {
    const at = await rp.pool.verifier(circuitId);
    if (verifier !== null) held.push([verifier.name, at]);
    else if (at === ethers.ZeroAddress) empty.push(circuitId);
    else
      throw new SliceError(
        `circuit ${circuitId} starts empty and holds the verifier ${at}`,
      );
  }
  const guards = await ethers.getContractAt("IPoolGuards", rp.addresses.pool);
  const keyVerifier = await guards.complianceKeyVerifier();
  const keySlot = await rp.pool.verifier(CIRCUIT_COMPLIANCE_KEY);
  if (keyVerifier !== keySlot)
    throw new SliceError(
      `complianceKeyVerifier() answers ${keyVerifier} and slot ${CIRCUIT_COMPLIANCE_KEY} holds ${keySlot}`,
    );
  const [keystoreAddress] = await rp.pool.spendContext();
  const keystore = await ethers.getContractAt("Keystore", keystoreAddress);
  held.push(["KeystoreRegisterVerifier", await keystore.registerVerifier()]);
  held.push(["KeystoreRotateVerifier", await keystore.rotateVerifier()]);
  for (const [name, at] of held) {
    const { deployedBytecode } = await artifacts.readArtifact(
      generatedVerifierName(name),
    );
    if ((await ethers.provider.getCode(at)) !== deployedBytecode)
      throw new SliceError(`${at} does not carry the code of ${name}`);
  }
  console.log(
    `    ok  generated code in ${held.length} slots: ${held.map(([name]) => name.replace("Verifier", "")).join(", ")}; none in circuits ${empty.join(", ")}`,
  );
}

/** Replays the pool's creation with another valid compliance key under the same proof, which the pool must refuse. */
async function refusesOtherKey(rp: RealProofPool): Promise<void> {
  const created = rp.pool.deploymentTransaction();
  if (created === null)
    throw new SliceError("the pool has no creation transaction");
  const tx = await requireTransaction(created.hash);
  const call = {
    from: tx.from,
    to: null,
    data: tx.data,
    blockTag: tx.blockNumber - 1,
  };
  const words = (k: { x: bigint; y: bigint }): string =>
    [k.x, k.y].map((w) => ethers.toBeHex(w, 32).slice(2)).join("");
  const parts = tx.data.split(words(rp.c));
  check("compliance keys in the creation", parts.length - 1, 1);
  check(
    "error of the creation as sent",
    (await poolError(rp, call)) ?? "none",
    "none",
  );
  const other = await fixedBase(COMPLIANCE_SECRET + 1n);
  const error = await poolError(rp, {
    ...call,
    data: parts.join(words(other)),
  });
  if (error === null)
    throw new SliceError(
      "the pool starts with a compliance key its proof does not name",
      EXIT.accepted,
    );
  check(
    "error of the creation with another valid key",
    error,
    "InvalidComplianceKeyProof",
  );
}

/** The receipt of a sent transaction, reverted or not; a loaded node returns the hash before it has mined it. */
async function minedReceipt(hash: string): Promise<TransactionReceipt> {
  const deadline = Date.now() + RECEIPT_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const receipt = await ethers.provider.getTransactionReceipt(hash);
    if (receipt !== null) return receipt;
    await new Promise((resolve) => setTimeout(resolve, RECEIPT_POLL_MS));
  }
  throw new SliceError(`${hash} is not mined after ${RECEIPT_TIMEOUT_MS} ms`);
}

/** Sends the broken withdraw as a mined transaction and returns the error it reverted with. `held` is what the honest
 *  withdraw's words must hold. */
async function sendBroken(
  rp: RealProofPool,
  signer: HardhatEthersSigner,
  kind: Break,
  honest: { data: string; gasLimit: bigint },
  held: Readonly<Record<keyof typeof WITHDRAW_WORDS, bigint>>,
): Promise<string> {
  const want = BREAKS[kind];
  const send = {
    from: signer.address,
    to: rp.addresses.pool,
    data: honest.data,
    gasLimit: honest.gasLimit,
  };
  if (kind !== "replay") {
    check(
      "error of the unchanged withdraw",
      (await poolError(rp, send)) ?? "none",
      "none",
    );
    const statement = statementOf(rp, "withdraw", honest.data);
    const at = WITHDRAW_WORDS[kind];
    const changed = statement.raised(at, held[kind]);
    console.log(
      `    word ${at}: ${statement.words[at]} -> ${changed.words[at]}`,
    );
    const verifier = await ethers.getContractAt(
      "IProofVerifier",
      await rp.pool.verifier(CIRCUIT.WITHDRAW),
    );
    check(
      "the pool's verifier on the honest statement",
      await verifier.verify(statement.proof, statement.words),
      true,
    );
    check(
      "the pool's verifier on the changed statement",
      await verifier.verify(statement.proof, changed.words),
      false,
    );
    send.data = changed.data;
  }
  const balance = await rp.token.balanceOf(rp.addresses.pool);
  const name = await poolError(rp, send);
  if (name === null)
    throw new SliceError(`the pool accepts the ${kind} break`, EXIT.accepted);
  if (name !== want)
    throw new SliceError(`${kind}: the pool reverts ${name}, not ${want}`);
  const { hash } = await signer.sendTransaction(send);
  const receipt = await minedReceipt(hash);
  if (receipt.status !== 0)
    throw new SliceError(`the pool mined the ${kind} break`, EXIT.accepted);
  console.log(`    mined and reverted, gas ${receipt.gasUsed}`);
  const mined = await minedError(rp, hash);
  check("error of the mined transaction", mined, want);
  check(
    "pool balance after the revert",
    TOKENS(await rp.token.balanceOf(rp.addresses.pool)),
    TOKENS(balance),
  );
  return mined;
}

async function main(): Promise<string> {
  const broken = breakFromEnv();
  const [alice, bob, pauser, upgrader, hardPauser] = await ethers.getSigners();
  const clock = new ProofClock();

  console.log("1. Deploy the pool and its keystore with their nine verifiers");
  const startBlock = await ethers.provider.getBlockNumber();
  const rp = await RealProofPool.deploy({
    admin: alice,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: COMPLIANCE_SECRET,
    proveKey: clock.timed<
      [Parameters<typeof proveComplianceKey>[0]],
      ProofData
    >(proveComplianceKey),
  });
  console.log(
    `    gas ${await gasSince(startBlock)} in all, compliance key proof ${clock.seconds}`,
  );
  await checkVerifiers(rp);
  await refusesOtherKey(rp);
  const token = await rp.token.getAddress();
  const config: PoolConfig = {
    chainId: rp.chainId,
    pool: rp.addresses.pool,
    keystore: rp.addresses.keystore,
    startBlock,
  };
  const prover = timedProver(clock);
  const wallet = async (signer: HardhatEthersSigner, seed: string) =>
    HowlClient.open({
      provider: ethers.provider as unknown as ClientProvider,
      signer,
      config,
      seed: await SeedRoot.fromMnemonic(seed),
      prover,
      logSpan: LOG_SPAN,
      receiptPollMs: RECEIPT_POLL_MS,
      receiptTimeoutMs: RECEIPT_TIMEOUT_MS,
      log: () => undefined,
    });
  const aliceWallet = await wallet(alice, ALICE_SEED);
  const bobWallet = await wallet(bob, BOB_SEED);
  const aliceTokens = await rp.token.balanceOf(alice.address);

  console.log(`2. Alice shields ${TOKENS(SHIELD)}`);
  const shield = await aliceWallet.deposit(token, SHIELD);
  report(shield, clock);
  check(
    "tokens taken from Alice",
    TOKENS(aliceTokens - (await rp.token.balanceOf(alice.address))),
    TOKENS(SHIELD),
  );
  await refusesRaisedWord(rp, "deposit", shield, DEPOSIT_VALUE, SHIELD);

  console.log(`3. Alice sends ${TOKENS(SEND)} to Bob's address`);
  const bobAddress = await bobWallet.nextAddress(await bobWallet.sync());
  const shielded = unspentNote(await aliceWallet.sync(), SHIELD);
  const sent = await aliceWallet.transfer(
    shielded.leafIndex,
    await decodeAddress(await encodeAddress(bobAddress.address)),
    SEND,
    [0n, 0n],
  );
  report(sent, clock);
  await refusesRaisedWord(
    rp,
    "privateTransfer",
    sent,
    TRANSFER_PAYMENT_LEAF,
    sent.payment.leaf,
  );

  console.log("4. Bob scans the pool's events with his viewing key");
  const payments = await scanWithViewingKey(
    rp,
    await viewingKeyOf(BOB_SEED),
    bobAddress,
    startBlock,
  );
  check("payments found", payments.length, 1);
  check("value opened", TOKENS(payments[0].value), TOKENS(SEND));
  check(
    "leaf Alice minted",
    ethers.toBeHex(payments[0].leaf, 32),
    ethers.toBeHex(sent.payment.leaf, 32),
  );
  check(
    "payments Alice's viewing key finds",
    (
      await scanWithViewingKey(
        rp,
        await viewingKeyOf(ALICE_SEED),
        await aliceWallet.nextAddress(await aliceWallet.sync()),
        startBlock,
      )
    ).length,
    0,
  );

  const fresh = ethers.Wallet.createRandom().address;
  console.log(`5. Bob withdraws ${TOKENS(WITHDRAW)} to ${fresh}`);
  // The checkpoint the withdraw proves against is saved first, so a rollback of the withdraw keeps it.
  await (await rp.pool.checkpoint()).wait();
  const [provenRoot] = await rp.pool.latestCheckpoint();
  const snapshot = (await ethers.provider.send("evm_snapshot", [])) as string;
  const out = await bobWallet.withdraw(payments[0].leafIndex, WITHDRAW, fresh);
  report(out, clock);
  check(
    "tokens at the fresh address",
    TOKENS(await rp.token.balanceOf(fresh)),
    TOKENS(WITHDRAW),
  );
  await refusesRaisedWord(rp, "withdraw", out, WITHDRAW_WORDS.amount, WITHDRAW);

  if (broken !== null) {
    const honest = await requireTransaction(out.txHash);
    const [spent] = await rp.pool.queryFilter(
      rp.pool.filters.Withdrawal(),
      out.blockNumber,
    );
    if (broken === "replay") console.log("6. The same withdraw is sent again");
    else {
      console.log(
        `6. The withdraw is rolled back and sent with its ${broken} changed`,
      );
      await ethers.provider.send("evm_revert", [snapshot]);
    }
    const error = await sendBroken(rp, bob, broken, honest, {
      amount: WITHDRAW,
      nullifier: BigInt(spent.args.nullifierHash),
      root: BigInt(provenRoot),
    });
    process.exitCode = EXIT.reverted;
    return `SLICE FAIL (${broken}: the pool reverts ${error})`;
  }

  const aliceState = await aliceWallet.sync();
  const bobState = await bobWallet.sync();
  const known = new Map(
    [...aliceState.restored.notes, ...bobState.restored.notes].map((n) => [
      n.leafIndex,
      n,
    ]),
  );
  console.log("6. Compliance opens every note with its key");
  const complianceTotal = await complianceOpensAll(rp, aliceState, known);

  console.log("7. The pool against the wallets' own totals");
  const aliceTotal = unspentTotal(aliceState, rp.asset);
  const bobTotal = unspentTotal(bobState, rp.asset);
  check("Alice's wallet", TOKENS(aliceTotal), TOKENS(SHIELD - SEND));
  check("Bob's wallet", TOKENS(bobTotal), TOKENS(SEND - WITHDRAW));
  const poolTokens = await rp.token.balanceOf(rp.addresses.pool);
  check("pool balance", TOKENS(poolTokens), TOKENS(aliceTotal + bobTotal));
  check("unspent by compliance", TOKENS(complianceTotal), TOKENS(poolTokens));
  const tree = await newSeededTree(rp.chainId);
  for (const [, note] of [...known].sort(([a], [b]) => Number(a - b))) {
    check(
      `leaf ${note.leafIndex} place`,
      BigInt(tree.nextLeafIndex),
      note.leafIndex,
    );
    await tree.insert(new Fr(note.leaf));
  }
  // The pool folds pending leaves into its root only at a checkpoint.
  await (await rp.pool.checkpoint()).wait();
  const [root, leafCount] = await rp.pool.latestCheckpoint();
  check("tree size", leafCount, tree.nextLeafIndex);
  check("tree root", root, ethers.toBeHex(tree.getRoot().toBigInt(), 32));
  return "SLICE PASS";
}

main().then(
  (verdict) => console.log(verdict),
  (e: unknown) => {
    const message = e instanceof Error ? e.message : String(e);
    if (e instanceof Error && !(e instanceof SliceError)) console.log(e.stack);
    console.log(`SLICE ERROR: ${message.replace(/\s*\n\s*/g, " ")}`);
    process.exitCode = e instanceof SliceError ? e.code : EXIT.error;
  },
);
