/**
 * One payment through the pool on a local chain, with real proofs and the generated verifiers. Alice shields 1,000,
 * sends 400 to Bob, Bob finds the payment with his viewing key and withdraws 150 to a fresh address, the compliance key
 * opens every note, and the pool's token balance and note tree are compared with the wallets' own totals.
 * SLICE_BREAK=amount|root|nullifier|replay changes that word of Bob's honest withdraw, or sends it twice, and expects
 * the pool to revert. scripts/slice-local.sh runs this and lists the exit codes.
 */
import { ethers } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { TransactionReceipt } from "ethers";
import type { ProofData } from "@hisoka/prover";
import { proveComplianceKey } from "@hisoka/prover";
import { Fr, newSeededTree } from "@hisoka/wallets";
import {
  addressGenerationKey,
  addressTag,
  addressViewingKey,
  decodeAddress,
  encodeAddress,
  incomingViewingKey,
  openPayment,
  SeedRoot,
} from "@hisoka/wallets/keys";
import { issueAddress, type RestoredNote } from "@hisoka/wallets/state";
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
import { revertName } from "./circuit-table";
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

/** Word of the withdraw statement each break changes, and the error the pool must answer with. */
const BREAKS = {
  amount: { word: 7, error: "InvalidProof" },
  root: { word: 9, error: "InvalidRoot" },
  nullifier: { word: 8, error: "InvalidProof" },
  replay: { word: null, error: "NullifierAlreadySpent" },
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

/** Bob's scan as a viewing-only device runs it: the pool's payment events, his viewing key, no spending key. */
async function scanWithViewingKey(
  rp: RealProofPool,
  seed: string,
  startBlock: number,
): Promise<{ leafIndex: bigint; value: bigint; leaf: bigint }[]> {
  const spending = await (await SeedRoot.fromMnemonic(seed)).account(0n, null);
  const ivk = await incomingViewingKey(spending.fullViewingKey);
  const address = await issueAddress(
    addressGenerationKey(ivk),
    spending.recovery(rp.addresses.pool),
    rp.chainId,
    0n,
    null,
  );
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

/** The error a call reverts with, or null when it succeeds. */
async function poolError(
  rp: RealProofPool,
  from: string,
  data: string,
): Promise<string | null> {
  try {
    await ethers.provider.call({ from, to: rp.addresses.pool, data });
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

/** Sends the broken withdraw as a mined transaction and returns the pool's error. */
async function sendBroken(
  rp: RealProofPool,
  signer: HardhatEthersSigner,
  kind: Break,
  honest: string,
  gasLimit: bigint,
): Promise<string> {
  const { word, error } = BREAKS[kind];
  let data = honest;
  if (word !== null) {
    check(
      "error of the unchanged withdraw",
      (await poolError(rp, signer.address, honest)) ?? "none",
      "none",
    );
    const call = rp.pool.interface.decodeFunctionData("withdraw", honest);
    const words = [...(call[1] as string[])];
    const verifier = await ethers.getContractAt(
      "IProofVerifier",
      rp.addresses.Withdraw,
    );
    check(
      "verifier on the honest statement",
      await verifier.verify(call[0] as string, words),
      true,
    );
    const changed = ethers.toBeHex(BigInt(words[word]) + 1n, 32);
    console.log(`    word ${word}: ${words[word]} -> ${changed}`);
    words[word] = changed;
    check(
      "verifier on the changed statement",
      await verifier.verify(call[0] as string, words),
      false,
    );
    data = rp.pool.interface.encodeFunctionData("withdraw", [
      call[0] as string,
      words,
      call[2] as {
        submitter: string;
        expiry: bigint;
        record: [bigint, bigint];
      },
      call[3] as string,
    ]);
  }
  const balance = await rp.token.balanceOf(rp.addresses.pool);
  const name = await poolError(rp, signer.address, data);
  if (name === null)
    throw new SliceError(`the pool accepts the ${kind} break`, EXIT.accepted);
  if (name !== error)
    throw new SliceError(`${kind}: the pool reverts ${name}, not ${error}`);
  const { hash } = await signer.sendTransaction({
    to: rp.addresses.pool,
    data,
    gasLimit,
  });
  const receipt = await minedReceipt(hash);
  if (receipt.status !== 0)
    throw new SliceError(`the pool mined the ${kind} break`, EXIT.accepted);
  console.log(`    mined and reverted, gas ${receipt.gasUsed}`);
  check(
    "pool balance after the revert",
    TOKENS(await rp.token.balanceOf(rp.addresses.pool)),
    TOKENS(balance),
  );
  return name;
}

async function main(): Promise<string> {
  const broken = breakFromEnv();
  const [alice, bob, pauser, upgrader, hardPauser] = await ethers.getSigners();
  const clock = new ProofClock();

  console.log("1. Deploy the pool with every generated verifier");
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
  report(await aliceWallet.deposit(token, SHIELD), clock);
  check(
    "tokens taken from Alice",
    TOKENS(aliceTokens - (await rp.token.balanceOf(alice.address))),
    TOKENS(SHIELD),
  );

  console.log(`3. Alice sends ${TOKENS(SEND)} to Bob's address`);
  const bobAddress = await encodeAddress(
    (await bobWallet.nextAddress(await bobWallet.sync())).address,
  );
  const shielded = unspentNote(await aliceWallet.sync(), SHIELD);
  const sent = await aliceWallet.transfer(
    shielded.leafIndex,
    await decodeAddress(bobAddress),
    SEND,
    [0n, 0n],
  );
  report(sent, clock);

  console.log("4. Bob scans the pool's events with his viewing key");
  const payments = await scanWithViewingKey(rp, BOB_SEED, startBlock);
  check("payments found", payments.length, 1);
  check("value opened", TOKENS(payments[0].value), TOKENS(SEND));
  check(
    "leaf Alice minted",
    ethers.toBeHex(payments[0].leaf, 32),
    ethers.toBeHex(sent.payment.leaf, 32),
  );
  check(
    "payments Alice's viewing key finds",
    (await scanWithViewingKey(rp, ALICE_SEED, startBlock)).length,
    0,
  );

  const fresh = ethers.Wallet.createRandom().address;
  console.log(`5. Bob withdraws ${TOKENS(WITHDRAW)} to ${fresh}`);
  // The checkpoint the withdraw proves against is saved first, so a rollback of the withdraw keeps it.
  await (await rp.pool.checkpoint()).wait();
  const snapshot = (await ethers.provider.send("evm_snapshot", [])) as string;
  const out = await bobWallet.withdraw(payments[0].leafIndex, WITHDRAW, fresh);
  report(out, clock);
  check(
    "tokens at the fresh address",
    TOKENS(await rp.token.balanceOf(fresh)),
    TOKENS(WITHDRAW),
  );

  if (broken !== null) {
    const honest = await ethers.provider.getTransaction(out.txHash);
    if (honest === null) throw new SliceError(`no transaction ${out.txHash}`);
    if (broken === "replay") console.log("6. The same withdraw is sent again");
    else {
      console.log(
        `6. The withdraw is rolled back and sent with its ${broken} changed`,
      );
      await ethers.provider.send("evm_revert", [snapshot]);
    }
    const error = await sendBroken(
      rp,
      bob,
      broken,
      honest.data,
      honest.gasLimit,
    );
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
