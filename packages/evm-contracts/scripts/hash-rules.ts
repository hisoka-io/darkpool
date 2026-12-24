/**
 * The hash rules a DarkPool holds its notes under, read from compiled or deployed contracts by driving the pool itself:
 * the tree node with its level word, the note leaf, the genesis leaf, the escrow key and the bound hash every entry
 * point demands.
 *
 * `replayPool` runs one fixed sequence of entries and completions on a pool inside a single eth_call and returns the
 * roots it saves. State overrides stand in for the proofs (accept-all verifiers), the token, the asset policy, the
 * keystore and a pause, so it needs no key, no funds and no transaction, and works on any node whose eth_call takes
 * state overrides. `hashRulesOf` adds the rules those roots do not show apart; the upgrade gate compares them with
 * .storage-layout/hash-rules.json.
 */

import { artifacts, ethers } from "hardhat";
import type { Interface } from "ethers";
import * as fs from "fs";
import * as path from "path";
import {
  FR_MODULUS,
  NOTE_TYPE_SINGLE,
  NOTE_VERSION,
  assetId,
  boundParamsHash,
  completionActionParams,
  dataHash,
  noteCore,
  postingActionParams,
  timeWord,
  type Note,
} from "@hisoka/wallets/note";
import {
  DarkPool__factory,
  IPoolGuards__factory,
  KageSettlement__factory,
  UpgradeProbe__factory,
} from "../typechain-types";
import type { DarkPool } from "../typechain-types";

export const HASH_RULES_FILE = path.join(
  __dirname,
  "..",
  ".storage-layout",
  "hash-rules.json",
);

const abi = ethers.AbiCoder.defaultAbiCoder();
const CIRCUIT_DEPOSIT = 0n;
const CIRCUIT_WITHDRAW = 1n;
const CIRCUIT_POSTING = 5n;
/** Public words per statement: CircuitIds.STATEMENT_LENGTHS and PAIR_SIDE_WORDS. */
const STATEMENT_WORDS = {
  deposit: 12,
  withdraw: 18,
  transfer: 26,
  join: 16,
  split: 22,
  posting: 10,
  swapSide: 34,
} as const;
const NO_RECORD: [bigint, bigint] = [0n, 0n];
const OPEN_CONTEXT = {
  submitter: ethers.ZeroAddress,
  expiry: 0n,
  record: NO_RECORD,
};
const LAST_EXPIRY = 2n ** 64n - 1n;

/** A fixed field element per label. */
export function probeWord(label: string): bigint {
  return BigInt(ethers.id(`hisoka.hash-rules.${label}`)) % FR_MODULUS;
}

function probeAddress(label: string): string {
  return ethers.getAddress(
    ethers.dataSlice(ethers.id(`hisoka.hash-rules.${label}`), 12),
  );
}

/** What every replay inserts, in order: a deposit, a paid posting, a second deposit, a change note and a completion. */
export const PROBE = {
  address: probeAddress("probe"),
  token: probeAddress("token"),
  refundTo: probeAddress("refund"),
  firstLeaf: probeWord("first deposit"),
  secondLeaf: probeWord("second deposit"),
  changeLeaf: probeWord("change"),
  deposited: 1_000n,
  posted: 2_000n,
  completed: 3_000n,
} as const;

/** The note whose core the posting and the completion fill; asset and value stay outside the core. */
export const PROBE_NOTE: Note = {
  noteVersion: NOTE_VERSION,
  assetId: 0n,
  noteType: NOTE_TYPE_SINGLE,
  conditionsHash: 0n,
  value: 0n,
  owner: probeWord("owner"),
  psi: probeWord("psi"),
  parents: 0n,
  cMintX: probeWord("compliance"),
};

export const TREE_DEPTH = 32;
/** One leaf short of the left half: the root folds every level, and so does the next leaf's climb. */
export const EVERY_LEVEL_LEAVES = 2n ** 31n - 1n;
export const everyLevelNode = (level: number): bigint =>
  probeWord(`node ${level}`);

export type Frontier = "live" | "every level";
/** When the candidate is installed: never, before the first step, or between an escrow's payment and its completion. */
export type Order = "live" | "upgraded" | "upgraded in an escrow";

/** The node or the pool gave no answer to compare, so nothing is known about the candidate. */
export class ReplayUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ReplayUnavailableError";
  }
}

export interface Replay {
  order: Order;
  /** What the pool answered, by step; the upgrade itself is left out, so two orders compare step by step. */
  answers: ReadonlyMap<string, string>;
  failure?: { step: string; reason: string };
}

interface Step {
  name: string;
  target: string;
  data: string;
}

/** Base slot of an ERC-7201 namespace. */
function namespaceSlot(id: string): bigint {
  const inner = abi.encode(["uint256"], [BigInt(ethers.id(id)) - 1n]);
  return BigInt(ethers.keccak256(inner)) & ~0xffn;
}

const slotHex = (slot: bigint): string => ethers.toBeHex(slot, 32);
const words = (values: readonly bigint[]): string[] => values.map(slotHex);

function mapSlot(type: string, key: string | bigint, slot: bigint): bigint {
  return BigInt(ethers.keccak256(abi.encode([type, "uint256"], [key, slot])));
}

const TREE_SLOT = namespaceSlot("hisoka.darkpool.tree");
const EXIT_SLOT = namespaceSlot("hisoka.darkpool.exit");
const VERIFIERS_SLOT = namespaceSlot("hisoka.darkpool.verifiers");
const CONTEXT_SLOT = namespaceSlot("hisoka.darkpool.context");
/** ERC-1967: where the proxy keeps its implementation. */
const IMPLEMENTATION_SLOT =
  BigInt(ethers.id("eip1967.proxy.implementation")) - 1n;
const PAUSE_SLOT = namespaceSlot("openzeppelin.storage.Pausable");
const ROLES_SLOT = namespaceSlot("openzeppelin.storage.AccessControl");
const UPGRADER_ROLE = ethers.id("UPGRADER_ROLE");

/** Opens a paused pool, lets the probe upgrade it and, for "every level", moves the tree to EVERY_LEVEL_LEAVES. */
async function poolStorage(
  pool: string,
  frontier: Frontier,
  block: number,
): Promise<Record<string, string>> {
  // closureEndsAt (64 bits), suspendedExits (16), failoverKeystore (160): only the suspensions are cleared.
  const closureSlot = EXIT_SLOT + 3n;
  const closure = BigInt(
    await ethers.provider.getStorage(pool, closureSlot, block),
  );
  const role = mapSlot("bytes32", UPGRADER_ROLE, ROLES_SLOT);
  const slots: [bigint, bigint][] = [
    [PAUSE_SLOT, 0n],
    [closureSlot, closure & ~(0xffffn << 64n)],
    [mapSlot("address", PROBE.address, role), 1n],
  ];
  if (frontier === "every level") {
    slots.push([TREE_SLOT + 2n, EVERY_LEVEL_LEAVES]);
    for (let level = 0; level < TREE_DEPTH; level++)
      slots.push([
        mapSlot("uint256", BigInt(level), TREE_SLOT + 1n),
        everyLevelNode(level),
      ]);
  }
  return Object.fromEntries(slots.map(([s, v]) => [slotHex(s), slotHex(v)]));
}

async function runtimeCode(name: string): Promise<string> {
  return (await artifacts.readArtifact(name)).deployedBytecode;
}

const TOKEN = new ethers.Interface([
  "function mint(address,uint256)",
  "function approve(address,uint256)",
]);

/** Gives the probe tokens and lets `pool` pull them. */
function fundProbe(pool: string): Step[] {
  const target = PROBE.token;
  const amount = 10n ** 9n;
  return [
    {
      name: "mint",
      target,
      data: TOKEN.encodeFunctionData("mint", [PROBE.address, amount]),
    },
    {
      name: "approve",
      target,
      data: TOKEN.encodeFunctionData("approve", [pool, amount]),
    },
  ];
}

/** The replay's steps over the pool's current context words, and the code that stands in for what they call. */
async function replayPlan(pool: DarkPool, block: number) {
  const at = { blockTag: block };
  const address = await pool.getAddress();
  const { chainId } = await ethers.provider.getNetwork();
  const header = await ethers.provider.getBlock(block);
  if (header === null) throw new Error(`no block ${block}`);
  const [cx, cy] = await pool.complianceKey(at);
  const [keystore, hookRoot] = await pool.spendContext(at);
  const [root] = await pool.latestCheckpoint(at);
  const [savedAt] = await pool.rootStamp(root, at);
  const policy = await pool.assetPolicy(at);

  const accept = await runtimeCode("StubVerifier");
  const code: Record<string, string> = {
    [PROBE.address]: await runtimeCode("UpgradeProbe"),
    [PROBE.token]: await runtimeCode("MockERC20"),
    // STOP: a call that returns nothing succeeds, whatever the live contract would answer.
    [keystore]: "0x00",
  };
  if (policy !== ethers.ZeroAddress) code[policy] = "0x00";
  for (const circuit of [CIRCUIT_DEPOSIT, CIRCUIT_WITHDRAW, CIRCUIT_POSTING]) {
    const verifier = await pool.verifier(circuit, at);
    if (verifier === ethers.ZeroAddress)
      throw new ReplayUnavailableError(
        `pool ${address} has no verifier for circuit ${circuit}, so the replay cannot run`,
      );
    code[verifier] = accept;
  }

  const asset = assetId(BigInt(PROBE.token), chainId);
  const core = await noteCore(PROBE_NOTE);
  const bound = (circuitId: bigint, actionParams?: string): bigint =>
    boundParamsHash({
      chainId,
      pool: address,
      circuitId,
      submitter: ethers.ZeroAddress,
      expiry: 0n,
      actionParams,
      dataHash: dataHash(NO_RECORD),
    });
  const filler = Array.from({ length: 6 }, (_, i) => probeWord(`word ${i}`));
  const deposit = (leaf: bigint): string =>
    pool.interface.encodeFunctionData("deposit", [
      "0x",
      words([
        bound(CIRCUIT_DEPOSIT),
        cx,
        cy,
        leaf,
        filler[0],
        PROBE.deposited,
        asset,
        ...filler.slice(1),
      ]),
      OPEN_CONTEXT,
    ]);
  const posting = (minValue: bigint, refundTo: string, expiry: bigint) => ({
    proof: "0x",
    publicInputs: words([
      bound(
        CIRCUIT_POSTING,
        postingActionParams(core, asset, minValue, refundTo, expiry),
      ),
      cx,
      cy,
      core,
      ...filler,
    ]),
    ctx: OPEN_CONTEXT,
  });
  const terms = {
    core,
    assetId: asset,
    minValue: PROBE.posted,
    refundTo: PROBE.refundTo,
    expiry: LAST_EXPIRY,
  };
  const completion = {
    data: abi.encode(
      ["address", "bytes"],
      [
        PROBE.token,
        TOKEN.encodeFunctionData("mint", [address, PROBE.completed]),
      ],
    ),
    cores: [{ core, assetId: asset, minValue: PROBE.completed }],
    refund: ethers.ZeroAddress,
    expiry: 0n,
  };
  const spend = pool.interface.encodeFunctionData("withdrawToAdaptor", [
    "0x",
    words([
      bound(
        CIRCUIT_WITHDRAW,
        completionActionParams(
          PROBE.address,
          ethers.keccak256(completion.data),
          completion.cores,
          completion.refund,
          completion.expiry,
        ),
      ),
      timeWord(BigInt(header.timestamp), savedAt),
      probeWord("keystore root"),
      hookRoot,
      cx,
      cy,
      BigInt(PROBE.address),
      0n,
      probeWord(`nullifier ${block}`),
      BigInt(root),
      asset,
      PROBE.changeLeaf,
      ...filler,
    ]),
    OPEN_CONTEXT,
    completion,
    [posting(PROBE.completed, completion.refund, completion.expiry)],
  ]);

  const call = (name: string, data: string, target = address): Step => ({
    name,
    target,
    data,
  });
  const rootAfter = (name: string): Step[] => [
    call(
      `checkpoint after ${name}`,
      pool.interface.encodeFunctionData("checkpoint"),
    ),
    call(
      `root after ${name}`,
      pool.interface.encodeFunctionData("getCurrentRoot"),
    ),
  ];
  const beforeCompletion: Step[] = [
    call("leaves", pool.interface.encodeFunctionData("getNextLeafIndex")),
    ...rootAfter("the pending leaves"),
    ...fundProbe(address),
    call("deposit", deposit(PROBE.firstLeaf)),
    ...rootAfter("the deposit"),
    call(
      "payPosting",
      pool.interface.encodeFunctionData("payPosting", [terms, PROBE.posted]),
    ),
  ];
  const fromCompletion: Step[] = [
    call(
      "completePosting",
      pool.interface.encodeFunctionData("completePosting", [
        terms,
        PROBE.posted,
        posting(PROBE.posted, PROBE.refundTo, LAST_EXPIRY),
      ]),
    ),
    ...rootAfter("the posting"),
    call("second deposit", deposit(PROBE.secondLeaf)),
    ...rootAfter("the second deposit"),
    call("withdrawToAdaptor", spend),
    ...rootAfter("the completion"),
  ];
  return { code, beforeCompletion, fromCompletion };
}

function revertReason(contract: Interface, data: string): string {
  if (data === "0x") return "no revert data, as when gas runs out";
  try {
    const parsed = contract.parseError(data);
    if (parsed !== null)
      return `${parsed.name}(${parsed.args.map(String).join(", ")})`;
  } catch {
    return data;
  }
  return data;
}

/** One sequence's answers; when `completed` is false the last one is the revert data of the step that stopped it. */
interface Outcome {
  completed: boolean;
  answers: string[];
}

type StateOverrides = Record<
  string,
  { code?: string; stateDiff?: Record<string, string> }
>;

const codeOverrides = (code: Record<string, string>): StateOverrides =>
  Object.fromEntries(
    Object.entries(code).map(([address, runtime]) => [
      address,
      { code: runtime },
    ]),
  );

/** Runs each sequence from the state of `block` in one eth_call to the probe, whose code is among `overrides`. */
async function runSequences(
  pool: string,
  sequences: readonly Step[][],
  overrides: StateOverrides,
  block: number,
): Promise<Outcome[]> {
  const probe = UpgradeProbe__factory.createInterface();
  let returned: unknown;
  try {
    returned = await ethers.provider.send("eth_call", [
      {
        from: PROBE.refundTo,
        to: PROBE.address,
        data: probe.encodeFunctionData("run", [
          sequences.map((steps) =>
            steps.map(({ target, data }) => ({ target, data })),
          ),
        ]),
      },
      ethers.toQuantity(block),
      overrides,
    ]);
  } catch (e: unknown) {
    throw new ReplayUnavailableError(
      `the node refused the replay on pool ${pool} at block ${block}, which needs eth_call with state overrides: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  if (typeof returned !== "string" || returned === "0x")
    throw new ReplayUnavailableError(
      `the node ignored the state overrides of the replay on pool ${pool}: use one whose eth_call takes them`,
    );
  const [outcomes] = probe.decodeFunctionResult("run", returned);
  return outcomes;
}

const UPGRADE = "upgrade";

/** Runs the sequence on `pool` as it is and, given a `candidate`, twice more with it installed at two points. */
export async function replayPool(
  poolAddress: string,
  frontier: Frontier,
  candidate?: string,
): Promise<Replay[]> {
  const pool = DarkPool__factory.connect(poolAddress, ethers.provider);
  const block = await ethers.provider.getBlockNumber();
  const { code, beforeCompletion, fromCompletion } = await replayPlan(
    pool,
    block,
  );
  const runs: { order: Order; steps: Step[] }[] = [
    { order: "live", steps: [...beforeCompletion, ...fromCompletion] },
  ];
  if (candidate !== undefined) {
    const upgrade: Step = {
      name: UPGRADE,
      target: poolAddress,
      data: pool.interface.encodeFunctionData("upgradeToAndCall", [
        candidate,
        "0x",
      ]),
    };
    runs.push(
      {
        order: "upgraded",
        steps: [upgrade, ...beforeCompletion, ...fromCompletion],
      },
      {
        order: "upgraded in an escrow",
        steps: [...beforeCompletion, upgrade, ...fromCompletion],
      },
    );
  }

  const outcomes = await runSequences(
    poolAddress,
    runs.map(({ steps }) => steps),
    {
      ...codeOverrides(code),
      [poolAddress]: {
        stateDiff: await poolStorage(poolAddress, frontier, block),
      },
    },
    block,
  );
  return runs.map(({ order, steps }, i) => {
    const { completed, answers } = outcomes[i];
    const ran = completed ? answers.length : answers.length - 1;
    const replay: Replay = {
      order,
      answers: new Map(
        steps
          .slice(0, ran)
          .map(({ name }, k): [string, string] => [name, answers[k]])
          .filter(([name]) => name !== UPGRADE),
      ),
    };
    if (!completed)
      replay.failure = {
        step: steps[ran].name,
        reason: revertReason(pool.interface, answers[ran]),
      };
    return replay;
  });
}

/** The replay of a pool as it is; throws when the pool itself refuses a step, since nothing can then be compared. */
export function requireLiveReplay(
  pool: string,
  frontier: Frontier,
  replays: readonly Replay[],
): Replay {
  const live = replays[0];
  if (live.failure !== undefined)
    throw new ReplayUnavailableError(
      `cannot tell which roots pool ${pool} saves (${frontier} tree): under its live implementation the step ${live.failure.step} reverts with ${live.failure.reason}`,
    );
  if (frontier === "every level") {
    const leaves = BigInt(live.answers.get("leaves") ?? "0x0");
    if (leaves !== EVERY_LEVEL_LEAVES)
      throw new ReplayUnavailableError(
        `cannot tell which roots pool ${pool} saves (${frontier} tree): it reads ${leaves} leaves where the replay placed ${EVERY_LEVEL_LEAVES}, so its tree storage is not where this checkout keeps it`,
      );
  }
  return live;
}

/** One line per difference between the roots a pool saves now and under `candidate`, over the same leaves. */
export async function replayProblems(
  pool: string,
  candidate: string,
): Promise<string[]> {
  const problems: string[] = [];
  for (const frontier of ["live", "every level"] as const) {
    const replays = await replayPool(pool, frontier, candidate);
    const live = requireLiveReplay(pool, frontier, replays);
    for (const { order, answers, failure } of replays.slice(1)) {
      const where = `${order}, ${frontier} tree`;
      const moved = [...answers].find(
        ([step, answer]) => live.answers.get(step) !== answer,
      );
      if (moved !== undefined)
        problems.push(
          `${where}: the ${moved[0]} is ${moved[1]} under ${candidate} and ${live.answers.get(moved[0])} under the live implementation`,
        );
      else if (failure !== undefined)
        problems.push(
          `${where}: the step ${failure.step}, which the live implementation takes, reverts under ${candidate} with ${failure.reason}`,
        );
    }
  }
  return problems;
}

const roots = (replay: Replay): string[] =>
  [...replay.answers]
    .filter(([step]) => step.startsWith("root after"))
    .map(([, root]) => root);

/** What each action's bound hash is pinned as; `completionPosting` is the posting of an adaptor spend's core. */
export type BoundAction =
  | "deposit"
  | "transfer"
  | "join"
  | "split"
  | "withdraw"
  | "fee"
  | "completion"
  | "completionPosting"
  | "posting"
  | "swap";

/** The committed pins, .storage-layout/hash-rules.json. */
export interface HashRules {
  chainId: number;
  noteVersion: number;
  genesisLeaf: string;
  noteCore: string;
  noteLeaf: string;
  escrowKey: string;
  smallTreeRoots: string[];
  everyLevelRoots: string[];
  freezeSecretLeaf: string;
  freezeKeyRoot: string;
  keystoreEmptyRoot: string;
  secondProofWord: string;
  boundHashes: Record<BoundAction, string>;
}

/** What the statement-hash pins are taken over, beside PROBE. The probe submits, so a bound entry also lands. */
export const STATEMENT_PROBE = {
  pool: probeAddress("pool"),
  submitter: PROBE.address,
  recipient: probeAddress("recipient"),
  settlement: probeAddress("settlement"),
  /** 2100-01-01: the pool refuses a passed expiry before it names some of these hashes. */
  expiry: 4_102_444_800n,
  intent: ethers.id("hisoka.hash-rules.intent"),
  callData: ethers.id("hisoka.hash-rules.call"),
  paymentId: ethers.id("hisoka.hash-rules.payment"),
  record: [probeWord("record 0"), probeWord("record 1")] as [bigint, bigint],
  exitWords: [probeWord("exit 0"), probeWord("exit 1")],
  freezeShares: [
    ethers.id("hisoka.hash-rules.share one"),
    ethers.id("hisoka.hash-rules.share two"),
  ],
  /** One node below every leaf and one above, so both orders of a sorted pair count. */
  freezeProof: [slotHex(1n), slotHex(ethers.MaxUint256 - 1n)],
} as const;

const PROBE_VERIFIER = probeAddress("verifier");

/**
 * Puts `pool`'s implementation behind a proxy at STATEMENT_PROBE.pool, since a bound hash names the pool's address. Its
 * storage is empty but for the tree's depth, the keystore and the two verifiers that let the entries before a refusal
 * land.
 */
async function placePool(pool: DarkPool): Promise<string> {
  const { provider } = ethers;
  const address = await pool.getAddress();
  const [keystore] = await pool.spendContext();
  const placed = STATEMENT_PROBE.pool;
  await provider.send("hardhat_setCode", [
    placed,
    await provider.getCode(address),
  ]);
  const slots: [bigint, string][] = [
    [
      IMPLEMENTATION_SLOT,
      await provider.getStorage(address, IMPLEMENTATION_SLOT),
    ],
    [TREE_SLOT, slotHex(BigInt(TREE_DEPTH))],
    [CONTEXT_SLOT, slotHex(BigInt(keystore))],
    ...[CIRCUIT_DEPOSIT, CIRCUIT_POSTING].map((circuit): [bigint, string] => [
      mapSlot("uint256", circuit, VERIFIERS_SLOT),
      slotHex(BigInt(PROBE_VERIFIER)),
    ]),
  ];
  for (const [slot, word] of slots)
    await provider.send("hardhat_setStorageAt", [
      placed,
      ethers.toQuantity(slot),
      word,
    ]);
  return placed;
}

/**
 * The bound hash every action must carry, as the pool names it when it refuses a statement whose word 0 is zero, and
 * as KageSettlement names it for one side of a swap. Read from the entry points, so what each of them binds counts:
 * its action parameters, the submitter, the expiry and the sender record.
 */
async function demandedBoundHashes(
  pool: DarkPool,
  core: bigint,
  asset: bigint,
): Promise<Record<BoundAction, string>> {
  const s = STATEMENT_PROBE;
  const placed = await placePool(pool);
  const deployed = await (
    await ethers.getContractFactory("KageSettlement")
  ).deploy(placed);
  await deployed.waitForDeployment();
  const overrides = codeOverrides({
    [PROBE.address]: await runtimeCode("UpgradeProbe"),
    [PROBE.token]: await runtimeCode("MockERC20"),
    [PROBE_VERIFIER]: await runtimeCode("StubVerifier"),
    [s.recipient]: "0x00",
    [s.settlement]: await ethers.provider.getCode(await deployed.getAddress()),
  });

  const ctx = { submitter: s.submitter, expiry: s.expiry, record: s.record };
  const statement = (
    length: number,
    set: Readonly<Record<number, bigint>> = {},
  ): string[] =>
    words(Array.from({ length }, (_, i) => (i in set ? set[i] : 0n)));
  const step = (name: string, data: string, target: string = placed): Step => ({
    name,
    target,
    data,
  });
  const deposit = (bound: bigint): Step =>
    step(
      "deposit",
      pool.interface.encodeFunctionData("deposit", [
        "0x",
        statement(STATEMENT_WORDS.deposit, {
          0: bound,
          3: PROBE.firstLeaf,
          5: PROBE.deposited,
          6: asset,
        }),
        ctx,
      ]),
    );
  const withdrawal = statement(STATEMENT_WORDS.withdraw, {
    6: BigInt(s.recipient),
  });
  const posting = (bound: bigint) => ({
    proof: "0x",
    publicInputs: statement(STATEMENT_WORDS.posting, { 0: bound, 3: core }),
    ctx,
  });
  const terms = {
    core,
    assetId: asset,
    minValue: PROBE.posted,
    refundTo: PROBE.refundTo,
    expiry: s.expiry,
  };
  const adaptorSpend = (postingBound: bigint): Step =>
    step(
      "withdrawToAdaptor",
      pool.interface.encodeFunctionData("withdrawToAdaptor", [
        "0x",
        withdrawal,
        ctx,
        {
          data: s.callData,
          cores: [{ core, assetId: asset, minValue: PROBE.completed }],
          refund: ethers.ZeroAddress,
          expiry: s.expiry,
        },
        [posting(postingBound)],
      ]),
    );
  const side = {
    proof: "0x",
    publicInputs: statement(STATEMENT_WORDS.swapSide),
    expiry: s.expiry,
    record: s.record,
  };

  const settlement = KageSettlement__factory.createInterface();
  /** Runs each sequence and reads the hash its last step demands. */
  const demanded = async <K extends BoundAction>(
    sequences: Record<K, Step[]>,
  ): Promise<Record<K, string>> => {
    const entries = Object.entries(sequences) as [K, Step[]][];
    const outcomes = await runSequences(
      placed,
      entries.map(([, steps]) => steps),
      overrides,
      await ethers.provider.getBlockNumber(),
    );
    return Object.fromEntries(
      entries.map(([action, steps], i) => {
        const { completed, answers } = outcomes[i];
        const last = answers[answers.length - 1];
        const [contract, error] =
          action === "swap"
            ? ([settlement, "SwapBoundMismatch"] as const)
            : ([pool.interface, "BoundParamsMismatch"] as const);
        const parsed =
          completed || answers.length !== steps.length
            ? null
            : contract.parseError(last);
        if (parsed?.name !== error)
          throw new Error(
            `the ${action} statement was to be refused with ${error} at the step ${steps[steps.length - 1].name}; ${
              completed
                ? "the pool took it"
                : `the step ${steps[answers.length - 1].name} reverts with ${revertReason(contract, last)}`
            }`,
          );
        return [action, slotHex(parsed.args.expected)];
      }),
    ) as Record<K, string>;
  };

  const alone = await demanded({
    deposit: [deposit(0n)],
    transfer: [
      step(
        "privateTransfer",
        pool.interface.encodeFunctionData("privateTransfer", [
          "0x",
          statement(STATEMENT_WORDS.transfer),
          ctx,
        ]),
      ),
    ],
    join: [
      step(
        "join",
        pool.interface.encodeFunctionData("join", [
          "0x",
          statement(STATEMENT_WORDS.join),
          ctx,
        ]),
      ),
    ],
    split: [
      step(
        "split",
        pool.interface.encodeFunctionData("split", [
          "0x",
          statement(STATEMENT_WORDS.split),
          ctx,
        ]),
      ),
    ],
    withdraw: [
      step(
        "withdraw",
        pool.interface.encodeFunctionData("withdraw", [
          "0x",
          withdrawal,
          ctx,
          s.intent,
        ]),
      ),
    ],
    completionPosting: [adaptorSpend(0n)],
    posting: [
      ...fundProbe(placed),
      step(
        "payPosting",
        pool.interface.encodeFunctionData("payPosting", [terms, PROBE.posted]),
      ),
      step(
        "completePosting",
        pool.interface.encodeFunctionData("completePosting", [
          terms,
          PROBE.posted,
          posting(0n),
        ]),
      ),
    ],
    swap: [
      step(
        "settleSwap",
        settlement.encodeFunctionData("settleSwap", [side, side]),
        s.settlement,
      ),
    ],
  });
  // A fee pays only behind an action that landed, and a completion is asked only after its posting passed.
  const behind = await demanded({
    fee: [
      ...fundProbe(placed),
      deposit(BigInt(alone.deposit)),
      step(
        "withdrawFee",
        pool.interface.encodeFunctionData("withdrawFee", [
          "0x",
          withdrawal,
          ctx,
          s.paymentId,
        ]),
      ),
    ],
    completion: [adaptorSpend(BigInt(alone.completionPosting))],
  });
  return { ...alone, ...behind };
}

const sortedPair = (a: string, b: string): string =>
  ethers.keccak256(ethers.concat(BigInt(a) < BigInt(b) ? [a, b] : [b, a]));

/**
 * The leaf a freeze key root commits to for one two-share secret, as the pool names it when it knows no such key, and
 * the root over it under which the pool takes the reveal: what it answers instead stands in for the root when it does
 * not.
 */
async function freezeKeyRules(
  pool: DarkPool,
): Promise<Pick<HashRules, "freezeSecretLeaf" | "freezeKeyRoot">> {
  const address = await pool.getAddress();
  const guards = IPoolGuards__factory.connect(address, pool.runner);
  const [one, two] = STATEMENT_PROBE.freezeShares;
  const [trigger, evidence] = [ethers.ZeroHash, ethers.ZeroHash];
  await (
    await guards.commitFreeze(
      ethers.keccak256(
        abi.encode(
          ["bytes32", "bytes32", "bytes32", "bytes32"],
          [one, two, trigger, evidence],
        ),
      ),
    )
  ).wait();
  await ethers.provider.send("evm_mine", []);
  const block = await ethers.provider.getBlockNumber();
  const overrides: StateOverrides = {
    ...codeOverrides({ [PROBE.address]: await runtimeCode("UpgradeProbe") }),
    [address]: { stateDiff: await poolStorage(address, "live", block) },
  };
  const reveal = async (keyRoot: string, proof: readonly string[]) => {
    const [outcome] = await runSequences(
      address,
      [
        [
          {
            name: "setFreezeKeyRoot",
            target: address,
            data: guards.interface.encodeFunctionData("setFreezeKeyRoot", [
              keyRoot,
            ]),
          },
          {
            name: "revealFreeze",
            target: address,
            data: guards.interface.encodeFunctionData("revealFreeze", [
              one,
              two,
              [...proof],
              trigger,
              evidence,
            ]),
          },
        ],
      ],
      overrides,
      block,
    );
    return outcome;
  };
  const unknown = await reveal(ethers.ZeroHash, []);
  const reason = unknown.answers[unknown.answers.length - 1];
  const parsed = unknown.completed ? null : pool.interface.parseError(reason);
  if (parsed?.name !== "FreezeSecretUnknown")
    throw new Error(
      `pool ${address} was to refuse a freeze secret no key root holds with FreezeSecretUnknown, not with ${revertReason(pool.interface, reason)}`,
    );
  const freezeSecretLeaf: string = parsed.args[0];
  const { freezeProof } = STATEMENT_PROBE;
  const root = freezeProof.reduce(sortedPair, freezeSecretLeaf);
  const { completed, answers } = await reveal(root, freezeProof);
  return {
    freezeSecretLeaf,
    freezeKeyRoot: completed
      ? root
      : revertReason(pool.interface, answers[answers.length - 1]),
  };
}

/**
 * Every hash rule `pool` computes, KageSettlement's and the keystore's, over fixed inputs, and NoteLib's note core.
 * In-process chain only: the escrow is paid for real, since only its event shows the leaf and the key. `pool` is
 * fresh, with no leaf but genesis.
 */
export async function hashRulesOf(pool: DarkPool): Promise<HashRules> {
  const address = await pool.getAddress();
  const { chainId } = await ethers.provider.getNetwork();
  const genesisLeaf = await pool.getCurrentRoot();
  const small = requireLiveReplay(
    address,
    "live",
    await replayPool(address, "live"),
  );
  const tall = requireLiveReplay(
    address,
    "every level",
    await replayPool(address, "every level"),
  );

  const n = PROBE_NOTE;
  const core = await (
    await (await ethers.getContractFactory("NoteLibHarness")).deploy()
  ).noteCore([
    n.noteVersion,
    n.noteType,
    n.conditionsHash,
    n.owner,
    n.psi,
    n.parents,
    n.cMintX,
  ]);
  const asset = assetId(BigInt(PROBE.token), chainId);
  await ethers.provider.send("hardhat_setCode", [
    PROBE.token,
    await runtimeCode("MockERC20"),
  ]);
  const [payer] = await ethers.getSigners();
  const token = await ethers.getContractAt("MockERC20", PROBE.token);
  await token.mint(payer.address, PROBE.posted);
  await token.approve(address, PROBE.posted);
  const paid = await (
    await pool.connect(payer).payPosting(
      {
        core,
        assetId: asset,
        minValue: PROBE.posted,
        refundTo: PROBE.refundTo,
        expiry: LAST_EXPIRY,
      },
      PROBE.posted,
    )
  ).wait();
  const posted = paid?.logs
    .map((log) => pool.interface.parseLog(log))
    .find((event) => event?.name === "PostingPaid");
  if (posted === null || posted === undefined)
    throw new Error(`pool ${address} paid a posting without PostingPaid`);

  const guards = await ethers.getContractAt("IPoolGuards", address);
  return {
    chainId: Number(chainId),
    noteVersion: Number(NOTE_VERSION),
    genesisLeaf,
    noteCore: slotHex(core),
    noteLeaf: posted.args.leaf,
    escrowKey: posted.args.escrow,
    smallTreeRoots: roots(small),
    everyLevelRoots: roots(tall),
    ...(await freezeKeyRules(pool)),
    keystoreEmptyRoot: await (
      await (
        await ethers.getContractFactory("Keystore")
      ).deploy(STATEMENT_PROBE.pool, STATEMENT_PROBE.recipient, 3_600n)
    ).EMPTY_ROOT(),
    secondProofWord: await guards.secondProofWord(
      CIRCUIT_WITHDRAW,
      words(STATEMENT_PROBE.exitWords),
    ),
    boundHashes: await demandedBoundHashes(pool, core, asset),
  };
}

export function readHashRules(): HashRules {
  return JSON.parse(fs.readFileSync(HASH_RULES_FILE, "utf8")) as HashRules;
}

/** Each rule under its own name, a bound hash as boundHashes.<action>. */
function ruleEntries(rules: HashRules): Map<string, string> {
  const { boundHashes, ...rest } = rules;
  return new Map(
    [
      ...Object.entries(rest),
      ...Object.entries(boundHashes).map(([action, hash]) => [
        `boundHashes.${action}`,
        hash,
      ]),
    ].map(([name, value]): [string, string] => [
      String(name),
      JSON.stringify(value),
    ]),
  );
}

/** One line per rule whose value is not its pin. */
export function hashRuleProblems(
  current: HashRules,
  pins: HashRules,
): string[] {
  const [now, pinned] = [ruleEntries(current), ruleEntries(pins)];
  return [...new Set([...pinned.keys(), ...now.keys()])]
    .filter((name) => now.get(name) !== pinned.get(name))
    .map((name) => `${name} is ${now.get(name)}, pinned ${pinned.get(name)}`);
}
