import { expect } from "chai";
import { ethers } from "hardhat";
import {
  Fr,
  LeanIMT,
  Poseidon,
  TREE_DEPTH,
  genesisLeaf,
} from "@hisoka/wallets";
import { EMPTY_ROOT } from "@hisoka/wallets/keystore";
import {
  FR_MODULUS,
  NOTE_VERSION,
  assetId,
  boundParamsHash,
  completionActionParams,
  dataHash,
  feeActionParams,
  feeIntentHash,
  leafOf,
  noteCore,
  postingActionParams,
  swapActionParams,
  withdrawActionParams,
} from "@hisoka/wallets/note";
import {
  EVERY_LEVEL_LEAVES,
  PROBE,
  PROBE_NOTE,
  STATEMENT_PROBE,
  everyLevelNode,
  hashRuleProblems,
  hashRulesOf,
  readHashRules,
  type HashRules,
} from "../../scripts/hash-rules";
import {
  OTHER_LEAF_TAG,
  SHIFTED_LEVEL,
  deployEditedPool,
  type SourceEdit,
} from "../helpers/editedPool";
import { b32, deployStubbedPool } from "../helpers/settlementFixtures";

/** CircuitIds.CIRCUIT_SWAP_SETTLE. */
const SWAP_CIRCUIT = 32n;

const abi = ethers.AbiCoder.defaultAbiCoder();

async function nodeOf(left: bigint, right: bigint, level: number) {
  const node = await Poseidon.hash([
    new Fr(left),
    new Fr(right),
    new Fr(BigInt(level)),
  ]);
  return node.toBigInt();
}

/** Root over `count` leaves whose complete subtree at each set bit of the count is `side[bit]`. */
async function frontierRoot(side: bigint[], count: bigint): Promise<bigint> {
  let node: bigint | undefined;
  for (let level = 0; level < TREE_DEPTH; level++) {
    if (((count >> BigInt(level)) & 1n) === 0n) continue;
    node =
      node === undefined ? side[level] : await nodeOf(side[level], node, level);
  }
  if (node === undefined) throw new Error("an empty tree has no root");
  return node;
}

/** The pins, computed by the wallet library alone. */
async function rulesOfTheLibrary(chainId: bigint): Promise<HashRules> {
  const asset = assetId(BigInt(PROBE.token), chainId);
  const core = await noteCore(PROBE_NOTE);
  const posted = await leafOf(core, asset, PROBE.posted);
  const completed = await leafOf(core, asset, PROBE.completed);
  const batches = [
    [PROBE.firstLeaf],
    [posted],
    [PROBE.secondLeaf],
    [PROBE.changeLeaf, completed],
  ];

  const genesis = await genesisLeaf(chainId);
  const tree = new LeanIMT(TREE_DEPTH);
  await tree.insert(genesis);
  const smallTreeRoots = [b32(tree.getRoot().toBigInt())];
  for (const batch of batches) {
    for (const leaf of batch) await tree.insert(new Fr(leaf));
    smallTreeRoots.push(b32(tree.getRoot().toBigInt()));
  }

  const side = Array.from({ length: TREE_DEPTH }, (_, l) => everyLevelNode(l));
  let count = EVERY_LEVEL_LEAVES;
  const everyLevelRoots = [b32(await frontierRoot(side, count))];
  for (const batch of batches) {
    for (const leaf of batch) {
      let node = leaf;
      let level = 0;
      for (; ((count >> BigInt(level)) & 1n) === 1n; level++)
        node = await nodeOf(side[level], node, level);
      side[level] = node;
      count += 1n;
    }
    everyLevelRoots.push(b32(await frontierRoot(side, count)));
  }

  const s = STATEMENT_PROBE;
  const freezeLeaf = ethers.keccak256(
    ethers.keccak256(abi.encode(["bytes32", "bytes32"], s.freezeShares)),
  );
  // OpenZeppelin's Merkle tree hashes a pair in ascending order: the first proof node is the lower one, the second not.
  const [below, above] = s.freezeProof;
  const freezeKeyRoot = ethers.keccak256(
    ethers.concat([
      ethers.keccak256(ethers.concat([below, freezeLeaf])),
      above,
    ]),
  );
  const bound = (
    circuitId: bigint,
    actionParams?: string,
    submitter: string = s.submitter,
  ): string =>
    b32(
      boundParamsHash({
        chainId,
        pool: s.pool,
        circuitId,
        submitter,
        expiry: s.expiry,
        actionParams,
        dataHash: dataHash(s.record),
      }),
    );
  const terms = (expiry: bigint): string =>
    postingActionParams(core, asset, PROBE.posted, PROBE.refundTo, expiry);
  const deposited = bound(0n);
  return {
    chainId: Number(chainId),
    noteVersion: Number(NOTE_VERSION),
    genesisLeaf: b32(genesis.toBigInt()),
    noteCore: b32(core),
    noteLeaf: b32(posted),
    escrowKey: ethers.keccak256(
      abi.encode(["bytes32", "bytes32"], [b32(posted), terms(2n ** 64n - 1n)]),
    ),
    smallTreeRoots,
    everyLevelRoots,
    freezeSecretLeaf: freezeLeaf,
    freezeKeyRoot,
    keystoreEmptyRoot: b32(BigInt(EMPTY_ROOT)),
    secondProofWord: b32(
      BigInt(
        ethers.keccak256(
          abi.encode(["uint256", "bytes32[]"], [1n, s.exitWords.map(b32)]),
        ),
      ) % FR_MODULUS,
    ),
    boundHashes: {
      deposit: deposited,
      transfer: bound(2n),
      join: bound(3n),
      split: bound(4n),
      withdraw: bound(1n, withdrawActionParams(s.recipient, s.intent)),
      fee: bound(
        1n,
        feeActionParams(
          s.recipient,
          feeIntentHash(BigInt(deposited), PROBE.firstLeaf, s.paymentId),
        ),
      ),
      completion: bound(
        1n,
        completionActionParams(
          s.recipient,
          ethers.keccak256(s.callData),
          [{ core, assetId: asset, minValue: PROBE.completed }],
          ethers.ZeroAddress,
          s.expiry,
        ),
      ),
      completionPosting: bound(
        5n,
        postingActionParams(
          core,
          asset,
          PROBE.completed,
          ethers.ZeroAddress,
          s.expiry,
        ),
      ),
      posting: bound(5n, terms(s.expiry)),
      swap: bound(SWAP_CIRCUIT, swapActionParams(), s.settlement),
    },
  };
}

async function driftUnder(...edits: SourceEdit[]): Promise<string[]> {
  const { darkPool, upgrader } = await deployStubbedPool();
  await darkPool
    .connect(upgrader)
    .upgradeToAndCall(await deployEditedPool(edits), "0x");
  return hashRuleProblems(await hashRulesOf(darkPool), readHashRules()).map(
    (problem) => problem.split(" ")[0],
  );
}

describe("The pinned hash rules", function () {
  it("are what the wallet library computes, tree roots at every level included", async function () {
    const pins = readHashRules();
    expect(pins).to.deep.equal(await rulesOfTheLibrary(BigInt(pins.chainId)));
  });

  it("are what this build's contracts compute", async function () {
    const { darkPool } = await deployStubbedPool();
    expect(
      hashRuleProblems(await hashRulesOf(darkPool), readHashRules()),
    ).to.deep.equal([]);
  });

  it("drift when a node absorbs another level word", async function () {
    expect(await driftUnder(SHIFTED_LEVEL)).to.deep.equal([
      "smallTreeRoots",
      "everyLevelRoots",
    ]);
  });

  it("drift when the leaf hash takes another tag", async function () {
    expect(await driftUnder(OTHER_LEAF_TAG)).to.deep.equal([
      "noteLeaf",
      "escrowKey",
      "smallTreeRoots",
      "everyLevelRoots",
    ]);
  });

  it("drift by action when one entry point binds other parameters, and at the freeze key tree's node", async function () {
    expect(
      await driftUnder(
        {
          file: "contracts/DarkPool.sol",
          from: "NoteLib.withdrawActionParams(recipient, _intentHash)",
          to: "NoteLib.withdrawActionParams(recipient, bytes32(0))",
        },
        {
          file: "contracts/DarkPool.sol",
          from: "NoteLib.feeActionParams(recipient, _intentHash)",
          to: "NoteLib.feeActionParams(recipient, bytes32(0))",
        },
        {
          file: "contracts/libraries/DarkPoolAdmin.sol",
          from: "NoteLib.plainActionParams(circuitId)",
          to: "NoteLib.plainActionParams(circuitId == 2 ? 3 : circuitId)",
        },
        {
          file: "contracts/libraries/DarkPoolAdmin.sol",
          from: "b.minValue,\n                    c.refund,\n                    c.expiry",
          to: "b.minValue,\n                    c.refund,\n                    0",
        },
        {
          file: "contracts/libraries/OutflowLedger.sol",
          from: "MerkleProof.verify(proof, keyRoot, leaf)",
          to: "MerkleProof.verify(proof, keccak256(abi.encode(keyRoot)), leaf)",
        },
      ),
    ).to.have.members([
      "freezeKeyRoot",
      "boundHashes.transfer",
      "boundHashes.withdraw",
      "boundHashes.fee",
      "boundHashes.completionPosting",
    ]);
  });

  it("drift at every action of the pool when it drops a word of the sender record", async function () {
    const { swap, ...ofThePool } = readHashRules().boundHashes;
    expect(swap).to.match(/^0x[0-9a-f]{64}$/);
    expect(
      await driftUnder({
        file: "contracts/libraries/DarkPoolAdmin.sol",
        from: "bytes32 dataHash = keccak256(abi.encode(r0, r1));",
        to: "bytes32 dataHash = keccak256(abi.encode(r0, r0));",
      }),
    ).to.have.members(
      Object.keys(ofThePool).map((action) => `boundHashes.${action}`),
    );
  });

  it("name a rule that is missing from either side", function () {
    const pins = readHashRules();
    const { noteLeaf, ...rest } = pins;
    const partial = rest as HashRules;
    expect(hashRuleProblems(partial, pins)).to.deep.equal([
      `noteLeaf is undefined, pinned "${noteLeaf}"`,
    ]);
    expect(hashRuleProblems(pins, partial)).to.deep.equal([
      `noteLeaf is "${noteLeaf}", pinned undefined`,
    ]);
  });
});
