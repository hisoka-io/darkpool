import { expect } from "chai";
import { ethers } from "hardhat";
import type * as Wallets from "@hisoka/wallets";
import {
  MerkleTreeLibHarness,
  MerkleTreeLibHarness__factory,
  Poseidon2__factory,
} from "../typechain-types";

const TREE_DEPTH = 4;

async function deployTree(depth: number): Promise<MerkleTreeLibHarness> {
  const Poseidon2Factory = (await ethers.getContractFactory(
    "Poseidon2",
  )) as unknown as Poseidon2__factory;
  const poseidon2Lib = await Poseidon2Factory.deploy();
  const HarnessFactory = (await ethers.getContractFactory(
    "MerkleTreeLibHarness",
    {
      libraries: {
        Poseidon2: await poseidon2Lib.getAddress(),
      },
    },
  )) as unknown as MerkleTreeLibHarness__factory;
  return HarnessFactory.deploy(depth);
}

describe("MerkleTreeLib", function () {
  it("should have a zero root initially", async function () {
    const harness = await deployTree(TREE_DEPTH);
    expect(await harness.getCurrentRoot()).to.equal(
      "0x0000000000000000000000000000000000000000000000000000000000000000",
    );
  });

  // Leaves 1..n. A lone leaf is its own root, two leaves hash at level 0, and the third joins at level 1:
  // Poseidon2([Poseidon2([1, 2, 0]), 3, 1]).
  it("reproduces the pinned depth-4 roots", async function () {
    const harness = await deployTree(TREE_DEPTH);
    const ROOTS = [
      "0x0000000000000000000000000000000000000000000000000000000000000001",
      "0x0aad48870dfb0cfdc099b1c042644dce7105773b71cfa0762fc4c756a8e0d339",
      "0x42bf83262bcaf51a2fc7bd26d2c89d808078aba212f8f635a4b2302a3fb3310d",
    ];
    for (let i = 1; i <= ROOTS.length; i++) {
      await harness.insert(ethers.toBeHex(i, 32));
      expect(
        await harness.getCurrentRoot(),
        `root after insert #${i}`,
      ).to.equal(ROOTS[i - 1]);
    }
  });

  // Leaves 1..n at depth 32, with an empty side passing the other child up unhashed.
  it("reproduces the pinned depth-32 roots", async function () {
    const deep = await deployTree(32);
    const ROOTS: [number, string][] = [
      [
        16,
        "0x52541585bc0be5b2704f5b60a243c0e99a6924070d916349b477f2a3f6e1562f",
      ],
      [
        17,
        "0x3b0814affa72bf59b9910f0f0b452977126252939b32a84c85a8221c5c3f15ec",
      ],
      [
        33,
        "0x37846c86b5423504380fc6a1a0cb634af5489198b9acc6a1b3a56e20e3504351",
      ],
      [
        40,
        "0x0717303795b57810008735aaea762c7068ed7c326b0259840493ed0d52188c0b",
      ],
    ];
    let inserted = 0;
    for (const [n, want] of ROOTS) {
      const batch: string[] = [];
      for (let i = inserted + 1; i <= n; i++) batch.push(ethers.toBeHex(i, 32));
      await deep.insertMany(batch);
      inserted = n;
      expect(await deep.getCurrentRoot(), `root after ${n} leaves`).to.equal(
        want,
      );
    }
  });
});

describe("MerkleTreeLib vs the TypeScript tree", function () {
  let LeanIMT: typeof Wallets.LeanIMT;
  let toFr: typeof Wallets.toFr;

  // Loaded here, not at the top, so the suite above runs without the wallet build.
  before(async function () {
    ({ LeanIMT, toFr } = await import("@hisoka/wallets"));
  });

  it("should calculate roots that match the TypeScript implementation", async function () {
    // TS LeanIMT is the source of truth; the frontier tree must reproduce its root byte-for-byte.
    const harness = await deployTree(TREE_DEPTH);
    const tsTree = new LeanIMT(TREE_DEPTH);

    for (let i = 1; i <= 3; i++) {
      await tsTree.insert(toFr(BigInt(i)));
      await harness.insert(ethers.zeroPadValue(ethers.toBeHex(i), 32));
      expect(await harness.getCurrentRoot()).to.equal(
        tsTree.getRoot().toString(),
        `root mismatch after insert #${i}`,
      );
    }
  });
});
