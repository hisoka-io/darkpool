import { expect } from "chai";
import { ethers } from "hardhat";
import {
  MerkleTreeLibHarness,
  MerkleTreeLibHarness__factory,
  Poseidon2,
  Poseidon2__factory,
} from "../typechain-types";
import { LeanIMT, toFr } from "@hisoka/wallets";

describe("MerkleTreeLib", function () {
  let harness: MerkleTreeLibHarness;
  let poseidon2Lib: Poseidon2;
  const TREE_DEPTH = 4;

  beforeEach(async function () {
    const Poseidon2Factory = (await ethers.getContractFactory(
      "Poseidon2",
    )) as unknown as Poseidon2__factory;
    poseidon2Lib = await Poseidon2Factory.deploy();

    const HarnessFactory = (await ethers.getContractFactory(
      "MerkleTreeLibHarness",
      {
        libraries: {
          Poseidon2: await poseidon2Lib.getAddress(),
        },
      },
    )) as unknown as MerkleTreeLibHarness__factory;
    harness = await HarnessFactory.deploy(TREE_DEPTH);
  });

  it("should have a zero root initially", async function () {
    expect(await harness.getCurrentRoot()).to.equal(
      "0x0000000000000000000000000000000000000000000000000000000000000000",
    );
  });

  it("should calculate roots that match the TypeScript implementation", async function () {
    // TS LeanIMT is the source of truth; the frontier tree must reproduce its root byte-for-byte.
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

  // The same roots as circuits shared/src/lib.nr kat_leanimt_tri_parity and
  // wallets/src/__tests__/LeanImtParity.test.ts: leaves 1..n at depth 32.
  it("reproduces the pinned depth-32 roots shared with Noir and TypeScript", async function () {
    const deep = await (
      (await ethers.getContractFactory("MerkleTreeLibHarness", {
        libraries: { Poseidon2: await poseidon2Lib.getAddress() },
      })) as unknown as MerkleTreeLibHarness__factory
    ).deploy(32);
    const ROOTS: [number, string][] = [
      [
        16,
        "0x27785efe80248e9c945c1b2af10d8a8f24d3fedbbaac546e6ce7272206e6cc99",
      ],
      [
        17,
        "0x09b1b3b74d6b8d08fc8fd03e1d0b1672fe3aecd488d7ed030b91f3fac1456461",
      ],
      [
        33,
        "0x0e98ae5275a8150809382554f307b2d12a4411de2d2f296f8fecefd091498ca5",
      ],
      [
        40,
        "0x0c65ee133f15f3e41b526a7c27c8f71545f41a92e096fa35e8552b3937272fa2",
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
