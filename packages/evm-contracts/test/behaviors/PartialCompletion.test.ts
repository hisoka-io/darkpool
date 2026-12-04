import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import type { PartialSwapAdaptor } from "../../typechain-types";
import {
  TAG,
  TAG_LABELS,
  type NoteFields,
  assetIdOf,
  coreOf,
  decodePlaintext,
  decrypt,
  encrypt,
  leafOf,
  plaintextOf,
  tagOf,
  taggedHash,
} from "../helpers/partialNote";
import {
  CEK,
  EPH_X,
  MEMO,
  NK_X,
  type Prepared,
  b32,
  call,
  complete,
  deployPartialPool,
  depositNote,
  newNoteLogs,
  output,
  pay,
  poolLogs,
  prepareNote,
  runData,
  spend,
} from "../helpers/partialPool";

const GOLDEN = {
  asset1: 0x7a691000000000000000000000000000000000000001n,
  asset2: 0x12000000000000000000000000000000000000002n,
  core1: 0x24a7d1eda2d968cd181383d83b79989076dc14130f0e63ed355f439055c518bbn,
  leaf1: 0x2e7dc3ced855973b515073cd11c2bfb237828a790edc0ec2f6647d6d284e08e4n,
  core2: 0x1a34bd420010340d6f8bf082a602a47a8b8e8cf1c1d10e1b39ad03bebd6b64f7n,
  leaf2: 0x045464846dd2e51e171599af26be4722c1bb987ff63e9b9f4c8d917022575386n,
};

const VECTOR_BASE = {
  noteVersion: 1n,
  conditionsHash: 0n,
  assetId: 0n,
  value: 0n,
};
const VECTOR_NOTE_1: NoteFields = {
  ...VECTOR_BASE,
  noteType: 0n,
  owner: 0x1111n,
  psi: 0x2222n,
  parents: 3n + 5n * (1n << 32n),
  cMintX: 0x3333n,
};
const VECTOR_NOTE_2: NoteFields = {
  ...VECTOR_BASE,
  noteType: 1n,
  owner: 0x0abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567n,
  psi: 0x1234n,
  parents: 1n << 64n,
  cMintX: 0x0fedcba9876543210fedcba9876543210fedcba9876543210fedcba98765432n,
};

describe("Partial-note completion on the pool", function () {
  this.timeout(120_000);

  it("derives each capacity tag from its label", function () {
    for (const name of Object.keys(TAG) as (keyof typeof TAG)[]) {
      expect(tagOf(TAG_LABELS[name])).to.equal(TAG[name]);
    }
  });

  it("computes the pinned core and leaf vectors in TypeScript and Solidity", async function () {
    const { noteHash } = await loadFixture(deployPartialPool);
    const a1 = assetIdOf("0x1000000000000000000000000000000000000001", 31337n);
    const a2 = assetIdOf("0x2000000000000000000000000000000000000002", 1n);
    expect(a1).to.equal(GOLDEN.asset1);
    expect(a2).to.equal(GOLDEN.asset2);
    const cases: [NoteFields, bigint, bigint, bigint, bigint][] = [
      [VECTOR_NOTE_1, a1, 1000n, GOLDEN.core1, GOLDEN.leaf1],
      [VECTOR_NOTE_2, a2, (1n << 128n) - 1n, GOLDEN.core2, GOLDEN.leaf2],
    ];
    for (const [note, assetId, value, wantCore, wantLeaf] of cases) {
      const words = [
        note.noteVersion,
        note.noteType,
        note.conditionsHash,
        note.owner,
        note.psi,
        note.parents,
        note.cMintX,
      ];
      expect(await coreOf(note)).to.equal(wantCore);
      expect(await noteHash.core(words)).to.equal(wantCore);
      expect(await leafOf(wantCore, assetId, value)).to.equal(wantLeaf);
      expect(await noteHash.leaf(wantCore, assetId, value)).to.equal(wantLeaf);
    }
  });

  it("separates a leaf from a Merkle node and an untagged hash over the same words", async function () {
    const { noteHash, poseidon2 } = await loadFixture(deployPartialPool);
    const words: [bigint, bigint, bigint] = [GOLDEN.core1, GOLDEN.asset1, 1n];
    const leaf = await noteHash.leaf(...words);
    expect(leaf).to.not.equal(await poseidon2.hash_3(...words));
    expect(leaf).to.not.equal(await taggedHash(0n, words));
    expect(leaf).to.not.equal(await taggedHash(TAG.CORE, words));
  });

  for (const selfComplete of [false, true]) {
    const path = selfComplete ? "the self-completing spend" : "a completion";
    it(`${path} emits the NewNote record a directly minted note of the same contents emits`, async function () {
      const f = await loadFixture(deployPartialPool);
      const out = await f.tokenOut.getAddress();
      const p = await prepareNote(out, 750n);

      const minted = await depositNote(f, p, out, 750n);
      const mintedLogs = newNoteLogs(f, minted);

      const g = await loadFixture(deployPartialPool);
      const steps = selfComplete
        ? [pay(out, 750n)]
        : [pay(out, 750n), complete(out, p.core)];
      const completed = await spend(
        g,
        steps,
        [output(p, out, 700n)],
        selfComplete,
      );
      const completedLogs = poolLogs(g, completed);

      expect(mintedLogs.length).to.equal(1);
      expect(completedLogs.length).to.equal(1);
      expect(completedLogs[0].topics).to.deep.equal(mintedLogs[0].topics);
      expect(completedLogs[0].data).to.equal(mintedLogs[0].data);
      expect(BigInt(completedLogs[0].topics[2])).to.equal(p.leaf);

      const event = g.pool.interface.parseLog(completedLogs[0]);
      if (event === null) throw new Error("NewNote did not parse");
      const ct = (event.args.packedCiphertext as string[]).map(BigInt);
      const opened = decodePlaintext(await decrypt(CEK, p.core, ct));
      expect(opened.assetId).to.equal(p.note.assetId);
      expect(opened.value).to.equal(750n);
      expect(opened.owner).to.equal(p.note.owner);
      expect(await leafOf(p.core, opened.assetId, opened.value)).to.equal(
        p.leaf,
      );
      for (const log of completed.logs) {
        expect(log.data.toLowerCase()).to.not.contain(
          b32(p.core).slice(2).toLowerCase(),
        );
        expect(log.topics).to.not.include(b32(p.core));
      }
    });
  }

  it("refuses a second completion of one core", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const p = await prepareNote(out, 500n);
    await expect(
      spend(
        f,
        [
          pay(out, 500n),
          complete(out, p.core),
          pay(out, 500n),
          complete(out, p.core),
        ],
        [output(p, out, 1n)],
      ),
    )
      .to.be.revertedWithCustomError(f.pool, "CoreAlreadyCompleted")
      .withArgs(b32(p.core));
  });

  it("refuses a completion in an asset other than the bound one", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const other = await f.tokenOther.getAddress();
    const p = await prepareNote(out, 500n);
    await expect(
      spend(
        f,
        [pay(other, 500n), complete(other, p.core)],
        [output(p, out, 1n)],
      ),
    )
      .to.be.revertedWithCustomError(f.pool, "WrongAsset")
      .withArgs(b32(p.core), out, other);
  });

  it("leaves a core at zero when the swap delivers another token", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const other = await f.tokenOther.getAddress();
    const p = await prepareNote(out, 500n);
    await expect(
      spend(f, [pay(other, 500n)], [output(p, out, 1n)], true),
    ).to.be.revertedWithCustomError(f.pool, "ValueZero");
  });

  it("reverts the whole spend when the target leaves a core uncompleted", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const p = await prepareNote(out, 500n);
    await expect(spend(f, [pay(out, 500n)], [output(p, out, 1n)]))
      .to.be.revertedWithCustomError(f.pool, "PartialNotCompleted")
      .withArgs(b32(p.core));
  });

  it("lets only the running spend's target complete, and only inside its window", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const p = await prepareNote(out, 500n);
    const [caller] = await ethers.getSigners();
    await expect(f.pool.completePartial(b32(p.core), out))
      .to.be.revertedWithCustomError(f.pool, "NotCompleter")
      .withArgs(caller.address);

    const stranger = (await (
      await ethers.getContractFactory("PartialSwapAdaptor")
    ).deploy(f.poolAddr)) as unknown as PartialSwapAdaptor;
    const strangerRun = stranger.interface.encodeFunctionData("run", [
      [complete(out, p.core)],
    ]);
    await expect(
      spend(
        f,
        [pay(out, 500n), call(await stranger.getAddress(), strangerRun)],
        [output(p, out, 1n)],
      ),
    )
      .to.be.revertedWithCustomError(f.pool, "NotCompleter")
      .withArgs(await stranger.getAddress());
  });

  it("refuses a value below the bound minimum", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const p = await prepareNote(out, 499n);
    await expect(
      spend(f, [pay(out, 499n), complete(out, p.core)], [output(p, out, 500n)]),
    )
      .to.be.revertedWithCustomError(f.pool, "BelowMinimum")
      .withArgs(b32(p.core), 499n, 500n);
  });

  it("refuses a value of 2^128 or more", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const p = await prepareNote(out, 1n);
    await expect(
      spend(
        f,
        [pay(out, 1n << 128n), complete(out, p.core)],
        [output(p, out, 1n)],
      ),
    ).to.be.revertedWithCustomError(f.pool, "ValueTooLarge");
  });

  it("gives two cores in one asset only their own inflow", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const first = await prepareNote(out, 30n);
    const second = await prepareNote(out, 50n);
    const secondNote = { ...second.note, psi: 0x05e2n };
    const secondCore = await coreOf(secondNote);
    const secondPrepared: Prepared = {
      note: secondNote,
      core: secondCore,
      leaf: await leafOf(secondCore, secondNote.assetId, 50n),
      ctFull: [],
      ctPartial: await encrypt(
        CEK,
        secondCore,
        plaintextOf({ ...secondNote, assetId: 0n, value: 0n }, NK_X, MEMO),
      ),
    };
    const receipt = await spend(
      f,
      [
        pay(out, 30n),
        complete(out, first.core),
        pay(out, 50n),
        complete(out, secondCore),
      ],
      [output(first, out, 1n), output(secondPrepared, out, 1n)],
    );
    const leaves = newNoteLogs(f, receipt).map((l) => BigInt(l.topics[2]));
    expect(leaves).to.deep.equal([first.leaf, secondPrepared.leaf]);
  });

  it("refuses a deposit inside the window, so nothing else moves the measured balance", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const p = await prepareNote(out, 500n);
    const depositInputs = [
      b32(COMPLIANCE_PK[0]),
      b32(COMPLIANCE_PK[1]),
      b32(p.leaf),
      b32(EPH_X),
      b32(400n),
      ethers.zeroPadValue(out, 32),
      ...p.ctFull.map(b32),
    ];
    const depositCall = f.pool.interface.encodeFunctionData("deposit", [
      "0x",
      depositInputs,
    ]);
    await expect(
      spend(
        f,
        [
          pay(out, 100n),
          call(f.poolAddr, depositCall, out, 400n),
          complete(out, p.core),
        ],
        [output(p, out, 1n)],
      ),
    ).to.be.revertedWithCustomError(f.pool, "ReentrancyGuardReentrantCall");
  });

  it("keeps no window state past its action within one transaction", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const p = await prepareNote(out, 500n);
    const inToken = await f.tokenIn.getAddress();
    const action = f.pool.interface.encodeFunctionData("spendIntoAdaptor", [
      inToken,
      100n,
      f.adaptorAddr,
      runData(f, [pay(out, 500n), complete(out, p.core)]),
      [output(p, out, 500n)],
    ]);
    const receipt = await (
      await f.bundle.runAll([f.poolAddr, f.poolAddr], [action, action])
    ).wait();
    if (receipt === null) throw new Error("bundle produced no receipt");
    const leaves = newNoteLogs(f, receipt).map((l) => BigInt(l.topics[2]));
    expect(leaves).to.deep.equal([p.leaf, p.leaf]);

    const lateComplete = runData(f, [complete(out, p.core)]);
    await expect(
      f.bundle.runAll([f.poolAddr, f.adaptorAddr], [action, lateComplete]),
    )
      .to.be.revertedWithCustomError(f.pool, "NotCompleter")
      .withArgs(f.adaptorAddr);
  });
});
