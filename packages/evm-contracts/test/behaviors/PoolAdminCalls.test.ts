import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import {
  FR,
  NO_BOUND,
  b32,
  deployPairController,
  deployPairPool,
  freshWord,
  proofOf,
  spendWords,
} from "../kage/pairFixtures";

// Every administration call of the pool reaches its own function with its own arguments and role. The pool forwards
// the whole call to one library entry per family, which picks the function by selector, so a wrong match would run
// another call's code under this call's role.

async function deployFixture() {
  const pool = await deployPairPool();
  const controller = await deployPairController(pool.darkPool);
  return { ...pool, controller };
}

type Fixture = Awaited<ReturnType<typeof deployFixture>>;

const freshStub = async () =>
  (
    await (await ethers.getContractFactory("StubVerifier")).deploy()
  ).getAddress();

describe("Pool administration calls", function () {
  it("each call is refused for every holder of another role", async function () {
    const f = await loadFixture(deployFixture);
    const stub = await freshStub();
    const pool = f.darkPool;
    const controller = await f.controller.getAddress();
    const calls: [string, (p: typeof pool) => Promise<unknown>, string][] = [
      ["setVerifier", (p) => p.setVerifier(0, stub), "upgrader"],
      ["failoverKeystore", (p) => p.failoverKeystore(stub), "upgrader"],
      [
        "registerSettlementModule",
        (p) =>
          p.registerSettlementModule(controller, stub, 1, 1, 0, NO_BOUND, 0),
        "upgrader",
      ],
      [
        "setModuleVerifier",
        (p) => p.setModuleVerifier(controller, stub),
        "upgrader",
      ],
      ["enableModule", (p) => p.enableModule(controller), "upgrader"],
      ["disableModule", (p) => p.disableModule(controller), "pauser"],
      ["setAssetPolicy", (p) => p.setAssetPolicy(stub), "upgrader"],
      ["setHookRoot", (p) => p.setHookRoot(5n), "upgrader"],
      [
        "rotateComplianceKey",
        (p) => p.rotateComplianceKey(1n, 2n, "0x"),
        "upgrader",
      ],
      [
        "revokePreviousComplianceKey",
        (p) => p.revokePreviousComplianceKey(),
        "pauser",
      ],
    ];
    const signers = {
      admin: f.admin,
      pauser: f.pauser,
      upgrader: f.upgrader,
      user: f.user,
      hardPauser: f.hardPauser,
    };
    for (const [name, call, holder] of calls)
      for (const [role, signer] of Object.entries(signers)) {
        if (role === holder) continue;
        await expect(
          call(pool.connect(signer)),
          `${name} by ${role}`,
        ).to.be.revertedWithCustomError(
          pool,
          "AccessControlUnauthorizedAccount",
        );
      }
  });

  it("setVerifier writes the named circuit's slot only", async function () {
    const f = await loadFixture(deployFixture);
    const stub = await freshStub();
    const before = await f.stub.getAddress();
    await expect(f.darkPool.connect(f.upgrader).setVerifier(3, stub))
      .to.emit(f.darkPool, "VerifierUpdated")
      .withArgs(3n, before, stub);
    for (let c = 0; c < 6; c++)
      expect(await f.darkPool.verifier(c)).to.equal(c === 3 ? stub : before);
    await expect(
      f.darkPool.connect(f.upgrader).setVerifier(13, stub),
    ).to.be.revertedWithCustomError(f.darkPool, "UnknownCircuitId");
    await expect(
      f.darkPool.connect(f.upgrader).setVerifier(3, f.user.address),
    ).to.be.revertedWithCustomError(f.darkPool, "VerifierHasNoCode");
  });

  it("failoverKeystore switches the spend keystore for the episode", async function () {
    const f = await loadFixture(deployFixture);
    const successor = await (
      await ethers.getContractFactory("Keystore")
    ).deploy(await f.stub.getAddress(), await f.stub.getAddress(), 6n * 3600n);
    await expect(
      f.darkPool
        .connect(f.upgrader)
        .failoverKeystore(await successor.getAddress()),
    ).to.emit(f.darkPool, "KeystoreFailover");
    expect((await f.darkPool.spendContext()).keystore).to.equal(
      await successor.getAddress(),
    );
    await expect(
      f.darkPool.connect(f.upgrader).failoverKeystore(f.user.address),
    ).to.be.revertedWithCustomError(f.darkPool, "KeystoreHasNoCode");
  });

  it("setAssetPolicy and setHookRoot each set their own value", async function () {
    const f = await loadFixture(deployFixture);
    const policy = await freshStub();
    await expect(f.darkPool.connect(f.upgrader).setAssetPolicy(policy))
      .to.emit(f.darkPool, "AssetPolicyUpdated")
      .withArgs(ethers.ZeroAddress, policy);
    expect(await f.darkPool.assetPolicy()).to.equal(policy);
    expect((await f.darkPool.spendContext()).hookRoot).to.equal(0n);

    await expect(f.darkPool.connect(f.upgrader).setHookRoot(5n)).to.emit(
      f.darkPool,
      "HookRootChanged",
    );
    const ctx = await f.darkPool.spendContext();
    expect([ctx.hookRoot, ctx.previousHookRoot]).to.deep.equal([5n, 0n]);
    expect(await f.darkPool.assetPolicy()).to.equal(policy);
    await expect(
      f.darkPool.connect(f.upgrader).setHookRoot(FR),
    ).to.be.revertedWithCustomError(f.darkPool, "NonCanonicalField");
    await expect(
      f.darkPool.connect(f.upgrader).setAssetPolicy(f.user.address),
    ).to.be.revertedWithCustomError(f.darkPool, "AssetPolicyHasNoCode");
  });

  it("a module registers, changes verifier, stops and resumes, each through its own call", async function () {
    const f = await loadFixture(deployFixture);
    const controller = await f.controller.getAddress();
    const first = await freshStub();
    const second = await freshStub();
    const registry = f.darkPool.connect(f.upgrader);
    await expect(
      registry.registerSettlementModule(controller, first, 2, 3, 1, 300, 60),
    )
      .to.emit(f.darkPool, "ModuleRegistered")
      .withArgs(controller, first, 2n, 3n, 1n, 300n, 60n);
    await expect(
      registry.registerSettlementModule(controller, second, 1, 1, 0, 0, 0),
    )
      .to.be.revertedWithCustomError(f.darkPool, "ModuleAlreadyRegistered")
      .withArgs(controller);
    await expect(registry.setModuleVerifier(controller, second))
      .to.emit(f.darkPool, "ModuleVerifierUpdated")
      .withArgs(controller, second);
    await expect(registry.enableModule(controller))
      .to.be.revertedWithCustomError(f.darkPool, "ModuleAlreadyEnabled")
      .withArgs(controller);
    await expect(f.darkPool.connect(f.pauser).disableModule(controller))
      .to.emit(f.darkPool, "ModuleDisabled")
      .withArgs(controller, f.pauser.address);
    await expect(f.darkPool.connect(f.pauser).disableModule(controller))
      .to.be.revertedWithCustomError(f.darkPool, "ModuleAlreadyDisabled")
      .withArgs(controller);
    await expect(registry.enableModule(controller))
      .to.emit(f.darkPool, "ModuleEnabled")
      .withArgs(controller);
    const m = await f.darkPool.settlementModule(controller);
    expect([
      m.verifier,
      m.nullifierCount,
      m.outputCount,
      m.extraCount,
      m.maxPast,
      m.maxFuture,
      m.active,
    ]).to.deep.equal([second, 2n, 3n, 1n, 300n, 60n, true]);
    const unknown = [
      () => registry.setModuleVerifier(f.user.address, second),
      () => registry.enableModule(f.user.address),
      () => f.darkPool.connect(f.pauser).disableModule(f.user.address),
    ];
    for (const call of unknown)
      await expect(call())
        .to.be.revertedWithCustomError(f.darkPool, "UnknownModule")
        .withArgs(f.user.address);
  });

  describe("a one-proof module statement of two parties", function () {
    async function moduleFixture() {
      const f = await deployFixture();
      await f.darkPool
        .connect(f.upgrader)
        .registerSettlementModule(
          await f.controller.getAddress(),
          await f.hashVerifier.getAddress(),
          2,
          2,
          1,
          NO_BOUND,
          NO_BOUND,
        );
      return f;
    }

    /** Layout (2, 2, 1): parties at 0 and 6, module word at 10, nullifiers at 11 and 12, root at 13, notes from 14. */
    async function statement(f: Fixture): Promise<string[]> {
      const w = await spendWords(f);
      const pi = Array.from({ length: 28 }, () => b32(freshWord()));
      for (const at of [0, 6]) {
        pi[at + 1] = b32(w.timeWord);
        pi[at + 2] = w.ksRoot;
        pi[at + 3] = b32(w.hookRoot);
      }
      pi[4] = b32(w.key[0]);
      pi[5] = b32(w.key[1]);
      pi[13] = w.root;
      return pi;
    }

    it("settles: both nullifiers in order, then both notes in order, once", async function () {
      const f = await loadFixture(moduleFixture);
      const pi = await statement(f);
      const first = await f.darkPool.getNextLeafIndex();
      const receipt = await (await f.controller.settle(proofOf(pi), pi)).wait();
      const logs = receipt!.logs.map((l) => f.darkPool.interface.parseLog(l)!);
      expect(
        logs
          .filter((l) => l.name === "NullifierSpent")
          .map((l) => l.args.nullifierHash),
      ).to.deep.equal([pi[11], pi[12]]);
      const notes = logs.filter((l) => l.name === "NewNote");
      expect(notes.map((n) => n.args.commitment)).to.deep.equal([
        pi[14],
        pi[21],
      ]);
      expect(notes.map((n) => n.args.leafIndex)).to.deep.equal([
        first,
        first + 1n,
      ]);
      expect([...notes[1].args.packedCiphertext]).to.deep.equal(
        pi.slice(23, 28),
      );
      expect(notes[1].args.ephemeralPK_x).to.equal(BigInt(pi[22]));
      const settled = logs.filter((l) => l.name === "ModuleSettled");
      expect([...settled[0].args]).to.deep.equal([
        await f.controller.getAddress(),
        first,
        2n,
      ]);
      await expect(
        f.controller.settle(proofOf(pi), pi),
      ).to.be.revertedWithCustomError(f.darkPool, "NullifierAlreadySpent");
    });

    it("checks each party's spend words, the statement length, canonical words and the proof", async function () {
      const f = await loadFixture(moduleFixture);
      for (const at of [0, 6]) {
        const hook = await statement(f);
        hook[at + 3] = b32(9n);
        await expect(
          f.controller.settle(proofOf(hook), hook),
        ).to.be.revertedWithCustomError(f.darkPool, "HookRootStale");
        const ks = await statement(f);
        ks[at + 2] = b32(0xabcn);
        await expect(
          f.controller.settle(proofOf(ks), ks),
        ).to.be.revertedWithCustomError(f.keystore, "KeystoreRootNotRecent");
        const stamp = await statement(f);
        stamp[at + 1] = b32(BigInt(stamp[at + 1]) + (1n << 64n));
        await expect(
          f.controller.settle(proofOf(stamp), stamp),
        ).to.be.revertedWithCustomError(f.darkPool, "RootTimeMismatch");
      }
      const pi = await statement(f);
      const short = pi.slice(0, 27);
      await expect(
        f.controller.settle(proofOf(short), short),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidInputsLength");
      const wide = [...pi];
      wide[10] = b32(FR);
      await expect(
        f.controller.settle(proofOf(wide), wide),
      ).to.be.revertedWithCustomError(f.darkPool, "NonCanonicalField");
      const key = [...pi];
      key[5] = b32(freshWord());
      await expect(
        f.controller.settle(proofOf(key), key),
      ).to.be.revertedWithCustomError(f.darkPool, "ComplianceKeyStale");
      const root = [...pi];
      root[13] = b32(freshWord());
      await expect(
        f.controller.settle(proofOf(root), root),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidRoot");
      await expect(
        f.controller.settle(proofOf(root), pi),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidProof");
      await expect(f.controller.settle(proofOf(pi), pi)).to.emit(
        f.darkPool,
        "ModuleSettled",
      );
    });
  });
});
