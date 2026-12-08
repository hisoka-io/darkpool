import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import type { Log } from "ethers";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import {
  BN254_FR,
  NO_BOUND,
  b32,
  deployController,
  deployStubbedPool,
} from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  KEYSTORE_WINDOW,
  OPEN_CONTEXT,
  assetId,
  currentSpendWords,
  depositStatement,
  feeActionParams,
  feeIntentHash,
  moduleContextIndex,
  moduleNullifierIndex,
  moduleRootIndex,
  moduleStatement,
  moduleStatementLength,
  spendStatement,
  timeWord,
  type ModuleLayout,
  type PartyWords,
} from "../helpers/statement";
import type {
  ActionBatcher,
  AcceptingRecipient,
  DarkPool,
  SettlementControllerHarness,
} from "../../typechain-types";

const OUTPUT_WORDS = 7;
const KAGE: ModuleLayout = { k: 2, m: 4, e: 2 };
const DEPOSIT_VALUE = 10_000n;

async function registered(
  layout: ModuleLayout = KAGE,
  maxPast: bigint = NO_BOUND,
  maxFuture: bigint = NO_BOUND,
) {
  const pool = await deployStubbedPool();
  const controller = await deployController(pool.darkPool);
  await pool.darkPool
    .connect(pool.upgrader)
    .registerSettlementModule(
      await controller.getAddress(),
      await pool.stub.getAddress(),
      layout.k,
      layout.m,
      layout.e,
      maxPast,
      maxFuture,
    );
  await pool.darkPool.deposit(
    "0x",
    await depositStatement(
      pool.darkPool,
      await pool.token.getAddress(),
      DEPOSIT_VALUE,
    ),
    OPEN_CONTEXT,
  );
  await pool.darkPool.checkpoint();
  return { ...pool, controller };
}

type Registered = Awaited<ReturnType<typeof registered>>;

const kageModule = () => registered();

/** A statement for `layout` over the pool's current spend context, every party's words from it unless overridden. */
async function vector(
  f: Pick<Registered, "darkPool" | "keystore">,
  layout: ModuleLayout = KAGE,
  parties: readonly PartyWords[] = [],
): Promise<string[]> {
  return moduleStatement(
    layout,
    await currentSpendWords(f.darkPool, f.keystore),
    parties,
  );
}

function parseLogs(darkPool: DarkPool, logs: readonly Log[]) {
  return logs.map((l) => darkPool.interface.parseLog(l));
}

describe("settle (generic settlement hook)", function () {
  describe("layout", function () {
    it("puts each party's spend words, then the module words, nullifiers, root and outputs (k=2, m=4, e=2 is 43 words)", function () {
      expect(moduleStatementLength(KAGE)).to.equal(43);
      expect([0, 1].map(moduleContextIndex)).to.deep.equal([0, 6]);
      expect(moduleNullifierIndex(KAGE)).to.equal(12);
      expect(moduleRootIndex(KAGE)).to.equal(14);
    });
  });

  describe("effects", function () {
    it("spends k nullifiers, inserts m outputs in vector order, emits ModuleSettled last, moves no value", async function () {
      const { darkPool, keystore, controller, token } =
        await loadFixture(kageModule);
      const pi = await vector({ darkPool, keystore });
      const first = await darkPool.getNextLeafIndex();
      const poolAddr = await darkPool.getAddress();
      const balBefore = await token.balanceOf(poolAddr);

      const receipt = await (await controller.settle("0x", pi)).wait();
      const parsed = parseLogs(
        darkPool,
        receipt!.logs.filter((l) => l.address === poolAddr),
      );

      expect(await darkPool.isNullifierSpent(pi[12])).to.equal(true);
      expect(await darkPool.isNullifierSpent(pi[13])).to.equal(true);
      expect(await darkPool.getNextLeafIndex()).to.equal(first + 4n);
      const notes = parsed.filter((p) => p?.name === "NewNote");
      expect(notes.map((n) => n!.args.commitment)).to.deep.equal([
        pi[15],
        pi[22],
        pi[29],
        pi[36],
      ]);
      expect(notes.map((n) => n!.args.leafIndex)).to.deep.equal([
        first,
        first + 1n,
        first + 2n,
        first + 3n,
      ]);
      expect(parsed[parsed.length - 1]!.name).to.equal("ModuleSettled");
      await expect(receipt)
        .to.emit(darkPool, "ModuleSettled")
        .withArgs(await controller.getAddress(), first, 4n);
      expect(await token.balanceOf(poolAddr)).to.equal(balBefore);
    });

    it("indexes a batch-shaped module generically (k=8, m=9, e=1): eight spend contexts, module word 34 unread, nullifiers 35..42, root 43, nine inserts", async function () {
      const layout = { k: 8, m: 9, e: 1 };
      const f = await registered(layout);
      const pi = await vector(f, layout);
      expect(pi.length).to.equal(107);
      pi[34] = b32(BN254_FR - 1n);
      const first = await f.darkPool.getNextLeafIndex();
      const receipt = await (await f.controller.settle("0x", pi)).wait();
      for (let i = 35; i <= 42; i++) {
        expect(
          await f.darkPool.isNullifierSpent(pi[i]),
          `nullifier ${i}`,
        ).to.equal(true);
      }
      expect(await f.darkPool.isNullifierSpent(pi[34])).to.equal(false);
      expect(await f.darkPool.isNullifierSpent(pi[43])).to.equal(false);
      const notes = parseLogs(f.darkPool, receipt!.logs).filter(
        (p) => p?.name === "NewNote",
      );
      expect(notes.map((n) => n!.args.commitment)).to.deep.equal(
        Array.from({ length: 9 }, (_, j) => pi[44 + OUTPUT_WORDS * j]),
      );
      await expect(receipt)
        .to.emit(f.darkPool, "ModuleSettled")
        .withArgs(await f.controller.getAddress(), first, 9n);
    });

    it("reverts NullifierAlreadySpent on a replay and on a nullifier repeated inside one vector", async function () {
      const f = await loadFixture(kageModule);
      const pi = await vector(f);
      await f.controller.settle("0x", pi);
      const replay = await vector(f);
      replay[13] = pi[12];
      await expect(
        f.controller.settle("0x", replay),
      ).to.be.revertedWithCustomError(f.darkPool, "NullifierAlreadySpent");
      const dup = await vector(f);
      dup[13] = dup[12];
      await expect(
        f.controller.settle("0x", dup),
      ).to.be.revertedWithCustomError(f.darkPool, "NullifierAlreadySpent");
    });

    it("reverts InvalidLeaf for a zero output leaf", async function () {
      const f = await loadFixture(kageModule);
      const pi = await vector(f);
      pi[22] = b32(0n);
      await expect(f.controller.settle("0x", pi)).to.be.revertedWithCustomError(
        f.darkPool,
        "InvalidLeaf",
      );
    });

    it("a relayer fee pairs with a settlement by its first party's bound hash and its first nullifier, and with nothing else", async function () {
      const f = await loadFixture(kageModule);
      const batcher = (await (
        await ethers.getContractFactory("ActionBatcher")
      ).deploy()) as unknown as ActionBatcher;
      const recipient = (await (
        await ethers.getContractFactory("AcceptingRecipient")
      ).deploy()) as unknown as AcceptingRecipient;
      const poolAddr = await f.darkPool.getAddress();
      const asset = assetId(
        await f.token.getAddress(),
        (await ethers.provider.getNetwork()).chainId,
      );
      const paymentId = ethers.id("nox execution");
      const feeFor = async (bound: string, key: string) => {
        const intent = feeIntentHash(BigInt(bound), BigInt(key), paymentId);
        const w = await currentSpendWords(f.darkPool, f.keystore);
        w.actionParams = feeActionParams(await recipient.getAddress(), intent);
        const pi = spendStatement(CIRCUIT.WITHDRAW, w, {
          recipient: await recipient.getAddress(),
          value: 7n,
          asset,
          intent,
        });
        return f.darkPool.interface.encodeFunctionData("withdrawFee", [
          "0x",
          pi,
          OPEN_CONTEXT,
          paymentId,
        ]);
      };
      const settleCall = (pi: string[]) =>
        f.controller.interface.encodeFunctionData("settle", ["0x", pi]);
      const controller = await f.controller.getAddress();

      const wrong = await vector(f);
      await expect(
        batcher.run(
          [controller, poolAddr],
          [settleCall(wrong), await feeFor(wrong[0], wrong[13])],
        ),
      ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
      await expect(
        batcher.run(
          [controller, poolAddr],
          [settleCall(wrong), await feeFor(wrong[6], wrong[12])],
        ),
      ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");

      const pi = await vector(f);
      await expect(
        batcher.run(
          [controller, poolAddr],
          [settleCall(pi), await feeFor(pi[0], pi[12])],
        ),
      ).to.emit(f.darkPool, "Withdrawal");
      expect(await f.token.balanceOf(await recipient.getAddress())).to.equal(
        7n,
      );
    });
  });

  describe("guards", function () {
    it("rejects a caller that is not a registered module: an EOA and an unregistered contract", async function () {
      const f = await loadFixture(kageModule);
      const pi = await vector(f);
      await expect(f.darkPool.connect(f.user).settle("0x", pi))
        .to.be.revertedWithCustomError(f.darkPool, "UnknownModule")
        .withArgs(f.user.address);
      const stranger = await deployController(f.darkPool);
      await expect(stranger.settle("0x", pi))
        .to.be.revertedWithCustomError(f.darkPool, "UnknownModule")
        .withArgs(await stranger.getAddress());
    });

    it("rejects a vector one word short or one word long, counting the module words", async function () {
      const layout = { k: 2, m: 4, e: 1 };
      const f = await registered(layout);
      const pi = await vector(f, layout);
      expect(pi.length).to.equal(42);
      await expect(
        f.controller.settle("0x", pi.slice(0, 41)),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidInputsLength");
      await expect(
        f.controller.settle("0x", [...pi, b32(1n)]),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidInputsLength");
      await expect(f.controller.settle("0x", pi)).to.not.be.reverted;
    });

    it("rejects an unknown root", async function () {
      const f = await loadFixture(kageModule);
      const pi = await vector(f);
      pi[14] = b32(0xdeadn);
      await expect(f.controller.settle("0x", pi)).to.be.revertedWithCustomError(
        f.darkPool,
        "InvalidRoot",
      );
    });

    for (const party of [0, 1]) {
      it(`checks party ${party}'s own spend words: root time, keystore root, proof time and hook root`, async function () {
        const f = await loadFixture(kageModule);
        const w = await currentSpendWords(f.darkPool, f.keystore);
        const proofNow = w.timeWord & ((1n << 64n) - 1n);
        const rootTime = w.timeWord >> 64n;
        const at = (own: PartyWords) => {
          const parties: PartyWords[] = [{}, {}];
          parties[party] = own;
          return moduleStatement(KAGE, w, parties);
        };

        await expect(
          f.controller.settle(
            "0x",
            at({ timeWord: timeWord(proofNow, rootTime + 1n) }),
          ),
        ).to.be.revertedWithCustomError(f.darkPool, "RootTimeMismatch");
        await expect(
          f.controller.settle("0x", at({ timeWord: rootTime << 128n })),
        ).to.be.revertedWithCustomError(f.darkPool, "RootTimeMismatch");
        await expect(f.controller.settle("0x", at({ ksRoot: b32(0x1234n) })))
          .to.be.revertedWithCustomError(f.keystore, "KeystoreRootNotRecent")
          .withArgs(b32(0x1234n));
        await expect(
          f.controller.settle(
            "0x",
            at({
              timeWord: timeWord(proofNow - KEYSTORE_WINDOW - 60n, rootTime),
            }),
          ),
        ).to.be.revertedWithCustomError(f.keystore, "ProofTimeOutOfRange");
        await expect(f.controller.settle("0x", at({ hookRoot: 1n })))
          .to.be.revertedWithCustomError(f.darkPool, "HookRootStale")
          .withArgs(0n);
        await expect(f.controller.settle("0x", at({}))).to.not.be.reverted;
      });
    }

    it("rejects a compliance key that is not the current one, including the key rotated away from once its overlap ends", async function () {
      const f = await loadFixture(kageModule);
      const wrong = await vector(f);
      wrong[4] = b32(COMPLIANCE_PK[0] + 1n);
      await expect(
        f.controller.settle("0x", wrong),
      ).to.be.revertedWithCustomError(f.darkPool, "ComplianceKeyStale");

      const GEN_X = 1n;
      const GEN_Y =
        17631683881184975370165255887551781615748388533673675138860n;
      const stale = await vector(f);
      await f.darkPool.connect(f.upgrader).rotateComplianceKey(GEN_X, GEN_Y);
      await time.increase(await f.darkPool.COMPLIANCE_KEY_OVERLAP());
      await f.darkPool.checkpoint();
      const restamped = moduleStatement(
        KAGE,
        await currentSpendWords(f.darkPool, f.keystore),
      );
      restamped[4] = stale[4];
      restamped[5] = stale[5];
      await expect(f.controller.settle("0x", restamped))
        .to.be.revertedWithCustomError(f.darkPool, "ComplianceKeyStale")
        .withArgs(2n, GEN_X, GEN_Y);
    });

    it("rejects with InvalidProof when the module verifier returns false", async function () {
      const f = await loadFixture(kageModule);
      const falseVerifier = await (
        await ethers.getContractFactory("FalseVerifier")
      ).deploy();
      await f.darkPool
        .connect(f.upgrader)
        .setModuleVerifier(
          await f.controller.getAddress(),
          await falseVerifier.getAddress(),
        );
      const pi = await vector(f);
      await expect(f.controller.settle("0x", pi)).to.be.revertedWithCustomError(
        f.darkPool,
        "InvalidProof",
      );
      expect(await f.darkPool.isNullifierSpent(pi[12])).to.equal(false);
    });

    it("pause() blocks settle; unpause restores it", async function () {
      const f = await loadFixture(kageModule);
      await f.darkPool.connect(f.pauser).pause();
      const pi = await vector(f);
      await expect(f.controller.settle("0x", pi)).to.be.revertedWithCustomError(
        f.darkPool,
        "EnforcedPause",
      );
      await f.darkPool.connect(f.admin).unpause();
      await expect(f.controller.settle("0x", pi)).to.not.be.reverted;
    });

    it("rejects re-entry: a deposit's token pull that calls settle through a registered module", async function () {
      const f = await loadFixture(kageModule);
      const token = await (
        await ethers.getContractFactory("SettleReentrantToken")
      ).deploy(await f.controller.getAddress());
      await token.setPublicInputs(await vector(f));
      const dep = await depositStatement(
        f.darkPool,
        await token.getAddress(),
        1n,
      );
      await expect(
        f.darkPool.deposit("0x", dep, OPEN_CONTEXT),
      ).to.be.revertedWithCustomError(
        f.darkPool,
        "ReentrancyGuardReentrantCall",
      );
    });
  });

  describe("proof-time rule, per party, inside the keystore window", function () {
    const cases: Array<{
      name: string;
      maxPast: bigint;
      maxFuture: bigint;
      ok: bigint[];
      bad: bigint[];
    }> = [
      {
        name: "floor 0",
        maxPast: 0n,
        maxFuture: NO_BOUND,
        ok: [0n, 1n, 900n],
        bad: [-1n, -300n],
      },
      {
        name: "floor 300",
        maxPast: 300n,
        maxFuture: NO_BOUND,
        ok: [-300n, 0n, 900n],
        bad: [-301n],
      },
      {
        name: "ceiling 0",
        maxPast: NO_BOUND,
        maxFuture: 0n,
        ok: [0n, -1n, -3600n],
        bad: [1n, 300n],
      },
      {
        name: "ceiling 300",
        maxPast: NO_BOUND,
        maxFuture: 300n,
        ok: [300n, 0n, -3600n],
        bad: [301n],
      },
      {
        name: "both NO_BOUND",
        maxPast: NO_BOUND,
        maxFuture: NO_BOUND,
        ok: [-3600n, 0n, 900n],
        bad: [],
      },
    ];

    for (const c of cases) {
      it(`${c.name}: accepts ${c.ok.join(", ")} and rejects ${c.bad.join(", ") || "nothing"} seconds from the block time, for either party`, async function () {
        const f = await registered(KAGE, c.maxPast, c.maxFuture);
        for (const party of [0, 1]) {
          for (const delta of [...c.ok, ...c.bad]) {
            const w = await currentSpendWords(f.darkPool, f.keystore);
            const at = BigInt(await time.latest()) + 10n;
            const parties: PartyWords[] = [
              { timeWord: timeWord(at, w.timeWord >> 64n) },
              { timeWord: timeWord(at, w.timeWord >> 64n) },
            ];
            parties[party] = {
              timeWord: timeWord(at + delta, w.timeWord >> 64n),
            };
            const pi = moduleStatement(KAGE, w, parties);
            await time.setNextBlockTimestamp(at);
            const tx = f.controller.settle("0x", pi, { gasLimit: 3_000_000 });
            if (c.ok.includes(delta)) {
              await expect(tx, `party ${party} delta ${delta}`).to.not.be
                .reverted;
            } else {
              await expect(
                tx,
                `party ${party} delta ${delta}`,
              ).to.be.revertedWithCustomError(f.darkPool, "TimestampInvalid");
            }
          }
        }
      });
    }
  });

  describe("registration and governance", function () {
    let darkPool: DarkPool;
    let controller: SettlementControllerHarness;
    let stubAddr: string;
    let registryRole: Registered["upgrader"];
    let pauser: Registered["pauser"];
    let admin: Registered["admin"];
    let f: Awaited<ReturnType<typeof deployStubbedPool>>;

    beforeEach(async function () {
      f = await deployStubbedPool();
      ({ darkPool, pauser, admin } = f);
      registryRole = f.upgrader;
      stubAddr = await f.stub.getAddress();
      controller = await deployController(darkPool);
      await darkPool.deposit(
        "0x",
        await depositStatement(darkPool, await f.token.getAddress(), 1n),
        OPEN_CONTEXT,
      );
      await darkPool.checkpoint();
    });

    const register = (
      ctrl: string,
      verifier: string,
      k: number,
      m: number,
      e: number,
    ) =>
      darkPool
        .connect(registryRole)
        .registerSettlementModule(ctrl, verifier, k, m, e, 300n, NO_BOUND);

    it("stores the packed module and emits ModuleRegistered", async function () {
      const ctrl = await controller.getAddress();
      await expect(register(ctrl, stubAddr, 2, 4, 2))
        .to.emit(darkPool, "ModuleRegistered")
        .withArgs(ctrl, stubAddr, 2, 4, 2, 300n, NO_BOUND);
      const m = await darkPool.settlementModule(ctrl);
      expect(m.verifier).to.equal(stubAddr);
      expect(m.nullifierCount).to.equal(2n);
      expect(m.outputCount).to.equal(4n);
      expect(m.extraCount).to.equal(2n);
      expect(m.maxPast).to.equal(300n);
      expect(m.maxFuture).to.equal(NO_BOUND);
      expect(m.active).to.equal(true);
    });

    it("rejects a zero or code-less controller, a second registration, and a zero or code-less verifier", async function () {
      const ctrl = await controller.getAddress();
      await expect(
        register(ethers.ZeroAddress, stubAddr, 2, 4, 2),
      ).to.be.revertedWithCustomError(darkPool, "ZeroAddress");
      await expect(
        register(admin.address, stubAddr, 2, 4, 2),
      ).to.be.revertedWithCustomError(darkPool, "ControllerHasNoCode");
      await expect(
        register(ctrl, ethers.ZeroAddress, 2, 4, 2),
      ).to.be.revertedWithCustomError(darkPool, "ZeroAddress");
      await expect(
        register(ctrl, admin.address, 2, 4, 2),
      ).to.be.revertedWithCustomError(darkPool, "VerifierHasNoCode");
      await register(ctrl, stubAddr, 2, 4, 2);
      await expect(register(ctrl, stubAddr, 1, 1, 0))
        .to.be.revertedWithCustomError(darkPool, "ModuleAlreadyRegistered")
        .withArgs(ctrl);
      await darkPool.connect(pauser).disableModule(ctrl);
      await expect(
        register(ctrl, stubAddr, 2, 4, 2),
      ).to.be.revertedWithCustomError(darkPool, "ModuleAlreadyRegistered");
    });

    for (const [k, m, e] of [
      [0, 4, 0],
      [17, 4, 0],
      [2, 0, 0],
      [2, 17, 0],
      [2, 4, 9],
    ]) {
      it(`rejects layout k=${k} m=${m} e=${e}`, async function () {
        await expect(
          register(await controller.getAddress(), stubAddr, k, m, e),
        ).to.be.revertedWithCustomError(darkPool, "InvalidModuleLayout");
      });
    }

    it("accepts the layout bounds k=1, k=16, m=1, m=16, e=8, and each settles a statement of its length", async function () {
      for (const layout of [
        { k: 1, m: 1, e: 0 },
        { k: 16, m: 16, e: 8 },
      ]) {
        const ctrl = await deployController(darkPool);
        await expect(
          register(
            await ctrl.getAddress(),
            stubAddr,
            layout.k,
            layout.m,
            layout.e,
          ),
        ).to.not.be.reverted;
        await expect(ctrl.settle("0x", await vector(f, layout))).to.not.be
          .reverted;
      }
    });

    it("only the verifier registry role registers, re-points and enables; only PAUSER disables", async function () {
      const ctrl = await controller.getAddress();
      await expect(
        darkPool
          .connect(pauser)
          .registerSettlementModule(ctrl, stubAddr, 2, 4, 2, 0, 0),
      ).to.be.revertedWithCustomError(
        darkPool,
        "AccessControlUnauthorizedAccount",
      );
      await register(ctrl, stubAddr, 2, 4, 2);
      await expect(
        darkPool.connect(admin).setModuleVerifier(ctrl, stubAddr),
      ).to.be.revertedWithCustomError(
        darkPool,
        "AccessControlUnauthorizedAccount",
      );
      await expect(
        darkPool.connect(registryRole).disableModule(ctrl),
      ).to.be.revertedWithCustomError(
        darkPool,
        "AccessControlUnauthorizedAccount",
      );
      await darkPool.connect(pauser).disableModule(ctrl);
      for (const s of [pauser, admin]) {
        await expect(
          darkPool.connect(s).enableModule(ctrl),
        ).to.be.revertedWithCustomError(
          darkPool,
          "AccessControlUnauthorizedAccount",
        );
      }
    });

    it("disableModule halts one module, enableModule restores it, and neither repeats", async function () {
      const ctrl = await controller.getAddress();
      await register(ctrl, stubAddr, 2, 4, 2);
      await expect(darkPool.connect(pauser).disableModule(ctrl))
        .to.emit(darkPool, "ModuleDisabled")
        .withArgs(ctrl, pauser.address);
      expect((await darkPool.settlementModule(ctrl)).active).to.equal(false);
      const pi = await vector(f);
      await expect(controller.settle("0x", pi))
        .to.be.revertedWithCustomError(darkPool, "ModuleNotActive")
        .withArgs(ctrl);
      await expect(darkPool.connect(pauser).disableModule(ctrl))
        .to.be.revertedWithCustomError(darkPool, "ModuleAlreadyDisabled")
        .withArgs(ctrl);

      await expect(darkPool.connect(registryRole).enableModule(ctrl))
        .to.emit(darkPool, "ModuleEnabled")
        .withArgs(ctrl);
      await expect(darkPool.connect(registryRole).enableModule(ctrl))
        .to.be.revertedWithCustomError(darkPool, "ModuleAlreadyEnabled")
        .withArgs(ctrl);
      await expect(controller.settle("0x", pi)).to.not.be.reverted;
    });

    it("governance calls on an unregistered controller revert UnknownModule", async function () {
      const ctrl = await controller.getAddress();
      await expect(
        darkPool.connect(registryRole).setModuleVerifier(ctrl, stubAddr),
      )
        .to.be.revertedWithCustomError(darkPool, "UnknownModule")
        .withArgs(ctrl);
      await expect(darkPool.connect(pauser).disableModule(ctrl))
        .to.be.revertedWithCustomError(darkPool, "UnknownModule")
        .withArgs(ctrl);
      await expect(darkPool.connect(registryRole).enableModule(ctrl))
        .to.be.revertedWithCustomError(darkPool, "UnknownModule")
        .withArgs(ctrl);
    });

    it("setModuleVerifier swaps the verifier the module is checked against", async function () {
      const ctrl = await controller.getAddress();
      const falseVerifier = await (
        await ethers.getContractFactory("FalseVerifier")
      ).deploy();
      const falseAddr = await falseVerifier.getAddress();
      await register(ctrl, falseAddr, 2, 4, 2);
      const pi = await vector(f);
      await expect(controller.settle("0x", pi)).to.be.revertedWithCustomError(
        darkPool,
        "InvalidProof",
      );

      await expect(
        darkPool
          .connect(registryRole)
          .setModuleVerifier(ctrl, ethers.ZeroAddress),
      ).to.be.revertedWithCustomError(darkPool, "ZeroAddress");
      await expect(
        darkPool.connect(registryRole).setModuleVerifier(ctrl, admin.address),
      ).to.be.revertedWithCustomError(darkPool, "VerifierHasNoCode");
      await expect(
        darkPool.connect(registryRole).setModuleVerifier(ctrl, stubAddr),
      )
        .to.emit(darkPool, "ModuleVerifierUpdated")
        .withArgs(ctrl, stubAddr);
      expect((await darkPool.settlementModule(ctrl)).verifier).to.equal(
        stubAddr,
      );
      await expect(controller.settle("0x", pi)).to.not.be.reverted;
    });
  });
});
