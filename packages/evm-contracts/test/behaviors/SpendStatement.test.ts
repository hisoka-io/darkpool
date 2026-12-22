import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { NoteLibHarness } from "../../typechain-types";
import { keyGate } from "../helpers/complianceKey";
import { deployStubbedPool, StubbedPool } from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  CircuitId,
  FR,
  KEYSTORE_WINDOW,
  OPEN_CONTEXT,
  ROOT_INDEX,
  STATEMENT_LENGTH,
  SpendWords,
  assetId,
  b32,
  boundParamsHash,
  currentSpendWords,
  depositStatement,
  feeActionParams,
  freshWord,
  spendStatement,
} from "../helpers/statement";
import { poolGuards } from "../helpers/poolGuards";

type Spend = Exclude<CircuitId, 0>;
const SPENDS: Spend[] = [
  CIRCUIT.WITHDRAW,
  CIRCUIT.TRANSFER,
  CIRCUIT.JOIN,
  CIRCUIT.SPLIT,
];
const HOOK_ROOT_OVERLAP = 6 * 60 * 60;
const DEPOSIT_VALUE = 1_000n;

interface Fixture extends StubbedPool {
  harness: NoteLibHarness;
  asset: bigint;
}

async function deployFixture(): Promise<Fixture> {
  const f = await deployStubbedPool();
  const harness = (await (
    await ethers.getContractFactory("NoteLibHarness")
  ).deploy()) as unknown as NoteLibHarness;
  const token = await f.token.getAddress();
  const pi = await depositStatement(f.darkPool, token, DEPOSIT_VALUE);
  await f.darkPool.deposit("0x", pi, OPEN_CONTEXT);
  await f.darkPool.checkpoint();
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return { ...f, harness, asset: assetId(token, chainId) };
}

/** Sends `pi` to `circuitId`'s entrypoint. */
function submit(
  f: Fixture,
  circuitId: CircuitId,
  pi: string[],
  ctx = OPEN_CONTEXT,
  intent: string = ethers.ZeroHash,
) {
  const pool = f.darkPool;
  switch (circuitId) {
    case CIRCUIT.DEPOSIT:
      return pool.deposit("0x", pi, ctx);
    case CIRCUIT.WITHDRAW:
      return pool.withdraw("0x", pi, ctx, intent);
    case CIRCUIT.TRANSFER:
      return pool.privateTransfer("0x", pi, ctx);
    case CIRCUIT.JOIN:
      return pool.join("0x", pi, ctx);
    case CIRCUIT.SPLIT:
      return pool.split("0x", pi, ctx);
  }
}

async function statementFor(
  f: Fixture,
  circuitId: Spend,
  edit: (w: SpendWords) => void = () => undefined,
): Promise<string[]> {
  const w = await currentSpendWords(f.darkPool, f.keystore);
  edit(w);
  return spendStatement(circuitId, w, {
    recipient: f.user.address,
    value: 1n,
    asset: f.asset,
    intent: ethers.ZeroHash,
  });
}

describe("Spend statements: bound parameters", function () {
  for (const c of SPENDS) {
    it(`accepts a statement bound to this chain, pool and circuit ${c}, and emits its sender record`, async function () {
      const f = await loadFixture(deployFixture);
      const ctx = { ...OPEN_CONTEXT, record: [11n, 22n] as [bigint, bigint] };
      const pi = await statementFor(f, c, (w) => (w.ctx = ctx));
      await expect(submit(f, c, pi, ctx))
        .to.emit(f.darkPool, "SenderRecord")
        .withArgs(11n, 22n);
    });
  }

  it("accepts a deposit bound to this pool and refuses it at another", async function () {
    const f = await loadFixture(deployFixture);
    const token = await f.token.getAddress();
    const pi = await depositStatement(f.darkPool, token, 5n);
    await expect(f.darkPool.deposit("0x", pi, OPEN_CONTEXT)).to.emit(
      f.darkPool,
      "SenderRecord",
    );

    const other = await deployStubbedPool();
    await f.token.approve(await other.darkPool.getAddress(), 5n);
    const replay = await depositStatement(f.darkPool, token, 5n);
    await expect(
      other.darkPool.deposit("0x", replay, OPEN_CONTEXT),
    ).to.be.revertedWithCustomError(other.darkPool, "BoundParamsMismatch");
  });

  for (const c of SPENDS) {
    it(`refuses circuit ${c} bound to another chain id`, async function () {
      const f = await loadFixture(deployFixture);
      const pi = await statementFor(f, c, (w) => (w.chainId += 1n));
      await expect(submit(f, c, pi)).to.be.revertedWithCustomError(
        f.darkPool,
        "BoundParamsMismatch",
      );
    });

    it(`refuses circuit ${c} bound to another pool`, async function () {
      const f = await loadFixture(deployFixture);
      const pi = await statementFor(f, c, (w) => (w.pool = f.admin.address));
      await expect(submit(f, c, pi)).to.be.revertedWithCustomError(
        f.darkPool,
        "BoundParamsMismatch",
      );
    });

    it(`refuses circuit ${c} with a sender record it did not bind`, async function () {
      const f = await loadFixture(deployFixture);
      const pi = await statementFor(f, c);
      const swapped = { ...OPEN_CONTEXT, record: [0n, 1n] as [bigint, bigint] };
      await expect(submit(f, c, pi, swapped)).to.be.revertedWithCustomError(
        f.darkPool,
        "BoundParamsMismatch",
      );
    });

    it(`holds circuit ${c} to its submitter lock`, async function () {
      const f = await loadFixture(deployFixture);
      const ctx = { ...OPEN_CONTEXT, submitter: f.user.address };
      const pi = await statementFor(f, c, (w) => (w.ctx = ctx));
      await expect(submit(f, c, pi, ctx))
        .to.be.revertedWithCustomError(f.harness, "SubmitterMismatch")
        .withArgs(f.user.address, f.admin.address);
      const pool = f.darkPool.connect(f.user);
      await expect(submit({ ...f, darkPool: pool }, c, pi, ctx)).to.emit(
        f.darkPool,
        "SenderRecord",
      );
    });

    it(`refuses circuit ${c} past its expiry`, async function () {
      const f = await loadFixture(deployFixture);
      const expiry = BigInt(await time.latest()) + 60n;
      const ctx = { ...OPEN_CONTEXT, expiry };
      const pi = await statementFor(f, c, (w) => (w.ctx = ctx));
      await time.increaseTo(expiry + 1n);
      await expect(submit(f, c, pi, ctx)).to.be.revertedWithCustomError(
        f.harness,
        "BoundParamsExpired",
      );
    });
  }

  it("refuses a statement bound to any other entrypoint's circuit id, at every entrypoint", async function () {
    const f = await loadFixture(deployFixture);
    const all: CircuitId[] = [CIRCUIT.DEPOSIT, ...SPENDS];
    for (const at of all) {
      for (const madeFor of all) {
        if (madeFor === at) continue;
        let pi: string[];
        if (at === CIRCUIT.DEPOSIT) {
          pi = await depositStatement(
            f.darkPool,
            await f.token.getAddress(),
            1n,
          );
        } else {
          pi = await statementFor(f, at);
        }
        const w = await currentSpendWords(f.darkPool, f.keystore);
        pi[0] = b32(
          boundParamsHash({
            chainId: w.chainId,
            pool: w.pool,
            circuitId: madeFor,
            ctx: OPEN_CONTEXT,
          }),
        );
        expect(pi.length).to.equal(STATEMENT_LENGTH[at]);
        await expect(
          submit(f, at, pi),
          `made for ${madeFor}, submitted at ${at}`,
        ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
      }
    }
  });

  it("refuses a relayer fee proof at the plain withdraw entrypoint", async function () {
    const f = await loadFixture(deployFixture);
    const intent = ethers.id("fee intent");
    const pi = await statementFor(
      f,
      CIRCUIT.WITHDRAW,
      (w) => (w.actionParams = feeActionParams(f.user.address, intent)),
    );
    await expect(
      submit(f, CIRCUIT.WITHDRAW, pi, OPEN_CONTEXT, intent),
    ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
  });

  it("refuses a withdraw whose intent hash differs from the one its proof bound", async function () {
    const f = await loadFixture(deployFixture);
    const pi = await statementFor(f, CIRCUIT.WITHDRAW);
    await expect(
      submit(f, CIRCUIT.WITHDRAW, pi, OPEN_CONTEXT, ethers.id("other intent")),
    ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
  });
});

describe("Spend statements: time word and keystore root", function () {
  for (const c of SPENDS) {
    it(`hands the keystore the low 64 bits of circuit ${c}'s time word`, async function () {
      const f = await loadFixture(deployFixture);
      const w = await currentSpendWords(f.darkPool, f.keystore);
      expect(w.timeWord >> 64n, "root_time is the root's stamp").to.not.equal(
        0n,
      );
      const pi = await statementFor(f, c);
      await expect(submit(f, c, pi)).to.emit(f.darkPool, "SenderRecord");
    });

    it(`refuses circuit ${c} whose root_time is not its root's stamp`, async function () {
      const f = await loadFixture(deployFixture);
      const pi = await statementFor(f, c, (w) => (w.timeWord += 1n << 64n));
      await expect(submit(f, c, pi))
        .to.be.revertedWithCustomError(f.darkPool, "RootTimeMismatch")
        .withArgs(pi[ROOT_INDEX[c]], BigInt(pi[1]));
    });

    it(`refuses circuit ${c} whose time word has bits at or above 2^128`, async function () {
      const f = await loadFixture(deployFixture);
      const pi = await statementFor(f, c, (w) => (w.timeWord += 1n << 128n));
      await expect(submit(f, c, pi)).to.be.revertedWithCustomError(
        f.darkPool,
        "RootTimeMismatch",
      );
    });

    it(`refuses circuit ${c} against a root the pool never saved`, async function () {
      const f = await loadFixture(deployFixture);
      const pi = await statementFor(f, c, (w) => (w.root = b32(freshWord())));
      await expect(submit(f, c, pi)).to.be.revertedWithCustomError(
        f.darkPool,
        "InvalidRoot",
      );
    });

    it(`refuses circuit ${c} under a keystore root the keystore never wrote`, async function () {
      const f = await loadFixture(deployFixture);
      const forged = b32(freshWord());
      const pi = await statementFor(f, c, (w) => (w.ksRoot = forged));
      await expect(submit(f, c, pi))
        .to.be.revertedWithCustomError(f.keystore, "KeystoreRootNotRecent")
        .withArgs(forged);
    });

    it(`refuses circuit ${c} whose proof time is older than the keystore window`, async function () {
      const f = await loadFixture(deployFixture);
      const pi = await statementFor(
        f,
        c,
        (w) => (w.timeWord -= KEYSTORE_WINDOW + 60n),
      );
      await expect(submit(f, c, pi)).to.be.revertedWithCustomError(
        f.keystore,
        "ProofTimeOutOfRange",
      );
    });
  }

  it("accepts a superseded keystore root for the window and refuses it after", async function () {
    const f = await loadFixture(deployFixture);
    const old = await f.keystore.currentRoot();
    const pi = await statementFor(f, CIRCUIT.TRANSFER);
    const next = b32(freshWord());
    await f.keystore.register("0x", [
      b32(1n),
      old,
      next,
      b32(2n),
      b32(3n),
      b32(4n),
    ]);
    expect(await f.keystore.currentRoot()).to.equal(next);
    await expect(submit(f, CIRCUIT.TRANSFER, pi)).to.emit(
      f.darkPool,
      "SenderRecord",
    );

    // A proof dated just after the supersession, inside the keystore's time window, once the root itself has aged
    // out: only the root's age refuses it.
    const supersededAt = await f.keystore.supersededAt(old);
    await time.increaseTo(supersededAt + KEYSTORE_WINDOW);
    const late = await statementFor(f, CIRCUIT.SPLIT, (w) => {
      w.ksRoot = old;
      w.timeWord = ((w.timeWord >> 64n) << 64n) | (supersededAt + 1n);
    });
    await expect(submit(f, CIRCUIT.SPLIT, late))
      .to.be.revertedWithCustomError(f.keystore, "KeystoreRootNotRecent")
      .withArgs(old);
  });
});

describe("Spend statements: hook root", function () {
  async function setHook(f: Fixture, root: bigint) {
    return f.darkPool.connect(f.upgrader).setHookRoot(root);
  }

  it("starts at zero and refuses any other hook root", async function () {
    const f = await loadFixture(deployFixture);
    const [, hook, previous, expiresAt] = await f.darkPool.spendContext();
    expect([hook, previous, expiresAt]).to.deep.equal([0n, 0n, 0n]);
    for (const c of SPENDS) {
      const pi = await statementFor(f, c, (w) => (w.hookRoot = 7n));
      await expect(submit(f, c, pi))
        .to.be.revertedWithCustomError(f.darkPool, "HookRootStale")
        .withArgs(0n);
    }
  });

  it("accepts the previous hook root for the overlap after a change, then refuses it", async function () {
    const f = await loadFixture(deployFixture);
    const tx = await setHook(f, 9n);
    const at = BigInt(await time.latest());
    await expect(tx)
      .to.emit(f.darkPool, "HookRootChanged")
      .withArgs(0n, 9n, at + BigInt(HOOK_ROOT_OVERLAP));

    for (const c of SPENDS) {
      await expect(submit(f, c, await statementFor(f, c))).to.emit(
        f.darkPool,
        "SenderRecord",
      );
      const current = await statementFor(f, c, (w) => (w.hookRoot = 9n));
      await expect(submit(f, c, current)).to.emit(f.darkPool, "SenderRecord");
    }

    await time.increaseTo(at + BigInt(HOOK_ROOT_OVERLAP));
    const stale = await statementFor(f, CIRCUIT.JOIN, (w) => (w.hookRoot = 0n));
    await expect(submit(f, CIRCUIT.JOIN, stale))
      .to.be.revertedWithCustomError(f.darkPool, "HookRootStale")
      .withArgs(9n);
  });

  it("refuses a change while an overlap runs, the same root, and a non-canonical root", async function () {
    const f = await loadFixture(deployFixture);
    await setHook(f, 9n);
    const expiresAt = (await f.darkPool.spendContext())[3];
    await expect(setHook(f, 10n))
      .to.be.revertedWithCustomError(f.darkPool, "HookRootOverlapActive")
      .withArgs(expiresAt);
    await time.increaseTo(expiresAt);
    await expect(setHook(f, 9n)).to.be.revertedWithCustomError(
      f.darkPool,
      "HookRootUnchanged",
    );
    await expect(setHook(f, FR)).to.be.revertedWithCustomError(
      f.darkPool,
      "NonCanonicalField",
    );
    await expect(setHook(f, 10n)).to.emit(f.darkPool, "HookRootChanged");
  });

  it("is set only through the timelocked upgrader role, never by the pauser, the hard pauser or the admin", async function () {
    const f = await loadFixture(deployFixture);
    const role = await f.darkPool.UPGRADER_ROLE();
    for (const s of [f.pauser, f.hardPauser, f.admin, f.user]) {
      await expect(f.darkPool.connect(s).setHookRoot(5n))
        .to.be.revertedWithCustomError(
          f.darkPool,
          "AccessControlUnauthorizedAccount",
        )
        .withArgs(s.address, role);
    }
  });

  it("stays settable under a hard pause and after the kernel freeze", async function () {
    const f = await loadFixture(deployFixture);
    await f.darkPool.connect(f.hardPauser).hardPause();
    await expect(setHook(f, 5n)).to.emit(f.darkPool, "HookRootChanged");

    const [, , , sunset] = await poolGuards(f.darkPool).exitState();
    await time.increaseTo(sunset);
    await f.darkPool.connect(f.admin).freezeKernel();
    expect((await poolGuards(f.darkPool).exitState())[4]).to.equal(true);
    await time.increase(HOOK_ROOT_OVERLAP);
    await expect(setHook(f, 6n)).to.emit(f.darkPool, "HookRootChanged");
  });
});

describe("Spend statements: initialization", function () {
  it("refuses a keystore that is zero or has no code", async function () {
    const { upgrades } = await import("hardhat");
    const { deployDarkPoolLibraries } =
      await import("../../scripts/darkpool-libraries");
    const { COMPLIANCE_PK } = await import("../helpers/fixtures");
    const [admin, pauser, upgrader, , hardPauser] = await ethers.getSigners();
    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    const stub = await (
      await (await ethers.getContractFactory("StubVerifier")).deploy()
    ).getAddress();
    const Factory = await ethers.getContractFactory("DarkPool", {
      libraries: await deployDarkPoolLibraries(await pos.getAddress()),
    });
    for (const [keystore, error] of [
      [ethers.ZeroAddress, "ZeroAddress"],
      [admin.address, "KeystoreHasNoCode"],
    ] as const) {
      await expect(
        upgrades.deployProxy(
          Factory,
          [
            [
              ...Array<string>(6).fill(stub),
              keystore,
              COMPLIANCE_PK[0],
              COMPLIANCE_PK[1],
              0,
              admin.address,
              pauser.address,
              upgrader.address,
              upgrader.address,
              hardPauser.address,
              ...(await keyGate(COMPLIANCE_PK)),
            ],
          ],
          {
            kind: "uups",
            initializer: "initialize",
            unsafeAllow: ["external-library-linking"],
          },
        ),
      ).to.be.revertedWithCustomError(Factory, error);
    }
  });

  it("records the keystore it was initialized with", async function () {
    const f = await loadFixture(deployFixture);
    expect((await f.darkPool.spendContext())[0]).to.equal(
      await f.keystore.getAddress(),
    );
  });
});
