import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import type { ContractTransactionReceipt, EventLog } from "ethers";
import type { DarkPool, DarkPoolV1 } from "../../typechain-types";
import { Poseidon, toFr } from "@hisoka/wallets";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import {
  BN254_FR,
  NO_BOUND,
  b32,
  deployController,
  deployStubbedPool,
} from "../helpers/settlementFixtures";

const CIRCUIT = {
  deposit: 0,
  withdraw: 1,
  transfer: 2,
  join: 3,
  split: 4,
  publicClaim: 5,
  withdrawMultisig: 6,
} as const;
const DRAIN_ONLY_BIT = 1n << 160n;

// Checked against the pool's inserted leaf and @hisoka/wallets Poseidon; the vendored Noir
// Poseidon2::hash([d, 2, 1], 3) gives the same value, which a tagged version's circuits must reproduce.
const VERSION_LEAF_DOMAIN =
  0x1673e8e3b77b8a841c8f2c3f57964903042a936a98c55cf038d59257e6f844b4n;
const VERSION2_LEAF_OF_1 =
  "0x0f59f80dc6206a9a11e3baa2bd7425a2ef3915ae3dba305fb539557148129f58";

const VERIFIERS_LOCATION =
  "0x204927e2223572a19571462c2dfb374afbbdb39e695632d6477721409dfb0b00";
const VERSIONS_LOCATION =
  "0xab3ee606f7215347465051a15a772413a855197c68afaa29b68d987ba6780e00";

let counter = 0x5000n;
const fresh = (n: number): string[] =>
  Array.from({ length: n }, () => b32(counter++));
const addr = (a: string): string => ethers.zeroPadValue(a, 32);
const coder = ethers.AbiCoder.defaultAbiCoder();
const versionKey = (version: bigint, key: string): string =>
  b32(
    BigInt(
      ethers.keccak256(coder.encode(["uint256", "bytes32"], [version, key])),
    ) |
      (1n << 255n),
  );
const mappingSlot = (keyType: string, key: unknown, base: string): string =>
  ethers.keccak256(coder.encode([keyType, "uint256"], [key, base]));

async function saltedStub(salt: bigint): Promise<string> {
  const stub = await (
    await ethers.getContractFactory("SaltedStubVerifier")
  ).deploy(salt);
  return stub.getAddress();
}

const UUPS = {
  kind: "uups" as const,
  unsafeAllow: ["external-library-linking" as const],
};

// A pool initialized by the pre-ledger implementation, holding a note's deposit and an open memo.
async function legacyPool() {
  const [admin, pauser, upgrader, user] = await ethers.getSigners();
  const poseidon = await (
    await ethers.getContractFactory("Poseidon2")
  ).deploy();
  const libraries = { Poseidon2: await poseidon.getAddress() };
  const stub = await (await ethers.getContractFactory("StubVerifier")).deploy();
  const stubAddr = await stub.getAddress();
  const legacy = (await upgrades.deployProxy(
    await ethers.getContractFactory("DarkPoolV1", { libraries }),
    [
      [
        ...Array<string>(6).fill(stubAddr),
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        0,
        admin.address,
        pauser.address,
        upgrader.address,
      ],
    ],
    { ...UUPS, initializer: "initialize" },
  )) as unknown as DarkPoolV1;
  const poolAddr = await legacy.getAddress();
  const token = await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("Seed", "SEED", 18);
  await token.mint(admin.address, 1000n);
  await token.approve(poolAddr, 125n);
  const asset = await token.getAddress();
  const pi = fresh(14);
  pi[0] = b32(COMPLIANCE_PK[0]);
  pi[1] = b32(COMPLIANCE_PK[1]);
  pi[5] = b32(100n);
  pi[6] = addr(asset);
  await legacy.deposit("0x", pi);
  await legacy.publicTransfer(
    COMPLIANCE_PK[0],
    COMPLIANCE_PK[1],
    asset,
    25n,
    0n,
    7n,
  );
  const factory = await ethers.getContractFactory("DarkPool", {
    libraries,
    signer: upgrader,
  });
  const salted = Array<string>(10).fill(await saltedStub(2n));
  return { upgrader, user, stubAddr, token, asset, poolAddr, factory, salted };
}

async function fixture() {
  const pool = await deployStubbedPool();
  const { darkPool, stub, token, upgrader } = pool;
  const stubAddr = await stub.getAddress();
  const v2StubAddr = await saltedStub(2n);
  await (
    await darkPool
      .connect(upgrader)
      .registerVersion(2, Array<string>(10).fill(v2StubAddr))
  ).wait();
  return {
    ...pool,
    stubAddr,
    v2StubAddr,
    poolAddr: await darkPool.getAddress(),
    asset: await token.getAddress(),
  };
}
type Fixture = Awaited<ReturnType<typeof fixture>>;
type PoolRef = Pick<Fixture, "darkPool" | "asset">;

function depositPi(f: PoolRef, value: bigint, leaf?: string): string[] {
  const pi = fresh(13);
  pi[0] = b32(COMPLIANCE_PK[0]);
  pi[1] = b32(COMPLIANCE_PK[1]);
  if (leaf !== undefined) pi[2] = leaf;
  pi[4] = b32(value);
  pi[5] = addr(f.asset);
  return pi;
}

async function withdrawPi(
  f: PoolRef,
  value: bigint,
  recipient: string,
  intent = 0n,
): Promise<string[]> {
  const pi = fresh(17);
  pi[0] = b32(value);
  pi[1] = addr(recipient);
  pi[2] = b32(intent);
  pi[3] = b32(COMPLIANCE_PK[0]);
  pi[4] = b32(COMPLIANCE_PK[1]);
  pi[6] = await f.darkPool.getCurrentRoot();
  pi[7] = addr(f.asset);
  return pi;
}

async function spendPi(f: Fixture, length: number): Promise<string[]> {
  const pi = fresh(length);
  pi[0] = b32(COMPLIANCE_PK[0]);
  pi[1] = b32(COMPLIANCE_PK[1]);
  pi[length === 14 ? 4 : 3] = await f.darkPool.getCurrentRoot();
  return pi;
}

async function claimPi(memoId: string): Promise<string[]> {
  const latest = await ethers.provider.getBlock("latest");
  if (latest === null) throw new Error("no latest block");
  const pi = fresh(13);
  pi[0] = memoId;
  pi[1] = b32(COMPLIANCE_PK[0]);
  pi[2] = b32(COMPLIANCE_PK[1]);
  pi[3] = b32(BigInt(latest.timestamp));
  return pi;
}

function eventArgs(rc: ContractTransactionReceipt | null, name: string) {
  const log = rc?.logs.find((l) => (l as EventLog).fragment?.name === name) as
    | EventLog
    | undefined;
  if (log === undefined) throw new Error(`no ${name} event`);
  return log.args;
}

async function post(f: Fixture, version: bigint, value: bigint, salt: bigint) {
  const tx =
    version === 1n
      ? f.darkPool.publicTransfer(
          COMPLIANCE_PK[0],
          COMPLIANCE_PK[1],
          f.asset,
          value,
          0n,
          salt,
        )
      : f.darkPool.publicTransferToVersion(
          version,
          COMPLIANCE_PK[0],
          COMPLIANCE_PK[1],
          f.asset,
          value,
          0n,
          salt,
        );
  return eventArgs(await (await tx).wait(), "NewPublicMemo").memoId as string;
}

async function rawMemoId(f: Fixture, value: bigint, salt: bigint) {
  const id = await Poseidon.hash(
    [value, BigInt(f.asset), 0n, COMPLIANCE_PK[0], COMPLIANCE_PK[1], salt].map(
      (x) => toFr(x),
    ),
  );
  return b32(id.toBigInt());
}

async function migrationPair(
  f: Fixture,
  toVersion: bigint,
  value: bigint,
  leaf: string,
) {
  const wpi = await withdrawPi(
    f,
    value,
    f.poolAddr,
    await f.darkPool.migrationIntent(toVersion, leaf),
  );
  return { wpi, dpi: depositPi(f, value, leaf) };
}

async function rawWord(f: Fixture, slot: string): Promise<bigint> {
  return BigInt(await ethers.provider.getStorage(f.poolAddr, slot));
}

describe("Per-version value ledger (turnstile)", function () {
  describe("ledger credits and debits", function () {
    it("a version-1 deposit credits version 1 only; a withdraw debits it", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.deposit("0x", depositPi(f, 70n));
      expect(await f.darkPool.poolValue(1, f.asset)).to.equal(70n);
      expect(await f.darkPool.poolValue(2, f.asset)).to.equal(0n);
      await f.darkPool.withdraw("0x", await withdrawPi(f, 30n, f.user.address));
      expect(await f.darkPool.poolValue(1, f.asset)).to.equal(40n);
      expect(await f.token.balanceOf(f.user.address)).to.equal(30n);
    });

    it("the ledger sits at the documented slot: poolValue[1][asset] at keccak(asset, keccak(1, base + 1))", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.deposit("0x", depositPi(f, 9n));
      const inner = mappingSlot(
        "uint256",
        1n,
        ethers.toBeHex(BigInt(VERSIONS_LOCATION) + 1n, 32),
      );
      expect(await rawWord(f, mappingSlot("address", f.asset, inner))).to.equal(
        9n,
      );
    });

    it("a withdraw above the version's balance reverts VersionInsolvent even when the pool holds the tokens", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.deposit("0x", depositPi(f, 50n));
      await f.darkPool.submit(2, CIRCUIT.deposit, "0x", depositPi(f, 500n));
      expect(await f.token.balanceOf(f.poolAddr)).to.equal(550n);
      await expect(
        f.darkPool.withdraw("0x", await withdrawPi(f, 51n, f.user.address)),
      )
        .to.be.revertedWithCustomError(f.darkPool, "VersionInsolvent")
        .withArgs(1, f.asset, 50n, 51n);
    });

    it("a broken version 2 (accept-all verifier) pays out at most what version 2 took in; version 1 value is untouchable", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.deposit("0x", depositPi(f, 1000n));
      await f.darkPool.submit(2, CIRCUIT.deposit, "0x", depositPi(f, 10n));
      await expect(
        f.darkPool.submit(
          2,
          CIRCUIT.withdraw,
          "0x",
          await withdrawPi(f, 11n, f.user.address),
        ),
      )
        .to.be.revertedWithCustomError(f.darkPool, "VersionInsolvent")
        .withArgs(2, f.asset, 10n, 11n);
      await f.darkPool.submit(
        2,
        CIRCUIT.withdraw,
        "0x",
        await withdrawPi(f, 10n, f.user.address),
      );
      expect(await f.darkPool.poolValue(2, f.asset)).to.equal(0n);
      expect(await f.darkPool.poolValue(1, f.asset)).to.equal(1000n);
      expect(await f.token.balanceOf(f.poolAddr)).to.equal(1000n);
    });

    it("a public memo credits its bound version at post; the claim is ledger-neutral; tokens equal the ledger sum", async function () {
      const f = await loadFixture(fixture);
      const memo1 = await post(f, 1n, 40n, 1n);
      const memo2 = await post(f, 2n, 25n, 2n);
      expect(memo2).to.equal(versionKey(2n, await rawMemoId(f, 25n, 2n)));
      expect(await f.darkPool.poolValue(1, f.asset)).to.equal(40n);
      expect(await f.darkPool.poolValue(2, f.asset)).to.equal(25n);
      await f.darkPool.publicClaim("0x", await claimPi(memo1));
      await f.darkPool.submit(
        2,
        CIRCUIT.publicClaim,
        "0x",
        await claimPi(await rawMemoId(f, 25n, 2n)),
      );
      expect(await f.darkPool.poolValue(1, f.asset)).to.equal(40n);
      expect(await f.darkPool.poolValue(2, f.asset)).to.equal(25n);
      expect(await f.token.balanceOf(f.poolAddr)).to.equal(65n);
    });
  });

  describe("public memos are bound to a version", function () {
    it("version 2 cannot claim a version-1 memo; version 1 claims it", async function () {
      const f = await loadFixture(fixture);
      const memo = await post(f, 1n, 5n, 7n);
      await expect(
        f.darkPool.submit(2, CIRCUIT.publicClaim, "0x", await claimPi(memo)),
      ).to.be.revertedWithCustomError(f.darkPool, "MemoInvalid");
      await f.darkPool.publicClaim("0x", await claimPi(memo));
      expect(await f.darkPool.isPublicMemoSpent(memo)).to.equal(true);
    });

    it("a version-2 memo is stored and announced under keccak(2, memoId); version 1 cannot claim it", async function () {
      const f = await loadFixture(fixture);
      const key = await post(f, 2n, 5n, 8n);
      const rawMemo = await rawMemoId(f, 5n, 8n);
      expect(key).to.equal(versionKey(2n, rawMemo));
      expect(await f.darkPool.isValidPublicMemo(rawMemo)).to.equal(false);
      await expect(
        f.darkPool.publicClaim("0x", await claimPi(key)),
      ).to.be.revertedWithCustomError(f.darkPool, "NonCanonicalField");
      await expect(
        f.darkPool.publicClaim("0x", await claimPi(rawMemo)),
      ).to.be.revertedWithCustomError(f.darkPool, "MemoInvalid");
      await f.darkPool.submit(
        2,
        CIRCUIT.publicClaim,
        "0x",
        await claimPi(rawMemo),
      );
      expect(await f.darkPool.isPublicMemoSpent(key)).to.equal(true);
      expect(await f.darkPool.isPublicMemoSpent(rawMemo)).to.equal(false);
    });

    it("refuses a memo bound to an unregistered or drain-only version", async function () {
      const f = await loadFixture(fixture);
      await expect(post(f, 3n, 5n, 9n))
        .to.be.revertedWithCustomError(f.darkPool, "VersionUnknown")
        .withArgs(3);
      await f.darkPool.connect(f.upgrader).retireVersion(2);
      await expect(post(f, 2n, 5n, 9n))
        .to.be.revertedWithCustomError(f.darkPool, "VersionDrainOnly")
        .withArgs(2);
    });
  });

  describe("versions share one tree and one nullifier set under their own domain", function () {
    it("version 1 inserts the commitment; version 2 inserts Poseidon2([domain, 2, commitment]) (golden pinned)", async function () {
      const f = await loadFixture(fixture);
      const one = b32(1n);
      const tsLeaf = await Poseidon.hash([
        toFr(VERSION_LEAF_DOMAIN),
        toFr(2n),
        toFr(1n),
      ]);
      expect(b32(tsLeaf.toBigInt())).to.equal(VERSION2_LEAF_OF_1);
      expect(
        BigInt(ethers.id("hisoka.darkpool.version-leaf")) % BN254_FR,
      ).to.equal(VERSION_LEAF_DOMAIN);
      const rc1 = await (
        await f.darkPool.deposit("0x", depositPi(f, 1n, one))
      ).wait();
      expect(eventArgs(rc1, "NewNote").commitment).to.equal(one);
      const rc2 = await (
        await f.darkPool.submit(2, CIRCUIT.deposit, "0x", depositPi(f, 1n, one))
      ).wait();
      expect(eventArgs(rc2, "NewNote").commitment).to.equal(VERSION2_LEAF_OF_1);
      expect(eventArgs(rc2, "LeafInserted").leaf).to.equal(VERSION2_LEAF_OF_1);
    });

    it("a version-2 spend of a version-1 nullifier value does not burn it: the keys differ and version 1 still spends", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.deposit("0x", depositPi(f, 5n));
      const pi2 = await spendPi(f, 24);
      const nf = pi2[2];
      const rc = await (
        await f.darkPool.submit(2, CIRCUIT.transfer, "0x", pi2)
      ).wait();
      expect(eventArgs(rc, "NullifierSpent").nullifierHash).to.equal(
        versionKey(2n, nf),
      );
      expect(await f.darkPool.isNullifierSpent(versionKey(2n, nf))).to.equal(
        true,
      );
      expect(await f.darkPool.isNullifierSpent(nf)).to.equal(false);
      const pi1 = await spendPi(f, 24);
      pi1[2] = nf;
      await f.darkPool.privateTransfer("0x", pi1);
      expect(await f.darkPool.isNullifierSpent(nf)).to.equal(true);
      await expect(
        f.darkPool.submit(2, CIRCUIT.transfer, "0x", pi2),
      ).to.be.revertedWithCustomError(f.darkPool, "NullifierAlreadySpent");
    });

    it("version 1 cannot reach a later version's key: every such key has bit 255 set, above the field", async function () {
      const f = await loadFixture(fixture);
      const pi2 = await spendPi(f, 24);
      await f.darkPool.submit(2, CIRCUIT.transfer, "0x", pi2);
      const key = versionKey(2n, pi2[2]);
      expect(BigInt(key) >= BN254_FR).to.equal(true);
      const pi1 = await spendPi(f, 24);
      pi1[2] = key;
      await expect(
        f.darkPool.privateTransfer("0x", pi1),
      ).to.be.revertedWithCustomError(f.darkPool, "NonCanonicalField");
    });
  });

  describe("drain-only flag in bit 160 of the verifier word", function () {
    it("retireVersion sets bit 160 of every word of the version; the view reports it", async function () {
      const f = await loadFixture(fixture);
      await expect(f.darkPool.connect(f.upgrader).retireVersion(1))
        .to.emit(f.darkPool, "VersionRetired")
        .withArgs(1);
      for (let id = 0; id < 10; id++) {
        const word = await rawWord(
          f,
          mappingSlot("uint256", id, VERIFIERS_LOCATION),
        );
        expect(word).to.equal(DRAIN_ONLY_BIT | BigInt(f.stubAddr));
        expect(await f.darkPool.versionVerifier(1, id)).to.deep.equal([
          f.stubAddr,
          true,
        ]);
      }
      expect(await f.darkPool.verifier(0)).to.equal(f.stubAddr);
    });

    it("a drain-only version refuses inflow and circulation, and keeps withdraws, migration out and bound claims open", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.submit(2, CIRCUIT.deposit, "0x", depositPi(f, 100n));
      await post(f, 2n, 5n, 11n);
      const memo = await rawMemoId(f, 5n, 11n);
      await f.darkPool.connect(f.upgrader).retireVersion(2);
      const refused: [number, string[]][] = [
        [CIRCUIT.deposit, depositPi(f, 1n)],
        [CIRCUIT.transfer, await spendPi(f, 24)],
        [CIRCUIT.join, await spendPi(f, 14)],
        [CIRCUIT.split, await spendPi(f, 22)],
      ];
      for (const [id, pi] of refused) {
        await expect(f.darkPool.submit(2, id, "0x", pi))
          .to.be.revertedWithCustomError(f.darkPool, "VersionDrainOnly")
          .withArgs(2);
      }
      const into = await migrationPair(f, 2n, 1n, b32(counter++));
      await f.darkPool.deposit("0x", depositPi(f, 1n));
      await expect(
        f.darkPool.migratePaired(
          1,
          CIRCUIT.withdraw,
          "0x",
          into.wpi,
          2,
          "0x",
          into.dpi,
        ),
      )
        .to.be.revertedWithCustomError(f.darkPool, "VersionDrainOnly")
        .withArgs(2);

      await f.darkPool.submit(
        2,
        CIRCUIT.withdraw,
        "0x",
        await withdrawPi(f, 40n, f.user.address),
      );
      await f.darkPool.submit(
        2,
        CIRCUIT.withdrawMultisig,
        "0x",
        await withdrawPi(f, 10n, f.user.address),
      );
      await f.darkPool.submit(
        2,
        CIRCUIT.publicClaim,
        "0x",
        await claimPi(memo),
      );
      const out = await migrationPair(f, 1n, 50n, b32(counter++));
      await f.darkPool.migratePaired(
        2,
        CIRCUIT.withdraw,
        "0x",
        out.wpi,
        1,
        "0x",
        out.dpi,
      );
      expect(await f.darkPool.poolValue(2, f.asset)).to.equal(5n);
    });

    it("a drain-only version 1 closes its named entrypoints and settlement modules but not its withdraw", async function () {
      const f = await loadFixture(fixture);
      const controller = await deployController(f.darkPool);
      await f.darkPool
        .connect(f.upgrader)
        .registerSettlementModule(
          await controller.getAddress(),
          f.stubAddr,
          2,
          4,
          0,
          NO_BOUND,
          NO_BOUND,
        );
      await f.darkPool.deposit("0x", depositPi(f, 8n));
      await f.darkPool.connect(f.upgrader).retireVersion(1);
      await expect(f.darkPool.deposit("0x", depositPi(f, 1n)))
        .to.be.revertedWithCustomError(f.darkPool, "VersionDrainOnly")
        .withArgs(1);
      await expect(post(f, 1n, 1n, 12n))
        .to.be.revertedWithCustomError(f.darkPool, "VersionDrainOnly")
        .withArgs(1);
      await expect(controller.settle("0x", fresh(42)))
        .to.be.revertedWithCustomError(f.darkPool, "VersionDrainOnly")
        .withArgs(1);
      await f.darkPool.withdraw("0x", await withdrawPi(f, 8n, f.user.address));
      expect(await f.darkPool.poolValue(1, f.asset)).to.equal(0n);
    });

    it("setVerifier on a drain-only version 1 keeps the flag", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.connect(f.upgrader).retireVersion(1);
      const next = await (
        await ethers.getContractFactory("StubVerifier")
      ).deploy();
      await f.darkPool
        .connect(f.upgrader)
        .setVerifier(CIRCUIT.deposit, await next.getAddress());
      expect(
        await f.darkPool.versionVerifier(1, CIRCUIT.deposit),
      ).to.deep.equal([await next.getAddress(), true]);
    });

    it("retire is governance-only, one-way and refuses unknown versions", async function () {
      const f = await loadFixture(fixture);
      await expect(f.darkPool.connect(f.user).retireVersion(2)).to.be.reverted;
      await f.darkPool.connect(f.upgrader).retireVersion(2);
      await expect(f.darkPool.connect(f.upgrader).retireVersion(2))
        .to.be.revertedWithCustomError(f.darkPool, "VersionAlreadyRetired")
        .withArgs(2);
      await expect(f.darkPool.connect(f.upgrader).retireVersion(9))
        .to.be.revertedWithCustomError(f.darkPool, "VersionUnknown")
        .withArgs(9);
    });
  });

  describe("version registration and the 2^32 cap", function () {
    it("registerVersion refuses versions 0 and 1, a second registration, a missing verifier and a non-upgrader", async function () {
      const f = await loadFixture(fixture);
      const stubs = Array<string>(10).fill(await saltedStub(3n));
      const gov = f.darkPool.connect(f.upgrader);
      for (const v of [0n, 1n]) {
        await expect(gov.registerVersion(v, stubs))
          .to.be.revertedWithCustomError(f.darkPool, "VersionReserved")
          .withArgs(v);
      }
      await expect(gov.registerVersion(2, stubs))
        .to.be.revertedWithCustomError(f.darkPool, "VersionAlreadyRegistered")
        .withArgs(2);
      const holed = [...stubs];
      holed[9] = ethers.ZeroAddress;
      await expect(gov.registerVersion(3, holed)).to.be.revertedWithCustomError(
        f.darkPool,
        "ZeroAddress",
      );
      await expect(f.darkPool.connect(f.user).registerVersion(3, stubs)).to.be
        .reverted;
      await expect(gov.registerVersion(3, stubs))
        .to.emit(f.darkPool, "VersionRegistered")
        .withArgs(3, stubs);
      expect(await f.darkPool.versionVerifier(3, 9)).to.deep.equal([
        stubs[9],
        false,
      ]);
    });

    it("a verifier whose code another version uses is refused, by registerVersion and by setVerifier", async function () {
      const f = await loadFixture(fixture);
      const gov = f.darkPool.connect(f.upgrader);
      const own = Array<string>(10).fill(await saltedStub(3n));
      const v1Twin = await (
        await ethers.getContractFactory("StubVerifier")
      ).deploy();
      const v1Code = [...own];
      v1Code[4] = await v1Twin.getAddress();
      await expect(gov.registerVersion(3, v1Code))
        .to.be.revertedWithCustomError(f.darkPool, "VerifierInUse")
        .withArgs(v1Code[4], 1);
      const v2Twin = await saltedStub(2n);
      const v2Code = [...own];
      v2Code[0] = v2Twin;
      await expect(gov.registerVersion(3, v2Code))
        .to.be.revertedWithCustomError(f.darkPool, "VerifierInUse")
        .withArgs(v2Twin, 2);
      await expect(gov.setVerifier(CIRCUIT.withdraw, v2Twin))
        .to.be.revertedWithCustomError(f.darkPool, "VerifierInUse")
        .withArgs(v2Twin, 2);
      await gov.registerVersion(3, own);
      await gov.setVerifier(CIRCUIT.withdraw, await v1Twin.getAddress());
    });

    it("an unregistered version reverts VersionUnknown; an unknown circuit id reverts UnknownCircuitId", async function () {
      const f = await loadFixture(fixture);
      await expect(
        f.darkPool.submit(7, CIRCUIT.deposit, "0x", depositPi(f, 1n)),
      )
        .to.be.revertedWithCustomError(f.darkPool, "VersionUnknown")
        .withArgs(7);
      await expect(
        f.darkPool.submit(2, 10, "0x", depositPi(f, 1n)),
      ).to.be.revertedWithCustomError(f.darkPool, "UnknownCircuitId");
    });

    it("a version at or above 2^32 never reaches the pool: the ABI decoder refuses it", async function () {
      const f = await loadFixture(fixture);
      const iface = f.darkPool.interface;
      const ok = iface.encodeFunctionData("submit", [
        2n,
        CIRCUIT.deposit,
        "0x",
        depositPi(f, 1n),
      ]);
      const versionWord = 10;
      const wrapped =
        ok.slice(0, versionWord) +
        b32((1n << 32n) + 2n).slice(2) +
        ok.slice(versionWord + 64);
      await expect(
        f.user.sendTransaction({ to: f.poolAddr, data: wrapped }),
      ).to.be.revertedWithoutReason();
      const stubs = Array<string>(10).fill(await saltedStub(5n));
      const reg = iface.encodeFunctionData("registerVersion", [5n, stubs]);
      await expect(
        f.upgrader.sendTransaction({
          to: f.poolAddr,
          data:
            reg.slice(0, versionWord) +
            b32((1n << 32n) + 5n).slice(2) +
            reg.slice(versionWord + 64),
        }),
      ).to.be.revertedWithoutReason();
      await f.admin.sendTransaction({ to: f.poolAddr, data: ok });
      expect(await f.darkPool.poolValue(2, f.asset)).to.equal(1n);
    });
  });

  describe("paired migration", function () {
    it("moves value between ledgers with no token transfer, and pins the destination leaf", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.deposit("0x", depositPi(f, 100n));
      const leaf = b32(counter++);
      const { wpi, dpi } = await migrationPair(f, 2n, 60n, leaf);
      const before = await f.token.balanceOf(f.poolAddr);
      const rc = await (
        await f.darkPool.migratePaired(
          1,
          CIRCUIT.withdraw,
          "0x",
          wpi,
          2,
          "0x",
          dpi,
        )
      ).wait();
      expect(await f.token.balanceOf(f.poolAddr)).to.equal(before);
      expect(await f.darkPool.poolValue(1, f.asset)).to.equal(40n);
      expect(await f.darkPool.poolValue(2, f.asset)).to.equal(60n);
      const migrated = eventArgs(rc, "Migrated");
      expect([
        migrated.fromVersion,
        migrated.toVersion,
        migrated.asset,
        migrated.value,
      ]).to.deep.equal([1n, 2n, f.asset, 60n]);
      expect(await f.darkPool.isNullifierSpent(wpi[5])).to.equal(true);
      const notes = rc!.logs
        .filter((l) => (l as EventLog).fragment?.name === "NewNote")
        .map((l) => (l as EventLog).args.commitment as string);
      const destLeaf = await Poseidon.hash([
        toFr(VERSION_LEAF_DOMAIN),
        toFr(2n),
        toFr(BigInt(leaf)),
      ]);
      expect(notes).to.deep.equal([wpi[8], b32(destLeaf.toBigInt())]);
      await expect(
        f.darkPool.migratePaired(1, CIRCUIT.withdraw, "0x", wpi, 2, "0x", dpi),
      ).to.be.revertedWithCustomError(f.darkPool, "NullifierAlreadySpent");
    });

    it("refuses a mismatched, unbound or same-version pair", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.deposit("0x", depositPi(f, 100n));
      const leaf = b32(counter++);
      const good = await migrationPair(f, 2n, 10n, leaf);
      const call = (wpi: string[], dpi: string[], from = 1, to = 2, id = 1) =>
        f.darkPool.migratePaired(from, id, "0x", wpi, to, "0x", dpi);

      const value = [...good.dpi];
      value[4] = b32(11n);
      await expect(call(good.wpi, value)).to.be.revertedWithCustomError(
        f.darkPool,
        "MigrationMismatch",
      );
      const asset = [...good.dpi];
      asset[5] = addr(f.user.address);
      await expect(call(good.wpi, asset)).to.be.revertedWithCustomError(
        f.darkPool,
        "MigrationMismatch",
      );
      const otherLeaf = [...good.dpi];
      otherLeaf[2] = b32(counter++);
      await expect(call(good.wpi, otherLeaf)).to.be.revertedWithCustomError(
        f.darkPool,
        "MigrationNotBound",
      );
      const paysUser = [...good.wpi];
      paysUser[1] = addr(f.user.address);
      await expect(call(paysUser, good.dpi)).to.be.revertedWithCustomError(
        f.darkPool,
        "MigrationNotBound",
      );
      const toV3 = await migrationPair(f, 3n, 10n, leaf);
      await expect(call(toV3.wpi, good.dpi)).to.be.revertedWithCustomError(
        f.darkPool,
        "MigrationNotBound",
      );
      await expect(
        call(good.wpi, good.dpi, 2, 2),
      ).to.be.revertedWithCustomError(f.darkPool, "MigrationSameVersion");
      await expect(
        call(good.wpi, good.dpi, 1, 2, CIRCUIT.transfer),
      ).to.be.revertedWithCustomError(f.darkPool, "UnknownCircuitId");
      const zero = await migrationPair(f, 2n, 0n, leaf);
      await expect(call(zero.wpi, zero.dpi)).to.be.revertedWithCustomError(
        f.darkPool,
        "ValueZero",
      );
      const big = await migrationPair(f, 2n, 101n, leaf);
      await expect(call(big.wpi, big.dpi))
        .to.be.revertedWithCustomError(f.darkPool, "VersionInsolvent")
        .withArgs(1, f.asset, 100n, 101n);
      await call(good.wpi, good.dpi);
    });

    it("refuses a withdraw half under an unknown root and a stale compliance key on either half", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.deposit("0x", depositPi(f, 100n));
      const good = await migrationPair(f, 2n, 10n, b32(counter++));
      const call = (wpi: string[], dpi: string[]) =>
        f.darkPool.migratePaired(1, CIRCUIT.withdraw, "0x", wpi, 2, "0x", dpi);
      const unknownRoot = [...good.wpi];
      unknownRoot[6] = b32(counter++);
      await expect(call(unknownRoot, good.dpi)).to.be.revertedWithCustomError(
        f.darkPool,
        "InvalidRoot",
      );
      const stale = [b32(COMPLIANCE_PK[0] + 1n), b32(COMPLIANCE_PK[1])];
      const staleWithdraw = [...good.wpi];
      [staleWithdraw[3], staleWithdraw[4]] = stale;
      await expect(call(staleWithdraw, good.dpi))
        .to.be.revertedWithCustomError(f.darkPool, "ComplianceKeyStale")
        .withArgs(1, COMPLIANCE_PK[0], COMPLIANCE_PK[1]);
      const staleDeposit = [...good.dpi];
      [staleDeposit[0], staleDeposit[1]] = stale;
      await expect(call(good.wpi, staleDeposit))
        .to.be.revertedWithCustomError(f.darkPool, "ComplianceKeyStale")
        .withArgs(1, COMPLIANCE_PK[0], COMPLIANCE_PK[1]);
      await call(good.wpi, good.dpi);
      expect(await f.darkPool.poolValue(2, f.asset)).to.equal(10n);
    });

    it("the plain withdraw refuses a proof that pays the pool (a migration's source half)", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.deposit("0x", depositPi(f, 100n));
      const { wpi } = await migrationPair(f, 2n, 10n, b32(counter++));
      await expect(
        f.darkPool.withdraw("0x", wpi),
      ).to.be.revertedWithCustomError(f.darkPool, "WithdrawToPool");
      await expect(
        f.darkPool.submit(2, CIRCUIT.withdraw, "0x", wpi),
      ).to.be.revertedWithCustomError(f.darkPool, "WithdrawToPool");
    });
  });

  describe("in-place upgrade from a pool without the ledger", function () {
    it("an upgrade that calls seedVersionLedger gives version 1 everything the pool holds, so every exit stays open", async function () {
      const g = await loadFixture(legacyPool);
      const pool = (await upgrades.upgradeProxy(g.poolAddr, g.factory, {
        ...UUPS,
        call: { fn: "seedVersionLedger", args: [[g.asset]] },
      })) as unknown as DarkPool;
      expect(await pool.poolValue(1, g.asset)).to.equal(125n);
      const f = { darkPool: pool, asset: g.asset };
      await pool.withdraw("0x", await withdrawPi(f, 125n, g.user.address));
      expect(await g.token.balanceOf(g.user.address)).to.equal(125n);
      expect(await pool.poolValue(1, g.asset)).to.equal(0n);
      const v1Code = [...g.salted];
      v1Code[1] = g.stubAddr;
      await expect(pool.connect(g.upgrader).registerVersion(2, v1Code))
        .to.be.revertedWithCustomError(pool, "VerifierInUse")
        .withArgs(g.stubAddr, 1);
      await pool.connect(g.upgrader).registerVersion(2, g.salted);
      await expect(
        pool.connect(g.upgrader).seedVersionLedger([g.asset]),
      ).to.be.revertedWithCustomError(pool, "LedgerSeeded");
    });

    it("an asset missed by the upgrade's seed can be seeded later, until the first version registers", async function () {
      const g = await loadFixture(legacyPool);
      const pool = (await upgrades.upgradeProxy(g.poolAddr, g.factory, {
        ...UUPS,
        call: { fn: "seedVersionLedger", args: [[]] },
      })) as unknown as DarkPool;
      expect(await pool.poolValue(1, g.asset)).to.equal(0n);
      await pool.connect(g.upgrader).seedVersionLedger([g.asset]);
      expect(await pool.poolValue(1, g.asset)).to.equal(125n);
      await pool.connect(g.upgrader).registerVersion(2, g.salted);
      await expect(
        pool.connect(g.upgrader).seedVersionLedger([g.asset]),
      ).to.be.revertedWithCustomError(pool, "LedgerSeeded");
    });

    it("without the seed, version-1 exits revert VersionInsolvent and no version registers; a later seed opens both", async function () {
      const g = await loadFixture(legacyPool);
      const pool = (await upgrades.upgradeProxy(
        g.poolAddr,
        g.factory,
        UUPS,
      )) as unknown as DarkPool;
      const f = { darkPool: pool, asset: g.asset };
      const pi = await withdrawPi(f, 30n, g.user.address);
      await expect(pool.withdraw("0x", pi))
        .to.be.revertedWithCustomError(pool, "VersionInsolvent")
        .withArgs(1, g.asset, 0n, 30n);
      await expect(
        pool.connect(g.upgrader).registerVersion(2, g.salted),
      ).to.be.revertedWithCustomError(pool, "LedgerUnseeded");
      await expect(pool.connect(g.user).seedVersionLedger([g.asset])).to.be
        .reverted;
      await pool.connect(g.upgrader).seedVersionLedger([g.asset]);
      await pool.withdraw("0x", pi);
      expect(await pool.poolValue(1, g.asset)).to.equal(95n);
      await pool.connect(g.upgrader).registerVersion(2, g.salted);
    });

    it("a fresh pool is live from initialize: seedVersionLedger refuses", async function () {
      const f = await loadFixture(fixture);
      await expect(
        f.darkPool.connect(f.upgrader).seedVersionLedger([f.asset]),
      ).to.be.revertedWithCustomError(f.darkPool, "LedgerSeeded");
    });

    it("a drain-only version 1 stays drain-only across an implementation swap", async function () {
      const f = await loadFixture(fixture);
      await f.darkPool.connect(f.upgrader).retireVersion(1);
      const poseidon = await (
        await ethers.getContractFactory("Poseidon2")
      ).deploy();
      const pool = (await upgrades.upgradeProxy(
        f.poolAddr,
        await ethers.getContractFactory("DarkPool", {
          libraries: { Poseidon2: await poseidon.getAddress() },
          signer: f.upgrader,
        }),
        { ...UUPS, redeployImplementation: "always" },
      )) as unknown as DarkPool;
      for (let id = 0; id < 10; id++) {
        expect(await pool.versionVerifier(1, id)).to.deep.equal([
          f.stubAddr,
          true,
        ]);
      }
      await expect(pool.deposit("0x", depositPi(f, 1n)))
        .to.be.revertedWithCustomError(pool, "VersionDrainOnly")
        .withArgs(1);
    });
  });
});
