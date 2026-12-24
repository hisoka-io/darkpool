import { expect } from "chai";
import { ethers } from "hardhat";
import {
  loadFixture,
  setStorageAt,
  time,
} from "@nomicfoundation/hardhat-network-helpers";
import type { ActionBatcher, VerifierRegistry } from "../../typechain-types";
import {
  KEY_11G,
  KEY_5G,
  KEY_7G,
  b32,
  deployPairPool,
} from "../kage/pairFixtures";
import { keyProof, type JubjubKey } from "../helpers/complianceKey";
import {
  CIRCUIT,
  CIRCUIT_COMPLIANCE_KEY,
  COMPLIANCE_KEY_LENGTH,
  STATEMENT_LENGTH,
} from "../helpers/statement";
import { poolGuards } from "../helpers/poolGuards";
import { verifierKeyHash } from "../helpers/verifiers";
import realProofs from "../behaviors/fixtures/compliance_key_proofs.json";

// The verifier of the compliance_key statement sits in the pool's slot CIRCUIT_COMPLIANCE_KEY and is a registry entry
// like every circuit verifier: recorded at genesis, replaced by a registered and activated entry until the kernel
// freeze, and by nothing after it. Its live entry is never removed and never suspended.

const PROOF_SYSTEM = ethers.id("test proof system");
const POST_FREEZE_MIN_DELAY = 30 * 24 * 3600;
const STATUS_ACTIVE = 1n;
const STATUS_REMOVED = 2n;
const PINNED_PROOF = ethers.hexlify(
  ethers.toUtf8Bytes("pinned key proof".padEnd(64, ".")),
);
/** keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.verifiers")) - 1)) & ~0xff: VerifierStorage.verifiers. */
const VERIFIERS_LOCATION =
  0x204927e2223572a19571462c2dfb374afbbdb39e695632d6477721409dfb0b00n;
const KEY_SLOT = ethers.keccak256(
  ethers.AbiCoder.defaultAbiCoder().encode(
    ["uint256", "uint256"],
    [CIRCUIT_COMPLIANCE_KEY, VERIFIERS_LOCATION],
  ),
);

const keyWords = (key: JubjubKey): string[] => [b32(key[0]), b32(key[1])];

async function deployed(name: string, args: unknown[] = []): Promise<string> {
  const contract = await (
    await ethers.getContractFactory(name)
  ).deploy(...args);
  await contract.waitForDeployment();
  return contract.getAddress();
}

/** A key verifier that accepts PINNED_PROOF for `key` and nothing else. */
const pinnedTo = (key: JubjubKey): Promise<string> =>
  deployed("PinnedProofVerifier", [
    ethers.keccak256(PINNED_PROOF),
    ethers.keccak256(ethers.concat(keyWords(key))),
  ]);

const entryOf = (verifier: string, circuitId: number) => ({
  verifier,
  circuitId,
  statementVersion: 1,
  proofSystem: PROOF_SYSTEM,
  keyHash: ethers.id(`key ${circuitId} ${verifier}`),
  kindMask: 0,
});

/** A pool on accept-all circuit verifiers whose compliance key verifier takes the hash of [x, y] as the proof, bound
 *  to a registry that records all seven at genesis. The governor forwards calls with no delay of its own. */
async function deployFixture() {
  const [, , , , , guardian, council, outsider] = await ethers.getSigners();
  const governor = (await (
    await ethers.getContractFactory("ActionBatcher")
  ).deploy()) as unknown as ActionBatcher;
  const heldShut = await deployed("RevertingVerifier");
  const circuits: string[] = [];
  for (let c = 0; c < 6; c++) circuits.push(await deployed("StubVerifier"));
  const genesisKeyVerifier = await deployed("KeyHashVerifier");
  const registry = (await (
    await ethers.getContractFactory("VerifierRegistry")
  ).deploy(
    await governor.getAddress(),
    0,
    guardian.address,
    council.address,
    heldShut,
    [
      ...circuits.map(entryOf),
      entryOf(genesisKeyVerifier, CIRCUIT_COMPLIANCE_KEY),
    ],
  )) as unknown as VerifierRegistry;
  const pool = await deployPairPool({
    registry: await registry.getAddress(),
    hardPauser: council.address,
    circuitVerifiers: circuits,
    keyVerifier: genesisKeyVerifier,
  });
  await registry.bindPool(await pool.darkPool.getAddress());
  return {
    ...pool,
    governor,
    guardian,
    council,
    outsider,
    heldShut,
    registry,
    registryAddr: await registry.getAddress(),
    genesisKeyVerifier,
  };
}

type Fixture = Awaited<ReturnType<typeof deployFixture>>;

const govern = (f: Fixture, data: string) =>
  f.governor.run([f.registryAddr], [data]);

const registerCall = (
  f: Fixture,
  verifier: string,
  circuitId: number,
  proof: string,
  statement: readonly string[],
): string =>
  f.registry.interface.encodeFunctionData("register", [
    entryOf(verifier, circuitId),
    proof,
    [...statement],
  ]);

const activateCall = (f: Fixture, verifier: string): string =>
  f.registry.interface.encodeFunctionData("activate", [verifier]);

const removeCall = (f: Fixture, verifier: string): string =>
  f.registry.interface.encodeFunctionData("remove", [verifier]);

const rotate = (f: Fixture, key: JubjubKey, proof: string) =>
  f.darkPool.connect(f.upgrader).rotateComplianceKey(key[0], key[1], proof);

/** Registers and activates a verifier pinned to KEY_5G as the live key proof verifier. */
async function replaceWithPinned(f: Fixture): Promise<string> {
  const pinned = await pinnedTo(KEY_5G);
  await govern(
    f,
    registerCall(
      f,
      pinned,
      CIRCUIT_COMPLIANCE_KEY,
      PINNED_PROOF,
      keyWords(KEY_5G),
    ),
  );
  await govern(f, activateCall(f, pinned));
  return pinned;
}

async function freezeKernel(f: Fixture): Promise<void> {
  const [, , , kernelSunsetAt] = await poolGuards(f.darkPool).exitState();
  await time.increaseTo(kernelSunsetAt);
  await f.darkPool.connect(f.admin).freezeKernel();
}

describe("VerifierRegistry: the compliance key proof's slot", function () {
  describe("genesis", function () {
    it("initialize fills the slot, and the registry records its verifier live with the slot's two-word statement", async function () {
      const f = await loadFixture(deployFixture);
      await expect(f.darkPool.deploymentTransaction())
        .to.emit(f.darkPool, "VerifierUpdated")
        .withArgs(
          CIRCUIT_COMPLIANCE_KEY,
          ethers.ZeroAddress,
          f.genesisKeyVerifier,
        );
      expect(await f.darkPool.verifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        f.genesisKeyVerifier,
      );
      expect(await poolGuards(f.darkPool).complianceKeyVerifier()).to.equal(
        f.genesisKeyVerifier,
      );
      expect(await f.registry.liveVerifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        f.genesisKeyVerifier,
      );
      const entry = await f.registry.entry(f.genesisKeyVerifier);
      expect([entry.status, entry.circuitId, entry.kindMask]).to.deep.equal([
        STATUS_ACTIVE,
        BigInt(CIRCUIT_COMPLIANCE_KEY),
        0n,
      ]);
      expect(await f.registry.statementLength(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        BigInt(COMPLIANCE_KEY_LENGTH),
      );
      expect(await f.registry.isExitCircuit(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        false,
      );
      expect(
        await f.registry.verify(
          f.genesisKeyVerifier,
          keyWords(KEY_5G),
          keyProof(KEY_5G),
        ),
      ).to.equal(true);
    });

    it("a registry whose genesis leaves the slot out does not bind the pool", async function () {
      const f = await loadFixture(deployFixture);
      const circuits: string[] = [];
      for (let c = 0; c < 6; c++) circuits.push(await f.darkPool.verifier(c));
      const registry = (await (
        await ethers.getContractFactory("VerifierRegistry")
      ).deploy(
        await f.governor.getAddress(),
        0,
        f.guardian.address,
        f.council.address,
        f.heldShut,
        circuits.map(entryOf),
      )) as unknown as VerifierRegistry;
      const pool = await deployPairPool({
        registry: await registry.getAddress(),
        hardPauser: f.council.address,
        circuitVerifiers: circuits,
      });
      await expect(registry.bindPool(await pool.darkPool.getAddress()))
        .to.be.revertedWithCustomError(registry, "PoolSlotMismatch")
        .withArgs(
          CIRCUIT_COMPLIANCE_KEY,
          f.heldShut,
          await pool.keyVerifier.getAddress(),
        );
    });

    it("its address is on the registry's record: no second entry takes it, for its own slot or a circuit's", async function () {
      const f = await loadFixture(deployFixture);
      await expect(
        govern(
          f,
          registerCall(
            f,
            f.genesisKeyVerifier,
            CIRCUIT_COMPLIANCE_KEY,
            keyProof(KEY_5G),
            keyWords(KEY_5G),
          ),
        ),
      )
        .to.be.revertedWithCustomError(f.registry, "AlreadyRegistered")
        .withArgs(f.genesisKeyVerifier);
      await expect(
        govern(
          f,
          registerCall(
            f,
            f.genesisKeyVerifier,
            CIRCUIT.DEPOSIT,
            keyProof(KEY_5G),
            keyWords(KEY_5G),
          ),
        ),
      )
        .to.be.revertedWithCustomError(f.registry, "AlreadyRegistered")
        .withArgs(f.genesisKeyVerifier);
    });
  });

  describe("replacement", function () {
    it("registration takes the same proof test as a circuit verifier, on the two key words", async function () {
      const f = await loadFixture(deployFixture);
      const pinned = await pinnedTo(KEY_5G);
      await expect(
        govern(
          f,
          registerCall(f, pinned, CIRCUIT_COMPLIANCE_KEY, PINNED_PROOF, [
            ...keyWords(KEY_5G),
            b32(1n),
          ]),
        ),
      )
        .to.be.revertedWithCustomError(f.registry, "StatementLengthMismatch")
        .withArgs(CIRCUIT_COMPLIANCE_KEY, 3, COMPLIANCE_KEY_LENGTH);
      await expect(
        govern(
          f,
          registerCall(
            f,
            pinned,
            CIRCUIT_COMPLIANCE_KEY,
            PINNED_PROOF,
            keyWords(KEY_11G),
          ),
        ),
      )
        .to.be.revertedWithCustomError(f.registry, "PreflightRejectedValid")
        .withArgs(pinned);
      const acceptsAll = await deployed("StubVerifier");
      await expect(
        govern(
          f,
          registerCall(
            f,
            acceptsAll,
            CIRCUIT_COMPLIANCE_KEY,
            PINNED_PROOF,
            keyWords(KEY_5G),
          ),
        ),
      )
        .to.be.revertedWithCustomError(
          f.registry,
          "PreflightAcceptedTamperedStatement",
        )
        .withArgs(acceptsAll);
      const ignoresProof = await deployed("StatementOnlyVerifier", [
        ethers.keccak256(ethers.concat(keyWords(KEY_5G))),
      ]);
      await expect(
        govern(
          f,
          registerCall(
            f,
            ignoresProof,
            CIRCUIT_COMPLIANCE_KEY,
            PINNED_PROOF,
            keyWords(KEY_5G),
          ),
        ),
      )
        .to.be.revertedWithCustomError(
          f.registry,
          "PreflightAcceptedTamperedProof",
        )
        .withArgs(ignoresProof);
      for (const caller of [f.guardian, f.council, f.outsider, f.upgrader])
        await expect(
          f.registry
            .connect(caller)
            .register(
              entryOf(pinned, CIRCUIT_COMPLIANCE_KEY),
              PINNED_PROOF,
              keyWords(KEY_5G),
            ),
        ).to.be.revertedWithCustomError(f.registry, "NotGovernor");
      await expect(
        govern(
          f,
          registerCall(
            f,
            pinned,
            CIRCUIT_COMPLIANCE_KEY,
            PINNED_PROOF,
            keyWords(KEY_5G),
          ),
        ),
      )
        .to.emit(f.registry, "VerifierRegistered")
        .withArgs(
          pinned,
          CIRCUIT_COMPLIANCE_KEY,
          PROOF_SYSTEM,
          entryOf(pinned, CIRCUIT_COMPLIANCE_KEY).keyHash,
          1,
          0,
        );
    });

    it("a standby changes nothing until the governor activates it; then a rotation asks it and the old one stays a standby", async function () {
      const f = await loadFixture(deployFixture);
      const pinned = await pinnedTo(KEY_5G);
      await govern(
        f,
        registerCall(
          f,
          pinned,
          CIRCUIT_COMPLIANCE_KEY,
          PINNED_PROOF,
          keyWords(KEY_5G),
        ),
      );
      expect(await f.darkPool.verifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        f.genesisKeyVerifier,
      );
      await expect(
        rotate(f, KEY_5G, PINNED_PROOF),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidComplianceKeyProof");
      for (const caller of [f.guardian, f.council, f.outsider, f.upgrader])
        await expect(
          f.registry.connect(caller).activate(pinned),
        ).to.be.revertedWithCustomError(f.registry, "NotGovernor");

      await expect(govern(f, activateCall(f, pinned)))
        .to.emit(f.registry, "VerifierActivated")
        .withArgs(CIRCUIT_COMPLIANCE_KEY, pinned, f.genesisKeyVerifier)
        .and.to.emit(f.darkPool, "VerifierUpdated")
        .withArgs(CIRCUIT_COMPLIANCE_KEY, f.genesisKeyVerifier, pinned);
      expect(await poolGuards(f.darkPool).complianceKeyVerifier()).to.equal(
        pinned,
      );
      await expect(
        rotate(f, KEY_5G, keyProof(KEY_5G)),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidComplianceKeyProof");
      await expect(rotate(f, KEY_5G, PINNED_PROOF))
        .to.emit(f.darkPool, "ComplianceKeyRotated")
        .withArgs(1n, 2n, KEY_5G[0], KEY_5G[1]);
      expect((await f.registry.entry(f.genesisKeyVerifier)).status).to.equal(
        STATUS_ACTIVE,
      );

      await govern(f, activateCall(f, f.genesisKeyVerifier));
      await f.darkPool.connect(f.pauser).revokePreviousComplianceKey();
      await expect(rotate(f, KEY_11G, keyProof(KEY_11G)))
        .to.emit(f.darkPool, "ComplianceKeyRotated")
        .withArgs(2n, 3n, KEY_11G[0], KEY_11G[1]);
    });
  });

  describe("the generated verifier", function () {
    it("registers with a real proof of a key, and once live checks a real rotation", async function () {
      const f = await loadFixture(deployFixture);
      const generated = await deployed("ComplianceKeyVerifier");
      const key5 = realProofs.keys.key5;
      const key11 = realProofs.keys.key11;
      const entry = {
        ...entryOf(generated, CIRCUIT_COMPLIANCE_KEY),
        keyHash: verifierKeyHash("ComplianceKeyVerifier"),
      };
      const register = (proof: string, statement: readonly string[]) =>
        govern(
          f,
          f.registry.interface.encodeFunctionData("register", [
            entry,
            proof,
            [...statement],
          ]),
        );
      await expect(register(key5.proof, keyWords(KEY_11G)))
        .to.be.revertedWithCustomError(f.registry, "PreflightRejectedValid")
        .withArgs(generated);
      await register(key5.proof, keyWords(KEY_5G));
      expect((await f.registry.entry(generated)).keyHash).to.equal(
        entry.keyHash,
      );
      await govern(f, activateCall(f, generated));
      await expect(
        rotate(f, KEY_5G, keyProof(KEY_5G)),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidComplianceKeyProof");
      await expect(
        rotate(f, KEY_5G, key11.proof),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidComplianceKeyProof");
      await expect(rotate(f, KEY_5G, key5.proof))
        .to.emit(f.darkPool, "ComplianceKeyRotated")
        .withArgs(1n, 2n, KEY_5G[0], KEY_5G[1]);
    });
  });

  describe("no instant power reaches the slot", function () {
    it("the live entry is removed by nobody, before and after a replacement", async function () {
      const f = await loadFixture(deployFixture);
      await expect(f.registry.connect(f.guardian).remove(f.genesisKeyVerifier))
        .to.be.revertedWithCustomError(f.registry, "KeyProofVerifierProtected")
        .withArgs(f.genesisKeyVerifier);
      await expect(govern(f, removeCall(f, f.genesisKeyVerifier)))
        .to.be.revertedWithCustomError(f.registry, "KeyProofVerifierProtected")
        .withArgs(f.genesisKeyVerifier);
      for (const caller of [f.council, f.outsider, f.upgrader])
        await expect(
          f.registry.connect(caller).remove(f.genesisKeyVerifier),
        ).to.be.revertedWithCustomError(f.registry, "NotGuardianOrGovernor");

      const pinned = await replaceWithPinned(f);
      await expect(f.registry.connect(f.guardian).remove(pinned))
        .to.be.revertedWithCustomError(f.registry, "KeyProofVerifierProtected")
        .withArgs(pinned);
      await expect(govern(f, removeCall(f, pinned)))
        .to.be.revertedWithCustomError(f.registry, "KeyProofVerifierProtected")
        .withArgs(pinned);
      expect(await f.darkPool.verifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        pinned,
      );
      await expect(rotate(f, KEY_5G, PINNED_PROOF)).to.emit(
        f.darkPool,
        "ComplianceKeyRotated",
      );
    });

    it("a standby is removed by the governor alone, and never returns", async function () {
      const f = await loadFixture(deployFixture);
      await replaceWithPinned(f);
      const standby = f.genesisKeyVerifier;
      await expect(f.registry.connect(f.guardian).remove(standby))
        .to.be.revertedWithCustomError(f.registry, "NotGovernor")
        .withArgs(f.guardian.address);
      expect((await f.registry.entry(standby)).status).to.equal(STATUS_ACTIVE);
      await expect(govern(f, removeCall(f, standby)))
        .to.emit(f.registry, "VerifierRemoved")
        .withArgs(
          standby,
          CIRCUIT_COMPLIANCE_KEY,
          false,
          await f.governor.getAddress(),
        );
      expect((await f.registry.entry(standby)).status).to.equal(STATUS_REMOVED);
      await expect(govern(f, activateCall(f, standby)))
        .to.be.revertedWithCustomError(f.registry, "NotActive")
        .withArgs(standby);
      await expect(rotate(f, KEY_5G, PINNED_PROOF)).to.emit(
        f.darkPool,
        "ComplianceKeyRotated",
      );
    });

    it("the guardian still removes a circuit's standby, so only this slot is set apart", async function () {
      const f = await loadFixture(deployFixture);
      const statement = Array.from(
        { length: STATEMENT_LENGTH[CIRCUIT.DEPOSIT] },
        (_, i) => b32(BigInt(i + 1)),
      );
      const standby = await deployed("PinnedProofVerifier", [
        ethers.keccak256(PINNED_PROOF),
        ethers.keccak256(ethers.concat(statement)),
      ]);
      await govern(
        f,
        registerCall(f, standby, CIRCUIT.DEPOSIT, PINNED_PROOF, statement),
      );
      await expect(f.registry.connect(f.guardian).remove(standby))
        .to.emit(f.registry, "VerifierRemoved")
        .withArgs(standby, CIRCUIT.DEPOSIT, false, f.guardian.address);
    });

    it("the council cannot suspend it, and the pool takes no suspension of the slot from its registry", async function () {
      const f = await loadFixture(deployFixture);
      await expect(f.registry.connect(f.council).suspend(f.genesisKeyVerifier))
        .to.be.revertedWithCustomError(f.registry, "NotExitCircuit")
        .withArgs(CIRCUIT_COMPLIANCE_KEY);
      await expect(
        f.registry.connect(f.council).liftSuspension(CIRCUIT_COMPLIANCE_KEY),
      )
        .to.be.revertedWithCustomError(f.registry, "NotSuspended")
        .withArgs(CIRCUIT_COMPLIANCE_KEY);
      expect(await f.registry.suspendedUntil(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        0n,
      );

      const own = await deployPairPool();
      await expect(
        own.darkPool
          .connect(own.upgrader)
          .setVerifier(CIRCUIT_COMPLIANCE_KEY, ethers.ZeroAddress),
      )
        .to.be.revertedWithCustomError(own.darkPool, "NotExitCircuit")
        .withArgs(CIRCUIT_COMPLIANCE_KEY);
      expect(await own.darkPool.verifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        await own.keyVerifier.getAddress(),
      );
    });
  });

  describe("a slot that cannot answer refuses the rotation and nothing else", function () {
    it("fails closed on an empty slot, a verifier that answers false and one that reverts; the key stays", async function () {
      const f = await deployPairPool();
      const pool = await f.darkPool.getAddress();
      const asRegistry = f.darkPool.connect(f.upgrader);
      const attempt = () =>
        asRegistry.rotateComplianceKey(KEY_5G[0], KEY_5G[1], keyProof(KEY_5G));

      await asRegistry.setVerifier(
        CIRCUIT_COMPLIANCE_KEY,
        await deployed("FalseVerifier"),
      );
      await expect(attempt()).to.be.revertedWithCustomError(
        f.darkPool,
        "InvalidComplianceKeyProof",
      );
      const heldShut = await ethers.getContractAt(
        "RevertingVerifier",
        await deployed("RevertingVerifier"),
      );
      await asRegistry.setVerifier(
        CIRCUIT_COMPLIANCE_KEY,
        await heldShut.getAddress(),
      );
      await expect(attempt()).to.be.revertedWithCustomError(
        heldShut,
        "VerifierNotConfigured",
      );

      expect(BigInt(await ethers.provider.getStorage(pool, KEY_SLOT))).to.equal(
        BigInt(await heldShut.getAddress()),
      );
      await setStorageAt(pool, KEY_SLOT, 0n);
      expect(await f.darkPool.verifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        ethers.ZeroAddress,
      );
      await expect(attempt()).to.be.revertedWithCustomError(
        f.darkPool,
        "ComplianceKeyVerifierUnset",
      );
      expect(await f.darkPool.complianceKey()).to.deep.equal([
        KEY_7G[0],
        KEY_7G[1],
        1n,
      ]);
    });

    it("the slot takes a verifier only from the registry role, never a zero address or an address with no code", async function () {
      const f = await deployPairPool();
      const fresh = await deployed("KeyHashVerifier");
      for (const caller of [f.admin, f.pauser, f.hardPauser, f.user])
        await expect(
          f.darkPool.connect(caller).setVerifier(CIRCUIT_COMPLIANCE_KEY, fresh),
        ).to.be.revertedWithCustomError(
          f.darkPool,
          "AccessControlUnauthorizedAccount",
        );
      await expect(
        f.darkPool
          .connect(f.upgrader)
          .setVerifier(CIRCUIT_COMPLIANCE_KEY, f.user.address),
      ).to.be.revertedWithCustomError(f.darkPool, "VerifierHasNoCode");
    });
  });

  describe("after the kernel freeze", function () {
    it("neither an upgrade nor the registry replaces the verifier: its registration and activation are refused, announced or not, while a circuit verifier takes both on its notice", async function () {
      const f = await loadFixture(deployFixture);
      const standby = await pinnedTo(KEY_5G);
      await govern(
        f,
        registerCall(
          f,
          standby,
          CIRCUIT_COMPLIANCE_KEY,
          PINNED_PROOF,
          keyWords(KEY_5G),
        ),
      );
      await freezeKernel(f);
      const implementation = await (
        await ethers.getContractFactory("DarkPool", {
          libraries: {
            Poseidon2: f.libraries.Poseidon2,
            DarkPoolAdmin: f.libraries.DarkPoolAdmin,
            DarkPoolModules: f.libraries.DarkPoolModules,
            OutflowLedger: f.libraries.OutflowLedger,
          },
        })
      ).deploy();
      await expect(
        f.darkPool
          .connect(f.upgrader)
          .upgradeToAndCall(await implementation.getAddress(), "0x"),
      ).to.be.revertedWithCustomError(f.darkPool, "KernelUpgradesFrozen");

      const registerKey = registerCall(
        f,
        await pinnedTo(KEY_5G),
        CIRCUIT_COMPLIANCE_KEY,
        PINNED_PROOF,
        keyWords(KEY_5G),
      );
      const activateKey = activateCall(f, standby);
      const depositStatement = Array.from(
        { length: STATEMENT_LENGTH[CIRCUIT.DEPOSIT] },
        (_, i) => b32(BigInt(i + 1)),
      );
      const depositVerifier = await deployed("PinnedProofVerifier", [
        ethers.keccak256(PINNED_PROOF),
        ethers.keccak256(ethers.concat(depositStatement)),
      ]);
      const registerDeposit = registerCall(
        f,
        depositVerifier,
        CIRCUIT.DEPOSIT,
        PINNED_PROOF,
        depositStatement,
      );
      const activateDeposit = activateCall(f, depositVerifier);
      const announce = (data: string) =>
        govern(
          f,
          f.registry.interface.encodeFunctionData("announce", [
            ethers.keccak256(data),
          ]),
        );
      const keySlotRefuses = async () => {
        for (const data of [registerKey, activateKey])
          await expect(govern(f, data)).to.be.revertedWithCustomError(
            f.registry,
            "KeyProofSlotFrozen",
          );
      };
      const takesItsNotice = async (data: string) => {
        await expect(govern(f, data))
          .to.be.revertedWithCustomError(f.registry, "AdditionNotAnnounced")
          .withArgs(ethers.keccak256(data));
        await announce(data);
        const readyAt = (await time.latest()) + POST_FREEZE_MIN_DELAY;
        await time.increaseTo(readyAt - 2);
        await expect(govern(f, data))
          .to.be.revertedWithCustomError(f.registry, "AdditionNotReady")
          .withArgs(ethers.keccak256(data), readyAt);
        await time.increaseTo(readyAt);
        await govern(f, data);
      };

      await keySlotRefuses();
      await announce(registerKey);
      await announce(activateKey);
      await takesItsNotice(registerDeposit);
      await takesItsNotice(activateDeposit);
      expect(await f.darkPool.verifier(CIRCUIT.DEPOSIT)).to.equal(
        depositVerifier,
      );
      await keySlotRefuses();

      expect(await f.registry.liveVerifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        f.genesisKeyVerifier,
      );
      expect(await f.darkPool.verifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        f.genesisKeyVerifier,
      );
      await expect(
        rotate(f, KEY_5G, PINNED_PROOF),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidComplianceKeyProof");
      await expect(rotate(f, KEY_5G, keyProof(KEY_5G)))
        .to.emit(f.darkPool, "ComplianceKeyRotated")
        .withArgs(1n, 2n, KEY_5G[0], KEY_5G[1]);
    });

    it("a standby left from before the freeze is still removed by the governor alone", async function () {
      const f = await loadFixture(deployFixture);
      const pinned = await replaceWithPinned(f);
      await freezeKernel(f);
      const standby = f.genesisKeyVerifier;
      await expect(f.registry.connect(f.guardian).remove(standby))
        .to.be.revertedWithCustomError(f.registry, "NotGovernor")
        .withArgs(f.guardian.address);
      await govern(f, removeCall(f, standby));
      expect((await f.registry.entry(standby)).status).to.equal(STATUS_REMOVED);
      expect(await f.darkPool.verifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        pinned,
      );
    });

    it("the live entry stays out of reach of a removal and a suspension", async function () {
      const f = await loadFixture(deployFixture);
      await freezeKernel(f);
      await expect(
        f.registry.connect(f.guardian).remove(f.genesisKeyVerifier),
      ).to.be.revertedWithCustomError(f.registry, "KeyProofVerifierProtected");
      await expect(
        govern(f, removeCall(f, f.genesisKeyVerifier)),
      ).to.be.revertedWithCustomError(f.registry, "KeyProofVerifierProtected");
      await expect(
        f.registry.connect(f.council).suspend(f.genesisKeyVerifier),
      ).to.be.revertedWithCustomError(f.registry, "NotExitCircuit");
      await expect(rotate(f, KEY_5G, keyProof(KEY_5G)))
        .to.emit(f.darkPool, "ComplianceKeyRotated")
        .withArgs(1n, 2n, KEY_5G[0], KEY_5G[1]);
    });
  });
});
