import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  Base8,
  mulPointEscalar,
  subOrder,
  type Point,
} from "@zk-kit/baby-jubjub";
import { Fr, deriveCek } from "@hisoka/wallets";
import {
  combine,
  partialDecrypt,
  verifyTranscript,
  type Partial,
} from "@hisoka/wallets/threshold";
import { sharedTestCeremony } from "../helpers/complianceCeremony";

const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const DAY = 24n * 60n * 60n;
const ORDER_HASH = ethers.id("court order 2026-001, sealed");
const SALT = ethers.id("disclosure salt");

interface PartialTuple {
  memberId: bigint;
  dX: bigint;
  dY: bigint;
  aX: bigint;
  aY: bigint;
  bX: bigint;
  bY: bigint;
  z: bigint;
}
interface NoteTuple {
  leafIndex: bigint;
  keyVersion: bigint;
  partials: PartialTuple[];
}

function toTuple(p: Partial): PartialTuple {
  return {
    memberId: p.id,
    dX: p.proof.D[0],
    dY: p.proof.D[1],
    aX: p.proof.A[0],
    aY: p.proof.A[1],
    bX: p.proof.B[0],
    bY: p.proof.B[1],
    z: p.proof.z,
  };
}

function fromTuple(t: PartialTuple): Partial {
  return {
    id: t.memberId,
    proof: { D: [t.dX, t.dY], A: [t.aX, t.aY], B: [t.bX, t.bY], z: t.z },
  };
}

async function disclosureFixture() {
  const log = await (await ethers.getContractFactory("DisclosureLog")).deploy();
  const { run } = await sharedTestCeremony();
  const ceremony = await verifyTranscript(run.transcript);
  const byId = new Map(run.shares.map((s) => [s.id, s.share]));
  const notes: { eph: bigint; ephPub: Point<bigint>; leafIndex: bigint }[] = [
    { eph: 111n, ephPub: mulPointEscalar(Base8, 111n), leafIndex: 7n },
    { eph: 222n, ephPub: mulPointEscalar(Base8, 222n), leafIndex: 19n },
  ];
  const disclosed: NoteTuple[] = [];
  for (const note of notes) {
    const partials = await Promise.all(
      [1n, 3n, 4n].map((id) => partialDecrypt(id, byId.get(id)!, note.ephPub)),
    );
    disclosed.push({
      leafIndex: note.leafIndex,
      keyVersion: 1n,
      partials: partials.map(toTuple),
    });
  }
  const commitment = await log.disclosureCommitment(
    ORDER_HASH,
    disclosed,
    SALT,
  );
  return { log, ceremony, notes, disclosed, commitment };
}

describe("DisclosureLog: sealed commitments, revealed partial decryptions", function () {
  this.timeout(120000);

  it("commits to keccak(domain, order hash, notes, salt), matching an off-chain encoding", async function () {
    const { log, disclosed, commitment } = await loadFixture(disclosureFixture);
    const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
      [
        "bytes32",
        "bytes32",
        "tuple(uint256 leafIndex, uint256 keyVersion, tuple(uint256 memberId, uint256 dX, uint256 dY, uint256 aX, uint256 aY, uint256 bX, uint256 bY, uint256 z)[] partials)[]",
        "bytes32",
      ],
      [ethers.id("hisoka.disclosure.v1"), ORDER_HASH, disclosed, SALT],
    );
    expect(commitment).to.equal(ethers.keccak256(encoded));
    expect(await log.COMMITMENT_DOMAIN()).to.equal(
      ethers.id("hisoka.disclosure.v1"),
    );
  });

  it("logs only the commitment while sealed, and refuses a reveal before the seal ends", async function () {
    const { log, disclosed, commitment } = await loadFixture(disclosureFixture);
    const [committer] = await ethers.getSigners();
    const sealedUntil = BigInt(await time.latest()) + 30n * DAY;
    await expect(log.commit(commitment, sealedUntil))
      .to.emit(log, "DisclosureCommitted")
      .withArgs(0n, commitment, sealedUntil, committer.address);
    const e = await log.entry(0n);
    expect(e.commitment).to.equal(commitment);
    expect(e.revealed).to.equal(false);
    await expect(log.reveal(0n, ORDER_HASH, disclosed, SALT))
      .to.be.revertedWithCustomError(log, "StillSealed")
      .withArgs(0n, sealedUntil);
  });

  it("after the seal, a reveal publishes partials from which anyone recovers each note's content key", async function () {
    const { log, ceremony, notes, disclosed, commitment } =
      await loadFixture(disclosureFixture);
    const sealedUntil = BigInt(await time.latest()) + DAY;
    await log.commit(commitment, sealedUntil);
    await time.increaseTo(sealedUntil);
    const receipt = await (
      await log.reveal(0n, ORDER_HASH, disclosed, SALT)
    ).wait();
    const parsed = receipt!.logs
      .map((l) => log.interface.parseLog(l))
      .find((p) => p?.name === "DisclosureRevealed");
    expect(parsed?.args.orderHash).to.equal(ORDER_HASH);
    const published = parsed!.args.notes as unknown as NoteTuple[];
    expect(published.length).to.equal(2);
    for (const [k, note] of notes.entries()) {
      expect(published[k].leafIndex).to.equal(note.leafIndex);
      const S = await combine(
        note.ephPub,
        published[k].partials.map(fromTuple),
        ceremony.verificationKeys,
        ceremony.threshold,
      );
      const cek = deriveCek(new Fr(note.eph), [
        ceremony.complianceKey[0],
        ceremony.complianceKey[1],
      ]);
      expect(S[0]).to.equal(cek.toBigInt());
    }
    expect((await log.entry(0n)).revealed).to.equal(true);
    await expect(
      log.reveal(0n, ORDER_HASH, disclosed, SALT),
    ).to.be.revertedWithCustomError(log, "AlreadyRevealed");
  });

  it("refuses a preimage that does not match, an unknown id and a forged partial set off chain", async function () {
    const { log, ceremony, notes, disclosed, commitment } =
      await loadFixture(disclosureFixture);
    const sealedUntil = BigInt(await time.latest()) + DAY;
    await log.commit(commitment, sealedUntil);
    await time.increaseTo(sealedUntil);
    await expect(log.reveal(0n, ORDER_HASH, disclosed, ethers.id("other")))
      .to.be.revertedWithCustomError(log, "CommitmentMismatch")
      .withArgs(0n);
    await expect(log.reveal(0n, ethers.id("other order"), disclosed, SALT))
      .to.be.revertedWithCustomError(log, "CommitmentMismatch")
      .withArgs(0n);
    await expect(log.reveal(5n, ORDER_HASH, disclosed, SALT))
      .to.be.revertedWithCustomError(log, "UnknownDisclosure")
      .withArgs(5n);

    // A partial that is not c_i * eph_pub fails its Chaum-Pedersen check, so a quorum cannot be faked.
    const forged = disclosed[0].partials.map(fromTuple);
    forged[1] = {
      ...forged[1],
      proof: { ...forged[1].proof, D: mulPointEscalar(Base8, 5n) },
    };
    let message = "";
    try {
      await combine(
        notes[0].ephPub,
        forged,
        ceremony.verificationKeys,
        ceremony.threshold,
      );
    } catch (e) {
      message = e instanceof Error ? e.message : String(e);
    }
    expect(message).to.contain("2 valid partials, need >= 3");
  });

  it("bounds the seal and refuses an empty commitment", async function () {
    const { log, commitment } = await loadFixture(disclosureFixture);
    const max = await log.MAX_SEAL();
    expect(max).to.equal(730n * DAY);
    const at = async () => {
      const ts = BigInt(await time.latest()) + 100n;
      await time.setNextBlockTimestamp(ts);
      return ts;
    };
    let ts = await at();
    await expect(
      log.commit(ethers.ZeroHash, ts + DAY),
    ).to.be.revertedWithCustomError(log, "ZeroCommitment");
    ts = await at();
    await expect(log.commit(commitment, ts + max + 1n))
      .to.be.revertedWithCustomError(log, "SealTooLong")
      .withArgs(ts + max + 1n, ts + max);
    ts = await at();
    await expect(log.commit(commitment, ts - 1n))
      .to.be.revertedWithCustomError(log, "SealInPast")
      .withArgs(ts - 1n);
    ts = await at();
    await expect(log.commit(commitment, ts + max)).to.emit(
      log,
      "DisclosureCommitted",
    );
  });

  it("refuses a reveal with no notes, no partials, repeated members or out-of-range values", async function () {
    const { log, disclosed } = await loadFixture(disclosureFixture);
    const cases: [NoteTuple[], string][] = [
      [[], "NoNotes"],
      [[{ ...disclosed[0], partials: [] }], "NoPartials"],
      [
        [
          {
            ...disclosed[0],
            partials: [disclosed[0].partials[1], disclosed[0].partials[0]],
          },
        ],
        "MemberIdsNotIncreasing",
      ],
      [
        [
          {
            ...disclosed[0],
            partials: [{ ...disclosed[0].partials[0], dY: BN254_FR }],
          },
        ],
        "NonCanonicalCoordinate",
      ],
      [
        [
          {
            ...disclosed[0],
            partials: [{ ...disclosed[0].partials[0], z: subOrder }],
          },
        ],
        "NonCanonicalCoordinate",
      ],
    ];
    for (const [k, [notes, error]] of cases.entries()) {
      const c = await log.disclosureCommitment(ORDER_HASH, notes, SALT);
      const sealedUntil = BigInt(await time.latest()) + DAY;
      await log.commit(c, sealedUntil);
      await time.increaseTo(sealedUntil);
      await expect(
        log.reveal(BigInt(k), ORDER_HASH, notes, SALT),
        error,
      ).to.be.revertedWithCustomError(log, error);
    }
  });
});
