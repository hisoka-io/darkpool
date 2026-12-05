import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { Grumpkin } from "@aztec/foundation/crypto";
import { Fq, Fr, Point } from "@aztec/foundation/fields";
import {
  combine,
  partialDecrypt,
  verifyTranscript,
  type Partial,
} from "@hisoka/wallets/threshold";
import { sharedTestCeremony } from "../helpers/complianceCeremony";

const BN254_FR = Fr.MODULUS;
const GRUMPKIN_ORDER = Fq.MODULUS;
const DAY = 24n * 60n * 60n;
const ORDER_HASH = ethers.id("court order 2026-001, sealed");
const SALT = ethers.id("disclosure salt");
const NOTE_TUPLE =
  "tuple(uint256 leafIndex, uint256 keyVersion, tuple(uint256 memberId, uint256 dX, uint256 dY, uint256 aX, " +
  "uint256 aY, uint256 bX, uint256 bY, uint256 z)[] partials)[]";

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

const curve = new Grumpkin();

async function mul(
  s: bigint,
  p: { x: bigint; y: bigint },
): Promise<{ x: bigint; y: bigint }> {
  const r = await curve.mul(
    new Point(new Fr(p.x), new Fr(p.y), false),
    new Fq(s),
  );
  return { x: r.x.toBigInt(), y: r.y.toBigInt() };
}

async function ephemeral(eph: bigint): Promise<{ x: bigint; y: bigint }> {
  return mul(eph, {
    x: Grumpkin.generator.x.toBigInt(),
    y: Grumpkin.generator.y.toBigInt(),
  });
}

function toTuple(p: Partial): PartialTuple {
  return {
    memberId: p.id,
    dX: p.proof.D.x,
    dY: p.proof.D.y,
    aX: p.proof.A.x,
    aY: p.proof.A.y,
    bX: p.proof.B.x,
    bY: p.proof.B.y,
    z: p.proof.z,
  };
}

function fromTuple(t: PartialTuple): Partial {
  return {
    id: t.memberId,
    proof: {
      D: { x: t.dX, y: t.dY },
      A: { x: t.aX, y: t.aY },
      B: { x: t.bX, y: t.bY },
      z: t.z,
    },
  };
}

async function disclosureFixture() {
  const log = await (await ethers.getContractFactory("DisclosureLog")).deploy();
  const { run } = await sharedTestCeremony();
  const ceremony = await verifyTranscript(run.transcript);
  const byId = new Map(run.shares.map((s) => [s.id, s.share]));
  const notes = [
    { eph: 111n, leafIndex: 7n },
    { eph: 222n, leafIndex: 19n },
  ];
  const disclosed: NoteTuple[] = [];
  const ephPubs: { x: bigint; y: bigint }[] = [];
  for (const note of notes) {
    const ephPub = await ephemeral(note.eph);
    ephPubs.push(ephPub);
    const partials = await Promise.all(
      [1n, 3n, 4n].map((id) => partialDecrypt(id, byId.get(id) ?? 0n, ephPub)),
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
  return { log, ceremony, notes, ephPubs, disclosed, commitment };
}

describe("DisclosureLog: sealed commitments, revealed DLEQ partials on Grumpkin", function () {
  this.timeout(120_000);

  it("commits to keccak(domain, order hash, notes, salt), matching an off-chain encoding", async function () {
    const { log, disclosed, commitment } = await loadFixture(disclosureFixture);
    const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
      ["bytes32", "bytes32", NOTE_TUPLE, "bytes32"],
      [ethers.id("hisoka.disclosure"), ORDER_HASH, disclosed, SALT],
    );
    expect(commitment).to.equal(ethers.keccak256(encoded));
    expect(await log.COMMITMENT_DOMAIN()).to.equal(
      ethers.id("hisoka.disclosure"),
    );
  });

  it("logs only the commitment while sealed, and refuses a reveal before the seal ends", async function () {
    const { log, disclosed, commitment } = await loadFixture(disclosureFixture);
    const [committer] = await ethers.getSigners();
    const sealedUntil = BigInt(await time.latest()) + 30n * DAY;
    await expect(log.commit(commitment, sealedUntil))
      .to.emit(log, "DisclosureCommitted")
      .withArgs(0n, commitment, sealedUntil, committer.address);
    expect((await log.entry(0n)).revealed).to.equal(false);
    await expect(log.reveal(0n, ORDER_HASH, disclosed, SALT))
      .to.be.revertedWithCustomError(log, "StillSealed")
      .withArgs(0n, sealedUntil);
  });

  it("after the seal, anyone recovers each disclosed note's content key from the published partials", async function () {
    const { log, ceremony, notes, ephPubs, disclosed, commitment } =
      await loadFixture(disclosureFixture);
    const sealedUntil = BigInt(await time.latest()) + DAY;
    await log.commit(commitment, sealedUntil);
    await time.increaseTo(sealedUntil);
    const receipt = await (
      await log.reveal(0n, ORDER_HASH, disclosed, SALT)
    ).wait();
    const parsed = receipt?.logs
      .map((l) => log.interface.parseLog(l))
      .find((p) => p?.name === "DisclosureRevealed");
    expect(parsed?.args.orderHash).to.equal(ORDER_HASH);
    const published = parsed?.args.notes as unknown as NoteTuple[];
    expect(published.length).to.equal(2);
    for (const [k, note] of notes.entries()) {
      expect(published[k].leafIndex).to.equal(note.leafIndex);
      const { point } = await combine(
        ephPubs[k],
        published[k].partials.map(fromTuple),
        ceremony.verificationKeys,
        ceremony.threshold,
      );
      // The encryptor's side: CEK = (eph * C).x.
      expect(point.x).to.equal((await mul(note.eph, ceremony.complianceKey)).x);
    }
    expect((await log.entry(0n)).revealed).to.equal(true);
    await expect(
      log.reveal(0n, ORDER_HASH, disclosed, SALT),
    ).to.be.revertedWithCustomError(log, "AlreadyRevealed");
  });

  it("refuses a preimage that does not match and an unknown id; a forged partial fails its proof off chain", async function () {
    const { log, ceremony, ephPubs, disclosed, commitment } =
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

    const forged = disclosed[0].partials.map(fromTuple);
    forged[1] = {
      ...forged[1],
      proof: { ...forged[1].proof, D: await mul(5n, ephPubs[0]) },
    };
    let message = "";
    try {
      await combine(
        ephPubs[0],
        forged,
        ceremony.verificationKeys,
        ceremony.threshold,
      );
    } catch (e) {
      message = e instanceof Error ? e.message : String(e);
    }
    expect(message).to.contain("2 valid partials, need 3");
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
    const first = disclosed[0];
    const cases: [NoteTuple[], string][] = [
      [[], "NoNotes"],
      [[{ ...first, partials: [] }], "NoPartials"],
      [
        [{ ...first, partials: [first.partials[1], first.partials[0]] }],
        "MemberIdsNotIncreasing",
      ],
      [
        [{ ...first, partials: [{ ...first.partials[0], dY: BN254_FR }] }],
        "NonCanonicalCoordinate",
      ],
      [
        [
          {
            ...first,
            partials: [{ ...first.partials[0], z: GRUMPKIN_ORDER }],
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
