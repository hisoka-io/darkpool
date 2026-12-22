import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import type { Signer } from "ethers";
import type {
  DarkPool,
  IDarkPoolPairSettlement,
  PairControllerHarness,
} from "../../typechain-types";
import {
  FR,
  KEY_11G,
  KEY_5G,
  KEYSTORE_WINDOW,
  NO_BOUND,
  OPEN_CONTEXT,
  PAIR_LAYOUT,
  SIDE,
  SIDE_WORDS,
  b32,
  boundHash,
  deployPairController,
  deployPairPool,
  depositWords,
  freshWord,
  pairWords,
  proofOf,
  proven,
  sideWords,
  spendWords,
  type SidePair,
} from "./pairFixtures";
import { loadCircuitTable } from "../../scripts/circuit-table";
import { writeVerifierSlot } from "../helpers/fixtures";
import { CIRCUIT } from "../helpers/statement";

// DarkPool.settlePair on a verifier whose proof of a statement is the hash of its words: every statement proven as
// it stands verifies, and none changed after proving does. So each refusal below is the pool's own rule on two valid
// side proofs, never a rejected proof, unless the test says so. The module here is a bare forwarder; KageSettlement's
// own checks are in KageSettlement.test.ts.

const abi = ethers.AbiCoder.defaultAbiCoder();

async function deployFixture() {
  const pool = await deployPairPool();
  const controller = await deployPairController(pool.darkPool);
  const verifier = await pool.hashVerifier.getAddress();
  await pool.darkPool
    .connect(pool.upgrader)
    .registerSettlementModule(
      await controller.getAddress(),
      verifier,
      ...PAIR_LAYOUT,
      NO_BOUND,
      NO_BOUND,
    );
  return { ...pool, controller, verifier };
}

type Fixture = Awaited<ReturnType<typeof deployFixture>>;

const settle = (
  f: { controller: PairControllerHarness; user: Signer },
  a: SidePair,
  b: SidePair,
) => f.controller.connect(f.user).settlePair(a, b);

async function goodPair(
  f: Fixture,
  edit?: (a: string[], b: string[]) => void,
): Promise<[SidePair, SidePair]> {
  return pairWords(await spendWords(f), undefined, edit);
}

/** A one-proof module controller registered with `layout` on `verifier`. */
async function registerOneProof(
  f: Fixture,
  verifier: string,
  layout: readonly [number, number, number] = [1, 1, 0],
) {
  const controller = await deployPairController(f.darkPool);
  const tx = f.darkPool
    .connect(f.upgrader)
    .registerSettlementModule(
      await controller.getAddress(),
      verifier,
      ...layout,
      NO_BOUND,
      NO_BOUND,
    );
  return { controller, tx };
}

/** A (1, 1, 0) module statement over the pool's current context: 15 words, nullifier at 6, root at 7. */
async function oneProofWords(f: Fixture): Promise<string[]> {
  const w = await spendWords(f);
  const pi = Array.from({ length: 15 }, () => b32(freshWord()));
  pi[1] = b32(w.timeWord);
  pi[2] = w.ksRoot;
  pi[3] = b32(w.hookRoot);
  pi[4] = b32(w.key[0]);
  pi[5] = b32(w.key[1]);
  pi[7] = w.root;
  return pi;
}

describe("DarkPool.settlePair", function () {
  describe("a good pair", function () {
    it("spends A's nullifier then B's and inserts A's change, received and fee notes, then B's, with no token moved", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f);
      const first = await f.darkPool.getNextLeafIndex();
      const poolAddr = await f.darkPool.getAddress();
      const balance = await f.token.balanceOf(poolAddr);
      const receipt = await (await settle(f, a, b)).wait();
      const logs = receipt!.logs
        .filter((l) => l.address === poolAddr)
        .map((l) => f.darkPool.interface.parseLog(l)!);

      expect(
        logs
          .filter((l) => l.name === "NullifierSpent")
          .map((l) => l.args.nullifierHash),
      ).to.deep.equal([
        a.publicInputs[SIDE.nullifier],
        b.publicInputs[SIDE.nullifier],
      ]);
      const notes = logs.filter((l) => l.name === "NewNote");
      const expected = [a, b].flatMap((s) =>
        [SIDE.change, SIDE.received, SIDE.fee].map((at) => ({
          leaf: s.publicInputs[at],
          eph: BigInt(s.publicInputs[at + 1]),
          ct: s.publicInputs.slice(at + 2, at + 7),
        })),
      );
      expect(notes).to.have.length(6);
      notes.forEach((n, i) => {
        expect(n.args.leafIndex, `note ${i}`).to.equal(first + BigInt(i));
        expect(n.args.commitment, `note ${i}`).to.equal(expected[i].leaf);
        expect(n.args.ephemeralPK_x, `note ${i}`).to.equal(expected[i].eph);
        expect([...n.args.packedCiphertext], `note ${i}`).to.deep.equal(
          expected[i].ct,
        );
      });
      const settled = logs.filter((l) => l.name === "ModuleSettled");
      expect(settled).to.have.length(1);
      expect([...settled[0].args]).to.deep.equal([
        await f.controller.getAddress(),
        first,
        6n,
      ]);
      expect(logs[logs.length - 1].name).to.equal("ModuleSettled");

      for (const s of [a, b])
        expect(
          await f.darkPool.isNullifierSpent(s.publicInputs[SIDE.nullifier]),
        ).to.equal(true);
      expect(await f.darkPool.getNextLeafIndex()).to.equal(first + 6n);
      expect(await f.token.balanceOf(poolAddr)).to.equal(balance);
    });

    it("each side proves under its own root: an older root on one side and the newest on the other settle", async function () {
      const f = await loadFixture(deployFixture);
      const older = await spendWords(f);
      await f.darkPool.deposit(
        "0x",
        await depositWords(f, 1_000n),
        OPEN_CONTEXT,
      );
      await f.darkPool.checkpoint();
      const newer = await spendWords(f);
      expect(newer.root).to.not.equal(older.root);
      const [a, b] = pairWords(older, newer);
      await expect(settle(f, a, b)).to.emit(f.darkPool, "ModuleSettled");
      const [c, d] = pairWords(newer, older);
      await expect(settle(f, c, d)).to.emit(f.darkPool, "ModuleSettled");
    });
  });

  describe("check 1: both proofs verify under the module's pair verifier", function () {
    it("a proof of another statement on either side is refused InvalidProof", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f);
      const [c] = await goodPair(f);
      await expect(
        settle(f, { ...a, proof: c.proof }, b),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidProof");
      await expect(
        settle(f, a, { ...b, proof: c.proof }),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidProof");
      await expect(settle(f, a, b)).to.emit(f.darkPool, "ModuleSettled");
    });

    it("a note, fee or bound word changed after proving is refused InvalidProof on either side", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f);
      const unpaired = [
        SIDE.bound,
        SIDE.feeTag,
        SIDE.feeCekWrap,
        SIDE.change,
        SIDE.received + 1,
        SIDE.fee + 6,
      ];
      for (const at of unpaired) {
        for (const side of [0, 1]) {
          const edited = [a, b].map((s) => ({
            proof: s.proof,
            publicInputs: [...s.publicInputs],
          }));
          edited[side].publicInputs[at] = b32(freshWord());
          await expect(
            settle(f, edited[0], edited[1]),
            `word ${at} side ${side}`,
          ).to.be.revertedWithCustomError(f.darkPool, "InvalidProof");
        }
      }
    });

    it("the verifier is the module's: after its verifier is replaced by one that rejects, no pair settles", async function () {
      const f = await loadFixture(deployFixture);
      const rejecting = await (
        await (await ethers.getContractFactory("FalseVerifier")).deploy()
      ).getAddress();
      await f.darkPool
        .connect(f.upgrader)
        .setModuleVerifier(await f.controller.getAddress(), rejecting);
      const [a, b] = await goodPair(f);
      await expect(settle(f, a, b)).to.be.revertedWithCustomError(
        f.darkPool,
        "InvalidProof",
      );
    });
  });

  describe("checks 2 and 3: each side's give leg is the other's want leg", function () {
    it("A gives what B does not want: refused PairLegMismatch(A.give, B.want)", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f, (_, y) => {
        y[SIDE.want] = b32(freshWord());
      });
      await expect(settle(f, a, b))
        .to.be.revertedWithCustomError(f.darkPool, "PairLegMismatch")
        .withArgs(a.publicInputs[SIDE.give], b.publicInputs[SIDE.want]);
    });

    it("B gives what A does not want: refused PairLegMismatch(B.give, A.want)", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f, (_, y) => {
        y[SIDE.give] = b32(freshWord());
      });
      await expect(settle(f, a, b))
        .to.be.revertedWithCustomError(f.darkPool, "PairLegMismatch")
        .withArgs(b.publicInputs[SIDE.give], a.publicInputs[SIDE.want]);
    });

    it("legs that match straight across (give to give, want to want) are refused", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f, (x, y) => {
        y[SIDE.give] = x[SIDE.give];
        y[SIDE.want] = x[SIDE.want];
      });
      await expect(settle(f, a, b)).to.be.revertedWithCustomError(
        f.darkPool,
        "PairLegMismatch",
      );
    });

    it("a leg one above the other's, as a maker paying 49 for 50 would publish, is refused each way", async function () {
      const f = await loadFixture(deployFixture);
      for (const at of [SIDE.give, SIDE.want]) {
        const [a, b] = await goodPair(f, (_, y) => {
          y[at] = b32((BigInt(y[at]) + 1n) % FR);
        });
        await expect(
          settle(f, a, b),
          `leg ${at}`,
        ).to.be.revertedWithCustomError(f.darkPool, "PairLegMismatch");
      }
    });
  });

  describe("check 4: distinct nullifiers, both unspent, both spent", function () {
    it("one note behind both sides is refused PairNullifierRepeated", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f, (x, y) => {
        y[SIDE.nullifier] = x[SIDE.nullifier];
      });
      await expect(settle(f, a, b))
        .to.be.revertedWithCustomError(f.darkPool, "PairNullifierRepeated")
        .withArgs(a.publicInputs[SIDE.nullifier]);
    });

    it("a lone side given as both sides is refused PairNullifierRepeated", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f);
      for (const s of [a, b])
        await expect(settle(f, s, s))
          .to.be.revertedWithCustomError(f.darkPool, "PairNullifierRepeated")
          .withArgs(s.publicInputs[SIDE.nullifier]);
    });

    it("a second settlement of the same pair, in either order, is refused NullifierAlreadySpent", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f);
      await settle(f, a, b);
      await expect(settle(f, a, b)).to.be.revertedWithCustomError(
        f.darkPool,
        "NullifierAlreadySpent",
      );
      await expect(settle(f, b, a)).to.be.revertedWithCustomError(
        f.darkPool,
        "NullifierAlreadySpent",
      );
    });

    it("a side whose note is already spent cannot settle again with a fresh counterparty, on either side", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f);
      await settle(f, a, b);
      for (const spent of [a, b]) {
        const reuse = (x: string[], y: string[], onA: boolean) => {
          const target = onA ? x : y;
          const other = onA ? y : x;
          target.splice(0, SIDE_WORDS, ...spent.publicInputs);
          other[SIDE.give] = target[SIDE.want];
          other[SIDE.want] = target[SIDE.give];
        };
        for (const onA of [true, false]) {
          const [c, d] = await goodPair(f, (x, y) => reuse(x, y, onA));
          await expect(settle(f, c, d)).to.be.revertedWithCustomError(
            f.darkPool,
            "NullifierAlreadySpent",
          );
        }
      }
    });

    it("a spent note is refused before any proof is checked: NullifierAlreadySpent, not InvalidProof", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f);
      await settle(f, a, b);
      const bad = ethers.ZeroHash;
      await expect(
        settle(f, { ...a, proof: bad }, { ...b, proof: bad }),
      ).to.be.revertedWithCustomError(f.darkPool, "NullifierAlreadySpent");
    });
  });

  describe("check 5: one compliance key, and the pool accepts it", function () {
    async function rotated(f: Fixture) {
      const [oldX, oldY] = await f.darkPool.complianceKey();
      await f.darkPool
        .connect(f.upgrader)
        .rotateComplianceKey(
          KEY_5G[0],
          KEY_5G[1],
          proofOf([b32(KEY_5G[0]), b32(KEY_5G[1])]),
        );
      return { previous: [oldX, oldY] as const, current: KEY_5G };
    }
    const setKey = (pi: string[], key: readonly [bigint, bigint]) => {
      pi[SIDE.keyX] = b32(key[0]);
      pi[SIDE.keyY] = b32(key[1]);
    };

    it("two accepted but different keys during a rotation are refused PairComplianceKeyMismatch, each way", async function () {
      const f = await loadFixture(deployFixture);
      const k = await rotated(f);
      for (const [ka, kb] of [
        [k.current, k.previous],
        [k.previous, k.current],
      ]) {
        const [a, b] = await goodPair(f, (x, y) => {
          setKey(x, ka);
          setKey(y, kb);
        });
        await expect(settle(f, a, b)).to.be.revertedWithCustomError(
          f.darkPool,
          "PairComplianceKeyMismatch",
        );
      }
    });

    it("keys that differ in one word only are refused", async function () {
      const f = await loadFixture(deployFixture);
      for (const at of [SIDE.keyX, SIDE.keyY]) {
        const [a, b] = await goodPair(f, (_, y) => {
          y[at] = b32(freshWord());
        });
        await expect(settle(f, a, b)).to.be.revertedWithCustomError(
          f.darkPool,
          "PairComplianceKeyMismatch",
        );
      }
    });

    it("both sides on the previous key settle inside its overlap and are refused ComplianceKeyStale once it is revoked", async function () {
      const f = await loadFixture(deployFixture);
      const k = await rotated(f);
      const onPrevious = (x: string[], y: string[]) => {
        setKey(x, k.previous);
        setKey(y, k.previous);
      };
      const [a, b] = await goodPair(f, onPrevious);
      await expect(settle(f, a, b)).to.emit(f.darkPool, "ModuleSettled");
      await f.darkPool.connect(f.pauser).revokePreviousComplianceKey();
      const [c, d] = await goodPair(f, onPrevious);
      await expect(settle(f, c, d)).to.be.revertedWithCustomError(
        f.darkPool,
        "ComplianceKeyStale",
      );
    });

    it("both sides on one key the pool never held are refused ComplianceKeyStale", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f, (x, y) => {
        setKey(x, KEY_11G);
        setKey(y, KEY_11G);
      });
      await expect(settle(f, a, b)).to.be.revertedWithCustomError(
        f.darkPool,
        "ComplianceKeyStale",
      );
    });
  });

  describe("check 6: each side passes the spend checks under its own root", function () {
    for (const [side, name] of [
      [0, "A"],
      [1, "B"],
    ] as const) {
      const on = (edit: (pi: string[]) => void) => (x: string[], y: string[]) =>
        edit(side === 0 ? x : y);

      it(`${name}: a root the pool never saved is refused InvalidRoot`, async function () {
        const f = await loadFixture(deployFixture);
        const [a, b] = await goodPair(
          f,
          on((pi) => {
            pi[SIDE.root] = b32(freshWord());
          }),
        );
        await expect(settle(f, a, b)).to.be.revertedWithCustomError(
          f.darkPool,
          "InvalidRoot",
        );
      });

      it(`${name}: a time word whose root time is not its root's stamp, or above 128 bits, is refused RootTimeMismatch`, async function () {
        const f = await loadFixture(deployFixture);
        for (const bump of [1n << 64n, 1n << 128n]) {
          const [a, b] = await goodPair(
            f,
            on((pi) => {
              pi[SIDE.timeWord] = b32(BigInt(pi[SIDE.timeWord]) + bump);
            }),
          );
          await expect(settle(f, a, b)).to.be.revertedWithCustomError(
            f.darkPool,
            "RootTimeMismatch",
          );
        }
      });

      it(`${name}: a keystore root the keystore does not hold is refused by the keystore`, async function () {
        const f = await loadFixture(deployFixture);
        const [a, b] = await goodPair(
          f,
          on((pi) => {
            pi[SIDE.ksRoot] = b32(0xabcn);
          }),
        );
        await expect(settle(f, a, b))
          .to.be.revertedWithCustomError(f.keystore, "KeystoreRootNotRecent")
          .withArgs(b32(0xabcn));
      });

      it(`${name}: a proof time older than the keystore window is refused by the keystore`, async function () {
        const f = await loadFixture(deployFixture);
        const [a, b] = await goodPair(
          f,
          on((pi) => {
            pi[SIDE.timeWord] = b32(
              BigInt(pi[SIDE.timeWord]) - KEYSTORE_WINDOW - 3600n,
            );
          }),
        );
        await expect(settle(f, a, b)).to.be.revertedWithCustomError(
          f.keystore,
          "ProofTimeOutOfRange",
        );
      });

      it(`${name}: a hook root that is not the pool's is refused HookRootStale`, async function () {
        const f = await loadFixture(deployFixture);
        const [a, b] = await goodPair(
          f,
          on((pi) => {
            pi[SIDE.hookRoot] = b32(7n);
          }),
        );
        await expect(settle(f, a, b)).to.be.revertedWithCustomError(
          f.darkPool,
          "HookRootStale",
        );
      });

      it(`${name}: the module's own bound on proof age applies to each side (TimestampInvalid)`, async function () {
        const f = await loadFixture(deployFixture);
        const strict = await deployPairController(f.darkPool);
        await f.darkPool
          .connect(f.upgrader)
          .registerSettlementModule(
            await strict.getAddress(),
            f.verifier,
            ...PAIR_LAYOUT,
            300,
            NO_BOUND,
          );
        const [a, b] = await goodPair(
          f,
          on((pi) => {
            pi[SIDE.timeWord] = b32(BigInt(pi[SIDE.timeWord]) - 600n);
          }),
        );
        await expect(
          strict.connect(f.user).settlePair(a, b),
        ).to.be.revertedWithCustomError(f.darkPool, "TimestampInvalid");
        const [c, d] = await goodPair(f);
        await expect(strict.connect(f.user).settlePair(c, d)).to.emit(
          f.darkPool,
          "ModuleSettled",
        );
      });
    }
  });

  describe("check 7: each partner word is zero or the other side's nullifier", function () {
    it("both sides naming each other settle, and so does one side naming the other with the other open", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f, (x, y) => {
        x[SIDE.partner] = y[SIDE.nullifier];
        y[SIDE.partner] = x[SIDE.nullifier];
      });
      await expect(settle(f, a, b)).to.emit(f.darkPool, "ModuleSettled");
      const [c, d] = await goodPair(f, (x, y) => {
        y[SIDE.partner] = x[SIDE.nullifier];
      });
      await expect(settle(f, c, d)).to.emit(f.darkPool, "ModuleSettled");
    });

    it("A's proof made for another counterparty is refused PairPartnerMismatch(A.partner, B.nullifier)", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f, (x) => {
        x[SIDE.partner] = b32(freshWord());
      });
      await expect(settle(f, a, b))
        .to.be.revertedWithCustomError(f.darkPool, "PairPartnerMismatch")
        .withArgs(a.publicInputs[SIDE.partner], b.publicInputs[SIDE.nullifier]);
    });

    it("B's proof made for another counterparty is refused PairPartnerMismatch(B.partner, A.nullifier)", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f, (_, y) => {
        y[SIDE.partner] = b32(freshWord());
      });
      await expect(settle(f, a, b))
        .to.be.revertedWithCustomError(f.darkPool, "PairPartnerMismatch")
        .withArgs(b.publicInputs[SIDE.partner], a.publicInputs[SIDE.nullifier]);
    });

    it("a maker's proof that names one taker cannot fill another taker with the same legs", async function () {
      const f = await loadFixture(deployFixture);
      const [taker, maker] = await goodPair(f, (x, y) => {
        y[SIDE.partner] = x[SIDE.nullifier];
      });
      const w = await spendWords(f);
      const other = sideWords(w);
      other[SIDE.give] = taker.publicInputs[SIDE.give];
      other[SIDE.want] = taker.publicInputs[SIDE.want];
      await expect(settle(f, proven(other), maker))
        .to.be.revertedWithCustomError(f.darkPool, "PairPartnerMismatch")
        .withArgs(maker.publicInputs[SIDE.partner], other[SIDE.nullifier]);
      await expect(settle(f, taker, maker)).to.emit(
        f.darkPool,
        "ModuleSettled",
      );
    });

    it("a partner word naming the side's own nullifier is refused", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f, (x) => {
        x[SIDE.partner] = x[SIDE.nullifier];
      });
      await expect(settle(f, a, b)).to.be.revertedWithCustomError(
        f.darkPool,
        "PairPartnerMismatch",
      );
    });
  });

  describe("what every pool entry keeps", function () {
    it("a side of any other length is refused InvalidInputsLength", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f);
      const shapes = [
        a.publicInputs.slice(0, SIDE_WORDS - 1),
        [...a.publicInputs, b32(1n)],
        [],
      ];
      for (const pi of shapes) {
        await expect(settle(f, proven(pi), b)).to.be.revertedWithCustomError(
          f.darkPool,
          "InvalidInputsLength",
        );
        await expect(settle(f, a, proven(pi))).to.be.revertedWithCustomError(
          f.darkPool,
          "InvalidInputsLength",
        );
      }
    });

    it("a word at or above the field order is refused NonCanonicalField on either side, with a proof the verifier accepts", async function () {
      const f = await loadFixture(deployFixture);
      for (const side of [0, 1]) {
        for (const value of [FR, FR + 5n, (1n << 256n) - 1n]) {
          const [a, b] = await goodPair(f, (x, y) => {
            (side === 0 ? x : y)[SIDE.fee + 3] = b32(value);
          });
          await expect(settle(f, a, b)).to.be.revertedWithCustomError(
            f.darkPool,
            "NonCanonicalField",
          );
        }
      }
      const [a, b] = await goodPair(f, (x) => {
        x[SIDE.fee + 3] = b32(FR - 1n);
      });
      await expect(settle(f, a, b)).to.emit(f.darkPool, "ModuleSettled");
    });

    it("a soft pause stops it", async function () {
      const f = await loadFixture(deployFixture);
      await f.darkPool.connect(f.pauser).pause();
      const [a, b] = await goodPair(f);
      await expect(settle(f, a, b)).to.be.revertedWithCustomError(
        f.darkPool,
        "EnforcedPause",
      );
    });

    it("it cannot be entered from inside another pool action", async function () {
      const f = await loadFixture(deployFixture);
      const reentrant = await (
        await ethers.getContractFactory("PairReentrantToken")
      ).deploy(await f.controller.getAddress());
      const [a, b] = await goodPair(f);
      await reentrant.setPair(a, b);
      const chainId = (await ethers.provider.getNetwork()).chainId;
      const deposit = await depositWords(f, 1n);
      deposit[6] = b32(
        BigInt(await reentrant.getAddress()) | (chainId << 160n),
      );
      await expect(
        f.darkPool.deposit("0x", deposit, OPEN_CONTEXT),
      ).to.be.revertedWithCustomError(
        f.darkPool,
        "ReentrancyGuardReentrantCall",
      );
      await expect(settle(f, a, b)).to.emit(f.darkPool, "ModuleSettled");
    });

    it("only an active pair module reaches it: an EOA, an unregistered controller, a disabled module and a one-proof module are refused", async function () {
      const f = await loadFixture(deployFixture);
      const [a, b] = await goodPair(f);
      const direct = (await ethers.getContractAt(
        "IDarkPoolPairSettlement",
        await f.darkPool.getAddress(),
      )) as unknown as IDarkPoolPairSettlement;
      await expect(direct.connect(f.user).settlePair(a, b))
        .to.be.revertedWithCustomError(f.darkPool, "UnknownModule")
        .withArgs(f.user.address);
      const stranger = await deployPairController(f.darkPool);
      await expect(stranger.settlePair(a, b))
        .to.be.revertedWithCustomError(f.darkPool, "UnknownModule")
        .withArgs(await stranger.getAddress());
      const copy = await (
        await (await ethers.getContractFactory("StubVerifier")).deploy()
      ).getAddress();
      const oneProof = await registerOneProof(f, copy);
      await oneProof.tx;
      await expect(oneProof.controller.settlePair(a, b))
        .to.be.revertedWithCustomError(f.darkPool, "NotPairModule")
        .withArgs(await oneProof.controller.getAddress());
      await f.darkPool
        .connect(f.pauser)
        .disableModule(await f.controller.getAddress());
      await expect(settle(f, a, b))
        .to.be.revertedWithCustomError(f.darkPool, "ModuleNotActive")
        .withArgs(await f.controller.getAddress());
    });

    it("a relayer fee pairs with the first side: its bound hash and its nullifier, never the second side's", async function () {
      const f = await loadFixture(deployFixture);
      const batcher = await (
        await ethers.getContractFactory("ActionBatcher")
      ).deploy();
      const recipient = await (
        await (await ethers.getContractFactory("AcceptingRecipient")).deploy()
      ).getAddress();
      const poolAddr = await f.darkPool.getAddress();
      const chainId = (await ethers.provider.getNetwork()).chainId;
      const paymentId = ethers.id("payment");

      const run = async (
        record: (a: SidePair, b: SidePair) => [string, string],
      ) => {
        const [a, b] = await goodPair(f);
        const [pairedBound, pairedKey] = record(a, b);
        const intent = ethers.keccak256(
          abi.encode(
            ["bytes32", "uint256", "uint256", "bytes32"],
            [ethers.id("hisoka.howl.fee"), pairedBound, pairedKey, paymentId],
          ),
        );
        const w = await spendWords(f);
        const fee = Array.from({ length: 18 }, () => b32(freshWord()));
        fee[0] = b32(
          boundHash({
            chainId,
            pool: poolAddr,
            circuitId: 1n,
            submitter: ethers.ZeroAddress,
            expiry: 0n,
            actionParams: ethers.keccak256(
              abi.encode(
                ["bytes32", "address", "bytes32"],
                [ethers.id("hisoka.howl.action.fee"), recipient, intent],
              ),
            ),
            record: [0n, 0n],
          }),
        );
        fee[1] = b32(w.timeWord);
        fee[2] = w.ksRoot;
        fee[3] = b32(w.hookRoot);
        fee[4] = b32(w.key[0]);
        fee[5] = b32(w.key[1]);
        fee[6] = b32(BigInt(recipient));
        fee[7] = b32(0n);
        fee[9] = w.root;
        fee[10] = b32(BigInt(await f.token.getAddress()) | (chainId << 160n));
        return batcher.run(
          [await f.controller.getAddress(), poolAddr],
          [
            f.controller.interface.encodeFunctionData("settlePair", [a, b]),
            f.darkPool.interface.encodeFunctionData("withdrawFee", [
              "0x",
              fee,
              OPEN_CONTEXT,
              paymentId,
            ]),
          ],
        );
      };

      await expect(
        run((a) => [
          a.publicInputs[SIDE.bound],
          a.publicInputs[SIDE.nullifier],
        ]),
      ).to.emit(f.darkPool, "Withdrawal");
      await expect(
        run((_, b) => [
          b.publicInputs[SIDE.bound],
          b.publicInputs[SIDE.nullifier],
        ]),
      ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
      await expect(
        run((a, b) => [
          b.publicInputs[SIDE.bound],
          a.publicInputs[SIDE.nullifier],
        ]),
      ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
    });
  });

  describe("a side proof never settles alone", function () {
    it("the pair module itself cannot use the one-proof entry: PairVerifierAlone", async function () {
      const f = await loadFixture(deployFixture);
      const [a] = await goodPair(f);
      await expect(f.controller.settle(a.proof, a.publicInputs))
        .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
        .withArgs(f.verifier);
    });

    it("no one-proof module registers on the pair verifier's address", async function () {
      const f = await loadFixture(deployFixture);
      const { tx } = await registerOneProof(f, f.verifier);
      await expect(tx)
        .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
        .withArgs(f.verifier);
    });

    it("no one-proof module registers on another deployment of the pair verifier's code", async function () {
      const f = await loadFixture(deployFixture);
      const copy = await (
        await (
          await ethers.getContractFactory("StatementHashVerifier")
        ).deploy()
      ).getAddress();
      expect(copy).to.not.equal(f.verifier);
      const { tx } = await registerOneProof(f, copy);
      await expect(tx)
        .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
        .withArgs(copy);
    });

    it("a one-proof module cannot be pointed at the pair verifier or at a copy of its code", async function () {
      const f = await loadFixture(deployFixture);
      const { controller, tx } = await registerOneProof(
        f,
        await f.stub.getAddress(),
      );
      await tx;
      const copy = await (
        await (
          await ethers.getContractFactory("StatementHashVerifier")
        ).deploy()
      ).getAddress();
      for (const target of [f.verifier, copy])
        await expect(
          f.darkPool
            .connect(f.upgrader)
            .setModuleVerifier(await controller.getAddress(), target),
        )
          .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
          .withArgs(target);
    });

    it("a one-proof module registered on that code before any pair module settles until the pair module arrives, then is refused at use", async function () {
      const pool = await deployPairPool();
      const controller = await deployPairController(pool.darkPool);
      const verifier = await pool.hashVerifier.getAddress();
      const f = { ...pool, controller, verifier };
      const copy = await (
        await (
          await ethers.getContractFactory("StatementHashVerifier")
        ).deploy()
      ).getAddress();
      const early = await registerOneProof(f, copy);
      await early.tx;
      const first = await oneProofWords(f);
      await expect(early.controller.settle(proofOf(first), first)).to.emit(
        f.darkPool,
        "ModuleSettled",
      );
      await f.darkPool
        .connect(f.upgrader)
        .registerSettlementModule(
          await controller.getAddress(),
          verifier,
          ...PAIR_LAYOUT,
          NO_BOUND,
          NO_BOUND,
        );
      const second = await oneProofWords(f);
      await expect(early.controller.settle(proofOf(second), second))
        .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
        .withArgs(copy);
    });

    it("a verifier a pair module was ever given stays refused after the module moves to another", async function () {
      const f = await loadFixture(deployFixture);
      const next = await (
        await (await ethers.getContractFactory("FalseVerifier")).deploy()
      ).getAddress();
      await f.darkPool
        .connect(f.upgrader)
        .setModuleVerifier(await f.controller.getAddress(), next);
      for (const v of [f.verifier, next]) {
        const { tx } = await registerOneProof(f, v);
        await expect(tx)
          .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
          .withArgs(v);
      }
    });

    it("no circuit slot takes the pair verifier or a copy of its code", async function () {
      const f = await loadFixture(deployFixture);
      const copy = await (
        await (
          await ethers.getContractFactory("StatementHashVerifier")
        ).deploy()
      ).getAddress();
      for (const circuit of [CIRCUIT.DEPOSIT, CIRCUIT.TRANSFER, CIRCUIT.JOIN])
        for (const target of [f.verifier, copy])
          await expect(
            f.darkPool.connect(f.upgrader).setVerifier(circuit, target),
            `circuit ${circuit}`,
          )
            .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
            .withArgs(target);
      await expect(
        writeVerifierSlot(f.darkPool, f.upgrader, CIRCUIT.WITHDRAW, copy),
      )
        .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
        .withArgs(copy);
    });

    it("no pair module takes a verifier a circuit slot holds, or a copy of its code, and the slot stays writable", async function () {
      const f = await loadFixture(deployFixture);
      const held = await f.stub.getAddress();
      const twin = await (
        await (await ethers.getContractFactory("StubVerifier")).deploy()
      ).getAddress();
      expect(await f.darkPool.verifier(CIRCUIT.DEPOSIT)).to.equal(held);
      for (const target of [held, twin]) {
        const controller = await deployPairController(f.darkPool);
        await expect(
          f.darkPool
            .connect(f.upgrader)
            .registerSettlementModule(
              await controller.getAddress(),
              target,
              ...PAIR_LAYOUT,
              NO_BOUND,
              NO_BOUND,
            ),
        )
          .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
          .withArgs(target);
        await expect(
          f.darkPool
            .connect(f.upgrader)
            .setModuleVerifier(await f.controller.getAddress(), target),
        )
          .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
          .withArgs(target);
      }
      await expect(
        f.darkPool.connect(f.upgrader).setVerifier(CIRCUIT.TRANSFER, held),
      ).to.emit(f.darkPool, "VerifierUpdated");
      await expect(
        writeVerifierSlot(f.darkPool, f.upgrader, CIRCUIT.WITHDRAW, held),
      ).to.emit(f.darkPool, "VerifierUpdated");
    });

    it("no circuit's statement has the side statement's 34 words", function () {
      const lengths = loadCircuitTable().slots.map((s) => s.statementLength);
      expect(lengths).to.include(26);
      expect(lengths).to.not.include(SIDE_WORDS);
    });

    it("no one-proof layout has the side statement's 34 words; its neighbours register", async function () {
      const f = await loadFixture(deployFixture);
      const stub = await f.stub.getAddress();
      const length = ([k, m, e]: readonly [number, number, number]) =>
        3 + 5 * k + e + 7 * m;
      const refused: [number, number, number][] = [
        [1, 3, 5],
        [2, 3, 0],
        [2, 2, 7],
        [3, 2, 2],
        [4, 1, 4],
      ];
      for (const layout of refused) {
        expect(length(layout)).to.equal(SIDE_WORDS);
        const { tx } = await registerOneProof(f, stub, layout);
        await expect(tx, layout.join()).to.be.revertedWithCustomError(
          f.darkPool,
          "InvalidModuleLayout",
        );
      }
      for (const layout of [
        [1, 3, 4],
        [1, 3, 6],
      ] as [number, number, number][]) {
        const { tx } = await registerOneProof(f, stub, layout);
        await expect(tx, layout.join()).to.emit(f.darkPool, "ModuleRegistered");
      }
    });

    it("a pair module registers only with two nullifiers and six notes", async function () {
      const f = await loadFixture(deployFixture);
      for (const layout of [
        [1, 6, 255],
        [2, 5, 255],
        [2, 7, 255],
        [0, 6, 255],
      ] as [number, number, number][]) {
        const { tx } = await registerOneProof(f, f.verifier, layout);
        await expect(tx, layout.join()).to.be.revertedWithCustomError(
          f.darkPool,
          "InvalidModuleLayout",
        );
      }
      const m = await f.darkPool.settlementModule(
        await f.controller.getAddress(),
      );
      expect([m.nullifierCount, m.outputCount, m.extraCount]).to.deep.equal([
        2n,
        6n,
        255n,
      ]);
    });
  });

  describe("checkPair: the pair rules without the pool's state", function () {
    async function checker(pool: DarkPool) {
      return (await ethers.getContractAt(
        "IDarkPoolPairSettlement",
        await pool.getAddress(),
      )) as unknown as IDarkPoolPairSettlement;
    }

    it("takes a good pair, also once its notes are spent and for a root the pool never saved", async function () {
      const f = await loadFixture(deployFixture);
      const check = await checker(f.darkPool);
      const [a, b] = await goodPair(f);
      await check.checkPair(f.verifier, a, b);
      await settle(f, a, b);
      await check.checkPair(f.verifier, a, b);
      const [c, d] = await goodPair(f, (x) => {
        x[SIDE.root] = b32(freshWord());
      });
      await check.checkPair(f.verifier, c, d);
    });

    it("refuses what settlePair refuses on the statements alone, with the same errors", async function () {
      const f = await loadFixture(deployFixture);
      const check = await checker(f.darkPool);
      const cases: [string, (a: string[], b: string[]) => void][] = [
        [
          "PairNullifierRepeated",
          (x, y) => void (y[SIDE.nullifier] = x[SIDE.nullifier]),
        ],
        ["PairLegMismatch", (_, y) => void (y[SIDE.want] = b32(freshWord()))],
        ["PairLegMismatch", (_, y) => void (y[SIDE.give] = b32(freshWord()))],
        [
          "PairComplianceKeyMismatch",
          (_, y) => void (y[SIDE.keyX] = b32(freshWord())),
        ],
        [
          "PairPartnerMismatch",
          (x) => void (x[SIDE.partner] = b32(freshWord())),
        ],
        [
          "PairPartnerMismatch",
          (_, y) => void (y[SIDE.partner] = b32(freshWord())),
        ],
        ["NonCanonicalField", (x) => void (x[SIDE.change + 2] = b32(FR))],
        ["NonCanonicalField", (_, y) => void (y[SIDE.change + 2] = b32(FR))],
      ];
      for (const [error, edit] of cases) {
        const [a, b] = await goodPair(f, edit);
        await expect(
          check.checkPair(f.verifier, a, b),
          error,
        ).to.be.revertedWithCustomError(f.darkPool, error);
      }
      const [a, b] = await goodPair(f);
      await expect(
        check.checkPair(f.verifier, a, a),
      ).to.be.revertedWithCustomError(f.darkPool, "PairNullifierRepeated");
      await expect(
        check.checkPair(f.verifier, proven(a.publicInputs.slice(1)), b),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidInputsLength");
      await expect(
        check.checkPair(f.verifier, { ...a, proof: b.proof }, b),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidProof");
      await expect(
        check.checkPair(f.verifier, a, { ...b, proof: a.proof }),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidProof");
    });

    it("checks the proofs under the verifier it is given", async function () {
      const f = await loadFixture(deployFixture);
      const check = await checker(f.darkPool);
      const rejecting = await (
        await (await ethers.getContractFactory("FalseVerifier")).deploy()
      ).getAddress();
      const [a, b] = await goodPair(f);
      await expect(
        check.checkPair(rejecting, a, b),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidProof");
    });

    it("any other unknown call still reverts UnknownSelector", async function () {
      const f = await loadFixture(deployFixture);
      await expect(
        f.user.sendTransaction({
          to: await f.darkPool.getAddress(),
          data: "0xdeadbeef",
        }),
      ).to.be.revertedWithCustomError(f.darkPool, "UnknownSelector");
    });
  });
});
