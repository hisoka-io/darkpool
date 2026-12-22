import { expect } from "chai";
import { ethers } from "hardhat";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  BASE_ORDER,
  PRECOMPILE_G1ADD,
  PROOF_BYTES,
  PROOF_ELEMENTS,
  SCALAR_ORDER,
  elementOffset,
  flipByte,
  negatedA,
  negatedAAndB,
  readElement,
  swappedAAndC,
  withElement,
} from "../helpers/groth16";
import {
  GENERATED_VERIFIERS,
  deployVerifier,
  fixtureProof,
  type VerifierProof,
} from "../helpers/verifiers";
import { b32 } from "../helpers/statement";

type Verify = (proof: string, words: readonly string[]) => Promise<boolean>;

// EIP-2537's price of the four-pair check. A call the pairing decides pays it; a length or range refusal does not.
const PAIRING_GAS = 168_100n;

describe("Adversarial: every generated verifier refuses every proof but its own", function () {
  this.timeout(600_000);

  const proofs = new Map<string, VerifierProof>();
  const verify = new Map<string, Verify>();
  const gasOf = new Map<
    string,
    (proof: string, words: readonly string[]) => Promise<bigint>
  >();

  before(async function () {
    for (const v of GENERATED_VERIFIERS) {
      const deployed = await deployVerifier(v.name);
      const call = deployed.getFunction("verify");
      proofs.set(v.circuit, fixtureProof(v.circuit));
      verify.set(
        v.circuit,
        async (p, w) => (await call.staticCall(p, w)) as boolean,
      );
      gasOf.set(v.circuit, (p, w) => call.estimateGas(p, w));
    }
  });

  function subject(circuit: string): {
    accepts: Verify;
    proof: string;
    words: string[];
  } {
    const accepts = verify.get(circuit);
    const own = proofs.get(circuit);
    if (accepts === undefined || own === undefined)
      throw new Error(`no verifier or proof for ${circuit}`);
    return { accepts, proof: own.proof, words: own.publicInputs };
  }

  it("circuit list and proofs carry the frozen statement lengths", function () {
    const list = JSON.parse(
      readFileSync(
        join(__dirname, "../../../circuits-circom/circuits.json"),
        "utf8",
      ),
    ) as { circuits: { name: string; publicWords: number }[] };
    for (const v of GENERATED_VERIFIERS) {
      expect(
        list.circuits.find((c) => c.name === v.circuit)?.publicWords,
        v.circuit,
      ).to.equal(v.words);
      const { proof, words } = subject(v.circuit);
      expect(ethers.dataLength(proof), v.circuit).to.equal(PROOF_BYTES);
      expect(words.length, v.circuit).to.equal(v.words);
    }
  });

  it("every proof verifies under its own key", async function () {
    for (const v of GENERATED_VERIFIERS) {
      const { accepts, proof, words } = subject(v.circuit);
      expect(await accepts(proof, words), v.circuit).to.equal(true);
    }
  });

  it("every verifier refuses every other circuit's proof", async function () {
    let pairs = 0;
    for (const p of GENERATED_VERIFIERS)
      for (const v of GENERATED_VERIFIERS) {
        if (v.circuit === p.circuit) continue;
        const { proof, words } = subject(p.circuit);
        expect(
          await subject(v.circuit).accepts(proof, words),
          `${p.circuit} proof -> ${v.name}`,
        ).to.equal(false);
        pairs++;
      }
    expect(pairs).to.equal(
      GENERATED_VERIFIERS.length * (GENERATED_VERIFIERS.length - 1),
    );
  });

  it("a proof under another key of the same length is refused by the pairing, not by a length check", async function () {
    const { proof, words } = subject("deposit");
    const rotate = gasOf.get("keystore_rotate");
    const withdraw = gasOf.get("withdraw");
    if (rotate === undefined || withdraw === undefined)
      throw new Error("verifier not deployed");
    expect(await subject("keystore_rotate").accepts(proof, words)).to.equal(
      false,
    );
    expect(await rotate(proof, words)).to.be.greaterThan(PAIRING_GAS);
    expect(await withdraw(proof, words)).to.be.lessThan(PAIRING_GAS);
  });

  for (const v of GENERATED_VERIFIERS) {
    describe(v.name, function () {
      it("refuses every changed statement word", async function () {
        const { accepts, proof, words } = subject(v.circuit);
        for (let i = 0; i < words.length; i++) {
          const changed = [...words];
          changed[i] = b32((BigInt(words[i]) + 1n) % SCALAR_ORDER);
          expect(await accepts(proof, changed), `word ${i}`).to.equal(false);
        }
      });

      it("refuses every word at or above the field order, its own value plus the order included", async function () {
        const { accepts, proof, words } = subject(v.circuit);
        for (let i = 0; i < words.length; i++) {
          const value = BigInt(words[i]);
          for (const alias of [
            value + SCALAR_ORDER,
            value + 2n * SCALAR_ORDER,
            SCALAR_ORDER,
            2n ** 256n - 1n,
          ]) {
            if (alias >= 2n ** 256n) continue;
            const aliased = [...words];
            aliased[i] = b32(alias);
            expect(
              await accepts(proof, aliased),
              `word ${i} as ${alias}`,
            ).to.equal(false);
          }
        }
      });

      it("refuses a proof of another length and a statement of another word count", async function () {
        const { accepts, proof, words } = subject(v.circuit);
        for (const p of [
          "0x",
          ethers.dataSlice(proof, 0, PROOF_BYTES - 32),
          ethers.dataSlice(proof, 0, PROOF_BYTES - 1),
          ethers.concat([proof, "0x00"]),
          ethers.concat([proof, ethers.ZeroHash]),
        ])
          expect(
            await accepts(p, words),
            `${ethers.dataLength(p)} bytes`,
          ).to.equal(false);
        for (const w of [[], words.slice(0, -1), [...words, ethers.ZeroHash]])
          expect(await accepts(proof, w), `${w.length} words`).to.equal(false);
      });

      it("refuses a flipped byte in every proof element, in its value and in its zero padding", async function () {
        const { accepts, proof, words } = subject(v.circuit);
        for (const element of PROOF_ELEMENTS) {
          const at = elementOffset(element);
          for (const byte of [at, at + 15, at + 16, at + 40, at + 63])
            expect(
              await accepts(flipByte(proof, byte), words),
              `${element} byte ${byte - at}`,
            ).to.equal(false);
        }
      });

      it("refuses a coordinate written as itself plus the base field order", async function () {
        const { accepts, proof, words } = subject(v.circuit);
        for (const element of PROOF_ELEMENTS)
          expect(
            await accepts(
              withElement(
                proof,
                element,
                readElement(proof, element) + BASE_ORDER,
              ),
              words,
            ),
            element,
          ).to.equal(false);
      });

      it("refuses -A, A and C exchanged, an all-zero proof and A plus a point outside the subgroup", async function () {
        const { accepts, proof, words } = subject(v.circuit);
        expect(await accepts(negatedA(proof), words), "-A").to.equal(false);
        expect(await accepts(swappedAAndC(proof), words), "A <-> C").to.equal(
          false,
        );
        expect(
          await accepts(ethers.hexlify(new Uint8Array(PROOF_BYTES)), words),
          "points at infinity",
        ).to.equal(false);

        // (0, 2) lies on y^2 = x^3 + 4 and has order 3. Pairings do not see it, so only the subgroup check refuses.
        const outside = ethers.concat([
          ethers.toBeHex(0, 64),
          ethers.toBeHex(2, 64),
        ]);
        const moved = await ethers.provider.call({
          to: PRECOMPILE_G1ADD,
          data: ethers.concat([ethers.dataSlice(proof, 0, 128), outside]),
        });
        expect(ethers.dataLength(moved)).to.equal(128);
        expect(
          await accepts(
            ethers.concat([moved, ethers.dataSlice(proof, 128)]),
            words,
          ),
          "A + a point of order 3",
        ).to.equal(false);
      });
    });
  }

  it("proof bytes are no identity: (-A, -B, C) proves the same statement, so replay protection is the nullifier's", async function () {
    for (const v of GENERATED_VERIFIERS) {
      const { accepts, proof, words } = subject(v.circuit);
      const twin = negatedAAndB(proof);
      expect(twin).to.not.equal(proof);
      expect(await accepts(twin, words), v.circuit).to.equal(true);
    }
  });
});
