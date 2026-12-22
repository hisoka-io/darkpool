import { expect } from "chai";
import { ethers } from "hardhat";
import { setCode } from "@nomicfoundation/hardhat-network-helpers";
import { SCALAR_ORDER } from "../helpers/groth16";
import {
  GENERATED_VERIFIERS,
  deployVerifier,
  fixtureProof,
} from "../helpers/verifiers";
import { b32 } from "../helpers/statement";

// A chain without an EIP-2537 precompile answers its address like any empty account: the call succeeds and returns no
// data. Copies of each verifier's runtime have one precompile address rewritten to such an account, or to a stand-in
// with a chosen answer, and must still refuse.
const G1ADD = 0x0b;
const G1MSM = 0x0c;
const PAIRING = 0x0f;
const EMPTY = 0xff;
const ANSWERS_ONE = 0xfd;
const ANSWERS_ONE_IN_64_BYTES = 0xfc;
const ANSWERS_ONE_IN_31_BYTES = 0xfb;
const ANSWERS_ZERO = 0xfa;
const COPY = ethers.zeroPadValue("0xc0de", 20);
const FORGERIES = 16;

const address = (short: number): string =>
  ethers.zeroPadValue(ethers.toBeHex(short), 20);
/** PUSH1 value, PUSH1 0, MSTORE, PUSH1 size, PUSH1 0, RETURN. */
const answering = (value: number, size: number): string =>
  ethers.concat([
    new Uint8Array([
      0x60,
      value,
      0x60,
      0x00,
      0x52,
      0x60,
      size,
      0x60,
      0x00,
      0xf3,
    ]),
  ]);

/** Offsets of the address byte in every `PUSH1 precompile, PUSHn gas, STATICCALL` of `code`. */
function callSites(code: Uint8Array, precompile: number): number[] {
  const sites: number[] = [];
  for (let i = 0; i + 3 < code.length; i++) {
    const push = code[i + 2];
    if (code[i] !== 0x60 || code[i + 1] !== precompile) continue;
    if (push < 0x60 || push > 0x7f) continue;
    if (code[i + 3 + (push - 0x5f)] === 0xfa) sites.push(i + 1);
  }
  return sites;
}

describe("Adversarial: a generated verifier refuses when a precompile is missing or answers wrongly", function () {
  before(async function () {
    await setCode(address(ANSWERS_ONE), answering(1, 32));
    await setCode(address(ANSWERS_ONE_IN_64_BYTES), answering(1, 64));
    await setCode(address(ANSWERS_ONE_IN_31_BYTES), answering(1, 31));
    await setCode(address(ANSWERS_ZERO), answering(0, 32));
    expect(await ethers.provider.getCode(address(EMPTY))).to.equal("0x");
  });

  for (const v of GENERATED_VERIFIERS) {
    describe(v.name, function () {
      let runtime: string;
      let verifyData: (proof: string, words: readonly string[]) => string;
      const { proof, publicInputs } = fixtureProof(v.circuit);
      const forged = Array.from({ length: FORGERIES }, (_, k) =>
        publicInputs.map((_, i) =>
          b32(
            BigInt(
              ethers.solidityPackedKeccak256(["uint256", "uint256"], [k, i]),
            ) % SCALAR_ORDER,
          ),
        ),
      );

      /** What the verifier answers once each listed precompile is called at another address. */
      async function answer(
        redirect: readonly (readonly [number, number])[],
        words: readonly string[] = publicInputs,
      ): Promise<boolean> {
        const code = ethers.getBytesCopy(runtime);
        for (const [from, to] of redirect) {
          const sites = callSites(ethers.getBytes(runtime), from);
          expect(sites.length, `call sites of precompile ${from}`).to.equal(1);
          code[sites[0]] = to;
        }
        await setCode(COPY, ethers.hexlify(code));
        const out = await ethers.provider.call({
          to: COPY,
          data: verifyData(proof, words),
        });
        return ethers.AbiCoder.defaultAbiCoder().decode(["bool"], out)[0];
      }

      before(async function () {
        const deployed = await deployVerifier(v.name);
        runtime = await ethers.provider.getCode(await deployed.getAddress());
        verifyData = (p, w) =>
          deployed.interface.encodeFunctionData("verify", [p, w]);
      });

      it("accepts the honest proof and no forged statement", async function () {
        expect(await answer([])).to.equal(true);
        for (const words of forged)
          expect(await answer([], words)).to.equal(false);
      });

      it("a forged statement is refused by the pairing's answer alone: a stand-in answering 1 lets it through", async function () {
        for (const words of forged)
          expect(await answer([[PAIRING, ANSWERS_ONE]], words)).to.equal(true);
      });

      it("refuses the honest proof when any one precompile is missing", async function () {
        for (const precompile of [G1ADD, G1MSM, PAIRING])
          expect(
            await answer([[precompile, EMPTY]]),
            `precompile ${precompile} missing`,
          ).to.equal(false);
      });

      it("refuses a missing G1ADD or G1MSM even where the pairing would answer 1", async function () {
        expect(await answer([[PAIRING, ANSWERS_ONE]])).to.equal(true);
        for (const precompile of [G1ADD, G1MSM])
          expect(
            await answer([
              [PAIRING, ANSWERS_ONE],
              [precompile, EMPTY],
            ]),
            `precompile ${precompile} missing`,
          ).to.equal(false);
      });

      it("takes only the word 1 in exactly 32 bytes as the pairing's yes", async function () {
        for (const standIn of [
          ANSWERS_ZERO,
          ANSWERS_ONE_IN_31_BYTES,
          ANSWERS_ONE_IN_64_BYTES,
        ])
          expect(
            await answer([[PAIRING, standIn]]),
            `stand-in ${standIn}`,
          ).to.equal(false);
      });
    });
  }
});
