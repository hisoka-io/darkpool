import { expect } from "chai";
import { ethers } from "hardhat";
import { randomBytes } from "crypto";
import { Fr } from "@hisoka/wallets";
import {
  GRUMPKIN_ORDER,
  FR_MODULUS,
  GENERATOR,
  SignatureRangeError,
  TAG,
  add,
  fixedBase,
  keyOwner,
  mul,
  nullifier,
  schnorrSign,
  schnorrVerify,
  taggedHash,
  type AffinePoint,
} from "@hisoka/wallets/note";
import type { BreakGlassCostHarness } from "../../typechain-types";

// BREAK_GLASS_BENCH=1 npx hardhat test --network hardhat test/benchmark/BreakGlassCost.bench.ts
// Prices a proof-free exit of one key-owned note on the current format: core and leaf, the depth-32 lean path
// against a root saved before the emergency, the owner, the nullifier (scalar revealed, or hidden behind a
// Chaum-Pedersen proof) and a Grumpkin Schnorr signature, all in Solidity, checked against the wallet's code.
const run = process.env.BREAK_GLASS_BENCH ? describe : describe.skip;

const DEPTH = 32;
const DLEQ_DOMAIN =
  BigInt(ethers.id("hisoka.howl.breakglass.dleq")) % FR_MODULUS;

const randomBelow = (bound: bigint): bigint =>
  (BigInt("0x" + randomBytes(40).toString("hex")) % (bound - 1n)) + 1n;
const hash = async (tag: bigint, inputs: bigint[]): Promise<bigint> =>
  (
    await taggedHash(
      tag,
      inputs.map((v) => new Fr(v)),
    )
  ).toBigInt();
const pair = (p: AffinePoint): [bigint, bigint] => [p.x, p.y];

async function deployHarness(): Promise<BreakGlassCostHarness> {
  const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
  return (await (
    await ethers.getContractFactory("BreakGlassCostHarness", {
      libraries: { Poseidon2: await pos.getAddress() },
    })
  ).deploy()) as unknown as BreakGlassCostHarness;
}

async function sign(ask: bigint, m: bigint) {
  for (;;) {
    try {
      const sig = await schnorrSign(ask, randomBelow(GRUMPKIN_ORDER), m);
      return { r: pair(sig.r), z: sig.z, raw: sig };
    } catch (e) {
      if (!(e instanceof SignatureRangeError)) throw e;
    }
  }
}

/** Chaum-Pedersen: X = w*C and NK = w*G share w. */
async function equalityProof(w: bigint, nk: AffinePoint, c: AffinePoint) {
  const x = await mul(c, w);
  const r = randomBelow(GRUMPKIN_ORDER);
  const a1 = await fixedBase(r);
  const a2 = await mul(c, r);
  const ch =
    (await hash(0n, [
      DLEQ_DOMAIN,
      nk.x,
      c.x,
      x.x,
      x.y,
      a1.x,
      a1.y,
      a2.x,
      a2.y,
    ])) % GRUMPKIN_ORDER;
  return {
    x: pair(x),
    a1: pair(a1),
    a2: pair(a2),
    s: (r + ch * w) % GRUMPKIN_ORDER,
  };
}

/** One key-owned note under a root saved before the emergency, with `levels` nonzero siblings. */
async function noteCase(
  harness: BreakGlassCostHarness,
  levels: number,
  opts: { conditions?: bigint; savedAfterEmergency?: boolean } = {},
) {
  const [, recipient] = await ethers.getSigners();
  const ask = randomBelow(GRUMPKIN_ORDER);
  const ak = await fixedBase(ask);
  const w = randomBelow(GRUMPKIN_ORDER);
  const nk = await fixedBase(w);
  const cMint = await fixedBase(randomBelow(GRUMPKIN_ORDER));
  const recovery = randomBelow(FR_MODULUS - 1n) + 1n;
  const owner = await keyOwner(ak, nk.x, recovery);
  const psi = randomBelow(FR_MODULUS);
  const core = [1n, 0n, opts.conditions ?? 0n, owner, psi, 0n, cMint.x];
  const asset = 0xabcdn;
  const value = 1000n;
  const leaf = await hash(TAG.LEAF, [await hash(TAG.CORE, core), asset, value]);
  const leafIndex = (1n << BigInt(levels)) - 1n;
  const siblings = Array.from({ length: DEPTH }, (_, i) =>
    i < levels ? randomBelow(FR_MODULUS) : 0n,
  );
  let node = leaf;
  for (let i = 0; i < DEPTH; i++) {
    if (siblings[i] === 0n) continue;
    node = await hash(0n, [siblings[i], node, BigInt(i)]);
  }
  const savedAt = 1_000_000n;
  await (await harness.saveRoot(node, savedAt)).wait();
  await (
    await harness.declareEmergency(
      savedAt + (opts.savedAfterEmergency ? 0n : 1n),
    )
  ).wait();
  const nf = await nullifier(w, cMint, psi, leafIndex);
  const m = await hash(0n, [
    nf,
    BigInt(recipient.address),
    (await ethers.provider.getNetwork()).chainId,
    BigInt(await harness.getAddress()),
  ]);
  expect(await harness.exitMessage(nf, recipient.address)).to.equal(m);
  const sig = await sign(ask, m);
  const opening = {
    core,
    asset,
    value,
    leafIndex,
    cMintY: cMint.y,
  };
  const keys = { ak: pair(ak), nk: pair(nk), recovery };
  return {
    opening,
    siblings,
    keys,
    w,
    nk,
    cMint,
    sig: { r: sig.r, z: sig.z },
    recipient: recipient.address,
    nf,
    ask,
    ak,
    m,
  };
}

run("Break-glass exit: on-chain cost on the current note format", function () {
  this.timeout(600_000);

  it("scalar multiplication agrees with the wallet's Grumpkin code", async function () {
    const harness = await deployHarness();
    for (let i = 0; i < 3; i++) {
      const s = randomBelow(GRUMPKIN_ORDER);
      expect(
        await harness.scalarMul(GENERATOR.x, GENERATOR.y, s),
      ).to.deep.equal(pair(await fixedBase(s)));
      const p = await fixedBase(randomBelow(GRUMPKIN_ORDER));
      expect(await harness.scalarMul(p.x, p.y, s)).to.deep.equal(
        pair(await mul(p, s)),
      );
    }
    const two = await add(GENERATOR, GENERATOR);
    expect(await harness.scalarMul(GENERATOR.x, GENERATOR.y, 2n)).to.deep.equal(
      pair(two),
    );
  });

  it("accepts the wallet's Schnorr signature and the Chaum-Pedersen proof, refuses each forged one", async function () {
    const harness = await deployHarness();
    const ask = randomBelow(GRUMPKIN_ORDER);
    const ak = await fixedBase(ask);
    const m = randomBelow(FR_MODULUS);
    const sig = await sign(ask, m);
    expect(await schnorrVerify(ak, sig.raw, m)).to.equal(true);
    expect(await harness.verifySchnorr(pair(ak), sig, m)).to.equal(true);
    expect(await harness.verifySchnorr(pair(ak), sig, m + 1n)).to.equal(false);
    expect(
      await harness.verifySchnorr(pair(ak), { r: sig.r, z: sig.z + 1n }, m),
    ).to.equal(false);

    const w = randomBelow(GRUMPKIN_ORDER);
    const nk = await fixedBase(w);
    const c = await fixedBase(randomBelow(GRUMPKIN_ORDER));
    const proof = await equalityProof(w, nk, c);
    expect(await harness.verifyEquality(pair(nk), pair(c), proof)).to.equal(
      true,
    );
    const r = randomBelow(GRUMPKIN_ORDER);
    const a1 = await fixedBase(r);
    const wrongX = await mul(c, w + 1n);
    const a2 = await fixedBase(randomBelow(GRUMPKIN_ORDER));
    const ch =
      (await hash(0n, [
        DLEQ_DOMAIN,
        nk.x,
        c.x,
        wrongX.x,
        wrongX.y,
        a1.x,
        a1.y,
        a2.x,
        a2.y,
      ])) % GRUMPKIN_ORDER;
    const wrongShared = {
      x: pair(wrongX),
      a1: pair(a1),
      a2: pair(a2),
      s: (r + ch * w) % GRUMPKIN_ORDER,
    };
    expect(
      await harness.verifyEquality(pair(nk), pair(c), wrongShared),
    ).to.equal(false);
    const other = await equalityProof(w + 1n, nk, c);
    expect(await harness.verifyEquality(pair(nk), pair(c), other)).to.equal(
      false,
    );
    expect(
      await harness.verifyEquality(pair(nk), pair(c), {
        ...proof,
        s: (proof.s + 1n) % GRUMPKIN_ORDER,
      }),
    ).to.equal(false);
  });

  it("an exit returns the wallet's nullifier, spends it once, and refuses a wrong scalar, a late root and a rule note", async function () {
    const harness = await deployHarness();
    const c = await noteCase(harness, 20);
    const args = [
      c.opening,
      c.siblings,
      c.keys,
      c.w,
      c.sig,
      c.recipient,
    ] as const;
    expect(await harness.exit.staticCall(...args)).to.equal(c.nf);
    const proof = await equalityProof(c.w, c.nk, c.cMint);
    const hidden = [
      c.opening,
      c.siblings,
      c.keys,
      proof,
      c.sig,
      c.recipient,
    ] as const;
    expect(await harness.exitHidden.staticCall(...hidden)).to.equal(c.nf);
    await expect(
      harness.exit(c.opening, c.siblings, c.keys, c.w + 1n, c.sig, c.recipient),
    ).to.be.revertedWithCustomError(harness, "ScalarNotForKey");
    await expect(
      harness.exit(
        c.opening,
        c.siblings,
        c.keys,
        c.w,
        c.sig,
        ethers.ZeroAddress,
      ),
    ).to.be.revertedWithCustomError(harness, "BadSignature");
    await (await harness.exit(...args)).wait();
    await expect(harness.exit(...args))
      .to.be.revertedWithCustomError(harness, "AlreadySpent")
      .withArgs(c.nf);
    await expect(harness.exitHidden(...hidden))
      .to.be.revertedWithCustomError(harness, "AlreadySpent")
      .withArgs(c.nf);

    const late = await noteCase(harness, 20, { savedAfterEmergency: true });
    await expect(
      harness.exit(
        late.opening,
        late.siblings,
        late.keys,
        late.w,
        late.sig,
        late.recipient,
      ),
    ).to.be.revertedWithCustomError(harness, "RootNotBeforeEmergency");
    const rule = await noteCase(harness, 20, { conditions: 7n });
    await expect(
      harness.exit(
        rule.opening,
        rule.siblings,
        rule.keys,
        rule.w,
        rule.sig,
        rule.recipient,
      ),
    ).to.be.revertedWithCustomError(harness, "RuleNoteRefused");
  });

  it("gas: both nullifier forms at 32 and 20 nonzero siblings, the curve parts and one permutation", async function () {
    const harness = await deployHarness();
    const report: Record<string, string> = {};
    for (const levels of [32, 20]) {
      const a = await noteCase(harness, levels);
      const rc = await (
        await harness.exit(
          a.opening,
          a.siblings,
          a.keys,
          a.w,
          a.sig,
          a.recipient,
        )
      ).wait();
      report[`exit_revealed_levels_${levels}`] = rc!.gasUsed.toString();
      const b = await noteCase(harness, levels);
      const proof = await equalityProof(b.w, b.nk, b.cMint);
      const rh = await (
        await harness.exitHidden(
          b.opening,
          b.siblings,
          b.keys,
          proof,
          b.sig,
          b.recipient,
        )
      ).wait();
      report[`exit_hidden_levels_${levels}`] = rh!.gasUsed.toString();
    }
    const s = randomBelow(GRUMPKIN_ORDER);
    report.scalar_mul_tx = (
      await harness.scalarMul.estimateGas(GENERATOR.x, GENERATOR.y, s)
    ).toString();
    const ask = randomBelow(GRUMPKIN_ORDER);
    const ak = await fixedBase(ask);
    const sig = await sign(ask, 5n);
    report.schnorr_tx = (
      await harness.verifySchnorr.estimateGas(pair(ak), sig, 5n)
    ).toString();
    const w = randomBelow(GRUMPKIN_ORDER);
    const c = await fixedBase(randomBelow(GRUMPKIN_ORDER));
    report.equality_tx = (
      await harness.verifyEquality.estimateGas(
        pair(await fixedBase(w)),
        pair(c),
        await equalityProof(w, await fixedBase(w), c),
      )
    ).toString();
    const [yul, linked] = await harness.permutationCost(64n);
    report.permutation_yul = (yul / 64n).toString();
    report.permutation_linked = (linked / 64n).toString();
    console.log(`BREAK_GLASS_GAS ${JSON.stringify(report)}`);
  });
});
