import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { writeVerifierSlot } from "../helpers/fixtures";
import {
  BN254_FR,
  NO_BOUND,
  b32,
  deployController,
  deployStubbedPool,
} from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  ROOT_INDEX,
  STATEMENT_LENGTH,
  assetId,
  currentSpendWords,
  depositStatement,
  moduleContextIndex,
  moduleNullifierIndex,
  moduleRootIndex,
  moduleStatement,
  spendStatement,
  type CircuitId,
  type ModuleLayout,
} from "../helpers/statement";
import type { ReducingStubVerifier } from "../../typechain-types";

// The generated verifiers reject a public input >= the BN254 scalar field order, but a replacement verifier may
// reduce instead. DarkPool must then refuse the word itself, before verify, on every entrypoint.

type Entrypoint = "deposit" | "withdraw" | "privateTransfer" | "join" | "split";

const NOTE_SPEND: Record<
  Exclude<Entrypoint, "deposit" | "withdraw">,
  Exclude<CircuitId, 0>
> = {
  privateTransfer: CIRCUIT.TRANSFER,
  join: CIRCUIT.JOIN,
  split: CIRCUIT.SPLIT,
};
const CIRCUIT_OF: Record<Entrypoint, CircuitId> = {
  deposit: CIRCUIT.DEPOSIT,
  withdraw: CIRCUIT.WITHDRAW,
  ...NOTE_SPEND,
};

// The spend prefix: bound_params_hash, time word, ks_root, hook_root and the compliance key.
const SPEND_PREFIX = [0, 1, 2, 3, 4, 5];

/** Words checked against state before verify, so a non-canonical value fails there first. */
const PRE_CHECKED: Record<Entrypoint, number[]> = {
  // [0] bound_params_hash, [1,2] compliance.
  deposit: [0, 1, 2],
  // [6] recipient must fit 160 bits before verify.
  withdraw: [...SPEND_PREFIX, 6, ROOT_INDEX[CIRCUIT.WITHDRAW]],
  privateTransfer: [...SPEND_PREFIX, ROOT_INDEX[CIRCUIT.TRANSFER]],
  join: [...SPEND_PREFIX, ROOT_INDEX[CIRCUIT.JOIN]],
  split: [...SPEND_PREFIX, ROOT_INDEX[CIRCUIT.SPLIT]],
};

const RECIPIENT = 6;
const NULLIFIER = 8;

// Two parties, four outputs; the settle sweep runs with one module word, the reducing module with none.
const MODULE: ModuleLayout = { k: 2, m: 4, e: 1 };
const REDUCING_MODULE: ModuleLayout = { k: 2, m: 4, e: 0 };

async function fixture() {
  const pool = await deployStubbedPool();
  const { darkPool, token } = pool;
  await darkPool.deposit(
    "0x",
    await depositStatement(darkPool, await token.getAddress(), 100n),
    OPEN_CONTEXT,
  );
  await darkPool.checkpoint();
  const recipient = (await ethers.getSigners())[5].address;
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return {
    ...pool,
    recipient,
    asset: assetId(await token.getAddress(), chainId),
  };
}

type Fixture = Awaited<ReturnType<typeof fixture>>;

async function validVector(
  f: Fixture,
  entry: Entrypoint,
  opts: { recipient?: string; intent?: string } = {},
): Promise<string[]> {
  if (entry === "deposit")
    return depositStatement(f.darkPool, await f.token.getAddress(), 1n);
  const w = await currentSpendWords(f.darkPool, f.keystore);
  if (entry === "withdraw")
    return spendStatement(CIRCUIT.WITHDRAW, w, {
      recipient: opts.recipient ?? f.recipient,
      value: 1n,
      asset: f.asset,
      intent: opts.intent ?? ethers.ZeroHash,
    });
  return spendStatement(NOTE_SPEND[entry], w);
}

function call(
  f: Fixture,
  entry: Entrypoint,
  pi: string[],
  intent: string = ethers.ZeroHash,
) {
  if (entry === "withdraw")
    return f.darkPool.withdraw("0x", pi, OPEN_CONTEXT, intent);
  return f.darkPool[entry]("0x", pi, OPEN_CONTEXT);
}

function wordsUnderTest(entry: Entrypoint): number[] {
  const skip = new Set<number>(PRE_CHECKED[entry]);
  return Array.from(
    { length: STATEMENT_LENGTH[CIRCUIT_OF[entry]] },
    (_, i) => i,
  ).filter((i) => !skip.has(i));
}

/** Every party's time word, keystore root and hook root, the compliance key and the root: checked before verify. */
function modulePreChecked(layout: ModuleLayout): Set<number> {
  const skip = new Set<number>([4, 5, moduleRootIndex(layout)]);
  for (let p = 0; p < layout.k; p++) {
    const at = moduleContextIndex(p);
    for (const o of [1, 2, 3]) skip.add(at + o);
  }
  return skip;
}

async function registerModule(
  f: Fixture,
  verifier: string,
  layout: ModuleLayout,
) {
  const controller = await deployController(f.darkPool);
  await f.darkPool
    .connect(f.upgrader)
    .registerSettlementModule(
      await controller.getAddress(),
      verifier,
      layout.k,
      layout.m,
      layout.e,
      NO_BOUND,
      NO_BOUND,
    );
  return controller;
}

describe("canonical-field guard on every public-input word", function () {
  for (const entry of Object.keys(PRE_CHECKED) as Entrypoint[]) {
    it(`${entry}: each word lifted by p reverts NonCanonicalField under an accept-all verifier`, async function () {
      const f = await loadFixture(fixture);
      const base = await validVector(f, entry);
      for (const i of wordsUnderTest(entry)) {
        const pi = [...base];
        pi[i] = b32(BigInt(base[i]) + BN254_FR);
        await expect(
          call(f, entry, pi),
          `${entry} word ${i}`,
        ).to.be.revertedWithCustomError(f.darkPool, "NonCanonicalField");
      }
      const atP = [...base];
      atP[wordsUnderTest(entry)[0]] = b32(BN254_FR);
      await expect(call(f, entry, atP)).to.be.revertedWithCustomError(
        f.darkPool,
        "NonCanonicalField",
      );
      await expect(call(f, entry, base), `${entry} canonical`).to.not.be
        .reverted;
    });
  }

  it("withdraw: a recipient word with any bit above 160 reverts NonCanonicalRecipient before verify", async function () {
    const f = await loadFixture(fixture);
    const base = await validVector(f, "withdraw");
    const address = BigInt(base[RECIPIENT]);
    for (const bit of [160n, 200n, 253n]) {
      const pi = [...base];
      pi[RECIPIENT] = b32(address + (1n << bit));
      await expect(
        call(f, "withdraw", pi),
        `withdraw bit ${bit}`,
      ).to.be.revertedWithCustomError(f.darkPool, "NonCanonicalRecipient");
    }
    const maxAddress = await validVector(f, "withdraw", {
      recipient: ethers.getAddress(ethers.toBeHex((1n << 160n) - 1n, 20)),
    });
    await expect(call(f, "withdraw", maxAddress)).to.not.be.reverted;
  });

  it("withdraw: a nonzero intent_hash to a recipient without code reverts UnusedIntentHash", async function () {
    const f = await loadFixture(fixture);
    for (const intent of [1n, 1n << 200n, BN254_FR - 1n]) {
      // The statement binds the same intent, so the bound check passes and the recipient rule is what refuses it.
      const pi = await validVector(f, "withdraw", { intent: b32(intent) });
      await expect(
        call(f, "withdraw", pi, b32(intent)),
        `withdraw intent ${intent}`,
      ).to.be.revertedWithCustomError(f.darkPool, "UnusedIntentHash");
    }
    await expect(call(f, "withdraw", await validVector(f, "withdraw"))).to.not
      .be.reverted;
  });

  it("settle: each module word lifted by p reverts NonCanonicalField under an accept-all verifier", async function () {
    const f = await loadFixture(fixture);
    const controller = await registerModule(
      f,
      await f.stub.getAddress(),
      MODULE,
    );
    const base = moduleStatement(
      MODULE,
      await currentSpendWords(f.darkPool, f.keystore),
    );
    const skip = modulePreChecked(MODULE);
    for (let i = 0; i < base.length; i++) {
      if (skip.has(i)) continue;
      const pi = [...base];
      pi[i] = b32(BigInt(base[i]) + BN254_FR);
      await expect(
        controller.settle("0x", pi),
        `settle word ${i}`,
      ).to.be.revertedWithCustomError(f.darkPool, "NonCanonicalField");
    }
    await expect(controller.settle("0x", base)).to.not.be.reverted;
  });

  describe("under a verifier that reduces its inputs mod p", function () {
    async function reducingFixture() {
      const pool = await fixture();
      const reducing = (await (
        await ethers.getContractFactory("ReducingStubVerifier")
      ).deploy()) as unknown as ReducingStubVerifier;
      await (
        await writeVerifierSlot(
          pool.darkPool,
          pool.upgrader,
          CIRCUIT.WITHDRAW,
          await reducing.getAddress(),
        )
      ).wait();
      const controller = await registerModule(
        pool,
        await reducing.getAddress(),
        REDUCING_MODULE,
      );
      return { ...pool, reducing, controller };
    }

    it("a withdraw nullifier cannot be spent again as nf + p", async function () {
      const f = await loadFixture(reducingFixture);
      const pi = await validVector(f, "withdraw");
      await f.reducing.accept(pi);
      await call(f, "withdraw", pi);
      expect(await f.darkPool.isNullifierSpent(pi[NULLIFIER])).to.equal(true);

      const alias = [...pi];
      alias[NULLIFIER] = b32(BigInt(pi[NULLIFIER]) + BN254_FR);
      expect(await f.reducing.verify("0x", alias)).to.equal(true);
      await expect(call(f, "withdraw", alias)).to.be.revertedWithCustomError(
        f.darkPool,
        "NonCanonicalField",
      );
      expect(await f.darkPool.isNullifierSpent(alias[NULLIFIER])).to.equal(
        false,
      );
    });

    it("a withdraw cannot be redirected to recipient + p", async function () {
      const f = await loadFixture(reducingFixture);
      const pi = await validVector(f, "withdraw");
      await f.reducing.accept(pi);
      const redirected = [...pi];
      redirected[RECIPIENT] = b32(BigInt(pi[RECIPIENT]) + BN254_FR);
      expect(await f.reducing.verify("0x", redirected)).to.equal(true);
      // recipient + p always sets a bit above 160, so the recipient guard fires before the field guard.
      await expect(
        call(f, "withdraw", redirected),
      ).to.be.revertedWithCustomError(f.darkPool, "NonCanonicalRecipient");
    });

    it("a settled module nullifier cannot be spent again as nf + p", async function () {
      const f = await loadFixture(reducingFixture);
      const pi = moduleStatement(
        REDUCING_MODULE,
        await currentSpendWords(f.darkPool, f.keystore),
      );
      await f.reducing.accept(pi);
      await f.controller.settle("0x", pi);

      const nf = moduleNullifierIndex(REDUCING_MODULE);
      const alias = [...pi];
      alias[nf] = b32(BigInt(pi[nf]) + BN254_FR);
      alias[nf + 1] = b32(BigInt(pi[nf + 1]) + BN254_FR);
      expect(await f.reducing.verify("0x", alias)).to.equal(true);
      await expect(
        f.controller.settle("0x", alias),
      ).to.be.revertedWithCustomError(f.darkPool, "NonCanonicalField");
    });
  });
});

// Overflow leaves are covered above (every leaf word lifted by p). The tree refuses a zero leaf, which would
// otherwise collapse the lean hash and alias an empty subtree.
const OUTPUT_LEAVES: Record<Entrypoint, number[]> = {
  deposit: [3],
  withdraw: [11],
  privateTransfer: [8, 19],
  join: [9],
  split: [8, 15],
};

describe("zero-leaf guard on every insert path", function () {
  for (const entry of Object.keys(OUTPUT_LEAVES) as Entrypoint[]) {
    it(`${entry}: each zero output leaf reverts InvalidLeaf under an accept-all verifier`, async function () {
      const f = await loadFixture(fixture);
      const base = await validVector(f, entry);
      for (const i of OUTPUT_LEAVES[entry]) {
        const pi = [...base];
        pi[i] = b32(0n);
        await expect(
          call(f, entry, pi),
          `${entry} leaf word ${i}`,
        ).to.be.revertedWithCustomError(f.darkPool, "InvalidLeaf");
      }
      const before = await f.darkPool.getNextLeafIndex();
      await expect(call(f, entry, base)).to.not.be.reverted;
      expect(await f.darkPool.getNextLeafIndex()).to.equal(
        before + BigInt(OUTPUT_LEAVES[entry].length),
      );
    });
  }
});
