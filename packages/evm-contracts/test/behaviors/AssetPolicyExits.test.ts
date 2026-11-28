import { expect } from "chai";
import hre, { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { Base8, mulPointEscalar } from "@zk-kit/baby-jubjub";
import {
  PARENTS_HIDDEN,
  addressToFr,
  computeNullifier,
  packParents,
  publicKey,
  publicMemoId,
  toFr,
} from "@hisoka/wallets";
import * as frost from "@hisoka/wallets/frost";
import { frostAccountDkg } from "@hisoka/wallets/unsafe-sim";
import {
  type ProofData,
  proveJoin,
  provePublicClaim,
  proveSplit,
  proveTransfer,
  proveWithdraw,
  proveWithdrawMultisig,
} from "@hisoka/prover";
import {
  COMPLIANCE_PK,
  deployDarkPoolFixture,
  evenYEphemeral,
  makeDeposit,
  mintIncomingNote,
  mintSelfNote,
  newSeededTree,
  subgroupScalar,
  userSpendScalar,
} from "../helpers/fixtures";
import {
  buildMultisigNote,
  depositMultisig,
  frostSign,
} from "../helpers/frostMultisig";

const EXITS = [
  "withdraw",
  "withdrawMultisig",
  "publicClaim",
  "privateTransfer",
  "split",
  "join",
] as const;
type ExitEntry = (typeof EXITS)[number];

const HOSTILE = ["RevertingAssetPolicy", "GasBurningAssetPolicy"] as const;

// Notes and the memo exist before any policy does; each test then installs a policy that refuses everything.
async function poolWithNotes() {
  const ctx = await deployDarkPoolFixture();
  const { darkPool, token, alice } = ctx;
  const deposits = [];
  for (let i = 0; i < 5; i++) {
    deposits.push(await makeDeposit(darkPool, token, alice, 100n));
  }
  const account = await frostAccountDkg(5, 3, 0x41535345n);
  const assetFr = addressToFr(await token.getAddress());
  const multisig = await depositMultisig(
    darkPool,
    token,
    alice,
    100n,
    account.owner,
    assetFr,
    17n,
  );
  const claimSk = subgroupScalar(0xc1a1n);
  const claimPub = mulPointEscalar(Base8, claimSk.toBigInt());
  const memoValue = 30n;
  const memoSalt = 991n;
  await token.connect(alice).approve(await darkPool.getAddress(), memoValue);
  await darkPool
    .connect(alice)
    .publicTransfer(
      claimPub[0],
      claimPub[1],
      await token.getAddress(),
      memoValue,
      0n,
      memoSalt,
    );
  return {
    ...ctx,
    assetFr,
    deposits,
    account,
    multisig,
    claim: { sk: claimSk, pub: claimPub, value: memoValue, salt: memoSalt },
  };
}
type Pool = Awaited<ReturnType<typeof poolWithNotes>>;

let proofCache: Record<ExitEntry, ProofData> | undefined;

async function exitProofs(f: Pool): Promise<Record<ExitEntry, ProofData>> {
  if (proofCache !== undefined) return proofCache;
  const { assetFr, deposits, account, multisig, claim, alice, bob } = f;
  const tree = await newSeededTree();
  for (const d of deposits) await tree.insert(d.commitment);
  await tree.insert(multisig.commitment);
  const spend = deposits[0].spendScalar;
  const parentsOf = (leafIndex: number) =>
    packParents([{ leafIndex }, { leafIndex: 0 }]);

  const wChange = await mintSelfNote(
    evenYEphemeral(7919n),
    60n,
    spend,
    assetFr,
    parentsOf(1),
  );
  const withdraw = await proveWithdraw({
    withdrawValue: toFr(40n),
    recipient: addressToFr(bob.address),
    intentHash: toFr(0n),
    compliancePk: COMPLIANCE_PK,
    oldNote: deposits[0].built.note,
    spendScalar: spend,
    oldNoteIndex: 1,
    oldNotePath: tree.getMerklePath(1),
    changeNote: wChange.note,
    changeEph: wChange.eph,
  });

  const bobInKey = evenYEphemeral(15838n);
  const memo = await mintIncomingNote(
    evenYEphemeral(23757n),
    40n,
    publicKey(bobInKey),
    bobInKey,
    assetFr,
    PARENTS_HIDDEN,
  );
  const tChange = await mintSelfNote(
    evenYEphemeral(31676n),
    60n,
    spend,
    assetFr,
    parentsOf(2),
  );
  const privateTransfer = await proveTransfer({
    compliancePk: COMPLIANCE_PK,
    recipientInPub: publicKey(bobInKey),
    oldNote: deposits[1].built.note,
    spendScalar: spend,
    oldNoteIndex: 2,
    oldNotePath: tree.getMerklePath(2),
    memoNote: memo.note,
    memoEph: memo.eph,
    changeNote: tChange.note,
    changeEph: tChange.eph,
  });

  const s1 = await mintSelfNote(
    evenYEphemeral(39595n),
    30n,
    spend,
    assetFr,
    parentsOf(3),
  );
  const s2 = await mintSelfNote(
    evenYEphemeral(47514n),
    70n,
    spend,
    assetFr,
    parentsOf(3),
  );
  const split = await proveSplit({
    compliancePk: COMPLIANCE_PK,
    noteIn: deposits[2].built.note,
    spendScalar: spend,
    indexIn: 3,
    pathIn: tree.getMerklePath(3),
    noteOut1: s1.note,
    eph1: s1.eph,
    noteOut2: s2.note,
    eph2: s2.eph,
  });

  const joined = await mintSelfNote(
    evenYEphemeral(55433n),
    200n,
    spend,
    assetFr,
    packParents([{ leafIndex: 4 }, { leafIndex: 5 }]),
  );
  const join = await proveJoin({
    compliancePk: COMPLIANCE_PK,
    noteA: deposits[3].built.note,
    spendScalarA: spend,
    indexA: 4,
    pathA: tree.getMerklePath(4),
    noteB: deposits[4].built.note,
    spendScalarB: spend,
    indexB: 5,
    pathB: tree.getMerklePath(5),
    noteOut: joined.note,
    ephOut: joined.eph,
  });

  const msChangeEph = evenYEphemeral(63352n);
  const msChange = await buildMultisigNote(
    msChangeEph,
    60n,
    account.owner,
    assetFr,
    parentsOf(6),
  );
  const nullifier = await computeNullifier(multisig.psi, toFr(6n));
  const message = await frost.msgWithdraw({
    root: tree.getRoot().toBigInt(),
    nullifier: nullifier.toBigInt(),
    changeLeaf: msChange.commitment.toBigInt(),
    publicOut: 40n,
    asset: assetFr.toBigInt(),
    recipient: addressToFr(bob.address).toBigInt(),
    intentHash: 0n,
  });
  const { R, z } = await frostSign(
    account.gpk,
    account.shares,
    account.qual.slice(0, 3),
    message,
  );
  const withdrawMultisig = await proveWithdrawMultisig({
    withdrawValue: toFr(40n),
    recipient: addressToFr(bob.address),
    intentHash: toFr(0n),
    compliancePk: COMPLIANCE_PK,
    gpk: account.gpk,
    frostR: R,
    frostZ: toFr(z),
    oldNote: multisig.noteInput,
    oldNoteIndex: 6,
    oldNotePath: tree.getMerklePath(6),
    changeNote: msChange.noteInput,
    changeEph: msChangeEph,
  });

  const memoId = await publicMemoId(
    {
      assetId: assetFr,
      value: claim.value,
      timelock: 0n,
      salt: toFr(claim.salt),
    },
    claim.pub,
  );
  const claimed = await mintSelfNote(
    evenYEphemeral(71271n),
    claim.value,
    await userSpendScalar(alice.address),
    assetFr,
  );
  const publicClaim = await provePublicClaim({
    memoId,
    compliancePk: COMPLIANCE_PK,
    currentTimestamp: await time.latest(),
    val: toFr(claim.value),
    assetId: assetFr,
    timelock: toFr(0n),
    ownerX: toFr(claim.pub[0]),
    ownerY: toFr(claim.pub[1]),
    salt: toFr(claim.salt),
    recipientSk: claim.sk,
    noteOut: claimed.note,
    eph: claimed.eph,
  });

  proofCache = {
    withdraw,
    withdrawMultisig,
    publicClaim,
    privateTransfer,
    split,
    join,
  };
  return proofCache;
}

async function installHostile(f: Pool, kind: (typeof HOSTILE)[number]) {
  const policy = await (await ethers.getContractFactory(kind)).deploy();
  await f.darkPool
    .connect(f.deployer)
    .setAssetPolicy(await policy.getAddress());
  return policy;
}

describe("DarkPool asset policy: no spend or exit consults it", function () {
  for (const kind of HOSTILE) {
    describe(`with a ${kind} installed`, function () {
      for (const entry of EXITS) {
        it(`${entry} completes`, async function () {
          const f = await loadFixture(poolWithNotes);
          const proofs = await exitProofs(f);
          await installHostile(f, kind);
          const p = proofs[entry];
          const bobBefore = await f.token.balanceOf(f.bob.address);
          const leavesBefore = await f.darkPool.getNextLeafIndex();
          await expect(
            f.darkPool.connect(f.alice)[entry](p.proof, p.publicInputs),
          ).to.not.be.reverted;
          expect(await f.darkPool.getNextLeafIndex()).to.be.greaterThan(
            leavesBefore,
          );
          const paid = entry === "withdraw" || entry === "withdrawMultisig";
          expect(await f.token.balanceOf(f.bob.address)).to.equal(
            bobBefore + (paid ? 40n : 0n),
          );
        });
      }

      it("deposit and publicTransfer are refused, so the installed policy is live", async function () {
        const f = await loadFixture(poolWithNotes);
        const policy = await installHostile(f, kind);
        await f.token.connect(f.alice).approve(f.darkPool.getAddress(), 5n);
        const memo = () =>
          f.darkPool
            .connect(f.alice)
            .publicTransfer(
              f.claim.pub[0],
              f.claim.pub[1],
              f.token.getAddress(),
              5n,
              0n,
              1n,
            );
        const deposit = () => makeDeposit(f.darkPool, f.token, f.alice, 5n);
        for (const entry of [memo, deposit]) {
          if (kind === "RevertingAssetPolicy") {
            await expect(entry()).to.be.revertedWithCustomError(
              policy,
              "PolicyRefusesEverything",
            );
          } else {
            await expect(entry()).to.be.revertedWithoutReason();
          }
        }
      });
    });
  }
});

interface AstNode {
  nodeType?: string;
  name?: string;
  memberName?: string;
  kind?: string;
}

/** Every (enclosing DarkPool function, referenced name) pair in the compiled DarkPool source. */
async function darkPoolReferences(): Promise<
  { fn: string; nodeType: string; name: string }[]
> {
  const buildInfo = await hre.artifacts.getBuildInfo(
    "contracts/DarkPool.sol:DarkPool",
  );
  if (buildInfo === undefined) {
    throw new Error(
      "no build info for contracts/DarkPool.sol:DarkPool; run `npx hardhat compile`",
    );
  }
  const root: unknown = buildInfo.output.sources["contracts/DarkPool.sol"].ast;
  const found: { fn: string; nodeType: string; name: string }[] = [];
  const walk = (node: unknown, fn: string): void => {
    if (Array.isArray(node)) {
      for (const child of node) walk(child, fn);
      return;
    }
    if (node === null || typeof node !== "object") return;
    const n = node as AstNode;
    let enclosing = fn;
    if (
      n.nodeType === "FunctionDefinition" ||
      n.nodeType === "ModifierDefinition"
    ) {
      enclosing =
        n.name !== undefined && n.name !== "" ? n.name : (n.kind ?? "");
    }
    if (n.nodeType === "Identifier" && n.name !== undefined) {
      found.push({ fn: enclosing, nodeType: "Identifier", name: n.name });
    }
    if (n.nodeType === "MemberAccess" && n.memberName !== undefined) {
      found.push({
        fn: enclosing,
        nodeType: "MemberAccess",
        name: n.memberName,
      });
    }
    for (const value of Object.values(node)) walk(value, enclosing);
  };
  walk(root, "");
  return found;
}

function enclosingFunctions(
  refs: { fn: string; nodeType: string; name: string }[],
  nodeType: string,
  names: readonly string[],
): string[] {
  return [
    ...new Set(
      refs
        .filter((r) => r.nodeType === nodeType && names.includes(r.name))
        .map((r) => r.fn),
    ),
  ].sort();
}

describe("DarkPool asset policy: call sites in the compiled source", function () {
  it("only deposit and publicTransfer reach the policy, and every token pull goes through it", async function () {
    const refs = await darkPoolReferences();
    expect(
      enclosingFunctions(refs, "Identifier", ["_pullEntry"]),
    ).to.deep.equal(["deposit", "publicTransfer"]);
    expect(
      enclosingFunctions(refs, "MemberAccess", ["checkEntry"]),
    ).to.deep.equal(["_pullEntry"]);
    expect(
      enclosingFunctions(refs, "MemberAccess", [
        "safeTransferFrom",
        "transferFrom",
      ]),
    ).to.deep.equal(["_pullEntry"]);
    expect(
      enclosingFunctions(refs, "MemberAccess", ["safeTransfer", "transfer"]),
    ).to.deep.equal(["_withdraw"]);
    expect(
      enclosingFunctions(refs, "Identifier", ["_assetPolicyStorage"]),
    ).to.deep.equal(["_pullEntry", "assetPolicy", "setAssetPolicy"]);
  });
});
