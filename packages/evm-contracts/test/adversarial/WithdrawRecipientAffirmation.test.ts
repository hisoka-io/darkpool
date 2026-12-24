import { expect } from "chai";
import { ethers } from "hardhat";
import type { HDNodeWallet } from "ethers";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import type { BundleExecutor } from "../../typechain-types";
import {
  deployStubbedPool,
  type StubbedPool,
} from "../helpers/settlementFixtures";
import { poolGuards } from "../helpers/poolGuards";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  assetId,
  b32,
  currentSpendWords,
  depositStatement,
  spendStatement,
} from "../helpers/statement";

// The pool runs accept-all verifiers here: the recipient's affirmation, not a proof, decides each pull.

const WITHDRAW = 40n;

async function deployRecipientsFixture() {
  const f = await deployStubbedPool();
  const token = await f.token.getAddress();
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, token, 10_000n),
    OPEN_CONTEXT,
  );
  await f.darkPool.checkpoint();
  // Holds no acceptWithdraw and no fallback, so the pool's callback finds nothing to call.
  const silent = await (await ethers.getContractFactory("MockTarget")).deploy();
  const wrongMagic = await (
    await ethers.getContractFactory("WrongMagicRecipient")
  ).deploy();
  const rejecting = await (
    await ethers.getContractFactory("RejectingRecipient")
  ).deploy();
  return {
    ...f,
    silent,
    wrongMagic,
    rejecting,
    asset: assetId(token, (await ethers.provider.getNetwork()).chainId),
  };
}

type Fixture = StubbedPool &
  Awaited<ReturnType<typeof deployRecipientsFixture>>;

async function withdrawTo(f: Fixture, recipient: string): Promise<string[]> {
  return spendStatement(
    CIRCUIT.WITHDRAW,
    await currentSpendWords(f.darkPool, f.keystore),
    { recipient, value: WITHDRAW, asset: f.asset, intent: ethers.ZeroHash },
  );
}

const exit = (f: Fixture, pi: string[]) =>
  f.darkPool.connect(f.user).withdraw("0x", pi, OPEN_CONTEXT, ethers.ZeroHash);

describe("Adversarial: contract recipients must affirm their own withdraw", function () {
  it("refuses a recipient that does not implement the interface", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const silent = await f.silent.getAddress();
    const pi = await withdrawTo(f, silent);
    await expect(exit(f, pi))
      .to.be.revertedWithCustomError(
        f.darkPool,
        "RecipientCannotAcceptWithdraw",
      )
      .withArgs(silent);
    expect(await f.darkPool.isNullifierSpent(pi[8])).to.equal(false);
    expect(await f.token.balanceOf(silent)).to.equal(0n);
  });

  it("refuses a recipient that answers with the wrong magic value", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const wrongMagic = await f.wrongMagic.getAddress();
    const pi = await withdrawTo(f, wrongMagic);
    await expect(exit(f, pi))
      .to.be.revertedWithCustomError(f.darkPool, "RecipientRejectedWithdraw")
      .withArgs(wrongMagic);
    expect(await f.darkPool.isNullifierSpent(pi[8])).to.equal(false);
    expect(await f.token.balanceOf(wrongMagic)).to.equal(0n);
  });

  it("refuses a recipient that reverts the affirmation", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const rejecting = await f.rejecting.getAddress();
    const pi = await withdrawTo(f, rejecting);
    await expect(exit(f, pi))
      .to.be.revertedWithCustomError(
        f.darkPool,
        "RecipientCannotAcceptWithdraw",
      )
      .withArgs(rejecting);
    expect(await f.darkPool.isNullifierSpent(pi[8])).to.equal(false);
  });

  it("pays an EOA recipient without asking anything", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const recipient = ethers.Wallet.createRandom().address;
    await exit(f, await withdrawTo(f, recipient));
    expect(await f.token.balanceOf(recipient)).to.equal(WITHDRAW);
  });
});

// NoteLib.INTENT_NO_CALL: the spender binds that the recipient is paid without being asked.
const NO_CALL = ethers.id("hisoka.howl.intent.no_call");

async function noCallTo(f: Fixture, recipient: string): Promise<string[]> {
  return spendStatement(
    CIRCUIT.WITHDRAW,
    await currentSpendWords(f.darkPool, f.keystore),
    { recipient, value: WITHDRAW, asset: f.asset, intent: NO_CALL },
  );
}

describe("A withdraw bound to pay without a call", function () {
  it("still lands after somebody deploys the smart account it pays, which a plain withdraw does not", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const account = ethers.getCreateAddress({
      from: f.user.address,
      nonce: await f.user.getNonce(),
    });
    const plain = await withdrawTo(f, account);
    const bound = await noCallTo(f, account);
    const land = (pi: string[], intent: string) =>
      f.darkPool.connect(f.admin).withdraw("0x", pi, OPEN_CONTEXT, intent);
    await f.darkPool
      .connect(f.admin)
      .withdraw.staticCall("0x", plain, OPEN_CONTEXT, ethers.ZeroHash);
    await f.darkPool
      .connect(f.admin)
      .withdraw.staticCall("0x", bound, OPEN_CONTEXT, NO_CALL);

    await (await ethers.getContractFactory("MockTarget", f.user)).deploy();
    expect(await ethers.provider.getCode(account)).to.not.equal("0x");
    await expect(land(plain, ethers.ZeroHash))
      .to.be.revertedWithCustomError(
        f.darkPool,
        "RecipientCannotAcceptWithdraw",
      )
      .withArgs(account);
    await expect(land(bound, NO_CALL)).to.changeTokenBalance(
      f.token,
      account,
      WITHDRAW,
    );
  });

  it("holds only for the proof that binds it", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const pi = await withdrawTo(f, await f.silent.getAddress());
    await expect(
      f.darkPool.withdraw("0x", pi, OPEN_CONTEXT, NO_CALL),
    ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
  });

  it("still asks a contract that pulls the withdraw itself, and the pool never pays itself", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const puller = await (
      await ethers.getContractFactory("ActionBatcher")
    ).deploy();
    const poolAddr = await f.darkPool.getAddress();
    const pullerAddr = await puller.getAddress();
    const pi = await noCallTo(f, pullerAddr);
    const data = f.darkPool.interface.encodeFunctionData("withdraw", [
      "0x",
      pi,
      OPEN_CONTEXT,
      NO_CALL,
    ]);
    await expect(puller.run([poolAddr], [data]))
      .to.be.revertedWithCustomError(
        f.darkPool,
        "RecipientCannotAcceptWithdraw",
      )
      .withArgs(pullerAddr);
    await expect(
      f.darkPool.withdraw(
        "0x",
        await noCallTo(f, poolAddr),
        OPEN_CONTEXT,
        NO_CALL,
      ),
    )
      .to.be.revertedWithCustomError(
        f.darkPool,
        "RecipientCannotAcceptWithdraw",
      )
      .withArgs(poolAddr);
  });

  it("leaves the tokens at the exit queue, the bundle executor or the WETH router, which refuse a plain withdraw", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const pool = await f.darkPool.getAddress();
    const token = await f.token.getAddress();
    const queue = await (
      await ethers.getContractFactory("ExitQueue")
    ).deploy(pool, 3600n);
    await poolGuards(f.darkPool)
      .connect(f.upgrader)
      .setExitQueue(await queue.getAddress());
    const executor = await (
      await ethers.getContractFactory("BundleExecutor")
    ).deploy(pool);
    const router = await (
      await ethers.getContractFactory("WethRouter")
    ).deploy(pool, token);
    for (const own of [queue, executor, router]) {
      const address = await own.getAddress();
      await expect(exit(f, await withdrawTo(f, address)))
        .to.be.revertedWithCustomError(
          f.darkPool,
          "RecipientCannotAcceptWithdraw",
        )
        .withArgs(address);
      await f.darkPool
        .connect(f.user)
        .withdraw("0x", await noCallTo(f, address), OPEN_CONTEXT, NO_CALL);
      expect(await f.token.balanceOf(address)).to.equal(WITHDRAW);
    }
    expect(await queue.owed(token)).to.equal(0n);
    expect(await queue.payoutCount()).to.equal(0n);
  });
});

// An EIP-7702 delegation indicator: 0xef0100, then the 20-byte delegate.
const EIP7702_PREFIX = "0xef0100";
const INTENT = ethers.id("delegated-recipient-intent");

async function delegatedSigner(
  funder: Fixture["user"],
  delegate: string,
): Promise<HDNodeWallet> {
  const account = ethers.Wallet.createRandom(ethers.provider);
  await funder.sendTransaction({
    to: account.address,
    value: ethers.parseEther("1"),
  });
  // The account sends its own authorization, so the tuple carries the nonce after this transaction's.
  const authorization = await account.authorize({
    address: delegate,
    nonce: (await account.getNonce()) + 1,
  });
  await (
    await account.sendTransaction({
      type: 4,
      to: funder.address,
      authorizationList: [authorization],
    })
  ).wait();
  return account;
}

async function delegatedEoa(
  funder: Fixture["user"],
  delegate: string,
): Promise<string> {
  return (await delegatedSigner(funder, delegate)).address;
}

async function intentWithdrawTo(
  f: Fixture,
  recipient: string,
): Promise<string[]> {
  return spendStatement(
    CIRCUIT.WITHDRAW,
    await currentSpendWords(f.darkPool, f.keystore),
    { recipient, value: WITHDRAW, asset: f.asset, intent: INTENT },
  );
}

describe("Adversarial: delegated EOA recipients", function () {
  it("pays an EIP-7702 delegated EOA without calling its delegate", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const recipient = await delegatedEoa(
      f.user,
      await f.rejecting.getAddress(),
    );
    const code = await ethers.provider.getCode(recipient);
    expect(ethers.dataSlice(code, 0, 3)).to.equal(EIP7702_PREFIX);
    expect(ethers.dataLength(code)).to.equal(23);
    const pi = await withdrawTo(f, recipient);
    await exit(f, pi);
    expect(await f.token.balanceOf(recipient)).to.equal(WITHDRAW);
    expect(await f.darkPool.isNullifierSpent(pi[8])).to.equal(true);
  });

  it("pays a delegated EOA that submits its own withdraw bound to pay without a call, and does not ask its delegate", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const account = await delegatedSigner(
      f.user,
      await f.rejecting.getAddress(),
    );
    const pi = await noCallTo(f, account.address);
    await f.darkPool.connect(account).withdraw("0x", pi, OPEN_CONTEXT, NO_CALL);
    expect(await f.token.balanceOf(account.address)).to.equal(WITHDRAW);
  });

  it("asks a delegated EOA's delegate to affirm an intent-bound withdraw", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const affirming = await (
      await ethers.getContractFactory("AffirmingRecipient")
    ).deploy();
    const recipient = await delegatedEoa(f.user, await affirming.getAddress());
    await f.darkPool
      .connect(f.user)
      .withdraw(
        "0x",
        await intentWithdrawTo(f, recipient),
        OPEN_CONTEXT,
        INTENT,
      );
    expect(await f.token.balanceOf(recipient)).to.equal(WITHDRAW);
  });

  it("refuses an intent-bound withdraw that a delegated EOA's delegate rejects", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const recipient = await delegatedEoa(
      f.user,
      await f.rejecting.getAddress(),
    );
    const pi = await intentWithdrawTo(f, recipient);
    await expect(
      f.darkPool.connect(f.user).withdraw("0x", pi, OPEN_CONTEXT, INTENT),
    )
      .to.be.revertedWithCustomError(
        f.darkPool,
        "RecipientCannotAcceptWithdraw",
      )
      .withArgs(recipient);
    expect(await f.darkPool.isNullifierSpent(pi[8])).to.equal(false);
  });
});

describe("Adversarial: delegation indicator recognition", function () {
  async function deployProbe() {
    return (await ethers.getContractFactory("DelegationProbe")).deploy();
  }
  const delegate = "0x00000000000000000000000000000000000a11ce";

  it("recognises the EIP-7702 and EIP-7851 indicators", async function () {
    const probe = await loadFixture(deployProbe);
    expect(
      await probe.isEoaDelegation(ethers.concat(["0xef0100", delegate])),
    ).to.equal(true);
    expect(
      await probe.isEoaDelegation(ethers.concat(["0xef0101", delegate])),
    ).to.equal(true);
  });

  it("tells the EIP-7702 indicator, whose ECDSA key still signs, from the rest", async function () {
    const probe = await loadFixture(deployProbe);
    expect(
      await probe.isEip7702Delegation(ethers.concat(["0xef0100", delegate])),
    ).to.equal(true);
    for (const code of [
      ethers.concat(["0xef0101", delegate]),
      ethers.concat(["0xef0100", delegate, "0x00"]),
      "0xef0200",
      "0x",
    ]) {
      expect(await probe.isEip7702Delegation(code), code).to.equal(false);
    }
  });

  it("keeps ECDSA only for no code and the EIP-7702 indicator", async function () {
    const probe = await loadFixture(deployProbe);
    for (const code of ["0x", ethers.concat(["0xef0100", delegate])]) {
      expect(await probe.holdsEcdsaKey(code), code).to.equal(true);
    }
    for (const code of [
      ethers.concat(["0xef0101", delegate]),
      ethers.concat(["0xef0100", delegate, "0x00"]),
      ethers.dataSlice(ethers.concat(["0xef0100", delegate]), 0, 22),
      ethers.concat(["0xef0102", delegate]),
      "0xef0200",
      "0x00",
      ethers.zeroPadValue("0x6000", 64),
    ]) {
      expect(await probe.holdsEcdsaKey(code), code).to.equal(false);
    }
  });

  it("reads an account's code into the same checks", async function () {
    const probe = await loadFixture(deployProbe);
    const [funder] = await ethers.getSigners();
    const delegated = await delegatedEoa(funder, delegate);
    const contract = await probe.getAddress();
    const shortCode = ethers.Wallet.createRandom().address;
    await ethers.provider.send("hardhat_setCode", [shortCode, "0x6000"]);
    const plain = ethers.Wallet.createRandom().address;
    for (const [account, delegatedEoaKind, ecdsa] of [
      [plain, false, true],
      [delegated, true, true],
      [shortCode, false, false],
      [contract, false, false],
    ] as const) {
      expect(await probe.isDelegatedEoaAt(account), account).to.equal(
        delegatedEoaKind,
      );
      expect(await probe.holdsEcdsaKeyAt(account), account).to.equal(ecdsa);
    }
  });

  it("treats every other code as contract code", async function () {
    const probe = await loadFixture(deployProbe);
    for (const code of [
      ethers.concat(["0xef0102", delegate]),
      ethers.concat(["0xef0200", delegate]),
      ethers.concat(["0xee0100", delegate]),
      ethers.concat(["0xef0100", delegate, "0x00"]),
      ethers.dataSlice(ethers.concat(["0xef0101", delegate]), 0, 22),
      "0xef0200",
      "0x",
    ]) {
      expect(await probe.isEoaDelegation(code), code).to.equal(false);
    }
  });
});

describe("Adversarial: BundleExecutor affirmation window", function () {
  async function deployProbeFixture() {
    const probe = await (
      await ethers.getContractFactory("PullProbeDarkPool")
    ).deploy();
    const executor = (await (
      await ethers.getContractFactory("BundleExecutor")
    ).deploy(await probe.getAddress())) as unknown as BundleExecutor;
    const token = await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("Probe", "PRB", 18);
    return { probe, executor, token };
  }

  async function pullArgs(
    executor: BundleExecutor,
    token: Awaited<ReturnType<typeof deployProbeFixture>>["token"],
  ) {
    const deadline = BigInt((await time.latest()) + 3600);
    const tokenAddr = await token.getAddress();
    const intent = await executor.intentHashOf([], deadline, [tokenAddr], []);
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const publicInputs: string[] = Array(18).fill(ethers.ZeroHash);
    publicInputs[6] = ethers.zeroPadValue(await executor.getAddress(), 32);
    publicInputs[10] = b32(assetId(tokenAddr, chainId));
    return { deadline, intent, publicInputs, tokenAddr };
  }

  it("affirms the pull its own execute opened", async function () {
    const { probe, executor, token } = await loadFixture(deployProbeFixture);
    const { deadline, intent, publicInputs, tokenAddr } = await pullArgs(
      executor,
      token,
    );
    await probe.setProbe(ethers.ZeroHash, intent);
    await expect(
      executor.execute(
        "0x",
        publicInputs,
        OPEN_CONTEXT,
        [],
        deadline,
        [tokenAddr],
        [],
      ),
    ).to.emit(executor, "BundleExecuted");
  });

  it("refuses a second pull raised inside that window on intent mismatch", async function () {
    const { probe, executor, token } = await loadFixture(deployProbeFixture);
    const { deadline, intent, publicInputs, tokenAddr } = await pullArgs(
      executor,
      token,
    );
    await probe.setProbe(ethers.ZeroHash, intent + 1n);
    await expect(
      executor.execute(
        "0x",
        publicInputs,
        OPEN_CONTEXT,
        [],
        deadline,
        [tokenAddr],
        [],
      ),
    ).to.be.revertedWithCustomError(executor, "IntentMismatch");
  });

  it("refuses an affirmation asked for outside any pull", async function () {
    const { executor } = await loadFixture(deployProbeFixture);
    await expect(
      executor.acceptWithdraw(ethers.ZeroHash, 0n),
    ).to.be.revertedWithCustomError(executor, "NotTheDarkPool");
  });
});
