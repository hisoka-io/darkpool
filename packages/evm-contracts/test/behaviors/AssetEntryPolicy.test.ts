import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import type { AssetEntryPolicy, MockERC20 } from "../../typechain-types";

const ALLOWLIST = 0;
const DENYLIST = 1;

describe("AssetEntryPolicy: launch list, caps and roles", function () {
  async function deployPolicy(mode: number) {
    const [admin, guardian, holder, outsider] = await ethers.getSigners();
    const Policy = await ethers.getContractFactory("AssetEntryPolicy");
    const policy = (await Policy.deploy(
      0,
      admin.address,
      guardian.address,
      mode,
    )) as unknown as AssetEntryPolicy;
    const Token = await ethers.getContractFactory("MockERC20");
    const token = (await Token.deploy("A", "A", 18)) as unknown as MockERC20;
    const other = (await Token.deploy("B", "B", 6)) as unknown as MockERC20;
    return { policy, token, other, admin, guardian, holder, outsider };
  }
  const allowlistFixture = () => deployPolicy(ALLOWLIST);
  const denylistFixture = () => deployPolicy(DENYLIST);

  describe("construction", function () {
    it("starts in the requested mode, grants the guardian, and announces the mode", async function () {
      const { policy, admin, guardian } = await loadFixture(allowlistFixture);
      expect(await policy.mode()).to.equal(ALLOWLIST);
      expect(await policy.capsLifted()).to.equal(false);
      expect(await policy.owner()).to.equal(admin.address);
      expect(
        await policy.hasRole(await policy.GUARDIAN_ROLE(), guardian.address),
      ).to.equal(true);
      const tx = policy.deploymentTransaction();
      expect(tx).to.not.equal(null);
      await expect(tx!).to.emit(policy, "EntryModeSet").withArgs(ALLOWLIST);
    });

    it("refuses a zero guardian and a zero admin", async function () {
      const [admin] = await ethers.getSigners();
      const Policy = await ethers.getContractFactory("AssetEntryPolicy");
      await expect(
        Policy.deploy(0, admin.address, ethers.ZeroAddress, ALLOWLIST),
      ).to.be.revertedWithCustomError(Policy, "ZeroGuardian");
      await expect(
        Policy.deploy(0, ethers.ZeroAddress, admin.address, ALLOWLIST),
      ).to.be.revertedWithCustomError(
        Policy,
        "AccessControlInvalidDefaultAdmin",
      );
    });
  });

  describe("allowlist mode", function () {
    it("refuses an asset never allowlisted, and admits it once allowlisted", async function () {
      const { policy, token } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await expect(policy.checkEntry(asset, 1n))
        .to.be.revertedWithCustomError(policy, "EntryNotAllowlisted")
        .withArgs(asset);
      await expect(policy.allowAsset(asset))
        .to.emit(policy, "AssetAllowed")
        .withArgs(asset);
      await policy.checkEntry(asset, 10n ** 30n);
    });

    it("a disallowed asset is refused again", async function () {
      const { policy, token, guardian } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await expect(policy.connect(guardian).disallowAsset(asset))
        .to.emit(policy, "AssetDisallowed")
        .withArgs(asset, guardian.address);
      await expect(policy.checkEntry(asset, 1n)).to.be.revertedWithCustomError(
        policy,
        "EntryNotAllowlisted",
      );
    });

    it("a denial wins over an allowlisting", async function () {
      const { policy, token, guardian } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.connect(guardian).denyAsset(asset);
      await expect(policy.checkEntry(asset, 1n))
        .to.be.revertedWithCustomError(policy, "EntryDenied")
        .withArgs(asset);
      await expect(policy.undenyAsset(asset))
        .to.emit(policy, "AssetUndenied")
        .withArgs(asset);
      await policy.checkEntry(asset, 1n);
    });

    it("refuses to allowlist the zero address", async function () {
      const { policy } = await loadFixture(allowlistFixture);
      await expect(
        policy.allowAsset(ethers.ZeroAddress),
      ).to.be.revertedWithCustomError(policy, "ZeroAsset");
      await expect(
        policy.setCaps(ethers.ZeroAddress, 1n, 1n),
      ).to.be.revertedWithCustomError(policy, "ZeroAsset");
    });
  });

  describe("denylist mode", function () {
    it("admits any asset that is not denied, and refuses a denied one", async function () {
      const { policy, token, other, guardian } =
        await loadFixture(denylistFixture);
      const asset = await token.getAddress();
      await policy.checkEntry(asset, 1n);
      await policy.checkEntry(await other.getAddress(), 1n);
      await expect(policy.connect(guardian).denyAsset(asset))
        .to.emit(policy, "AssetDenied")
        .withArgs(asset, guardian.address);
      await expect(policy.checkEntry(asset, 1n))
        .to.be.revertedWithCustomError(policy, "EntryDenied")
        .withArgs(asset);
      await policy.checkEntry(await other.getAddress(), 1n);
    });

    it("a switch to the allowlist refuses every unlisted asset, and back admits them", async function () {
      const { policy, token } = await loadFixture(denylistFixture);
      const asset = await token.getAddress();
      await expect(policy.setMode(ALLOWLIST))
        .to.emit(policy, "EntryModeSet")
        .withArgs(ALLOWLIST);
      await expect(policy.checkEntry(asset, 1n)).to.be.revertedWithCustomError(
        policy,
        "EntryNotAllowlisted",
      );
      await policy.setMode(DENYLIST);
      await policy.checkEntry(asset, 1n);
    });

    it("a denial survives a mode switch in both directions", async function () {
      const { policy, token } = await loadFixture(denylistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.denyAsset(asset);
      await policy.setMode(ALLOWLIST);
      await expect(policy.checkEntry(asset, 1n)).to.be.revertedWithCustomError(
        policy,
        "EntryDenied",
      );
      await policy.setMode(DENYLIST);
      await expect(policy.checkEntry(asset, 1n)).to.be.revertedWithCustomError(
        policy,
        "EntryDenied",
      );
    });
  });

  describe("caps in raw token units: one entry, and the calling pool's balance", function () {
    const MAX = (1n << 128n) - 1n;

    it("admits an entry that lands exactly on the pool cap and refuses one unit more", async function () {
      const { policy, token, holder } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, MAX, 1_000n);
      await token.mint(holder.address, 400n);
      await policy.connect(holder).checkEntry(asset, 600n);
      await expect(policy.connect(holder).checkEntry(asset, 601n))
        .to.be.revertedWithCustomError(policy, "EntryCapExceeded")
        .withArgs(asset, 1_000n, 400n, 601n);
    });

    it("admits one entry of exactly the deposit cap and refuses one unit more, whatever the pool holds", async function () {
      const { policy, token, holder } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await expect(policy.setCaps(asset, 700n, 10_000n))
        .to.emit(policy, "AssetCapsSet")
        .withArgs(asset, 700n, 10_000n, (await ethers.getSigners())[0].address);
      await policy.connect(holder).checkEntry(asset, 700n);
      await expect(policy.connect(holder).checkEntry(asset, 701n))
        .to.be.revertedWithCustomError(policy, "EntryAboveDepositCap")
        .withArgs(asset, 700n, 701n);
      await token.mint(holder.address, 9_000n);
      await policy.connect(holder).checkEntry(asset, 700n);
    });

    it("bounds one entry, not one depositor: entries each under the deposit cap fill the pool to its cap", async function () {
      const { policy, token, holder } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, 100n, 250n);
      for (const step of [100n, 100n, 50n]) {
        await policy.connect(holder).checkEntry(asset, step);
        await token.mint(holder.address, step);
      }
      await expect(
        policy.connect(holder).checkEntry(asset, 1n),
      ).to.be.revertedWithCustomError(policy, "EntryCapExceeded");
    });

    it("checks a completion against the balance that already holds it: exactly the cap passes, one unit more refuses", async function () {
      const { policy, token, other, holder } =
        await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, MAX, 1_000n);
      await token.mint(holder.address, 1_000n);
      await policy.connect(holder).checkCompletion(asset, 600n, 1);
      await token.mint(holder.address, 1n);
      await expect(policy.connect(holder).checkCompletion(asset, 600n, 1))
        .to.be.revertedWithCustomError(policy, "EntryCapExceeded")
        .withArgs(asset, 1_000n, 1_001n, 600n);
      await expect(
        policy.connect(holder).checkCompletion(await other.getAddress(), 1n, 1),
      ).to.be.revertedWithCustomError(policy, "EntryNotAllowlisted");
      await policy.denyAsset(asset);
      await expect(
        policy.connect(holder).checkCompletion(asset, 1n, 1),
      ).to.be.revertedWithCustomError(policy, "EntryDenied");
    });

    it("counts a completion once against the deposit cap", async function () {
      const { policy, token, holder } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, 500n, 10_000n);
      await token.mint(holder.address, 500n);
      await policy.connect(holder).checkCompletion(asset, 500n, 1);
      await token.mint(holder.address, 1n);
      await expect(policy.connect(holder).checkCompletion(asset, 501n, 1))
        .to.be.revertedWithCustomError(policy, "EntryAboveDepositCap")
        .withArgs(asset, 500n, 501n);
    });

    it("a completion of more than one core needs the allowlist: refused in denylist mode at any count above one", async function () {
      const { policy, token, other, holder } =
        await loadFixture(denylistFixture);
      const asset = await token.getAddress();
      await policy.connect(holder).checkCompletion(asset, 1n, 1);
      for (const cores of [2, 4]) {
        await expect(policy.connect(holder).checkCompletion(asset, 1n, cores))
          .to.be.revertedWithCustomError(policy, "CompletionNeedsAllowlist")
          .withArgs(cores);
      }
      await policy.allowAsset(asset);
      await expect(policy.connect(holder).checkCompletion(asset, 1n, 2))
        .to.be.revertedWithCustomError(policy, "CompletionNeedsAllowlist")
        .withArgs(2);
      await policy.denyAsset(holder.address);
      await expect(
        policy.connect(holder).checkCompletion(holder.address, 1n, 2),
      )
        .to.be.revertedWithCustomError(policy, "CompletionNeedsAllowlist")
        .withArgs(2);
      await policy.setMode(ALLOWLIST);
      await policy.connect(holder).checkCompletion(asset, 1n, 2);
      await expect(
        policy.connect(holder).checkCompletion(await other.getAddress(), 1n, 2),
      ).to.be.revertedWithCustomError(policy, "EntryNotAllowlisted");
    });

    it("refuses a single entry above the pool cap without overflowing", async function () {
      const { policy, token, holder } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, MAX, 1_000n);
      await expect(policy.connect(holder).checkEntry(asset, 1_001n))
        .to.be.revertedWithCustomError(policy, "EntryCapExceeded")
        .withArgs(asset, 1_000n, 0n, 1_001n);
      await expect(
        policy.connect(holder).checkEntry(asset, ethers.MaxUint256),
      ).to.be.revertedWithCustomError(policy, "EntryAboveDepositCap");
    });

    it("a cap of zero refuses every entry; an asset never capped is uncapped", async function () {
      const { policy, token, other, holder } =
        await loadFixture(denylistFixture);
      await policy
        .connect(holder)
        .checkEntry(await other.getAddress(), 10n ** 30n);
      await policy.setCaps(await token.getAddress(), 0n, 0n);
      await expect(
        policy.connect(holder).checkEntry(await token.getAddress(), 1n),
      ).to.be.revertedWithCustomError(policy, "EntryAboveDepositCap");
    });

    it("measures the calling contract's own balance, never another pool's or the transaction origin's", async function () {
      const { policy, token, holder } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, MAX, 1_000n);
      const Caller = await ethers.getContractFactory("AssetPolicyCaller");
      const fullPool = await Caller.deploy();
      const emptyPool = await Caller.deploy();
      await token.mint(await fullPool.getAddress(), 1_000n);
      await expect(
        fullPool
          .connect(holder)
          .checkEntry(await policy.getAddress(), asset, 1n),
      )
        .to.be.revertedWithCustomError(policy, "EntryCapExceeded")
        .withArgs(asset, 1_000n, 1_000n, 1n);
      await token.mint(holder.address, 1_000n);
      await emptyPool
        .connect(holder)
        .checkEntry(await policy.getAddress(), asset, 1_000n);
    });

    it("caps one asset without touching another", async function () {
      const { policy, token, other, holder } =
        await loadFixture(allowlistFixture);
      await policy.allowAsset(await token.getAddress());
      await policy.setCaps(await token.getAddress(), MAX, 10n);
      await policy.allowAsset(await other.getAddress());
      await token.mint(holder.address, 10n);
      await expect(
        policy.connect(holder).checkEntry(await token.getAddress(), 1n),
      ).to.be.revertedWithCustomError(policy, "EntryCapExceeded");
      await policy.connect(holder).checkEntry(await other.getAddress(), 1n);
    });

    it("applies a cap in denylist mode to the asset that carries one", async function () {
      const { policy, token, other, holder } =
        await loadFixture(denylistFixture);
      const asset = await token.getAddress();
      await policy.setCaps(asset, MAX, 5n);
      await expect(
        policy.connect(holder).checkEntry(asset, 6n),
      ).to.be.revertedWithCustomError(policy, "EntryCapExceeded");
      await policy.connect(holder).checkEntry(await other.getAddress(), 6n);
    });

    it("liftCaps ends both caps for good and cannot run twice; denials still hold", async function () {
      const { policy, token, holder, guardian } =
        await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, 1n, 1n);
      await expect(policy.liftCaps()).to.emit(policy, "CapsLifted");
      expect(await policy.capsLifted()).to.equal(true);
      await policy.connect(holder).checkEntry(asset, 10n ** 30n);
      await policy.connect(guardian).lowerCaps(asset, 0n, 0n);
      await policy.connect(holder).checkEntry(asset, 10n ** 30n);
      await expect(policy.liftCaps()).to.be.revertedWithCustomError(
        policy,
        "CapsAlreadyLifted",
      );
      await policy.connect(guardian).denyAsset(asset);
      await expect(
        policy.connect(holder).checkEntry(asset, 1n),
      ).to.be.revertedWithCustomError(policy, "EntryDenied");
    });

    it("ruleOf reads back the stored rule", async function () {
      const { policy, token } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      const read = async () => {
        const r = await policy.ruleOf(asset);
        return [r.allowed, r.denied, r.capped, r.depositCap, r.poolCap];
      };
      expect(await read()).to.deep.equal([false, false, false, 0n, 0n]);
      await policy.allowAsset(asset);
      await policy.setCaps(asset, 3n, 7n);
      await policy.denyAsset(asset);
      expect(await read()).to.deep.equal([true, true, true, 3n, 7n]);
    });
  });

  describe("cap steps: up through the admin, down at once by the guardian", function () {
    it("the guardian lowers both caps at once, and the lower caps apply to the next entry", async function () {
      const { policy, token, guardian, holder } =
        await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, 1_000n, 25_000n);
      await expect(policy.connect(guardian).lowerCaps(asset, 400n, 5_000n))
        .to.emit(policy, "AssetCapsSet")
        .withArgs(asset, 400n, 5_000n, guardian.address);
      await expect(policy.connect(holder).checkEntry(asset, 401n))
        .to.be.revertedWithCustomError(policy, "EntryAboveDepositCap")
        .withArgs(asset, 400n, 401n);
      await policy.connect(holder).checkEntry(asset, 400n);
    });

    it("the guardian cannot raise either cap, even by one unit, and an equal step is no raise", async function () {
      const { policy, token, guardian } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.setCaps(asset, 1_000n, 25_000n);
      await expect(policy.connect(guardian).lowerCaps(asset, 1_001n, 1n))
        .to.be.revertedWithCustomError(policy, "CapRaiseRefused")
        .withArgs(asset, 1_001n, 1n);
      await expect(policy.connect(guardian).lowerCaps(asset, 1n, 25_001n))
        .to.be.revertedWithCustomError(policy, "CapRaiseRefused")
        .withArgs(asset, 1n, 25_001n);
      await policy.connect(guardian).lowerCaps(asset, 1_000n, 25_000n);
    });

    it("the guardian may cap an asset never capped, and may close it with zero", async function () {
      const { policy, token, guardian, holder } =
        await loadFixture(denylistFixture);
      const asset = await token.getAddress();
      await policy.connect(guardian).lowerCaps(asset, 0n, 0n);
      await expect(
        policy.connect(holder).checkEntry(asset, 1n),
      ).to.be.revertedWithCustomError(policy, "EntryAboveDepositCap");
    });

    it("the admin steps caps up; an outsider can neither lower nor raise", async function () {
      const { policy, token, holder, outsider } =
        await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, 100n, 1_000n);
      await policy.setCaps(asset, 500n, 5_000n);
      await policy.connect(holder).checkEntry(asset, 500n);
      await expect(policy.connect(outsider).lowerCaps(asset, 0n, 0n))
        .to.be.revertedWithCustomError(policy, "NotGuardianOrAdmin")
        .withArgs(outsider.address);
    });
  });

  describe("roles: the guardian can only restrict", function () {
    it("the guardian cannot allowlist, undeny, set a cap, switch mode or lift caps", async function () {
      const { policy, token, guardian } = await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      const adminRole = await policy.DEFAULT_ADMIN_ROLE();
      const loosening = [
        () => policy.connect(guardian).allowAsset(asset),
        () => policy.connect(guardian).undenyAsset(asset),
        () => policy.connect(guardian).setCaps(asset, 1n, 1n),
        () => policy.connect(guardian).setMode(DENYLIST),
        () => policy.connect(guardian).liftCaps(),
      ];
      for (const call of loosening) {
        await expect(call())
          .to.be.revertedWithCustomError(
            policy,
            "AccessControlUnauthorizedAccount",
          )
          .withArgs(guardian.address, adminRole);
      }
    });

    it("an outsider can neither deny nor disallow; the admin can do both", async function () {
      const { policy, token, outsider, admin } =
        await loadFixture(allowlistFixture);
      const asset = await token.getAddress();
      await expect(policy.connect(outsider).denyAsset(asset))
        .to.be.revertedWithCustomError(policy, "NotGuardianOrAdmin")
        .withArgs(outsider.address);
      await expect(policy.connect(outsider).disallowAsset(asset))
        .to.be.revertedWithCustomError(policy, "NotGuardianOrAdmin")
        .withArgs(outsider.address);
      await expect(policy.connect(admin).denyAsset(asset))
        .to.emit(policy, "AssetDenied")
        .withArgs(asset, admin.address);
      await expect(policy.connect(admin).disallowAsset(asset))
        .to.emit(policy, "AssetDisallowed")
        .withArgs(asset, admin.address);
    });
  });
});
