import { expect } from "chai";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { BN254_FR, deployStubbedPool } from "../helpers/settlementFixtures";

// Grumpkin: y^2 = x^3 - 17 over BN254 Fr. 2*G, computed off chain with barretenberg's curve parameters.
const TWO_G: readonly [bigint, bigint] = [
  3078034153852398078128400807926804309327113743808504829582559963737223069694n,
  12696890884641142049456609402511852099066095483298083855939691685001536962732n,
];
const G_Y = 17631683881184975370165255887551781615748388533673675138860n;

// Each fails y^2 == x^3 - 17 or the canonical range: (1, 2) and the all-zero encoding (0, 0) are off the curve, and a
// coordinate lifted by p aliases G above the field.
const REJECTED: readonly (readonly [string, bigint, bigint])[] = [
  ["(1, 2), off the curve", 1n, 2n],
  ["(0, 0)", 0n, 0n],
  ["G with y + p", 1n, G_Y + BN254_FR],
  ["G with x + p", 1n + BN254_FR, G_Y],
];

describe("Grumpkin point checks on the compliance key and the public memo owner", function () {
  it("rotateComplianceKey accepts a Grumpkin point", async function () {
    const { darkPool, upgrader } = await loadFixture(deployStubbedPool);
    await darkPool.connect(upgrader).rotateComplianceKey(TWO_G[0], TWO_G[1]);
    const [x, y, version] = await darkPool.complianceKey();
    expect([x, y, version]).to.deep.equal([TWO_G[0], TWO_G[1], 2n]);
  });

  for (const [label, x, y] of REJECTED) {
    it(`rotateComplianceKey rejects ${label}`, async function () {
      const { darkPool, upgrader } = await loadFixture(deployStubbedPool);
      await expect(
        darkPool.connect(upgrader).rotateComplianceKey(x, y),
      ).to.be.revertedWithCustomError(darkPool, "InvalidComplianceKeyPoint");
    });
  }

  it("publicTransfer accepts a Grumpkin owner point", async function () {
    const { darkPool, token } = await loadFixture(deployStubbedPool);
    await expect(
      darkPool.publicTransfer(
        TWO_G[0],
        TWO_G[1],
        await token.getAddress(),
        5n,
        0n,
        0n,
      ),
    ).to.not.be.reverted;
  });

  for (const [label, x, y] of REJECTED) {
    it(`publicTransfer rejects an owner at ${label}`, async function () {
      const { darkPool, token } = await loadFixture(deployStubbedPool);
      await expect(
        darkPool.publicTransfer(x, y, await token.getAddress(), 5n, 0n, 0n),
      ).to.be.revertedWithCustomError(darkPool, "InvalidMemoOwnerPoint");
    });
  }
});
