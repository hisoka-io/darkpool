import { expect } from "chai";
import { artifacts } from "hardhat";
import { Interface } from "ethers";
import { POOL_EVENTS, POOL_PASSIVE_EVENTS } from "@hisoka/wallets/state";

describe("DarkPool events: the wallet reader knows every one", function () {
  it("splits DarkPool's ABI events exactly into the reader's decoded and passive lists", async function () {
    const pool = new Interface((await artifacts.readArtifact("DarkPool")).abi);
    const signatures = (i: Interface) => {
      const out: string[] = [];
      i.forEachEvent((e) => out.push(e.format("full")));
      return out;
    };
    const declared = signatures(pool);
    const decoded = signatures(POOL_EVENTS);
    const passive = signatures(POOL_PASSIVE_EVENTS);
    expect(decoded.filter((s) => passive.includes(s))).to.deep.equal([]);
    expect([...decoded, ...passive].sort()).to.deep.equal([...declared].sort());
  });
});
