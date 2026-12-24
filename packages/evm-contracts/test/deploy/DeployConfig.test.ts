import { expect } from "chai";
import { createHash } from "crypto";
import { ethers, network } from "hardhat";
import * as fs from "fs";
import * as path from "path";
import {
  DEPLOY_CONFIG_DIR,
  DeployConfigError,
  configReader,
  loadDeployConfig,
  parseDeployConfig,
  placeholders,
} from "../../scripts/deploy-config";
import {
  entryPolicyInputs,
  governanceDelays,
  guardInputs,
  shortGovernanceDelayAllowed,
} from "../../scripts/deploy";
import { predictSafeAddress } from "../../scripts/gov/safe";
import { installSafeStack } from "../../scripts/gov/install-safe-stack";

const SAFE_RUNTIME_FILE = path.join(
  __dirname,
  "../../scripts/gov/safe-v141-runtime.json",
);
/** The Sepolia test pool's role holders: Safe v1.4.1, salt nonce 0 (docs/deploy.md). */
const SEPOLIA_SAFES = {
  gov: {
    address: "0x8873E7c029287805C19BAA1b2B295926445FeBd1",
    threshold: 3,
    owners: [
      "0x938C3C66aDf5955DD14D494e9236cAf028A43FAF",
      "0x6B969AF63611E6F2DC279A94936529BCC5f26C18",
      "0x5534f4376DE1ad7EA703741Dc4849903044C86c2",
      "0x65575Ac2Ae849Ba382833b65c62Abe776da89e2B",
      "0x6f9Fc7A399eefB6Fb738F393552D51e48084363E",
    ],
  },
  guardian: {
    address: "0x84e12d21Bc14418d7e09d44C5e726fB327446F53",
    threshold: 2,
    owners: [
      "0x600a0187c5386C905A50F16FdD879dc1E0d516D9",
      "0x84ee95c196EDe7d9AF107EE06DB5c26D692a2D69",
      "0x33F6E95c60a644F38AfE079B01E13d72b50051d0",
    ],
  },
  council: {
    address: "0x68CDD0EafeA847C823635Ab3d66519932123E4C9",
    threshold: 3,
    owners: [
      "0xf4ff4b801EBA22a7920e1A4ed14aCF2CB8f277D8",
      "0xcB8C812C717E6142d5a94F14d05b6D11cA54A312",
      "0xaBFC522097ed620a2B26C8667B840B638E721EfB",
      "0xACbaadD955a28E40F44dAcF53f587Bc3aB173A28",
      "0xe382942814422fd11a0c25Ef1BC501dC5A4Afb62",
    ],
  },
  freeze: {
    address: "0x37871De5407cadAa2Efc3Ec63dD6DB026bbcAff6",
    threshold: 2,
    owners: [
      "0x3e85e9499c80A2B362dafeef897E8720604E5ef4",
      "0x525eEf2e6c47289C184BB640FF2379a7309b0162",
      "0xF6a6b7ef7946Daa624132F8aEB172fd783a12CB3",
    ],
  },
} as const;
const SEPOLIA_DEPLOYER = "0x8f5180dC1774d16777e8E2fbB124eCaAB0902f5C";
const HUSD = "0x3EDc4CdE13C5A1784E7e2b427094C473210356c8";
const HETH = "0x2426267d9458EA3BC88b01D23fB2A211A9da8E4A";

const doc = (
  inputs: Record<string, unknown>,
  extra: Record<string, unknown> = {},
): string =>
  JSON.stringify({ network: "localhost", chainId: 31337, inputs, ...extra });

describe("deploy config", function () {
  it("every committed network file parses and serves the network it is named after", function () {
    const files = fs
      .readdirSync(DEPLOY_CONFIG_DIR)
      .filter((f) => f.endsWith(".json"));
    expect(files).to.include.members([
      "hardhat.json",
      "localhost.json",
      "sepolia.json",
    ]);
    for (const file of files) {
      const config = loadDeployConfig(path.basename(file, ".json"), {});
      expect(config.network).to.equal(path.basename(file, ".json"));
    }
  });

  it("the local rehearsal and the Sepolia test pool open under an allowlist of their tokens", function () {
    const local = entryPolicyInputs(
      true,
      configReader(loadDeployConfig("localhost", {}), {
        ENTRY_CAPS: JSON.stringify({
          "0x00000000000000000000000000000000000000A1": "1",
        }),
      }),
    );
    expect(local.mode).to.equal("allowlist");
    const sepolia = entryPolicyInputs(
      false,
      configReader(loadDeployConfig("sepolia", {}), {}),
    );
    expect(sepolia.mode).to.equal("allowlist");
    expect([...sepolia.caps.keys()]).to.deep.equal([HUSD, HETH]);
  });

  it("carries the Sepolia test pool's chosen values, with no open choice left", function () {
    const sepolia = loadDeployConfig("sepolia", {});
    expect(sepolia.chainId).to.equal(11155111n);
    expect(placeholders(sepolia)).to.deep.equal([]);
    const read = configReader(sepolia, {
      COMPLIANCE_CEREMONY_FILE: "/tmp/t.json",
      KAGE_PREFLIGHT_FILE: "/tmp/k.json",
    });
    expect(read("GOV_SAFE")).to.equal(SEPOLIA_SAFES.gov.address);
    expect(read("GUARDIAN_SAFE")).to.equal(SEPOLIA_SAFES.guardian.address);
    expect(read("SECURITY_COUNCIL_SAFE")).to.equal(
      SEPOLIA_SAFES.council.address,
    );
    expect(read("GUARD_FREEZE_SAFE")).to.equal(SEPOLIA_SAFES.freeze.address);
    expect(governanceDelays(11155111n, read)).to.deep.equal({
      timelockMinDelay: 3600n,
      adminTransferDelay: 3600n,
    });
    expect(shortGovernanceDelayAllowed(11155111n, read)).to.equal(true);
    expect(read("KAGE_STAKING_TOKEN")).to.equal(HUSD);
    const entry = entryPolicyInputs(false, read);
    expect(entry.mode).to.equal("allowlist");
    expect([...entry.caps]).to.deep.equal([
      [HUSD, 25_000n * 10n ** 6n],
      [HETH, 8n * 10n ** 18n],
    ]);
    const guards = guardInputs(false, entry, 3600n, read);
    expect([...guards.depositCaps]).to.deep.equal([
      [HUSD, 1_000n * 10n ** 6n],
      [HETH, 3n * 10n ** 17n],
    ]);
    // Instant budget P/20 and daily limit P/4 of each pool cap.
    for (const [asset, cap] of entry.caps)
      expect(guards.outflowLimits.get(asset)).to.deep.equal({
        instant: cap / 20n,
        daily: cap / 4n,
      });
    expect(guards.exitQueueDelay).to.equal(24n * 3600n);
    expect(guards.freezeSafe).to.equal(SEPOLIA_SAFES.freeze.address);
    expect(guards.freezeSunsetSecs).to.equal(180n * 24n * 3600n);
    expect(guards.freezeKeyRoot).to.equal(null);
    expect(read("NOX_STACK")).to.equal("off");
    expect(JSON.parse(read("GAS_LIMITS") ?? "{}")).to.have.property("default");
  });

  it("names the published trigger note by the digest of its committed text", function () {
    const triggers = configReader(loadDeployConfig("sepolia", {}), {
      COMPLIANCE_CEREMONY_FILE: "/tmp/t.json",
    })("GUARD_FREEZE_TRIGGERS");
    const note = fs.readFileSync(
      path.join(__dirname, "../../../../docs/freeze-triggers.md"),
    );
    expect(triggers).to.equal(
      `docs/freeze-triggers.md in github.com/hisoka-io/darkpool, sha256 ${createHash("sha256").update(note).digest("hex")}`,
    );
  });

  it("the Sepolia Safes and test tokens sit at the addresses their owners and the deployer's first nonces give", async function () {
    const snapshot = (await ethers.provider.send("evm_snapshot", [])) as string;
    try {
      await installSafeStack(network.name, ethers.provider, SAFE_RUNTIME_FILE);
      for (const { address, threshold, owners } of Object.values(SEPOLIA_SAFES))
        expect(
          await predictSafeAddress(ethers.provider, { owners, threshold }, 0n),
        ).to.equal(address);
    } finally {
      await ethers.provider.send("evm_revert", [snapshot]);
    }
    const owners = Object.values(SEPOLIA_SAFES).flatMap((s) => s.owners);
    expect(new Set(owners).size).to.equal(owners.length);
    expect(
      ethers.getCreateAddress({ from: SEPOLIA_DEPLOYER, nonce: 0 }),
    ).to.equal(HUSD);
    expect(
      ethers.getCreateAddress({ from: SEPOLIA_DEPLOYER, nonce: 1 }),
    ).to.equal(HETH);
  });

  it("holds no key material: no input is a private key or a secret", function () {
    for (const file of fs.readdirSync(DEPLOY_CONFIG_DIR)) {
      const text = fs.readFileSync(path.join(DEPLOY_CONFIG_DIR, file), "utf8");
      expect(text).to.not.match(/0x[0-9a-fA-F]{64}/);
      expect(text).to.not.match(/SECRET/);
    }
  });

  it("refuses an unknown input, an unknown top-level key, a wrong shape and a network mismatch", function () {
    expect(() => parseDeployConfig("f", doc({ GOV_SAFEE: "0x1" }))).to.throw(
      DeployConfigError,
      "unknown input GOV_SAFEE",
    );
    expect(() => parseDeployConfig("f", doc({}, { rpc: "x" }))).to.throw(
      DeployConfigError,
      "unknown top-level key(s) rpc",
    );
    expect(() => parseDeployConfig("f", doc({ GOV_SAFE: ["0x1"] }))).to.throw(
      DeployConfigError,
      "unsupported shape",
    );
    expect(() =>
      parseDeployConfig("f", doc({ GAS_LIMITS: { default: "1" } })),
    ).to.throw(DeployConfigError, "unsupported shape");
    expect(() =>
      loadDeployConfig("sepolia", {
        DEPLOY_CONFIG: path.join(DEPLOY_CONFIG_DIR, "localhost.json"),
      }),
    ).to.throw(DeployConfigError, "serves network localhost");
  });

  it("reads fromEnv values at run time and refuses them unset", function () {
    const config = parseDeployConfig(
      "f",
      doc({ GOV_SAFE: { fromEnv: "GOV_SAFE" }, NOX_STACK: "off" }),
    );
    expect(configReader(config, { GOV_SAFE: "0xabc" })("GOV_SAFE")).to.equal(
      "0xabc",
    );
    expect(() => configReader(config, {})("GOV_SAFE")).to.throw(
      DeployConfigError,
      "reads GOV_SAFE from the environment, which is not set",
    );
  });

  it("refuses an input set in the environment that the file does not route there", function () {
    const config = parseDeployConfig("f", doc({ NOX_STACK: "off" }));
    expect(() => configReader(config, { NOX_STACK: "on" })).to.throw(
      DeployConfigError,
      "NOX_STACK set in the environment",
    );
    expect(() =>
      configReader(config, { TIMELOCK_MIN_DELAY_SECS: "0" }),
    ).to.throw(
      DeployConfigError,
      "TIMELOCK_MIN_DELAY_SECS set in the environment",
    );
  });

  it("refuses a placeholder anywhere in a value, an object entry included", function () {
    const config = parseDeployConfig(
      "f",
      doc({
        ENTRY_CAPS: {
          "0x000000000000000000000000000000000000dEaD": "[[JAY: cap amounts]]",
        },
      }),
    );
    expect(placeholders(config)).to.deep.equal([
      "ENTRY_CAPS=[[JAY: cap amounts]]",
    ]);
    expect(() => configReader(config, {})("ENTRY_CAPS")).to.throw(
      DeployConfigError,
      "still the placeholder",
    );
  });

  it("refuses an entry cap of 0 off the local chain, where it would list the asset uncapped", function () {
    const asset = "0x000000000000000000000000000000000000dEaD";
    const read = (cap: string) => {
      const inputs: Record<string, string> = {
        ENTRY_POLICY: "allowlist",
        ENTRY_CAPS: `{"${asset}":"${cap}"}`,
      };
      return (name: string): string | undefined => inputs[name];
    };
    expect(() => entryPolicyInputs(false, read("0"))).to.throw(
      "would list the asset uncapped",
    );
    expect(entryPolicyInputs(false, read("1")).caps.get(asset)).to.equal(1n);
    expect(entryPolicyInputs(true, read("0")).caps.get(asset)).to.equal(0n);
  });
});
