import { expect } from "chai";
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
import { entryPolicyInputs } from "../../scripts/deploy";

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

  it("keeps the Sepolia file closed until every open choice is made", function () {
    const sepolia = loadDeployConfig("sepolia", {});
    expect(sepolia.chainId).to.equal(11155111n);
    const open = placeholders(sepolia).map((p) => p.split("=")[1]);
    expect(new Set(open)).to.deep.equal(
      new Set([
        "[[JAY: role holders]]",
        "[[JAY: testnet delays]]",
        "[[JAY: testnet assets]]",
        "[[JAY: cap amounts]]",
        "[[JAY: outflow limit]]",
        "[[JAY: freeze triggers]]",
      ]),
    );
    const read = configReader(sepolia, {
      COMPLIANCE_CEREMONY_FILE: "/tmp/t.json",
    });
    expect(() => read("GOV_SAFE")).to.throw(
      DeployConfigError,
      "[[JAY: role holders]]",
    );
    expect(read("NOX_STACK")).to.equal("off");
    expect(JSON.parse(read("GAS_LIMITS") ?? "{}")).to.have.property("default");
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
