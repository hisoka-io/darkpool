import { expect } from "chai";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import {
  DeployTargetError,
  LOCAL_CHAIN_ID,
  readSignerKey,
  resolveDeployTarget,
  type TargetInputs,
} from "../../scripts/deploy-target";

const SEPOLIA = 11155111n;

function inputs(overrides: Partial<TargetInputs> = {}): TargetInputs {
  return {
    chainId: LOCAL_CHAIN_ID,
    configChainId: LOCAL_CHAIN_ID,
    networkName: "localhost",
    networkHasAccounts: true,
    env: {},
    ...overrides,
  };
}

function keyFile(name: string, mode: number, key: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "deploy-key-"));
  const file = path.join(dir, name);
  fs.writeFileSync(file, key, { mode });
  fs.chmodSync(file, mode);
  return file;
}

describe("deploy target", function () {
  it("a default invocation reaches the local chain with its development account", function () {
    const target = resolveDeployTarget(inputs());
    expect(target.local).to.equal(true);
    expect(target.signer.kind).to.equal("local-account");
  });

  it("refuses a public chain without the flag naming it, whatever signer is supplied", function () {
    for (const env of [
      {},
      { DEPLOY_SIGNER_KEY_FILE: "/tmp/key" },
      { DEPLOY_TO_CHAIN_ID: "1", DEPLOY_SIGNER_KEY_FILE: "/tmp/key" },
      { DEPLOY_TO_CHAIN_ID: "31337", DEPLOY_SIGNER_KEY_FILE: "/tmp/key" },
    ]) {
      expect(() =>
        resolveDeployTarget(
          inputs({
            chainId: SEPOLIA,
            configChainId: SEPOLIA,
            networkName: "sepolia",
            networkHasAccounts: false,
            env,
          }),
        ),
      )
        .to.throw(DeployTargetError)
        .with.property("message")
        .that.contains(`DEPLOY_TO_CHAIN_ID=${SEPOLIA}`);
    }
  });

  it("refuses a public chain with the flag but no run-time signer, or with network accounts", function () {
    const sepolia = {
      chainId: SEPOLIA,
      configChainId: SEPOLIA,
      networkName: "sepolia",
    };
    expect(() =>
      resolveDeployTarget(
        inputs({
          ...sepolia,
          networkHasAccounts: false,
          env: { DEPLOY_TO_CHAIN_ID: "11155111" },
        }),
      ),
    ).to.throw(DeployTargetError, "needs a signer supplied at run time");
    expect(() =>
      resolveDeployTarget(
        inputs({
          ...sepolia,
          networkHasAccounts: true,
          env: {
            DEPLOY_TO_CHAIN_ID: "11155111",
            DEPLOY_SIGNER_KEY_FILE: "/tmp/key",
          },
        }),
      ),
    ).to.throw(DeployTargetError, "carries accounts in hardhat.config.ts");
    expect(() =>
      resolveDeployTarget(
        inputs({
          ...sepolia,
          networkHasAccounts: false,
          env: {
            DEPLOY_TO_CHAIN_ID: "11155111",
            DEPLOY_SIGNER_KEY_FILE: "/tmp/key",
            DEPLOY_SIGNER_RPC_URL: "http://127.0.0.1:1248",
            DEPLOY_SIGNER_ADDRESS: ethers.ZeroAddress,
          },
        }),
      ),
    ).to.throw(DeployTargetError, "not both");
  });

  it("accepts a public chain only with the flag and one run-time signer", function () {
    const base = {
      chainId: SEPOLIA,
      configChainId: SEPOLIA,
      networkName: "sepolia",
      networkHasAccounts: false,
    };
    const withKey = resolveDeployTarget(
      inputs({
        ...base,
        env: {
          DEPLOY_TO_CHAIN_ID: "11155111",
          DEPLOY_SIGNER_KEY_FILE: "/tmp/key",
        },
      }),
    );
    expect(withKey.local).to.equal(false);
    expect(withKey.signer).to.deep.equal({
      kind: "key-file",
      file: "/tmp/key",
    });
    const external = resolveDeployTarget(
      inputs({
        ...base,
        env: {
          DEPLOY_TO_CHAIN_ID: "11155111",
          DEPLOY_SIGNER_RPC_URL: "http://127.0.0.1:1248",
          DEPLOY_SIGNER_ADDRESS: "0x000000000000000000000000000000000000dead",
        },
      }),
    );
    expect(external.signer.kind).to.equal("external");
  });

  it("refuses a chain the config was not written for, and a flag naming another chain on the local one", function () {
    expect(() => resolveDeployTarget(inputs({ chainId: SEPOLIA }))).to.throw(
      DeployTargetError,
      "its deploy config names chain id 31337",
    );
    expect(() =>
      resolveDeployTarget(inputs({ env: { DEPLOY_TO_CHAIN_ID: "11155111" } })),
    ).to.throw(
      DeployTargetError,
      "names a chain other than the connected local chain",
    );
    expect(() =>
      resolveDeployTarget(
        inputs({ env: { DEPLOY_SIGNER_KEY_FILE: "/tmp/key" } }),
      ),
    ).to.throw(DeployTargetError, "signs with its development account");
  });

  describe("run-time key file", function () {
    const key = ethers.Wallet.createRandom().privateKey;

    it("reads a mode-600 key file outside the repository", function () {
      expect(readSignerKey(keyFile("deployer.key", 0o600, key))).to.equal(key);
    });

    it("refuses a key readable by group or others, a .env file, a file inside the repository, and a malformed key", function () {
      expect(() => readSignerKey(keyFile("deployer.key", 0o644, key))).to.throw(
        DeployTargetError,
        "restrict it to 600",
      );
      expect(() => readSignerKey(keyFile(".env", 0o600, key))).to.throw(
        DeployTargetError,
        "is a .env file",
      );
      expect(() => readSignerKey(keyFile("bad.key", 0o600, "0x1234"))).to.throw(
        DeployTargetError,
        "does not hold one 0x-prefixed 32-byte hex key",
      );
      const inside = path.join(__dirname, "deploy-target-key.tmp");
      fs.writeFileSync(inside, key, { mode: 0o600 });
      try {
        expect(() => readSignerKey(inside)).to.throw(
          DeployTargetError,
          "is inside the repository",
        );
      } finally {
        fs.rmSync(inside);
      }
    });

    it("refuses a key file in the main checkout when the run starts in a linked worktree", function () {
      const base = fs.mkdtempSync(path.join(os.tmpdir(), "deploy-wt-"));
      const main = path.join(base, "main");
      const gitDir = path.join(main, ".git", "worktrees", "wt");
      fs.mkdirSync(gitDir, { recursive: true });
      fs.writeFileSync(path.join(gitDir, "commondir"), "../..\n");
      const worktree = path.join(base, "wt");
      fs.mkdirSync(path.join(worktree, "scripts"), { recursive: true });
      fs.writeFileSync(path.join(worktree, ".git"), `gitdir: ${gitDir}\n`);
      const inMain = path.join(main, "no-commit", "deployer.key");
      fs.mkdirSync(path.dirname(inMain));
      fs.writeFileSync(inMain, key, { mode: 0o600 });
      fs.chmodSync(inMain, 0o600);
      const from = path.join(worktree, "scripts");
      try {
        expect(() => readSignerKey(inMain, from)).to.throw(
          DeployTargetError,
          "is inside the repository",
        );
        expect(
          readSignerKey(keyFile("deployer.key", 0o600, key), from),
        ).to.equal(key);
      } finally {
        fs.rmSync(base, { recursive: true });
      }
    });

    it("never echoes the key in an error", function () {
      for (const [name, mode] of [
        ["deployer.key", 0o644],
        [".env", 0o600],
      ] as const) {
        try {
          readSignerKey(keyFile(name, mode, key));
          expect.fail("the key file was accepted");
        } catch (e) {
          expect(String(e)).to.not.contain(key.slice(2));
        }
      }
    });
  });
});
