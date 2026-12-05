import { expect } from "chai";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import {
  assertShareMatches,
  parseShare,
  parseTranscript,
  serializeTranscript,
  verifyTranscript,
} from "@hisoka/wallets/threshold";
import {
  assertCompliancePublicKey,
  committeeShape,
  resolveComplianceKey,
  verifyComplianceCeremony,
  type CompliancePoint,
} from "../../scripts/deploy";
import { runComplianceCeremony } from "../../scripts/compliance-ceremony";
import { writeTestCeremony } from "../helpers/complianceCeremony";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import { COMPLIANCE_PK, HARDHAT_CHAIN_ID } from "../helpers/fixtures";

const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
// Grumpkin's generator (1, sqrt(-16)), y^2 = x^3 - 17 over BN254 Fr.
const G: CompliancePoint = [
  1n,
  17631683881184975370165255887551781615748388533673675138860n,
];

const KEY_ENV = [
  "COMPLIANCE_CEREMONY_FILE",
  "COMPLIANCE_PUBLIC_KEY_X",
  "COMPLIANCE_PUBLIC_KEY_Y",
  "LOCAL_TEST_COMPLIANCE_SECRET_KEY",
  "COMPLIANCE_SECRET_KEY",
  "COMPLIANCE_THRESHOLD",
  "COMPLIANCE_COMMITTEE_SIZE",
] as const;

function withEnv<T>(
  values: Partial<Record<(typeof KEY_ENV)[number], string>>,
  body: () => Promise<T>,
): Promise<T> {
  const saved = new Map(KEY_ENV.map((k) => [k, process.env[k]]));
  for (const k of KEY_ENV) delete process.env[k];
  Object.assign(process.env, values);
  return body().finally(() => {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });
}

async function refusal(body: () => unknown): Promise<string> {
  try {
    await body();
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  return "accepted";
}

describe("Compliance key sources and the Grumpkin ceremony", function () {
  this.timeout(120_000);

  it("assertCompliancePublicKey takes a Grumpkin point and refuses (0, 0), a lifted coordinate and an off-curve point", async function () {
    expect(await refusal(() => assertCompliancePublicKey(G))).to.equal(
      "accepted",
    );
    expect(
      await refusal(() => assertCompliancePublicKey([...COMPLIANCE_PK])),
    ).to.equal("accepted");
    expect(await refusal(() => assertCompliancePublicKey([0n, 0n]))).to.equal(
      "compliance public key is not on the Grumpkin curve.",
    );
    for (const lifted of [
      [G[0] + BN254_FR, G[1]],
      [G[0], G[1] + BN254_FR],
    ] as CompliancePoint[]) {
      expect(await refusal(() => assertCompliancePublicKey(lifted))).to.equal(
        "compliance public key has a coordinate outside BN254 Fr.",
      );
    }
    expect(await refusal(() => assertCompliancePublicKey([1n, 2n]))).to.equal(
      "compliance public key is not on the Grumpkin curve.",
    );
  });

  it("takes the key from a ceremony transcript and re-verifies it against the deploying chain", async function () {
    const { file, run } = await writeTestCeremony(HARDHAT_CHAIN_ID, 3, 5);
    const key = await withEnv({ COMPLIANCE_CEREMONY_FILE: file }, () =>
      resolveComplianceKey(HARDHAT_CHAIN_ID, true),
    );
    expect(key.source).to.equal("ceremony");
    expect(key.pk).to.deep.equal([
      run.transcript.complianceKey.x,
      run.transcript.complianceKey.y,
    ]);
    await verifyComplianceCeremony(key, HARDHAT_CHAIN_ID);
    expect(await refusal(() => verifyComplianceCeremony(key, 1n))).to.contain(
      "does not verify for chain id 1",
    );
    expect(committeeShape(key)).to.deep.equal({
      threshold: 3n,
      committeeSize: 5n,
    });
    expect(
      await withEnv(
        { COMPLIANCE_CEREMONY_FILE: file, COMPLIANCE_THRESHOLD: "2" },
        async () => refusal(() => committeeShape(key)),
      ),
    ).to.contain("disagrees with the ceremony transcript");

    const moved = parseTranscript(run.serialized);
    const forged = path.join(path.dirname(file), "forged.json");
    fs.writeFileSync(
      forged,
      serializeTranscript({
        ...moved,
        complianceKey: { x: G[0], y: G[1] },
      }),
    );
    const forgedKey = await withEnv({ COMPLIANCE_CEREMONY_FILE: forged }, () =>
      resolveComplianceKey(HARDHAT_CHAIN_ID, true),
    );
    expect(
      await refusal(() =>
        verifyComplianceCeremony(forgedKey, HARDHAT_CHAIN_ID),
      ),
    ).to.contain("does not verify");
  });

  it("refuses a second key source, a secret key, and a bare key off the test chains", async function () {
    const { file } = await writeTestCeremony(HARDHAT_CHAIN_ID, 2, 3);
    expect(
      await withEnv(
        {
          COMPLIANCE_CEREMONY_FILE: file,
          COMPLIANCE_PUBLIC_KEY_X: G[0].toString(),
          COMPLIANCE_PUBLIC_KEY_Y: G[1].toString(),
        },
        () => refusal(() => resolveComplianceKey(HARDHAT_CHAIN_ID, true)),
      ),
    ).to.contain("Set one compliance key source");
    expect(
      await withEnv({ COMPLIANCE_SECRET_KEY: "7" }, () =>
        refusal(() => resolveComplianceKey(HARDHAT_CHAIN_ID, true)),
      ),
    ).to.contain("COMPLIANCE_SECRET_KEY is not read");
    expect(
      await withEnv(
        {
          COMPLIANCE_PUBLIC_KEY_X: G[0].toString(),
          COMPLIANCE_PUBLIC_KEY_Y: G[1].toString(),
        },
        () => refusal(() => resolveComplianceKey(1n, false)),
      ),
    ).to.contain("takes the compliance key from a DKG ceremony transcript");
    expect(
      await withEnv(
        { COMPLIANCE_PUBLIC_KEY_X: "0", COMPLIANCE_PUBLIC_KEY_Y: "0" },
        () => refusal(() => resolveComplianceKey(HARDHAT_CHAIN_ID, true)),
      ),
    ).to.equal("compliance public key is not on the Grumpkin curve.");
  });

  it("the ceremony script writes a verifying transcript and one owner-only share file per member", async function () {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "compliance-run-"));
    const result = await runComplianceCeremony({
      chainId: HARDHAT_CHAIN_ID,
      networkName: "hardhat",
      threshold: 3,
      committeeSize: 5,
      sharesDir: path.join(root, "shares"),
      deploymentsDir: path.join(root, "deployments"),
    });
    const serialized = fs.readFileSync(result.transcriptFile, "utf8");
    const verified = await verifyTranscript(parseTranscript(serialized), {
      chainId: HARDHAT_CHAIN_ID,
    });
    expect([verified.complianceKey.x, verified.complianceKey.y]).to.deep.equal([
      ...result.complianceKey,
    ]);
    expect(result.shareFiles.length).to.equal(5);
    for (const f of result.shareFiles) {
      expect(fs.statSync(f).mode & 0o777).to.equal(0o600);
      assertShareMatches(
        parseShare(fs.readFileSync(f, "utf8")),
        verified,
        result.transcriptSha256,
      );
    }
    expect(
      await refusal(() =>
        runComplianceCeremony({
          chainId: 1n,
          networkName: "mainnet",
          threshold: 3,
          committeeSize: 5,
          sharesDir: path.join(root, "other"),
          deploymentsDir: path.join(root, "deployments"),
        }),
      ),
    ).to.contain("is not a test chain");
    expect(
      await refusal(() =>
        runComplianceCeremony({
          chainId: HARDHAT_CHAIN_ID,
          networkName: "hardhat",
          threshold: 3,
          committeeSize: 5,
          sharesDir: path.join(root, "deployments", "shares"),
          deploymentsDir: path.join(root, "deployments"),
        }),
      ),
    ).to.contain("overlaps the deployments directory");
  });

  it("the pool refuses (0, 0) and an off-curve key at initialize", async function () {
    for (const bad of [
      [0n, 0n],
      [1n, 2n],
    ] as const) {
      expect(
        await refusal(() => deployStubbedPool({ complianceKey: bad })),
      ).to.contain("InvalidComplianceKeyPoint");
    }
  });

  it("the pool takes the ceremony's key, one key only, through the timelocked rotation", async function () {
    const { darkPool, upgrader, pauser } = await loadFixture(deployStubbedPool);
    const { run } = await writeTestCeremony(HARDHAT_CHAIN_ID, 3, 5);
    const C = run.transcript.complianceKey;
    await expect(
      darkPool.connect(pauser).rotateComplianceKey(C.x, C.y),
    ).to.be.revertedWithCustomError(
      darkPool,
      "AccessControlUnauthorizedAccount",
    );
    await darkPool.connect(upgrader).rotateComplianceKey(C.x, C.y);
    const [x, y, version] = await darkPool.complianceKey();
    expect([x, y, version]).to.deep.equal([C.x, C.y, 2n]);
    const [px, py, pv] = await darkPool.previousComplianceKey();
    expect([px, py, pv]).to.deep.equal([
      COMPLIANCE_PK[0],
      COMPLIANCE_PK[1],
      1n,
    ]);
  });
});
