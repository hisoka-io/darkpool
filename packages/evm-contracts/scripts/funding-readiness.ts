/**
 * Whether a deployment may take funds, read from chain state against the record deploy.ts wrote. The deploy queues
 * every addition the deployer may not make as one Timelock batch; the pool opens for funds only once that batch has
 * executed and each of its effects holds:
 *   - the Timelock operation of the recorded batch is done;
 *   - the registry holds a standby keystore (the one the deploy seeded, or any later replacement governance set)
 *     whose predecessor is the keystore the pool spends through and whose seed root is still a recent root of that
 *     keystore (otherwise a failover would revive keys rotated since the seed);
 *   - with an entry policy, the pool consults the recorded policy and every recorded asset is admitted at its pool cap
 *     and its per-deposit cap;
 *   - the pool pays through the recorded exit queue, each recorded asset's outflow limits hold, and a recorded freeze
 *     Safe holds the freeze;
 *   - with a queued Kage registration, the pool holds the settlement module on the recorded verifier and the registry
 *     maps that verifier to the module.
 *
 * Env:
 *   DEPLOYMENT_RECORD  the record deploy.ts wrote (default deployments/<network>-latest.json)
 *
 * Usage:
 *   npx hardhat run scripts/funding-readiness.ts --network <net>
 * Prints one line per check and exits non-zero unless every check holds. Read calls only.
 */

import { ethers, network } from "hardhat";
import * as path from "path";
import type { Provider } from "ethers";
import { readJsonObject } from "./gov/safe";
import {
  AssetEntryPolicy__factory,
  DarkPool__factory,
  IPoolGuards__factory,
  Keystore__factory,
  SeededKeystore__factory,
  TimelockController__factory,
  VerifierRegistry__factory,
} from "../typechain-types";

export class ReadinessRecordError extends Error {}

export interface ReadinessCheck {
  readonly label: string;
  readonly ok: boolean;
  readonly detail: string;
}

/** The fields of a deployment record the readiness checks read. */
export interface ReadinessRecord {
  readonly darkPool: string;
  readonly verifierRegistry: string;
  readonly timelock: string;
  readonly operationId: string;
  readonly liveKeystore: string;
  readonly standbyKeystore: string;
  readonly entryPolicy: {
    readonly contract: string;
    readonly caps: ReadonlyMap<string, bigint>;
    readonly depositCaps: ReadonlyMap<string, bigint>;
  } | null;
  readonly guards: {
    readonly exitQueue: string;
    readonly outflowLimits: ReadonlyMap<
      string,
      { readonly instant: bigint; readonly daily: bigint }
    >;
    readonly freezeSafe: string | null;
    readonly freezeSunsetAt: bigint | null;
  };
  readonly kage: {
    readonly settlement: string;
    readonly verifier: string;
  } | null;
}

function field(doc: Record<string, unknown>, at: string): unknown {
  let node: unknown = doc;
  for (const key of at.split(".")) {
    if (typeof node !== "object" || node === null) {
      throw new ReadinessRecordError(`deployment record has no ${at}.`);
    }
    node = (node as Record<string, unknown>)[key];
  }
  return node;
}

function rawUnits(at: string, value: unknown): bigint {
  if (typeof value !== "string" || !/^[0-9]+$/.test(value)) {
    throw new ReadinessRecordError(
      `deployment record ${at} is ${String(value)}; want a decimal string of raw units.`,
    );
  }
  return BigInt(value);
}

function tokenMap(
  doc: Record<string, unknown>,
  at: string,
): [string, unknown][] {
  const value = field(doc, at);
  if (typeof value !== "object" || value === null) {
    throw new ReadinessRecordError(`deployment record ${at} is not an object.`);
  }
  return Object.entries(value).map(([asset, entry]) => {
    if (!ethers.isAddress(asset)) {
      throw new ReadinessRecordError(
        `deployment record ${at} has a key ${asset} that is not a token address.`,
      );
    }
    return [ethers.getAddress(asset), entry];
  });
}

function address(doc: Record<string, unknown>, at: string): string {
  const value = field(doc, at);
  if (typeof value !== "string" || !ethers.isAddress(value)) {
    throw new ReadinessRecordError(
      `deployment record ${at} is not an address (${String(value)}).`,
    );
  }
  return ethers.getAddress(value);
}

/** The readiness fields of a parsed deployment record; throws naming the first missing or malformed one. */
export function readinessRecord(doc: Record<string, unknown>): ReadinessRecord {
  const operationId = field(doc, "governance.queue.batch.operationId");
  if (
    typeof operationId !== "string" ||
    !/^0x[0-9a-fA-F]{64}$/.test(operationId)
  ) {
    throw new ReadinessRecordError(
      "deployment record governance.queue.batch.operationId is not a bytes32.",
    );
  }
  const policy = field(doc, "entryPolicy");
  let entryPolicy: ReadinessRecord["entryPolicy"] = null;
  if (
    typeof policy === "object" &&
    policy !== null &&
    (policy as { mode?: unknown }).mode !== "off"
  ) {
    const caps = new Map<string, bigint>();
    const rawCaps = field(doc, "entryPolicy.caps");
    if (typeof rawCaps !== "object" || rawCaps === null) {
      throw new ReadinessRecordError(
        "deployment record entryPolicy.caps is not an object.",
      );
    }
    for (const [asset, cap] of Object.entries(rawCaps)) {
      if (
        !ethers.isAddress(asset) ||
        typeof cap !== "string" ||
        !/^[0-9]+$/.test(cap)
      ) {
        throw new ReadinessRecordError(
          `deployment record entryPolicy.caps holds ${asset}=${String(cap)}; want "<token>": "<raw cap>".`,
        );
      }
      caps.set(ethers.getAddress(asset), BigInt(cap));
    }
    const depositCaps = new Map(
      tokenMap(doc, "guards.depositCaps").map(([asset, cap]) => [
        asset,
        rawUnits(`guards.depositCaps.${asset}`, cap),
      ]),
    );
    entryPolicy = {
      contract: address(doc, "entryPolicy.contract"),
      caps,
      depositCaps,
    };
  }
  const kageRecord = field(doc, "kage");
  const kage =
    typeof kageRecord === "object" &&
    kageRecord !== null &&
    (kageRecord as { registrationQueued?: unknown }).registrationQueued === true
      ? {
          settlement: address(doc, "kage.settlement"),
          verifier: address(doc, "kage.verifier"),
        }
      : null;
  return {
    darkPool: address(doc, "contracts.darkPool"),
    verifierRegistry: address(doc, "contracts.verifierRegistry"),
    timelock: address(doc, "governance.timelock"),
    operationId,
    liveKeystore: address(doc, "keystore.live"),
    standbyKeystore: address(doc, "keystore.standby"),
    entryPolicy,
    guards: {
      exitQueue: address(doc, "guards.exitQueue"),
      outflowLimits: new Map(
        tokenMap(doc, "guards.outflowLimits").map(([asset, limit]) => {
          const at = `guards.outflowLimits.${asset}`;
          if (typeof limit !== "object" || limit === null) {
            throw new ReadinessRecordError(
              `deployment record ${at} is not an object.`,
            );
          }
          const { instant, daily } = limit as Record<string, unknown>;
          return [
            asset,
            {
              instant: rawUnits(`${at}.instant`, instant),
              daily: rawUnits(`${at}.daily`, daily),
            },
          ];
        }),
      ),
      freezeSafe:
        field(doc, "guards.freezeSafe") === null
          ? null
          : address(doc, "guards.freezeSafe"),
      freezeSunsetAt:
        field(doc, "guards.freezeSunsetAt") === null
          ? null
          : rawUnits(
              "guards.freezeSunsetAt",
              field(doc, "guards.freezeSunsetAt"),
            ),
    },
    kage,
  };
}

/** Every readiness check against chain state, in a fixed order; read calls only. */
export async function fundingReadiness(
  record: ReadinessRecord,
  provider: Provider,
): Promise<ReadinessCheck[]> {
  const checks: ReadinessCheck[] = [];
  const add = (label: string, got: string, want: string): void => {
    checks.push({
      label,
      ok: got.toLowerCase() === want.toLowerCase(),
      detail: `got ${got}, want ${want}`,
    });
  };
  const pool = DarkPool__factory.connect(record.darkPool, provider);
  const registry = VerifierRegistry__factory.connect(
    record.verifierRegistry,
    provider,
  );
  const timelock = TimelockController__factory.connect(
    record.timelock,
    provider,
  );
  add(
    "governance batch executed",
    String(await timelock.isOperationDone(record.operationId)),
    "true",
  );
  const [spendKeystore] = await pool.spendContext();
  add(
    "pool spends through the recorded keystore",
    spendKeystore,
    record.liveKeystore,
  );
  const standby = await registry.standbyKeystore();
  checks.push({
    label: "registry holds a standby keystore",
    ok: standby !== ethers.ZeroAddress,
    detail: `got ${standby}, deployed with ${record.standbyKeystore}`,
  });
  if (standby !== ethers.ZeroAddress) {
    const seeded = SeededKeystore__factory.connect(standby, provider);
    add(
      "standby continues the keystore the pool spends through",
      await seeded.predecessor(),
      spendKeystore,
    );
    const live = Keystore__factory.connect(spendKeystore, provider);
    add(
      "standby seed root is still recent in the live keystore",
      String(await live.isRecentRoot(await seeded.seedRoot())),
      "true",
    );
    add(
      "the security council may refresh the standby",
      String(await registry.standbyRefreshable()),
      "true",
    );
  }
  if (record.entryPolicy !== null) {
    add(
      "pool consults the recorded entry policy",
      await pool.assetPolicy(),
      record.entryPolicy.contract,
    );
    const policy = AssetEntryPolicy__factory.connect(
      record.entryPolicy.contract,
      provider,
    );
    for (const [asset, cap] of record.entryPolicy.caps) {
      const rule = await policy.ruleOf(asset);
      const depositCap = record.entryPolicy.depositCaps.get(asset) ?? cap;
      add(
        `asset ${asset} admitted at its recorded caps`,
        `allowed=${rule.allowed} denied=${rule.denied} capped=${rule.capped} deposit=${rule.depositCap} pool=${rule.poolCap}`,
        cap === 0n
          ? "allowed=true denied=false capped=false deposit=0 pool=0"
          : `allowed=true denied=false capped=true deposit=${depositCap} pool=${cap}`,
      );
    }
  }
  const guards = IPoolGuards__factory.connect(record.darkPool, provider);
  add(
    "pool pays through the recorded exit queue",
    await guards.exitQueue(),
    record.guards.exitQueue,
  );
  for (const [asset, limit] of record.guards.outflowLimits) {
    const [instant, daily] = await guards.outflowLimits(asset);
    add(
      `asset ${asset} outflow limits as recorded`,
      `instant=${instant} daily=${daily}`,
      `instant=${limit.instant} daily=${limit.daily}`,
    );
  }
  if (record.guards.freezeSafe !== null) {
    add(
      "the recorded freeze Safe holds the freeze",
      String(
        await pool.hasRole(ethers.id("FREEZER_ROLE"), record.guards.freezeSafe),
      ),
      "true",
    );
  }
  if (record.guards.freezeSunsetAt !== null) {
    const [, , sunsetAt] = await guards.freezeState();
    const latest = await provider.getBlock("latest");
    if (latest === null)
      throw new ReadinessRecordError(
        "the provider returned no latest block; the freeze sunset cannot be checked against chain time.",
      );
    add(
      "the freeze power ends at the recorded sunset, still ahead",
      sunsetAt > BigInt(latest.timestamp)
        ? sunsetAt.toString()
        : `${sunsetAt} (not after the latest block's ${latest.timestamp})`,
      record.guards.freezeSunsetAt.toString(),
    );
  }
  if (record.kage !== null) {
    add(
      "pool holds the Kage module on the recorded verifier",
      (await pool.settlementModule(record.kage.settlement)).verifier,
      record.kage.verifier,
    );
    add(
      "registry maps the Kage verifier to the module",
      await registry.settlementModuleOf(record.kage.verifier),
      record.kage.settlement,
    );
  }
  return checks;
}

async function main(): Promise<void> {
  const file =
    process.env.DEPLOYMENT_RECORD ??
    path.join(__dirname, "..", "deployments", `${network.name}-latest.json`);
  const record = readinessRecord(readJsonObject(file, "DEPLOYMENT_RECORD"));
  const checks = await fundingReadiness(record, ethers.provider);
  for (const c of checks) {
    console.log(`  [${c.ok ? "ok" : "NOT READY"}] ${c.label}: ${c.detail}`);
  }
  const open = checks.filter((c) => !c.ok).length;
  if (open > 0) {
    console.error(
      `NOT READY FOR FUNDS: ${open} of ${checks.length} checks open.`,
    );
    process.exit(1);
  }
  console.log(
    `READY FOR FUNDS: ${checks.length} of ${checks.length} checks hold.`,
  );
}

if (require.main === module) {
  main()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error(error);
      process.exit(1);
    });
}
