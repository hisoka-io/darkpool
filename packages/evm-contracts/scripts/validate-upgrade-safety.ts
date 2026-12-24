/**
 * Blocking upgrade-safety gate. Run in CI on every PR that touches the upgradeable set:
 *
 *   npx hardhat run scripts/validate-upgrade-safety.ts
 *
 * It fails (exit 1) if any of the four UUPS implementations is upgrade-unsafe, if the live
 * DarkPool storage is incompatible with the pinned DarkPoolStorageBaseline (namespace-internal
 * reorder/retype included), if an unapproved unsafe flag or source annotation is used, if the
 * DarkPool external-library link set drifts from the pinned record, if the source of DarkPoolAdmin,
 * DarkPoolModules, OutflowLedger, NoteLib or MerkleTreeLib uses inline assembly, delegatecall or selfdestruct, or if
 * a hash rule drifts from .storage-layout/hash-rules.json: the tree node at every level, the note leaf, the genesis
 * leaf, the escrow key, the freeze key tree and the bound hash each entry point demands, read from a pool of this
 * build. A pool filled under other tree and leaf rules could never spend its notes; scripts/check-upgrade.ts compares
 * those on a live pool before an upgrade.
 *
 * The ONLY unsafe option permitted anywhere is `external-library-linking`, and only for
 * DarkPool. It links the stateless Poseidon2 pure library and the storage-writing DarkPoolAdmin,
 * DarkPoolModules and OutflowLedger, which the plugin does not validate. Their own source reaches the pool's storage only
 * through the typed storage pointers DarkPool passes, which the scan below enforces. The scan reads
 * those files only: the assembly they inline from Field (Poseidon2 field casts), OpenZeppelin
 * SafeERC20 (return-data checks) and OpenZeppelin MerkleProof (scratch-space keccak of a pair, for the
 * freeze secrets) is reviewed code that touches no storage, and any new import into them needs the
 * same review.
 * Every storage-relaxing / check-skipping flag is banned; the guard below enforces that in code.
 */

import { ethers, network, upgrades, artifacts } from "hardhat";
import type { ContractFactory } from "ethers";
import * as fs from "fs";
import * as path from "path";
import {
  DARK_POOL_LIBRARIES,
  type DarkPoolLibraries,
  type DarkPoolLibraryName,
} from "./darkpool-libraries";
import {
  HASH_RULES_FILE,
  hashRuleProblems,
  hashRulesOf,
  readHashRules,
} from "./hash-rules";
import { deployStubbedPool } from "../test/helpers/settlementFixtures";

// Link addresses are irrelevant to storage-layout validation; fixed placeholders keep the
// script side-effect free (no deploy). The real addresses are set at deploy time.
const LINK_PLACEHOLDERS: DarkPoolLibraries = {
  Poseidon2: "0x0000000000000000000000000000000000000001",
  DarkPoolAdmin: "0x0000000000000000000000000000000000000002",
  OutflowLedger: "0x0000000000000000000000000000000000000003",
  DarkPoolModules: "0x0000000000000000000000000000000000000004",
};
// The storage-writing libraries DarkPool links, and the internal ones they inline, with what each may link itself.
const SPLIT_LIBRARIES: {
  name: string;
  source: string;
  links: DarkPoolLibraryName[];
}[] = [
  {
    name: "DarkPoolAdmin",
    source: DARK_POOL_LIBRARIES.DarkPoolAdmin,
    links: ["Poseidon2", "OutflowLedger"],
  },
  {
    name: "DarkPoolModules",
    source: DARK_POOL_LIBRARIES.DarkPoolModules,
    links: ["Poseidon2"],
  },
  {
    name: "OutflowLedger",
    source: DARK_POOL_LIBRARIES.OutflowLedger,
    links: [],
  },
  {
    name: "NoteLib",
    source: "contracts/libraries/NoteLib.sol",
    links: [],
  },
  {
    name: "MerkleTreeLib",
    source: "contracts/libraries/MerkleTreeLib.sol",
    links: [],
  },
];
const BANNED_LIBRARY_TOKENS = ["assembly", "delegatecall", "selfdestruct"];

const PIN_FILE = path.join(
  __dirname,
  "..",
  ".storage-layout",
  "linked-libraries.json",
);

// Options that relax storage-layout / proxy-safety checks. None may ever appear.
const BANNED_OPTION_KEYS = [
  "unsafeSkipStorageCheck",
  "unsafeSkipAllChecks",
  "unsafeSkipProxyAdminCheck",
  "unsafeAllowRenames",
  "unsafeAllowCustomTypes",
  "unsafeAllowLinkedLibraries",
];
const ALLOWED_UNSAFE_ALLOW = "external-library-linking";

// The only source-level unsafe annotation permitted on a deployed contract: silencing the constructor
// check on a UUPS impl (the constructor only runs _disableInitializers). Any storage- or
// initializer-relaxing annotation is banned.
const ALLOWED_SOURCE_ANNOTATION = "constructor";
const ANNOTATION_TAG = "@custom:oz-upgrades-unsafe-allow";
const REAL_CONTRACT_SOURCES = [
  "contracts/DarkPool.sol",
  "contracts/nox/NoxRegistry.sol",
  "contracts/nox/NoxRewardPool.sol",
  "contracts/kage/KageRegistry.sol",
];

type ValidateOpts = NonNullable<
  Parameters<typeof upgrades.validateImplementation>[1]
>;

function assertSafeOpts(label: string, opts: ValidateOpts): void {
  const record = opts as unknown as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (BANNED_OPTION_KEYS.includes(key)) {
      throw new Error(
        `banned unsafe option "${key}" on ${label}; storage-relaxing flags are prohibited`,
      );
    }
  }
  for (const flag of opts.unsafeAllow ?? []) {
    if (flag !== ALLOWED_UNSAFE_ALLOW) {
      throw new Error(
        `banned unsafeAllow "${flag}" on ${label}; only "${ALLOWED_UNSAFE_ALLOW}" is permitted`,
      );
    }
  }
}

async function validateOne(
  label: string,
  factory: ContractFactory,
  opts: ValidateOpts,
): Promise<boolean> {
  assertSafeOpts(label, opts);
  try {
    await upgrades.validateImplementation(factory, opts);
    console.log(`  [PASS] ${label}`);
    return true;
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    console.error(`  [FAIL] ${label}: ${msg}`);
    return false;
  }
}

/** Run assertStorageUpgradeSafe(reference -> next). Fails on any storage-incompatible change. */
async function validatePair(
  label: string,
  reference: ContractFactory,
  next: ContractFactory,
  opts: ValidateOpts,
): Promise<boolean> {
  assertSafeOpts(label, opts);
  try {
    await upgrades.validateUpgrade(reference, next, opts);
    console.log(`  [PASS] ${label}`);
    return true;
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    console.error(`  [FAIL] ${label}: ${msg}`);
    return false;
  }
}

/** Assert the deployed contracts carry only the approved `oz-upgrades-unsafe-allow constructor`
 *  annotation; any storage/initializer-relaxing annotation fails the gate. Mocks are out of scope. */
function assertAnnotationScan(): void {
  for (const rel of REAL_CONTRACT_SOURCES) {
    const abs = path.join(__dirname, "..", rel);
    const src = fs.readFileSync(abs, "utf8");
    const lines = src.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const idx = lines[i].indexOf(ANNOTATION_TAG);
      if (idx === -1) continue;
      const payload = lines[i].slice(idx + ANNOTATION_TAG.length).trim();
      if (payload !== ALLOWED_SOURCE_ANNOTATION) {
        throw new Error(
          `${rel}:${i + 1} carries "${ANNOTATION_TAG} ${payload}"; only ` +
            `"${ANNOTATION_TAG} ${ALLOWED_SOURCE_ANNOTATION}" is permitted`,
        );
      }
    }
    console.log(`  [PASS] ${rel} annotation scan (constructor only)`);
  }
}

/** An artifact's linked libraries as { library: source }, keyed in sorted order so it serializes stably. */
function linkSet(
  linkReferences: Record<string, Record<string, unknown>>,
): Record<string, string> {
  const pairs: [string, string][] = [];
  for (const source of Object.keys(linkReferences)) {
    for (const lib of Object.keys(linkReferences[source])) {
      pairs.push([lib, source]);
    }
  }
  return Object.fromEntries(pairs.sort(([a], [b]) => a.localeCompare(b)));
}

function sameLinks(a: Record<string, string>, b: Record<string, string>) {
  const keys = Object.keys(a).sort();
  return (
    JSON.stringify(keys) === JSON.stringify(Object.keys(b).sort()) &&
    keys.every((k) => a[k] === b[k])
  );
}

/** Assert DarkPool links exactly DARK_POOL_LIBRARIES, each split library links only what it is allowed,
 *  the Nox and Kage registries link nothing, and the link set matches the committed pin. Fails on any drift. */
async function assertLibraryLinkPin(): Promise<void> {
  const darkpool = linkSet(
    (await artifacts.readArtifact("DarkPool")).linkReferences,
  );
  if (!sameLinks(darkpool, DARK_POOL_LIBRARIES)) {
    throw new Error(
      `DarkPool must link exactly ${JSON.stringify(DARK_POOL_LIBRARIES)}, found ${JSON.stringify(darkpool)}`,
    );
  }
  const current: Record<string, Record<string, string>> = {
    DarkPool: darkpool,
  };
  for (const lib of SPLIT_LIBRARIES) {
    const links = linkSet(
      (await artifacts.readArtifact(lib.name)).linkReferences,
    );
    const allowed = Object.fromEntries(
      lib.links.map((l) => [l, DARK_POOL_LIBRARIES[l]]),
    );
    if (!sameLinks(links, allowed)) {
      throw new Error(
        `${lib.name} may link only ${JSON.stringify(allowed)}, found ${JSON.stringify(links)}`,
      );
    }
    current[lib.name] = links;
  }

  for (const name of ["NoxRegistry", "NoxRewardPool", "KageRegistry"]) {
    const art = await artifacts.readArtifact(name);
    const count = Object.keys(art.linkReferences).length;
    if (count !== 0) {
      throw new Error(
        `${name} must not link any external library, found ${count}`,
      );
    }
  }

  const serialized = JSON.stringify(current, null, 2);
  if (fs.existsSync(PIN_FILE)) {
    const pinned = fs.readFileSync(PIN_FILE, "utf8").trim();
    if (pinned !== serialized) {
      throw new Error(
        `linked-libraries.json drift.\n  pinned : ${pinned}\n  current: ${serialized}\n` +
          `A change to the DarkPool link set must be reviewed; update the pin intentionally if correct.`,
      );
    }
    console.log(
      `  [PASS] DarkPool link pin matches (${Object.keys(darkpool).join(", ")})`,
    );
  } else {
    fs.mkdirSync(path.dirname(PIN_FILE), { recursive: true });
    fs.writeFileSync(PIN_FILE, serialized + "\n");
    console.log("  [INIT] wrote .storage-layout/linked-libraries.json");
  }
}

/** Assert no SPLIT_LIBRARIES source file uses inline assembly (it could write storage outside the typed
 *  pointers DarkPool passes, where neither the plugin nor the storage snapshot looks), delegatecall or
 *  selfdestruct (both rejected by the plugin in DarkPool itself). Only these files' own text is scanned,
 *  comments stripped; imports they inline are not. */
function assertSplitLibraryScan(): void {
  for (const lib of SPLIT_LIBRARIES) {
    const src = fs
      .readFileSync(path.join(__dirname, "..", lib.source), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");
    for (const token of BANNED_LIBRARY_TOKENS) {
      if (new RegExp(`\\b${token}\\b`).test(src)) {
        throw new Error(
          `${lib.source} uses ${token}; code DarkPool delegatecalls or inlines must reach storage only through ` +
            "the typed storage pointers DarkPool passes",
        );
      }
    }
    console.log(
      `  [PASS] ${lib.source} (no ${BANNED_LIBRARY_TOKENS.join(", ")})`,
    );
  }
}

/** Assert a pool of this build, deployed on the in-process chain only, answers every pinned hash rule. */
async function assertHashRulePins(): Promise<void> {
  if (network.name !== "hardhat")
    throw new Error(
      `the hash rule check deploys a pool, so the gate runs on the in-process chain, not on ${network.name}`,
    );
  const { darkPool } = await deployStubbedPool();
  const problems = hashRuleProblems(
    await hashRulesOf(darkPool),
    readHashRules(),
  );
  if (problems.length > 0)
    throw new Error(
      `hash rule drift against ${path.basename(HASH_RULES_FILE)}:\n  ${problems.join("\n  ")}\n` +
        "A pool filled under the pinned tree, leaf or escrow rules cannot take this build; docs/deploy.md says what each pin means.",
    );
  console.log(
    "  [PASS] tree, leaf, escrow, freeze and bound hashes match their pins",
  );
}

async function main(): Promise<void> {
  console.log("Upgrade-safety gate");
  console.log("Step 1: DarkPool library-link pin...");
  await assertLibraryLinkPin();

  console.log("Step 2: source annotation scan...");
  assertAnnotationScan();

  console.log("Step 2b: split-library scan...");
  assertSplitLibraryScan();

  console.log("Step 2c: hash rule pins...");
  await assertHashRulePins();

  console.log("Step 3: validateImplementation (UUPS)...");
  const darkPoolFactory = await ethers.getContractFactory("DarkPool", {
    libraries: Object.fromEntries(
      Object.entries(DARK_POOL_LIBRARIES).map(([lib, source]) => [
        `${source}:${lib}`,
        LINK_PLACEHOLDERS[lib as DarkPoolLibraryName],
      ]),
    ),
  });
  // DarkPoolStorageBaseline links DarkPoolAdmin (the kernel freeze) and OutflowLedger (the hard pause), through the
  // ExitControls base it shares with DarkPool.
  const baselineFactory = await ethers.getContractFactory(
    "DarkPoolStorageBaseline",
    {
      libraries: {
        [`${DARK_POOL_LIBRARIES.DarkPoolAdmin}:DarkPoolAdmin`]:
          LINK_PLACEHOLDERS.DarkPoolAdmin,
        [`${DARK_POOL_LIBRARIES.OutflowLedger}:OutflowLedger`]:
          LINK_PLACEHOLDERS.OutflowLedger,
      },
    },
  );
  const noxRegistryFactory = await ethers.getContractFactory("NoxRegistry");
  const noxRewardPoolFactory = await ethers.getContractFactory("NoxRewardPool");
  const kageRegistryFactory = await ethers.getContractFactory("KageRegistry");

  const darkPoolOpts: ValidateOpts = {
    kind: "uups",
    unsafeAllow: [ALLOWED_UNSAFE_ALLOW],
  };

  const results = [
    await validateOne("DarkPool", darkPoolFactory, darkPoolOpts),
    await validateOne("NoxRegistry", noxRegistryFactory, { kind: "uups" }),
    await validateOne("NoxRewardPool", noxRewardPoolFactory, { kind: "uups" }),
    await validateOne("KageRegistry", kageRegistryFactory, { kind: "uups" }),
  ];

  // Storage-compat gate: assertStorageUpgradeSafe(DarkPoolStorageBaseline -> DarkPool). With equal storage this
  // passes; it exists to catch a FUTURE storage-incompatible DarkPool change (a namespace-internal
  // reorder/retype the bare-sequential snapshot cannot see). Two blind spots by construction:
  //   1. A MerkleTreeLib.Tree struct reshape is invisible here: DarkPoolStorageBaseline and DarkPool import the
  //      SAME library, so both TreeStorage structs move in lockstep and the diff cancels. Guard it
  //      with the raw-slot test on the live Tree members (test/upgrade/Continuity.test.ts), not this pair.
  //   2. This checks the in-repo baseline, not real proxy storage. Before any on-chain upgrade,
  //      re-run validateUpgrade against the DEPLOYED .openzeppelin/<network>.json manifest on the fork
  //      job -- that anchors to the live layout and is the authoritative pre-upgrade check.
  console.log(
    "Step 4: validateUpgrade (DarkPoolStorageBaseline -> DarkPool storage compat)...",
  );
  results.push(
    await validatePair(
      "DarkPoolStorageBaseline -> DarkPool",
      baselineFactory,
      darkPoolFactory,
      darkPoolOpts,
    ),
  );

  // DarkPoolStorageBaseline inherits the live ExitControls, so its exit namespace moves with DarkPool's; this pair
  // pins that namespace to its frozen launch copy.
  console.log(
    "Step 4b: validateUpgrade (ExitStorageBaseline -> DarkPool exit namespace compat)...",
  );
  results.push(
    await validatePair(
      "ExitStorageBaseline -> DarkPool",
      await ethers.getContractFactory("ExitStorageBaseline"),
      darkPoolFactory,
      darkPoolOpts,
    ),
  );

  if (results.some((ok) => !ok)) {
    console.error("UPGRADE-SAFETY VALIDATION FAILED");
    process.exit(1);
  }
  console.log("ALL CHECKS PASS");
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
