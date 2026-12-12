/**
 * One deployment config file per network (deploy-config/<network>.json) holds every value a deploy reads, so a
 * reviewer sees the whole deployment in one place and a deploy never reads a stray environment variable. No secret
 * goes in a config file: the deploy signer is supplied at run time (deploy-target.ts), and the compliance key comes
 * from a public ceremony transcript.
 *
 * File shape:
 *   { "network": "<hardhat network name>", "chainId": <id>, "inputs": { "<NAME>": <value>, ... } }
 * An input value is a string, a number, a boolean, an object of numbers (GAS_LIMITS), an object of strings keyed by
 * token (ENTRY_CAPS and GUARD_PER_DEPOSIT_CAPS: raw token units, which outgrow a JSON number; GUARD_OUTFLOW_LIMITS:
 * "<instant budget>,<daily limit>" in raw token units), or
 *   { "fromEnv": "<VAR>" }: read from the environment at run time (a run product, such as the Safes a local
 *                           rehearsal creates or the ceremony transcript it writes); the variable must be set.
 * Run modes stay environment switches, not network values: FORCE_LAUNCH_RULES, ALLOW_REDEPLOY, SKIP_EXPLORER_VERIFY,
 * LOG_QUERY_MAX_BLOCKS, DEPLOYMENTS_DIR, DEPLOY_CONFIG and the deploy-target flags.
 * A string of the form "[[JAY: ...]]" is a placeholder for a value not yet chosen; the deploy refuses to run while
 * any input it reads still holds one, and names it.
 */

import * as fs from "fs";
import * as path from "path";

export const DEPLOY_CONFIG_DIR = path.join(__dirname, "..", "deploy-config");
export const PLACEHOLDER_RE = /^\[\[JAY: [^\]]+\]\]$/;

/** Every input a deploy may read; a config key outside this list is refused as a typo. */
export const DEPLOY_INPUTS = [
  "GOV_SAFE",
  "GUARDIAN_SAFE",
  "SECURITY_COUNCIL_SAFE",
  "TIMELOCK_MIN_DELAY_SECS",
  "ADMIN_TRANSFER_DELAY_SECS",
  "ALLOW_SHORT_GOVERNANCE_DELAY",
  "KEYSTORE_ROOT_WINDOW_SECS",
  "COMPLIANCE_CEREMONY_FILE",
  "COMPLIANCE_PUBLIC_KEY_X",
  "COMPLIANCE_PUBLIC_KEY_Y",
  "LOCAL_TEST_COMPLIANCE_SECRET_KEY",
  "COMPLIANCE_THRESHOLD",
  "COMPLIANCE_COMMITTEE_SIZE",
  "NOX_STACK",
  "STAKING_TOKEN",
  "MIN_STAKE",
  "MIN_STAKE_FLOOR",
  "FEE_ASSETS",
  "SWAP_ROUTER",
  "KAGE_MODULE",
  "KAGE_STAKING_TOKEN",
  "KAGE_MIN_STAKE",
  "KAGE_MIN_STAKE_FLOOR",
  "KAGE_EXIT_DELAY_SECS",
  "KAGE_PREFLIGHT_FILE",
  "ENTRY_POLICY",
  "ENTRY_CAPS",
  "GUARD_PER_DEPOSIT_CAPS",
  "GUARD_OUTFLOW_LIMITS",
  "GUARD_EXIT_QUEUE_DELAY_SECS",
  "GUARD_FREEZE_SAFE",
  "GUARD_FREEZE_TRIGGERS",
  "GUARD_FREEZE_SUNSET_SECS",
  "GUARD_FREEZE_KEY_ROOT",
  "GAS_LIMITS",
] as const;
export type DeployInput = (typeof DEPLOY_INPUTS)[number];

/** Inputs whose value is an object of strings keyed by token address. */
const TOKEN_MAP_INPUTS = new Set<string>([
  "ENTRY_CAPS",
  "GUARD_PER_DEPOSIT_CAPS",
  "GUARD_OUTFLOW_LIMITS",
]);

export class DeployConfigError extends Error {
  constructor(file: string, detail: string) {
    super(`deploy config ${file}: ${detail}`);
    this.name = "DeployConfigError";
  }
}

export type ConfigValue =
  | string
  | number
  | boolean
  | { readonly fromEnv: string }
  | Readonly<Record<string, number>>
  | Readonly<Record<string, string>>;

export interface DeployConfig {
  readonly file: string;
  readonly network: string;
  readonly chainId: bigint;
  readonly inputs: Readonly<Partial<Record<DeployInput, ConfigValue>>>;
}

/** Reads one named input as text: undefined when the config leaves it unset. */
export type InputReader = (name: DeployInput) => string | undefined;

function isFromEnv(v: unknown): v is { fromEnv: string } {
  return (
    typeof v === "object" &&
    v !== null &&
    Object.keys(v).length === 1 &&
    typeof (v as { fromEnv?: unknown }).fromEnv === "string"
  );
}

function isMapOf(v: unknown, kind: "number" | "string"): boolean {
  return (
    typeof v === "object" &&
    v !== null &&
    !Array.isArray(v) &&
    Object.values(v).every((n) => typeof n === kind)
  );
}

export function parseDeployConfig(file: string, text: string): DeployConfig {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    throw new DeployConfigError(
      file,
      `not JSON (${e instanceof Error ? e.message : String(e)})`,
    );
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    throw new DeployConfigError(file, "must be a JSON object");
  }
  const { network, chainId, inputs, ...rest } = doc as Record<string, unknown>;
  const extra = Object.keys(rest).filter((k) => k !== "description");
  if (extra.length > 0) {
    throw new DeployConfigError(
      file,
      `unknown top-level key(s) ${extra.join(", ")}`,
    );
  }
  if (typeof network !== "string" || network === "") {
    throw new DeployConfigError(
      file,
      "network must name the hardhat network this file serves",
    );
  }
  if (
    typeof chainId !== "number" ||
    !Number.isSafeInteger(chainId) ||
    chainId <= 0
  ) {
    throw new DeployConfigError(file, "chainId must be a positive integer");
  }
  if (typeof inputs !== "object" || inputs === null || Array.isArray(inputs)) {
    throw new DeployConfigError(
      file,
      "inputs must be an object of named inputs",
    );
  }
  const known = new Set<string>(DEPLOY_INPUTS);
  const parsed: Partial<Record<DeployInput, ConfigValue>> = {};
  for (const [key, value] of Object.entries(inputs)) {
    if (!known.has(key)) {
      throw new DeployConfigError(
        file,
        `unknown input ${key}; the inputs a deploy reads are listed in scripts/deploy-config.ts`,
      );
    }
    const ok =
      typeof value === "string" ||
      typeof value === "boolean" ||
      (typeof value === "number" && Number.isFinite(value)) ||
      isFromEnv(value) ||
      (key === "GAS_LIMITS" && isMapOf(value, "number")) ||
      (TOKEN_MAP_INPUTS.has(key) && isMapOf(value, "string"));
    if (!ok) {
      throw new DeployConfigError(
        file,
        `input ${key} has a value of an unsupported shape`,
      );
    }
    parsed[key as DeployInput] = value as ConfigValue;
  }
  return { file, network, chainId: BigInt(chainId), inputs: parsed };
}

/** The config for `networkName`: DEPLOY_CONFIG when set (a path), else deploy-config/<network>.json. */
export function loadDeployConfig(
  networkName: string,
  env: NodeJS.ProcessEnv = process.env,
): DeployConfig {
  const explicit = (env.DEPLOY_CONFIG ?? "").trim();
  const file =
    explicit !== ""
      ? path.resolve(explicit)
      : path.join(DEPLOY_CONFIG_DIR, `${networkName}.json`);
  let text: string;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (e) {
    throw new DeployConfigError(
      file,
      `cannot be read (${e instanceof Error ? e.message : String(e)}); every network deploys from its own config file`,
    );
  }
  const config = parseDeployConfig(file, text);
  if (config.network !== networkName) {
    throw new DeployConfigError(
      file,
      `serves network ${config.network}, but this run is on network ${networkName}`,
    );
  }
  return config;
}

/**
 * The reader deploy.ts uses. A placeholder is refused with its text; a fromEnv value must be set. Any input name
 * also set directly in the environment is refused, so a value cannot bypass the config file unseen.
 */
export function configReader(
  config: DeployConfig,
  env: NodeJS.ProcessEnv = process.env,
): InputReader {
  const shadowed = DEPLOY_INPUTS.filter(
    (name) =>
      env[name] !== undefined && env[name] !== "" && !isFromEnvOf(config, name),
  );
  if (shadowed.length > 0) {
    throw new DeployConfigError(
      config.file,
      `${shadowed.join(", ")} set in the environment; every deploy input comes from the config file (write ` +
        `{"fromEnv": "<VAR>"} there for a run-time value)`,
    );
  }
  return (name) => {
    const value = config.inputs[name];
    if (value === undefined) return undefined;
    if (isFromEnv(value)) {
      const raw = env[value.fromEnv];
      if (raw === undefined || raw.trim() === "") {
        throw new DeployConfigError(
          config.file,
          `input ${name} reads ${value.fromEnv} from the environment, which is not set`,
        );
      }
      return raw;
    }
    const held = placeholderIn(value);
    if (held !== null) {
      throw new DeployConfigError(
        config.file,
        `input ${name} is still the placeholder ${held}; choose its value first`,
      );
    }
    return typeof value === "object" ? JSON.stringify(value) : String(value);
  };
}

function isFromEnvOf(config: DeployConfig, name: string): boolean {
  const value = config.inputs[name as DeployInput];
  return isFromEnv(value) && value.fromEnv === name;
}

/** The first placeholder a value holds (itself, or one of its entries, keys included), else null. */
function placeholderIn(value: ConfigValue): string | null {
  const texts =
    typeof value === "object"
      ? Object.entries(value).flatMap(([k, v]) => [k, String(v)])
      : [String(value)];
  return texts.find((t) => PLACEHOLDER_RE.test(t.trim())) ?? null;
}

/** Every placeholder left in a config, by input; empty when the file is complete. */
export function placeholders(config: DeployConfig): string[] {
  return Object.entries(config.inputs).flatMap(([k, v]) => {
    if (v === undefined || isFromEnv(v)) return [];
    const held = placeholderIn(v);
    return held === null ? [] : [`${k}=${held}`];
  });
}

/** A reader over the process environment alone, for the scripts and tests that call the validators directly. */
export const envReader: InputReader = (name) => process.env[name];
