import { CompiledCircuit, InputMap, Noir } from "@noir-lang/noir_js";
import { execFileSync } from "node:child_process";
import { writeFileSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { Buffer } from "node:buffer";
import { circuit } from "../../generated/swap_settle_circuit.js";
import type { ProofData } from "../../types.js";
import { ProofError } from "../../errors.js";
import {
  BB_NATIVE_PATH,
  BB_NATIVE_VERSION,
  SETTLE_PI_LEN,
  SETTLE_PROOF_FIELDS,
} from "../../config.js";
import { runNative, withSecretWorkdir } from "./secretWorkdir.js";
import { ensurePinnedSrs, pinnedSrsEnv } from "../../srs.js";
import {
  contextInput,
  feeInput,
  outputInput,
  spendInput,
  swapSalt,
  u128,
} from "./inputs.js";
import type { SwapSettleInputs } from "./types.js";

const CIRCUIT = "swap_settle";

// swap_settle proves on native bb: verify_proof_with_type is excluded from the bb.js WASM build.
export function assertNativeBb(): void {
  let version: string;
  try {
    version = execFileSync(BB_NATIVE_PATH, ["--version"], {
      encoding: "utf8",
    }).trim();
  } catch (err) {
    throw new ProofError(
      CIRCUIT,
      `native bb missing at ${BB_NATIVE_PATH} (set BB_NATIVE_PATH to a bb ${BB_NATIVE_VERSION} binary)`,
      err,
    );
  }
  if (version !== BB_NATIVE_VERSION) {
    throw new ProofError(
      CIRCUIT,
      `native bb version mismatch: got ${version} want ${BB_NATIVE_VERSION}`,
    );
  }
}

export function swapSettleInputMap(inputs: SwapSettleInputs): InputMap {
  return {
    ...contextInput(CIRCUIT, inputs.context),
    verification_key: inputs.intent.vkAsFields,
    intent_proof: inputs.intent.proofAsFields,
    intent_public_inputs: inputs.intent.publicInputs,
    taker_min_return: u128(CIRCUIT, "takerMinReturn", inputs.takerMinReturn),
    taker_salt: swapSalt(CIRCUIT, "takerSalt", inputs.takerSalt),
    taker_fee: feeInput(CIRCUIT, "takerFee", inputs.takerFee),
    ...spendInput(CIRCUIT, inputs.spend),
    maker_min_return: u128(CIRCUIT, "makerMinReturn", inputs.makerMinReturn),
    maker_salt: swapSalt(CIRCUIT, "makerSalt", inputs.makerSalt),
    maker_fee: feeInput(CIRCUIT, "makerFee", inputs.makerFee),
    ...outputInput(CIRCUIT, "received", inputs.received),
    ...outputInput(CIRCUIT, "change", inputs.change),
  };
}

// bb prove exits 0 when the circuit is unsatisfied and only verify fails, so the prove log carries the reason.
function proveDiagnostics(log: string): string {
  return log
    .split("\n")
    .filter((line) => /mismatch|failure|failed/i.test(line))
    .map((line) => line.replace(/\s*\(mem: [^)]*\)\s*$/, "").trim())
    .join("; ");
}

/**
 * The native prove without the off-circuit intent-key check, so a test can show the circuit's own pin rejects
 * a foreign key. Kept out of the package barrel: callers use `proveSwapSettle`.
 */
export async function proveSwapSettleNative(
  inputs: SwapSettleInputs,
): Promise<ProofData> {
  assertNativeBb();
  const noirInputs = swapSettleInputMap(inputs);
  const srsEnv = pinnedSrsEnv(await ensurePinnedSrs());
  try {
    return await withSecretWorkdir("kage-settle-", async (dir) => {
      const { witness } = await new Noir(circuit as CompiledCircuit).execute(
        noirInputs,
      );
      const witPath = join(dir, "witness.gz");
      const bytecodePath = join(dir, "swap_settle.json");
      const outDir = join(dir, "out");
      writeFileSync(witPath, witness, { mode: 0o600 });
      writeFileSync(bytecodePath, JSON.stringify(circuit));

      let proveLog: string;
      try {
        proveLog = await runNative(
          BB_NATIVE_PATH,
          [
            "prove",
            "-b",
            bytecodePath,
            "-w",
            witPath,
            "-o",
            outDir,
            "-t",
            "evm",
            "--write_vk",
          ],
          srsEnv,
        );
      } finally {
        rmSync(witPath, { force: true });
      }
      try {
        await runNative(
          BB_NATIVE_PATH,
          [
            "verify",
            "-k",
            join(outDir, "vk"),
            "-p",
            join(outDir, "proof"),
            "-i",
            join(outDir, "public_inputs"),
            "-t",
            "evm",
          ],
          srsEnv,
        );
      } catch (err) {
        const reason = proveDiagnostics(proveLog);
        throw new ProofError(
          CIRCUIT,
          `native verify rejected the settle proof${reason ? `; bb prove reported: ${reason}` : ""}`,
          err,
        );
      }

      const proof = readFileSync(join(outDir, "proof"));
      if (proof.length !== SETTLE_PROOF_FIELDS * 32) {
        throw new ProofError(
          CIRCUIT,
          `outer-proof field-count drift: got ${proof.length / 32} want ${SETTLE_PROOF_FIELDS}`,
        );
      }
      const pubsBuf = readFileSync(join(outDir, "public_inputs"));
      const publicInputs: string[] = [];
      for (let i = 0; i < pubsBuf.length; i += 32) {
        publicInputs.push(
          "0x" + Buffer.from(pubsBuf.subarray(i, i + 32)).toString("hex"),
        );
      }
      if (publicInputs.length !== SETTLE_PI_LEN) {
        throw new ProofError(
          CIRCUIT,
          `public-input width drift: got ${publicInputs.length} want ${SETTLE_PI_LEN}`,
        );
      }
      return { proof: new Uint8Array(proof), publicInputs, verified: true };
    });
  } catch (err) {
    if (err instanceof ProofError) throw err;
    throw new ProofError(
      CIRCUIT,
      err instanceof Error ? err.message : String(err),
      err,
    );
  }
}
