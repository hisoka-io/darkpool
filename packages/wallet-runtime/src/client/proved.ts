import { toBeHex } from "ethers";
import { ClientError } from "./errors.js";

const notSent = (action: string): string =>
  `this wallet did not send the ${action}, but a prover holds all it takes to send it; sync before you repeat it`;

/** A proof and its statement, word for word as the circuit's public inputs. */
export interface ProvedStatement {
  readonly proof: Uint8Array;
  readonly publicInputs: string[];
}

/**
 * The prover's proof with the wallet's own statement `words`, once the two agree in every word. This ties
 * a returned proof to the note or account the wallet built, also for a deposit and a registration, which nobody signs.
 */
export function assertProved(
  action: string,
  proof: ProvedStatement,
  words: readonly bigint[],
): ProvedStatement {
  if (proof.publicInputs.length !== words.length)
    throw new ClientError(
      "PROOF_MISMATCH",
      `${action}: the prover returned ${proof.publicInputs.length} public words, the statement has ${words.length}; ${notSent(action)}`,
      { action, length: proof.publicInputs.length.toString() },
    );
  const own = words.map((w) => toBeHex(w, 32));
  for (const [i, word] of own.entries())
    if (String(proof.publicInputs[i]).toLowerCase() !== word)
      throw new ClientError(
        "PROOF_MISMATCH",
        `${action}: public word ${i} of the returned proof is not the one this wallet computed; ${notSent(action)}`,
        { action, word: i.toString() },
      );
  return { proof: proof.proof, publicInputs: own };
}
