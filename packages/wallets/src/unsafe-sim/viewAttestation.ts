import { bjjCiphersuite as cs } from "../frost/ciphersuites/bjj.js";
import {
  aggregate,
  bindingFactors,
  commit,
  groupCommitment,
  signShare,
} from "../frost/frost.js";
import {
  viewAttestationMessage,
  type MultisigViewAttestation,
} from "../frost/viewAttestation.js";
import type { Point } from "../tss/bjj.js";

function random32(): Uint8Array {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

/**
 * Runs one FROST round over the view attestation with every share in one process. Real groups run the
 * round across their members; this is for tests and simulations that already hold every share.
 */
export async function attestViewKeyInProcess(
  gpk: Point,
  shares: ReadonlyMap<bigint, bigint>,
  quorum: readonly bigint[],
  viewPub: Point,
): Promise<MultisigViewAttestation> {
  const msg = await viewAttestationMessage(gpk, viewPub);
  const share = (id: bigint): bigint => {
    const s = shares.get(id);
    if (s === undefined) throw new Error(`no share for signer ${id}`);
    return s;
  };
  const rounds = [];
  for (const id of quorum) {
    rounds.push({
      id,
      ...(await commit(cs, id, share(id), random32(), random32())),
    });
  }
  const commitments = rounds.map((r) => r.commitment);
  const zs: bigint[] = [];
  for (const r of rounds) {
    zs.push(
      await signShare(cs, r.id, r.nonces, share(r.id), gpk, msg, commitments),
    );
  }
  const R = groupCommitment(
    cs,
    commitments,
    await bindingFactors(cs, gpk, msg, commitments),
  );
  return { gpk, viewPub, signature: aggregate(cs, R, zs) };
}
