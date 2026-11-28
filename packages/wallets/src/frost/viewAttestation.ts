import { Fr } from "@aztec/foundation/fields";
import { Poseidon } from "../crypto/Poseidon.js";
import { assertBjjSubgroupPoint } from "../note/keys.js";
import type { Point } from "../tss/bjj.js";
import { bjjCiphersuite, encodeMessage } from "./ciphersuites/bjj.js";
import { verify, type Signature } from "./frost.js";

/** keccak256("hisoka.frost.viewkey.v1") reduced into the BN254 scalar field; distinct from every spend action. */
export const VIEW_ATTEST_DOMAIN =
  0x24ae0721186f7d5647c8454c65ab61af6357736180b8f76308d04439f87734f7n;

/** A group's signature binding one receiving view point to its spend key. */
export interface MultisigViewAttestation {
  readonly gpk: Point;
  readonly viewPub: Point;
  readonly signature: Signature<Point>;
}

/** What a payer may send to: a view point the group itself signed for. */
export interface AttestedMultisigRecipient {
  readonly gpk: Point;
  readonly viewPub: Point;
}

export class MultisigRecipientError extends Error {
  constructor(
    readonly reason: "ATTESTATION_INVALID" | "UNATTESTED",
    message: string,
  ) {
    super(message);
    this.name = "MultisigRecipientError";
  }
}

// Only objects this module returned pass the synchronous witness gate; a hand-built {gpk, viewPub} pair is
// exactly the swapped-view-key shape the attestation exists to stop.
const ATTESTED = new WeakSet<object>();

/** The message the group signs (one FROST round, any quorum) to vouch for `viewPub`. */
export async function viewAttestationMessage(
  gpk: Point,
  viewPub: Point,
): Promise<Uint8Array> {
  const m = await Poseidon.hash(
    [VIEW_ATTEST_DOMAIN, gpk[0], gpk[1], viewPub[0], viewPub[1]].map(
      (x) => new Fr(x),
    ),
  );
  return encodeMessage(m.toBigInt());
}

/**
 * Checks the group's signature over the view point before a payer may send to it. Without it a swapped view
 * key keeps the note owned by the group (owner binds gpk) while the attacker reads it and the group cannot
 * find it.
 */
export async function verifyMultisigRecipient(
  attestation: MultisigViewAttestation,
): Promise<AttestedMultisigRecipient> {
  assertBjjSubgroupPoint(attestation.gpk, "Multisig group key");
  assertBjjSubgroupPoint(attestation.viewPub, "Multisig view key");
  const msg = await viewAttestationMessage(
    attestation.gpk,
    attestation.viewPub,
  );
  if (
    !(await verify(bjjCiphersuite, attestation.gpk, msg, attestation.signature))
  ) {
    throw new MultisigRecipientError(
      "ATTESTATION_INVALID",
      "multisig recipient: the group's signature does not cover this view key under this group key; ask the group for a fresh attested address",
    );
  }
  const recipient: AttestedMultisigRecipient = Object.freeze({
    gpk: attestation.gpk,
    viewPub: attestation.viewPub,
  });
  ATTESTED.add(recipient);
  return recipient;
}

/** The synchronous gate every MULTISIG memo witness passes through. */
export function assertAttestedMultisigRecipient(recipient: object): void {
  if (!ATTESTED.has(recipient)) {
    throw new MultisigRecipientError(
      "UNATTESTED",
      "multisig recipient: pass the object verifyMultisigRecipient returned; an unverified {gpk, viewPub} pair could carry a substituted view key",
    );
  }
}
