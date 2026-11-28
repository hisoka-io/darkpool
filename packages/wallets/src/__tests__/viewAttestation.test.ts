import { describe, it, expect } from "vitest";
import { keccak256, toUtf8Bytes } from "ethers";
import { Fr } from "@aztec/foundation/fields";
import {
  MultisigRecipientError,
  VIEW_ATTEST_DOMAIN,
  assertAttestedMultisigRecipient,
  multisigAddress,
  verifyMultisigRecipient,
  viewAttestationMessage,
} from "../frost/index.js";
import {
  attestViewKeyInProcess,
  frostAccountDkg,
} from "../unsafe-sim/index.js";
import { SCHNORR_DOMAIN, scalarBaseMul } from "../tss/index.js";
import { addPoint } from "@zk-kit/baby-jubjub";

const BN254_FR = Fr.MODULUS;

async function reason(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof MultisigRecipientError) return e.reason;
    throw e;
  }
  return "accepted";
}

describe("gpk-bound multisig view key attestation", () => {
  it("pins the domain to its label and the message to a golden value", async () => {
    expect(VIEW_ATTEST_DOMAIN).toBe(
      BigInt(keccak256(toUtf8Bytes("hisoka.frost.viewkey.v1"))) % BN254_FR,
    );
    const msg = await viewAttestationMessage(
      scalarBaseMul(5n),
      scalarBaseMul(7n),
    );
    expect(Buffer.from(msg).toString("hex")).toBe(
      "15c9dde4fa8a246b95892f6255f9d222a5b3042a3b7d77fd60db93c7cc1493ec",
    );
  });

  it("accepts the group's own attestation of its receiving view key, from any quorum", async () => {
    const group = await frostAccountDkg(5, 3, SCHNORR_DOMAIN);
    const { viewPub } = await multisigAddress(group.gpk, new Fr(group.viewKey));
    const attestation = await attestViewKeyInProcess(
      group.gpk,
      group.shares,
      [2n, 4n, 5n],
      viewPub,
    );
    const recipient = await verifyMultisigRecipient(attestation);
    expect(recipient).toEqual({ gpk: group.gpk, viewPub });
    expect(() => assertAttestedMultisigRecipient(recipient)).not.toThrow();
  });

  it("rejects a swapped view key under a genuine group key", async () => {
    const group = await frostAccountDkg(3, 2, SCHNORR_DOMAIN);
    const { viewPub } = await multisigAddress(group.gpk, new Fr(group.viewKey));
    const attestation = await attestViewKeyInProcess(
      group.gpk,
      group.shares,
      [1n, 2n],
      viewPub,
    );
    const attackerView = scalarBaseMul(0xbadn);
    expect(
      await reason(
        verifyMultisigRecipient({ ...attestation, viewPub: attackerView }),
      ),
    ).toBe("ATTESTATION_INVALID");
  });

  it("rejects an attestation another group signed", async () => {
    const group = await frostAccountDkg(3, 2, SCHNORR_DOMAIN);
    const other = await frostAccountDkg(3, 2, SCHNORR_DOMAIN);
    const { viewPub } = await multisigAddress(other.gpk, new Fr(other.viewKey));
    const signedByOther = await attestViewKeyInProcess(
      other.gpk,
      other.shares,
      [1n, 3n],
      viewPub,
    );
    expect(
      await reason(
        verifyMultisigRecipient({ ...signedByOther, gpk: group.gpk }),
      ),
    ).toBe("ATTESTATION_INVALID");
  });

  it("rejects a group key or view key outside the prime-order subgroup, even one the group signed", async () => {
    const group = await frostAccountDkg(3, 2, SCHNORR_DOMAIN);
    const { viewPub } = await multisigAddress(group.gpk, new Fr(group.viewKey));
    // (0, -1) has order 2; adding it keeps a point on the curve but moves it off the subgroup.
    const orderTwo: [bigint, bigint] = [0n, BN254_FR - 1n];
    const offView = addPoint(viewPub, orderTwo);
    const signedOff = await attestViewKeyInProcess(
      group.gpk,
      group.shares,
      [1n, 2n],
      offView,
    );
    await expect(verifyMultisigRecipient(signedOff)).rejects.toThrow(
      /view key is not in the prime-order subgroup/,
    );
    const signed = await attestViewKeyInProcess(
      group.gpk,
      group.shares,
      [1n, 2n],
      viewPub,
    );
    await expect(
      verifyMultisigRecipient({
        ...signed,
        gpk: addPoint(group.gpk, orderTwo),
      }),
    ).rejects.toThrow(/group key is not in the prime-order subgroup/);
  });

  it("refuses at the witness gate a pair that was never verified, even a copy of a verified one", async () => {
    const group = await frostAccountDkg(3, 2, SCHNORR_DOMAIN);
    const { viewPub } = await multisigAddress(group.gpk, new Fr(group.viewKey));
    const verified = await verifyMultisigRecipient(
      await attestViewKeyInProcess(group.gpk, group.shares, [1n, 2n], viewPub),
    );
    for (const pair of [{ gpk: group.gpk, viewPub }, { ...verified }]) {
      expect(() => assertAttestedMultisigRecipient(pair)).toThrow(
        MultisigRecipientError,
      );
    }
  });
});
