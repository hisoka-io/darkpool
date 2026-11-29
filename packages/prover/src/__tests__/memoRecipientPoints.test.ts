import { describe, it, expect } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import { Base8, mulPointEscalar, Point } from "@zk-kit/baby-jubjub";
import {
  NOTE_TYPE_MULTISIG,
  NOTE_TYPE_STANDARD,
  verifyMultisigRecipient,
  type AttestedMultisigRecipient,
} from "@hisoka/wallets/frost";
import { attestViewKeyInProcess } from "@hisoka/wallets/unsafe-sim";
import { memoRecipientPoints } from "../marshal.js";
import { ProofInputError } from "../errors.js";

const STANDARD = new Fr(NOTE_TYPE_STANDARD);
const MULTISIG = new Fr(NOTE_TYPE_MULTISIG);

const IN_PUB: Point<bigint> = mulPointEscalar(Base8, 0xbeefn);
const GPK_SECRET = 0x5eedn;
const GPK: Point<bigint> = mulPointEscalar(Base8, GPK_SECRET);
const VIEW_PUB: Point<bigint> = mulPointEscalar(Base8, 0xf00dn);

async function attested(
  viewPub: Point<bigint>,
): Promise<AttestedMultisigRecipient> {
  return verifyMultisigRecipient(
    await attestViewKeyInProcess(
      GPK,
      new Map([[1n, GPK_SECRET]]),
      [1n],
      viewPub,
    ),
  );
}

describe("memoRecipientPoints", () => {
  it("collapses spend and view for a STANDARD memo", () => {
    expect(memoRecipientPoints("transfer", STANDARD, IN_PUB)).toStrictEqual({
      spend: IN_PUB,
      view: IN_PUB,
    });
  });

  it("decouples spend and view for an attested MULTISIG memo", async () => {
    expect(
      memoRecipientPoints(
        "transfer_multisig",
        MULTISIG,
        undefined,
        await attested(VIEW_PUB),
      ),
    ).toStrictEqual({ spend: GPK, view: VIEW_PUB });
  });

  it("refuses a MULTISIG recipient the group did not attest", () => {
    const call = () =>
      memoRecipientPoints("transfer_multisig", MULTISIG, undefined, {
        gpk: GPK,
        viewPub: VIEW_PUB,
      });
    expect(call).toThrow(ProofInputError);
    expect(call).toThrow(/transfer_multisig.*verifyMultisigRecipient/);
  });

  it("rejects both recipient forms at once", () => {
    const call = () =>
      memoRecipientPoints("transfer", MULTISIG, IN_PUB, {
        gpk: GPK,
        viewPub: VIEW_PUB,
      });
    expect(call).toThrow(ProofInputError);
    expect(call).toThrow(/transfer.*recipientMultisig, never both/);
  });

  it("rejects a multisig recipient on a STANDARD memo", () => {
    const call = () =>
      memoRecipientPoints("transfer", STANDARD, undefined, {
        gpk: GPK,
        viewPub: VIEW_PUB,
      });
    expect(call).toThrow(ProofInputError);
    expect(call).toThrow(
      /transfer.*recipientMultisig requires the memo note_type to be MULTISIG/,
    );
  });

  it("rejects a memo with no recipient at all", () => {
    const call = () => memoRecipientPoints("transfer", STANDARD);
    expect(call).toThrow(ProofInputError);
    expect(call).toThrow(
      /transfer.*recipientInPub or recipientMultisig is required/,
    );
  });

  it("rejects a single recipient key on a MULTISIG memo", () => {
    const call = () =>
      memoRecipientPoints("transfer_multisig", MULTISIG, IN_PUB);
    expect(call).toThrow(ProofInputError);
    expect(call).toThrow(
      /transfer_multisig.*MULTISIG memo requires recipientMultisig/,
    );
  });

  it("rejects a collapsed multisig pair the circuit biconditional would reject", async () => {
    const collapsed = await attested(GPK);
    const call = () =>
      memoRecipientPoints("transfer_multisig", MULTISIG, undefined, collapsed);
    expect(call).toThrow(ProofInputError);
    expect(call).toThrow(/transfer_multisig.*gpk and viewPub must not share x/);
  });
});
