import { describe, expect, it } from "vitest";
import { Fr } from "@hisoka/wallets";
import { registrationLeaf } from "@hisoka/wallets/keystore";
import {
  type AffinePoint,
  cekFor,
  encryptWords,
  fixedBase,
  noteLeaf,
  nullifier,
  paymentPlaintext,
  wrapCek,
} from "@hisoka/wallets/note";
import { foldPath } from "@hisoka/wallets/state";
import {
  depositStatement,
  type InputWitness,
  joinStatement,
  mintSelfOutput,
  type PaymentOutputWitness,
  registrationStatement,
  splitStatement,
  type SpenderWitness,
  transferStatement,
  withdrawStatement,
} from "@hisoka/wallets/tx";
import { type Owner, VectorReader, vector } from "./fixtures/vectors.js";

// The words a wallet compares a returned proof with, against the public words of the separate model the circuits are
// checked against.
const minted = async (
  w: Pick<PaymentOutputWitness, "note" | "eph">,
  C: AffinePoint,
  nkX: bigint,
) => ({
  output: await mintSelfOutput(
    w.eph,
    C,
    w.note.owner,
    nkX,
    w.note.parents,
    w.note,
  ),
});

const paid = async (w: PaymentOutputWitness, C: AffinePoint) => {
  const cek = await cekFor(w.eph, C);
  const leaf = await noteLeaf(w.note);
  return {
    eph: w.eph,
    note: w.note,
    leaf,
    ephX: (await fixedBase(w.eph)).x,
    cek,
    tag: w.payeeView.x,
    cekWrap: await wrapCek(cek, w.eph, w.payeeView),
    ciphertext: await encryptWords(
      cek,
      { leaf },
      paymentPlaintext(w.note, w.payeeNkX, [w.memo[0], w.memo[1]]),
    ),
  };
};

const rootOf = async (i: InputWitness) =>
  (
    await foldPath(
      new Fr(await noteLeaf(i.note)),
      i.index,
      i.path.map((s) => new Fr(s)),
    )
  ).toBigInt();

const spends = (s: SpenderWitness, i: InputWitness) =>
  nullifier(s.nk, s.cMint, i.note.psi, i.index);

const STATEMENTS: Record<string, (r: VectorReader) => Promise<bigint[]>> = {
  deposit: async (r) => {
    const witness = r.deposit();
    return depositStatement({
      witness,
      output: await minted(witness, witness.compliancePk, witness.nkPub.x),
    });
  },
  withdraw: async (r) => {
    const witness = r.withdraw();
    const nkX = (await fixedBase(witness.spender.nk)).x;
    return withdrawStatement(
      {
        witness,
        nullifiers: [await spends(witness.spender, witness.input)],
        change: await minted(witness.change, r.compliance(), nkX),
      },
      await rootOf(witness.input),
    );
  },
  transfer: async (r) => {
    const witness = r.transfer();
    const nkX = (await fixedBase(witness.spender.nk)).x;
    return transferStatement(
      {
        witness,
        nullifiers: [await spends(witness.spender, witness.input)],
        payment: await paid(witness.payment, r.compliance()),
        change: await minted(witness.change, r.compliance(), nkX),
      },
      await rootOf(witness.input),
    );
  },
  split: async (r) => {
    const witness = r.split();
    const nkX = (await fixedBase(witness.spender.nk)).x;
    const [a, b] = witness.outputs;
    return splitStatement(
      {
        witness,
        nullifiers: [await spends(witness.spender, witness.input)],
        outputs: [
          await minted(a, r.compliance(), nkX),
          await minted(b, r.compliance(), nkX),
        ],
      },
      await rootOf(witness.input),
    );
  },
  join: async (r) => {
    const witness = r.join();
    const nkX = (await fixedBase(witness.spender.nk)).x;
    const [a, b] = witness.inputs;
    return joinStatement(
      {
        witness,
        nullifiers: [
          await spends(witness.spender, a),
          await spends(witness.spender, b),
        ],
        output: await minted(witness.output, r.compliance(), nkX),
      },
      await rootOf(a),
    );
  },
  keystore_register: async (r) => {
    const witness = r.register();
    return registrationStatement(witness, await registrationLeaf(witness));
  },
};

describe("the statement a wallet computes for each action it sends", () => {
  for (const [circuit, statement] of Object.entries(STATEMENTS)) {
    const owners: Owner[] =
      circuit === "keystore_register" ? ["key"] : ["key", "account"];
    for (const owner of owners)
      it(`${circuit} (${owner} owner) equals the model's public words`, async () => {
        const v = vector(circuit, owner);
        expect(await statement(new VectorReader(v))).toEqual(
          v.public.map(BigInt),
        );
      });
  }
});
