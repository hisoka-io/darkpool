// Statement vectors of a separate Python model: a witness by parameter name, the scalar words and eighth points it
// expands to, and the public words it proves. Test keys only.
import { readFileSync } from "node:fs";
import type { AffinePoint, Note } from "@hisoka/wallets/note";
import type { KeystoreLeaf, KeystoreOp } from "@hisoka/wallets/keystore";
import type {
  DepositWitness,
  JoinWitness,
  PaymentOutputWitness,
  SelfOutputWitness,
  SpendContextWitness,
  SpenderWitness,
  SplitWitness,
  TransferWitness,
  WithdrawWitness,
} from "@hisoka/wallets/tx";
import type {
  KeystoreRegisterInputs,
  KeystoreRotateInputs,
} from "../../circom/inputs.js";

export type Owner = "key" | "account";

interface PointJson {
  x: string;
  y: string;
}
type Words = Record<string, string>;
interface KeystoreJson {
  is_account: boolean;
  slot: string;
  acc_secret: string;
  blind: string;
  leaf: Words;
  path: string[];
}

export interface Vector {
  inputs: Record<string, unknown>;
  circom: Record<string, unknown>;
  public: string[];
}

export function vector(circuit: string, owner: Owner): Vector {
  const file = new URL(`./vectors/${circuit}.json`, import.meta.url);
  const doc = JSON.parse(readFileSync(file, "utf8")) as Partial<
    Record<Owner, Vector>
  >;
  const v = doc[owner];
  if (v === undefined) throw new Error(`${circuit} has no ${owner} vector`);
  return v;
}

/** Reads one vector's inputs by name; the signature is the one made under the circuit's challenge. */
export class VectorReader {
  constructor(readonly v: Vector) {}

  private at(name: string): unknown {
    const signed = name === "sig_r" || name === "sig_z";
    const from = signed ? this.v.circom : this.v.inputs;
    if (!(name in from)) throw new Error(`the vector has no ${name}`);
    return from[name];
  }
  word(name: string): bigint {
    return BigInt(this.at(name) as string);
  }
  words(name: string): bigint[] {
    return (this.at(name) as string[]).map(BigInt);
  }
  flag(name: string): boolean {
    return this.at(name) as boolean;
  }
  point(name: string): AffinePoint {
    const p = this.at(name) as PointJson;
    return { x: BigInt(p.x), y: BigInt(p.y) };
  }
  note(name: string): Note {
    const n = this.at(name) as Words;
    return {
      noteVersion: BigInt(n.note_version),
      assetId: BigInt(n.asset_id),
      noteType: BigInt(n.note_type),
      conditionsHash: BigInt(n.conditions_hash),
      value: BigInt(n.value),
      owner: BigInt(n.owner),
      psi: BigInt(n.psi),
      parents: BigInt(n.parents),
      cMintX: BigInt(n.c_mint_x),
    };
  }
  leaf(l: Words): KeystoreLeaf {
    return {
      accountId: BigInt(l.account_id),
      version: BigInt(l.version),
      spendCommit: BigInt(l.spend_commit),
      recoveryCommit: BigInt(l.recovery_commit),
      pendingCommit: BigInt(l.pending_commit),
      pendingEta: BigInt(l.pending_eta),
    };
  }
  compliance(): AffinePoint {
    return {
      x: this.word("compliance_pubkey_x"),
      y: this.word("compliance_pubkey_y"),
    };
  }
  context(): SpendContextWitness {
    return {
      boundParamsHash: this.word("bound_params_hash"),
      timeWord: this.word("time_word"),
      ksRoot: this.word("ks_root"),
      hookRoot: this.word("hook_root"),
      compliancePk: this.compliance(),
    };
  }
  spender(): SpenderWitness {
    const k = this.at("keystore") as KeystoreJson;
    return {
      ak: this.point("ak"),
      nk: this.word("nk"),
      ownerTag: this.word("owner_tag"),
      keystore: {
        isAccount: k.is_account,
        slot: BigInt(k.slot),
        accSecret: BigInt(k.acc_secret),
        blind: BigInt(k.blind),
        leaf: this.leaf(k.leaf),
        path: k.path.map(BigInt),
      },
      cMint: this.point("c_mint"),
      signature: { r: this.point("sig_r"), z: this.word("sig_z") },
    };
  }
  output(note: string, eph: string, blind: string): SelfOutputWitness {
    return {
      note: this.note(note),
      eph: this.word(eph),
      blind: this.word(blind),
    };
  }
  change(): SelfOutputWitness {
    return this.output("change_note", "change_eph", "change_blind");
  }
  input(note: string, index: string, path: string) {
    return {
      note: this.note(note),
      index: this.word(index),
      path: this.words(path),
    };
  }

  deposit(): DepositWitness {
    return {
      boundParamsHash: this.word("bound_params_hash"),
      compliancePk: this.compliance(),
      note: this.note("note"),
      isAccount: this.flag("is_account"),
      ak: this.point("ak"),
      handle: this.word("handle"),
      nkPub: this.point("nk_pub"),
      ownerTag: this.word("owner_tag"),
      eph: this.word("eph"),
    };
  }
  withdraw(): WithdrawWitness {
    return {
      context: this.context(),
      recipient: this.word("recipient"),
      withdrawValue: this.word("withdraw_value"),
      spender: this.spender(),
      input: this.input("old_note", "old_note_index", "old_note_path"),
      change: this.change(),
    };
  }
  payment(): PaymentOutputWitness {
    const [m0, m1] = this.words("memo");
    return {
      note: this.note("payment_note"),
      eph: this.word("payment_eph"),
      payeeIsAccount: this.flag("payee_is_account"),
      payeeAk: this.point("payee_ak"),
      payeeHandle: this.word("payee_handle"),
      payeeNkX: this.word("payee_nk_x"),
      payeeOwnerTag: this.word("payee_owner_tag"),
      payeeView: this.point("payee_view"),
      memo: [m0, m1],
    };
  }
  transfer(): TransferWitness {
    return {
      context: this.context(),
      spender: this.spender(),
      input: this.input("old_note", "old_note_index", "old_note_path"),
      payment: this.payment(),
      change: this.change(),
    };
  }
  split(): SplitWitness {
    return {
      context: this.context(),
      spender: this.spender(),
      input: this.input("note_in", "index_in", "path_in"),
      outputs: [
        this.output("note_out_1", "eph_1", "blind_1"),
        this.output("note_out_2", "eph_2", "blind_2"),
      ],
    };
  }
  join(): JoinWitness {
    return {
      context: this.context(),
      spender: this.spender(),
      inputs: [
        this.input("note_a", "index_a", "path_a"),
        this.input("note_b", "index_b", "path_b"),
      ],
      blindB: this.word("blind_b"),
      output: this.output("note_out", "eph_out", "blind_out"),
    };
  }
  register(): KeystoreRegisterInputs {
    return {
      slot: this.word("slot"),
      path: this.words("path"),
      accSecret: this.word("acc_secret"),
      spendKey: this.point("spend_key"),
      recoveryKey: this.flag("has_recovery")
        ? this.point("recovery_key")
        : undefined,
    };
  }
  rotate(): KeystoreRotateInputs {
    return {
      chainId: this.word("chain_id"),
      slot: this.word("slot"),
      now: this.word("now"),
      op: Number(this.word("op")) as KeystoreOp,
      path: this.words("path"),
      leaf: this.leaf(this.at("leaf") as Words),
      signer: this.point("signer"),
      signature: { r: this.point("sig_r"), z: this.word("sig_z") },
      newCommit: this.word("new_commit"),
    };
  }
}

/** The scalar words and eighth points a vector's own model computed, by the circuit's signal names. */
export function expansions(v: Vector): Map<string, bigint[]> {
  const out = new Map<string, bigint[]>();
  for (const [name, value] of Object.entries(v.circom)) {
    if (name === "sig_z") continue;
    if (Array.isArray(value)) out.set(name, value.map(BigInt));
    else {
      const p = value as PointJson;
      out.set(name, [BigInt(p.x), BigInt(p.y)]);
    }
  }
  return out;
}
