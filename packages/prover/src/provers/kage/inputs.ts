import type { InputMap } from "@noir-lang/noir_js";
import { FR_MODULUS, type AffinePoint, type Note } from "@hisoka/wallets/note";
import { KS_DEPTH } from "@hisoka/wallets/keystore";
import { ProofInputError } from "../../errors.js";
import type { SpendContext, SpendKeystore } from "../../notes.js";
import type { SwapFee, SwapOutput, SwapSpend } from "./types.js";

export const TREE_DEPTH = 32;
const TWO_POW_64 = 1n << 64n;
const TWO_POW_128 = 1n << 128n;

const hex = (v: bigint): string => `0x${v.toString(16)}`;

export function field(circuit: string, name: string, v: bigint): string {
  if (v < 0n || v >= FR_MODULUS)
    throw new ProofInputError(
      circuit,
      `${name} 0x${v.toString(16)} is not a canonical field element`,
    );
  return hex(v);
}

// A side's terms commitment hides its amounts only behind the salt: zero (or a reused salt) leaves listed assets and
// round amounts open to a brute force, so every order draws a fresh non-zero salt.
export function swapSalt(circuit: string, name: string, v: bigint): string {
  if (v === 0n)
    throw new ProofInputError(
      circuit,
      `${name} is zero; draw a fresh random salt for every order`,
    );
  return field(circuit, name, v);
}

export function u128(circuit: string, name: string, v: bigint): string {
  if (v < 0n || v >= TWO_POW_128)
    throw new ProofInputError(circuit, `${name} ${v} must fit u128`);
  return v.toString();
}

function u64(circuit: string, name: string, v: bigint): string {
  if (v < 0n || v >= TWO_POW_64)
    throw new ProofInputError(circuit, `${name} ${v} must fit u64`);
  return v.toString();
}

function point(circuit: string, name: string, p: AffinePoint): InputMap {
  return {
    x: field(circuit, `${name}.x`, p.x),
    y: field(circuit, `${name}.y`, p.y),
  };
}

function path(
  circuit: string,
  name: string,
  words: readonly bigint[],
  depth: number,
): string[] {
  if (words.length !== depth)
    throw new ProofInputError(
      circuit,
      `${name} has ${words.length} siblings, the circuit takes ${depth}`,
    );
  return words.map((w, i) => field(circuit, `${name}[${i}]`, w));
}

export function noteInput(circuit: string, name: string, n: Note): InputMap {
  return {
    note_version: field(circuit, `${name}.noteVersion`, n.noteVersion),
    asset_id: field(circuit, `${name}.assetId`, n.assetId),
    note_type: field(circuit, `${name}.noteType`, n.noteType),
    conditions_hash: field(circuit, `${name}.conditionsHash`, n.conditionsHash),
    value: u128(circuit, `${name}.value`, n.value),
    owner: field(circuit, `${name}.owner`, n.owner),
    psi: field(circuit, `${name}.psi`, n.psi),
    parents: field(circuit, `${name}.parents`, n.parents),
    c_mint_x: field(circuit, `${name}.cMintX`, n.cMintX),
  };
}

function keystoreInput(circuit: string, k: SpendKeystore): InputMap {
  return {
    is_account: k.isAccount,
    slot: field(circuit, "keystore.slot", k.slot),
    acc_secret: field(circuit, "keystore.accSecret", k.accSecret),
    blind: field(circuit, "keystore.blind", k.blind),
    leaf: {
      account_id: field(circuit, "keystore.leaf.accountId", k.leaf.accountId),
      version: field(circuit, "keystore.leaf.version", k.leaf.version),
      spend_commit: field(
        circuit,
        "keystore.leaf.spendCommit",
        k.leaf.spendCommit,
      ),
      recovery_commit: field(
        circuit,
        "keystore.leaf.recoveryCommit",
        k.leaf.recoveryCommit,
      ),
      pending_commit: field(
        circuit,
        "keystore.leaf.pendingCommit",
        k.leaf.pendingCommit,
      ),
      pending_eta: u64(circuit, "keystore.leaf.pendingEta", k.leaf.pendingEta),
    },
    path: path(circuit, "keystore.path", k.path, KS_DEPTH),
  };
}

// The spend statement prefix, in the order every spend circuit declares it.
export function contextInput(circuit: string, c: SpendContext): InputMap {
  return {
    bound_params_hash: field(circuit, "boundParamsHash", c.boundParamsHash),
    time_word: field(circuit, "timeWord", c.timeWord),
    ks_root: field(circuit, "ksRoot", c.ksRoot),
    hook_root: field(circuit, "hookRoot", c.hookRoot),
    compliance_pubkey_x: field(circuit, "compliancePk.x", c.compliancePk.x),
    compliance_pubkey_y: field(circuit, "compliancePk.y", c.compliancePk.y),
  };
}

export function spendInput(circuit: string, s: SwapSpend): InputMap {
  return {
    note_in: noteInput(circuit, "noteIn", s.noteIn),
    ak: point(circuit, "ak", s.ak),
    nk: field(circuit, "nk", s.nk),
    owner_tag: field(circuit, "ownerTag", s.ownerTag),
    keystore: keystoreInput(circuit, s.keystore),
    c_mint: point(circuit, "cMint", s.cMint),
    index_in: field(circuit, "index", s.index),
    path_in: path(circuit, "path", s.path, TREE_DEPTH),
    sig_r: point(circuit, "signature.r", s.signature.r),
    sig_z: field(circuit, "signature.z", s.signature.z),
  };
}

export function feeInput(circuit: string, name: string, f: SwapFee): InputMap {
  return {
    note: noteInput(circuit, `${name}.note`, f.note),
    eph: field(circuit, `${name}.eph`, f.eph),
    payee: {
      is_account: f.payeeIsAccount,
      ak: point(circuit, `${name}.payeeAk`, f.payeeAk),
      handle: field(circuit, `${name}.payeeHandle`, f.payeeHandle),
      nk_x: field(circuit, `${name}.payeeNkX`, f.payeeNkX),
      owner_tag: field(circuit, `${name}.payeeOwnerTag`, f.payeeOwnerTag),
      view: point(circuit, `${name}.payeeView`, f.payeeView),
    },
  };
}

export function outputInput(
  circuit: string,
  prefix: string,
  o: SwapOutput,
): InputMap {
  return {
    [`${prefix}_note`]: noteInput(circuit, prefix, o.note),
    [`${prefix}_eph`]: field(circuit, `${prefix}.eph`, o.eph),
    [`${prefix}_blind`]: field(circuit, `${prefix}.blind`, o.blind),
  };
}
