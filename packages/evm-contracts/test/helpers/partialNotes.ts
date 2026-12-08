import type { ContractTransactionReceipt } from "ethers";
import {
  NOTE_TYPE_SINGLE,
  NOTE_VERSION,
  encryptWords,
  fixedBase,
  mintPsi,
  noteCore,
  selfPlaintext,
  type Note,
} from "@hisoka/wallets/note";
import type { DarkPool } from "../../typechain-types";
import { freshWord } from "./statement";

/** The stubbed pool's compliance key is 7*G, so a test holding c = 7 decrypts what compliance decrypts. */
export const COMPLIANCE_SECRET = 7n;

export interface Partial {
  note: Note;
  core: bigint;
  ephX: bigint;
  ciphertext: bigint[];
}

/** A partial note to `owner` under compliance key c*G: asset and value zero, keyed by its core. */
export async function partialNote(owner: bigint): Promise<Partial> {
  const c = await fixedBase(COMPLIANCE_SECRET);
  const eph = freshWord() % (1n << 250n);
  const minted = await mintPsi(eph, c);
  const note: Note = {
    noteVersion: NOTE_VERSION,
    assetId: 0n,
    noteType: NOTE_TYPE_SINGLE,
    conditionsHash: 0n,
    value: 0n,
    owner,
    psi: minted.leafPsi,
    parents: 0n,
    cMintX: c.x,
  };
  const core = await noteCore(note);
  const ciphertext = await encryptWords(
    minted.cek,
    { core },
    selfPlaintext(note, freshWord()),
  );
  return { note, core, ephX: minted.ephX, ciphertext };
}

/** The notes a receipt completed: each NoteCompleted with the NewNote of the same leaf. */
export function completions(
  pool: DarkPool,
  receipt: ContractTransactionReceipt,
) {
  const parsed = receipt.logs
    .map((l) => {
      try {
        return pool.interface.parseLog(l);
      } catch {
        return null;
      }
    })
    .filter((e) => e !== null);
  const notes = new Map<bigint, { leaf: bigint; ephX: bigint; ct: bigint[] }>();
  for (const e of parsed)
    if (e.name === "NewNote")
      notes.set(e.args.leafIndex, {
        leaf: BigInt(e.args.commitment),
        ephX: e.args.ephemeralPK_x,
        ct: e.args.packedCiphertext.map((w: string) => BigInt(w)),
      });
  return parsed
    .filter((e) => e.name === "NoteCompleted")
    .map((e) => ({
      leafIndex: e.args.leafIndex as bigint,
      core: BigInt(e.args.core),
      ...notes.get(e.args.leafIndex)!,
    }));
}
