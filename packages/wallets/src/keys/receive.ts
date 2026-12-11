import { openNote, type OpenedNote, unwrapCek } from "../note/cipher.js";
import {
  type AddressViewingKey,
  AddressMismatchError,
  KeyTreeError,
} from "./account.js";
import { addressOwner, addressTag } from "./address.js";

/** A payment output as an incoming scanner reads it from the chain. */
export interface IncomingRow {
  readonly tag: bigint;
  readonly leaf: bigint;
  readonly ephX: bigint;
  readonly cekWrap: bigint;
  readonly ciphertext: bigint[];
  readonly cMintX: bigint;
}

export interface ReceivedPayment {
  readonly opened: OpenedNote;
  readonly cek: bigint;
}

/**
 * Opens a payment to one address: the row must carry the address's static tag, the CEK unwraps with `v_d`, the note
 * must hash back to the row's leaf with this address's `NK_d.x` in word 4, and its owner must be the address's owner
 * (the Janus check, `AddressMismatchError`: hold the note apart, never acknowledge it).
 */
export async function openPayment(
  key: AddressViewingKey,
  row: IncomingRow,
  d: bigint,
): Promise<ReceivedPayment> {
  if (row.tag !== addressTag(key.address))
    throw new KeyTreeError(
      `row tag 0x${row.tag.toString(16)} is not address ${d}'s tag`,
    );
  const cek = await unwrapCek(row.cekWrap, key.vd, row.ephX);
  const opened = await openNote(
    cek,
    row.cMintX,
    { ciphertext: row.ciphertext, leaf: row.leaf },
    key.address.nkX,
  );
  if (opened.note.owner !== (await addressOwner(key.address)))
    throw new AddressMismatchError(d);
  return { opened, cek };
}
