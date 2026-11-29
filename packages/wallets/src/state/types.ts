import { Fr } from "@aztec/foundation/fields";
import { Note } from "../note/note.js";

/**
 * A note the wallet holds. It carries no key: the scalar that spends it is re-derived at spend time from
 * `isIncoming` and `derivationIndex` (`IKeyRepository.spendScalarFor`), so persisting or logging a record never
 * leaks spend authority.
 */
export interface WalletNote {
  note: Note;
  commitment: Fr;
  leafIndex: number;
  nullifier: Fr;
  isIncoming: boolean;
  derivationIndex: number | bigint;
  spent: boolean;
}
