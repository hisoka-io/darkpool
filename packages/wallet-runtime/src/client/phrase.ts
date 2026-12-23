import { Mnemonic, Wallet } from "ethers";
import { BrowserStore } from "../store/browserStore.js";
import { ClientError } from "./errors.js";

/** Twelve new words. */
export function newPhrase(): string {
  const { mnemonic } = Wallet.createRandom();
  if (mnemonic === null)
    throw new ClientError("CONFIG", "this browser made no recovery phrase");
  return mnemonic.phrase;
}

/** `phrase` in lower case with single spaces, the way the wallet takes it. */
export const tidyPhrase = (phrase: string): string =>
  phrase.trim().toLowerCase().split(/\s+/).join(" ");

/** Whether these are the words of a wallet. Ask before `forgetPhrase`: a typing mistake must not cost the kept one. */
export const isPhrase = (phrase: string): boolean =>
  Mnemonic.isValidMnemonic(tidyPhrase(phrase));

async function withStore<T>(use: (store: BrowserStore) => Promise<T>) {
  const store = await BrowserStore.open();
  try {
    return await use(store);
  } finally {
    store.close();
  }
}

/** The phrase of the wallet this browser keeps, or null: open the wallet with it, or show it to its owner. */
export const savedPhrase = (): Promise<string | null> =>
  withStore((store) => store.loadPhrase());

/** Forgets the kept phrase. Whoever has not written it down loses that wallet. */
export const forgetPhrase = (): Promise<void> =>
  withStore((store) => store.forgetPhrase());

/** The way out of `STORE_UNREADABLE`: the wallet starts again from its phrase. It forgets an action in flight, so wait
 *  half an hour before paying again. */
export const clearRows = (): Promise<void> =>
  withStore((store) => store.clear());
