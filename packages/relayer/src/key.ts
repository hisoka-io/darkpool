import {
  mkdirSync,
  readFileSync,
  renameSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { Wallet } from "ethers";

const KEY_FILE = "key";

/**
 * The relayer's own account. The first start makes the key on this machine; it is written once, readable by its owner
 * alone, and nothing here prints or returns it.
 */
export function openKey(stateDir: string): Wallet {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const file = join(stateDir, KEY_FILE);
  try {
    writeFileSync(file, Wallet.createRandom().privateKey, {
      mode: 0o600,
      flag: "wx",
    });
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException).code !== "EEXIST") throw cause;
  }
  if ((statSync(file).mode & 0o077) !== 0)
    throw new Error("the key file is readable by other users; chmod 600 it");
  return new Wallet(readFileSync(file, "utf8").trim());
}

/** Sets the present key aside, so the next start makes another. The old file stays until its leftover money is moved. */
export function retireKey(stateDir: string, now: number): string {
  const aside = join(stateDir, `${KEY_FILE}.retired-${now}`);
  renameSync(join(stateDir, KEY_FILE), aside);
  return aside;
}
