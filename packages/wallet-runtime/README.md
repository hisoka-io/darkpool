# @hisoka/wallet-runtime

The wallet runtime for a Howl account: chain reads, note discovery, the note store, the nullifier sweep and the
spend pipeline (select, witness, root check, assemble, prove, verify, submit) over `@hisoka/wallets`.

## If you suspect a key is stolen

Sweep every note to a fresh account at once. A thief holding your spend key spends as fast as you do, and whoever
holds the live spend key can cancel every keystore recovery, so the sweep to a fresh account is the response, and
the first minutes count.

1. Create a fresh account (new seed) on a device you trust and copy one of its private payment addresses
   (`hiso_...`).
2. Run the sweep from the old account. It is one call:

   ```ts
   import { sweepAccount } from "@hisoka/wallet-runtime";

   const result = await sweepAccount(
     { pipeline, notes, account, sync, highWater },
     freshAddress,
     { onProgress: (event) => show(event) },
   );
   ```

   It brings discovery and the nullifier sweep to the chain head, then moves every unspent note, whole, to the
   fresh address: one private transfer per note, asset by asset, largest note first (`assetOrder` puts the
   assets you name first). It refuses an address that belongs to the account being swept, including every
   address the account has issued (`highWater` is the address counter, `AddressIssuer.highWater`), paid or not.

3. Read the result. `swept` lists every note that moved. `unswept` lists each note that did not, with its error
   code: `INPUT_SPENT` means it was spent elsewhere first; `LEASE_HELD`, `INPUT_PENDING` and `SUBMIT_FAILED` clear
   on their own or after a retry. Run the sweep again until `complete` is true: it resumes from the store, skips
   what already moved, and every transfer's zero-value change carries nothing to move.
4. Keep using only the fresh account. Notes that reach the old account later are swept the same way.

The sweep sends through the pipeline's own submitter and leases no fee note. It runs through a submitter that
needs no fee note (a sponsored relayer), or through the wallet's own account with `selfSubmit: true`, which links
that account to each transfer, the same rule every spend follows. A Nox submitter reports `SUBMIT_FAILED` for each
note until fee payment from the swept notes lands, which is the next step for this action.
