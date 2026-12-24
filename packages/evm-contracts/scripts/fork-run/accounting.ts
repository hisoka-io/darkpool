/**
 * The pool's books against its token balances. The compliance keys the pool has announced open every leaf it holds: a
 * quorum of the ceremony's shares those under the ceremony's key, the scripted wallets' development secret those under
 * the key they changed it to. A note counts as unspent while the pool has not spent the nullifier the compliance side
 * derives for it. For each asset: the pool's balance must equal its unspent notes plus the posting escrows still open,
 * and the exit queue's balance must equal what it still owes. Run by scripts/rehearse-sepolia-fork.sh once nothing
 * else moves the pool.
 *
 * Env:
 *   DEPLOYMENT_FILE           the record deploy.ts wrote
 *   TOKENS_FILE               the two rehearsal assets
 *   FEE_TOKEN_FILE            the fee asset
 *   COMPLIANCE_CEREMONY_FILE  the ceremony's public transcript
 *   COMPLIANCE_SHARES_DIR     the folder of its share files
 *   ACCOUNTING_OUT            where the totals are written
 */
import { ethers, network } from "hardhat";
import * as fs from "fs";
import * as path from "path";
import {
  assetId,
  ecdhX,
  fixedBase,
  NoteDecryptError,
  openNote,
  pointFromX,
} from "@hisoka/wallets/note";
import type { OutputRow } from "@hisoka/wallets/state";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  assertShareMatches,
  complianceNullifier,
  parseShare,
  parseTranscript,
  partialDecrypt,
  thresholdComplianceEcdh,
  transcriptDigest,
  verifyTranscript,
  type ComplianceEcdh,
  type OpenedLeaf,
} from "@hisoka/wallets/threshold";
import {
  HowlClient,
  poolConfigFromJson,
  type ClientProvider,
} from "@hisoka/wallet-runtime/client";
import { assertLocalChain } from "../gov/install-safe-stack";
import { readJsonObject, requireEnv } from "../gov/safe";
import { LOCAL_PROVER } from "../howl-client";
import { check, checks, stringField } from "../rehearse-local-flows";
import { NEXT_COMPLIANCE_SECRET } from "../rehearse-local-wallets";
import {
  DarkPool__factory,
  ExitQueue__factory,
  MockERC20__factory,
} from "../../typechain-types";

class AccountingMismatch extends Error {}

const LOG_SPAN = 50_000;

async function main(): Promise<void> {
  const chainId = (await ethers.provider.getNetwork()).chainId;
  assertLocalChain(network.name, chainId);
  const recordFile = requireEnv("DEPLOYMENT_FILE");
  const record = readJsonObject(recordFile, "DEPLOYMENT_FILE");
  const tokens = {
    ...readJsonObject(requireEnv("TOKENS_FILE"), "TOKENS_FILE"),
    ...readJsonObject(requireEnv("FEE_TOKEN_FILE"), "FEE_TOKEN_FILE"),
  };
  const out = requireEnv("ACCOUNTING_OUT");
  const config = poolConfigFromJson(fs.readFileSync(recordFile, "utf8"));
  const pool = DarkPool__factory.connect(config.pool, ethers.provider);
  const queueAddr = ethers.getAddress(
    stringField(record, "contracts", "exitQueue"),
  );
  const queue = ExitQueue__factory.connect(queueAddr, ethers.provider);

  const serialized = fs.readFileSync(
    requireEnv("COMPLIANCE_CEREMONY_FILE"),
    "utf8",
  );
  const ceremony = await verifyTranscript(parseTranscript(serialized), {
    chainId,
  });
  const sharesDir = requireEnv("COMPLIANCE_SHARES_DIR");
  const shares = fs
    .readdirSync(sharesDir)
    .sort()
    .slice(0, ceremony.threshold)
    .map((file) => {
      const share = parseShare(
        fs.readFileSync(path.join(sharesDir, file), "utf8"),
      );
      assertShareMatches(share, ceremony, transcriptDigest(serialized));
      return share;
    });
  if (shares.length < ceremony.threshold)
    throw new AccountingMismatch(
      `${sharesDir} holds ${shares.length} shares; the quorum is ${ceremony.threshold}`,
    );
  /** The compliance side's one operation, by the x of the key it answers for. */
  const ecdhOf = new Map<bigint, ComplianceEcdh>([
    [
      ceremony.complianceKey.x,
      thresholdComplianceEcdh(
        (P) =>
          Promise.all(
            shares.map(({ id, share }) => partialDecrypt(id, share, P)),
          ),
        ceremony.verificationKeys,
        ceremony.threshold,
      ),
    ],
    [
      (await fixedBase(NEXT_COMPLIANCE_SECRET)).x,
      async (x) => ecdhX(NEXT_COMPLIANCE_SECRET, await pointFromX(x)),
    ],
  ]);

  // A wallet of a phrase nobody holds: only its read of the pool's public history is used.
  const reader = await HowlClient.open({
    provider: ethers.provider as unknown as ClientProvider,
    signer: (await ethers.getSigners())[0],
    config,
    seed: await SeedRoot.fromMnemonic(
      ethers.Wallet.createRandom().mnemonic?.phrase ?? "",
    ),
    prover: LOCAL_PROVER,
    logSpan: LOG_SPAN,
    receiptPollMs: 500,
    receiptTimeoutMs: 60_000,
    log: () => undefined,
  });
  const { history, block } = await reader.sync();
  check(
    "the pool's first compliance key is the ceremony's",
    history.complianceKeys[0].key.x,
    ceremony.complianceKey.x,
  );
  const keys = history.complianceKeys.map(({ version, key }) => {
    const ecdh = ecdhOf.get(key.x);
    if (ecdh === undefined)
      throw new AccountingMismatch(
        `this run holds no secret for the pool's compliance key version ${version}`,
      );
    return { x: key.x, ecdh };
  });
  /** `row` under the key it opens with; an altered or foreign row opens under none. */
  const open = async (
    row: OutputRow,
  ): Promise<OpenedLeaf & { ecdh: ComplianceEcdh }> => {
    for (const { x, ecdh } of keys) {
      try {
        const opened = await openNote(await ecdh(row.ephX), x, {
          ciphertext: [...row.ciphertext],
          leaf: row.leaf,
          ...(row.kind === "completed" ? { core: row.core } : {}),
        });
        return { note: opened.note, nkX: opened.nkX, ecdh };
      } catch (error) {
        if (!(error instanceof NoteDecryptError)) throw error;
      }
    }
    throw new AccountingMismatch(
      `no compliance key of the pool opens leaf ${row.leafIndex}`,
    );
  };
  const spent = new Set(history.actions.flatMap((a) => a.nullifiers));
  const unspent = new Map<bigint, bigint>();
  let opened = 0;
  let spentNotes = 0;
  for (const row of history.actions.flatMap((a) => a.outputs)) {
    const { ecdh, ...leaf } = await open(row);
    opened += 1;
    if (
      spent.has(
        await complianceNullifier(leaf, Number(row.leafIndex), {
          ecdh,
          keyXs: [],
        }),
      )
    ) {
      spentNotes += 1;
      continue;
    }
    unspent.set(
      leaf.note.assetId,
      (unspent.get(leaf.note.assetId) ?? 0n) + leaf.note.value,
    );
  }
  // Leaf 0 is the genesis leaf, which is no note.
  check(
    "leaves opened by the pool's compliance keys",
    opened,
    (await pool.getNextLeafIndex()) - 1n,
  );

  const escrowed = new Map<bigint, bigint>();
  const paid = await pool.queryFilter(
    pool.filters.PostingPaid(),
    config.startBlock,
    block,
  );
  const refunded = new Set(
    (
      await pool.queryFilter(
        pool.filters.PostingRefunded(),
        config.startBlock,
        block,
      )
    ).map((e) => e.args.escrow),
  );
  const completed = new Set(
    (
      await pool.queryFilter(
        pool.filters.NoteCompleted(),
        config.startBlock,
        block,
      )
    ).map((e) => e.args.core),
  );
  for (const { args } of paid) {
    if (refunded.has(args.escrow) || completed.has(args.core)) continue;
    escrowed.set(args.assetId, (escrowed.get(args.assetId) ?? 0n) + args.value);
  }

  const assets = [];
  for (const name of ["give", "want", "fee"]) {
    const address = ethers.getAddress(String(tokens[name]));
    const token = MockERC20__factory.connect(address, ethers.provider);
    const id = assetId(BigInt(address), chainId);
    const notes = unspent.get(id) ?? 0n;
    const escrows = escrowed.get(id) ?? 0n;
    const poolBalance = await token.balanceOf(config.pool, { blockTag: block });
    const queueBalance = await token.balanceOf(queueAddr, { blockTag: block });
    const owed = await queue.owed(address, { blockTag: block });
    check(
      `${name} asset: the pool's balance is its unspent notes plus its open escrows`,
      poolBalance,
      notes + escrows,
    );
    check(
      `${name} asset: the exit queue holds what it owes`,
      queueBalance,
      owed,
    );
    assets.push({
      name,
      address,
      poolBalance: poolBalance.toString(),
      unspentNotes: notes.toString(),
      openEscrows: escrows.toString(),
      queueBalance: queueBalance.toString(),
      queueOwed: owed.toString(),
    });
    unspent.delete(id);
  }
  check("unspent notes of an asset the run does not know", unspent.size, 0);
  fs.writeFileSync(
    out,
    JSON.stringify(
      {
        block,
        complianceKeys: keys.length,
        leavesOpened: opened,
        spentNotes,
        assets,
        checks,
      },
      null,
      2,
    ),
  );
  console.log(`ACCOUNTING PASSED (${checks.length} checks); ${out}`);
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(
      error instanceof Error && error.constructor.name !== "Error"
        ? `ACCOUNTING FAILED: ${error.message}`
        : error,
    );
    process.exit(1);
  });
