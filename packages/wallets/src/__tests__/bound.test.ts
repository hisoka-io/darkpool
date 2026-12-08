import { describe, it, expect } from "vitest";
import { AbiCoder, keccak256 } from "ethers";
import {
  ACTION_DOMAIN,
  BoundParamsError,
  FEE_DOMAIN,
  FR_MODULUS,
  assetId,
  boundParamsHash,
  completionActionParams,
  feeActionParams,
  feeIntentHash,
  fixedBase,
  keyOwner,
  leafOf,
  postingActionParams,
  splitTimeWord,
  swapActionParams,
  swapTerms,
  timeWord,
  withdrawActionParams,
  withdrawMessage,
} from "../note/index.js";

// Same vectors in evm note-lib.test.ts. The record and filler data hashes are record.test.ts's, the nullifier is the
// withdraw fixture's, and the core and leaf are Noir note.nr's KAT note.
const POOL = "0x000000000000000000000000000000000000dEaD";
const SUBMITTER = "0x00000000000000000000000000000000000000b0";
const RECIPIENT = "0x00000000000000000000000000000000000000c0";
const REFUND = "0x00000000000000000000000000000000000000d0";
const TARGET = "0x00000000000000000000000000000000000000a0";
const ADAPTER = "0x00000000000000000000000000000000000000e0";
const EXPIRY = 1_900_000_000n;
const INTENT = `0x${"11".repeat(32)}`;
const NOX_PAYMENT_ID = `0x${"22".repeat(32)}`;
const RECORD_DATA_HASH =
  "0x6710460ea6891edb14f1c81acbc2a36bbbb50ea4d816210e461bb5a9a2aad9d2";
const FILLER_DATA_HASH =
  "0x437966bd3eda9fe780888822265ad27c89e69905411eef85ee63178ef984790f";
const WITHDRAW_NF =
  0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4n;
const KAT_CORE =
  0x15a902478071f70c9d4a62584831a0c955e50d6abc2570830179d8a5f4227ad4n;
const KAT_LEAF =
  0x17eef6ad7d0372bddde44726362c8d7200746a5a3c3b38d52bae26eb8a65aaben;
const ASSET = 0x11234567890123456789012345678901234567890n;
// One side of the Kage fixture swap (Noir kage_lib tests): give 60 of ASSET, a fee of 2 included, want at least 45 of
// SWAP_WANT; the fee goes to the fixture solver (ask 5, nk 0x5e1, view key 0x71e5).
async function swapFixture() {
  return {
    giveAssetId: ASSET,
    giveValue: 60n,
    wantAssetId: 0x2bcdefabcdefabcdefabcdefabcdefabcdefabcdn,
    minReturn: 45n,
    feeValue: 2n,
    feePayeeOwner: await keyOwner(
      await fixedBase(5n),
      (await fixedBase(0x5e1n)).x,
    ),
    feePayeeTag: (await fixedBase(0x71e5n)).x,
    salt: 0x5a17an,
  };
}
const VAULT_SHARE_ASSET =
  0x0000000000000000000000015a1e000000000000000000000000000000005a1en;

const KAT = {
  withdrawActionParams:
    "0x23eb7642fdcf05c35d80e5f55ade2ff24b70e89cc6d79bfba116eb3a646a11cd",
  bound: 0x27c5fd43c302737322583231620351ed5fe3eb4a54e9e93beec29ab4b93c172cn,
  pairedTransferBound:
    0x2d9e2c5747c44f68e12d5fb242a1698d8d5b411bc0bbbf99af5826bfca5533cbn,
  feeIntentNullifier:
    "0xea5c22bbf126b590b1df352dbd05f575e06fa3c1bb58a838cdee366614dc357e",
  postingActionParams:
    "0x52b62c9ccb5bc5e59544cd4526eb68915ef71b3d2fc0d595534f421f9bf7d8f3",
  pairedDepositBound:
    0x2e0d1144bd6b9f0c2da856fef22affb2d0ed87e2804d8d22c65aab219a9a759bn,
  feeIntentLeaf:
    "0xd289b8a5a20b3c341e56c69562d989771b9f1ec294e9cfec4c89195905599aeb",
  pairedPostingBound:
    0x2271d28881b6aeaa82a1a96db965a0f764c86a8d023471f239204ceeef106c38n,
  feeIntentCore:
    "0xa3642e87b2fc476b6e299b2c66e5760e49967a0dcc54c7d37a3dd7e1a7e1e44b",
  feeActionParams:
    "0x295900c43416fbb8f0735be3d465841f1894b2d6a7b66377d659f02c0a8084da",
  feeWithdrawBound:
    0x0ce75ffcdff833d52f95524dd25959c5f155ef84551627253adace11e7875780n,
  completionActionParams:
    "0x5de752f2796c0a487666fbbde030c6d86f1132403d2c03367adf4d2fa1d1a48a",
  swapTerms:
    0x27f9be7c7a4dadc492228cf0be57a4e17bed6b2787a59ae47a76f660b5a27205n,
  swapActionParams:
    "0x4beb45b54fcd87074b0010acc2bdf57e562f5bb5245cd21f0f902ae606e04a15",
  timeWord: 0x713fa4f000000000713fb300n,
};

const context = {
  chainId: 1n,
  pool: POOL,
  submitter: SUBMITTER,
  expiry: EXPIRY,
};

describe("bound parameters and the statement context words", () => {
  it("hashes the bound params of a withdraw as NoteLib does, with data_hash as the last word", () => {
    const actionParams = withdrawActionParams(RECIPIENT, INTENT);
    expect(actionParams).toBe(KAT.withdrawActionParams);
    const params = {
      ...context,
      circuitId: 7n,
      actionParams,
      dataHash: RECORD_DATA_HASH,
    };
    const h = boundParamsHash(params);
    expect(h).toBe(KAT.bound);
    expect(h < FR_MODULUS).toBe(true);
    for (const changed of [
      { circuitId: 8n },
      { chainId: 2n },
      { pool: ADAPTER },
      { submitter: RECIPIENT },
      { expiry: EXPIRY + 1n },
      { actionParams: withdrawActionParams(REFUND, INTENT) },
      { dataHash: FILLER_DATA_HASH },
    ])
      expect(boundParamsHash({ ...params, ...changed })).not.toBe(h);
    expect(() => boundParamsHash({ ...params, expiry: 1n << 64n })).toThrow(
      BoundParamsError,
    );
  });

  it("signs the bound hash as the Noir message does", async () => {
    expect(await withdrawMessage(1n, 2n, 3n, 4n, KAT.bound)).toBe(
      0x236523010ce244b10479a2a600ede5c2e42edee1351ae3b2329ceafabe976e4dn,
    );
  });

  it("packs the time word as now + root_time * 2^64 and refuses what does not fit", () => {
    expect(timeWord(EXPIRY, EXPIRY - 3600n)).toBe(KAT.timeWord);
    expect(splitTimeWord(KAT.timeWord)).toEqual({
      now: EXPIRY,
      rootTime: EXPIRY - 3600n,
    });
    const max = (1n << 64n) - 1n;
    expect(splitTimeWord(timeWord(max, max))).toEqual({
      now: max,
      rootTime: max,
    });
    expect(() => timeWord(1n << 64n, 0n)).toThrow(BoundParamsError);
    expect(() => timeWord(0n, 1n << 64n)).toThrow(BoundParamsError);
    expect(() => splitTimeWord(1n << 128n)).toThrow(BoundParamsError);
  });

  it("starts every action's parameters with its own domain word", async () => {
    const domains = Object.values(ACTION_DOMAIN);
    expect(new Set([...domains, FEE_DOMAIN]).size).toBe(domains.length + 1);
    expect(
      completionActionParams(
        TARGET,
        `0x${"33".repeat(32)}`,
        [
          { core: KAT_CORE, assetId: ASSET, minValue: 40n },
          { core: 0x1406cae8n, assetId: VAULT_SHARE_ASSET, minValue: 1n },
        ],
        REFUND,
        EXPIRY,
      ),
    ).toBe(KAT.completionActionParams);
    expect(postingActionParams(KAT_CORE, ASSET, 100n, REFUND, EXPIRY)).toBe(
      KAT.postingActionParams,
    );
    expect(await swapTerms(await swapFixture())).toBe(KAT.swapTerms);
    expect(swapActionParams(KAT.swapTerms)).toBe(KAT.swapActionParams);
    const bare = keccak256(
      AbiCoder.defaultAbiCoder().encode(
        ["address", "bytes32"],
        [RECIPIENT, INTENT],
      ),
    );
    expect(withdrawActionParams(RECIPIENT, INTENT)).not.toBe(bare);
    expect(feeActionParams(ADAPTER, INTENT)).not.toBe(
      withdrawActionParams(ADAPTER, INTENT),
    );
  });

  it("binds a fee withdraw to the paired action's bound hash and its first nullifier", () => {
    const pairedBound = boundParamsHash({
      ...context,
      circuitId: 3n,
      dataHash: RECORD_DATA_HASH,
    });
    expect(pairedBound).toBe(KAT.pairedTransferBound);
    const intent = feeIntentHash(pairedBound, WITHDRAW_NF, NOX_PAYMENT_ID);
    expect(intent).toBe(KAT.feeIntentNullifier);
    const feeParams = feeActionParams(ADAPTER, intent);
    expect(feeParams).toBe(KAT.feeActionParams);
    const feeBound = {
      ...context,
      circuitId: 7n,
      actionParams: feeParams,
      dataHash: FILLER_DATA_HASH,
    };
    expect(boundParamsHash(feeBound)).toBe(KAT.feeWithdrawBound);
    // The plain withdraw entrypoint recomputes another bound hash, so a fee proof never verifies there.
    expect(
      boundParamsHash({
        ...feeBound,
        actionParams: withdrawActionParams(ADAPTER, intent),
      }),
    ).not.toBe(KAT.feeWithdrawBound);
    // A relayer's own action with the same context words has the same bound hash but its own first nullifier.
    const relayerNf = WITHDRAW_NF + 1n;
    expect(feeIntentHash(pairedBound, relayerNf, NOX_PAYMENT_ID)).not.toBe(
      intent,
    );
    expect(
      feeIntentHash(pairedBound, WITHDRAW_NF, `0x${"23".repeat(32)}`),
    ).not.toBe(intent);
  });

  it("binds a fee withdraw to a deposit through its leaf and to a posting through its posted core", () => {
    const pairedDeposit = boundParamsHash({
      ...context,
      circuitId: 1n,
      dataHash: FILLER_DATA_HASH,
    });
    expect(pairedDeposit).toBe(KAT.pairedDepositBound);
    expect(feeIntentHash(pairedDeposit, KAT_LEAF, NOX_PAYMENT_ID)).toBe(
      KAT.feeIntentLeaf,
    );
    const postingParams = postingActionParams(
      KAT_CORE,
      ASSET,
      100n,
      REFUND,
      EXPIRY,
    );
    const pairedBound = boundParamsHash({
      ...context,
      circuitId: 6n,
      actionParams: postingParams,
      dataHash: FILLER_DATA_HASH,
    });
    expect(pairedBound).toBe(KAT.pairedPostingBound);
    // A posting has no leaf until a payer pays; the core it posts is the one value its proof fixes.
    const intent = feeIntentHash(pairedBound, KAT_CORE, NOX_PAYMENT_ID);
    expect(intent).toBe(KAT.feeIntentCore);
    expect(feeIntentHash(pairedBound, KAT_CORE + 1n, NOX_PAYMENT_ID)).not.toBe(
      intent,
    );
  });

  it("refuses action parameters no pool or circuit accepts", async () => {
    expect(() =>
      completionActionParams(TARGET, INTENT, [], REFUND, EXPIRY),
    ).toThrow("a completion binds at least one core");
    expect(() =>
      postingActionParams(KAT_CORE, 1n << 232n, 1n, REFUND, EXPIRY),
    ).toThrow(BoundParamsError);
    expect(() =>
      postingActionParams(KAT_CORE, ASSET, 1n << 128n, REFUND, EXPIRY),
    ).toThrow(BoundParamsError);
    expect(() =>
      postingActionParams(FR_MODULUS, ASSET, 1n, REFUND, EXPIRY),
    ).toThrow(BoundParamsError);
    expect(() =>
      postingActionParams(KAT_CORE, ASSET, 1n, REFUND, 1n << 64n),
    ).toThrow(BoundParamsError);
    const swap = await swapFixture();
    for (const bad of [
      { giveValue: 0n },
      { giveValue: 1n << 128n },
      { minReturn: 1n << 128n },
      { giveAssetId: 0n },
      { wantAssetId: 1n << 232n },
      { wantAssetId: ASSET },
      { feeValue: -1n },
      { feeValue: 60n },
      { feePayeeOwner: 0n },
      { feePayeeOwner: FR_MODULUS },
      { feePayeeTag: 0n },
      { feePayeeTag: FR_MODULUS },
      { salt: FR_MODULUS },
      { salt: 0n },
    ])
      await expect(swapTerms({ ...swap, ...bad })).rejects.toThrow(
        BoundParamsError,
      );
    expect(() => swapActionParams(FR_MODULUS)).toThrow(BoundParamsError);
    expect(() =>
      feeIntentHash(FR_MODULUS, WITHDRAW_NF, NOX_PAYMENT_ID),
    ).toThrow(BoundParamsError);
    expect(() =>
      feeIntentHash(KAT.pairedTransferBound, FR_MODULUS, NOX_PAYMENT_ID),
    ).toThrow(BoundParamsError);
  });

  it("encodes a vault share as a plain ERC-20 asset id, kind 0 and no sub id", async () => {
    expect(assetId(0x5a1e000000000000000000000000000000005a1en, 1n)).toBe(
      VAULT_SHARE_ASSET,
    );
    expect(VAULT_SHARE_ASSET >> 224n).toBe(0n);
    expect(await leafOf(KAT_CORE, VAULT_SHARE_ASSET, 100n)).toBe(
      0x21b3675fd1aafc18ff36fa8bcb8fd616d5916d417c5a38929b21555b0c02e848n,
    );
  });
});
