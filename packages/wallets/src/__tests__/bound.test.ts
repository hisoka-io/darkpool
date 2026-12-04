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
  feeIntentHash,
  leafOf,
  postingActionParams,
  splitTimeWord,
  swapActionParams,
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
  pairedPostingBound:
    0x2271d28881b6aeaa82a1a96db965a0f764c86a8d023471f239204ceeef106c38n,
  feeIntentLeaf:
    "0x2a2c8ba7e302ba5e0b7dfb080decd27d833e036868c32b5242ce9343c4afc27e",
  feeWithdrawActionParams:
    "0x46a29fa590425c8b721f862f02de79465b933d5b6dc126f85be636a44bc3129f",
  feeWithdrawBound:
    0x286301c6da6fb0783c18cfdaa86864135925aaf2db2141d70ab6ec51c670e7bbn,
  completionActionParams:
    "0x5de752f2796c0a487666fbbde030c6d86f1132403d2c03367adf4d2fa1d1a48a",
  swapActionParams:
    "0x8f14f8acb684dc6e76135986298414b552820dd2905679c28c33048f0829d76d",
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

  it("starts every action's parameters with its own domain word", () => {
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
    expect(swapActionParams(ASSET, 100n, VAULT_SHARE_ASSET, 95n)).toBe(
      KAT.swapActionParams,
    );
    const bare = keccak256(
      AbiCoder.defaultAbiCoder().encode(
        ["address", "bytes32"],
        [RECIPIENT, INTENT],
      ),
    );
    expect(withdrawActionParams(RECIPIENT, INTENT)).not.toBe(bare);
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
    const feeActionParams = withdrawActionParams(ADAPTER, intent);
    expect(feeActionParams).toBe(KAT.feeWithdrawActionParams);
    expect(
      boundParamsHash({
        ...context,
        circuitId: 7n,
        actionParams: feeActionParams,
        dataHash: FILLER_DATA_HASH,
      }),
    ).toBe(KAT.feeWithdrawBound);
    // A relayer's own action with the same context words has the same bound hash but its own first nullifier.
    const relayerNf = WITHDRAW_NF + 1n;
    expect(feeIntentHash(pairedBound, relayerNf, NOX_PAYMENT_ID)).not.toBe(
      intent,
    );
    expect(
      feeIntentHash(pairedBound, WITHDRAW_NF, `0x${"23".repeat(32)}`),
    ).not.toBe(intent);
  });

  it("binds a fee withdraw to a deposit or posting through its first output leaf", () => {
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
    const intent = feeIntentHash(pairedBound, KAT_LEAF, NOX_PAYMENT_ID);
    expect(intent).toBe(KAT.feeIntentLeaf);
    expect(feeIntentHash(pairedBound, KAT_LEAF + 1n, NOX_PAYMENT_ID)).not.toBe(
      intent,
    );
  });

  it("refuses action parameters no pool or circuit accepts", () => {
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
    expect(() => swapActionParams(ASSET, 0n, VAULT_SHARE_ASSET, 1n)).toThrow(
      BoundParamsError,
    );
    expect(() => swapActionParams(ASSET, 1n, 0n, 1n)).toThrow(BoundParamsError);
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
