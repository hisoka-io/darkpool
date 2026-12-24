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
  leafOf,
  plainActionParams,
  postingActionParams,
  splitTimeWord,
  swapActionParams,
  timeWord,
  withdrawActionParams,
  withdrawMessage,
} from "../note/index.js";

// Same vectors in evm note-lib.test.ts. The record and filler data hashes are two fixed 32-byte words, the nullifier
// is the withdraw fixture's, and the core and leaf are the KAT note's.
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
  0x0d849eeec678c38e3d84e1dfbba9e65f85cbad2be1dfb63b3b5c0ddbc5441610n;
const KAT_CORE =
  0x3ba0abc4b28e1440a7f72f5dd7aba366bbfde9a82937bd2f0bdbc878cc75bd1dn;
const KAT_LEAF =
  0x411f924bad29d46ecccc8c65ef23cef1c59135f75a12b8722e2cc66ecbb41251n;
const ASSET = 0x11234567890123456789012345678901234567890n;
const VAULT_SHARE_ASSET =
  0x0000000000000000000000015a1e000000000000000000000000000000005a1en;

const KAT = {
  withdrawActionParams:
    "0x23eb7642fdcf05c35d80e5f55ade2ff24b70e89cc6d79bfba116eb3a646a11cd",
  bound: 0x14a0f2d65bc8367e5fbee5965b642aa25c8e17d8485e6e5f768685dd993c172dn,
  pairedTransferBound:
    0x0873b861b48039f9ecfc53e09ea270993aadebadc6151cac4c64b8be891f8979n,
  feeIntentNullifier:
    "0x6381d75ae6cbe07fd9b10131e589a1584b5b16aa4966267edea48fac6df070a7",
  postingActionParams:
    "0xc6a7a1d1dec235a06763398848cfa979ccd90562da72132b025e23d304ebb2fc",
  pairedDepositBound:
    0x1523a45c17469747233d9dbeea03347a49e81c89e0e1491413d0c56eb4bf829fn,
  feeIntentLeaf:
    "0x01d7f43717e3568eaf636067fa21cbd587c8a7674194cbf00044b17e543a4054",
  pairedPostingBound:
    0x301fc07604a3e4184bfee36e330e2ff55ee2fff5b38d0416e06a788f8b7cf5a6n,
  feeIntentPosting:
    "0x9e8f882da1ddb32ceef432886394a194f7acdffd815bf03afeae0644b8ea8a99",
  feeActionParams:
    "0xff059e37264f31ff86e97ef389d11f76f07bac67b8656fecc308608e7eda278f",
  feeWithdrawBound:
    0x176cc7d62299978d9a80dd88187b5969e596b4f4206e016b0323a241d860553en,
  plainActionParams: {
    deposit:
      "0x73628b2642be8ca66cb88fce7536c1429c59b9bfe314e63eedc304688cadd152",
    transfer:
      "0x75a3b47868c923b1033dece840b1c34ee48caa95379016574503ce6123924cbf",
    join: "0x3119c5c49713e656b10a25615c026c785942d9f31412c91c5a5941a90a66d524",
    split: "0xc8839dddef3a63a04b18798f0224e50c26689d0b024f335483d35aa134edbf0f",
  },
  completionActionParams:
    "0x8e60c06fe4c39053ad08b73741ba7fea6105c4e034bced818772fa8989fbb273",
  // cast keccak $(cast abi-encode "f(bytes32)" $(cast keccak "hisoka.howl.action.swap"))
  swapActionParams:
    "0x414cb6a30eeb7c3731d2bb7dc4bede099145e6b3077d7e22ca0c9bd8cee1ab50",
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

  it("signs the bound hash as the withdraw circuit's message does", async () => {
    expect(await withdrawMessage(1n, 2n, 3n, 4n, KAT.bound)).toBe(
      0x129c1404e57b9b1d17313c30659ebeb441ea73f299138ad74d636b01112a4107n,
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
    expect(swapActionParams()).toBe(KAT.swapActionParams);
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

  // keccak256(abi.encode(keccak256("hisoka.howl.bound"), 1, pool, 7, module, 1900000600,
  // keccak256(abi.encode(keccak256("hisoka.howl.action.swap"))), RECORD_DATA_HASH)) mod r, from cast.
  it("binds a swap side to its circuit, the settlement module as submitter, its expiry and its record, as KageSettlement rebuilds it", () => {
    const side = {
      chainId: 1n,
      pool: POOL,
      circuitId: 7n,
      submitter: "0x00000000000000000000000000000000000000fe",
      expiry: 1_900_000_600n,
      actionParams: swapActionParams(),
      dataHash: RECORD_DATA_HASH,
    };
    const pinned =
      0x34fdfa5841a55191eac2dc8d46c4b046a994387f19bd03963647a1e18b1a9208n;
    expect(boundParamsHash(side)).toBe(pinned);
    const moved = [
      { ...side, submitter: POOL },
      { ...side, circuitId: 8n },
      { ...side, chainId: 2n },
      { ...side, expiry: 1_900_000_601n },
      { ...side, dataHash: RECORD_DATA_HASH.replace(/2$/, "3") },
    ].map(boundParamsHash);
    expect(new Set([pinned, ...moved]).size).toBe(6);
  });

  it("gives deposit, transfer, join and split their own domain word as action parameters, and no other circuit a default", () => {
    expect(plainActionParams(0n)).toBe(KAT.plainActionParams.deposit);
    expect(plainActionParams(2n)).toBe(KAT.plainActionParams.transfer);
    expect(plainActionParams(3n)).toBe(KAT.plainActionParams.join);
    expect(plainActionParams(4n)).toBe(KAT.plainActionParams.split);
    for (const id of [1n, 5n, 32n])
      expect(() =>
        boundParamsHash({
          ...context,
          circuitId: id,
          dataHash: FILLER_DATA_HASH,
        }),
      ).toThrow(BoundParamsError);
    expect(
      boundParamsHash({
        ...context,
        circuitId: 2n,
        dataHash: RECORD_DATA_HASH,
      }),
    ).toBe(
      boundParamsHash({
        ...context,
        circuitId: 2n,
        actionParams: KAT.plainActionParams.transfer,
        dataHash: RECORD_DATA_HASH,
      }),
    );
  });

  it("binds a fee withdraw to the paired action's bound hash and its first nullifier", () => {
    const pairedBound = boundParamsHash({
      ...context,
      circuitId: 2n,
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

  it("binds a fee withdraw to a deposit through its leaf and to a posting through the leaf its completion inserts", () => {
    const pairedDeposit = boundParamsHash({
      ...context,
      circuitId: 0n,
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
    // One core may take many payments; the leaf of KAT_CORE at the paid value names one.
    const intent = feeIntentHash(pairedBound, KAT_LEAF, NOX_PAYMENT_ID);
    expect(intent).toBe(KAT.feeIntentPosting);
    expect(feeIntentHash(pairedBound, KAT_CORE, NOX_PAYMENT_ID)).not.toBe(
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
      0x545dbddaf3b194d184aca80bfcd1ffae2709b300313da0c52f2f25b5ca6d99c4n,
    );
  });
});
