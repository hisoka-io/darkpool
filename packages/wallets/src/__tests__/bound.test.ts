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
  plainActionParams,
  postingActionParams,
  splitTimeWord,
  swapActionParams,
  swapTerms,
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
  0x5ced81f5354a1aa066df5cc6a933a9b74de09b1252592786cc4e7e4b435a19c0n;
const KAT_LEAF =
  0x5a2ecf13b1b1db49652815526918a51d41d2c0f0c7eff843d1c86a3714e8d3e0n;
const ASSET = 0x11234567890123456789012345678901234567890n;
// One side of the Kage fixture swap (Noir kage_lib tests): give 60 of ASSET, a fee of 2 included, want at least 45 of
// SWAP_WANT; the fee goes to the fixture solver (ask 5, nk 0x5e1, owner tag 0x5e0004, view key 0x71e5).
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
      0x5e0004n,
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
  bound: 0x14a0f2d65bc8367e5fbee5965b642aa25c8e17d8485e6e5f768685dd993c172dn,
  pairedTransferBound:
    0x0873b861b48039f9ecfc53e09ea270993aadebadc6151cac4c64b8be891f8979n,
  feeIntentNullifier:
    "0x6381d75ae6cbe07fd9b10131e589a1584b5b16aa4966267edea48fac6df070a7",
  postingActionParams:
    "0xd8e18e6c4bec53c3e05a3945d9d38e4d242564b1189c76506ec6b3aaf557bb69",
  pairedDepositBound:
    0x1523a45c17469747233d9dbeea03347a49e81c89e0e1491413d0c56eb4bf829fn,
  feeIntentLeaf:
    "0xed3ec713a380980ccf2975e138f50a7170146cc0bf170b872b0ef132649c2368",
  pairedPostingBound:
    0x4092fa9b7c33464c71c7095acaa6e86c64e73ffa3015174523aa8763d7d215a5n,
  feeIntentCore:
    "0x74c817738238d454961c4255bb5243932705a2e245ada2407f569e9cd40e6700",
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
    "0x181662087090fe96e0d5a05e549e63ea60112b8f912cbbc376af4172c413bf55",
  swapTerms:
    0x29e09b776dd05ec47b3a35233f31548b31c8256a6889f63213a0a137c64fa2d9n,
  swapActionParams:
    "0xd3b64ba463d47c4ed156186ff9defbc74e19da0b054a38524c95e46bac24a698",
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

  it("binds a fee withdraw to a deposit through its leaf and to a posting through its posted core", () => {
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
      0x2a66b8f9ef14d38d6623e0450613838513fa051e6fcb275abca71fe6af3ac5a3n,
    );
  });
});
