import { describe, expect, it } from "vitest";
import {
  getAddress,
  Interface,
  JsonRpcProvider,
  type JsonRpcPayload,
  type JsonRpcResult,
  Network,
  Wallet,
  zeroPadValue,
  toBeHex,
} from "ethers";
import { genesisLeaf } from "@hisoka/wallets";
import { EMPTY_ROOT } from "@hisoka/wallets/keystore";
import {
  addressGenerationKey,
  incomingViewingKey,
  type IssuedAddress,
  SeedRoot,
  writeSenderRecord,
} from "@hisoka/wallets/keys";
import { fixedBase } from "@hisoka/wallets/note";
import {
  FIRST_NOTE_INDEX,
  issueAddress,
  KEYSTORE_EVENTS,
  POOL_EVENTS,
  restoreSeed,
} from "@hisoka/wallets/state";
import { type MintedPayment, paymentOutputOf } from "@hisoka/wallets/tx";
import { DARK_POOL_INTERFACE } from "../abi.js";
import {
  ClientError,
  type ClientProver,
  HowlClient,
  type PoolConfig,
} from "../client/index.js";

// The owner-tag invariant on the client's live sync: a payer that mints to the wallet's address under a recovery word
// of its own choosing, and offers that word in the memo, leaves a note the wallet holds apart, never counts and never
// spends; the honest payment beside it is the wallet's.

const CHAIN = 31_337n;
const POOL = getAddress("0x00000000000000000000000000000000000000b1");
const KEYSTORE = getAddress("0x00000000000000000000000000000000000000a5");
const PAYEE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PAYER =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const ASSET = 0xa11cen + CHAIN * (1n << 160n);
const PLANTED_WORD = 0x0bad_7a9n;
const KEYSTORE_ABI = new Interface([
  "function currentRoot() view returns (bytes32)",
]);

const word = (v: bigint) => zeroPadValue(toBeHex(v), 32);

interface ServedLog {
  address: string;
  blockNumber: number;
  topics: readonly string[];
  data: string;
}

const LEAF_TOPICS = ["NewNote", "NewPrivateMemo"].map(
  (name) => POOL_EVENTS.getEvent(name)?.topicHash,
);

/** A node serving fixed pool logs, the leaf count they add up to, the root saved over `genesis` alone, the keystore's
 *  empty root and the pool's spend context, and nothing it sends. */
class FixedChain extends JsonRpcProvider {
  constructor(
    private readonly genesis: bigint,
    private readonly logs: readonly ServedLog[],
    private readonly head: number,
    private readonly spendKeystore: string = KEYSTORE,
    private readonly keystores: readonly string[] = [KEYSTORE],
  ) {
    super("http://127.0.0.1:1", Network.from(CHAIN), {
      staticNetwork: Network.from(CHAIN),
      batchMaxCount: 1,
    });
  }

  /** The key the served logs announced last. */
  complianceKey(): unknown[] {
    const topic = POOL_EVENTS.getEvent("ComplianceKeyRotated")?.topicHash;
    const row = [...this.logs].reverse().find((l) => l.topics[0] === topic);
    const said =
      row === undefined
        ? []
        : POOL_EVENTS.decodeEventLog("ComplianceKeyRotated", row.data, [
            ...row.topics,
          ]);
    return [said[2] ?? 0n, said[3] ?? 0n, 1n];
  }

  answer(method: string, params: readonly unknown[]): unknown {
    switch (method) {
      case "eth_chainId":
        return toBeHex(CHAIN);
      case "eth_blockNumber":
        return toBeHex(this.head);
      case "eth_getBlockByNumber":
        return {
          number: params[0],
          hash: word(BigInt(params[0] as string) + 0x1000n),
          parentHash: word(BigInt(params[0] as string) + 0xfffn),
          timestamp: "0x6553f100",
          nonce: "0x0000000000000000",
          difficulty: "0x0",
          gasLimit: "0x1c9c380",
          gasUsed: "0x0",
          miner: POOL,
          extraData: "0x",
          transactions: [],
        };
      case "eth_getLogs": {
        const f = params[0] as {
          address: string | string[];
          fromBlock: string;
          toBlock: string;
        };
        const wanted = new Set(
          (Array.isArray(f.address) ? f.address : [f.address]).map((a) =>
            getAddress(a),
          ),
        );
        const from = Number(f.fromBlock);
        const to = Number(f.toBlock);
        return this.logs
          .map((l, i) => ({ l, i }))
          .filter(
            ({ l }) =>
              wanted.has(getAddress(l.address)) &&
              l.blockNumber >= from &&
              l.blockNumber <= to,
          )
          .map(({ l, i }) => ({
            address: l.address,
            blockNumber: toBeHex(l.blockNumber),
            blockHash: word(BigInt(l.blockNumber + 0x1000)),
            transactionHash: word(BigInt(i + 0x2000)),
            transactionIndex: "0x0",
            logIndex: toBeHex(i),
            removed: false,
            topics: [...l.topics],
            data: l.data,
          }));
      }
      case "eth_call": {
        const tx = params[0] as { to: string; data: string };
        if (this.keystores.includes(getAddress(tx.to)))
          return KEYSTORE_ABI.encodeFunctionResult("currentRoot", [
            word(EMPTY_ROOT),
          ]);
        if (getAddress(tx.to) === POOL) {
          const name = DARK_POOL_INTERFACE.parseTransaction(tx)?.name ?? "";
          const answers: Record<string, unknown[]> = {
            spendContext: [this.spendKeystore, 0n, 0n, 0n],
            complianceKey: this.complianceKey(),
            getNextLeafIndex: [
              1 +
                this.logs.filter((l) => LEAF_TOPICS.includes(l.topics[0]))
                  .length,
            ],
            latestCheckpoint: [word(this.genesis), 1n, 0n],
          };
          return DARK_POOL_INTERFACE.encodeFunctionResult(name, answers[name]);
        }
        throw new Error(`no contract at ${tx.to}`);
      }
      default:
        throw new Error(`the fixed chain does not answer ${method}`);
    }
  }

  override _send(
    payload: JsonRpcPayload | JsonRpcPayload[],
  ): Promise<JsonRpcResult[]> {
    const all = Array.isArray(payload) ? payload : [payload];
    return Promise.resolve(
      all.map((p) => ({
        id: p.id,
        result: this.answer(p.method, p.params as unknown[]),
      })),
    );
  }
}

const refusingProver: ClientProver = {
  runsOn: "device",
  deposit: () => Promise.reject(new Error("no proof is made in this test")),
  transfer: () => Promise.reject(new Error("no proof is made in this test")),
  split: () => Promise.reject(new Error("no proof is made in this test")),
  join: () => Promise.reject(new Error("no proof is made in this test")),
  withdraw: () => Promise.reject(new Error("no proof is made in this test")),
  keystoreRegister: () =>
    Promise.reject(new Error("no proof is made in this test")),
};

describe("live sync holds the owner tag to the wallet's own recovery word", () => {
  it("a payment under a planted recovery word, offered in its memo, is held apart, never counted and never spent", async () => {
    const payeeSeed = await SeedRoot.fromMnemonic(PAYEE);
    const payee = await payeeSeed.account(0n, null);
    const payer = (await (await SeedRoot.fromMnemonic(PAYER)).account(0n, null))
      .fullViewingKey;
    const to: IssuedAddress = await issueAddress(
      addressGenerationKey(await incomingViewingKey(payee.fullViewingKey)),
      payee.recovery(POOL),
      CHAIN,
      0n,
      null,
    );
    const planted = { ...to.address, recovery: PLANTED_WORD };
    const C = await fixedBase(0xc0ffeen);

    const logs: ServedLog[] = [];
    let block = 10;
    const pool = (name: string, values: unknown[]) =>
      logs.push({
        address: POOL,
        blockNumber: block,
        ...POOL_EVENTS.encodeEventLog(name, values),
      });
    pool("GenesisSeeded", [CHAIN, word((await genesisLeaf(CHAIN)).toBigInt())]);
    pool("ComplianceKeyRotated", [0n, 1n, C.x, C.y]);
    let leaf = FIRST_NOTE_INDEX;
    const pay = async (
      nf: bigint,
      address: typeof to.address,
      value: bigint,
      memo: [bigint, bigint],
    ): Promise<{ paid: MintedPayment; leafIndex: bigint }> => {
      block += 1;
      const paid = await paymentOutputOf(
        payer,
        nf,
        0n,
        address,
        C,
        { assetId: ASSET, value },
        memo,
      );
      const record = await writeSenderRecord(
        payer,
        { kind: "spend", firstNullifier: nf, firstOutputLeaf: paid.leaf },
        { leaf: paid.leaf, payeeViewX: address.viewX },
      );
      pool("SenderRecord", [record[0], record[1]]);
      pool("NullifierSpent", [word(nf)]);
      const leafIndex = leaf++;
      pool("NewPrivateMemo", [
        leafIndex,
        word(paid.leaf),
        paid.tag,
        paid.ephX,
        paid.cekWrap,
        paid.ciphertext.map(word),
      ]);
      pool("NewNote", [
        leaf++,
        word(nf + 1n),
        nf + 2n,
        [nf + 3n, nf + 4n, nf + 5n, nf + 6n, nf + 7n].map(word),
      ]);
      return { paid, leafIndex };
    };
    const honest = await pay(0x5eedn, to.address, 300n, [1n, 2n]);
    const forged = await pay(0x5eed00n, planted, 500n, [PLANTED_WORD, 0n]);
    expect(forged.paid.tag).toBe(honest.paid.tag);
    expect(forged.paid.note.owner).not.toBe(to.owner);

    const config: PoolConfig = {
      chainId: CHAIN,
      pool: POOL,
      keystore: KEYSTORE,
      startBlock: 10,
    };
    const client = await HowlClient.open({
      provider: new FixedChain(
        (await genesisLeaf(CHAIN)).toBigInt(),
        logs,
        block,
      ),
      signer: Wallet.createRandom(),
      config,
      seed: payeeSeed,
      prover: refusingProver,
      logSpan: 1_000,
      receiptPollMs: 1,
      receiptTimeoutMs: 10,
      log: () => undefined,
    });
    const state = await client.sync();

    expect(
      state.restored.notes.map((n) => [n.leafIndex, n.note.value, n.d]),
    ).toEqual([[honest.leafIndex, 300n, 0n]]);
    expect(state.restored.notes[0].note.owner).toBe(to.owner);
    expect(state.restored.heldApart).toEqual([
      {
        action: 1,
        position: 0n,
        leafIndex: forged.leafIndex,
        d: 0n,
        reason: "OWNER_NOT_THIS_ADDRESS",
      },
    ]);
    expect(HowlClient.unspent(state).map((n) => n.leafIndex)).toEqual([
      honest.leafIndex,
    ]);
    expect(
      HowlClient.unspent(state).reduce((sum, n) => sum + n.note.value, 0n),
    ).toBe(300n);

    const refused = await client
      .withdraw(
        forged.leafIndex,
        1n,
        "0x00000000000000000000000000000000000000c3",
      )
      .catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(ClientError);
    expect((refused as ClientError).code).toBe("NOTE_SELECTION");

    const [restored] = await restoreSeed(payeeSeed, state.history);
    expect(restored.notes).toEqual(state.restored.notes);
    expect(restored.heldApart).toEqual(state.restored.heldApart);
  });

  it("after a keystore adoption the client reads the adopted keystore as its base, with no failover running", async () => {
    const adopted = getAddress("0x00000000000000000000000000000000000000a6");
    const logs: ServedLog[] = [];
    const push = (address: string, e: { topics: string[]; data: string }) =>
      logs.push({ address, blockNumber: 10, ...e });
    const C = await fixedBase(0xc0ffeen);
    push(
      POOL,
      POOL_EVENTS.encodeEventLog("GenesisSeeded", [
        CHAIN,
        word((await genesisLeaf(CHAIN)).toBigInt()),
      ]),
    );
    push(
      POOL,
      POOL_EVENTS.encodeEventLog("ComplianceKeyRotated", [0n, 1n, C.x, C.y]),
    );
    push(
      adopted,
      KEYSTORE_EVENTS.encodeEventLog("SeededFrom", [
        KEYSTORE,
        word(EMPTY_ROOT),
      ]),
    );
    push(POOL, POOL_EVENTS.encodeEventLog("KeystoreAdopted", [adopted]));
    const client = await HowlClient.open({
      provider: new FixedChain(
        (await genesisLeaf(CHAIN)).toBigInt(),
        logs,
        10,
        adopted,
        [KEYSTORE, adopted],
      ),
      signer: Wallet.createRandom(),
      config: {
        chainId: CHAIN,
        pool: POOL,
        keystore: KEYSTORE,
        startBlock: 10,
      },
      seed: await SeedRoot.fromMnemonic(PAYEE),
      prover: refusingProver,
      logSpan: 1_000,
      receiptPollMs: 1,
      receiptTimeoutMs: 10,
      log: () => undefined,
    });
    const state = await client.sync();
    expect(state.history.adoptedKeystores).toEqual([adopted]);
    expect(state.spendKeystore).toBe(adopted);
    expect(state.baseKeystore).toBe(adopted);
    expect(state.failoverUntil).toBeNull();
  });
});
