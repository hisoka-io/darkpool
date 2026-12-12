import { ethers } from "hardhat";
import type { ContractTransactionReceipt } from "ethers";
import { Fr, LeanIMT } from "@hisoka/wallets";
import {
  NOTE_TYPE_SINGLE,
  NOTE_VERSION,
  PARENTS_HIDDEN,
  accountNullifierScalar,
  accountOwner,
  addressHandle,
  authorityWord,
  fixedBase,
  joinMessage,
  keyOwner,
  mintPsi,
  noteLeaf,
  nullifier,
  packParents,
  recoveryWord,
  schnorrSignHedged,
  splitMessage,
  transferMessage,
  withdrawMessage,
  type AffinePoint,
  type Note,
  type SchnorrSignature,
} from "@hisoka/wallets/note";
import { accountId, type KeystoreLeaf } from "@hisoka/wallets/keystore";
import type { ChainState, LeafRow } from "@hisoka/wallets/threshold";
import {
  KEY_OWNER_KEYSTORE,
  type SelfOutput,
  type SpendContext,
  type SpendInput,
  type SpendKeystore,
} from "@hisoka/prover";
import type { DarkPool } from "../../typechain-types";
import { newSeededTree } from "./fixtures";

// Test-only witness assembly for the note circuits: owners, outputs, signatures and Merkle paths, built from the
// wallets primitives. The production spend assembly lives in the wallet.

/** One spending identity: a key address (AK, nk) or an account address (keystore account, handle blind, nk_d). */
export interface Spender {
  /** Absent for a group: its quorum signs through `signer`. */
  readonly ask?: bigint;
  readonly ak: AffinePoint;
  /** Nullifier scalar of this address. */
  readonly nk: bigint;
  readonly nkPub: AffinePoint;
  /** The owner's third word: the address's recovery word R, or for an account address W over AK and R. */
  readonly ownerTag: bigint;
  readonly owner: bigint;
  /** The quorum's signature over a spend message, for a spender with no single `ask`. */
  readonly signer?: (m: bigint) => Promise<SchnorrSignature>;
  /** The payee view point a payment to this spender wraps its CEK to; the test default when absent. */
  readonly view?: AffinePoint;
  readonly account?: {
    readonly slot: bigint;
    readonly accSecret: bigint;
    readonly accountId: bigint;
    readonly blind: bigint;
  };
}

/** A test address's recovery word: R = H_RECOVERY([rk, 0]) with rk the address's nullifier scalar, so every test
 *  address carries its own word. */
export function testRecovery(nk: bigint): Promise<bigint> {
  return recoveryWord(nk, 0n);
}

export async function keySpender(ask: bigint, nk: bigint): Promise<Spender> {
  const ak = await fixedBase(ask);
  const nkPub = await fixedBase(nk);
  const ownerTag = await testRecovery(nk);
  return {
    ask,
    ak,
    nk,
    nkPub,
    ownerTag,
    owner: await keyOwner(ak, nkPub.x, ownerTag),
  };
}

/** A diversified key address of `base`: the same AK, nullifier scalar (nk + rn) mod q. */
export async function diversified(base: Spender, rn: bigint): Promise<Spender> {
  if (base.ask === undefined)
    throw new Error("a diversified address needs its base spender's ask");
  return keySpender(base.ask, accountNullifierScalar(base.nk, rn));
}

/** An account spender. `authority` is the address's request key `AK_d`, which the owner tag commits to; it defaults
 *  to the spend key, and a rotated spend key passes the address's original one so the address stays the same. */
export async function accountSpender(args: {
  ask: bigint;
  slot: bigint;
  accSecret: bigint;
  blind: bigint;
  nk: bigint;
  authority?: AffinePoint;
}): Promise<Spender> {
  const ak = await fixedBase(args.ask);
  const nkPub = await fixedBase(args.nk);
  const id = await accountId(args.slot, args.accSecret);
  const ownerTag = await authorityWord(
    args.authority ?? ak,
    await testRecovery(args.nk),
  );
  return {
    ask: args.ask,
    ak,
    nk: args.nk,
    nkPub,
    ownerTag,
    owner: await accountOwner(
      await addressHandle(id, args.blind),
      nkPub.x,
      ownerTag,
    ),
    account: {
      slot: args.slot,
      accSecret: args.accSecret,
      accountId: id,
      blind: args.blind,
    },
  };
}

/** The owner a self output of `s` carries under `blind` (a key address ignores the blind). */
export async function selfOwner(s: Spender, blind: bigint): Promise<bigint> {
  if (s.account === undefined) return s.owner;
  return accountOwner(
    await addressHandle(s.account.accountId, blind),
    s.nkPub.x,
    s.ownerTag,
  );
}

export interface Owned {
  readonly note: Note;
  readonly index: bigint;
  readonly owner: Spender;
}

let ephCounter = 0x5eedn;
/** A fresh ephemeral scalar, distinct per output so no two outputs share a CEK. */
export function freshEph(): bigint {
  ephCounter += 1n;
  return BigInt(ethers.keccak256(ethers.toBeHex(ephCounter, 32))) >> 8n;
}

/** A note minted under `c` with the psi of `eph`. */
export async function outputNote(args: {
  c: AffinePoint;
  eph: bigint;
  owner: bigint;
  assetId: bigint;
  value: bigint;
  parents: bigint;
}): Promise<Note> {
  return {
    noteVersion: NOTE_VERSION,
    assetId: args.assetId,
    noteType: NOTE_TYPE_SINGLE,
    conditionsHash: 0n,
    value: args.value,
    owner: args.owner,
    psi: (await mintPsi(args.eph, args.c)).leafPsi,
    parents: args.parents,
    cMintX: args.c.x,
  };
}

export async function selfOutput(
  s: Spender,
  c: AffinePoint,
  assetId: bigint,
  value: bigint,
  parents: bigint,
  blind: bigint = s.account?.blind ?? 0n,
  eph: bigint = freshEph(),
): Promise<SelfOutput> {
  return {
    eph,
    blind,
    note: await outputNote({
      c,
      eph,
      owner: await selfOwner(s, blind),
      assetId,
      value,
      parents,
    }),
  };
}

export async function spendNullifier(
  o: Owned,
  c: AffinePoint,
): Promise<bigint> {
  return nullifier(o.owner.nk, c, o.note.psi, o.index);
}

/** The keystore witness of `s` against the keystore tree `leafOf`/`pathOf` describe (zeros for a key owner). */
export function keystoreOf(
  s: Spender,
  leaf?: KeystoreLeaf,
  path?: readonly bigint[],
): SpendKeystore {
  if (s.account === undefined) return KEY_OWNER_KEYSTORE;
  if (leaf === undefined || path === undefined)
    throw new Error("an account spender needs its keystore leaf and path");
  return {
    isAccount: true,
    slot: s.account.slot,
    accSecret: s.account.accSecret,
    blind: s.account.blind,
    leaf,
    path,
  };
}

export async function sign(s: Spender, m: bigint): Promise<SchnorrSignature> {
  if (s.signer !== undefined) return s.signer(m);
  if (s.ask === undefined)
    throw new Error("spender has neither an ask nor a quorum signer");
  return schnorrSignHedged(s.ask, m);
}

export const messages = {
  withdraw: withdrawMessage,
  transfer: transferMessage,
  join: joinMessage,
  split: splitMessage,
};

export { PARENTS_HIDDEN, noteLeaf, packParents };

/** The pool's tree and public rows, rebuilt from its events: the Merkle paths spends need and the ChainState a
 *  compliance trace reads. One action per transaction. */
export class PoolMirror implements ChainState {
  private constructor(
    private readonly tree: LeanIMT,
    private readonly pool: DarkPool,
  ) {}

  readonly rows = new Map<number, LeafRow>();
  readonly spentBy = new Map<bigint, number[]>();
  private count = 1;

  static async create(pool: DarkPool, chainId: bigint): Promise<PoolMirror> {
    return new PoolMirror(await newSeededTree(chainId), pool);
  }

  /** Inserts the receipt's leaves in event order and maps each nullifier it spent to them. */
  async follow(receipt: ContractTransactionReceipt | null): Promise<number[]> {
    if (receipt === null) throw new Error("transaction has no receipt");
    const inserted: number[] = [];
    const spent: bigint[] = [];
    for (const log of receipt.logs) {
      const parsed = this.pool.interface.parseLog(log);
      if (parsed === null) continue;
      if (parsed.name === "NewNote" || parsed.name === "NewPrivateMemo") {
        const index = Number(parsed.args.leafIndex);
        if (index !== this.count)
          throw new Error(
            `mirror expected leaf ${this.count}, event says ${index}`,
          );
        const leaf = BigInt(parsed.args.commitment);
        await this.tree.insert(new Fr(leaf));
        this.rows.set(index, {
          leaf,
          ephX: BigInt(parsed.args.ephemeralPK_x),
          ciphertext: (parsed.args.packedCiphertext as string[]).map((w) =>
            BigInt(w),
          ),
        });
        inserted.push(index);
        this.count += 1;
      } else if (parsed.name === "NullifierSpent") {
        spent.push(BigInt(parsed.args.nullifierHash));
      }
    }
    for (const nf of spent) this.spentBy.set(nf, inserted);
    return inserted;
  }

  root(): bigint {
    return this.tree.getRoot().toBigInt();
  }

  path(index: bigint): bigint[] {
    return this.tree.getMerklePath(Number(index)).map((f) => f.toBigInt());
  }

  input(o: Owned): SpendInput {
    return { note: o.note, index: o.index, path: this.path(o.index) };
  }

  getLeaf(index: number): LeafRow | undefined {
    return this.rows.get(index);
  }
  nextLeafIndex(): number {
    return this.count;
  }
  isNullifierSpent(nf: bigint): boolean {
    return this.spentBy.has(nf);
  }
  childrenOfSpend(nf: bigint): number[] {
    return this.spentBy.get(nf) ?? [];
  }
}

/** The spend prefix a proof commits to, read from the pool and keystore at the latest block, over the mirror's root. */
export async function spendContext(args: {
  pool: DarkPool;
  mirror: PoolMirror;
  keystoreRoot: string;
  bound: bigint;
  c: AffinePoint;
  hookRoot?: bigint;
}): Promise<{ context: SpendContext; root: string }> {
  // Checkpoints are lazy: a spend proves against a checkpointed root, so take one at the mirror's root first.
  if (BigInt((await args.pool.latestCheckpoint())[0]) !== args.mirror.root())
    await (await args.pool.checkpoint()).wait();
  const [root] = await args.pool.latestCheckpoint();
  if (BigInt(root) !== args.mirror.root())
    throw new Error(
      `pool root ${root} is not the mirror's root after a checkpoint`,
    );
  const [savedAt] = await args.pool.rootStamp(root);
  const block = await ethers.provider.getBlock("latest");
  if (block === null) throw new Error("no latest block on the test chain");
  const [, hook] = await args.pool.spendContext();
  return {
    root,
    context: {
      boundParamsHash: args.bound,
      timeWord: BigInt(block.timestamp) | (savedAt << 64n),
      ksRoot: BigInt(args.keystoreRoot),
      hookRoot: args.hookRoot ?? hook,
      compliancePk: args.c,
    },
  };
}
