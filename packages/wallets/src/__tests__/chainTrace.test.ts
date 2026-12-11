import { describe, expect, it } from "vitest";
import {
  NOTE_TYPE_SINGLE,
  NOTE_VERSION,
  PARENTS_HIDDEN,
  encryptWords,
  fixedBase,
  keyOwner,
  mintPsi,
  noteLeaf,
  nullifier,
  packParents,
  paymentPlaintext,
  selfPlaintext,
  type AffinePoint,
  type Note,
} from "../note/index.js";
import {
  backwardTrace,
  forwardTrace,
  localComplianceEcdh,
  openRow,
  thresholdComplianceEcdh,
  type ChainState,
  type ComplianceView,
  type LeafRow,
} from "../threshold/chainTrace.js";
import { partialDecrypt } from "../threshold/decrypt.js";

const C_SECRET = 0x0c0ffeen;
const ASSET = 0x11234567890123456789012345678901234567890n;
const ALICE = { ask: 3n, nk: 8n };
const BOB = { ask: 11n, nk: 13n };

interface Party {
  ak: AffinePoint;
  nkX: bigint;
  owner: bigint;
  nk: bigint;
}

async function party(p: { ask: bigint; nk: bigint }): Promise<Party> {
  const ak = await fixedBase(p.ask);
  const nkX = (await fixedBase(p.nk)).x;
  return {
    ak,
    nkX,
    nk: p.nk,
    owner: await keyOwner(ak, nkX, 0x5e0000n + p.ask),
  };
}

// A test chain: leaves appended as an action inserts them, and each spent nullifier mapped to its action's outputs.
class TestChain implements ChainState {
  readonly rows: LeafRow[] = [{ leaf: 0n, ephX: 0n, ciphertext: [] }];
  readonly spends = new Map<bigint, number[]>();
  getLeaf(i: number): LeafRow | undefined {
    return i === 0 ? undefined : this.rows[i];
  }
  nextLeafIndex(): number {
    return this.rows.length;
  }
  isNullifierSpent(nf: bigint): boolean {
    return this.spends.has(nf);
  }
  childrenOfSpend(nf: bigint): number[] {
    return this.spends.get(nf) ?? [];
  }
}

interface Minted {
  index: number;
  note: Note;
}

async function mint(
  chain: TestChain,
  c: AffinePoint,
  eph: bigint,
  owner: Party,
  value: bigint,
  parents: bigint,
  memo?: [bigint, bigint],
): Promise<Minted> {
  const { leafPsi, cek, ephX } = await mintPsi(eph, c);
  const note: Note = {
    noteVersion: NOTE_VERSION,
    assetId: ASSET,
    noteType: NOTE_TYPE_SINGLE,
    conditionsHash: 0n,
    value,
    owner: owner.owner,
    psi: leafPsi,
    parents,
    cMintX: c.x,
  };
  const leaf = await noteLeaf(note);
  const words =
    memo === undefined
      ? selfPlaintext(note, owner.nkX)
      : paymentPlaintext(note, owner.nkX, memo);
  chain.rows.push({
    leaf,
    ephX,
    ciphertext: await encryptWords(cek, { leaf }, words),
  });
  return { index: chain.rows.length - 1, note };
}

async function spend(
  chain: TestChain,
  c: AffinePoint,
  by: Party,
  input: Minted,
  children: number[],
): Promise<void> {
  chain.spends.set(
    await nullifier(by.nk, c, input.note.psi, BigInt(input.index)),
    children,
  );
}

// deposit(1, alice) -> transfer: payment(2, bob, hidden parents) + change(3, alice) -> bob splits 2 into 4 and 5.
async function scenario() {
  const c = await fixedBase(C_SECRET);
  const alice = await party(ALICE);
  const bob = await party(BOB);
  const chain = new TestChain();
  const dep = await mint(chain, c, 0x101n, alice, 100n, 0n);
  const pay = await mint(chain, c, 0x102n, bob, 30n, PARENTS_HIDDEN, [7n, 9n]);
  const change = await mint(chain, c, 0x103n, alice, 70n, packParents(1n, 0n));
  await spend(chain, c, alice, dep, [pay.index, change.index]);
  const s1 = await mint(chain, c, 0x104n, bob, 10n, packParents(2n, 0n));
  const s2 = await mint(chain, c, 0x105n, bob, 20n, packParents(2n, 0n));
  await spend(chain, c, bob, pay, [s1.index, s2.index]);
  const view: ComplianceView = {
    ecdh: localComplianceEcdh(C_SECRET),
    keyXs: [c.x],
  };
  return { chain, view, c };
}

describe("compliance chain trace", () => {
  it("opens every row and rebuilds its leaf, including the payment's memo row", async () => {
    const { chain, view } = await scenario();
    for (let i = 1; i < chain.nextLeafIndex(); i++) {
      const row = chain.getLeaf(i);
      expect(row).toBeDefined();
      if (row !== undefined) expect(await openRow(row, view)).not.toBeNull();
    }
  });

  it("forward: a deposit reaches the payment, the change and the payee's split outputs", async () => {
    const { chain, view } = await scenario();
    const g = await forwardTrace(1, chain, view);
    expect(g.nodes).toEqual([1, 2, 3, 4, 5]);
    expect(g.edges).toEqual([
      [1, 2],
      [1, 3],
      [2, 4],
      [2, 5],
    ]);
    expect(g.truncated).toEqual([]);
  });

  it("backward: a split output of a received payment reaches the payer's deposit through the change", async () => {
    const { chain, view } = await scenario();
    const g = await backwardTrace(5, chain, view);
    expect(g.nodes).toEqual([1, 2, 5]);
    expect(g.edges).toEqual([
      [1, 2],
      [2, 5],
    ]);
    expect(g.truncated).toEqual([]);
  });

  it("a wrong compliance key opens nothing and both directions stop at the start", async () => {
    const { chain } = await scenario();
    const wrong: ComplianceView = {
      ecdh: localComplianceEcdh(C_SECRET + 1n),
      keyXs: [(await fixedBase(C_SECRET + 1n)).x],
    };
    expect((await forwardTrace(1, chain, wrong)).truncated).toEqual([1]);
    expect((await backwardTrace(5, chain, wrong)).truncated).toEqual([5]);
  });

  it("a tampered row is refused, and a payment whose change sibling belongs to another action is not bridged", async () => {
    const { chain, view } = await scenario();
    const row = chain.rows[3];
    chain.rows[3] = {
      ...row,
      ciphertext: [row.ciphertext[0] + 1n, ...row.ciphertext.slice(1)],
    };
    expect(await openRow(chain.rows[3], view)).toBeNull();
    chain.rows[3] = row;
    const dep = chain.rows[1];
    const opened = await openRow(dep, view);
    expect(opened).not.toBeNull();
    for (const [nf, kids] of chain.spends)
      if (kids.includes(2)) chain.spends.set(nf, [3]);
    expect((await backwardTrace(2, chain, view)).truncated).toEqual([2]);
  });

  it("a threshold quorum answers the same trace as the key itself", async () => {
    const { chain } = await scenario();
    // c split 2-of-3 on the line f(x) = c + a*x.
    const a = 0x1234n;
    const shares = new Map([1n, 2n, 3n].map((id) => [id, C_SECRET + a * id]));
    const vks = new Map<bigint, AffinePoint>();
    for (const [id, s] of shares) vks.set(id, await fixedBase(s));
    const ecdh = thresholdComplianceEcdh(
      async (P) =>
        Promise.all(
          [3n, 1n].map(async (id) =>
            partialDecrypt(id, shares.get(id) ?? 0n, P),
          ),
        ),
      vks,
      2,
    );
    const view: ComplianceView = {
      ecdh,
      keyXs: [(await fixedBase(C_SECRET)).x],
    };
    const g = await backwardTrace(4, chain, view);
    expect(g.nodes).toEqual([1, 2, 4]);
  });
});
