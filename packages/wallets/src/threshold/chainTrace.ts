// Compliance spend-graph tracer over the pool's public rows. Forward: a note to the action that spent it and that
// action's outputs. Backward: a note to the notes it was made from, down to its deposit. The compliance key's one
// operation is (c * P).x, answered by a threshold quorum (decrypt.ts) or a test that holds c.

import { decryptWords } from "../note/cipher.js";
import {
  NoteFormatError,
  PARENTS_HIDDEN,
  leafOf,
  noteCore,
  psiFromCek,
  unpackHead,
  type Note,
} from "../note/note.js";
import { ecdhX, pointFromX, type AffinePoint } from "../note/grumpkin.js";
import { taggedHash } from "../note/sponge.js";
import { TAG } from "../note/tags.js";
import { combine, type Partial } from "./decrypt.js";
import { Fr } from "@aztec/foundation/fields";

const TWO_POW_32 = 1n << 32n;

/** One inserted leaf as the pool's NewNote or NewPrivateMemo event carries it. */
export interface LeafRow {
  readonly leaf: bigint;
  readonly ephX: bigint;
  /** 5 words for a self output, 7 for a payment. */
  readonly ciphertext: readonly bigint[];
}

/** Public chain data. Untrusted: a rebuilt leaf must equal the row's leaf before any word of it is used. */
export interface ChainState {
  getLeaf(index: number): LeafRow | undefined;
  nextLeafIndex(): number;
  isNullifierSpent(nf: bigint): boolean;
  /** Leaf indexes the action that spent `nf` inserted, in insertion order. */
  childrenOfSpend(nf: bigint): number[];
}

/** (c * P).x for the Grumpkin point with x-coordinate `pointX` (either sign of y gives the same x). */
export type ComplianceEcdh = (pointX: bigint) => Promise<bigint>;

export interface ComplianceView {
  readonly ecdh: ComplianceEcdh;
  /** C.x of every compliance key the traced notes may have been minted under. */
  readonly keyXs: readonly bigint[];
}

export interface OpenedLeaf {
  readonly note: Note;
  /** Word 4: NK.x of the owner's address, the compliance side of the nullifier. */
  readonly nkX: bigint;
}

export interface SpendGraph {
  nodes: number[];
  edges: [number, number][];
  /** Nodes the trace could not open or expand: a tampered row, or a step the chain does not show. */
  truncated: number[];
}

/** Opens a row with the compliance key: the decrypted words must rebuild exactly the row's leaf. */
export async function openRow(
  row: LeafRow,
  view: ComplianceView,
): Promise<OpenedLeaf | null> {
  if (row.ciphertext.length !== 5 && row.ciphertext.length !== 7) return null;
  const cek = await view.ecdh(row.ephX);
  const words = await decryptWords(cek, { leaf: row.leaf }, [
    ...row.ciphertext,
  ]);
  let head;
  try {
    head = unpackHead(words[0], words[1]);
  } catch (err) {
    if (err instanceof NoteFormatError) return null;
    throw err;
  }
  const psi = await psiFromCek(cek);
  for (const cMintX of view.keyXs) {
    const note: Note = {
      noteVersion: head.noteVersion,
      assetId: head.assetId,
      noteType: head.noteType,
      conditionsHash: words[2],
      value: head.value,
      owner: words[3],
      psi,
      parents: head.parents,
      cMintX,
    };
    if (
      (await leafOf(await noteCore(note), note.assetId, note.value)) ===
      row.leaf
    )
      return { note, nkX: words[4] };
  }
  return null;
}

/** The note's nullifier from the compliance side: H_NF([(c * NK).x, psi, leaf_index]). */
export async function complianceNullifier(
  opened: OpenedLeaf,
  leafIndex: number,
  view: ComplianceView,
): Promise<bigint> {
  const shared = await view.ecdh(opened.nkX);
  return (
    await taggedHash(TAG.NF, [
      new Fr(shared),
      new Fr(opened.note.psi),
      new Fr(BigInt(leafIndex)),
    ])
  ).toBigInt();
}

interface Expansion {
  neighbor: number;
  edge: [number, number];
}

interface StepResult {
  expansions: Expansion[];
  truncated?: boolean;
}

type Step = (index: number) => Promise<StepResult>;

function assertInRange(index: number, chain: ChainState): void {
  const n = chain.nextLeafIndex();
  if (!Number.isInteger(index) || index < 0 || index >= n)
    throw new RangeError(
      `chain trace: leaf index ${index} is outside the tree [0, ${n})`,
    );
}

async function traverse(
  start: number,
  chain: ChainState,
  step: Step,
): Promise<SpendGraph> {
  assertInRange(start, chain);
  const nodes = new Set<number>();
  const truncated = new Set<number>();
  const edges = new Map<string, [number, number]>();
  const worklist = [start];
  while (worklist.length > 0) {
    const index = worklist.pop();
    if (index === undefined || nodes.has(index)) continue;
    nodes.add(index);
    const result = await step(index);
    if (result.truncated === true) truncated.add(index);
    for (const { neighbor, edge } of result.expansions) {
      edges.set(`${edge[0]}->${edge[1]}`, edge);
      if (!nodes.has(neighbor)) worklist.push(neighbor);
    }
  }
  return {
    nodes: [...nodes].sort((a, b) => a - b),
    edges: [...edges.values()].sort((a, b) => a[0] - b[0] || a[1] - b[1]),
    truncated: [...truncated].sort((a, b) => a - b),
  };
}

/** Note to spend: each opened note's nullifier, the action that spent it, and that action's outputs. */
export async function forwardTrace(
  start: number,
  chain: ChainState,
  view: ComplianceView,
): Promise<SpendGraph> {
  return traverse(start, chain, async (index) => {
    const row = chain.getLeaf(index);
    if (row === undefined) return { expansions: [], truncated: true };
    const opened = await openRow(row, view);
    if (opened === null) return { expansions: [], truncated: true };
    const nf = await complianceNullifier(opened, index, view);
    if (!chain.isNullifierSpent(nf)) return { expansions: [] };
    const children = chain.childrenOfSpend(nf);
    const n = chain.nextLeafIndex();
    if (children.length === 0 || children.some((c) => c < 0 || c >= n))
      return { expansions: [], truncated: true };
    return {
      expansions: children.map((child) => ({
        neighbor: child,
        edge: [index, child] as [number, number],
      })),
    };
  });
}

// parents packs up to two u32 leaf indexes (index_b = 0 for a single input); a deposit has 0.
function parentIndexes(parents: bigint, chain: ChainState): number[] | null {
  if (parents >= PARENTS_HIDDEN) return null;
  const a = Number(parents % TWO_POW_32);
  const b = Number(parents / TWO_POW_32);
  const indexes = b === 0 ? [a] : [a, b];
  const n = chain.nextLeafIndex();
  return indexes.every((i) => i > 0 && i < n) ? indexes : null;
}

// A payment hides its parents. The payer's change is the next leaf of the same action and carries them; that
// adjacency is not proven, so each parent's nullifier must have been spent by an action that inserted this payment.
async function bridgeHiddenParents(
  paymentIndex: number,
  chain: ChainState,
  view: ComplianceView,
): Promise<number[] | null> {
  const sibling = chain.getLeaf(paymentIndex + 1);
  if (sibling === undefined) return null;
  const openedSibling = await openRow(sibling, view);
  if (openedSibling === null) return null;
  const parents = parentIndexes(openedSibling.note.parents, chain);
  if (parents === null) return null;
  for (const parent of parents) {
    const row = chain.getLeaf(parent);
    if (row === undefined) return null;
    const opened = await openRow(row, view);
    if (opened === null) return null;
    const nf = await complianceNullifier(opened, parent, view);
    if (!chain.childrenOfSpend(nf).includes(paymentIndex)) return null;
  }
  return parents;
}

/** Spend to source: each opened note's parents, through the payer's change for a payment, down to deposits. */
export async function backwardTrace(
  start: number,
  chain: ChainState,
  view: ComplianceView,
): Promise<SpendGraph> {
  return traverse(start, chain, async (index) => {
    const row = chain.getLeaf(index);
    if (row === undefined) return { expansions: [], truncated: true };
    const opened = await openRow(row, view);
    if (opened === null) return { expansions: [], truncated: true };
    const parents = opened.note.parents;
    if (parents === 0n) return { expansions: [] };
    const sources =
      parents === PARENTS_HIDDEN
        ? await bridgeHiddenParents(index, chain, view)
        : parentIndexes(parents, chain);
    if (sources === null) return { expansions: [], truncated: true };
    return {
      expansions: sources.map((parent) => ({
        neighbor: parent,
        edge: [parent, index] as [number, number],
      })),
    };
  });
}

/** The compliance oracle of a test or an offline tool that holds c itself. */
export function localComplianceEcdh(c: bigint): ComplianceEcdh {
  return async (pointX) => ecdhX(c, await pointFromX(pointX));
}

/** The committee's oracle: `ask` collects partials for a point and t of them that verify are combined. */
export function thresholdComplianceEcdh(
  ask: (P: AffinePoint) => Promise<readonly Partial[]>,
  verificationKeys: ReadonlyMap<bigint, AffinePoint>,
  threshold: number,
): ComplianceEcdh {
  return async (pointX) => {
    const P = await pointFromX(pointX);
    return (await combine(P, await ask(P), verificationKeys, threshold)).point
      .x;
  };
}
