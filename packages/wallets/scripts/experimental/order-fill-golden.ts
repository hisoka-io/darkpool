// Builds the on-chain order_fill golden witness: a pool seeded at chain 31337 holding genesis, the maker's order at
// leaf 1 and the taker's note at leaf 2. Writes the circuit's Prover.toml and the expected settlement vector.
//   tsx order-fill-golden.ts <Prover.toml out> <expected.json out>
import { writeFileSync } from "node:fs";
import { Fr } from "@aztec/foundation/fields";
import type { Point } from "@zk-kit/baby-jubjub";
import { deriveCek } from "../../src/crypto/kem.js";
import { computePsi } from "../../src/note/nullifier.js";
import { leaf, type Note } from "../../src/note/note.js";
import { newSeededTree } from "../../src/merkle/genesis.js";
import {
  buildFillWitness,
  orderTermsHash,
  type NoteInput,
  type OrderFillInputs,
  type OrderTerms,
} from "../../src/experimental/orderNote.js";

const CHAIN_ID = 31337n;
const C: Point<bigint> = [
  0x085ed469c9a9f102b6d4f6f909b8ceaf6ca49b39759ac2e0feb7e0aada8b7111n,
  0x245e25ab2bd42f0280a5ade750828dd6868f5225ae798d6b51c676f519c8f4e8n,
];
const SELL = new Fr(0x1234567890123456789012345678901234567890n);
const BUY = new Fr(0xabcdefabcdefabcdefabcdefabcdefabcdefabcdn);
const TAKER_OWNER = new Fr(
  0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785n,
);
const MAKER_OWNER = new Fr(
  0x0bb44e077410f254c45a30b25976ce465e83511d7fda88f26e1296c6978eaf27n,
);
const PAYBACK_OWNER = new Fr(
  0x1f0c5a8e3b7d29e4a6c1f08b2d93e75a4c6b1e0f9d8a7c6b5e4d3c2b1a090807n,
);
// Far enough ahead of any local chain's clock that a module registered with maxPast = 0 accepts it.
const PROOF_TIMESTAMP = 1_999_999_000n;

function toml(inputs: OrderFillInputs): string {
  const scalar = (v: string) => `"${v}"`;
  const lines: string[] = [];
  const tables: [string, NoteInput | OrderFillInputs["terms"]][] = [];
  for (const [k, v] of Object.entries(inputs)) {
    if (typeof v === "string") lines.push(`${k} = ${scalar(v)}`);
    else if (Array.isArray(v))
      lines.push(`${k} = [${v.map(scalar).join(", ")}]`);
    else tables.push([k, v]);
  }
  for (const [name, table] of tables) {
    lines.push("", `[${name}]`);
    for (const [k, v] of Object.entries(table))
      lines.push(`${k} = ${scalar(v)}`);
  }
  return lines.join("\n") + "\n";
}

async function main(): Promise<void> {
  const [tomlOut, expectedOut] = process.argv.slice(2);
  if (!tomlOut || !expectedOut)
    throw new Error(
      "usage: order-fill-golden.ts <Prover.toml out> <expected.json out>",
    );
  const terms: OrderTerms = {
    buyAsset: BUY,
    priceNum: 3n,
    priceDen: 2n,
    minFill: 100n,
    expiry: 2_000_000_000n,
    paybackOwner: PAYBACK_OWNER,
    orderSeed: new Fr(0x5eedn),
  };
  const order: Note = {
    noteVersion: new Fr(1n),
    assetId: SELL,
    noteType: new Fr(2n),
    conditionsHash: await orderTermsHash(terms),
    value: 1000n,
    owner: MAKER_OWNER,
    psi: await computePsi(deriveCek(new Fr(28n), C)),
    parents: Fr.ZERO,
  };
  const takerIn: Note = {
    noteVersion: new Fr(1n),
    assetId: BUY,
    noteType: Fr.ZERO,
    conditionsHash: Fr.ZERO,
    value: 800n,
    owner: TAKER_OWNER,
    psi: await computePsi(deriveCek(new Fr(20n), C)),
    parents: Fr.ZERO,
  };
  const tree = await newSeededTree(CHAIN_ID);
  const orderLeaf = await leaf(order);
  const takerLeaf = await leaf(takerIn);
  await tree.insert(orderLeaf);
  await tree.insert(takerLeaf);
  const w = await buildFillWitness({
    compliancePk: C,
    timestamp: PROOF_TIMESTAMP,
    root: tree.getRoot(),
    order,
    orderIndex: 1,
    orderPath: tree.getMerklePath(1),
    terms,
    fill: 333n,
    taker: {
      noteIn: takerIn,
      spendScalar: new Fr(789n),
      index: 2,
      path: tree.getMerklePath(2),
      owner: TAKER_OWNER,
      receivedEph: new Fr(15n),
      changeEph: new Fr(9n),
    },
  });
  writeFileSync(tomlOut, toml(w.inputs));
  writeFileSync(
    expectedOut,
    JSON.stringify(
      {
        publicInputs: w.publicInputs.map((f) => f.toString()),
        orderLeaf: orderLeaf.toString(),
        takerLeaf: takerLeaf.toString(),
      },
      null,
      2,
    ),
  );
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
