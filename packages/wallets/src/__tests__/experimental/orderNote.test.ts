import { describe, it, expect } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import type { Point } from "@zk-kit/baby-jubjub";
import { deriveCek } from "../../crypto/kem.js";
import { computePsi } from "../../note/nullifier.js";
import { leaf, type Note } from "../../note/note.js";
import { Poseidon } from "../../crypto/Poseidon.js";
import { demEncrypt } from "../../crypto/dem.js";
import { BJJ_SUBGROUP_ORDER } from "../../crypto/constants.js";
import { isEvenY, publicKey } from "../../note/keys.js";
import {
  buildFillWitness,
  fillPayment,
  firstOrderEph,
  OrderError,
  orderEph,
  orderTermsHash,
  planFill,
  recoverFill,
  PAYBACK_EPH_DOMAIN,
  type OrderTerms,
} from "../../experimental/orderNote.js";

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

// The 39 words order_fill returns for its partial-fill KAT (packages/circuits-experimental/order_fill tests).
const NOIR_KAT = [
  "0x2c086f794a7de016438e6a7cc4be18f14b9d26ed84d39c3ba225318cf8474743",
  "0x25b01f8de2803367bb9a496e82fe4ea7cb9992a224795f356f1026a6d2998d30",
  "0x08e32012d321978ec118b4e6dcb40d4f1e6d4ff2411a2b908dfe0628004c64c7",
  "0x112099bfef2f7c97177724f624b8d4d536e2bfb8ecc659366f787b2b88d20f8e",
  "0x1b4a0674cd7fb626adc087bf0cbf47f278c2f0cd13f84e5837d3659a2d451a9c",
  "0x0665065432ce4f7b3ce1e672c17da5f46ab2d5caec998eb6094e16ad80aca716",
  "0x0cdbf3498075bd5d0692b5cbfa29e59cbe8c5f6f5a4fa910913c1fe8ea5cf347",
  "0x1b2e4ade9a9b8f4842171c336838cc76e728f7b5568303c408cff04349108c7e",
  "0x14e3bdbd8806e340ef2488bca18010af25a5311fec41bafab5fdf7e3b9100429",
  "0x03b49c4c59f181c0b4f4c45f42ce06de71f05c3a8a12d362adcca512bb476981",
  "0x2995176a920babc216cd4bc797ef1895e515417d423367226a8cc17616a58756",
  "0x21dde1a186105e3734561e1a2a258de326c6d152104f3ebba21942dc7081bf58",
  "0x1c2d04b4bc13f369365cce077429a608cfbcb8f5c48c1d1a6493254ee0056105",
  "0x0c0f86785f1b9fd7f999578fbd723868d07f303caed169804243178635b68b4a",
  "0x090a639d1193b3fc9938532f02103b2482b944cdf848d4d3945f699329d3b871",
  "0x09ffe9b6fa57f4a85db7e724f5327dba7822012c641b191b08e5d0ad986d05c6",
  "0x168f93f02ff4a99da782d34a094ef3231c3005866c2d41964b6087680f8d7b00",
  "0x17aee75992908db41bd10b4e16d92cba325f7fdb3fc5d793eced2d5c1f3661ce",
  "0x1902044fd75957013f465de80432e260627cb291c0f9b3f4869b4d57bed13ddf",
  "0x1ab43fc4224bbe08ad8e941fec59d01637b7e16d92ff53fb6d07ef206fc07b68",
  "0x21030481ab9856f88d584437cb4a4642fc86742e8da44bbb66f666f5731cbcb0",
  "0x2944293403337c61cf8ca0d0655e260fa3aba179b41fc5fc766bfc17a24fadf5",
  "0x0d2c8ddcfdd735e9fdd0d51538022ba533cfa83b81d2acec70b17f505c17f048",
  "0x068ce47d657722bad36cdc4a62ea2eda509a4d750d3aed5a6217f6bac4126413",
  "0x20d005ef9d502a7c74d019cd228fce2fbc0af25226d21acc3b7c54b7959d1bb0",
  "0x2c95d08b6f16d6013ce1bab83111e497e933c08bb1cbe85f7e6cbc8c28f4ada3",
  "0x0e9454ccf13ae61faf1d29834fcdd952fcd84a1922d932ecc8c1fe671f19c157",
  "0x1283d25e8fb77781bbffc4e9e66a68d1ed0ae3baadc24b5527b830a0800a5ad2",
  "0x2334f5ea84be17fe4c0b551281985862af6d372b19f9d6da098d40c184d30099",
  "0x1adf0a5630fed360a4526ca7027b61171ea5afee21d64e9345340c07213b99ad",
  "0x01c535126e1e58adc16eb215e2e196396191dd6dbd13d05c3bdb768e4baf8cc5",
  "0x0a677185fd6cd905b6a544b1006f4b3ea4a0dd596d47cabdab76a305859d928f",
  "0x2a64ecd1a565510001a4be3b38c6c62610915f6941a0f2e33f2ab960e327f28c",
  "0x2487da39c75d3102e92179b77b242ad89698c7b415d3406f2d5f7054bdfc523e",
  "0x2d104abee506979217f3c4499106ed8f2144676bfbcd87ee5cb8dcb9a4568f1b",
  "0x208beb9124bdd6633db485f1a8fec05fe5a51dac055a19b30b3db487412c876d",
  "0x26e8efa7c73ddd8647956a8d55c31890c2fa65c2e9268f3ceaa1cf7489805eca",
  "0x0679b3ef37fd71c7040a1d4fc5d55d701b9f629cc63ff1e7ade3192780d2d2ee",
  "0x186a5c31e828e71e5f90dd57189b8c718fc107fecda0a132f22e705a6896c8d7",
];

const terms = (over: Partial<OrderTerms> = {}): OrderTerms => ({
  buyAsset: BUY,
  priceNum: 3n,
  priceDen: 2n,
  minFill: 100n,
  expiry: 2_000_000_000n,
  paybackOwner: MAKER_OWNER,
  orderSeed: new Fr(0x5eedn),
  ...over,
});

const psiOf = async (eph: bigint) => computePsi(deriveCek(new Fr(eph), C));

async function orderNote(t: OrderTerms, value: bigint): Promise<Note> {
  return {
    noteVersion: new Fr(1n),
    assetId: SELL,
    noteType: new Fr(2n),
    conditionsHash: await orderTermsHash(t),
    value,
    owner: MAKER_OWNER,
    psi: await psiOf(28n),
    parents: Fr.ZERO,
  };
}

// The circuit KAT's scenario: the order at index 0, the taker's 800 BUY note at index 1, fill 333 at 3/2.
async function katWitness() {
  const t = terms();
  const order = await orderNote(t, 1000n);
  const takerIn: Note = {
    noteVersion: new Fr(1n),
    assetId: BUY,
    noteType: Fr.ZERO,
    conditionsHash: Fr.ZERO,
    value: 800n,
    owner: TAKER_OWNER,
    psi: await psiOf(20n),
    parents: Fr.ZERO,
  };
  const orderLeaf = await leaf(order);
  const takerLeaf = await leaf(takerIn);
  const root = await Poseidon.hash([orderLeaf, takerLeaf, Fr.ZERO]);
  const path = (sibling: Fr) => [sibling, ...Array<Fr>(31).fill(Fr.ZERO)];
  return buildFillWitness({
    compliancePk: C,
    timestamp: 1_000_000_000n,
    root,
    order,
    orderIndex: 0,
    orderPath: path(takerLeaf),
    terms: t,
    fill: 333n,
    taker: {
      noteIn: takerIn,
      spendScalar: new Fr(789n),
      index: 1,
      path: path(orderLeaf),
      owner: TAKER_OWNER,
      receivedEph: new Fr(15n),
      changeEph: new Fr(9n),
    },
  });
}

describe("order notes: TypeScript half of order_fill (Noir parity)", () => {
  it("reproduces all 39 circuit output words for the partial-fill KAT", async () => {
    const w = await katWitness();
    expect(w.publicInputs).toHaveLength(42);
    expect(w.publicInputs.slice(3).map((f) => f.toString())).toEqual(NOIR_KAT);
    expect(w.plan.pay).toBe(500n);
    expect(w.plan.remaining).toBe(667n);
    expect(w.change.note.value).toBe(300n);
  });

  it("rounds every payment up, toward the maker", () => {
    expect(fillPayment(333n, terms())).toBe(500n);
    expect(fillPayment(334n, terms())).toBe(501n);
    expect(fillPayment(1n, terms({ priceNum: 1n, priceDen: 3n }))).toBe(1n);
    expect(fillPayment(3n, terms({ priceNum: 1n, priceDen: 3n }))).toBe(1n);
    expect(fillPayment(4n, terms({ priceNum: 1n, priceDen: 3n }))).toBe(2n);
  });

  it("lets the offline maker recover payback and remainder from chain data alone", async () => {
    const w = await katWitness();
    const observed = (i: number) => ({
      leaf: w.publicInputs[6 + 9 * i],
      ephX: w.publicInputs[7 + 9 * i],
      ciphertext: w.publicInputs.slice(8 + 9 * i, 15 + 9 * i),
    });
    const got = await recoverFill(
      terms(),
      w.publicInputs[3],
      observed(0),
      observed(1),
      C,
    );
    expect(got.payback.note).toEqual(w.plan.payback.note);
    expect(got.remainder.note).toEqual(w.plan.remainder.note);
    expect(got.payback.note.value).toBe(500n);
    expect(got.remainder.note.value).toBe(667n);
  });

  it("finds a payback minted under any accepted counter, not only the first", async () => {
    const w = await katWitness();
    const nf = w.publicInputs[3];
    const first = await firstOrderEph(
      PAYBACK_EPH_DOMAIN,
      terms().orderSeed,
      nf,
    );
    let ctr = first.ctr + 1;
    for (; ctr < 256; ctr++) {
      const eph = await orderEph(
        PAYBACK_EPH_DOMAIN,
        terms().orderSeed,
        nf,
        ctr,
      );
      if (eph.toBigInt() < BJJ_SUBGROUP_ORDER && isEvenY(publicKey(eph))) break;
    }
    expect(ctr).toBeLessThan(256);
    const eph = await orderEph(PAYBACK_EPH_DOMAIN, terms().orderSeed, nf, ctr);
    const cek = deriveCek(eph, C);
    const note: Note = { ...w.plan.payback.note, psi: await computePsi(cek) };
    const ct = await demEncrypt(cek, [
      note.noteVersion,
      note.assetId,
      note.noteType,
      note.conditionsHash,
      new Fr(note.value),
      note.owner,
      note.parents,
    ]);
    const got = await recoverFill(
      terms(),
      nf,
      {
        leaf: await leaf(note),
        ephX: new Fr(publicKey(eph)[0]),
        ciphertext: ct,
      },
      {
        leaf: w.publicInputs[15],
        ephX: w.publicInputs[16],
        ciphertext: w.publicInputs.slice(17, 24),
      },
      C,
    );
    expect(got.payback.ctr).toBe(ctr);
    expect(got.payback.note).toEqual(note);
  });

  it("fails closed when the seed does not match the order", async () => {
    const w = await katWitness();
    const out = {
      leaf: w.publicInputs[6],
      ephX: w.publicInputs[7],
      ciphertext: w.publicInputs.slice(8, 15),
    };
    await expect(
      recoverFill(
        terms({ orderSeed: new Fr(0x5eeen) }),
        w.publicInputs[3],
        out,
        out,
        C,
      ),
    ).rejects.toMatchObject({ reason: "OUTPUT_NOT_FOUND" });
  });

  it("refuses fills the circuit would reject", async () => {
    const t = terms();
    const order = await orderNote(t, 1000n);
    const reason = async (p: Promise<unknown>) =>
      p.then(
        () => "accepted",
        (e: unknown) => (e instanceof OrderError ? e.reason : String(e)),
      );
    expect(await reason(planFill(order, 0, t, 0n, C))).toBe("FILL_ZERO");
    expect(await reason(planFill(order, 0, t, 1001n, C))).toBe("OVERFILL");
    expect(await reason(planFill(order, 0, t, 50n, C))).toBe("BELOW_MINIMUM");
    expect(
      await reason(planFill(order, 0, terms({ priceNum: 4n }), 333n, C)),
    ).toBe("TERMS_MISMATCH");
    expect(
      await reason(planFill({ ...order, noteType: Fr.ZERO }, 0, t, 333n, C)),
    ).toBe("NOT_AN_ORDER");
    expect(
      await reason(planFill(order, 0, terms({ priceDen: 0n }), 333n, C)),
    ).toBe("TERMS_RANGE");
    const small = await orderNote(t, 80n);
    expect(await reason(planFill(small, 0, t, 80n, C))).toBe("accepted");
    await expect(
      orderEph(PAYBACK_EPH_DOMAIN, Fr.ZERO, Fr.ZERO, 256),
    ).rejects.toMatchObject({
      reason: "TERMS_RANGE",
    });
  });
});
