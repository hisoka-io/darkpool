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
const PAYBACK_OWNER = new Fr(
  0x1f0c5a8e3b7d29e4a6c1f08b2d93e75a4c6b1e0f9d8a7c6b5e4d3c2b1a090807n,
);
const GENESIS_LEAF = new Fr(0x0e9en);

// The 39 words order_fill returns for its partial-fill KAT (packages/circuits-experimental/order_fill tests).
const NOIR_KAT = [
  "0x2d12a3bc26f7bdbe8c375e92f8f3a53eaf2e8e79d8b32a97b426d666a11081ed",
  "0x0b0720253418cd9ebd32e2d17ab2768ac496dc8dda1b19eaa6b57e626db5a1e8",
  "0x2ac6a0ea7dbab2c793c7d55fa1e12f2cd74f6820c00940567e56f4f8159a7c5b",
  "0x22de93805917047dc11e329acd4115272314162a1bf71bc38bf6a437218b3d61",
  "0x289150ab821fb8dfbb0a54458b51be7f23296df3d9c9fc51d183b63bf870cbcc",
  "0x020aaaccafb246f59e84c1f5a416b64b99d74483e23839fc73c366d9b910c044",
  "0x1c6d3af72f5b381eb1be9473c04eb3cf1c0fbd8c9a2a87ae2d91d7ae55599042",
  "0x1259e7678edeb475b2ddd6d5dca9584f1e1395ebc8070e1e964f0a15e0d3ee66",
  "0x275307b5c26c04d90b290f5480b286f84ba9840c79578723fc9070e08bd1a5e4",
  "0x1c3160d1301103c6f8b12e858940615aed3f92c8215899248c278645c8bf1e6b",
  "0x089b7d2248bf6860dc7c3bd2b4a0a2ac31385c4884f1fd24eeb73e31926004a5",
  "0x1859c4cd6b4d6ea0ab5df215f8c1d3c275dfb6b5ec77eaf4dd8207274beee99e",
  "0x1b8ace3ece544ee650f3c38e8c0c3f1336844ec4622096ce456392ad5434ddb3",
  "0x22b8b9add1f944a8e2e853fda69e5dfbfeebe200cbb820cff820f3d56d4fee67",
  "0x129b53ce5e7bf51ed33519b83478dadb3827571a76c640452fe61ac4c4ae287e",
  "0x1b4c378fe2186f73e6395c2d1cabb4d9da9d3c09223ac03581d4c3ba6a4cdc7b",
  "0x13b5a9ebf3c220184ef6ed597db59a2d86841e55d6a0e18c11b14294bf6433e5",
  "0x1c4dcdce8bc1cc8e07940e1c287f9a7c61e9a8015757392965865bd77a977192",
  "0x295324d103023476ca5f6e5153ae1df1b076a943122eb23a91ce7e3498cef0f1",
  "0x288b29fb46fa3314f040ef86d78f2878caafd1dfcaba310777d0583801ce9e94",
  "0x2df581273a1f4232229bf63edbbe2982859b7865e4b17709d5254abf414cbbf6",
  "0x24fd72c810d62042aa0b3eb8a8fd56d2655e73f4a4787fc6ddb45f0b311ae9ba",
  "0x0d2c8ddcfdd735e9fdd0d51538022ba533cfa83b81d2acec70b17f505c17f048",
  "0x068ce47d657722bad36cdc4a62ea2eda509a4d750d3aed5a6217f6bac4126413",
  "0x20d005ef9d502a7c74d019cd228fce2fbc0af25226d21acc3b7c54b7959d1bb0",
  "0x2c95d08b6f16d6013ce1bab83111e497e933c08bb1cbe85f7e6cbc8c28f4ada3",
  "0x0e9454ccf13ae61faf1d29834fcdd952fcd84a1922d932ecc8c1fe671f19c157",
  "0x1283d25e8fb77781bbffc4e9e66a68d1ed0ae3baadc24b5527b830a0800a5ad2",
  "0x2334f5ea84be17fe4c0b551281985862af6d372b19f9d6da098d40c184d30099",
  "0x1adf0a5630fed360a4526ca7027b61171ea5afee21d64e9345340c07213b99ae",
  "0x08a3958fa25fc354295e23f0be78c27282cfb170028d4f11ba282b942cabc623",
  "0x0a677185fd6cd905b6a544b1006f4b3ea4a0dd596d47cabdab76a305859d928f",
  "0x2a64ecd1a565510001a4be3b38c6c62610915f6941a0f2e33f2ab960e327f28c",
  "0x2487da39c75d3102e92179b77b242ad89698c7b415d3406f2d5f7054bdfc523e",
  "0x2d104abee506979217f3c4499106ed8f2144676bfbcd87ee5cb8dcb9a4568f1b",
  "0x208beb9124bdd6633db485f1a8fec05fe5a51dac055a19b30b3db487412c876d",
  "0x26e8efa7c73ddd8647956a8d55c31890c2fa65c2e9268f3ceaa1cf7489805eca",
  "0x0679b3ef37fd71c7040a1d4fc5d55d701b9f629cc63ff1e7ade3192780d2d2ee",
  "0x186a5c31e828e71e5f90dd57189b8c718fc107fecda0a132f22e705a6896c8d8",
];

const terms = (over: Partial<OrderTerms> = {}): OrderTerms => ({
  buyAsset: BUY,
  priceNum: 3n,
  priceDen: 2n,
  minFill: 100n,
  expiry: 2_000_000_000n,
  paybackOwner: PAYBACK_OWNER,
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

// The circuit KAT's scenario: tree [genesis, order, taker's 800 BUY note], fill 333 at 3/2.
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
  const pair = await Poseidon.hash([GENESIS_LEAF, orderLeaf, Fr.ZERO]);
  const root = await Poseidon.hash([pair, takerLeaf, new Fr(1n)]);
  const path = (level0: Fr, level1: Fr) => [
    level0,
    level1,
    ...Array<Fr>(30).fill(Fr.ZERO),
  ];
  return buildFillWitness({
    compliancePk: C,
    timestamp: 1_000_000_000n,
    root,
    order,
    orderIndex: 1,
    orderPath: path(GENESIS_LEAF, takerLeaf),
    terms: t,
    fill: 333n,
    taker: {
      noteIn: takerIn,
      spendScalar: new Fr(789n),
      index: 2,
      path: path(Fr.ZERO, pair),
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
    expect(
      await reason(planFill(order, 0, terms({ minFill: 0n }), 333n, C)),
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
