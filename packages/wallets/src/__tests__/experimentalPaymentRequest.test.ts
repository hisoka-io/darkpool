import { beforeAll, describe, it, expect } from "vitest";
import {
  InMemoryPaidRequestLedger,
  PaymentRequestError,
  authorizePayment,
  createPaymentRequest,
  identityPublicKey,
  matchPayments,
  paymentRequestDigest,
  releasePayment,
  signPaymentRequest,
  verifyPaymentRequest,
  type PaymentRequestBody,
  type Receipt,
  type SignedPaymentRequest,
  type VerifyContext,
} from "../experimental/paymentRequest";
import { SUBORDER } from "../tss/bjj";
import { pubkeyOwner } from "../note/keys";

const RECEIVE_POINT: [bigint, bigint] = [
  0x1b16e357953d68d73398c838aa883cc65ddae2aef75a4bc437e4232afdbe43c8n,
  0x2d7ee0be055310d2895c5ed5090a8aa1c700e73c64294f1e817ec77f46b4fdcn,
];
const ODD_Y_POINT: [bigint, bigint] = [
  0x158b1d9682257c0832785c20b002c360b7f84f59f253e667659cf90c1455f764n,
  0x132a0f65758b4775374cfc0a98d7f8a186e1cad626e4e4cd37b73532d7e50101n,
];
const POOL = 0xd4c0ffee00000000000000000000000000000001n;
const ASSET = 0x1234567890123456789012345678901234567890n;
const OTHER_ASSET = 0x1111111111111111111111111111111111111111n;
const EXPIRY = 1900000000n;
const NOW = 1800000000n;
const ISSUER_SECRET = 0x1234567n;
const FOREIGN_OWNER =
  0x2c032008127acb719f8f2a62494ff55b9aa9b4afe21dd672e18ae6476efa162dn;
const SOME_RULE =
  0x12b5fc397285bde71910ae19d40b042d582e610fbd39db06a2e41bf34e6c2958n;
let RECEIVE_OWNER = 0n;
beforeAll(async () => {
  RECEIVE_OWNER = (await pubkeyOwner(RECEIVE_POINT)).toBigInt();
});
const ATTACKER_SECRET = 0x7654321n;
// Poseidon2 over the explicit field list, computed with @aztec/foundation outside this module.
const DIGEST =
  0x279772985649d9a768a2b2c15ad4fb4ea903393262cf4a504ba3d540b0a7d826n;

function fixedBody(): PaymentRequestBody {
  return {
    version: 1n,
    chainId: 1n,
    pool: POOL,
    requestId:
      0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fn,
    receive: { inPub: RECEIVE_POINT, index: 7n },
    assetId: ASSET,
    amount: { mode: "fixed", value: 250000000n },
    expiry: EXPIRY,
    memoHash: 0n,
  };
}

function openBody(): PaymentRequestBody {
  return { ...fixedBody(), amount: { mode: "open", min: 10n, max: 1000n } };
}

function ctx(overrides: Partial<VerifyContext> = {}): VerifyContext {
  return {
    trustedIssuer: identityPublicKey(ISSUER_SECRET),
    chainId: 1n,
    pool: POOL,
    now: NOW,
    ...overrides,
  };
}

async function reason(p: Promise<unknown> | (() => unknown)): Promise<string> {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    if (e instanceof PaymentRequestError) return e.reason;
    throw e;
  }
  return "NO_ERROR";
}

function receipt(
  leafIndex: bigint,
  value: bigint,
  extra: Partial<Receipt> = {},
): Receipt {
  return {
    leafIndex,
    assetId: ASSET,
    value,
    noteType: 0n,
    conditionsHash: 0n,
    owner: RECEIVE_OWNER,
    receivedAt: NOW,
    ...extra,
  };
}

describe("payment request: encoding and signature", () => {
  it("digest matches the independently computed golden", async () => {
    expect(await paymentRequestDigest(fixedBody())).toBe(DIGEST);
  });

  it("a signed request verifies under the trusted issuer", async () => {
    const signed = await signPaymentRequest(fixedBody(), ISSUER_SECRET);
    expect(await verifyPaymentRequest(signed, ctx())).toEqual(fixedBody());
  });

  it("any tampered field breaks the signature", async () => {
    const signed = await signPaymentRequest(fixedBody(), ISSUER_SECRET);
    const tampered: PaymentRequestBody[] = [
      { ...fixedBody(), amount: { mode: "fixed", value: 250000001n } },
      { ...fixedBody(), receive: { inPub: RECEIVE_POINT, index: 8n } },
      { ...fixedBody(), assetId: OTHER_ASSET },
      { ...fixedBody(), expiry: EXPIRY + 1n },
      { ...fixedBody(), requestId: fixedBody().requestId + 1n },
      { ...fixedBody(), memoHash: 1n },
      { ...fixedBody(), amount: { mode: "open", min: 1n, max: 250000000n } },
    ];
    for (const body of tampered) {
      expect(
        await reason(verifyPaymentRequest({ ...signed, body }, ctx())),
      ).toBe("BAD_SIGNATURE");
    }
  });

  it("a rewritten link re-signed by another key is refused as untrusted", async () => {
    const forged = await signPaymentRequest(fixedBody(), ATTACKER_SECRET);
    expect(await reason(verifyPaymentRequest(forged, ctx()))).toBe(
      "UNTRUSTED_ISSUER",
    );
  });

  it("an attacker signature under the trusted issuer's name does not verify", async () => {
    const forged = await signPaymentRequest(fixedBody(), ATTACKER_SECRET);
    const relabelled: SignedPaymentRequest = {
      ...forged,
      issuer: identityPublicKey(ISSUER_SECRET),
    };
    expect(await reason(verifyPaymentRequest(relabelled, ctx()))).toBe(
      "BAD_SIGNATURE",
    );
  });

  it("a non-canonical z (z + subgroup order) is refused", async () => {
    const signed = await signPaymentRequest(fixedBody(), ISSUER_SECRET);
    const malleated: SignedPaymentRequest = {
      ...signed,
      signature: { R: signed.signature.R, z: signed.signature.z + SUBORDER },
    };
    await expect(verifyPaymentRequest(malleated, ctx())).rejects.toThrow(
      /not canonical/,
    );
  });

  it("an off-curve R is refused before the verification equation", async () => {
    const signed = await signPaymentRequest(fixedBody(), ISSUER_SECRET);
    const bent: SignedPaymentRequest = {
      ...signed,
      signature: {
        R: [signed.signature.R[0], signed.signature.R[1] + 1n],
        z: signed.signature.z,
      },
    };
    await expect(verifyPaymentRequest(bent, ctx())).rejects.toThrow(
      /not canonical/,
    );
  });

  it("refuses an out-of-range identity secret", async () => {
    expect(await reason(() => identityPublicKey(0n))).toBe("INVALID_KEY");
    expect(await reason(() => identityPublicKey(SUBORDER))).toBe("INVALID_KEY");
  });
});

describe("payment request: context, expiry and terms", () => {
  it("is refused on another chain or pool", async () => {
    const signed = await signPaymentRequest(fixedBody(), ISSUER_SECRET);
    expect(
      await reason(verifyPaymentRequest(signed, ctx({ chainId: 2n }))),
    ).toBe("WRONG_CHAIN");
    expect(
      await reason(verifyPaymentRequest(signed, ctx({ pool: POOL + 1n }))),
    ).toBe("WRONG_POOL");
  });

  it("expires at the expiry second, not after it", async () => {
    const signed = await signPaymentRequest(fixedBody(), ISSUER_SECRET);
    expect(
      await verifyPaymentRequest(signed, ctx({ now: EXPIRY - 1n })),
    ).toEqual(fixedBody());
    expect(
      await reason(verifyPaymentRequest(signed, ctx({ now: EXPIRY }))),
    ).toBe("EXPIRED");
  });

  it("refuses terms whose lower bound would admit a zero-value payment", async () => {
    const zeroFixed = {
      ...fixedBody(),
      amount: { mode: "fixed" as const, value: 0n },
    };
    const zeroMin = {
      ...fixedBody(),
      amount: { mode: "open" as const, min: 0n, max: 5n },
    };
    expect(await reason(paymentRequestDigest(zeroFixed))).toBe("INVALID_TERMS");
    expect(await reason(paymentRequestDigest(zeroMin))).toBe("INVALID_TERMS");
  });

  it("refuses inverted or oversized bounds, odd-y receive points and a bad version", async () => {
    const bad: PaymentRequestBody[] = [
      { ...fixedBody(), amount: { mode: "open", min: 10n, max: 9n } },
      { ...fixedBody(), amount: { mode: "fixed", value: 1n << 128n } },
      { ...fixedBody(), receive: { inPub: ODD_Y_POINT, index: 7n } },
      {
        ...fixedBody(),
        receive: {
          inPub: [RECEIVE_POINT[0], RECEIVE_POINT[1] + 2n],
          index: 7n,
        },
      },
      { ...fixedBody(), version: 2n },
      { ...fixedBody(), assetId: 0n },
      { ...fixedBody(), requestId: 0n },
    ];
    for (const body of bad) {
      expect(await reason(paymentRequestDigest(body))).toBe("INVALID_TERMS");
    }
  });

  it("createPaymentRequest draws distinct non-zero 248-bit ids and refuses a past expiry", async () => {
    const terms = { ...fixedBody() };
    const a = createPaymentRequest(terms, NOW);
    const b = createPaymentRequest(terms, NOW);
    expect(a.requestId).not.toBe(b.requestId);
    expect(a.requestId > 0n && a.requestId < 1n << 248n).toBe(true);
    expect(await reason(() => createPaymentRequest(terms, EXPIRY))).toBe(
      "INVALID_TERMS",
    );
  });
});

describe("payment request: payer-side single use", () => {
  it("a request authorises one payment per wallet", async () => {
    const signed = await signPaymentRequest(fixedBody(), ISSUER_SECRET);
    const ledger = new InMemoryPaidRequestLedger();
    const ins = await authorizePayment(signed, ctx(), ledger);
    expect(ins).toEqual({
      to: fixedBody().receive,
      assetId: ASSET,
      value: 250000000n,
      requestId: fixedBody().requestId,
    });
    expect(await reason(authorizePayment(signed, ctx(), ledger))).toBe(
      "ALREADY_PAID",
    );
  });

  it("an attacker reusing the id under its own key cannot burn the real request", async () => {
    const ledger = new InMemoryPaidRequestLedger();
    const attacker = await signPaymentRequest(fixedBody(), ATTACKER_SECRET);
    await authorizePayment(
      attacker,
      ctx({ trustedIssuer: identityPublicKey(ATTACKER_SECRET) }),
      ledger,
    );
    const real = await signPaymentRequest(fixedBody(), ISSUER_SECRET);
    expect((await authorizePayment(real, ctx(), ledger)).value).toBe(
      250000000n,
    );
  });

  it("fixed mode refuses another amount; open mode needs one inside the bounds", async () => {
    const fixed = await signPaymentRequest(fixedBody(), ISSUER_SECRET);
    expect(
      await reason(
        authorizePayment(fixed, ctx(), new InMemoryPaidRequestLedger(), 1n),
      ),
    ).toBe("AMOUNT_OUT_OF_TERMS");
    const open = await signPaymentRequest(openBody(), ISSUER_SECRET);
    expect(
      await reason(
        authorizePayment(open, ctx(), new InMemoryPaidRequestLedger()),
      ),
    ).toBe("AMOUNT_OUT_OF_TERMS");
    expect(
      await reason(
        authorizePayment(open, ctx(), new InMemoryPaidRequestLedger(), 9n),
      ),
    ).toBe("AMOUNT_OUT_OF_TERMS");
    expect(
      await reason(
        authorizePayment(open, ctx(), new InMemoryPaidRequestLedger(), 1001n),
      ),
    ).toBe("AMOUNT_OUT_OF_TERMS");
    expect(
      (
        await authorizePayment(
          open,
          ctx(),
          new InMemoryPaidRequestLedger(),
          1000n,
        )
      ).value,
    ).toBe(1000n);
  });

  it("open mode accepts exactly the signed minimum", async () => {
    const open = await signPaymentRequest(openBody(), ISSUER_SECRET);
    expect(
      (
        await authorizePayment(
          open,
          ctx(),
          new InMemoryPaidRequestLedger(),
          10n,
        )
      ).value,
    ).toBe(10n);
  });

  it("a released request can be authorised again after a failed transaction", async () => {
    const signed = await signPaymentRequest(fixedBody(), ISSUER_SECRET);
    const ledger = new InMemoryPaidRequestLedger();
    await authorizePayment(signed, ctx(), ledger);
    await releasePayment(signed, ledger);
    expect((await authorizePayment(signed, ctx(), ledger)).value).toBe(
      250000000n,
    );
    expect(await reason(authorizePayment(signed, ctx(), ledger))).toBe(
      "ALREADY_PAID",
    );
  });
});

describe("payment request: payee matcher and the dust phantom", () => {
  it("a dust note before the real payment neither marks the request paid nor hides the payment", async () => {
    const dust = receipt(5n, 1n);
    const real = receipt(9n, 250000000n);
    const onlyDust = await matchPayments(fixedBody(), [dust], 0n);
    expect(onlyDust.status).toBe("unpaid");
    const report = await matchPayments(fixedBody(), [real, dust], 0n);
    expect(report.status).toBe("paid");
    expect(report.payments).toEqual([real]);
    expect(report.total).toBe(250000000n);
    expect(report.rejected).toEqual([
      { receipt: dust, reason: "AMOUNT_OUT_OF_TERMS" },
    ]);
  });

  it("names each rejection reason", async () => {
    const report = await matchPayments(
      openBody(),
      [
        receipt(1n, 0n),
        receipt(2n, 500n, { assetId: OTHER_ASSET }),
        receipt(3n, 5n),
        receipt(4n, 500n, { receivedAt: EXPIRY + 61n }),
        receipt(5n, 500n, { noteType: 2n, conditionsHash: SOME_RULE }),
        receipt(6n, 500n, { owner: FOREIGN_OWNER }),
      ],
      60n,
    );
    expect(report.status).toBe("unpaid");
    expect(report.rejected.map((r) => r.reason)).toEqual([
      "ZERO_VALUE",
      "ASSET_MISMATCH",
      "AMOUNT_OUT_OF_TERMS",
      "LATE",
      "NOT_PLAIN_NOTE",
      "FOREIGN_OWNER",
    ]);
  });

  it("a conditional, multisig or ruled note never settles a request, even with the exact amount", async () => {
    const value = 250000000n;
    const clawback = receipt(3n, value, {
      noteType: 2n,
      conditionsHash: SOME_RULE,
    });
    const multisig = receipt(4n, value, { noteType: 1n });
    const ruledPlain = receipt(5n, value, { conditionsHash: SOME_RULE });
    const conditionalNoRule = receipt(6n, value, { noteType: 2n });
    const report = await matchPayments(
      fixedBody(),
      [clawback, multisig, ruledPlain, conditionalNoRule],
      0n,
    );
    expect(report.status).toBe("unpaid");
    expect(report.payments).toEqual([]);
    expect(report.rejected.map((r) => r.reason)).toEqual([
      "NOT_PLAIN_NOTE",
      "NOT_PLAIN_NOTE",
      "NOT_PLAIN_NOTE",
      "NOT_PLAIN_NOTE",
    ]);
  });

  it("a note owned by another key never settles a request", async () => {
    const report = await matchPayments(
      fixedBody(),
      [receipt(3n, 250000000n, { owner: FOREIGN_OWNER })],
      0n,
    );
    expect(report.status).toBe("unpaid");
    expect(report.rejected[0].reason).toBe("FOREIGN_OWNER");
  });

  it("open mode: an in-bounds front-run cannot displace the real payment; every in-bounds note counts", async () => {
    const frontRun = receipt(5n, 10n);
    const real = receipt(9n, 1000n);
    const report = await matchPayments(openBody(), [real, frontRun], 0n);
    expect(report.status).toBe("paid");
    expect(report.payments).toEqual([frontRun, real]);
    expect(report.total).toBe(1010n);
    expect(report.duplicates).toEqual([]);
  });

  it("fixed mode: a payment inside the grace window counts; the earliest qualifying leaf wins, later ones are duplicates", async () => {
    const value = 250000000n;
    const late = receipt(4n, value, { receivedAt: EXPIRY + 60n });
    const second = receipt(8n, value);
    const report = await matchPayments(fixedBody(), [second, late], 60n);
    expect(report.payments).toEqual([late]);
    expect(report.total).toBe(value);
    expect(report.duplicates).toEqual([second]);
  });

  it("refuses a leaf listed twice and a negative grace", async () => {
    expect(
      await reason(
        matchPayments(fixedBody(), [receipt(1n, 5n), receipt(1n, 6n)], 0n),
      ),
    ).toBe("INVALID_RECEIPTS");
    expect(await reason(matchPayments(fixedBody(), [], -1n))).toBe(
      "INVALID_RECEIPTS",
    );
  });

  it("property: receipts partition, and junk added anywhere never changes payments or duplicates", async () => {
    let seed = 0x9e3779b9;
    const next = (n: number): number => {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      return seed % n;
    };
    const values = [0n, 1n, 9n, 10n, 500n, 1000n, 1001n];
    for (let round = 0; round < 300; round++) {
      const used = new Set<bigint>();
      const fresh = (): bigint => {
        let i = BigInt(next(1000));
        while (used.has(i)) {
          i = BigInt(next(1000));
        }
        used.add(i);
        return i;
      };
      const body = next(2) === 0 ? openBody() : fixedBody();
      const inTerms = body.amount.mode === "fixed" ? body.amount.value : 500n;
      const base: Receipt[] = [];
      for (let k = next(6); k > 0; k--) {
        base.push(
          receipt(
            fresh(),
            next(3) === 0 ? inTerms : values[next(values.length)],
            {
              assetId: next(4) === 0 ? OTHER_ASSET : ASSET,
              receivedAt: next(4) === 0 ? EXPIRY + 1n : NOW,
            },
          ),
        );
      }
      const junk: Receipt[] = [];
      for (let k = next(5); k > 0; k--) {
        const kind = next(5);
        junk.push(
          kind === 0
            ? receipt(fresh(), 0n)
            : kind === 1
              ? receipt(fresh(), inTerms, { assetId: OTHER_ASSET })
              : kind === 2
                ? receipt(fresh(), 9n)
                : kind === 3
                  ? receipt(fresh(), inTerms, {
                      noteType: 2n,
                      conditionsHash: SOME_RULE,
                    })
                  : receipt(fresh(), inTerms, { owner: FOREIGN_OWNER }),
        );
      }
      const a = await matchPayments(body, base, 0n);
      const b = await matchPayments(body, [...junk, ...base].reverse(), 0n);
      const all = [
        ...a.payments,
        ...a.duplicates,
        ...a.rejected.map((r) => r.receipt),
      ];
      expect(all.length).toBe(base.length);
      expect(new Set(all.map((r) => r.leafIndex)).size).toBe(base.length);
      expect(b.payments).toEqual(a.payments);
      expect(b.total).toBe(a.total);
      expect(b.duplicates).toEqual(a.duplicates);
      expect(b.rejected.length).toBe(a.rejected.length + junk.length);
      expect(a.status === "paid").toBe(a.payments.length > 0);
      expect(a.total).toBe(a.payments.reduce((t, r) => t + r.value, 0n));
      if (body.amount.mode === "fixed") {
        expect(a.payments.length).toBeLessThanOrEqual(1);
        for (const d of a.duplicates) {
          expect(a.payments[0].leafIndex < d.leafIndex).toBe(true);
        }
      } else {
        expect(a.duplicates).toEqual([]);
      }
    }
  });
});
