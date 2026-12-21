// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/keystore_rotate.json";
import {
  accepts,
  CIRCUITS,
  forge,
  fromBits,
  N,
  R,
  type Tester,
  tester,
  vector,
} from "./harness";
import {
  type Case,
  checkCase,
  checkRewrite,
  checkStillRefused,
  checkWires,
  type Circuit,
  expectRefusal,
  expectWordOrder,
  faultVectors,
  loadFaults,
  obj,
  type Obj,
  point,
  statement,
  word,
  words,
} from "./keystore_entry";
import { type KsLeaf, liveSpendCommit } from "./model/keystore";
import {
  accountId,
  actionMessage,
  eighth,
  keyCommit,
  type KeyPair,
  keyPair,
  leafHash,
  liveCommit,
  OP_CANCEL,
  OP_RECOVER,
  OP_SCHEDULE,
  OP_SET_RECOVERY,
  recoveryCommit,
  Refused,
  rotate,
  type Rotated,
  rotateInput,
  type RotateRule,
  type Rotation,
  ROTATION_DELAY,
  signAs,
  type Signals,
  SLOT_LIMIT,
  sparseRoot,
  TWO_64,
} from "./model/keystore_entry";
import {
  add,
  challengeHash,
  G,
  IDENTITY,
  mod,
  mul,
  neg,
  OFFSET,
  onCurve,
  otherWord,
  type Point,
  samePoint,
  scalarWord,
  sponge,
  verify,
  WORD_LIMIT,
} from "./model/schnorr";

const CIRCUIT: Circuit = {
  file: "keystore_rotate",
  template: "KeystoreRotate",
  words: 12,
};
const WORDS = [
  "chain_id",
  "slot",
  "now",
  "op",
  "old_root",
  "new_root",
  "new_leaf",
  "version",
  "spend_commit",
  "recovery_commit",
  "pending_commit",
  "pending_eta",
];
const KS_FIELDS = [
  "account_id",
  "version",
  "spend_commit",
  "recovery_commit",
  "pending_commit",
  "pending_eta",
];
const SEEDS = [20261221, 20261222, 20261223, 20261224, 20261225];
const LONG = 600_000;

const CHAIN = 11155111n;
const NOW = 1_900_000_000n;
const SLOT = 0x9c3a5n;
const ACC_SECRET = 0x5eed0fa57n;
const PATH = Array.from({ length: 20 }, (_, i) =>
  sponge(0n, [0x51b1n, BigInt(i)]),
);
const ACCOUNT = accountId(SLOT, ACC_SECRET);
const NONCE = 0x6e6f6e63652d6f662d612d74657374n;

// Test keys only.
const stored = keyPair(0x0123456789abcdef0123456789abcdef0123456789abcdefn);
const scheduled = keyPair(0x1f2e3d4c5b6a79880f1e2d3c4b5a69788796a5b4c3d2e1fn);
const recovery = keyPair(0x0badc0ffee0ddf00d0badc0ffee0ddf00d0badc0ffeen);
const stranger = keyPair(0x7e57ab1e7e57ab1e7e57ab1e7e57ab1e7e57ab1en);
const NEXT_COMMIT = keyCommit(ACCOUNT, keyPair(0x4e455854n).pk);
const OTHER_COMMIT = keyCommit(ACCOUNT, keyPair(0x4f54484552n).pk);

/** The statements of the entry template a forged input stops at. */
const AT = {
  slot: "signal slot_bit[20] <== Bits(20)(slot);",
  now: "Range(64)(now);",
  op: "signal op_bit[2] <== Bits(2)(op);",
  recoveryKey: "op_bit[0] * no_recovery === 0;",
  live: "signal live <== KsLiveSpendCommit()(leaf, now);",
  authorised: "held === wanted;",
  newCommit: "schedules * no_new_commit === 0;",
  unscheduled: "cancels * unscheduled === 0;",
  due: "cancels * due === 0;",
  eta: "Range(64)(pending_eta);",
  keyRule: "key.eighth <== signer_eighth;",
  signature: "signature.m <== message;",
};

type LeafSpec = {
  version?: bigint;
  spend?: Point;
  recovery?: Point | null;
  pending?: Point;
  eta?: bigint;
};

function leafOf(s: LeafSpec = {}): KsLeaf {
  return [
    ACCOUNT,
    s.version ?? 1n,
    keyCommit(ACCOUNT, s.spend ?? stored.pk),
    s.recovery === null
      ? 0n
      : recoveryCommit(ACCOUNT, s.recovery ?? recovery.pk),
    s.pending ? keyCommit(ACCOUNT, s.pending) : 0n,
    s.eta ?? 0n,
  ];
}

const plain = leafOf();
const scheduledSoon = leafOf({ pending: scheduled.pk, eta: NOW + 1n });
const scheduledLive = leafOf({ pending: scheduled.pk, eta: NOW });
const scheduledLater = leafOf({
  pending: scheduled.pk,
  eta: NOW + ROTATION_DELAY,
});
const oneKey = leafOf({ recovery: stored.pk });

type Act = {
  leaf: KsLeaf;
  op: bigint;
  by: KeyPair;
  newCommit?: bigint;
  now?: bigint;
  slot?: bigint;
  chainId?: bigint;
  path?: bigint[];
};

function rotation(a: Act): Rotation {
  return {
    chainId: a.chainId ?? CHAIN,
    slot: a.slot ?? SLOT,
    now: a.now ?? NOW,
    op: a.op,
    path: a.path ?? PATH,
    leaf: a.leaf,
    signer: a.by.pk,
    newCommit: a.newCommit ?? NEXT_COMMIT,
  };
}

function signedInput(
  r: Rotation,
  by: KeyPair,
  message: bigint,
  nonce: bigint = NONCE,
): Signals {
  const sig = signAs(by.pk, by.sk, nonce, message);
  return rotateInput(r, eighth(by.pk), sig.sigR, scalarWord(sig.z));
}

function honestAct(a: Act): { input: Signals; out: Rotated } {
  const r = rotation(a);
  const out = rotate(r);
  return { input: signedInput(r, a.by, out.message), out };
}

const SCHEDULE: Act = { leaf: plain, op: OP_SCHEDULE, by: stored };
const honest = honestAct(SCHEDULE).input;

/**
 * A transition the model refuses by `rule` first; the words are those of a circuit without that rule (and without
 * `also`). `from` is the honest act it departs from, for a fault that swaps or drops a component of the real circuit.
 */
function forgedAct(
  a: Act,
  rule: RotateRule,
  refusedIn: string,
  refusedAt: string,
  also: RotateRule[] = [],
  from: Act = SCHEDULE,
): Case {
  const r = rotation(a);
  expect(() => rotate(r)).toThrow(new Refused(rule));
  const out = rotate(r, new Set([rule, ...also]));
  return {
    input: signedInput(r, a.by, out.message),
    honest: honestAct(from).input,
    publicWords: out.publicWords,
    refusedIn,
    refusedAt,
  };
}

/** A transition the model accepts under a signature made for another message, or by another key. */
function forgedSignature(
  a: Act,
  message: (out: Rotated, r: Rotation) => bigint,
  signedBy?: bigint,
): Case {
  const r = rotation(a);
  const out = rotate(r);
  const forged = message(out, r);
  if (signedBy === undefined) expect(forged).not.toBe(out.message);
  const by = signedBy === undefined ? a.by : { sk: signedBy, pk: a.by.pk };
  return {
    input: signedInput(r, by, forged),
    honest,
    publicWords: out.publicWords,
    refusedIn: "SchnorrVerify",
    refusedAt: AT.signature,
  };
}

function vectorRotation(record: Obj): {
  r: Rotation;
  input: Signals;
  zWord: bigint;
  sigR: Point;
} {
  const noir = obj(record.inputs);
  const extra = obj(record.circom);
  const leaf = KS_FIELDS.map((k) =>
    word(obj(noir.leaf)[k]),
  ) as unknown as KsLeaf;
  const r: Rotation = {
    chainId: word(noir.chain_id),
    slot: word(noir.slot),
    now: word(noir.now),
    op: word(noir.op),
    path: words(noir.path),
    leaf,
    signer: point(noir.signer),
    newCommit: word(noir.new_commit),
  };
  const zWord = fromBits(words(extra.sig_z_bits));
  const sigR = point(extra.sig_r);
  return {
    r,
    input: rotateInput(r, point(extra.signer_eighth), sigR, zWord),
    zWord,
    sigR,
  };
}

/** The verifier's equation with the challenge as the integer the circuit multiplies by, whatever the order of `key`. */
function equationHolds(
  key: Point,
  sigR: Point,
  zWord: bigint,
  m: bigint,
): boolean {
  const challenge = OFFSET + (challengeHash(key, sigR, m) % WORD_LIMIT);
  return samePoint(
    add(mul(mod(OFFSET + zWord, N), G), neg(mul(challenge, key))),
    sigR,
  );
}

const FAULT_VECTORS = faultVectors("keystore_rotate");
const faultVector = (number: string): Obj => {
  const hit = FAULT_VECTORS.find((v) => v.file.startsWith(`${number}-`));
  if (!hit) throw new Error(`no keystore_rotate fault vector ${number}`);
  return hit.record;
};

/** A point of order 8, from the second opinion's forged-signer vector. */
const ORDER_8 = point(obj(faultVector("060").inputs).signer);
const ORDER_4 = mul(2n, ORDER_8);
const ORDER_2 = mul(4n, ORDER_8);

/** A stored key with a small-order part: the signer grinds the nonce until that part drops out of [challenge]key. */
function torsionCase(part: Point, order: bigint): Case {
  const stated = add(stored.pk, part);
  const by: KeyPair = { sk: stored.sk, pk: stated };
  const r = rotation({ leaf: leafOf({ spend: stated }), op: OP_SCHEDULE, by });
  const out = rotate(r);
  for (let nonce = NONCE; nonce < NONCE + 256n; nonce++) {
    const sig = signAs(stated, stored.sk, nonce, out.message);
    if (sig.challenge % order !== 0n) continue;
    const zWord = scalarWord(sig.z);
    expect(equationHolds(stated, sig.sigR, zWord, out.message)).toBe(true);
    return {
      input: rotateInput(r, eighth(stored.pk), sig.sigR, zWord),
      honest,
      publicWords: out.publicWords,
      refusedIn: "SubgroupPoint",
      refusedAt: AT.keyRule,
    };
  }
  throw new Error(`no nonce gives a challenge that is a multiple of ${order}`);
}

const CASES: { [name: string]: () => Case } = {
  "slot-plus-2-20": () =>
    forgedAct(
      { ...SCHEDULE, slot: SLOT + SLOT_LIMIT },
      "slot-range",
      "Bits",
      AT.slot,
    ),
  "now-above-64-bits": () => {
    const early: Act = {
      leaf: scheduledLater,
      op: OP_SET_RECOVERY,
      by: recovery,
      now: 5n,
    };
    return {
      ...forgedAct(
        { ...early, now: TWO_64 + 5n },
        "now-range",
        "Range",
        AT.now,
        [],
        early,
      ),
      deepest: "Bits",
    };
  },
  "op-4": () => forgedAct({ ...SCHEDULE, op: 4n }, "op-range", "Bits", AT.op),
  "op-7": () =>
    forgedAct(
      { leaf: plain, op: 7n, by: recovery },
      "op-range",
      "Bits",
      AT.op,
      [],
      { leaf: plain, op: OP_SET_RECOVERY, by: recovery },
    ),
  "recovery-op-without-recovery-key": () =>
    forgedAct(
      { leaf: leafOf({ recovery: null }), op: OP_SET_RECOVERY, by: stranger },
      "no-recovery-key",
      CIRCUIT.template,
      AT.recoveryKey,
      ["not-authorised"],
    ),
  "stranger-sets-recovery": () =>
    forgedAct(
      { leaf: plain, op: OP_SET_RECOVERY, by: stranger },
      "not-authorised",
      CIRCUIT.template,
      AT.authorised,
    ),
  "spend-key-recovers": () =>
    forgedAct(
      { leaf: plain, op: OP_RECOVER, by: stored },
      "not-authorised",
      CIRCUIT.template,
      AT.authorised,
    ),
  "stranger-schedules": () =>
    forgedAct(
      { leaf: plain, op: OP_SCHEDULE, by: stranger },
      "not-authorised",
      CIRCUIT.template,
      AT.authorised,
    ),
  "stored-key-after-scheduled-key-is-live": () =>
    forgedAct(
      { leaf: scheduledLive, op: OP_SCHEDULE, by: stored },
      "not-authorised",
      CIRCUIT.template,
      AT.authorised,
    ),
  "recovery-key-schedules": () =>
    forgedAct(
      { leaf: plain, op: OP_SCHEDULE, by: recovery },
      "not-authorised",
      CIRCUIT.template,
      AT.authorised,
    ),
  "recovery-key-cancels": () =>
    forgedAct(
      { leaf: scheduledSoon, op: OP_CANCEL, by: recovery },
      "not-authorised",
      CIRCUIT.template,
      AT.authorised,
    ),
  "spend-key-sets-recovery": () =>
    forgedAct(
      { leaf: plain, op: OP_SET_RECOVERY, by: stored },
      "not-authorised",
      CIRCUIT.template,
      AT.authorised,
    ),
  "schedule-zero-commit": () =>
    forgedAct(
      { leaf: plain, op: OP_SCHEDULE, by: stored, newCommit: 0n },
      "zero-new-commit",
      CIRCUIT.template,
      AT.newCommit,
    ),
  "recover-zero-commit": () =>
    forgedAct(
      { leaf: plain, op: OP_RECOVER, by: recovery, newCommit: 0n },
      "zero-new-commit",
      CIRCUIT.template,
      AT.newCommit,
    ),
  "eta-overflow": () => ({
    ...forgedAct(
      { ...SCHEDULE, now: TWO_64 - ROTATION_DELAY },
      "eta-overflow",
      "Range",
      AT.eta,
      [],
      { leaf: scheduledSoon, op: OP_CANCEL, by: stored },
    ),
    deepest: "Bits",
  }),
  "cancel-nothing-scheduled": () =>
    forgedAct(
      { leaf: leafOf({ eta: NOW + 100n }), op: OP_CANCEL, by: stored },
      "nothing-to-cancel",
      CIRCUIT.template,
      AT.unscheduled,
    ),
  "cancel-at-eta": () =>
    forgedAct(
      { leaf: scheduledLive, op: OP_CANCEL, by: scheduled },
      "already-live",
      CIRCUIT.template,
      AT.due,
    ),
  "cancel-after-eta": () =>
    forgedAct(
      {
        leaf: leafOf({ pending: scheduled.pk, eta: NOW - 1n }),
        op: OP_CANCEL,
        by: scheduled,
      },
      "already-live",
      CIRCUIT.template,
      AT.due,
    ),
  "signature-for-another-chain": () =>
    forgedSignature({ leaf: plain, op: OP_SCHEDULE, by: stored }, (out, r) =>
      actionMessage(r.chainId + 1n, r.op, r.slot, out.oldHash, out.newHash),
    ),
  "signature-for-another-slot": () =>
    forgedSignature({ leaf: plain, op: OP_SCHEDULE, by: stored }, (out, r) =>
      actionMessage(r.chainId, r.op, r.slot + 1n, out.oldHash, out.newHash),
    ),
  "signature-for-another-new-key": () =>
    forgedSignature(
      { leaf: plain, op: OP_SCHEDULE, by: stored },
      (_, r) => rotate({ ...r, newCommit: OTHER_COMMIT }).message,
    ),
  "signature-by-another-key": () =>
    forgedSignature(
      { leaf: plain, op: OP_SCHEDULE, by: stored },
      (out) => out.message,
      stranger.sk,
    ),
  "signature-replayed-on-the-next-leaf": () => {
    const { r, input } = vectorRotation(faultVector("059"));
    return {
      input,
      honest,
      publicWords: rotate(r).publicWords,
      refusedIn: "SchnorrVerify",
      refusedAt: AT.signature,
    };
  },
  "signature-for-chain-0": () =>
    forgedSignature({ leaf: plain, op: OP_SCHEDULE, by: stored }, (out, r) =>
      actionMessage(0n, r.op, r.slot, out.oldHash, out.newHash),
    ),
  "signature-for-op-0-used-for-op-1": () =>
    forgedSignature({ leaf: oneKey, op: OP_RECOVER, by: stored }, (out, r) =>
      actionMessage(r.chainId, OP_SCHEDULE, r.slot, out.oldHash, out.newHash),
    ),
  "signature-for-slot-0": () =>
    forgedSignature({ leaf: plain, op: OP_SCHEDULE, by: stored }, (out, r) =>
      actionMessage(r.chainId, r.op, 0n, out.oldHash, out.newHash),
    ),
  "signature-over-no-old-leaf": () =>
    forgedSignature({ leaf: plain, op: OP_SCHEDULE, by: stored }, (out, r) =>
      actionMessage(r.chainId, r.op, r.slot, 0n, out.newHash),
    ),
  "signature-over-no-new-leaf": () =>
    forgedSignature({ leaf: plain, op: OP_SCHEDULE, by: stored }, (out, r) =>
      actionMessage(r.chainId, r.op, r.slot, out.oldHash, 0n),
    ),
  "forged-signature-under-a-key-of-order-8": () => {
    const { r, input } = vectorRotation(faultVector("060"));
    return {
      input,
      honest,
      publicWords: rotate(r).publicWords,
      refusedIn: "SchnorrVerify",
      refusedAt: AT.signature,
    };
  },
  "signer-with-a-part-of-order-2": () => torsionCase(ORDER_2, 2n),
  "signer-with-a-part-of-order-4": () => torsionCase(ORDER_4, 4n),
  "signer-with-a-part-of-order-8": () => torsionCase(ORDER_8, 8n),
};

const base = vectorRotation(vector("keystore_rotate", SEEDS[0], "key"));

describe("the keystore rotate model", () => {
  it("follows the four transitions of the Noir rotate", () => {
    const live = keyCommit(ACCOUNT, scheduled.pk);
    const [, , spend, rec] = plain;
    expect(
      rotate(rotation({ leaf: plain, op: OP_SCHEDULE, by: stored })).next,
    ).toEqual([ACCOUNT, 2n, spend, rec, NEXT_COMMIT, NOW + ROTATION_DELAY]);
    expect(
      rotate(rotation({ leaf: scheduledLive, op: OP_SCHEDULE, by: scheduled }))
        .next,
    ).toEqual([ACCOUNT, 2n, live, rec, NEXT_COMMIT, NOW + ROTATION_DELAY]);
    expect(
      rotate(rotation({ leaf: scheduledSoon, op: OP_RECOVER, by: recovery }))
        .next,
    ).toEqual([ACCOUNT, 2n, spend, rec, NEXT_COMMIT, NOW + ROTATION_DELAY]);
    expect(
      rotate(rotation({ leaf: scheduledLive, op: OP_RECOVER, by: recovery }))
        .next,
    ).toEqual([ACCOUNT, 2n, live, rec, NEXT_COMMIT, NOW + ROTATION_DELAY]);
    expect(
      rotate(rotation({ leaf: scheduledSoon, op: OP_CANCEL, by: stored })).next,
    ).toEqual([ACCOUNT, 2n, spend, rec, 0n, 0n]);
    expect(
      rotate(
        rotation({ leaf: scheduledLive, op: OP_SET_RECOVERY, by: recovery }),
      ).next,
    ).toEqual([ACCOUNT, 2n, spend, NEXT_COMMIT, live, NOW]);
    expect(
      rotate(
        rotation({
          leaf: plain,
          op: OP_SET_RECOVERY,
          by: recovery,
          newCommit: 0n,
        }),
      ).next,
    ).toEqual([ACCOUNT, 2n, spend, 0n, 0n, 0n]);
    expect(
      rotate(
        rotation({
          leaf: leafOf({ version: R - 1n }),
          op: OP_SCHEDULE,
          by: stored,
        }),
      ).next[1],
    ).toBe(0n);
    expect(ROTATION_DELAY).toBe(48n * 3600n);
  });

  it("agrees with the library model on the live spend commitment", () => {
    for (const eta of [0n, 1n, NOW - 1n, NOW, NOW + 1n, TWO_64 - 1n]) {
      for (const pending of [0n, 44n]) {
        const leaf: KsLeaf = [11n, 3n, 22n, 33n, pending, eta];
        for (const now of [0n, NOW, TWO_64 - 1n])
          expect(liveCommit(leaf, now)).toBe(liveSpendCommit(leaf, now));
      }
    }
  });

  it("recomputes every second-opinion vector and verifies its signature under the low-252-bit challenge", () => {
    for (const seed of SEEDS) {
      const record = vector("keystore_rotate", seed, "key");
      const { r, zWord, sigR } = vectorRotation(record);
      const out = rotate(r);
      expect(out.publicWords).toEqual(words(record.public));
      expect(zWord).toBe(scalarWord(word(obj(record.circom).sig_z)));
      expect(verify(r.signer, sigR, zWord, out.message)).toBe(true);
      expect(equationHolds(r.signer, sigR, zWord, out.message)).toBe(true);
      expect(mul(8n, point(obj(record.circom).signer_eighth))).toEqual(
        r.signer,
      );
    }
  });

  it("has small-order points of the orders the forged keys need", () => {
    expect(onCurve(ORDER_8)).toBe(true);
    expect(mul(8n, ORDER_8)).toEqual(IDENTITY);
    expect(ORDER_4).not.toEqual(IDENTITY);
    expect(ORDER_2).toEqual([R - 1n, 0n]);
    expect(mul(N, add(stored.pk, ORDER_2))).toEqual(ORDER_2);
  });
});

describe("KeystoreRotate", () => {
  let real: Tester;

  beforeAll(async () => {
    real = await tester("real", {
      file: CIRCUIT.file,
      template: CIRCUIT.template,
    });
  }, LONG);

  it("publishes the 12 statement words in order as the first wires and nothing else", () => {
    expectWordOrder(real, WORDS);
    const main = fs.readFileSync(
      path.join(CIRCUITS, "main", "keystore_rotate.circom"),
      "utf8",
    );
    expect(main).toBe(
      '// SPDX-License-Identifier: Apache-2.0\npragma circom 2.2.3;\n\ninclude "../keystore_rotate.circom";\n\ncomponent main = KeystoreRotate();\n',
    );
  });

  for (const seed of SEEDS) {
    it(
      `accepts the vector ${seed} and returns its public words`,
      async () => {
        const record = vector("keystore_rotate", seed, "key");
        expect(
          await statement(real, vectorRotation(record).input, CIRCUIT.words),
        ).toEqual(words(record.public));
      },
      LONG,
    );
  }

  const HONEST: [string, Act][] = [
    [
      "schedule by the stored key",
      { leaf: plain, op: OP_SCHEDULE, by: stored },
    ],
    [
      "schedule by the stored key over a schedule that is not live yet",
      { leaf: scheduledSoon, op: OP_SCHEDULE, by: stored },
    ],
    [
      "schedule by the scheduled key from its eta on",
      { leaf: scheduledLive, op: OP_SCHEDULE, by: scheduled },
    ],
    [
      "recover by the recovery key",
      { leaf: plain, op: OP_RECOVER, by: recovery },
    ],
    [
      "recover over a schedule that is not live yet",
      { leaf: scheduledSoon, op: OP_RECOVER, by: recovery },
    ],
    [
      "recover while a scheduled key is live",
      { leaf: scheduledLive, op: OP_RECOVER, by: recovery },
    ],
    [
      "recover by the one key of an account whose recovery key is its spend key",
      { leaf: oneKey, op: OP_RECOVER, by: stored },
    ],
    [
      "cancel by the stored key one second before the eta",
      { leaf: scheduledSoon, op: OP_CANCEL, by: stored },
    ],
    [
      "set recovery by the recovery key",
      { leaf: plain, op: OP_SET_RECOVERY, by: recovery },
    ],
    [
      "set recovery to zero, which removes it",
      { leaf: plain, op: OP_SET_RECOVERY, by: recovery, newCommit: 0n },
    ],
    [
      "set recovery while a scheduled key is live",
      { leaf: scheduledLive, op: OP_SET_RECOVERY, by: recovery },
    ],
    [
      "schedule at now = 0",
      { leaf: plain, op: OP_SCHEDULE, by: stored, now: 0n },
    ],
    [
      "schedule at the last now whose eta fits 64 bits",
      {
        leaf: plain,
        op: OP_SCHEDULE,
        by: stored,
        now: TWO_64 - 1n - ROTATION_DELAY,
      },
    ],
    [
      "cancel at now = 2^64 - 2",
      {
        leaf: leafOf({ pending: scheduled.pk, eta: TWO_64 - 1n }),
        op: OP_CANCEL,
        by: stored,
        now: TWO_64 - 2n,
      },
    ],
    [
      "set recovery at now = 2^64 - 1",
      {
        leaf: scheduledSoon,
        op: OP_SET_RECOVERY,
        by: recovery,
        now: TWO_64 - 1n,
      },
    ],
    [
      "schedule at slot 0",
      { leaf: plain, op: OP_SCHEDULE, by: stored, slot: 0n },
    ],
    [
      "schedule at the last slot",
      { leaf: plain, op: OP_SCHEDULE, by: stored, slot: SLOT_LIMIT - 1n },
    ],
    [
      "schedule from version r - 1, which wraps to 0",
      { leaf: leafOf({ version: R - 1n }), op: OP_SCHEDULE, by: stored },
    ],
    [
      "schedule on chain r - 1",
      { leaf: plain, op: OP_SCHEDULE, by: stored, chainId: R - 1n },
    ],
    [
      "schedule the commitment r - 1",
      { leaf: plain, op: OP_SCHEDULE, by: stored, newCommit: R - 1n },
    ],
    [
      "schedule the commitment 1 on chain 0 under a path of zeros",
      {
        leaf: plain,
        op: OP_SCHEDULE,
        by: stored,
        newCommit: 1n,
        chainId: 0n,
        path: PATH.map(() => 0n),
      },
    ],
    [
      "schedule from a leaf of edge words: account r - 1, version 0, recovery commitment 1",
      {
        leaf: [R - 1n, 0n, keyCommit(R - 1n, stored.pk), 1n, 0n, 0n],
        op: OP_SCHEDULE,
        by: stored,
        path: PATH.map(() => R - 1n),
      },
    ],
    [
      "cancel a schedule whose eta is 2^64 - 1 at now = 0",
      {
        leaf: leafOf({ pending: scheduled.pk, eta: TWO_64 - 1n }),
        op: OP_CANCEL,
        by: stored,
        now: 0n,
      },
    ],
  ];
  for (const [name, act] of HONEST) {
    it(
      `accepts: ${name}`,
      async () => {
        const { input, out } = honestAct(act);
        expect(await statement(real, input, CIRCUIT.words)).toEqual(
          out.publicWords,
        );
      },
      LONG,
    );
  }

  it(
    "returns the same words for the response word z and for z + n",
    async () => {
      const r = rotation({ leaf: plain, op: OP_SCHEDULE, by: stored });
      const out = rotate(r);
      for (let nonce = NONCE; nonce < NONCE + 512n; nonce++) {
        const sig = signAs(stored.pk, stored.sk, nonce, out.message);
        const second = otherWord(sig.z);
        if (second === null) continue;
        expect(second).toBe(scalarWord(sig.z) + N);
        for (const zWord of [scalarWord(sig.z), second]) {
          expect(
            await statement(
              real,
              rotateInput(r, eighth(stored.pk), sig.sigR, zWord),
              CIRCUIT.words,
            ),
          ).toEqual(out.publicWords);
        }
        return;
      }
      throw new Error("no nonce gives a response with two words");
    },
    LONG,
  );

  it(
    "accepts any of the eight points whose eightfold is the signer",
    async () => {
      const { r, zWord, sigR } = base;
      for (const part of [ORDER_2, ORDER_8]) {
        const other = add(eighth(r.signer), part);
        expect(
          await statement(
            real,
            rotateInput(r, other, sigR, zWord),
            CIRCUIT.words,
          ),
        ).toEqual(rotate(r).publicWords);
      }
    },
    LONG,
  );

  it(
    "pins every public word",
    async () => {
      const out = rotate(base.r).publicWords;
      for (const [i, name] of WORDS.entries())
        await forge(real, base.input, { [`main.${name}`]: out[i] + 1n });
      expect(await accepts(real, base.input, { "main.new_root": out[5] })).toBe(
        true,
      );
      for (const i of [0, 1])
        await forge(real, base.input, {
          [`main.sig_r[${i}]`]: base.sigR[i] + 1n,
        });
      await forge(real, base.input, {
        "main.new_commit": base.r.newCommit + 1n,
      });
      for (const i of [0, 1, 2, 3, 4, 5])
        await forge(real, base.input, {
          [`main.leaf[${i}]`]: base.r.leaf[i] + 1n,
        });
      await forge(real, base.input, { "main.path[19]": base.r.path[19] + 1n });
    },
    LONG,
  );

  it(
    "refuses words outside their range",
    async () => {
      const schedule: Act = { leaf: plain, op: OP_SCHEDULE, by: stored };
      for (const slot of [SLOT_LIMIT, 1n << 64n, R - 1n])
        await expectRefusal(
          CIRCUIT,
          real,
          forgedAct({ ...schedule, slot }, "slot-range", "Bits", AT.slot),
        );
      for (const now of [TWO_64, R - 1n]) {
        await expectRefusal(CIRCUIT, real, {
          ...forgedAct({ ...schedule, now }, "now-range", "Range", AT.now, [
            "eta-overflow",
          ]),
          deepest: "Bits",
        });
      }
      for (const op of [4n, 5n, 255n, 256n, R - 1n]) {
        const by = (op & 1n) === 1n ? recovery : stored;
        await expectRefusal(
          CIRCUIT,
          real,
          forgedAct({ ...schedule, op, by }, "op-range", "Bits", AT.op),
        );
      }
      for (const now of [TWO_64 - ROTATION_DELAY, TWO_64 - 1n]) {
        await expectRefusal(CIRCUIT, real, {
          ...forgedAct({ ...schedule, now }, "eta-overflow", "Range", AT.eta),
          deepest: "Bits",
        });
        await expectRefusal(CIRCUIT, real, {
          ...forgedAct(
            { ...schedule, op: OP_RECOVER, by: recovery, now },
            "eta-overflow",
            "Range",
            AT.eta,
          ),
          deepest: "Bits",
        });
      }
      for (const eta of [TWO_64, R - 1n]) {
        const leaf = leafOf({ pending: scheduled.pk, eta });
        await expectRefusal(CIRCUIT, real, {
          ...forgedAct(
            { leaf, op: OP_SET_RECOVERY, by: recovery },
            "eta-range",
            "KsLiveSpendCommit",
            AT.live,
          ),
          deepest: "Bits",
        });
      }
    },
    LONG,
  );

  it(
    "refuses a response word with a bit that is not 0 or 1",
    async () => {
      for (const bit of [2n, R - 1n]) {
        const bits = [...(honest.sig_z_bits as bigint[])];
        bits[7] = bit;
        const input = { ...honest, sig_z_bits: bits };
        await expectRefusal(CIRCUIT, real, {
          input,
          honest,
          publicWords: [],
          refusedIn: "SchnorrVerify",
          deepest: "ScalarBits",
          refusedAt: AT.signature,
        });
      }
    },
    LONG,
  );

  it(
    "refuses six bad signer points, each with its own commitment in the leaf",
    async () => {
      const bad: [Point, Point, string?][] = [
        [[1n, 1n], IDENTITY],
        [IDENTITY, IDENTITY, "NotIdentity"],
        [ORDER_2, ORDER_2],
        [ORDER_4, eighth(ORDER_4)],
        [ORDER_8, eighth(ORDER_8)],
        [add(G, ORDER_2), eighth(G)],
      ];
      expect(onCurve(bad[0][0])).toBe(false);
      for (const [key, witness, deepest] of bad) {
        const r = rotation({
          leaf: leafOf({ spend: key }),
          op: OP_SCHEDULE,
          by: { sk: stored.sk, pk: key },
        });
        const sig = signAs(key, stored.sk, NONCE, rotate(r).message);
        const input = rotateInput(r, witness, sig.sigR, scalarWord(sig.z));
        await expectRefusal(CIRCUIT, real, {
          input,
          honest,
          publicWords: [],
          refusedIn: "SubgroupPoint",
          deepest,
          refusedAt: AT.keyRule,
        });
        await forge(real, honest, {
          "main.signer[0]": key[0],
          "main.signer[1]": key[1],
        });
      }
      const offCurve = { ...honest, signer_eighth: [1n, 1n] };
      await expectRefusal(CIRCUIT, real, {
        input: offCurve,
        honest,
        publicWords: [],
        refusedIn: "SubgroupPoint",
        deepest: "OnCurve",
        refusedAt: AT.keyRule,
      });
      await forge(real, honest, {
        "main.signer_eighth[0]": 1n,
        "main.signer_eighth[1]": 1n,
      });
    },
    LONG,
  );

  for (const { file, record } of FAULT_VECTORS) {
    it(
      `fault vector ${file}: ${String(record.expect)}`,
      async () => {
        const { r, input, zWord, sigR } = vectorRotation(record);
        const out = rotate(r);
        expect(out.publicWords).toEqual(words(record.public));
        if (record.expect === "accepted") {
          expect(await statement(real, input, CIRCUIT.words)).toEqual(
            words(record.public),
          );
          return;
        }
        const byKeyRule = String(record.circom_rule).includes("subgroup");
        expect(equationHolds(r.signer, sigR, zWord, out.message)).toBe(
          byKeyRule,
        );
        const refusedIn = byKeyRule ? "SubgroupPoint" : "SchnorrVerify";
        await expectRefusal(CIRCUIT, real, {
          input,
          honest,
          publicWords: [],
          refusedIn,
          refusedAt: byKeyRule ? AT.keyRule : AT.signature,
        });
      },
      LONG,
    );
  }

  it("proves another old root for a wrong sibling", () => {
    const right = rotate(base.r).publicWords;
    const wrong = words(faultVector("058").public);
    expect(wrong[4]).not.toBe(right[4]);
    expect(wrong[5]).not.toBe(right[5]);
    expect(wrong.filter((_, i) => i !== 4 && i !== 5)).toEqual(
      right.filter((_, i) => i !== 4 && i !== 5),
    );
    expect(right[4]).toBe(
      sparseRoot(leafHash(base.r.leaf), base.r.slot, base.r.path),
    );
  });
});

describe("constraint budget at O2: keystore_rotate", () => {
  for (const b of budgets.templates) {
    it(
      `${b.template} is ${b.nonlinear} + ${b.linear}, under the ceiling ${b.ceiling}, and that system accepts the first vector`,
      async () => {
        const t = await tester("count", {
          file: CIRCUIT.file,
          template: b.template,
          opt: 2,
        });
        expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
        expect(b.nonlinear + b.linear).toBeLessThanOrEqual(b.ceiling);
        expect(b.public_words).toBe(CIRCUIT.words);
        expect(await statement(t, base.input, CIRCUIT.words)).toEqual(
          rotate(base.r).publicWords,
        );
      },
      LONG,
    );
  }
});

describe("planted faults: keystore_rotate", () => {
  const faults = loadFaults("keystore_rotate");
  let real: Tester;

  beforeAll(async () => {
    real = await tester("real", {
      file: CIRCUIT.file,
      template: CIRCUIT.template,
    });
  }, LONG);

  it(
    "lets a planted fault through for its own cases only",
    async () => {
      const fault = (id: string) => faults.filter((f) => f.id === id)[0];
      const strangers: [string, string][] = [
        ["cancel-before-eta", "cancel-nothing-scheduled"],
        ["cancel-needs-a-schedule", "cancel-at-eta"],
        ["new-commit-nonzero", "stranger-schedules"],
        ["signer-authorised", "schedule-zero-commit"],
        ["signature-equation", "signer-with-a-part-of-order-2"],
        ["signer-in-subgroup", "signature-for-another-chain"],
        ["op-range", "slot-plus-2-20"],
        ["now-range", "eta-overflow"],
      ];
      for (const [id, name] of strangers) {
        await expect(
          checkCase(CIRCUIT, real, fault(id), CASES[name]()),
          `${id} accepts ${name}`,
        ).rejects.toThrow(/Assert Failed/);
      }
    },
    LONG,
  );

  it("uses every forged case and knows every case it names", () => {
    const used = faults.flatMap((f) => [
      ...(f.cases ?? []),
      ...(f.refuses ?? []),
    ]);
    expect(Object.keys(CASES).filter((name) => !used.includes(name))).toEqual(
      [],
    );
    expect(used.filter((name) => !(name in CASES))).toEqual([]);
  });

  for (const fault of faults) {
    for (const name of fault.cases ?? []) {
      it(
        `${fault.id}: ${name}`,
        () =>
          (fault.rewrite ? checkRewrite : checkCase)(
            CIRCUIT,
            real,
            fault,
            CASES[name](),
          ),
        LONG,
      );
    }
    for (const name of fault.refuses ?? []) {
      it(
        `${fault.id} still refuses: ${name}`,
        () => checkStillRefused(CIRCUIT, fault, CASES[name]()),
        LONG,
      );
    }
    if (fault.forged !== undefined)
      it(fault.id, () => checkWires(CIRCUIT, fault, honest), LONG);
  }
});
