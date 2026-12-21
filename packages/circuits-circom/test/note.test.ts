// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/note.json";
import {
  accepts,
  forge,
  mod,
  PKG,
  plantedFaults,
  R,
  type Tester,
  tester,
} from "./harness";

type Hex = string;
type Owner = {
  label: string;
  is_account: Hex;
  ak: Hex[];
  ak_eighth: Hex[];
  handle: Hex;
  nk_x: Hex;
  owner_tag: Hex;
  owner: Hex;
};
type Vectors = {
  notes: {
    label: string;
    note: Hex[];
    nk_x: Hex;
    core: Hex;
    leaf: Hex;
    head: Hex[];
  }[];
  handles: { account_id: Hex; blind: Hex; out: Hex }[];
  account_owners: { handle: Hex; nk_x: Hex; owner_tag: Hex; out: Hex }[];
  key_owner: Owner;
  key_owner_tag_max: Owner;
  account_owner: Owner;
  same_words: { key: Owner; account: Owner };
  bad_points: { label: string; ak: Hex[]; eighths: Hex[][] }[];
  psis: { cek: Hex; psi: Hex }[];
  nullifiers: { shared_x: Hex; psi: Hex; index: Hex; out: Hex }[];
};

const V: Vectors = JSON.parse(
  fs.readFileSync(path.join(PKG, "test", "vectors", "note.json"), "utf8"),
);
const b = (h: Hex): bigint => BigInt(h);
const bs = (hs: Hex[]): bigint[] => hs.map(b);
const file = "lib/note";

function addressInput(o: Owner): { [signal: string]: bigint | bigint[] } {
  return {
    is_account: b(o.is_account),
    ak: bs(o.ak),
    ak_eighth: bs(o.ak_eighth),
    handle: b(o.handle),
    nk_x: b(o.nk_x),
    owner_tag: b(o.owner_tag),
  };
}

function hashInput(o: Owner): { [signal: string]: bigint } {
  return {
    is_account: b(o.is_account),
    ak_x: b(o.ak[0]),
    handle: b(o.handle),
    nk_x: b(o.nk_x),
    owner_tag: b(o.owner_tag),
  };
}

describe("constraint budgets at O2", () => {
  for (const { template, nonlinear, linear } of budgets.templates) {
    it(`${template} costs ${nonlinear} + ${linear}`, async () => {
      const t = await tester("budget", { file, template, opt: 2 });
      expect(await t.getConstraintCount()).toBe(nonlinear + linear);
    });
  }
});

describe("note hashes against the second opinion's model", () => {
  let core: Tester;
  let leaf: Tester;
  let head: Tester;
  let handle: Tester;
  let accountOwner: Tester;
  let psi: Tester;
  let nullifier: Tester;

  beforeAll(async () => {
    core = await tester("note_core", { file, template: "NoteCore" });
    leaf = await tester("note_leaf", { file, template: "NoteLeaf" });
    head = await tester("note_head", { file, template: "NoteHead" });
    handle = await tester("handle", { file, template: "Handle" });
    accountOwner = await tester("account_owner", {
      file,
      template: "AccountOwner",
    });
    psi = await tester("psi", { file, template: "Psi" });
    nullifier = await tester("nullifier", { file, template: "Nullifier" });
  }, 300_000);

  for (const n of V.notes) {
    it(`core, leaf and head: ${n.label}`, async () => {
      const note = bs(n.note);
      await core.expectPass({ note }, { core: b(n.core) });
      await leaf.expectPass(
        { core: b(n.core), asset_id: note[1], value: note[4] },
        { leaf: b(n.leaf) },
      );
      await head.expectPass({ note, nk_x: b(n.nk_x) }, { head: bs(n.head) });
    });
  }

  it("covers the edge values of value, parents and asset", () => {
    const words = V.notes.map((n) => bs(n.note));
    expect(words.some((w) => w[4] === 0n)).toBe(true);
    expect(words.some((w) => w[4] === (1n << 128n) - 1n)).toBe(true);
    expect(words.some((w) => w[7] === 1n << 64n)).toBe(true);
    expect(words.some((w) => w[1] === (1n << 232n) - 1n)).toBe(true);
  });

  it("packs the head as asset + type 2^232 + version 2^240 and value + parents 2^128", async () => {
    const note = bs(V.notes[1].note);
    const want = [
      mod(note[1] + (note[2] << 232n) + (note[0] << 240n)),
      mod(note[4] + (note[7] << 128n)),
      note[3],
      note[5],
      b(V.notes[1].nk_x),
    ];
    expect(want).toEqual(bs(V.notes[1].head));
    await head.expectPass({ note, nk_x: want[4] }, { head: want });
  });

  it("handle and account owner", async () => {
    for (const h of V.handles)
      await handle.expectPass(
        { account_id: b(h.account_id), blind: b(h.blind) },
        { out: b(h.out) },
      );
    for (const o of V.account_owners) {
      await accountOwner.expectPass(
        { handle: b(o.handle), nk_x: b(o.nk_x), owner_tag: b(o.owner_tag) },
        { out: b(o.out) },
      );
    }
  });

  it("psi and nullifier", async () => {
    for (const p of V.psis)
      await psi.expectPass({ cek: b(p.cek) }, { psi: b(p.psi) });
    for (const n of V.nullifiers) {
      await nullifier.expectPass(
        { shared_x: b(n.shared_x), psi: b(n.psi), index: b(n.index) },
        { out: b(n.out) },
      );
    }
  });

  it("refuses a forged output of every hash template", async () => {
    const n = V.notes[5];
    const note = bs(n.note);
    await forge(core, { note }, { "main.core": b(n.core) + 1n });
    await forge(
      leaf,
      { core: b(n.core), asset_id: note[1], value: note[4] },
      { "main.leaf": b(n.leaf) + 1n },
    );
    await forge(
      head,
      { note, nk_x: b(n.nk_x) },
      { "main.head[0]": b(n.head[0]) + 1n },
    );
    const h = V.handles[2];
    await forge(
      handle,
      { account_id: b(h.account_id), blind: b(h.blind) },
      { "main.out": b(h.out) + 1n },
    );
    const o = V.account_owners[2];
    await forge(
      accountOwner,
      { handle: b(o.handle), nk_x: b(o.nk_x), owner_tag: b(o.owner_tag) },
      { "main.out": b(o.out) + 1n },
    );
    const p = V.psis[3];
    await forge(psi, { cek: b(p.cek) }, { "main.psi": b(p.psi) + 1n });
    const f = V.nullifiers[0];
    await forge(
      nullifier,
      { shared_x: b(f.shared_x), psi: b(f.psi), index: b(f.index) },
      { "main.out": b(f.out) + 1n },
    );
  });
});

describe("address owners", () => {
  let hash: Tester;
  let owner: Tester;

  beforeAll(async () => {
    hash = await tester("address_owner_hash", {
      file,
      template: "AddressOwnerHash",
    });
    owner = await tester("address_owner", { file, template: "AddressOwner" });
  }, 300_000);

  for (const o of [
    V.key_owner,
    V.key_owner_tag_max,
    V.account_owner,
    V.same_words.key,
    V.same_words.account,
  ]) {
    it(o.label, async () => {
      await hash.expectPass(hashInput(o), { owner: b(o.owner) });
      await owner.expectPass(addressInput(o), { owner: b(o.owner) });
    });
  }

  it("accepts an account owner whose ak is [0, 0] and whose eighth is the identity", async () => {
    const o = V.account_owner;
    expect(bs(o.ak)).toEqual([0n, 0n]);
    expect(bs(o.ak_eighth)).toEqual([1n, 0n]);
    await owner.expectPass(addressInput(o), { owner: b(o.owner) });
  });

  it("gives the two kinds different owners on the same words", async () => {
    const { key, account } = V.same_words;
    expect(key.owner).not.toBe(account.owner);
    expect([b(key.nk_x), b(key.owner_tag), b(key.ak[0])]).toEqual([
      b(account.nk_x),
      b(account.owner_tag),
      b(account.handle),
    ]);
    const shared = {
      ak_x: b(key.ak[0]),
      handle: b(key.ak[0]),
      nk_x: b(key.nk_x),
      owner_tag: b(key.owner_tag),
    };
    await hash.expectPass(
      { is_account: 0n, ...shared },
      { owner: b(key.owner) },
    );
    await hash.expectPass(
      { is_account: 1n, ...shared },
      { owner: b(account.owner) },
    );
    await owner.expectPass(
      { ...addressInput(key), handle: b(key.ak[0]) },
      { owner: b(key.owner) },
    );
    await owner.expectPass(
      { ...addressInput(key), is_account: 1n, handle: b(key.ak[0]) },
      { owner: b(account.owner) },
    );
  });

  it("refuses is_account 2 and r - 1", async () => {
    for (const o of [V.key_owner, V.account_owner]) {
      for (const flag of [2n, R - 1n])
        await owner.expectFail({ ...addressInput(o), is_account: flag });
    }
    await forge(owner, addressInput(V.key_owner), { "main.is_account": 2n });
  });

  it("refuses a zero owner tag for both kinds", async () => {
    for (const o of [V.key_owner, V.account_owner]) {
      await hash.expectFail({ ...hashInput(o), owner_tag: 0n });
      await owner.expectFail({ ...addressInput(o), owner_tag: 0n });
    }
  });

  for (const p of V.bad_points) {
    it(`key owner: refuses ak ${p.label} with every eighth offered`, async () => {
      for (const eighth of p.eighths) {
        await owner.expectFail({
          ...addressInput(V.key_owner),
          ak: bs(p.ak),
          ak_eighth: bs(eighth),
        });
      }
    });

    it(`account owner: ak ${p.label} is free, its eighth must lie on the curve`, async () => {
      const input = { ...addressInput(V.account_owner), ak: bs(p.ak) };
      for (const eighth of p.eighths)
        await owner.expectPass(
          { ...input, ak_eighth: bs(eighth) },
          { owner: b(V.account_owner.owner) },
        );
      await owner.expectFail({ ...input, ak_eighth: [0n, 0n] });
    });
  }

  it("refuses the opposite sign and any other eighth of a good key", async () => {
    const o = V.key_owner;
    const ak = bs(o.ak);
    const eighth = bs(o.ak_eighth);
    await owner.expectFail({ ...addressInput(o), ak: [ak[0], mod(-ak[1])] });
    await owner.expectFail({
      ...addressInput(o),
      ak_eighth: [eighth[0], mod(-eighth[1])],
    });
    await owner.expectPass(
      {
        ...addressInput(o),
        ak: [ak[0], mod(-ak[1])],
        ak_eighth: [eighth[0], mod(-eighth[1])],
      },
      { owner: b(o.owner) },
    );
  });

  it("refuses a forged owner and forged bound words, and leaves the unused word of each kind free", async () => {
    const key = addressInput(V.key_owner);
    const account = addressInput(V.account_owner);
    await forge(owner, key, { "main.owner": b(V.key_owner.owner) + 1n });
    await forge(owner, key, { "main.ak[1]": mod(-b(V.key_owner.ak[1])) });
    await forge(owner, key, { "main.ak[0]": b(V.key_owner.ak[0]) + 1n });
    await forge(owner, key, { "main.nk_x": b(V.key_owner.nk_x) + 1n });
    await forge(owner, account, {
      "main.handle": b(V.account_owner.handle) + 1n,
    });
    await forge(owner, account, { "main.nk_x": b(V.account_owner.nk_x) + 1n });
    expect(await accepts(owner, key, { "main.handle": 5n })).toBe(true);
    expect(
      await accepts(owner, account, { "main.ak[0]": 5n, "main.ak[1]": 6n }),
    ).toBe(true);
  });
});

plantedFaults("note");
plantedFaults("note_trace");
