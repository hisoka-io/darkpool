import { describe, it, expect, beforeAll, vi, afterEach } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import { Point } from "@zk-kit/baby-jubjub";
import { DarkAccount } from "../keys/DarkAccount";
import { KeyRepository } from "../state/KeyRepository";
import { InMemoryEphemeralCounterStore } from "../state/EphemeralCounterStore";
import { NoteProcessor } from "../sync/NoteProcessor";
import { UnprocessedEvent } from "../sync/types";
import { deriveCek, wrapCek } from "../crypto/kem";
import { demEncrypt } from "../crypto/dem";
import { computePsi } from "../note/nullifier";
import { leaf, NOTE_VERSION } from "../note/note";
import {
  canonicalIncomingAddress,
  isEvenY,
  publicKey,
  pubkeyOwner,
} from "../note/keys";

// A memo note counts for a wallet only when its discovery tag, its cek_wrap and its owner all resolve to ONE
// incoming address index of that wallet. A note mixing two of the wallet's own indices must not count: the
// key that opens it is not the key that spends it, so it would show a balance no witness can move.

const MNEMONIC = "test test test test test test test test test test test junk";
const COMPLIANCE_PK: Point<bigint> = [
  0x085ed469c9a9f102b6d4f6f909b8ceaf6ca49b39759ac2e0feb7e0aada8b7111n,
  0x245e25ab2bd42f0280a5ade750828dd6868f5225ae798d6b51c676f519c8f4e8n,
];
const ASSET = new Fr(0x1234n);
const VALUE = 40n;
const ZERO = new Fr(0n);
const hex = (f: Fr) => "0x" + f.toBigInt().toString(16).padStart(64, "0");

interface Address {
  index: number;
  key: Fr;
  pub: Point<bigint>;
}

async function memoEvent(
  tagOf: Point<bigint>,
  wrapTo: Point<bigint>,
  ownerOf: Point<bigint>,
  ephSeed: bigint,
): Promise<UnprocessedEvent> {
  // The event carries eph_pub.x only and the reader recovers the even-y point, so the memo ephemeral is even-y.
  let seed = ephSeed;
  while (!isEvenY(publicKey(new Fr(seed)))) seed++;
  const eph = new Fr(seed);
  const cek = deriveCek(eph, COMPLIANCE_PK);
  const owner = await pubkeyOwner(ownerOf);
  const commitment = await leaf({
    noteVersion: NOTE_VERSION,
    assetId: ASSET,
    noteType: ZERO,
    conditionsHash: ZERO,
    value: VALUE,
    owner,
    psi: await computePsi(cek),
    parents: ZERO,
  });
  const ct = await demEncrypt(cek, [
    NOTE_VERSION,
    ASSET,
    ZERO,
    ZERO,
    new Fr(VALUE),
    owner,
    ZERO,
  ]);
  return {
    type: "NEW_MEMO",
    blockNumber: 1,
    txHash: "0x00",
    args: {
      leafIndex: 7n,
      commitment: hex(commitment),
      ephemeralX: publicKey(eph)[0],
      packedCiphertext: ct.map(hex),
      tag: tagOf[0],
      cekWrap: (await wrapCek(cek, eph, wrapTo)).toBigInt(),
    },
  } as UnprocessedEvent;
}

describe("Janus check: tag, cek_wrap and owner must resolve to one address index", () => {
  let account: DarkAccount;
  let a: Address;
  let b: Address;
  let selfSpendPub: Point<bigint>;

  async function processorFor(): Promise<NoteProcessor> {
    const repo = new KeyRepository(
      account,
      new InMemoryEphemeralCounterStore(),
    );
    await repo.ensureIncomingLookahead(20);
    return new NoteProcessor(repo, COMPLIANCE_PK);
  }

  beforeAll(async () => {
    account = await DarkAccount.fromMnemonic(MNEMONIC);
    const view = await account.getViewKey();
    const first = await canonicalIncomingAddress(view, 0n);
    const second = await canonicalIncomingAddress(view, first.index + 1n);
    a = {
      index: Number(first.index),
      key: await account.getIncomingKey(first.index),
      pub: first.pub,
    };
    b = {
      index: Number(second.index),
      key: await account.getIncomingKey(second.index),
      pub: second.pub,
    };
    selfSpendPub = await account.getSelfSpendPub();
    expect(a.index).toBeLessThan(b.index);
    expect(b.index).toBeLessThan(20);
  });

  it("counts a note whose three bindings agree, under that index's key", async () => {
    for (const addr of [a, b]) {
      const note = await (
        await processorFor()
      ).process(await memoEvent(addr.pub, addr.pub, addr.pub, 11n));
      expect(note, `index ${addr.index}`).not.toBeNull();
      expect(note!.derivationIndex).toBe(addr.index);
      const scalar = await new KeyRepository(
        account,
        new InMemoryEphemeralCounterStore(),
      ).spendScalarFor(note!);
      expect(scalar.equals(addr.key)).toBe(true);
      expect(note!.note.value).toBe(VALUE);
    }
  });

  afterEach(() => vi.restoreAllMocks());

  it("drops a note tagged and wrapped to one index but owned by the wallet's other index", async () => {
    // The note opens cleanly (its leaf matches), so the drop is the owner binding, not a decrypt failure.
    const warn = vi.spyOn(console, "warn");
    expect(
      await (
        await processorFor()
      ).process(await memoEvent(a.pub, a.pub, b.pub, 12n)),
    ).toBeNull();
    expect(
      await (
        await processorFor()
      ).process(await memoEvent(b.pub, b.pub, a.pub, 13n)),
    ).toBeNull();
    expect(warn).not.toHaveBeenCalled();
  });

  it("drops a note whose cek_wrap goes to an index other than its tag", async () => {
    expect(
      await (
        await processorFor()
      ).process(await memoEvent(a.pub, b.pub, b.pub, 14n)),
    ).toBeNull();
    expect(
      await (
        await processorFor()
      ).process(await memoEvent(a.pub, b.pub, a.pub, 15n)),
    ).toBeNull();
  });

  it("drops a memo owned by the wallet's self-spend key instead of the incoming key", async () => {
    const warn = vi.spyOn(console, "warn");
    expect(
      await (
        await processorFor()
      ).process(await memoEvent(a.pub, a.pub, selfSpendPub, 16n)),
    ).toBeNull();
    expect(warn).not.toHaveBeenCalled();
  });
});
