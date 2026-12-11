import { describe, expect, it } from "vitest";
import { keccak256, toUtf8Bytes } from "ethers";
import { POOL_EVENTS, POOL_PASSIVE_EVENTS } from "@hisoka/wallets/state";
import {
  DARK_POOL_INTERFACE,
  EVENT_TOPICS,
  type DarkPoolEvent,
} from "../abi.js";

/** The frozen event table: signature, topic0, indexed arguments after topic0, data words. */
const FROZEN: Record<
  DarkPoolEvent,
  { sig: string; topic0: string; indexed: number; words: number }
> = {
  GenesisSeeded: {
    sig: "GenesisSeeded(uint256,bytes32)",
    topic0:
      "0x707c829c9689eb6b774ddf7479ad4c494581c7b5b36237f80738895c016166d9",
    indexed: 1,
    words: 1,
  },
  ComplianceKeyRotated: {
    sig: "ComplianceKeyRotated(uint256,uint256,uint256,uint256)",
    topic0:
      "0xa9279e08847efe2bd488e211363a7bc5fd413e506b6a325134cec43f64946007",
    indexed: 0,
    words: 4,
  },
  SenderRecord: {
    sig: "SenderRecord(uint256,uint256)",
    topic0:
      "0x4e3feedeea34cfce34676138c8fd24537fbf6d2dbf4a8cc089aa556513a0a01d",
    indexed: 0,
    words: 2,
  },
  NullifierSpent: {
    sig: "NullifierSpent(bytes32)",
    topic0:
      "0x2d8b76eb247945151bd870d531c84c5420f53e3cb9c0ab3b350f46bb09362096",
    indexed: 1,
    words: 0,
  },
  NewNote: {
    sig: "NewNote(uint256,bytes32,uint256,bytes32[5])",
    topic0:
      "0xd84b08a4be26a82291e87d497b29af6fdfd40b83505e990925ad8fb78ee6760b",
    indexed: 2,
    words: 6,
  },
  NewPrivateMemo: {
    sig: "NewPrivateMemo(uint256,bytes32,uint256,uint256,uint256,bytes32[7])",
    topic0:
      "0x7a202c1f6029a8f736ab7bb5da53a4930c10ccb35effa9881ece389ad9bd2544",
    indexed: 3,
    words: 9,
  },
  NoteCompleted: {
    sig: "NoteCompleted(uint256,bytes32)",
    topic0:
      "0xb3f5724238d4d6ed6eb4e5f577e4c0f7c9b4768f25ecd3c6d6d71832be669803",
    indexed: 2,
    words: 0,
  },
  ModuleSettled: {
    sig: "ModuleSettled(address,uint256,uint256)",
    topic0:
      "0x7947628c9927bb6a3255c925a7345a5b521f6caabbf137ad92cc9f126ace0ab5",
    indexed: 1,
    words: 2,
  },
  CheckpointSaved: {
    sig: "CheckpointSaved(bytes32,uint256)",
    topic0:
      "0x777fd405c816e73ab056db9927580ec91c5dcf3f8b18ff4b12af25af19ede631",
    indexed: 1,
    words: 1,
  },
  Deposited: {
    sig: "Deposited(address,address,uint256)",
    topic0:
      "0x8752a472e571a816aea92eec8dae9baf628e840f4929fbcc2d155e6233ff68a7",
    indexed: 2,
    words: 1,
  },
  Withdrawal: {
    sig: "Withdrawal(bytes32,address,address)",
    topic0:
      "0x5d5a620a50bf9a970a972a9a4b82f1247b0a2902b92f8bfedfc88b284b043d55",
    indexed: 2,
    words: 1,
  },
};

/** The pool's entrypoint selectors, read from the compiled DarkPool ABI. */
const ENTRYPOINTS = {
  deposit: "0x171050c0",
  withdraw: "0xda64ceb3",
  withdrawFee: "0x7d43ba77",
  privateTransfer: "0x36285197",
  join: "0x64cfe7c5",
  split: "0x3ec53052",
} as const;

describe("event fragments", () => {
  it.each(Object.keys(FROZEN) as DarkPoolEvent[])(
    "%s matches the frozen layout",
    (name: DarkPoolEvent) => {
      const frozen = FROZEN[name];
      const event = DARK_POOL_INTERFACE.getEvent(name);
      expect(event).not.toBeNull();
      expect(event!.format("sighash")).toBe(frozen.sig);
      expect(keccak256(toUtf8Bytes(frozen.sig))).toBe(frozen.topic0);
      expect(event!.topicHash).toBe(frozen.topic0);
      expect(EVENT_TOPICS[name]).toBe(frozen.topic0);
      expect(event!.inputs.filter((i) => i.indexed)).toHaveLength(
        frozen.indexed,
      );
      const words = event!.inputs
        .filter((i) => !i.indexed)
        .reduce(
          (n, i) =>
            n +
            (i.arrayLength !== null && i.arrayLength > 0 ? i.arrayLength : 1),
          0,
        );
      expect(words).toBe(frozen.words);
    },
  );

  it("pins exactly the events the runtime decodes", () => {
    expect(Object.keys(EVENT_TOPICS).sort()).toEqual(
      Object.keys(FROZEN).sort(),
    );
  });

  it("declares every event as the wallets history reader does", () => {
    for (const name of Object.keys(FROZEN) as DarkPoolEvent[]) {
      const wallets =
        POOL_EVENTS.getEvent(name) ?? POOL_PASSIVE_EVENTS.getEvent(name);
      expect(wallets, name).not.toBeNull();
      expect(wallets!.format("full"), name).toBe(
        DARK_POOL_INTERFACE.getEvent(name)!.format("full"),
      );
    }
  });
});

describe("entrypoint fragments", () => {
  it.each(Object.entries(ENTRYPOINTS))(
    "%s has the pool's selector",
    (name: string, selector: string) => {
      expect(DARK_POOL_INTERFACE.getFunction(name)!.selector).toBe(selector);
    },
  );
});
