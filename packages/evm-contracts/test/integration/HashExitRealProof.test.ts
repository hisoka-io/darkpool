import { expect } from "chai";
import { ethers } from "hardhat";
import { AbiCoder, ZeroHash, keccak256, toBeHex } from "ethers";
import {
  deriveGroupViewing,
  type GroupDoor,
  type GroupDoorKey,
  type GroupDoorSignature,
  groupAddressSalt,
  groupDoorRoot,
  groupRecoveryWords,
  InMemoryRecoveryKeyUses,
  SeedRoot,
  SpendingKey,
  type AddressIndex,
} from "@hisoka/wallets/keys";
import {
  accountOwner,
  addressHandle,
  authorityWord,
  ecdhX,
  fixedBase,
  GRUMPKIN_ORDER,
  keyOwner,
  noteLeaf,
  NOTE_TYPE_SINGLE,
  NOTE_VERSION,
  type Note,
} from "@hisoka/wallets/note";
import { groupDoorOf, groupSpendKey } from "@hisoka/wallets/frost";
import {
  groupCreation,
  readGroupPosts,
  restoreGroups,
} from "@hisoka/wallets/state";
import { runLocalGroupCreation } from "@hisoka/wallets/unsafe-sim";
import { proveKeystoreRegister } from "@hisoka/prover";
import {
  accountId,
  leafHash,
  registrationLeaf,
} from "@hisoka/wallets/keystore";
import { RealProofPool } from "../helpers/realProofPool";
import {
  spendNullifier,
  type Owned,
  type Spender,
} from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";
import { poolGuards } from "../helpers/poolGuards";
import type {
  DarkPoolHashExitHarness,
  GroupBoard,
  HashExitLib,
  Poseidon2,
} from "../../typechain-types";

// The test-only hash exit (contracts/test/hash-exit) on a pool with the generated verifiers: notes minted by real
// deposit proofs, whose owners carry a recovery word the wallet derives (SpendingKey.recoveryKey), leave by the hash
// door with a WOTS+ signature the wallet makes (SpendingKey.signRecovery); a real withdraw proof of a note that left
// is refused, and the reverse. Every expected refusal is checked as a simulated call, so the suite runs on hardhat
// and on anvil alike. Each case deploys its own pool: the proof builders' tree mirror follows one chain history.

const C_SECRET = 0x4a5e417n;
const SK_ROOT = 0x5eed4a5e417n;
const VALUE = 10n ** 18n;
const PAIRING_PRECOMPILE = "0x0000000000000000000000000000000000000008";
// The harness's default Grumpkin canary point x (DarkPoolHashExitHarness.CANARY_X).
const CANARY_X =
  13903906268057218735437516819473073097403025106818911175966298069762925047388n;
// DarkPool's tree namespace (erc7201:hisoka.darkpool.tree): nextLeafIndex at +2, rootStamps at +4.
const TREE_LOCATION =
  0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200n;
const STAMP_KNOWN = 1n;
const STAMP_TIME_SHIFT = 2n;

const hex32 = (v: bigint): string => toBeHex(v, 32);
const GROUP_PHRASES = [
  "test test test test test test test test test test test junk",
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "legal winner thank year wave sausage worth useful legal winner thank yellow",
];

interface ExitArgs {
  o: {
    core: [bigint, bigint, bigint, bigint, bigint, bigint, bigint];
    assetId: bigint;
    value: bigint;
    leafIndex: bigint;
  };
  siblings: bigint[];
  k: {
    isAccount: boolean;
    first: bigint;
    authorityX: bigint;
    authorityY: bigint;
    nkX: bigint;
    payoutWord: bigint;
    rk: bigint;
  };
  n: { w: bigint; cMintY: bigint; sharedX: bigint };
  a: {
    seed: string;
    key: number;
    feeBps: number;
    keyPath: [string, string];
    sig: string[];
  };
}

/** One wallet address on this pool: its spend identity and where its recovery word came from. */
interface WalletAddress {
  readonly spender: Spender;
  readonly at: AddressIndex;
  readonly rk: bigint;
}

describe("Hash exit (test-only) with real proofs", function () {
  this.timeout(900_000);

  async function fixture() {
    const [admin, pauser, upgrader, council, payout, thief, recipient] =
      await ethers.getSigners();
    const lib = (await (
      await ethers.getContractFactory("HashExitLib")
    ).deploy()) as unknown as HashExitLib;
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser: council,
      complianceSecret: C_SECRET,
      implementation: {
        name: "DarkPoolHashExitHarness",
        constructorArgs: [upgrader.address, PAIRING_PRECOMPILE, CANARY_X],
        libraries: { HashExitLib: await lib.getAddress() },
      },
    });
    const pool = (await ethers.getContractAt(
      "DarkPoolHashExitHarness",
      rp.addresses.pool,
    )) as unknown as DarkPoolHashExitHarness;
    const wallet = await SpendingKey.derive(SK_ROOT, 0n);
    return {
      rp,
      pool,
      lib,
      wallet,
      uses: new InMemoryRecoveryKeyUses(),
      upgrader,
      council,
      payout,
      thief,
      recipient,
    };
  }

  type Fixture = Awaited<ReturnType<typeof fixture>>;

  /** Address `d` of the wallet on this pool: a key address, or an account address, carrying the wallet's R_d. */
  async function walletAddress(
    f: Fixture,
    d: bigint,
    account: boolean,
  ): Promise<WalletAddress> {
    const at: AddressIndex = { chainId: f.rp.chainId, d, account: null };
    const recovery = await f.wallet.recoveryKey(f.rp.addresses.pool, at);
    // Full-width scalars: the exit's scalar multiplication costs one doubling per bit from the top set bit down.
    const scalar = (role: string) =>
      BigInt(
        keccak256(
          AbiCoder.defaultAbiCoder().encode(["string", "uint256"], [role, d]),
        ),
      ) % GRUMPKIN_ORDER;
    const ask = scalar("ask");
    const nk = scalar("nk_d");
    const ak = await fixedBase(ask);
    const nkPub = await fixedBase(nk);
    if (!account) {
      return {
        at,
        rk: recovery.rk,
        spender: {
          ask,
          ak,
          nk,
          nkPub,
          ownerTag: recovery.word,
          owner: await keyOwner(ak, nkPub.x, recovery.word),
        },
      };
    }
    const slot = 7n + d;
    const accSecret = 0xacc5n + d;
    const blind = 0xb11dn + d;
    const id = await accountId(slot, accSecret);
    const ownerTag = await authorityWord(ak, recovery.word);
    return {
      at,
      rk: recovery.rk,
      spender: {
        ask,
        ak,
        nk,
        nkPub,
        ownerTag,
        owner: await accountOwner(
          await addressHandle(id, blind),
          nkPub.x,
          ownerTag,
        ),
        account: { slot, accSecret, accountId: id, blind },
      },
    };
  }

  /** The lean path the pool's tree gives `index` now, without the empty levels above the tree's height. */
  function leanPath(f: Fixture, index: bigint): bigint[] {
    const path = f.rp.mirror.path(index);
    while (path.length > 0 && path[path.length - 1] === 0n) path.pop();
    return path;
  }

  /** The exit of `o` to `payout`, signed by one-time key `key` of its address with a `feeBps` submitter fee, on the
   *  pool's own path to it unless `siblings` is given. */
  async function exitArgs(
    f: Fixture,
    o: Owned,
    addr: WalletAddress,
    payout: string,
    key = 0,
    feeBps = 0,
    siblings?: bigint[],
  ): Promise<ExitArgs> {
    const s = addr.spender;
    const note = o.note;
    const digest = BigInt(await f.pool.payoutDigest(payout, key, feeBps));
    const sig = await f.wallet.signRecovery(
      f.rp.addresses.pool,
      addr.at,
      key,
      digest,
      f.uses,
    );
    return {
      o: {
        core: [
          note.noteVersion,
          note.noteType,
          note.conditionsHash,
          note.owner,
          note.psi,
          note.parents,
          note.cMintX,
        ],
        assetId: note.assetId,
        value: note.value,
        leafIndex: o.index,
      },
      siblings: siblings ?? leanPath(f, o.index),
      k:
        s.account === undefined
          ? {
              isAccount: false,
              first: s.ak.x,
              authorityX: 0n,
              authorityY: 0n,
              nkX: s.nkPub.x,
              payoutWord: 0n,
              rk: addr.rk,
            }
          : {
              isAccount: true,
              first: await addressHandle(s.account.accountId, s.account.blind),
              authorityX: s.ak.x,
              authorityY: s.ak.y,
              nkX: s.nkPub.x,
              payoutWord: 0n,
              rk: addr.rk,
            },
      n: { w: s.nk, cMintY: f.rp.c.y, sharedX: await ecdhX(s.nk, f.rp.c) },
      a: {
        seed: hex32(sig.pubSeed),
        key: sig.key,
        feeBps,
        keyPath: [hex32(sig.keyPath[0]), hex32(sig.keyPath[1])],
        sig: sig.words.map(hex32),
      },
    };
  }

  function send(f: Fixture, e: ExitArgs, payout: string, from = f.thief) {
    return f.pool
      .connect(from)
      .hashExit(e.o, e.siblings, e.k, e.n, e.a, payout);
  }

  function simulate(f: Fixture, e: ExitArgs, payout: string, from = f.thief) {
    return f.pool
      .connect(from)
      .hashExit.staticCall(e.o, e.siblings, e.k, e.n, e.a, payout);
  }

  async function open(f: Fixture): Promise<void> {
    await (await f.pool.connect(f.council).openByCouncil()).wait();
  }

  /** Governance ends the main-door hold the opening raised, then the chain moves past the closure episode it opened:
   *  the opening stands, and the pool takes notes and pays proof-verified exits again. */
  async function releaseHold(f: Fixture): Promise<void> {
    const guards = poolGuards(f.pool);
    await (await guards.connect(f.upgrader).releaseMainDoor()).wait();
    const [heldUntil] = await guards.exitState();
    await ethers.provider.send("evm_setNextBlockTimestamp", [
      Number(heldUntil),
    ]);
    await ethers.provider.send("evm_mine", []);
  }

  /** A fresh withdraw proof of `o` to the recipient, simulated: proofs carry their time, so each is proven when used. */
  async function simulateWithdraw(f: Fixture, o: Owned) {
    const { proof } = await f.rp.withdrawProof({
      input: o,
      value: VALUE,
      recipient: f.recipient.address,
    });
    return f.rp.pool.withdraw.staticCall(
      proof.proof,
      proof.publicInputs,
      OPEN_CONTEXT,
      ZeroHash,
    );
  }

  it("a circuit-made note leaves by the hash door, and its withdraw proof is then refused", async function () {
    const f = await fixture();
    const addr = await walletAddress(f, 0n, false);
    const o = await f.rp.landDeposit("deposit", addr.spender, VALUE);
    await simulateWithdraw(f, o);
    await open(f);
    const e = await exitArgs(f, o, addr, f.payout.address);
    const nf = await spendNullifier(o, f.rp.c);
    expect(await simulate(f, e, f.payout.address)).to.equal(nf);
    const receipt = await (await send(f, e, f.payout.address)).wait();
    console.log(
      `      hash exit, key address, first exit, tree depth ${e.siblings.length}: ${receipt?.gasUsed} gas`,
    );
    expect(await f.pool.isNullifierSpent(hex32(nf))).to.equal(true);
    expect(await f.rp.token.balanceOf(f.payout.address)).to.equal(VALUE);
    await releaseHold(f);
    await expect(simulateWithdraw(f, o)).to.be.revertedWithCustomError(
      f.rp.pool,
      "NullifierAlreadySpent",
    );
    expect(await f.rp.token.balanceOf(f.recipient.address)).to.equal(0n);
  });

  it("a note a withdraw proof spent can no longer leave by the hash door", async function () {
    const f = await fixture();
    const addr = await walletAddress(f, 1n, false);
    const o = await f.rp.landDeposit("deposit", addr.spender, VALUE);
    const { proof } = await f.rp.withdrawProof({
      input: o,
      value: VALUE,
      recipient: f.recipient.address,
    });
    await f.rp.land(
      "withdraw",
      f.rp.pool.withdraw(
        proof.proof,
        proof.publicInputs,
        OPEN_CONTEXT,
        ZeroHash,
      ),
    );
    expect(await f.rp.token.balanceOf(f.recipient.address)).to.equal(VALUE);
    await open(f);
    const e = await exitArgs(f, o, addr, f.payout.address);
    await expect(
      simulate(f, e, f.payout.address),
    ).to.be.revertedWithCustomError(f.rp.pool, "NullifierAlreadySpent");
    expect(await f.rp.token.balanceOf(f.payout.address)).to.equal(0n);
  });

  it("a front-runner who copies the exit can only pay the owner's payout", async function () {
    const f = await fixture();
    const addr = await walletAddress(f, 2n, false);
    const o = await f.rp.landDeposit("deposit", addr.spender, VALUE);
    await open(f);
    const e = await exitArgs(f, o, addr, f.payout.address);
    await expect(simulate(f, e, f.thief.address)).to.be.revertedWithCustomError(
      f.lib,
      "OwnerMismatch",
    );
    await expect(
      simulate(f, { ...e, a: { ...e.a, feeBps: 500 } }, f.payout.address),
    ).to.be.revertedWithCustomError(f.lib, "OwnerMismatch");
    await (await send(f, e, f.payout.address, f.thief)).wait();
    expect(await f.rp.token.balanceOf(f.payout.address)).to.equal(VALUE);
    expect(await f.rp.token.balanceOf(f.thief.address)).to.equal(0n);
  });

  it("a keystore-account note leaves with no keystore read", async function () {
    const f = await fixture();
    const addr = await walletAddress(f, 3n, true);
    const o = await f.rp.landDeposit("deposit", addr.spender, VALUE);
    await open(f);
    const e = await exitArgs(f, o, addr, f.payout.address);
    const receipt = await (await send(f, e, f.payout.address)).wait();
    console.log(
      `      hash exit, keystore-account address, first exit, tree depth ${e.siblings.length}: ${receipt?.gasUsed} gas`,
    );
    expect(
      await f.pool.isNullifierSpent(hex32(await spendNullifier(o, f.rp.c))),
    ).to.equal(true);
    expect(await f.rp.token.balanceOf(f.payout.address)).to.equal(VALUE);
  });

  it("a registered keystore account's note that left by the hash door is refused by its withdraw proof", async function () {
    const f = await fixture();
    const addr = await walletAddress(f, 5n, true);
    const s = addr.spender;
    if (s.account === undefined)
      throw new Error("account address 5 has no keystore account");
    const { slot, accSecret } = s.account;
    const accountLeaf = await registrationLeaf({
      slot,
      accSecret,
      spendKey: s.ak,
    });
    const reg = await proveKeystoreRegister({
      slot,
      path: f.rp.ksTree.path(slot),
      accSecret,
      spendKey: s.ak,
    });
    await (await f.rp.keystore.register(reg.proof, reg.publicInputs)).wait();
    await f.rp.ksTree.set(slot, await leafHash(accountLeaf));
    f.rp.accountLeaf = accountLeaf;
    const o = await f.rp.landDeposit("deposit", s, VALUE);
    const withdraw = () => simulateWithdraw(f, o);
    await withdraw();
    await open(f);
    const e = await exitArgs(f, o, addr, f.payout.address);
    expect(await simulate(f, e, f.payout.address)).to.equal(
      await spendNullifier(o, f.rp.c),
    );
    await (await send(f, e, f.payout.address)).wait();
    expect(await f.rp.token.balanceOf(f.payout.address)).to.equal(VALUE);
    await releaseHold(f);
    await expect(withdraw()).to.be.revertedWithCustomError(
      f.rp.pool,
      "NullifierAlreadySpent",
    );
    expect(await f.rp.token.balanceOf(f.recipient.address)).to.equal(0n);
  });

  /** A 2-of-3 group's address 0 on this pool: its door from the members' seeds, its recovery word from the wallet's
   *  group derivation, and a key-owner spender whose AK the circuit checks as it checks a quorum's `AK_d`. */
  async function groupAddressOf(f: Fixture) {
    const seeds = await Promise.all(
      GROUP_PHRASES.map((p) => SeedRoot.fromMnemonic(p)),
    );
    const doors = await Promise.all(
      seeds.map((s) =>
        s.groupDoorKey(0n, f.rp.chainId, f.rp.addresses.pool, null),
      ),
    );
    const door: GroupDoor = {
      pool: f.rp.addresses.pool,
      threshold: 2,
      doorKeys: doors.map((d) => d.doorKey),
    };
    const viewing = await deriveGroupViewing(
      0x6a7e5ecn,
      await fixedBase(0x9a0bn),
    );
    const at: AddressIndex = { chainId: f.rp.chainId, d: 0n, account: null };
    const word = await groupRecoveryWords(viewing, door).recoveryWord(at);
    // Full-width scalars, as walletAddress takes them, so the receipt is comparable with a key address's.
    const scalar = (role: string) =>
      BigInt(keccak256(AbiCoder.defaultAbiCoder().encode(["string"], [role]))) %
      GRUMPKIN_ORDER;
    const ask = scalar("group ask");
    const nk = scalar("group nk_d");
    const ak = await fixedBase(ask);
    const nkPub = await fixedBase(nk);
    const spender: Spender = {
      ask,
      ak,
      nk,
      nkPub,
      ownerTag: word,
      owner: await keyOwner(ak, nkPub.x, word),
    };
    return {
      doors,
      door,
      spender,
      closed: await groupAddressSalt(viewing.dk, at),
    };
  }

  function doorSigner(sig: GroupDoorSignature) {
    return {
      member: sig.member,
      seed: hex32(sig.pubSeed),
      keyPath: [hex32(sig.keyPath[0]), hex32(sig.keyPath[1])] as [
        string,
        string,
      ],
      sig: sig.words.map(hex32),
    };
  }

  /** The group exit of `o` to `payout`, signed by `signers` with door key 0. */
  async function groupExitArgs(
    f: Fixture,
    o: Owned,
    g: Awaited<ReturnType<typeof groupAddressOf>>,
    signers: GroupDoorKey[],
    payout: string,
  ) {
    const note = o.note;
    const sigs = [];
    for (const d of signers)
      sigs.push(doorSigner(await d.sign(g.door, payout, 0, 0, f.uses)));
    return {
      o: {
        core: [
          note.noteVersion,
          note.noteType,
          note.conditionsHash,
          note.owner,
          note.psi,
          note.parents,
          note.cMintX,
        ] as ExitArgs["o"]["core"],
        assetId: note.assetId,
        value: note.value,
        leafIndex: o.index,
      },
      siblings: leanPath(f, o.index),
      k: {
        isAccount: false,
        first: g.spender.ak.x,
        authorityX: 0n,
        authorityY: 0n,
        nkX: g.spender.nkPub.x,
        payoutWord: 0n,
        rk: 0n,
      },
      n: {
        w: g.spender.nk,
        cMintY: f.rp.c.y,
        sharedX: await ecdhX(g.spender.nk, f.rp.c),
      },
      g: {
        threshold: g.door.threshold,
        doorKeys: [...g.door.doorKeys],
        rkG: 0n,
        closed: g.closed,
        key: 0,
        feeBps: 0,
        signers: sigs,
      },
    };
  }

  it("a group note minted by a deposit proof leaves under two members' door signatures, and its withdraw proof is then refused", async function () {
    const f = await fixture();
    const g = await groupAddressOf(f);
    const o = await f.rp.landDeposit("deposit", g.spender, VALUE);
    await simulateWithdraw(f, o);
    await open(f);
    const payout = f.payout.address;
    const one = await groupExitArgs(f, o, g, [g.doors[1]], payout);
    await expect(
      f.pool
        .connect(f.thief)
        .hashExitGroup.staticCall(
          one.o,
          one.siblings,
          one.k,
          one.n,
          one.g,
          payout,
        ),
    ).to.be.revertedWithCustomError(f.lib, "QuorumShort");
    const e = await groupExitArgs(f, o, g, [g.doors[0], g.doors[2]], payout);
    const nf = await spendNullifier(o, f.rp.c);
    const exit = f.pool.connect(f.thief);
    expect(
      await exit.hashExitGroup.staticCall(
        e.o,
        e.siblings,
        e.k,
        e.n,
        e.g,
        payout,
      ),
    ).to.equal(nf);
    const receipt = await (
      await exit.hashExitGroup(e.o, e.siblings, e.k, e.n, e.g, payout)
    ).wait();
    console.log(
      `      hash exit, 2 of 3 group address, first exit, tree depth ${e.siblings.length}: ${receipt?.gasUsed} gas`,
    );
    expect(await f.pool.isNullifierSpent(hex32(nf))).to.equal(true);
    expect(await f.rp.token.balanceOf(payout)).to.equal(VALUE);
    expect((await f.pool.payoutBinding(groupDoorRoot(g.door))).payout).to.equal(
      payout,
    );
    await releaseHold(f);
    await expect(simulateWithdraw(f, o)).to.be.revertedWithCustomError(
      f.rp.pool,
      "NullifierAlreadySpent",
    );
    expect(await f.rp.token.balanceOf(f.recipient.address)).to.equal(0n);
  });

  it("a group note a withdraw proof spent can no longer leave by the group door", async function () {
    const f = await fixture();
    const g = await groupAddressOf(f);
    const o = await f.rp.landDeposit("deposit", g.spender, VALUE);
    const { proof } = await f.rp.withdrawProof({
      input: o,
      value: VALUE,
      recipient: f.recipient.address,
    });
    await f.rp.land(
      "withdraw",
      f.rp.pool.withdraw(
        proof.proof,
        proof.publicInputs,
        OPEN_CONTEXT,
        ZeroHash,
      ),
    );
    await open(f);
    const payout = f.payout.address;
    const e = await groupExitArgs(f, o, g, [g.doors[0], g.doors[1]], payout);
    await expect(
      f.pool.hashExitGroup.staticCall(e.o, e.siblings, e.k, e.n, e.g, payout),
    ).to.be.revertedWithCustomError(f.rp.pool, "NullifierAlreadySpent");
    expect(await f.rp.token.balanceOf(payout)).to.equal(0n);
  });

  it("a group posted on the board and restored from seed plus chain leaves by the door its restored post names", async function () {
    const f = await fixture();
    const board = (await (
      await ethers.getContractFactory("GroupBoard")
    ).deploy()) as unknown as GroupBoard;
    const at = {
      chainId: f.rp.chainId,
      board: BigInt(await board.getAddress()),
    };
    const seeds = await Promise.all(
      GROUP_PHRASES.map((p) => SeedRoot.fromMnemonic(p)),
    );
    const doorOf = (s: SeedRoot) =>
      s.groupDoorKey(0n, f.rp.chainId, f.rp.addresses.pool, null);
    const created = await runLocalGroupCreation({
      copyKeys: await Promise.all(seeds.map((s) => s.groupCopyKey(0n, null))),
      doorKeys: await Promise.all(seeds.map(doorOf)),
      threshold: 2,
      signers: [1n, 3n],
      at,
      context: 0x6703n,
    });
    const posting = await (
      await board.post(groupCreation(created.post))
    ).wait();
    if (posting === null) throw new Error("board post: no receipt");
    const posts = await readGroupPosts(ethers.provider, {
      chainId: at.chainId,
      board: await board.getAddress(),
      fromBlock: 0,
      toBlock: posting.blockNumber,
      maxBlockSpan: 1000,
    });
    const restored = await restoreGroups(seeds[1], posts, at);
    expect(restored.refused).to.deep.equal([]);
    expect(restored.groups).to.have.length(1);
    const { membership, copyIndex } = restored.groups[0];
    const door = groupDoorOf(membership.post);
    const addr: AddressIndex = { chainId: f.rp.chainId, d: 0n, account: null };
    const key = await groupSpendKey(membership.viewing, door, addr);
    const spender: Spender = {
      ak: key.authority,
      nk: key.nk,
      nkPub: await fixedBase(key.nk),
      ownerTag: key.ownerTag,
      owner: key.owner,
    };
    const o = await f.rp.landDeposit("deposit", spender, VALUE);
    await open(f);
    const doors = await Promise.all(
      seeds.map((s) =>
        s.groupDoorKey(copyIndex, f.rp.chainId, door.pool, null),
      ),
    );
    const g = {
      doors,
      door,
      spender,
      closed: await groupAddressSalt(membership.viewing.dk, addr),
    };
    const payout = f.payout.address;
    const e = await groupExitArgs(f, o, g, [doors[0], doors[2]], payout);
    const nf = await spendNullifier(o, f.rp.c);
    await (
      await f.pool
        .connect(f.thief)
        .hashExitGroup(e.o, e.siblings, e.k, e.n, e.g, payout)
    ).wait();
    expect(await f.pool.isNullifierSpent(hex32(nf))).to.equal(true);
    expect(await f.rp.token.balanceOf(payout)).to.equal(VALUE);
    expect((await f.pool.payoutBinding(groupDoorRoot(door))).payout).to.equal(
      payout,
    );
  });

  it("a note minted after the opening is refused", async function () {
    const f = await fixture();
    const addr = await walletAddress(f, 4n, false);
    await open(f);
    await releaseHold(f);
    const o = await f.rp.landDeposit("deposit", addr.spender, VALUE);
    await (await f.rp.pool.checkpoint()).wait();
    const e = await exitArgs(f, o, addr, f.payout.address);
    await expect(
      simulate(f, e, f.payout.address),
    ).to.be.revertedWithCustomError(f.lib, "LeafAfterCutoff");
  });

  /** A synthetic note of a wallet address on a full path of `depth` siblings, its root stamped into the pool's tree
   *  storage and the leaf count raised past it, its value sent to the pool. Measures the receipt of its first exit
   *  and of a later note of the same address. */
  async function deepReceipts(depth: number): Promise<[bigint, bigint]> {
    const f = await fixture();
    const poseidon = (await (
      await ethers.getContractFactory("Poseidon2")
    ).deploy()) as unknown as Poseidon2;
    // One address for both depths, so the receipts differ by the path alone (the scalar fixes the exit's
    // multiplication cost).
    const addr = await walletAddress(f, 30n, false);
    const index = (1n << BigInt(depth)) - 0x5a5an;
    const notes: Owned[] = [];
    const paths: bigint[][] = [];
    const coder = AbiCoder.defaultAbiCoder();
    const block = await ethers.provider.getBlock("latest");
    if (block === null) throw new Error("no latest block on the test chain");
    const now = BigInt(block.timestamp);
    for (const [i, leafIndex] of [index, index - 1n].entries()) {
      const note: Note = {
        noteVersion: NOTE_VERSION,
        assetId: f.rp.asset,
        noteType: NOTE_TYPE_SINGLE,
        conditionsHash: 0n,
        value: VALUE,
        owner: addr.spender.owner,
        psi: 0x9510n + BigInt(i),
        parents: 0n,
        cMintX: f.rp.c.x,
      };
      let node = await noteLeaf(note);
      const path: bigint[] = [];
      for (let level = 0; level < depth; level++) {
        const sibling =
          BigInt(
            keccak256(coder.encode(["uint256", "uint256"], [note.psi, level])),
          ) >> 8n;
        path.push(sibling);
        node =
          ((leafIndex >> BigInt(level)) & 1n) === 1n
            ? await poseidon.hash_3(sibling, node, level)
            : await poseidon.hash_3(node, sibling, level);
      }
      await ethers.provider.send("hardhat_setStorageAt", [
        f.rp.addresses.pool,
        keccak256(
          coder.encode(["uint256", "uint256"], [node, TREE_LOCATION + 4n]),
        ),
        hex32((now << STAMP_TIME_SHIFT) | STAMP_KNOWN),
      ]);
      notes.push({ note, index: leafIndex, owner: addr.spender });
      paths.push(path);
    }
    await ethers.provider.send("hardhat_setStorageAt", [
      f.rp.addresses.pool,
      hex32(TREE_LOCATION + 2n),
      hex32(index + 1n),
    ]);
    await (await f.rp.token.mint(f.rp.addresses.pool, 2n * VALUE)).wait();
    await open(f);
    const first = await exitArgs(
      f,
      notes[0],
      addr,
      f.payout.address,
      0,
      0,
      paths[0],
    );
    const r1 = await (await send(f, first, f.payout.address)).wait();
    const later = await exitArgs(
      f,
      notes[1],
      addr,
      f.payout.address,
      0,
      0,
      paths[1],
    );
    later.n = { w: 0n, cMintY: 0n, sharedX: 0n };
    later.a = {
      seed: ZeroHash,
      key: 0,
      feeBps: 0,
      keyPath: [ZeroHash, ZeroHash],
      sig: [],
    };
    const r2 = await (await send(f, later, ethers.ZeroAddress)).wait();
    expect(await f.rp.token.balanceOf(f.payout.address)).to.equal(2n * VALUE);
    if (r1 === null || r2 === null)
      throw new Error(`depth ${depth}: an exit has no receipt`);
    return [r1.gasUsed, r2.gasUsed];
  }

  it("measures exit receipts at tree depth 20 and 32", async function () {
    for (const depth of [20, 32]) {
      const [first, later] = await deepReceipts(depth);
      console.log(
        `      hash exit receipt, depth ${depth}: first exit of an address ${first} gas, later note ${later} gas`,
      );
    }
  });
});
