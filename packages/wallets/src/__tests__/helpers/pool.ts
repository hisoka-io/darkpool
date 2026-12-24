// A pool run in memory by the wallet's own minting code: every action publishes exactly the rows the circuits
// publish (outputs in statement order, sender record, nullifiers) and the keystore writes the events Keystore.sol
// emits. Each wallet keeps its live state as it acts, which a restore from the seed must reproduce.
import { getAddress } from "ethers";
import { type AffinePoint, fixedBase, FR_MODULUS } from "../../note/grumpkin";
import { noteLeaf, packParents } from "../../note/note";
import { type KeystoreLeaf, leafHash, nextLeaf } from "../../keystore/leaf";
import { KeystoreTree } from "../../keystore/tree";
import { EMPTY_ROOT, KeystoreOp } from "../../keystore/constants";
import {
  addressGenerationKey,
  type AddressGenerationKey,
  type FullViewingKey,
  incomingViewingKey,
  type IssuedAddress,
  registerKeystoreAccount,
  type SpendingKey,
  writeSenderRecord,
} from "../../keys";
import { settleSide } from "../../tx/settle";
import {
  adaptorPostingOutput,
  depositOutput,
  holderOf,
  type MintedPartial,
  payeePostingOutput,
  type MintedOutput,
  type MintedPayment,
  mintPaymentOutput,
  mintSelfOutput,
  type NoteHolder,
  type OwnedNote,
  ownedNullifier,
  paymentOutputOf,
  selfOutputOf,
} from "../../tx/outputs";
import {
  ComplianceKeyRing,
  FIRST_NOTE_INDEX,
  DepositLane,
  InMemoryDepositCounters,
  KEYSTORE_OP_REGISTER,
  type KeystoreLeafWritten,
  type NoteOrigin,
  type OutputRow,
  type PoolActionRow,
  type PoolCircuit,
  type PoolHistory,
} from "../../state";

export const KEYSTORE = getAddress(
  "0x00000000000000000000000000000000000000a5",
);

/** The pool deployment every test address and restore is derived for (recovery keys are per deployment). */
export const TEST_POOL = getAddress(
  "0x00000000000000000000000000000000000000b1",
);

export interface LiveNote extends OwnedNote {
  readonly origin: NoteOrigin;
  readonly mintedIn: number;
  spentIn: number | null;
  readonly memo: readonly [bigint, bigint] | null;
}

export interface LiveSent {
  readonly action: number;
  readonly leafIndex: bigint;
  readonly payeeViewX: bigint;
  readonly payee: IssuedAddress;
  readonly value: bigint;
  readonly memo: readonly [bigint, bigint];
}

export interface LiveKeystoreAccount {
  readonly n: bigint;
  readonly slot: bigint;
  leaf: KeystoreLeaf;
}

export class LiveWallet {
  readonly fvk: FullViewingKey;
  readonly notes = new Map<bigint, LiveNote>();
  readonly sent: LiveSent[] = [];
  readonly issued = new Map<string, IssuedAddress>();
  readonly keystoreAccounts: LiveKeystoreAccount[] = [];
  readonly counters = new InMemoryDepositCounters();
  readonly postingCounters = new InMemoryDepositCounters();
  highestLane: bigint | null = null;
  highestPostingLane: bigint | null = null;

  readonly #spending: SpendingKey | null;

  private constructor(
    spending: SpendingKey | null,
    fvk: FullViewingKey,
    readonly gen: AddressGenerationKey,
  ) {
    this.#spending = spending;
    this.fvk = fvk;
  }

  static async of(spending: SpendingKey): Promise<LiveWallet> {
    return new LiveWallet(
      spending,
      spending.fullViewingKey,
      addressGenerationKey(await incomingViewingKey(spending.fullViewingKey)),
    );
  }

  /** A wallet that holds only viewing secrets, as a group does: it mints and spends through the same derivations,
   *  and registers no keystore account. */
  static async viewing(fvk: FullViewingKey): Promise<LiveWallet> {
    return new LiveWallet(
      null,
      fvk,
      addressGenerationKey(await incomingViewingKey(fvk)),
    );
  }

  get spending(): SpendingKey {
    if (this.#spending === null)
      throw new Error("a viewing wallet holds no spending key");
    return this.#spending;
  }

  lane(lane: bigint): DepositLane {
    return DepositLane.open(this.counters, lane, this.highestLane);
  }

  postingLane(lane: bigint): DepositLane {
    return DepositLane.openPosting(
      this.postingCounters,
      lane,
      this.highestPostingLane,
    );
  }

  highestRegistration(): bigint | null {
    return this.keystoreAccounts.reduce<bigint | null>(
      (high, a) => (high === null || a.n > high ? a.n : high),
      null,
    );
  }

  unspent(): LiveNote[] {
    return [...this.notes.values()].filter((n) => n.spentIn === null);
  }

  noteAt(leafIndex: bigint): LiveNote {
    const n = this.notes.get(leafIndex);
    if (n === undefined) throw new Error(`no live note at leaf ${leafIndex}`);
    return n;
  }
}

export class SimulatedPool {
  readonly actions: PoolActionRow[] = [];
  readonly keystoreEvents: KeystoreLeafWritten[] = [];
  readonly #secrets: bigint[] = [];
  readonly #keys: { version: bigint; key: AffinePoint }[] = [];
  #nextLeaf = FIRST_NOTE_INDEX;

  private constructor(
    readonly chainId: bigint,
    private readonly tree: KeystoreTree,
    readonly pool: string,
  ) {}

  static async create(
    chainId: bigint,
    complianceSecret: bigint,
    address: string = TEST_POOL,
  ): Promise<SimulatedPool> {
    const pool = new SimulatedPool(
      chainId,
      await KeystoreTree.create(),
      getAddress(address),
    );
    await pool.rotateCompliance(complianceSecret);
    return pool;
  }

  async rotateCompliance(secret: bigint): Promise<void> {
    this.#secrets.push(secret);
    this.#keys.push({
      version: BigInt(this.#keys.length + 1),
      key: await fixedBase(secret),
    });
  }

  get compliance(): AffinePoint {
    return this.#keys[this.#keys.length - 1].key;
  }

  ring(): ComplianceKeyRing {
    return ComplianceKeyRing.from(this.#keys);
  }

  history(): PoolHistory {
    return {
      chainId: this.chainId,
      pool: this.pool,
      complianceKeys: this.#keys.map((k) => ({
        version: k.version,
        key: { ...k.key },
      })),
      actions: this.actions.map((a) => ({ ...a })),
      keystore: {
        address: KEYSTORE,
        root: this.keystoreEvents.at(-1)?.newRoot ?? EMPTY_ROOT,
        events: [...this.keystoreEvents],
      },
    };
  }

  #self(o: MintedOutput, position: bigint): OutputRow {
    return {
      kind: "self",
      position,
      leafIndex: this.#nextLeaf++,
      leaf: o.leaf,
      ephX: o.ephX,
      ciphertext: o.ciphertext,
    };
  }

  #payment(o: MintedPayment, position: bigint): OutputRow {
    return {
      kind: "payment",
      position,
      leafIndex: this.#nextLeaf++,
      leaf: o.leaf,
      tag: o.tag,
      ephX: o.ephX,
      cekWrap: o.cekWrap,
      ciphertext: o.ciphertext,
    };
  }

  #land(
    circuit: PoolCircuit,
    nullifiers: bigint[],
    outputs: OutputRow[],
    record: [bigint, bigint],
  ): number {
    this.actions.push({ circuit, nullifiers, outputs, record });
    return this.actions.length - 1;
  }

  #keep(
    w: LiveWallet,
    row: OutputRow,
    o: MintedOutput,
    d: bigint,
    nkX: bigint,
    holder: NoteHolder,
    origin: NoteOrigin,
    action: number,
    memo: readonly [bigint, bigint] | null = null,
  ): LiveNote {
    const note: LiveNote = {
      note: o.note,
      leaf: o.leaf,
      leafIndex: row.leafIndex,
      d,
      nkX,
      holder,
      origin,
      mintedIn: action,
      spentIn: null,
      memo,
    };
    w.notes.set(row.leafIndex, note);
    return note;
  }

  #issued(w: LiveWallet, issued: IssuedAddress): void {
    w.issued.set(`${issued.d}:${issued.account?.accountId ?? "key"}`, issued);
  }

  async #spend(w: LiveWallet, input: LiveNote): Promise<bigint> {
    if (input.spentIn !== null)
      throw new Error(`leaf ${input.leafIndex} is spent`);
    return ownedNullifier(
      w.fvk,
      this,
      input,
      this.ring().byX(input.note.cMintX),
    );
  }

  async deposit(
    w: LiveWallet,
    to: IssuedAddress,
    lane: bigint,
    value: bigint,
    assetId: bigint,
  ): Promise<LiveNote> {
    const reservation = await w.lane(lane).reserve();
    const { output, holder } = await depositOutput(
      w.fvk,
      reservation.lane,
      reservation.counter,
      to,
      this.compliance,
      { assetId, value },
    );
    const row = this.#self(output, 0n);
    const record = await writeSenderRecord(
      w.fvk,
      { kind: "deposit", leaf: output.leaf },
      null,
    );
    const action = this.#land("deposit", [], [row], record);
    await w.lane(lane).landed(reservation);
    if (w.highestLane === null || lane > w.highestLane) w.highestLane = lane;
    this.#issued(w, to);
    return this.#keep(
      w,
      row,
      output,
      to.d,
      to.address.nkX,
      holder,
      "deposit",
      action,
    );
  }

  /** A deposit reserved and never landed: its counter is burned. */
  async failedDeposit(w: LiveWallet, lane: bigint): Promise<bigint> {
    return (await w.lane(lane).reserve()).counter;
  }

  async transfer(
    w: LiveWallet,
    input: LiveNote,
    payee: { wallet: LiveWallet | null; to: IssuedAddress },
    value: bigint,
    memo: [bigint, bigint],
  ): Promise<{ payment: bigint; change: LiveNote }> {
    const nf = await this.#spend(w, input);
    const C = this.compliance;
    const assetId = input.note.assetId;
    const paid = await paymentOutputOf(
      w.fvk,
      nf,
      0n,
      payee.to.address,
      C,
      { assetId, value },
      memo,
    );
    const changed = await selfOutputOf(
      w.fvk,
      nf,
      1n,
      input,
      C,
      packParents(input.leafIndex, 0n),
      {
        assetId,
        value: input.note.value - value,
      },
    );
    const paymentRow = this.#payment(paid, 0n);
    const changeRow = this.#self(changed.output, 1n);
    const record = await writeSenderRecord(
      w.fvk,
      { kind: "spend", firstNullifier: nf, firstOutputLeaf: paid.leaf },
      { leaf: paid.leaf, payeeViewX: payee.to.address.viewX },
    );
    const action = this.#land(
      "transfer",
      [nf],
      [paymentRow, changeRow],
      record,
    );
    input.spentIn = action;
    w.sent.push({
      action,
      leafIndex: paymentRow.leafIndex,
      payeeViewX: payee.to.address.viewX,
      payee: payee.to,
      value,
      memo,
    });
    if (payee.wallet !== null) {
      this.#issued(payee.wallet, payee.to);
      this.#keep(
        payee.wallet,
        paymentRow,
        paid,
        payee.to.d,
        payee.to.address.nkX,
        holderOf(payee.to),
        "received",
        action,
        memo,
      );
    }
    const change = this.#keep(
      w,
      changeRow,
      changed.output,
      input.d,
      input.nkX,
      changed.holder,
      "change",
      action,
    );
    return { payment: paymentRow.leafIndex, change };
  }

  /** A transfer whose payment and change take the given ephemerals and whose sender record is written under
   *  `recordKey`, as a spend built outside the wallet's output rules does (the counter ephemerals of a quorum's spend
   *  on a real pool). The spender's live state tracks nothing: no rule derives these outputs back. */
  async transferWithEphemerals(
    w: LiveWallet,
    input: LiveNote,
    to: IssuedAddress,
    value: bigint,
    ephemerals: [bigint, bigint],
    recordKey: FullViewingKey,
  ): Promise<{ payment: bigint; change: bigint; action: number }> {
    const nf = await this.#spend(w, input);
    const C = this.compliance;
    const assetId = input.note.assetId;
    const paid = await mintPaymentOutput(
      ephemerals[0],
      C,
      to.address,
      { assetId, value },
      [0n, 0n],
    );
    const changed = await mintSelfOutput(
      ephemerals[1],
      C,
      input.note.owner,
      input.nkX,
      packParents(input.leafIndex, 0n),
      { assetId, value: input.note.value - value },
    );
    const paymentRow = this.#payment(paid, 0n);
    const changeRow = this.#self(changed, 1n);
    const record = await writeSenderRecord(
      recordKey,
      { kind: "spend", firstNullifier: nf, firstOutputLeaf: paid.leaf },
      { leaf: paid.leaf, payeeViewX: to.address.viewX },
    );
    const action = this.#land(
      "transfer",
      [nf],
      [paymentRow, changeRow],
      record,
    );
    input.spentIn = action;
    return {
      payment: paymentRow.leafIndex,
      change: changeRow.leafIndex,
      action,
    };
  }

  async withdraw(
    w: LiveWallet,
    input: LiveNote,
    value: bigint,
  ): Promise<LiveNote> {
    const nf = await this.#spend(w, input);
    const changed = await selfOutputOf(
      w.fvk,
      nf,
      0n,
      input,
      this.compliance,
      packParents(input.leafIndex, 0n),
      {
        assetId: input.note.assetId,
        value: input.note.value - value,
      },
    );
    const row = this.#self(changed.output, 0n);
    const record = await writeSenderRecord(
      w.fvk,
      {
        kind: "spend",
        firstNullifier: nf,
        firstOutputLeaf: changed.output.leaf,
      },
      null,
    );
    const action = this.#land("withdraw", [nf], [row], record);
    input.spentIn = action;
    return this.#keep(
      w,
      row,
      changed.output,
      input.d,
      input.nkX,
      changed.holder,
      "change",
      action,
    );
  }

  async split(
    w: LiveWallet,
    input: LiveNote,
    first: bigint,
  ): Promise<[LiveNote, LiveNote]> {
    const nf = await this.#spend(w, input);
    const parents = packParents(input.leafIndex, 0n);
    const assetId = input.note.assetId;
    const a = await selfOutputOf(
      w.fvk,
      nf,
      0n,
      input,
      this.compliance,
      parents,
      { assetId, value: first },
    );
    const b = await selfOutputOf(
      w.fvk,
      nf,
      1n,
      input,
      this.compliance,
      parents,
      {
        assetId,
        value: input.note.value - first,
      },
    );
    const rowA = this.#self(a.output, 0n);
    const rowB = this.#self(b.output, 1n);
    const record = await writeSenderRecord(
      w.fvk,
      { kind: "spend", firstNullifier: nf, firstOutputLeaf: a.output.leaf },
      null,
    );
    const action = this.#land("split", [nf], [rowA, rowB], record);
    input.spentIn = action;
    return [
      this.#keep(
        w,
        rowA,
        a.output,
        input.d,
        input.nkX,
        a.holder,
        "change",
        action,
      ),
      this.#keep(
        w,
        rowB,
        b.output,
        input.d,
        input.nkX,
        b.holder,
        "change",
        action,
      ),
    ];
  }

  /** Joins two notes of one address under one compliance key, lower leaf index first, as the join circuit takes them. */
  #completed(
    posted: MintedPartial,
    position: bigint,
    assetId: bigint,
    value: bigint,
  ): Promise<{ row: OutputRow; minted: MintedOutput }> {
    const note = { ...posted.note, assetId, value };
    return noteLeaf(note).then((leaf) => {
      const ciphertext = [...posted.ciphertext];
      ciphertext[0] = (ciphertext[0] + assetId) % FR_MODULUS;
      ciphertext[1] = (ciphertext[1] + value) % FR_MODULUS;
      return {
        row: {
          kind: "completed",
          position,
          leafIndex: this.#nextLeaf++,
          leaf,
          ephX: posted.ephX,
          ciphertext,
          core: posted.core,
        },
        minted: {
          eph: posted.eph,
          note,
          leaf,
          ephX: posted.ephX,
          cek: posted.cek,
          ciphertext,
        },
      };
    });
  }

  /**
   * A withdraw of `value` to an adaptor that completes one posting per entry of `gains` (in core order; a zero gain
   * completes nothing, as the pool skips it). The spender proves each posting to `to` (its own address) under the
   * spend's seed-derived posting ephemerals and logs their records before the spend's own.
   */
  async adaptorSpend(
    w: LiveWallet,
    input: LiveNote,
    value: bigint,
    to: IssuedAddress,
    gains: readonly { assetId: bigint; value: bigint }[],
  ): Promise<{ change: LiveNote; completed: LiveNote[] }> {
    const nf = await this.#spend(w, input);
    const C = this.compliance;
    const postings = [];
    for (let k = 0; k < gains.length; k++) {
      const posted = await adaptorPostingOutput(
        w.fvk,
        nf,
        BigInt(k),
        input,
        to,
        C,
      );
      postings.push(posted);
      this.#land(
        "posting",
        [],
        [],
        await writeSenderRecord(
          w.fvk,
          { kind: "posting", core: posted.output.core },
          null,
        ),
      );
    }
    const changed = await selfOutputOf(
      w.fvk,
      nf,
      0n,
      input,
      C,
      packParents(input.leafIndex, 0n),
      { assetId: input.note.assetId, value: input.note.value - value },
    );
    const changeRow = this.#self(changed.output, 0n);
    const rows: OutputRow[] = [changeRow];
    const minted: {
      row: OutputRow;
      minted: MintedOutput;
      holder: NoteHolder;
    }[] = [];
    for (let k = 0; k < gains.length; k++) {
      if (gains[k].value === 0n) continue;
      const c = await this.#completed(
        postings[k].output,
        BigInt(rows.length),
        gains[k].assetId,
        gains[k].value,
      );
      rows.push(c.row);
      minted.push({ ...c, holder: postings[k].holder });
    }
    const action = this.#land(
      "adaptor",
      [nf],
      rows,
      await writeSenderRecord(
        w.fvk,
        {
          kind: "spend",
          firstNullifier: nf,
          firstOutputLeaf: changed.output.leaf,
        },
        null,
      ),
    );
    input.spentIn = action;
    this.#issued(w, to);
    const change = this.#keep(
      w,
      changeRow,
      changed.output,
      input.d,
      input.nkX,
      changed.holder,
      "change",
      action,
    );
    const completed = minted.map((m) =>
      this.#keep(
        w,
        m.row,
        m.minted,
        to.d,
        to.address.nkX,
        m.holder,
        "completed",
        action,
      ),
    );
    return { change, completed };
  }

  /** A public payer's escrow of `value` into a posting the payee proved to its own address `to` on the device lane
   *  `lane`, completed by the pool: the posting's record, then the completed note. */
  async publicPayment(
    w: LiveWallet,
    to: IssuedAddress,
    lane: bigint,
    assetId: bigint,
    value: bigint,
  ): Promise<LiveNote> {
    const reservation = await w.postingLane(lane).reserve();
    const posted = await payeePostingOutput(
      w.fvk,
      reservation,
      to,
      this.compliance,
    );
    const c = await this.#completed(posted.output, 0n, assetId, value);
    const action = this.#land(
      "publicPayment",
      [],
      [c.row],
      await writeSenderRecord(
        w.fvk,
        { kind: "posting", core: posted.output.core },
        null,
      ),
    );
    await w.postingLane(lane).landed(reservation);
    if (w.highestPostingLane === null || lane > w.highestPostingLane)
      w.highestPostingLane = lane;
    this.#issued(w, to);
    return this.#keep(
      w,
      c.row,
      c.minted,
      to.d,
      to.address.nkX,
      posted.holder,
      "completed",
      action,
    );
  }

  #fee(o: MintedPayment, position: bigint): OutputRow {
    return {
      kind: "fee",
      position,
      leafIndex: this.#nextLeaf++,
      leaf: o.leaf,
      tag: o.tag,
      ephX: o.ephX,
      cekWrap: o.cekWrap,
      ciphertext: o.ciphertext,
    };
  }

  /**
   * A Kage pair settlement: the taker gives `give` of its note's asset (its fee included) for `received` of the
   * maker's; each party's notes come from its own seed and nullifier (`settleSide`) and each fee is paid to `solver`.
   * The side submitted first (the taker, or the maker with `makerFirst`) has its record, its nullifier and its
   * change, received and fee notes before the other's, as the module and the pool log them.
   */
  async settle(args: {
    taker: { w: LiveWallet; input: LiveNote };
    maker: { w: LiveWallet; input: LiveNote };
    give: bigint;
    received: bigint;
    takerFee: bigint;
    makerFee: bigint;
    solver: { wallet: LiveWallet | null; to: IssuedAddress };
    makerFirst?: boolean;
  }): Promise<{ action: number; taker: LiveNote[]; maker: LiveNote[] }> {
    const C = this.compliance;
    const giveAsset = args.taker.input.note.assetId;
    const wantAsset = args.maker.input.note.assetId;
    const side = async (
      p: { w: LiveWallet; input: LiveNote },
      role: "taker" | "maker",
    ) =>
      settleSide({
        fvk: p.w.fvk,
        nullifier: await this.#spend(p.w, p.input),
        spender: p.input,
        compliance: C,
        parents: packParents(p.input.leafIndex, 0n),
        change:
          role === "taker"
            ? { assetId: giveAsset, value: p.input.note.value - args.give }
            : {
                assetId: wantAsset,
                value: p.input.note.value - args.received - args.makerFee,
              },
        received:
          role === "taker"
            ? { assetId: wantAsset, value: args.received }
            : { assetId: giveAsset, value: args.give - args.takerFee },
        solver: args.solver.to.address,
        at: { chainId: this.chainId, pool: this.pool, now: 0n },
        fee:
          role === "taker"
            ? { assetId: giveAsset, value: args.takerFee }
            : { assetId: wantAsset, value: args.makerFee },
      });
    const t = await side(args.taker, "taker");
    const m = await side(args.maker, "maker");
    const order = args.makerFirst === true ? [m, t] : [t, m];
    const minted = order.flatMap((s, k) => [
      this.#self(s.change.output, BigInt(3 * k)),
      this.#self(s.received.output, BigInt(3 * k + 1)),
      this.#fee(s.fee, BigInt(3 * k + 2)),
    ]);
    this.actions.push({
      circuit: "settle",
      nullifiers: order.map((s) => s.nullifier),
      outputs: minted,
      record: null,
      moduleRecords: order.map((s) => s.record),
    });
    const rowsOf = (s: typeof t) => {
      const from = 3 * order.indexOf(s);
      return minted.slice(from, from + 3);
    };
    const [tChange, tReceived, tFee] = rowsOf(t);
    const [mChange, mReceived, mFee] = rowsOf(m);
    const action = this.actions.length - 1;
    args.taker.input.spentIn = action;
    args.maker.input.spentIn = action;
    const keep = (
      p: { w: LiveWallet; input: LiveNote },
      o: { output: MintedOutput; holder: NoteHolder },
      row: OutputRow,
    ) =>
      this.#keep(
        p.w,
        row,
        o.output,
        p.input.d,
        p.input.nkX,
        o.holder,
        "settlement",
        action,
      );
    const sentFee = (
      p: { w: LiveWallet },
      fee: MintedPayment,
      row: OutputRow,
    ) =>
      p.w.sent.push({
        action,
        leafIndex: row.leafIndex,
        payeeViewX: args.solver.to.address.viewX,
        payee: args.solver.to,
        value: fee.note.value,
        memo: [0n, 0n],
      });
    sentFee(args.taker, t.fee, tFee);
    sentFee(args.maker, m.fee, mFee);
    if (args.solver.wallet !== null) {
      this.#issued(args.solver.wallet, args.solver.to);
      for (const [fee, row] of [
        [t.fee, tFee],
        [m.fee, mFee],
      ] as const)
        this.#keep(
          args.solver.wallet,
          row,
          fee,
          args.solver.to.d,
          args.solver.to.address.nkX,
          holderOf(args.solver.to),
          "received",
          action,
        );
    }
    return {
      action,
      taker: [
        keep(args.taker, t.change, tChange),
        keep(args.taker, t.received, tReceived),
      ],
      maker: [
        keep(args.maker, m.change, mChange),
        keep(args.maker, m.received, mReceived),
      ],
    };
  }

  async join(w: LiveWallet, x: LiveNote, y: LiveNote): Promise<LiveNote> {
    const [a, b] = x.leafIndex < y.leafIndex ? [x, y] : [y, x];
    if (
      a.d !== b.d ||
      a.note.cMintX !== b.note.cMintX ||
      a.holder.kind !== b.holder.kind
    )
      throw new Error(
        "join takes two notes of one address under one compliance key",
      );
    const nfA = await this.#spend(w, a);
    const nfB = await this.#spend(w, b);
    const joined = await selfOutputOf(
      w.fvk,
      nfA,
      0n,
      a,
      this.compliance,
      packParents(a.leafIndex, b.leafIndex),
      {
        assetId: a.note.assetId,
        value: a.note.value + b.note.value,
      },
    );
    const row = this.#self(joined.output, 0n);
    const record = await writeSenderRecord(
      w.fvk,
      {
        kind: "spend",
        firstNullifier: nfA,
        firstOutputLeaf: joined.output.leaf,
      },
      null,
    );
    const action = this.#land("join", [nfA, nfB], [row], record);
    a.spentIn = action;
    b.spentIn = action;
    return this.#keep(
      w,
      row,
      joined.output,
      a.d,
      a.nkX,
      joined.holder,
      "change",
      action,
    );
  }

  async #writeLeaf(
    slot: bigint,
    op: number,
    leaf: KeystoreLeaf,
  ): Promise<void> {
    const hash = await leafHash(leaf);
    const newRoot = await this.tree.set(slot, hash);
    this.keystoreEvents.push({
      slot,
      op,
      leaf: hash,
      version: leaf.version,
      spendCommit: leaf.spendCommit,
      recoveryCommit: leaf.recoveryCommit,
      pendingCommit: leaf.pendingCommit,
      pendingEta: leaf.pendingEta,
      newRoot,
    });
  }

  async register(
    w: LiveWallet,
    n: bigint,
    slot: bigint,
  ): Promise<LiveKeystoreAccount> {
    const reg = await registerKeystoreAccount(
      w.spending,
      { chainId: this.chainId, keystore: KEYSTORE, n, slot },
      w.highestRegistration(),
    );
    await this.#writeLeaf(slot, KEYSTORE_OP_REGISTER, reg.leaf);
    const account = { n, slot, leaf: reg.leaf };
    w.keystoreAccounts.push(account);
    return account;
  }

  /** A SCHEDULE of a new spend key, as the rotate circuit writes it. */
  async schedule(
    account: LiveKeystoreAccount,
    now: bigint,
    newCommit: bigint,
  ): Promise<void> {
    account.leaf = nextLeaf(KeystoreOp.Schedule, account.leaf, now, newCommit);
    await this.#writeLeaf(account.slot, KeystoreOp.Schedule, account.leaf);
  }
}
