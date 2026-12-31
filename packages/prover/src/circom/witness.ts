import { CircomWitnessError, type CircomWitnessErrorKind } from "./errors.js";

/** BLS12-381 scalar field order r (EIP-2537); every witness value and public word lies below it. */
export const BLS12_381_R =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

export type CircomScalar = bigint | number | string;
export type CircomInputValue =
  | CircomScalar
  | readonly CircomInputValue[]
  | { readonly [field: string]: CircomInputValue };
/** Inputs of a main component by signal name; buses nest as objects, arrays as arrays. */
export type CircomInput = { readonly [signal: string]: CircomInputValue };

/** One input signal as the witness calculator addresses it: `a`, `p.x`, `ps[1].x`; arrays of numbers stay whole. */
export interface FlatSignal {
  readonly name: string;
  readonly values: readonly bigint[];
}

export interface CircomWitness {
  /** values[0] is 1, then the public outputs, the public inputs, and the private wires. */
  readonly values: readonly bigint[];
  /** The same witness as an iden3 .wtns v2 file. */
  readonly wtns: Uint8Array;
}

const IDENT = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const DECIMAL = /^(0|[1-9][0-9]*)$/;
const HEX = /^0x[0-9a-fA-F]+$/;

function fail(
  kind: CircomWitnessErrorKind,
  message: string,
  detail?: string,
): never {
  throw new CircomWitnessError(kind, message, detail);
}

function isScalar(v: CircomInputValue): v is CircomScalar {
  return (
    typeof v === "bigint" || typeof v === "number" || typeof v === "string"
  );
}

function isList(v: CircomInputValue): v is readonly CircomInputValue[] {
  return Array.isArray(v);
}

/** Dimensions of a nested array; refuses holes and rows of different shapes. */
function shape(name: string, v: CircomInputValue): readonly number[] {
  if (!isList(v)) return [];
  // Array.from turns a hole into undefined; map and flatMap would skip it.
  const rows = Array.from(v, (x) => {
    if (x === undefined)
      fail("bad-input", `signal ${name}: an array element is missing`);
    return shape(name, x);
  });
  if (rows.some((d) => d.join() !== rows[0].join()))
    fail("bad-input", `signal ${name}: array rows differ in shape`);
  return [v.length, ...(rows[0] ?? [])];
}

function leaves(v: readonly CircomInputValue[]): CircomInputValue[] {
  return v.flatMap((x) => (isList(x) ? leaves(x) : [x]));
}

function toField(name: string, v: CircomScalar): bigint {
  let x: bigint;
  if (typeof v === "bigint") x = v;
  else if (typeof v === "number") {
    if (!Number.isSafeInteger(v))
      fail(
        "bad-input",
        `signal ${name}: a number input must be a safe integer`,
      );
    x = BigInt(v);
  } else {
    if (!DECIMAL.test(v) && !HEX.test(v))
      fail(
        "bad-input",
        `signal ${name}: a string input must be decimal or 0x hex`,
      );
    x = BigInt(v);
  }
  if (x < 0n) fail("bad-input", `signal ${name}: value is negative`);
  if (x >= BLS12_381_R)
    fail(
      "bad-input",
      `signal ${name}: value is at or above the BLS12-381 scalar order`,
    );
  return x;
}

function walk(name: string, v: CircomInputValue, out: FlatSignal[]): void {
  if (isScalar(v)) {
    out.push({ name, values: [toField(name, v)] });
    return;
  }
  if (isList(v)) {
    shape(name, v);
    const flat = leaves(v);
    if (flat.every(isScalar)) {
      out.push({ name, values: flat.map((x) => toField(name, x)) });
      return;
    }
    if (flat.some(isScalar))
      fail("bad-input", `signal ${name}: an array mixes numbers and buses`);
    v.forEach((el, i) => walk(`${name}[${i}]`, el, out));
    return;
  }
  if (v === null || typeof v !== "object")
    fail("bad-input", `signal ${name || "(root)"}: not a number, array or bus`);
  for (const [field, x] of Object.entries(v)) {
    if (!IDENT.test(field))
      fail(
        "bad-input",
        `field ${JSON.stringify(field)} under ${name || "(root)"} is not a circom identifier`,
      );
    walk(name ? `${name}.${field}` : field, x, out);
  }
}

/** Flattens nested buses and arrays to the signal names the calculator hashes; rejects values outside [0, r). */
export function flattenCircomInput(input: CircomInput): FlatSignal[] {
  const out: FlatSignal[] = [];
  walk("", input, out);
  return out;
}

// 64-bit FNV-1a over the ASCII signal name: the key of circom's input signal map.
const FNV_OFFSET = 0xcbf29ce484222325n;
const FNV_PRIME = 0x100000001b3n;
const MASK64 = (1n << 64n) - 1n;

function signalKey(name: string): [number, number] {
  let h = FNV_OFFSET;
  for (let i = 0; i < name.length; i++)
    h = ((h ^ BigInt(name.charCodeAt(i))) * FNV_PRIME) & MASK64;
  return [Number(h >> 32n), Number(h & 0xffffffffn)];
}

interface CalculatorExports {
  getVersion(): number;
  getMinorVersion(): number;
  getPatchVersion(): number;
  getFieldNumLen32(): number;
  getRawPrime(): void;
  readSharedRWMemory(i: number): number;
  writeSharedRWMemory(i: number, word: number): void;
  init(sanityCheck: number): void;
  getInputSignalSize(hMSB: number, hLSB: number): number;
  setInputSignal(hMSB: number, hLSB: number, index: number): void;
  getInputSize(): number;
  getWitnessSize(): number;
  getWitness(i: number): void;
  getMessageChar(): number;
}

const EXPORTS: readonly (keyof CalculatorExports)[] = [
  "getVersion",
  "getMinorVersion",
  "getPatchVersion",
  "getFieldNumLen32",
  "getRawPrime",
  "readSharedRWMemory",
  "writeSharedRWMemory",
  "init",
  "getInputSignalSize",
  "setInputSignal",
  "getInputSize",
  "getWitnessSize",
  "getWitness",
  "getMessageChar",
];

const EXCEPTIONS: Record<number, [CircomWitnessErrorKind, string]> = {
  1: ["unknown-signal", "an input signal is not in the circuit"],
  2: ["wrong-length", "more input values than the circuit has inputs"],
  3: ["bad-input", "an input signal was set twice"],
  4: ["assert-failed", "a constraint does not hold for this input"],
  5: ["runtime", "the witness calculator ran out of memory"],
  6: ["wrong-length", "an input array index exceeds the signal size"],
};

function asExports(instance: WebAssembly.Instance): CalculatorExports {
  const x = instance.exports;
  for (const k of EXPORTS) {
    if (typeof x[k] !== "function")
      fail(
        "wrong-circuit",
        `the wasm has no export ${k}; it is not a circom witness calculator`,
      );
  }
  return x as unknown as CalculatorExports;
}

class Session {
  private errors = "";
  readonly x: CalculatorExports;
  readonly memory: WebAssembly.Memory | undefined;

  private constructor(instance: WebAssembly.Instance) {
    this.x = asExports(instance);
    const memory = instance.exports.memory;
    this.memory = memory instanceof WebAssembly.Memory ? memory : undefined;
  }

  static async open(
    module: WebAssembly.Module,
    reportDetails = true,
  ): Promise<Session> {
    const opened: { session?: Session } = {};
    const instance = await WebAssembly.instantiate(module, {
      runtime: {
        exceptionHandler: (code: number) => {
          const [kind, message] = EXCEPTIONS[code] ?? [
            "runtime",
            `unknown exception code ${code}`,
          ];
          fail(kind, message, opened.session?.errors.trim() || undefined);
        },
        printErrorMessage: () => {
          if (!opened.session) return;
          if (reportDetails)
            opened.session.errors += `${opened.session.message()}\n`;
          else opened.session.drainMessage();
        },
        // log() output of the circuit may carry witness values: drained, never printed.
        writeBufferMessage: () => opened.session?.drainMessage(),
        showSharedRWMemory: () => undefined,
      },
    });
    opened.session = new Session(instance);
    return opened.session;
  }

  message(): string {
    let s = "";
    for (let c = this.x.getMessageChar(); c !== 0; c = this.x.getMessageChar())
      s += String.fromCharCode(c);
    return s;
  }

  private drainMessage(): void {
    while (this.x.getMessageChar() !== 0) {
      // Consume circuit logs without retaining their text.
    }
  }

  readField(n32: number): bigint {
    let v = 0n;
    for (let j = n32 - 1; j >= 0; j--)
      v = (v << 32n) | BigInt(this.x.readSharedRWMemory(j) >>> 0);
    return v;
  }

  writeField(n32: number, v: bigint): void {
    for (let j = 0; j < n32; j++)
      this.x.writeSharedRWMemory(
        j,
        Number((v >> BigInt(32 * j)) & 0xffffffffn),
      );
  }
}

function wtnsEncoder(n32: number, count: number) {
  const n8 = n32 * 4;
  const buf = new Uint8Array(12 + 12 + 4 + n8 + 4 + 12 + n8 * count);
  const dv = new DataView(buf.buffer);
  let off = 0;
  const u32 = (v: number) => {
    dv.setUint32(off, v, true);
    off += 4;
  };
  const u64 = (v: number) => {
    dv.setBigUint64(off, BigInt(v), true);
    off += 8;
  };
  const field = (v: bigint) => {
    for (let i = 0; i < n8; i++)
      buf[off + i] = Number((v >> BigInt(8 * i)) & 0xffn);
    off += n8;
  };
  buf.set([0x77, 0x74, 0x6e, 0x73], 0);
  off = 4;
  u32(2);
  u32(2);
  u32(1);
  u64(4 + n8 + 4);
  u32(n8);
  field(BLS12_381_R);
  u32(count);
  u32(2);
  u64(n8 * count);
  return { wtns: buf, append: field };
}

/** Loader for the wasm witness calculator circom emits with --wasm; one fresh instance per witness. */
export class CircomWitnessCalculator {
  private constructor(
    private readonly module: WebAssembly.Module,
    readonly circomVersion: string,
    readonly n32: number,
    readonly witnessSize: number,
    readonly inputSize: number,
  ) {}

  static async load(wasm: Uint8Array): Promise<CircomWitnessCalculator> {
    let module: WebAssembly.Module;
    try {
      module = await WebAssembly.compile(new Uint8Array(wasm));
    } catch (e) {
      fail(
        "wrong-circuit",
        "the witness calculator wasm does not compile",
        e instanceof Error ? e.message : String(e),
      );
    }
    const s = await Session.open(module);
    const version = `${s.x.getVersion()}.${s.x.getMinorVersion()}.${s.x.getPatchVersion()}`;
    if (s.x.getVersion() !== 2)
      fail(
        "wrong-circuit",
        `witness calculator from circom ${version}; this loader reads circom 2`,
      );
    const n32 = s.x.getFieldNumLen32();
    s.x.getRawPrime();
    const prime = s.readField(n32);
    if (prime !== BLS12_381_R) {
      fail(
        "wrong-circuit",
        `circuit compiled for prime 0x${prime.toString(16)}; compile with --prime bls12381`,
      );
    }
    return new CircomWitnessCalculator(
      module,
      version,
      n32,
      s.x.getWitnessSize(),
      s.x.getInputSize(),
    );
  }

  async calculate(input: CircomInput): Promise<CircomWitness> {
    return this.calculateWitness(input);
  }

  /** Node resident path: retain only the public prefix and clear the writable WASM memory. */
  async calculateForProof(
    input: CircomInput,
    publicWords: number,
  ): Promise<CircomWitness> {
    if (
      !Number.isSafeInteger(publicWords) ||
      publicWords < 0 ||
      publicWords >= this.witnessSize
    )
      fail(
        "wrong-circuit",
        "the public prefix exceeds the circuit's witness size",
      );
    return this.calculateWitness(input, publicWords + 1);
  }

  private async calculateWitness(
    input: CircomInput,
    publicPrefix?: number,
  ): Promise<CircomWitness> {
    const signals = flattenCircomInput(input);
    const resident = publicPrefix !== undefined;
    const s = await Session.open(this.module, !resident);
    const memory = resident ? s.memory : undefined;
    if (resident && !memory)
      fail(
        "wrong-circuit",
        "resident proving requires exported witness memory",
      );
    const { wtns, append } = wtnsEncoder(this.n32, this.witnessSize);
    try {
      s.x.init(0);
      let set = 0;
      for (const sig of signals) {
        const [hi, lo] = signalKey(sig.name);
        const size = s.x.getInputSignalSize(hi, lo);
        // For a name it does not hold the calculator returns an unrelated memory word, so a size in range proves
        // nothing: setInputSignal refuses the name itself.
        if (size <= 0 || size > this.inputSize)
          fail(
            "unknown-signal",
            `input ${sig.name} is not an input of the main component`,
          );
        if (sig.values.length !== size) {
          fail(
            "wrong-length",
            `input ${sig.name} has ${sig.values.length} values, the circuit takes ${size}`,
          );
        }
        sig.values.forEach((v, i) => {
          s.writeField(this.n32, v);
          s.x.setInputSignal(hi, lo, i);
        });
        set += size;
      }
      if (set !== this.inputSize)
        fail(
          "missing-inputs",
          `${set} of the circuit's ${this.inputSize} input values were given`,
        );
      const values: bigint[] = [];
      for (let i = 0; i < this.witnessSize; i++) {
        s.x.getWitness(i);
        const v = s.readField(this.n32);
        if (v >= BLS12_381_R)
          fail(
            "runtime",
            `witness value ${i} is not reduced below the scalar order`,
          );
        if (i === 0 && v !== 1n) fail("runtime", "witness value 0 is not 1");
        if (publicPrefix === undefined || i < publicPrefix) values.push(v);
        append(v);
      }
      return { values, wtns };
    } catch (e) {
      wtns.fill(0);
      if (e instanceof CircomWitnessError) throw e;
      return fail(
        "runtime",
        "the witness calculator trapped",
        resident ? undefined : e instanceof Error ? e.message : String(e),
      );
    } finally {
      if (memory) new Uint8Array(memory.buffer).fill(0);
    }
  }
}
