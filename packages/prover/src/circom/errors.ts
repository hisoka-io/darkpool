export type CircomWitnessErrorKind =
  | "bad-input"
  | "unknown-signal"
  | "wrong-length"
  | "missing-inputs"
  | "assert-failed"
  | "wrong-circuit"
  | "runtime";

/** Witness generation refused an input or a constraint failed; `detail` carries circom's template and line. */
export class CircomWitnessError extends Error {
  constructor(
    public readonly kind: CircomWitnessErrorKind,
    message: string,
    public readonly detail?: string,
  ) {
    super(
      detail
        ? `circom witness: ${message}: ${detail}`
        : `circom witness: ${message}`,
    );
    this.name = "CircomWitnessError";
  }
}

/** The Groth16 prover binary failed, could not be started, or printed output outside its format. */
export class CircomProverError extends Error {
  constructor(
    public readonly command: string,
    message: string,
    public readonly exitCode?: number,
    public readonly stderr?: string,
  ) {
    super(
      `howl-circom-prover ${command}: ${message}${stderr ? `: ${stderr.trim()}` : ""}`,
    );
    this.name = "CircomProverError";
  }
}
