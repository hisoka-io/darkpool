/** An input the keystore circuits would reject; raised before any proving so the caller learns which and why. */
export class KeystoreInputError extends Error {
  constructor(
    public readonly field: string,
    message: string,
  ) {
    super(`keystore ${field}: ${message}`);
    this.name = "KeystoreInputError";
  }
}

/** A mutation the rotate circuit rejects for this leaf at this time (mirrors its assert messages). */
export class KeystoreTransitionError extends Error {
  constructor(
    public readonly op: number,
    message: string,
  ) {
    super(`keystore op ${op}: ${message}`);
    this.name = "KeystoreTransitionError";
  }
}
