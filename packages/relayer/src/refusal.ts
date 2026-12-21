/** A request the service turns down: `error` is the pool's error name or one of the service's own lower-case words. */
export class Refusal extends Error {
  constructor(
    readonly error: string,
    readonly detail: string,
    readonly httpStatus = 422,
  ) {
    super(`${error}: ${detail}`);
  }
}
