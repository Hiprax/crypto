/**
 * Two facts about an error that outlive the call it came from: a progress
 * callback caused it, or the library knows that repeating the call would do
 * harm. `retryWithBackoff` asks for both.
 *
 * Nothing is written to the error itself. A caller may throw any value, also a
 * frozen object, a function or a `Proxy` that reacts to being looked at, and gets
 * the same value back. `typeof` and a `WeakSet` leave all of them alone.
 *
 * Internal and Node-only: neither the package entry points nor its subpaths
 * export this module.
 */

const fromProgress = new WeakSet<object>();
const neverRetry = new WeakSet<object>();

/**
 * Record that a progress callback threw `thrown`, or rejected with it.
 *
 * @returns what the caller of the file method has to get: `thrown` itself or, if
 *   that is a primitive, a new `Error` with it as the `cause`
 */
export function markProgressThrow(thrown: unknown): unknown {
  if (
    (typeof thrown === 'object' && thrown !== null) ||
    typeof thrown === 'function'
  ) {
    fromProgress.add(thrown);
    return thrown;
  }
  const carrier = new Error(
    typeof thrown === 'string' ? thrown : 'Progress callback threw',
    { cause: thrown }
  );
  fromProgress.add(carrier);
  return carrier;
}

/** Was this value returned by {@link markProgressThrow}? */
export function isProgressThrow(value: unknown): boolean {
  return fromProgress.has(value as object);
}

/** Record that the call which failed with `error` must not be repeated. */
export function markNeverRetry(error: object): void {
  neverRetry.add(error);
}

/** Was this value given to {@link markNeverRetry}? */
export function isNeverRetry(value: unknown): boolean {
  return neverRetry.has(value as object);
}
