/**
 * Pure, runtime-agnostic versioned ciphertext format layer for @hiprax/crypto.
 *
 * This module contains the real header logic and depends on nothing but
 * `Uint8Array` / `DataView` and the shared error types from `./types.js`. It
 * has NO dependency on any Node global or Node builtin, so the exact same
 * code runs unchanged in Node and in the browser. `./format.js` is a thin
 * Node wrapper that re-exports these constants/types and re-wraps the byte
 * primitives back to Node byte buffers so its long-standing public API is
 * preserved.
 *
 * Layout (v1; the header of version 0x03 differs in the version byte only):
 *   [magic:    4 bytes — ASCII "HPCR"]
 *   [version:  1 byte  — 0x01]
 *   [kdfId:    1 byte  — 0 = Argon2id, 1 = PBKDF2-SHA256]
 *   [params:  16 bytes — KDF-specific parameters (see below)]
 *   [salt:    saltLength bytes]
 *   [iv:      ivLength bytes]
 *   ... text body (tag + ciphertext) or file body (ciphertext + tag)
 *
 * KDF parameter blocks (16 bytes, big-endian):
 *
 *   Argon2id (kdfId = 0)
 *     [memoryCost:  4 bytes BE u32]
 *     [timeCost:    4 bytes BE u32]
 *     [parallelism: 2 bytes BE u16]
 *     [reserved:    6 bytes — zero-filled]
 *
 *   PBKDF2-SHA256 (kdfId = 1)
 *     [iterations: 4 bytes BE u32]
 *     [reserved:  12 bytes — zero-filled]
 *
 * Legacy v0 ciphertexts (no header) are still accepted in `'auto'` legacy mode.
 */

import { CryptoError, CryptoErrorType } from './types.js';
import type { DecryptKdfLimits, ResolvedDecryptKdfLimits } from './types.js';

/**
 * The magic bytes this module compares against and writes: ASCII "HPCR". Never
 * exported. A typed array cannot be frozen, so a consumer holding the array the
 * parser uses could make every v1 ciphertext unrecognisable with one write.
 */
const MAGIC = new Uint8Array([0x48, 0x50, 0x43, 0x52]);

/**
 * ASCII "HPCR" — magic bytes that identify a ciphertext with a header.
 *
 * Held as a raw `Uint8Array` (the bytes `0x48 0x50 0x43 0x52`) so this module
 * stays free of any Node global. `./format.js` re-exports a Node byte-buffer
 * copy for backward compatibility.
 *
 * This is a copy for comparing against. Writing to it does not change what this
 * library recognises or produces.
 */
export const MAGIC_BYTES: Uint8Array = new Uint8Array(MAGIC);

/** Length of magic bytes (4). */
export const MAGIC_LENGTH = 4;

/** Length of the version byte (1). */
export const VERSION_LENGTH = 1;

/** Length of the KDF identifier byte (1). */
export const KDF_ID_LENGTH = 1;

/** Length of the KDF parameter block (16 bytes — symmetrical regardless of KDF). */
export const KDF_PARAMS_LENGTH = 16;

/** Total header size in bytes (6 fixed + 16 params = 22). */
export const HEADER_LENGTH =
  MAGIC_LENGTH + VERSION_LENGTH + KDF_ID_LENGTH + KDF_PARAMS_LENGTH;

/**
 * Version byte of the v1 ciphertext format, which the text, byte and file methods
 * write unless the `keyCommitment` option makes them write v3.
 */
export const FORMAT_VERSION = 0x01;

/**
 * Version byte of the key-committing ciphertext format (v3). `0x02` is the v2
 * container, which has a parser of its own.
 *
 * A v3 header is a v1 header with this byte in place of {@link FORMAT_VERSION}.
 * What follows the header differs, so a caller that dispatches on it must not read
 * the rest with the v1 layout.
 */
export const FORMAT_VERSION_COMMITTED = 0x03;

/** Identifier for the Argon2id KDF in the on-disk format. */
export const KDF_ID_ARGON2ID = 0x00;

/** Identifier for the PBKDF2-SHA256 KDF in the on-disk format. */
export const KDF_ID_PBKDF2_SHA256 = 0x01;

/** Inclusive upper bound for u32 fields (memoryCost, timeCost, iterations). */
const U32_MAX = 0xffffffff;

/** Inclusive upper bound for u16 fields (parallelism). */
const U16_MAX = 0xffff;

/**
 * Upper bound on the Argon2id `memoryCost` parameter accepted by
 * {@link parseHeader}. 2^22 KiB == 4 GiB — well above any legitimate
 * configuration's needs (the library default is 128 MiB, the documented
 * `ULTRA` tier is 512 MiB) and small enough that a single decrypt call
 * cannot blow past the runtime's memory limits trying to honour an
 * attacker-supplied header.
 *
 * Caps are enforced at parse time so that **all** consumers (including the
 * tooling-facing `inspectHeader` method) see the same bounded value.
 * This means `inspectHeader` cannot be tricked into returning an absurd
 * `memoryCost` while the decrypt path catches the same input later.
 */
export const MAX_ARGON2_MEMORY_COST = 2 ** 22;

/**
 * Upper bound on the Argon2id `timeCost` parameter accepted by
 * {@link parseHeader}. 100 iterations is well above OWASP's high-security
 * recommendation (3 iterations for 128 MiB memoryCost) and trivially
 * exceeds any realistic configuration.
 */
export const MAX_ARGON2_TIME_COST = 100;

/**
 * Upper bound on the Argon2id `parallelism` parameter accepted by
 * {@link parseHeader}. 64 lanes is far above any sensible value (most
 * Argon2id deployments use 1-4 lanes); larger values give an attacker a
 * lever to amplify memory cost across worker threads.
 */
export const MAX_ARGON2_PARALLELISM = 64;

/**
 * Upper bound on the PBKDF2 `iterations` parameter accepted by
 * {@link parseHeader}. 10 million is roughly 16x the OWASP 2023+
 * recommendation (600 000 for PBKDF2-HMAC-SHA256). Anything beyond this is
 * almost certainly malicious — `crypto.pbkdf2Sync` runs on the main thread
 * and 100M iterations blocks the event loop indefinitely.
 */
export const MAX_PBKDF2_ITERATIONS = 10_000_000;

/**
 * Maximum plaintext length, in bytes, that may be processed by a SINGLE
 * AES-GCM invocation: `2 ** 36 - 32` == 68 719 476 704 bytes (~64 GiB).
 *
 * NIST SP 800-38D §5.2.1.1 ("Input Data") caps the plaintext of one GCM
 * invocation at `2 ** 39 - 256` **bits**, which is `2 ** 36 - 32` bytes. The
 * bound is structural, not conservative padding, and follows directly from
 * the counter block: only its low 32 bits vary. With the standard 96-bit IV,
 * SP 800-38D §7.1 (Algorithm 4) sets the pre-counter block to
 * `J0 = IV ‖ 0^31 ‖ 1` — so `J0` itself occupies counter value 1, and it is
 * `E_K(J0)` that masks the authentication tag. Plaintext is encrypted with
 * `GCTR(inc32(J0), P)`, i.e. starting at counter value 2, which leaves at
 * most `2 ** 32 - 2` sixteen-byte plaintext blocks before the 32-bit field
 * wraps. `16 * (2 ** 32 - 2)` is exactly `2 ** 36 - 32`.
 *
 * Past that point the counter wraps and repeats values already used, which
 * destroys BOTH confidentiality (two plaintext blocks share a keystream
 * block — a two-time pad) and authenticity (the wrap eventually reaches
 * `J0`'s own counter value, handing the attacker the tag mask and with it
 * the ability to forge).
 *
 * Neither OpenSSL's EVP layer nor Node's `crypto.createCipheriv` enforces
 * this limit — an oversized call "succeeds" and returns ciphertext that is
 * simply broken. This library therefore refuses such input up front, with
 * no opt-out: an opt-out would be an opt-in to a broken construction.
 *
 * @see https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-38d.pdf
 */
export const MAX_GCM_PLAINTEXT_BYTES = 2 ** 36 - 32;

/**
 * Runtime default decrypt-side KDF budgets: the per-runtime tables that back an
 * omitted {@link DecryptKdfLimits} field.
 *
 * **These are NOT any instance's effective limits.** Each omitted ceiling
 * resolves to `max(the value here, the instance's own corresponding cost)`, so
 * a manager configured above a default carries a correspondingly wider budget.
 * Read the effective values with `getDecryptKdfLimits()`; this table is
 * exported for introspection and documentation, not as an answer to "what will
 * my manager accept?".
 *
 * **Why the two runtimes differ.** `node` accepts `memoryCost` up to `2 ** 19`,
 * exactly the `ULTRA` tier, so every profile this library has ever recommended
 * still decrypts, while the worst case per invocation falls from 4 GiB to
 * 512 MiB (and from ~531 CPU-seconds to ~5 s). `browser` is tighter because it
 * is the least-defended runtime: `hash-wasm` is its only Argon2id provider, it
 * enforces no memory ceiling of its own, and it computes synchronously on the
 * calling thread, so a large allocation there actually succeeds and freezes the
 * UI. Node's `HIGH` profile (128 MiB), by far the most common cross-runtime
 * case, is still accepted in the browser; `ULTRA` is not, which is honest
 * rather than restrictive, since even 128 MiB can exhaust a constrained mobile
 * tab.
 *
 * **Two things that sentence does NOT say, both of which bit in v1.9.0.**
 *
 * First, `512 MiB` is a bound on ONE invocation, not on the process. The native
 * addon and the runtime's built-in both derive on the libuv threadpool, which
 * defaults to four slots, so their worst case is four concurrent
 * derivations: **2 GiB** at the default pool size, and proportionally more if
 * `UV_THREADPOOL_SIZE` is raised (8 GiB at 16). Widening the pool buys
 * event-loop responsiveness at the cost of peak memory, so under attack it
 * makes the amplification worse rather than better. `hash-wasm` works on one
 * derivation at a time in each engine, but a finished one can keep its memory
 * until a garbage collection (measured on Node 26 and in Chromium), and the calls
 * that wait keep their data or an open file. Bounding concurrency belongs to the
 * application.
 *
 * Second, the reason the browser is singled out above is `hash-wasm`'s
 * synchronous execution, and **that property travels with the provider, not
 * with the runtime**. `hash-wasm` is also the last link of the Node chain, and
 * it blocks the Node event loop exactly as it blocks the browser's UI thread:
 * measured on Node v24.19.0 at the 128 MiB default, 0 of ~138 expected timer
 * ticks fired during a 694 ms derivation (the native addon fired 76 of ~78 and
 * the built-in 85 of ~86), and at this table's own Node ceiling a single
 * derivation blocked for 6 309 ms. So the generosity of the `node` row is
 * conditional on the provider that answers, which `getArgon2Provider()` reports
 * and no configuration here can know. A Node deployment that may land on the
 * WASM provider should tighten these values itself.
 *
 * Frozen recursively, and `as const`, for the same reason `SECURITY_THRESHOLDS`
 * is: a consumer may introspect the table but must not be able to widen it at
 * runtime through an untyped reference.
 */
export const DEFAULT_DECRYPT_KDF_LIMITS = Object.freeze({
  node: Object.freeze({
    maxMemoryCost: 2 ** 19,
    maxTimeCost: 10,
    maxParallelism: 16,
    maxWork: 2 ** 22,
    maxPbkdf2Iterations: 2_000_000,
    minWork: 0,
    minPbkdf2Iterations: 0,
  }),
  browser: Object.freeze({
    maxMemoryCost: 2 ** 18,
    maxTimeCost: 10,
    maxParallelism: 16,
    maxWork: 2 ** 20,
    maxPbkdf2Iterations: 2_000_000,
    minWork: 0,
    minPbkdf2Iterations: 0,
  }),
} as const);

/** The instance's own costs, used to widen an omitted ceiling. */
interface OwnKdfCost {
  memoryCost: number;
  timeCost: number;
  parallelism: number;
  pbkdf2Iterations: number;
  legacyPbkdf2Iterations: number;
}

/** Per-field format-level maximum, used to reject an incoherent explicit limit. */
const LIMIT_FORMAT_CEILING: Readonly<
  Record<keyof ResolvedDecryptKdfLimits, number>
> = Object.freeze({
  maxMemoryCost: MAX_ARGON2_MEMORY_COST,
  maxTimeCost: MAX_ARGON2_TIME_COST,
  maxParallelism: MAX_ARGON2_PARALLELISM,
  maxWork: MAX_ARGON2_MEMORY_COST * MAX_ARGON2_TIME_COST,
  maxPbkdf2Iterations: MAX_PBKDF2_ITERATIONS,
  minWork: MAX_ARGON2_MEMORY_COST * MAX_ARGON2_TIME_COST,
  minPbkdf2Iterations: MAX_PBKDF2_ITERATIONS,
});

const CEILING_FIELDS = [
  'maxMemoryCost',
  'maxTimeCost',
  'maxParallelism',
  'maxWork',
  'maxPbkdf2Iterations',
] as const;

const FLOOR_FIELDS = ['minWork', 'minPbkdf2Iterations'] as const;

/**
 * Read one option from a caller-supplied object, ignoring a value that exists
 * only because `Object.prototype` carries it (prototype pollution). One of three
 * identical private copies; the one in `core.ts` documents the rule.
 */
function readOption<T extends object, K extends keyof T>(
  source: T,
  key: K
): T[K] | undefined {
  if (!Object.hasOwn(Object.prototype, key)) {
    return source[key];
  }
  let holder: object | null = source;
  while (holder !== null && holder !== Object.prototype) {
    if (Object.hasOwn(holder, key)) {
      return source[key];
    }
    holder = Object.getPrototypeOf(holder) as object | null;
  }
  return undefined;
}

/**
 * Is `key` the field in which a class keeps the option `name`? One of two
 * identical private copies; the one in `core.ts` documents the rule.
 */
function isFieldBehindGetter(
  source: object,
  key: string,
  name: string
): boolean {
  if (key.replaceAll('_', '') !== name || !key.includes(name)) {
    return false;
  }
  let holder: object | null = source;
  while (holder !== null && holder !== Object.prototype) {
    const found = Object.getOwnPropertyDescriptor(holder, name);
    if (found !== undefined) {
      return Object.hasOwn(found, 'get') && found.get !== undefined;
    }
    holder = Object.getPrototypeOf(holder) as object | null;
  }
  return false;
}

/**
 * Validate a caller-supplied {@link DecryptKdfLimits} and resolve every field
 * to a concrete number.
 *
 * Validation lives here rather than inline in the constructor, which is this
 * codebase's usual shape for option checking, because seven sub-fields times
 * two checks each would be some 120 lines of duplication for one option. The
 * error messages keep the house form: they interpolate the offending value,
 * name the bound, and say what to do.
 *
 * Resolution rule: a ceiling the caller omitted becomes
 * `max(defaults[field], the instance's own corresponding cost)`, so it never
 * refuses the instance's own output. A floor the caller omitted is taken from
 * `defaults` as it is. A field the caller set is used exactly as given — an
 * explicit limit is a deliberate policy statement and is never silently widened.
 *
 * `defaults` and `own` remain PRECONDITIONS of the caller: `defaults` should be
 * one of the frozen tables in {@link DEFAULT_DECRYPT_KDF_LIMITS} and `own`
 * should hold resolved, already-constructor-validated costs. The library's own
 * call site always passes a frozen table.
 *
 * **They are nonetheless checked, because this function is public and a
 * security control must not fail OPEN.** Until v1.9.0 a malformed `defaults` or
 * `own` passed from untyped JavaScript produced `NaN` ceilings, and since every
 * comparison against `NaN` is false the resulting policy accepted everything —
 * a documented precondition is an adequate contract for a private helper, but
 * not for an exported one whose job is to bound attacker-controlled work. Every
 * RESOLVED field is therefore asserted to be a finite non-negative integer, and
 * an incoherent one throws rather than silently disabling the policy. The check
 * is on the resolved object, so a `NaN` introduced through `Math.max` is caught
 * too; it deliberately does not re-validate `limits` (done above) or re-derive
 * satisfiability (done below).
 *
 * Each field of `limits` is read once, and a value inherited only from
 * `Object.prototype` counts as omitted. An own key that is not the name of a limit
 * is refused, because it would limit nothing while its author believes it does.
 * The one exception is the field behind a getter of a class, `_maxWork` behind
 * `get maxWork()`.
 *
 * @param limits - the caller's option value, or `undefined`; the only validated
 *   parameter
 * @param defaults - the runtime default table; must be one of the frozen tables
 *   in {@link DEFAULT_DECRYPT_KDF_LIMITS} (precondition, not validated)
 * @param own - this instance's own resolved KDF costs (precondition, not
 *   validated)
 * @throws CryptoError `INVALID_INPUT` `'INVALID_DECRYPT_KDF_LIMITS'` for a
 *   non-object, an unknown field, a non-integer, a non-positive ceiling, a
 *   negative floor, or a floor above its own ceiling (an unsatisfiable policy,
 *   caught at construction rather than on first decrypt)
 * @throws CryptoError `INVALID_INPUT` `'DECRYPT_KDF_LIMIT_TOO_LARGE'` for a
 *   ceiling above the corresponding wire-format cap, which could never bind
 */
export function resolveDecryptKdfLimits(
  limits: DecryptKdfLimits | undefined,
  defaults: ResolvedDecryptKdfLimits,
  own: OwnKdfCost
): ResolvedDecryptKdfLimits {
  if (limits !== undefined) {
    if (
      typeof limits !== 'object' ||
      limits === null ||
      Array.isArray(limits)
    ) {
      throw new CryptoError(
        'decryptKdfLimits must be a plain object of numeric limits',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_DECRYPT_KDF_LIMITS'
      );
    }
    const names = Object.keys(LIMIT_FORMAT_CEILING);
    for (const key of Object.keys(limits)) {
      if (
        !Object.hasOwn(LIMIT_FORMAT_CEILING, key) &&
        !names.some(name => isFieldBehindGetter(limits, key, name))
      ) {
        throw new CryptoError(
          `decryptKdfLimits has an unknown field ${JSON.stringify(key)}, which ` +
            `would limit nothing. The fields are: ${names.join(', ')}.`,
          CryptoErrorType.INVALID_INPUT,
          'INVALID_DECRYPT_KDF_LIMITS'
        );
      }
    }
  }

  // One read per field, kept as own keys: the value validated below is the
  // value used, and an omitted field cannot fall through to `Object.prototype`.
  const readLimit = (
    field: keyof ResolvedDecryptKdfLimits
  ): number | undefined =>
    limits === undefined ? undefined : readOption(limits, field);
  const supplied: Readonly<
    Record<keyof ResolvedDecryptKdfLimits, number | undefined>
  > = {
    maxMemoryCost: readLimit('maxMemoryCost'),
    maxTimeCost: readLimit('maxTimeCost'),
    maxParallelism: readLimit('maxParallelism'),
    maxWork: readLimit('maxWork'),
    maxPbkdf2Iterations: readLimit('maxPbkdf2Iterations'),
    minWork: readLimit('minWork'),
    minPbkdf2Iterations: readLimit('minPbkdf2Iterations'),
  };

  for (const field of [...CEILING_FIELDS, ...FLOOR_FIELDS]) {
    const value = supplied[field];
    if (value === undefined) {
      continue;
    }
    const isFloor = (FLOOR_FIELDS as readonly string[]).includes(field);
    if (!Number.isInteger(value) || (isFloor ? value < 0 : value <= 0)) {
      throw new CryptoError(
        `decryptKdfLimits.${field} must be a ${isFloor ? 'non-negative' : 'positive'} integer`,
        CryptoErrorType.INVALID_INPUT,
        'INVALID_DECRYPT_KDF_LIMITS'
      );
    }
    const ceiling = LIMIT_FORMAT_CEILING[field];
    if (value > ceiling) {
      throw new CryptoError(
        `decryptKdfLimits.${field} (${value}) exceeds the wire-format cap of ` +
          `${ceiling}. No ciphertext can carry a value above that cap, so this ` +
          `limit could never bind. Use a value between ${isFloor ? 0 : 1} and ${ceiling}.`,
        CryptoErrorType.INVALID_INPUT,
        'DECRYPT_KDF_LIMIT_TOO_LARGE'
      );
    }
  }

  const pick = (
    field: (typeof CEILING_FIELDS)[number],
    ownValue: number
  ): number => supplied[field] ?? Math.max(defaults[field], ownValue);

  const resolved: ResolvedDecryptKdfLimits = {
    maxMemoryCost: pick('maxMemoryCost', own.memoryCost),
    maxTimeCost: pick('maxTimeCost', own.timeCost),
    maxParallelism: pick('maxParallelism', own.parallelism),
    maxWork: pick('maxWork', own.memoryCost * own.timeCost),
    maxPbkdf2Iterations: pick(
      'maxPbkdf2Iterations',
      Math.max(own.pbkdf2Iterations, own.legacyPbkdf2Iterations)
    ),
    minWork: supplied.minWork ?? defaults.minWork,
    minPbkdf2Iterations:
      supplied.minPbkdf2Iterations ?? defaults.minPbkdf2Iterations,
  };

  // Fail CLOSED on an incoherent resolution. Reachable only by passing a
  // malformed `defaults`/`own` from untyped JavaScript — the library's own call
  // site cannot — but the failure mode if it were reachable is the worst
  // possible one for a security control: `NaN` ceilings compare false against
  // everything, so the policy would accept every ciphertext while appearing to
  // be in force. Checked on the RESOLVED values so a `NaN` arriving through
  // `Math.max` is caught as well.
  for (const field of [...CEILING_FIELDS, ...FLOOR_FIELDS]) {
    const value = resolved[field];
    if (!Number.isInteger(value) || value < 0) {
      throw new CryptoError(
        `decryptKdfLimits resolved to an unusable ${field} (${String(value)}). ` +
          'Every resolved limit must be a finite non-negative integer; a ' +
          'non-numeric value would make the policy accept every ciphertext. ' +
          'This means a malformed defaults table or instance cost was supplied ' +
          'to resolveDecryptKdfLimits.',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_DECRYPT_KDF_LIMITS'
      );
    }
  }

  // An unsatisfiable policy refuses every ciphertext; say so now rather than
  // on first decrypt. Checked on the RESOLVED values, because a floor can be
  // explicit while the ceiling it contradicts came from a default.
  //
  // The reachable work ceiling is the LOWER of `maxWork` and
  // `maxMemoryCost * maxTimeCost`: no header can exceed either, so a `minWork`
  // above their minimum is unsatisfiable even when it sits under `maxWork`
  // alone. Comparing against `maxWork` by itself would miss, for example,
  // `minWork: 2 ** 20` with `maxMemoryCost: 2 ** 12, maxTimeCost: 10`, whose
  // largest possible work is 40 960.
  const reachableMaxWork = Math.min(
    resolved.maxWork,
    resolved.maxMemoryCost * resolved.maxTimeCost
  );
  if (resolved.minWork > reachableMaxWork) {
    throw new CryptoError(
      `decryptKdfLimits.minWork (${resolved.minWork}) exceeds the largest work ` +
        `this policy can accept (${reachableMaxWork}, the lower of maxWork ` +
        `${resolved.maxWork} and maxMemoryCost x maxTimeCost ` +
        `${resolved.maxMemoryCost * resolved.maxTimeCost}); no ciphertext could ` +
        'satisfy both. Lower minWork, or raise maxWork / maxMemoryCost / maxTimeCost.',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_DECRYPT_KDF_LIMITS'
    );
  }
  if (resolved.minPbkdf2Iterations > resolved.maxPbkdf2Iterations) {
    throw new CryptoError(
      `decryptKdfLimits.minPbkdf2Iterations (${resolved.minPbkdf2Iterations}) ` +
        `exceeds the effective maxPbkdf2Iterations ` +
        `(${resolved.maxPbkdf2Iterations}); no ciphertext could satisfy both. ` +
        'Lower minPbkdf2Iterations or raise maxPbkdf2Iterations.',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_DECRYPT_KDF_LIMITS'
    );
  }

  return resolved;
}

/** The error for an argument of {@link assertKdfWithinDecryptLimits} it cannot use. */
function unusableLimitCheck(detail: string): CryptoError {
  return new CryptoError(
    `assertKdfWithinDecryptLimits cannot compare its arguments: ${detail}. ` +
      'Pass the `params` of a parsed header and the complete table that ' +
      '`getDecryptKdfLimits()` returns.',
    CryptoErrorType.INVALID_INPUT,
    'INVALID_DECRYPT_KDF_LIMITS'
  );
}

/**
 * Read `fields` of `source`, each exactly once, and refuse anything but a number.
 * Every comparison with `undefined` or `NaN` is false, so a limit that is missing
 * would accept every header. `Infinity` is a number, and means "no ceiling".
 *
 * The result has no prototype: an accessor planted on `Object.prototype` would
 * otherwise take the assignment and answer the read.
 */
function readNumbers<K extends string>(
  source: Readonly<Record<K, number>>,
  fields: readonly K[],
  argument: string
): Readonly<Record<K, number>> {
  const numbers = Object.create(null) as Record<K, number>;
  for (const field of fields) {
    const value: unknown = readOption(source, field);
    if (typeof value !== 'number' || Number.isNaN(value)) {
      throw unusableLimitCheck(`${argument}.${field} is not a number`);
    }
    numbers[field] = value;
  }
  return numbers;
}

/**
 * Throw unless a header's KDF parameters fall inside `limits`.
 *
 * Applied at every decrypt entry point that honours header-derived parameters,
 * BEFORE any key derivation, temp-file creation or cipher construction, so a
 * refused ciphertext costs a handful of integer comparisons. Values exactly AT
 * a ceiling are accepted; only strictly larger ones are refused. A floor of `0`
 * never fires.
 *
 * The message names WHICH ceiling fired, the offending value and the effective
 * limit, because five ceilings can refuse the same ciphertext and an operator
 * who raises one only to be stopped by another needs to know which.
 *
 * Both arguments must be usable: a table with all seven limits, and `params` of a
 * known `kind` with a number for each cost. Anything else is refused with
 * `INVALID_DECRYPT_KDF_LIMITS`, whatever the two code arguments say, because a
 * comparison with a missing value or `NaN` is always false, so that limit would
 * refuse nothing. The same goes for costs whose product is `NaN` (`Infinity` times
 * `0`). Each field is read once, and one that only `Object.prototype` carries
 * counts as missing.
 *
 * It is still a policy check and does not repeat what `parseHeader` and the v2
 * container parser have done: that a cost is an integer, positive, within the
 * wire-format caps and above the RFC 9106 floor is not checked here.
 *
 * @param params - KDF parameters decoded from an untrusted header
 * @param limits - the resolved per-instance budget
 * @param exceedsCode - `CryptoError` code for an over-budget header; defaults
 *   to `'KDF_COST_EXCEEDS_DECRYPT_LIMITS'`, which every v1 call site in this
 *   library uses (the v2 container paths pass the `CONTAINER_`-prefixed form)
 * @param belowCode - `CryptoError` code for a header under an opt-in floor;
 *   defaults to `'KDF_COST_BELOW_DECRYPT_MINIMUM'`
 * @throws CryptoError `INVALID_INPUT` when a parameter is outside the budget
 * @throws CryptoError `INVALID_INPUT` `'INVALID_DECRYPT_KDF_LIMITS'` when an
 *   argument is unusable, as described above
 */
export function assertKdfWithinDecryptLimits(
  params: KdfHeaderParams,
  limits: ResolvedDecryptKdfLimits,
  exceedsCode: string = 'KDF_COST_EXCEEDS_DECRYPT_LIMITS',
  belowCode: string = 'KDF_COST_BELOW_DECRYPT_MINIMUM'
): void {
  const refuse = (detail: string, code: string): never => {
    throw new CryptoError(
      `This ciphertext's header asks for more key-derivation work than this ` +
        `manager accepts: ${detail}. The parameters travel in the ciphertext ` +
        'and are not authenticated until after the key is derived, so they are ' +
        'bounded before any work happens. Raise the corresponding ' +
        '`decryptKdfLimits` option if this ciphertext is trusted.',
      CryptoErrorType.INVALID_INPUT,
      code
    );
  };

  for (const [argument, value] of Object.entries({ params, limits })) {
    if (typeof value !== 'object' || value === null) {
      throw unusableLimitCheck(`${argument} is not an object`);
    }
  }
  const budget = readNumbers(
    limits,
    [...CEILING_FIELDS, ...FLOOR_FIELDS],
    'limits'
  );
  const kind: unknown = readOption(params, 'kind');

  if (kind === 'argon2id') {
    const { memoryCost, timeCost, parallelism } = readNumbers(
      params as Argon2idHeaderParams,
      ['memoryCost', 'timeCost', 'parallelism'],
      'params'
    );
    if (memoryCost > budget.maxMemoryCost) {
      refuse(
        `memoryCost ${memoryCost} KiB exceeds maxMemoryCost ${budget.maxMemoryCost} KiB`,
        exceedsCode
      );
    }
    if (timeCost > budget.maxTimeCost) {
      refuse(
        `timeCost ${timeCost} exceeds maxTimeCost ${budget.maxTimeCost}`,
        exceedsCode
      );
    }
    if (parallelism > budget.maxParallelism) {
      refuse(
        `parallelism ${parallelism} exceeds maxParallelism ${budget.maxParallelism}`,
        exceedsCode
      );
    }
    const work = memoryCost * timeCost;
    // `Infinity * 0`: each cost is a number, but no limit could stop the product.
    if (Number.isNaN(work)) {
      throw unusableLimitCheck('params.memoryCost x params.timeCost is NaN');
    }
    if (work > budget.maxWork) {
      refuse(
        `work (memoryCost x timeCost) ${work} KiB-passes exceeds maxWork ` +
          `${budget.maxWork} KiB-passes`,
        exceedsCode
      );
    }
    if (budget.minWork > 0 && work < budget.minWork) {
      throw new CryptoError(
        `This ciphertext's header asks for LESS key-derivation work than this ` +
          `manager accepts: work (memoryCost x timeCost) ${work} KiB-passes is ` +
          `below minWork ${budget.minWork} KiB-passes. A deliberately cheap ` +
          'ciphertext removes the KDF cost that rate-limits guessing against a ' +
          'held passphrase. Lower `decryptKdfLimits.minWork` if this ciphertext ' +
          'is trusted.',
        CryptoErrorType.INVALID_INPUT,
        belowCode
      );
    }
    return;
  }

  if (kind !== 'pbkdf2-sha256') {
    throw unusableLimitCheck('params.kind is not a known key derivation');
  }
  const { iterations } = readNumbers(
    params as Pbkdf2HeaderParams,
    ['iterations'],
    'params'
  );
  if (iterations > budget.maxPbkdf2Iterations) {
    refuse(
      `PBKDF2 iterations ${iterations} exceeds maxPbkdf2Iterations ` +
        `${budget.maxPbkdf2Iterations}`,
      exceedsCode
    );
  }
  if (
    budget.minPbkdf2Iterations > 0 &&
    iterations < budget.minPbkdf2Iterations
  ) {
    throw new CryptoError(
      `This ciphertext's header asks for LESS key-derivation work than this ` +
        `manager accepts: PBKDF2 iterations ${iterations} is below ` +
        `minPbkdf2Iterations ${budget.minPbkdf2Iterations}. Lower ` +
        '`decryptKdfLimits.minPbkdf2Iterations` if this ciphertext is trusted.',
      CryptoErrorType.INVALID_INPUT,
      belowCode
    );
  }
}

/**
 * Throw unless `byteLength` fits within a single AES-GCM invocation.
 *
 * Applied at every AES-GCM entry point in the library (in-memory bytes, the
 * low-level `Buffer` primitives, and all four streaming file paths) so an
 * oversized payload is refused BEFORE any key derivation, temp-file creation
 * or cipher construction happens. Values at exactly
 * {@link MAX_GCM_PLAINTEXT_BYTES} are accepted; only strictly larger ones
 * are refused.
 *
 * This is a bound check, not an input validator: `byteLength` is a
 * PRECONDITION of the caller and must be a non-negative finite integer (in
 * this library it is always a `Uint8Array`/`Buffer` `.length` or an
 * `fs.Stats.size`, both of which satisfy that by construction). A `NaN`,
 * negative or fractional argument is not diagnosed — it simply compares
 * false and returns — so do not use this function to sanitise untrusted
 * numbers.
 *
 * @param byteLength - plaintext (or ciphertext body) length in bytes; must be
 *   a non-negative finite integer (see above)
 * @param code - `CryptoError` code to report; defaults to
 *   `'DATA_TOO_LARGE_FOR_GCM'`, the code every call site in this library uses
 * @throws CryptoError `INVALID_INPUT` when `byteLength` exceeds the bound
 */
export function assertGcmPlaintextLimit(
  byteLength: number,
  code: string = 'DATA_TOO_LARGE_FOR_GCM'
): void {
  if (byteLength > MAX_GCM_PLAINTEXT_BYTES) {
    throw new CryptoError(
      `Data is too large for a single AES-GCM invocation: ${byteLength} bytes ` +
        `exceeds the ${MAX_GCM_PLAINTEXT_BYTES}-byte limit set by NIST SP 800-38D ` +
        'section 5.2.1.1. Beyond it the 32-bit GCM block counter wraps and the ' +
        'ciphertext loses both confidentiality and authenticity.',
      CryptoErrorType.INVALID_INPUT,
      code
    );
  }
}

/**
 * KDF identifier as it appears in the header.
 */
export type KdfId = typeof KDF_ID_ARGON2ID | typeof KDF_ID_PBKDF2_SHA256;

/**
 * Parsed Argon2id parameters from a header.
 */
export interface Argon2idHeaderParams {
  kind: 'argon2id';
  memoryCost: number;
  timeCost: number;
  parallelism: number;
}

/**
 * Parsed PBKDF2-SHA256 parameters from a header.
 */
export interface Pbkdf2HeaderParams {
  kind: 'pbkdf2-sha256';
  iterations: number;
}

/**
 * Decoded KDF parameter block. Discriminate by `kind`.
 */
export type KdfHeaderParams = Argon2idHeaderParams | Pbkdf2HeaderParams;

/**
 * Result of parsing a v1 or v3 header.
 */
export interface ParsedHeader {
  /** Format version: {@link FORMAT_VERSION} or {@link FORMAT_VERSION_COMMITTED}. */
  version: number;
  /** KDF identifier. */
  kdfId: KdfId;
  /** Decoded KDF parameters. */
  params: KdfHeaderParams;
  /** Total bytes consumed by the header (always HEADER_LENGTH). */
  headerLen: number;
}

/**
 * Construct a big-endian {@link DataView} over the meaningful region of a
 * byte array.
 *
 * **Why the explicit `byteOffset`/`byteLength`:** a `Uint8Array` may be a
 * window into a larger, shared backing store (some runtimes pool small
 * byte-array allocations, and `subarray()` produces views with a non-zero
 * `byteOffset`). A bare `new DataView(bytes.buffer)` would read from the start
 * of the whole backing store — silently corrupting every read/write. Passing
 * `bytes.byteOffset` and `bytes.byteLength` binds the view to exactly this
 * array's region.
 */
function viewOf(bytes: Uint8Array): DataView {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

/**
 * Detect whether a byte array begins with the magic bytes ("HPCR").
 *
 * Performs a bounds-checked, O(MAGIC_LENGTH) compare and never reads past
 * the end of the input, so it is safe to call on arbitrarily small inputs.
 *
 * @param buf - candidate ciphertext bytes
 * @returns true if `buf` starts with the magic, false otherwise
 */
export function hasMagic(buf: Uint8Array): boolean {
  if (!(buf instanceof Uint8Array) || buf.length < MAGIC_LENGTH) {
    return false;
  }
  for (let i = 0; i < MAGIC_LENGTH; i += 1) {
    if (buf[i] !== MAGIC[i]) {
      return false;
    }
  }
  return true;
}

/** Whether {@link parseHeader} reads headers of this version. */
function isReadableVersion(version: number): boolean {
  return version === FORMAT_VERSION || version === FORMAT_VERSION_COMMITTED;
}

function validateU32(value: number, field: string): number {
  if (!Number.isInteger(value) || value < 0 || value > U32_MAX) {
    throw new CryptoError(
      `Invalid ${field}: must be an unsigned 32-bit integer (0..${U32_MAX})`,
      CryptoErrorType.INVALID_INPUT,
      'INVALID_HEADER_PARAM'
    );
  }
  return value;
}

function validateU16(value: number, field: string): number {
  if (!Number.isInteger(value) || value < 0 || value > U16_MAX) {
    throw new CryptoError(
      `Invalid ${field}: must be an unsigned 16-bit integer (0..${U16_MAX})`,
      CryptoErrorType.INVALID_INPUT,
      'INVALID_HEADER_PARAM'
    );
  }
  return value;
}

/**
 * Pack the 6-byte fixed prefix + 16-byte KDF parameter block into a 22-byte
 * `Uint8Array` suitable for prepending to ciphertext.
 *
 * Validates that all parameters fit their declared widths (u32/u16) and
 * throws CryptoError on overflow rather than silently truncating.
 *
 * @param kdfId - 0 (Argon2id) or 1 (PBKDF2-SHA256)
 * @param params - KDF parameters; must match the `kdfId`
 * @param version - format version to write; {@link FORMAT_VERSION} when omitted
 * @returns 22-byte header bytes
 * @throws CryptoError if `kdfId` or `version` is unknown or params are out of
 *   range
 */
export function packHeader(
  kdfId: KdfId,
  params: KdfHeaderParams,
  version:
    typeof FORMAT_VERSION | typeof FORMAT_VERSION_COMMITTED = FORMAT_VERSION
): Uint8Array {
  // Checked before it is written, because `setUint8` keeps only the low byte and
  // would turn 0x103 into 0x03.
  if (!isReadableVersion(version)) {
    throw new CryptoError(
      `Unknown ciphertext format version: ${String(version)}`,
      CryptoErrorType.INVALID_INPUT,
      'UNSUPPORTED_VERSION'
    );
  }
  const buf = new Uint8Array(HEADER_LENGTH);
  const view = viewOf(buf);
  buf.set(MAGIC, 0);
  view.setUint8(MAGIC_LENGTH, version);
  view.setUint8(MAGIC_LENGTH + VERSION_LENGTH, kdfId);

  const paramsOffset = MAGIC_LENGTH + VERSION_LENGTH + KDF_ID_LENGTH;

  if (kdfId === KDF_ID_ARGON2ID) {
    if (params.kind !== 'argon2id') {
      throw new CryptoError(
        `Header KDF mismatch: kdfId=${kdfId} but params.kind=${params.kind}`,
        CryptoErrorType.INVALID_INPUT,
        'HEADER_KDF_MISMATCH'
      );
    }
    view.setUint32(
      paramsOffset,
      validateU32(params.memoryCost, 'memoryCost'),
      false
    );
    view.setUint32(
      paramsOffset + 4,
      validateU32(params.timeCost, 'timeCost'),
      false
    );
    view.setUint16(
      paramsOffset + 8,
      validateU16(params.parallelism, 'parallelism'),
      false
    );
    // Remaining 6 bytes are already zero from `new Uint8Array`.
  } else if (kdfId === KDF_ID_PBKDF2_SHA256) {
    if (params.kind !== 'pbkdf2-sha256') {
      throw new CryptoError(
        `Header KDF mismatch: kdfId=${kdfId} but params.kind=${params.kind}`,
        CryptoErrorType.INVALID_INPUT,
        'HEADER_KDF_MISMATCH'
      );
    }
    view.setUint32(
      paramsOffset,
      validateU32(params.iterations, 'iterations'),
      false
    );
    // Remaining 12 bytes are already zero from `new Uint8Array`.
  } else {
    throw new CryptoError(
      `Unknown KDF identifier: ${kdfId as number}`,
      CryptoErrorType.INVALID_INPUT,
      'UNSUPPORTED_KDF'
    );
  }

  return buf;
}

/**
 * Parse a v1 or v3 header from the start of a byte array.
 *
 * The two differ only in the version byte, and every check below applies to both.
 * What follows the header does differ, so look at the returned `version` before
 * reading on.
 *
 * The array is read through a bounds-checked {@link DataView} so any
 * truncated input fails fast with a CryptoError rather than producing
 * garbage.
 *
 * **DoS-bound enforcement.** Parameters are also capped against the upper
 * bounds in {@link MAX_ARGON2_MEMORY_COST}, {@link MAX_ARGON2_TIME_COST},
 * {@link MAX_ARGON2_PARALLELISM}, and {@link MAX_PBKDF2_ITERATIONS}. A
 * malicious ciphertext that requests pathologically large KDF work (e.g.
 * memoryCost = 4 GiB or iterations = 100M) is rejected with
 * {@link CryptoErrorType.INVALID_INPUT} / `KDF_PARAMS_OUT_OF_BOUNDS` BEFORE
 * the parse returns, so the call site can never invoke `argon2.hash` /
 * `crypto.pbkdf2Sync` with the malicious values. This applies equally to
 * the decrypt path AND to `inspectHeader` (which calls `parseHeader`), so
 * tooling cannot be tricked into reporting one set of parameters while the
 * actual decrypt path catches a different limit.
 *
 * Caps are deliberately conservative — well above any legitimate caller's
 * needs — and are NOT user-configurable for this reason: the goal is
 * "untrusted-input DoS protection", not "match the decrypt-time KDF cost".
 *
 * **Argon2id cross-field floor.** For Argon2id headers, the parser also
 * enforces RFC 9106 §3.1's mandatory `memoryCost >= 8 * parallelism` floor.
 * The `CryptoManager` constructor enforces the same floor (code
 * `MEMORY_COST_TOO_SMALL`), so no legitimately-produced ciphertext can
 * carry sub-floor params. Without this check, a crafted header with e.g.
 * `memoryCost=8, parallelism=64` would pass all per-field guards, reach
 * `argon2.hash`, and surface as `ENCRYPTION_FAILED / KEY_DERIVATION_FAILED`
 * — an encryption-typed error on a decryption operation. The floor uses
 * `DECRYPTION_FAILED / INVALID_HEADER_PARAM` (same type/code as the
 * zero/negative-param check) so `legacyMode: 'auto'` falls through to the
 * v0 recovery path identically to other malformed-param cases.
 *
 * @param buf - byte array that begins with the header (must contain the magic)
 * @returns parsed header (version, kdfId, params, total bytes consumed)
 * @throws CryptoError on missing/short header, unknown version, unknown KDF,
 *   KDF parameters that exceed the documented upper bounds, or an Argon2id
 *   `memoryCost`/`parallelism` pair that violates the RFC 9106 §3.1 floor
 */
export function parseHeader(buf: Uint8Array): ParsedHeader {
  if (!(buf instanceof Uint8Array)) {
    throw new CryptoError(
      'parseHeader: input must be a Uint8Array',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_HEADER_INPUT'
    );
  }
  if (buf.length < HEADER_LENGTH) {
    throw new CryptoError(
      `Header too short: expected at least ${HEADER_LENGTH} bytes, got ${buf.length}`,
      CryptoErrorType.INVALID_INPUT,
      'TRUNCATED_HEADER'
    );
  }
  if (!hasMagic(buf)) {
    throw new CryptoError(
      'Missing or invalid magic bytes (expected "HPCR")',
      CryptoErrorType.DECRYPTION_FAILED,
      'INVALID_MAGIC'
    );
  }

  const view = viewOf(buf);
  const version = view.getUint8(MAGIC_LENGTH);
  if (!isReadableVersion(version)) {
    throw new CryptoError(
      `Unsupported ciphertext format version: 0x${version
        .toString(16)
        .padStart(2, '0')} (this build reads headers of version 0x01 and 0x03)`,
      CryptoErrorType.DECRYPTION_FAILED,
      'UNSUPPORTED_VERSION'
    );
  }

  const kdfIdRaw = view.getUint8(MAGIC_LENGTH + VERSION_LENGTH);
  const paramsOffset = MAGIC_LENGTH + VERSION_LENGTH + KDF_ID_LENGTH;

  let params: KdfHeaderParams;
  let kdfId: KdfId;
  if (kdfIdRaw === KDF_ID_ARGON2ID) {
    kdfId = KDF_ID_ARGON2ID;
    const memoryCost = view.getUint32(paramsOffset, false);
    const timeCost = view.getUint32(paramsOffset + 4, false);
    const parallelism = view.getUint16(paramsOffset + 8, false);

    if (memoryCost <= 0 || timeCost <= 0 || parallelism <= 0) {
      throw new CryptoError(
        'Argon2id header parameters must all be positive',
        CryptoErrorType.DECRYPTION_FAILED,
        'INVALID_HEADER_PARAM'
      );
    }
    // Reject pathologically-large parameters that would let an attacker
    // pin gigabytes of RAM or burn CPU for minutes per decrypt call.
    // Bounds are conservative (well above the documented `ULTRA` tier);
    // see MAX_ARGON2_* constants for rationale.
    if (
      memoryCost > MAX_ARGON2_MEMORY_COST ||
      timeCost > MAX_ARGON2_TIME_COST ||
      parallelism > MAX_ARGON2_PARALLELISM
    ) {
      throw new CryptoError(
        `Argon2id header parameters exceed accepted bounds (memoryCost <= ${MAX_ARGON2_MEMORY_COST}, ` +
          `timeCost <= ${MAX_ARGON2_TIME_COST}, parallelism <= ${MAX_ARGON2_PARALLELISM}). ` +
          `Got memoryCost=${memoryCost}, timeCost=${timeCost}, parallelism=${parallelism}.`,
        CryptoErrorType.INVALID_INPUT,
        'KDF_PARAMS_OUT_OF_BOUNDS'
      );
    }
    // Argon2id RFC 9106 §3.1 cross-field constraint: memoryCost >= 8 * parallelism.
    // The constructor enforces the same floor (MEMORY_COST_TOO_SMALL), so no
    // legitimately-produced ciphertext can carry sub-floor params. Without this
    // check, a crafted header (e.g. memoryCost=8, parallelism=64) passes all
    // per-field guards, reaches argon2.hash, and surfaces as
    // ENCRYPTION_FAILED / KEY_DERIVATION_FAILED — an encryption-typed error
    // on a decryption operation. Using DECRYPTION_FAILED / INVALID_HEADER_PARAM
    // (same type/code as the zero/negative-param check above) means
    // legacyMode 'auto' falls through to the v0 recovery path, and
    // strict/reject modes re-throw immediately — both without ENCRYPTION_FAILED.
    const argon2MemFloor = 8 * parallelism;
    if (memoryCost < argon2MemFloor) {
      throw new CryptoError(
        `Argon2id memoryCost (${memoryCost}) must be at least 8 * parallelism ` +
          `(${argon2MemFloor} = 8 × ${parallelism})`,
        CryptoErrorType.DECRYPTION_FAILED,
        'INVALID_HEADER_PARAM'
      );
    }
    params = {
      kind: 'argon2id',
      memoryCost,
      timeCost,
      parallelism,
    };
  } else if (kdfIdRaw === KDF_ID_PBKDF2_SHA256) {
    kdfId = KDF_ID_PBKDF2_SHA256;
    const iterations = view.getUint32(paramsOffset, false);
    if (iterations <= 0) {
      throw new CryptoError(
        'PBKDF2 iterations must be positive',
        CryptoErrorType.DECRYPTION_FAILED,
        'INVALID_HEADER_PARAM'
      );
    }
    if (iterations > MAX_PBKDF2_ITERATIONS) {
      throw new CryptoError(
        `PBKDF2 iterations exceeds accepted bound (iterations <= ${MAX_PBKDF2_ITERATIONS}). ` +
          `Got iterations=${iterations}.`,
        CryptoErrorType.INVALID_INPUT,
        'KDF_PARAMS_OUT_OF_BOUNDS'
      );
    }
    params = {
      kind: 'pbkdf2-sha256',
      iterations,
    };
  } else {
    throw new CryptoError(
      `Unknown KDF identifier in header: 0x${kdfIdRaw
        .toString(16)
        .padStart(2, '0')}`,
      CryptoErrorType.DECRYPTION_FAILED,
      'UNSUPPORTED_KDF'
    );
  }

  return {
    version,
    kdfId,
    params,
    headerLen: HEADER_LENGTH,
  };
}
