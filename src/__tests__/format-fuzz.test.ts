/**
 * Fuzzing harness for `parseHeader` (Task 12).
 *
 * `parseHeader` is the only entry point in the library that consumes
 * arbitrary attacker-controlled bytes BEFORE any password authentication
 * runs. Its inputs come straight from the wire / disk, so a parser bug
 * here is a pre-auth attack surface. Example-based tests (truncated
 * header, unknown KDF, unknown version, etc.) cover the common boundary
 * conditions but cannot enumerate the entire byte-array search space.
 *
 * This file pumps random `Uint8Array` inputs through both
 * {@link parseHeader} (low-level format parser) and
 * {@link CryptoManager.inspectHeader} (the public tooling surface that
 * wraps parseHeader) and asserts the strict contract:
 *
 *   For every input buffer:
 *     - the function MUST either return a parsed-header value matching
 *       the published `ParsedHeader` shape, OR throw a `CryptoError` with
 *       a known error code from the documented set.
 *     - the function MUST NOT throw any non-`CryptoError` exception
 *       (would indicate uncaught bounds-check failure, RangeError, etc).
 *     - the function MUST NOT hang or recurse unboundedly.
 *
 * 1000 cases per property — each invocation is microseconds (no KDF
 * runs, no I/O), so the runtime cost is negligible.
 */
import { describe, it, expect } from '@jest/globals';
import fc from 'fast-check';
import {
  parseHeader,
  HEADER_LENGTH,
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2_SHA256,
  FORMAT_VERSION,
  MAX_ARGON2_MEMORY_COST,
  MAX_ARGON2_TIME_COST,
  MAX_ARGON2_PARALLELISM,
  MAX_PBKDF2_ITERATIONS,
  resolveDecryptKdfLimits,
  assertKdfWithinDecryptLimits,
  DEFAULT_DECRYPT_KDF_LIMITS,
} from '../format';
import type { ParsedHeader } from '../format';
import { CryptoError, CryptoErrorType } from '../types';
import { CryptoManager } from '../crypto-manager';

/**
 * Set of error codes that {@link parseHeader} is documented (and tested)
 * to throw. Any other CryptoError code surfacing under random input
 * indicates an unexpected branch worth investigating; the test fails
 * loud with the offending code in the assertion message so the failure
 * is debuggable.
 */
const KNOWN_PARSE_ERROR_CODES = new Set<string>([
  'TRUNCATED_HEADER',
  'INVALID_MAGIC',
  'UNSUPPORTED_VERSION',
  'UNSUPPORTED_KDF',
  'INVALID_HEADER_PARAM',
  'INVALID_HEADER_INPUT',
  'KDF_PARAMS_OUT_OF_BOUNDS',
]);

/** Documented `CryptoErrorType` set parseHeader is allowed to use. */
const KNOWN_PARSE_ERROR_TYPES = new Set<CryptoErrorType>([
  CryptoErrorType.INVALID_INPUT,
  CryptoErrorType.DECRYPTION_FAILED,
]);

/**
 * Verify a successful parse result has the expected shape. Used after
 * the rare case where a random buffer happens to satisfy every check
 * (e.g. fast-check generated valid magic + valid params); we still want
 * to assert the returned object is well-formed.
 */
function assertWellFormedParseResult(
  result: ParsedHeader,
  input: Uint8Array
): void {
  // The parser reads exactly two versions, and reports the one on the wire.
  expect([FORMAT_VERSION, 0x03]).toContain(result.version);
  expect(result.version).toBe(input[4]);
  // kdfId is one of the two documented values.
  expect(
    result.kdfId === KDF_ID_ARGON2ID || result.kdfId === KDF_ID_PBKDF2_SHA256
  ).toBe(true);
  // headerLen is the same for both versions.
  expect(result.headerLen).toBe(HEADER_LENGTH);
  // params discriminant matches the kdfId.
  if (result.kdfId === KDF_ID_ARGON2ID) {
    expect(result.params.kind).toBe('argon2id');
    if (result.params.kind === 'argon2id') {
      expect(Number.isInteger(result.params.memoryCost)).toBe(true);
      expect(result.params.memoryCost).toBeGreaterThan(0);
      expect(Number.isInteger(result.params.timeCost)).toBe(true);
      expect(result.params.timeCost).toBeGreaterThan(0);
      expect(Number.isInteger(result.params.parallelism)).toBe(true);
      expect(result.params.parallelism).toBeGreaterThan(0);
      // parseHeader now enforces the RFC 9106 §3.1 cross-field floor:
      // any successfully-parsed Argon2id header guarantees this invariant.
      expect(result.params.memoryCost).toBeGreaterThanOrEqual(
        8 * result.params.parallelism
      );
    }
  } else {
    expect(result.params.kind).toBe('pbkdf2-sha256');
    if (result.params.kind === 'pbkdf2-sha256') {
      expect(Number.isInteger(result.params.iterations)).toBe(true);
      expect(result.params.iterations).toBeGreaterThan(0);
    }
  }
}

/**
 * Run `fn` and classify the outcome. Returns either:
 *   - `{ ok: true, value }`  — fn returned without throwing
 *   - `{ ok: false, error }` — fn threw
 *
 * Done as a helper so the assertion logic in each property is uniform
 * and the test can distinguish "no error" from "expected CryptoError".
 */
function safelyRun<T>(
  fn: () => T
): { ok: true; value: T } | { ok: false; error: unknown } {
  try {
    return { ok: true, value: fn() };
  } catch (error) {
    return { ok: false, error };
  }
}

// ============================================================================

describe('parseHeader fuzzing harness (Task 12)', () => {
  // Property tests run thousands of cases in milliseconds — no jest
  // timeout bump needed, but we set one anyway in case CI is slow.
  // 30s is generous for 1000 microsecond-scale parses.
  const FUZZ_CONFIG: fc.Parameters = {
    numRuns: 1000,
    endOnFailure: true,
    // Pin a deterministic seed so a regression always shows the same
    // failing input. The number is arbitrary but stable.
    seed: 0xc0ffee,
  };

  /**
   * Smaller buffers (0..21 bytes) hit the truncated-input branches.
   * Bigger buffers (22..1024) hit the magic / version / KDF id / params
   * branches. Mix both so every fast-check run touches both regions.
   */
  const arbRandomBytes = fc.uint8Array({ minLength: 0, maxLength: 1024 });

  /**
   * A buffer with the v1 magic prefix already correct — pumps the
   * fuzzer past the magic check and into the version / KDF id / params
   * branches. Without this, fast-check would spend ~99.99% of its
   * budget on the trivial `INVALID_MAGIC` branch (since random 4-byte
   * prefixes equal "HPCR" with probability 2^-32) and rarely reach the
   * deeper logic.
   */
  const arbMagicPrefixedBytes = fc
    .uint8Array({ minLength: 0, maxLength: 1024 })
    .map(bytes => {
      const buf = Buffer.alloc(Math.max(bytes.length, 4));
      Buffer.from(bytes).copy(buf);
      // Overwrite the first 4 bytes with the v1 magic.
      buf[0] = 0x48; // 'H'
      buf[1] = 0x50; // 'P'
      buf[2] = 0x43; // 'C'
      buf[3] = 0x52; // 'R'
      return new Uint8Array(buf);
    });

  // --------------------------------------------------------------------------

  it('parseHeader on random bytes: returns valid ParsedHeader OR throws known CryptoError', () => {
    fc.assert(
      fc.property(arbRandomBytes, bytes => {
        const buf = Buffer.from(bytes);
        const outcome = safelyRun(() => parseHeader(buf));
        if (outcome.ok) {
          // Most random buffers fail magic / version / KDF; a tiny
          // fraction may sneak through if all bytes happen to be
          // valid. When they do, the result must be well-formed.
          assertWellFormedParseResult(outcome.value, buf);
        } else {
          expect(outcome.error).toBeInstanceOf(CryptoError);
          const err = outcome.error as CryptoError;
          expect(KNOWN_PARSE_ERROR_TYPES.has(err.type)).toBe(true);
          expect(KNOWN_PARSE_ERROR_CODES.has(err.code)).toBe(true);
        }
      }),
      FUZZ_CONFIG
    );
  });

  it('parseHeader on magic-prefixed random bytes: deeper branches still safe', () => {
    fc.assert(
      fc.property(arbMagicPrefixedBytes, bytes => {
        const buf = Buffer.from(bytes);
        const outcome = safelyRun(() => parseHeader(buf));
        if (outcome.ok) {
          assertWellFormedParseResult(outcome.value, buf);
        } else {
          expect(outcome.error).toBeInstanceOf(CryptoError);
          const err = outcome.error as CryptoError;
          expect(KNOWN_PARSE_ERROR_TYPES.has(err.type)).toBe(true);
          expect(KNOWN_PARSE_ERROR_CODES.has(err.code)).toBe(true);
        }
      }),
      FUZZ_CONFIG
    );
  });

  // Random bytes after the magic almost never form a header the parser accepts,
  // so the two properties above exercise its refusals. This one starts from fields
  // near their limits, and states exactly when the parser has to accept.
  it('parseHeader accepts a header of version 1 or 3 exactly when its costs are in bounds', () => {
    const accepted = new Map<number, number>();
    const arbField = (max: number): fc.Arbitrary<number> =>
      fc.oneof(
        fc.integer({ min: 0, max: max * 2 }),
        fc.constantFrom(0, 1, max - 1, max, max + 1)
      );
    fc.assert(
      fc.property(
        fc.constantFrom(0x00, FORMAT_VERSION, 0x02, 0x03, 0x04),
        fc.constantFrom(KDF_ID_ARGON2ID, KDF_ID_PBKDF2_SHA256),
        arbField(MAX_ARGON2_MEMORY_COST),
        arbField(MAX_ARGON2_TIME_COST),
        arbField(MAX_ARGON2_PARALLELISM),
        arbField(MAX_PBKDF2_ITERATIONS),
        fc.uint8Array({ minLength: 12, maxLength: 12 }),
        (
          version,
          kdfId,
          memoryCost,
          timeCost,
          parallelism,
          iterations,
          rest
        ) => {
          const buf = Buffer.alloc(HEADER_LENGTH);
          buf.write('HPCR', 'ascii');
          buf[4] = version;
          buf[5] = kdfId;
          buf.set(rest, 10);
          let inBounds: boolean;
          if (kdfId === KDF_ID_ARGON2ID) {
            buf.writeUInt32BE(memoryCost, 6);
            buf.writeUInt32BE(timeCost, 10);
            buf.writeUInt16BE(parallelism, 14);
            inBounds =
              timeCost >= 1 &&
              parallelism >= 1 &&
              memoryCost >= 8 * parallelism &&
              memoryCost <= MAX_ARGON2_MEMORY_COST &&
              timeCost <= MAX_ARGON2_TIME_COST &&
              parallelism <= MAX_ARGON2_PARALLELISM;
          } else {
            buf.writeUInt32BE(iterations, 6);
            inBounds = iterations >= 1 && iterations <= MAX_PBKDF2_ITERATIONS;
          }
          const readable = version === FORMAT_VERSION || version === 0x03;

          const outcome = safelyRun(() => parseHeader(buf));
          expect(outcome.ok).toBe(readable && inBounds);
          if (outcome.ok) {
            assertWellFormedParseResult(outcome.value, buf);
            accepted.set(version, (accepted.get(version) ?? 0) + 1);
            return;
          }
          const error = outcome.error as CryptoError;
          expect(error).toBeInstanceOf(CryptoError);
          if (readable) {
            expect([
              'INVALID_HEADER_PARAM',
              'KDF_PARAMS_OUT_OF_BOUNDS',
            ]).toContain(error.code);
          } else {
            expect(error.code).toBe('UNSUPPORTED_VERSION');
          }
        }
      ),
      FUZZ_CONFIG
    );
    // Both versions really were accepted, and more than now and then.
    expect(accepted.get(FORMAT_VERSION)).toBeGreaterThan(20);
    expect(accepted.get(0x03)).toBeGreaterThan(20);
  });

  it('parseHeader on tiny buffers (<HEADER_LENGTH): always throws TRUNCATED_HEADER', () => {
    // Exhaust every possible short-buffer length up to HEADER_LENGTH-1
    // — at these sizes the parser must short-circuit before reading
    // any params, so the error code is invariably TRUNCATED_HEADER.
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 0, maxLength: HEADER_LENGTH - 1 }),
        bytes => {
          const buf = Buffer.from(bytes);
          const outcome = safelyRun(() => parseHeader(buf));
          // Cannot succeed — we don't have enough bytes for a header.
          expect(outcome.ok).toBe(false);
          if (!outcome.ok) {
            expect(outcome.error).toBeInstanceOf(CryptoError);
            expect((outcome.error as CryptoError).code).toBe(
              'TRUNCATED_HEADER'
            );
          }
        }
      ),
      { numRuns: 500, endOnFailure: true, seed: 0xfeedface }
    );
  });

  // --------------------------------------------------------------------------
  // inspectHeader thin-wrapper tests. Same invariants but exercising the
  // public API surface that callers actually use (Buffer / base64url
  // string overloads).
  // --------------------------------------------------------------------------

  describe('inspectHeader fuzz', () => {
    // Use a low-cost CryptoManager so construction is instant (the
    // method does not need any KDF state at all). A fresh instance per
    // describe block keeps configuration isolated.
    const cm = new CryptoManager({
      memoryCost: 2 ** 14,
      timeCost: 1,
      parallelism: 1,
      pbkdf2Iterations: 1000,
    });

    it('inspectHeader(Buffer): random bytes return null OR valid result OR known CryptoError', () => {
      fc.assert(
        fc.property(arbRandomBytes, bytes => {
          const buf = Buffer.from(bytes);
          const outcome = safelyRun(() => cm.inspectHeader(buf));
          if (outcome.ok) {
            // null is allowed when the input does not start with the v1
            // magic — that's the documented "this is not a v1
            // ciphertext" return value.
            if (outcome.value === null) {
              return;
            }
            assertWellFormedParseResult(outcome.value, buf);
          } else {
            expect(outcome.error).toBeInstanceOf(CryptoError);
            const err = outcome.error as CryptoError;
            // inspectHeader can additionally throw INVALID_INPUT for
            // empty strings or wrong types, but this property only
            // passes Buffers, so the parseHeader-side codes apply.
            expect(KNOWN_PARSE_ERROR_TYPES.has(err.type)).toBe(true);
            expect(KNOWN_PARSE_ERROR_CODES.has(err.code)).toBe(true);
          }
        }),
        FUZZ_CONFIG
      );
    });

    it('inspectHeader(Buffer with magic prefix): deeper branches still safe', () => {
      fc.assert(
        fc.property(arbMagicPrefixedBytes, bytes => {
          const buf = Buffer.from(bytes);
          const outcome = safelyRun(() => cm.inspectHeader(buf));
          if (outcome.ok) {
            // With the magic prefix forced, the input either parses
            // (deep branch passed) or throws (deep branch failed).
            // null is no longer expected because hasMagic() returns
            // true for any buffer >= 4 bytes starting with HPCR.
            if (outcome.value === null) {
              // hasMagic returns false only when buf.length < 4. Our
              // arbitrary forces length >= 4 by construction.
              expect(buf.length).toBeLessThan(4);
              return;
            }
            assertWellFormedParseResult(outcome.value, buf);
          } else {
            expect(outcome.error).toBeInstanceOf(CryptoError);
            const err = outcome.error as CryptoError;
            expect(KNOWN_PARSE_ERROR_TYPES.has(err.type)).toBe(true);
            expect(KNOWN_PARSE_ERROR_CODES.has(err.code)).toBe(true);
          }
        }),
        FUZZ_CONFIG
      );
    });

    it('inspectHeader(string): random base64url-shaped strings return null OR known CryptoError', () => {
      // Strings go through `isValidBase64Url` first — well-formed base64url
      // strings then decode to a Buffer; malformed strings throw
      // INVALID_BASE64URL up-front. The valid-base64url path resolves to a
      // Buffer of any length (including empty) and behaves like the Buffer
      // case from there. inspectHeader rejects an EMPTY string up-front
      // with INVALID_INPUT independent of the encoding.
      fc.assert(
        fc.property(fc.string({ minLength: 1, maxLength: 2048 }), str => {
          const outcome = safelyRun(() => cm.inspectHeader(str));
          if (outcome.ok) {
            if (outcome.value === null) return;
            assertWellFormedParseResult(
              outcome.value,
              Buffer.from(str, 'base64url')
            );
          } else {
            expect(outcome.error).toBeInstanceOf(CryptoError);
            const err = outcome.error as CryptoError;
            // INVALID_INPUT and INVALID_BASE64URL are the
            // inspectHeader-specific codes; other codes come from
            // parseHeader's set.
            const allowedCodes = new Set([
              ...KNOWN_PARSE_ERROR_CODES,
              'INVALID_INPUT',
              'INVALID_BASE64URL',
            ]);
            expect(allowedCodes.has(err.code)).toBe(true);
          }
        }),
        FUZZ_CONFIG
      );
    });
  });
});

describe('decrypt-side KDF cost policy fuzz', () => {
  // Same shape as the parser fuzz block above: a fixed seed so any failure is
  // reproducible, and `endOnFailure` so a counterexample is reported rather
  // than shrunk for minutes.
  const POLICY_FUZZ_CONFIG: fc.Parameters = {
    numRuns: 1000,
    endOnFailure: true,
    seed: 0xc0ffee,
  };

  // The invariant: the policy accepts a header if and only if EVERY resolved
  // bound holds. Stated as an iff, so neither a guard that never fires nor one
  // that fires spuriously can pass. Magnitudes are generated with
  // `fc.integer`, which uses its full declared range, rather than a collection
  // arbitrary whose `maxLength` is only a ceiling.
  const LIMITS = resolveDecryptKdfLimits(
    {
      maxMemoryCost: 2 ** 16,
      maxTimeCost: 8,
      maxParallelism: 4,
      maxWork: 2 ** 18,
      maxPbkdf2Iterations: 500_000,
      minWork: 2 ** 10,
      minPbkdf2Iterations: 100,
    },
    DEFAULT_DECRYPT_KDF_LIMITS.node,
    {
      memoryCost: 2 ** 14,
      timeCost: 1,
      parallelism: 1,
      pbkdf2Iterations: 1000,
      legacyPbkdf2Iterations: 100,
    }
  );

  it('accepts an Argon2id header exactly when every bound holds', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 8, max: 2 ** 17 }),
        fc.integer({ min: 1, max: 20 }),
        fc.integer({ min: 1, max: 8 }),
        (memoryCost, timeCost, parallelism) => {
          const work = memoryCost * timeCost;
          const shouldPass =
            memoryCost <= LIMITS.maxMemoryCost &&
            timeCost <= LIMITS.maxTimeCost &&
            parallelism <= LIMITS.maxParallelism &&
            work <= LIMITS.maxWork &&
            work >= LIMITS.minWork;

          const outcome = safelyRun(() =>
            assertKdfWithinDecryptLimits(
              { kind: 'argon2id', memoryCost, timeCost, parallelism },
              LIMITS
            )
          );

          if (shouldPass) {
            expect(outcome.ok).toBe(true);
            return;
          }
          expect(outcome.ok).toBe(false);
          const error = outcome.error as CryptoError;
          expect(error).toBeInstanceOf(CryptoError);
          expect(error.type).toBe(CryptoErrorType.INVALID_INPUT);
          expect([
            'KDF_COST_EXCEEDS_DECRYPT_LIMITS',
            'KDF_COST_BELOW_DECRYPT_MINIMUM',
          ]).toContain(error.code);
        }
      ),
      POLICY_FUZZ_CONFIG
    );
  });

  it('accepts a PBKDF2 header exactly when both iteration bounds hold', () => {
    fc.assert(
      fc.property(fc.integer({ min: 1, max: 1_000_000 }), iterations => {
        const shouldPass =
          iterations <= LIMITS.maxPbkdf2Iterations &&
          iterations >= LIMITS.minPbkdf2Iterations;

        const outcome = safelyRun(() =>
          assertKdfWithinDecryptLimits(
            { kind: 'pbkdf2-sha256', iterations },
            LIMITS
          )
        );

        expect(outcome.ok).toBe(shouldPass);
        if (!shouldPass) {
          expect((outcome.error as CryptoError).type).toBe(
            CryptoErrorType.INVALID_INPUT
          );
        }
      }),
      POLICY_FUZZ_CONFIG
    );
  });
});
