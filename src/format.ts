/**
 * Node `Buffer` wrapper around the pure {@link ./format-core.js} format layer.
 *
 * The real header logic — every constant, type, byte layout, and error code —
 * lives in `./format-core.js`, which depends only on `Uint8Array`/`DataView`
 * and runs unchanged in Node and the browser. This module preserves the
 * long-standing, `Buffer`-typed public API that `crypto-manager.ts` and the
 * test suite consume, so the split is fully backward-compatible:
 *
 *   - Constants and types are re-exported verbatim from `format-core.js`.
 *   - `MAGIC_BYTES` is exposed as a `Buffer` (over a copy of the core bytes).
 *   - `packHeader`/`parseHeader`/`hasMagic` keep their exact `Buffer`-typed
 *     signatures; `packHeader` returns a `Buffer` over the core's bytes.
 *
 * See `./format-core.js` for the full v1 layout documentation.
 */

import {
  MAGIC_BYTES as CORE_MAGIC_BYTES,
  hasMagic as coreHasMagic,
  packHeader as corePackHeader,
  parseHeader as coreParseHeader,
} from './format-core.js';
import type {
  FORMAT_VERSION,
  FORMAT_VERSION_COMMITTED,
  KdfHeaderParams,
  KdfId,
  ParsedHeader,
} from './format-core.js';
import { CryptoError, CryptoErrorType } from './types.js';

// Re-export all constants unchanged (identical values and types).
export {
  MAGIC_LENGTH,
  VERSION_LENGTH,
  KDF_ID_LENGTH,
  KDF_PARAMS_LENGTH,
  HEADER_LENGTH,
  FORMAT_VERSION,
  FORMAT_VERSION_COMMITTED,
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2_SHA256,
  MAX_ARGON2_MEMORY_COST,
  MAX_ARGON2_TIME_COST,
  MAX_ARGON2_PARALLELISM,
  MAX_PBKDF2_ITERATIONS,
  // The AES-GCM per-invocation bound and its assertion helper. These MUST be
  // listed here explicitly: this block is a named re-export list, not an
  // `export *`, and `src/index.ts` re-exports this module rather than
  // `format-core.js`. Omitting them would publish both symbols to browser
  // consumers (via `index.browser.ts`'s `export * from './format-core.js'`)
  // while hiding them from Node consumers, which is an asymmetric public API
  // that type-checks, lints and bundles completely green.
  //
  // It no longer passes the test suite, and that is deliberate. Every symbol
  // in this block, not only these two, is covered by the class-level guard
  // `re-exports every format-core symbol from the Node entry, and differs from
  // the browser entry by exactly utils.js` in
  // `src/__tests__/esm-smoke.test.ts`: it spawns real Node against the built
  // `dist/`, compares the export NAMES of `format-core.js`, both entries and
  // `utils.js`, and reports whichever names went missing. So a constant added
  // to `format-core.ts` and forgotten here turns that suite red rather than
  // shipping a half-visible API. Add the name here in the same edit; do not
  // silence the guard.
  MAX_GCM_PLAINTEXT_BYTES,
  assertGcmPlaintextLimit,
  // The decrypt-side KDF cost policy (issue #2). Same rule as the two symbols
  // above and for the same reason: this is a named list, so a value added to
  // `format-core.ts` and forgotten here ships to browser consumers (via
  // `index.browser.ts`'s `export *`) while being invisible to Node ones. These
  // three take and return plain objects and numbers, so unlike `hasMagic` /
  // `parseHeader` they need no Buffer wrapper — they are re-exported as-is.
  DEFAULT_DECRYPT_KDF_LIMITS,
  resolveDecryptKdfLimits,
  assertKdfWithinDecryptLimits,
} from './format-core.js';

// Re-export all types unchanged.
//
// NOTE: this second block carries the same hazard as the value block above
// (named list here, `export *` in `index.browser.ts`) but the guard named
// there does NOT cover it: a TypeScript type has no runtime binding, so it
// never appears in the module namespace the probe inspects, and
// `check:types:browser` only compiles the browser graph, where the type is
// present. A type added to `format-core.ts` and forgotten here is still
// silent. Add it in the same edit.
export type {
  KdfId,
  Argon2idHeaderParams,
  Pbkdf2HeaderParams,
  KdfHeaderParams,
  ParsedHeader,
} from './format-core.js';

/**
 * The same memory as `bytes`, as a `Buffer`. `Buffer.from(bytes)` would copy them
 * into the block of memory that all small Buffers of the process share, and that
 * block goes along when the result is passed to a worker.
 */
function asBuffer(bytes: Uint8Array): Buffer {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

/**
 * ASCII "HPCR" — magic bytes that identify a ciphertext with a header.
 *
 * A `Buffer` over a copy of the core magic bytes, preserved for backward
 * compatibility with callers that use `Buffer` methods (`.copy`,
 * `.toString('ascii')`, `.equals`, byte indexing).
 */
export const MAGIC_BYTES: Buffer = asBuffer(new Uint8Array(CORE_MAGIC_BYTES));

/**
 * Detect whether a buffer begins with the magic bytes ("HPCR").
 *
 * Performs a bounds-checked, O(MAGIC_LENGTH) compare and never reads past
 * the end of the buffer, so it is safe to call on arbitrarily small inputs.
 *
 * **It accepts only a real `Buffer`, and that is a trap worth knowing about.**
 * This overload keeps its original contract (`Buffer.isBuffer` or `false`),
 * but since v1.5.0 the in-memory API returns a plain `Uint8Array` in BOTH
 * runtimes: `encryptBytes` and `encryptContainer` assemble their output with
 * `concatBytes`, which allocates a `new Uint8Array`. So
 * `hasMagic(await cm.encryptBytes(...))` is `false` on the Node entry even
 * though those bytes genuinely begin with "HPCR". Wrap the value
 * (`hasMagic(Buffer.from(bytes))`) if you want this helper specifically, or
 * compare against {@link MAGIC_BYTES} element-wise, which behaves identically
 * on the Node and browser entry points — that is what README's "Telling the
 * formats apart" example does, and why. The browser entry re-exports the
 * isomorphic `format-core` version, which accepts any `Uint8Array`.
 *
 * @param buf - candidate ciphertext buffer; a non-`Buffer` yields `false`
 *   rather than an error, including a `Uint8Array` that does carry the magic
 * @returns true if `buf` is a `Buffer` starting with the magic, false
 *   otherwise
 */
export function hasMagic(buf: Buffer): boolean {
  // Preserve the original public contract: only a real Node Buffer is
  // accepted. (`format-core.hasMagic` intentionally accepts any Uint8Array
  // for its isomorphic consumers, but this Node wrapper must behave exactly
  // as it always has.)
  if (!Buffer.isBuffer(buf)) {
    return false;
  }
  return coreHasMagic(buf);
}

/**
 * Pack the 6-byte fixed prefix + 16-byte KDF parameter block into a 22-byte
 * Buffer suitable for prepending to ciphertext.
 *
 * Validates that all parameters fit their declared widths (u32/u16) and
 * throws CryptoError on overflow rather than silently truncating.
 *
 * @param kdfId - 0 (Argon2id) or 1 (PBKDF2-SHA256)
 * @param params - KDF parameters; must match the `kdfId`
 * @param version - format version to write; `FORMAT_VERSION` when omitted
 * @returns 22-byte header buffer
 * @throws CryptoError if `kdfId` or `version` is unknown or params are out of
 *   range
 */
export function packHeader(
  kdfId: KdfId,
  params: KdfHeaderParams,
  version?: typeof FORMAT_VERSION | typeof FORMAT_VERSION_COMMITTED
): Buffer {
  return asBuffer(corePackHeader(kdfId, params, version));
}

/**
 * Parse a v1 or v3 header from the start of a buffer. The returned `version` says
 * which; what follows the header differs between the two.
 *
 * The buffer is read with bounds-checked methods so any truncated input
 * fails fast with a CryptoError rather than producing garbage.
 *
 * **DoS-bound enforcement.** Parameters are capped against the upper bounds
 * in {@link MAX_ARGON2_MEMORY_COST}, {@link MAX_ARGON2_TIME_COST},
 * {@link MAX_ARGON2_PARALLELISM}, and {@link MAX_PBKDF2_ITERATIONS}. A
 * malicious ciphertext that requests pathologically large KDF work is
 * rejected with `KDF_PARAMS_OUT_OF_BOUNDS` BEFORE the parse returns.
 *
 * **Argon2id cross-field floor.** For Argon2id headers, the parser also
 * enforces RFC 9106 §3.1's mandatory `memoryCost >= 8 * parallelism` floor.
 *
 * @param buf - buffer that begins with the header (must contain the magic)
 * @returns parsed header (version, kdfId, params, total bytes consumed)
 * @throws CryptoError on missing/short header, unknown version, unknown KDF,
 *   KDF parameters that exceed the documented upper bounds, or an Argon2id
 *   `memoryCost`/`parallelism` pair that violates the RFC 9106 §3.1 floor
 */
export function parseHeader(buf: Buffer): ParsedHeader {
  // Preserve the original public contract: reject a non-Buffer input up front
  // with the same `INVALID_HEADER_INPUT` code/message as before.
  // (`format-core.parseHeader` intentionally accepts any Uint8Array for its
  // isomorphic consumers.)
  if (!Buffer.isBuffer(buf)) {
    throw new CryptoError(
      'parseHeader: input must be a Buffer',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_HEADER_INPUT'
    );
  }
  return coreParseHeader(buf);
}
