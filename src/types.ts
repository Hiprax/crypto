/**
 * Behaviour when a ciphertext is missing the magic header
 * (i.e. it is in the legacy v0 format produced by versions prior
 * to the introduction of the versioned ciphertext format).
 *
 * - `'auto'`   (default) — accept legacy v0 ciphertexts and decrypt them
 *                          using the parameters configured on this CryptoManager.
 * - `'strict'` — reject v0 ciphertexts (error code `LEGACY_FORMAT_REJECTED`).
 * - `'reject'` — reject v0 ciphertexts (error code `UNSUPPORTED_FORMAT`).
 *
 * This option has no effect on the format of new ciphertexts.
 */
export type LegacyMode = 'auto' | 'strict' | 'reject';

/**
 * Configuration options for CryptoManager
 */
/**
 * Per-instance ceilings (and optional floors) on the KDF cost this manager is
 * willing to honour from a ciphertext's own header when DECRYPTING.
 *
 * **Why this is separate from the wire-format caps.** Every v1 or v3 ciphertext
 * and v2 container carries the Argon2id / PBKDF2 parameters that produced it, and
 * those bytes are UNAUTHENTICATED at the moment they are read: the AES-GCM tag
 * covering them cannot be verified until a key has been derived, and deriving
 * that key is precisely the expensive step the header controls. The `MAX_*`
 * constants in the format layer bound what the format can *express*
 * (`memoryCost <= 2 ** 22` = 4 GiB, `timeCost <= 100`, `parallelism <= 64`,
 * `iterations <= 10_000_000`). They say nothing about what *this process* is
 * willing to spend before it knows the ciphertext is genuine. At those caps an
 * ~87-byte input buys roughly 400 GiB-passes of Argon2id and 4 GiB of resident
 * memory, or ~4.6 s of fully-blocked event loop on the synchronous PBKDF2
 * paths. This option is the second budget.
 *
 * Every field is optional. An omitted ceiling resolves to
 * `max(runtime default, this instance's own corresponding cost)` — so a manager
 * can always decrypt its own output, unless you set a ceiling below its own
 * cost or a floor above it. An omitted floor is off. A limit you set explicitly
 * is honoured exactly and never widened, because it is a deliberate policy
 * statement. One consequence worth knowing: an instance
 * deliberately configured at the wire-format caps widens its own defaults to
 * those caps, and the policy becomes a no-op for it.
 *
 * Read the effective values back with
 * {@link CryptoCore.getDecryptKdfLimits}; the exported
 * `DEFAULT_DECRYPT_KDF_LIMITS` is the *runtime default table*, not any
 * particular instance's resolved budget.
 *
 * Only the high-level decrypt paths consult this. The low-level primitives
 * (`deriveKey`, `deriveKeySync`, `encryptData`, `decryptData`) take the
 * caller's own parameters rather than a ciphertext's and are deliberately
 * unpoliced, as is `inspectHeader`, which must be able to classify any
 * ciphertext to be usable as a pre-screen. Each of those five carries the
 * warning on its own JSDoc, and a caller who pairs `inspectHeader` with
 * `deriveKey` by hand re-creates the very amplification this option closes;
 * apply `assertKdfWithinDecryptLimits` yourself in that case.
 */
export interface DecryptKdfLimits {
  /**
   * Maximum Argon2id `memoryCost`, in KiB, accepted from a header. Bounds peak
   * resident memory, which is an OOM kill rather than a slow request and is
   * therefore capped independently of {@link DecryptKdfLimits.maxWork}.
   * Defaults to `2 ** 19` (512 MiB — exactly the `ULTRA` tier) in Node and
   * `2 ** 18` (256 MiB) in the browser. Must be a positive integer no greater
   * than `MAX_ARGON2_MEMORY_COST`.
   */
  maxMemoryCost?: number;
  /**
   * Maximum Argon2id `timeCost` (passes) accepted from a header. Default `10`.
   *
   * **Not redundant with {@link DecryptKdfLimits.maxWork}, and not to be removed
   * as covered by the product cap.** libargon2 is built
   * with threading and sets `threads = parallelism`, creating `lanes` OS
   * threads per sync point per pass, so `timeCost` and `parallelism` together
   * bound thread churn — a cost the `memoryCost x timeCost` product cannot see
   * at all. A header of `m=512, t=100, p=64` is only 51 200 KiB-passes of
   * hashing — a fraction of a percent of the default `maxWork` — yet asks for
   * ~25 600 thread create/joins. The asymmetry is sharper than it looks:
   * libargon2 dispatches to a single-threaded fill when `threads === 1`, and
   * every profile this library ships uses `parallelism: 1`, so these two
   * ceilings are the only thing between the library's real-world zero-thread
   * behaviour and an attacker-chosen fan-out. Must be a positive
   * integer no greater than `MAX_ARGON2_TIME_COST`.
   */
  maxTimeCost?: number;
  /**
   * Maximum Argon2id `parallelism` (lanes) accepted from a header. Default
   * `16`. Bounds OS thread fan-out — see
   * {@link DecryptKdfLimits.maxTimeCost}. Must be a positive integer no
   * greater than `MAX_ARGON2_PARALLELISM`.
   */
  maxParallelism?: number;
  /**
   * Maximum Argon2id work, as `memoryCost * timeCost` in KiB-passes. This is
   * the real CPU bound: Argon2id's compression count is `m' * t` where
   * `m' = 4p * floor(m / 4p) <= m`, so the product is a sound conservative
   * upper bound on CPU time while `memoryCost` alone bounds peak memory.
   * Capping the product rather than only each axis is what allows the per-axis
   * ceilings to stay generous — a cheap-but-many-passes header
   * (`m=2 ** 17, t=10`) is accepted while an expensive combination in which
   * each axis is individually legal (`m=2 ** 19, t=9`) is not. Defaults to
   * `2 ** 22` (4 GiB-passes) in Node and `2 ** 20` in the browser.
   */
  maxWork?: number;
  /**
   * Maximum PBKDF2-SHA256 `iterations` accepted from a header, used by the
   * synchronous paths. Default `2_000_000` (3.3x both this library's own
   * default and the OWASP recommendation).
   *
   * **This ceiling bounds the damage; it does not remove it.** `pbkdf2Sync`
   * runs on the calling thread, so even at the default a single request blocks
   * the Node event loop for **1.00 s** (measured on Node v24.19.0; 299 ms at
   * this library's own 600 000 default, 5 094 ms at the 10 000 000 wire cap).
   * A service decrypting untrusted ciphertext should not use the synchronous
   * paths at all, and there is no in-library non-blocking alternative for
   * PBKDF2-format ciphertext today: the async paths are Argon2id-only and
   * `assertKdfMatches` refuses a PBKDF2 header on them. The supported workaround
   * is to run the synchronous call inside a `worker_thread`, which leaves the
   * main loop free (measured: 106 of ~108 expected timer ticks, against 0 of
   * ~99 on the main thread). Must be a positive integer no greater than
   * `MAX_PBKDF2_ITERATIONS`.
   */
  maxPbkdf2Iterations?: number;
  /**
   * Minimum Argon2id work (`memoryCost * timeCost`, KiB-passes) accepted from
   * a header. Defaults to `0`, meaning **no floor**.
   *
   * This is the mirror image of the ceilings and guards a different attack: an
   * attacker who supplies a ciphertext sealed at the *minimum* cost removes the
   * KDF's rate-limiting from any service that decrypts with a held
   * `defaultPassphrase`, turning it into a cheap oracle for guesses computed
   * offline. It is opt-in for two reasons. A floor would refuse legitimate
   * low-cost ciphertexts (this library's own browser default is 32 MiB, and the
   * `MEDIUM` tier is only 32 768 work); and, more importantly, a floor is in
   * direct tension with the ceilings beside it, because enforcing a minimum
   * forces a full Argon2id derivation on *your* server for every request an
   * attacker sends. Limiting that load is up to the application (rate limiting).
   *
   * **A floor does not replace a ceiling**, and neither replaces a good
   * passphrase. A manager that decrypts untrusted input with a passphrase it
   * holds needs a random one of at least 128 bits, both floors, and all five
   * ceilings at its own cost: `maxMemoryCost: memoryCost`, `maxTimeCost: timeCost`,
   * `maxParallelism: parallelism`, `maxWork: memoryCost * timeCost` and
   * `maxPbkdf2Iterations: pbkdf2Iterations`. `maxWork` alone does not bound the
   * number of threads. The README section "Deployment rule: a held passphrase
   * facing untrusted input" has the whole rule.
   *
   * **A floor binds headerless input too, since v1.9.0.** A v0 ciphertext
   * carries no header, so there are no attacker-supplied parameters to police
   * and the derivation runs at this instance's own fallback cost instead. Until
   * v1.9.0 the floor was simply skipped there, which made it bypassable by
   * stripping the header: the synchronous fallback is `legacyPbkdf2Iterations`,
   * 100 000 by default and six times below a typical 600 000 floor. The check
   * now asks whether the derivation *about to happen* meets the floor, and
   * refuses with `FALLBACK_KDF_COST_BELOW_DECRYPT_MINIMUM` only when it does
   * not. Headerless input whose fallback cost already satisfies the floor is
   * still accepted, so raising `legacyPbkdf2Iterations` (or this instance's own
   * `memoryCost`/`timeCost`) to match remains a working remedy, as does
   * `legacyMode: 'strict'`/`'reject'`.
   *
   * No separate minimum-memory field is needed: since
   * `timeCost <= maxTimeCost`, requiring `m * t >= minWork` implies
   * `m >= minWork / maxTimeCost`. At the default `maxTimeCost` of `10`, a
   * `minWork` of `393_216` already forces `memoryCost >= ~38 MiB`. Must be a
   * non-negative integer.
   */
  minWork?: number;
  /**
   * Minimum PBKDF2-SHA256 `iterations` accepted from a header. Defaults to `0`
   * (no floor). Same rationale as {@link DecryptKdfLimits.minWork}. Must be a
   * non-negative integer.
   */
  minPbkdf2Iterations?: number;
}

/**
 * {@link DecryptKdfLimits} with every field resolved to a concrete number —
 * what {@link CryptoCore.getDecryptKdfLimits} returns and what the format
 * layer's assertion helper consumes. A floor of `0` means "no floor".
 */
export interface ResolvedDecryptKdfLimits {
  maxMemoryCost: number;
  maxTimeCost: number;
  maxParallelism: number;
  maxWork: number;
  maxPbkdf2Iterations: number;
  minWork: number;
  minPbkdf2Iterations: number;
}

export interface CryptoManagerOptions {
  /** Argon2 memory cost (default: 131072 — 2 ** 17, 128 MiB) */
  memoryCost?: number;
  /** Argon2 time cost (default: 3) */
  timeCost?: number;
  /** Argon2 parallelism (default: 1) */
  parallelism?: number;
  /**
   * Custom AAD (Additional Authenticated Data). A lone surrogate in it is
   * refused with `INVALID_AAD`: it would be encoded as U+FFFD, and two different
   * contexts would be the same one.
   */
  aad?: string;
  /**
   * Default passphrase to use when the `password` argument of an
   * encryption/decryption method is omitted or `undefined`.
   *
   * Any other argument is taken as the caller's password: `''`, `null` and
   * non-strings are refused with `INVALID_PASSWORD` and never select this value.
   *
   * **Do not pass caller-supplied passwords to a manager that holds a
   * default.** A missing JSON property arrives as `undefined`, which cannot be
   * told apart from an omitted argument and selects the default. Use a second
   * manager without a `defaultPassphrase` for those calls.
   *
   * **Memory-retention caveat (defence-in-depth gap).** The library holds
   * this value for the instance, behind the accessor `defaultPassphrase`, as
   * a string. V8 strings are immutable and GC-managed; the library cannot
   * scrub them with `secureClear` (which only zero-fills byte arrays).
   * As a consequence, a `CryptoManager` instance constructed with a
   * `defaultPassphrase` keeps a copy of that passphrase resident in process
   * memory for the entire lifetime of the instance — and V8 may have
   * additional internal copies (string interning, compiler deopt paths)
   * that survive even instance disposal until the next major GC cycle.
   *
   * The threat-model implication is documented in the README "Threat Model"
   * section under "Memory hygiene for buffer-resident secrets" and in
   * SECURITY.md. By default, printing, serialising or copying the manager does
   * not show the passphrase; the README "Password Requirements" section names
   * the exceptions. For long-lived processes that handle sensitive data,
   * **prefer passing the password explicitly to each encrypt/decrypt call**
   * rather than configuring a `defaultPassphrase` — that keeps the
   * password's V8-string lifetime bounded by the call frame rather than
   * the manager instance.
   *
   * Setting `defaultPassphrase: ''` is treated as "not set" and is
   * NOT stored.
   *
   * A passphrase with a lone surrogate (`PASSWORD_NOT_WELL_FORMED`), or with more
   * than 128 combining marks or letters that join the one before them in a row
   * (`PASSWORD_TOO_MANY_COMBINING_MARKS`), is refused at construction, as every
   * method refuses such a password. The README section "Passwords that are
   * refused" names the letters and tells how to open old data sealed under one.
   */
  defaultPassphrase?: string;
  /**
   * Controls how legacy (pre-v1) ciphertexts are handled during decryption.
   * Defaults to `'auto'` (accept and decrypt). It has no effect on the format of
   * new ciphertexts.
   */
  legacyMode?: LegacyMode;
  /**
   * PBKDF2 iteration count used by all sync encrypt/derive paths (default:
   * 600000 — matches the OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256).
   * The chosen value is embedded in every ciphertext header produced by
   * the sync paths, so future decryption uses the embedded value rather than
   * the constructor default. Must be a positive integer.
   */
  pbkdf2Iterations?: number;
  /**
   * PBKDF2 iteration count used to decrypt **legacy v0** sync ciphertexts
   * (those produced before the versioned ciphertext format and which
   * therefore carry no embedded iteration count). Defaults to 100000 — the
   * value baked into every v0 sync ciphertext produced by versions of this
   * library prior to 0.11.0. Override this only if you have legacy data that
   * was produced with a non-default iteration count. Must be a positive
   * integer.
   *
   * v1 and v3 ciphertexts are decrypted at the count in their header, never at
   * this one. But if `decryptKdfLimits` leaves out `maxPbkdf2Iterations`, that
   * ceiling is at least this value, so one above 2,000,000 can raise it.
   */
  legacyPbkdf2Iterations?: number;
  /**
   * If `true`, the constructor will NOT validate `defaultPassphrase` against
   * the password-strength rules. Defaults to `false` (i.e. constructor
   * rejects a weak `defaultPassphrase` with `WEAK_PASSWORD`).
   *
   * Use this only when you need to decrypt legacy data that was encrypted
   * under a password that does not meet the current strength rules. It does
   * NOT relax password validation on encryption — `encryptText`,
   * `encryptBytes`, `encryptContainer`, `encryptFile` and the sync siblings
   * still enforce the strength rules on whatever password they end up using. It
   * also does NOT affect Unicode normalisation: passwords are still
   * NFC-normalised before key derivation regardless of this flag, and one with a
   * lone surrogate, or too many combining marks or joining letters in a row, is
   * still refused.
   */
  skipPasswordValidation?: boolean;
  /**
   * **Reads v1 ciphertexts that @hiprax/crypto v1.0.0 wrote.** Defaults to
   * `false`, which is right for everything else.
   *
   * v1.0.0 did not bind the header of a v1 ciphertext to the AES-GCM
   * authentication tag. Since v1.1.0 the header bytes are part of the Additional
   * Authenticated Data (AAD), so data written by v1.0.0 does not open by default.
   * With `true`, the AAD of v1 ciphertexts is `aad` alone, as in v1.0.0.
   *
   * **The option also applies when the manager encrypts.** While it is on, every
   * v1 ciphertext this manager WRITES has an unauthenticated header too, and a
   * manager without the option refuses it. The reverse holds as well: a manager
   * with the option refuses v1 data written without it. No single manager opens
   * both kinds, so changing the option on an existing manager makes the v1 data it
   * has written unreadable to it.
   *
   * So a migration needs two managers: one with the option that only decrypts,
   * and one without it that encrypts. The README section "Migration: v1.0.0 →
   * v1.1.0" shows the code. Do not encrypt with a manager that has it on.
   *
   * Only v1 ciphertexts are affected. A v0 ciphertext has no header to bind, and
   * the header of a v3 ciphertext or a container is always authenticated.
   */
  legacyHeaderAad?: boolean;
  /**
   * If `true`, `decryptText` and `decryptTextSync` accept only the exact form
   * of a ciphertext string that encrypting produces: base64url without padding,
   * line breaks or other additions. Anything else is refused with
   * `INVALID_BASE64URL` before a key is derived. Defaults to `false`.
   *
   * By default the two methods ignore characters that do not belong to the
   * encoding, stop at `=`, read `+` and `/` as `-` and `_`, and read some
   * non-ASCII characters as a letter (`U+0141` as `A`). A ciphertext that
   * was line-wrapped or converted on its way still opens, but anyone can also
   * rewrite it into any number of other strings that open, without knowing the
   * password. Set this option if your application recognises a ciphertext by
   * its string, for example in a list of used tokens or as a cache key.
   *
   * Limits:
   *
   * - Text encrypted by version 0.9.0 or older is standard base64, and most of
   *   it is refused. Convert the stored strings once with
   *   `bytesToBase64url(base64urlToBytes(text))`. Do not convert each string
   *   as it arrives and then look up the original: that brings the other forms
   *   back. Convert the entries of an existing list of used tokens too.
   * - With `legacyHeaderAad: true` the header is not authenticated: it can be
   *   changed, and sometimes removed, and the ciphertext still opens.
   * - Methods that take bytes or files, and `inspectHeader`, are not affected;
   *   `inspectHeader` always requires the exact form.
   */
  strictEncoding?: boolean;
  /**
   * If `true`, the text, byte and file methods, async and synchronous, write the
   * key-committing format v3 (`FORMAT_VERSION_COMMITTED`): 32 bytes longer, and it
   * opens under one password only. Defaults to `false`, which writes v1.
   *
   * AES-GCM alone does not commit to its key. Someone who knows two passwords can
   * build a v1 ciphertext that opens under both, and so test two guesses with one
   * decryption attempt. See {@link requireKeyCommitment}, the option that keeps
   * such a ciphertext out.
   *
   * Every manager opens v3, with or without this option. Version 1.9.1 of this
   * library and older ones do not: upgrade every reader first.
   *
   * Containers have a format of their own, which this option does not change.
   */
  keyCommitment?: boolean;
  /**
   * If `true`, the methods that decrypt text, bytes and files, async and
   * synchronous, open only v3 ciphertexts and refuse everything else before a key
   * is derived, normally with `KEY_COMMITMENT_REQUIRED` (`legacyMode` `'strict'` and `'reject'` keep their own
   * code for input without a readable header).
   * Defaults to `false`. Needs `keyCommitment: true`, so that the manager can open
   * what it writes; otherwise the constructor throws
   * `INVALID_KEY_COMMITMENT_OPTIONS`.
   *
   * Set it on a manager that decrypts input from strangers. `keyCommitment` alone
   * does not protect it, because a stranger can still send v1. Encrypt stored v1
   * data again before you turn it on.
   *
   * **`decryptContainer` does not apply it**, and neither does the low-level
   * `decryptData`. Do not give them such input in the belief that they do.
   */
  requireKeyCommitment?: boolean;
  /**
   * Ceilings (and optional floors) on the KDF cost this manager will honour
   * from a ciphertext's own header when decrypting. See
   * {@link DecryptKdfLimits} for the threat this closes, the per-field
   * defaults, and why an omitted ceiling widens to this instance's own cost.
   *
   * Omit it and the runtime defaults apply. They keep a header from asking for the
   * most the format can express, but they accept far more than the default cost: up
   * to 512 MiB, or `2 ** 22` KiB-passes, for one message in Node. So set lower
   * ceilings whenever others choose what you decrypt.
   *
   * **A service that decrypts untrusted input with a passphrase it holds should set
   * all five ceilings, and both floors, to this manager's own cost.** `maxWork`
   * alone does not bound the number of threads. See the README section "Deployment
   * rule: a held passphrase facing untrusted input".
   *
   * Raise a ceiling only to read a third party's unusually expensive data that you
   * trust.
   */
  decryptKdfLimits?: DecryptKdfLimits;
}

/**
 * Argon2 configuration options
 */
export interface Argon2Options {
  type: number;
  memoryCost: number;
  timeCost: number;
  parallelism: number;
  hashLength: number;
  saltLength: number;
}

/**
 * Encryption parameters for debugging/info
 */
export interface EncryptionParameters {
  algorithm: string;
  keyLength: number;
  ivLength: number;
  saltLength: number;
  tagLength: number;
  argon2Options: Argon2Options;
}

// `EncryptionResult` (the `Buffer`-typed result of the low-level
// `CryptoManager.encryptData`) deliberately does NOT live here. This module is
// isomorphic: it is re-exported by `./index.browser.js` and therefore sits in
// the browser declaration graph, where the Node `Buffer` global does not exist.
// A browser-only consumer (`"types": []`, `"skipLibCheck": false`) got two hard
// `TS2591 Cannot find name 'Buffer'` errors from those two fields. The type now
// lives beside its only producer in `./crypto-manager.js` — the Node-only
// module — and is re-exported from `./index.js`, so both public Node import
// paths (`@hiprax/crypto` and `@hiprax/crypto/crypto-manager`) are unchanged.
// `npm run check:types:browser` is the gate that keeps this module Node-free.

/**
 * A function the file methods call to report how far they are.
 *
 * **To cancel, throw.** The file method then fails with exactly the value that
 * was thrown; a primitive, such as a string, arrives as the `cause` of an `Error`.
 * Nothing is written to the output path, with one exception: the last event comes
 * after the output is in place, so a throw there cannot undo it.
 * `retryWithBackoff` of the same copy of this package does not repeat a cancelled
 * call by default.
 *
 * **An async function is accepted, but not waited for.** If it rejects,
 * `encryptFile` and `decryptFile` are cancelled as by a throw, provided they see
 * the rejection before they rename the temp file. A later rejection is ignored,
 * and so is every rejection in `encryptFileSync` and `decryptFileSync`, which
 * cannot see one before they return. To cancel for certain, throw from a function
 * that is not async.
 */
export interface ProgressCallback {
  (bytesProcessed: number, totalBytes: number): void;
}

/**
 * Retry configuration for operations.
 *
 * Used by {@link retryWithBackoff} (in `./utils.js`) to control how
 * many times a failing async function is retried, the base exponential
 * backoff delay between attempts, and (optionally) a custom predicate
 * controlling whether a particular error should be retried at all.
 */
export interface RetryConfig {
  /**
   * Number of retries after the initial attempt (so total attempts =
   * `maxRetries + 1`): an integer from 0 to 30.
   */
  maxRetries: number;
  /**
   * Base delay in milliseconds for the exponential backoff schedule: a
   * finite number, 0 or more. The actual delay before retry attempt `n`
   * (zero-indexed) is `baseDelay * 2 ** n`, and at most `2 ** 31 - 1` (about 25
   * days), the longest delay a timer can hold.
   */
  baseDelay: number;
  /**
   * Optional predicate that decides whether a particular error should
   * trigger another retry. Called with the captured error and the
   * zero-indexed attempt number that just failed (so the value passed
   * for the first failed attempt is `0`).
   *
   * Return `true` to allow the next retry, `false` to abort
   * immediately and re-throw the captured error to the caller. If the
   * predicate is omitted, `retryWithBackoff` falls back to a built-in
   * default policy: a `CryptoError` is retried only when its `cause` has
   * the `code` `EAGAIN`, `EBUSY`, `EMFILE`, `ENFILE`, `EINTR` or
   * `ETIMEDOUT`, or when its own `code` is `ARGON2_NOT_AVAILABLE`; every
   * error that is not a `CryptoError` is retried, except after a cancel by
   * a progress callback. A value whose `name` is `CryptoError` and whose `code`
   * is a string counts as a `CryptoError` too, for example one of another copy
   * of this package. Never retried, whatever the `cause`, is an error with
   * the code `OUTPUT_COPY_INCOMPLETE` or `TEMP_FILE_NOT_REMOVED`, because the
   * output may already have been written to. A predicate replaces that policy
   * completely: `() => true` retries everything, a wrong password, a cancelled
   * call and these two codes included.
   *
   * It may return a promise, which is waited for. If the predicate itself throws
   * or rejects, that error ends the loop and goes to the caller.
   *
   * If the function threw something that is not an `Error`, `error` is a new
   * `Error` with the thrown value as its `cause`.
   */
  shouldRetry?: (error: Error, attempt: number) => boolean | Promise<boolean>;
}

/**
 * Validation result for file operations.
 *
 * NOTE: When emitted by `validatePath`, the result reflects only a
 * **syntactic** check of the supplied path string (invalid characters,
 * null bytes, control characters, drive-letter handling, `..` traversal
 * segments, and — when `allowedRoot` is provided — a resolved-prefix
 * containment check). It does NOT touch the filesystem and therefore
 * does NOT detect or prevent traversal via filesystem **symlinks**:
 * a path like `/safe/dir/symlinkToEtc` with no `..` segments will pass
 * validation regardless of where the symlink resolves to. Callers that
 * need symlink-aware containment checks must resolve the path once with
 * `fs.realpath`, check the result against their allowed root, and open that
 * resolved path, never the original one: the JSDoc of `validatePath` says why.
 */
export interface ValidationResult {
  isValid: boolean;
  error?: string;
}

/**
 * File information
 */
export interface FileInfo {
  path: string;
  size: number;
  extension: string;
  isTextFile: boolean;
}

/**
 * Optional metadata a caller may attach to a v2 encryption container
 * (`encryptContainer`). Both fields are optional and, when present, are
 * encrypted alongside the payload, so their contents never appear in cleartext
 * anywhere in the container bytes. The length of the two taken together is
 * visible without the password. `size` is NOT accepted here: it is derived from the
 * data length at encryption time and returned in {@link ContainerMetadata}.
 */
export interface ContainerMetadataInput {
  /** Original filename, if any (stored confidentially, UTF-8, ≤ 65535 bytes). */
  filename?: string;
  /** MIME type, if any (stored confidentially, UTF-8, ≤ 65535 bytes). */
  mime?: string;
}

/**
 * Metadata recovered from a v2 container by `decryptContainer`. Mirrors the
 * {@link ContainerMetadataInput} the producer supplied, plus the authenticated
 * `size` (the original plaintext byte length embedded in the container and
 * cross-checked against the decrypted payload during the integrity verify).
 *
 * Whoever sealed the container chose `filename` and `mime`, and both are returned
 * as they were sealed (a lone surrogate was sealed as U+FFFD). Authenticated means
 * that nobody altered them since, not that they are safe to use: `filename` can be
 * `../../x`, `CON` or hold control characters. Pass a value through
 * `sanitizeFilename` (Node build) before it names a file.
 */
export interface ContainerMetadata {
  /** Filename as the producer wrote it, if any. Not safe to use as a path. */
  filename?: string;
  /** MIME type as the producer wrote it, if any. Not checked against the data. */
  mime?: string;
  /** Original plaintext length in bytes (authenticated; equals `data.length`). */
  size: number;
}

/**
 * Result of decrypting a v2 container (`decryptContainer`): the recovered
 * plaintext bytes plus the authenticated {@link ContainerMetadata}. The
 * embedded SHA-256 of the plaintext is verified before this is returned, so a
 * successful return guarantees the payload matches the producer's original
 * bytes (a mismatch throws `CryptoError` / `CONTAINER_INTEGRITY_FAILED`).
 */
export interface DecryptedContainer {
  /** The recovered plaintext bytes (caller owns the buffer). */
  data: Uint8Array;
  /** The authenticated metadata recovered from the container. */
  meta: ContainerMetadata;
}

/**
 * Security level enumeration
 */
export enum SecurityLevel {
  LOW = 'low',
  MEDIUM = 'medium',
  HIGH = 'high',
  ULTRA = 'ultra',
}

/**
 * Supported encryption algorithms.
 *
 * Currently only AES-256-GCM (authenticated encryption) is supported. The
 * previously-defined `AES_256_CBC` member was removed in v1.0.0 — it was
 * never instantiated anywhere in the library and CBC is generally
 * discouraged for new code (no built-in authentication, prone to padding
 * oracle attacks). If you need a non-GCM mode in the future, add it to
 * this enum together with a real implementation rather than reserving an
 * unused identifier here.
 */
export enum EncryptionAlgorithm {
  AES_256_GCM = 'aes-256-gcm',
}

/**
 * Error types for better error handling
 */
export enum CryptoErrorType {
  INVALID_PASSWORD = 'INVALID_PASSWORD',
  INVALID_INPUT = 'INVALID_INPUT',
  ENCRYPTION_FAILED = 'ENCRYPTION_FAILED',
  DECRYPTION_FAILED = 'DECRYPTION_FAILED',
  FILE_ERROR = 'FILE_ERROR',
  MEMORY_ERROR = 'MEMORY_ERROR',
  VALIDATION_ERROR = 'VALIDATION_ERROR',
}

/**
 * Custom error class for crypto operations.
 *
 * When the library turns another error into a `CryptoError` (a system error, an
 * OpenSSL or Web Crypto error, a failure of an Argon2 package), `cause` holds
 * the original, so `(error.cause as { code?: string } | undefined)?.code` tells
 * `ENOSPC` from `EACCES`. It is absent when the library itself found the problem, and
 * always when a v3 ciphertext fails to authenticate, because it would tell that the
 * password was right. It is not enumerable, so `JSON.stringify` leaves it out, but `console.log` and many
 * loggers print it, with its stack.
 */
export class CryptoError extends Error {
  public readonly type: CryptoErrorType;
  public readonly code: string;

  /**
   * Set by the file methods of the Node build if their temporary file is left
   * behind: its path, relative if the output path was. Usually it could not be
   * deleted, or somebody has moved it away from there, and it has been emptied if
   * that was possible. But with the code `OUTPUT_COPY_INCOMPLETE` it was kept on
   * purpose and is the only complete copy of the data, so do not delete it before
   * you have used it.
   *
   * Absent in every other case, and never set on a v3 authentication failure or
   * on what your own progress callback threw. Not enumerable, so `JSON.stringify`
   * leaves it out. README "Output files" has the details.
   */
  // `declare`, because a real field would put an enumerable `undefined` on every
  // error.
  declare public readonly leftoverPath?: string;

  constructor(
    message: string,
    type: CryptoErrorType = CryptoErrorType.VALIDATION_ERROR,
    code: string = 'CRYPTO_ERROR',
    options?: { cause?: unknown }
  ) {
    // `cause` is deliberately not declared as a field: a field without an
    // initialiser would set it back to `undefined` after this call.
    super(message, options);
    this.name = 'CryptoError';
    this.type = type;
    this.code = code;
  }
}
