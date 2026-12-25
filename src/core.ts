/**
 * Isomorphic (runtime-agnostic) cryptographic core for @hiprax/crypto.
 *
 * `CryptoCore` holds everything that is identical in Node and the browser:
 * constructor option-validation, the in-memory async `encryptBytes` /
 * `decryptBytes` API, header/AAD assembly, security-level classification, and
 * the tooling helpers (`inspectHeader`, `getParameters`, `validatePassword`,
 * …). It depends only on the pure modules `./types.js`, `./format-core.js`,
 * `./codec.js`, and the `./engine.js` interface — it references NO Node global
 * (`Buffer`, `process`) and imports NO Node builtin, so the exact same class
 * runs unchanged in both runtimes. The runtime-specific primitives (CSPRNG,
 * Argon2id, AES-256-GCM, SHA-256) are injected through the {@link CryptoEngine}
 * the constructor receives.
 *
 * The Node `CryptoManager` (in `./crypto-manager.js`) and the browser
 * `CryptoManager` (added later) both `extends CryptoCore`, inject their engine
 * plus a default Argon2id profile, and add the runtime-only surface (Node:
 * `Buffer`-typed low-level, sync, and file/streaming methods; browser: throwing
 * stubs for those). Because the shared logic lives here exactly once, the
 * wire format is guaranteed byte-identical across runtimes.
 *
 * **Isomorphic-file rule (enforced by ESLint `no-restricted-globals` /
 * `no-restricted-imports`):** this file must never touch `Buffer`/`process` or
 * import any `node:*` builtin. All byte work uses `Uint8Array` and the pure
 * `./codec.js` helpers (`utf8Encode`, `concatBytes`, `base64urlToBytes`, …).
 */

import type {
  CryptoManagerOptions,
  Argon2Options,
  EncryptionParameters,
  LegacyMode,
  ContainerMetadataInput,
  ContainerMetadata,
  DecryptedContainer,
  ResolvedDecryptKdfLimits,
} from './types.js';
import {
  CryptoError,
  CryptoErrorType,
  SecurityLevel,
  EncryptionAlgorithm,
} from './types.js';
import type { KdfHeaderParams, KdfId, ParsedHeader } from './format-core.js';
import {
  MAGIC_BYTES,
  MAGIC_LENGTH,
  VERSION_LENGTH,
  KDF_ID_LENGTH,
  HEADER_LENGTH,
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2_SHA256,
  hasMagic,
  FORMAT_VERSION,
  FORMAT_VERSION_COMMITTED,
  packHeader,
  parseHeader,
  MAX_ARGON2_MEMORY_COST,
  MAX_ARGON2_TIME_COST,
  MAX_ARGON2_PARALLELISM,
  MAX_PBKDF2_ITERATIONS,
  assertGcmPlaintextLimit,
  assertKdfWithinDecryptLimits,
  resolveDecryptKdfLimits,
} from './format-core.js';
import {
  utf8Encode,
  utf8Decode,
  bytesToBase64url,
  concatBytes,
  base64urlToBytes,
  isValidBase64url,
} from './codec.js';
import type { CryptoEngine } from './engine.js';

/**
 * Argon2id parameter thresholds that classify a {@link CryptoCore} into
 * {@link SecurityLevel} buckets. Each tier is the **minimum** parameter set
 * for that label — see {@link CryptoCore.getSecurityLevel} for the exact
 * classification logic.
 *
 * Marked `as const` so consumers receive a deeply-readonly TYPE (so attempts
 * to mutate are caught by TypeScript), and additionally `Object.freeze`d at
 * runtime (recursively, on the outer object and each tier sub-object) so
 * even untyped consumers (or third-party code reaching in through
 * `(SECURITY_THRESHOLDS as any).HIGH.memoryCost = 1`) cannot weaken the
 * thresholds and trick the classifier into reporting a higher tier than
 * the configuration deserves.
 *
 * Tier rationale. **These labels are this library's own, not quotations from
 * a standards body.** For calibration (verified against the cheat sheet's raw
 * source, 2026-09-10): OWASP states a MINIMUM configuration — "Use Argon2id
 * with a minimum configuration of 19 MiB of memory, an iteration count of 2,
 * and 1 degree of parallelism" — and separately LISTS five configurations that
 * "provide an equal level of defense, and the only difference is a trade off
 * between CPU and RAM usage": `m=47104` (46 MiB) `t=1`, `m=19456` (19 MiB)
 * `t=2`, `m=12288` (12 MiB) `t=3`, `m=9216` (9 MiB) `t=4`, `m=7168` (7 MiB)
 * `t=5`, all at `p=1`. It designates none of them a "first choice": the
 * ordering is a CPU/RAM trade-off, not a ranking. The lower-memory rows are
 * not below the minimum either, because each RAISES `t` as `m` falls.
 *
 *  - **HIGH**   `memoryCost = 2 ** 17` (128 MiB), `timeCost = 3` — the Node
 *    library default. Roughly 2.8x the memory of the highest-memory
 *    configuration OWASP lists, and far above its stated minimum on both
 *    axes. Deliberately conservative rather than a quotation from that list.
 *  - **ULTRA**  `memoryCost = 2 ** 19` (512 MiB), `timeCost = 4` — the
 *    "paranoid" tier; meaningful for offline/asymmetric workloads where the
 *    extra latency and memory pressure are tolerable.
 *  - **MEDIUM** `memoryCost = 2 ** 14` (16 MiB), `timeCost = 2` — the lowest
 *    tier this library labels acceptable, and **it sits below OWASP's stated
 *    minimum**: the same `t=2`, but 16 MiB against the 19 MiB OWASP asks for.
 *    It is this library's own floor, NOT an OWASP-endorsed configuration, and
 *    is appropriate only for resource-constrained devices whose operator has
 *    accepted that trade. Do not cite the 12/9/7 MiB rows as cover for it:
 *    those pair less memory with MORE iterations, which `MEDIUM` does not.
 *    Compare on the (memory, iteration) pair, never on memory alone.
 *
 * Anything below `MEDIUM` is reported as `LOW` with no fixed threshold of
 * its own.
 *
 * Re-exported from `crypto-manager.ts` and `index.ts` so downstream tooling
 * can introspect the thresholds (e.g. to assert at startup that a configured
 * policy is at least `HIGH`).
 */
export const SECURITY_THRESHOLDS = Object.freeze({
  ULTRA: Object.freeze({ memoryCost: 2 ** 19, timeCost: 4 }),
  HIGH: Object.freeze({ memoryCost: 2 ** 17, timeCost: 3 }),
  MEDIUM: Object.freeze({ memoryCost: 2 ** 14, timeCost: 2 }),
} as const);

/**
 * Default PBKDF2 iteration count for sync key derivation when producing new
 * v1 and v3 ciphertexts. Matches the OWASP 2023+ recommendation for
 * PBKDF2-HMAC-SHA256 (still current in 2026). Consumed only by the
 * constructor when defaulting `pbkdf2Iterations`; the Node sync paths read
 * the resolved instance field.
 */
const PBKDF2_DEFAULT_ITERATIONS = 600000;

/**
 * Iteration count assumed for legacy v0 sync ciphertexts (those produced by
 * versions of this library prior to 0.11.0, which used 100k iterations and
 * did not embed the iteration count in the ciphertext). v1 and v3 ciphertexts
 * carry the iteration count in their header and ignore this constant.
 */
const PBKDF2_LEGACY_ITERATIONS = 100000;

/**
 * Minimum length that allows a password to bypass character-category
 * requirements. Passwords meeting this length are accepted regardless of
 * character composition, so that users can rely on passphrases of several
 * randomly chosen words. {@link isValidPassword} says what that leaves unchecked.
 */
const PASSPHRASE_MIN_LENGTH = 20;

/**
 * Minimum length when relying on the legacy character-category rule.
 */
const PASSWORD_MIN_LENGTH = 8;

/**
 * Numeric identifier for the Argon2id variant. Matches the value the native
 * `argon2` module uses (`argon2id === 2`) and is surfaced verbatim in
 * {@link CryptoCore.getParameters}'s `argon2Options.type`. Hardcoded here (a
 * plain number, no import) so the isomorphic core never has to reach into a
 * runtime-specific engine module just to stamp this metadata; `engine.node.ts`
 * keeps its own copy for the native `argon2` call.
 */
const ARGON2_ID = 2;

/**
 * Number of leading base64url characters {@link CryptoCore.inspectHeader}
 * decodes from a string input.
 *
 * **Why a prefix is enough.** A v1 header is {@link HEADER_LENGTH} = 22 bytes
 * and sits at the very front of the record, so reading it never requires the
 * body. `inspectHeader` used to decode the WHOLE string — on a multi-megabyte
 * ciphertext that allocates (and immediately discards) a plaintext-sized byte
 * array to read 22 bytes.
 *
 * **Why 32 specifically.** `ceil(22 * 4 / 3) = 30` characters already carry
 * the 22 header bytes, but 30 is not a multiple of 4. Rounding up to the next
 * multiple of 4 makes the slice a whole number of base64 quanta, which is the
 * load-bearing property: a quantum-aligned prefix of a *canonical* string is
 * itself a canonical string, and its decode is a byte-exact prefix of the full
 * decode — no partial-sextet tail to reconstruct and no dependence on the
 * decoder's leniency rules. 32 characters decode to exactly 24 bytes: two more
 * than {@link parseHeader}'s 22 and twenty more than {@link hasMagic}'s 4. The
 * width is therefore `ceil(HEADER_LENGTH / 3) * 4`; it is spelled as a literal
 * because it is a fixed property of a frozen wire format, and
 * `inspect-prefix.test.ts` asserts the decode yields at least `HEADER_LENGTH`
 * bytes, so a future header growth past 24 bytes fails loudly rather than
 * silently truncating.
 *
 * **Why the canonical precondition holds.** The slice happens only AFTER
 * `isValidBase64url` has accepted the ENTIRE string, so by then the input is
 * known to be the exact form {@link bytesToBase64url} emits: URL-safe
 * alphabet only, unpadded, no whitespace, no standard-alphabet aliases. That
 * whole-string check deliberately does NOT narrow along with the decode —
 * narrowing it would silently start accepting a malformed tail.
 *
 * **Why the short-input branches are unaffected.** The smallest canonical
 * length above 32 is 34 — 33 is impossible, since `length % 4 === 1` carries
 * no whole byte — and it decodes to 25 bytes, so a sliced input always has the
 * full 24 bytes to work with. Every record too short to reach that width is
 * therefore decoded in its entirety, and the branches that depend on a short
 * decode (`null` for a non-magic record, `TRUNCATED_HEADER` for a
 * magic-bearing record under 22 bytes) see exactly the bytes they saw before.
 * Note the `length >` guard at the call site is a pure allocation saving, NOT
 * a correctness condition: `String.prototype.slice` already clamps its `end`
 * to the string length, so removing the guard would be behaviourally
 * identical — it would just copy a substring that is already the whole string.
 *
 * `src/__tests__/inspect-prefix.test.ts` pins the equivalence, the bound, and
 * every branch above.
 */
const HEADER_B64URL_PREFIX_CHARS = 32;

/** Length of the commitment field of a v3 ciphertext: one HMAC-SHA-256. */
export const COMMITMENT_LENGTH = 32;

/**
 * HMAC input that turns the derived key of a v3 ciphertext into its AES key. This
 * is HKDF-Expand (RFC 5869) for a single block: the label, then the counter 0x01.
 */
export const V3_ENCRYPTION_KEY_INFO = utf8Encode('@hiprax/crypto v3 enc\x01');

/**
 * Start of the HMAC input that gives the commitment of a v3 ciphertext. It differs
 * from {@link V3_ENCRYPTION_KEY_INFO} within the label, so whatever follows it, the
 * commitment, which is public, can never be the AES key.
 */
const V3_COMMITMENT_LABEL = utf8Encode('@hiprax/crypto v3 commit\x00');

/** What a decrypt method takes its input for: headerless, v1, or key-committing. */
export type CiphertextFormat = 'v0' | 'v1' | 'v3';

/**
 * The one error of a v3 ciphertext that cannot be authenticated, whether the
 * password is wrong (noticed at the commitment) or the data was changed (noticed
 * there or at the tag). Two different errors would tell which of the two it was,
 * and so would a `cause`, which only a rejected tag has: never add one.
 */
export function authenticationFailed(): CryptoError {
  return new CryptoError(
    'Decryption failed: unable to authenticate data',
    CryptoErrorType.DECRYPTION_FAILED,
    'DECRYPTION_FAILED'
  );
}

/**
 * Read one option from a caller-supplied object, ignoring a value that exists
 * only because `Object.prototype` carries it.
 *
 * Every plain object inherits from `Object.prototype`. If code elsewhere in the
 * host lets an attacker write a property there (prototype pollution), a plain
 * read of an option the caller never passed returns the attacker's value. For
 * this library that would mean header binding switched off, a decrypt budget
 * raised to 4 GiB, or a passphrase of the attacker's choosing.
 *
 * Any other source is honoured: an own property, a getter on a class prototype,
 * a value inherited from another object. While `Object.prototype` has no such
 * key there is nothing to ignore, and the read is exactly a plain one. The
 * value is always read through `source`, never through the prototype that holds
 * it, because a getter needs the instance as its receiver.
 *
 * The same few lines live in `format-core.ts` and `utils.ts`: exporting the
 * helper from `format-core.ts` would publish it, since the browser entry
 * re-exports that whole module. Keep the three copies identical.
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
 * Matches a surrogate that is not half of a valid pair. The `u` flag makes the
 * two halves of a pair one character, so they do not match. No `g` flag here or
 * below: `test` would then remember where it stopped.
 */
const LONE_SURROGATE = /\p{Surrogate}/u;

/**
 * Matches more than 128 characters in a row that join the one before them.
 *
 * Every character in front of which normalising cannot split a string is one of
 * these: a combining mark (many cost nothing, but counting them all is simple and
 * safe), or one of 50 letters that compose with the character before them, namely
 * the Hangul vowels U+1161 to U+1175, the Hangul final consonants U+11A8 to U+11C2,
 * and the vowel signs U+16D67 and U+16D68 of Kirat Rai. This is the list of Unicode
 * 17. A test compares it with the `normalize` of the runtime, because a later
 * version can add letters. Both classes must name the same ones.
 *
 * It looks for a run only where one starts, so each character is read once or
 * twice. Without the first group it would try again at every one, which takes
 * longer on runs of 128 than the normalisation this protects. A lookbehind would
 * say the same, but Safari before 16.4 has none.
 */
const TOO_MANY_COMBINING_MARKS =
  /(?:^|[^\p{M}\u1161-\u1175\u11A8-\u11C2\u{16D67}\u{16D68}])[\p{M}\u1161-\u1175\u11A8-\u11C2\u{16D67}\u{16D68}]{129}/u;

/**
 * Refuse a password that must not reach `normalize('NFC')`. The whole check takes
 * time proportional to the length.
 *
 * - A lone surrogate has no UTF-8 form. Every encoder writes U+FFFD for it, so
 *   passwords that differ only there would derive the same key.
 * - Normalising sorts and composes each run of characters that join the one before
 *   them, combining marks above all, on the calling thread and in time that can
 *   grow with the square of the run. 100 KB can take seconds.
 *
 * A module function, because the constructor needs it before `this` is complete
 * and must not call a method that a subclass can replace.
 *
 * @param name - what the message calls the value. It never contains the value.
 */
function assertNormalizable(
  password: string,
  name: 'Password' | 'defaultPassphrase'
): void {
  if (LONE_SURROGATE.test(password)) {
    throw new CryptoError(
      `${name} is not well-formed Unicode: it contains a lone surrogate, half ` +
        'of a UTF-16 pair. Encoded, it is the same as U+FFFD, so different ' +
        'passwords would give one key. For data sealed under such a password, ' +
        'see "Passwords that are refused" in the README.',
      CryptoErrorType.INVALID_INPUT,
      'PASSWORD_NOT_WELL_FORMED'
    );
  }
  if (TOO_MANY_COMBINING_MARKS.test(password)) {
    throw new CryptoError(
      `${name} has more than 128 characters in a row that join the one before ` +
        'them, such as combining marks. Normalising them can take very long. For ' +
        'data sealed under such a password, see "Passwords that are refused" in ' +
        'the README.',
      CryptoErrorType.INVALID_INPUT,
      'PASSWORD_TOO_MANY_COMBINING_MARKS'
    );
  }
}

/**
 * The name of every constructor option. The type makes a missing one, and one
 * that does not exist, a compile error.
 */
const OPTION_NAMES: Readonly<
  Record<keyof Required<CryptoManagerOptions>, true>
> = Object.freeze({
  memoryCost: true,
  timeCost: true,
  parallelism: true,
  aad: true,
  defaultPassphrase: true,
  legacyMode: true,
  pbkdf2Iterations: true,
  legacyPbkdf2Iterations: true,
  skipPasswordValidation: true,
  legacyHeaderAad: true,
  strictEncoding: true,
  keyCommitment: true,
  requireKeyCommitment: true,
  decryptKdfLimits: true,
});

/** Option names shorter than this, such as `aad`, have unrelated neighbours. */
const MIN_LENGTH_FOR_ONE_EDIT = 5;

/** `name` without the differences between `legacyMode` and `LEGACY_MODE`. */
function foldName(name: string): string {
  return name.toLowerCase().replace(/[-_]/g, '');
}

/** Do the two differ by at most one inserted, removed or replaced character? */
function isWithinOneEdit(a: string, b: string): boolean {
  if (Math.abs(a.length - b.length) > 1) {
    return false;
  }
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) {
    start++;
  }
  // What is left when the common start and the common end are taken away.
  let endA = a.length;
  let endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--;
    endB--;
  }
  return endA - start <= 1 && endB - start <= 1;
}

/**
 * Is `key`, which is not `name`, that option name with a mistake in it? Either it
 * is the same name in another spelling, or it is one character away from it.
 *
 * Exported for `validatePath` in `utils.ts`, not for users of the package: no
 * entry point re-exports it.
 */
export function isNearlyOptionName(key: string, name: string): boolean {
  return (
    foldName(key) === foldName(name) ||
    (name.length >= MIN_LENGTH_FOR_ONE_EDIT && isWithinOneEdit(key, name))
  );
}

/**
 * Is `key` the field in which a class keeps the option `name`? That is the same
 * name with underscores before or after it, while the option itself comes from a
 * getter: `_memoryCost` behind `get memoryCost()`. The getter is looked up, not
 * called, because every option is read once. A plain value under the name does
 * not count: a typing mistake over inherited defaults must stay one.
 *
 * `format-core.ts` holds the same function, for the reason {@link readOption}
 * gives. Keep the two identical.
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
 * Refuse an own key that is nearly the name of an option. Nothing else notices
 * `requireKeycommitment`: the manager would work, without the protection.
 *
 * Any other unknown name is ignored, because 1.x callers pass objects that carry
 * settings of their own. Values are not read, and the message names only the keys.
 */
function assertOptionNames(supplied: CryptoManagerOptions): void {
  for (const key of Object.keys(supplied)) {
    if (Object.hasOwn(OPTION_NAMES, key)) {
      continue;
    }
    const meant = Object.keys(OPTION_NAMES).find(name =>
      isNearlyOptionName(key, name)
    );
    if (meant !== undefined && !isFieldBehindGetter(supplied, key, meant)) {
      throw new CryptoError(
        `Unknown option ${JSON.stringify(key)}. Did you mean "${meant}"? An ` +
          'option under a wrong name would have no effect.',
        CryptoErrorType.INVALID_INPUT,
        'UNKNOWN_OPTION'
      );
    }
  }
}

/** Every constructor option, always present as an OWN key. */
type ManagerOptionsSnapshot = {
  readonly [K in keyof Required<CryptoManagerOptions>]:
    CryptoManagerOptions[K] | undefined;
};

/**
 * Read every constructor option exactly once.
 *
 * Two properties matter. An omitted option becomes an own key holding
 * `undefined`, so a later plain read of the snapshot cannot fall through to
 * `Object.prototype`; do not turn this into conditional assignments. And a
 * getter cannot pass validation with one value and be used with another. The
 * mapped type makes an option missing from this list a compile error.
 */
function snapshotOptions(
  supplied: CryptoManagerOptions
): ManagerOptionsSnapshot {
  return {
    memoryCost: readOption(supplied, 'memoryCost'),
    timeCost: readOption(supplied, 'timeCost'),
    parallelism: readOption(supplied, 'parallelism'),
    aad: readOption(supplied, 'aad'),
    defaultPassphrase: readOption(supplied, 'defaultPassphrase'),
    legacyMode: readOption(supplied, 'legacyMode'),
    pbkdf2Iterations: readOption(supplied, 'pbkdf2Iterations'),
    legacyPbkdf2Iterations: readOption(supplied, 'legacyPbkdf2Iterations'),
    skipPasswordValidation: readOption(supplied, 'skipPasswordValidation'),
    legacyHeaderAad: readOption(supplied, 'legacyHeaderAad'),
    strictEncoding: readOption(supplied, 'strictEncoding'),
    keyCommitment: readOption(supplied, 'keyCommitment'),
    requireKeyCommitment: readOption(supplied, 'requireKeyCommitment'),
    decryptKdfLimits: readOption(supplied, 'decryptKdfLimits'),
  };
}

/**
 * Give `manager` its own `defaultPassphrase` property, `undefined` when it holds
 * none. The passphrase lives in a closure behind a non-enumerable accessor, so
 * printing, serialising or copying a manager does not show it, while subclasses
 * and a `Proxy` around the manager still read it as a plain property.
 *
 * - The property is always defined. Without an own one, a `defaultPassphrase`
 *   planted on `Object.prototype` would be used as the passphrase.
 * - The descriptor has no prototype, because an inherited `value` or `writable`
 *   beside a getter makes `defineProperty` throw.
 * - It is configurable, because the setter defines it again and because a
 *   subclass may declare a field of this name.
 * - The setter defines the property again on the object that was written to, as
 *   a write to a plain property does. A shared variable would let a write to a
 *   frozen manager, or to an object that inherits from this one, change the
 *   passphrase held here.
 */
function holdPassphrase(manager: object, passphrase: string | undefined): void {
  Object.defineProperty(
    manager,
    'defaultPassphrase',
    Object.assign(Object.create(null) as PropertyDescriptor, {
      enumerable: false,
      configurable: true,
      get: (): string | undefined => passphrase,
      set(this: object, next: string | undefined): void {
        holdPassphrase(this, next);
      },
    })
  );
}

/** What every typed array of this realm inherits from. It has no name of its own. */
const TYPED_ARRAY_PROTOTYPE = Object.getPrototypeOf(
  Uint8Array.prototype
) as object;

/**
 * Whether `value` is a `Uint8Array` (or a `Buffer`), of this realm or another one,
 * such as an iframe. The built-in getter that is called here reads the kind from
 * the array itself, so another realm, a subclass or a changed `Symbol.toStringTag`
 * does not mislead it. For a value that is no typed array it gives `undefined`.
 */
function isUint8Array(value: unknown): value is Uint8Array {
  return (
    Reflect.get(TYPED_ARRAY_PROTOTYPE, Symbol.toStringTag, value) ===
    'Uint8Array'
  );
}

/**
 * Copy the caller's plaintext. Call it after all checks and before the first
 * `await`: the caller's code runs while a key is derived and may reuse or transfer
 * the array meanwhile, and then something else would be sealed without an error.
 * The caller of this function clears the copy.
 *
 * It must stay `new Uint8Array(data)`, which throws for an array whose memory is
 * gone. Such an array reports the length 0, and `Buffer.from` makes an empty buffer
 * of it, which would be sealed as an empty message. `data.slice()` of a `Buffer` is
 * no copy, so clearing it would wipe the caller's data.
 *
 * @throws CryptoError `INVALID_INPUT` / `INVALID_DATA` if the memory is gone. An
 *   error of another kind, a lack of memory, is passed on.
 */
function takePlaintext(data: Uint8Array): Uint8Array {
  try {
    return new Uint8Array(data);
  } catch (error) {
    // By name, because `instanceof` depends on the realm the error is from.
    if ((error as Error).name !== 'TypeError') {
      throw error;
    }
    throw new CryptoError(
      'Data cannot be read: its ArrayBuffer was transferred to another owner or made smaller',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_DATA',
      { cause: error }
    );
  }
}

/**
 * Pure (static) password-strength validator. Does NOT depend on any
 * `CryptoCore` instance state — it is a deterministic function of the
 * password string alone. Extracted to module scope so that the
 * `CryptoCore` constructor can validate `defaultPassphrase` BEFORE
 * `this` is fully initialised (the public `validatePassword` instance
 * method delegates here).
 *
 * Acceptance rules (a password is valid if EITHER condition holds):
 *
 *  1. **Passphrase rule:** at least {@link PASSPHRASE_MIN_LENGTH} (20)
 *     characters, regardless of character composition. This accepts passphrases
 *     of several words, which lack uppercase / digit / special-char categories.
 *
 *  2. **Composition rule (legacy):** at least
 *     {@link PASSWORD_MIN_LENGTH} (8) characters, AND contains at least one
 *     uppercase letter, one lowercase letter, one digit, and one
 *     non-alphanumeric character (matched by `/[^A-Za-z0-9]/`, which is
 *     intentionally broader than the previous narrow allow-list of
 *     `[!@#$%^&*(),.?":{}|<>]`).
 *
 * Non-string input or `null`/`undefined` returns `false`.
 *
 * **`true` does not say that the password is hard to guess.** Twenty times `a` and
 * `Password1!` meet a rule each. NIST SP 800-63B, which asks for length instead of
 * composition rules, also requires a comparison with a list of commonly used,
 * expected and compromised passwords. This library does not do that for you: check
 * a password that a person chose against such a list before you use it here.
 *
 * It is not an answer about the form either. A password with a lone surrogate, or
 * with more than 128 combining marks or letters that join the one before them in a
 * row, is refused when a key is derived.
 *
 * @param password - The password to validate.
 * @returns `true` iff the password meets either acceptance rule.
 */
export function isValidPassword(password: string): boolean {
  if (!password || typeof password !== 'string') {
    return false;
  }

  // Passphrase rule: long enough to skip character-category checks.
  if (password.length >= PASSPHRASE_MIN_LENGTH) {
    return true;
  }

  // Legacy composition rule: 8+ chars with all four categories. We
  // deliberately use `[^A-Za-z0-9]` (any non-alphanumeric character)
  // rather than the previous narrow allow-list `[!@#$%^&*(),.?":{}|<>]`
  // so that common but previously-rejected specials like `_` `-` `+` `[` `]`
  // and non-ASCII punctuation now count as "special".
  const hasUpperCase = /[A-Z]/.test(password);
  const hasLowerCase = /[a-z]/.test(password);
  const hasNumbers = /\d/.test(password);
  const hasSpecialChar = /[^A-Za-z0-9]/.test(password);

  return (
    password.length >= PASSWORD_MIN_LENGTH &&
    hasUpperCase &&
    hasLowerCase &&
    hasNumbers &&
    hasSpecialChar
  );
}

// ===========================================================================
// v2 container mode (additive envelope format).
//
// The container is a SEPARATE wire format from the v1 text/file ciphertext: it
// reuses the 22-byte "HPCR" header SHAPE but stamps version 0x02, and it does
// NOT touch the v0, v1 and v3 encrypt/decrypt paths
// (`encryptBytes`/`decryptBytes`).
// It seals a payload under a two-layer key hierarchy (an Argon2id
// key-encryption-key wraps a random data-encryption-key), encrypts a
// confidential metadata block (filename/mime/size + the plaintext SHA-256)
// under the DEK, and re-verifies that SHA-256 on decrypt. All three GCM
// segments are bound to the same AAD: the configured context string
// (`this.aad`) concatenated with the verbatim 22-byte header, so the `aad`
// option gives containers the same cross-application domain separation it
// gives v1 ciphertexts.
//
// Layout (offsets assume the fixed AES-256-GCM sizes below):
//   [magic "HPCR":4][ver 0x02:1][kdfId 0x00:1][argon2 params:16]  # 22B header
//   [salt:32]
//   [kekIv:12][wrappedDek:32][kekTag:16]                          # DEK wrap
//   [metaIv:12][metaLen:u32BE 4][encMeta:metaLen][metaTag:16]     # metadata
//   [dataIv:12][encData:variable][dataTag:16]                     # payload
// ===========================================================================

/**
 * Container format version byte (v1 text/file ciphertext uses
 * `FORMAT_VERSION` = 0x01). Feeding a v2 blob to the v1
 * `decryptBytes`/`decryptText` path is rejected — in `auto` mode the v1
 * `parseHeader` throws `UNSUPPORTED_VERSION`, which the v0 fallback cannot
 * rescue, so a `CryptoError` is thrown either way — and {@link parseV2Container}
 * rejects any blob whose version byte is not 0x02.
 */
export const CONTAINER_VERSION = 0x02;

/**
 * Length of the random data-encryption-key (a 32-byte AES-256 DEK, wrapped
 * under the Argon2id-derived KEK). Its GCM-wrapped ciphertext is the same
 * length (AES-GCM ciphertext length equals plaintext length).
 */
const CONTAINER_DEK_LENGTH = 32;

/** Salt length for the container KEK derivation (matches the v1 salt length). */
const CONTAINER_SALT_LENGTH = 32;

/** GCM nonce length for every container segment (matches the v1 IV length). */
const CONTAINER_IV_LENGTH = 12;

/** GCM tag length for every container segment (matches the v1 tag length). */
const CONTAINER_TAG_LENGTH = 16;

/**
 * This module's private copy of the magic bytes, taken while the modules load
 * and so before any consumer can hold the exported {@link MAGIC_BYTES}. Writing
 * to that export cannot change the containers produced here.
 */
const CONTAINER_MAGIC = new Uint8Array(MAGIC_BYTES);

/** Width of the big-endian u32 length prefix in front of the encrypted meta block. */
const CONTAINER_META_LENGTH_FIELD_BYTES = 4;

/**
 * Fixed byte overhead of a v2 container — every segment EXCEPT the variable
 * `encMeta` (whose length is the `metaLen` prefix) and the variable `encData`.
 * Sum: header(22) + salt(32) + kekIv(12) + wrappedDek(32) + kekTag(16) +
 * metaIv(12) + metaLen(4) + metaTag(16) + dataIv(12) + dataTag(16) = 174. The
 * smallest possible container is exactly this many bytes (metaLen = 0, empty
 * payload), so any shorter input cannot be a valid container.
 */
const CONTAINER_FIXED_OVERHEAD =
  HEADER_LENGTH +
  CONTAINER_SALT_LENGTH +
  CONTAINER_IV_LENGTH + // kekIv
  CONTAINER_DEK_LENGTH + // wrappedDek
  CONTAINER_TAG_LENGTH + // kekTag
  CONTAINER_IV_LENGTH + // metaIv
  CONTAINER_META_LENGTH_FIELD_BYTES + // metaLen
  CONTAINER_TAG_LENGTH + // metaTag
  CONTAINER_IV_LENGTH + // dataIv
  CONTAINER_TAG_LENGTH; // dataTag

/** Meta flag bit: a filename field follows the fixed meta prefix. */
const META_FLAG_FILENAME = 0x01;

/** Meta flag bit: a mime field follows (after the filename field, if present). */
const META_FLAG_MIME = 0x02;

/** Every flag bit the current meta schema defines (for strict rejection of others). */
const META_KNOWN_FLAGS = META_FLAG_FILENAME | META_FLAG_MIME;

/**
 * Fixed prefix of the plaintext meta block: `flags(1) + size(u32BE, 4) +
 * sha256(32)` = 37 bytes. Optional filename/mime blocks (each a `u16BE`
 * length prefix + UTF-8 bytes) follow only when their flag bit is set.
 */
const META_FIXED_PREFIX_BYTES = 1 + 4 + 32;

/** u16 cap on a single meta string field (filename or mime), in UTF-8 bytes. */
const MAX_META_STRING_BYTES = 0xffff;

/** u32 cap on the container payload size field. */
const MAX_CONTAINER_DATA_SIZE = 0xffffffff;

/**
 * Construct a big-endian {@link DataView} bound to exactly `bytes`' region
 * (mirrors the `format-core.ts` helper). The explicit `byteOffset`/`byteLength`
 * are required because a `Uint8Array` may be a subarray view into a larger
 * backing store (e.g. a pooled Node byte buffer); a bare
 * `new DataView(bytes.buffer)` would read from the pool start and silently
 * corrupt every multi-byte read/write.
 */
function viewOf(bytes: Uint8Array): DataView {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

/**
 * Constant-time equality for two byte arrays. Used to compare the recomputed
 * plaintext SHA-256 against the container's embedded digest without leaking a
 * timing signal on how many leading bytes matched. Length inequality
 * short-circuits (both are the fixed 32-byte digest length, so the length is
 * not secret).
 */
function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Pack the 22-byte v2 container header:
 * `[magic "HPCR":4][version 0x02:1][kdfId 0x00:1][memoryCost u32BE:4]
 * [timeCost u32BE:4][parallelism u16BE:2][reserved 6×0x00]` — the same byte
 * shape as the v1 Argon2id header but with the version byte stamped
 * {@link CONTAINER_VERSION}. Bound verbatim into the AAD of all three
 * container GCM segments, so any header tamper (including a reserved byte)
 * flips every tag. The parameters come from the instance's already-validated
 * (DoS-capped) Argon2id options, so they always fit their u32/u16 fields.
 */
function packContainerHeader(params: {
  memoryCost: number;
  timeCost: number;
  parallelism: number;
}): Uint8Array {
  const header = new Uint8Array(HEADER_LENGTH);
  header.set(CONTAINER_MAGIC, 0);
  const view = viewOf(header);
  view.setUint8(MAGIC_LENGTH, CONTAINER_VERSION);
  view.setUint8(MAGIC_LENGTH + VERSION_LENGTH, KDF_ID_ARGON2ID);
  const paramsOffset = MAGIC_LENGTH + VERSION_LENGTH + KDF_ID_LENGTH; // 6
  view.setUint32(paramsOffset, params.memoryCost, false);
  view.setUint32(paramsOffset + 4, params.timeCost, false);
  view.setUint16(paramsOffset + 8, params.parallelism, false);
  // Remaining 6 reserved bytes stay zero (from `new Uint8Array`).
  return header;
}

/**
 * Serialize container metadata into the canonical plaintext meta block that is
 * then encrypted under the DEK. Layout:
 * `[flags u8][size u32BE][sha256 32]` then, only when the matching flag bit is
 * set, `[filenameLen u16BE][filename UTF-8]` and `[mimeLen u16BE][mime UTF-8]`.
 * `filename`/`mime` bytes must each be ≤ 65535 (validated by the caller).
 */
export function serializeV2Meta(input: {
  size: number;
  sha256: Uint8Array;
  filename: Uint8Array | undefined;
  mime: Uint8Array | undefined;
}): Uint8Array {
  const flags =
    (input.filename !== undefined ? META_FLAG_FILENAME : 0) |
    (input.mime !== undefined ? META_FLAG_MIME : 0);

  const prefix = new Uint8Array(META_FIXED_PREFIX_BYTES);
  const prefixView = viewOf(prefix);
  prefixView.setUint8(0, flags);
  prefixView.setUint32(1, input.size, false);
  prefix.set(input.sha256, 5);

  const parts: Uint8Array[] = [prefix];
  if (input.filename !== undefined) {
    const lenField = new Uint8Array(2);
    viewOf(lenField).setUint16(0, input.filename.length, false);
    parts.push(lenField, input.filename);
  }
  if (input.mime !== undefined) {
    const lenField = new Uint8Array(2);
    viewOf(lenField).setUint16(0, input.mime.length, false);
    parts.push(lenField, input.mime);
  }
  const block = concatBytes(...parts);
  // `prefix` held a second copy of the digest.
  prefix.fill(0);
  return block;
}

/** Parsed container metadata (from a decrypted, authenticated meta block). */
export interface ParsedV2Meta {
  /** Original plaintext byte length embedded by the producer. */
  size: number;
  /** Embedded SHA-256 of the plaintext (a fresh 32-byte copy). */
  sha256: Uint8Array;
  /** Producer-supplied filename, if the filename flag was set. */
  filename?: string;
  /** Producer-supplied mime, if the mime flag was set. */
  mime?: string;
}

/**
 * Parse the decrypted plaintext meta block produced by {@link serializeV2Meta}.
 * This runs ONLY on bytes that already passed GCM authentication under the DEK,
 * so it is not a pre-authentication attack surface; its strict bounds/flag/
 * trailing-byte checks are defence-in-depth against an internally-inconsistent
 * container. The `sha256` is returned as a fresh copy so the caller can scrub
 * the source block independently.
 *
 * @throws CryptoError(DECRYPTION_FAILED, 'CONTAINER_METADATA_MALFORMED') on a
 *   short block, a length prefix that overruns the block, an unknown flag bit,
 *   or trailing bytes.
 */
export function parseV2Meta(meta: Uint8Array): ParsedV2Meta {
  if (meta.length < META_FIXED_PREFIX_BYTES) {
    throw new CryptoError(
      'Container metadata block is too short',
      CryptoErrorType.DECRYPTION_FAILED,
      'CONTAINER_METADATA_MALFORMED'
    );
  }
  const view = viewOf(meta);
  const flags = view.getUint8(0);
  const size = view.getUint32(1, false);
  let offset = META_FIXED_PREFIX_BYTES;

  const readString = (): string => {
    if (offset + 2 > meta.length) {
      throw new CryptoError(
        'Container metadata length prefix is truncated',
        CryptoErrorType.DECRYPTION_FAILED,
        'CONTAINER_METADATA_MALFORMED'
      );
    }
    const len = view.getUint16(offset, false);
    offset += 2;
    if (offset + len > meta.length) {
      throw new CryptoError(
        'Container metadata field overruns the block',
        CryptoErrorType.DECRYPTION_FAILED,
        'CONTAINER_METADATA_MALFORMED'
      );
    }
    const value = utf8Decode(meta.subarray(offset, offset + len));
    offset += len;
    return value;
  };

  let filename: string | undefined;
  let mime: string | undefined;
  if ((flags & META_FLAG_FILENAME) !== 0) {
    filename = readString();
  }
  if ((flags & META_FLAG_MIME) !== 0) {
    mime = readString();
  }
  // A genuine block sets only known flags and consumes exactly its declared
  // fields — reject unknown flag bits or any trailing bytes.
  if ((flags & ~META_KNOWN_FLAGS) !== 0 || offset !== meta.length) {
    throw new CryptoError(
      'Container metadata block has unknown flags or trailing bytes',
      CryptoErrorType.DECRYPTION_FAILED,
      'CONTAINER_METADATA_MALFORMED'
    );
  }

  // Copy, explicitly: `Buffer.prototype.slice` SHADOWS
  // `Uint8Array.prototype.slice` and returns an aliasing VIEW, so a bare
  // `.slice(...)` here would be a copy in the browser and a view in Node —
  // where `meta` is always a `Buffer`, because that is what `nodeAeadDecrypt`
  // returns. Wrapping the subarray in `new Uint8Array(...)` copies in both
  // runtimes, so the caller can scrub the block without blanking the digest.
  // (Do NOT read that as `new Uint8Array(view)`: `view` is the DataView bound
  // above, and a DataView is neither a TypedArray nor iterable, so that
  // spelling would yield an EMPTY array.) Taken last, after every check above,
  // so that a malformed block leaves no copy of the digest behind.
  const sha256 = new Uint8Array(meta.subarray(5, META_FIXED_PREFIX_BYTES));
  const result: ParsedV2Meta = { size, sha256 };
  if (filename !== undefined) {
    result.filename = filename;
  }
  if (mime !== undefined) {
    result.mime = mime;
  }
  return result;
}

/** Byte-range views over a structurally-valid v2 container (pre-auth parse). */
export interface ParsedV2Container {
  /** The 22-byte header, verbatim — bound (after `this.aad`) into every segment's AAD. */
  header: Uint8Array;
  /** Argon2id salt for the KEK derivation. */
  salt: Uint8Array;
  /** GCM nonce for the DEK-wrap segment. */
  kekIv: Uint8Array;
  /** The AES-GCM-wrapped DEK ciphertext (32 bytes). */
  wrappedDek: Uint8Array;
  /** GCM tag for the DEK-wrap segment. */
  kekTag: Uint8Array;
  /** GCM nonce for the encrypted-metadata segment. */
  metaIv: Uint8Array;
  /** The encrypted metadata block (`metaLen` bytes). */
  encMeta: Uint8Array;
  /** GCM tag for the encrypted-metadata segment. */
  metaTag: Uint8Array;
  /** GCM nonce for the encrypted-payload segment. */
  dataIv: Uint8Array;
  /** The encrypted payload (variable length, may be empty). */
  encData: Uint8Array;
  /** GCM tag for the encrypted-payload segment. */
  dataTag: Uint8Array;
  /** Argon2id KEK-derivation parameters embedded in the header. */
  argonParams: { memoryCost: number; timeCost: number; parallelism: number };
}

/**
 * Structurally parse a v2 container WITHOUT any key derivation or decryption —
 * the pre-authentication surface that consumes attacker-controlled bytes. It
 * mirrors {@link parseHeader}'s discipline: bounded reads, DoS-capped KDF
 * parameters, and a typed {@link CryptoError} (never a raw throw) on every
 * malformed input, so {@link CryptoCore.decryptContainer} can reject a bad
 * blob before a single Argon2id byte is computed. Returned segments are
 * subarray VIEWS over `bytes` (no copy).
 *
 * @throws CryptoError with one of: `INVALID_CONTAINER_INPUT` (non-Uint8Array),
 *   `TRUNCATED_CONTAINER` (too short / `metaLen` overruns the buffer),
 *   `CONTAINER_INVALID_MAGIC` (no "HPCR"), `CONTAINER_UNSUPPORTED_VERSION`
 *   (version ≠ 0x02), `CONTAINER_UNSUPPORTED_KDF` (kdfId ≠ Argon2id),
 *   `CONTAINER_INVALID_HEADER_PARAM` (zero/negative or sub-floor params), or
 *   `CONTAINER_KDF_PARAMS_OUT_OF_BOUNDS` (params over the DoS caps).
 */
export function parseV2Container(bytes: Uint8Array): ParsedV2Container {
  if (!(bytes instanceof Uint8Array)) {
    throw new CryptoError(
      'Container input must be a Uint8Array',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_CONTAINER_INPUT'
    );
  }
  if (bytes.length < CONTAINER_FIXED_OVERHEAD) {
    throw new CryptoError(
      `Container is too small to be valid (need at least ${CONTAINER_FIXED_OVERHEAD} bytes, got ${bytes.length})`,
      CryptoErrorType.INVALID_INPUT,
      'TRUNCATED_CONTAINER'
    );
  }
  if (!hasMagic(bytes)) {
    throw new CryptoError(
      'Missing or invalid container magic bytes (expected "HPCR")',
      CryptoErrorType.DECRYPTION_FAILED,
      'CONTAINER_INVALID_MAGIC'
    );
  }

  const view = viewOf(bytes);
  const version = view.getUint8(MAGIC_LENGTH);
  if (version !== CONTAINER_VERSION) {
    throw new CryptoError(
      `Unsupported container version: 0x${version
        .toString(16)
        .padStart(2, '0')} (this build produces 0x02)`,
      CryptoErrorType.DECRYPTION_FAILED,
      'CONTAINER_UNSUPPORTED_VERSION'
    );
  }
  const kdfId = view.getUint8(MAGIC_LENGTH + VERSION_LENGTH);
  if (kdfId !== KDF_ID_ARGON2ID) {
    throw new CryptoError(
      `Unsupported container KDF id: 0x${kdfId
        .toString(16)
        .padStart(2, '0')} (containers require Argon2id)`,
      CryptoErrorType.DECRYPTION_FAILED,
      'CONTAINER_UNSUPPORTED_KDF'
    );
  }

  const paramsOffset = MAGIC_LENGTH + VERSION_LENGTH + KDF_ID_LENGTH; // 6
  const memoryCost = view.getUint32(paramsOffset, false);
  const timeCost = view.getUint32(paramsOffset + 4, false);
  const parallelism = view.getUint16(paramsOffset + 8, false);
  if (memoryCost <= 0 || timeCost <= 0 || parallelism <= 0) {
    throw new CryptoError(
      'Container Argon2id header parameters must all be positive',
      CryptoErrorType.DECRYPTION_FAILED,
      'CONTAINER_INVALID_HEADER_PARAM'
    );
  }
  if (
    memoryCost > MAX_ARGON2_MEMORY_COST ||
    timeCost > MAX_ARGON2_TIME_COST ||
    parallelism > MAX_ARGON2_PARALLELISM
  ) {
    throw new CryptoError(
      `Container Argon2id parameters exceed accepted bounds (memoryCost <= ${MAX_ARGON2_MEMORY_COST}, ` +
        `timeCost <= ${MAX_ARGON2_TIME_COST}, parallelism <= ${MAX_ARGON2_PARALLELISM}). ` +
        `Got memoryCost=${memoryCost}, timeCost=${timeCost}, parallelism=${parallelism}.`,
      CryptoErrorType.INVALID_INPUT,
      'CONTAINER_KDF_PARAMS_OUT_OF_BOUNDS'
    );
  }
  const argon2MemFloor = 8 * parallelism;
  if (memoryCost < argon2MemFloor) {
    throw new CryptoError(
      `Container Argon2id memoryCost (${memoryCost}) must be at least 8 * parallelism ` +
        `(${argon2MemFloor} = 8 × ${parallelism})`,
      CryptoErrorType.DECRYPTION_FAILED,
      'CONTAINER_INVALID_HEADER_PARAM'
    );
  }

  // Fixed-offset segment slicing. `take` advances a cursor so the byte math
  // stays in one place; every slice is a view over `bytes` (no copy).
  let offset = 0;
  const take = (length: number): Uint8Array => {
    const seg = bytes.subarray(offset, offset + length);
    offset += length;
    return seg;
  };

  const header = take(HEADER_LENGTH);
  const salt = take(CONTAINER_SALT_LENGTH);
  const kekIv = take(CONTAINER_IV_LENGTH);
  const wrappedDek = take(CONTAINER_DEK_LENGTH);
  const kekTag = take(CONTAINER_TAG_LENGTH);
  const metaIv = take(CONTAINER_IV_LENGTH);
  const metaLen = view.getUint32(offset, false);
  offset += CONTAINER_META_LENGTH_FIELD_BYTES;

  // metaLen must leave room for metaTag + dataIv + dataTag (encData may be 0).
  const requiredLength = CONTAINER_FIXED_OVERHEAD + metaLen;
  if (bytes.length < requiredLength) {
    throw new CryptoError(
      `Container metadata length (${metaLen}) overruns the buffer`,
      CryptoErrorType.INVALID_INPUT,
      'TRUNCATED_CONTAINER'
    );
  }

  const encMeta = take(metaLen);
  const metaTag = take(CONTAINER_TAG_LENGTH);
  const dataIv = take(CONTAINER_IV_LENGTH);
  const encDataLength = bytes.length - offset - CONTAINER_TAG_LENGTH;
  const encData = take(encDataLength);
  const dataTag = take(CONTAINER_TAG_LENGTH);

  return {
    header,
    salt,
    kekIv,
    wrappedDek,
    kekTag,
    metaIv,
    encMeta,
    metaTag,
    dataIv,
    encData,
    dataTag,
    argonParams: { memoryCost, timeCost, parallelism },
  };
}

/**
 * Abstract, runtime-agnostic base class for the high-security encryption
 * manager. Holds the shared option validation, the isomorphic in-memory
 * `encryptBytes`/`decryptBytes` API, and the classification/tooling helpers.
 * Concrete subclasses inject a {@link CryptoEngine} and the default Argon2id
 * profile for their runtime and add any runtime-only methods.
 */
export abstract class CryptoCore {
  protected readonly algorithm: string;
  protected readonly keyLength: number;
  protected readonly ivLength: number;
  protected readonly saltLength: number;
  protected readonly tagLength: number;
  protected readonly argon2Options: Argon2Options;
  /**
   * Additional Authenticated Data context bytes, UTF-8-encoded from the
   * configured `aad` string. Stored as a `Uint8Array` (not a Node `Buffer`)
   * so the core stays runtime-agnostic; Node subclass call sites that pass
   * this to the `Buffer`-guarded low-level API wrap it in `Buffer.from(...)`.
   */
  protected readonly aad: Uint8Array;
  /**
   * Password retained by the manager when `defaultPassphrase` is set in
   * the constructor. Stored as a plain V8 string — V8 strings are
   * immutable and GC-managed, so the library cannot scrub this value with
   * `secureClear` (which only zero-fills byte-array allocations).
   *
   * **Not shown by default:** the property is a non-enumerable accessor, so
   * printing, serialising or copying the manager leaves it out. Reading it
   * returns it, and so does `util.inspect` with both `showHidden` and
   * `getters`. A field of this name declared by a subclass can replace the
   * accessor, and is then printed like any other field.
   *
   * **Lifetime:** the passphrase stays resident in process memory for the
   * full lifetime of this instance, plus an unbounded GC tail for any
   * internal V8 string copies created along the way. Long-lived managers
   * therefore keep the passphrase resident for the whole process lifetime.
   *
   * **Recommendation:** for sensitive workloads, prefer passing the
   * password explicitly to each encrypt/decrypt call rather than relying
   * on `defaultPassphrase`.
   */
  declare protected readonly defaultPassphrase?: string;
  protected readonly legacyMode: LegacyMode;
  protected readonly pbkdf2Iterations: number;
  protected readonly legacyPbkdf2Iterations: number;
  /**
   * When true, AES-GCM AAD for v1 ciphertexts uses just `this.aad` (the
   * v1.0.0 behaviour), when this manager encrypts as well as when it
   * decrypts. Default false — the AAD includes the on-disk v1
   * header bytes, so any tampering with the header (including the
   * reserved-byte regions) flips the GCM tag and decryption fails.
   */
  protected readonly legacyHeaderAad: boolean;
  /**
   * When true, a ciphertext string must be in the exact form encrypting
   * produces; see {@link decodeEncryptedText}. Default false.
   */
  protected readonly strictEncoding: boolean;
  /** When true, the encrypt methods write v3 instead of v1. Default false. */
  protected readonly keyCommitment: boolean;
  /**
   * When true, a decrypt method refuses every format but v3; see
   * {@link assertCommitmentPolicy}. Default false.
   */
  protected readonly requireKeyCommitment: boolean;
  /**
   * The runtime-specific cryptographic engine (Node `node:crypto` or the
   * browser SubtleCrypto + hash-wasm). Injected by the concrete subclass so
   * the shared core can perform its crypto without importing any runtime
   * builtin.
   */
  protected readonly engine: CryptoEngine;

  /**
   * Resolved ceilings (and optional floors) on the KDF cost this manager will
   * honour from an untrusted ciphertext header. Every field is concrete; a
   * floor of `0` means "no floor". See `DecryptKdfLimits` (in `types.ts`) for why this
   * exists and {@link assertDecryptKdfPolicy} for where it is enforced.
   */
  protected readonly decryptKdfLimits: ResolvedDecryptKdfLimits;

  /**
   * @param suppliedOptions - user-supplied manager options (validated here).
   *   Read once into a snapshot; a value inherited only from
   *   `Object.prototype` is ignored. An own key that nearly matches the name of
   *   an option is refused with `UNKNOWN_OPTION`.
   * @param engine - the runtime cryptographic engine.
   * @param defaultProfile - the runtime's default Argon2id cost profile,
   *   used when the corresponding `options` field is omitted (Node injects
   *   the HIGH tier at `p=1`; the browser injects a lighter 32 MiB profile),
   *   plus that runtime's default decrypt-side KDF budget in
   *   `decryptKdfLimits`. Both subclasses must supply the latter — the browser
   *   budget is deliberately tighter than Node's, because `hash-wasm` enforces
   *   no memory ceiling of its own and blocks the calling thread. See
   *   `DEFAULT_DECRYPT_KDF_LIMITS`.
   */
  constructor(
    suppliedOptions: CryptoManagerOptions,
    engine: CryptoEngine,
    defaultProfile: {
      memoryCost: number;
      timeCost: number;
      parallelism: number;
      decryptKdfLimits: ResolvedDecryptKdfLimits;
    }
  ) {
    assertOptionNames(suppliedOptions);
    // The only read of the caller's values. Everything below uses the snapshot.
    const options = snapshotOptions(suppliedOptions);

    this.engine = engine;
    this.algorithm = EncryptionAlgorithm.AES_256_GCM;
    this.keyLength = 32; // 256 bits
    this.ivLength = 12; // 96 bits for GCM
    this.saltLength = 32; // 256 bits
    this.tagLength = 16; // 128 bits for GCM

    // Validate numeric options
    if (
      options.memoryCost !== undefined &&
      (!Number.isInteger(options.memoryCost) || options.memoryCost <= 0)
    ) {
      throw new CryptoError(
        'memoryCost must be a positive integer',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_MEMORY_COST'
      );
    }
    if (
      options.memoryCost !== undefined &&
      options.memoryCost > MAX_ARGON2_MEMORY_COST
    ) {
      throw new CryptoError(
        `memoryCost (${options.memoryCost}) exceeds the wire-format cap of ` +
          `${MAX_ARGON2_MEMORY_COST} (2^22 KiB = 4 GiB). Values above this cap ` +
          `produce ciphertext that cannot be decrypted (KDF_PARAMS_OUT_OF_BOUNDS). ` +
          `Use a value between 1 and ${MAX_ARGON2_MEMORY_COST}.`,
        CryptoErrorType.INVALID_INPUT,
        'MEMORY_COST_TOO_LARGE'
      );
    }
    if (
      options.timeCost !== undefined &&
      (!Number.isInteger(options.timeCost) || options.timeCost <= 0)
    ) {
      throw new CryptoError(
        'timeCost must be a positive integer',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_TIME_COST'
      );
    }
    if (
      options.timeCost !== undefined &&
      options.timeCost > MAX_ARGON2_TIME_COST
    ) {
      throw new CryptoError(
        `timeCost (${options.timeCost}) exceeds the wire-format cap of ` +
          `${MAX_ARGON2_TIME_COST}. Values above this cap produce ciphertext that ` +
          `cannot be decrypted (KDF_PARAMS_OUT_OF_BOUNDS). ` +
          `Use a value between 1 and ${MAX_ARGON2_TIME_COST}.`,
        CryptoErrorType.INVALID_INPUT,
        'TIME_COST_TOO_LARGE'
      );
    }
    if (
      options.parallelism !== undefined &&
      (!Number.isInteger(options.parallelism) || options.parallelism <= 0)
    ) {
      throw new CryptoError(
        'parallelism must be a positive integer',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_PARALLELISM'
      );
    }
    if (
      options.parallelism !== undefined &&
      options.parallelism > MAX_ARGON2_PARALLELISM
    ) {
      throw new CryptoError(
        `parallelism (${options.parallelism}) exceeds the wire-format cap of ` +
          `${MAX_ARGON2_PARALLELISM}. Values above this cap produce ciphertext that ` +
          `cannot be decrypted (KDF_PARAMS_OUT_OF_BOUNDS). ` +
          `Use a value between 1 and ${MAX_ARGON2_PARALLELISM}.`,
        CryptoErrorType.INVALID_INPUT,
        'PARALLELISM_TOO_LARGE'
      );
    }
    if (
      options.pbkdf2Iterations !== undefined &&
      (!Number.isInteger(options.pbkdf2Iterations) ||
        options.pbkdf2Iterations <= 0)
    ) {
      throw new CryptoError(
        'pbkdf2Iterations must be a positive integer',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_PBKDF2_ITERATIONS'
      );
    }
    if (
      options.pbkdf2Iterations !== undefined &&
      options.pbkdf2Iterations > MAX_PBKDF2_ITERATIONS
    ) {
      throw new CryptoError(
        `pbkdf2Iterations (${options.pbkdf2Iterations}) exceeds the wire-format cap of ` +
          `${MAX_PBKDF2_ITERATIONS}. Values above this cap produce ciphertext that ` +
          `cannot be decrypted (KDF_PARAMS_OUT_OF_BOUNDS). ` +
          `Use a value between 1 and ${MAX_PBKDF2_ITERATIONS}.`,
        CryptoErrorType.INVALID_INPUT,
        'PBKDF2_ITERATIONS_TOO_LARGE'
      );
    }
    if (
      options.legacyPbkdf2Iterations !== undefined &&
      (!Number.isInteger(options.legacyPbkdf2Iterations) ||
        options.legacyPbkdf2Iterations <= 0)
    ) {
      throw new CryptoError(
        'legacyPbkdf2Iterations must be a positive integer',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_LEGACY_PBKDF2_ITERATIONS'
      );
    }
    if (
      options.legacyPbkdf2Iterations !== undefined &&
      options.legacyPbkdf2Iterations > MAX_PBKDF2_ITERATIONS
    ) {
      throw new CryptoError(
        `legacyPbkdf2Iterations (${options.legacyPbkdf2Iterations}) exceeds the cap of ` +
          `${MAX_PBKDF2_ITERATIONS}. This value is fed directly to pbkdf2Sync; ` +
          `values above this cap risk blocking the event loop indefinitely. ` +
          `Use a value between 1 and ${MAX_PBKDF2_ITERATIONS}.`,
        CryptoErrorType.INVALID_INPUT,
        'LEGACY_PBKDF2_ITERATIONS_TOO_LARGE'
      );
    }

    this.pbkdf2Iterations =
      options.pbkdf2Iterations ?? PBKDF2_DEFAULT_ITERATIONS;
    this.legacyPbkdf2Iterations =
      options.legacyPbkdf2Iterations ?? PBKDF2_LEGACY_ITERATIONS;

    // Validate legacyMode option
    if (options.legacyMode !== undefined) {
      if (
        options.legacyMode !== 'auto' &&
        options.legacyMode !== 'strict' &&
        options.legacyMode !== 'reject'
      ) {
        throw new CryptoError(
          "legacyMode must be one of: 'auto', 'strict', 'reject'",
          CryptoErrorType.INVALID_INPUT,
          'INVALID_LEGACY_MODE'
        );
      }
    }
    this.legacyMode = options.legacyMode ?? 'auto';

    // Store default passphrase if provided and not empty.
    //
    // We validate `defaultPassphrase` strength **at construction time** so
    // that misconfigured weak passphrases fail fast rather than at first
    // encrypt/decrypt call. The validation is delegated to the module-level
    // `isValidPassword` helper so it does NOT depend on `this` being fully
    // initialised.
    //
    // Callers who need to decrypt legacy data encrypted under a weak
    // password can opt out via `skipPasswordValidation: true`. This flag
    // does NOT bypass NFC normalisation in the KDF paths, nor the check in
    // front of it, which is made here as well so that it does not wait for the
    // first call. With the flag, a value that is not a string is refused at use.
    let heldPassphrase: string | undefined;
    if (
      options.defaultPassphrase !== undefined &&
      options.defaultPassphrase !== ''
    ) {
      if (
        options.skipPasswordValidation !== true &&
        !isValidPassword(options.defaultPassphrase)
      ) {
        throw new CryptoError(
          'defaultPassphrase does not meet security requirements. ' +
            'Use a passphrase of at least 20 characters, OR a password of ' +
            '8+ characters containing uppercase, lowercase, digit, and ' +
            'non-alphanumeric. To bypass this check (e.g. for legacy ' +
            'data decryption), set `skipPasswordValidation: true`.',
          CryptoErrorType.INVALID_PASSWORD,
          'WEAK_PASSWORD'
        );
      }
      if (typeof options.defaultPassphrase === 'string') {
        assertNormalizable(options.defaultPassphrase, 'defaultPassphrase');
      }
      heldPassphrase = options.defaultPassphrase;
    }
    holdPassphrase(this, heldPassphrase);

    // Argon2id parameters. `type` is hardcoded to the numeric Argon2id
    // identifier (`2`) rather than read from a runtime engine module so that
    // constructing a manager does NOT trigger loading the native module —
    // consumers who only use the *Sync methods (PBKDF2) can run with argon2
    // absent.
    //
    // The default `memoryCost`/`timeCost`/`parallelism` come from the
    // runtime's `defaultProfile` (Node: the HIGH tier at 128 MiB / t=3 / p=1;
    // browser: a lighter 32 MiB profile). Existing v1 ciphertexts produced
    // with a different profile continue to decrypt because each ciphertext
    // header embeds the exact memoryCost / timeCost / parallelism that were
    // used to derive its key, so the decoder applies the embedded values
    // rather than this constructor default.
    this.argon2Options = {
      type: ARGON2_ID,
      memoryCost: options.memoryCost ?? defaultProfile.memoryCost,
      timeCost: options.timeCost ?? defaultProfile.timeCost,
      parallelism: options.parallelism ?? defaultProfile.parallelism,
      hashLength: this.keyLength,
      saltLength: this.saltLength,
    };

    // Argon2id mandates memoryCost >= 8 * parallelism. Enforcing this on the
    // resolved (post-defaulting) values at construction time means the first
    // async encrypt call fails fast with a clear error rather than an opaque
    // KEY_DERIVATION_FAILED from deep inside the KDF. The defaults trivially
    // pass, as do all documented opt-down profiles. The sync PBKDF2 path
    // ignores memoryCost entirely, so this check is scoped strictly to the
    // Argon2 options that drive async paths.
    const argon2MemFloor = 8 * this.argon2Options.parallelism;
    if (this.argon2Options.memoryCost < argon2MemFloor) {
      throw new CryptoError(
        `memoryCost (${this.argon2Options.memoryCost}) must be at least ` +
          `8 * parallelism (${argon2MemFloor} = 8 × ${this.argon2Options.parallelism}) ` +
          `for Argon2id. Use a memoryCost of at least ${argon2MemFloor} or reduce parallelism.`,
        CryptoErrorType.INVALID_INPUT,
        'MEMORY_COST_TOO_SMALL'
      );
    }

    // Validate aad type before encoding it. A non-string `aad` would produce
    // surprising bytes (arrays coerce, numbers/objects throw a raw
    // TypeError), neither of which is a CryptoError — so we reject it here
    // with the same typed CryptoError shape as every other option.
    if (options.aad !== undefined && typeof options.aad !== 'string') {
      throw new CryptoError(
        'aad must be a string',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_AAD'
      );
    }
    // Two contexts that differ only in a lone surrogate would be the same one.
    if (options.aad !== undefined && LONE_SURROGATE.test(options.aad)) {
      throw new CryptoError(
        'aad is not well-formed Unicode: it contains a lone surrogate, half of ' +
          'a UTF-16 pair, which would be encoded as U+FFFD. For data sealed ' +
          'with such an aad, see "Passwords that are refused" in the README.',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_AAD'
      );
    }

    // Use custom AAD or default. UTF-8-encode to a Uint8Array (isomorphic
    // replacement for `Buffer.from(aadString, 'utf8')`; byte-identical).
    const aadString = options.aad ?? 'secure-crypto-tool-v2';
    this.aad = utf8Encode(aadString);

    // Default to the integrity-binding AAD format introduced in v1.1.0.
    // Callers needing to decrypt legacy v1.0.0 ciphertexts can opt back in
    // to the bound-aad-only format via `legacyHeaderAad: true`. Note this
    // affects v1 ciphertexts only — v0 ciphertexts always use `this.aad`
    // alone (they have no header to bind) — and that it affects the v1
    // ciphertexts this manager writes, not only those it reads.
    this.legacyHeaderAad = options.legacyHeaderAad === true;

    // Refused rather than read as "off": a caller who passes `'true'` asked for
    // the protection and must not be left without it.
    if (
      options.strictEncoding !== undefined &&
      typeof options.strictEncoding !== 'boolean'
    ) {
      throw new CryptoError(
        'strictEncoding must be a boolean',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_STRICT_ENCODING'
      );
    }
    this.strictEncoding = options.strictEncoding ?? false;

    // Both refused rather than read as "off", for the same reason.
    for (const name of ['keyCommitment', 'requireKeyCommitment'] as const) {
      const value = options[name];
      if (value !== undefined && typeof value !== 'boolean') {
        throw new CryptoError(
          `${name} must be a boolean`,
          CryptoErrorType.INVALID_INPUT,
          'INVALID_KEY_COMMITMENT'
        );
      }
    }
    this.keyCommitment = options.keyCommitment ?? false;
    this.requireKeyCommitment = options.requireKeyCommitment ?? false;
    if (this.requireKeyCommitment && !this.keyCommitment) {
      throw new CryptoError(
        'requireKeyCommitment needs keyCommitment: true. Otherwise this ' +
          'manager could not decrypt what it encrypts itself.',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_KEY_COMMITMENT_OPTIONS'
      );
    }

    // Resolve the decrypt-side KDF budget LAST, because an omitted ceiling
    // widens to this instance's own cost and that is only known once
    // `argon2Options` and the PBKDF2 counts above have been defaulted. This is
    // what guarantees that a manager without limits of its own can always
    // decrypt its own output, whatever cost it was configured with.
    //
    // Precisely: that guarantee is about the CEILINGS, which widen. It does not
    // extend to an explicit ceiling set below this instance's own cost, nor to
    // a floor (`minWork`, `minPbkdf2Iterations`) set above that cost — both
    // are deliberate policy statements the resolver honours verbatim, and
    // neither is caught by the satisfiability check below, which compares the
    // floors only against the resolved ceilings.
    this.decryptKdfLimits = resolveDecryptKdfLimits(
      options.decryptKdfLimits,
      defaultProfile.decryptKdfLimits,
      {
        memoryCost: this.argon2Options.memoryCost,
        timeCost: this.argon2Options.timeCost,
        parallelism: this.argon2Options.parallelism,
        pbkdf2Iterations: this.pbkdf2Iterations,
        legacyPbkdf2Iterations: this.legacyPbkdf2Iterations,
      }
    );
  }

  /**
   * Refuse a header whose KDF parameters fall outside this manager's decrypt
   * budget, before any key derivation happens.
   *
   * Called by every decrypt path that honours header-derived parameters, from a
   * position OUTSIDE the `legacyMode` header-parse `try`/`catch`. That placement
   * is deliberate and load-bearing: in the default `'auto'` mode a
   * header-parse failure is swallowed and the blob retried as legacy v0, and a
   * policy rejection must never be swallowed that way. Being outside the catch,
   * there is no allowlist to remember — compare the explicit
   * `KDF_PARAMS_OUT_OF_BOUNDS` carve-outs that a check inside the parser would
   * have needed in four separate places.
   *
   * Only ever called with parameters that came FROM a header. The headerless
   * fallback derives from this instance's own configuration, which is trusted,
   * so the CEILINGS do not apply to it; since v1.9.0 the FLOORS do, through
   * {@link assertFallbackKdfMeetsFloor} in the sibling branch, because a floor
   * an attacker can escape by deleting the header is not a floor.
   *
   * @param params - KDF parameters decoded from the untrusted header
   * @param exceedsCode - code for an over-budget header; the v2 container paths
   *   pass the `CONTAINER_`-prefixed form
   * @param belowCode - code for a header below an opt-in floor
   */
  protected assertDecryptKdfPolicy(
    params: KdfHeaderParams,
    exceedsCode?: string,
    belowCode?: string
  ): void {
    assertKdfWithinDecryptLimits(
      params,
      this.decryptKdfLimits,
      exceedsCode,
      belowCode
    );
  }

  /**
   * Refuse a HEADERLESS input whose fallback key-derivation cost falls below a
   * configured floor, before any key derivation happens.
   *
   * The counterpart to {@link assertDecryptKdfPolicy}, and the reason the
   * `headerKdfParams === null` branch is not silently permissive. `minWork` and
   * `minPbkdf2Iterations` exist to stop an attacker supplying a deliberately
   * CHEAP ciphertext, which removes the KDF cost that rate-limits guessing
   * against a held `defaultPassphrase`. Enforcing that only on header-bearing
   * input left the floor trivially bypassable: strip the header and the blob is
   * answered at this instance's own fallback cost instead, which for the
   * synchronous paths is `legacyPbkdf2Iterations` — 100 000 by default, six
   * times below a typical 600 000 floor.
   *
   * **The question asked here is "would the derivation that is about to happen
   * meet the floor?", not "is this input legacy?"** That distinction is what
   * keeps the check free of false positives: a v0 ciphertext produced at a
   * `legacyPbkdf2Iterations` that already satisfies the floor is still accepted,
   * so `README.md`'s standing advice to raise that value instead of switching
   * `legacyMode` remains a working remedy. It also makes the check correct for
   * the other inputs that reach this branch — a v2 container or a
   * KDF-mismatched v1 ciphertext under `legacyMode: 'auto'` — because those are
   * about to be derived at exactly the same fallback cost. The message says
   * "no header **this path can use**" rather than "carries no header" for
   * exactly that reason: those inputs do carry a header, it is simply not one
   * this path will honour, and a message claiming otherwise would misdiagnose
   * the most common case (a ciphertext handed to the wrong sync/async method).
   *
   * Together with {@link assertDecryptKdfPolicy} this delivers the invariant
   * the option promises, which is per DERIVATION: **every** derivation a
   * decrypt method performs costs at least the floor. It is not an invariant per
   * password guess: AES-GCM is not key-committing, so one crafted ciphertext
   * can authenticate under several candidate passwords and a single derivation
   * can answer for all of them (README "AES-GCM is not key-committing").
   *
   * Called from the same position as its counterpart, OUTSIDE the `legacyMode`
   * header-parse `try`/`catch`, so `'auto'` cannot swallow it. It needs no
   * `legacyMode` parameter because this branch is reachable only under `'auto'`:
   * `enforceLegacyMode` throws first in `'strict'`/`'reject'`, and a
   * non-`'auto'` header-parse failure is re-thrown before the guard.
   *
   * Inert unless a floor is configured; both default to `0`.
   *
   * @param kdfId - the KDF the fallback will use: Argon2id on the async paths
   *   (whose fallback cost is this instance's own `memoryCost x timeCost`), or
   *   PBKDF2-SHA256 on the synchronous ones (whose fallback count is
   *   `legacyPbkdf2Iterations`)
   * @throws CryptoError `INVALID_INPUT` /
   *   `'FALLBACK_KDF_COST_BELOW_DECRYPT_MINIMUM'` when the fallback cost is
   *   below the corresponding floor
   */
  protected assertFallbackKdfMeetsFloor(kdfId: KdfId): void {
    if (kdfId === KDF_ID_ARGON2ID) {
      const { minWork } = this.decryptKdfLimits;
      if (minWork <= 0) {
        return;
      }
      const work = this.argon2Options.memoryCost * this.argon2Options.timeCost;
      if (work < minWork) {
        throw new CryptoError(
          `This input has no header this path can use, so it would be ` +
            `decrypted at this manager's own Argon2id cost of ${work} ` +
            `KiB-passes ` +
            `(memoryCost ${this.argon2Options.memoryCost} x timeCost ` +
            `${this.argon2Options.timeCost}), which is below the configured ` +
            `decryptKdfLimits.minWork of ${minWork} KiB-passes. Accepting it ` +
            'would let an attacker sidestep the floor by stripping the header. ' +
            "Raise this manager's memoryCost/timeCost to meet the floor, lower " +
            '`decryptKdfLimits.minWork`, or set `legacyMode` to ' +
            "'strict'/'reject' to refuse headerless input outright.",
          CryptoErrorType.INVALID_INPUT,
          'FALLBACK_KDF_COST_BELOW_DECRYPT_MINIMUM'
        );
      }
      return;
    }

    const { minPbkdf2Iterations } = this.decryptKdfLimits;
    if (minPbkdf2Iterations <= 0) {
      return;
    }
    if (this.legacyPbkdf2Iterations < minPbkdf2Iterations) {
      throw new CryptoError(
        `This input has no header this path can use, so it would be ` +
          `decrypted at this manager's legacyPbkdf2Iterations of ` +
          `${this.legacyPbkdf2Iterations}, ` +
          `which is below the configured decryptKdfLimits.minPbkdf2Iterations ` +
          `of ${minPbkdf2Iterations}. Accepting it would let an attacker ` +
          'sidestep the floor by stripping the header. Raise ' +
          '`legacyPbkdf2Iterations` to meet the floor, lower ' +
          '`decryptKdfLimits.minPbkdf2Iterations`, or set `legacyMode` to ' +
          "'strict'/'reject' to refuse headerless input outright.",
        CryptoErrorType.INVALID_INPUT,
        'FALLBACK_KDF_COST_BELOW_DECRYPT_MINIMUM'
      );
    }
  }

  /**
   * Get the decrypt-side KDF budget actually in force on this instance.
   *
   * Returns a copy, so a caller mutating the result cannot alter the manager's
   * policy. These are the RESOLVED values: an omitted ceiling was widened to
   * this instance's own cost, and the runtime baseline differs between Node and
   * the browser, so this — not the exported `DEFAULT_DECRYPT_KDF_LIMITS` table —
   * is the answer to "what will this manager accept?".
   *
   * @returns the effective ceilings and floors; a floor of `0` means no floor
   */
  public getDecryptKdfLimits(): ResolvedDecryptKdfLimits {
    return { ...this.decryptKdfLimits };
  }

  /**
   * Get the two key-commitment options in force on this instance, for example to
   * check at start-up that a service refuses ciphertexts without a commitment.
   *
   * Returns a new object each time, so changing it does not change the manager.
   * Containers and the low-level `decryptData` apply neither option.
   */
  public getCommitmentPolicy(): {
    keyCommitment: boolean;
    requireKeyCommitment: boolean;
  } {
    return {
      keyCommitment: this.keyCommitment,
      requireKeyCommitment: this.requireKeyCommitment,
    };
  }

  /**
   * Compute the AAD that AES-GCM should bind to a v1 ciphertext.
   *
   * Includes the on-disk v1 header bytes verbatim after `this.aad`. Both
   * encrypt and decrypt paths call this with the **exact same bytes** they
   * have on the wire (the encrypt path uses the buffer it just packed; the
   * decrypt path uses the bytes it read out of the input, NOT a re-serialised
   * copy — so reserved-byte tampering remains visible).
   *
   * @param headerBytes - the 22-byte v1 header (including any reserved
   *   bytes, exactly as it will be / was written on the wire)
   * @returns the AAD value to pass to the engine's AEAD calls
   */
  protected aadForV1(headerBytes: Uint8Array): Uint8Array {
    if (this.legacyHeaderAad) {
      // Backward-compat shim for v1.0.0 ciphertexts: AAD is just the
      // configured context string, header bytes are NOT bound.
      return this.aad;
    }
    return concatBytes(this.aad, headerBytes);
  }

  /**
   * The AAD of a v3 ciphertext. The header is always authenticated: unlike
   * {@link aadForV1}, this does not look at `legacyHeaderAad`.
   */
  protected aadForV3(headerBytes: Uint8Array): Uint8Array {
    return concatBytes(this.aad, headerBytes);
  }

  /**
   * Build the header that should be prepended to every newly produced
   * ciphertext, parameterised for the given KDF. Shared by the isomorphic
   * byte path and every Node subclass construction site so all paths emit
   * byte-identical headers.
   *
   * The version is v1 unless the caller says otherwise. It must not be taken from
   * `this.keyCommitment` here: only the caller knows which body it puts behind the
   * header, and a v1 body labelled v3 could not be opened.
   */
  protected buildHeader(
    kdfId: KdfId,
    version:
      typeof FORMAT_VERSION | typeof FORMAT_VERSION_COMMITTED = FORMAT_VERSION
  ): Uint8Array {
    if (kdfId === KDF_ID_ARGON2ID) {
      const params: KdfHeaderParams = {
        kind: 'argon2id',
        memoryCost: this.argon2Options.memoryCost,
        timeCost: this.argon2Options.timeCost,
        parallelism: this.argon2Options.parallelism,
      };
      return packHeader(KDF_ID_ARGON2ID, params, version);
    }
    const params: KdfHeaderParams = {
      kind: 'pbkdf2-sha256',
      iterations: this.pbkdf2Iterations,
    };
    return packHeader(KDF_ID_PBKDF2_SHA256, params, version);
  }

  /**
   * The bytes a v3 commitment is computed over: everything in front of it on the
   * wire, exactly as it is there, then this manager's `aad`. The first three have
   * a fixed length, so no two inputs give the same bytes.
   */
  protected commitmentInput(
    headerBytes: Uint8Array,
    salt: Uint8Array,
    iv: Uint8Array
  ): Uint8Array {
    return concatBytes(V3_COMMITMENT_LABEL, headerBytes, salt, iv, this.aad);
  }

  /**
   * Encrypt `data` into a complete v3 ciphertext,
   * `[header:22][salt:32][iv:12][commitment:32][tag:16][ciphertext]`.
   * `derivedKey` never keys AES itself; it stays the caller's to clear.
   */
  private async sealCommitted(
    derivedKey: Uint8Array,
    headerBytes: Uint8Array,
    salt: Uint8Array,
    iv: Uint8Array,
    data: Uint8Array
  ): Promise<Uint8Array> {
    const commitment = await this.engine.hmacSha256(
      derivedKey,
      this.commitmentInput(headerBytes, salt, iv)
    );
    const encryptionKey = await this.engine.hmacSha256(
      derivedKey,
      V3_ENCRYPTION_KEY_INFO
    );
    try {
      const { ciphertext, tag } = await this.engine.aeadEncrypt(
        encryptionKey,
        iv,
        data,
        this.aadForV3(headerBytes)
      );
      return concatBytes(headerBytes, salt, iv, commitment, tag, ciphertext);
    } finally {
      this.secureClear(encryptionKey);
    }
  }

  /**
   * Counterpart of {@link sealCommitted}. The commitment is checked first: if
   * `derivedKey` is not the key it was made with, nothing is decrypted, so a
   * ciphertext can be opened by one key only.
   *
   * Every failure to authenticate is {@link authenticationFailed}.
   */
  private async openCommitted(
    derivedKey: Uint8Array,
    headerBytes: Uint8Array,
    salt: Uint8Array,
    iv: Uint8Array,
    commitment: Uint8Array,
    tag: Uint8Array,
    ciphertext: Uint8Array
  ): Promise<Uint8Array> {
    const committed = await this.engine.hmacSha256Verify(
      derivedKey,
      this.commitmentInput(headerBytes, salt, iv),
      commitment
    );
    let plaintext: Uint8Array | null = null;
    if (committed) {
      const encryptionKey = await this.engine.hmacSha256(
        derivedKey,
        V3_ENCRYPTION_KEY_INFO
      );
      try {
        plaintext = await this.engine.aeadDecrypt(
          encryptionKey,
          iv,
          ciphertext,
          tag,
          this.aadForV3(headerBytes)
        );
      } catch {
        // Reported below. The engine's own error has another message and a
        // `cause`, which would tell that the password was right.
      } finally {
        this.secureClear(encryptionKey);
      }
    }
    if (plaintext === null) {
      throw authenticationFailed();
    }
    return plaintext;
  }

  /**
   * Refuse an input that is not key-committing, if this manager requires it.
   *
   * Call it once per decrypt, when the format is settled and before anything is
   * derived. Like {@link assertDecryptKdfPolicy} it belongs OUTSIDE the
   * header-parse `try`/`catch`: inside, `legacyMode: 'auto'` would swallow the
   * refusal and try the input as v0. Placed behind it, the one call also covers
   * an input that is only tried as v0 because its header could not be read.
   *
   * @param format - what the input is about to be decrypted as
   * @throws CryptoError `INVALID_INPUT` / `KEY_COMMITMENT_REQUIRED`
   */
  protected assertCommitmentPolicy(format: CiphertextFormat): void {
    if (this.requireKeyCommitment && format !== 'v3') {
      throw new CryptoError(
        'This input has no key-committing (v3) header that this method can ' +
          'read, and this manager was created with requireKeyCommitment. If ' +
          'the data is your own, decrypt it with a manager without that ' +
          'option and encrypt it again with keyCommitment.',
        CryptoErrorType.INVALID_INPUT,
        'KEY_COMMITMENT_REQUIRED'
      );
    }
  }

  /**
   * Apply the configured legacy-mode policy to a v0 ciphertext (one that does
   * not start with the "HPCR" magic). Returns nothing on success and throws
   * with the appropriate error code when v0 is not allowed.
   */
  protected enforceLegacyMode(): void {
    if (this.legacyMode === 'auto') {
      return;
    }
    if (this.legacyMode === 'strict') {
      throw new CryptoError(
        'Legacy v0 ciphertext format is not accepted in strict legacy mode',
        CryptoErrorType.DECRYPTION_FAILED,
        'LEGACY_FORMAT_REJECTED'
      );
    }
    // 'reject'
    throw new CryptoError(
      'Unsupported (legacy v0) ciphertext format',
      CryptoErrorType.DECRYPTION_FAILED,
      'UNSUPPORTED_FORMAT'
    );
  }

  /**
   * Tell from a parsed header which body is behind it. Every decrypt method calls
   * this right after `parseHeader`, because v1 and v3 are laid out and
   * authenticated differently, and a v3 body read as v1 would skip the commitment.
   *
   * It names the versions it accepts, so that one added to the parser later is
   * refused here until the methods can read it.
   *
   * Call it inside the header-parse `try`: `legacyMode: 'auto'` then retries the
   * blob as v0, as it does for every version the parser itself refuses.
   */
  protected bodyFormatOf(parsed: ParsedHeader): 'v1' | 'v3' {
    if (parsed.version === FORMAT_VERSION) {
      return 'v1';
    }
    if (parsed.version === FORMAT_VERSION_COMMITTED) {
      return 'v3';
    }
    throw new CryptoError(
      `Unsupported ciphertext format version: 0x${parsed.version
        .toString(16)
        .padStart(2, '0')} (the decrypt methods read 0x01 and 0x03)`,
      CryptoErrorType.DECRYPTION_FAILED,
      'UNSUPPORTED_VERSION'
    );
  }

  /**
   * Validate that a parsed header matches the KDF expected by the calling
   * decryption path (async expects Argon2id, sync expects PBKDF2-SHA256).
   */
  protected assertKdfMatches(parsed: ParsedHeader, expected: KdfId): void {
    if (parsed.kdfId !== expected) {
      throw new CryptoError(
        `Ciphertext was produced with KDF id ${parsed.kdfId} but this decryption path expects ${expected}. ` +
          'Use the matching encrypt/decrypt pair (async with async, sync with sync).',
        CryptoErrorType.DECRYPTION_FAILED,
        'KDF_MISMATCH'
      );
    }
  }

  /**
   * Re-type a key-derivation failure that surfaced during a DECRYPT
   * operation so it carries `DECRYPTION_FAILED` instead of the
   * direction-neutral `ENCRYPTION_FAILED` produced by the KDF helpers.
   *
   * The KDF helpers are direction-agnostic: a direct derivation call is
   * neither an encrypt nor a decrypt, so they keep their historical
   * `ENCRYPTION_FAILED` typing. Only decrypt call sites re-map, at the call
   * site, because that is where we actually know the operation is a
   * decryption.
   *
   * Only the two derivation-failure shapes are re-typed:
   * `ENCRYPTION_FAILED` + (`KEY_DERIVATION_FAILED` | `SYNC_KEY_DERIVATION_FAILED`).
   * The `.code` is preserved so callers keying on `.code` are unaffected;
   * only the `.type` category is corrected. Everything else passes through
   * untouched — in particular `ARGON2_NOT_AVAILABLE` (type `MEMORY_ERROR`)
   * and `INVALID_SALT` / `INVALID_PASSWORD` (type `INVALID_INPUT`), which are
   * already correctly typed.
   *
   * @param error - The value thrown by a decrypt-path key derivation call.
   * @returns The original error, or a re-typed `CryptoError` when it is a
   *   derivation failure.
   */
  protected remapKdfErrorForDecryption(error: unknown): unknown {
    if (
      error instanceof CryptoError &&
      error.type === CryptoErrorType.ENCRYPTION_FAILED &&
      (error.code === 'KEY_DERIVATION_FAILED' ||
        error.code === 'SYNC_KEY_DERIVATION_FAILED')
    ) {
      return new CryptoError(
        error.message,
        CryptoErrorType.DECRYPTION_FAILED,
        error.code,
        // The original cause, not `error`: the retry policy looks one level deep.
        { cause: readOption(error, 'cause') }
      );
    }
    return error;
  }

  /**
   * **Base64url encode seam.** Encode ciphertext bytes as a canonical,
   * unpadded, URL-safe base64 string.
   *
   * The default implementation is the pure {@link bytesToBase64url} from
   * `./codec.js`, which is the **reference implementation** of this project's
   * text encoding and the one the browser build runs. A runtime whose host
   * offers a faster native encoder may override this method — the Node
   * `CryptoManager` does, with `Buffer.prototype.toString('base64url')` — but
   * an override is an *implementation swap behind an identical byte
   * contract*, never a fork of the logic:
   *
   * - It MUST return, for every input, exactly the string
   *   `bytesToBase64url(bytes)` returns — same characters, same length, no
   *   padding, no line breaks, URL-safe alphabet only. This is a wire-format
   *   guarantee: the returned string IS the ciphertext a caller stores, and a
   *   single differing character would make text encrypted on one runtime
   *   undecryptable on another.
   *   (The one verified exception is a `Uint8Array` whose `ArrayBuffer` has
   *   been detached: it reports `length === 0`, so the pure encoder returns
   *   `''`, while a host encoder built on a buffer view may throw. That input
   *   cannot reach this method — it is `protected`, and its only call site
   *   hands it the freshly allocated buffer from {@link encryptBytes} — so it
   *   is recorded as a known limit rather than guarded against.)
   * - It MUST NOT mutate `bytes`. The caller still owns that buffer and
   *   scrubs it after encoding.
   * - It MUST tolerate a `bytes` that is a view at a non-zero `byteOffset`
   *   into a larger backing store (`encryptBytes` returns a freshly
   *   allocated array today, but subarray views are the norm elsewhere in
   *   this codebase).
   *
   * `src/__tests__/codec-seam.test.ts` pins all three properties against the
   * pure encoder for every override in the tree.
   *
   * @param bytes - bytes to encode (not mutated)
   * @returns the canonical unpadded base64url encoding of `bytes`
   */
  protected encodeBase64url(bytes: Uint8Array): string {
    return bytesToBase64url(bytes);
  }

  /**
   * **Base64url decode seam.** Decode a base64url (or standard-alphabet,
   * padded, or whitespace-wrapped) string into bytes.
   *
   * The default implementation is the pure {@link base64urlToBytes} from
   * `./codec.js` — the reference decoder, and the one the browser build runs.
   * The Node `CryptoManager` overrides it with `Buffer.from(s, 'base64url')`.
   * As with {@link encodeBase64url}, an override is an implementation swap
   * behind an identical byte contract, never a fork:
   *
   * - It MUST return, for every input string, exactly the bytes
   *   `base64urlToBytes(s)` returns — including the **leniency contract**
   *   that lets `decryptText` accept a line-wrapped or standard-alphabet
   *   ciphertext: `=` terminates, non-alphabet code units are skipped rather
   *   than fatal, `+`/`/` are accepted as aliases of `-`/`_`, each UTF-16
   *   code unit is truncated to its low 8 bits before classification, and a
   *   trailing sextet that does not complete a byte is discarded.
   * - It MAY return a view at a non-zero `byteOffset` into a larger backing
   *   store (the Node override returns a **pooled** `Buffer` for any result
   *   Node's allocator decides to serve from its shared internal pool, which
   *   is sized by `Buffer.poolSize` and has differed across releases). Every
   *   consumer of the result is offset-safe: the
   *   `viewOf` helpers in this file and in `./format-core.js` bind
   *   `byteOffset`/`byteLength` explicitly, and {@link decryptBytes} reads
   *   the components with `subarray`.
   *
   * One consequence of overriding this seam is worth stating plainly, because
   * it is a change in the risk model rather than in behaviour: while both
   * runtimes ran the pure decoder, a host upgrade could not by itself create a
   * Node/browser split. With a host decoder in the wire path it could. The
   * exposure is narrow — canonical strings (everything this library emits)
   * have exactly one decoding, so a divergence could only appear on malformed
   * or lenient input, and bytes that differ from the sealed ones fail GCM
   * authentication. It has happened once: Node 22.24.0, 24.24.0 and 26.15.0
   * changed how a code unit above 0xFF is read. The Node override therefore
   * gives such strings to this decoder. For the rest, the codec suite compares
   * the two decoders on whatever version runs it.
   *
   * @param s - the encoded string
   * @returns the decoded bytes
   */
  protected decodeBase64url(s: string): Uint8Array {
    return base64urlToBytes(s);
  }

  /**
   * Decode a ciphertext string that is about to be decrypted. The only way from
   * a string to {@link decodeBase64url} for a decrypt method, so that
   * `strictEncoding` holds for all of them.
   *
   * With `strictEncoding` the WHOLE string must be canonical (checked by
   * {@link isValidBase64url}); otherwise the decoder's leniency applies. Call it
   * before any key derivation. The error does not repeat the input.
   *
   * @param encryptedText - a non-empty ciphertext string
   * @returns the decoded bytes, owned by the caller
   * @throws CryptoError (`INVALID_INPUT` / `INVALID_BASE64URL`) if
   *   `strictEncoding` is on and the string is not canonical
   */
  protected decodeEncryptedText(encryptedText: string): Uint8Array {
    if (this.strictEncoding && !isValidBase64url(encryptedText)) {
      throw new CryptoError(
        'Encrypted text is not in the exact base64url form that encrypting ' +
          'produces (no padding, whitespace or other characters), which ' +
          'strictEncoding requires',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_BASE64URL'
      );
    }
    return this.decodeBase64url(encryptedText);
  }

  /**
   * Derive a raw AES key from a password using Argon2id via the injected
   * engine. Isomorphic counterpart of the Node subclass's `deriveKey`:
   * validates inputs, NFC-normalises the password, and applies embedded
   * parameter overrides when decrypting v1 and v3 ciphertexts.
   *
   * @param password - user password (non-empty string)
   * @param salt - random salt (`saltLength` bytes)
   * @param overrides - optional Argon2 parameters embedded in a v1 or v3
   *   header, used so a ciphertext produced by an instance with different defaults
   *   still decrypts.
   * @returns the derived key bytes (`keyLength` bytes)
   * @throws CryptoError if derivation fails (`INVALID_PASSWORD`,
   *   `INVALID_SALT`, a code of {@link normalizePassword},
   *   `ARGON2_NOT_AVAILABLE`, or `KEY_DERIVATION_FAILED`)
   */
  private async deriveKeyBytes(
    password: string,
    salt: Uint8Array,
    overrides?: { memoryCost: number; timeCost: number; parallelism: number }
  ): Promise<Uint8Array> {
    if (!password || typeof password !== 'string') {
      throw new CryptoError(
        'Password must be a non-empty string',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_PASSWORD'
      );
    }

    if (!(salt instanceof Uint8Array) || salt.length !== this.saltLength) {
      throw new CryptoError(
        `Invalid salt provided. Expected ${this.saltLength} bytes.`,
        CryptoErrorType.INVALID_INPUT,
        'INVALID_SALT'
      );
    }

    try {
      const memoryCost = overrides?.memoryCost ?? this.argon2Options.memoryCost;
      const timeCost = overrides?.timeCost ?? this.argon2Options.timeCost;
      const parallelism =
        overrides?.parallelism ?? this.argon2Options.parallelism;

      // The engine hashes the exact string it is handed (engine contract).
      const normalizedPassword = this.normalizePassword(password);

      const key = await this.engine.deriveArgon2id(normalizedPassword, salt, {
        memoryCost,
        timeCost,
        parallelism,
        hashLength: this.argon2Options.hashLength,
      });

      // Ensure we get exactly the key length we need.
      return key.subarray(0, this.keyLength);
    } catch (error) {
      // Preserve `ARGON2_NOT_AVAILABLE` and any other CryptoError thrown
      // upstream — only wrap genuinely opaque errors from the engine.
      if (error instanceof CryptoError) {
        throw error;
      }
      throw new CryptoError(
        `Key derivation failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.ENCRYPTION_FAILED,
        'KEY_DERIVATION_FAILED',
        { cause: error }
      );
    }
  }

  /**
   * Encrypt raw bytes with a password, producing a v1 Argon2id ciphertext in
   * the TEXT byte layout `[header:22][salt:32][iv:12][tag:16][ciphertext]`.
   *
   * With the `keyCommitment` option it produces a v3 one, which has a 32-byte
   * commitment to the key between the IV and the tag.
   *
   * This is the isomorphic in-memory API: the exact same code (and the exact
   * same output bytes) runs in Node and the browser. The Node `encryptText`
   * and the browser build are both re-expressed on top of this method, so
   * both runtimes share one wire format and one code path.
   *
   * @param data - plaintext bytes (the empty `Uint8Array` is accepted and
   *   produces a valid authenticated ciphertext; an input that is not a
   *   `Uint8Array`, or whose memory is gone, is rejected). They are
   *   copied before this method returns its promise, so the caller may reuse the
   *   buffer at once. It is NOT mutated or scrubbed; the copy is.
   * @param password - encryption password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @returns the ciphertext bytes
   * @throws CryptoError on invalid input, weak password, or an engine failure.
   *   An array whose memory was transferred away, or that no longer fits its
   *   resized buffer, gives `INVALID_DATA`, before any key derivation
   * @throws CryptoError `INVALID_INPUT` / `DATA_TOO_LARGE_FOR_GCM` if
   *   `data.length` exceeds `MAX_GCM_PLAINTEXT_BYTES` (NIST SP 800-38D
   *   section 5.2.1.1). Checked before any key derivation; no opt-out.
   */
  public async encryptBytes(
    data: Uint8Array,
    password?: string
  ): Promise<Uint8Array> {
    if (!(data instanceof Uint8Array)) {
      throw new CryptoError(
        'Data must be a Uint8Array',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_DATA'
      );
    }

    // Refuse anything past the AES-GCM per-invocation bound BEFORE deriving a
    // key: past it the 32-bit block counter wraps and the ciphertext has
    // neither confidentiality nor authenticity. There is no opt-out.
    assertGcmPlaintextLimit(data.length, 'DATA_TOO_LARGE_FOR_GCM');

    const finalPassword = this.resolvePassword(password);

    // Validate password strength.
    if (!this.validatePassword(finalPassword)) {
      throw new CryptoError(
        'Password does not meet security requirements',
        CryptoErrorType.INVALID_PASSWORD,
        'WEAK_PASSWORD'
      );
    }

    let plaintext: Uint8Array | null = null;
    let key: Uint8Array | null = null;
    try {
      // `deriveKeyBytes` checks this too, but a refused password needs no copy.
      assertNormalizable(finalPassword, 'Password');
      plaintext = takePlaintext(data);

      // Generate salt and IV.
      const salt = this.engine.randomBytes(this.saltLength);
      const iv = this.engine.randomBytes(this.ivLength);

      // Derive key from password (Argon2id, instance params).
      key = await this.deriveKeyBytes(finalPassword, salt);

      if (this.keyCommitment) {
        const header = this.buildHeader(
          KDF_ID_ARGON2ID,
          FORMAT_VERSION_COMMITTED
        );
        const sealed = await this.sealCommitted(
          key,
          header,
          salt,
          iv,
          plaintext
        );
        this.secureClear(key);
        return sealed;
      }

      // Build v1 header (Argon2id parameters that were used). We build it
      // BEFORE encrypting so we can include the on-disk header bytes in the
      // AES-GCM AAD — this binds the header to the auth tag, so any tampering
      // with the header (including reserved bytes) flips the tag and
      // decryption fails.
      const header = this.buildHeader(KDF_ID_ARGON2ID);

      // Encrypt with header-bound AAD; the engine returns the tag separately.
      const { ciphertext, tag } = await this.engine.aeadEncrypt(
        key,
        iv,
        plaintext,
        this.aadForV1(header)
      );

      // Combine: header + salt + iv + tag + ciphertext (TEXT layout).
      const combined = concatBytes(header, salt, iv, tag, ciphertext);

      // Scrub the derived key now that the ciphertext is assembled.
      this.secureClear(key);

      return combined;
    } catch (error) {
      if (key !== null) {
        this.secureClear(key);
      }
      if (error instanceof CryptoError) {
        throw error;
      }
      throw new CryptoError(
        `Encryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.ENCRYPTION_FAILED,
        'ENCRYPTION_FAILED',
        { cause: error }
      );
    } finally {
      // Our copy only: `data` belongs to the caller.
      if (plaintext !== null) {
        this.secureClear(plaintext);
      }
    }
  }

  /**
   * Decrypt v1 or v3 (Argon2id) or legacy v0 ciphertext bytes with a password.
   *
   * The header says which: magic detection, header parse +
   * `assertKdfMatches(Argon2id)`, embedded-parameter override, header-bound AAD,
   * and the `legacyMode` v0 fallback (with the magic-collision recovery and the
   * `KDF_PARAMS_OUT_OF_BOUNDS` re-throw). For v3 the key is checked against the
   * commitment before anything is decrypted. With `requireKeyCommitment`, only v3
   * is accepted.
   *
   * @param data - the ciphertext bytes. NOT mutated or scrubbed. Unlike the
   *   plaintext of {@link encryptBytes} they are not copied, and they are read
   *   again after the key derivation, so leave them alone until the promise has
   *   settled. A change in the meantime can make the call fail. If a whole other
   *   ciphertext is written there during the key derivation, it does fail: the key
   *   belongs to the first one. In the browser they must not lie in a
   *   `SharedArrayBuffer` or a resizable `ArrayBuffer`: Web Crypto refuses both
   *   (`DECRYPTION_FAILED`).
   * @param password - decryption password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @returns the recovered plaintext bytes (caller owns the buffer)
   * @throws CryptoError on invalid input, wrong password, tampering, or an
   *   unsupported/mismatched format. A wrong password and a change behind the
   *   header give the same generic `DECRYPTION_FAILED`; a changed header or a
   *   shortened ciphertext can give a more specific code, whatever the password.
   * @throws CryptoError `INVALID_INPUT` / `KEY_COMMITMENT_REQUIRED` if
   *   `requireKeyCommitment` is on and the input is not v3 (in `legacyMode`
   *   `'strict'` and `'reject'` a missing or unreadable header keeps its own
   *   code). Checked before any key derivation.
   * @throws CryptoError `INVALID_INPUT` / `DATA_TOO_LARGE_FOR_GCM` if the
   *   ciphertext body exceeds `MAX_GCM_PLAINTEXT_BYTES` (NIST SP 800-38D
   *   section 5.2.1.1) — such a body could only come from a counter-wrapped,
   *   already-broken encryption. Checked before any key derivation.
   */
  public async decryptBytes(
    data: Uint8Array,
    password?: string
  ): Promise<Uint8Array> {
    if (!(data instanceof Uint8Array)) {
      throw new CryptoError(
        'Encrypted data must be a Uint8Array',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_ENCRYPTED_DATA'
      );
    }

    const finalPassword = this.resolvePassword(password);

    let key: Uint8Array | null = null;
    try {
      const combined = data;

      // Detect format version. v1 and v3 start with HPCR magic; otherwise we
      // fall back to v0 if legacyMode allows it.
      let format: CiphertextFormat = 'v0';
      let bodyOffset: number;
      // Non-null exactly when the KDF parameters came from a header, which is
      // the only case the decrypt cost policy applies to. The legacy v0
      // fallback below leaves it null and derives from trusted instance config.
      let headerKdfParams: KdfHeaderParams | null = null;
      let argonOverrides:
        | { memoryCost: number; timeCost: number; parallelism: number }
        | undefined;
      // For v1 and v3, capture the on-disk header bytes VERBATIM so we
      // can include them in the AES-GCM AAD. Re-serialising via packHeader
      // would zero-fill reserved regions, hiding any tampering with those
      // bytes — the goal of this binding is precisely to detect such
      // tampering, so we must AAD the bytes that were actually on the wire.
      let headerForAad: Uint8Array | null = null;

      if (hasMagic(combined)) {
        // Attempt to parse the header. parseHeader + assertKdfMatches are wrapped
        // so that a rare magic-collision on a v0 random salt (~2^-32 per
        // ciphertext) triggers the auto-mode recovery path rather than
        // becoming permanent data loss. A genuine v1 or v3 ciphertext always has
        // a valid parseable header, so this catch is unreachable for
        // well-formed data — only colliding v0 blobs land here. We never
        // catch AEAD tag failures (those happen later and indicate wrong
        // password or tampering, not misclassification).
        try {
          const parsed = parseHeader(combined);
          const bodyFormat = this.bodyFormatOf(parsed);
          this.assertKdfMatches(parsed, KDF_ID_ARGON2ID);
          headerKdfParams = parsed.params;
          if (parsed.params.kind === 'argon2id') {
            argonOverrides = {
              memoryCost: parsed.params.memoryCost,
              timeCost: parsed.params.timeCost,
              parallelism: parsed.params.parallelism,
            };
          }
          bodyOffset = parsed.headerLen;
          // Slice on-disk header bytes (a view over `combined`, which is the
          // caller's buffer — read-only here).
          headerForAad = combined.subarray(0, parsed.headerLen);
          // Last, so that no failure above leaves it set for the v0 retry.
          format = bodyFormat;
        } catch (headerParseErr) {
          // Header parse failed. In non-auto modes, re-throw so that
          // UNSUPPORTED_VERSION / UNSUPPORTED_KDF / KDF_MISMATCH remain
          // observable to callers and future-versioned ciphertexts are not
          // mis-reported as legacy. In auto mode we fall back to v0, with
          // one exception: KDF_PARAMS_OUT_OF_BOUNDS is always re-thrown so
          // that DoS-prevention (fast rejection before any KDF work) is
          // preserved regardless of magic-collision possibility.
          if (this.legacyMode !== 'auto') {
            throw headerParseErr;
          }
          if (
            headerParseErr instanceof CryptoError &&
            headerParseErr.code === 'KDF_PARAMS_OUT_OF_BOUNDS'
          ) {
            throw headerParseErr;
          }
          // auto: treat the full buffer as v0 [salt][iv][tag][body].
          // headerForAad stays null; argonOverrides stays undefined.
          bodyOffset = 0;
        }
      } else {
        this.enforceLegacyMode();
        bodyOffset = 0;
      }

      // The format is settled on every branch above. Same position as the cost
      // policy below, and for the same reason.
      this.assertCommitmentPolicy(format);

      // Refuse a header demanding more KDF work than this manager accepts,
      // before deriving a key. Deliberately placed OUTSIDE the header-parse
      // try/catch above: in `legacyMode: 'auto'` that catch swallows a parse
      // failure and retries the blob as v0, and a policy rejection must never
      // be swallowed that way. Being out here, there is no allowlist to
      // remember. The `headerKdfParams` split is what decides WHICH question
      // is asked, not whether one is: header-derived parameters are checked
      // against the ceilings, and the headerless fallback against the floors,
      // because its cost is this instance's own rather than attacker-supplied.
      if (headerKdfParams !== null) {
        this.assertDecryptKdfPolicy(headerKdfParams);
      } else {
        // No header, so the derivation about to happen would use this instance's
        // own fallback cost. A configured floor must bind there too, or an
        // attacker sidesteps it by simply stripping the header. Same position,
        // outside the header-parse try/catch, for the same reason.
        this.assertFallbackKdfMeetsFloor(KDF_ID_ARGON2ID);
      }

      // Validate minimum size (after the header, the body is salt + iv + tag,
      // and in v3 a commitment between the last two).
      const commitmentLength = format === 'v3' ? COMMITMENT_LENGTH : 0;
      const minBodySize =
        this.saltLength + this.ivLength + commitmentLength + this.tagLength;
      if (combined.length < bodyOffset + minBodySize) {
        throw new CryptoError(
          'Encrypted data is too small to be valid',
          CryptoErrorType.INVALID_INPUT,
          'INVALID_ENCRYPTED_DATA_SIZE'
        );
      }

      // Refuse a ciphertext body past the AES-GCM per-invocation bound before
      // deriving a key. GCM decryption is the same keystream construction as
      // encryption, so a body this large could only have been produced by a
      // counter-wrapped (i.e. already broken) encryption.
      assertGcmPlaintextLimit(
        combined.length - (bodyOffset + minBodySize),
        'DATA_TOO_LARGE_FOR_GCM'
      );

      // Extract components. Each is a subarray view over `combined`.
      const saltStart = bodyOffset;
      const ivStart = saltStart + this.saltLength;
      const commitmentStart = ivStart + this.ivLength;
      const tagStart = commitmentStart + commitmentLength;
      const dataStart = tagStart + this.tagLength;

      const salt = combined.subarray(saltStart, ivStart);
      const iv = combined.subarray(ivStart, commitmentStart);
      const tag = combined.subarray(tagStart, dataStart);
      const encrypted = combined.subarray(dataStart);

      // Derive key from password (use embedded params if present so we can
      // decrypt ciphertext produced by an instance with different defaults).
      // Re-type any KDF failure to DECRYPTION_FAILED — this is a decrypt op.
      try {
        key = await this.deriveKeyBytes(finalPassword, salt, argonOverrides);
      } catch (err) {
        throw this.remapKdfErrorForDecryption(err);
      }

      if (format === 'v3') {
        const plaintext = await this.openCommitted(
          key,
          combined.subarray(0, bodyOffset),
          salt,
          iv,
          combined.subarray(commitmentStart, tagStart),
          tag,
          encrypted
        );
        this.secureClear(key);
        return plaintext;
      }

      // Decrypt with the matching AAD (header-bound for v1, `this.aad`-only
      // for v0). The engine throws generic DECRYPTION_FAILED on auth failure.
      const aad =
        headerForAad === null ? this.aad : this.aadForV1(headerForAad);
      const decrypted = await this.engine.aeadDecrypt(
        key,
        iv,
        encrypted,
        tag,
        aad
      );

      // Scrub the derived key. The plaintext is the return value (caller
      // owns it); the caller's ciphertext buffer is left untouched.
      this.secureClear(key);

      return decrypted;
    } catch (error) {
      if (key !== null) {
        this.secureClear(key);
      }
      if (error instanceof CryptoError) {
        throw error;
      }
      throw new CryptoError(
        `Decryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.DECRYPTION_FAILED,
        'DECRYPTION_FAILED',
        { cause: error }
      );
    }
  }

  /**
   * Encrypt a string with a password, returning a base64url-encoded v1
   * ciphertext (v3 with the `keyCommitment` option).
   *
   * Re-expressed as a thin base64url⇄bytes wrapper over {@link encryptBytes}:
   * `bytesToBase64url(await encryptBytes(utf8Encode(text), password))`. There
   * is exactly ONE code path — the identical bytes the isomorphic
   * {@link encryptBytes} produces — so a string encrypted here in
   * Node decrypts in the browser and vice-versa.
   *
   * The empty string `''` is accepted and produces a valid authenticated
   * ciphertext; only `null`/`undefined` and non-string values are rejected
   * with `INVALID_TEXT`. Password presence (`INVALID_PASSWORD`) and strength
   * (`WEAK_PASSWORD`) are enforced by {@link encryptBytes} and surface
   * unchanged. A non-CryptoError that escapes {@link encryptBytes} is wrapped
   * as `TEXT_ENCRYPTION_FAILED` (defence in depth — {@link encryptBytes}
   * already maps engine failures to `CryptoError`).
   *
   * @param text - text to encrypt. A lone surrogate in it, for example from an
   *   emoji that was cut in half, has no UTF-8 form and comes back as U+FFFD
   * @param password - encryption password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @returns base64url-encoded ciphertext string
   * @throws CryptoError on invalid input, weak/missing password, or failure
   */
  public async encryptText(text: string, password?: string): Promise<string> {
    if (text === undefined || text === null || typeof text !== 'string') {
      throw new CryptoError(
        'Text must be a string',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_TEXT'
      );
    }

    // Transient UTF-8 byte copy of the plaintext. Hoisted so the catch can
    // scrub it if the operation fails after allocation. encryptBytes does NOT
    // scrub its `data` argument (the caller owns that buffer), so scrubbing
    // the copy we allocate here is this method's responsibility. The original
    // V8 string `text` is immutable and GC-managed — it cannot be scrubbed.
    let plaintextBytes: Uint8Array | null = null;
    // The assembled ciphertext buffer is hoisted so it can be zeroed after
    // encoding (and in the catch). These are public wire bytes, not secrets —
    // but clearing them keeps the encrypt path's hygiene symmetric with the
    // decrypt path (which zeroes the decoded ciphertext buffer) and with the
    // Node `encryptTextSync` sibling, which also scrubs its combined buffer.
    let ciphertext: Uint8Array | null = null;
    try {
      plaintextBytes = utf8Encode(text);
      ciphertext = await this.encryptBytes(plaintextBytes, password);
      // Encoded through the {@link encodeBase64url} seam so a runtime with a
      // faster native encoder (Node's `Buffer`) can supply it without forking
      // the format; the seam's byte contract makes the two indistinguishable.
      const encoded = this.encodeBase64url(ciphertext);
      this.secureClear(plaintextBytes);
      this.secureClear(ciphertext);
      return encoded;
    } catch (error) {
      if (plaintextBytes !== null) {
        this.secureClear(plaintextBytes);
      }
      if (ciphertext !== null) {
        this.secureClear(ciphertext);
      }
      if (error instanceof CryptoError) {
        throw error;
      }
      throw new CryptoError(
        `Text encryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.ENCRYPTION_FAILED,
        'TEXT_ENCRYPTION_FAILED',
        { cause: error }
      );
    }
  }

  /**
   * Decrypt a base64url-encoded v1 or v3 (or legacy v0) ciphertext string with a
   * password.
   *
   * Re-expressed as a thin base64url⇄bytes wrapper over {@link decryptBytes}:
   * `utf8Decode(await decryptBytes(base64urlToBytes(ct), password))`. All
   * format handling (header parse, embedded-parameter override, v3 commitment,
   * header-bound AAD, and the `legacyMode` v0 fallback with the
   * magic-collision recovery and `KDF_PARAMS_OUT_OF_BOUNDS` re-throw) lives in
   * {@link decryptBytes}, so the text path and the byte path cannot drift.
   *
   * Empty or non-string input is rejected with `INVALID_ENCRYPTED_TEXT`, and,
   * with `strictEncoding`, a string that is not canonical base64url with
   * `INVALID_BASE64URL`. A non-CryptoError that escapes {@link decryptBytes} is wrapped as
   * `TEXT_DECRYPTION_FAILED`. A wrong password and a change behind the header
   * give the same generic `DECRYPTION_FAILED`, produced by {@link decryptBytes};
   * a changed header or a shortened ciphertext can give a more specific code,
   * whatever the password.
   *
   * @param encryptedText - base64url-encoded ciphertext (v0, v1 or v3)
   * @param password - decryption password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @returns the decrypted text
   * @throws CryptoError on invalid input, wrong password, tampering, or an
   *   unsupported/mismatched format
   */
  public async decryptText(
    encryptedText: string,
    password?: string
  ): Promise<string> {
    if (!encryptedText || typeof encryptedText !== 'string') {
      throw new CryptoError(
        'Encrypted text must be a non-empty string',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_ENCRYPTED_TEXT'
      );
    }

    // Decoded ciphertext bytes and recovered plaintext bytes, hoisted so the
    // catch can scrub whichever were allocated before a failure. Both are
    // buffers this method owns: `combinedBytes` is a fresh base64url decode
    // (decryptBytes does not scrub its caller-owned input), and `plaintext`
    // is decryptBytes's fresh output. The V8 `result` string is GC-managed
    // and cannot be scrubbed.
    let combinedBytes: Uint8Array | null = null;
    let plaintext: Uint8Array | null = null;
    try {
      // Decoded through {@link decodeEncryptedText}, which applies
      // `strictEncoding` and calls the decode seam. The Node override
      // returns a POOLED `Buffer` (a view at a non-zero `byteOffset`) for any
      // result up to half of `Buffer.poolSize`; every consumer below is
      // offset-safe, and
      // `secureClear` zeroes only this view's own range, never the rest of
      // the pool.
      combinedBytes = this.decodeEncryptedText(encryptedText);
      plaintext = await this.decryptBytes(combinedBytes, password);
      const result = utf8Decode(plaintext);
      this.secureClear(plaintext);
      this.secureClear(combinedBytes);
      return result;
    } catch (error) {
      if (plaintext !== null) {
        this.secureClear(plaintext);
      }
      if (combinedBytes !== null) {
        this.secureClear(combinedBytes);
      }
      if (error instanceof CryptoError) {
        throw error;
      }
      throw new CryptoError(
        `Text decryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.DECRYPTION_FAILED,
        'TEXT_DECRYPTION_FAILED',
        { cause: error }
      );
    }
  }

  /**
   * Inspect the format header on a v1 or v3 ciphertext (text or file) without
   * decrypting; the returned `version` says which. Returns `null` for legacy v0
   * ciphertexts that do not carry a header. Useful for tooling and tests.
   *
   * **This is not a format sniffer.** A v2 container
   * ({@link encryptContainer}) reuses the same 22-byte header SHAPE and the
   * same "HPCR" magic, so it passes {@link hasMagic} and reaches
   * {@link parseHeader}, which rejects its `0x02` version byte: inspecting a
   * container **throws** `CryptoError(DECRYPTION_FAILED,
   * 'UNSUPPORTED_VERSION')` — it does not return `null`, and there is no
   * input for which this method reports "v2". Classify first when the input
   * may be either format: the byte at offset {@link MAGIC_LENGTH} is
   * {@link FORMAT_VERSION} (0x01) for v1, {@link CONTAINER_VERSION} (0x02) for
   * a container and {@link FORMAT_VERSION_COMMITTED} (0x03) for v3. The constants
   * are re-exported from the package's Node and browser entry points.
   *
   * String inputs are validated as well-formed base64url BEFORE decoding —
   * a base64url decode silently coerces invalid characters, which would make
   * a malformed input look like a v0 ciphertext (returning `null`) rather
   * than surfacing the encoding error. Failing fast matches the documented
   * contract. `Uint8Array` inputs (including Node `Buffer`s) are read as-is.
   *
   * **It applies no `decryptKdfLimits` policy, deliberately, and a successful
   * inspection therefore does NOT mean the ciphertext is safe to decrypt.**
   * Making it instance-dependent would destroy the one thing it is for: a
   * gateway pre-screening untrusted blobs needs to classify ANY ciphertext,
   * including the over-budget ones it intends to reject. It enforces only the
   * wire-format caps, via {@link parseHeader}, and those are inclusive — on
   * their own they still admit `memoryCost = 2 ** 22` (4 GiB). To pre-screen
   * against this manager's actual budget, apply the exported helper yourself,
   * classifying the format first because a v2
   * container throws `UNSUPPORTED_VERSION` here:
   *
   * ```ts
   * import {
   *   MAGIC_BYTES,
   *   MAGIC_LENGTH,
   *   FORMAT_VERSION,
   *   FORMAT_VERSION_COMMITTED,
   *   assertKdfWithinDecryptLimits,
   * } from '@hiprax/crypto';
   *
   * const isHpcr =
   *   blob.length > MAGIC_LENGTH && MAGIC_BYTES.every((b, i) => blob[i] === b);
   * const version = isHpcr ? blob[MAGIC_LENGTH] : undefined;
   * if (version === FORMAT_VERSION || version === FORMAT_VERSION_COMMITTED) {
   *   const header = cm.inspectHeader(blob); // never null on this branch
   *   if (header) {
   *     assertKdfWithinDecryptLimits(header.params, cm.getDecryptKdfLimits());
   *   }
   * }
   * ```
   *
   * Simply calling the decrypt method is always safe: it applies the budget
   * itself, before deriving anything.
   *
   * Only the first {@link HEADER_B64URL_PREFIX_CHARS} characters of a string
   * are decoded, so inspecting a multi-megabyte ciphertext costs the same as
   * inspecting a tiny one. The returned value is identical to what decoding
   * the whole string produces — see that constant for why.
   *
   * @param input - either a base64url string (text format) or byte array
   *   (file contents). Strings are validated as base64url and decoded; byte
   *   arrays are read as-is.
   * @returns the parsed header, or `null` when the input lacks the magic
   * @throws CryptoError (`INVALID_INPUT` / `INVALID_INPUT`) if the input is an
   *   empty string, or is neither a string nor a `Uint8Array`.
   * @throws CryptoError (`INVALID_INPUT` / `INVALID_BASE64URL`) if the input
   *   string is not well-formed base64url.
   * @throws CryptoError (`DECRYPTION_FAILED` / `UNSUPPORTED_VERSION`) if the
   *   input carries the "HPCR" magic but a version byte other than 0x01 or 0x03 —
   *   most commonly a v2 container, whose version byte is
   *   {@link CONTAINER_VERSION}.
   * @throws CryptoError if the input begins with the magic but is
   *   otherwise malformed (`TRUNCATED_HEADER`, `UNSUPPORTED_KDF`,
   *   `INVALID_HEADER_PARAM`, `KDF_PARAMS_OUT_OF_BOUNDS`).
   */
  public inspectHeader(input: string | Uint8Array): ParsedHeader | null {
    let buf: Uint8Array;
    if (typeof input === 'string') {
      if (input.length === 0) {
        throw new CryptoError(
          'inspectHeader: input string must be non-empty',
          CryptoErrorType.INVALID_INPUT,
          'INVALID_INPUT'
        );
      }
      // Validate the encoding BEFORE decoding, which silently drops invalid
      // characters (e.g. '!!!!' decodes to an empty buffer rather than
      // throwing). Without this check a caller that passed a malformed
      // string would get `null` back (looks like a v0 ciphertext) instead of
      // an explicit "this isn't base64url" error.
      if (!isValidBase64url(input)) {
        throw new CryptoError(
          'inspectHeader: input string is not valid base64url',
          CryptoErrorType.INVALID_INPUT,
          'INVALID_BASE64URL'
        );
      }
      // Note: the canonical-form predicate above is deliberately NOT part of
      // the seam — it is a pure structural scan with no native equivalent
      // worth overriding, and keeping one implementation of "is this
      // canonical base64url" keeps the accept/reject boundary identical on
      // every runtime. Only the decode itself is swappable.
      //
      // Decode only the header prefix. The whole string has just been proven
      // canonical, so a slice at a multiple of 4 is a whole number of base64
      // quanta and decodes to a byte-exact prefix of the full decode — which
      // is all `hasMagic` (bytes 0-3) and `parseHeader` (bytes 0-21) ever
      // read. See {@link HEADER_B64URL_PREFIX_CHARS} for why 32 is the right
      // width. The length guard only avoids copying a substring that would
      // already be the whole string; `slice` clamps, so it is not load-bearing.
      buf = this.decodeBase64url(
        input.length > HEADER_B64URL_PREFIX_CHARS
          ? input.slice(0, HEADER_B64URL_PREFIX_CHARS)
          : input
      );
    } else if (input instanceof Uint8Array) {
      buf = input;
    } else {
      throw new CryptoError(
        'inspectHeader: input must be a base64url string or Uint8Array',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_INPUT'
      );
    }
    if (!hasMagic(buf)) {
      return null;
    }
    return parseHeader(buf);
  }

  /**
   * Best-effort buffer clearing.
   *
   * **NOT guaranteed against V8 string copies, GC-managed allocations, or
   * compiler reordering.** Useful only for explicit byte-array instances;
   * will not scrub the original input string or any V8-internal copies of
   * derived material.
   *
   * Specifically:
   * - `Uint8Array.fill(0)` zeroes the underlying ArrayBuffer slab — this is
   *   sufficient hygiene for raw key/IV/tag/salt material allocated as a
   *   byte array.
   * - Plaintext strings (the password parameter, the decoded plaintext) live
   *   on the GC-managed heap. They cannot be scrubbed from JavaScript; this
   *   method does not attempt to.
   * - The runtime may copy buffers during garbage collection or across the
   *   JS/native boundary; those copies are not reachable to clear.
   * - Compiler optimizations may eliminate "dead" stores.
   *
   * Use this method as defence in depth, not as a guarantee that secret
   * material has been forensically scrubbed from the process.
   *
   * Every `Uint8Array` is cleared: a `Buffer`, a plain one, and one that was
   * made in another realm (an iframe, a `vm` context), for which `instanceof` is
   * false. Anything else is ignored, a `Proxy` of an array included. So is an
   * array that cannot reach its data any more, because its memory was transferred
   * to another owner or its buffer was made smaller: clear the data there.
   *
   * @param buffer - byte array to clear
   */
  public secureClear(buffer: Uint8Array): void {
    // An array that cannot reach its data any more has the length 0, and `fill`
    // throws for it. The built-in getter again: `length` can be overridden.
    if (
      isUint8Array(buffer) &&
      Reflect.get(TYPED_ARRAY_PROTOTYPE, 'length', buffer) !== 0
    ) {
      buffer.fill(0);
    }
  }

  /**
   * Decide which password a call uses. The only place where
   * `defaultPassphrase` may stand in for the `password` argument: every method
   * that takes an optional password calls this, and none reads
   * `this.defaultPassphrase` itself.
   *
   * Only an absent argument (`undefined`) selects the default. Any other value
   * is the caller's answer: `''`, `null`, `0`, `false` or another non-string is
   * refused, never replaced by the held passphrase. Otherwise a service that
   * forwards an empty form field would unlock data sealed under its own secret.
   *
   * The selected value is checked, not only the argument, because
   * `skipPasswordValidation` lets a `defaultPassphrase` that is not a string
   * past the constructor. Strength is not checked here; encrypt methods do that
   * next, through {@link validatePassword}.
   *
   * @param password - the caller's `password` argument, exactly as received
   * @returns the password to derive the key from (a non-empty string)
   * @throws CryptoError `INVALID_INPUT` / `INVALID_PASSWORD` if the argument is
   *   not a non-empty string, or is absent and no usable default is held. The
   *   message never contains the value.
   */
  protected resolvePassword(password: unknown): string {
    const resolved = password === undefined ? this.defaultPassphrase : password;
    if (typeof resolved === 'string' && resolved !== '') {
      return resolved;
    }
    throw new CryptoError(
      password === undefined
        ? 'Password is required. Either provide a password parameter or set a default passphrase in the constructor.'
        : 'Password must be a non-empty string. If the constructor was given a default passphrase, omit the argument or pass undefined to use it.',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_PASSWORD'
    );
  }

  /**
   * Turn a password into the string a key is derived from. The only gate in
   * front of a key derivation, and the only place that normalises a password:
   * every method that derives a key calls this first.
   *
   * Unicode NFC gives passwords that look the same the same key, however the
   * input method composed them: a precomposed `é` (U+00E9), or `e` with a
   * combining acute accent. It is the form most input methods produce and the
   * W3C recommends for text. Two kinds of password are refused before that, on
   * decryption too: see {@link assertNormalizable}. `encryptBytes` and
   * `encryptContainer` make that check on the password as it was given before they
   * copy the data, so an override cannot make them accept one that is refused.
   *
   * @param password - a non-empty string, see {@link resolvePassword}
   * @returns the password in NFC
   * @throws CryptoError `INVALID_INPUT` / `PASSWORD_NOT_WELL_FORMED` if it
   *   contains a lone surrogate, or `PASSWORD_TOO_MANY_COMBINING_MARKS` if it has
   *   more than 128 combining marks or letters that join the one before them in a
   *   row. The message never contains it.
   */
  protected normalizePassword(password: string): string {
    assertNormalizable(password, 'Password');
    return password.normalize('NFC');
  }

  /**
   * Validate password strength.
   *
   * A password is accepted if EITHER:
   *
   *  - it is at least 20 characters long, whatever it is made of, OR
   *  - it is at least 8 characters long AND contains at least one
   *    uppercase letter, one lowercase letter, one digit, and one
   *    non-alphanumeric character (any character outside `[A-Za-z0-9]`).
   *
   * Implementation delegates to the module-level {@link isValidPassword}
   * helper so the constructor can validate `defaultPassphrase` before
   * `this` is fully initialised.
   *
   * `true` does not say that the password is hard to guess: `Password1!` meets the
   * second rule. No method refuses a password because it is commonly used or
   * compromised; NIST SP 800-63B requires a comparison with a list of such
   * passwords. It is not an answer about the form either: a password with a lone
   * surrogate, or with more than 128 combining marks or letters that join the one
   * before them in a row, is refused when a key is derived.
   *
   * @param password - Password to validate
   * @returns True if password meets either acceptance rule
   */
  public validatePassword(password: string): boolean {
    return isValidPassword(password);
  }

  /**
   * Get encryption parameters for debugging/info. Returns a shallow copy of
   * `argon2Options` so a caller mutating the result cannot alter the
   * manager's configuration.
   *
   * @returns Current encryption parameters
   */
  public getParameters(): EncryptionParameters {
    return {
      algorithm: this.algorithm,
      keyLength: this.keyLength,
      ivLength: this.ivLength,
      saltLength: this.saltLength,
      tagLength: this.tagLength,
      argon2Options: { ...this.argon2Options },
    };
  }

  /**
   * Get security level based on current configuration. Each tier is decided
   * by both `memoryCost` AND `timeCost` clearing the matching minimum
   * threshold in {@link SECURITY_THRESHOLDS}; if either parameter is below
   * its threshold, classification falls through to the next-lower tier.
   *
   * @returns Security level (`LOW` / `MEDIUM` / `HIGH` / `ULTRA`).
   */
  public getSecurityLevel(): SecurityLevel {
    const { memoryCost, timeCost } = this.argon2Options;

    if (
      memoryCost >= SECURITY_THRESHOLDS.ULTRA.memoryCost &&
      timeCost >= SECURITY_THRESHOLDS.ULTRA.timeCost
    ) {
      return SecurityLevel.ULTRA;
    } else if (
      memoryCost >= SECURITY_THRESHOLDS.HIGH.memoryCost &&
      timeCost >= SECURITY_THRESHOLDS.HIGH.timeCost
    ) {
      return SecurityLevel.HIGH;
    } else if (
      memoryCost >= SECURITY_THRESHOLDS.MEDIUM.memoryCost &&
      timeCost >= SECURITY_THRESHOLDS.MEDIUM.timeCost
    ) {
      return SecurityLevel.MEDIUM;
    } else {
      return SecurityLevel.LOW;
    }
  }

  /**
   * Check if a default passphrase is set
   * @returns True if default passphrase is configured
   */
  public hasDefaultPassphrase(): boolean {
    return (
      this.defaultPassphrase !== undefined && this.defaultPassphrase !== ''
    );
  }

  /**
   * Get the configured legacy-format handling mode.
   * @returns one of `'auto'`, `'strict'`, or `'reject'`
   */
  public getLegacyMode(): LegacyMode {
    return this.legacyMode;
  }

  /**
   * Validate and UTF-8-encode an optional container metadata string field.
   * Returns `undefined` when the field is absent (so the flag bit stays
   * clear), or the encoded bytes when present. Rejects non-string values
   * (`INVALID_CONTAINER_META`) and fields whose UTF-8 encoding exceeds the
   * 65535-byte wire limit (`CONTAINER_METADATA_TOO_LARGE`).
   */
  private encodeContainerMetaField(
    value: string | undefined,
    field: 'filename' | 'mime'
  ): Uint8Array | undefined {
    if (value === undefined) {
      return undefined;
    }
    if (typeof value !== 'string') {
      throw new CryptoError(
        `Container metadata ${field} must be a string`,
        CryptoErrorType.INVALID_INPUT,
        'INVALID_CONTAINER_META'
      );
    }
    const bytes = utf8Encode(value);
    if (bytes.length > MAX_META_STRING_BYTES) {
      // The caller of this method never gets to see them.
      this.secureClear(bytes);
      throw new CryptoError(
        `Container metadata ${field} is too large ` +
          `(max ${MAX_META_STRING_BYTES} UTF-8 bytes, got ${bytes.length})`,
        CryptoErrorType.INVALID_INPUT,
        'CONTAINER_METADATA_TOO_LARGE'
      );
    }
    return bytes;
  }

  /**
   * Encrypt `data` into a self-describing, authenticated **v2 container** — an
   * additive envelope format (magic "HPCR", version 0x02) that is SEPARATE from
   * the v1 text/file ciphertext and available in BOTH runtimes (it is defined
   * here on {@link CryptoCore}, so the Node and browser managers both inherit
   * it). It differs from {@link encryptBytes} in three ways:
   *
   *  1. **Two-layer keying (KEK/DEK).** An Argon2id key-encryption-key (KEK)
   *     derived from the password AES-256-GCM-wraps a fresh random 32-byte
   *     data-encryption-key (DEK); the DEK encrypts the metadata and payload.
   *  2. **Confidential metadata.** The optional `filename`/`mime` (plus the
   *     derived `size` and the plaintext SHA-256) are packed into a metadata
   *     block that is itself encrypted under the DEK, so their contents do not
   *     appear in cleartext anywhere in the output bytes. Two lengths are visible
   *     without the password: the exact size of the payload, and the length of
   *     `filename` and `mime` taken together.
   *  3. **End-to-end integrity.** The SHA-256 of the plaintext is embedded and
   *     re-verified on decrypt ({@link decryptContainer} throws
   *     `CONTAINER_INTEGRITY_FAILED` on mismatch), on top of the per-segment
   *     GCM authentication.
   *
   * The 22-byte header is bound verbatim into the AES-GCM AAD of ALL three
   * segments (DEK-wrap, metadata, payload), so tampering with the version, KDF
   * parameters, or any reserved byte flips every tag. The container is an
   * in-memory format (no streaming): in Node,
   * `writeFileSync(out, await cm.encryptContainer(readFileSync(inp), password, meta))`;
   * in the browser, wrap the result in a `Blob`.
   *
   * @param data - plaintext bytes to seal (the empty array is accepted; the
   *   caller's buffer is not mutated or scrubbed). Copied before this method
   *   returns its promise, as in {@link encryptBytes}
   * @param password - password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @param meta - optional `{ filename?, mime? }`; stored confidentially. A lone
   *   surrogate in either comes back as U+FFFD, as in {@link encryptText}
   * @returns the v2 container bytes
   * @throws CryptoError on invalid input (`INVALID_DATA`, also for an array
   *   whose memory is gone, as in {@link encryptBytes}), a missing/weak
   *   password (`INVALID_PASSWORD` / `WEAK_PASSWORD`), one that is refused before
   *   it is normalised (`PASSWORD_NOT_WELL_FORMED` /
   *   `PASSWORD_TOO_MANY_COMBINING_MARKS`), invalid metadata types
   *   (`INVALID_CONTAINER_META`), oversized metadata/payload
   *   (`CONTAINER_METADATA_TOO_LARGE` / `CONTAINER_DATA_TOO_LARGE`), or an
   *   engine failure (`CONTAINER_ENCRYPTION_FAILED`). In Node that includes a
   *   payload of more than `2 ** 31 - 2` bytes, the most Node passes to a cipher
   *   in one call.
   */
  public async encryptContainer(
    data: Uint8Array,
    password?: string,
    meta?: ContainerMetadataInput
  ): Promise<Uint8Array> {
    if (!(data instanceof Uint8Array)) {
      throw new CryptoError(
        'Data must be a Uint8Array',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_DATA'
      );
    }

    const finalPassword = this.resolvePassword(password);
    if (!this.validatePassword(finalPassword)) {
      throw new CryptoError(
        'Password does not meet security requirements',
        CryptoErrorType.INVALID_PASSWORD,
        'WEAK_PASSWORD'
      );
    }

    // Read before the size is checked: a getter runs the caller's code, which could
    // make the array larger. No getter of the metadata runs from here to the copy.
    const metaInput = meta ?? {};
    const filename = readOption(metaInput, 'filename');
    const mime = readOption(metaInput, 'mime');

    // No separate AES-GCM size guard is needed here: the container's own
    // MAX_CONTAINER_DATA_SIZE (0xffffffff, 4 GiB — the width of the u32 size
    // field in the metadata block) sits far below the NIST SP 800-38D
    // per-invocation bound (MAX_GCM_PLAINTEXT_BYTES, ~64 GiB), so anything
    // this check accepts is already within the GCM limit.
    if (data.length > MAX_CONTAINER_DATA_SIZE) {
      throw new CryptoError(
        `Container payload is too large (max ${MAX_CONTAINER_DATA_SIZE} bytes)`,
        CryptoErrorType.INVALID_INPUT,
        'CONTAINER_DATA_TOO_LARGE'
      );
    }

    let filenameBytes: Uint8Array | undefined;
    let mimeBytes: Uint8Array | undefined;
    let plaintext: Uint8Array | null = null;
    let kek: Uint8Array | null = null;
    let dek: Uint8Array | null = null;
    let metaPlain: Uint8Array | null = null;
    try {
      // Validate + encode the optional metadata strings up front (before any
      // key derivation), so bad metadata fails fast.
      filenameBytes = this.encodeContainerMetaField(filename, 'filename');
      mimeBytes = this.encodeContainerMetaField(mime, 'mime');

      // `deriveKeyBytes` checks this too, but a refused password needs no copy.
      assertNormalizable(finalPassword, 'Password');
      plaintext = takePlaintext(data);

      const salt = this.engine.randomBytes(CONTAINER_SALT_LENGTH);
      // KEK from the password (Argon2id, instance params).
      kek = await this.deriveKeyBytes(finalPassword, salt);
      // Fresh random DEK — the key that actually encrypts meta + payload.
      dek = this.engine.randomBytes(CONTAINER_DEK_LENGTH);

      // Header (version 0x02, instance Argon2id params) — bound into every AAD.
      const header = packContainerHeader({
        memoryCost: this.argon2Options.memoryCost,
        timeCost: this.argon2Options.timeCost,
        parallelism: this.argon2Options.parallelism,
      });
      // Bind BOTH the configured context string (`this.aad`) and the verbatim
      // 22-byte header into every segment's AAD — matching the v1 path
      // (`aadForV1`) so the `aad` option provides the same cross-application
      // domain separation for containers as it does for v1 ciphertexts. The
      // v1.0.0 `legacyHeaderAad` shim is intentionally NOT consulted here: it
      // exists only to decrypt pre-header v1.0.0 blobs and there is no v1.0.0
      // container, so v2 always binds the full context string + header.
      const aad = concatBytes(this.aad, header);

      // 1) Wrap the DEK under the KEK.
      const kekIv = this.engine.randomBytes(CONTAINER_IV_LENGTH);
      const wrapped = await this.engine.aeadEncrypt(kek, kekIv, dek, aad);

      // 2) Encrypt the metadata block (filename/mime/size + plaintext SHA-256)
      //    under the DEK. Everything here is confidential.
      const sha256 = await this.engine.sha256(plaintext);
      metaPlain = serializeV2Meta({
        size: plaintext.length,
        sha256,
        filename: filenameBytes,
        mime: mimeBytes,
      });
      // The digest bytes are now copied into `metaPlain`; scrub the standalone
      // copy for parity with the kek/dek/metaPlain scrub discipline.
      this.secureClear(sha256);
      const metaIv = this.engine.randomBytes(CONTAINER_IV_LENGTH);
      const encMeta = await this.engine.aeadEncrypt(
        dek,
        metaIv,
        metaPlain,
        aad
      );
      const metaLenField = new Uint8Array(CONTAINER_META_LENGTH_FIELD_BYTES);
      viewOf(metaLenField).setUint32(0, encMeta.ciphertext.length, false);

      // 3) Encrypt the payload under the DEK.
      const dataIv = this.engine.randomBytes(CONTAINER_IV_LENGTH);
      const encData = await this.engine.aeadEncrypt(
        dek,
        dataIv,
        plaintext,
        aad
      );

      const container = concatBytes(
        header,
        salt,
        kekIv,
        wrapped.ciphertext,
        wrapped.tag,
        metaIv,
        metaLenField,
        encMeta.ciphertext,
        encMeta.tag,
        dataIv,
        encData.ciphertext,
        encData.tag
      );

      // Scrub the secret key material and the cleartext metadata block.
      this.secureClear(kek);
      this.secureClear(dek);
      this.secureClear(metaPlain);
      return container;
    } catch (error) {
      if (kek !== null) {
        this.secureClear(kek);
      }
      if (dek !== null) {
        this.secureClear(dek);
      }
      if (metaPlain !== null) {
        this.secureClear(metaPlain);
      }
      if (error instanceof CryptoError) {
        throw error;
      }
      throw new CryptoError(
        `Container encryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.ENCRYPTION_FAILED,
        'CONTAINER_ENCRYPTION_FAILED',
        { cause: error }
      );
    } finally {
      // Our copy only: `data` belongs to the caller.
      if (plaintext !== null) {
        this.secureClear(plaintext);
      }
      // The encoded copies of the caller's metadata strings.
      if (filenameBytes !== undefined) {
        this.secureClear(filenameBytes);
      }
      if (mimeBytes !== undefined) {
        this.secureClear(mimeBytes);
      }
    }
  }

  /**
   * Decrypt a **v2 container** produced by {@link encryptContainer}, returning
   * the recovered plaintext plus its authenticated {@link ContainerMetadata}.
   *
   * The flow mirrors the envelope: parse the header (pure, DoS-bounded — see
   * {@link parseV2Container}) → derive the Argon2id KEK → unwrap the DEK →
   * decrypt the metadata block → decrypt the payload → recompute
   * SHA-256(payload) and compare it (in constant time) to the embedded digest.
   * Every segment is GCM-authenticated against the configured context string
   * (`aad`) bound to the verbatim header, so a wrong password, a mismatched
   * `aad` or a changed bit in an encrypted segment surfaces as a generic
   * `DECRYPTION_FAILED`. A changed header or length field can be refused with a
   * more specific code by the header parse, before any key derivation.
   *
   * The segments share one AAD and carry no label, so GCM does not notice when
   * the metadata and the payload of a container are exchanged. That is refused
   * afterwards: the payload is then parsed as the metadata block
   * (`CONTAINER_METADATA_MALFORMED`), and the recomputed hash and length must
   * match the values in it, as for any container
   * (`CONTAINER_INTEGRITY_FAILED`). Both codes appear only after the password
   * has unlocked the container.
   *
   * Version isolation: a v0, v1 or v3 blob (no "HPCR" magic, or a version byte
   * other than 0x02) is rejected by the pure header parse before any key
   * derivation runs, so `decryptContainer` never accepts a non-container.
   *
   * @param container - the v2 container bytes. Not copied and read again after
   *   the key derivation, as in {@link decryptBytes}
   * @param password - password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @returns `{ data, meta }` — the plaintext bytes and their
   *   `{ filename?, mime?, size }` metadata. Whoever sealed the container chose
   *   `filename` and `mime`; they are returned as they were sealed, so do not use
   *   them in a path as they are (see {@link ContainerMetadata})
   * @throws CryptoError on a non-container / foreign-version input (see
   *   {@link parseV2Container}), a wrong password or changed encrypted data
   *   (`DECRYPTION_FAILED`), a malformed metadata block
   *   (`CONTAINER_METADATA_MALFORMED`), or a failed integrity check
   *   (`CONTAINER_INTEGRITY_FAILED`).
   */
  public async decryptContainer(
    container: Uint8Array,
    password?: string
  ): Promise<DecryptedContainer> {
    if (!(container instanceof Uint8Array)) {
      throw new CryptoError(
        'Encrypted container must be a Uint8Array',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_ENCRYPTED_DATA'
      );
    }

    const finalPassword = this.resolvePassword(password);

    // Pure, DoS-bounded structural parse. Throws a typed CryptoError (and
    // rejects any v0, v1 or v3 blob) BEFORE any Argon2id work — so a malformed
    // or foreign-version input can never trigger a KDF computation.
    const parsed = parseV2Container(container);

    // Refuse a container header demanding more KDF work than this manager
    // accepts, before deriving the KEK. `parseV2Container` returns a bare
    // `{ memoryCost, timeCost, parallelism }` with no `kind` discriminant, so
    // it is adapted to the `KdfHeaderParams` union here rather than widening
    // the shared helper's parameter type — the discriminated union is what keeps
    // its Argon2id-vs-PBKDF2 branch exhaustive under `strict`. There is no
    // `legacyMode` fallback on this path, so no carve-out is needed.
    this.assertDecryptKdfPolicy(
      { kind: 'argon2id', ...parsed.argonParams },
      'CONTAINER_KDF_COST_EXCEEDS_DECRYPT_LIMITS',
      'CONTAINER_KDF_COST_BELOW_DECRYPT_MINIMUM'
    );

    // Must reproduce the exact AAD the producer bound: context string + header
    // (see encryptContainer). A container sealed under a different `aad` value
    // therefore fails the DEK-unwrap GCM tag, giving the configured
    // cross-application domain separation.
    const aad = concatBytes(this.aad, parsed.header);

    let kek: Uint8Array | null = null;
    let dek: Uint8Array | null = null;
    let metaPlain: Uint8Array | null = null;
    let sealedSha: Uint8Array | null = null;
    let dataPlain: Uint8Array | null = null;
    try {
      // Derive the KEK using the header-embedded Argon2id params, then unwrap
      // the DEK. A KDF failure is re-typed to DECRYPTION_FAILED (this is a
      // decrypt op); a wrong password fails at the DEK-unwrap GCM tag.
      try {
        kek = await this.deriveKeyBytes(
          finalPassword,
          parsed.salt,
          parsed.argonParams
        );
      } catch (err) {
        throw this.remapKdfErrorForDecryption(err);
      }
      dek = await this.engine.aeadDecrypt(
        kek,
        parsed.kekIv,
        parsed.wrappedDek,
        parsed.kekTag,
        aad
      );
      // KEK is no longer needed once the DEK is unwrapped.
      this.secureClear(kek);
      kek = null;

      // Decrypt the confidential metadata block, then the payload, under the DEK.
      metaPlain = await this.engine.aeadDecrypt(
        dek,
        parsed.metaIv,
        parsed.encMeta,
        parsed.metaTag,
        aad
      );
      const meta = parseV2Meta(metaPlain);
      sealedSha = meta.sha256;

      dataPlain = await this.engine.aeadDecrypt(
        dek,
        parsed.dataIv,
        parsed.encData,
        parsed.dataTag,
        aad
      );
      this.secureClear(dek);
      dek = null;

      // Integrity: the recomputed plaintext SHA-256 (and the embedded size)
      // must match what the producer sealed in. Constant-time digest compare.
      const actualSha = await this.engine.sha256(dataPlain);
      const integrityOk =
        constantTimeEqualBytes(actualSha, sealedSha) &&
        meta.size === dataPlain.length;
      // Scrub both copies of the digest once the comparison is done (matches
      // the kek/dek/metaPlain scrub discipline).
      this.secureClear(actualSha);
      this.secureClear(sealedSha);
      sealedSha = null;
      if (!integrityOk) {
        throw new CryptoError(
          'Container integrity check failed: the decrypted payload does not match its embedded SHA-256 digest.',
          CryptoErrorType.DECRYPTION_FAILED,
          'CONTAINER_INTEGRITY_FAILED'
        );
      }

      // Scrub the cleartext metadata block (it holds the digest + the
      // filename/mime bytes); the decoded strings were already copied out.
      // `dataPlain` is the return value — do NOT scrub it.
      this.secureClear(metaPlain);
      metaPlain = null;

      const resultMeta: ContainerMetadata = { size: meta.size };
      // `meta` lacks a field the producer did not seal, so a plain read could
      // pick one up from a polluted `Object.prototype` and return it here as if
      // it had been authenticated.
      const filename = readOption(meta, 'filename');
      if (filename !== undefined) {
        resultMeta.filename = filename;
      }
      const mime = readOption(meta, 'mime');
      if (mime !== undefined) {
        resultMeta.mime = mime;
      }
      return { data: dataPlain, meta: resultMeta };
    } catch (error) {
      // On any failure (including a failed integrity check) scrub every buffer
      // we allocated — the decrypted payload must not leak when we reject.
      if (kek !== null) {
        this.secureClear(kek);
      }
      if (dek !== null) {
        this.secureClear(dek);
      }
      if (metaPlain !== null) {
        this.secureClear(metaPlain);
      }
      if (sealedSha !== null) {
        this.secureClear(sealedSha);
      }
      if (dataPlain !== null) {
        this.secureClear(dataPlain);
      }
      if (error instanceof CryptoError) {
        throw error;
      }
      throw new CryptoError(
        `Container decryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.DECRYPTION_FAILED,
        'CONTAINER_DECRYPTION_FAILED',
        { cause: error }
      );
    }
  }
}
