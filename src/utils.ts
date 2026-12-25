import crypto from 'node:crypto';
import { access, constants, stat } from 'node:fs/promises';
import path from 'node:path';
import type { ValidationResult, FileInfo, RetryConfig } from './types.js';
import { CryptoError, CryptoErrorType } from './types.js';
import { isValidBase64url } from './codec.js';
import { isNearlyOptionName } from './core.js';
import { isNeverRetry, isProgressThrow } from './progress-mark.js';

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
 * Does `source` have `key`, as its own property or from any prototype but
 * `Object.prototype`? {@link readOption} cannot tell a value of `undefined` from
 * an option nobody set, and here the difference matters.
 */
function hasOption(source: object, key: string): boolean {
  let holder: object | null = source;
  while (holder !== null && holder !== Object.prototype) {
    if (Object.hasOwn(holder, key)) {
      return true;
    }
    holder = Object.getPrototypeOf(holder) as object | null;
  }
  return false;
}

/**
 * A name that Windows gives to a device in every directory, alone or followed by
 * spaces and an extension. `\u00b9`, `\u00b2` and `\u00b3` are the superscript
 * digits, which Windows accepts in place of 1, 2 and 3.
 */
const WINDOWS_DEVICE_NAME =
  /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00b9\u00b2\u00b3]) *(?:\.|$)/i;

/**
 * Would Windows open something other than a file of exactly this name? True for a
 * device name, and for a name that ends in a dot or a space, which Windows drops.
 */
function isUnsafeWindowsName(name: string): boolean {
  return (
    name.endsWith('.') || name.endsWith(' ') || WINDOWS_DEVICE_NAME.test(name)
  );
}

/**
 * `text` with the letters `A` to `Z` in lower case and everything else unchanged.
 *
 * Windows ignores the case of other letters too, but by a table that depends on
 * the file system and is not that of `toLowerCase`. That one turns the Kelvin sign
 * U+212A into `k`, for example, and so makes two different directories equal.
 */
function foldAsciiCase(text: string): string {
  return text.replace(/[A-Z]+/g, letters => letters.toLowerCase());
}

/** The longest file name NTFS stores, in UTF-16 units (`string.length`). */
const MAX_FILENAME_LENGTH = 255;

/**
 * The longest file name most file systems on Linux store, in bytes of UTF-8. A name
 * never has more UTF-16 units than bytes, so it fits on Windows and macOS as well.
 */
const MAX_FILENAME_BYTES = 255;

/** The start of `text`, at most `limit` bytes of UTF-8, without half a character. */
function cutToBytes(text: string, limit: number): string {
  // `encodeInto` stops before the first character that does not fit.
  const { read } = new TextEncoder().encodeInto(
    text,
    new Uint8Array(Math.max(0, limit))
  );
  return text.slice(0, read);
}

/** The start of `text`, at most `limit` UTF-16 units, without half a character. */
function cutText(text: string, limit: number): string {
  if (text.length <= limit) {
    return text;
  }
  const last = text.charCodeAt(limit - 1);
  const splitsPair = last >= 0xd800 && last <= 0xdbff;
  return text.slice(0, splitsPair ? limit - 1 : limit);
}

/** Without the dots at the end, if there are any. */
function dropFinalDots(text: string): string {
  let end = text.length;
  while (text.charAt(end - 1) === '.') {
    end--;
  }
  return text.slice(0, end);
}

/**
 * Shorten a file name to `limit` units, taking them from the part before the
 * extension, and drop a dot at the end of what is kept. The name must not contain
 * `..`, so there is never more than one dot to drop.
 */
function fitFilename(name: string, limit: number): string {
  const ext = path.extname(name);
  if (name.length <= limit || ext.length >= limit) {
    return dropFinalDots(cutText(name, limit));
  }
  const base = name.slice(0, name.length - ext.length);
  // The cut can leave a dot right before the extension, which would be `..`.
  return dropFinalDots(dropFinalDots(cutText(base, limit - ext.length)) + ext);
}

/**
 * Validate if a file exists and is accessible (read).
 *
 * Calls `fs.promises.access(filePath, fs.constants.R_OK)` under the
 * hood, which returns `{ isValid: true }` when the path resolves to a
 * file the current process can open for reading. The check is purely
 * filesystem-level — it does NOT verify file content, MIME type, or
 * format integrity. It accepts a directory as well: if only a regular file will
 * do, ask `fs.stat` for `isFile()`.
 *
 * **Symlink behaviour:** `fs.access` follows symlinks (it operates on
 * the resolved target, not the link itself — POSIX `access(2)`
 * semantics, mirrored on Windows for `R_OK`). A symlink whose target
 * exists and is readable will be reported `{ isValid: true }`; the
 * caller has no way to distinguish "real file at this path" from
 * "symlink pointing somewhere readable". This function does **not**
 * detect symlink-based attacks — e.g. a `filePath` argument supplied
 * by an untrusted source that turns out to be a symlink to
 * `/etc/shadow` (POSIX) or `C:\Windows\System32\config\SAM` (Windows)
 * will still report valid as long as the calling process has read
 * access to the target. To keep a path inside a directory, resolve it once
 * with `fs.realpath`, check the result, and open that resolved path, as
 * {@link validatePath} describes. `fs.lstat` is no substitute: it looks only at
 * the last part of a path and misses a link in one of the directories before it.
 *
 * @param filePath - Path to the file
 * @returns Promise that resolves to validation result
 */
export async function validateFile(
  filePath: string
): Promise<ValidationResult> {
  if (!filePath || typeof filePath !== 'string') {
    return {
      isValid: false,
      error: 'File path must be a non-empty string',
    };
  }

  try {
    await access(filePath, constants.R_OK);
    return { isValid: true };
  } catch (error) {
    return {
      isValid: false,
      error: `File access error: ${error instanceof Error ? error.message : 'Unknown error'}`,
    };
  }
}

/**
 * Options for {@link validatePath}.
 */
export interface ValidatePathOptions {
  /**
   * If provided, the resolved input path must be contained within this
   * resolved root (i.e. equal to it OR start with it followed by
   * `path.sep`). The check is performed AFTER `path.resolve` on both
   * sides so within-drive cross-traversal (e.g. `C:\\Users\\..\\Windows`
   * starting from an `allowedRoot` of `C:\\Users`) is correctly
   * rejected. Comparison is segment-aware so e.g. an `allowedRoot` of
   * `/etc/sec` does NOT match an input of `/etc/secret`.
   *
   * To ask for no containment, leave the option out. If it is present and not a
   * non-empty string, every path is refused, `undefined` included: a root taken
   * from an environment variable that is not set must not switch the check off.
   * Every path is refused as well if this option is missing and another one has
   * nearly its name (`allowdRoot`, `ALLOWED_ROOT`).
   *
   * On Windows the letters `A` to `Z` match in either case. Any other letter must
   * have the same case in the path and in the root. Otherwise the path is
   * refused, even if Windows would open the same directory.
   *
   * NOTE: This is a syntactic / resolved-string check. It does NOT
   * defend against symlink-based escapes — see the JSDoc on
   * {@link validatePath} for what to do about them.
   */
  allowedRoot?: string;
}

/**
 * Validate if a path is valid for writing.
 *
 * Performs a purely syntactic check on the supplied path string:
 *
 * - rejects empty / non-string input
 * - rejects null bytes (`\0`) and control characters (codepoints
 *   `< 0x20` or `0x7F`) anywhere in the path
 * - rejects characters that are illegal on Windows filesystems
 *   (`<`, `>`, `:`, `"`, `|`, `?`, `*` — with the Windows drive-letter
 *   prefix stripped before checking so e.g. `C:\\path` is allowed)
 * - rejects path-traversal attempts via literal `..` segments after
 *   `path.normalize`, including Windows drive-relative variants such as
 *   `C:..` — the `C:` prefix is stripped from the first segment before the
 *   `..` scan so e.g. `validatePath('C:..\\Windows')` is correctly rejected
 * - on Windows only, rejects a path with a segment that Windows may not treat
 *   as the name it spells: a reserved device name (`CON`, `PRN`, `AUX`, `NUL`,
 *   `CONIN$`, `CONOUT$`, `COM0` to `COM9`, `LPT0` to `LPT9` and the superscript
 *   digits 1 to 3, in any case and with any extension), or a name that ends in a
 *   dot or a space. `.` and `..` are not affected
 * - if `options.allowedRoot` is provided, additionally requires that
 *   `path.resolve(filePath)` is contained within
 *   `path.resolve(options.allowedRoot)`. Containment is decided by a
 *   segment-aware prefix match (resolved input either equals the
 *   resolved root OR starts with it followed by `path.sep`), which
 *   prevents e.g. `/etc/sec` from accidentally matching `/etc/secret`
 *   and catches within-drive cross-traversal that the literal-`..`
 *   check on its own cannot detect (because `path.normalize` collapses
 *   internal `..` cancel-outs to a clean path).
 * - refuses every path if `options` is anything but an object or `undefined` (an
 *   array or a function is refused too), or if its `allowedRoot` is present and is
 *   not a non-empty string. A root that is `undefined`, `null` or `''` counts as
 *   present, because a caller who names a root wants the check.
 *   This also applies to `paths.map(validatePath)`, where `map` passes the index
 *   as `options`: write `paths.map(p => validatePath(p))`.
 * - refuses every path as well if there is no `allowedRoot` but an own key that is
 *   nearly that name: in other case, with `-` or `_`, or with one character inserted, removed
 *   or replaced (`allowdRoot`). Any other unknown key is ignored, and so are two
 *   mistakes in one name or two swapped letters: then no containment is checked.
 *
 * IMPORTANT: This function does NOT touch the filesystem. It cannot
 * detect or prevent traversal via filesystem **symlinks**. If the path can
 * contain one, resolve it once with `fs.realpath`, check the result against the
 * allowed root (resolved in the same way), and open THAT resolved path.
 *
 * Never open the original path after such a check. `link/../file` is read as text
 * here, and also by `fs.realpath` with a callback and `fs.realpathSync`: there it
 * means `file`. Linux and macOS follow the link first, and `..` then leads to the
 * directory above its target. So both checks can say "inside" about a path that
 * opens a file outside. README "Input Validation" has a complete example, also
 * for a file that does not exist yet.
 *
 * It accepts some paths that can surprise:
 *
 * - a name that starts with `-`. A command-line program can take it for an option,
 *   so put `./` or the directory in front of it;
 * - on Windows, a network path such as `\\server\share\file`, whose use contacts
 *   that server, and a device path such as `\\.\pipe\name`. An `allowedRoot` that
 *   is an ordinary directory refuses both.
 *
 * It does not reject invisible or bidirectional Unicode characters either. They
 * do not change which file is opened, only how the path looks. To make a file
 * name out of a string somebody else chose, use {@link sanitizeFilename}.
 *
 * @param filePath - Path to validate
 * @param options - Optional validation options. If omitted or `undefined`,
 *                  or without an `allowedRoot`, no containment is checked.
 * @returns Validation result
 */
export function validatePath(
  filePath: string,
  options?: ValidatePathOptions
): ValidationResult {
  if (!filePath || typeof filePath !== 'string') {
    return {
      isValid: false,
      error: 'File path must be a non-empty string',
    };
  }

  // Reject null bytes — Node.js filesystem APIs reject them already, but
  // failing fast here gives a clearer error and prevents the path from
  // ever reaching system calls. Also reject ASCII control characters
  // (`< 0x20`) and DEL (`0x7F`) which are not meaningful in filenames
  // and have historically been used in path-injection attacks.
  for (let i = 0; i < filePath.length; i++) {
    const code = filePath.charCodeAt(i);
    if (code === 0) {
      return {
        isValid: false,
        error: 'File path contains a null byte',
      };
    }
    if (code < 0x20 || code === 0x7f) {
      return {
        isValid: false,
        error: 'File path contains control characters',
      };
    }
  }

  // Check for invalid characters (excluding backslashes for Windows compatibility)
  // Strip Windows drive letter prefix (e.g., "C:") before checking for ":"
  let pathToCheck = filePath;
  if (process.platform === 'win32' && /^[a-zA-Z]:/.test(filePath)) {
    pathToCheck = filePath.slice(2);
  }
  const invalidChars = /[<>:"|?*]/;
  if (invalidChars.test(pathToCheck)) {
    return {
      isValid: false,
      error: 'File path contains invalid characters',
    };
  }

  // Check for path traversal attempts
  const segments = path.normalize(filePath).split(path.sep);
  // On Windows, `path.normalize` keeps a drive specifier glued to whatever
  // follows it — e.g. `path.normalize('C:..\\foo')` → `'C:..'` not `'..'`.
  // The old strict `/^[a-zA-Z]:$/` test only matched bare 'C:' (absolute
  // paths), so drive-relative traversals like 'C:..' were never stripped
  // before the includes('..') check and slipped through undetected.
  //
  // The fix: if `segments[0]` starts with a drive prefix `/^[a-zA-Z]:/`
  // (matching both 'C:' and 'C:..'), strip those two characters before the
  // scan. When stripping leaves an empty string (the 'C:' pure-drive case),
  // drop the segment entirely — identical to the original behaviour for
  // absolute paths. When stripping leaves '..' or any other text, keep it as
  // the first element so includes('..') catches it. POSIX is unaffected
  // because '/^[a-zA-Z]:/' never matches on POSIX paths.
  let checkSegments = segments;
  if (process.platform === 'win32' && /^[a-zA-Z]:/.test(segments[0] ?? '')) {
    const stripped = (segments[0] ?? '').slice(2);
    checkSegments =
      stripped === '' ? segments.slice(1) : [stripped, ...segments.slice(1)];
  }
  if (checkSegments.includes('..')) {
    return {
      isValid: false,
      error: 'Path traversal is not allowed',
    };
  }

  // Windows opens a device for a segment such as `CON` or `nul.txt`, and can
  // drop dots and spaces at the end of one, so the file may not be the one the path
  // names. Both separators are split here because Windows accepts both.
  if (
    process.platform === 'win32' &&
    pathToCheck
      .split(/[\\/]/)
      .some(
        segment =>
          segment !== '.' && segment !== '..' && isUnsafeWindowsName(segment)
      )
  ) {
    return {
      isValid: false,
      error:
        'File path contains a name that is reserved on Windows or ends with a dot or a space',
    };
  }

  if (options === undefined) {
    return { isValid: true };
  }
  // A caller who passes something here asks for containment. What cannot be read
  // is refused: read as "no containment", every path would be valid.
  if (
    typeof options !== 'object' ||
    options === null ||
    Array.isArray(options)
  ) {
    return {
      isValid: false,
      error: 'options must be an object such as { allowedRoot }',
    };
  }

  // If an allowedRoot was supplied, enforce resolved-prefix containment.
  // This catches within-drive cross-traversal (e.g. `C:\Users\..\Windows`
  // starting from an `allowedRoot` of `C:\Users`) which the literal-`..`
  // check on its own cannot detect because `path.normalize` collapses
  // internal `..` cancel-outs to a clean path.
  const root = readOption(options, 'allowedRoot');
  if (root !== undefined || hasOption(options, 'allowedRoot')) {
    if (typeof root !== 'string' || root.length === 0) {
      return {
        isValid: false,
        error: 'allowedRoot must be a non-empty string',
      };
    }
    // Reject control chars / null bytes in the root for the same
    // fail-fast reasons as in the input path.
    for (let i = 0; i < root.length; i++) {
      const code = root.charCodeAt(i);
      if (code === 0 || code < 0x20 || code === 0x7f) {
        return {
          isValid: false,
          error: 'allowedRoot contains invalid characters',
        };
      }
    }

    const resolvedInput = path.resolve(filePath);
    const resolvedRoot = path.resolve(root);

    // Strip a single trailing path separator from the resolved root so
    // we don't accidentally fail the equality check on something like
    // `path.resolve('/etc/')` when the input resolves to `/etc`. Note
    // that `path.resolve` on Node.js already normalizes most trailing
    // separators away except in the drive-root case (`C:\`, `/`).
    const stripTrailingSep = (p: string): string => {
      if (p.length > 1 && p.endsWith(path.sep)) {
        return p.slice(0, -1);
      }
      return p;
    };
    const normalizedInput = stripTrailingSep(resolvedInput);
    const normalizedRoot = stripTrailingSep(resolvedRoot);

    // Windows ignores case, so `C:\Users` has to match `c:\users`. Only the
    // letters A to Z are treated that way: a root that differs in another letter
    // is refused, because the two may be different directories. On POSIX every
    // letter counts as it is.
    const isWin = process.platform === 'win32';
    const cmpInput = isWin ? foldAsciiCase(normalizedInput) : normalizedInput;
    const cmpRoot = isWin ? foldAsciiCase(normalizedRoot) : normalizedRoot;

    // Segment-aware prefix match: resolved input must either be equal
    // to the resolved root, or start with the resolved root followed
    // by exactly `path.sep`. This prevents e.g. `/etc/sec` from
    // matching `/etc/secret`.
    const isInside =
      cmpInput === cmpRoot ||
      cmpInput.startsWith(cmpRoot + path.sep) ||
      // On Windows, also accept a forward slash as a separator since
      // Node.js treats `C:/Users/foo` and `C:\\Users\\foo` as the same
      // path. `path.resolve` already normalizes to backslash on
      // Windows, but be defensive in case any caller hands us a
      // pre-resolved root that uses forward slashes.
      (isWin && cmpInput.startsWith(cmpRoot + '/'));

    if (!isInside) {
      return {
        isValid: false,
        error: 'Path is outside the allowed root',
      };
    }
    return { isValid: true };
  }

  // No root was named. A name that is nearly right means that the caller did ask
  // for one, and nothing else would say that it is not checked. Any other name is
  // ignored, as in the constructor, and beside a real root a mistake does no harm.
  const misspelled = Object.keys(options).find(key =>
    isNearlyOptionName(key, 'allowedRoot')
  );
  if (misspelled !== undefined) {
    return {
      isValid: false,
      error:
        `Unknown option ${JSON.stringify(misspelled)}. Did you mean ` +
        '"allowedRoot"? Without it no containment would be checked.',
    };
  }

  return { isValid: true };
}

/**
 * Generate a secure random string
 * @param length - Length of the string (default: 32)
 * @returns Random string
 * @throws CryptoError if length is invalid
 */
export function generateRandomString(length: number = 32): string {
  if (!Number.isInteger(length) || length <= 0 || length > 1024) {
    throw new CryptoError(
      'Invalid length for random string generation. Must be between 1 and 1024.',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_RANDOM_STRING_LENGTH'
    );
  }

  const chars =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  const maxValid = 248; // Largest multiple of 62 fitting in a byte (248 = 62 * 4)
  let result = '';

  while (result.length < length) {
    const randomBytes = crypto.randomBytes(length - result.length + 16);
    for (let i = 0; i < randomBytes.length && result.length < length; i++) {
      const randomByte = randomBytes[i];
      if (randomByte !== undefined && randomByte < maxValid) {
        result += chars.charAt(randomByte % chars.length);
      }
    }
  }

  return result;
}

/**
 * Format file size in human readable format.
 *
 * Accepts a non-negative byte count and returns a human-readable string
 * scaled to the appropriate unit (`Bytes` / `KB` / `MB` / `GB` / `TB`).
 * The unit ladder caps at TB — values larger than 1024 TB are reported
 * in TB (e.g. `formatFileSize(1024 ** 5) === '1024 TB'`).
 *
 * `formatFileSize(0)` returns `'0 Bytes'` (zero is a legitimate size). A fraction
 * of a byte, for example an average, is in `Bytes` too:
 * `formatFileSize(0.5) === '0.5 Bytes'`. The amount is rounded to two decimals.
 *
 * Upper bound: any input strictly greater than `Number.MAX_SAFE_INTEGER`
 * (`2 ** 53 - 1`, ≈ 9 PB) throws `FILE_SIZE_TOO_LARGE`. JavaScript
 * numbers above this threshold cannot represent integer byte counts
 * exactly, so the resulting human-readable string would be a
 * mathematical artefact rather than a meaningful display (e.g.
 * `formatFileSize(Number.MAX_VALUE)` would silently return a huge
 * coefficient stuck at the `TB` unit). Failing fast is the correct
 * behaviour for callers passing such values — almost certainly a bug
 * upstream.
 *
 * @param bytes - Size in bytes (must be a finite non-negative number
 *         that is `<= Number.MAX_SAFE_INTEGER`)
 * @returns Formatted size string
 * @throws CryptoError (`INVALID_INPUT` / `NEGATIVE_FILE_SIZE`) if `bytes`
 *         is negative. Negative byte counts are a programming error
 *         rather than "0 bytes" — failing fast surfaces the underlying
 *         bug instead of masking it with a happy answer.
 * @throws CryptoError (`INVALID_INPUT` / `INVALID_FILE_SIZE`) if `bytes`
 *         is not a finite number (NaN, ±Infinity, or non-number).
 * @throws CryptoError (`INVALID_INPUT` / `FILE_SIZE_TOO_LARGE`) if
 *         `bytes` exceeds `Number.MAX_SAFE_INTEGER`.
 */
export function formatFileSize(bytes: number): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes)) {
    throw new CryptoError(
      'File size must be a finite number',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_FILE_SIZE'
    );
  }

  if (bytes < 0) {
    throw new CryptoError(
      'File size cannot be negative',
      CryptoErrorType.INVALID_INPUT,
      'NEGATIVE_FILE_SIZE'
    );
  }

  // Upper-bound guard. JS numbers can represent values up to
  // ~1.79e308, but only integers up to Number.MAX_SAFE_INTEGER
  // (2 ** 53 - 1, ~9 PB) are exact byte counts. Above the safe
  // integer boundary, the unit-ladder math produces a meaningless
  // coefficient stuck at TB. Reject rather than silently emit
  // garbage.
  if (bytes > Number.MAX_SAFE_INTEGER) {
    throw new CryptoError(
      'File size exceeds Number.MAX_SAFE_INTEGER',
      CryptoErrorType.INVALID_INPUT,
      'FILE_SIZE_TOO_LARGE'
    );
  }

  if (bytes === 0) {
    return '0 Bytes';
  }

  const k = 1024;
  const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'];
  // Below one byte the logarithm is negative, and there is no smaller unit.
  const i = Math.max(
    0,
    Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1)
  );

  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

/**
 * Get file extension
 * @param filePath - File path
 * @returns File extension (lowercase)
 * @throws CryptoError (`INVALID_INPUT` / `INVALID_INPUT`) if `filePath` is not a string
 */
export function getFileExtension(filePath: string): string {
  if (typeof filePath !== 'string') {
    throw new CryptoError(
      'File path must be a string',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_INPUT'
    );
  }
  return path.extname(filePath).toLowerCase();
}

/**
 * Check if file is a text file based on extension
 * @param filePath - File path
 * @returns True if text file
 * @throws CryptoError (`INVALID_INPUT` / `INVALID_INPUT`) if `filePath` is not a string
 */
export function isTextFile(filePath: string): boolean {
  if (typeof filePath !== 'string') {
    throw new CryptoError(
      'File path must be a string',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_INPUT'
    );
  }
  const textExtensions = [
    '.txt',
    '.md',
    '.json',
    '.js',
    '.ts',
    '.py',
    '.java',
    '.c',
    '.cpp',
    '.h',
    '.html',
    '.css',
    '.xml',
    '.csv',
    '.log',
    '.yaml',
    '.yml',
    '.toml',
    '.ini',
    '.conf',
    '.cfg',
  ];
  return textExtensions.includes(getFileExtension(filePath));
}

/**
 * Turn a string that somebody else chose into a single, safe file name.
 *
 * Use it on a name before it becomes part of a path, above all on the `filename`
 * and `mime` that `decryptContainer` returns: whoever sealed the container chose
 * them, and they are returned as they were sealed. In this order, it:
 *
 * 1. replaces the characters `<>:"/\|?*` and each run of white space with `_`,
 *    then every other control character (`\p{Cc}`) and format character
 *    (`\p{Cf}`: zero-width, bidirectional and similar). They are replaced and not
 *    removed, because removing one could join two dots into `..`;
 * 2. replaces `..` with `__`;
 * 3. shortens the name to 255 UTF-16 units (`string.length`) by cutting the part
 *    before the extension, never between the two halves of a surrogate pair;
 * 4. drops a dot at the end, as Windows would;
 * 5. puts `_` before a name that is reserved on Windows, such as `CON` or
 *    `nul.txt`, on every platform, because the file may be moved to one;
 * 6. returns `'file'` if nothing is left, and for an argument that is not a string.
 *
 * The result can still start with a dot (`.htaccess`), be the name of a file that
 * exists, or equal the result for another input. So write it to a directory that
 * holds nothing else, and refuse to overwrite (`flag: 'wx'`). Many file systems on
 * Linux limit a name to 255 bytes, which a long name outside ASCII can exceed.
 *
 * @param filename - Original filename
 * @returns Sanitized filename
 */
export function sanitizeFilename(filename: string): string {
  if (!filename || typeof filename !== 'string') {
    return 'file';
  }

  // White space comes before the control characters so that a run of tabs or line
  // breaks still becomes a single `_`.
  let cleaned = filename
    .replace(/[<>:"/\\|?*]/g, '_')
    .replace(/\s+/g, '_')
    .replace(/[\p{Cc}\p{Cf}]/gu, '_');

  // Neutralize any `..` sequences that survived the previous
  // replacements. This prevents a sanitized name from being naively
  // joined into a parent-directory traversal (e.g. `..` → `__`).
  // Loop until convergence so that overlapping sequences like `....`
  // are fully scrubbed (`....` → `__..` → `____`).
  let prev = '';
  while (prev !== cleaned) {
    prev = cleaned;
    cleaned = cleaned.replace(/\.\./g, '__');
  }

  // The device check comes last: cutting `conX.<long extension>` can expose `con`.
  // The prefix needs one unit, so a name that gets it is cut one unit shorter.
  let result = fitFilename(cleaned, MAX_FILENAME_LENGTH);
  if (isUnsafeWindowsName(result)) {
    result = `_${fitFilename(cleaned, MAX_FILENAME_LENGTH - 1)}`;
  }

  return result === '' ? 'file' : result;
}

/**
 * Create a backup filename.
 *
 * Produces a path of the form
 * `${dir}/${name}_${timestamp}_${rand}${suffix}${ext}` where:
 *
 * - `timestamp` is the current UTC time encoded with `toISOString()` and
 *   colons / fractional-second dot replaced with `-`, truncated to
 *   second precision (e.g. `2026-05-04T12-00-00`). This keeps backup
 *   filenames sortable by lexicographic comparison.
 * - `rand` is a 6-character lowercase hex string sourced from
 *   `crypto.randomBytes(3)`. The random suffix prevents intra-second
 *   collisions when two backups are taken within the same second
 *   (`Date.toISOString()` only gives ms precision and we further
 *   truncate to s precision, so two same-second invocations would
 *   otherwise produce identical paths).
 *
 * The original file extension stays at the end of the result, unless it is
 * extremely long (see below), so the backup remains recognisable to
 * extension-based tooling.
 *
 * The constructed basename is also passed through {@link sanitizeFilename}
 * before being re-joined with the directory. It has at most 255 bytes in
 * UTF-8, because most file systems on Linux count bytes: a name of 80 Chinese
 * characters already has 240. For very long input names
 * (e.g. `'a'.repeat(300) + '.txt'`) the `name` portion is shortened
 * FIRST, between two characters, so the meaningful tail of the basename —
 * `_${timestamp}_${rand}${suffix}${ext}` — is retained; without that,
 * `sanitizeFilename` would cut the timestamp + random discriminator and
 * break the uniqueness/sortability guarantees. If the suffix and the
 * extension do not fit together, the one with more bytes is cut (and the
 * other as well if it is too long by itself), never the timestamp or the
 * random part.
 *
 * The directory is not sanitised, so it keeps its separators and every other
 * character that `sanitizeFilename` would replace. It is not kept verbatim
 * either: `path.join` puts the result together and normalises it, so
 * `a/../b/f.txt` gives a path in `b`. If `link` is a symbolic link, the file
 * `link/../f.txt` can lie in another directory than the backup path then names.
 * Resolve such a path first, with `realpath` from `node:fs/promises` or with
 * `fs.realpathSync.native`: `fs.realpathSync`, and `fs.realpath` with a callback,
 * read `link/..` as text too.
 *
 * @param originalPath - Original file path
 * @param suffix - Suffix to add (default: '.backup')
 * @returns Backup file path with timestamp and random discriminator
 */
export function createBackupPath(
  originalPath: string,
  suffix: string = '.backup'
): string {
  const dir = path.dirname(originalPath);
  const ext = path.extname(originalPath);
  const name = path.basename(originalPath, ext);
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, -5);
  // 6-character lowercase hex, sourced from 3 random bytes. Plenty of
  // entropy (16M values) to avoid intra-second collisions in any
  // realistic backup-creation rate.
  const rand = crypto.randomBytes(3).toString('hex');

  // Shorten here, so that `sanitizeFilename` never has to: it cuts the part
  // before the extension, which ends in the timestamp and the random part. All
  // lengths are bytes. What the sanitizer replaces does not get longer, except by
  // the `_` before a reserved name such as `CON.a`: one byte stays free for that.
  const limit = MAX_FILENAME_BYTES - 1;
  const stamp = `_${timestamp}_${rand}`;
  // If the suffix and the extension do not both fit, the longer one is cut. A dot
  // at the end of the suffix would form `..` with the extension.
  const room = limit - Buffer.byteLength(stamp);
  const suffixBytes = Buffer.byteLength(suffix);
  const extBytes = Buffer.byteLength(ext);
  const ending =
    suffixBytes >= extBytes
      ? dropFinalDots(cutToBytes(suffix, room - extBytes)) + ext
      : dropFinalDots(suffix) + cutToBytes(ext, room - suffixBytes);
  const tail = `${stamp}${ending}`;
  const shortenedName = cutToBytes(name, limit - Buffer.byteLength(tail));

  // The outer cut only matters when suffix and ext are each too long. We sanitise the
  // basename ONLY — the directory keeps its original separators
  // (sanitizeFilename would replace `/` and `\` with `_`).
  const rawBasename = cutToBytes(`${shortenedName}${tail}`, limit);
  const sanitisedBasename = sanitizeFilename(rawBasename);

  return path.join(dir, sanitisedBasename);
}

/**
 * Validate base64 string
 * @param str - String to validate
 * @returns True if valid base64
 */
export function isValidBase64(str: string): boolean {
  if (!str || typeof str !== 'string') {
    return false;
  }

  try {
    // Check if it's valid base64
    const decoded = Buffer.from(str, 'base64');
    const reEncoded = decoded.toString('base64');
    // `str` may be an encoded key, and `Buffer.from` puts a short one into memory
    // that Node shares between small Buffers.
    decoded.fill(0);
    return str === reEncoded;
  } catch {
    return false;
  }
}

/**
 * Validate base64url string (URL-safe base64 without padding)
 * @param str - String to validate
 * @returns True if valid base64url
 */
export function isValidBase64Url(str: string): boolean {
  // Delegates to the pure, isomorphic codec so the base64url round-trip
  // validation has a single source of truth (see `./codec.ts`). Behaviour is
  // unchanged: a canonical base64url string returns true, everything else
  // returns false, and it never throws.
  return isValidBase64url(str);
}

/** Write the UTF-16 code units of `value`, low byte first, into `target`. */
function writeCodeUnits(value: string, target: Uint8Array): void {
  for (let i = 0; i < value.length; i++) {
    const unit = value.charCodeAt(i);
    target[2 * i] = unit & 0xff;
    target[2 * i + 1] = unit >>> 8;
  }
}

/**
 * Secure string comparison (constant time)
 *
 * Compares the strings as they are, one UTF-16 code unit after the other: no
 * Unicode normalisation, and two different lone surrogates are different. How
 * long the call takes depends on the lengths, not on where the strings differ.
 *
 * @param a - First string
 * @param b - Second string
 * @returns True if strings are equal
 */
export function secureStringCompare(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }

  // Arrays of its own, not `Buffer.from`: that writes a short string into memory
  // which later buffers share, and nothing clears it there.
  const unitsA = new Uint8Array(2 * a.length);
  const unitsB = new Uint8Array(2 * b.length);
  try {
    writeCodeUnits(a, unitsA);
    writeCodeUnits(b, unitsB);

    if (unitsA.length !== unitsB.length) {
      // `timingSafeEqual` needs equal lengths. Comparing `a` with zeros instead
      // keeps the work the same for every string of one length, but the lengths
      // themselves still show in the time.
      crypto.timingSafeEqual(unitsA, new Uint8Array(unitsA.length));
      return false;
    }

    return crypto.timingSafeEqual(unitsA, unitsB);
  } finally {
    unitsA.fill(0);
    unitsB.fill(0);
  }
}

/**
 * Generate a progress bar
 * @param current - Current value
 * @param total - Total value
 * @param width - Bar width (default: 30, also used for a value that is not a
 *   positive integer). It has no upper limit, so do not take it from untrusted input
 * @returns Progress bar string. `current` is clamped to 0..`total`
 * @throws RangeError if `width` is too large for a string
 */
export function createProgressBar(
  current: number,
  total: number,
  width: number = 30
): string {
  if (total <= 0) {
    return '[░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░] 0%';
  }

  // Clamp to [0, 1]; treat non-finite current or total as 0 progress, so that
  // neither can cause a RangeError or put "NaN%" into the output.
  const percentage =
    Number.isFinite(current) && Number.isFinite(total)
      ? Math.min(Math.max(current / total, 0), 1)
      : 0;

  // Reject non-integer or non-positive widths (e.g. -3, 15.5, NaN) and fall
  // back to the documented default so repeat() is never called with a bad count.
  const w = Number.isInteger(width) && width > 0 ? width : 30;

  const filled = Math.round(w * percentage);
  const empty = w - filled;

  const filledBar = '█'.repeat(filled);
  const emptyBar = '░'.repeat(empty);

  return `[${filledBar}${emptyBar}] ${Math.round(percentage * 100)}%`;
}

/**
 * Sleep for a specified number of milliseconds
 *
 * A timer holds at most `2 ** 31 - 1` ms, about 25 days. For a longer time there is
 * no wait at all: the promise resolves after 1 ms, and Node prints a
 * `TimeoutOverflowWarning`. Sleep in several steps instead. A negative number and
 * `NaN` also resolve after 1 ms.
 *
 * @param ms - Milliseconds to sleep, from 0 to `2 ** 31 - 1`
 * @returns Promise that resolves after the specified time
 */
export function sleep(ms: number): Promise<void> {
  return new Promise(resolve => globalThis.setTimeout(resolve, ms));
}

/** The most retries {@link retryWithBackoff} accepts. */
const MAX_RETRIES = 30;

/**
 * The longest delay a timer can hold, about 25 days. Node and browsers run a
 * longer one almost at once instead.
 */
const MAX_TIMER_DELAY_MS = 2 ** 31 - 1;

/**
 * System errors that can go away without anyone changing the call: a file or
 * device in use, no free file descriptor, an interrupted call, a timeout.
 */
const TRANSIENT_ERROR_CODES: ReadonlySet<unknown> = new Set([
  'EAGAIN',
  'EBUSY',
  'EMFILE',
  'ENFILE',
  'EINTR',
  'ETIMEDOUT',
]);

/**
 * Codes of the file methods that say a second call would do harm: the output may
 * be half written, or it is complete and only the temp file is left.
 */
const NEVER_RETRY_CODES: ReadonlySet<unknown> = new Set([
  'OUTPUT_COPY_INCOMPLETE',
  'TEMP_FILE_NOT_REMOVED',
]);

/**
 * A property of something that was thrown, read like an option, so a polluted
 * `Object.prototype` supplies nothing. `undefined` if there is none, or if it
 * cannot be read: JavaScript throws any value, also `null`, or an object with a
 * getter that throws. What goes wrong here must not replace the failure itself.
 */
function propertyOf(thrown: unknown, key: string): unknown {
  try {
    return readOption(thrown as Record<string, unknown>, key);
  } catch {
    return undefined;
  }
}

/**
 * Is this a `CryptoError`, of this copy of the package or of any other?
 *
 * Two versions in one dependency tree, or two bundles, have a class each, and an
 * error that crossed a thread, a realm or JSON has none, so `instanceof` alone
 * would take their errors for unrelated ones. The class of every copy sets the name
 * `CryptoError` and a code that is a string; that is enough. An error posted from a
 * worker loses both and cannot be recognised, see "Decrypting PBKDF2-format
 * ciphertext without blocking" in README.
 */
function isCryptoError(thrown: unknown): boolean {
  try {
    if (thrown instanceof CryptoError) {
      return true;
    }
  } catch {
    // An object that cannot be inspected, such as a revoked `Proxy`.
    return false;
  }
  return (
    propertyOf(thrown, 'name') === 'CryptoError' &&
    typeof propertyOf(thrown, 'code') === 'string'
  );
}

/**
 * Default retry policy used by {@link retryWithBackoff} when the
 * caller does not supply an explicit `shouldRetry` predicate.
 *
 * A `CryptoError` ({@link isCryptoError}) is retried only on evidence that the same
 * call can succeed later: its `cause` is one of the {@link TRANSIENT_ERROR_CODES},
 * or no Argon2id provider could be loaded (the loader tries again on the next call,
 * which costs little: at most about an eighth of a second of waiting). Every other
 * `CryptoError`, whatever its type, is taken to have a fixed reason. Repeating it
 * repeats the cost, and a wrong password costs a full key derivation each time,
 * which an attacker who controls the input could use.
 *
 * Anything else says nothing about its reason, usually comes from the caller's own
 * code, and is retried. There are two exceptions. One is a value with one of the
 * {@link NEVER_RETRY_CODES}: the errors of this copy with these codes are marked as
 * well (see `progress-mark.ts`), but its marks do not know those of another copy.
 * The other is what a progress callback threw, and {@link retryWithBackoff} decides
 * that by the mark.
 *
 * Only the direct cause counts.
 *
 * @param thrown - What the most recent attempt threw, as it was thrown
 * @returns `true` if it should trigger another retry attempt,
 *          `false` if `retryWithBackoff` should give up immediately.
 */
function defaultShouldRetry(thrown: unknown): boolean {
  const code = propertyOf(thrown, 'code');
  if (NEVER_RETRY_CODES.has(code)) {
    return false;
  }
  if (!isCryptoError(thrown) || code === 'ARGON2_NOT_AVAILABLE') {
    return true;
  }
  return TRANSIENT_ERROR_CODES.has(
    propertyOf(propertyOf(thrown, 'cause'), 'code')
  );
}

/** The error for a setting {@link retryWithBackoff} cannot work with. */
function invalidRetryConfig(message: string): CryptoError {
  return new CryptoError(
    message,
    CryptoErrorType.INVALID_INPUT,
    'INVALID_RETRY_CONFIG'
  );
}

/**
 * Read every retry setting once and check it. The parameter types describe a
 * correct caller; untyped code can pass anything.
 */
function resolveRetryConfig(config: RetryConfig): Required<RetryConfig> {
  if (typeof config !== 'object' || config === null) {
    throw invalidRetryConfig('Retry config must be an object');
  }
  const maxRetries = readOption(config, 'maxRetries');
  if (
    maxRetries === undefined ||
    !Number.isInteger(maxRetries) ||
    maxRetries < 0 ||
    maxRetries > MAX_RETRIES
  ) {
    throw invalidRetryConfig(
      `maxRetries must be an integer from 0 to ${MAX_RETRIES}`
    );
  }
  const baseDelay = readOption(config, 'baseDelay');
  if (baseDelay === undefined || !Number.isFinite(baseDelay) || baseDelay < 0) {
    throw invalidRetryConfig(
      'baseDelay must be a finite number of milliseconds, 0 or more'
    );
  }
  const custom = readOption(config, 'shouldRetry');
  const shouldRetry = custom === undefined ? defaultShouldRetry : custom;
  if (typeof shouldRetry !== 'function') {
    throw invalidRetryConfig('shouldRetry must be a function');
  }
  return { maxRetries, baseDelay, shouldRetry };
}

/** What `fn` threw, as an `Error`: JavaScript allows any value. */
function toError(thrown: unknown): Error {
  let message = 'A value that could not be read was thrown';
  try {
    if (thrown instanceof Error) {
      return thrown;
    }
    message = String(thrown);
  } catch {
    // Keep the general message; the value itself is in `cause`.
  }
  return new Error(message, { cause: thrown });
}

/**
 * Retry a function with exponential backoff.
 *
 * Calls `fn()` up to `config.maxRetries + 1` times. Between attempts,
 * waits `config.baseDelay * 2 ** attemptIndex` milliseconds (so the
 * delay grows exponentially with each subsequent failure), but never more
 * than `2 ** 31 - 1`, the longest delay a timer can hold. If every
 * attempt fails, the last captured error is re-thrown. A thrown value that is
 * not an `Error` counts as one: it becomes the `cause` of a new `Error` (by
 * default not after a cancel, see below).
 *
 * Every setting is read and checked once, before the first call; changing
 * `config` while the retries run has no effect.
 *
 * **What is retried by default.** Every error that is not a `CryptoError`; of
 * the `CryptoError`s, only those with a `cause` whose `code` is `EAGAIN`,
 * `EBUSY`, `EMFILE`, `ENFILE`, `EINTR` or `ETIMEDOUT`, and
 * `ARGON2_NOT_AVAILABLE`. Every other one, such as a wrong password, damaged
 * data, a refused setting or a full disk, is re-thrown at once.
 *
 * A value counts as a `CryptoError` also if it only looks like one: its `name` is
 * `CryptoError` and its `code` is a string. That covers the errors of another copy
 * of this package. It does not cover an error that a worker thread sent with
 * `postMessage`, which arrives without both: rebuild it as README shows.
 *
 * Never repeated by default, whatever the `cause`: `OUTPUT_COPY_INCOMPLETE` and
 * `TEMP_FILE_NOT_REMOVED`, because the output may already have been written to.
 *
 * **A cancelled call is not repeated.** If the progress callback of a file method
 * cancelled it, the loop ends, and what the file method failed with is re-thrown
 * as it is (see `ProgressCallback`), also if it is not an `Error`. Repeating the
 * call would override the cancel and, if that came after a file had been encrypted
 * in place, encrypt it once more. The value is recognised by identity, and only by
 * the copy of this package whose file method was cancelled. So the call is repeated
 * if `fn` puts it into an error of its own, if it uses the file method of another
 * copy, or if it waits itself for the promise of an async callback and that rejects
 * with a primitive.
 *
 * To decide yourself, pass `config.shouldRetry`, which replaces all of this. It
 * may return a promise, and an error of its own ends the loop. `() => true`
 * retries everything, cancelled calls included, and then a wrong password costs
 * one key derivation per attempt.
 *
 * @param fn - Function to retry. Must return a promise.
 * @param config - Retry configuration. Defaults to
 *                 `{ maxRetries: 3, baseDelay: 1000 }`. `maxRetries` is an
 *                 integer from 0 to 30, `baseDelay` a finite number, 0 or more.
 * @returns Promise that resolves to the function's resolved value
 * @throws `CryptoError(INVALID_INPUT, 'INVALID_RETRY_CONFIG')`, without calling
 *         `fn`, if a setting is missing or invalid.
 * @throws The last captured error if all retries fail or if the error is not
 *         one to retry, or what `config.shouldRetry` threw or rejected with.
 */
export async function retryWithBackoff<T>(
  fn: () => Promise<T>,
  config: RetryConfig = { maxRetries: 3, baseDelay: 1000 }
): Promise<T> {
  const { maxRetries, baseDelay, shouldRetry } = resolveRetryConfig(config);

  for (let attempt = 0; ; attempt++) {
    try {
      return await fn();
    } catch (thrown) {
      // The default policy judges the value as it was thrown: `toError` may put it
      // into a new error, which has neither its mark nor its name and code.
      const byDefault = shouldRetry === defaultShouldRetry;
      if (byDefault && (isProgressThrow(thrown) || isNeverRetry(thrown))) {
        throw thrown;
      }
      const error = toError(thrown);
      if (
        attempt === maxRetries ||
        !(byDefault
          ? defaultShouldRetry(thrown)
          : await shouldRetry(error, attempt))
      ) {
        throw error;
      }
      await sleep(Math.min(baseDelay * 2 ** attempt, MAX_TIMER_DELAY_MS));
    }
  }
}

/**
 * Get file information
 * @param filePath - Path to the file
 * @returns Promise that resolves to file information
 * @throws CryptoError if file access fails
 */
export async function getFileInfo(filePath: string): Promise<FileInfo> {
  try {
    const stats = await stat(filePath);
    const extension = getFileExtension(filePath);

    return {
      path: filePath,
      size: stats.size,
      extension,
      isTextFile: isTextFile(filePath),
    };
  } catch (error) {
    throw new CryptoError(
      `Failed to get file info: ${error instanceof Error ? error.message : 'Unknown error'}`,
      CryptoErrorType.FILE_ERROR,
      'FILE_INFO_FAILED',
      { cause: error }
    );
  }
}

/**
 * The highest score of a password that {@link repeatedBlockLength} or
 * {@link isCommonPassword} recognises.
 */
const MAX_WEAK_SCORE = 2;

/** The longest block {@link repeatedBlockLength} looks for, in UTF-16 units. */
const MAX_REPEATED_BLOCK = 10;

/**
 * Some of the first passwords anyone tries, in lower case and without what people
 * put behind them. Each one ends in a letter; {@link isCommonPassword} needs that.
 */
const COMMON_PASSWORDS: readonly string[] = [
  'password',
  'passw0rd',
  'qwerty',
  'qwertyuiop',
  'letmein',
  'welcome',
  'admin',
  'administrator',
  'iloveyou',
  'monkey',
  'dragon',
  'sunshine',
  'princess',
  'football',
  'baseball',
  'master',
  'shadow',
  'superman',
  'batman',
  'trustno',
  'login',
  'secret',
  'changeme',
  'starwars',
  'abc',
];

/**
 * The length of the shortest block that gives the whole password when it is
 * repeated: at least two complete copies, and possibly the start of one more. 0 if
 * there is none of up to {@link MAX_REPEATED_BLOCK} units.
 *
 * A string repeats every `length` units if it starts with what is left of it after
 * the first `length`. One comparison for each length, so the time grows in
 * proportion to the password, which may come from a request.
 */
function repeatedBlockLength(password: string): number {
  for (
    let length = 1;
    length <= MAX_REPEATED_BLOCK && 2 * length <= password.length;
    length++
  ) {
    if (password.startsWith(password.slice(length))) {
      return length;
    }
  }
  return 0;
}

/**
 * Is this one of the {@link COMMON_PASSWORDS}, in any case and with any digits,
 * signs and spaces behind its last letter?
 *
 * The rest is searched for a letter only behind a word that fits, which is at most
 * twice (`qwerty` and `qwertyuiop`, for example), so the time grows in proportion
 * to the password. An expression such as `/\P{L}+$/u` would start again at every
 * character.
 */
function isCommonPassword(password: string): boolean {
  return COMMON_PASSWORDS.some(
    common =>
      password.slice(0, common.length).toLowerCase() === common &&
      !/\p{L}/u.test(password.slice(common.length))
  );
}

/**
 * Validate password strength with detailed feedback.
 *
 * `isValid` is computed from the same two acceptance rules as
 * `isValidPassword` in `core.ts`: a password is accepted if EITHER:
 *
 *  1. **Passphrase rule:** length >= 20, regardless of character composition.
 *  2. **Composition rule:** length >= 8 AND contains at least one uppercase
 *     letter, one lowercase letter, one digit, and one non-alphanumeric
 *     character (`[^A-Za-z0-9]`).
 *
 * **Neither rule says that a password is hard to guess.** Twenty times `a` and
 * `Password1!` meet a rule each. NIST SP 800-63B, which asks for length instead of
 * composition rules, also requires a comparison with a list of commonly used,
 * expected and compromised passwords. This library does not do that for you: check
 * a password that a person chose against such a list yourself.
 *
 * `score` (0-5) and `feedback` are **advisory**: they show weaknesses that
 * `isValid` ignores on purpose, so a password can have `isValid: true` and still a
 * `feedback` entry (e.g. "Avoid repeated characters") or a score below 5. Decide
 * with `isValid`, and use `score` and `feedback` for guidance only.
 *
 * The score is at most 2, with an entry in `feedback`, for a password of any length
 * that is
 *
 *  - one block of 1 to 10 UTF-16 units, repeated: at least two complete copies, and
 *    possibly the start of one more (`abcabcabc`), or
 *  - one of 25 very common passwords, in any case and with any digits, signs and
 *    spaces behind its last letter (`Password2025!`).
 *
 * Nothing else caps the score: not a sequence such as `abcdefgh`, not a common
 * password with something in front of it, and none beyond those 25. A score of 5
 * therefore does not mean that the password is strong.
 *
 * The "special character" check accepts any character outside the
 * alphanumeric class (`[^A-Za-z0-9]`), broader than the previous narrow
 * allow-list (`[!@#$%^&*(),.?":{}|<>]`) so that e.g. `_`, `-`, `+`, `[`,
 * `]`, and non-ASCII punctuation all count.
 *
 * @param password - Password to validate
 * @returns Object with `isValid` (mirrors `isValidPassword` exactly),
 *          `score` (advisory, 0-5), and `feedback` (advisory strings)
 */
export function validatePasswordStrength(password: string): {
  isValid: boolean;
  score: number;
  feedback: string[];
} {
  const feedback: string[] = [];
  let score = 0;

  if (!password || typeof password !== 'string') {
    return {
      isValid: false,
      score: 0,
      feedback: ['Password must be a non-empty string'],
    };
  }

  const blockLength = repeatedBlockLength(password);
  const patterns: string[] = [];
  if (blockLength === 1) {
    patterns.push('Avoid using the same character repeatedly');
  } else if (blockLength > 1) {
    patterns.push('Avoid repeating the same group of characters');
  }
  if (isCommonPassword(password)) {
    patterns.push('Avoid common passwords');
  }
  const maxScore = patterns.length === 0 ? 5 : MAX_WEAK_SCORE;

  // The passphrase rule of `isValidPassword`: accepted whatever it is made of, so
  // there is no advice about character categories, only about the two patterns.
  if (password.length >= 20) {
    return {
      isValid: true,
      score: maxScore,
      feedback: patterns,
    };
  }

  // Pre-compute category booleans — used both for isValid (below) and for
  // the advisory score/feedback checks, so each regex runs exactly once.
  const hasUpperCase = /[A-Z]/.test(password);
  const hasLowerCase = /[a-z]/.test(password);
  const hasNumbers = /\d/.test(password);
  // Any non-alphanumeric character counts as "special" — broader than the
  // previous narrow allow-list and consistent with `isValidPassword`.
  const hasSpecialChar = /[^A-Za-z0-9]/.test(password);

  // Binary validity: mirrors the composition rule of `isValidPassword` exactly.
  // Repeat-character penalties below may add to `feedback` and reduce `score`
  // without affecting this verdict — they are advisory strength signals only.
  const isValid =
    password.length >= 8 &&
    hasUpperCase &&
    hasLowerCase &&
    hasNumbers &&
    hasSpecialChar;

  // Length check (advisory)
  if (password.length < 8) {
    feedback.push('Password must be at least 8 characters long');
  } else if (password.length >= 12) {
    score += 2;
  } else {
    score += 1;
  }

  // Character variety checks (advisory score and feedback)
  if (hasUpperCase) {
    score += 1;
  } else {
    feedback.push('Password must contain at least one uppercase letter');
  }

  if (hasLowerCase) {
    score += 1;
  } else {
    feedback.push('Password must contain at least one lowercase letter');
  }

  if (hasNumbers) {
    score += 1;
  } else {
    feedback.push('Password must contain at least one number');
  }

  if (hasSpecialChar) {
    score += 1;
  } else {
    feedback.push('Password must contain at least one special character');
  }

  // Additional strength checks (advisory)
  if (password.length >= 16) {
    score += 1;
  }

  if (/(.)\1{2,}/.test(password)) {
    score -= 1;
    feedback.push('Avoid repeated characters');
  }

  if (blockLength === 1) {
    score -= 2;
  }
  feedback.push(...patterns);

  return {
    isValid,
    score: Math.max(0, Math.min(maxScore, score)),
    feedback,
  };
}

/**
 * Generate a secure random UUID v4
 * @returns UUID string
 */
export function generateUUID(): string {
  return crypto.randomUUID();
}

/**
 * Hash a string using SHA-256
 * @param input - String to hash, encoded as UTF-8. A lone surrogate has no UTF-8
 *   form and is hashed as U+FFFD
 * @returns SHA-256 hash as hex string
 * @throws CryptoError (`INVALID_INPUT` / `INVALID_INPUT`) if `input` is not a string
 */
export function sha256(input: string): string {
  if (typeof input !== 'string') {
    throw new CryptoError(
      'sha256 input must be a string',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_INPUT'
    );
  }
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

/**
 * Generate a secure random hex string
 * @param length - Length of hex string (default: 32)
 * @returns Hex string
 * @throws CryptoError if length is invalid
 */
export function generateRandomHex(length: number = 32): string {
  if (!Number.isInteger(length) || length <= 0 || length > 1024) {
    throw new CryptoError(
      'Invalid length for random hex generation. Must be between 1 and 1024.',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_RANDOM_HEX_LENGTH'
    );
  }

  return crypto
    .randomBytes(Math.ceil(length / 2))
    .toString('hex')
    .slice(0, length);
}
