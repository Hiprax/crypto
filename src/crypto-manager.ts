import crypto from 'node:crypto';
import {
  open as fsOpen,
  rename as fsRename,
  copyFile as fsCopyFile,
  mkdir,
  unlink,
} from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import {
  constants as fsConstants,
  existsSync,
  fchmod,
  fchmodSync,
  fsyncSync,
  ftruncateSync,
  lstatSync,
  statSync,
  writeFileSync,
  mkdirSync,
  unlinkSync,
  renameSync,
  openSync,
  closeSync,
  fstatSync,
  readSync,
  copyFileSync,
} from 'node:fs';
import { createWriteStream } from 'node:fs';
import type { BigIntStats, ReadStream, WriteStream } from 'node:fs';
import { Transform } from 'node:stream';
import type { TransformOptions } from 'node:stream';
import type { DecipherGCM } from 'node:crypto';
import { pipeline } from 'node:stream/promises';
import { basename, dirname } from 'node:path';
import { promisify } from 'node:util';
import type { CryptoManagerOptions, ProgressCallback } from './types.js';
import { CryptoError, CryptoErrorType } from './types.js';
import type { KdfHeaderParams, KdfId } from './format.js';
import {
  FORMAT_VERSION_COMMITTED,
  HEADER_LENGTH,
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2_SHA256,
  hasMagic,
  parseHeader,
  assertGcmPlaintextLimit,
  DEFAULT_DECRYPT_KDF_LIMITS,
} from './format.js';
import {
  COMMITMENT_LENGTH,
  CryptoCore,
  SECURITY_THRESHOLDS,
  V3_ENCRYPTION_KEY_INFO,
  authenticationFailed,
  isValidPassword,
} from './core.js';
import type { CiphertextFormat } from './core.js';
import {
  createGcmCipher,
  createGcmDecipher,
  hmacSha256Sync,
  hmacSha256VerifySync,
  loadArgon2,
  nodeEngine,
  openGcm,
  sealGcm,
  withPasswordBytes,
} from './engine.node.js';
import type { Argon2Hasher, Argon2Provider } from './engine.node.js';
import {
  isProgressThrow,
  markNeverRetry,
  markProgressThrow,
} from './progress-mark.js';

// The Argon2 lazy-load implementation (native `argon2` → the runtime's built-in
// `crypto.argon2` on Node >= 24.7.0 → pure-WASM `hash-wasm`) lives in
// `engine.node.ts` as of the engine refactor. Re-export the internal test-only
// cache hooks and the provider/hasher types here so existing imports from
// `./crypto-manager` continue to resolve unchanged.
export {
  __resetArgon2ModuleCacheForTesting,
  __peekArgon2ProviderForTesting,
  // Public, unlike the two hooks above: which provider resolved is an
  // availability property a service may need to assert at start-up, because one
  // of the three blocks the event loop. See its JSDoc in `engine.node.ts`.
  // It lives on this subpath rather than the package root deliberately —
  // `esm-smoke.test.ts` pins that the Node entry's surface exceeds the browser
  // entry's by exactly `utils.js`, and this symbol is neither.
  getArgon2Provider,
} from './engine.node.js';
export type { Argon2Hasher, Argon2Provider };

// `SECURITY_THRESHOLDS` and `isValidPassword` now live in the isomorphic core
// (`./core.js`) so the shared constructor validation and `getSecurityLevel`
// classification can use them without a runtime dependency. Re-export them here
// so existing imports from `./crypto-manager` (and `./index`) resolve unchanged.
export { SECURITY_THRESHOLDS, isValidPassword };

// The v2 container version byte, so a consumer can name the format this library
// produces instead of hard-coding `0x02`. `FORMAT_VERSION` (0x01) already
// reaches the entry points through `./format.js`; this is its v2 counterpart,
// and `./crypto-manager.browser.js` re-exports it identically so both entries
// expose the same name. A pure pass-through — nothing in this module's body
// uses it — hence a `export … from` statement rather than an import binding.
export { CONTAINER_VERSION } from './core.js';

/**
 * Refuse to go on when `pipeline()` reports success although the cipher still
 * holds output nobody has read. Node decides that a stream is done partly from
 * properties it looks up on its own objects, so an inherited `readable: false`
 * makes it stop waiting (measured on Node 24.22.3): the file would end up
 * truncated and the call would still succeed.
 */
function assertStreamDrained(stream: {
  readonly readableEnded: boolean;
}): void {
  if (!stream.readableEnded) {
    throw new Error('The stream ended before all of its data was written');
  }
}

/** A code unit above 0xFF, which the versions of Node decode differently. */
const BEYOND_LATIN1 = /[\u0100-\uffff]/;

/**
 * Every setting Node reads from a file stream's options object, as an own
 * `undefined`, which means "use the default".
 *
 * Node looks each of these up on the object it is given, so a value planted on
 * `Object.prototype` elsewhere in the process would otherwise count as ours: an
 * inherited `encoding` makes `encryptFile` seal the wrong bytes and report
 * success (it later decrypts to other content), and an inherited `fd` sends
 * decrypted plaintext to another open file. An own key ends the lookup. Spread
 * this FIRST into the options of every file stream opened here, and give `mkdir`
 * its `mode` and `pipeline` its `signal` the same way. It does not cover a
 * `Transform`, which reads more names than these: give one an options object
 * without a prototype instead, as `sizeGuard` does. Several names are missing
 * from Node's type declarations; the list was measured, not read from them. Two
 * are left out: `flags`, which the write streams set and a stream on an open
 * handle ignores, and `decodeStrings`, which Node sets itself.
 */
const NO_INHERITED_STREAM_OPTIONS = Object.freeze({
  autoClose: undefined,
  autoDestroy: undefined,
  captureRejections: undefined,
  construct: undefined,
  defaultEncoding: undefined,
  destroy: undefined,
  emitClose: undefined,
  encoding: undefined,
  end: undefined,
  fd: undefined,
  final: undefined,
  flush: undefined,
  fs: undefined,
  highWaterMark: undefined,
  mode: undefined,
  objectMode: undefined,
  read: undefined,
  signal: undefined,
  start: undefined,
  windowsHandle: undefined,
  write: undefined,
  writev: undefined,
});

/**
 * Open a read stream on an input handle. Every one is created here.
 *
 * When Node closes a file stream it flushes it first if `stream.flush` is set,
 * and it looks that up on read streams as well, which never set it. A value
 * planted on `Object.prototype` would therefore count, whatever the options
 * say. Windows refuses to flush a file that is open for reading (`EPERM`), so
 * encrypting and decrypting would fail there. The own property ends the lookup.
 *
 * The listener does nothing: `pipeline()` has its own and reports the error. But
 * with a polluted prototype `pipeline()` can fail before it adds that, and then
 * stopping the stream would end the process with an unhandled `'error'` event.
 */
function openReadStream(
  handle: FileHandle,
  range: { readonly start: number; readonly end?: number }
): ReadStream {
  const stream = handle.createReadStream({
    ...NO_INHERITED_STREAM_OPTIONS,
    ...range,
  });
  stream.on('error', () => undefined);
  return Object.assign(stream, { flush: false });
}

/**
 * How an input file is opened: read-only and, where the platform has the flag,
 * non-blocking. Opening a named pipe otherwise waits until something opens it
 * for writing, which may be never, and the check that would refuse the pipe
 * needs the open descriptor. The flag has no effect on reading a regular file.
 * Windows has neither the flag nor the wait.
 */
function inputOpenFlags(): number {
  return fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0);
}

/**
 * Give a failed open of the input its public form: a missing file becomes
 * `INPUT_FILE_NOT_FOUND`, and everything else (`EACCES`, `ELOOP`, ...) stays as
 * it is for the calling method to wrap as `FILE_*_FAILED`.
 */
function inputOpenError(error: unknown, inputPath: string): unknown {
  return (error as Error & { code?: string }).code === 'ENOENT'
    ? new CryptoError(
        `Input file does not exist: ${inputPath}`,
        CryptoErrorType.FILE_ERROR,
        'INPUT_FILE_NOT_FOUND',
        { cause: error }
      )
    : error;
}

/**
 * How the open input is asked for its `stat`: with whole numbers, because device
 * and inode can be larger than a double can tell apart. Both settings are stated
 * because Node would take a missing one from `Object.prototype`; it reads `signal`
 * from Node 26 on, and only for a `FileHandle`.
 */
const INPUT_STAT_OPTIONS = Object.freeze({
  bigint: true,
  signal: undefined,
} as const);

/** What makes a file the same file, whatever name it was reached by. */
interface FileIdentity {
  readonly dev: bigint;
  readonly ino: bigint;
}

/** Whether `stats` describe the file type `type`, one of the `S_IF*` constants. */
function isOfType(
  stats: { readonly mode: number | bigint },
  type: number
): boolean {
  return (Number(stats.mode) & fsConstants.S_IFMT) === type;
}

/**
 * Refuse an input that is not a regular file: a device, a named pipe, a
 * directory. The size of such an input says nothing about how much can be read
 * from it (`/dev/zero` reports 0 and never ends), and the AES-GCM bound is
 * checked against that size.
 */
function assertRegularFile(
  stats: { readonly mode: number | bigint },
  inputPath: string
): void {
  if (!isOfType(stats, fsConstants.S_IFREG)) {
    throw new CryptoError(
      `Input is not a regular file: ${inputPath}`,
      CryptoErrorType.FILE_ERROR,
      'INPUT_FILE_NOT_REGULAR'
    );
  }
}

/**
 * The error for an encrypt input that holds more or fewer bytes than its size
 * said when it was opened. Usually another process is writing to it; a file
 * under `/proc` reports size 0 whatever it holds.
 */
function inputFileChanged(inputPath: string): CryptoError {
  return new CryptoError(
    `Input file size changed or was reported incorrectly: ${inputPath}`,
    CryptoErrorType.FILE_ERROR,
    'INPUT_FILE_CHANGED'
  );
}

/**
 * A pass-through stage that fails unless exactly `size` bytes go through it.
 *
 * It belongs BEFORE the cipher: `size` is what was checked against the AES-GCM
 * bound, so a chunk that goes past it must not be encrypted. The options object
 * has no prototype because Node would also take settings from there (see
 * {@link NO_INHERITED_STREAM_OPTIONS}).
 */
function sizeGuard(size: number, inputPath: string): Transform {
  let seen = 0;
  return new Transform(
    Object.assign(Object.create(null) as TransformOptions, {
      transform(chunk, _encoding, callback): void {
        seen += (chunk as Buffer).length;
        if (seen > size) {
          callback(inputFileChanged(inputPath));
        } else {
          callback(null, chunk);
        }
      },
      flush(callback): void {
        callback(seen === size ? null : inputFileChanged(inputPath));
      },
    } satisfies TransformOptions)
  );
}

/**
 * Finish decrypting, which is when the tag is checked. For v3 a rejected tag
 * becomes {@link authenticationFailed}, the error a wrong password gives too.
 *
 * Only this call is translated. When a file cannot be read or written, the error
 * has to stay what it is: its `cause` is what a caller decides on whether to try
 * again.
 */
function finishDecipher(
  decipher: DecipherGCM,
  format: CiphertextFormat
): Buffer {
  try {
    return decipher.final();
  } catch (error) {
    throw format === 'v3' ? authenticationFailed() : error;
  }
}

/**
 * The decipher of a v3 file as a stage of a pipeline.
 *
 * A decipher is a stream itself, but used as one it calls its `final()` out of
 * reach, and `pipeline()` passes the first error on to every stage, so afterwards
 * a rejected tag cannot be told from a full disk. The options object has no
 * prototype for the same reason as in {@link sizeGuard}.
 */
function committedDecipherStage(decipher: DecipherGCM): Transform {
  return new Transform(
    Object.assign(Object.create(null) as TransformOptions, {
      transform(chunk, _encoding, callback): void {
        callback(null, decipher.update(chunk as Buffer));
      },
      flush(callback): void {
        let rest: Buffer;
        try {
          rest = finishDecipher(decipher, 'v3');
        } catch (error) {
          callback(error as Error);
          return;
        }
        callback(null, rest);
      },
    } satisfies TransformOptions)
  );
}

/**
 * Permissions of a file that receives decrypted data: its owner and nobody else.
 * They apply from the moment the temp file is created, when what goes into it
 * has not even been authenticated.
 */
const PRIVATE_FILE_MODE = 0o600;

/**
 * What is at `outputPath` at this moment, or `undefined` if there is nothing. A
 * symbolic link is not followed, because the rename replaces the link itself.
 *
 * Both options are stated because Node would take a missing one from
 * `Object.prototype` (see {@link NO_INHERITED_STREAM_OPTIONS}).
 */
function statOutput(outputPath: string): BigIntStats | undefined {
  return lstatSync(outputPath, { bigint: true, throwIfNoEntry: false });
}

/**
 * Refuse an output path that is a named pipe, a socket or a device. The rename
 * would replace it by a regular file, and whoever has it open would go on waiting
 * for data. Every file method calls this before it derives a key.
 *
 * A symbolic link is not refused, whatever it leads to, and a directory makes the
 * rename fail. If the path cannot be looked at, nothing is refused either: what is
 * wrong with it shows when the temp file is created beside it or renamed. If
 * neither fails, a pipe is replaced unseen, for example when the permission model
 * of Node hides it. The answer is used for nothing else, because it is old by the
 * time the output is written.
 */
function assertReplaceable(outputPath: string): void {
  let stats: BigIntStats | undefined;
  try {
    stats = statOutput(outputPath);
  } catch {
    return;
  }
  if (
    stats !== undefined &&
    !isOfType(stats, fsConstants.S_IFREG) &&
    !isOfType(stats, fsConstants.S_IFLNK) &&
    !isOfType(stats, fsConstants.S_IFDIR)
  ) {
    throw new CryptoError(
      `Output exists and is not a regular file: ${outputPath}`,
      CryptoErrorType.FILE_ERROR,
      'OUTPUT_FILE_NOT_REGULAR'
    );
  }
}

/** Whether `error` says that the permission model of Node refused a call. */
function isAccessDenied(error: unknown): boolean {
  return (error as { code?: unknown } | null)?.code === 'ERR_ACCESS_DENIED';
}

/**
 * Whether the folder of the output has to be created before the temp file.
 *
 * Under the permission model of Node `existsSync` throws for a path that may not
 * be read. Then the folder is created if that is allowed, which does nothing if it
 * is there. If it is not allowed either, creating the temp file decides: that
 * takes a permission for its own name only.
 */
function mustCreateFolder(dir: string): boolean {
  try {
    return !existsSync(dir);
  } catch {
    return process.permission.has('fs.write', dir);
  }
}

/**
 * The permissions the temp file open on `fd` has to take over from the file at
 * `outputPath`, or `null` if there is nothing to take over:
 *
 * - there is no file, or it is not a regular one. In particular the rename
 *   replaces a symbolic link itself, so neither the link nor its target says
 *   anything about the new file;
 * - it is `input`, the ciphertext that has just been decrypted, under whatever
 *   name. Its permissions were chosen for encrypted data;
 * - the file belongs to another user. Otherwise somebody who can write to the
 *   directory could decide who may read decrypted data, by putting a file of
 *   their own there first. (They can still move one of the caller's files there;
 *   nothing tells it from a file the caller wants to replace.)
 * - the temp file has these permissions already. Some mounts refuse every change
 *   of permissions, and replacing a file there has to work;
 * - on Windows, which has no permission bits.
 */
function modeToKeep(
  outputPath: string,
  fd: number,
  input: FileIdentity | undefined
): number | null {
  if (process.platform === 'win32') {
    return null;
  }
  const stats = statOutput(outputPath);
  if (
    stats === undefined ||
    !isOfType(stats, fsConstants.S_IFREG) ||
    (stats.dev === input?.dev && stats.ino === input.ino)
  ) {
    return null;
  }
  const temp = fstatSync(fd);
  const mode = Number(stats.mode) & 0o777;
  return Number(stats.uid) === temp.uid && mode !== (temp.mode & 0o777)
    ? mode
    : null;
}

/**
 * The longest file name, in bytes of UTF-8. Linux counts bytes. macOS and Windows
 * count UTF-16 units, and a name never has more of those than bytes.
 */
const MAX_NAME_BYTES = 255;

/** How the temp file of one call is created and completed. */
interface TempOpening {
  readonly flags: string | number;
  readonly mode: number | undefined;
  /**
   * Whether the permission model of Node is on. If so, the file has its final
   * permissions from the start and every write goes through to the disk, because
   * nothing can be done about either later: Node refuses `fchmod` and `fsync`
   * then, whatever has been granted.
   */
  readonly restricted: boolean;
}

/**
 * How to create a temp file for `outputPath`. All four file methods ask this
 * directly before they do it.
 *
 * Both sets of flags create a new file or fail. `process.permission` exists only
 * if Node was started with the permission model, and is always its own property.
 * Windows has no `O_SYNC`, so with the permission model nothing forces the data to
 * the disk there.
 *
 * @param mode - the permissions of the file, or `undefined` for the usual ones
 */
function tempOpening(
  outputPath: string,
  mode: number | undefined
): TempOpening {
  if (!Object.hasOwn(process, 'permission')) {
    return { flags: 'wx', mode, restricted: false };
  }
  return {
    flags:
      fsConstants.O_WRONLY |
      fsConstants.O_CREAT |
      fsConstants.O_EXCL |
      (fsConstants.O_SYNC ?? 0),
    mode: mode ?? modeToStartWith(outputPath),
    restricted: true,
  };
}

/**
 * Counterpart of {@link modeToKeep} for a temp file that does not exist yet and
 * whose permissions cannot be changed later: those of the regular file at
 * `outputPath` if it belongs to the user the new file will belong to. The umask
 * narrows them. `undefined` if there is no such file, or if the permission model
 * does not let us see it.
 *
 * Only for encrypted data. What is decrypted has to stay private until it has
 * been authenticated, and here that means for good.
 */
function modeToStartWith(outputPath: string): number | undefined {
  let stats: BigIntStats | undefined;
  try {
    stats = statOutput(outputPath);
  } catch (error) {
    if (isAccessDenied(error)) {
      return undefined;
    }
    throw error;
  }
  return stats !== undefined &&
    isOfType(stats, fsConstants.S_IFREG) &&
    // Windows has no `geteuid`, and no permissions to keep.
    Number(stats.uid) === process.geteuid?.()
    ? Number(stats.mode) & 0o777
    : undefined;
}

/** The temp file of one call, as its clean-up needs it. */
interface TempFile {
  readonly path: string;
  /**
   * Whether the clean-up after a failure removes the file. `false` until this call
   * has created it, because until then what has its name belongs to somebody else,
   * and again from {@link failedCopy} or {@link notRemoved} on.
   */
  removable: boolean;
  /** See {@link identityOf}. */
  identity: FileIdentity | undefined;
}

/**
 * Which file is open on `fd`, or `undefined` if that is not known: the system
 * does not say, or reports inode 0, as a file system without inode numbers does
 * for every file.
 *
 * It never throws. A temp file has just been created when it is asked, and an
 * exception at that moment would end the process or leave the file behind.
 */
function identityOf(fd: number): FileIdentity | undefined {
  try {
    const { dev, ino } = fstatSync(fd, { bigint: true });
    return ino === 0n ? undefined : { dev, ino };
  } catch {
    return undefined;
  }
}

/** Counterpart of {@link openTempOutput} for the file that is open on `fd`. */
function createdTempFile(path: string, fd: number): TempFile {
  return { path, removable: true, identity: identityOf(fd) };
}

/**
 * Empty a temp file that cannot be deleted, so that it holds nothing any more. It
 * may be impossible, and then nothing happens.
 *
 * The descriptor it was written through is closed, and its number may belong to
 * another file by now. So the file is opened again by its name, without following
 * a symbolic link and without waiting for the other end of a named pipe, and is
 * emptied only if it is the one this call created: somebody else may have put a
 * file of theirs in its place.
 */
function emptyIfOurs(temp: TempFile): void {
  if (temp.identity === undefined) {
    return;
  }
  try {
    const fd = openSync(
      temp.path,
      fsConstants.O_WRONLY |
        (fsConstants.O_NOFOLLOW ?? 0) |
        (fsConstants.O_NONBLOCK ?? 0)
    );
    try {
      const found = identityOf(fd);
      if (found?.dev === temp.identity.dev && found.ino === temp.identity.ino) {
        ftruncateSync(fd, 0);
      }
    } finally {
      closeSync(fd);
    }
  } catch {
    // The caller learns that the file is still there, see `withLeftover`.
  }
}

/** A temp file that could not be deleted. */
interface Leftover {
  readonly path: string;
  /** What `unlink` failed with. */
  readonly reason: unknown;
}

/**
 * Delete a temp file, or empty it if it cannot be deleted. Call it when the file
 * has been closed: Windows deletes no open file, and data that is still being
 * written would follow the emptying.
 *
 * It never throws, because the error that is already on its way matters more.
 *
 * @returns `undefined` if the file was deleted. "No such file" does not count as
 *   that: this call created the file, so somebody has moved it or a folder above
 *   it, and it may still be there under another name.
 */
async function removeTemp(temp: TempFile): Promise<Leftover | undefined> {
  try {
    await unlink(temp.path);
    return undefined;
  } catch (reason) {
    emptyIfOurs(temp);
    return { path: temp.path, reason };
  }
}

/** Synchronous companion to {@link removeTemp}. */
function removeTempSync(temp: TempFile): Leftover | undefined {
  try {
    unlinkSync(temp.path);
    return undefined;
  } catch (reason) {
    emptyIfOurs(temp);
    return { path: temp.path, reason };
  }
}

/**
 * Tell the caller about a temp file that is still there: `error` gets its path as
 * `leftoverPath`. The property is not enumerable, so `JSON.stringify` does not
 * carry the path into a log or a response. The descriptor has no prototype,
 * because one planted on `Object.prototype` could make it invalid.
 *
 * {@link authenticationFailed} is left as it is. For a wrong password it is thrown
 * before a temp file exists, so a path on it would tell that the password was
 * right and only the data was changed.
 *
 * @returns `error`
 */
function withLeftover(
  error: CryptoError,
  leftover: { readonly path: string } | undefined
): CryptoError {
  if (leftover !== undefined && error.code !== 'DECRYPTION_FAILED') {
    Reflect.defineProperty(
      error,
      'leftoverPath',
      Object.assign(Object.create(null) as PropertyDescriptor, {
        value: leftover.path,
        enumerable: false,
        writable: false,
        configurable: false,
      })
    );
  }
  return error;
}

/**
 * The state of the file a copy onto `outputPath` writes to, as text that changes
 * when anything is written to it: `'absent'` if there is none, `undefined` if it
 * cannot be looked at. A symbolic link is followed, as the copy follows it.
 */
function copyTargetState(outputPath: string): string | undefined {
  try {
    const stats = statSync(outputPath, { bigint: true, throwIfNoEntry: false });
    return stats === undefined
      ? 'absent'
      : [stats.dev, stats.ino, stats.size, stats.mtimeNs, stats.ctimeNs].join();
  } catch {
    return undefined;
  }
}

/**
 * The error for a copy that took the place of a failed rename and failed too.
 *
 * If the copy has not touched the output, that is the error of the rename: the
 * output is what it was, and the temp file is deleted as after any failure. If it
 * has, or if nobody can tell, the output may be half written and the temp file is
 * the only complete version of the data. Then it is kept, and the error says so.
 *
 * @param before - {@link copyTargetState} before the copy
 */
function failedCopy(
  temp: TempFile,
  outputPath: string,
  before: string | undefined,
  renameError: unknown,
  copyError: unknown
): unknown {
  const after = copyTargetState(outputPath);
  const isUntouched = before !== undefined && before === after;
  // A copy that the permission model of Node refused has never started.
  if (isUntouched || isAccessDenied(copyError)) {
    return renameError;
  }
  temp.removable = false;
  const error = new CryptoError(
    `The output may be incomplete: ${outputPath}. The complete data is in ${temp.path}`,
    CryptoErrorType.FILE_ERROR,
    'OUTPUT_COPY_INCOMPLETE',
    { cause: copyError }
  );
  // A second call would leave one more file behind and, if the output is also the
  // input, read a file that is half written.
  markNeverRetry(error);
  return withLeftover(error, temp);
}

/**
 * The error for a temp file that is still there after its contents were copied to
 * the output. The call has done its work, but a file nobody knows of must not stay
 * behind a success.
 */
function notRemoved(
  temp: TempFile,
  outputPath: string,
  leftover: Leftover
): CryptoError {
  // The clean-up after a failure would try a third time.
  temp.removable = false;
  const error = new CryptoError(
    `The output is complete: ${outputPath}. The temporary file could not be deleted: ${temp.path}`,
    CryptoErrorType.FILE_ERROR,
    'TEMP_FILE_NOT_REMOVED',
    { cause: leftover.reason }
  );
  // The work is done. A second call would do it again and, if the output is also
  // the input, encrypt the data twice.
  markNeverRetry(error);
  return withLeftover(error, temp);
}

/** The temp file an async file method writes its output to. */
interface TempOutput extends TempFile {
  readonly stream: WriteStream;
  /** The descriptor, from the moment the file is open. */
  fd: number;
  /** See {@link TempOpening.restricted}. */
  readonly restricted: boolean;
  /** Settles when the stream has closed the file, or has failed to open it. */
  readonly closed: Promise<void>;
}

/**
 * Create the temp file at `path`, for `outputPath`, and open a write stream on it.
 * `encryptFile` and `decryptFile` create theirs only here; the synchronous methods
 * do the same with `openSync`.
 *
 * `wx` refuses a name that is taken, also by a symbolic link, so data can go
 * into a new file only. With `flush` the stream calls `fsync` before it closes
 * the file, and reports a failure of that as an `'error'` event: keep a listener
 * attached until `closed` has settled. {@link tempOpening} has what is different
 * under the permission model.
 */
function openTempOutput(
  path: string,
  outputPath: string,
  initialMode: number | undefined
): TempOutput {
  const { flags, mode, restricted } = tempOpening(outputPath, initialMode);
  const stream = createWriteStream(path, {
    ...NO_INHERITED_STREAM_OPTIONS,
    // Declared as a string only, but the stream hands it to `fs.open` as it is,
    // which takes a number as well, and no string means "new file, O_SYNC".
    flags: flags as string,
    mode,
    flush: !restricted,
  });
  const temp: TempOutput = {
    path,
    removable: false,
    identity: undefined,
    stream,
    fd: -1,
    restricted,
    closed: new Promise(resolve => {
      stream.once('close', () => resolve());
    }),
  };
  stream.once('open', fd => {
    // The only sign that this call has created the file. Why an open failed cannot
    // be read from the stream's error: another failure may have replaced it.
    temp.removable = true;
    temp.identity = identityOf(fd);
    temp.fd = fd;
  });
  return temp;
}

/**
 * Give the temp file the permissions of the file it is about to replace (see
 * {@link modeToKeep}). Call it when everything has been written and, for
 * decrypted data, authenticated: these permissions may be wider than the ones
 * the file was created with.
 *
 * @param input - when decrypting, the ciphertext that was opened
 */
async function keepExistingMode(
  temp: TempOutput,
  outputPath: string,
  input?: FileIdentity
): Promise<void> {
  // An empty write completes when the file is open and all earlier writes are
  // done. After an empty or a very short body, the open may still be pending.
  const { stream } = temp;
  await new Promise<void>((resolve, reject) => {
    stream.write(Buffer.alloc(0), error => {
      if (error) {
        // If the stream failed before this, `error` only says that it is gone.
        reject(stream.errored ?? error);
      } else {
        resolve();
      }
    });
  });
  if (temp.restricted) {
    return;
  }
  const mode = modeToKeep(outputPath, temp.fd, input);
  if (mode !== null) {
    // On the descriptor, never on the path: `chmod` follows a symbolic link
    // that somebody may have put in the place of the temp file.
    await promisify(fchmod)(temp.fd, mode);
  }
}

/**
 * Close the temp file and wait until that has happened, so that it is on the
 * disk before a rename and can be deleted on Windows. Never rejects: a failure
 * reaches the stream's `'error'` listener, and throwing here could hide an
 * exception that is already on its way.
 */
async function closeTempOutput(temp: TempOutput): Promise<void> {
  // A destroyed stream is closing already, and `end()` would add an error of its
  // own.
  if (!temp.stream.destroyed) {
    temp.stream.end();
  }
  await temp.closed;
}

/**
 * Refuse a `progress` argument that cannot be called. Every file method asks
 * this together with its other arguments, before it touches a file.
 */
function assertProgressCallback(progress: unknown): void {
  if (progress !== undefined && typeof progress !== 'function') {
    throw new CryptoError(
      'The progress callback must be a function, or undefined for none',
      CryptoErrorType.INVALID_INPUT,
      'INVALID_PROGRESS'
    );
  }
}

/**
 * Call a progress callback for one event. Every call of one is made here.
 *
 * What it throws leaves this function marked (see {@link markProgressThrow}).
 * TypeScript also accepts an async function as a callback, so the result may be a
 * promise. It is not waited for, but it gets a rejection handler: without one a
 * rejection would end the process.
 *
 * @param onRejected - receives what the promise rejects with, marked. It must
 *   not throw, and it may be called at any time, also before this returns
 */
function callProgress(
  progress: ProgressCallback,
  processed: number,
  total: number,
  onRejected: (reason: unknown) => void
): void {
  let returned: unknown;
  try {
    returned = progress(processed, total);
  } catch (thrown) {
    throw markProgressThrow(thrown);
  }
  try {
    const then = (returned as { then?: unknown } | null | undefined)?.then;
    if (typeof then === 'function') {
      // Both handlers, as `await` passes them: not every object with a `then`
      // checks whether the first one is there before it calls it.
      Reflect.apply(then, returned, [
        (): void => undefined,
        (reason: unknown): void => onRejected(markProgressThrow(reason)),
      ]);
    }
  } catch {
    // Not a promise after all. The callback itself has returned normally.
  }
}

/**
 * The progress callback of one `encryptFile` or `decryptFile` call, for every
 * event before the rename. It remembers the first cancel, that is, the first
 * throw or rejection of the callback.
 *
 * A rejection can arrive at any moment, so the method has to ask: before it does
 * something that costs time, and before the rename, after which a cancel can no
 * longer be honoured. A cancel that went unnoticed would let the call succeed; one
 * reported as another error could make `retryWithBackoff` start the cancelled
 * call again.
 */
class ProgressWatch {
  /** Never `undefined` once set: {@link markProgressThrow} does not return that. */
  private cancel: unknown = undefined;
  private input: ReadStream | undefined;

  public constructor(private readonly progress: ProgressCallback | undefined) {}

  /** Report one event, unless the call has been cancelled. Does not throw. */
  public report(processed: number, total: number): void {
    if (this.progress === undefined || this.cancel !== undefined) {
      return;
    }
    const { progress } = this;
    try {
      callProgress(progress, processed, total, reason => this.stop(reason));
    } catch (thrown) {
      this.stop(thrown);
    }
  }

  /**
   * Report every chunk that is read from `input`, and stop reading when the call
   * is cancelled. Call it before `pipeline()`, so that no chunk is missed.
   *
   * @param offset - what counts as processed before the first chunk
   */
  public follow(input: ReadStream, offset: number, total: number): void {
    this.input = input;
    if (this.progress === undefined) {
      return;
    }
    let processed = offset;
    input.on('data', (chunk: Buffer | string) => {
      processed +=
        typeof chunk === 'string' ? Buffer.byteLength(chunk) : chunk.length;
      // A chunk past the measured size is about to be refused by `sizeGuard`,
      // so it is not progress.
      if (processed <= total) {
        this.report(processed, total);
      }
    });
  }

  /** Throw what the callback threw or rejected with, if it did. */
  public throwIfCancelled(): void {
    if (this.cancel !== undefined) {
      throw this.cancel;
    }
  }

  /** What to throw for `failure`: the cancel, if one has been seen by now. */
  public firstOf(failure: unknown): unknown {
    return this.cancel ?? failure;
  }

  private stop(cancel: unknown): void {
    if (this.cancel !== undefined) {
      return;
    }
    // This can run inside a stream's 'data' event, where an exception would end
    // the process. `cancel` can be any value, so it is stored and not looked at.
    this.cancel = cancel;
    // The error only makes the pipeline fail; the caller gets `cancel`. Do not
    // leave it out: stopped without one, the pipeline can report success
    // (measured on Node 22, for 1 of 100 calls cancelled on the last chunk).
    this.input?.destroy(new Error('Progress callback threw'));
  }
}

/**
 * Result of encryption operation
 *
 * Declared here rather than in `./types.js` because it names the Node
 * `Buffer` global and `./types.js` is isomorphic — it is re-exported by
 * `./index.browser.js`, so a `Buffer` in it lands in the browser declaration
 * graph and breaks any browser-only consumer compiled without `@types/node`.
 * {@link CryptoManager.encryptData} is its only producer and lives in this
 * Node-only module, so this is where it belongs. It is re-exported from
 * `./index.js`, so `import type { EncryptionResult } from '@hiprax/crypto'` —
 * the path that carried it before — keeps working unchanged. Declaring it
 * here additionally exposes it on `@hiprax/crypto/crypto-manager`, which it
 * was NOT reachable from previously: that subpath's declarations only ever
 * type-IMPORTED the name from `./types.js` and never re-exported it. So the
 * Node surface strictly grows; only the browser entry loses the name, which
 * is the point (it names a global browsers do not have, and no browser API
 * produces one).
 */
export interface EncryptionResult {
  encrypted: Buffer;
  tag: Buffer;
}

/**
 * High-security encryption manager using AES-256-GCM and Argon2id
 * Implements industry-standard cryptographic practices with improved security
 */
export class CryptoManager extends CryptoCore {
  /**
   * Construct a Node `CryptoManager`. All option validation and the shared
   * isomorphic API live in {@link CryptoCore}; this constructor only injects
   * the Node {@link nodeEngine} and the Node default Argon2id profile (the
   * HIGH tier at `p=1` — 128 MiB / t=3 / p=1).
   *
   * @param options - see {@link CryptoManagerOptions}
   */
  constructor(options: CryptoManagerOptions = {}) {
    super(options, nodeEngine, {
      memoryCost: SECURITY_THRESHOLDS.HIGH.memoryCost, // 128 MiB
      timeCost: SECURITY_THRESHOLDS.HIGH.timeCost,
      parallelism: 1,
      // Node's decrypt-side KDF budget. Accepts up to the ULTRA tier
      // (512 MiB), so every profile this library has ever recommended still
      // decrypts, while the worst case a hostile header can demand falls from
      // 4 GiB / ~531 CPU-seconds to 512 MiB / ~5 s. Widened per-field to this
      // instance's own cost, so it can always read back its own output.
      decryptKdfLimits: DEFAULT_DECRYPT_KDF_LIMITS.node,
    });
  }

  /**
   * Node override of the {@link CryptoCore.encodeBase64url} seam: encode with
   * `Buffer.prototype.toString('base64url')` instead of the pure codec.
   *
   * This is an implementation swap behind an identical byte contract, not a
   * fork — `Buffer`'s base64url encoder emits the same canonical, unpadded,
   * URL-safe string the pure `bytesToBase64url` (`./codec.js`) does, for every input
   * (pinned byte-for-byte in `src/__tests__/codec-seam.test.ts`, and pinned
   * against `Buffer` as an oracle inside `src/__tests__/codec.test.ts`). It is
   * used because the native encoder is still substantially faster — roughly
   * 15-60x, the spread depending on payload size and on whether average or
   * median latency is compared; read the current ratio off the paired rows in
   * `bench/codec.mjs` rather than trusting a number quoted in prose. (It was
   * 71-137x before the pure codec was rewritten in v1.6.0.) That gap is what
   * `encryptText` spends most of its non-KDF time on. The browser build
   * deliberately does NOT override this and keeps running the pure reference
   * implementation.
   *
   * The non-`Buffer` branch wraps the input as a **view** — `Buffer.from(ab,
   * byteOffset, byteLength)` — rather than `Buffer.from(bytes)`, which would
   * copy. It is the hot branch: `encryptText` encodes the plain `Uint8Array`
   * that `CryptoCore.encryptBytes` assembles via `concatBytes`. The view is
   * read-only here and dies with the call, so the caller's buffer is neither
   * mutated nor retained (`encryptText` scrubs it immediately afterwards, and
   * `toString` has already materialised the string by then).
   *
   * @param bytes - bytes to encode (not mutated)
   * @returns the canonical unpadded base64url encoding of `bytes`
   */
  protected override encodeBase64url(bytes: Uint8Array): string {
    return Buffer.isBuffer(bytes)
      ? bytes.toString('base64url')
      : Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString(
          'base64url'
        );
  }

  /**
   * Node override of the {@link CryptoCore.decodeBase64url} seam: decode with
   * `Buffer.from(s, 'base64url')` instead of the pure codec.
   *
   * For a string without a code unit above 0xFF, which includes everything
   * this library writes, `Buffer`'s decoder and the pure `base64urlToBytes`
   * (`./codec.js`) agree on every byte, leniency included (`=` terminates,
   * non-alphabet code units are skipped, `+`/`/` are accepted, an incomplete
   * trailing sextet is discarded). With such a code unit the answer of `Buffer`
   * depends on the version of Node: it used to cut the unit to its low 8 bits,
   * and skips it from 22.24.0, 24.24.0 and 26.15.0 on. Those strings go to the
   * pure decoder, so every version and the browser read them alike.
   *
   * The returned `Buffer` is a **pooled** view — into a shared backing store,
   * at a possibly non-zero `byteOffset` — for any decode small enough that
   * Node serves it from its shared internal pool. Deliberately not stated as a
   * fixed byte count: the pool is sized by `Buffer.poolSize`, whose default
   * has differed across releases, and the decision is made on an ESTIMATE of
   * the decoded length rather than on the length itself, so the real crossover
   * does not sit on `Buffer.poolSize >>> 1`. The seam test discovers it at run
   * time instead of assuming it. That is safe for every
   * consumer: `format-core.ts`'s `viewOf` and `core.ts`'s `viewOf` bind
   * `byteOffset`/`byteLength` explicitly, `CryptoCore.decryptBytes` extracts
   * its components with `subarray`, and `secureClear`'s `fill(0)` zeroes only
   * this view's own range rather than the shared pool. `decryptTextSync` feeds
   * the same pooled memory to the same parsing code.
   *
   * @param s - the encoded string
   * @returns the decoded bytes (a pooled `Buffer` view for small results)
   */
  protected override decodeBase64url(s: string): Uint8Array {
    return BEYOND_LATIN1.test(s)
      ? super.decodeBase64url(s)
      : Buffer.from(s, 'base64url');
  }

  /**
   * Generate cryptographically secure random bytes
   * @param length - Number of bytes to generate
   * @returns Random bytes
   * @throws CryptoError if length is invalid
   */
  public generateSecureRandom(length: number): Buffer {
    if (!Number.isInteger(length) || length <= 0 || length > 1024) {
      throw new CryptoError(
        'Invalid length for random generation. Must be between 1 and 1024 bytes.',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_RANDOM_LENGTH'
      );
    }
    return crypto.randomBytes(length);
  }

  /**
   * Derive encryption key from password using Argon2id
   *
   * @security **`overrides` is NOT bounded by `decryptKdfLimits`, and feeding
   * it header-derived parameters re-creates the vulnerability that option was
   * added to close.** This is a low-level primitive: its cost parameters are
   * the CALLER's, not a ciphertext's, so it sits outside the decrypt-side
   * budget by the same caller-obligation boundary that governs `(key, iv)`
   * reuse on {@link encryptData}. The high-level decrypt paths police the
   * header before they call this; a caller who hand-rolls that sequence does
   * not:
   *
   * ```ts
   * // UNSAFE on untrusted input: unbounded attacker-chosen work.
   * const h = cm.inspectHeader(blob);
   * if (h !== null && h.params.kind === 'argon2id') {
   *   await cm.deriveKey(password, salt, h.params);
   * }
   * ```
   *
   * The wire-format caps in `parseHeader` still apply (they bound what a header
   * can express), but they are inclusive and on their own still admit 4 GiB.
   * If you must pre-screen and derive by hand, apply the budget yourself first
   * — both symbols are exported from the package root:
   *
   * ```ts
   * import { assertKdfWithinDecryptLimits } from '@hiprax/crypto';
   *
   * const h = cm.inspectHeader(blob);
   * if (h !== null) {
   *   assertKdfWithinDecryptLimits(h.params, cm.getDecryptKdfLimits());
   *   if (h.params.kind === 'argon2id') await cm.deriveKey(password, salt, h.params);
   * }
   * ```
   *
   * @param password - User password
   * @param salt - Random salt. The method copies it before it returns the promise,
   *   and reads `overrides` as early, so both may be changed right after the call
   * @param overrides - Optional overrides for Argon2 parameters (used when
   *   decrypting v1 and v3 ciphertexts that embed parameters that differ from this
   *   CryptoManager's configured defaults). Unpoliced; see the security note.
   * @returns Derived key
   * @throws CryptoError if derivation fails
   * @throws CryptoError `INVALID_INPUT` / `PASSWORD_NOT_WELL_FORMED` or
   *   `PASSWORD_TOO_MANY_COMBINING_MARKS` if the password contains a lone
   *   surrogate, or more than 128 combining marks or letters that join the one
   *   before them in a row
   */
  public async deriveKey(
    password: string,
    salt: Buffer,
    overrides?: { memoryCost: number; timeCost: number; parallelism: number }
  ): Promise<Buffer> {
    if (!password || typeof password !== 'string') {
      throw new CryptoError(
        'Password must be a non-empty string',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_PASSWORD'
      );
    }

    if (!Buffer.isBuffer(salt) || salt.length !== this.saltLength) {
      throw new CryptoError(
        `Invalid salt provided. Expected ${this.saltLength} bytes.`,
        CryptoErrorType.INVALID_INPUT,
        'INVALID_SALT'
      );
    }

    try {
      // First, so that a password that is refused loads nothing, and a missing
      // provider cannot hide why it was refused.
      const normalizedPassword = this.normalizePassword(password);

      // Also before the first `await`: the caller's code runs while the provider
      // loads and, on `hash-wasm`, while the call waits for its turn. Whatever it
      // does to its salt or its `overrides` then must not change the key.
      const ownSalt = Buffer.from(salt);
      const memoryCost = overrides?.memoryCost ?? this.argon2Options.memoryCost;
      const timeCost = overrides?.timeCost ?? this.argon2Options.timeCost;
      const parallelism =
        overrides?.parallelism ?? this.argon2Options.parallelism;

      // Lazy-load an Argon2id hasher on first use. The loader tries the
      // native `argon2` module first, then the runtime's own `crypto.argon2`
      // (Node >= 24.7.0, no install required), then the pure-WASM `hash-wasm`
      // module; all three are RFC 9106 Argon2id implementations and produce
      // bit-identical raw output for the same parameters, so which one answers
      // never changes ciphertext compatibility. If ALL THREE fail (no build
      // tools, a Node older than 24.7.0, AND no hash-wasm installed), this
      // throws CryptoError with code `ARGON2_NOT_AVAILABLE` and an actionable
      // message naming every fix path (build tools / a newer Node / hash-wasm /
      // *Sync PBKDF2 methods). The catch below passes it on unchanged.
      const hasher: Argon2Hasher = await loadArgon2();

      const key = await hasher.hash(normalizedPassword, {
        memoryCost,
        timeCost,
        parallelism,
        hashLength: this.argon2Options.hashLength,
        salt: ownSalt,
      });

      // Ensure we get exactly the key length we need
      return key.subarray(0, this.keyLength);
    } catch (error) {
      // Preserve `ARGON2_NOT_AVAILABLE`, a refused password and any other
      // CryptoError — only wrap genuinely opaque errors, from argon2.hash() or
      // from normalising a string near the engine's length limit.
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
   * Derive encryption key from password using PBKDF2 (synchronous alternative to Argon2id)
   *
   * @security **`iterations` is NOT bounded by `decryptKdfLimits`** — the same
   * caller-obligation boundary as {@link deriveKey}, and the same hazard if a
   * caller passes a count read out of an untrusted header. It is sharper here
   * for two reasons: `crypto.pbkdf2Sync` runs on the CALLING thread, so an
   * oversized count blocks the Node event loop outright (measured 1 001 ms at
   * 2 000 000 iterations, 5 094 ms at the 10 000 000 wire cap), and nothing
   * downstream will refuse it. Apply
   * `assertKdfWithinDecryptLimits(header.params, cm.getDecryptKdfLimits())`
   * yourself before passing a header-derived count, or use the high-level
   * `decryptTextSync` / `decryptFileSync`, which do it for you.
   *
   * @param password - User password
   * @param salt - Random salt
   * @param iterations - Optional iteration count (used when decrypting v1
   *   and v3 ciphertexts that embed an iteration count that differs from the default).
   *   Unpoliced; see the security note.
   * @returns Derived key
   * @throws CryptoError if derivation fails
   * @throws CryptoError `INVALID_INPUT` / `PASSWORD_NOT_WELL_FORMED` or
   *   `PASSWORD_TOO_MANY_COMBINING_MARKS`, as in {@link deriveKey}
   */
  public deriveKeySync(
    password: string,
    salt: Buffer,
    iterations?: number
  ): Buffer {
    if (!password || typeof password !== 'string') {
      throw new CryptoError(
        'Password must be a non-empty string',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_PASSWORD'
      );
    }

    if (!Buffer.isBuffer(salt) || salt.length !== this.saltLength) {
      throw new CryptoError(
        `Invalid salt provided. Expected ${this.saltLength} bytes.`,
        CryptoErrorType.INVALID_INPUT,
        'INVALID_SALT'
      );
    }

    try {
      // Use PBKDF2 as a synchronous alternative to Argon2id.
      // Note: PBKDF2 is less secure than Argon2id but provides synchronous
      // operation. When called with no `iterations` argument we use the
      // instance-configured iteration count, which defaults to 600,000
      // (OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256).
      const effectiveIterations = iterations ?? this.pbkdf2Iterations;
      // PBKDF2 hashes the bytes it is given, so it needs the normalised form as
      // much as Argon2id does.
      return withPasswordBytes(this.normalizePassword(password), bytes =>
        crypto.pbkdf2Sync(
          bytes,
          salt,
          effectiveIterations,
          this.keyLength,
          'sha256'
        )
      );
    } catch (error) {
      // A refused password, as in `deriveKey`.
      if (error instanceof CryptoError) {
        throw error;
      }
      throw new CryptoError(
        `Synchronous key derivation failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.ENCRYPTION_FAILED,
        'SYNC_KEY_DERIVATION_FAILED',
        { cause: error }
      );
    }
  }

  /**
   * Encrypt data using AES-256-GCM.
   *
   * @security **(key, iv) reuse is catastrophic.** AES-GCM provides
   * confidentiality AND authenticity ONLY as long as no `(key, iv)` pair is
   * ever used to encrypt two different plaintexts. If a pair is reused:
   *
   *   1. An attacker who observes both ciphertexts can XOR them to recover
   *      the XOR of the plaintexts (the keystream cancels out — this is the
   *      classic "two-time pad" break and is sufficient to read the
   *      messages in many real-world settings).
   *   2. An attacker recovers the GCM authentication subkey (`H`) and can
   *      forge arbitrary authenticated ciphertexts under that key. This is
   *      *much worse* than a confidentiality break — the auth tag is no
   *      longer trustworthy on any subsequent message.
   *
   * This is a raw AEAD primitive and, like {@link deriveKey}, it sits outside
   * the `decryptKdfLimits` decrypt-side budget entirely: it accepts a key the
   * caller already derived, so there is no KDF cost for the policy to bound.
   * The budget protects the high-level paths; it protects nothing here.
   *
   * Callers of this low-level API are therefore responsible for ensuring:
   *
   *   - **Each `(key, iv)` pair is used at most once.** The recommended
   *     pattern is a fresh random 12-byte IV per message via
   *     {@link generateSecureRandom} (96-bit random IVs collide after roughly
   *     `2 ** 32` invocations under the same key per NIST SP 800-38D).
   *   - **At most ~`2 ** 32` invocations per key.** Beyond this birthday
   *     bound the random-IV strategy becomes unsafe; rotate the key (e.g.
   *     re-derive with a fresh salt).
   *
   * The high-level methods {@link encryptText} / {@link encryptFile} (and
   * their Sync siblings) avoid this footgun by deriving a fresh key from a
   * fresh per-message salt AND generating a fresh random IV — collisions
   * across messages would require a salt collision, which is negligible.
   * If you call `encryptData` directly, you take on the IV-uniqueness
   * obligation yourself.
   *
   * Note: GCM with a fixed `(key, iv)` is **deterministic** — encrypting the
   * same plaintext twice produces an identical `(encrypted, tag)` pair. This
   * is *not* a feature; it is a symptom of the attack surface above. The
   * test `encryptData with reused key+iv (security boundary documentation)`
   * encodes this property as a regression guardrail and serves to motivate
   * why a fresh IV is required for every message.
   *
   * @param data - Data to encrypt
   * @param key - Encryption key (32 bytes)
   * @param iv - Initialization vector (12 bytes — caller-supplied, MUST be
   *   unique for every call under the same key)
   * @param aadOverride - Optional AAD to use instead of `this.aad`. Used
   *   internally by the high-level methods to bind the on-disk header
   *   bytes to the auth tag (so any header tampering — including in
   *   reserved regions — flips the tag and decryption fails). External
   *   callers SHOULD NOT pass this argument unless they understand the
   *   wire-format implications: the same exact AAD must be supplied to
   *   {@link decryptData} or decryption will throw `DECRYPTION_FAILED`.
   * @returns Encrypted data with auth tag
   * @throws CryptoError if encryption fails
   * @throws CryptoError `INVALID_INPUT` / `DATA_TOO_LARGE_FOR_GCM` if the
   *   plaintext exceeds `MAX_GCM_PLAINTEXT_BYTES` (NIST SP 800-38D section
   *   5.2.1.1). There is no opt-out; past that bound AES-GCM's block counter
   *   wraps and the ciphertext has neither confidentiality nor authenticity.
   */
  public encryptData(
    data: Buffer,
    key: Buffer,
    iv: Buffer,
    aadOverride?: Buffer
  ): EncryptionResult {
    if (!Buffer.isBuffer(data)) {
      throw new CryptoError(
        'Data must be a Buffer',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_DATA'
      );
    }

    if (!Buffer.isBuffer(key) || key.length !== this.keyLength) {
      throw new CryptoError(
        `Invalid key provided. Expected ${this.keyLength} bytes.`,
        CryptoErrorType.INVALID_INPUT,
        'INVALID_KEY'
      );
    }

    if (!Buffer.isBuffer(iv) || iv.length !== this.ivLength) {
      throw new CryptoError(
        `Invalid IV provided. Expected ${this.ivLength} bytes.`,
        CryptoErrorType.INVALID_INPUT,
        'INVALID_IV'
      );
    }

    if (aadOverride !== undefined && !Buffer.isBuffer(aadOverride)) {
      throw new CryptoError(
        'aadOverride must be a Buffer when provided',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_AAD'
      );
    }

    // Outside the try below on purpose: that catch rewrites every exception
    // into the generic `ENCRYPTION_FAILED`, which would erase the typed
    // `DATA_TOO_LARGE_FOR_GCM` code callers need to distinguish "your input
    // is too big for GCM" from "the cipher blew up".
    assertGcmPlaintextLimit(data.length, 'DATA_TOO_LARGE_FOR_GCM');

    try {
      const cipher = createGcmCipher(key, iv);
      cipher.setAAD(aadOverride ?? this.aad);

      const encrypted = sealGcm(cipher, data);
      const tag = cipher.getAuthTag();

      return { encrypted, tag };
    } catch (error) {
      throw new CryptoError(
        `Encryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.ENCRYPTION_FAILED,
        'ENCRYPTION_FAILED',
        { cause: error }
      );
    }
  }

  /**
   * Decrypt data using AES-256-GCM.
   *
   * @security The `(key, iv)` reuse hazard described on {@link encryptData}
   * applies symmetrically to decryption: the caller MUST supply the exact
   * same `(key, iv, tag, aad)` quadruple that was used to encrypt. The auth
   * tag verifies integrity *and* the binding to the IV — a tag check
   * failure here either means the ciphertext was tampered with, the wrong
   * key/IV was supplied, or the ciphertext was originally produced under a
   * different `aad`. All such failures surface as `CryptoError(code:
   * 'DECRYPTION_FAILED')` with a deliberately generic message to avoid
   * leaking which of those conditions failed (an oracle would aid attackers
   * mounting a chosen-ciphertext attack).
   *
   * Like {@link encryptData} and {@link deriveKey}, this primitive is outside
   * the `decryptKdfLimits` decrypt-side budget: it takes an already-derived
   * key, so there is no attacker-controlled KDF cost for the policy to bound.
   *
   * @param encryptedData - Encrypted data
   * @param key - Decryption key (32 bytes — must match the key used to
   *   encrypt)
   * @param iv - Initialization vector (12 bytes — must match the IV used
   *   to encrypt)
   * @param tag - Authentication tag (16 bytes — produced by encryption)
   * @param aadOverride - Optional AAD that must equal the AAD used at
   *   encrypt time. Used internally by the high-level methods to bind
   *   the header to the auth tag (any header tampering then flips the
   *   tag and decryption fails). External callers SHOULD NOT pass this
   *   argument unless they explicitly used a matching `aadOverride` at
   *   encrypt time. Mismatch surfaces as `DECRYPTION_FAILED`.
   * @returns Decrypted data
   * @throws CryptoError if decryption fails (wrong key/IV/AAD, tampered
   *   ciphertext, or tag mismatch — all surfaced as the same generic
   *   `DECRYPTION_FAILED` code).
   * @throws CryptoError `INVALID_INPUT` / `DATA_TOO_LARGE_FOR_GCM` if the
   *   ciphertext body exceeds `MAX_GCM_PLAINTEXT_BYTES` (NIST SP 800-38D
   *   section 5.2.1.1) — such a body could only come from a counter-wrapped,
   *   already-broken encryption.
   */
  public decryptData(
    encryptedData: Buffer,
    key: Buffer,
    iv: Buffer,
    tag: Buffer,
    aadOverride?: Buffer
  ): Buffer {
    if (!Buffer.isBuffer(encryptedData)) {
      throw new CryptoError(
        'Encrypted data must be a Buffer',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_ENCRYPTED_DATA'
      );
    }

    if (!Buffer.isBuffer(key) || key.length !== this.keyLength) {
      throw new CryptoError(
        `Invalid key provided. Expected ${this.keyLength} bytes.`,
        CryptoErrorType.INVALID_INPUT,
        'INVALID_KEY'
      );
    }

    if (!Buffer.isBuffer(iv) || iv.length !== this.ivLength) {
      throw new CryptoError(
        `Invalid IV provided. Expected ${this.ivLength} bytes.`,
        CryptoErrorType.INVALID_INPUT,
        'INVALID_IV'
      );
    }

    if (!Buffer.isBuffer(tag) || tag.length !== this.tagLength) {
      throw new CryptoError(
        `Invalid authentication tag provided. Expected ${this.tagLength} bytes.`,
        CryptoErrorType.INVALID_INPUT,
        'INVALID_TAG'
      );
    }

    if (aadOverride !== undefined && !Buffer.isBuffer(aadOverride)) {
      throw new CryptoError(
        'aadOverride must be a Buffer when provided',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_AAD'
      );
    }

    // Outside the try below on purpose (see encryptData): that catch rewrites
    // every exception into the generic `DECRYPTION_FAILED`. A ciphertext this
    // large could only have come from a counter-wrapped encryption, so it is
    // refused rather than fed to the decipher.
    assertGcmPlaintextLimit(encryptedData.length, 'DATA_TOO_LARGE_FOR_GCM');

    try {
      const decipher = createGcmDecipher(key, iv);
      decipher.setAAD(aadOverride ?? this.aad);
      decipher.setAuthTag(tag);

      return openGcm(decipher, encryptedData);
    } catch (error) {
      throw new CryptoError(
        `Decryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.DECRYPTION_FAILED,
        'DECRYPTION_FAILED',
        { cause: error }
      );
    }
  }

  /**
   * Build a sibling temp-file path for atomic file output. Writers stream to
   * this path and rename to the final `outputPath` only on success; readers
   * therefore do not observe a half-written file at the canonical path (except
   * during the copy that replaces a failed rename on Windows).
   *
   * Using `crypto.randomBytes(8).toString('hex')` yields 64 bits of entropy in
   * the suffix — large enough to make collisions effectively impossible when
   * many concurrent encryptors target the same directory. The `.tmp`
   * extension keeps it obvious to humans that the file is transient.
   *
   * The suffix takes 21 of the {@link MAX_NAME_BYTES}. If the output's name does not
   * leave that much, the temp file gets only the beginning of it, cut between two
   * characters.
   */
  private buildTempOutputPath(outputPath: string): string {
    const suffix = `.${crypto.randomBytes(8).toString('hex')}.tmp`;
    const name = basename(outputPath);
    // `encodeInto` stops before the first character that does not fit.
    const { read } = new TextEncoder().encodeInto(
      name,
      new Uint8Array(MAX_NAME_BYTES - suffix.length)
    );
    // Only characters at the end are dropped. Built anew from its folder and name,
    // the path could lead elsewhere: `join` resolves a `..` behind a symbolic link.
    return outputPath.slice(0, outputPath.length - name.length + read) + suffix;
  }

  /**
   * Open `inputPath` for reading, require a regular file, and return the handle
   * with the file's size and identity. `encryptFile` and `decryptFile` open their
   * input only here; {@link openInputSync} does the same for the synchronous
   * methods.
   *
   * 1. **No TOCTOU window.** An `existsSync` pre-check followed by a later
   *    open answers a question about a *name* at time T and then acts on
   *    whatever that name resolves to at time T+1. Opening directly asks the
   *    kernel once and keeps the answer; type and size are then read from the
   *    open handle, so they describe the file that will be read.
   * 2. **One descriptor for the whole operation.** The returned handle serves
   *    every subsequent read — the small positional front-matter/tag reads
   *    AND the body stream, via {@link FileHandle.createReadStream} — so an
   *    operation performs exactly one name lookup and pins exactly one inode.
   *    Previously the body was streamed by re-resolving `inputPath`, which
   *    could land on a different file than the one whose header was parsed.
   *
   * A missing file is reported as `INPUT_FILE_NOT_FOUND`, one that opens but is
   * not a regular file as `INPUT_FILE_NOT_REGULAR`. Other errors (`EACCES`,
   * `ELOOP`, `ENXIO` for a UNIX socket, …) propagate unchanged so the caller's outer catch wraps them as
   * `FILE_*_FAILED`. Whenever this throws, it has closed what it opened.
   *
   * **Lifecycle contract for callers:** close the returned handle
   * unconditionally in a `finally`. `FileHandle.close()` is idempotent (a
   * second call resolves against the same settled close and issues no second
   * `close(2)`, so it can never close a recycled descriptor), and a stream
   * derived from the handle with the default `autoClose: true` only closes it
   * on `end`/`error` — neither of which fires for a stream that is
   * constructed but never consumed. An ownership flag that skips the close
   * when a stream was created therefore leaks the descriptor; an
   * unconditional close does not.
   *
   * Wrap that close best-effort (`try { await h.close(); } catch {}`), as the
   * sync paths do for `closeSync(inputFd)`: the handle is read-only, so a
   * close failure costs nothing, whereas letting it escape a `finally` would
   * discard already-completed output and mask the exception in flight.
   */
  private async openInputHandle(
    inputPath: string
  ): Promise<{ fileHandle: FileHandle; size: number; identity: FileIdentity }> {
    let fileHandle: FileHandle;
    try {
      fileHandle = await fsOpen(inputPath, inputOpenFlags());
    } catch (openErr) {
      throw inputOpenError(openErr, inputPath);
    }
    try {
      const stats = await fileHandle.stat(INPUT_STAT_OPTIONS);
      assertRegularFile(stats, inputPath);
      // The size is a bigint too, and exact as a number up to 2 ** 53, far above
      // the AES-GCM bound.
      return { fileHandle, size: Number(stats.size), identity: stats };
    } catch (error) {
      try {
        await fileHandle.close();
      } catch {
        // ignore — the reason for the refusal matters, not this
      }
      throw error;
    }
  }

  /**
   * Synchronous companion to {@link openInputHandle}. The caller closes the
   * returned descriptor.
   */
  private openInputSync(inputPath: string): {
    fd: number;
    size: number;
    identity: FileIdentity;
  } {
    let fd: number;
    try {
      fd = openSync(inputPath, inputOpenFlags());
    } catch (openErr) {
      throw inputOpenError(openErr, inputPath);
    }
    try {
      const stats = fstatSync(fd, INPUT_STAT_OPTIONS);
      assertRegularFile(stats, inputPath);
      return { fd, size: Number(stats.size), identity: stats };
    } catch (error) {
      try {
        closeSync(fd);
      } catch {
        // ignore — see openInputHandle
      }
      throw error;
    }
  }

  /**
   * Report one event of a synchronous file method, or the last event of an async
   * one. {@link ProgressWatch} reports the other events of the async methods.
   *
   * **A throw aborts.** It leaves this method marked (see
   * {@link markProgressThrow}) and ends the file operation, whose `catch` block
   * deletes the temp file. `outputPath` stays as it was, except after the last
   * event: that one comes after the rename, so the new output is in place. The
   * caller gets the same value back, never wrapped in a `CryptoError`; only a
   * primitive, such as a string, arrives as the `cause` of a plain `Error`.
   *
   * Swallowing the throw instead would report success to a caller who meant to
   * cancel. A caller who wants progress reports that cannot abort anything puts a
   * try/catch into the callback.
   *
   * **A rejection is ignored.** Nothing asynchronous runs before a synchronous
   * method returns, and after the rename there is nothing left to abort.
   *
   * `processed` and `total` are forwarded as they are.
   */
  private invokeProgress(
    progress: ProgressCallback | undefined,
    processed: number,
    total: number
  ): void {
    if (progress !== undefined) {
      callProgress(progress, processed, total, () => undefined);
    }
  }

  /**
   * Atomically replace `outputPath` with the temp file.
   *
   * `fs.rename` and `fs.renameSync` perform an atomic same-filesystem rename
   * on POSIX. On Windows, `rename`/`renameSync` (Node 18+) maps to the
   * `MoveFileExW` API with `MOVEFILE_REPLACE_EXISTING`, which atomically
   * replaces the destination file when one exists (subject to standard
   * Windows file-locking caveats — i.e. if another process holds the target
   * file open without `FILE_SHARE_DELETE`, the rename will fail). This is
   * the standard idiom used by atomic-write helpers (e.g. `write-file-atomic`
   * on npm) and is the right choice for our use case.
   *
   * If the rename fails on Windows, we fall back to copy-then-delete to
   * maximize the chance the operation completes when the target is locked
   * against renaming but not against writing. The fallback is non-atomic but
   * only kicks in when the atomic path fails. If the copy fails too, or if the temp
   * file cannot be deleted after it, {@link failedCopy} and {@link notRemoved}
   * decide what the caller gets to know.
   *
   * On every other platform a failed rename is an error. No lock of that kind
   * exists there, and a copy would do what the rename was refused: write
   * through a symbolic link at `outputPath`, or into a file that another user
   * owns in a sticky directory. Neither is a rename answered that the permission
   * model of Node refused: a copy takes the same permissions.
   *
   * The rename itself is not synced: after a crash `outputPath` holds either
   * the previous file or the complete new one, not necessarily the new one.
   */
  private async atomicRename(
    temp: TempFile,
    outputPath: string
  ): Promise<void> {
    try {
      await fsRename(temp.path, outputPath);
    } catch (error) {
      if (process.platform !== 'win32' || isAccessDenied(error)) {
        throw error;
      }
      const before = copyTargetState(outputPath);
      try {
        await fsCopyFile(temp.path, outputPath);
      } catch (copyError) {
        throw failedCopy(temp, outputPath, before, error, copyError);
      }
      // Twice, because a virus scanner may have the new file open for a moment.
      let leftover = await removeTemp(temp);
      if (leftover) {
        leftover = await removeTemp(temp);
      }
      if (leftover) {
        throw notRemoved(temp, outputPath, leftover);
      }
    }
  }

  /**
   * Synchronous companion to `atomicRename`.
   */
  private atomicRenameSync(temp: TempFile, outputPath: string): void {
    try {
      renameSync(temp.path, outputPath);
    } catch (error) {
      if (process.platform !== 'win32' || isAccessDenied(error)) {
        throw error;
      }
      const before = copyTargetState(outputPath);
      try {
        copyFileSync(temp.path, outputPath);
      } catch (copyError) {
        throw failedCopy(temp, outputPath, before, error, copyError);
      }
      let leftover = removeTempSync(temp);
      if (leftover) {
        leftover = removeTempSync(temp);
      }
      if (leftover) {
        throw notRemoved(temp, outputPath, leftover);
      }
    }
  }

  /**
   * Synchronous companion to {@link keepExistingMode} and the `flush` of
   * {@link openTempOutput}: call it when everything has been written and
   * authenticated, before the descriptor is closed.
   *
   * @param restricted - see {@link TempOpening.restricted}
   */
  private completeTempSync(
    fd: number,
    restricted: boolean,
    outputPath: string,
    input?: FileIdentity
  ): void {
    if (restricted) {
      return;
    }
    const mode = modeToKeep(outputPath, fd, input);
    if (mode !== null) {
      fchmodSync(fd, mode);
    }
    fsyncSync(fd);
  }

  /**
   * Write decrypted bytes to `fd`, then zero them, whether or not the write
   * succeeds. The tag has not been checked when the first of them arrive.
   */
  private writeAndClearSync(fd: number, plaintext: Buffer): void {
    try {
      if (plaintext.length > 0) {
        writeFileSync(fd, plaintext);
      }
    } finally {
      this.secureClear(plaintext);
    }
  }

  /**
   * Turn a newly derived key into what a ciphertext starts with and is encrypted
   * with: v3 with the `keyCommitment` option, v1 without it. The synchronous and
   * the file methods all begin here.
   *
   * For v3 the derived key is replaced by the encryption key made from it and is
   * cleared. Assign the returned `key` to the variable that held the derived one,
   * so that the caller's cleanup covers it. If this throws, that variable still
   * holds the derived key.
   *
   * @returns `front`, everything before the tag or the ciphertext, and the key and
   *   AAD for AES-GCM
   */
  private prepareSeal(
    kdfId: KdfId,
    derivedKey: Buffer,
    salt: Buffer,
    iv: Buffer
  ): { key: Buffer; front: Buffer; aad: Buffer } {
    if (!this.keyCommitment) {
      // The header is built before anything is encrypted, because it is
      // authenticated with the data: changing any byte of it, reserved ones
      // included, makes decryption fail.
      const header = this.buildHeader(kdfId);
      return {
        key: derivedKey,
        front: Buffer.concat([header, salt, iv]),
        aad: Buffer.from(this.aadForV1(header)),
      };
    }
    const header = this.buildHeader(kdfId, FORMAT_VERSION_COMMITTED);
    const commitment = hmacSha256Sync(
      derivedKey,
      this.commitmentInput(header, salt, iv)
    );
    const front = Buffer.concat([header, salt, iv, commitment]);
    const aad = Buffer.from(this.aadForV3(header));
    // Last: nothing below can fail and leave the new key behind.
    const encryptionKey = hmacSha256Sync(derivedKey, V3_ENCRYPTION_KEY_INFO);
    this.secureClear(derivedKey);
    return { key: encryptionKey, front, aad };
  }

  /**
   * Counterpart of {@link prepareSeal}, with the same rule for the returned `key`.
   * For v3 it checks the commitment, so call it before a decipher or an output
   * file exists: a key that does not fit must not get that far.
   *
   * @param front - the ciphertext from its first byte to at least the end of the
   *   IV, or of the commitment in v3, exactly as it was read. The header is
   *   authenticated from here: written anew, it would hide a changed reserved byte.
   * @param headerLength - 0 for v0, which has no header
   * @throws CryptoError {@link authenticationFailed} if the commitment of a v3
   *   ciphertext was not made with this key
   */
  private prepareOpen(
    format: CiphertextFormat,
    derivedKey: Buffer,
    front: Buffer,
    headerLength: number
  ): { key: Buffer; aad: Buffer } {
    const header = front.subarray(0, headerLength);
    if (format !== 'v3') {
      return {
        key: derivedKey,
        aad: Buffer.from(format === 'v0' ? this.aad : this.aadForV1(header)),
      };
    }
    const ivStart = headerLength + this.saltLength;
    const commitmentStart = ivStart + this.ivLength;
    const committed = hmacSha256VerifySync(
      derivedKey,
      this.commitmentInput(
        header,
        front.subarray(headerLength, ivStart),
        front.subarray(ivStart, commitmentStart)
      ),
      front.subarray(commitmentStart, commitmentStart + COMMITMENT_LENGTH)
    );
    if (!committed) {
      throw authenticationFailed();
    }
    const aad = Buffer.from(this.aadForV3(header));
    // Last, as in `prepareSeal`.
    const encryptionKey = hmacSha256Sync(derivedKey, V3_ENCRYPTION_KEY_INFO);
    this.secureClear(derivedKey);
    return { key: encryptionKey, aad };
  }

  /**
   * Encrypt text with password (synchronous version)
   * @param text - Text to encrypt (the empty string `''` is accepted and
   *   produces a valid authenticated ciphertext; only `null` and `undefined`
   *   are rejected). A lone surrogate comes back as U+FFFD, as in `encryptText`
   * @param password - Encryption password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @returns Base64url encoded encrypted data (v1 format, or v3 with the
   *   `keyCommitment` option)
   * @throws CryptoError if encryption fails
   */
  public encryptTextSync(text: string, password?: string): string {
    if (text === undefined || text === null || typeof text !== 'string') {
      throw new CryptoError(
        'Text must be a string',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_TEXT'
      );
    }

    const finalPassword = this.resolvePassword(password);

    // Validate password strength
    if (!this.validatePassword(finalPassword)) {
      throw new CryptoError(
        'Password does not meet security requirements',
        CryptoErrorType.INVALID_PASSWORD,
        'WEAK_PASSWORD'
      );
    }

    let key: Buffer | null = null;
    // Hoisted so the catch block can scrub the plaintext if the operation
    // fails after the buffer is allocated (e.g. encryptData throws).
    let textBuffer: Buffer | null = null;
    try {
      // Generate salt and IV
      const salt = this.generateSecureRandom(this.saltLength);
      const iv = this.generateSecureRandom(this.ivLength);

      // Derive key from password (synchronous)
      key = this.deriveKeySync(finalPassword, salt);
      const sealing = this.prepareSeal(KDF_ID_PBKDF2_SHA256, key, salt, iv);
      key = sealing.key;

      textBuffer = Buffer.from(text, 'utf8');
      const { encrypted, tag } = this.encryptData(
        textBuffer,
        key,
        iv,
        sealing.aad
      );

      // Combine: header + salt + iv (+ commitment in v3) + tag + encrypted data
      const combined = Buffer.concat([sealing.front, tag, encrypted]);

      // Encode to base64url FIRST so we still have the bytes available, then
      // scrub every Buffer-backed view onto sensitive material. See the
      // matching block in `encryptText` for full rationale (Task 14).
      const encoded = combined.toString('base64url');
      this.secureClear(key);
      this.secureClear(textBuffer);
      this.secureClear(encrypted);
      this.secureClear(tag);
      this.secureClear(combined);

      return encoded;
    } catch (error) {
      // Scrub the plaintext buffer if it was allocated before the failure.
      if (textBuffer !== null) {
        this.secureClear(textBuffer);
      }
      if (key !== null) {
        this.secureClear(key);
      }
      if (error instanceof CryptoError) {
        throw error;
      }
      throw new CryptoError(
        `Synchronous text encryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.ENCRYPTION_FAILED,
        'SYNC_TEXT_ENCRYPTION_FAILED',
        { cause: error }
      );
    }
  }

  /**
   * Decrypt text with password (synchronous version)
   * @param encryptedText - Base64url encoded encrypted text (v0, v1 or v3 format)
   * @param password - Decryption password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @returns Decrypted text
   * @throws CryptoError if decryption fails, or, with `strictEncoding`, if the
   *   string is not canonical base64url (`INVALID_BASE64URL`)
   * @throws CryptoError `INVALID_INPUT` / `KEY_COMMITMENT_REQUIRED` if
   *   `requireKeyCommitment` is on and the text is not v3, as in `decryptBytes`
   */
  public decryptTextSync(encryptedText: string, password?: string): string {
    if (!encryptedText || typeof encryptedText !== 'string') {
      throw new CryptoError(
        'Encrypted text must be a non-empty string',
        CryptoErrorType.INVALID_INPUT,
        'INVALID_ENCRYPTED_TEXT'
      );
    }

    const finalPassword = this.resolvePassword(password);

    let key: Buffer | null = null;
    // Hoisted so the catch block can scrub the decrypted buffer if the
    // operation fails in the narrow window after decryptData returns.
    let decrypted: Buffer | null = null;
    // Hoisted for the same reason, as in `decryptText`.
    let combined: Buffer | null = null;
    try {
      // Decoded as in `decryptText`, `strictEncoding` included. The result is
      // wrapped as a view of the same memory, because the Node header helpers
      // below take only a `Buffer`; clearing `combined` clears both.
      const decoded = this.decodeEncryptedText(encryptedText);
      combined = Buffer.from(
        decoded.buffer,
        decoded.byteOffset,
        decoded.byteLength
      );

      // Detect the format (a header with v1 or v3 in it, or legacy v0).
      // With a header, the iteration count is read from it. For v0
      // ciphertexts (no header), fall back to the configured legacy
      // value (defaults to 100000 — what every old sync ciphertext used).
      let format: CiphertextFormat = 'v0';
      let bodyOffset: number;
      let pbkdf2Iterations: number = this.legacyPbkdf2Iterations;
      // Non-null exactly when the KDF parameters came from a header, which is
      // the only case the decrypt cost policy applies to. The legacy v0
      // fallback leaves it null and derives from trusted instance config.
      let headerKdfParams: KdfHeaderParams | null = null;

      if (hasMagic(combined)) {
        // See decryptText for the full magic-collision recovery rationale.
        // For the sync path, pbkdf2Iterations is already initialised to
        // this.legacyPbkdf2Iterations (the v0 default), so no reset is
        // needed in the catch block.
        try {
          const parsed = parseHeader(combined);
          const bodyFormat = this.bodyFormatOf(parsed);
          this.assertKdfMatches(parsed, KDF_ID_PBKDF2_SHA256);
          headerKdfParams = parsed.params;
          if (parsed.params.kind === 'pbkdf2-sha256') {
            pbkdf2Iterations = parsed.params.iterations;
          }
          bodyOffset = parsed.headerLen;
          // Last, so that no failure above leaves it set for the v0 retry.
          format = bodyFormat;
        } catch (headerParseErr) {
          if (this.legacyMode !== 'auto') {
            throw headerParseErr;
          }
          if (
            headerParseErr instanceof CryptoError &&
            headerParseErr.code === 'KDF_PARAMS_OUT_OF_BOUNDS'
          ) {
            throw headerParseErr;
          }
          // auto: v0 fallback — format stays 'v0';
          // pbkdf2Iterations stays at this.legacyPbkdf2Iterations.
          bodyOffset = 0;
        }
      } else {
        this.enforceLegacyMode();
        bodyOffset = 0;
      }

      // The format is settled on every branch above. Outside the try/catch, as
      // the cost policy below and for the same reason.
      this.assertCommitmentPolicy(format);

      // Refuse a header demanding more KDF work than this manager accepts,
      // before deriving a key. Nothing has been allocated beyond the decoded
      // input on this path: it is in-memory, so there is no handle, no output
      // directory and no temp file (unlike the two file paths, where both the
      // handle and the output directory precede this check). Placed OUTSIDE
      // the header-parse try/catch above: in `legacyMode: 'auto'` that catch
      // swallows a parse failure and retries the blob as v0, and a policy
      // rejection must never be swallowed that way. Being out here there is no
      // allowlist to remember. The `headerKdfParams` split is what decides
      // WHICH question is asked, not whether one is: header-derived
      // parameters are checked against the ceilings, and the headerless
      // fallback against the floors, because its cost is this instance's
      // own rather than attacker-supplied.
      if (headerKdfParams !== null) {
        this.assertDecryptKdfPolicy(headerKdfParams);
      } else {
        // No header, so the derivation about to happen would use this instance's
        // own fallback cost. A configured floor must bind there too, or an
        // attacker sidesteps it by simply stripping the header. Same position,
        // outside the header-parse try/catch, for the same reason.
        this.assertFallbackKdfMeetsFloor(KDF_ID_PBKDF2_SHA256);
      }

      // Validate minimum size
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

      // Extract components. Each is a subarray view over `combined` — they
      // share the same underlying memory, so clearing `combined` later
      // zeroes salt/iv/tag/encrypted in one go.
      const saltStart = bodyOffset;
      const ivStart = saltStart + this.saltLength;
      const ivEnd = ivStart + this.ivLength;
      const tagStart = ivEnd + commitmentLength;
      const dataStart = tagStart + this.tagLength;

      const salt = combined.subarray(saltStart, ivStart);
      const iv = combined.subarray(ivStart, ivEnd);
      const tag = combined.subarray(tagStart, dataStart);
      const encrypted = combined.subarray(dataStart);

      // Derive key from password (synchronous). Re-type any KDF failure to
      // DECRYPTION_FAILED — this is a decrypt op.
      try {
        key = this.deriveKeySync(finalPassword, salt, pbkdf2Iterations);
      } catch (err) {
        throw this.remapKdfErrorForDecryption(err);
      }

      const opening = this.prepareOpen(format, key, combined, bodyOffset);
      key = opening.key;
      try {
        decrypted = this.decryptData(encrypted, key, iv, tag, opening.aad);
      } catch (error) {
        throw format === 'v3' ? authenticationFailed() : error;
      }
      const result = decrypted.toString('utf8');

      // Clear sensitive data from memory. `combined` is cleared *after*
      // decryption: the subarrays salt/iv/tag/encrypted are views over it,
      // so doing this earlier would corrupt the inputs to decryptData. The
      // V8 string `result` is GC-managed and cannot be scrubbed; see
      // secureClear's JSDoc for the limitations.
      this.secureClear(key);
      this.secureClear(decrypted);
      this.secureClear(combined);

      return result;
    } catch (error) {
      // Scrub the decrypted buffer if it was allocated before the failure.
      if (decrypted !== null) {
        this.secureClear(decrypted);
      }
      if (combined !== null) {
        this.secureClear(combined);
      }
      if (key !== null) {
        this.secureClear(key);
      }
      if (error instanceof CryptoError) {
        throw error;
      }
      throw new CryptoError(
        `Synchronous text decryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        CryptoErrorType.DECRYPTION_FAILED,
        'SYNC_TEXT_DECRYPTION_FAILED',
        { cause: error }
      );
    }
  }

  /**
   * Encrypt file with password (streaming for large files). Produces v1 format,
   * or v3 with the `keyCommitment` option.
   *
   * Output is written to a sibling temp file (`${outputPath}.<random>.tmp`, with a
   * very long name shortened) and atomically renamed to `outputPath` only on success. Readers of
   * `outputPath` therefore do not observe a half-written ciphertext (on Windows,
   * if the rename fails, the data is copied instead, which is not atomic), and a
   * failure before the rename leaves `outputPath` as it was. Both paths are used
   * as given: nothing here calls `validatePath`. The temp
   * file is flushed to the disk before the rename. A new output follows the
   * umask; one that replaces a regular file of the same user keeps that file's
   * permissions. README "Output files" and "Node's permission model" have the
   * exact rules.
   *
   * **Progress reporting:** if a `progress` callback is supplied, it is
   * invoked once with `(0, totalBytes)` before any plaintext is read, then
   * once per chunk read from the input with `(bytesProcessed, totalBytes)`
   * (where `bytesProcessed` is the cumulative count of plaintext bytes
   * consumed from the input file), and finally once with
   * `(totalBytes, totalBytes)` after the rename to `outputPath`.
   * `totalBytes` equals the input file size in bytes. If the callback
   * throws, the throw aborts the encryption — the temp file is cleaned up
   * and the error propagates to the caller. A throw in the last call,
   * made after the rename, propagates too, but the new output is then already
   * in place. See {@link ProgressCallback}.
   *
   * @example
   * ```typescript
   * await crypto.encryptFile(
   *   'input.txt',
   *   'output.enc',
   *   password,
   *   (processed, total) => {
   *     const pct = total === 0 ? 100 : Math.round((processed / total) * 100);
   *     console.log(`encrypt ${pct}% (${processed}/${total} bytes)`);
   *   }
   * );
   * ```
   *
   * @param inputPath - Input file path
   * @param outputPath - Output file path
   * @param password - Encryption password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @param progress - Optional progress callback. A throw propagates; see
   *   "Progress reporting" above. Anything else than a function or `undefined`
   *   is refused with `INVALID_INPUT` / `INVALID_PROGRESS`.
   * @throws CryptoError if encryption fails
   * @throws CryptoError `FILE_ERROR` / `INPUT_FILE_NOT_REGULAR` if `inputPath`
   *   can be opened but is not a regular file: a device, a named pipe, a
   *   directory. Checked before any key derivation.
   * @throws CryptoError `FILE_ERROR` / `OUTPUT_FILE_NOT_REGULAR` if there is a
   *   named pipe, a socket or a device at `outputPath`. Checked before any key
   *   derivation.
   * @throws CryptoError `FILE_ERROR` / `OUTPUT_COPY_INCOMPLETE`, only on Windows, if
   *   `outputPath` may be half written. The temp file is the only complete version
   *   of the data and is kept: `leftoverPath` names it.
   * @throws CryptoError `FILE_ERROR` / `TEMP_FILE_NOT_REMOVED`, only on Windows, if
   *   the output is complete and the temp file could not be deleted. `leftoverPath`
   *   names it here too, and on every other `CryptoError` after which the temp file
   *   could not be deleted, except a v3 authentication failure and one that
   *   `progress` threw.
   * @throws CryptoError `FILE_ERROR` / `INPUT_FILE_CHANGED` if the file turns
   *   out longer or shorter than it was when it was opened, or its size was
   *   reported incorrectly. A change that keeps the size is not noticed, and data
   *   appended after the end has been read is not either: to encrypt a file that
   *   others may write to, encrypt a private copy.
   * @throws CryptoError `INVALID_INPUT` / `DATA_TOO_LARGE_FOR_GCM` if the
   *   plaintext exceeds `MAX_GCM_PLAINTEXT_BYTES` (NIST SP 800-38D section
   *   5.2.1.1). There is no opt-out; past that bound AES-GCM's block counter
   *   wraps and the ciphertext has neither confidentiality nor authenticity.
   */
  public async encryptFile(
    inputPath: string,
    outputPath: string,
    password?: string,
    progress?: ProgressCallback
  ): Promise<void> {
    if (
      !inputPath ||
      typeof inputPath !== 'string' ||
      !outputPath ||
      typeof outputPath !== 'string'
    ) {
      throw new CryptoError(
        'Input path and output path are required',
        CryptoErrorType.INVALID_INPUT,
        'MISSING_REQUIRED_PARAMS'
      );
    }

    const finalPassword = this.resolvePassword(password);

    // Validate password strength
    if (!this.validatePassword(finalPassword)) {
      throw new CryptoError(
        'Password does not meet security requirements',
        CryptoErrorType.INVALID_PASSWORD,
        'WEAK_PASSWORD'
      );
    }

    assertProgressCallback(progress);

    // Set when the temp file is opened, cleared when it has become the output.
    let temp: TempOutput | null = null;
    let key: Buffer | null = null;
    const watch = new ProgressWatch(progress);

    // Assigned from the input handle's own `stat()` below; read again after
    // the handle has been closed for the final progress event.
    let totalBytes: number;

    try {
      // Open the input exactly once; this is the same descriptor the body
      // stream reads from below. A missing file and anything that is not a
      // regular file are refused here, before any other work.
      const { fileHandle, size } = await this.openInputHandle(inputPath);

      try {
        // Taken from the OPEN handle, not a second name lookup: same inode, no
        // intervening rename/replace. The progress callback then receives a
        // stable `totalBytes` for every event, and `sizeGuard` below holds the
        // body to it.
        totalBytes = size;

        // Refuse an oversized input the moment its size is known — before the
        // output directory is created, before the temp path is built, before
        // the KDF runs and before any cipher exists. The whole file is one
        // AES-GCM invocation, so the NIST SP 800-38D bound applies to it as a
        // whole; past it the block counter wraps. No opt-out.
        assertGcmPlaintextLimit(totalBytes, 'DATA_TOO_LARGE_FOR_GCM');

        assertReplaceable(outputPath);

        // Ensure output directory exists
        const outputDir = dirname(outputPath);
        if (mustCreateFolder(outputDir)) {
          try {
            await mkdir(outputDir, { recursive: true, mode: undefined });
          } catch (dirError) {
            throw new CryptoError(
              `Cannot create output directory: ${dirError instanceof Error ? dirError.message : 'Unknown error'}`,
              CryptoErrorType.FILE_ERROR,
              'OUTPUT_DIR_CREATION_FAILED',
              { cause: dirError }
            );
          }
        }

        // Allocate a sibling temp path; we only rename to outputPath on success.
        const tempPath = this.buildTempOutputPath(outputPath);

        // Generate salt and IV
        const salt = this.generateSecureRandom(this.saltLength);
        const iv = this.generateSecureRandom(this.ivLength);

        // Derive key from password
        key = await this.deriveKey(finalPassword, salt);
        const sealing = this.prepareSeal(KDF_ID_ARGON2ID, key, salt, iv);
        key = sealing.key;

        // Emit an initial 0/total event so callers can prime UI even on
        // empty files (where the data event never fires). We invoke this
        // BEFORE opening the temp output file: a throwing callback at this
        // point would otherwise leave the write-stream's underlying file
        // descriptor open, which on Windows keeps the catch block from
        // deleting the temp file.
        watch.report(0, totalBytes);
        watch.throwIfCancelled();

        const cipher = createGcmCipher(key, iv);
        cipher.setAAD(sealing.aad);

        // Open the temp output file once and stream everything through it.
        temp = openTempOutput(tempPath, outputPath, undefined);
        const outputStream = temp.stream;

        // Persistent stream-error guard for the lifetime of this operation.
        // Records the first stream 'error' event so subsequent writeChunk
        // calls fail fast, and rejects any writeChunk that is currently
        // waiting for 'drain' (so the promise never hangs). Multiple 'error'
        // listeners on a stream are fine — pipeline() attaches its own and
        // they coexist independently.
        let streamError: Error | null = null;
        let pendingChunkReject: ((err: Error) => void) | null = null;
        const onStreamError = (err: Error): void => {
          streamError = err;
          if (pendingChunkReject !== null) {
            const rej = pendingChunkReject;
            pendingChunkReject = null;
            rej(err);
          }
        };
        outputStream.on('error', onStreamError);

        // Helper to await a single write that may apply backpressure. We need
        // this for the front ([header][salt][iv], in v3 the commitment) and for the
        // trailing auth tag — pipeline() handles the body for us but it
        // doesn't know about these out-of-band writes.
        //
        // Guarantees: the promise settles exactly once (idempotent
        // settleOnce guard); all transient 'drain' listeners are removed on
        // settle; a stream 'error' always rejects rather than crashing the
        // process (unhandled-error) or hanging (drain never fires after an
        // error). The ok===true path no longer resolves synchronously before
        // the write callback — that was the root cause of the silent-drop bug.
        const writeChunk = (chunk: Buffer): Promise<void> =>
          new Promise<void>((resolve, reject) => {
            // Fail fast if the stream already errored before this call.
            if (streamError !== null) {
              reject(streamError);
              return;
            }

            let settled = false;
            let drainListener: (() => void) | null = null;

            const settleOnce = (err?: Error | null): void => {
              if (settled) return;
              settled = true;
              // Deregister from the stream-level error handler.
              pendingChunkReject = null;
              // Remove any 'drain' listener (safe no-op if already fired
              // or never registered).
              if (drainListener !== null) {
                outputStream.removeListener('drain', drainListener);
                drainListener = null;
              }
              if (err) reject(err);
              else resolve();
            };

            // Register so onStreamError can settle us if the stream errors
            // while we are waiting for the write callback or for 'drain'.
            pendingChunkReject = (err): void => settleOnce(err);

            const ok = outputStream.write(chunk, err => {
              // Write callback fires when this chunk's data has been
              // processed. For ok===true: sole settlement path. For
              // ok===false: drain may have already settled us (idempotent).
              settleOnce(err ?? null);
            });

            if (!ok) {
              // Backpressured: resolve as soon as the buffer drains so the
              // producer can resume without waiting for the write callback
              // (which arrives after drain). The write callback's
              // settleOnce call is then a no-op.
              drainListener = (): void => settleOnce(null);
              outputStream.once('drain', drainListener);
            }
            // ok===true: the write callback (above) handles settlement.
            // We deliberately do NOT call resolve() here synchronously —
            // that was the bug: resolving before the callback meant a
            // subsequent write-callback error was silently dropped, and
            // the stream 'error' event went unhandled (process crash).
          });

        try {
          await writeChunk(sealing.front);

          // The first event may have been rejected since. Do not start to read.
          watch.throwIfCancelled();

          // Body: stream input -> size guard -> cipher -> output. Guard and
          // cipher are Transforms, so pipeline() handles backpressure and will
          // reject if any stage errors out, leaving the temp file truncated (we
          // delete it below).
          //
          // The read stream has no end: it reads until the file does. The guard
          // is what keeps a file that grew, or whose size was wrong, from going
          // past the size checked against the AES-GCM bound, and what notices
          // one that shrank.
          //
          // The stream reads from the handle we already opened, so the bytes
          // encrypted are the bytes of the inode we stat'd — a second
          // `createReadStream(inputPath)` would re-resolve the name and could
          // land on a different file. `start: 0` is explicit and load-bearing:
          // a bare `createReadStream()` reads from the handle's CURRENT
          // position, so any non-positional read added above this line in
          // future would silently truncate the plaintext.
          const inputStream = openReadStream(fileHandle, { start: 0 });

          // Counted on the readable side (plaintext bytes consumed), because
          // that is what callers expect ("how much of MY file have you
          // processed").
          watch.follow(inputStream, 0, totalBytes);

          await pipeline(
            inputStream,
            sizeGuard(totalBytes, inputPath),
            cipher,
            outputStream,
            { end: false, signal: undefined }
          );
          // The pipeline can succeed although the call was cancelled, if it had
          // read everything by then.
          watch.throwIfCancelled();
          assertStreamDrained(cipher);

          // Trailing auth tag.
          await writeChunk(cipher.getAuthTag());

          await keepExistingMode(temp, outputPath);
        } catch (error) {
          // Decided here and not later: a rejection that arrives while the files
          // are closed below must not replace the failure.
          throw watch.firstOf(error);
        } finally {
          // Close without rejecting — a close/flush error is captured by
          // onStreamError and re-thrown below. The listener has to stay until
          // then: the flush runs after the stream has finished writing.
          await closeTempOutput(temp);
          // Remove the persistent error listener now that the stream is
          // closed — prevents a dangling reference on the (now-closed)
          // stream object.
          outputStream.removeListener('error', onStreamError);
        }

        // Surface any stream error captured by onStreamError that was not
        // already thrown by writeChunk or pipeline, such as a failed fsync
        // (on the success path streamError is null — no-op).
        if (streamError !== null) {
          throw watch.firstOf(streamError);
        }
      } finally {
        // Unconditional, not conditional on whether a stream was created.
        // `FileHandle.close()` is idempotent — after the body stream ends
        // with the default `autoClose: true` the handle already reports
        // `fd === -1`, so this issues no second `close(2)` and cannot touch
        // a recycled descriptor. Skipping the close whenever a stream exists
        // would instead LEAK the descriptor in the case where a stream is
        // constructed but never consumed or destroyed: `autoClose` only fires
        // on `end`/`error`, and neither happens then. Every early throw above
        // — DATA_TOO_LARGE_FOR_GCM, OUTPUT_DIR_CREATION_FAILED, a KDF failure,
        // a throwing progress callback — lands here too.
        //
        // Best-effort, exactly like `closeSync(inputFd)` in `encryptFileSync`:
        // the input is read-only and, on the success path, every byte has
        // already been encrypted, authenticated and written, so a rare
        // EIO/EBADF here must not (a) skip the `atomicRename` below and send
        // the outer catch to `removeTemp`, destroying a complete
        // ciphertext, or (b) replace an exception that is already in flight —
        // a throw in a `finally` supersedes the current one.
        try {
          await fileHandle.close();
        } catch {
          // ignore — benign close failure on a read-only input handle
        }
      }

      // Atomically promote the temp file to the final output path. The last
      // chance to honour a cancel: nothing may wait between these two lines. If
      // the rename fails, that is reported and not a cancel that came meanwhile:
      // on Windows the copy that replaces it may have damaged the output.
      watch.throwIfCancelled();
      await this.atomicRename(temp, outputPath);
      temp = null;

      // Final progress event: every byte of plaintext has now been encrypted,
      // authenticated, written and fsync'd, and the file has been renamed to
      // outputPath. We emit this AFTER the rename so callers seeing 100% know
      // the canonical destination is fully populated.
      this.invokeProgress(progress, totalBytes, totalBytes);

      // Clear sensitive data
      this.secureClear(key);
    } catch (error) {
      if (key !== null) {
        this.secureClear(key);
      }
      // Clean up the temp file if we created one (a file that was already there
      // under its name is not ours). Never touch the final outputPath: before
      // the rename it is what the caller had there, or nothing; after it (the
      // last progress call threw) it is the complete new output. Only a
      // Windows copy fallback that failed halfway leaves something else, and
      // then the temp file is kept.
      const leftover = temp?.removable ? await removeTemp(temp) : undefined;

      // What the progress callback threw goes back to the caller as it is, so
      // that they recognise it. Asked first: `instanceof` looks at the value,
      // and it can be one that cannot be looked at. Any other error that is not
      // a CryptoError is wrapped.
      if (isProgressThrow(error)) {
        throw error;
      }
      throw withLeftover(
        error instanceof CryptoError
          ? error
          : new CryptoError(
              `File encryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
              CryptoErrorType.ENCRYPTION_FAILED,
              'FILE_ENCRYPTION_FAILED',
              { cause: error }
            ),
        leftover
      );
    }
  }

  /**
   * Decrypt file with password (streaming for large files). Accepts v1, v3 and
   * legacy v0 (subject to `legacyMode`) ciphertext files, and only v3 with the
   * `requireKeyCommitment` option.
   *
   * Reads only the small metadata regions (header, salt, IV, in v3 the
   * commitment, trailing tag) eagerly via direct file-handle reads, then streams the body of the
   * ciphertext through a `Decipher` to a sibling temp file. On successful
   * `decipher.final()` (which authenticates the GCM tag), the temp file is
   * renamed to `outputPath` (see `encryptFile` for how Windows differs). The
   * full ciphertext is never held in memory at once, so this works for arbitrarily large files.
   *
   * **Permissions (POSIX):** the temp file and a new output are readable by
   * their owner only (at most `0600`). An output that replaces a
   * regular file of the same user takes over that file's permissions, once the
   * tag has been verified. It does not if that file is the input itself, because
   * those are the permissions of a ciphertext, or under Node's permission model.
   * The temp file is flushed to the disk before the rename. README "Output files"
   * and "Node's permission model" have the exact rules.
   *
   * **Progress reporting:** if a `progress` callback is supplied, it is
   * invoked once with `(0, totalBytes)` before the body stream starts, then
   * once per body chunk with `(bytesProcessed, totalBytes)` (where
   * `bytesProcessed` is the cumulative count of CIPHERTEXT bytes consumed
   * from the input file — i.e. the front matter and the trailing tag plus the
   * body bytes fed through the decipher), and finally once with
   * `(totalBytes, totalBytes)` after authentication and rename succeed.
   * `totalBytes` equals the input ciphertext file size in bytes (including
   * the header / salt / iv / auth tag overhead, and in v3 the commitment). If
   * the callback throws,
   * the throw aborts decryption — the temp file is cleaned up and the
   * error propagates to the caller. A throw in the last call, made after the
   * rename, propagates too, but the new output is then already in place. See
   * {@link ProgressCallback}.
   *
   * @example
   * ```typescript
   * await crypto.decryptFile(
   *   'output.enc',
   *   'decrypted.txt',
   *   password,
   *   (processed, total) => {
   *     console.log(`decrypt ${processed}/${total} bytes`);
   *   }
   * );
   * ```
   *
   * @param inputPath - Input file path
   * @param outputPath - Output file path
   * @param password - Decryption password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @param progress - Optional progress callback. A throw propagates; see
   *   "Progress reporting" above. Anything else than a function or `undefined`
   *   is refused with `INVALID_INPUT` / `INVALID_PROGRESS`.
   * @throws CryptoError if decryption fails. A v3 file that cannot be
   *   authenticated gives `DECRYPTION_FAILED`, whether the password is wrong or
   *   the file was changed.
   * @throws CryptoError `INVALID_INPUT` / `KEY_COMMITMENT_REQUIRED` if
   *   `requireKeyCommitment` is on and the file is not v3, as in `decryptBytes`.
   *   Checked before any key derivation and before a temp file exists.
   * @throws CryptoError `FILE_ERROR` / `INPUT_FILE_NOT_REGULAR` if `inputPath`
   *   can be opened but is not a regular file: a device, a named pipe, a
   *   directory. Checked before any key derivation.
   * @throws CryptoError `FILE_ERROR` / `OUTPUT_FILE_NOT_REGULAR` if there is a
   *   named pipe, a socket or a device at `outputPath`. Checked before any key
   *   derivation.
   * @throws CryptoError `FILE_ERROR` / `OUTPUT_COPY_INCOMPLETE`, only on Windows, if
   *   `outputPath` may be half written. The temp file is the only complete version
   *   of the data and is kept: `leftoverPath` names it.
   * @throws CryptoError `FILE_ERROR` / `TEMP_FILE_NOT_REMOVED`, only on Windows, if
   *   the output is complete and the temp file could not be deleted. `leftoverPath`
   *   names it here too, and on every other `CryptoError` after which the temp file
   *   could not be deleted, except a v3 authentication failure and one that
   *   `progress` threw.
   * @throws CryptoError `INVALID_INPUT` / `DATA_TOO_LARGE_FOR_GCM` if the
   *   ciphertext body exceeds `MAX_GCM_PLAINTEXT_BYTES` (NIST SP 800-38D
   *   section 5.2.1.1) — such a body could only come from a counter-wrapped,
   *   already-broken encryption. Checked before any key derivation.
   */
  public async decryptFile(
    inputPath: string,
    outputPath: string,
    password?: string,
    progress?: ProgressCallback
  ): Promise<void> {
    if (
      !inputPath ||
      typeof inputPath !== 'string' ||
      !outputPath ||
      typeof outputPath !== 'string'
    ) {
      throw new CryptoError(
        'Input path and output path are required',
        CryptoErrorType.INVALID_INPUT,
        'MISSING_REQUIRED_PARAMS'
      );
    }

    const finalPassword = this.resolvePassword(password);

    assertProgressCallback(progress);

    // Set when the temp file is opened, cleared when it has become the output.
    let temp: TempOutput | null = null;
    let key: Buffer | null = null;
    const watch = new ProgressWatch(progress);

    // All assigned inside the input-handle block below and read after it has
    // been closed (the final progress event and the key/salt/iv/tag scrub).
    let totalSize: number;
    let salt: Buffer;
    let iv: Buffer;
    let tag: Buffer;

    try {
      // Open the input exactly once, up front. Every read below — the front
      // matter, the trailing tag, and the ciphertext body — is served from
      // THIS handle, so the bytes authenticated are the bytes of the inode
      // whose header was parsed.
      //
      // This comes before the output directory is created, so an input that is
      // missing or not a regular file aborts without creating any directory.
      const { fileHandle, size, identity } =
        await this.openInputHandle(inputPath);
      totalSize = size;

      let format: CiphertextFormat = 'v0';
      let formatHeaderLen: number;
      // Non-null exactly when the KDF parameters came from a header, which is
      // the only case the decrypt cost policy applies to. The legacy v0
      // fallback leaves it null and derives from trusted instance config.
      let headerKdfParams: KdfHeaderParams | null = null;
      let argonOverrides:
        | { memoryCost: number; timeCost: number; parallelism: number }
        | undefined;
      try {
        assertReplaceable(outputPath);

        // Ensure output directory exists
        const outputDir = dirname(outputPath);
        if (mustCreateFolder(outputDir)) {
          try {
            await mkdir(outputDir, { recursive: true, mode: undefined });
          } catch (dirError) {
            throw new CryptoError(
              `Cannot create output directory: ${dirError instanceof Error ? dirError.message : 'Unknown error'}`,
              CryptoErrorType.FILE_ERROR,
              'OUTPUT_DIR_CREATION_FAILED',
              { cause: dirError }
            );
          }
        }

        // Read just the metadata regions of the file (header + salt + iv, in v3
        // also the commitment, at the front, auth tag at the back) without
        // loading the body.

        // Step 1: peek at the first MAGIC_LENGTH bytes to determine format.
        // We then read whatever else we need based on format version. To
        // reduce syscalls, just read the largest possible front-matter in
        // one shot (that of v3, 98 bytes) when the file is large enough,
        // otherwise read what's available and detect short files.
        const maxFrontLen =
          HEADER_LENGTH + this.saltLength + this.ivLength + COMMITMENT_LENGTH;
        const frontReadLen = Math.min(maxFrontLen, totalSize);
        const front = Buffer.alloc(frontReadLen);
        if (frontReadLen > 0) {
          const { bytesRead: frontBytesRead } = await fileHandle.read(
            front,
            0,
            frontReadLen,
            0
          );
          if (frontBytesRead !== frontReadLen) {
            throw new CryptoError(
              'Failed to read full file header region',
              CryptoErrorType.INVALID_INPUT,
              'INVALID_ENCRYPTED_FILE_SIZE'
            );
          }
        }

        if (hasMagic(front)) {
          // See decryptText for the full magic-collision recovery rationale.
          try {
            if (front.length < HEADER_LENGTH) {
              throw new CryptoError(
                'File is too small to contain a valid header',
                CryptoErrorType.INVALID_INPUT,
                'INVALID_ENCRYPTED_FILE_SIZE'
              );
            }
            const parsed = parseHeader(front);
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
            formatHeaderLen = parsed.headerLen;
            // Last, so that no failure above leaves it set for the v0 retry.
            format = bodyFormat;
          } catch (headerParseErr) {
            if (this.legacyMode !== 'auto') {
              throw headerParseErr;
            }
            if (
              headerParseErr instanceof CryptoError &&
              headerParseErr.code === 'KDF_PARAMS_OUT_OF_BOUNDS'
            ) {
              throw headerParseErr;
            }
            // auto: v0 fallback — format stays 'v0';
            // argonOverrides stays undefined.
            formatHeaderLen = 0;
          }
        } else {
          this.enforceLegacyMode();
          formatHeaderLen = 0;
        }

        // The format is settled on every branch above. Outside the try/catch,
        // as the cost policy below and for the same reason.
        this.assertCommitmentPolicy(format);

        // Refuse a header demanding more KDF work than this manager accepts,
        // before deriving a key and before any temp file exists. Note what does
        // NOT precede it on the two file paths: the input handle is already open
        // and the output DIRECTORY may already have been created, because both
        // happen before the header is read. Neither is moved, because the
        // open-once discipline and the existing failure ordering depend on it.
        // Placed OUTSIDE the header-parse try/catch above: in `legacyMode: 'auto'` that catch
        // swallows a parse failure and retries the blob as v0, and a policy
        // rejection must never be swallowed that way. Being out here there is no
        // allowlist to remember. The `headerKdfParams` split is what decides
        // WHICH question is asked, not whether one is: header-derived
        // parameters are checked against the ceilings, and the headerless
        // fallback against the floors, because its cost is this instance's
        // own rather than attacker-supplied.
        if (headerKdfParams !== null) {
          this.assertDecryptKdfPolicy(headerKdfParams);
        } else {
          // No header, so the derivation about to happen would use this instance's
          // own fallback cost. A configured floor must bind there too, or an
          // attacker sidesteps it by simply stripping the header. Same position,
          // outside the header-parse try/catch, for the same reason.
          this.assertFallbackKdfMeetsFloor(KDF_ID_ARGON2ID);
        }

        // Validate the file is at least large enough for the metadata before
        // and after the body.
        const ivEnd = formatHeaderLen + this.saltLength + this.ivLength;
        const bodyStart = ivEnd + (format === 'v3' ? COMMITMENT_LENGTH : 0);
        const minSize = bodyStart + this.tagLength;
        if (totalSize < minSize) {
          throw new CryptoError(
            'File is too small to be a valid encrypted file',
            CryptoErrorType.INVALID_INPUT,
            'INVALID_ENCRYPTED_FILE_SIZE'
          );
        }

        // Slice salt and iv out of the front buffer (we always read enough
        // to cover both for a valid file). Copy into independent Buffers so
        // we own the memory and can scrub it later.
        salt = Buffer.from(
          front.subarray(formatHeaderLen, formatHeaderLen + this.saltLength)
        );
        iv = Buffer.from(
          front.subarray(formatHeaderLen + this.saltLength, ivEnd)
        );

        // Step 2: read the trailing auth tag.
        tag = Buffer.alloc(this.tagLength);
        const tagOffset = totalSize - this.tagLength;
        const { bytesRead: tagBytesRead } = await fileHandle.read(
          tag,
          0,
          this.tagLength,
          tagOffset
        );
        if (tagBytesRead !== this.tagLength) {
          throw new CryptoError(
            'Failed to read full auth tag from file',
            CryptoErrorType.INVALID_INPUT,
            'INVALID_ENCRYPTED_FILE_SIZE'
          );
        }

        // Compute the byte range of the ciphertext body.
        const bodyEnd = totalSize - this.tagLength; // exclusive
        const bodyLen = bodyEnd - bodyStart;

        // Refuse an oversized ciphertext body. This sits ahead of `deriveKey`,
        // `buildTempOutputPath` and `createDecipheriv`, so nothing expensive or
        // observable has happened yet. A body this large could only have been
        // produced by a counter-wrapped (already broken) encryption.
        assertGcmPlaintextLimit(bodyLen, 'DATA_TOO_LARGE_FOR_GCM');

        // Derive key from password (use the embedded params if there are any). Re-type any
        // KDF failure to DECRYPTION_FAILED — this is a decrypt op.
        try {
          key = await this.deriveKey(finalPassword, salt, argonOverrides);
        } catch (err) {
          throw this.remapKdfErrorForDecryption(err);
        }
        const opening = this.prepareOpen(format, key, front, formatHeaderLen);
        key = opening.key;

        // Allocate a sibling temp path; only rename on success.
        const tempPath = this.buildTempOutputPath(outputPath);

        // Create the decipher and bind AAD and auth tag BEFORE writing any
        // ciphertext to it. The tag is read from the trailing bytes of the
        // input but must be set before decipher.update() so that a tampered
        // body fails authentication at decipher.final().
        const decipher = createGcmDecipher(key, iv);
        decipher.setAAD(opening.aad);
        decipher.setAuthTag(tag);

        // Initial progress event — a literal `(0, totalSize)` start sentinel,
        // matching the `decryptFileSync` contract. The metadata bytes
        // (everything but the body) have already been read off disk by this
        // point, but we report `0` so callers can use the first event as a
        // deterministic start marker; per-chunk events (via the `data` event
        // on the body read stream) report `consumedFrontAndTag + bodyConsumed`
        // bytes, and the final event reports `(totalSize, totalSize)`.
        const consumedFrontAndTag =
          bodyStart + this.tagLength; /* bytes already read from input */
        watch.report(0, totalSize);
        watch.throwIfCancelled();

        // Stream the body bytes through the decipher into the temp file. We
        // bound the read to [bodyStart, bodyEnd) so the trailing tag is not
        // fed back into update(). For empty bodies (bodyLen === 0) we skip
        // the read stream and just call decipher.final() to authenticate.
        temp = openTempOutput(tempPath, outputPath, PRIVATE_FILE_MODE);
        const outputStream = temp.stream;

        // Persistent stream-error guard for the output stream's lifetime.
        // Without this, an 'error' event on outputStream with no listener
        // (e.g. a failed file-open when tempPath's parent is actually a
        // regular file → ENOTDIR) causes Node to raise ERR_UNHANDLED_ERROR
        // and crash the host process. With the listener, the error is
        // captured in streamError and re-thrown explicitly after the finally
        // so the outer catch can clean up the temp file and wrap it as
        // FILE_DECRYPTION_FAILED. This mirrors the onStreamError guard that
        // encryptFile has had since v1.4.0 (Phase 2 of the v1.4.0 plan).
        let streamError: Error | null = null;
        const onStreamError = (err: Error): void => {
          if (streamError === null) streamError = err;
        };
        outputStream.on('error', onStreamError);

        try {
          if (bodyLen > 0) {
            // Stream the body from the SAME handle the header and tag were
            // read from — no second name resolution, so the body cannot come
            // from a file that replaced `inputPath` mid-operation.
            const inputStream = openReadStream(fileHandle, {
              start: bodyStart,
              end: bodyEnd - 1, // createReadStream end is INCLUSIVE
            });

            // Counted in bytes of the ciphertext body. What was read before it is
            // already processed, so the value grows from `consumedFrontAndTag`
            // to `totalSize`.
            watch.follow(inputStream, consumedFrontAndTag, totalSize);

            const stage =
              format === 'v3' ? committedDecipherStage(decipher) : decipher;
            await pipeline(inputStream, stage, outputStream, {
              end: false,
              signal: undefined,
            });
            // As in `encryptFile`.
            watch.throwIfCancelled();
            assertStreamDrained(stage);
          } else {
            // Empty plaintext: still need to drive update()/final() to
            // verify the tag. decipher.update with zero bytes is safe;
            // calling final() may throw if the tag is invalid.
            const finalBuf = finishDecipher(decipher, format);
            if (finalBuf.length > 0) {
              await new Promise<void>((resolve, reject) => {
                outputStream.write(finalBuf, err => {
                  if (err) reject(err);
                  else resolve();
                });
              });
            }
          }

          // The tag has been verified: only now may the permissions widen.
          await keepExistingMode(temp, outputPath, identity);
        } catch (error) {
          // As in `encryptFile`.
          throw watch.firstOf(error);
        } finally {
          // Close without rejecting — a close/flush error is captured by
          // onStreamError and re-thrown below. The listener has to stay until
          // then: the flush runs after the stream has finished writing.
          await closeTempOutput(temp);
          outputStream.removeListener('error', onStreamError);
        }

        // Surface a stream error captured by onStreamError that was not
        // already thrown by the body pipeline (e.g. a failed fsync, or a failed
        // temp-file open on the empty-body path where pipeline() is never
        // called).
        // On the success path streamError is null — this is a no-op.
        if (streamError !== null) {
          throw watch.firstOf(streamError);
        }
      } finally {
        // Unconditional, not conditional on whether the body stream was
        // created. `FileHandle.close()` is idempotent — once the stream has
        // ended with the default `autoClose: true` the handle already reports
        // `fd === -1`, so this issues no second `close(2)` and cannot touch a
        // recycled descriptor. Skipping the close whenever a stream exists
        // would instead LEAK the descriptor in the case where a stream is
        // constructed but never consumed or destroyed: `autoClose` only fires
        // on `end`/`error`, and neither happens then. It also covers the two
        // paths that create NO stream at all — the empty-body branch
        // (`bodyLen === 0`) and every early throw above (a short header read,
        // OUTPUT_DIR_CREATION_FAILED, a bad KDF parameter, a KDF failure).
        //
        // The close sits BEFORE the atomic rename below so the input
        // descriptor is released the moment the last byte is read, exactly as
        // it was when the body had its own stream.
        //
        // Best-effort, exactly like `closeSync(inputFd)` in `decryptFileSync`:
        // the input is read-only and, on the success path, authentication and
        // output writing have already succeeded, so a rare EIO/EBADF here must
        // not (a) skip the `atomicRename` below and send the outer catch to
        // `removeTemp`, destroying the validated plaintext, or
        // (b) replace an exception that is already in flight — most
        // importantly a GCM authentication failure, which the caller must see
        // as such and not as an I/O error.
        try {
          await fileHandle.close();
        } catch {
          // ignore — benign close failure on a read-only input handle
        }
      }

      // Atomic rename and scrub key material. As in `encryptFile`, nothing may
      // wait between these two lines.
      watch.throwIfCancelled();
      await this.atomicRename(temp, outputPath);
      temp = null;

      // Final progress event: every byte of input ciphertext has now been
      // consumed and the validated plaintext is at outputPath.
      this.invokeProgress(progress, totalSize, totalSize);

      this.secureClear(key);
      this.secureClear(salt);
      this.secureClear(iv);
      this.secureClear(tag);
    } catch (error) {
      if (key !== null) {
        this.secureClear(key);
      }
      // Clean up the temp file if we created one. We never touch
      // outputPath itself: after the rename it is the valid plaintext;
      // before it, it is what the caller had there, or nothing. For the
      // exception see `encryptFile`.
      const leftover = temp?.removable ? await removeTemp(temp) : undefined;

      // In this order, see `encryptFile`.
      if (isProgressThrow(error)) {
        throw error;
      }
      throw withLeftover(
        error instanceof CryptoError
          ? error
          : new CryptoError(
              `File decryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
              CryptoErrorType.DECRYPTION_FAILED,
              'FILE_DECRYPTION_FAILED',
              { cause: error }
            ),
        leftover
      );
    }
  }

  /**
   * Encrypt file with password (synchronous version). Produces v1 format, or v3
   * with the `keyCommitment` option.
   *
   * Output is written to a sibling temp file (`${outputPath}.<random>.tmp`, with a
   * very long name shortened) and renamed to `outputPath` only on success. Flushing it to the disk before
   * that, permissions and Windows are handled as in `encryptFile`.
   *
   * Reads the input in fixed 64 KiB chunks via `fs.readSync`, feeds each
   * chunk through `cipher.update()`, and writes the resulting ciphertext
   * chunk via `fs.writeFileSync(fd, ...)`. This keeps peak memory
   * proportional to the chunk size regardless of input file size —
   * matching the bounded-memory model already used by `decryptFileSync`.
   * The on-disk layout is `[header][salt][iv][ciphertext body][auth tag]`, in
   * v3 with the commitment behind the IV.
   *
   * **Progress reporting:** if a `progress` callback is supplied, it is
   * invoked once with `(0, totalBytes)` before encryption starts and once
   * with `(totalBytes, totalBytes)` after the temp file has been atomically
   * renamed to the canonical `outputPath`. No per-chunk events are emitted
   * — the two bracketing calls preserve the contract callers already depend
   * on. `totalBytes` equals the input file size in bytes. If the callback
   * throws in the first call, the throw aborts the operation. A throw in the
   * second one, made after the rename, propagates too, but the new output is
   * then already in place. See {@link ProgressCallback}.
   *
   * @example
   * ```typescript
   * crypto.encryptFileSync(
   *   'input.txt',
   *   'output.enc',
   *   password,
   *   (processed, total) => console.log(`${processed}/${total} bytes`)
   * );
   * ```
   *
   * @param inputPath - Input file path
   * @param outputPath - Output file path
   * @param password - Encryption password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @param progress - Optional progress callback. A throw propagates; see
   *   "Progress reporting" above. Anything else than a function or `undefined`
   *   is refused with `INVALID_INPUT` / `INVALID_PROGRESS`.
   * @throws CryptoError if encryption fails
   * @throws CryptoError `FILE_ERROR` / `INPUT_FILE_NOT_REGULAR` if `inputPath`
   *   can be opened but is not a regular file: a device, a named pipe, a
   *   directory. Checked before any key derivation.
   * @throws CryptoError `FILE_ERROR` / `OUTPUT_FILE_NOT_REGULAR` if there is a
   *   named pipe, a socket or a device at `outputPath`. Checked before any key
   *   derivation.
   * @throws CryptoError `FILE_ERROR` / `OUTPUT_COPY_INCOMPLETE`, only on Windows, if
   *   `outputPath` may be half written. The temp file is the only complete version
   *   of the data and is kept: `leftoverPath` names it.
   * @throws CryptoError `FILE_ERROR` / `TEMP_FILE_NOT_REMOVED`, only on Windows, if
   *   the output is complete and the temp file could not be deleted. `leftoverPath`
   *   names it here too, and on every other `CryptoError` after which the temp file
   *   could not be deleted, except a v3 authentication failure and one that
   *   `progress` threw.
   * @throws CryptoError `FILE_ERROR` / `INPUT_FILE_CHANGED` if the file turns
   *   out longer or shorter than it was when it was opened, or its size was
   *   reported incorrectly. A change that keeps the size is not noticed, and data
   *   appended after the end has been read is not either: to encrypt a file that
   *   others may write to, encrypt a private copy.
   * @throws CryptoError `INVALID_INPUT` / `DATA_TOO_LARGE_FOR_GCM` if the
   *   plaintext exceeds `MAX_GCM_PLAINTEXT_BYTES` (NIST SP 800-38D section
   *   5.2.1.1). There is no opt-out; past that bound AES-GCM's block counter
   *   wraps and the ciphertext has neither confidentiality nor authenticity.
   */
  public encryptFileSync(
    inputPath: string,
    outputPath: string,
    password?: string,
    progress?: ProgressCallback
  ): void {
    if (
      !inputPath ||
      typeof inputPath !== 'string' ||
      !outputPath ||
      typeof outputPath !== 'string'
    ) {
      throw new CryptoError(
        'Input path and output path are required',
        CryptoErrorType.INVALID_INPUT,
        'MISSING_REQUIRED_PARAMS'
      );
    }

    const finalPassword = this.resolvePassword(password);

    // Validate password strength
    if (!this.validatePassword(finalPassword)) {
      throw new CryptoError(
        'Password does not meet security requirements',
        CryptoErrorType.INVALID_PASSWORD,
        'WEAK_PASSWORD'
      );
    }

    assertProgressCallback(progress);

    // Set when the temp file exists, cleared when it has become the output.
    let temp: TempFile | null = null;
    let inputFd: number | null = null;
    let outputFd: number | null = null;
    let key: Buffer | null = null;
    // Hoisted so the catch block can scrub up to 64 KiB of plaintext if the
    // operation fails after the chunk buffer has been allocated. May be null
    // if the failure occurs before the allocation (early validation throws).
    let chunk: Buffer | null = null;

    try {
      // Open the input first: a missing file and anything that is not a
      // regular file are refused here, before any other work. The size is that
      // of the open descriptor — same inode, no intervening name lookup.
      const input = this.openInputSync(inputPath);
      inputFd = input.fd;
      const totalBytes = input.size;

      // Refuse an oversized input the moment its size is known — before the
      // output directory is created, before the temp path is built, before the
      // PBKDF2 KDF runs and before any cipher exists. See
      // {@link assertGcmPlaintextLimit}. No opt-out.
      assertGcmPlaintextLimit(totalBytes, 'DATA_TOO_LARGE_FOR_GCM');

      assertReplaceable(outputPath);

      // Ensure output directory exists
      const outputDir = dirname(outputPath);
      if (mustCreateFolder(outputDir)) {
        try {
          mkdirSync(outputDir, { recursive: true, mode: undefined });
        } catch (dirError) {
          throw new CryptoError(
            `Cannot create output directory: ${dirError instanceof Error ? dirError.message : 'Unknown error'}`,
            CryptoErrorType.FILE_ERROR,
            'OUTPUT_DIR_CREATION_FAILED',
            { cause: dirError }
          );
        }
      }

      // Initial progress event before the heavy work begins.
      this.invokeProgress(progress, 0, totalBytes);

      // Generate salt and IV
      const salt = this.generateSecureRandom(this.saltLength);
      const iv = this.generateSecureRandom(this.ivLength);

      // Derive key from password (synchronous)
      key = this.deriveKeySync(finalPassword, salt);
      const sealing = this.prepareSeal(KDF_ID_PBKDF2_SHA256, key, salt, iv);
      key = sealing.key;

      const cipher = createGcmCipher(key, iv);
      cipher.setAAD(sealing.aad);

      // Open the temp file for writing. (Input fd was opened at the top of
      // this try block to eliminate TOCTOU — it is already assigned above.)
      // A name that is taken is refused; `temp` is set after it, so that
      // what has the name is not deleted below.
      const tempPath = this.buildTempOutputPath(outputPath);
      const { flags, mode, restricted } = tempOpening(outputPath, undefined);
      outputFd = openSync(tempPath, flags, mode);
      temp = createdTempFile(tempPath, outputFd);

      // Everything in front of the body is written together; the ciphertext
      // body follows chunk by chunk, and the auth tag is appended last.
      writeFileSync(outputFd, sealing.front);

      // Stream the plaintext in fixed-size chunks. The reuse buffer keeps
      // peak memory proportional to the chunk size regardless of input size.
      chunk = Buffer.alloc(this.SYNC_ENCRYPT_CHUNK_SIZE);
      let inputOffset = 0;

      while (inputOffset < totalBytes) {
        const bytesToRead = Math.min(
          this.SYNC_ENCRYPT_CHUNK_SIZE,
          totalBytes - inputOffset
        );
        const bytesRead = readSync(inputFd, chunk, 0, bytesToRead, inputOffset);
        if (bytesRead <= 0) {
          // The file ended before the size it had when it was opened.
          throw inputFileChanged(inputPath);
        }
        const inSlice =
          bytesRead === chunk.length ? chunk : chunk.subarray(0, bytesRead);
        const outSlice = cipher.update(inSlice);
        if (outSlice.length > 0) {
          writeFileSync(outputFd, outSlice);
        }
        inputOffset += bytesRead;
      }

      // The loop stops at the size taken at the start, so ask for one byte more:
      // getting it means the file grew or its size was wrong, and the
      // ciphertext would silently lack the rest. It is read into `chunk`, which
      // is cleared on every way out, and never reaches the cipher.
      if (readSync(inputFd, chunk, 0, 1, totalBytes) > 0) {
        throw inputFileChanged(inputPath);
      }

      // Finalize the cipher — for AES-GCM this returns an empty Buffer
      // because CTR mode flushes on each update(), but we write it for
      // completeness in case mode changes.
      const finalBuf = cipher.final();
      if (finalBuf.length > 0) {
        writeFileSync(outputFd, finalBuf);
      }

      // Append the GCM auth tag. Must be called AFTER cipher.final().
      const tag = cipher.getAuthTag();
      writeFileSync(outputFd, tag);

      this.completeTempSync(outputFd, restricted, outputPath);

      // Close the output file BEFORE the rename so Windows lets us replace
      // the destination. The variable is cleared first: a close that fails has
      // freed the number all the same, and closing it again below could close
      // a file that another thread has opened since.
      const writtenFd = outputFd;
      outputFd = null;
      closeSync(writtenFd);

      // Close the input fd (holding it open through the rename is
      // unnecessary). A failure here is benign — the input is read-only
      // and all crypto + output writing has already succeeded; only an
      // outputFd close failure (above) can indicate unflushed or corrupt
      // output. Wrap best-effort so a rare EIO/EBADF cannot discard the
      // completed temp file.
      try {
        closeSync(inputFd);
      } catch {
        // ignore — benign close failure on read-only input fd
      }
      inputFd = null;

      // Atomic rename — final outputPath now reflects the full ciphertext.
      this.atomicRenameSync(temp, outputPath);
      temp = null;

      // Final progress event after the rename has succeeded.
      this.invokeProgress(progress, totalBytes, totalBytes);

      // Scrub the plaintext reuse buffer and the derived key.
      this.secureClear(chunk);
      this.secureClear(key);
    } catch (error) {
      // Scrub the plaintext reuse buffer if it was allocated before the
      // failure — it may hold up to 64 KiB of user plaintext in heap.
      if (chunk !== null) {
        this.secureClear(chunk);
      }
      if (key !== null) {
        this.secureClear(key);
      }
      // Make sure we drop any open file descriptors before unlinking.
      if (outputFd !== null) {
        try {
          closeSync(outputFd);
        } catch {
          // ignore
        }
      }
      if (inputFd !== null) {
        try {
          closeSync(inputFd);
        } catch {
          // ignore
        }
      }
      // Clean up the temp file. Never touch outputPath: before the rename it
      // is what the caller had there, or nothing; after it (the last progress
      // call threw) it is the complete new output. For the exception see
      // `encryptFile`.
      const leftover = temp?.removable ? removeTempSync(temp) : undefined;

      // In this order, see `encryptFile`.
      if (isProgressThrow(error)) {
        throw error;
      }
      throw withLeftover(
        error instanceof CryptoError
          ? error
          : new CryptoError(
              `Synchronous file encryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
              CryptoErrorType.ENCRYPTION_FAILED,
              'SYNC_FILE_ENCRYPTION_FAILED',
              { cause: error }
            ),
        leftover
      );
    }
  }

  /**
   * Chunk size used by the synchronous streaming encryption path. Matches
   * `SYNC_DECRYPT_CHUNK_SIZE` and `fs.createReadStream`'s default
   * `highWaterMark` so the two sync I/O paths are symmetric.
   */
  private readonly SYNC_ENCRYPT_CHUNK_SIZE = 64 * 1024;

  /**
   * Chunk size used by the synchronous streaming decryption path. 64 KiB is
   * the same default that `fs.createReadStream` uses for highWaterMark, so
   * we get parity with the async path while keeping memory usage bounded.
   */
  private readonly SYNC_DECRYPT_CHUNK_SIZE = 64 * 1024;

  /**
   * Decrypt file with password (synchronous, streaming). Accepts v1, v3 and
   * legacy v0 (subject to `legacyMode`) ciphertext files, and only v3 with the
   * `requireKeyCommitment` option.
   *
   * Reads the file in fixed 64 KiB chunks via `fs.readSync`, feeds each
   * chunk through `decipher.update()`, and writes the resulting plaintext
   * chunk to a sibling temp file via `fs.writeFileSync(fd, ...)`. This keeps peak memory
   * proportional to the chunk size, regardless of input file size. The
   * temp file is renamed to `outputPath` only after
   * `decipher.final()` validates the GCM auth tag. Flushing it to the disk before
   * that, permissions and Windows are handled as in `decryptFile`.
   *
   * **Progress reporting:** if a `progress` callback is supplied, it is
   * invoked once with `(0, totalBytes)` before the body stream starts (a
   * "starting" sentinel — the metadata bytes have already been read off
   * disk by this point, but the callback gets a literal `0` so callers can
   * use it as a deterministic start marker), once per 64 KiB body chunk
   * during streaming with `(bytesProcessed, totalBytes)` where
   * `bytesProcessed` is the cumulative count of input ciphertext bytes
   * consumed so far (front matter + trailing tag + body bytes through this
   * chunk), and finally once with `(totalBytes, totalBytes)` after
   * authentication and rename succeed. `bytesProcessed` and `totalBytes`
   * are denominated in input ciphertext bytes (so consumers can compute a
   * single `processed/total` fraction without worrying about overhead). If
   * the callback throws, the throw aborts the operation. A throw in the last
   * call, made after the rename, propagates too, but the new output is then
   * already in place. See {@link ProgressCallback}.
   *
   * @example
   * ```typescript
   * crypto.decryptFileSync(
   *   'output.enc',
   *   'decrypted.txt',
   *   password,
   *   (processed, total) => console.log(`${processed}/${total} bytes`)
   * );
   * ```
   *
   * @param inputPath - Input file path
   * @param outputPath - Output file path
   * @param password - Decryption password; omit it or pass `undefined` to use
   *   the configured default passphrase (`''`, `null` and non-strings are
   *   refused with `INVALID_PASSWORD`)
   * @param progress - Optional progress callback. A throw propagates; see
   *   "Progress reporting" above. Anything else than a function or `undefined`
   *   is refused with `INVALID_INPUT` / `INVALID_PROGRESS`.
   * @throws CryptoError if decryption fails. A v3 file that cannot be
   *   authenticated gives `DECRYPTION_FAILED`, whether the password is wrong or
   *   the file was changed.
   * @throws CryptoError `INVALID_INPUT` / `KEY_COMMITMENT_REQUIRED` if
   *   `requireKeyCommitment` is on and the file is not v3, as in `decryptBytes`.
   *   Checked before any key derivation and before a temp file exists.
   * @throws CryptoError `FILE_ERROR` / `INPUT_FILE_NOT_REGULAR` if `inputPath`
   *   can be opened but is not a regular file: a device, a named pipe, a
   *   directory. Checked before any key derivation.
   * @throws CryptoError `FILE_ERROR` / `OUTPUT_FILE_NOT_REGULAR` if there is a
   *   named pipe, a socket or a device at `outputPath`. Checked before any key
   *   derivation.
   * @throws CryptoError `FILE_ERROR` / `OUTPUT_COPY_INCOMPLETE`, only on Windows, if
   *   `outputPath` may be half written. The temp file is the only complete version
   *   of the data and is kept: `leftoverPath` names it.
   * @throws CryptoError `FILE_ERROR` / `TEMP_FILE_NOT_REMOVED`, only on Windows, if
   *   the output is complete and the temp file could not be deleted. `leftoverPath`
   *   names it here too, and on every other `CryptoError` after which the temp file
   *   could not be deleted, except a v3 authentication failure and one that
   *   `progress` threw.
   * @throws CryptoError `INVALID_INPUT` / `DATA_TOO_LARGE_FOR_GCM` if the
   *   ciphertext body exceeds `MAX_GCM_PLAINTEXT_BYTES` (NIST SP 800-38D
   *   section 5.2.1.1) — such a body could only come from a counter-wrapped,
   *   already-broken encryption. Checked before any key derivation.
   */
  public decryptFileSync(
    inputPath: string,
    outputPath: string,
    password?: string,
    progress?: ProgressCallback
  ): void {
    if (
      !inputPath ||
      typeof inputPath !== 'string' ||
      !outputPath ||
      typeof outputPath !== 'string'
    ) {
      throw new CryptoError(
        'Input path and output path are required',
        CryptoErrorType.INVALID_INPUT,
        'MISSING_REQUIRED_PARAMS'
      );
    }

    const finalPassword = this.resolvePassword(password);

    assertProgressCallback(progress);

    // Set when the temp file exists, cleared when it has become the output.
    let temp: TempFile | null = null;
    let inputFd: number | null = null;
    let outputFd: number | null = null;
    let key: Buffer | null = null;
    // Hoisted so the catch block can clear it. It holds ciphertext, not
    // plaintext, and is cleared to match `encryptFileSync`.
    let chunk: Buffer | null = null;

    try {
      // Open the input first, so that one that is missing or not a regular file
      // aborts without creating any directory. The size is that of the open
      // descriptor (no second name lookup).
      const input = this.openInputSync(inputPath);
      inputFd = input.fd;
      const totalSize = input.size;

      assertReplaceable(outputPath);

      // Ensure output directory exists
      const outputDir = dirname(outputPath);
      if (mustCreateFolder(outputDir)) {
        try {
          mkdirSync(outputDir, { recursive: true, mode: undefined });
        } catch (dirError) {
          throw new CryptoError(
            `Cannot create output directory: ${dirError instanceof Error ? dirError.message : 'Unknown error'}`,
            CryptoErrorType.FILE_ERROR,
            'OUTPUT_DIR_CREATION_FAILED',
            { cause: dirError }
          );
        }
      }

      // Read the front of the file (up to that of v3, 98 bytes) so we can
      // determine the format version and extract crypto metadata. Reading
      // more than the file contains is a no-op (readSync returns 0 for
      // out-of-range bytes) so we cap to totalSize.
      const maxFrontLen =
        HEADER_LENGTH + this.saltLength + this.ivLength + COMMITMENT_LENGTH;
      const frontReadLen = Math.min(maxFrontLen, totalSize);
      const front = Buffer.alloc(frontReadLen);
      if (frontReadLen > 0) {
        const bytesReadFront = readSync(inputFd, front, 0, frontReadLen, 0);
        if (bytesReadFront !== frontReadLen) {
          throw new CryptoError(
            'Failed to read full file header region',
            CryptoErrorType.INVALID_INPUT,
            'INVALID_ENCRYPTED_FILE_SIZE'
          );
        }
      }

      // Detect format version.
      let format: CiphertextFormat = 'v0';
      let formatHeaderLen: number;
      let pbkdf2Iterations: number = this.legacyPbkdf2Iterations;
      // Non-null exactly when the KDF parameters came from a header, which is
      // the only case the decrypt cost policy applies to. The legacy v0
      // fallback leaves it null and derives from trusted instance config.
      let headerKdfParams: KdfHeaderParams | null = null;

      if (hasMagic(front)) {
        // See decryptText for the full magic-collision recovery rationale.
        try {
          if (front.length < HEADER_LENGTH) {
            throw new CryptoError(
              'File is too small to contain a valid header',
              CryptoErrorType.INVALID_INPUT,
              'INVALID_ENCRYPTED_FILE_SIZE'
            );
          }
          const parsed = parseHeader(front);
          const bodyFormat = this.bodyFormatOf(parsed);
          this.assertKdfMatches(parsed, KDF_ID_PBKDF2_SHA256);
          headerKdfParams = parsed.params;
          if (parsed.params.kind === 'pbkdf2-sha256') {
            pbkdf2Iterations = parsed.params.iterations;
          }
          formatHeaderLen = parsed.headerLen;
          // Last, so that no failure above leaves it set for the v0 retry.
          format = bodyFormat;
        } catch (headerParseErr) {
          if (this.legacyMode !== 'auto') {
            throw headerParseErr;
          }
          if (
            headerParseErr instanceof CryptoError &&
            headerParseErr.code === 'KDF_PARAMS_OUT_OF_BOUNDS'
          ) {
            throw headerParseErr;
          }
          // auto: v0 fallback — format stays 'v0';
          // pbkdf2Iterations stays at this.legacyPbkdf2Iterations.
          formatHeaderLen = 0;
        }
      } else {
        this.enforceLegacyMode();
        formatHeaderLen = 0;
      }

      // The format is settled on every branch above. Outside the try/catch, as
      // the cost policy below and for the same reason.
      this.assertCommitmentPolicy(format);

      // Refuse a header demanding more KDF work than this manager accepts,
      // before deriving a key and before any temp file exists. Note what does
      // NOT precede it on the two file paths: the input handle is already open
      // and the output DIRECTORY may already have been created, because both
      // happen before the header is read. Neither is moved, because the
      // open-once discipline and the existing failure ordering depend on it.
      // Placed OUTSIDE the header-parse try/catch above: in `legacyMode: 'auto'` that catch
      // swallows a parse failure and retries the blob as v0, and a policy
      // rejection must never be swallowed that way. Being out here there is no
      // allowlist to remember. The `headerKdfParams` split is what decides
      // WHICH question is asked, not whether one is: header-derived
      // parameters are checked against the ceilings, and the headerless
      // fallback against the floors, because its cost is this instance's
      // own rather than attacker-supplied.
      if (headerKdfParams !== null) {
        this.assertDecryptKdfPolicy(headerKdfParams);
      } else {
        // No header, so the derivation about to happen would use this instance's
        // own fallback cost. A configured floor must bind there too, or an
        // attacker sidesteps it by simply stripping the header. Same position,
        // outside the header-parse try/catch, for the same reason.
        this.assertFallbackKdfMeetsFloor(KDF_ID_PBKDF2_SHA256);
      }

      // Validate file size.
      const ivEnd = formatHeaderLen + this.saltLength + this.ivLength;
      const bodyStart = ivEnd + (format === 'v3' ? COMMITMENT_LENGTH : 0);
      const minSize = bodyStart + this.tagLength;
      if (totalSize < minSize) {
        throw new CryptoError(
          'File is too small to be a valid encrypted file',
          CryptoErrorType.INVALID_INPUT,
          'INVALID_ENCRYPTED_FILE_SIZE'
        );
      }

      // Byte range of the ciphertext body. Computed HERE — the earliest point
      // at which both `totalSize` and `formatHeaderLen` are known — rather
      // than next to the read loop below, so the AES-GCM bound can be enforced
      // before `deriveKeySync` burns hundreds of thousands of PBKDF2
      // iterations and before `openSync(tempPath, ...)` puts a `.tmp` file on
      // disk. Refusing after either of those would still be correct, but it
      // would do irreversible work on input we are about to reject.
      const bodyEnd = totalSize - this.tagLength; // exclusive
      const bodyLen = bodyEnd - bodyStart;
      assertGcmPlaintextLimit(bodyLen, 'DATA_TOO_LARGE_FOR_GCM');

      // Slice salt/iv from the front buffer. Copy into independent Buffers
      // so we own the memory and can scrub it later.
      const salt = Buffer.from(
        front.subarray(formatHeaderLen, formatHeaderLen + this.saltLength)
      );
      const iv = Buffer.from(
        front.subarray(formatHeaderLen + this.saltLength, ivEnd)
      );

      // Read the trailing auth tag from the end of the file.
      const tag = Buffer.alloc(this.tagLength);
      const tagOffset = totalSize - this.tagLength;
      const tagBytesRead = readSync(inputFd, tag, 0, this.tagLength, tagOffset);
      if (tagBytesRead !== this.tagLength) {
        throw new CryptoError(
          'Failed to read full auth tag from file',
          CryptoErrorType.INVALID_INPUT,
          'INVALID_ENCRYPTED_FILE_SIZE'
        );
      }

      // Derive key (synchronous, PBKDF2). Re-type any KDF failure to
      // DECRYPTION_FAILED — this is a decrypt op.
      try {
        key = this.deriveKeySync(finalPassword, salt, pbkdf2Iterations);
      } catch (err) {
        throw this.remapKdfErrorForDecryption(err);
      }

      // A wrong key for a v3 file ends here, before a temp file exists.
      const opening = this.prepareOpen(format, key, front, formatHeaderLen);
      key = opening.key;

      // Create the decipher and bind AAD + auth tag BEFORE feeding any
      // ciphertext bytes in. setAuthTag() must be called before final().
      const decipher = createGcmDecipher(key, iv);
      decipher.setAAD(opening.aad);
      decipher.setAuthTag(tag);

      // Create the temp file, readable by its owner only. A name that is taken is
      // refused; `temp` is set after it, so that what has the name is not
      // deleted below.
      const tempPath = this.buildTempOutputPath(outputPath);
      const { flags, mode, restricted } = tempOpening(
        outputPath,
        PRIVATE_FILE_MODE
      );
      outputFd = openSync(tempPath, flags, mode);
      temp = createdTempFile(tempPath, outputFd);

      // Stream the body in fixed-size chunks. We read [bodyStart, bodyEnd)
      // and stop once we hit the tag region. The chunk buffer is reused
      // across iterations to keep allocations bounded. (`bodyStart` /
      // `bodyEnd` / `bodyLen` were computed earlier, right after the
      // minimum-size check, so the AES-GCM bound could be enforced before the
      // KDF and the temp file — see the comment there.)
      let bodyConsumed = 0;
      chunk = Buffer.alloc(this.SYNC_DECRYPT_CHUNK_SIZE);

      // Initial progress event — a literal `(0, totalSize)` start sentinel,
      // matching the async `decryptFile` contract. The metadata bytes
      // (everything but the body) have already been read off disk by this
      // point, but we report `0` so callers can use the first event as a
      // deterministic start marker; per-chunk events below report
      // cumulative input-byte progress, and the final event reports
      // `(totalSize, totalSize)`. We invoke it AFTER setting up the temp
      // file but BEFORE the body loop.
      const consumedFrontAndTag = bodyStart + this.tagLength;
      this.invokeProgress(progress, 0, totalSize);

      while (bodyConsumed < bodyLen) {
        const bytesToRead = Math.min(
          this.SYNC_DECRYPT_CHUNK_SIZE,
          bodyLen - bodyConsumed
        );
        const offset = bodyStart + bodyConsumed;
        const bytesRead = readSync(inputFd, chunk, 0, bytesToRead, offset);
        if (bytesRead <= 0) {
          // Should never happen given the bounds checks above; treat as
          // a corrupted file.
          throw new CryptoError(
            'Unexpected EOF while reading ciphertext body',
            CryptoErrorType.INVALID_INPUT,
            'INVALID_ENCRYPTED_FILE_SIZE'
          );
        }
        const inSlice =
          bytesRead === chunk.length ? chunk : chunk.subarray(0, bytesRead);
        this.writeAndClearSync(outputFd, decipher.update(inSlice));
        bodyConsumed += bytesRead;

        // Per-chunk progress: report cumulative ciphertext-byte position
        // in the input. `consumedFrontAndTag + bodyConsumed` grows
        // monotonically from `consumedFrontAndTag` (after first chunk) up
        // to `totalSize` (after last chunk). A throwing callback aborts
        // the loop via `invokeProgress` (which marks and re-throws), and the
        // outer catch handles fd close + temp-file cleanup.
        this.invokeProgress(
          progress,
          consumedFrontAndTag + bodyConsumed,
          totalSize
        );
      }

      // Final block — also authenticates the tag. If authentication fails
      // (wrong password, tampered ciphertext, mismatched AAD, ...) this
      // throws and the catch block below cleans up the temp file.
      this.writeAndClearSync(outputFd, finishDecipher(decipher, format));

      // The tag has been verified: only now may the permissions widen.
      this.completeTempSync(outputFd, restricted, outputPath, input.identity);

      // Close the output file BEFORE the rename so Windows lets us replace
      // the destination. The variable is cleared first: a close that fails has
      // freed the number all the same, and closing it again below could close
      // a file that another thread has opened since.
      const writtenFd = outputFd;
      outputFd = null;
      closeSync(writtenFd);

      // Close the input handle (keeping it open through the rename below
      // is unnecessary). A failure here is benign — the input is
      // read-only and authentication + output writing have already
      // succeeded; only an outputFd close failure (above) can indicate
      // data loss. Wrap best-effort so a rare EIO/EBADF cannot discard
      // the validated plaintext temp file.
      try {
        closeSync(inputFd);
      } catch {
        // ignore — benign close failure on read-only input fd
      }
      inputFd = null;

      // Atomic rename — promotes the validated plaintext to the canonical
      // destination.
      this.atomicRenameSync(temp, outputPath);
      temp = null;

      // Final progress event after authentication + rename succeed. For
      // empty-body inputs (where the loop fired zero times) this is also
      // the only post-init progress event the caller will see, ensuring
      // the spec's "final invocation has processed === total" invariant
      // holds for all inputs.
      this.invokeProgress(progress, totalSize, totalSize);

      // Scrub the chunk reuse buffer plus key/salt/iv/tag.
      this.secureClear(chunk);
      this.secureClear(key);
      this.secureClear(salt);
      this.secureClear(iv);
      this.secureClear(tag);
    } catch (error) {
      if (chunk !== null) {
        this.secureClear(chunk);
      }
      if (key !== null) {
        this.secureClear(key);
      }
      // Make sure we drop any open file descriptors before unlinking.
      if (outputFd !== null) {
        try {
          closeSync(outputFd);
        } catch {
          // ignore
        }
      }
      if (inputFd !== null) {
        try {
          closeSync(inputFd);
        } catch {
          // ignore
        }
      }
      // Clean up the temp file (if any). Never touch the canonical
      // outputPath here.
      const leftover = temp?.removable ? removeTempSync(temp) : undefined;

      // In this order, see `encryptFile`.
      if (isProgressThrow(error)) {
        throw error;
      }
      throw withLeftover(
        error instanceof CryptoError
          ? error
          : new CryptoError(
              `Synchronous file decryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
              CryptoErrorType.DECRYPTION_FAILED,
              'SYNC_FILE_DECRYPTION_FAILED',
              { cause: error }
            ),
        leftover
      );
    }
  }

  // Isomorphic surface — `inspectHeader`, `secureClear`, `validatePassword`,
  // `getParameters`, `getSecurityLevel`, `hasDefaultPassphrase`,
  // `getLegacyMode`, plus the in-memory `encryptBytes`/`decryptBytes` API —
  // is inherited unchanged from `CryptoCore`.
}

// Re-export the format-related constants for downstream consumers/tests.
export { HEADER_LENGTH };
