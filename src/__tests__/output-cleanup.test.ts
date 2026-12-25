/**
 * What becomes of the temp file when a file method fails, and when the temp file
 * itself cannot be deleted.
 *
 *  - A temp file that cannot be deleted is emptied, and the error says where it is
 *    (`leftoverPath`). Before, it stayed behind with everything in it, when
 *    decrypting with plaintext, and nobody was told.
 *  - Only the file this call created is ever emptied, whatever has its name by then.
 *  - On Windows a failed rename is followed by a copy. If that fails after it has
 *    changed the output, the temp file is the only complete copy of the data and
 *    stays (`OUTPUT_COPY_INCOMPLETE`). Before, it was deleted, and in place both
 *    versions were lost.
 *  - A call that succeeds leaves no temp file. Before, one that could not be deleted
 *    after such a copy went unnoticed; now it is `TEMP_FILE_NOT_REMOVED`.
 *  - An output name may be as long as the file system allows. Before, a name of more
 *    than 234 bytes failed after the key derivation, because the temp name is longer.
 *
 * Windows is played by a changed `process.platform` and replaced file functions.
 * What takes real permissions, links or pipes runs on POSIX only.
 */
import { afterAll, afterEach, describe, expect, it, jest } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import * as realFs from 'node:fs';
import nodeFs from 'node:fs';
import * as realFsPromises from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { CryptoManager } from '../crypto-manager';
import { CryptoError, CryptoErrorType } from '../types';
import type { CryptoManagerOptions, ProgressCallback } from '../types';
import { retryWithBackoff } from '../utils';

const PASSWORD = 'correct horse battery staple';
const WRONG_PASSWORD = 'another horse battery staple';
const CHEAP = {
  memoryCost: 64,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 1000,
} as const;

const ON_POSIX = process.platform !== 'win32';
/** Root may delete a file from a folder without write permission. */
const FOLDERS_CAN_BE_LOCKED = ON_POSIX && process.geteuid?.() !== 0;

/** The size of one read, on the async and on the sync path. */
const CHUNK = 64 * 1024;
/** Nothing, less than one read, and several reads. */
const SIZES = [0, 10, 3 * CHUNK + 1];

const ENCRYPT_METHODS = ['encryptFile', 'encryptFileSync'] as const;
const DECRYPT_METHODS = ['decryptFile', 'decryptFileSync'] as const;
const METHODS = [...ENCRYPT_METHODS, ...DECRYPT_METHODS] as const;
type Method = (typeof METHODS)[number];

const FAILURE_CODE: Record<Method, string> = {
  encryptFile: 'FILE_ENCRYPTION_FAILED',
  encryptFileSync: 'SYNC_FILE_ENCRYPTION_FAILED',
  decryptFile: 'FILE_DECRYPTION_FAILED',
  decryptFileSync: 'SYNC_FILE_DECRYPTION_FAILED',
};

const decrypts = (method: Method): boolean => method.startsWith('decrypt');

const TEST_DIR = realFs.mkdtempSync(path.join(tmpdir(), 'output-cleanup-'));
afterAll(() => {
  realFs.rmSync(TEST_DIR, { recursive: true, force: true });
});

const REAL_PLATFORM = Object.getOwnPropertyDescriptor(
  process,
  'platform'
) as PropertyDescriptor;

afterEach(() => {
  Object.defineProperty(process, 'platform', REAL_PLATFORM);
  jest.restoreAllMocks();
  jest.unstable_unmockModule('node:fs');
  jest.unstable_unmockModule('node:fs/promises');
  jest.resetModules();
});

const newDir = (): string => realFs.mkdtempSync(path.join(TEST_DIR, 'c-'));

/** Bytes that do not repeat at a chunk boundary, so a misplaced write shows. */
const pattern = (length: number): Buffer =>
  Buffer.from(Uint8Array.from({ length }, (_, i) => (i * 7 + (i >> 8)) & 255));

/** What `method` needs as input to work on `plain`. */
async function inputBytes(
  method: Method,
  plain: Buffer,
  options: CryptoManagerOptions = CHEAP
): Promise<Buffer> {
  if (!decrypts(method)) {
    return plain;
  }
  const dir = newDir();
  const file = path.join(dir, 'plain');
  const sealed = path.join(dir, 'sealed');
  realFs.writeFileSync(file, plain);
  await new CryptoManager(options)[
    method === 'decryptFile' ? 'encryptFile' : 'encryptFileSync'
  ](file, sealed, PASSWORD);
  return realFs.readFileSync(sealed);
}

/** The same in a file of its own, in a folder of its own. */
async function inputFor(
  method: Method,
  plain: Buffer,
  options?: CryptoManagerOptions
): Promise<string> {
  const file = path.join(newDir(), 'input');
  realFs.writeFileSync(file, await inputBytes(method, plain, options));
  return file;
}

/** Change one bit of the last byte of the encrypted body, before the tag. */
function tamperWith(file: string): void {
  const bytes = realFs.readFileSync(file);
  bytes.writeUInt8(bytes.readUInt8(bytes.length - 17) ^ 1, bytes.length - 17);
  realFs.writeFileSync(file, bytes);
}

/** The plaintext behind `file`, which `method` has written. */
async function plaintextOf(method: Method, file: string): Promise<Buffer> {
  if (decrypts(method)) {
    return realFs.readFileSync(file);
  }
  const back = path.join(newDir(), 'back');
  await new CryptoManager(CHEAP)[
    method === 'encryptFile' ? 'decryptFile' : 'decryptFileSync'
  ](file, back, PASSWORD);
  return realFs.readFileSync(back);
}

const TEMP_NAME = /^(?<start>.*)\.[0-9a-f]{16}\.tmp$/su;
const tempsIn = (dir: string): string[] =>
  realFs.readdirSync(dir).filter(name => TEMP_NAME.test(name));

const systemError = (code: string): Error =>
  Object.assign(new Error(`${code}: injected`), { code });
const failWith = (code: string) => (): never => {
  throw systemError(code);
};

// ---------------------------------------------------------------------------
// A fresh copy of the library whose calls to the file system can fail
// ---------------------------------------------------------------------------

type AnyStats = realFs.Stats | realFs.BigIntStats;

/** Each of these can throw, which makes the call it stands for fail. */
interface Fakes {
  options?: CryptoManagerOptions;
  /** What `process.platform` says while a file method runs. */
  platform?: typeof process.platform;
  /** Before the temp file is flushed: all of its data has been written. */
  flush?: (fd: number) => void;
  /** Before the temp file is renamed. */
  rename?: () => void;
  /** In place of the copy from the temp file to the output. */
  copy?: (from: string, to: string) => void;
  /** Before the temp file is deleted. `nth` counts these calls from 1. */
  unlink?: (file: string, nth: number) => void;
  /** Change what `fstat` says about the temp file, or whatever has its name. */
  tempStat?: (stats: AnyStats, isCleanUp: boolean) => AnyStats;
  /** Change what `stat` says about the output. `nth` counts these calls from 1. */
  outputStat?: (stats: AnyStats | undefined, nth: number) => typeof stats;
}

interface Library {
  /** Every temp file that was created, in order. */
  temps: string[];
  /** Every temp file that a rename has moved away, in order. */
  renamed: string[];
  /** Every attempt to delete one. */
  unlinks: string[];
  /** The options of every `stat` of the output and every `fstat` of a temp file. */
  statOptions: unknown[];
  /** What the library has opened with `openSync` and not closed. */
  openFds: Set<number>;
  fresh: typeof import('../crypto-manager');
  utils: typeof import('../utils');
  marks: typeof import('../progress-mark');
  types: typeof import('../types');
  /**
   * Run a file method, by default with the right password, and return what it
   * throws; `undefined` if it succeeds.
   */
  failureOf: (
    method: Method,
    input: string,
    output: string,
    progress?: ProgressCallback,
    password?: string
  ) => Promise<Thrown | undefined>;
}

interface Thrown extends Error {
  code?: string;
  type?: string;
  leftoverPath?: string;
}

/** `value` as the type that the field of a `Stats` or `BigIntStats` has. */
const asIn = (field: number | bigint, value: bigint): number | bigint =>
  typeof field === 'bigint' ? value : Number(value);

/** Taken here, because `libraryWith` can replace it more than once in a test. */
const realFsync = nodeFs.fsync;

async function libraryWith(output: string, fakes: Fakes): Promise<Library> {
  const temps: string[] = [];
  const renamed: string[] = [];
  const unlinks: string[] = [];
  const statOptions: unknown[] = [];
  const openFds = new Set<number>();
  let outputStats = 0;
  const isTemp = (file: unknown): file is string =>
    typeof file === 'string' && TEMP_NAME.test(path.basename(file));
  const noteTemp = (file: unknown): void => {
    if (isTemp(file) && !temps.includes(file)) {
      temps.push(file);
    }
  };
  const beforeUnlink = (file: string): void => {
    if (isTemp(file)) {
      unlinks.push(file);
      fakes.unlink?.(file, unlinks.length);
    }
  };

  // A write stream takes `fsync` from here, not from an import. The other copy of
  // the library, which makes the inputs, does too, so only a call counts.
  let isRunning = false;
  jest.spyOn(nodeFs, 'fsync').mockImplementation(((
    fd: number,
    callback: (error: Error | null) => void
  ) => {
    try {
      if (isRunning) {
        fakes.flush?.(fd);
      }
    } catch (error) {
      process.nextTick(callback, error);
      return;
    }
    realFsync(fd, callback);
  }) as unknown as typeof nodeFs.fsync);

  jest.resetModules();
  jest.unstable_mockModule('node:fs', () => ({
    ...realFs,
    createWriteStream: (
      ...args: Parameters<typeof realFs.createWriteStream>
    ): realFs.WriteStream => {
      noteTemp(args[0]);
      return realFs.createWriteStream(...args);
    },
    openSync: (...args: Parameters<typeof realFs.openSync>): number => {
      noteTemp(args[0]);
      const fd = realFs.openSync(...args);
      openFds.add(fd);
      return fd;
    },
    closeSync: (fd: number): void => {
      openFds.delete(fd);
      realFs.closeSync(fd);
    },
    fstatSync: (fd: number, options: realFs.StatOptions): AnyStats => {
      const stats = realFs.fstatSync(fd, options);
      const temp = temps.at(-1);
      const named =
        temp && realFs.statSync(temp, { throwIfNoEntry: false })?.ino;
      if (named !== realFs.fstatSync(fd).ino) {
        return stats;
      }
      statOptions.push(options);
      return fakes.tempStat?.(stats, unlinks.length > 0) ?? stats;
    },
    statSync: (
      file: string,
      options: realFs.StatSyncOptions
    ): AnyStats | undefined => {
      const stats = realFs.statSync(file, options);
      if (file !== output) {
        return stats;
      }
      statOptions.push(options);
      outputStats += 1;
      return fakes.outputStat === undefined
        ? stats
        : fakes.outputStat(stats, outputStats);
    },
    fsyncSync: (fd: number): void => {
      fakes.flush?.(fd);
      realFs.fsyncSync(fd);
    },
    renameSync: (from: string, to: string): void => {
      fakes.rename?.();
      realFs.renameSync(from, to);
      renamed.push(from);
    },
    copyFileSync: fakes.copy ?? realFs.copyFileSync,
    unlinkSync: (file: string): void => {
      beforeUnlink(file);
      realFs.unlinkSync(file);
    },
  }));
  jest.unstable_mockModule('node:fs/promises', () => ({
    ...realFsPromises,
    rename: async (from: string, to: string): Promise<void> => {
      fakes.rename?.();
      await realFsPromises.rename(from, to);
      renamed.push(from);
    },
    copyFile: async (from: string, to: string): Promise<void> => {
      if (fakes.copy === undefined) {
        await realFsPromises.copyFile(from, to);
      } else {
        fakes.copy(from, to);
      }
    },
    unlink: async (file: string): Promise<void> => {
      beforeUnlink(file);
      await realFsPromises.unlink(file);
    },
  }));

  const fresh = await import('../crypto-manager');
  // The native Argon2 package looks at the platform while it loads.
  await fresh.getArgon2Provider();
  const manager = new fresh.CryptoManager(fakes.options ?? CHEAP);
  return {
    temps,
    renamed,
    unlinks,
    statOptions,
    openFds,
    fresh,
    utils: await import('../utils'),
    marks: await import('../progress-mark'),
    types: await import('../types'),
    failureOf: async (
      method,
      input,
      to,
      progress,
      password = PASSWORD
    ): Promise<Thrown | undefined> => {
      if (fakes.platform !== undefined) {
        Object.defineProperty(process, 'platform', {
          ...REAL_PLATFORM,
          value: fakes.platform,
        });
      }
      isRunning = true;
      try {
        await manager[method](input, to, password, progress);
        return undefined;
      } catch (error) {
        return error as Thrown;
      } finally {
        isRunning = false;
        // Not always: a test may have polluted the prototype of the descriptor.
        if (fakes.platform !== undefined) {
          Object.defineProperty(process, 'platform', REAL_PLATFORM);
        }
      }
    },
  };
}

/** The path is there for a program that asks for it, and nowhere else. */
function expectNamed(
  error: Thrown | undefined,
  temp: string | undefined
): void {
  expect(temp).toBeDefined();
  expect(Object.getOwnPropertyDescriptor(error ?? {}, 'leftoverPath')).toEqual({
    value: temp,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  expect(JSON.stringify(error)).not.toMatch(/[0-9a-f]{16}\.tmp/);
}

/** Everything about an error that a caller can tell it from another one by. */
const looksOf = (error: Thrown | undefined): Record<string, unknown> => ({
  properties: Object.getOwnPropertyNames(error ?? {}).sort(),
  name: error?.name,
  code: error?.code,
  type: error?.type,
  message: error?.message,
  cause: error?.cause,
});

// ---------------------------------------------------------------------------
// A temp file that cannot be deleted
// ---------------------------------------------------------------------------

describe('after a call that fails', () => {
  it.each(METHODS)(
    '%s leaves no temp file, or an empty one that the error names',
    async method => {
      for (const size of SIZES) {
        const input = await inputFor(method, pattern(size));
        const attempt = async (
          unlink?: () => never
        ): Promise<{ dir: string; error: Thrown | undefined } & Library> => {
          const dir = newDir();
          const output = path.join(dir, 'output');
          realFs.writeFileSync(output, 'written earlier');
          const library = await libraryWith(output, {
            flush: failWith('EIO'),
            ...(unlink && { unlink }),
          });
          const error = await library.failureOf(method, input, output);
          expect(realFs.readFileSync(output, 'utf8')).toBe('written earlier');
          return { dir, error, ...library };
        };

        const normal = await attempt();
        expect(normal.error).toMatchObject({
          code: FAILURE_CODE[method],
          cause: { code: 'EIO' },
        });
        expect(normal.temps).toHaveLength(1);
        expect(realFs.readdirSync(normal.dir)).toEqual(['output']);
        expect('leftoverPath' in (normal.error as Thrown)).toBe(false);

        const { dir, error, temps } = await attempt(failWith('EACCES'));
        const [temp] = temps;
        expect(tempsIn(dir)).toEqual([path.basename(temp as string)]);
        expect({ size, left: realFs.statSync(temp as string).size }).toEqual({
          size,
          left: 0,
        });
        expectNamed(error, temp);
        // Nothing else about the error is different.
        const { properties, cause, ...rest } = looksOf(error);
        expect(cause).toMatchObject({ code: 'EIO' });
        expect({ properties, ...rest }).toEqual({
          ...looksOf(normal.error),
          cause: undefined,
          properties: [
            ...(looksOf(normal.error)['properties'] as string[]),
            'leftoverPath',
          ].sort(),
        });
      }
    }
  );

  it.each(
    DECRYPT_METHODS.flatMap(method =>
      (['a wrong password', 'a changed file'] as const).map(
        reason => [method, reason] as const
      )
    )
  )('%s leaves no plaintext behind for %s', async (method, reason) => {
    const input = await inputFor(method, pattern(3 * CHUNK));
    if (reason === 'a changed file') {
      tamperWith(input);
    }
    const dir = newDir();
    const output = path.join(dir, 'output');
    const { failureOf, temps } = await libraryWith(output, {
      unlink: failWith('EPERM'),
    });
    const error = await failureOf(
      method,
      input,
      output,
      undefined,
      reason === 'a changed file' ? PASSWORD : WRONG_PASSWORD
    );

    expect(error?.code).toBe(FAILURE_CODE[method]);
    expectNamed(error, temps[0]);
    expect(realFs.readdirSync(dir)).toEqual(tempsIn(dir));
    expect(realFs.statSync(temps[0] as string).size).toBe(0);
  });

  // The errors the methods raise themselves once a temp file exists. `decryptFile`
  // has none: for it a file that ends early is a wrong tag.
  it.each([
    ['encryptFile', 'grows', 'INPUT_FILE_CHANGED'],
    ['encryptFileSync', 'grows', 'INPUT_FILE_CHANGED'],
    ['decryptFileSync', 'is cut off', 'INVALID_ENCRYPTED_FILE_SIZE'],
  ] as const)(
    '%s names it if the input %s during the call',
    async (method, change, code) => {
      const input = await inputFor(method, pattern(3 * CHUNK));
      const output = path.join(newDir(), 'output');
      const { failureOf, temps } = await libraryWith(output, {
        unlink: failWith('EACCES'),
      });
      let events = 0;
      const error = await failureOf(method, input, output, () => {
        events += 1;
        if (change === 'grows' && events === 1) {
          realFs.appendFileSync(input, 'more');
        } else if (change === 'is cut off' && events === 2) {
          realFs.truncateSync(input, CHUNK + 200);
        }
      });

      expect(error?.code).toBe(code);
      expect(error?.message).not.toContain(temps[0]);
      expectNamed(error, temps[0]);
      expect(realFs.statSync(temps[0] as string).size).toBe(0);
    }
  );

  // Only a wrong tag comes after a temp file has been created, so its path would
  // tell that the password was right.
  it.each(DECRYPT_METHODS)(
    '%s does not name it if a v3 file cannot be authenticated',
    async method => {
      const V3 = { ...CHEAP, keyCommitment: true };
      const input = await inputFor(method, pattern(3 * CHUNK), V3);
      const dir = newDir();
      const output = path.join(dir, 'output');
      const { failureOf, temps } = await libraryWith(output, {
        unlink: failWith('EACCES'),
      });
      const wrongPassword = await failureOf(
        method,
        input,
        output,
        undefined,
        WRONG_PASSWORD
      );
      expect(temps).toEqual([]);

      tamperWith(input);
      const wrongTag = await failureOf(method, input, output);
      expect(temps).toHaveLength(1);
      expect(realFs.statSync(temps[0] as string).size).toBe(0);
      expect(looksOf(wrongTag)).toEqual(looksOf(wrongPassword));
      expect(wrongTag).toMatchObject({ code: 'DECRYPTION_FAILED' });
    }
  );

  it.each(DECRYPT_METHODS)(
    '%s names it if a v3 file cannot be written',
    async method => {
      const V3 = { ...CHEAP, keyCommitment: true };
      const input = await inputFor(method, pattern(10), V3);
      const output = path.join(newDir(), 'output');
      const { failureOf, temps } = await libraryWith(output, {
        flush: failWith('ENOSPC'),
        unlink: failWith('EACCES'),
      });
      const error = await failureOf(method, input, output);

      expect(error).toMatchObject({
        code: FAILURE_CODE[method],
        cause: { code: 'ENOSPC' },
      });
      expectNamed(error, temps[0]);
    }
  );

  // `encryptFileSync` calls its callback only when there is no temp file.
  it.each(['encryptFile', ...DECRYPT_METHODS] as const)(
    '%s empties it, but adds nothing to what a progress callback threw',
    async method => {
      const input = await inputFor(method, pattern(12 * CHUNK));
      const kinds: Record<string, (types: Library['types']) => unknown> = {
        'an error': () => new Error('stopped by the caller'),
        'a frozen error': () => Object.freeze(new Error('stopped')),
        'an error of the class of the library': types =>
          new types.CryptoError('stopped by the caller'),
        'a string': () => 'stopped by the caller',
      };
      for (const [kind, create] of Object.entries(kinds)) {
        const dir = newDir();
        const output = path.join(dir, 'output');
        const { failureOf, temps, types } = await libraryWith(output, {
          unlink: failWith('EACCES'),
        });
        const thrown = create(types);
        const before = Object.getOwnPropertyNames(Object(thrown));
        const error = await failureOf(method, input, output, () => {
          // Not before there is something in the temp file.
          if (
            tempsIn(dir).some(
              name => realFs.statSync(path.join(dir, name)).size > 0
            )
          ) {
            throw thrown;
          }
        });

        if (typeof thrown === 'string') {
          expect(error?.cause).toBe(thrown);
          expect('leftoverPath' in (error as Thrown)).toBe(false);
        } else {
          expect({ kind, same: error === thrown }).toEqual({
            kind,
            same: true,
          });
          expect(Object.getOwnPropertyNames(thrown)).toEqual(before);
        }
        expect(tempsIn(dir)).toEqual([path.basename(temps[0] as string)]);
        expect(realFs.statSync(temps[0] as string).size).toBe(0);
      }
    }
  );

  // A property descriptor without a prototype of its own would inherit these, and
  // `defineProperty` would throw: the caller would never see the real error.
  it.each(METHODS)(
    '%s reports the same with a polluted Object.prototype',
    async method => {
      const input = await inputFor(method, pattern(10));
      const output = path.join(newDir(), 'output');
      const planted = {
        get: (): string => 'planted',
        set: (): void => undefined,
        enumerable: true,
        configurable: true,
        writable: true,
      };
      const { failureOf, temps } = await libraryWith(output, {
        flush: failWith('EIO'),
        unlink: () => {
          for (const [name, value] of Object.entries(planted)) {
            Object.defineProperty(
              Object.prototype,
              name,
              Object.assign(Object.create(null) as PropertyDescriptor, {
                value,
                configurable: true,
              })
            );
          }
          throw systemError('EACCES');
        },
      });
      let error: Thrown | undefined;
      try {
        error = await failureOf(method, input, output);
      } finally {
        for (const name of Object.keys(planted)) {
          Reflect.deleteProperty(Object.prototype, name);
        }
      }

      expect(error).toMatchObject({
        code: FAILURE_CODE[method],
        cause: { code: 'EIO' },
      });
      expectNamed(error, temps[0]);
      expect(realFs.statSync(temps[0] as string).size).toBe(0);
    }
  );

  // On Windows a copy is tried after the rename, and it fails as well.
  it.each(
    METHODS.flatMap(method =>
      (['linux', 'win32'] as const).map(platform => [method, platform] as const)
    )
  )(
    '%s names a temp file that is no longer where it was created (%s)',
    async (method, platform) => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const dir = newDir();
      const moved = `${dir}-moved`;
      const output = path.join(dir, 'output');
      // The temp file has been closed by then, so Windows allows this too.
      const { failureOf, temps } = await libraryWith(output, {
        platform,
        rename: () => realFs.renameSync(dir, moved),
      });
      const error = await failureOf(method, input, output);

      expect(error).toMatchObject({
        code: FAILURE_CODE[method],
        cause: { code: 'ENOENT' },
      });
      expectNamed(error, temps[0]);
      expect(realFs.existsSync(dir)).toBe(false);
      // Nobody can say where it went, so its contents are still there.
      const name = path.basename(temps[0] as string);
      expect(realFs.readdirSync(moved)).toEqual([name]);
      expect(
        (await plaintextOf(method, path.join(moved, name))).equals(plain)
      ).toBe(true);
    }
  );
});

// ---------------------------------------------------------------------------
// Only the file this call has created is emptied
// ---------------------------------------------------------------------------

describe('a file at the temp name that may not be the one that was created', () => {
  // The temp file has become the output by then, so its old name is free again. A
  // clean-up that still went for that name would delete the file of someone else.
  it.each(METHODS)(
    '%s does not delete a file that takes the name after the rename, when the last progress event throws',
    async method => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const output = path.join(newDir(), 'output');
      const library = await libraryWith(output, {});
      const { failureOf, temps, renamed, unlinks } = library;
      const stop = new Error('stopped by the caller');
      const error = await failureOf(method, input, output, () => {
        // Not "the temp file is not there": `decryptFile` can report a chunk while
        // the file is still being created, which takes a moment on Windows.
        const [temp] = renamed;
        if (temp !== undefined) {
          realFs.writeFileSync(temp, 'not of this call');
          throw stop;
        }
      });

      expect(error).toBe(stop);
      expect(temps).toHaveLength(1);
      expect(renamed).toEqual(temps);
      expect(unlinks).toEqual([]);
      expect(realFs.readFileSync(temps[0] as string, 'utf8')).toBe(
        'not of this call'
      );
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
    }
  );

  it.each(METHODS)('%s does not empty another file', async method => {
    const input = await inputFor(method, pattern(10));
    const dir = newDir();
    const output = path.join(dir, 'output');
    const moved = path.join(dir, 'moved');
    const { failureOf, temps } = await libraryWith(output, {
      flush: failWith('EIO'),
      // Moved and not deleted: its inode number could be used again at once.
      unlink: file => {
        realFs.renameSync(file, moved);
        realFs.writeFileSync(file, 'not ours');
        throw systemError('EACCES');
      },
    });
    const error = await failureOf(method, input, output);

    expect(error?.code).toBe(FAILURE_CODE[method]);
    expect(realFs.readFileSync(temps[0] as string, 'utf8')).toBe('not ours');
    expect(realFs.statSync(moved).size).toBeGreaterThan(0);
    expectNamed(error, temps[0]);
  });

  // Inode numbers can be larger than a double can tell apart.
  it.each(METHODS)(
    '%s compares device and inode exactly, with options of its own',
    async method => {
      const HUGE = 2n ** 60n;
      const input = await inputFor(method, pattern(10));
      for (const [name, dev, ino, isEmptied] of [
        ['the same file', 7n, HUGE, true],
        ['the next inode', 7n, HUGE + 1n, false],
        ['the same inode of another device', 8n, HUGE, false],
      ] as const) {
        const output = path.join(newDir(), 'output');
        const library = await libraryWith(output, {
          flush: failWith('EIO'),
          unlink: failWith('EACCES'),
          tempStat: (stats, isCleanUp) =>
            Object.assign(stats, {
              dev: asIn(stats.dev, isCleanUp ? dev : 7n),
              ino: asIn(stats.ino, isCleanUp ? ino : HUGE),
            }),
        });
        const { failureOf, temps, statOptions, openFds } = library;
        const error = await failureOf(method, input, output);

        const { size } = realFs.statSync(temps[0] as string);
        expect({ name, isEmptied: size === 0 }).toEqual({ name, isEmptied });
        expectNamed(error, temps[0]);
        expect(statOptions).toHaveLength(2);
        for (const options of statOptions) {
          expect(Object.hasOwn(options as object, 'bigint')).toBe(true);
        }
        expect([...openFds]).toEqual([]);
      }
    }
  );

  it.each(
    METHODS.flatMap(method =>
      (
        [
          ['cannot be asked for', failWith('EIO')],
          // What a file system without such numbers says for every file.
          [
            'is 0',
            (stats: AnyStats): AnyStats =>
              Object.assign(stats, { ino: asIn(stats.ino, 0n) }),
          ],
        ] as const
      ).map(([name, tempStat]) => [method, name, tempStat] as const)
    )
  )(
    '%s empties nothing if the inode %s, and still names the file',
    async (method, _name, tempStat) => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const output = path.join(newDir(), 'output');
      const { failureOf, temps, statOptions } = await libraryWith(output, {
        flush: failWith('EIO'),
        unlink: failWith('EACCES'),
        tempStat,
      });
      const error = await failureOf(method, input, output);

      expect(error).toMatchObject({
        code: FAILURE_CODE[method],
        message: expect.stringContaining('EIO: injected'),
      });
      expectNamed(error, temps[0]);
      // Asked once, when it was created. What has the name now may be somebody
      // else's, so it is not even opened to look.
      expect(statOptions).toHaveLength(1);
      expect(
        (await plaintextOf(method, temps[0] as string)).equals(plain)
      ).toBe(true);
    }
  );

  // An application can throw a `CryptoError` of its own out of a method it has
  // overridden, `secureClear` for example, and that one may have the name already.
  it.each(METHODS)(
    '%s hides and freezes the path also on an error that carries a `leftoverPath`',
    async method => {
      const input = await inputFor(method, pattern(10));
      const output = path.join(newDir(), 'output');
      let own: Error | undefined;
      const library = await libraryWith(output, {
        unlink: failWith('EACCES'),
        flush: () => {
          const { CryptoError, CryptoErrorType } = library.types;
          own = Object.assign(
            new CryptoError('stop', CryptoErrorType.FILE_ERROR, 'CUSTOM'),
            { leftoverPath: 'something of theirs' }
          );
          throw own;
        },
      });
      const error = await library.failureOf(method, input, output);

      expect(error).toBe(own);
      expectNamed(error, library.temps[0]);
      expect(JSON.stringify(error)).not.toContain('leftoverPath');
    }
  );

  it.each(METHODS)(
    '%s succeeds if only the inode cannot be asked for',
    async method => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const dir = newDir();
      const output = path.join(dir, 'output');
      const { failureOf } = await libraryWith(output, {
        tempStat: failWith('EIO'),
      });

      expect(await failureOf(method, input, output)).toBeUndefined();
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
    }
  );

  it.each(METHODS)(
    '%s does not use the number of the closed descriptor again',
    async method => {
      const input = await inputFor(method, pattern(10));
      const dir = newDir();
      const output = path.join(dir, 'output');
      const other = path.join(newDir(), 'other');
      realFs.writeFileSync(other, 'of another part of the program');
      let closed = -1;
      const opened: number[] = [];
      const { failureOf, temps } = await libraryWith(output, {
        flush: fd => {
          closed = fd;
          throw systemError('EIO');
        },
        // A new descriptor gets the lowest free number.
        unlink: () => {
          while (!opened.includes(closed) && opened.length < 100) {
            opened.push(realFs.openSync(other, 'r+'));
          }
          throw systemError('EACCES');
        },
      });
      try {
        await failureOf(method, input, output);
      } finally {
        for (const fd of opened) {
          realFs.closeSync(fd);
        }
      }

      expect(opened).toContain(closed);
      expect(realFs.readFileSync(other, 'utf8')).toBe(
        'of another part of the program'
      );
      expect(realFs.statSync(temps[0] as string).size).toBe(0);
    }
  );

  if (ON_POSIX) {
    // Creating a link needs a privilege on Windows. The link leads to the very
    // file that was created, so that only not following it makes a difference.
    it.each(METHODS)('%s does not go through a link', async method => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const dir = newDir();
      const output = path.join(dir, 'output');
      const moved = path.join(dir, 'moved');
      const { failureOf, temps } = await libraryWith(output, {
        flush: failWith('EIO'),
        unlink: file => {
          realFs.renameSync(file, moved);
          realFs.symlinkSync(moved, file);
          throw systemError('EACCES');
        },
      });
      const error = await failureOf(method, input, output);

      expect(realFs.readlinkSync(temps[0] as string)).toBe(moved);
      expect((await plaintextOf(method, moved)).equals(plain)).toBe(true);
      expectNamed(error, temps[0]);
    });
  }
});

// ---------------------------------------------------------------------------
// The same with real permissions, links and pipes, without any replaced function
// ---------------------------------------------------------------------------

/** Node 22 knows the flag under this name in all of its versions. */
const PERMISSION_FLAG =
  Number(process.versions.node.split('.')[0]) >= 23
    ? '--permission'
    : '--experimental-permission';

/**
 * An existing folder as a grant has to name it: as it is written, and as it is
 * really called. On Windows the temp directory can have a short name.
 */
const forms = (dir: string): string[] => [
  ...new Set([dir, realFs.realpathSync.native(dir)]),
];

/**
 * Run `script` with the built library in a Node process of its own, in the folder
 * `cwd`, and return what it prints as JSON. The script finds the library as
 * `dist`, a cheap `manager`, the `password`, and `args`. With `restricted` the
 * permission model is on, with grants for the library and for `cwd`.
 */
function inNode(
  cwd: string,
  script: string,
  args: unknown,
  restricted: boolean
): unknown {
  const root = process.cwd();
  const readable = ['dist', 'node_modules']
    .flatMap(dir => forms(path.join(root, dir)))
    .concat(forms(root).map(dir => path.join(dir, 'package.json')));
  const { status, signal, stdout, stderr } = spawnSync(
    process.execPath,
    [
      ...(restricted
        ? [
            PERMISSION_FLAG,
            // Early versions of Node 22 warn that the flag is new.
            '--disable-warning=ExperimentalWarning',
            ...[...readable, ...forms(cwd)].map(
              file => `--allow-fs-read=${file}`
            ),
            ...forms(cwd).map(file => `--allow-fs-write=${file}`),
          ]
        : []),
      '--input-type=module',
      '--eval',
      `import fs from 'node:fs';
       const [url, password, json] = process.argv.slice(1);
       const dist = await import(url);
       const manager = new dist.CryptoManager({
         memoryCost: 64, timeCost: 1, parallelism: 1, pbkdf2Iterations: 1000,
       });
       const args = JSON.parse(json);
       ${script}`,
      pathToFileURL(path.join(root, 'dist', 'index.js')).href,
      PASSWORD,
      JSON.stringify(args),
    ],
    { cwd, encoding: 'utf8', timeout: 60_000, killSignal: 'SIGKILL' }
  );
  expect({ status, signal, stderr }).toEqual({
    status: 0,
    signal: null,
    stderr: '',
  });
  return JSON.parse(stdout);
}

if (FOLDERS_CAN_BE_LOCKED) {
  describe('in a folder that stops allowing changes during the call', () => {
    it.each([
      ['usual', false],
      ['restricted', true],
    ])(
      'the decrypt methods leave an empty file and name it (%s process)',
      async (_name, restricted) => {
        const dir = newDir();
        for (const method of DECRYPT_METHODS) {
          realFs.mkdirSync(path.join(dir, method));
          realFs.writeFileSync(
            path.join(dir, method, 'input'),
            await inputBytes(method, pattern(12 * CHUNK))
          );
          realFs.mkdirSync(path.join(dir, method, 'out'));
        }

        const report = inNode(
          dir,
          `const report = {};
           for (const method of args) {
             const out = method + '/out';
             let wrote = 0;
             try {
               await manager[method](method + '/input', out + '/output', 'wrong ' + password, () => {
                 const [temp] = fs.readdirSync(out);
                 if (temp !== undefined) {
                   wrote = Math.max(wrote, fs.statSync(out + '/' + temp).size);
                   if (wrote > 0) fs.chmodSync(out, 0o555);
                 }
               });
             } catch (error) {
               report[method] = {
                 code: error.code,
                 path: error.leftoverPath,
                 json: JSON.stringify(error),
                 message: error.message,
                 wrote: wrote > 0,
               };
             }
             fs.chmodSync(out, 0o755);
           }
           console.log(JSON.stringify(report));`,
          DECRYPT_METHODS,
          restricted
        ) as Record<string, Record<string, string>>;

        for (const method of DECRYPT_METHODS) {
          const [temp, ...others] = realFs.readdirSync(
            path.join(dir, method, 'out')
          );
          expect(others).toEqual([]);
          expect(temp).toMatch(/^output\.[0-9a-f]{16}\.tmp$/);
          const { size, mode } = realFs.statSync(
            path.join(dir, method, 'out', temp as string)
          );
          expect({ size, mode: mode & 0o777 }).toEqual({
            size: 0,
            mode: 0o600,
          });
          expect(report[method]).toEqual({
            code: FAILURE_CODE[method],
            path: `${method}/out/${temp}`,
            json: expect.not.stringContaining('.tmp'),
            message: expect.not.stringContaining('.tmp'),
            wrote: true,
          });
        }
      },
      90_000
    );

    it('nothing else that has the temp name by then is changed, and a pipe does not block', async () => {
      const dir = newDir();
      const KINDS = ['file', 'link', 'pipe'];
      const cases = DECRYPT_METHODS.flatMap(method =>
        KINDS.map(kind => ({ method, kind, at: `${method}-${kind}` }))
      );
      for (const { method, at } of cases) {
        realFs.mkdirSync(path.join(dir, at, 'out'), { recursive: true });
        realFs.writeFileSync(path.join(dir, at, 'target'), 'not ours');
        realFs.writeFileSync(
          path.join(dir, at, 'input'),
          await inputBytes(method, pattern(12 * CHUNK))
        );
      }

      const report = inNode(
        dir,
        `import { execFileSync } from 'node:child_process';
         const report = {};
         for (const { method, kind, at } of args) {
           const out = at + '/out';
           let planted;
           try {
             await manager[method](at + '/input', out + '/output', 'wrong ' + password, () => {
               const [temp] = fs.readdirSync(out);
               if (temp === undefined || planted !== undefined) return;
               planted = out + '/' + temp;
               fs.renameSync(planted, at + '/moved');
               if (kind === 'file') fs.writeFileSync(planted, 'not ours');
               if (kind === 'link') fs.symlinkSync('../target', planted);
               if (kind === 'pipe') execFileSync('mkfifo', [planted]);
               fs.chmodSync(out, 0o555);
             });
           } catch (error) {
             const stats = fs.lstatSync(planted);
             report[at] = [
               error.code,
               error.leftoverPath === planted,
               stats.isFIFO() ? 'pipe' : stats.isSymbolicLink() ? 'link' : 'file',
               stats.isFIFO() ? '' : fs.readFileSync(planted, 'utf8'),
             ];
           }
           fs.chmodSync(out, 0o755);
         }
         console.log(JSON.stringify(report));`,
        cases,
        false
      );

      expect(report).toEqual(
        Object.fromEntries(
          cases.map(({ method, kind, at }) => [
            at,
            [
              FAILURE_CODE[method],
              true,
              kind,
              kind === 'pipe' ? '' : 'not ours',
            ],
          ])
        )
      );
    }, 90_000);
  });
}

// ---------------------------------------------------------------------------
// The copy that follows a failed rename on Windows
// ---------------------------------------------------------------------------

/** Write the first half, then fail. `EBUSY` is a code that retries react to. */
const halfCopy = (from: string, to: string): never => {
  const data = realFs.readFileSync(from);
  realFs.writeFileSync(to, data.subarray(0, Math.floor(data.length / 2)));
  throw Object.assign(systemError('EBUSY'), { step: 'copy' });
};
const failingRename = (): never => {
  throw Object.assign(systemError('EBUSY'), { step: 'rename' });
};

/** What a caller sees who tries again with the default settings. */
async function retried(
  retry: typeof retryWithBackoff,
  call: () => Promise<Thrown | undefined>
): Promise<{ calls: number; error: Thrown | undefined }> {
  let calls = 0;
  try {
    await retry(
      async () => {
        calls += 1;
        const failure = await call();
        if (failure !== undefined) {
          throw failure;
        }
      },
      { maxRetries: 2, baseDelay: 0 }
    );
    return { calls, error: undefined };
  } catch (error) {
    return { calls, error: error as Thrown };
  }
}

type OutputStat = NonNullable<Fakes['outputStat']>;
/** The second look at the output finds `field` changed. */
const withOneMore =
  (field: 'dev' | 'ino' | 'size' | 'atimeNs' | 'mtimeNs' | 'ctimeNs') =>
  (stats: AnyStats | undefined, nth: number): AnyStats | undefined => {
    if (stats !== undefined && nth === 2) {
      const value = (stats as realFs.BigIntStats)[field];
      Object.assign(stats, { [field]: value + 1n });
    }
    return stats;
  };
/** The output cannot be looked at, the first or the second time or both. */
const unreadableAt =
  (...when: number[]) =>
  (stats: AnyStats | undefined, nth: number): AnyStats | undefined => {
    if (when.includes(nth)) {
      throw systemError('EACCES');
    }
    return stats;
  };

describe('on Windows, a copy that fails after it has changed the output', () => {
  it.each(
    METHODS.flatMap(method =>
      (['another file', 'the input itself', 'nothing'] as const).flatMap(
        before =>
          (['the same copy', 'another copy'] as const).map(
            copy => [method, before, copy] as const
          )
      )
    )
  )(
    '%s over %s keeps the temp file, and is not repeated by %s of the package',
    async (method, before, copy) => {
      const plain = pattern(3 * CHUNK + 1);
      const dir = newDir();
      const output = path.join(dir, 'output');
      const input =
        before === 'the input itself' ? output : path.join(newDir(), 'input');
      realFs.writeFileSync(input, await inputBytes(method, plain));
      if (before === 'another file') {
        realFs.writeFileSync(output, 'written earlier');
      }
      const { failureOf, temps, unlinks, utils, marks, types } =
        await libraryWith(output, {
          platform: 'win32',
          rename: failingRename,
          copy: halfCopy,
        });
      const events: number[] = [];
      const { calls, error } = await retried(
        copy === 'the same copy' ? utils.retryWithBackoff : retryWithBackoff,
        () => failureOf(method, input, output, done => events.push(done))
      );

      expect(calls).toBe(1);
      expect(error).toBeInstanceOf(types.CryptoError);
      expect(error).toMatchObject({
        code: 'OUTPUT_COPY_INCOMPLETE',
        type: 'FILE_ERROR',
        cause: { code: 'EBUSY', step: 'copy' },
      });
      const [temp] = temps as [string];
      expect(temps).toHaveLength(1);
      expect(error?.message).toContain(temp);
      expect(error?.message.replace(temp, '')).toContain(output);
      expect(error?.leftoverPath).toBe(temp);
      expect(marks.isNeverRetry(error)).toBe(true);

      // The output is damaged, and the temp file has everything.
      expect(unlinks).toEqual([]);
      expect(realFs.readdirSync(dir).sort()).toEqual(
        ['output', path.basename(temp)].sort()
      );
      expect((await plaintextOf(method, temp)).equals(plain)).toBe(true);
      expect(realFs.statSync(output).size).toBeLessThan(
        realFs.statSync(temp).size
      );
      if (ON_POSIX && decrypts(method)) {
        expect(realFs.statSync(temp).mode & 0o777).toBe(0o600);
      }
    }
  );

  it.each(METHODS)(
    '%s keeps the temp file if the copy has deleted the output',
    async method => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const dir = newDir();
      const output = path.join(dir, 'output');
      realFs.writeFileSync(output, 'written earlier');
      const { failureOf, temps } = await libraryWith(output, {
        platform: 'win32',
        rename: failingRename,
        copy: (_from, to) => {
          realFs.unlinkSync(to);
          throw systemError('EIO');
        },
      });
      const error = await failureOf(method, input, output);

      expect(error?.code).toBe('OUTPUT_COPY_INCOMPLETE');
      expect(realFs.readdirSync(dir)).toEqual([
        path.basename(temps[0] as string),
      ]);
      expect(
        (await plaintextOf(method, temps[0] as string)).equals(plain)
      ).toBe(true);
    }
  );

  // Each thing that can show that the output is not what it was, one at a time.
  it.each(METHODS)(
    '%s looks at every sign that the output has changed',
    async method => {
      const input = await inputFor(method, pattern(10));
      const CASES: [name: string, outputStat: OutputStat, isKept: boolean][] = [
        ['another device', withOneMore('dev'), true],
        ['another file', withOneMore('ino'), true],
        ['another size', withOneMore('size'), true],
        ['written to', withOneMore('mtimeNs'), true],
        ['written to, with its time set back', withOneMore('ctimeNs'), true],
        ['not readable before', unreadableAt(1), true],
        ['not readable after', unreadableAt(2), true],
        ['never readable', unreadableAt(1, 2), true],
        ['only read', withOneMore('atimeNs'), false],
        ['no change', (stats): typeof stats => stats, false],
      ];
      for (const [name, outputStat, isKept] of CASES) {
        const dir = newDir();
        const output = path.join(dir, 'output');
        realFs.writeFileSync(output, 'written earlier');
        const { failureOf, temps, statOptions } = await libraryWith(output, {
          platform: 'win32',
          rename: failingRename,
          copy: failWith('EIO'),
          outputStat,
        });
        const error = await failureOf(method, input, output);

        expect({ name, code: error?.code, left: tempsIn(dir) }).toEqual({
          name,
          code: isKept ? 'OUTPUT_COPY_INCOMPLETE' : FAILURE_CODE[method],
          left: isKept ? [path.basename(temps[0] as string)] : [],
        });
        // The options of the two looks at the output, all of them stated.
        const ofOutput = statOptions.filter(options =>
          Object.hasOwn(options as object, 'throwIfNoEntry')
        );
        expect(ofOutput).toEqual([
          { bigint: true, throwIfNoEntry: false },
          { bigint: true, throwIfNoEntry: false },
        ]);
      }
    }
  );

  if (ON_POSIX) {
    // Creating a link needs a privilege on Windows.
    it.each(METHODS)(
      '%s keeps the temp file if the output is a link and its target has changed',
      async method => {
        const plain = pattern(3 * CHUNK + 1);
        const input = await inputFor(method, plain);
        const target = path.join(newDir(), 'target');
        realFs.writeFileSync(target, 'written earlier');
        const dir = newDir();
        const output = path.join(dir, 'output');
        realFs.symlinkSync(target, output);
        const { failureOf, temps } = await libraryWith(output, {
          platform: 'win32',
          rename: failingRename,
          copy: halfCopy,
        });
        const error = await failureOf(method, input, output);

        expect(error?.code).toBe('OUTPUT_COPY_INCOMPLETE');
        expect(realFs.lstatSync(output).isSymbolicLink()).toBe(true);
        expect(realFs.readFileSync(target, 'utf8')).not.toBe('written earlier');
        expect(
          (await plaintextOf(method, temps[0] as string)).equals(plain)
        ).toBe(true);
      }
    );
  }
});

describe('on Windows, a copy that fails before it has changed the output', () => {
  it.each(METHODS)(
    '%s deletes the temp file, and trying again works once the lock is gone',
    async method => {
      const plain = pattern(3 * CHUNK + 1);
      const input = await inputFor(method, plain);
      const dir = newDir();
      const output = path.join(dir, 'output');
      realFs.writeFileSync(output, 'written earlier');
      let isLocked = true;
      const left: string[][] = [];
      const { failureOf, temps, utils } = await libraryWith(output, {
        platform: 'win32',
        rename: () => {
          if (isLocked) {
            failingRename();
          }
        },
        copy: () => {
          isLocked = false;
          throw systemError('EBUSY');
        },
      });
      const { calls, error } = await retried(
        utils.retryWithBackoff,
        async () => {
          const failure = await failureOf(method, input, output);
          left.push(realFs.readdirSync(dir));
          return failure;
        }
      );

      expect({ calls, error }).toEqual({ calls: 2, error: undefined });
      expect(left).toEqual([['output'], ['output']]);
      expect(temps).toHaveLength(2);
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
    }
  );

  // Node's permission model refuses the copy before it does anything.
  it.each(METHODS)(
    '%s deletes the temp file if the copy was refused, even if the output is hidden',
    async method => {
      const input = await inputFor(method, pattern(10));
      const dir = newDir();
      const output = path.join(dir, 'output');
      realFs.writeFileSync(output, 'written earlier');
      const { failureOf, temps } = await libraryWith(output, {
        platform: 'win32',
        rename: failingRename,
        copy: failWith('ERR_ACCESS_DENIED'),
        outputStat: failWith('ERR_ACCESS_DENIED'),
      });
      const error = await failureOf(method, input, output);

      expect(error).toMatchObject({
        code: FAILURE_CODE[method],
        cause: { code: 'EBUSY', step: 'rename' },
      });
      expect(temps).toHaveLength(1);
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect(realFs.readFileSync(output, 'utf8')).toBe('written earlier');
    }
  );
});

describe('on Windows, a temp file that cannot be deleted after a complete copy', () => {
  it.each(
    METHODS.flatMap(method =>
      (['the same copy', 'another copy'] as const).map(
        copy => [method, copy] as const
      )
    )
  )(
    '%s fails, says that the output is complete, and is not repeated by %s of the package',
    async (method, copy) => {
      const plain = pattern(3 * CHUNK + 1);
      const input = await inputFor(method, plain);
      const dir = newDir();
      const output = path.join(dir, 'output');
      realFs.writeFileSync(output, 'written earlier');
      const { failureOf, temps, unlinks, utils, marks, types } =
        await libraryWith(output, {
          platform: 'win32',
          rename: failingRename,
          unlink: failWith('EBUSY'),
        });
      const { calls, error } = await retried(
        copy === 'the same copy' ? utils.retryWithBackoff : retryWithBackoff,
        () => failureOf(method, input, output)
      );

      expect(calls).toBe(1);
      expect(error).toBeInstanceOf(types.CryptoError);
      expect(error).toMatchObject({
        code: 'TEMP_FILE_NOT_REMOVED',
        type: 'FILE_ERROR',
        cause: { code: 'EBUSY' },
      });
      const [temp] = temps as [string];
      expect(error?.message).toContain(temp);
      expect(error?.message.replace(temp, '')).toContain(output);
      expect(error?.message).toMatch(/^The output is complete: /);
      expect(error?.leftoverPath).toBe(temp);
      expect(marks.isNeverRetry(error)).toBe(true);

      // Tried twice and not a third time, which could make the error untrue.
      expect(unlinks).toEqual([temp, temp]);
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
      expect(realFs.statSync(temp).size).toBe(0);
    }
  );

  it.each(METHODS)(
    '%s succeeds if deleting it works the second time',
    async method => {
      const plain = pattern(3 * CHUNK + 1);
      const input = await inputFor(method, plain);
      const dir = newDir();
      const output = path.join(dir, 'output');
      const { failureOf, temps } = await libraryWith(output, {
        platform: 'win32',
        rename: failingRename,
        unlink: (_file, nth) => {
          if (nth === 1) {
            throw systemError('EBUSY');
          }
        },
      });

      expect(await failureOf(method, input, output)).toBeUndefined();
      expect(temps).toHaveLength(1);
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
    }
  );
});

// The errors above are also marked inside this copy of the library, which hides
// whether the codes alone are enough. An error that has crossed a boundary, or was
// made by another copy, has no mark here, only its code.
describe('retryWithBackoff and the two codes', () => {
  const callsFor = async (create: () => Error): Promise<number> =>
    (await retried(retryWithBackoff, () => Promise.resolve(create()))).calls;

  it.each(['OUTPUT_COPY_INCOMPLETE', 'TEMP_FILE_NOT_REMOVED'])(
    '%s is not repeated, whatever caused it',
    async code => {
      const options = { cause: systemError('EBUSY') };
      expect(
        await callsFor(
          () => new CryptoError('x', CryptoErrorType.FILE_ERROR, code, options)
        )
      ).toBe(1);
      expect(
        await callsFor(() => Object.assign(new Error('x', options), { code }))
      ).toBe(1);
    }
  );

  it('any other code is repeated as before, also with a polluted Object.prototype', async () => {
    const other = (): Error =>
      new CryptoError('x', CryptoErrorType.FILE_ERROR, 'OTHER', {
        cause: systemError('EBUSY'),
      });
    expect(await callsFor(other)).toBe(3);
    Object.defineProperty(Object.prototype, 'code', {
      value: 'TEMP_FILE_NOT_REMOVED',
      configurable: true,
    });
    try {
      expect(await callsFor(() => new Error('no code of its own'))).toBe(3);
    } finally {
      Reflect.deleteProperty(Object.prototype, 'code');
    }
  });

  it('an error whose code cannot be read is repeated as before', async () => {
    const unreadable = (): Error =>
      Object.defineProperty(new Error('x'), 'code', { get: failWith('EIO') });
    expect(await callsFor(unreadable)).toBe(3);
  });
});

describe('CryptoError', () => {
  it('has no leftoverPath unless there is something to report', () => {
    const error = new CryptoError('failed');
    expect('leftoverPath' in error).toBe(false);
    expect(Object.keys(error).sort()).toEqual(['code', 'name', 'type']);
  });
});

// ---------------------------------------------------------------------------
// Long output names
// ---------------------------------------------------------------------------

describe('an output name that leaves no room for the temp name', () => {
  const NAMES: Record<string, string> = {
    '234 bytes': 'n'.repeat(234),
    '235 bytes': 'n'.repeat(235),
    '255 bytes': 'n'.repeat(255),
    '234 bytes of 3-byte characters': '\u20ac'.repeat(78),
    '235 bytes, 3-byte characters': `n${'\u20ac'.repeat(78)}`,
    '255 bytes of 3-byte characters': '\u20ac'.repeat(85),
    // The limit falls inside a character.
    '255 bytes, 3-byte characters': `nn${'\u20ac'.repeat(84)}n`,
    '255 bytes, surrogate pairs': `${'\u{1f600}'.repeat(63)}nnn`,
  };

  it.each(METHODS)(
    '%s writes to it, through a temp name of at most 255 bytes',
    async method => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      for (const [kind, name] of Object.entries(NAMES)) {
        const dir = newDir();
        realFs.mkdirSync(path.join(dir, 'below'));
        // As it is written, `below/..` included.
        const start = `${dir}${path.sep}below${path.sep}..${path.sep}`;
        const output = `${start}${name}`;
        const { failureOf, temps } = await libraryWith(output, {});
        const error = await failureOf(method, input, output);

        expect({ kind, error }).toEqual({ kind, error: undefined });
        expect(temps).toHaveLength(1);
        const [temp] = temps as [string];
        expect(temp.startsWith(start)).toBe(true);
        const tempName = temp.slice(start.length);
        expect(Buffer.byteLength(tempName)).toBeLessThanOrEqual(255);
        // Half a character would become U+FFFD in the name of the file.
        expect(tempName).not.toMatch(/\p{Surrogate}/u);
        const kept = TEMP_NAME.exec(tempName)?.groups?.['start'] ?? '';
        expect(name.startsWith(kept)).toBe(true);
        if (Buffer.byteLength(name) <= 234) {
          expect(kept).toBe(name);
        } else {
          // No more than one character was given up without need.
          expect(Buffer.byteLength(kept)).toBeGreaterThan(234 - 4);
        }
        expect(realFs.readdirSync(dir).sort()).toEqual(['below', name].sort());
        expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
      }
    }
  );

  it.each(METHODS)(
    '%s fails and leaves nothing if the output name itself is too long',
    async method => {
      const input = await inputFor(method, pattern(10));
      const dir = newDir();
      const output = path.join(dir, 'n'.repeat(256));
      const { failureOf } = await libraryWith(output, {});
      const error = await failureOf(method, input, output);

      expect(error?.code).toBe(FAILURE_CODE[method]);
      expect('leftoverPath' in (error as Thrown)).toBe(false);
      expect(realFs.readdirSync(dir)).toEqual([]);
    }
  );

  it.each(METHODS)(
    '%s makes the temp name from the output path as it was given',
    async method => {
      const input = await inputFor(method, pattern(10));
      const dir = newDir();
      const before = process.cwd();
      for (const [output, expected] of [
        ['output', /^output\.[0-9a-f]{16}\.tmp$/],
        // No name of a file, but the temp file must not be beside `folder`.
        ['folder/', /^folder\/\.[0-9a-f]{16}\.tmp$/],
      ] as const) {
        const { failureOf, temps } = await libraryWith(output, {
          flush: failWith('EIO'),
          unlink: failWith('EACCES'),
        });
        let error: Thrown | undefined;
        process.chdir(dir);
        try {
          realFs.mkdirSync('folder', { recursive: true });
          error = await failureOf(method, input, output);
        } finally {
          process.chdir(before);
        }

        expect(error).toMatchObject({
          code: FAILURE_CODE[method],
          cause: { code: 'EIO' },
        });
        expect(temps).toEqual([expect.stringMatching(expected)]);
        expectNamed(error, temps[0]);
      }
    }
  );

  it('works for a name without a folder and under the permission model, if the folder is granted', async () => {
    const dir = newDir();
    const plain = pattern(3 * CHUNK + 1);
    const calls: [Method, string, string][] = [];
    for (const [index, method] of METHODS.entries()) {
      realFs.writeFileSync(
        path.join(dir, `input-${method}`),
        await inputBytes(method, plain)
      );
      calls.push([
        method,
        `input-${method}`,
        `${index}${'\u20ac'.repeat(84)}n`,
      ]);
    }

    expect(
      inNode(
        dir,
        `const outcomes = [];
         for (const [method, input, output] of args) {
           try {
             await manager[method](input, output, password);
             outcomes.push('returned');
           } catch (error) {
             outcomes.push(error.code + ', ' + error.cause?.code);
           }
         }
         console.log(JSON.stringify(outcomes));`,
        calls,
        true
      )
    ).toEqual(METHODS.map(() => 'returned'));
    expect(tempsIn(dir)).toEqual([]);
    for (const [method, , output] of calls) {
      expect(
        (await plaintextOf(method, path.join(dir, output))).equals(plain)
      ).toBe(true);
    }
  }, 90_000);
});
