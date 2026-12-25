/**
 * What the four file methods write to, and with which permissions.
 *
 *  - An output path that is a named pipe, a socket or a device is refused with
 *    `OUTPUT_FILE_NOT_REGULAR` before a key is derived. Before, a pipe or a socket
 *    was replaced by a regular file, and whoever had it open was cut off.
 *  - A file decrypted onto itself is private (0600). Before, it took over the
 *    permissions of the ciphertext, which is usually readable by everybody. All
 *    other files that are replaced still pass their permissions on.
 *  - The file methods work under Node's permission model. Node refuses `fsync` and
 *    `fchmod` there whatever is granted, so every call failed in 1.10.0. The temp
 *    file is opened with `O_SYNC` and its final permissions instead.
 *
 * What the methods do without the permission model is in
 * `file-output-safety.test.ts`. Permission bits, links, pipes and sockets are
 * checked on POSIX only; everything else here runs on every platform.
 */
import {
  afterAll,
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  jest,
} from '@jest/globals';
import { execFileSync, spawnSync } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import * as realFs from 'node:fs';
import nodeFs from 'node:fs';
import * as realFsPromises from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { CryptoManager } from '../crypto-manager';
import { MAX_GCM_PLAINTEXT_BYTES } from '../format-core';

const PASSWORD = 'correct horse battery staple';
const CHEAP = {
  memoryCost: 64,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 1000,
} as const;

const ON_POSIX = process.platform !== 'win32';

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

const TEST_DIR = realFs.mkdtempSync(path.join(tmpdir(), 'output-target-'));
afterAll(() => {
  realFs.rmSync(TEST_DIR, { recursive: true, force: true });
});

let originalUmask: number;
beforeEach(() => {
  originalUmask = process.umask(0o022);
});
afterEach(() => {
  process.umask(originalUmask);
  Reflect.deleteProperty(process, 'permission');
  jest.restoreAllMocks();
  jest.unstable_unmockModule('node:fs');
  jest.unstable_unmockModule('node:fs/promises');
  jest.resetModules();
});

const newDir = (): string => realFs.mkdtempSync(path.join(TEST_DIR, 'c-'));

/** Bytes that do not repeat at a chunk boundary, so a misplaced write shows. */
const pattern = (length: number): Buffer =>
  Buffer.from(Uint8Array.from({ length }, (_, i) => (i * 7 + (i >> 8)) & 255));

/** Permission bits of what `file` itself is; a symbolic link is not followed. */
const modeOf = (file: string): number => realFs.lstatSync(file).mode & 0o7777;

const writeWithMode = (
  file: string,
  data: string | Uint8Array,
  mode: number
): void => {
  realFs.writeFileSync(file, data);
  realFs.chmodSync(file, mode); // `writeFileSync` would apply the umask
};

/**
 * What `method` needs as input to work on `plain`: the bytes themselves, or a
 * ciphertext of them if the method decrypts.
 */
async function inputBytes(method: Method, plain: Buffer): Promise<Buffer> {
  if (!decrypts(method)) {
    return plain;
  }
  const dir = newDir();
  const file = path.join(dir, 'plain');
  const sealed = path.join(dir, 'sealed');
  realFs.writeFileSync(file, plain);
  await new CryptoManager(CHEAP)[
    method === 'decryptFile' ? 'encryptFile' : 'encryptFileSync'
  ](file, sealed, PASSWORD);
  return realFs.readFileSync(sealed);
}

/** The same in a file of its own, in a folder of its own. */
async function inputFor(method: Method, plain: Buffer): Promise<string> {
  const file = path.join(newDir(), 'input');
  writeWithMode(file, await inputBytes(method, plain), 0o644);
  return file;
}

/** The plaintext behind what `method` wrote to `output`. */
async function plaintextOf(method: Method, output: string): Promise<Buffer> {
  if (decrypts(method)) {
    return realFs.readFileSync(output);
  }
  const back = path.join(newDir(), 'back');
  await new CryptoManager(CHEAP)[
    method === 'encryptFile' ? 'decryptFile' : 'decryptFileSync'
  ](output, back, PASSWORD);
  return realFs.readFileSync(back);
}

interface Observed {
  /** `returned`, or the code of the error. */
  outcome: string;
  type: string | undefined;
  message: string | undefined;
  causeCode: string | undefined;
  /** Calls to `deriveKey` / `deriveKeySync`. */
  keyDerivations: number;
  /** Progress events. */
  events: number;
}

/**
 * Call `method` and record what happened. `whileDeriving` runs at the moment the
 * key is derived.
 */
async function observe(
  manager: CryptoManager,
  method: Method,
  input: string,
  output: string,
  whileDeriving: () => void = () => {}
): Promise<Observed> {
  let keyDerivations = 0;
  const { deriveKey, deriveKeySync } = manager;
  Object.assign(manager, {
    deriveKey: (...args: Parameters<typeof deriveKey>) => {
      keyDerivations += 1;
      whileDeriving();
      return deriveKey.apply(manager, args);
    },
    deriveKeySync: (...args: Parameters<typeof deriveKeySync>) => {
      keyDerivations += 1;
      whileDeriving();
      return deriveKeySync.apply(manager, args);
    },
  });
  let events = 0;
  let error: unknown;
  try {
    await manager[method](input, output, PASSWORD, () => {
      events += 1;
    });
  } catch (caught) {
    error = caught ?? new Error('threw nothing');
  }
  const { code, type, message, cause } = (error ?? {}) as {
    code?: string;
    type?: string;
    message?: string;
    cause?: { code?: string };
  };
  return {
    outcome: error === undefined ? 'returned' : (code ?? String(error)),
    type,
    message,
    causeCode: cause?.code,
    keyDerivations,
    events,
  };
}

// ---------------------------------------------------------------------------
// A fresh copy of the library whose calls to the file system are recorded
// ---------------------------------------------------------------------------

type AnyStats = realFs.Stats | realFs.BigIntStats;

interface Fakes {
  /**
   * Change what `lstat` says about the output. `nth` counts these calls from 1.
   * Throwing makes the call fail.
   */
  lstat?: (stats: AnyStats | undefined, nth: number) => AnyStats | undefined;
  /** Change what `stat` says about the open input. */
  input?: (stats: AnyStats) => AnyStats;
  /** A name to take out of `fs.constants`, as on a platform that lacks it. */
  without?: string;
  /** What the permission model refuses; `look` is to see if a folder exists. */
  refuse?: ('look' | 'rename' | 'copy')[];
}

interface Calls {
  /** The options of every `lstat` of the output. */
  lstat: unknown[];
  /** The options of every `stat` of the open input. */
  inputStat: unknown[];
  /** How each temp file was opened. */
  temp: { flags: unknown; mode: unknown; flush: unknown }[];
  /** What was done to a temp file through its descriptor. */
  steps: ('fsync' | 'fchmod')[];
  /** From the temp file to the output. */
  moves: ('rename' | 'copy')[];
  /** Descriptors of the input that were not closed again. */
  leftOpen: () => number;
}

/** Taken here, because `recorded` can replace it more than once in a test. */
const realFsync = nodeFs.fsync;

/** `value` as the type that the field of a `Stats` or `BigIntStats` has. */
const asIn = (field: number | bigint, value: bigint): number | bigint =>
  typeof field === 'bigint' ? value : Number(value);

/** Node's error for something the permission model refuses. */
const accessDenied = (): Error =>
  Object.assign(new Error('Access to this API has been restricted'), {
    code: 'ERR_ACCESS_DENIED',
  });

async function recorded(
  input: string,
  output: string,
  { lstat, input: changeInput, without, refuse = [] }: Fakes = {}
): Promise<{ manager: CryptoManager; calls: Calls }> {
  const inputs = new Set<number>();
  const handles: FileHandle[] = [];
  const calls: Calls = {
    lstat: [],
    inputStat: [],
    temp: [],
    steps: [],
    moves: [],
    leftOpen: () =>
      inputs.size + handles.filter(handle => handle.fd !== -1).length,
  };
  const seenInput = <T extends AnyStats>(stats: T, options: unknown): T => {
    calls.inputStat.push(options);
    return (changeInput === undefined ? stats : changeInput(stats)) as T;
  };

  // A write stream takes `fsync` from here, not from an import.
  jest.spyOn(nodeFs, 'fsync').mockImplementation(((
    fd: number,
    callback: (error: Error | null) => void
  ) => {
    calls.steps.push('fsync');
    realFsync(fd, callback);
  }) as unknown as typeof nodeFs.fsync);

  const move = (kind: Calls['moves'][number]): void => {
    calls.moves.push(kind);
    if (refuse.includes(kind)) {
      throw accessDenied();
    }
  };

  jest.resetModules();
  jest.unstable_mockModule('node:fs', () => ({
    ...realFs,
    constants: Object.fromEntries(
      Object.entries(realFs.constants).filter(([name]) => name !== without)
    ),
    existsSync: (file: string): boolean => {
      if (refuse.includes('look')) {
        throw accessDenied();
      }
      return realFs.existsSync(file);
    },
    lstatSync: (
      file: string,
      options: realFs.StatSyncOptions
    ): AnyStats | undefined => {
      const stats = realFs.lstatSync(file, options);
      if (file !== output) {
        return stats;
      }
      calls.lstat.push(options);
      return lstat === undefined ? stats : lstat(stats, calls.lstat.length);
    },
    openSync: (file: string, flags: number, mode?: number): number => {
      const fd = realFs.openSync(file, flags, mode);
      if (file === input) {
        inputs.add(fd);
      } else {
        calls.temp.push({ flags, mode, flush: undefined });
      }
      return fd;
    },
    fstatSync: (fd: number, options: realFs.StatOptions): AnyStats => {
      const stats = realFs.fstatSync(fd, options);
      return inputs.has(fd) ? seenInput(stats, options) : stats;
    },
    closeSync: (fd: number): void => {
      realFs.closeSync(fd);
      inputs.delete(fd);
    },
    createWriteStream: (
      file: string,
      options: { flags: string; mode?: number; flush?: boolean }
    ): realFs.WriteStream => {
      const { flags, mode, flush } = options;
      calls.temp.push({ flags, mode, flush });
      return realFs.createWriteStream(file, options);
    },
    renameSync: (from: string, to: string): void => {
      move('rename');
      realFs.renameSync(from, to);
    },
    copyFileSync: (from: string, to: string): void => {
      move('copy');
      realFs.copyFileSync(from, to);
    },
    fsyncSync: (fd: number): void => {
      calls.steps.push('fsync');
      realFs.fsyncSync(fd);
    },
    fchmodSync: (fd: number, mode: number): void => {
      calls.steps.push('fchmod');
      realFs.fchmodSync(fd, mode);
    },
    fchmod: (
      fd: number,
      mode: number,
      callback: (error: Error | null) => void
    ): void => {
      calls.steps.push('fchmod');
      realFs.fchmod(fd, mode, callback);
    },
  }));
  jest.unstable_mockModule('node:fs/promises', () => ({
    ...realFsPromises,
    rename: async (from: string, to: string): Promise<void> => {
      move('rename');
      await realFsPromises.rename(from, to);
    },
    copyFile: async (from: string, to: string): Promise<void> => {
      move('copy');
      await realFsPromises.copyFile(from, to);
    },
    open: async (
      ...args: Parameters<typeof realFsPromises.open>
    ): Promise<FileHandle> => {
      const handle = await realFsPromises.open(...args);
      handles.push(handle);
      return Object.assign(handle, {
        stat: async (options: realFs.StatOptions): Promise<AnyStats> =>
          seenInput(realFs.fstatSync(handle.fd, options), options),
      });
    },
  }));

  const fresh = await import('../crypto-manager');
  return {
    manager: new fresh.CryptoManager(CHEAP) as unknown as CryptoManager,
    calls,
  };
}

/**
 * Make the library believe that Node's permission model is on. `may` answers what
 * is allowed, for the scope and the path of a question.
 */
function restrict(
  may: (scope: string, file: string) => boolean = () => true
): void {
  Object.defineProperty(process, 'permission', {
    configurable: true,
    value: { has: may },
  });
}

// ---------------------------------------------------------------------------
// An output path that is not a file
// ---------------------------------------------------------------------------

const refusal = (output: string): Observed => ({
  outcome: 'OUTPUT_FILE_NOT_REGULAR',
  type: 'FILE_ERROR',
  message: `Output exists and is not a regular file: ${output}`,
  causeCode: undefined,
  keyDerivations: 0,
  events: 0,
});

/**
 * A Unix socket that something listens on, until `close` is called. Its path may
 * have about 100 characters, so the shorter way to write it is used.
 */
async function listenOn(file: string): Promise<{ close: () => Promise<void> }> {
  const server = net.createServer();
  const relative = path.relative(process.cwd(), file);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(relative.length < file.length ? relative : file, resolve);
  });
  return {
    close: () =>
      new Promise(resolve => {
        server.close(() => resolve());
      }),
  };
}

describe('an output path that is a pipe, a socket or a device', () => {
  // Pipes and sockets with real ones on POSIX; every kind on every platform with
  // a regular file that `lstat` reports as something else.
  it.each(METHODS)(
    '%s refuses it before deriving a key, and leaves it as it was',
    async method => {
      const input = await inputFor(method, pattern(10));
      // Windows has no constants for some of these; the numbers are the same.
      const KINDS = {
        pipe: 0o010000,
        socket: 0o140000,
        'character device': 0o020000,
        'block device': 0o060000,
      };
      for (const [kind, fileType] of Object.entries(KINDS)) {
        const dir = newDir();
        const output = path.join(dir, 'output');
        writeWithMode(output, 'not a file', 0o644);
        const { manager, calls } = await recorded(input, output, {
          lstat: stats =>
            stats &&
            Object.assign(stats, { mode: asIn(stats.mode, BigInt(fileType)) }),
        });

        expect({
          kind,
          ...(await observe(manager, method, input, output)),
        }).toEqual({ kind, ...refusal(output) });
        expect(calls.temp).toEqual([]);
        expect(calls.leftOpen()).toBe(0);
        expect(realFs.readdirSync(dir)).toEqual(['output']);
        expect(realFs.readFileSync(output, 'utf8')).toBe('not a file');
      }

      if (ON_POSIX) {
        const dir = newDir();
        const pipe = path.join(dir, 'pipe');
        const socket = path.join(dir, 'socket');
        execFileSync('mkfifo', [pipe]);
        const server = await listenOn(socket);
        try {
          for (const output of [pipe, socket]) {
            const before = realFs.lstatSync(output);
            expect(
              await observe(new CryptoManager(CHEAP), method, input, output)
            ).toEqual(refusal(output));
            const after = realFs.lstatSync(output);
            expect({ ino: after.ino, mode: after.mode }).toEqual({
              ino: before.ino,
              mode: before.mode,
            });
          }
          expect(realFs.readdirSync(dir).sort()).toEqual(['pipe', 'socket']);
        } finally {
          await server.close();
        }
      }
    }
  );

  it.each(METHODS)('%s reports a missing input first', async method => {
    const missing = path.join(newDir(), 'missing');
    const output = path.join(newDir(), 'output');
    realFs.writeFileSync(output, 'not a file');
    const { manager } = await recorded(missing, output, {
      lstat: stats =>
        stats && Object.assign(stats, { mode: asIn(stats.mode, 0o010000n) }),
    });

    expect(await observe(manager, method, missing, output)).toMatchObject({
      outcome: 'INPUT_FILE_NOT_FOUND',
      keyDerivations: 0,
    });
  });

  it.each(ENCRYPT_METHODS)(
    '%s reports an input that is too large first',
    async method => {
      const input = await inputFor(method, pattern(10));
      const output = path.join(newDir(), 'output');
      realFs.writeFileSync(output, 'not a file');
      const { manager, calls } = await recorded(input, output, {
        input: stats =>
          Object.assign(stats, {
            size: asIn(stats.size, BigInt(MAX_GCM_PLAINTEXT_BYTES) + 1n),
          }),
        lstat: stats =>
          stats && Object.assign(stats, { mode: asIn(stats.mode, 0o010000n) }),
      });

      expect(await observe(manager, method, input, output)).toMatchObject({
        outcome: 'DATA_TOO_LARGE_FOR_GCM',
        keyDerivations: 0,
      });
      expect(calls.leftOpen()).toBe(0);
    }
  );
});

describe('an output path that is accepted', () => {
  it.each(METHODS)(
    '%s writes to a new name, over a regular file and into a missing folder',
    async method => {
      const plain = pattern(3 * CHUNK + 1);
      const input = await inputFor(method, plain);
      const dir = newDir();
      realFs.writeFileSync(path.join(dir, 'old'), 'written earlier');
      for (const name of [
        'new',
        'old',
        path.join('missing', 'folder', 'output'),
      ]) {
        const output = path.join(dir, name);
        expect(
          await observe(new CryptoManager(CHEAP), method, input, output)
        ).toMatchObject({ outcome: 'returned', keyDerivations: 1 });
        expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
      }
      expect(
        (realFs.readdirSync(dir, { recursive: true }) as string[]).sort()
      ).toEqual(
        [
          'missing',
          path.join('missing', 'folder'),
          path.join('missing', 'folder', 'output'),
          'new',
          'old',
        ].sort()
      );
    }
  );

  it.each(METHODS)(
    '%s does not take a failure to look at it for a refusal',
    async method => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const output = path.join(newDir(), 'output');
      realFs.writeFileSync(output, 'written earlier');
      const { manager } = await recorded(input, output, {
        lstat: (stats, nth) => {
          if (nth === 1) {
            throw Object.assign(new Error('EIO: injected'), { code: 'EIO' });
          }
          return stats;
        },
      });

      expect(await observe(manager, method, input, output)).toMatchObject({
        outcome: 'returned',
        keyDerivations: 1,
      });
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
    }
  );

  it.each(METHODS)(
    '%s still fails at a folder as before, and leaves it alone',
    async method => {
      const input = await inputFor(method, pattern(10));
      const dir = newDir();
      const output = path.join(dir, 'output');
      realFs.mkdirSync(output);

      expect(
        await observe(new CryptoManager(CHEAP), method, input, output)
      ).toMatchObject({ outcome: FAILURE_CODE[method], keyDerivations: 1 });
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect(realFs.readdirSync(output)).toEqual([]);
    }
  );

  // Links need a privilege on Windows, and Windows resolves `..` in the text.
  if (ON_POSIX) {
    it.each(METHODS)(
      '%s uses the path as it is: `link/..` is where the link leads',
      async method => {
        const plain = pattern(10);
        const input = await inputFor(method, plain);
        const dir = newDir();
        // `here/link/..` is `there` for the system and `here` for `path.resolve`.
        const [here, there] = [path.join(dir, 'here'), path.join(dir, 'there')];
        realFs.mkdirSync(here);
        realFs.mkdirSync(path.join(there, 'below'), { recursive: true });
        realFs.symlinkSync(path.join(there, 'below'), path.join(here, 'link'));

        // A pipe where only a resolved path would look does not matter.
        execFileSync('mkfifo', [path.join(here, 'output')]);
        expect(
          await observe(
            new CryptoManager(CHEAP),
            method,
            input,
            `${here}/link/../output`
          )
        ).toMatchObject({ outcome: 'returned' });
        expect(
          (await plaintextOf(method, path.join(there, 'output'))).equals(plain)
        ).toBe(true);
        expect(realFs.lstatSync(path.join(here, 'output')).isFIFO()).toBe(true);

        // One where the output would really go does.
        execFileSync('mkfifo', [path.join(there, 'pipe')]);
        expect(
          await observe(
            new CryptoManager(CHEAP),
            method,
            input,
            `${here}/link/../pipe`
          )
        ).toEqual(refusal(`${here}/link/../pipe`));
        expect(realFs.lstatSync(path.join(there, 'pipe')).isFIFO()).toBe(true);
        expect(realFs.readdirSync(here).sort()).toEqual(['link', 'output']);
        expect(realFs.readdirSync(there).sort()).toEqual([
          'below',
          'output',
          'pipe',
        ]);
      }
    );

    it.each(METHODS)(
      '%s replaces a link to a pipe, and the pipe stays',
      async method => {
        const plain = pattern(10);
        const input = await inputFor(method, plain);
        const pipe = path.join(newDir(), 'pipe');
        execFileSync('mkfifo', [pipe]);
        const output = path.join(newDir(), 'output');
        realFs.symlinkSync(pipe, output);

        expect(
          await observe(new CryptoManager(CHEAP), method, input, output)
        ).toMatchObject({ outcome: 'returned' });
        expect(realFs.lstatSync(output).isFile()).toBe(true);
        expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
        expect(realFs.lstatSync(pipe).isFIFO()).toBe(true);
      }
    );
  }
});

// ---------------------------------------------------------------------------
// Decrypting a file onto itself
// ---------------------------------------------------------------------------

describe('a file that is replaced by its own contents', () => {
  it.each(DECRYPT_METHODS)('%s in place gives a private file', async method => {
    for (const size of SIZES) {
      const plain = pattern(size);
      const dir = newDir();
      const file = path.join(dir, 'file');
      writeWithMode(file, await inputBytes(method, plain), 0o644);
      await new CryptoManager(CHEAP)[method](file, file, PASSWORD);

      expect(realFs.readFileSync(file).equals(plain)).toBe(true);
      expect(realFs.readdirSync(dir)).toEqual(['file']);
      if (ON_POSIX) {
        expect({ size, mode: modeOf(file) }).toEqual({ size, mode: 0o600 });
      }
    }
  });

  if (ON_POSIX) {
    it.each(
      DECRYPT_METHODS.flatMap(method =>
        (
          [
            'the other name of a hard link',
            'the target of a symbolic link',
            'the symbolic link itself',
          ] as const
        ).map(kind => [method, kind] as const)
      )
    )(
      '%s notices it under another name: the output is %s',
      async (method, kind) => {
        const plain = pattern(10);
        const sealed = await inputBytes(method, plain);
        const dir = newDir();
        const file = path.join(dir, 'file');
        const other = path.join(dir, 'other');
        writeWithMode(file, sealed, 0o644);
        if (kind === 'the other name of a hard link') {
          realFs.linkSync(file, other);
        } else {
          realFs.symlinkSync(file, other);
        }
        const output = kind === 'the symbolic link itself' ? other : file;
        await new CryptoManager(CHEAP)[method](other, output, PASSWORD);

        const untouched = output === file ? other : file;
        const written = realFs.readFileSync(output);
        const kept = realFs.readFileSync(untouched);
        expect(written.equals(plain)).toBe(true);
        expect(realFs.lstatSync(output).isFile()).toBe(true);
        expect(modeOf(output)).toBe(0o600);
        expect(realFs.readdirSync(dir).sort()).toEqual(['file', 'other']);
        if (kind !== 'the target of a symbolic link') {
          // The other name still leads to the ciphertext, as it was.
          expect(kept.equals(sealed)).toBe(true);
          expect(modeOf(untouched)).toBe(0o644);
        }
      }
    );

    it.each(DECRYPT_METHODS)(
      '%s compares the file it has opened, not the one that has its name later',
      async method => {
        const plain = pattern(10);
        const dir = newDir();
        const input = path.join(dir, 'input');
        const output = path.join(dir, 'output');
        writeWithMode(input, await inputBytes(method, plain), 0o644);
        await observe(new CryptoManager(CHEAP), method, input, output, () => {
          realFs.renameSync(input, output);
          writeWithMode(input, 'another file', 0o644);
        });

        expect(realFs.readFileSync(output).equals(plain)).toBe(true);
        expect(modeOf(output)).toBe(0o600);
        expect(realFs.readFileSync(input, 'utf8')).toBe('another file');
      }
    );

    it.each(DECRYPT_METHODS)(
      '%s keeps the permissions of any other file, as they are at the end',
      async method => {
        const plain = pattern(10);
        const input = await inputFor(method, plain);
        for (const [before, meanwhile] of [
          [0o640, 0o640],
          [0o644, 0o600],
          [0o644, 0o440],
        ] as const) {
          const output = path.join(newDir(), 'output');
          writeWithMode(output, 'written earlier', before);
          const observed = await observe(
            new CryptoManager(CHEAP),
            method,
            input,
            output,
            () => realFs.chmodSync(output, meanwhile)
          );

          expect(observed).toMatchObject({
            outcome: 'returned',
            keyDerivations: 1,
          });
          expect(realFs.readFileSync(output).equals(plain)).toBe(true);
          expect(modeOf(output)).toBe(meanwhile);
        }
      }
    );
  }

  it.each(ENCRYPT_METHODS)(
    '%s in place keeps the permissions of the file',
    async method => {
      const plain = pattern(10);
      for (const mode of [0o600, 0o640, 0o666]) {
        const dir = newDir();
        const file = path.join(dir, 'file');
        writeWithMode(file, plain, mode);
        await new CryptoManager(CHEAP)[method](file, file, PASSWORD);

        expect((await plaintextOf(method, file)).equals(plain)).toBe(true);
        expect(realFs.readdirSync(dir)).toEqual(['file']);
        if (ON_POSIX) {
          expect(modeOf(file)).toBe(mode);
        }
      }
    }
  );

  // Inode numbers can be larger than a double can tell apart, and Node takes
  // options that are left out from `Object.prototype`.
  it.each(DECRYPT_METHODS)(
    '%s compares device and inode exactly, with options of its own',
    async method => {
      const HUGE = 2n ** 60n;
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      for (const [name, dev, ino, isSame] of [
        ['the same file', 7n, HUGE, true],
        ['the next inode', 7n, HUGE + 1n, false],
        ['the same inode of another device', 8n, HUGE, false],
      ] as const) {
        const output = path.join(newDir(), 'output');
        writeWithMode(output, 'written earlier', 0o640);
        const identify = <T extends AnyStats>(
          stats: T,
          [newDev, newIno]: readonly [bigint, bigint]
        ): T =>
          Object.assign(stats, {
            dev: asIn(stats.dev, newDev),
            ino: asIn(stats.ino, newIno),
          });
        const { manager, calls } = await recorded(input, output, {
          input: stats => identify(stats, [7n, HUGE]),
          lstat: stats => stats && identify(stats, [dev, ino]),
        });
        const { outcome } = await observe(manager, method, input, output);

        expect({ name, outcome }).toEqual({ name, outcome: 'returned' });
        if (ON_POSIX) {
          expect({ name, mode: modeOf(output) }).toEqual({
            name,
            mode: isSame ? 0o600 : 0o640,
          });
        }
        expect(calls.inputStat).toHaveLength(1);
        for (const options of calls.inputStat) {
          expect(options).toHaveProperty('bigint', true);
          // `FileHandle.stat` reads this one too, from Node 26 on.
          if (method === 'decryptFile') {
            expect(Object.hasOwn(options as object, 'signal')).toBe(true);
          }
        }
        for (const options of calls.lstat) {
          expect(Object.keys(options as object).sort()).toEqual([
            'bigint',
            'throwIfNoEntry',
          ]);
        }
      }
    }
  );
});

// ---------------------------------------------------------------------------
// Node's permission model, for real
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

type Call = readonly [method: Method, input: string, output: string];

/**
 * Make `calls`, one after the other, in a Node process with the permission model
 * on. It may read the library and what `read` lists, and write what `write` lists.
 * Returns `returned` for each call, or the code of the error and what its cause
 * says: the code, the permission that is missing, and for which file.
 */
function callRestricted(
  calls: readonly Call[],
  grants: { read: string[]; write: string[] }
): string[] {
  const root = process.cwd();
  const { status, signal, stdout, stderr } = spawnSync(
    process.execPath,
    [
      PERMISSION_FLAG,
      // Early versions of Node 22 warn that the flag is new.
      '--disable-warning=ExperimentalWarning',
      ...[
        ...['dist', 'node_modules'].flatMap(dir => forms(path.join(root, dir))),
        ...forms(root).map(dir => path.join(dir, 'package.json')),
        ...grants.read,
      ].map(file => `--allow-fs-read=${file}`),
      ...grants.write.map(file => `--allow-fs-write=${file}`),
      '--input-type=module',
      '--eval',
      `const [dist, password, calls] = process.argv.slice(1);
       const { CryptoManager } = await import(dist);
       const manager = new CryptoManager({
         memoryCost: 64, timeCost: 1, parallelism: 1, pbkdf2Iterations: 1000,
       });
       const outcomes = [];
       for (const [method, input, output] of JSON.parse(calls)) {
         try {
           await manager[method](input, output, password);
           outcomes.push('returned');
         } catch (error) {
           const { code, permission, resource = '' } = error.cause ?? {};
           outcomes.push([
             error.code, code, permission,
             /[.][0-9a-f]{16}[.]tmp$/.test(resource) ? 'temp file' : resource,
           ].join());
         }
       }
       console.log(JSON.stringify({
         restricted: typeof process.permission?.has, outcomes,
       }));`,
      pathToFileURL(path.join(root, 'dist', 'index.js')).href,
      PASSWORD,
      JSON.stringify(calls),
    ],
    { encoding: 'utf8', timeout: 60_000, killSignal: 'SIGKILL' }
  );
  expect({ status, signal, stderr }).toEqual({
    status: 0,
    signal: null,
    stderr: '',
  });
  const report = JSON.parse(stdout) as {
    restricted: string;
    outcomes: string[];
  };
  expect(report.restricted).toBe('function');
  return report.outcomes;
}

describe('under the permission model of Node', () => {
  it('all four methods write the same bytes as without it, with the right permissions', async () => {
    const dir = newDir();
    /** What is at the output before the call; `null` for nothing. */
    interface Case {
      method: Method;
      size: number;
      before: number | null | 'in place' | 'missing folder';
      mode: number;
    }
    const cases: Case[] = [
      ...METHODS.flatMap(method =>
        SIZES.map(size => ({
          method,
          size,
          before: null,
          mode: decrypts(method) ? 0o600 : 0o644,
        }))
      ),
      ...ENCRYPT_METHODS.flatMap(method => [
        { method, size: 10, before: 0o600, mode: 0o600 },
        { method, size: 10, before: 0o640, mode: 0o640 },
        // Given when the file is created, so the umask narrows them.
        { method, size: 10, before: 0o666, mode: 0o644 },
        { method, size: 10, before: 'in place' as const, mode: 0o640 },
      ]),
      ...DECRYPT_METHODS.flatMap(method => [
        { method, size: 10, before: 0o600, mode: 0o600 },
        // Without the permission model this one would stay 0644.
        { method, size: 10, before: 0o644, mode: 0o600 },
        { method, size: 10, before: 'in place' as const, mode: 0o600 },
      ]),
      ...METHODS.map(method => ({
        method,
        size: 10,
        before: 'missing folder' as const,
        mode: decrypts(method) ? 0o600 : 0o644,
      })),
    ];

    const calls: Call[] = [];
    for (const [index, { method, size, before }] of cases.entries()) {
      const folder = path.join(dir, `case${index}`);
      const input = path.join(folder, 'input');
      let output = path.join(folder, 'output');
      realFs.mkdirSync(folder);
      writeWithMode(input, await inputBytes(method, pattern(size)), 0o640);
      if (before === 'in place') {
        output = input;
      } else if (before === 'missing folder') {
        output = path.join(folder, 'new', 'folder', 'output');
      } else if (before !== null) {
        writeWithMode(output, 'written earlier', before);
      }
      calls.push([method, input, output]);
    }

    expect(
      callRestricted(calls, { read: forms(dir), write: forms(dir) })
    ).toEqual(cases.map(() => 'returned'));

    for (const [index, { method, size, before, mode }] of cases.entries()) {
      const output = (calls[index] as Call)[2];
      const plain = pattern(size);
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
      expect(realFs.readdirSync(path.dirname(output)).sort()).toEqual(
        before === 'in place'
          ? ['input']
          : before === 'missing folder'
            ? ['output']
            : ['input', 'output']
      );
      if (ON_POSIX) {
        expect({ method, before, mode: modeOf(output) }).toEqual({
          method,
          before,
          mode,
        });
      }
    }
  }, 90_000);

  // Renaming a file takes permission to read it, so the temp file, which is
  // called `<output>.<random>.tmp`, has to be readable. Nothing else has to be.
  it.each([
    ['with the folder writable', '*'],
    ['with only the names of the output writable', 'output*'],
  ])(
    'all four methods work if they can read neither the folder nor the old output, %s',
    async (_name, writable) => {
      const dir = newDir();
      const plain = pattern(3 * CHUNK + 1);
      const inputs = path.join(dir, 'inputs');
      realFs.mkdirSync(inputs);
      const calls: Call[] = [];
      for (const method of METHODS) {
        const input = path.join(inputs, method);
        realFs.writeFileSync(input, await inputBytes(method, plain));
        const folder = path.join(dir, method);
        realFs.mkdirSync(folder);
        writeWithMode(path.join(folder, 'output'), 'written earlier', 0o600);
        calls.push([method, input, path.join(folder, 'output')]);
      }
      const folders = calls.flatMap(([, , output]) =>
        forms(path.dirname(output))
      );

      expect(
        callRestricted(calls, {
          read: [
            ...forms(inputs),
            ...folders.map(folder => path.join(folder, 'output.*')),
          ],
          write: folders.map(folder => path.join(folder, writable)),
        })
      ).toEqual(METHODS.map(() => 'returned'));

      for (const [method, , output] of calls) {
        expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
        expect(realFs.readdirSync(path.dirname(output))).toEqual(['output']);
        if (ON_POSIX) {
          // The library may not see that the old file was 0600.
          expect(modeOf(output)).toBe(decrypts(method) ? 0o600 : 0o644);
        }
      }
    },
    90_000
  );

  // Creating it again would do nothing without the permission model. With it, that
  // takes a permission for the folder itself, which nobody has given here.
  it('a folder that can be seen is not created again', async () => {
    const dir = newDir();
    const plain = pattern(10);
    const calls: Call[] = [];
    for (const method of METHODS) {
      const input = path.join(dir, `${method}-input`);
      realFs.writeFileSync(input, await inputBytes(method, plain));
      const folder = path.join(dir, method);
      realFs.mkdirSync(folder);
      calls.push([method, input, path.join(folder, 'output')]);
    }

    expect(
      callRestricted(calls, {
        read: forms(dir),
        write: calls.flatMap(([, , output]) =>
          forms(path.dirname(output)).map(folder =>
            path.join(folder, 'output*')
          )
        ),
      })
    ).toEqual(METHODS.map(() => 'returned'));
    for (const [method, , output] of calls) {
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
      expect(realFs.readdirSync(path.dirname(output))).toEqual(['output']);
    }
  }, 90_000);

  it('a missing folder that may be written but not read is created', async () => {
    const dir = newDir();
    const plain = pattern(10);
    const inputs = path.join(dir, 'inputs');
    const outputs = path.join(dir, 'outputs');
    realFs.mkdirSync(inputs);
    realFs.mkdirSync(outputs);
    const calls: Call[] = [];
    for (const method of METHODS) {
      const input = path.join(inputs, method);
      realFs.writeFileSync(input, await inputBytes(method, plain));
      calls.push([method, input, path.join(outputs, method, 'new', 'output')]);
    }

    expect(
      callRestricted(calls, {
        read: [
          ...forms(inputs),
          ...forms(outputs).flatMap(folder =>
            METHODS.map(method => path.join(folder, method, 'new', 'output.*'))
          ),
        ],
        write: forms(outputs),
      })
    ).toEqual(METHODS.map(() => 'returned'));
    for (const [method, , output] of calls) {
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
      expect(realFs.readdirSync(path.dirname(output))).toEqual(['output']);
    }
  }, 90_000);

  it('without permission to read the temp file a call fails and leaves everything as it was', async () => {
    const dir = newDir();
    const inputs = path.join(dir, 'inputs');
    realFs.mkdirSync(inputs);
    const calls: Call[] = [];
    for (const method of METHODS) {
      const input = path.join(inputs, method);
      realFs.writeFileSync(input, await inputBytes(method, pattern(10)));
      const output = path.join(dir, method, 'output');
      realFs.mkdirSync(path.dirname(output));
      writeWithMode(output, 'written earlier', 0o640);
      calls.push([method, input, output]);
    }

    expect(
      callRestricted(calls, { read: forms(inputs), write: forms(dir) })
    ).toEqual(
      // Refused at the rename, the last step: a temp file did exist.
      METHODS.map(
        method =>
          `${FAILURE_CODE[method]},ERR_ACCESS_DENIED,FileSystemRead,temp file`
      )
    );
    for (const [, , output] of calls) {
      expect(realFs.readdirSync(path.dirname(output))).toEqual(['output']);
      expect(realFs.readFileSync(output, 'utf8')).toBe('written earlier');
      if (ON_POSIX) {
        expect(modeOf(output)).toBe(0o640);
      }
    }
  }, 90_000);
});

describe('without the permission model', () => {
  // Counted as the real thing, it would switch `fsync` off for the whole process.
  // In a process of its own: Jest gives tests an `Object.prototype` of their own.
  it('a `permission` inherited from Object.prototype changes nothing', async () => {
    const dir = newDir();
    const plain = pattern(10);
    const calls: Call[] = [];
    for (const method of METHODS) {
      const input = path.join(dir, `${method}-input`);
      const output = path.join(dir, `${method}-output`);
      realFs.writeFileSync(input, await inputBytes(method, plain));
      writeWithMode(output, 'written earlier', 0o640);
      calls.push([method, input, output]);
    }
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '--eval',
        `import fs from 'node:fs';
         import { syncBuiltinESMExports } from 'node:module';
         const [dist, password, calls] = process.argv.slice(1);
         let synced = 0;
         const { fsync, fsyncSync } = fs;
         fs.fsync = (...args) => { synced += 1; fsync(...args); };
         fs.fsyncSync = fd => { synced += 1; fsyncSync(fd); };
         syncBuiltinESMExports();
         const { CryptoManager } = await import(dist);
         const manager = new CryptoManager({
           memoryCost: 64, timeCost: 1, parallelism: 1, pbkdf2Iterations: 1000,
         });
         const report = [];
         for (const [method, input, output] of JSON.parse(calls)) {
           synced = 0;
           Object.prototype.permission = { has: () => true };
           try {
             await manager[method](input, output, password);
           } finally {
             delete Object.prototype.permission;
           }
           report.push(synced);
         }
         console.log(JSON.stringify(report));`,
        pathToFileURL(path.join(process.cwd(), 'dist', 'index.js')).href,
        PASSWORD,
        JSON.stringify(calls),
      ],
      { encoding: 'utf8', timeout: 60_000, killSignal: 'SIGKILL' }
    );

    expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
    expect(JSON.parse(stdout)).toEqual(METHODS.map(() => 1));
    for (const [method, , output] of calls) {
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
      if (ON_POSIX) {
        expect({ method, mode: modeOf(output) }).toEqual({
          method,
          mode: 0o640,
        });
      }
    }
  }, 90_000);
});

// ---------------------------------------------------------------------------
// What the library keeps about a temp file, while Object.prototype is polluted
// ---------------------------------------------------------------------------

/**
 * Names the library gives to properties of its own. Inherited, `restricted` would
 * switch `fsync` and the old permissions off, and `removable` would let the
 * clean-up delete a file of somebody else. They are read-only here, so that an
 * assignment to an object that has no such property of its own throws.
 */
const INHERITED = {
  restricted: true,
  removable: true,
  identity: { dev: 0n, ino: 0n },
};

async function whileInherited<T>(
  name: string,
  value: unknown,
  call: () => Promise<T>
): Promise<T> {
  Object.defineProperty(Object.prototype, name, { configurable: true, value });
  try {
    return await call();
  } finally {
    Reflect.deleteProperty(Object.prototype, name);
  }
}

describe('a temp file while Object.prototype carries the names of its state', () => {
  it.each(METHODS)(
    '%s completes and replaces the output as ever',
    async method => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      for (const [name, value] of Object.entries(INHERITED)) {
        const dir = newDir();
        const output = path.join(dir, 'output');
        writeWithMode(output, 'written earlier', 0o640);
        const { manager, calls } = await recorded(input, output);
        const observed = await whileInherited(name, value, () =>
          observe(manager, method, input, output)
        );

        expect({ name, ...observed }).toMatchObject({
          name,
          outcome: 'returned',
        });
        expect({ name, steps: calls.steps }).toEqual({
          name,
          steps: ON_POSIX ? ['fchmod', 'fsync'] : ['fsync'],
        });
        expect(realFs.readdirSync(dir)).toEqual(['output']);
        expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
        if (ON_POSIX) {
          expect({ name, mode: modeOf(output) }).toEqual({ name, mode: 0o640 });
        }
      }
    }
  );

  it.each(METHODS)(
    '%s does not delete a file that has the name already',
    async method => {
      const SUFFIX = Buffer.from('0123456789abcdef', 'hex');
      const input = await inputFor(method, pattern(10));
      const real = nodeCrypto.randomBytes as (size: number) => Buffer;
      jest
        .spyOn(nodeCrypto, 'randomBytes')
        .mockImplementation(((size: number): Buffer =>
          size === SUFFIX.length
            ? Buffer.from(SUFFIX)
            : real(size)) as unknown as typeof nodeCrypto.randomBytes);
      for (const [name, value] of Object.entries(INHERITED)) {
        const dir = newDir();
        const output = path.join(dir, 'output');
        const taken = `${output}.${SUFFIX.toString('hex')}.tmp`;
        realFs.writeFileSync(taken, 'not ours');

        const observed = await whileInherited(name, value, () =>
          observe(new CryptoManager(CHEAP), method, input, output)
        );
        expect({ name, ...observed }).toMatchObject({
          name,
          outcome: FAILURE_CODE[method],
          causeCode: 'EEXIST',
        });
        expect(realFs.readdirSync(dir)).toEqual([path.basename(taken)]);
        expect(realFs.readFileSync(taken, 'utf8')).toBe('not ours');
      }
    }
  );
});

// ---------------------------------------------------------------------------
// How the temp file is opened under the permission model
// ---------------------------------------------------------------------------

describe('the temp file under the permission model', () => {
  const { O_WRONLY, O_CREAT, O_EXCL } = realFs.constants;
  const NEW_FILE = O_WRONLY | O_CREAT | O_EXCL;
  /** Not defined on Windows. */
  const O_SYNC = (realFs.constants as { O_SYNC?: number }).O_SYNC;

  it.each(METHODS)(
    '%s opens it as a new file that is written through, and calls neither fsync nor fchmod',
    async method => {
      for (const size of SIZES) {
        for (const without of [undefined, 'O_SYNC']) {
          const plain = pattern(size);
          const input = await inputFor(method, plain);
          const dir = newDir();
          const output = path.join(dir, 'output');
          writeWithMode(output, 'written earlier', 0o640);
          const { manager, calls } = await recorded(
            input,
            output,
            without === undefined ? {} : { without }
          );
          restrict();
          const observed = await observe(manager, method, input, output);
          Reflect.deleteProperty(process, 'permission');

          expect(observed).toMatchObject({ outcome: 'returned' });
          expect(calls.steps).toEqual([]);
          expect(calls.temp).toEqual([
            {
              flags:
                without === undefined ? NEW_FILE | (O_SYNC ?? 0) : NEW_FILE,
              mode: decrypts(method) ? 0o600 : ON_POSIX ? 0o640 : undefined,
              flush: method.endsWith('Sync') ? undefined : false,
            },
          ]);
          expect(realFs.readdirSync(dir)).toEqual(['output']);
          expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
        }
      }
    }
  );

  it.each(METHODS)(
    '%s without it: the same call as ever, then fsync',
    async method => {
      const input = await inputFor(method, pattern(10));
      const output = path.join(newDir(), 'output');
      const { manager, calls } = await recorded(input, output);
      const observed = await observe(manager, method, input, output);

      expect(observed).toMatchObject({ outcome: 'returned' });
      expect(calls.steps).toEqual(['fsync']);
      expect(calls.temp).toEqual([
        {
          flags: 'wx',
          mode: decrypts(method) ? 0o600 : undefined,
          flush: method.endsWith('Sync') ? undefined : true,
        },
      ]);
    }
  );

  it.each(METHODS)(
    '%s refuses a name that is taken, and does not delete what has it',
    async method => {
      const SUFFIX = Buffer.from('0123456789abcdef', 'hex');
      const input = await inputFor(method, pattern(10));
      const dir = newDir();
      const output = path.join(dir, 'output');
      const taken = `${output}.${SUFFIX.toString('hex')}.tmp`;
      realFs.writeFileSync(taken, 'not ours');
      const real = nodeCrypto.randomBytes as (size: number) => Buffer;
      jest
        .spyOn(nodeCrypto, 'randomBytes')
        .mockImplementation(((size: number): Buffer =>
          size === SUFFIX.length
            ? Buffer.from(SUFFIX)
            : real(size)) as unknown as typeof nodeCrypto.randomBytes);
      restrict();

      expect(
        await observe(new CryptoManager(CHEAP), method, input, output)
      ).toMatchObject({ outcome: FAILURE_CODE[method], causeCode: 'EEXIST' });
      expect(realFs.readdirSync(dir)).toEqual([path.basename(taken)]);
      expect(realFs.readFileSync(taken, 'utf8')).toBe('not ours');
    }
  );

  it.each(ENCRYPT_METHODS)(
    '%s gives it the usual permissions on a system without user IDs, such as Windows',
    async method => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const output = path.join(newDir(), 'output');
      writeWithMode(output, 'written earlier', 0o640);
      const { manager, calls } = await recorded(input, output);
      const geteuid = Object.getOwnPropertyDescriptor(process, 'geteuid');
      Reflect.deleteProperty(process, 'geteuid');
      restrict();
      try {
        expect(process.geteuid).toBeUndefined();
        expect(await observe(manager, method, input, output)).toMatchObject({
          outcome: 'returned',
        });
      } finally {
        if (geteuid !== undefined) {
          Object.defineProperty(process, 'geteuid', geteuid);
        }
      }

      expect(calls.temp.map(({ mode }) => mode)).toEqual([undefined]);
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
    }
  );

  if (ON_POSIX) {
    it.each(ENCRYPT_METHODS)(
      '%s gives it the permissions its own file has at that moment',
      async method => {
        const input = await inputFor(method, pattern(10));
        const denied = (): never => {
          throw accessDenied();
        };
        for (const [name, lstat, mode] of [
          ['own file, made private while the key is derived', undefined, 0o600],
          [
            'a file of somebody else',
            (stats: AnyStats | undefined): AnyStats | undefined =>
              stats &&
              Object.assign(stats, {
                uid: asIn(stats.uid, BigInt(stats.uid) + 1n),
              }),
            0o644,
          ],
          [
            'a symbolic link',
            (stats: AnyStats | undefined): AnyStats | undefined =>
              stats &&
              Object.assign(stats, { mode: asIn(stats.mode, 0o120777n) }),
            0o644,
          ],
          ['a file it may not look at', denied, 0o644],
        ] as const) {
          const output = path.join(newDir(), 'output');
          writeWithMode(output, 'written earlier', 0o640);
          const { manager } = await recorded(
            input,
            output,
            lstat === undefined ? {} : { lstat }
          );
          restrict();
          const { outcome } = await observe(
            manager,
            method,
            input,
            output,
            () => realFs.chmodSync(output, 0o600)
          );

          expect({ name, outcome, mode: modeOf(output) }).toEqual({
            name,
            outcome: 'returned',
            mode,
          });
        }
      }
    );

    // What the library asks for counts here: Linux itself takes the bit off a file
    // that is written to, but not when a privileged user does it.
    it.each(ENCRYPT_METHODS)(
      '%s asks for no set-user-ID bit, which only ever belonged to the old file',
      async method => {
        const input = await inputFor(method, pattern(10));
        const output = path.join(newDir(), 'output');
        writeWithMode(output, 'written earlier', 0o4755);
        expect(modeOf(output)).toBe(0o4755);
        const { manager, calls } = await recorded(input, output);
        restrict();
        const { outcome } = await observe(manager, method, input, output);

        expect(outcome).toBe('returned');
        expect(calls.temp.map(({ mode }) => mode)).toEqual([0o755]);
        expect(modeOf(output) & 0o7000).toBe(0);
      }
    );
  }

  // The same decision as in the real processes above, and what they do not show:
  // a folder that is missing and may be neither looked at nor created.
  it.each(METHODS)(
    '%s creates a folder it may not look at if it is allowed to',
    async method => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      for (const [there, allowed] of [
        [true, false],
        [false, true],
        [false, false],
      ] as const) {
        const dir = newDir();
        const folder = path.join(dir, 'folder');
        const output = path.join(folder, 'output');
        if (there) {
          realFs.mkdirSync(folder);
        }
        const { manager } = await recorded(input, output, { refuse: ['look'] });
        const asked: string[] = [];
        restrict((scope, file) => {
          asked.push(`${scope} ${file}`);
          return allowed;
        });
        const observed = await observe(manager, method, input, output);
        Reflect.deleteProperty(process, 'permission');

        expect(asked).toEqual([`fs.write ${folder}`]);
        if (there || allowed) {
          expect(observed).toMatchObject({ outcome: 'returned' });
          expect(realFs.readdirSync(folder)).toEqual(['output']);
          expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
        } else {
          expect(observed).toMatchObject({
            outcome: FAILURE_CODE[method],
            causeCode: 'ENOENT',
          });
          expect(realFs.readdirSync(dir)).toEqual([]);
        }
      }
    }
  );

  // Only Windows answers a failed rename with a copy. That needs permission to
  // read the temp file as well, so it would be refused for the same reason.
  it.each(METHODS)(
    '%s does not try to copy when the rename is refused, on Windows either',
    async method => {
      const input = await inputFor(method, pattern(10));
      const dir = newDir();
      const output = path.join(dir, 'output');
      realFs.writeFileSync(output, 'written earlier');
      const { manager, calls } = await recorded(input, output, {
        refuse: ['rename', 'copy'],
      });
      const fresh = await import('../crypto-manager');
      // The native Argon2 package looks at the platform while it loads.
      await fresh.getArgon2Provider();
      restrict();
      const platform = Object.getOwnPropertyDescriptor(
        process,
        'platform'
      ) as PropertyDescriptor;
      Object.defineProperty(process, 'platform', {
        ...platform,
        value: 'win32',
      });
      let observed: Observed;
      try {
        observed = await observe(manager, method, input, output);
      } finally {
        Object.defineProperty(process, 'platform', platform);
      }

      expect(observed).toMatchObject({
        outcome: FAILURE_CODE[method],
        causeCode: 'ERR_ACCESS_DENIED',
      });
      expect(calls.moves).toEqual(['rename']);
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect(realFs.readFileSync(output, 'utf8')).toBe('written earlier');
    }
  );

  it.each(ENCRYPT_METHODS)(
    '%s fails if it cannot tell which permissions to give for another reason',
    async method => {
      const input = await inputFor(method, pattern(10));
      const dir = newDir();
      const output = path.join(dir, 'output');
      realFs.writeFileSync(output, 'written earlier');
      const { manager } = await recorded(input, output, {
        lstat: () => {
          throw Object.assign(new Error('EIO: injected'), { code: 'EIO' });
        },
      });
      restrict();

      expect(await observe(manager, method, input, output)).toMatchObject({
        outcome: FAILURE_CODE[method],
        causeCode: 'EIO',
      });
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect(realFs.readFileSync(output, 'utf8')).toBe('written earlier');
    }
  );
});
