/**
 * How the four file methods create their output (SF-02).
 *
 * Every output is written to a temp file beside it and renamed into place, so:
 *
 *  - other users can read neither a new decrypted file nor the temp file, which
 *    holds data whose tag has not been checked yet: both are 0600;
 *  - replacing a file keeps that file's permissions, whatever the umask is;
 *  - the temp file is always one this call created. If something already has its
 *    name, the call fails, and what is there is neither written to nor deleted;
 *  - the data is on the disk before the rename makes it visible, and a failure
 *    to put it there fails the call;
 *  - a rename that fails is an error. Only Windows, where a locked target can
 *    make it fail, falls back to copying.
 *
 * Before, a decrypted file was 0644 under the usual umask, also where it replaced
 * a 0600 file, and a failed rename was answered by writing through whatever the
 * output path pointed to.
 *
 * Permission bits and symbolic links are checked on POSIX only. Everything else
 * here runs on every platform.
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
import { spawnSync } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import * as realFs from 'node:fs';
import nodeFs from 'node:fs';
import * as realFsPromises from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import { pathToFileURL } from 'node:url';
import { CryptoManager } from '../crypto-manager';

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

const TEST_DIR = realFs.mkdtempSync(path.join(tmpdir(), 'file-output-safety-'));
afterAll(() => {
  realFs.rmSync(TEST_DIR, { recursive: true, force: true });
});

const REAL_PLATFORM = Object.getOwnPropertyDescriptor(
  process,
  'platform'
) as PropertyDescriptor;
/** Undone after each test. `jest.replaceProperty` refuses read-only properties. */
const setPlatform = (value: typeof process.platform): void => {
  Object.defineProperty(process, 'platform', { ...REAL_PLATFORM, value });
};

let originalUmask: number;
beforeEach(() => {
  // The usual default. Under a stricter one the old behaviour would look right.
  originalUmask = process.umask(0o022);
});
afterEach(() => {
  process.umask(originalUmask);
  Object.defineProperty(process, 'platform', REAL_PLATFORM);
  jest.restoreAllMocks();
  jest.unstable_unmockModule('node:fs');
  jest.unstable_unmockModule('node:fs/promises');
  jest.resetModules();
});

const newDir = (): string => realFs.mkdtempSync(path.join(TEST_DIR, 'case-'));

/** Bytes that do not repeat at a chunk boundary, so a misplaced write shows. */
const pattern = (length: number): Buffer =>
  Buffer.from(Uint8Array.from({ length }, (_, i) => (i * 7 + (i >> 8)) & 255));

/** Permission bits of what `file` itself is; a symbolic link is not followed. */
const modeOf = (file: string): number => realFs.lstatSync(file).mode & 0o7777;

const writeWithMode = (file: string, data: string, mode: number): void => {
  realFs.writeFileSync(file, data);
  realFs.chmodSync(file, mode); // `writeFileSync` would apply the umask
};

/** Change one bit of the byte that is `fromEnd` bytes before the end. */
function flipByte(file: string, fromEnd: number): void {
  const bytes = realFs.readFileSync(file);
  bytes.writeUInt8(
    bytes.readUInt8(bytes.length - fromEnd) ^ 1,
    bytes.length - fromEnd
  );
  realFs.writeFileSync(file, bytes);
}

/** Run a sync or async method and return what it throws, if anything. */
async function failureOf(
  run: () => void | Promise<void>
): Promise<{ code?: string; message?: string } | undefined> {
  try {
    await run();
    return undefined;
  } catch (error) {
    return error as { code?: string; message?: string };
  }
}

/**
 * An input for `method` that holds `plain`, sealed if the method decrypts. It
 * lives in a folder of its own, so the folder of the output holds only what the
 * call under test puts there.
 */
async function inputFor(method: Method, plain: Buffer): Promise<string> {
  const dir = newDir();
  const file = path.join(dir, 'plain');
  realFs.writeFileSync(file, plain);
  if (method === 'encryptFile' || method === 'encryptFileSync') {
    return file;
  }
  const sealed = path.join(dir, 'sealed');
  await new CryptoManager(CHEAP)[
    method === 'decryptFile' ? 'encryptFile' : 'encryptFileSync'
  ](file, sealed, PASSWORD);
  return sealed;
}

/** A sealed file whose last body byte was changed, so only the tag shows it. */
async function tamperedFor(
  method: (typeof DECRYPT_METHODS)[number],
  plain: Buffer
): Promise<string> {
  const file = await inputFor(method, plain);
  flipByte(file, 17);
  return file;
}

/** The plaintext behind what `method` wrote to `output`. */
async function plaintextOf(method: Method, output: string): Promise<Buffer> {
  if (method === 'decryptFile' || method === 'decryptFileSync') {
    return realFs.readFileSync(output);
  }
  const back = path.join(newDir(), 'back');
  await new CryptoManager(CHEAP)[
    method === 'encryptFile' ? 'decryptFile' : 'decryptFileSync'
  ](output, back, PASSWORD);
  return realFs.readFileSync(back);
}

// ---------------------------------------------------------------------------
// Permissions
// ---------------------------------------------------------------------------

describe('the permissions of an output', () => {
  // Nothing, less than one read, and several reads: the async methods know the
  // descriptor of the temp file at a different moment in each case.
  const SIZES = [0, 10, 3 * CHUNK + 1];

  it.each([
    ['decryptFile', '0600', 0o600],
    ['decryptFileSync', '0600', 0o600],
    // Ciphertext is no secret, so it follows the umask like any other new file.
    ['encryptFile', '0644', 0o644],
    ['encryptFileSync', '0644', 0o644],
  ] as const)(
    '%s creates a new file with mode %s',
    async (method, _name, mode) => {
      for (const size of SIZES) {
        const dir = newDir();
        const output = path.join(dir, 'output');
        const plain = pattern(size);
        await new CryptoManager(CHEAP)[method](
          await inputFor(method, plain),
          output,
          PASSWORD
        );

        expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
        expect(realFs.readdirSync(dir)).toEqual(['output']);
        if (ON_POSIX) {
          expect({ size, mode: modeOf(output) }).toEqual({ size, mode });
        }
      }
    }
  );

  it.each(METHODS)(
    '%s keeps the permissions of the file it replaces',
    async method => {
      // Stricter than the umask, looser than it, without write permission, and
      // with a set-user-ID bit, which only ever belonged to the old program.
      const MODES = [
        [0o600, 0o600],
        [0o640, 0o640],
        [0o666, 0o666],
        [0o400, 0o400],
        [0o4755, 0o755],
      ] as const;
      for (const size of SIZES) {
        const plain = pattern(size);
        const input = await inputFor(method, plain);
        for (const [before, after] of ON_POSIX ? MODES : MODES.slice(0, 1)) {
          const dir = newDir();
          const output = path.join(dir, 'output');
          writeWithMode(output, 'written earlier', before);
          await new CryptoManager(CHEAP)[method](input, output, PASSWORD);

          expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
          expect(realFs.readdirSync(dir)).toEqual(['output']);
          if (ON_POSIX) {
            expect({ size, before, after: modeOf(output) }).toEqual({
              size,
              before,
              after,
            });
          }
        }
      }
    }
  );

  it.each(DECRYPT_METHODS)(
    '%s replaces a symbolic link by a private file and leaves its target alone',
    async method => {
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const dir = newDir();
      const output = path.join(dir, 'output');
      const target = path.join(newDir(), 'target');
      writeWithMode(target, 'the target', 0o644);
      if (ON_POSIX) {
        realFs.symlinkSync(target, output);
      }
      await new CryptoManager(CHEAP)[method](input, output, PASSWORD);

      expect(realFs.lstatSync(output).isFile()).toBe(true);
      expect(realFs.readFileSync(output).equals(plain)).toBe(true);
      expect(realFs.readFileSync(target, 'utf8')).toBe('the target');
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      if (ON_POSIX) {
        expect(modeOf(output)).toBe(0o600);
        expect(modeOf(target)).toBe(0o644);
      }
    }
  );

  describe.each(DECRYPT_METHODS)('while %s writes the temp file', method => {
    const CHUNKS = 12;

    /**
     * Decrypt over a 0666 file and look at the temp file in every progress event
     * that comes after it was certainly requested: from the first body event on
     * the sync path, and from the second on the async one, where the file is
     * opened in the background. The last event comes after the rename.
     */
    async function watch(input: string): Promise<{
      modes: Set<number>;
      seen: number;
      code?: string;
      dir: string;
    }> {
      const dir = newDir();
      const output = path.join(dir, 'output');
      writeWithMode(output, 'written earlier', 0o666);
      const modes = new Set<number>();
      let events = 0;
      let seen = 0;
      const skipped = method === 'decryptFile' ? 2 : 1;
      const failure = await failureOf(() =>
        new CryptoManager(CHEAP)[method](input, output, PASSWORD, () => {
          events += 1;
          const temp = realFs.readdirSync(dir).find(f => f.endsWith('.tmp'));
          if (events > skipped && temp !== undefined) {
            seen += 1;
            modes.add(modeOf(path.join(dir, temp)));
          }
        })
      );
      return {
        modes,
        seen,
        dir,
        ...(failure?.code === undefined ? {} : { code: failure.code }),
      };
    }

    it('only its owner can read it, even when the file it will replace is open to all', async () => {
      const plain = pattern(CHUNKS * CHUNK);
      const { modes, seen, code, dir } = await watch(
        await inputFor(method, plain)
      );

      expect(code).toBeUndefined();
      expect(seen).toBeGreaterThan(1);
      if (ON_POSIX) {
        expect([...modes]).toEqual([0o600]);
        expect(modeOf(path.join(dir, 'output'))).toBe(0o666);
      }
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect(realFs.readFileSync(path.join(dir, 'output')).equals(plain)).toBe(
        true
      );
    });

    it('a forged input never gets more than that and leaves nothing behind', async () => {
      const { modes, seen, code, dir } = await watch(
        await tamperedFor(method, pattern(CHUNKS * CHUNK))
      );

      expect(code).toBe(FAILURE_CODE[method]);
      expect(seen).toBeGreaterThan(1);
      if (ON_POSIX) {
        expect([...modes]).toEqual([0o600]);
        expect(modeOf(path.join(dir, 'output'))).toBe(0o666);
      }
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect(realFs.readFileSync(path.join(dir, 'output'), 'utf8')).toBe(
        'written earlier'
      );
    });
  });
});

// ---------------------------------------------------------------------------
// The temp file is always a new one
// ---------------------------------------------------------------------------

describe('a temp name that is already taken', () => {
  const SUFFIX = Buffer.from('0123456789abcdef', 'hex');

  /** Make the random part of every temp name `SUFFIX`. */
  function forceTempName(): void {
    const real = nodeCrypto.randomBytes as (size: number) => Buffer;
    jest
      .spyOn(nodeCrypto, 'randomBytes')
      .mockImplementation(((size: number): Buffer =>
        size === SUFFIX.length
          ? Buffer.from(SUFFIX)
          : real(size)) as unknown as typeof nodeCrypto.randomBytes);
  }

  interface Scene {
    dir: string;
    output: string;
    /** Fails unless everything is as it was before the call. */
    expectUntouched: () => void;
  }

  /** Put a file, or a link to a file elsewhere, where the temp file would go. */
  function plant(kind: 'file' | 'link'): Scene {
    const dir = newDir();
    const output = path.join(dir, 'output');
    const taken = `${output}.${SUFFIX.toString('hex')}.tmp`;
    const file = kind === 'file' ? taken : path.join(newDir(), 'target');
    writeWithMode(file, 'not ours', 0o644);
    if (kind === 'link') {
      realFs.symlinkSync(file, taken);
    }
    const before = realFs.lstatSync(taken);
    return {
      dir,
      output,
      expectUntouched: (): void => {
        // The planted entry is still there, and there is no output.
        expect(realFs.readdirSync(dir)).toEqual([path.basename(taken)]);
        const after = realFs.lstatSync(taken);
        expect({ ino: after.ino, mode: after.mode }).toEqual({
          ino: before.ino,
          mode: before.mode,
        });
        expect(realFs.readFileSync(file, 'utf8')).toBe('not ours');
        if (ON_POSIX) {
          expect(modeOf(file)).toBe(0o644);
        }
      },
    };
  }

  // Creating a link needs a privilege on Windows.
  const KINDS = ON_POSIX ? (['file', 'link'] as const) : (['file'] as const);

  it.each(METHODS)(
    '%s fails and neither follows, overwrites nor deletes what has it',
    async method => {
      for (const kind of KINDS) {
        for (const size of [0, 10, 3 * CHUNK]) {
          const input = await inputFor(method, pattern(size));
          const scene = plant(kind);
          forceTempName();
          const failure = await failureOf(() =>
            new CryptoManager(CHEAP)[method](input, scene.output, PASSWORD)
          );
          jest.restoreAllMocks();

          expect({ kind, size, code: failure?.code }).toEqual({
            kind,
            size,
            code: FAILURE_CODE[method],
          });
          scene.expectUntouched();
        }
      }
    }
  );

  // In a real Node process, on the built package: Jest runs a test in a realm of
  // its own, where the library does not recognise Node's errors as errors and
  // reports them without their text.
  it('is what the error message and its cause say', () => {
    const dir = newDir();
    const input = path.join(dir, 'input');
    realFs.writeFileSync(input, 'some text');
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '--eval',
        `import crypto from 'node:crypto';
         import fs from 'node:fs';
         const [dist, dir, password, kinds] = process.argv.slice(1);
         const { CryptoManager } = await import(dist);
         const manager = new CryptoManager({
           memoryCost: 64, timeCost: 1, parallelism: 1, pbkdf2Iterations: 1000,
         });
         const input = { encryptFile: dir + '/input', encryptFileSync: dir + '/input',
           decryptFile: dir + '/sealed', decryptFileSync: dir + '/sealed-sync' };
         await manager.encryptFile(input.encryptFile, input.decryptFile, password);
         manager.encryptFileSync(input.encryptFile, input.decryptFileSync, password);
         const real = crypto.randomBytes;
         crypto.randomBytes = size => (size === 8 ? Buffer.alloc(8) : real(size));
         const messages = {};
         fs.writeFileSync(dir + '/target', 'not ours');
         for (const kind of kinds.split(',')) {
           for (const method of Object.keys(input)) {
             const output = dir + '/' + kind + '-' + method;
             const taken = output + '.0000000000000000.tmp';
             if (kind === 'link') fs.symlinkSync(dir + '/target', taken);
             else fs.writeFileSync(taken, 'not ours');
             const name = kind + ' ' + method;
             messages[name] = 'no error';
             try {
               await manager[method](input[method], output, password);
             } catch (error) {
               messages[name] = error.code + ' ' + /EEXIST/.exec(error.message) +
                 ', cause ' + error.cause?.code;
             }
           }
         }
         console.log(JSON.stringify(messages));`,
        pathToFileURL(path.join(process.cwd(), 'dist', 'index.js')).href,
        dir,
        PASSWORD,
        KINDS.join(),
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );

    expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
    expect(JSON.parse(stdout)).toEqual(
      Object.fromEntries(
        KINDS.flatMap(kind =>
          METHODS.map(method => [
            `${kind} ${method}`,
            `${FAILURE_CODE[method]} EEXIST, cause EEXIST`,
          ])
        )
      )
    );
  }, 30_000);

  // Now the call also fails for a reason of its own, which may be noticed before
  // the failed open is. Cleaning up must still not delete the file.
  it.each(DECRYPT_METHODS)(
    '%s does not delete it when the input is forged as well',
    async method => {
      for (const size of [0, 10, 3 * CHUNK]) {
        const input = await inputFor(method, pattern(size));
        flipByte(input, 1); // in the tag, which an empty file has too
        const scene = plant('file');
        forceTempName();
        const failure = await failureOf(() =>
          new CryptoManager(CHEAP)[method](input, scene.output, PASSWORD)
        );
        jest.restoreAllMocks();

        expect(failure?.code).toBe(FAILURE_CODE[method]);
        scene.expectUntouched();
      }
    }
  );

  it.each(['encryptFile', 'decryptFile'] as const)(
    '%s does not delete it when the call ends before the temp file is opened',
    async method => {
      const input = await inputFor(method, pattern(10));
      const scene = plant('file');
      forceTempName();
      const stop = new Error('stopped by the caller');
      const failure = await failureOf(() =>
        new CryptoManager(CHEAP)[method](input, scene.output, PASSWORD, () => {
          throw stop;
        })
      );

      expect(failure).toBe(stop);
      scene.expectUntouched();
    }
  );
});

// ---------------------------------------------------------------------------
// From the temp file to the output
// ---------------------------------------------------------------------------

/** One call that decides what ends up at the output path. */
interface Step {
  step: 'chmod' | 'fsync' | 'rename' | 'copy';
  /** The file it acts on, as it was when the call was made. */
  ino: number;
  size: number;
  mode: number;
  /** For a rename: a descriptor that was synced is still open on the file. */
  open?: boolean;
}

type Fault = 'chmod' | 'fsync' | 'close' | 'rename';
type Platform = typeof process.platform;

/**
 * A fresh manager whose calls to `fchmod`, `fsync`, `rename` and `copyFile`, in
 * their sync and async forms, are recorded in order. The ones in `faults` fail
 * with an error that names them, the others do their work. `platform` is what
 * `process.platform` says from here on.
 *
 * `closes` lists every request to close a descriptor that was synced. A failing
 * close still closes the file, as it does on Linux.
 */
async function instrumented(
  platform: Platform,
  faults: readonly Fault[] = []
): Promise<{ manager: CryptoManager; steps: Step[]; closes: number[] }> {
  const steps: Step[] = [];
  const closes: number[] = [];
  const synced = new Map<number, number>();
  const isOpenOn = (ino: number): boolean =>
    [...synced].some(([fd, file]) => {
      try {
        return file === ino && realFs.fstatSync(fd).ino === ino;
      } catch {
        return false; // closed
      }
    });
  const record = (step: Step['step'], file: number | string): void => {
    const { ino, size, mode } =
      typeof file === 'number' ? realFs.fstatSync(file) : realFs.statSync(file);
    if (step === 'fsync' && typeof file === 'number') {
      synced.set(file, ino);
    }
    steps.push({
      step,
      ino,
      size,
      mode: mode & 0o777,
      ...(step === 'rename' ? { open: isOpenOn(ino) } : {}),
    });
    failIfAsked(step);
  };
  const failIfAsked = (step: Fault | 'copy'): void => {
    if (faults.some(fault => fault === step)) {
      throw Object.assign(new Error(`EBUSY: injected ${step} failure`), {
        code: 'EBUSY',
      });
    }
  };
  type Callback = (error: Error | null) => void;
  /** `run`, or the injected failure handed to the callback. */
  const recorded = (
    step: Step['step'],
    fd: number,
    callback: Callback,
    run: () => void
  ): void => {
    try {
      record(step, fd);
    } catch (error) {
      process.nextTick(callback, error);
      return;
    }
    run();
  };

  // The write stream takes `fsync` and `close` from here, not from an import.
  const fsync = nodeFs.fsync;
  jest.spyOn(nodeFs, 'fsync').mockImplementation(((
    fd: number,
    callback: Callback
  ) => {
    recorded('fsync', fd, callback, () => fsync(fd, callback));
  }) as unknown as typeof nodeFs.fsync);
  const close = nodeFs.close;
  jest.spyOn(nodeFs, 'close').mockImplementation(((
    fd: number,
    callback: Callback
  ) => {
    if (!synced.has(fd)) {
      close(fd, callback);
      return;
    }
    closes.push(fd);
    close(fd, error => {
      let result = error;
      try {
        failIfAsked('close');
      } catch (injected) {
        result = injected as Error;
      }
      callback(result);
    });
  }) as unknown as typeof nodeFs.close);

  jest.resetModules();
  jest.unstable_mockModule('node:fs', () => ({
    ...realFs,
    fsync: (fd: number, callback: Callback): void => {
      nodeFs.fsync(fd, callback);
    },
    fchmod: (fd: number, mode: number, callback: Callback): void => {
      recorded('chmod', fd, callback, () => realFs.fchmod(fd, mode, callback));
    },
    lstatSync: (
      ...args: Parameters<typeof realFs.lstatSync>
    ): ReturnType<typeof realFs.lstatSync> | undefined => {
      const stats = realFs.lstatSync(...args);
      if (stats && args[0] === foreignFile) {
        stats.uid = Number(stats.uid) + 1;
      }
      return stats;
    },
    fsyncSync: (fd: number): void => {
      record('fsync', fd);
      realFs.fsyncSync(fd);
    },
    fchmodSync: (fd: number, mode: number): void => {
      record('chmod', fd);
      realFs.fchmodSync(fd, mode);
    },
    closeSync: (fd: number): void => {
      if (synced.has(fd)) {
        closes.push(fd);
      }
      realFs.closeSync(fd);
      if (synced.has(fd)) {
        failIfAsked('close');
      }
    },
    renameSync: (from: string, to: string): void => {
      record('rename', from);
      realFs.renameSync(from, to);
    },
    copyFileSync: (from: string, to: string): void => {
      record('copy', from);
      realFs.copyFileSync(from, to);
    },
  }));
  jest.unstable_mockModule('node:fs/promises', () => ({
    ...realFsPromises,
    rename: async (from: string, to: string): Promise<void> => {
      record('rename', from);
      await realFsPromises.rename(from, to);
    },
    copyFile: async (from: string, to: string): Promise<void> => {
      record('copy', from);
      await realFsPromises.copyFile(from, to);
    },
  }));

  const fresh = await import('../crypto-manager');
  // The native Argon2 package looks at the platform while it loads.
  await fresh.getArgon2Provider();
  setPlatform(platform);
  return { manager: new fresh.CryptoManager(CHEAP), steps, closes };
}

/**
 * Have the next `node:fs` that is imported say that `file` belongs to another
 * user. Making one that really does takes root.
 */
function disown(file: string): void {
  foreignFile = file;
}
let foreignFile: string | undefined;
afterEach(() => {
  foreignFile = undefined;
});

/** A platform on which the POSIX rules apply; the real one if it is one. */
const POSIX: Platform = ON_POSIX ? process.platform : 'linux';

describe('from the temp file to the output', () => {
  const SIZES = [0, 10, 3 * CHUNK + 1];

  it.each(METHODS)(
    '%s writes everything to the disk and closes the file before the rename',
    async method => {
      for (const size of SIZES) {
        const plain = pattern(size);
        const input = await inputFor(method, plain);
        const output = path.join(newDir(), 'output');
        writeWithMode(output, 'written earlier', 0o666);
        const { manager, steps } = await instrumented(POSIX);
        await manager[method](input, output, PASSWORD);
        jest.restoreAllMocks();

        const final = realFs.statSync(output);
        const file = { ino: final.ino, size: final.size };
        // The permissions come first, so that they are on the disk as well.
        expect(steps).toEqual([
          // Windows shows the same permissions for both files: nothing to change.
          ...(ON_POSIX
            ? [{ step: 'chmod', ...file, mode: expect.any(Number) }]
            : []),
          { step: 'fsync', ...file, mode: final.mode & 0o777 },
          { step: 'rename', ...file, mode: final.mode & 0o777, open: false },
        ]);
        expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
      }
    }
  );

  it.each(METHODS)(
    '%s takes no permissions over from a file that belongs to somebody else',
    async method => {
      // Who can write to the folder could otherwise choose who may read the
      // plaintext, by putting a file that is open to all there first.
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const output = path.join(newDir(), 'output');
      writeWithMode(output, 'planted', 0o666);
      disown(output);
      const { manager, steps } = await instrumented(POSIX);
      await manager[method](input, output, PASSWORD);
      jest.restoreAllMocks();

      expect(steps.map(({ step }) => step)).toEqual(['fsync', 'rename']);
      if (ON_POSIX) {
        expect(modeOf(output)).toBe(
          method.startsWith('decrypt') ? 0o600 : 0o644
        );
      }
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
    }
  );

  it.each(METHODS)(
    '%s changes no permissions if they are right already',
    async method => {
      // Some mounts refuse every change of permissions and show the same ones for
      // all files. Replacing a file there has to keep working.
      const plain = pattern(10);
      const input = await inputFor(method, plain);
      const output = path.join(newDir(), 'output');
      const mode = method.startsWith('decrypt') ? 0o600 : 0o644;
      writeWithMode(output, 'written earlier', mode);
      const { manager, steps } = await instrumented(POSIX, ['chmod']);
      const failure = await failureOf(() =>
        manager[method](input, output, PASSWORD)
      );
      jest.restoreAllMocks();

      expect(failure).toBeUndefined();
      expect(steps.map(({ step }) => step)).toEqual(['fsync', 'rename']);
      if (ON_POSIX) {
        expect(modeOf(output)).toBe(mode);
      }
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
    }
  );

  it.each(DECRYPT_METHODS)(
    '%s does not widen the permissions or rename anything for a forged input',
    async method => {
      const input = await tamperedFor(method, pattern(3 * CHUNK));
      const dir = newDir();
      const output = path.join(dir, 'output');
      writeWithMode(output, 'written earlier', 0o666);
      const { manager, steps } = await instrumented(POSIX);
      const failure = await failureOf(() =>
        manager[method](input, output, PASSWORD)
      );

      expect(failure?.code).toBe(FAILURE_CODE[method]);
      expect(steps.filter(({ step }) => step !== 'fsync')).toEqual([]);
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect(realFs.readFileSync(output, 'utf8')).toBe('written earlier');
    }
  );

  it.each(
    METHODS.flatMap(method =>
      // On Windows no permissions differ, so none are changed (see above).
      (ON_POSIX
        ? (['chmod', 'fsync', 'close', 'rename'] as const)
        : (['fsync', 'close', 'rename'] as const)
      ).map(fault => [method, fault] as const)
    )
  )(
    '%s fails if the %s fails: no copy, no temp file, the old output intact',
    async (method, fault) => {
      const input = await inputFor(method, pattern(3 * CHUNK));
      const dir = newDir();
      const output = path.join(dir, 'output');
      writeWithMode(output, 'written earlier', 0o640);
      const mode = modeOf(output);
      const { manager, steps, closes } = await instrumented(POSIX, [fault]);
      const progress: [number, number][] = [];
      const failure = await failureOf(() =>
        manager[method](input, output, PASSWORD, (processed, total) => {
          progress.push([processed, total]);
        })
      );

      expect(failure?.code).toBe(FAILURE_CODE[method]);
      expect(failure?.message).toContain(`EBUSY: injected ${fault} failure`);
      const names = steps.map(({ step }) => step);
      expect(names).not.toContain('copy');
      expect(names.includes('rename')).toBe(fault === 'rename');
      // Never twice, also if it fails: by then the number can belong to a file
      // that another part of the program has opened. (Without a sync there was
      // no descriptor to follow.)
      expect(closes).toHaveLength(names.includes('fsync') ? 1 : 0);
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect(realFs.readFileSync(output, 'utf8')).toBe('written earlier');
      expect(modeOf(output)).toBe(mode);
      // The event that says the output is in place never came.
      const { size } = realFs.statSync(input);
      expect(progress.filter(([done]) => done === size)).toHaveLength(
        // Except for this method, the last read is reported with the same numbers.
        method === 'encryptFileSync' ? 0 : 1
      );
    }
  );

  it.each(METHODS)(
    '%s on Windows copies when the rename fails, and never touches permissions',
    async method => {
      const plain = pattern(3 * CHUNK);
      const input = await inputFor(method, plain);
      const dir = newDir();
      const output = path.join(dir, 'output');
      realFs.writeFileSync(output, 'written earlier');
      const { manager, steps } = await instrumented('win32', ['rename']);
      await manager[method](input, output, PASSWORD);
      jest.restoreAllMocks();

      expect(steps.map(({ step }) => step)).toEqual([
        'fsync',
        'rename',
        'copy',
      ]);
      expect(realFs.readdirSync(dir)).toEqual(['output']);
      expect((await plaintextOf(method, output)).equals(plain)).toBe(true);
    }
  );

  describe.each(['encryptFile', 'decryptFile'] as const)('%s', method => {
    /**
     * Run `method` on `size` bytes, with a stream from `create` in place of the
     * temp stream.
     */
    async function withStream(
      create: (
        ...args: Parameters<typeof realFs.createWriteStream>
      ) => Writable,
      size = 10
    ): Promise<{ message: string | undefined; dir: string }> {
      const input = await inputFor(method, pattern(size));
      const dir = newDir();
      const output = path.join(dir, 'output');
      realFs.writeFileSync(output, 'written earlier');
      jest.resetModules();
      jest.unstable_mockModule('node:fs', () => ({
        ...realFs,
        createWriteStream: create,
      }));
      const fresh = await import('../crypto-manager');
      const failure = await failureOf(() =>
        new fresh.CryptoManager(CHEAP)[method](input, output, PASSWORD)
      );
      expect(failure?.code).toBe(FAILURE_CODE[method]);
      expect(realFs.readFileSync(output, 'utf8')).toBe('written earlier');
      return { message: failure?.message, dir };
    }

    it('deletes the temp file when the stream fails while the file is being opened', async () => {
      let created = '';
      const { dir } = await withStream((...args) => {
        const stream = realFs.createWriteStream(...args);
        stream.once('close', () => {
          created = realFs.readdirSync(path.dirname(String(args[0]))).join();
        });
        stream.destroy(new Error('failed during the open'));
        return stream;
      });

      // It did exist: without this, there would have been nothing to delete.
      expect(created).toMatch(/^output,output\.[0-9a-f]{16}\.tmp$/);
      expect(realFs.readdirSync(dir)).toEqual(['output']);
    });

    // An empty file has no body to stream, so nothing notices the failure before
    // the stream is next used.
    it.each([
      ['write failed', 10],
      ['write failed, for an empty file', 0],
    ])(
      'reports why a %s, not that the stream was gone afterwards',
      async (_name, size) => {
        const { message, dir } = await withStream(() => {
          const full = new Error('ENOSPC: injected write failure');
          const stream = new Writable({
            write: (_chunk, _encoding, callback): void => {
              callback(full);
            },
          });
          if (size === 0 && method === 'decryptFile') {
            stream.destroy(full);
          }
          return stream;
        }, size);

        expect(message).toContain('ENOSPC: injected write failure');
        expect(realFs.readdirSync(dir)).toEqual(['output']);
      }
    );
  });
});
