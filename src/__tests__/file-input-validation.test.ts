/**
 * What the four file methods accept as input (SF-13).
 *
 * Every file is one AES-GCM message whose size is checked against the GCM bound
 * before the work starts. That check is worth something only if the size is
 * true, so:
 *
 *  - an input that is not a regular file (a device, a named pipe, a directory)
 *    is refused with `INPUT_FILE_NOT_REGULAR`, before any key derivation;
 *  - an input that turns out longer or shorter than the size it had when it was
 *    opened is refused by both encrypt methods with `INPUT_FILE_CHANGED`, and no
 *    byte past that size reaches the cipher. This is noticed while reading, so
 *    after the key derivation. The decrypt methods need no such check: they read
 *    the length the file had when it was opened and authenticate all of it.
 *
 * Before, `encryptFile('/dev/zero', ...)` read forever, and `encryptFileSync`
 * sealed an empty message for a file that reports size 0 and has content, as
 * those under `/proc` do.
 *
 * Every refusal is checked for the exact code, for no output and no temp file
 * left behind, and for the descriptor being closed.
 */
import { afterAll, afterEach, describe, expect, it, jest } from '@jest/globals';
import { execFileSync, spawnSync } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import * as realFs from 'node:fs';
import * as realFsPromises from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { CryptoManager } from '../crypto-manager';

const PASSWORD = 'correct horse battery staple';
const CHEAP = {
  memoryCost: 64,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 1000,
} as const;

/** Devices, named pipes and `mkfifo` do not exist on Windows. */
const ON_POSIX = process.platform !== 'win32';

/** The size of one read, on the async and on the sync path. */
const CHUNK = 64 * 1024;
/** Bytes a v1 file adds to its plaintext: header, salt, IV, tag. */
const OVERHEAD = 22 + 32 + 12 + 16;

const ENCRYPT_METHODS = ['encryptFile', 'encryptFileSync'] as const;
const DECRYPT_METHODS = ['decryptFile', 'decryptFileSync'] as const;
const METHODS = [...ENCRYPT_METHODS, ...DECRYPT_METHODS] as const;
type Method = (typeof METHODS)[number];

const TEST_DIR = realFs.mkdtempSync(
  path.join(tmpdir(), 'file-input-validation-')
);
afterAll(() => {
  realFs.rmSync(TEST_DIR, { recursive: true, force: true });
});
afterEach(() => {
  jest.restoreAllMocks();
});

const newDir = (): string => realFs.mkdtempSync(path.join(TEST_DIR, 'case-'));

/** A new named pipe that nothing has open. */
function newFifo(): string {
  const fifo = path.join(newDir(), 'fifo');
  execFileSync('mkfifo', [fifo]);
  return fifo;
}

/** Bytes that do not repeat at a chunk boundary, so a misplaced read shows. */
const pattern = (length: number): Buffer =>
  Buffer.from(Uint8Array.from({ length }, (_, i) => (i * 7 + (i >> 8)) & 255));

/** Run a sync or async method; either way a failure becomes a rejection. */
const settle = async (run: () => void | Promise<void>): Promise<void> => {
  await run();
};

// ---------------------------------------------------------------------------
// One observed call
// ---------------------------------------------------------------------------

interface Observed {
  /** `returned`, or the code of the `CryptoError`, or another error's text. */
  outcome: string;
  type: string | undefined;
  message: string;
  /** Calls to `deriveKey` / `deriveKeySync`. */
  keyDerivations: number;
  /** Plaintext bytes handed to a cipher. */
  bytesToCipher: number;
  progress: [processed: number, total: number][];
  /** Everything below the call's own directory; the output is `new/output`. */
  files: string[];
}

/** Count the bytes entering each cipher, through a pipe or through `update()`. */
function countCipherInput(): { bytes: number } {
  const count = { bytes: 0 };
  const create = nodeCrypto.createCipheriv as (
    ...args: unknown[]
  ) => nodeCrypto.CipherGCM;
  jest.spyOn(nodeCrypto, 'createCipheriv').mockImplementation(((
    ...args: unknown[]
  ) => {
    const cipher = create(...args);
    for (const name of ['write', 'update'] as const) {
      const real = cipher[name].bind(cipher) as (...a: unknown[]) => unknown;
      Object.defineProperty(cipher, name, {
        value: (data: Uint8Array, ...rest: unknown[]): unknown => {
          count.bytes += data.length;
          return real(data, ...rest);
        },
      });
    }
    return cipher;
  }) as unknown as typeof nodeCrypto.createCipheriv);
  return count;
}

/**
 * Call `method` on `input`, writing to a folder that does not exist yet.
 * `onProgress` runs inside each progress event, after it has been recorded.
 */
async function observe(
  method: Method,
  input: string,
  onProgress: (processed: number, total: number) => void = () => {}
): Promise<Observed> {
  const dir = newDir();
  const manager = new CryptoManager(CHEAP);
  const derivations = [
    jest.spyOn(manager, 'deriveKey'),
    jest.spyOn(manager, 'deriveKeySync'),
  ];
  const cipherInput = countCipherInput();
  const progress: Observed['progress'] = [];

  let error: unknown;
  try {
    await manager[method](
      input,
      path.join(dir, 'new', 'output'),
      PASSWORD,
      (processed, total) => {
        progress.push([processed, total]);
        onProgress(processed, total);
      }
    );
  } catch (caught) {
    error = caught;
  }
  const { code, type, message } = (error ?? {}) as {
    code?: string;
    type?: string;
    message?: string;
  };
  const observed = {
    outcome: error === undefined ? 'returned' : (code ?? String(error)),
    type,
    message: message ?? '',
    keyDerivations: derivations.reduce(
      (sum, spy) => sum + spy.mock.calls.length,
      0
    ),
    bytesToCipher: cipherInput.bytes,
    progress,
    files: (realFs.readdirSync(dir, { recursive: true }) as string[]).sort(),
  };
  jest.restoreAllMocks();
  return observed;
}

// ---------------------------------------------------------------------------
// Not a regular file
// ---------------------------------------------------------------------------

describe('an input that is not a regular file', () => {
  /** Stops an endless read, so a missing check fails the test and ends it. */
  const stopAfterOneMebibyte = (processed: number): void => {
    if (processed >= 2 ** 20) {
      throw new Error(`still reading after ${processed} bytes`);
    }
  };

  it.each(METHODS)(
    '%s refuses it before deriving a key, reporting progress or creating anything',
    async method => {
      // A directory is refused everywhere; the devices exist on POSIX only.
      const inputs = [newDir()];
      let pipe: number | undefined;
      if (ON_POSIX) {
        const fifo = newFifo();
        // Held open for reading and writing, so that no open here can wait.
        pipe = realFs.openSync(fifo, 'r+');
        inputs.push('/dev/zero', '/dev/null', fifo);
      }

      const observed: Record<string, Observed> = {};
      try {
        for (const input of inputs) {
          observed[input] = await observe(method, input, stopAfterOneMebibyte);
        }
      } finally {
        if (pipe !== undefined) {
          realFs.closeSync(pipe);
        }
      }

      expect(observed).toEqual(
        Object.fromEntries(
          inputs.map(input => [
            input,
            {
              outcome: 'INPUT_FILE_NOT_REGULAR',
              type: 'FILE_ERROR',
              message: `Input is not a regular file: ${input}`,
              keyDerivations: 0,
              bytesToCipher: 0,
              progress: [],
              files: [],
            },
          ])
        )
      );
    }
  );

  // A named pipe nobody writes to: a plain open would wait for a writer for
  // ever, and `encryptFileSync` would take the whole process with it. So this
  // runs in a child, on the built package, and the child is killed if it waits.
  it.each(METHODS)(
    '%s refuses a named pipe that has no writer instead of waiting for one',
    method => {
      const inputs = [newDir()]; // refused everywhere; pipes exist on POSIX only
      if (ON_POSIX) {
        inputs.push(newFifo());
      }
      const dir = newDir();
      const { status, signal, stdout, stderr } = spawnSync(
        process.execPath,
        [
          '--input-type=module',
          '--eval',
          `const [dist, method, output, ...inputs] = process.argv.slice(1);
           const { CryptoManager } = await import(dist);
           const manager = new CryptoManager({ memoryCost: 64, timeCost: 1 });
           const codes = [];
           for (const input of inputs) {
             try {
               await manager[method](input, output, '${PASSWORD}');
               codes.push('returned');
             } catch (error) {
               codes.push(error.code);
             }
           }
           console.log(JSON.stringify(codes));`,
          pathToFileURL(path.join(process.cwd(), 'dist', 'index.js')).href,
          method,
          path.join(dir, 'output'),
          ...inputs,
        ],
        { encoding: 'utf8', timeout: 20_000, killSignal: 'SIGKILL' }
      );

      expect({ status, signal, stderr }).toEqual({
        status: 0,
        signal: null,
        stderr: '',
      });
      expect(JSON.parse(stdout)).toEqual(
        inputs.map(() => 'INPUT_FILE_NOT_REGULAR')
      );
      expect(realFs.readdirSync(dir)).toEqual([]);
    },
    30_000
  );
});

// ---------------------------------------------------------------------------
// A size that turns out to be wrong
// ---------------------------------------------------------------------------

describe('an encrypt input that does not match the size it was opened with', () => {
  const refusal = (input: string): Partial<Observed> => ({
    outcome: 'INPUT_FILE_CHANGED',
    type: 'FILE_ERROR',
    message: `Input file size changed or was reported incorrectly: ${input}`,
    // The folder for the output, and neither an output nor a temp file in it.
    files: ['new'],
  });

  it.each(ENCRYPT_METHODS)(
    '%s refuses a file that reports size 0 and has content',
    async method => {
      const late = path.join(newDir(), 'input');
      realFs.writeFileSync(late, '');
      const observed: Record<string, Observed> = {
        // The first event comes after the size was taken and before any read.
        [late]: await observe(method, late, processed => {
          if (processed === 0) {
            realFs.appendFileSync(late, 'late content');
          }
        }),
      };

      // A regular file by type, which always reports size 0. Linux only.
      const proc = '/proc/self/status';
      if (realFs.existsSync(proc)) {
        expect(realFs.statSync(proc).size).toBe(0);
        expect(realFs.readFileSync(proc).length).toBeGreaterThan(0);
        observed[proc] = await observe(method, proc);
      }

      for (const [input, result] of Object.entries(observed)) {
        observed[input] = { ...result, keyDerivations: 0 }; // not judged here
      }
      expect(observed).toEqual(
        Object.fromEntries(
          Object.keys(observed).map(input => [
            input,
            {
              ...refusal(input),
              keyDerivations: 0,
              bytesToCipher: 0,
              progress: [[0, 0]],
            },
          ])
        )
      );
    }
  );

  // Sixteen reads. The change is made while the first of them is reported, and
  // a stream reads ahead by one at most, so the end is always read after it.
  const EXACT = 16 * CHUNK;
  const UNEVEN = EXACT - 1000;
  const CHANGES = [
    ['grows by one byte', EXACT, EXACT + 1],
    ['grows by one byte inside the last read', UNEVEN, UNEVEN + 1],
    ['grows by several reads', EXACT, EXACT + 3 * CHUNK],
    ['loses its last byte', EXACT, EXACT - 1],
    ['loses its second half', EXACT, EXACT / 2],
    ['is emptied', EXACT, 0],
  ] as const;
  it.each(
    ENCRYPT_METHODS.flatMap(method =>
      CHANGES.map(change => [method, ...change] as const)
    )
  )('%s refuses a file that %s', async (method, _change, before, after) => {
    const input = path.join(newDir(), 'input');
    realFs.writeFileSync(input, pattern(before));
    // `encryptFileSync` reports nothing between the first event, which comes
    // before it reads, and the last.
    const changeAt = method === 'encryptFile' ? 2 : 1;
    let events = 0;
    const observed = await observe(method, input, () => {
      events += 1;
      if (events !== changeAt) {
        return;
      }
      if (after > before) {
        realFs.appendFileSync(input, pattern(after - before));
      } else {
        realFs.truncateSync(input, after);
      }
    });

    expect(observed).toMatchObject(refusal(input));
    expect(realFs.statSync(input).size).toBe(after);
    // Nothing past the size that was checked is sealed or reported.
    expect(observed.bytesToCipher).toBeLessThanOrEqual(before);
    for (const [processed, total] of observed.progress) {
      expect(processed).toBeLessThanOrEqual(before);
      expect(total).toBe(before);
    }
  });

  it.each(ENCRYPT_METHODS)(
    '%s leaves an existing output untouched when it refuses',
    async method => {
      const dir = newDir();
      const input = path.join(dir, 'input');
      const output = path.join(dir, 'output');
      realFs.writeFileSync(input, pattern(10));
      realFs.writeFileSync(output, 'written earlier');

      const manager = new CryptoManager(CHEAP);
      await expect(
        settle(() =>
          manager[method](input, output, PASSWORD, processed => {
            if (processed === 0) {
              realFs.appendFileSync(input, 'x');
            }
          })
        )
      ).rejects.toMatchObject({ code: 'INPUT_FILE_CHANGED' });

      expect(realFs.readFileSync(output, 'utf8')).toBe('written earlier');
      expect(realFs.readdirSync(dir).sort()).toEqual(['input', 'output']);
    }
  );
});

describe('a ciphertext that changes after it was opened', () => {
  const PLAIN = pattern(3 * CHUNK);

  /** Decrypt a ciphertext that `change` edits before its body is read. */
  async function decryptWhile(
    method: (typeof DECRYPT_METHODS)[number],
    change: (sealed: string) => void
  ): Promise<{ outcome: string; output: Buffer | null; files: string[] }> {
    const dir = newDir();
    const plain = path.join(dir, 'plain');
    const sealed = path.join(dir, 'sealed');
    const output = path.join(dir, 'output');
    realFs.writeFileSync(plain, PLAIN);
    const manager = new CryptoManager(CHEAP);
    const encrypt =
      method === 'decryptFile' ? 'encryptFile' : 'encryptFileSync';
    await manager[encrypt](plain, sealed, PASSWORD);

    const outcome = await settle(() =>
      manager[method](sealed, output, PASSWORD, processed => {
        if (processed === 0) {
          change(sealed);
        }
      })
    ).then(
      () => 'returned',
      (error: { code: string }) => error.code
    );
    const files = realFs.readdirSync(dir).sort();
    return {
      outcome,
      output: files.includes('output') ? realFs.readFileSync(output) : null,
      files,
    };
  }

  it.each(DECRYPT_METHODS)(
    '%s ignores bytes appended to it and returns the sealed plaintext',
    async method => {
      const { outcome, output, files } = await decryptWhile(method, sealed =>
        realFs.appendFileSync(sealed, 'appended')
      );
      expect(outcome).toBe('returned');
      expect(output?.equals(PLAIN)).toBe(true);
      expect(files).toEqual(['output', 'plain', 'sealed']);
    }
  );

  it.each([
    ['decryptFile', 'FILE_DECRYPTION_FAILED', 'FILE_DECRYPTION_FAILED'],
    [
      'decryptFileSync',
      'INVALID_ENCRYPTED_FILE_SIZE',
      'SYNC_FILE_DECRYPTION_FAILED',
    ],
  ] as const)(
    '%s refuses one that is cut short or overwritten, and leaves no output',
    async (method, whenCut, whenOverwritten) => {
      const refused = { output: null, files: ['plain', 'sealed'] };
      expect(
        await decryptWhile(method, sealed =>
          realFs.truncateSync(sealed, 2 * CHUNK)
        )
      ).toEqual({ outcome: whenCut, ...refused });
      expect(
        await decryptWhile(method, sealed => {
          const bytes = realFs.readFileSync(sealed);
          bytes[2 * CHUNK] = (bytes[2 * CHUNK] as number) ^ 1;
          realFs.writeFileSync(sealed, bytes);
        })
      ).toEqual({ outcome: whenOverwritten, ...refused });
    }
  );
});

// ---------------------------------------------------------------------------
// Regular files
// ---------------------------------------------------------------------------

describe('a regular file that does not change', () => {
  it.each([0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5])(
    'of %i bytes is encrypted whole and decrypts to the same bytes',
    async size => {
      for (const [encrypt, decrypt] of [
        ['encryptFile', 'decryptFile'],
        ['encryptFileSync', 'decryptFileSync'],
      ] as const) {
        const dir = newDir();
        const input = path.join(dir, 'input');
        const sealed = path.join(dir, 'sealed');
        const opened = path.join(dir, 'opened');
        realFs.writeFileSync(input, pattern(size));

        // The same instruments as above, so their zeros there mean something.
        const observed = await observe(encrypt, input);
        expect(observed).toMatchObject({
          outcome: 'returned',
          keyDerivations: 1,
          bytesToCipher: size,
          files: ['new', path.join('new', 'output')],
        });
        expect(observed.progress[0]).toEqual([0, size]);
        expect(observed.progress.at(-1)).toEqual([size, size]);

        const manager = new CryptoManager(CHEAP);
        await manager[encrypt](input, sealed, PASSWORD);
        await manager[decrypt](sealed, opened, PASSWORD);
        expect(realFs.statSync(sealed).size).toBe(size + OVERHEAD);
        expect(realFs.readFileSync(opened).equals(pattern(size))).toBe(true);
      }
    }
  );
});

// ---------------------------------------------------------------------------
// Opening and closing the input
// ---------------------------------------------------------------------------

describe('the input descriptor', () => {
  afterEach(() => {
    jest.unstable_unmockModule('node:fs');
    jest.unstable_unmockModule('node:fs/promises');
    jest.resetModules();
  });

  interface Descriptors {
    /** The flags of every attempt to open the input. */
    flags: unknown[];
    /** Descriptors of the input that were not closed again. */
    leftOpen: () => number;
  }

  /**
   * A manager whose opens and closes of `input` are recorded. The real file
   * system still does the work. `without` removes a constant, as on Windows;
   * `fail` makes that operation on the open input throw.
   */
  async function recordInput(
    input: string,
    { without, fail = [] }: { without?: string; fail?: ('stat' | 'close')[] }
  ): Promise<{ manager: CryptoManager; descriptors: Descriptors }> {
    const constants = Object.fromEntries(
      Object.entries(realFs.constants).filter(([name]) => name !== without)
    );
    const flags: unknown[] = [];
    const openFds = new Set<number>();
    const handles: FileHandle[] = [];
    const failIf = (operation: 'stat' | 'close'): void => {
      if (fail.includes(operation)) {
        throw new Error(`injected ${operation} failure`);
      }
    };

    jest.resetModules();
    jest.unstable_mockModule('node:fs', () => ({
      ...realFs,
      constants,
      openSync: (...args: Parameters<typeof realFs.openSync>): number => {
        const fd = realFs.openSync(...args);
        if (args[0] === input) {
          flags.push(args[1]);
          openFds.add(fd);
        }
        return fd;
      },
      fstatSync: (fd: number): realFs.Stats => {
        failIf('stat');
        return realFs.fstatSync(fd);
      },
      closeSync: (fd: number): void => {
        realFs.closeSync(fd);
        if (openFds.delete(fd)) {
          failIf('close');
        }
      },
    }));
    jest.unstable_mockModule('node:fs/promises', () => ({
      ...realFsPromises,
      open: async (
        ...args: Parameters<typeof realFsPromises.open>
      ): Promise<FileHandle> => {
        const handle = await realFsPromises.open(...args);
        flags.push(args[1]);
        handles.push(handle);
        const { close } = handle;
        return Object.assign(handle, {
          stat: async (): Promise<realFs.Stats> => {
            failIf('stat');
            return realFs.fstatSync(handle.fd);
          },
          close: async (): Promise<void> => {
            await close.call(handle);
            failIf('close');
          },
        });
      },
    }));
    const fresh = await import('../crypto-manager');
    return {
      manager: new fresh.CryptoManager(CHEAP) as unknown as CryptoManager,
      descriptors: {
        flags,
        leftOpen: () =>
          openFds.size + handles.filter(handle => handle.fd !== -1).length,
      },
    };
  }

  /** A regular file that `method` can process. */
  async function validInput(method: Method): Promise<string> {
    const dir = newDir();
    const plain = path.join(dir, 'plain');
    realFs.writeFileSync(plain, pattern(100));
    if (method === 'encryptFile' || method === 'encryptFileSync') {
      return plain;
    }
    const sealed = path.join(dir, 'sealed');
    const manager = new CryptoManager(CHEAP);
    if (method === 'decryptFile') {
      await manager.encryptFile(plain, sealed, PASSWORD);
    } else {
      manager.encryptFileSync(plain, sealed, PASSWORD);
    }
    return sealed;
  }

  // Opening a named pipe waits for a writer unless the open is non-blocking.
  // Windows has neither the wait nor the flag.
  it.each(METHODS)(
    '%s opens it once, without blocking where the platform can, and closes it',
    async method => {
      const input = await validInput(method);
      const { O_RDONLY, O_NONBLOCK } = realFs.constants;
      for (const [without, expected] of [
        [undefined, O_RDONLY | (O_NONBLOCK ?? 0)],
        ['O_NONBLOCK', O_RDONLY],
      ] as const) {
        const { manager, descriptors } = await recordInput(input, {
          ...(without === undefined ? {} : { without }),
        });
        const output = path.join(newDir(), 'output');
        await manager[method](input, output, PASSWORD);

        expect({ without, flags: descriptors.flags }).toEqual({
          without,
          flags: [expected],
        });
        expect(descriptors.leftOpen()).toBe(0);
        expect(realFs.existsSync(output)).toBe(true);
      }
    }
  );

  it.each(METHODS)(
    '%s closes it when the input is refused or cannot be examined',
    async method => {
      const wrapped = {
        encryptFile: 'FILE_ENCRYPTION_FAILED',
        encryptFileSync: 'SYNC_FILE_ENCRYPTION_FAILED',
        decryptFile: 'FILE_DECRYPTION_FAILED',
        decryptFileSync: 'SYNC_FILE_DECRYPTION_FAILED',
      }[method];
      const file = await validInput(method);
      const cases = [
        { input: newDir(), fail: [], code: 'INPUT_FILE_NOT_REGULAR' },
        // A failing close must not replace the reason for the refusal.
        { input: newDir(), fail: ['close'], code: 'INPUT_FILE_NOT_REGULAR' },
        { input: file, fail: ['stat'], code: wrapped },
      ] as const;
      for (const { input, fail, code } of cases) {
        const { manager, descriptors } = await recordInput(input, {
          fail: [...fail],
        });
        const dir = newDir();

        await expect(
          settle(() =>
            manager[method](input, path.join(dir, 'output'), PASSWORD)
          )
        ).rejects.toMatchObject({ code });

        expect(descriptors.flags).toHaveLength(1);
        expect(descriptors.leftOpen()).toBe(0);
        expect(realFs.readdirSync(dir)).toEqual([]);
      }
    }
  );

  it.each(ENCRYPT_METHODS)(
    '%s closes it when the file turns out longer or shorter',
    async method => {
      for (const after of [0, 200]) {
        const input = await validInput(method); // 100 bytes
        const { manager, descriptors } = await recordInput(input, {});
        await expect(
          settle(() =>
            manager[method](
              input,
              path.join(newDir(), 'output'),
              PASSWORD,
              processed => {
                if (processed === 0) {
                  realFs.truncateSync(input, after);
                }
              }
            )
          )
        ).rejects.toMatchObject({ code: 'INPUT_FILE_CHANGED' });
        expect(descriptors.flags).toHaveLength(1);
        expect(descriptors.leftOpen()).toBe(0);
      }
    }
  );
});
