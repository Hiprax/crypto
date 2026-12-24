/**
 * Cancelling a file method from its progress callback.
 *
 * A callback cancels by throwing or, if it is async, by rejecting. The rules:
 *
 *  - The caller gets back exactly what it threw. The library does not write to
 *    that value or look inside it, because it can be anything: a frozen object, a
 *    function, a `Proxy`. A primitive arrives as the `cause` of an `Error`.
 *  - No cancel is lost. A cancelled call that resolved, or that reported another
 *    error, would leave an output the caller did not want or be repeated by
 *    `retryWithBackoff`.
 *  - A rejection counts if it is seen before the rename, in the async methods.
 *    Later, and in the synchronous methods, it is ignored, but it never ends the
 *    process.
 *
 * Mocked: the Argon2 packages (a cheap stand-in that counts) and, only where a
 * test sets a hook, single file system calls. Whatever depends on the real
 * process (unhandled rejections, unhandled `'error'` events, a polluted
 * `Object.prototype`) runs in a child process on `dist/`, because Jest hides the
 * process from a test and has an `Object.prototype` of its own.
 */

import {
  describe,
  it,
  expect,
  beforeAll,
  afterAll,
  afterEach,
  jest,
} from '@jest/globals';
import { spawnSync } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import * as realFs from 'node:fs';
import type { ReadStream, WriteStream } from 'node:fs';
import * as realFsp from 'node:fs/promises';
import * as realStreams from 'node:stream/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ProgressCallback } from '../types';

// ---------------------------------------------------------------------------
// Hooks into the file system and the key derivations
// ---------------------------------------------------------------------------

/** What a test does at one step of a file method. Reset after every test. */
interface Hooks {
  /** After `pipeline()` has finished; what it throws or not is up to the hook. */
  afterPipeline?: (failure: unknown) => Promise<void>;
  /** Before the input is closed, which is the last step before the rename. */
  beforeInputClose?: () => Promise<void>;
  /** Before the file is renamed. */
  beforeRename?: () => Promise<void>;
  /** Before it is copied, which only Windows does, after a failed rename. */
  beforeCopy?: () => Promise<void>;
  /** The input stream goes on delivering chunks after it was told to stop. */
  inputIgnoresStop?: boolean;
  /** Functions the stream on the temp file uses instead of those of `node:fs`. */
  tempFs?: Record<string, unknown>;
}

let hooks: Hooks = {};

/** What the methods did. Reset by {@link startRecording}. */
let derivations = 0;
let readStreams: ReadStream[] = [];
let tempFiles: string[] = [];
let tempWrites = 0;

function startRecording(): void {
  derivations = 0;
  readStreams = [];
  tempFiles = [];
  tempWrites = 0;
}

function standInArgon2id(password: string, salt: Uint8Array): Buffer {
  derivations += 1;
  return nodeCrypto.createHash('sha256').update(salt).update(password).digest();
}

jest.unstable_mockModule('argon2', () => ({
  argon2id: 2,
  hash: async (
    password: string,
    options: { salt: Uint8Array }
  ): Promise<Buffer> => standInArgon2id(password, options.salt),
}));
jest.unstable_mockModule('hash-wasm', () => ({
  argon2id: async (options: {
    password: string;
    salt: Uint8Array;
  }): Promise<Uint8Array> =>
    new Uint8Array(standInArgon2id(options.password, options.salt)),
}));
jest.unstable_mockModule('node:fs', () => ({
  ...realFs,
  createWriteStream: (file: string, options: object): WriteStream => {
    tempFiles.push(file);
    const stream = realFs.createWriteStream(file, {
      ...options,
      ...(hooks.tempFs === undefined
        ? {}
        : { fs: { ...realFs, ...hooks.tempFs } }),
    } as Parameters<typeof realFs.createWriteStream>[1]);
    const write = stream.write.bind(stream) as (...args: unknown[]) => boolean;
    stream.write = (...args: unknown[]): boolean => {
      tempWrites += 1;
      return write(...args);
    };
    return stream;
  },
}));
jest.unstable_mockModule('node:fs/promises', () => ({
  ...realFsp,
  open: async (
    ...args: Parameters<typeof realFsp.open>
  ): Promise<realFsp.FileHandle> => {
    const handle = await realFsp.open(...args);
    // Members are bound to the real handle, so the stream closes that one and
    // only a close by the method itself comes through here.
    return new Proxy(handle, {
      get(target, name): unknown {
        if (name === 'close') {
          return async (): Promise<void> => {
            await hooks.beforeInputClose?.();
            await target.close();
          };
        }
        if (name === 'createReadStream') {
          return (
            options: Parameters<typeof target.createReadStream>[0]
          ): ReadStream => {
            const stream = target.createReadStream(options);
            readStreams.push(stream);
            if (hooks.inputIgnoresStop === true) {
              const destroy = stream.destroy.bind(stream);
              stream.destroy = (reason): ReadStream =>
                reason === undefined ? destroy() : stream;
            }
            return stream;
          };
        }
        const member: unknown = Reflect.get(target, name, target);
        return typeof member === 'function' ? member.bind(target) : member;
      },
    });
  },
  rename: async (from: string, to: string): Promise<void> => {
    await hooks.beforeRename?.();
    await realFsp.rename(from, to);
  },
  copyFile: async (from: string, to: string): Promise<void> => {
    await hooks.beforeCopy?.();
    await realFsp.copyFile(from, to);
  },
}));
jest.unstable_mockModule('node:stream/promises', () => ({
  ...realStreams,
  pipeline: async (...args: unknown[]): Promise<void> => {
    let failure: unknown;
    try {
      await (
        realStreams.pipeline as unknown as (...a: unknown[]) => Promise<void>
      )(...args);
    } catch (error) {
      failure = error;
    }
    if (hooks.afterPipeline !== undefined) {
      await hooks.afterPipeline(failure);
    } else if (failure !== undefined) {
      throw failure;
    }
  },
}));

const { CryptoManager } = await import('../crypto-manager');
const { CryptoError, CryptoErrorType } = await import('../types');
const { retryWithBackoff } = await import('../utils');

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const PASSWORD = 'the right passphrase, long enough';
const WRONG_PASSWORD = 'another passphrase, long enough';
const EARLIER = 'written earlier';

const ASYNC_METHODS = ['encryptFile', 'decryptFile'] as const;
const SYNC_METHODS = ['encryptFileSync', 'decryptFileSync'] as const;
const METHODS = [...ASYNC_METHODS, ...SYNC_METHODS] as const;
type Method = (typeof METHODS)[number];

const cm = new CryptoManager({
  memoryCost: 64,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 1000,
});

const TEST_DIR = realFs.mkdtempSync(
  path.join(tmpdir(), 'progress-abort-test-')
);
let folders = 0;

/** Three chunks and a bit, so that a method has events in the middle. */
const PLAINTEXT = nodeCrypto.randomBytes(200_000);

afterEach(() => {
  hooks = {};
  jest.restoreAllMocks();
});

afterAll(() => {
  realFs.rmSync(TEST_DIR, { recursive: true, force: true });
});

interface Workspace {
  readonly dir: string;
  readonly output: string;
  /** Run the method on its input. */
  readonly run: (
    progress?: ProgressCallback,
    password?: string
  ) => Promise<void>;
}

/** A folder with an input for `method` and an output that exists already. */
async function workspaceFor(
  method: Method,
  plaintext: Uint8Array = PLAINTEXT
): Promise<Workspace> {
  folders += 1;
  const dir = path.join(TEST_DIR, String(folders));
  realFs.mkdirSync(dir);
  const plain = path.join(dir, 'plain');
  const sealed = path.join(dir, 'sealed');
  const output = path.join(dir, 'output');
  realFs.writeFileSync(plain, plaintext);
  realFs.writeFileSync(output, EARLIER);
  const isSync = method.endsWith('Sync');
  if (isSync) {
    cm.encryptFileSync(plain, sealed, PASSWORD);
  } else {
    await cm.encryptFile(plain, sealed, PASSWORD);
  }
  const encrypts = method.startsWith('encrypt');
  startRecording();
  return {
    dir,
    output,
    run: async (progress, password = PASSWORD): Promise<void> => {
      await cm[method](encrypts ? plain : sealed, output, password, progress);
    },
  };
}

/** The data the method was given, read back from what it wrote. */
async function resultOf(method: Method, ws: Workspace): Promise<Buffer> {
  const back = path.join(ws.dir, 'back');
  if (method === 'encryptFile') {
    await cm.decryptFile(ws.output, back, PASSWORD);
  } else if (method === 'encryptFileSync') {
    cm.decryptFileSync(ws.output, back, PASSWORD);
  } else {
    return realFs.readFileSync(ws.output);
  }
  const data = realFs.readFileSync(back);
  realFs.rmSync(back);
  return data;
}

/** Nothing was written: the output is the old one and no temp file is left. */
function expectNoTrace(ws: Workspace): void {
  expect(realFs.readdirSync(ws.dir).sort()).toEqual([
    'output',
    'plain',
    'sealed',
  ]);
  expect(realFs.readFileSync(ws.output, 'latin1')).toBe(EARLIER);
}

/** How many events a complete run has. The last one comes after the rename. */
async function eventsOf(ws: Workspace): Promise<number> {
  let events = 0;
  await ws.run(() => {
    events += 1;
  });
  realFs.writeFileSync(ws.output, EARLIER);
  startRecording();
  return events;
}

/**
 * What `call` rejected with, or `'resolved'`, in an array: a promise that is
 * resolved with the value itself would look for a `then` in it.
 */
const boxedOutcomeOf = (call: Promise<unknown>): Promise<[unknown]> =>
  call.then(
    () => ['resolved'],
    (error: unknown) => [error]
  );

/** {@link boxedOutcomeOf} for a value that may be looked at. */
const outcomeOf = async (call: Promise<unknown>): Promise<unknown> =>
  (await boxedOutcomeOf(call))[0];

/** Let everything that is ready to run do so. */
const settle = async (): Promise<void> => {
  for (let turn = 0; turn < 3; turn += 1) {
    await new Promise(resolve => globalThis.setImmediate(resolve));
  }
};

/** A promise that rejects when it is told to. */
function gate(reason: unknown): {
  promise: Promise<never>;
  reject: () => Promise<void>;
} {
  let rejectNow: (reason: unknown) => void = () => undefined;
  const promise = new Promise<never>((_resolve, reject) => {
    rejectNow = reject;
  });
  return {
    promise,
    reject: async (): Promise<void> => {
      rejectNow(reason);
      await settle();
    },
  };
}

/** A callback that returns `value()` in event number `at`, and counts. */
function returnsIn(
  at: number,
  value: () => unknown
): { readonly progress: ProgressCallback; events: number } {
  const callback = {
    events: 0,
    progress: (): unknown => {
      callback.events += 1;
      return callback.events === at ? value() : undefined;
    },
  };
  return callback;
}

// ---------------------------------------------------------------------------
// What the caller gets back
// ---------------------------------------------------------------------------

describe('a value thrown by a progress callback', () => {
  const AS_IT_IS = 'the value itself';
  const AS_CAUSE = 'the cause of a plain Error';

  /** Every trap records its name and then does what an object does. */
  const watched = (target: object, touched: string[]): object =>
    new Proxy(
      target,
      Object.fromEntries(
        Object.getOwnPropertyNames(Reflect).map(trap => [
          trap,
          (...args: unknown[]): unknown => {
            touched.push(trap);
            return (
              Reflect as unknown as Record<string, (...a: unknown[]) => unknown>
            )[trap]?.(...args);
          },
        ])
      )
    );

  const VALUES: [name: string, create: () => unknown, arrivesAs: string][] = [
    ['an Error', (): unknown => new Error('cancelled'), AS_IT_IS],
    [
      'a frozen Error',
      (): unknown => Object.freeze(new Error('cancelled')),
      AS_IT_IS,
    ],
    [
      'a CryptoError',
      (): unknown => new CryptoError('mine', CryptoErrorType.FILE_ERROR, 'X'),
      AS_IT_IS,
    ],
    ['a function', (): unknown => (): void => undefined, AS_IT_IS],
    ['an object', (): unknown => ({ cancelled: true }), AS_IT_IS],
    ['a string', (): unknown => 'cancelled', AS_CAUSE],
    ['null', (): unknown => null, AS_CAUSE],
  ];

  const arrival = (caught: unknown, value: unknown): unknown => {
    if (caught === value) {
      return AS_IT_IS;
    }
    return caught instanceof Error &&
      Object.getPrototypeOf(caught) === Error.prototype &&
      caught.cause === value
      ? AS_CAUSE
      : caught;
  };

  it.each(
    METHODS.flatMap(method => VALUES.map(row => [method, ...row] as const))
  )('%s hands back %s', async (method, _name, create, arrivesAs) => {
    const ws = await workspaceFor(method);
    const events = await eventsOf(ws);
    // The first event, the last one before the rename, and the one after it.
    for (const at of new Set([1, events - 1, events])) {
      const value = create();
      let event = 0;
      const caught = await outcomeOf(
        ws.run(() => {
          event += 1;
          if (event === at) {
            throw value;
          }
        })
      );
      expect(arrival(caught, value)).toBe(arrivesAs);
      expect(event).toBe(at);
      if (at < events) {
        expectNoTrace(ws);
      } else {
        expect((await resultOf(method, ws)).equals(PLAINTEXT)).toBe(true);
      }
    }
  });

  it.each([
    ['cancelled', 'cancelled'],
    [null, 'Progress callback threw'],
    [undefined, 'Progress callback threw'],
    [Symbol('cancelled'), 'Progress callback threw'],
  ])(
    'the Error around the primitive %p has the message %p',
    async (value, message) => {
      const ws = await workspaceFor('encryptFile');
      const caught = await outcomeOf(
        ws.run(() => {
          throw value;
        })
      );
      expect(caught).toBeInstanceOf(Error);
      expect((caught as Error).message).toBe(message);
      expect((caught as Error).cause).toBe(value);
    }
  );

  it.each(METHODS)('%s does not touch it', async method => {
    const ws = await workspaceFor(method);
    for (const at of [1, (await eventsOf(ws)) - 1]) {
      const touched: string[] = [];
      const value = watched({ cancelled: true }, touched);
      let event = 0;
      const [caught] = await boxedOutcomeOf(
        ws.run(() => {
          event += 1;
          if (event === at) {
            throw value;
          }
        })
      );
      expect(caught === value).toBe(true);
      expect(touched).toEqual([]);
      expectNoTrace(ws);
    }
  });

  it.each(METHODS)(
    '%s adds nothing to an object the caller goes on using',
    async method => {
      const ws = await workspaceFor(method);
      const value = { cancelled: true };
      const caught = await outcomeOf(
        ws.run(() => {
          throw value;
        })
      );
      expect(caught).toBe(value);
      expect(Reflect.ownKeys(value)).toEqual(['cancelled']);
    }
  );
});

// ---------------------------------------------------------------------------
// What counts as a callback
// ---------------------------------------------------------------------------

describe('a progress argument that is not a function', () => {
  const NOT_CALLBACKS: [string, unknown][] = [
    ['null', null],
    ['an object', {}],
    ['a string', 'x'],
    ['an empty string', ''],
    ['0', 0],
    ['false', false],
  ];

  it.each(
    METHODS.flatMap(method =>
      NOT_CALLBACKS.map(([name, value]) => [method, name, value] as const)
    )
  )('%s refuses %s before doing any work', async (method, _name, value) => {
    const ws = await workspaceFor(method);
    const pbkdf2 = jest.spyOn(nodeCrypto, 'pbkdf2Sync');
    const folder = path.join(ws.dir, 'new');
    const error = await outcomeOf(
      (async (): Promise<void> => {
        await cm[method](
          path.join(ws.dir, method.startsWith('encrypt') ? 'plain' : 'sealed'),
          path.join(folder, 'output'),
          PASSWORD,
          value as ProgressCallback
        );
      })()
    );
    expect(error).toBeInstanceOf(CryptoError);
    expect(error).toMatchObject({
      type: CryptoErrorType.INVALID_INPUT,
      code: 'INVALID_PROGRESS',
      message: expect.stringContaining('progress'),
    });
    expect(derivations).toBe(0);
    expect(pbkdf2).not.toHaveBeenCalled();
    expect(realFs.existsSync(folder)).toBe(false);
    expectNoTrace(ws);
  });

  it.each(METHODS)(
    '%s reports a missing path and a missing password first',
    async method => {
      const callback = null as unknown as ProgressCallback;
      const codeOf = async (
        input: string,
        password: string
      ): Promise<unknown> =>
        (
          (await outcomeOf(
            (async (): Promise<void> => {
              await cm[method](input, 'output', password, callback);
            })()
          )) as { code?: unknown }
        ).code;
      expect(await codeOf('', PASSWORD)).toBe('MISSING_REQUIRED_PARAMS');
      expect(await codeOf('input', '')).toBe('INVALID_PASSWORD');
    }
  );

  it.each(METHODS)('%s accepts undefined, which means none', async method => {
    const ws = await workspaceFor(method);
    const pbkdf2 = jest.spyOn(nodeCrypto, 'pbkdf2Sync');
    await ws.run(undefined);
    // The two counters that stay at 0 when an argument is refused.
    expect({ argon2id: derivations, pbkdf2: pbkdf2.mock.calls.length }).toEqual(
      method.endsWith('Sync')
        ? { argon2id: 0, pbkdf2: 1 }
        : { argon2id: 1, pbkdf2: 0 }
    );
    expect((await resultOf(method, ws)).equals(PLAINTEXT)).toBe(true);
  });

  it.each(METHODS)(
    '%s refuses it before it looks for the input',
    async method => {
      const error = await outcomeOf(
        (async (): Promise<void> => {
          await cm[method](
            path.join(TEST_DIR, 'no such file'),
            path.join(TEST_DIR, 'no output'),
            PASSWORD,
            null as unknown as ProgressCallback
          );
        })()
      );
      expect(error).toMatchObject({ code: 'INVALID_PROGRESS' });
    }
  );
});

// ---------------------------------------------------------------------------
// Async callbacks
// ---------------------------------------------------------------------------

describe('an async progress callback', () => {
  const MINE = new Error('cancelled by the caller');

  it.each(METHODS)(
    '%s: changes nothing if it resolves, and is not waited for',
    async method => {
      const ws = await workspaceFor(method);
      const expected: [number, number][] = [];
      await ws.run((done, total) => {
        expected.push([done, total]);
      });
      realFs.writeFileSync(ws.output, EARLIER);

      const events: [number, number][] = [];
      let resolved = 0;
      await ws.run((done, total): unknown => {
        events.push([done, total]);
        // One of them never settles: waiting for it would hang the call.
        return events.length === 1
          ? new Promise(() => undefined)
          : Promise.resolve().then(() => {
              resolved += 1;
            });
      });
      await settle();

      expect(events).toEqual(expected);
      expect(resolved).toBe(expected.length - 1);
      expect((await resultOf(method, ws)).equals(PLAINTEXT)).toBe(true);
    }
  );

  // So a cancel in the event that reports everything as processed can still come
  // before the rename.
  it.each(ASYNC_METHODS)(
    '%s: the last chunk already reports the size of the whole input',
    async method => {
      const ws = await workspaceFor(method);
      const events: [number, number][] = [];
      await ws.run((done, total) => {
        events.push([done, total]);
      });
      const input = path.join(
        ws.dir,
        method === 'encryptFile' ? 'plain' : 'sealed'
      );
      const { size } = realFs.statSync(input);
      expect(events.at(0)).toEqual([0, size]);
      expect(events.at(-2)).toEqual([size, size]);
      expect(events.at(-1)).toEqual([size, size]);
    }
  );

  it.each(METHODS)('%s: is called without a `this`', async method => {
    const ws = await workspaceFor(method);
    const receivers = new Set<unknown>();
    await ws.run(function (this: unknown): void {
      receivers.add(this);
    });
    expect([...receivers]).toEqual([undefined]);
  });

  it.each(
    ASYNC_METHODS.flatMap(method =>
      (
        [
          ['an Error', (): unknown => new Error('cancelled')],
          ['a frozen Error', (): unknown => Object.freeze(new Error('no'))],
          ['a function', (): unknown => (): void => undefined],
        ] as const
      ).map(([name, create]) => [method, name, create] as const)
    )
  )('%s hands back %s it rejected with', async (method, _name, create) => {
    const ws = await workspaceFor(method);
    const value = create();
    const caught = await outcomeOf(
      ws.run(returnsIn(2, () => Promise.reject(value)).progress)
    );
    expect(caught === value).toBe(true);
    expectNoTrace(ws);
  });

  it.each(ASYNC_METHODS)(
    '%s hands back a string it rejected with as the cause of an Error',
    async method => {
      const ws = await workspaceFor(method);
      const caught = await outcomeOf(
        ws.run(returnsIn(2, () => Promise.reject('cancelled')).progress)
      );
      expect(caught).toBeInstanceOf(Error);
      expect(caught).not.toBeInstanceOf(CryptoError);
      expect((caught as Error).cause).toBe('cancelled');
      expectNoTrace(ws);
    }
  );

  it('encryptFile does not start to read when the first event has rejected', async () => {
    const ws = await workspaceFor('encryptFile');
    const callback = returnsIn(1, () => Promise.reject(MINE));
    expect(await outcomeOf(ws.run(callback.progress))).toBe(MINE);
    expect(readStreams).toEqual([]);
    expect(callback.events).toBe(1);
    expectNoTrace(ws);
  });

  it.each(ASYNC_METHODS)(
    '%s stops reading at once when it rejects in the middle',
    async method => {
      const big = Buffer.alloc(64 * 65_536, 1);
      const ws = await workspaceFor(method, big);
      const callback = returnsIn(3, () => Promise.reject(MINE));
      expect(await outcomeOf(ws.run(callback.progress))).toBe(MINE);
      // It is seen before the next chunk has been read.
      expect(callback.events).toBe(3);
      expect(readStreams).toHaveLength(1);
      expect(readStreams[0]?.bytesRead).toBeLessThan(big.length / 2);
      // Stopped with an error: without one the pipeline can report success.
      expect(readStreams[0]?.errored).toBeInstanceOf(Error);
      expectNoTrace(ws);
    }
  );

  it.each(ASYNC_METHODS)(
    '%s reports nothing after the cancel, even if more chunks arrive',
    async method => {
      const ws = await workspaceFor(method);
      hooks.inputIgnoresStop = true;
      let events = 0;
      const caught = await outcomeOf(
        ws.run(() => {
          events += 1;
          if (events === 2) {
            throw MINE;
          }
        })
      );
      expect(caught).toBe(MINE);
      expect(readStreams[0]?.bytesRead).toBeGreaterThan(2 * 65_536);
      expect(events).toBe(2);
      expectNoTrace(ws);
    }
  );

  it.each(ASYNC_METHODS)(
    '%s: the first of several rejections is the one reported',
    async method => {
      const ws = await workspaceFor(method);
      const first = gate(MINE);
      const second = gate(new Error('a later one'));
      hooks.afterPipeline = async (): Promise<void> => {
        await first.reject();
        await second.reject();
      };
      let calls = 0;
      const caught = await outcomeOf(
        ws.run(() => {
          calls += 1;
          return calls === 1
            ? second.promise
            : calls === 2
              ? first.promise
              : undefined;
        })
      );
      expect(caught).toBe(MINE);
      expectNoTrace(ws);
    }
  );

  it('cancels only the call it belongs to', async () => {
    const cancelled = await workspaceFor('encryptFile');
    const other = await workspaceFor('encryptFile');
    const [one, two] = await Promise.all([
      outcomeOf(cancelled.run(() => Promise.reject(MINE))),
      outcomeOf(other.run(() => Promise.resolve())),
    ]);
    expect(one).toBe(MINE);
    expect(two).toBe('resolved');
    expectNoTrace(cancelled);
    expect((await resultOf('encryptFile', other)).equals(PLAINTEXT)).toBe(true);
  });
});

describe('a rejection that is seen late', () => {
  const MINE = new Error('cancelled by the caller');

  it.each(ASYNC_METHODS)(
    '%s, after the last byte was processed: nothing more is done with the temp file',
    async method => {
      const ws = await workspaceFor(method);
      const { promise, reject } = gate(MINE);
      let cancel = reject;
      hooks.afterPipeline = async (failure): Promise<void> => {
        expect(failure).toBeUndefined();
        await cancel();
        tempWrites = 0;
      };
      expect(
        await outcomeOf(ws.run(returnsIn(2, () => promise).progress))
      ).toBe(MINE);
      expect(tempWrites).toBe(0);
      expectNoTrace(ws);

      // Without a cancel the methods go on writing at this point.
      cancel = async (): Promise<void> => undefined;
      await ws.run();
      expect(tempWrites).toBeGreaterThan(0);
    }
  );

  // With `destroy()` in place of `destroy(error)`, one of a hundred cancelled
  // calls got here on Node 22: the pipeline had finished by the time the input
  // was stopped.
  it.each(ASYNC_METHODS)(
    '%s, with a pipeline that reports success although the callback threw',
    async method => {
      const ws = await workspaceFor(method);
      const last = (await eventsOf(ws)) - 1;
      hooks.afterPipeline = async (): Promise<void> => {
        tempWrites = 0;
      };
      let event = 0;
      const caught = await outcomeOf(
        ws.run(() => {
          event += 1;
          if (event === last) {
            throw MINE;
          }
        })
      );
      expect(caught).toBe(MINE);
      expect(tempWrites).toBe(0);
      expectNoTrace(ws);
    }
  );

  it.each(
    ASYNC_METHODS.flatMap(method => [
      [method, PLAINTEXT] as const,
      [method, new Uint8Array()] as const,
    ])
  )('%s, while the files are being closed', async (method, plaintext) => {
    const ws = await workspaceFor(method, plaintext);
    const { promise, reject } = gate(MINE);
    hooks.beforeInputClose = reject;
    let renamed = false;
    hooks.beforeRename = async (): Promise<void> => {
      renamed = true;
    };
    expect(await outcomeOf(ws.run(returnsIn(1, () => promise).progress))).toBe(
      MINE
    );
    expect(renamed).toBe(false);
    expectNoTrace(ws);
  });

  it.each(ASYNC_METHODS)(
    '%s, once the rename has begun: the call completes',
    async method => {
      const ws = await workspaceFor(method);
      const events = await eventsOf(ws);
      const { promise, reject } = gate(MINE);
      hooks.beforeRename = reject;
      const callback = returnsIn(1, () => promise);
      expect(await outcomeOf(ws.run(callback.progress))).toBe('resolved');
      expect(callback.events).toBe(events);
      hooks = {};
      expect((await resultOf(method, ws)).equals(PLAINTEXT)).toBe(true);
    }
  );

  it.each(ASYNC_METHODS)(
    '%s, from the event after the rename: the call completes',
    async method => {
      const ws = await workspaceFor(method);
      const events = await eventsOf(ws);
      expect(
        await outcomeOf(
          ws.run(returnsIn(events, () => Promise.reject(MINE)).progress)
        )
      ).toBe('resolved');
      expect((await resultOf(method, ws)).equals(PLAINTEXT)).toBe(true);
    }
  );
});

// ---------------------------------------------------------------------------
// A cancel and a failure in one call
// ---------------------------------------------------------------------------

describe('a cancel and a failure in the same call', () => {
  const MINE = new Error('cancelled by the caller');
  const busy = (): Error =>
    Object.assign(new Error('EBUSY: injected'), { code: 'EBUSY' });

  type Callback = (error: Error | null) => void;

  /**
   * Each fault comes after the cancel. All of them are of the kind that
   * `retryWithBackoff` repeats, so reporting one of them would start the
   * cancelled call again.
   */
  const FAULTS: [
    name: string,
    arm: (cancel: () => Promise<void>) => void,
    cancelsItself: boolean,
  ][] = [
    [
      'the temp file cannot be opened',
      (): void => {
        hooks.tempFs = {
          open: (...args: [string, string, number, Callback]): void => {
            globalThis.setImmediate(args[3], busy());
          },
        };
      },
      false,
    ],
    [
      'the temp file cannot be written to the disk',
      (cancel): void => {
        hooks.tempFs = {
          fsync: (...args: [number, Callback]): void => {
            void cancel().then(() => args[1](busy()));
          },
        };
      },
      true,
    ],
  ];

  it.each(
    ASYNC_METHODS.flatMap(method =>
      FAULTS.map(([name, arm, late]) => [method, name, arm, late] as const)
    )
  )(
    '%s, %s after the cancel: the cancel is reported and nothing is repeated',
    async (method, _name, arm, late) => {
      const ws = await workspaceFor(method);
      const { promise, reject } = gate(MINE);
      arm(reject);
      let calls = 0;
      const caught = await outcomeOf(
        retryWithBackoff(
          async () => {
            calls += 1;
            let event = 0;
            await ws.run(() => {
              event += 1;
              return event > 1
                ? undefined
                : late
                  ? promise
                  : Promise.reject(MINE);
            });
          },
          { maxRetries: 3, baseDelay: 0 }
        )
      );
      expect(caught).toBe(MINE);
      expect(calls).toBe(1);
      expectNoTrace(ws);
    }
  );

  it.each(ASYNC_METHODS)(
    '%s, a full disk, and a rejection only after that: the full disk is reported',
    async method => {
      const ws = await workspaceFor(method);
      const full = Object.assign(new Error('ENOSPC: injected'), {
        code: 'ENOSPC',
      });
      const { promise, reject } = gate(MINE);
      hooks.tempFs = {
        open: (...args: [string, string, number, Callback]): void => {
          globalThis.setImmediate(args[3], full);
        },
      };
      hooks.beforeInputClose = reject;
      const caught = await outcomeOf(
        ws.run(returnsIn(1, () => promise).progress)
      );
      expect(caught).toBeInstanceOf(CryptoError);
      expect((caught as Error).cause).toBe(full);
      expectNoTrace(ws);
    }
  );

  // The rename has begun, so the rejection no longer counts. On Windows a copy
  // may have been tried as well, and the caller has to hear that it failed.
  it.each(ASYNC_METHODS)(
    '%s, a rejection during a rename that fails: the failure is reported',
    async method => {
      const ws = await workspaceFor(method);
      const { promise, reject } = gate(MINE);
      const failure = busy();
      hooks.beforeRename = async (): Promise<void> => {
        await reject();
        throw failure;
      };
      hooks.beforeCopy = hooks.beforeRename;
      const caught = await outcomeOf(
        ws.run(returnsIn(1, () => promise).progress)
      );
      expect(caught).toBeInstanceOf(CryptoError);
      expect((caught as Error).cause).toBe(failure);
      expectNoTrace(ws);
    }
  );

  it('decryptFile, wrong password, and a rejection only after that: the wrong password is reported', async () => {
    const ws = await workspaceFor('decryptFile');
    const { promise, reject } = gate(MINE);
    hooks.beforeInputClose = reject;
    const caught = await outcomeOf(
      ws.run(returnsIn(1, () => promise).progress, WRONG_PASSWORD)
    );
    expect(caught).toMatchObject({ code: 'FILE_DECRYPTION_FAILED' });
    expectNoTrace(ws);
  });
});

// ---------------------------------------------------------------------------
// What a callback may return
// ---------------------------------------------------------------------------

describe('a callback that returns something like a promise', () => {
  const MINE = new Error('cancelled by the caller');
  type Then = (
    onResolved: () => void,
    onRejected: (e: unknown) => void
  ) => void;

  const HARMLESS: [name: string, create: () => unknown][] = [
    [
      'an object whose `then` cannot be read',
      (): unknown => ({
        get then(): never {
          throw new Error('no then for you');
        },
      }),
    ],
    ['an object whose `then` is not a function', (): unknown => ({ then: 1 })],
    [
      'an object whose `then` throws',
      (): unknown => ({
        then: (): never => {
          throw new Error('cannot be called');
        },
      }),
    ],
    [
      'one that resolves without asking for a handler',
      (): unknown => ({
        then: ((onResolved): void => {
          globalThis.setImmediate(() => onResolved());
        }) satisfies Then,
      }),
    ],
    ['null', (): unknown => null],
    ['a number', (): unknown => 7],
  ];

  it.each(
    METHODS.flatMap(method =>
      HARMLESS.map(([name, create]) => [method, name, create] as const)
    )
  )('%s goes on after %s', async (method, _name, create) => {
    const ws = await workspaceFor(method);
    expect(await outcomeOf(ws.run(create as ProgressCallback))).toBe(
      'resolved'
    );
    // An exception in a handler that is called later would fail this test.
    await settle();
    expect((await resultOf(method, ws)).equals(PLAINTEXT)).toBe(true);
  });

  it.each(ASYNC_METHODS)(
    '%s is cancelled by one that rejects while it is being asked, before a temp file exists',
    async method => {
      const ws = await workspaceFor(method);
      const caught = await outcomeOf(
        ws.run((): unknown => ({
          then: ((_onResolved, onRejected): void => {
            onRejected(MINE);
          }) satisfies Then,
        }))
      );
      expect(caught).toBe(MINE);
      expect(tempFiles).toEqual([]);
      expectNoTrace(ws);
    }
  );

  it.each(ASYNC_METHODS)(
    '%s asks a function with a `then` once, as the method it is',
    async method => {
      const ws = await workspaceFor(method);
      let reads = 0;
      const receivers: unknown[] = [];
      const value = Object.defineProperty((): void => undefined, 'then', {
        get(): Then {
          reads += 1;
          return function (this: unknown, _onResolved, onRejected): void {
            receivers.push(this);
            globalThis.setImmediate(onRejected, MINE);
          };
        },
      });
      expect(await outcomeOf(ws.run(returnsIn(1, () => value).progress))).toBe(
        MINE
      );
      expect(reads).toBe(1);
      expect(receivers).toEqual([value]);
      expectNoTrace(ws);
    }
  );
});

// ---------------------------------------------------------------------------
// In a real process
// ---------------------------------------------------------------------------

describe('in a process of its own', () => {
  const work = path.join(TEST_DIR, 'children');
  const MATRIX = path.join(work, 'matrix.mjs');
  const POLLUTED = path.join(work, 'polluted.mjs');
  const DIST = pathToFileURL(
    path.join(process.cwd(), 'dist', 'crypto-manager.js')
  ).href;

  const PREPARE = `
    import fs from 'node:fs';
    import path from 'node:path';
    const { CryptoManager } = await import(process.argv[2]);
    const dir = fs.mkdtempSync(process.argv[3]);
    const PASSWORD = 'correct horse battery staple';
    const manager = new CryptoManager({
      memoryCost: 64, timeCost: 1, parallelism: 1, pbkdf2Iterations: 1000,
    });
    const mine = new Error('cancelled by the caller');
    const file = name => path.join(dir, name);
    /** The input of a method for a plaintext of this many bytes. */
    async function inputFor(method, size) {
      const plain = file('plain');
      fs.writeFileSync(plain, Buffer.alloc(size, 7));
      if (method.startsWith('encrypt')) return plain;
      const sealed = file('sealed');
      const seal = method.endsWith('Sync') ? 'encryptFileSync' : 'encryptFile';
      await manager[seal](plain, sealed, PASSWORD);
      return sealed;
    }
    /** Does the output hold the whole plaintext? */
    async function isComplete(method, size) {
      let result = file('out');
      if (method.startsWith('encrypt')) {
        const open = method.endsWith('Sync') ? 'decryptFileSync' : 'decryptFile';
        await manager[open](result, file('back'), PASSWORD);
        result = file('back');
      }
      return fs.readFileSync(result).equals(Buffer.alloc(size, 7));
    }
    const leftovers = () =>
      fs.readdirSync(dir).filter(name => name.startsWith('out'));
  `;

  beforeAll(() => {
    realFs.mkdirSync(work);
    realFs.writeFileSync(
      MATRIX,
      `${PREPARE}
      let unhandled = 0;
      process.on('unhandledRejection', () => { unhandled += 1; });
      const wrong = [];
      const counts = { cancelled: 0, afterRename: 0, inSync: 0 };

      async function call(method, size, input, at, how) {
        let event = 0;
        const title = [method, size, 'event ' + at, how].join(', ');
        fs.rmSync(file('out'), { force: true });
        let result = 'resolved';
        try {
          await manager[method](input, file('out'), PASSWORD, () => {
            event += 1;
            if (event !== at) return undefined;
            if (how === 'throw') throw mine;
            return Promise.reject(mine);
          });
        } catch (error) {
          result = error === mine ? 'cancelled' : String(error);
        }
        return { title, result, events: event };
      }
      const expectCancelled = ({ title, result }) => {
        counts.cancelled += 1;
        if (result !== 'cancelled' || leftovers().length > 0) {
          wrong.push([title, result, ...leftovers()].join(' | '));
        }
      };
      const expectComplete = async ({ title, result }, method, size) => {
        counts[method.endsWith('Sync') ? 'inSync' : 'afterRename'] += 1;
        const complete = result === 'resolved' && await isComplete(method, size);
        if (!complete || leftovers().join() !== 'out') {
          wrong.push([title, result, 'complete: ' + complete].join(' | '));
        }
      };

      for (const size of [0, 14, 65_536, 65_537, 200_000, 3_000_000]) {
        for (const method of ['encryptFile', 'decryptFile']) {
          const input = await inputFor(method, size);
          const { events } = await call(method, size, input, 0, 'none');
          const last = events - 1;
          for (const at of new Set([1, Math.ceil(last / 2), last])) {
            expectCancelled(await call(method, size, input, at, 'reject'));
          }
          for (let time = 0; time < 25; time += 1) {
            expectCancelled(await call(method, size, input, last, 'throw'));
          }
          await expectComplete(
            await call(method, size, input, events, 'reject'), method, size);
        }
        for (const method of ['encryptFileSync', 'decryptFileSync']) {
          const input = await inputFor(method, size);
          const { events } = await call(method, size, input, 0, 'none');
          for (const at of new Set([1, events - 1, events])) {
            await expectComplete(
              await call(method, size, input, at, 'reject'), method, size);
          }
        }
      }
      for (let turn = 0; turn < 5; turn += 1) {
        await new Promise(resolve => setImmediate(resolve));
      }
      fs.rmSync(dir, { recursive: true });
      console.log(JSON.stringify({ wrong, unhandled, ...counts }));
      `
    );
    realFs.writeFileSync(
      POLLUTED,
      `${PREPARE}
      const [method, names, value, eventText] = process.argv.slice(4);
      const planted = { function: () => undefined, true: true, text: 'x' }[value];
      const input = await inputFor(method, 200_000);
      let events = 0;
      await manager[method](input, file('out'), PASSWORD, () => { events += 1; });
      fs.rmSync(file('out'));
      const at = eventText === 'last' ? events - 1 : Number(eventText);

      let event = 0;
      let thrown = false;
      let result = 'resolved';
      for (const name of names.split(',')) Object.prototype[name] = planted;
      try {
        await manager[method](input, file('out'), PASSWORD, () => {
          event += 1;
          if (event === at) { thrown = true; throw mine; }
        });
      } catch (error) {
        result = error === mine ? 'cancelled' : 'another error';
      } finally {
        for (const name of names.split(',')) delete Object.prototype[name];
      }
      const left = leftovers();
      for (let turn = 0; turn < 5; turn += 1) {
        await new Promise(resolve => setImmediate(resolve));
      }
      fs.rmSync(dir, { recursive: true });
      console.log(JSON.stringify({ result, thrown, left }));
      `
    );
  });

  /** Run a script to its end. Its own output and exit code are the result. */
  const run = (
    script: string,
    ...args: string[]
  ): { status: number | null; stderr: string; report: unknown } => {
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [script, DIST, path.join(work, 'run-'), ...args],
      { encoding: 'utf8', timeout: 300_000 }
    );
    return {
      status,
      stderr,
      report: stdout === '' ? null : (JSON.parse(stdout) as unknown),
    };
  };

  it('every cancel before the rename is reported, whatever the size, and no rejection stays unhandled', () => {
    const { status, stderr, report } = run(MATRIX);
    expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
    const { cancelled, afterRename, inSync, ...problems } = report as {
      wrong: string[];
      unhandled: number;
      cancelled: number;
      afterRename: number;
      inSync: number;
    };
    expect(problems).toEqual({ wrong: [], unhandled: 0 });
    // Two async methods and six sizes, each with 25 throws and with a rejection
    // from the first, a middle and the last event, where these are different.
    expect(cancelled).toBeGreaterThan(2 * 6 * 26);
    // The controls: a rejection after the rename, or from at least two events of
    // a synchronous method.
    expect(afterRename).toBe(2 * 6);
    expect(inSync).toBeGreaterThanOrEqual(2 * 6 * 2);
  }, 330_000);

  // The errors of the last two names cannot be fixed to one value where streams
  // are used: Node reads those names from objects of its own, and may fail before
  // the callback is called.
  const POLLUTIONS: [names: string, value: string, always: boolean][] = [
    ['get', 'function', true],
    ['set', 'function', true],
    ['get,set', 'function', true],
    ['signal', 'text', false],
    ['finish', 'true', false],
    ['finish', 'function', false],
  ];

  it.each(
    METHODS.flatMap(method => POLLUTIONS.map(row => [method, ...row] as const))
  )(
    '%s ends with an error, and the process does not, while `%s` is inherited (%s)',
    (method, names, value, always) => {
      const exact = always || method.endsWith('Sync');
      for (const at of ['1', '2', 'last']) {
        // `encryptFileSync` has one event before the rename.
        if (method === 'encryptFileSync' && at === '2') continue;
        const outcome = run(POLLUTED, method, names, value, at);
        expect({ at, ...outcome }).toEqual({
          at,
          status: 0,
          stderr: '',
          report: {
            result: exact
              ? 'cancelled'
              : expect.stringMatching(/^(cancelled|another error)$/),
            thrown: exact ? true : expect.any(Boolean),
            left: [],
          },
        });
      }
    },
    330_000
  );
});
