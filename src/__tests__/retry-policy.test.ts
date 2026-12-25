/**
 * What `retryWithBackoff` retries, how long it waits, and which settings it
 * refuses; and the `cause` of a `CryptoError`, which that decision rests on.
 *
 * Repeating a call that failed for a fixed reason only repeats its cost, and a
 * wrong password costs a full key derivation each time. A `CryptoError` is
 * therefore retried only when its `cause` carries a system error code that can
 * go away by itself, or when no Argon2id provider could be loaded. For that to
 * work, every place that turns another error into a `CryptoError` has to pass
 * the original on.
 *
 * A call that its own progress callback cancelled is not repeated either. That
 * would override the caller, and encrypt a file twice if the cancel came after
 * the file had been replaced in place.
 *
 * Mocked: the Argon2 packages (a cheap stand-in that can be told to fail) and
 * the two functions that open a file (they can be told to fail once). Faults
 * inside AES-GCM, PBKDF2 and the random source are injected with spies.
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
import * as realFsp from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import vm from 'node:vm';
import ts from 'typescript';
import type { RetryConfig } from '../types';

// ---------------------------------------------------------------------------
// Fault switches
// ---------------------------------------------------------------------------

/** While set, every Argon2id derivation fails with it. */
let argon2Fault: Error | null = null;

/** While set, the next attempt to open a file fails with it, once. */
let openFault: Error | null = null;

function standInArgon2id(password: string, salt: Uint8Array): Buffer {
  if (argon2Fault !== null) {
    throw argon2Fault;
  }
  return nodeCrypto.createHash('sha256').update(salt).update(password).digest();
}

function failOpenOnce(): void {
  if (openFault !== null) {
    const fault = openFault;
    openFault = null;
    throw fault;
  }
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
  openSync: (...args: Parameters<typeof realFs.openSync>): number => {
    failOpenOnce();
    return realFs.openSync(...args);
  },
}));
jest.unstable_mockModule('node:fs/promises', () => ({
  ...realFsp,
  open: async (
    ...args: Parameters<typeof realFsp.open>
  ): Promise<realFsp.FileHandle> => {
    failOpenOnce();
    return realFsp.open(...args);
  },
}));

const { CryptoManager } = await import('../crypto-manager');
const { nodeEngine } = await import('../engine.node');
const { webEngine } = await import('../engine.web');
const { CryptoError, CryptoErrorType } = await import('../types');
const { getFileInfo, retryWithBackoff } = await import('../utils');

type CryptoErrorInstance = InstanceType<typeof CryptoError>;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const PASSWORD = 'the right passphrase, long enough';
const WRONG_PASSWORD = 'another passphrase, long enough';
const TEXT = 'retry policy';
const BYTES = new TextEncoder().encode(TEXT);

/** The longest delay a timer can hold, in Node and in browsers. */
const LONGEST_DELAY = 2_147_483_647;

const TRANSIENT_CODES = [
  'EAGAIN',
  'EBUSY',
  'EMFILE',
  'ENFILE',
  'EINTR',
  'ETIMEDOUT',
] as const;

const cm = new CryptoManager({
  memoryCost: 2 ** 10,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 1000,
});

const TEST_DIR = realFs.mkdtempSync(path.join(tmpdir(), 'retry-policy-test-'));
const at = (name: string): string => path.join(TEST_DIR, name);

const PLAIN = at('plain.txt');
const SEALED = at('sealed.bin');
const SEALED_SYNC = at('sealed-sync.bin');

let sealedText = '';
let sealedTextSync = '';
let sealedBytes: Uint8Array = new Uint8Array();
let sealedContainer: Uint8Array = new Uint8Array();

beforeAll(async () => {
  realFs.writeFileSync(PLAIN, TEXT);
  sealedText = await cm.encryptText(TEXT, PASSWORD);
  sealedTextSync = cm.encryptTextSync(TEXT, PASSWORD);
  sealedBytes = await cm.encryptBytes(BYTES, PASSWORD);
  sealedContainer = await cm.encryptContainer(BYTES, PASSWORD);
  await cm.encryptFile(PLAIN, SEALED, PASSWORD);
  cm.encryptFileSync(PLAIN, SEALED_SYNC, PASSWORD);
});

afterEach(() => {
  argon2Fault = null;
  openFault = null;
  jest.restoreAllMocks();
});

afterAll(() => {
  realFs.rmSync(TEST_DIR, { recursive: true, force: true });
});

/** An error as the operating system reports it. */
const systemError = (code: string): Error =>
  Object.assign(new Error(`${code}: injected`), { code });

/** A `CryptoError` with a `cause`, however the class itself supports one. */
const cryptoErrorCausedBy = (cause: unknown): CryptoErrorInstance =>
  Object.assign(
    new CryptoError('failed', CryptoErrorType.FILE_ERROR, 'SOME_FAILURE'),
    { cause }
  );

/** What `call` threw or rejected with. Fails if it did neither. */
async function failureOf(call: () => unknown): Promise<CryptoErrorInstance> {
  try {
    await call();
  } catch (error) {
    return error as CryptoErrorInstance;
  }
  throw new Error('the call did not fail');
}

/** Run `fn` under the default policy without waiting; count its calls. */
async function countCalls(
  fn: () => unknown
): Promise<{ calls: number; outcome: unknown }> {
  let calls = 0;
  try {
    const outcome = await retryWithBackoff(
      async () => {
        calls += 1;
        return await fn();
      },
      { maxRetries: 3, baseDelay: 0 }
    );
    return { calls, outcome };
  } catch (error) {
    return { calls, outcome: error };
  }
}

/** Fails with `error` on the first call and succeeds after that. */
const failingOnce = (error: unknown): (() => string) => {
  let failed = false;
  return () => {
    if (!failed) {
      failed = true;
      throw error;
    }
    return 'recovered';
  };
};

// ---------------------------------------------------------------------------
// Which failures are retried
// ---------------------------------------------------------------------------

describe('failures of this library that are not retried', () => {
  const WITH_WRONG_PASSWORD: Record<string, () => unknown> = {
    decryptText: () => cm.decryptText(sealedText, WRONG_PASSWORD),
    decryptTextSync: () => cm.decryptTextSync(sealedTextSync, WRONG_PASSWORD),
    decryptBytes: () => cm.decryptBytes(sealedBytes, WRONG_PASSWORD),
    decryptContainer: () =>
      cm.decryptContainer(sealedContainer, WRONG_PASSWORD),
    decryptFile: () => cm.decryptFile(SEALED, at('no'), WRONG_PASSWORD),
    decryptFileSync: () =>
      cm.decryptFileSync(SEALED_SYNC, at('no'), WRONG_PASSWORD),
  };

  it.each(Object.entries(WITH_WRONG_PASSWORD))(
    '%s with a wrong password runs once',
    async (_name, decrypt) => {
      const { calls, outcome } = await countCalls(decrypt);
      expect(outcome).toBeInstanceOf(CryptoError);
      expect((outcome as CryptoErrorInstance).type).toBe(
        CryptoErrorType.DECRYPTION_FAILED
      );
      expect(calls).toBe(1);
      expect(realFs.existsSync(at('no'))).toBe(false);
    }
  );

  it('a ciphertext above the decrypt cost limit runs once', async () => {
    const frugal = new CryptoManager({
      memoryCost: 64,
      timeCost: 1,
      decryptKdfLimits: { maxMemoryCost: 64 },
    });
    const { calls, outcome } = await countCalls(() =>
      frugal.decryptText(sealedText, PASSWORD)
    );
    expect((outcome as CryptoErrorInstance).code).toBe(
      'KDF_COST_EXCEEDS_DECRYPT_LIMITS'
    );
    expect(calls).toBe(1);
  });

  it.each(Object.values(CryptoErrorType))(
    'a CryptoError of type %s without a cause runs once',
    async type => {
      const error = new CryptoError('failed', type, 'SOME_FAILURE');
      expect(await countCalls(() => Promise.reject(error))).toEqual({
        calls: 1,
        outcome: error,
      });
    }
  );

  it.each<[string, unknown]>([
    ['a system error that lasts (ENOENT)', systemError('ENOENT')],
    ['a full disk (ENOSPC)', systemError('ENOSPC')],
    ['a missing permission (EACCES)', systemError('EACCES')],
    ['no code', new Error('EBUSY: only the message says so')],
    ['a code in another case', { code: 'ebusy' }],
    ['a numeric code', { code: 16 }],
    ['a string', 'EBUSY'],
    ['null', null],
    ['undefined', undefined],
    [
      'a transient code one level further down',
      Object.assign(new Error('outer'), { cause: systemError('EBUSY') }),
    ],
  ])('a CryptoError whose cause is %s runs once', async (_name, cause) => {
    const error = cryptoErrorCausedBy(cause);
    const { calls, outcome } = await countCalls(() => Promise.reject(error));
    expect(outcome).toBe(error);
    expect(calls).toBe(1);
  });
});

describe('failures that are retried', () => {
  it.each(TRANSIENT_CODES)(
    'a CryptoError whose cause is the system error %s',
    async code => {
      const error = cryptoErrorCausedBy(systemError(code));
      expect(await countCalls(failingOnce(error))).toEqual({
        calls: 2,
        outcome: 'recovered',
      });
    }
  );

  it('a transient failure that stays, until the retries are used up', async () => {
    const error = cryptoErrorCausedBy(systemError('EBUSY'));
    const { calls, outcome } = await countCalls(() => Promise.reject(error));
    expect(outcome).toBe(error);
    expect(calls).toBe(4);
  });

  it('ARGON2_NOT_AVAILABLE, whatever caused it', async () => {
    const error = new CryptoError(
      'no provider',
      CryptoErrorType.MEMORY_ERROR,
      'ARGON2_NOT_AVAILABLE'
    );
    expect(await countCalls(failingOnce(error))).toEqual({
      calls: 2,
      outcome: 'recovered',
    });
  });

  it('an error that is not a CryptoError', async () => {
    expect(await countCalls(failingOnce(new Error('network down')))).toEqual({
      calls: 2,
      outcome: 'recovered',
    });
  });

  const UNREADABLE = 'A value that could not be read was thrown';
  const revoked = Proxy.revocable({}, {});
  revoked.revoke();

  it.each<[name: string, thrown: () => unknown, message: string]>([
    ['a string', (): unknown => 'network down', 'network down'],
    ['undefined', (): unknown => undefined, 'undefined'],
    ['an ordinary object', (): unknown => ({ a: 1 }), '[object Object]'],
    [
      'an object without a prototype',
      (): unknown => Object.create(null),
      UNREADABLE,
    ],
    [
      'an object whose toString() throws',
      (): unknown => ({
        toString: (): never => {
          throw new Error('no text for this');
        },
      }),
      UNREADABLE,
    ],
    [
      'an object that cannot be inspected',
      (): unknown => revoked.proxy,
      UNREADABLE,
    ],
    [
      'an object that has the name and a code of a CryptoError but whose class cannot be asked',
      (): unknown =>
        new Proxy(
          { name: 'CryptoError', code: 'DECRYPTION_FAILED' },
          {
            getPrototypeOf: (): never => {
              throw new Error('no class for this');
            },
          }
        ),
      UNREADABLE,
    ],
  ])(
    '%s, which is not an Error: retried, then the cause of the final one',
    async (_name, thrown, message) => {
      const value = thrown();
      // One by one, because a failure message must not read a hostile value.
      const once = await countCalls(failingOnce(value));
      expect(once.calls).toBe(2);
      expect(once.outcome).toBe('recovered');

      const { calls, outcome } = await countCalls(() => {
        throw value;
      });
      expect(calls).toBe(4);
      expect(outcome).toBeInstanceOf(Error);
      expect(outcome).not.toBeInstanceOf(CryptoError);
      expect((outcome as Error).message).toBe(message);
      // Compared here: a failure message must not read a hostile value.
      expect(Object.hasOwn(outcome as Error, 'cause')).toBe(true);
      expect((outcome as Error).cause === value).toBe(true);
    }
  );

  it('an Error comes back as the same object, with no cause added', async () => {
    const error = new Error('network down');
    const { calls, outcome } = await countCalls(() => Promise.reject(error));
    expect(calls).toBe(4);
    expect(outcome).toBe(error);
    expect(Object.hasOwn(error, 'cause')).toBe(false);
  });

  it('what a custom predicate allows after reading the thrown value in the cause', async () => {
    const thrown = [{ status: 503 }, { status: 400 }, { status: 503 }];
    let calls = 0;
    const outcome: unknown = await retryWithBackoff(
      () => Promise.reject(thrown[calls++]),
      {
        maxRetries: 5,
        baseDelay: 0,
        shouldRetry: error =>
          (error.cause as { status: number }).status === 503,
      }
    ).catch((error: unknown) => error);
    expect(calls).toBe(2);
    expect((outcome as Error).cause).toBe(thrown[1]);
  });

  // End to end: the operating system refuses once, the file method wraps that,
  // and the policy finds the reason in the cause.
  const FILE_CALLS: Record<string, () => unknown> = {
    encryptFile: () => cm.encryptFile(PLAIN, at('out'), PASSWORD),
    encryptFileSync: () => cm.encryptFileSync(PLAIN, at('out'), PASSWORD),
    decryptFile: () => cm.decryptFile(SEALED, at('out'), PASSWORD),
    decryptFileSync: () => cm.decryptFileSync(SEALED_SYNC, at('out'), PASSWORD),
  };

  it.each(Object.entries(FILE_CALLS))(
    '%s recovers when its input was busy once',
    async (_name, run) => {
      openFault = systemError('EBUSY');
      const { calls, outcome } = await countCalls(run);
      expect(outcome).toBeUndefined();
      expect(calls).toBe(2);
      expect(realFs.statSync(at('out')).size).toBeGreaterThan(0);
      realFs.rmSync(at('out'));
    }
  );
});

// ---------------------------------------------------------------------------
// Errors of another copy of the package
// ---------------------------------------------------------------------------

// Two versions in one dependency tree, or two bundles, have a class each, and
// `instanceof` says no to the errors of the other one.
describe('a CryptoError that is no instance of the class of this copy', () => {
  /** What the class of another copy creates, `name` and `code` as given. */
  const foreignError = (
    properties: Record<string, unknown>,
    options?: ErrorOptions
  ): Error => Object.assign(new Error('failed', options), properties);

  const throwing = (): never => {
    throw new Error('this property cannot be read');
  };
  const unreadable = (error: Error, property: string): Error =>
    Object.defineProperty(error, property, { get: throwing });

  /** The calls of an error that comes every time, and of one that comes once. */
  const callsOf = async (
    error: Error
  ): Promise<{ always: number; once: number }> => {
    const always = await countCalls(() => Promise.reject(error));
    // Whatever the policy makes of it, the caller gets the error itself.
    expect(always.outcome).toBe(error);
    const once = await countCalls(failingOnce(error));
    expect(once.outcome).toBe(once.calls === 1 ? error : 'recovered');
    return { always: always.calls, once: once.calls };
  };
  const NOT_REPEATED = { always: 1, once: 1 };
  const REPEATED = { always: 4, once: 2 };

  class NamedByItsClass extends Error {
    public readonly code = 'DECRYPTION_FAILED';
    public override get name(): string {
      return 'CryptoError';
    }
  }

  it.each<[string, () => Error]>([
    [
      'a wrong password',
      (): Error =>
        foreignError({ name: 'CryptoError', code: 'DECRYPTION_FAILED' }),
    ],
    [
      'a cause that lasts',
      (): Error =>
        foreignError(
          { name: 'CryptoError', code: 'FILE_ENCRYPTION_FAILED' },
          { cause: systemError('ENOSPC') }
        ),
    ],
    ['a name that comes from its class', (): Error => new NamedByItsClass()],
    [
      'a cause that cannot be read',
      (): Error =>
        unreadable(
          foreignError({ name: 'CryptoError', code: 'SOME_FAILURE' }),
          'cause'
        ),
    ],
    [
      'a cause whose code cannot be read',
      (): Error =>
        foreignError(
          { name: 'CryptoError', code: 'SOME_FAILURE' },
          { cause: unreadable(new Error('inner'), 'code') }
        ),
    ],
  ])('is not repeated: %s', async (_name, create) => {
    expect(await callsOf(create())).toEqual(NOT_REPEATED);
  });

  it.each(TRANSIENT_CODES)('is repeated if its cause is %s', async code => {
    const error = foreignError(
      { name: 'CryptoError', code: 'FILE_ENCRYPTION_FAILED' },
      { cause: systemError(code) }
    );
    expect(await callsOf(error)).toEqual(REPEATED);
  });

  it('is repeated if it found no Argon2id provider', async () => {
    const error = foreignError({
      name: 'CryptoError',
      code: 'ARGON2_NOT_AVAILABLE',
    });
    expect(await callsOf(error)).toEqual(REPEATED);
  });

  // Not recognised, so it is an error like any other, and those are repeated.
  it.each<[string, () => Error]>([
    [
      'a code of this library but another name',
      (): Error => foreignError({ code: 'DECRYPTION_FAILED' }),
    ],
    ['a system error', (): Error => systemError('ECONNRESET')],
    [
      'the name without a code',
      (): Error => foreignError({ name: 'CryptoError' }),
    ],
    [
      'the name with a numeric code',
      (): Error => foreignError({ name: 'CryptoError', code: 7 }),
    ],
    [
      'the name in another case',
      (): Error => foreignError({ name: 'cryptoError', code: 'SOME_FAILURE' }),
    ],
    [
      'a name that cannot be read',
      (): Error => unreadable(foreignError({ code: 'SOME_FAILURE' }), 'name'),
    ],
    [
      'a code that cannot be read',
      (): Error => unreadable(foreignError({ name: 'CryptoError' }), 'code'),
    ],
  ])('an unrelated error is still repeated: %s', async (_name, create) => {
    expect(await callsOf(create())).toEqual(REPEATED);
  });

  it('a code from a polluted Object.prototype makes no CryptoError', async () => {
    const error = foreignError({ name: 'CryptoError' });
    Object.defineProperty(Object.prototype, 'code', {
      value: 'DECRYPTION_FAILED',
      configurable: true,
    });
    try {
      expect(await callsOf(error)).toEqual(REPEATED);
    } finally {
      Reflect.deleteProperty(Object.prototype, 'code');
    }
  });

  // JSON keeps `name`, `type` and `code` of a CryptoError, and nothing else. An
  // error of another realm, such as a `vm` context, is an `Error` there only.
  it.each<[string, Record<string, unknown>, number]>([
    ['a wrong password', { name: 'CryptoError', code: 'DECRYPTION_FAILED' }, 1],
    [
      'a failure that can go away',
      {
        name: 'CryptoError',
        code: 'FILE_ENCRYPTION_FAILED',
        cause: { code: 'EBUSY' },
      },
      4,
    ],
    ['an output that may be damaged', { code: 'OUTPUT_COPY_INCOMPLETE' }, 1],
    ['an output that is complete', { code: 'TEMP_FILE_NOT_REMOVED' }, 1],
    ['a code without the name', { code: 'DECRYPTION_FAILED' }, 4],
  ])(
    'a value that is no Error in this realm is judged as it was thrown: %s',
    async (_name, properties, times) => {
      const thrown: Record<string, unknown> = {
        'a plain object': { ...properties },
        'an error of another realm': Object.assign(
          vm.runInNewContext('new Error("failed")') as Error,
          properties
        ),
      };
      for (const [kind, value] of Object.entries(thrown)) {
        expect([kind, value instanceof Error]).toEqual([kind, false]);
        const { calls, outcome } = await countCalls(() => {
          throw value;
        });
        expect({ kind, calls }).toEqual({ kind, calls: times });
        // The caller gets an `Error` with it as the cause, as for any such value.
        expect(outcome).toBeInstanceOf(Error);
        expect((outcome as Error).cause).toBe(value);
      }
    }
  );

  it('an error of a class derived from that of this copy needs no name', async () => {
    class DerivedError extends CryptoError {
      public override readonly name = 'DerivedError';
    }
    const error = new DerivedError(
      'failed',
      CryptoErrorType.DECRYPTION_FAILED,
      'DECRYPTION_FAILED'
    );
    expect(await callsOf(error)).toEqual(NOT_REPEATED);
  });

  it.each(['cause', 'code'])(
    'an error of this copy whose %s cannot be read arrives itself',
    async property => {
      const error = unreadable(
        new CryptoError('failed', CryptoErrorType.FILE_ERROR, 'SOME_FAILURE'),
        property
      );
      expect(await callsOf(error)).toEqual(NOT_REPEATED);
    }
  );
});

/**
 * The rest runs in Node itself, on the built package: a copy of it in a folder
 * of its own, installed as an application would have it. Nothing is mocked there.
 */
describe('across the borders of a copy and of a thread', () => {
  const APP = at('app');
  const COPY = path.join(APP, 'node_modules', '@hiprax', 'crypto');
  const DERIVATIONS = path.join(APP, 'derivations');

  /** Counts every PBKDF2 derivation of the process, in all of its threads. */
  const COUNTER = `
    import crypto from 'node:crypto';
    import { appendFileSync } from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    const real = crypto.pbkdf2Sync;
    crypto.pbkdf2Sync = (...args) => {
      appendFileSync(process.env.DERIVATIONS, 'x');
      return real(...args);
    };
    syncBuiltinESMExports();`;

  /** What both programs need; `counted` gives the derivations of one call. */
  const COMMON = `
    import { appendFileSync, statSync } from 'node:fs';
    import { CryptoError, CryptoManager, retryWithBackoff } from ${JSON.stringify(
      pathToFileURL(path.join(process.cwd(), 'dist', 'index.js')).href
    )};
    const derivations = () => {
      appendFileSync(process.env.DERIVATIONS, '');
      return statSync(process.env.DERIVATIONS).size;
    };
    const counted = async (retry, fn) => {
      const before = derivations();
      let calls = 0;
      const outcome = await retry(async () => {
        calls += 1;
        return await fn();
      }, { maxRetries: 3, baseDelay: 0 }).catch(error => error);
      return { calls, derivations: derivations() - before, outcome };
    };
    const [RIGHT, WRONG] = ${JSON.stringify([PASSWORD, WRONG_PASSWORD])};`;

  beforeAll(() => {
    realFs.mkdirSync(COPY, { recursive: true });
    realFs.cpSync(path.join(process.cwd(), 'dist'), path.join(COPY, 'dist'), {
      recursive: true,
    });
    realFs.copyFileSync(
      path.join(process.cwd(), 'package.json'),
      path.join(COPY, 'package.json')
    );
    // A package of its own: in a checkout that contains the temp directory, Node
    // would take `@hiprax/crypto` for the checkout itself.
    realFs.writeFileSync(path.join(APP, 'package.json'), '{"private":true}');
    realFs.writeFileSync(path.join(APP, 'counter.mjs'), COUNTER);
  });

  /** Run a program in {@link APP}; what it prints is JSON. */
  function run(program: string): unknown {
    const file = path.join(APP, 'main.mjs');
    realFs.writeFileSync(file, program);
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      ['--import', pathToFileURL(path.join(APP, 'counter.mjs')).href, file],
      {
        // The programs write relative paths.
        cwd: APP,
        encoding: 'utf8',
        env: { ...process.env, NODE_OPTIONS: '', DERIVATIONS },
        // A guard against a hang, not a time limit: a busy host may be slow.
        timeout: 240_000,
      }
    );
    expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
    return JSON.parse(stdout);
  }

  it('an error of a second copy is treated like one of the first', () => {
    const report = run(`${COMMON}
      import fs from 'node:fs';
      import { syncBuiltinESMExports } from 'node:module';
      import * as copy from '@hiprax/crypto';

      const cm = new copy.CryptoManager({ pbkdf2Iterations: 1000 });
      const sealed = cm.encryptTextSync('text', RIGHT);
      const wrong = await counted(retryWithBackoff, () => cm.decryptTextSync(sealed, WRONG));

      // The system says once that the input is in use.
      fs.writeFileSync('plain', 'text');
      const { openSync } = fs;
      let refusals = 0;
      fs.openSync = (...args) => {
        if (args[0] === 'plain' && refusals === 0) {
          refusals += 1;
          throw Object.assign(new Error('EBUSY: injected'), { code: 'EBUSY' });
        }
        return openSync(...args);
      };
      syncBuiltinESMExports();
      const busy = await counted(retryWithBackoff, () => cm.encryptFileSync('plain', 'sealed', RIGHT));

      let failures = 0;
      const unrelated = await counted(retryWithBackoff, () => {
        failures += 1;
        if (failures === 1) throw Object.assign(new Error('reset'), { code: 'ECONNRESET' });
        return 'recovered';
      });

      console.log(JSON.stringify({
        anotherClass: copy.CryptoError !== CryptoError,
        wrong: {
          ...wrong,
          outcome: [
            wrong.outcome instanceof copy.CryptoError,
            wrong.outcome instanceof CryptoError,
            wrong.outcome.type,
            wrong.outcome.code,
          ],
        },
        busy: { ...busy, refusals, sealed: fs.existsSync('sealed') },
        unrelated,
      }));`);
    expect(report).toEqual({
      anotherClass: true,
      wrong: {
        calls: 1,
        derivations: 1,
        outcome: [true, false, 'DECRYPTION_FAILED', 'DECRYPTION_FAILED'],
      },
      busy: { calls: 2, derivations: 1, refusals: 1, sealed: true },
      unrelated: { calls: 2, derivations: 0, outcome: 'recovered' },
    });
    expect(realFs.existsSync(path.join(APP, 'sealed'))).toBe(true);
  }, 300_000);

  /** The code blocks of the README section with this heading. */
  function readmeExamples(heading: string): string[] {
    const readme = realFs.readFileSync(
      path.join(process.cwd(), 'README.md'),
      'utf8'
    );
    const [, section] = readme.split(`\n${heading}\n`);
    if (section === undefined) {
      throw new Error(`README.md has no heading ${heading}`);
    }
    const [text] = section.split(/\n#{1,6} /) as [string];
    return [...text.matchAll(/\n```typescript\n(.*?)\n```/gs)].map(
      ([, code]) => code as string
    );
  }

  it('the worker of the README hands over a CryptoError that is one', () => {
    const [worker, caller, ...others] = readmeExamples(
      '#### Decrypting PBKDF2-format ciphertext without blocking'
    ) as [string, string];
    expect(others).toEqual([]);
    expect(worker).toMatch(/^\/\/ worker\.mjs\n/);
    expect(caller).toMatch(/^\/\/ caller\n/);
    // The worker is JavaScript and runs as it stands.
    realFs.writeFileSync(path.join(APP, 'worker.mjs'), worker);
    realFs.writeFileSync(
      path.join(APP, 'caller.mjs'),
      ts.transpileModule(`${caller}\nexport { decryptInWorker };`, {
        compilerOptions: {
          target: ts.ScriptTarget.ES2022,
          module: ts.ModuleKind.ESNext,
        },
      }).outputText
    );

    const report = run(`
      import { CryptoError, CryptoManager, retryWithBackoff } from '@hiprax/crypto';
      import { decryptInWorker } from './caller.mjs';
      ${COMMON.replace(/import \{ CryptoError.*\n/, '')}
      const cm = new CryptoManager({ pbkdf2Iterations: 1000 });
      const sealed = cm.encryptTextSync('text', RIGHT);
      const sealedNothing = cm.encryptTextSync('', RIGHT);
      let direct;
      try {
        cm.decryptTextSync(sealed, WRONG);
      } catch (error) {
        direct = error;
      }
      const wrong = await counted(retryWithBackoff, () => decryptInWorker(sealed, WRONG));
      console.log(JSON.stringify({
        right: await counted(retryWithBackoff, () => decryptInWorker(sealed, RIGHT)),
        empty: await counted(retryWithBackoff, () => decryptInWorker(sealedNothing, RIGHT)),
        wrong: {
          ...wrong,
          outcome: {
            isCryptoError: wrong.outcome instanceof CryptoError,
            type: wrong.outcome.type,
            code: wrong.outcome.code,
            sameMessage: wrong.outcome.message === direct.message,
          },
        },
      }));`);
    expect(report).toEqual({
      right: { calls: 1, derivations: 1, outcome: 'text' },
      empty: { calls: 1, derivations: 1, outcome: '' },
      wrong: {
        calls: 1,
        derivations: 1,
        outcome: {
          isCryptoError: true,
          type: 'DECRYPTION_FAILED',
          code: 'DECRYPTION_FAILED',
          sameMessage: true,
        },
      },
    });
  }, 300_000);
});

// ---------------------------------------------------------------------------
// Calls the caller has cancelled
// ---------------------------------------------------------------------------

describe('a file method cancelled by its progress callback', () => {
  /** Three chunks and a bit, so that `encryptFile` has events in the middle. */
  const LONG = nodeCrypto.randomBytes(200_000);

  const VALUES: [name: string, create: () => unknown][] = [
    ['an Error', (): unknown => new Error('cancelled')],
    ['an object', (): unknown => ({ cancelled: true })],
    ['a function', (): unknown => (): void => undefined],
    ['a string', (): unknown => 'cancelled'],
    [
      'a CryptoError with a transient cause',
      (): unknown => cryptoErrorCausedBy(systemError('EBUSY')),
    ],
  ];

  /** Encrypt a file in place, and take one layer of encryption off again. */
  const IN_PLACE = {
    encryptFile: {
      encrypt: (file: string, progress?: () => unknown): Promise<void> =>
        cm.encryptFile(file, file, PASSWORD, progress),
      decrypt: (from: string, to: string): Promise<void> =>
        cm.decryptFile(from, to, PASSWORD),
    },
    encryptFileSync: {
      encrypt: async (
        file: string,
        progress?: () => unknown
      ): Promise<void> => {
        cm.encryptFileSync(file, file, PASSWORD, progress);
      },
      decrypt: async (from: string, to: string): Promise<void> => {
        cm.decryptFileSync(from, to, PASSWORD);
      },
    },
  } as const;
  type InPlace = keyof typeof IN_PLACE;
  const METHODS = Object.keys(IN_PLACE) as InPlace[];

  let files = 0;
  const newFile = (): string => {
    files += 1;
    const file = at(`in-place-${files}`);
    realFs.writeFileSync(file, LONG);
    return file;
  };

  /** How often the file is encrypted. */
  async function layersOf(method: InPlace, file: string): Promise<number> {
    let layers = 0;
    let current = file;
    while (!realFs.readFileSync(current).equals(LONG)) {
      layers += 1;
      const next = `${file}.${layers}`;
      await IN_PLACE[method].decrypt(current, next);
      current = next;
    }
    return layers;
  }

  /** The number of events of one complete run. The last follows the rename. */
  async function eventsOf(method: InPlace): Promise<number> {
    let events = 0;
    await IN_PLACE[method].encrypt(newFile(), () => {
      events += 1;
    });
    return events;
  }

  /** Fails in event `cancelIn` of the FIRST call only, as `fail` does. */
  const cancelledOnce = (
    method: InPlace,
    file: string,
    cancelIn: number,
    fail: () => unknown
  ): { calls: number; call: () => Promise<void> } => {
    const run = {
      calls: 0,
      call: (): Promise<void> => {
        run.calls += 1;
        let event = 0;
        return IN_PLACE[method].encrypt(file, () => {
          event += 1;
          return run.calls === 1 && event === cancelIn ? fail() : undefined;
        });
      },
    };
    return run;
  };

  /** When the callback cancels, and how often the file is encrypted then. */
  const MOMENTS: [
    name: string,
    eventOf: (events: number) => number,
    layers: number,
  ][] = [
    ['in the first event', (): number => 1, 0],
    ['on the last chunk', (events): number => events - 1, 0],
    ['after the rename', (events): number => events, 1],
  ];

  it.each(
    METHODS.flatMap(method =>
      VALUES.flatMap(([name, create]) =>
        // `encryptFileSync` has no event for a chunk.
        MOMENTS.filter(
          ([moment]) =>
            method === 'encryptFile' || moment !== 'on the last chunk'
        ).map(
          ([moment, eventOf, layers]) =>
            [method, name, moment, create, eventOf, layers] as const
        )
      )
    )
  )(
    '%s, in place, cancelled with %s %s, runs once',
    async (method, _name, _moment, create, eventOf, layers) => {
      const file = newFile();
      const value = create();
      const cancelIn = eventOf(await eventsOf(method));
      const run = cancelledOnce(method, file, cancelIn, () => {
        throw value;
      });
      const outcome = await retryWithBackoff(run.call, {
        maxRetries: 3,
        baseDelay: 0,
      }).then(
        () => 'resolved',
        (error: unknown) => error
      );
      // A primitive cannot be recognised by identity, so an `Error` carries it.
      const received =
        typeof value === 'string' && outcome instanceof Error
          ? outcome.cause
          : outcome;
      expect({
        outcome: received === value ? 'its own value' : received,
        calls: run.calls,
        layers: await layersOf(method, file),
      }).toEqual({ outcome: 'its own value', calls: 1, layers });
    }
  );

  it('encryptFile, whose async callback rejected, runs once', async () => {
    const file = newFile();
    const value = new Error('cancelled');
    const run = cancelledOnce('encryptFile', file, 2, () =>
      Promise.reject(value)
    );
    const outcome = await failureOf(() =>
      retryWithBackoff(run.call, { maxRetries: 3, baseDelay: 0 })
    );
    expect(outcome).toBe(value);
    expect(run.calls).toBe(1);
    expect(await layersOf('encryptFile', file)).toBe(0);
  });

  // `encryptFile` ignores a rejection this late, but a caller who waits for the
  // callback's promise gets it, and by then the file is encrypted. A string has no
  // identity to be recognised by, a limit README states.
  it.each(
    METHODS.flatMap(method => [
      [
        method,
        'is not repeated',
        'an Error',
        new Error('too late'),
        1,
      ] as const,
      [method, 'is repeated', 'a string', 'too late', 2] as const,
    ])
  )(
    '%s %s after a late rejection with %s that the caller waits for',
    async (method, _what, _name, value, times) => {
      const file = newFile();
      const events = await eventsOf(method);
      let report: Promise<never> | undefined;
      const run = cancelledOnce(method, file, events, () => {
        report = Promise.reject(value);
        return report;
      });
      const outcome = await retryWithBackoff(
        async () => {
          report = undefined;
          await run.call();
          await report;
        },
        { maxRetries: 3, baseDelay: 0 }
      ).then(
        () => 'resolved',
        (error: unknown) => error
      );
      expect({
        outcome,
        calls: run.calls,
        layers: await layersOf(method, file),
      }).toEqual({
        outcome: times === 1 ? value : 'resolved',
        calls: times,
        layers: times,
      });
    }
  );

  it('hands an object back unchanged also when there are no retries', async () => {
    const value = { cancelled: true };
    const outcome = await failureOf(() =>
      retryWithBackoff(
        () =>
          cm.encryptFile(PLAIN, at('no'), PASSWORD, () => {
            throw value;
          }),
        { maxRetries: 0, baseDelay: 0 }
      )
    );
    expect(outcome).toBe(value);
    expect(realFs.existsSync(at('no'))).toBe(false);
  });

  it('is repeated if a predicate says so, which decides alone', async () => {
    const file = newFile();
    const value = { cancelled: true };
    const events = await eventsOf('encryptFile');
    const run = cancelledOnce('encryptFile', file, events, () => {
      throw value;
    });
    const seen: unknown[] = [];
    await retryWithBackoff(run.call, {
      maxRetries: 3,
      baseDelay: 0,
      shouldRetry: error => {
        seen.push(error.cause);
        return true;
      },
    });
    expect(run.calls).toBe(2);
    expect(seen).toEqual([value]);
    expect(await layersOf('encryptFile', file)).toBe(2);
  });
});

describe('an error marked as final inside the library', () => {
  it('ends the loop although its cause is transient, unless a predicate decides', async () => {
    const { isNeverRetry, markNeverRetry } = await import('../progress-mark');
    const error = cryptoErrorCausedBy(systemError('EBUSY'));
    const other = cryptoErrorCausedBy(systemError('EBUSY'));
    markNeverRetry(error);
    expect([error, other, undefined].map(isNeverRetry)).toEqual([
      true,
      false,
      false,
    ]);

    const { calls, outcome } = await countCalls(() => Promise.reject(error));
    expect(outcome).toBe(error);
    expect(calls).toBe(1);
    expect((await countCalls(() => Promise.reject(other))).calls).toBe(4);

    let repeated = 0;
    await failureOf(() =>
      retryWithBackoff(
        () => {
          repeated += 1;
          return Promise.reject(error);
        },
        { maxRetries: 2, baseDelay: 0, shouldRetry: () => true }
      )
    );
    expect(repeated).toBe(3);
  });
});

describe('a predicate that answers with a promise', () => {
  const error = new Error('network down');

  const callsWith = async (
    shouldRetry: NonNullable<RetryConfig['shouldRetry']>
  ): Promise<{ calls: number; outcome: unknown }> => {
    let calls = 0;
    const outcome = await failureOf(() =>
      retryWithBackoff(
        () => {
          calls += 1;
          return Promise.reject(error);
        },
        { maxRetries: 3, baseDelay: 0, shouldRetry }
      )
    );
    return { calls, outcome };
  };

  it('stops when it resolves to false', async () => {
    expect(await callsWith(async () => false)).toEqual({
      calls: 1,
      outcome: error,
    });
    expect(await callsWith(async (_error, attempt) => attempt < 1)).toEqual({
      calls: 2,
      outcome: error,
    });
  });

  it('goes on when it resolves to true, until the retries are used up', async () => {
    expect(await callsWith(async () => true)).toEqual({
      calls: 4,
      outcome: error,
    });
  });

  it('ends the loop with its own error when it rejects or throws', async () => {
    const broken = new Error('the predicate failed');
    expect(await callsWith(() => Promise.reject(broken))).toEqual({
      calls: 1,
      outcome: broken,
    });
    expect(
      await callsWith(() => {
        throw broken;
      })
    ).toEqual({ calls: 1, outcome: broken });
  });
});

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

describe('retry settings', () => {
  const invalid: [string, string, unknown][] = [
    ...[-1, 1.5, 31, Infinity, NaN, '3', null, undefined].map(
      (value): [string, string, unknown] => [
        'maxRetries',
        `maxRetries: ${typeof value === 'string' ? `'${value}'` : String(value)}`,
        { maxRetries: value, baseDelay: 0 },
      ]
    ),
    ...[-1, Infinity, NaN, '5', null, undefined].map(
      (value): [string, string, unknown] => [
        'baseDelay',
        `baseDelay: ${typeof value === 'string' ? `'${value}'` : String(value)}`,
        { maxRetries: 1, baseDelay: value },
      ]
    ),
    [
      'shouldRetry',
      'a shouldRetry that is not a function',
      { maxRetries: 1, baseDelay: 0, shouldRetry: true },
    ],
    [
      'shouldRetry',
      'shouldRetry: null',
      { maxRetries: 1, baseDelay: 0, shouldRetry: null },
    ],
    ['config', 'null instead of an object', null],
    ['config', 'a number instead of an object', 3],
  ];

  it.each(invalid)(
    'refuses an invalid %s without calling the function: %s',
    async (setting, _description, config) => {
      const fn = jest.fn(async () => 'resolved');
      const error = await failureOf(() =>
        retryWithBackoff(fn, config as RetryConfig)
      );
      expect(error).toBeInstanceOf(CryptoError);
      expect(error.type).toBe(CryptoErrorType.INVALID_INPUT);
      expect(error.code).toBe('INVALID_RETRY_CONFIG');
      expect(error.message).toContain(setting);
      expect(fn).not.toHaveBeenCalled();
    }
  );

  /** Every retry runs at once; the delay it asked for is recorded. */
  async function delaysOf(config?: RetryConfig): Promise<{
    calls: number;
    delays: unknown[];
  }> {
    const delays: unknown[] = [];
    jest.spyOn(globalThis, 'setTimeout').mockImplementation(((
      callback: () => void,
      delay: number
    ) => {
      delays.push(delay);
      callback();
      return 0;
    }) as unknown as typeof globalThis.setTimeout);
    let calls = 0;
    const error = new Error('down');
    expect(
      await failureOf(() =>
        retryWithBackoff(async () => {
          calls += 1;
          throw error;
        }, config)
      )
    ).toBe(error);
    return { calls, delays };
  }

  it('retries three times by default, after 1, 2 and 4 seconds', async () => {
    expect(await delaysOf()).toEqual({
      calls: 4,
      delays: [1000, 2000, 4000],
    });
  });

  it('accepts the smallest settings: one call and no timer', async () => {
    expect(await delaysOf({ maxRetries: 0, baseDelay: 0 })).toEqual({
      calls: 1,
      delays: [],
    });
  });

  it('accepts 30 retries, doubles the delay, and never exceeds what a timer can hold', async () => {
    const { calls, delays } = await delaysOf({
      maxRetries: 30,
      baseDelay: 1000,
    });
    expect(calls).toBe(31);
    // 1000 * 2 ** 21 is the last delay that fits.
    expect(delays.slice(0, 3)).toEqual([1000, 2000, 4000]);
    expect(delays[21]).toBe(2_097_152_000);
    expect(delays.slice(22)).toEqual(
      Array.from({ length: 8 }, () => LONGEST_DELAY)
    );
  });

  it.each([
    [LONGEST_DELAY, [LONGEST_DELAY, LONGEST_DELAY]],
    [LONGEST_DELAY + 1, [LONGEST_DELAY, LONGEST_DELAY]],
    [Number.MAX_VALUE, [LONGEST_DELAY, LONGEST_DELAY]],
    [0.5, [0.5, 1]],
  ])('waits %d ms and its double, capped', async (baseDelay, expected) => {
    expect((await delaysOf({ maxRetries: 2, baseDelay })).delays).toEqual(
      expected
    );
  });

  // Node warns on the real process, which Jest hides from a test, and then
  // waits 1 ms instead of 25 days.
  it('gives Node no reason to warn about a timer that is too long', () => {
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '--eval',
        `const { retryWithBackoff } = await import(process.argv[1]);
         const real = globalThis.setTimeout;
         let timers = 0;
         globalThis.setTimeout = (callback, delay) => {
           timers += 1;
           clearTimeout(real(() => {}, delay));
           return real(callback, 0);
         };
         await retryWithBackoff(async () => { throw new Error('down'); },
           { maxRetries: 2, baseDelay: 2 ** 31 }).catch(() => {});
         console.log(timers);`,
        pathToFileURL(path.join(process.cwd(), 'dist', 'index.js')).href,
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect({ status, stdout, stderr }).toEqual({
      status: 0,
      stdout: '2\n',
      stderr: '',
    });
  }, 30_000);
});

// ---------------------------------------------------------------------------
// CryptoError.cause
// ---------------------------------------------------------------------------

describe('CryptoError', () => {
  it('carries the cause it was given, outside its JSON form', () => {
    const cause = new Error('original');
    const error = new CryptoError(
      'failed',
      CryptoErrorType.FILE_ERROR,
      'SOME_FAILURE',
      { cause }
    );
    expect(error.cause).toBe(cause);
    expect(error).toMatchObject({
      name: 'CryptoError',
      message: 'failed',
      type: CryptoErrorType.FILE_ERROR,
      code: 'SOME_FAILURE',
    });
    // A handler that serialises the error must not send the original with it.
    expect(JSON.parse(JSON.stringify(error))).toEqual({
      name: 'CryptoError',
      type: CryptoErrorType.FILE_ERROR,
      code: 'SOME_FAILURE',
    });
  });

  it('has no cause property when none was given', () => {
    expect(Object.hasOwn(new CryptoError('failed'), 'cause')).toBe(false);
  });
});

describe('a CryptoError made from another error keeps that error as its cause', () => {
  const FAULT = systemError('EBUSY');
  const throwFault = (): never => {
    throw FAULT;
  };
  const rejectFault = async (): Promise<never> => throwFault();

  interface Site {
    readonly name: string;
    readonly code: string;
    readonly type: string;
    /** Make something below the method fail with {@link FAULT}. */
    readonly arm: () => void;
    readonly run: () => unknown;
  }

  const argon2Fails = (): void => {
    argon2Fault = FAULT;
  };
  const pbkdf2Fails = (): void => {
    jest.spyOn(nodeCrypto, 'pbkdf2Sync').mockImplementation(throwFault);
  };
  const cipherFails = (): void => {
    jest.spyOn(nodeCrypto, 'createCipheriv').mockImplementation(throwFault);
  };
  const decipherFails = (): void => {
    jest.spyOn(nodeCrypto, 'createDecipheriv').mockImplementation(throwFault);
  };
  /** Replace a protected or public method of the manager itself. */
  const methodFails = (name: string) => (): void => {
    jest
      .spyOn(cm as unknown as Record<string, () => unknown>, name)
      .mockImplementation(throwFault);
  };
  const engineFails =
    (name: 'aeadEncrypt' | 'aeadDecrypt' | 'sha256') => (): void => {
      jest.spyOn(nodeEngine, name).mockImplementation(rejectFault);
    };

  const KEY = Buffer.alloc(32, 1);
  const SALT = Buffer.alloc(32, 2);
  const IV = Buffer.alloc(12, 3);
  const TAG = Buffer.alloc(16, 4);
  const { ENCRYPTION_FAILED, DECRYPTION_FAILED, FILE_ERROR } = CryptoErrorType;

  const SITES: Site[] = [
    // Key derivation, and the same failure reported by a decrypt method, which
    // gives the error another type.
    {
      name: 'deriveKey',
      code: 'KEY_DERIVATION_FAILED',
      type: ENCRYPTION_FAILED,
      arm: argon2Fails,
      run: () => cm.deriveKey(PASSWORD, SALT),
    },
    {
      name: 'encryptBytes, key derivation',
      code: 'KEY_DERIVATION_FAILED',
      type: ENCRYPTION_FAILED,
      arm: argon2Fails,
      run: () => cm.encryptBytes(BYTES, PASSWORD),
    },
    {
      name: 'decryptBytes, key derivation',
      code: 'KEY_DERIVATION_FAILED',
      type: DECRYPTION_FAILED,
      arm: argon2Fails,
      run: () => cm.decryptBytes(sealedBytes, PASSWORD),
    },
    {
      name: 'decryptContainer, key derivation',
      code: 'KEY_DERIVATION_FAILED',
      type: DECRYPTION_FAILED,
      arm: argon2Fails,
      run: () => cm.decryptContainer(sealedContainer, PASSWORD),
    },
    {
      name: 'decryptFile, key derivation',
      code: 'KEY_DERIVATION_FAILED',
      type: DECRYPTION_FAILED,
      arm: argon2Fails,
      run: () => cm.decryptFile(SEALED, at('no'), PASSWORD),
    },
    {
      name: 'deriveKeySync',
      code: 'SYNC_KEY_DERIVATION_FAILED',
      type: ENCRYPTION_FAILED,
      arm: pbkdf2Fails,
      run: () => cm.deriveKeySync(PASSWORD, SALT),
    },
    {
      name: 'decryptTextSync, key derivation',
      code: 'SYNC_KEY_DERIVATION_FAILED',
      type: DECRYPTION_FAILED,
      arm: pbkdf2Fails,
      run: () => cm.decryptTextSync(sealedTextSync, PASSWORD),
    },
    {
      name: 'decryptFileSync, key derivation',
      code: 'SYNC_KEY_DERIVATION_FAILED',
      type: DECRYPTION_FAILED,
      arm: pbkdf2Fails,
      run: () => cm.decryptFileSync(SEALED_SYNC, at('no'), PASSWORD),
    },
    // Bytes and text.
    {
      name: 'encryptBytes',
      code: 'ENCRYPTION_FAILED',
      type: ENCRYPTION_FAILED,
      arm: cipherFails,
      run: () => cm.encryptBytes(BYTES, PASSWORD),
    },
    {
      name: 'decryptBytes, inside the engine',
      code: 'DECRYPTION_FAILED',
      type: DECRYPTION_FAILED,
      arm: decipherFails,
      run: () => cm.decryptBytes(sealedBytes, PASSWORD),
    },
    {
      name: 'decryptBytes, outside the engine',
      code: 'DECRYPTION_FAILED',
      type: DECRYPTION_FAILED,
      arm: engineFails('aeadDecrypt'),
      run: () => cm.decryptBytes(sealedBytes, PASSWORD),
    },
    {
      name: 'encryptText',
      code: 'TEXT_ENCRYPTION_FAILED',
      type: ENCRYPTION_FAILED,
      arm: methodFails('encodeBase64url'),
      run: () => cm.encryptText(TEXT, PASSWORD),
    },
    {
      name: 'decryptText',
      code: 'TEXT_DECRYPTION_FAILED',
      type: DECRYPTION_FAILED,
      arm: methodFails('decodeBase64url'),
      run: () => cm.decryptText(sealedText, PASSWORD),
    },
    {
      name: 'encryptTextSync',
      code: 'SYNC_TEXT_ENCRYPTION_FAILED',
      type: ENCRYPTION_FAILED,
      arm: methodFails('encryptData'),
      run: () => cm.encryptTextSync(TEXT, PASSWORD),
    },
    {
      name: 'decryptTextSync',
      code: 'SYNC_TEXT_DECRYPTION_FAILED',
      type: DECRYPTION_FAILED,
      arm: methodFails('decryptData'),
      run: () => cm.decryptTextSync(sealedTextSync, PASSWORD),
    },
    {
      name: 'encryptData',
      code: 'ENCRYPTION_FAILED',
      type: ENCRYPTION_FAILED,
      arm: cipherFails,
      run: () => cm.encryptData(Buffer.from(TEXT), KEY, IV),
    },
    {
      name: 'decryptData',
      code: 'DECRYPTION_FAILED',
      type: DECRYPTION_FAILED,
      arm: decipherFails,
      run: () => cm.decryptData(Buffer.from(TEXT), KEY, IV, TAG),
    },
    // Container.
    {
      name: 'encryptContainer',
      code: 'CONTAINER_ENCRYPTION_FAILED',
      type: ENCRYPTION_FAILED,
      arm: engineFails('aeadEncrypt'),
      run: () => cm.encryptContainer(BYTES, PASSWORD),
    },
    {
      name: 'decryptContainer',
      code: 'CONTAINER_DECRYPTION_FAILED',
      type: DECRYPTION_FAILED,
      arm: engineFails('sha256'),
      run: () => cm.decryptContainer(sealedContainer, PASSWORD),
    },
    // Files.
    {
      name: 'encryptFile',
      code: 'FILE_ENCRYPTION_FAILED',
      type: ENCRYPTION_FAILED,
      arm: cipherFails,
      run: () => cm.encryptFile(PLAIN, at('no'), PASSWORD),
    },
    {
      name: 'decryptFile',
      code: 'FILE_DECRYPTION_FAILED',
      type: DECRYPTION_FAILED,
      arm: decipherFails,
      run: () => cm.decryptFile(SEALED, at('no'), PASSWORD),
    },
    {
      name: 'encryptFileSync',
      code: 'SYNC_FILE_ENCRYPTION_FAILED',
      type: ENCRYPTION_FAILED,
      arm: cipherFails,
      run: () => cm.encryptFileSync(PLAIN, at('no'), PASSWORD),
    },
    {
      name: 'decryptFileSync',
      code: 'SYNC_FILE_DECRYPTION_FAILED',
      type: DECRYPTION_FAILED,
      arm: decipherFails,
      run: () => cm.decryptFileSync(SEALED_SYNC, at('no'), PASSWORD),
    },
  ];

  it.each(SITES)('$name: $code', async ({ code, type, arm, run }) => {
    arm();
    const error = await failureOf(run);
    expect(error).toBeInstanceOf(CryptoError);
    expect({ code: error.code, type: error.type }).toEqual({ code, type });
    expect(error.cause).toBe(FAULT);
    expect(realFs.existsSync(at('no'))).toBe(false);
  });

  // Real failures of the operating system. The code differs between platforms,
  // but the message has always quoted it.
  const BELOW_A_FILE = path.join(PLAIN, 'folder', 'out');
  const MISSING = at('missing');
  const FILE_METHODS: Record<string, (from: string, to: string) => unknown> = {
    encryptFile: (from, to) => cm.encryptFile(from, to, PASSWORD),
    decryptFile: (from, to) => cm.decryptFile(from, to, PASSWORD),
    encryptFileSync: (from, to) => cm.encryptFileSync(from, to, PASSWORD),
    decryptFileSync: (from, to) => cm.decryptFileSync(from, to, PASSWORD),
  };
  const inputOf = (method: string): string =>
    ({ decryptFile: SEALED, decryptFileSync: SEALED_SYNC })[method] ?? PLAIN;

  it.each(Object.entries(FILE_METHODS))(
    '%s: OUTPUT_DIR_CREATION_FAILED',
    async (name, run) => {
      const error = await failureOf(() => run(inputOf(name), BELOW_A_FILE));
      expect(error.code).toBe('OUTPUT_DIR_CREATION_FAILED');
      expect(error.type).toBe(FILE_ERROR);
      expect(error.cause).toMatchObject({
        code: expect.stringMatching(/^E[A-Z]+$/),
        path: expect.stringContaining(PLAIN),
      });
    }
  );

  it.each(Object.entries(FILE_METHODS))(
    '%s: INPUT_FILE_NOT_FOUND',
    async (_name, run) => {
      const error = await failureOf(() => run(MISSING, at('no')));
      expect(error.code).toBe('INPUT_FILE_NOT_FOUND');
      expect(error.cause).toMatchObject({ code: 'ENOENT', path: MISSING });
      expect(realFs.existsSync(at('no'))).toBe(false);
    }
  );

  it.each(Object.entries(FILE_METHODS))(
    '%s: a failure that is not an Error is called unknown, and is the cause',
    async (name, run) => {
      const throwText = (): never => {
        throw 'only a text';
      };
      jest.spyOn(nodeCrypto, 'createCipheriv').mockImplementation(throwText);
      jest.spyOn(nodeCrypto, 'createDecipheriv').mockImplementation(throwText);
      const error = await failureOf(() => run(inputOf(name), at('no')));
      expect(error).toBeInstanceOf(CryptoError);
      expect(error.message).toMatch(
        /ile (en|de)cryption failed: Unknown error$/
      );
      expect(error.cause).toBe('only a text');
      expect(realFs.existsSync(at('no'))).toBe(false);
    }
  );

  it('getFileInfo: FILE_INFO_FAILED', async () => {
    const error = await failureOf(() => getFileInfo(MISSING));
    expect(error.code).toBe('FILE_INFO_FAILED');
    expect(error.cause).toMatchObject({ code: 'ENOENT', path: MISSING });
  });

  it('the browser engine: DECRYPTION_FAILED', async () => {
    const error = await failureOf(() =>
      webEngine.aeadDecrypt(KEY, IV, BYTES, TAG, BYTES)
    );
    expect(error.code).toBe('DECRYPTION_FAILED');
    expect(error.cause).toMatchObject({ name: 'OperationError' });
  });

  // The rows above cannot name a wrapping site that does not exist yet.
  it('every CryptoError created in a catch block passes the caught error on', () => {
    const missing: string[] = [];
    let found = 0;
    const sourceDir = path.join(process.cwd(), 'src');
    for (const file of realFs.readdirSync(sourceDir)) {
      if (!file.endsWith('.ts')) continue;
      const source = ts.createSourceFile(
        file,
        realFs.readFileSync(path.join(sourceDir, file), 'utf8'),
        ts.ScriptTarget.ES2022,
        true
      );
      const visit = (node: ts.Node, caught: string | null): void => {
        if (ts.isCatchClause(node)) {
          caught = node.variableDeclaration?.name.getText() ?? '(unnamed)';
        }
        if (
          caught !== null &&
          ts.isNewExpression(node) &&
          node.expression.getText() === 'CryptoError'
        ) {
          found += 1;
          const options = node.arguments?.[3]?.getText().replace(/\s+/g, ' ');
          if (options !== `{ cause: ${caught} }`) {
            const { line } = source.getLineAndCharacterOfPosition(
              node.getStart()
            );
            missing.push(`${file}:${line + 1}`);
          }
        }
        ts.forEachChild(node, child => visit(child, caught));
      };
      visit(source, null);
    }
    expect(missing).toEqual([]);
    expect(found).toBeGreaterThanOrEqual(26);
  });
});
