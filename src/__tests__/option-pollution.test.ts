/**
 * Prototype pollution and shared mutable state.
 *
 * A host application may contain code that lets an attacker write a property on
 * `Object.prototype`. Every plain object then appears to have that property, so
 * an option the caller never passed would silently take the attacker's value.
 * This suite pins the rule that closes it: an option counts only when it is
 * found on the caller's own object or on a prototype other than
 * `Object.prototype`.
 *
 * How the cases are built:
 *
 *  - The `*_KEYS` maps are exhaustive over their interface at COMPILE time
 *    (`satisfies Record<keyof T, true>`), and each case table is typed over the
 *    same keys, so an option added later without a case here is a type error.
 *    Jest's transform does not report type errors and `npm run type-check`
 *    leaves test files out, so the first test runs the compiler on this file.
 *  - Every option of this library is checked in two directions. The polluted run must equal the
 *    clean run, and the same value passed as a real option must NOT equal it.
 *    The second half is what proves the observation can see that option at all.
 *    The settings Node reads have no such option here; for those, the test was
 *    seen to fail with the guard of each stream and directory call removed.
 *    Some of the names change nothing that can be observed; they are planted
 *    because Node reads them. `transform` and the two duplex high-water marks
 *    are read only by a Transform such as a cipher; the test was seen to fail
 *    when the ciphers were given an options object that inherits.
 *  - No assertion runs while the prototype is polluted: results are collected
 *    inside the window and compared after it has been cleaned up.
 */
import { afterAll, afterEach, describe, expect, it, jest } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import type * as nodeFs from 'node:fs';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Duplex } from 'node:stream';
import { pathToFileURL } from 'node:url';
import * as nodeEntry from '../index';
import * as browserEntry from '../index.browser';
import { CryptoManager } from '../crypto-manager';
import { CryptoManager as BrowserCryptoManager } from '../crypto-manager.browser';
import { CryptoError } from '../types';
import type {
  ContainerMetadataInput,
  CryptoManagerOptions,
  DecryptKdfLimits,
  EncryptionParameters,
  LegacyMode,
  ResolvedDecryptKdfLimits,
  RetryConfig,
  SecurityLevel,
  ValidationResult,
} from '../types';
import { retryWithBackoff, validatePath } from '../utils';
import type { ValidatePathOptions } from '../utils';
import type { CryptoEngine } from '../engine';

const PASSWORD = 'correct horse battery staple';
const INJECTED_PASSPHRASE = 'attacker chosen passphrase';
const HEADER_LENGTH = 22;

/** Test-only costs. Never use values this low outside a test. */
const CHEAP = {
  memoryCost: 64,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 1000,
  legacyPbkdf2Iterations: 1000,
} as const satisfies CryptoManagerOptions;

// ---------------------------------------------------------------------------
// Exhaustive key maps
// ---------------------------------------------------------------------------

const MANAGER_KEYS = {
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
} as const satisfies Record<keyof CryptoManagerOptions, true>;

const LIMIT_KEYS = {
  maxMemoryCost: true,
  maxTimeCost: true,
  maxParallelism: true,
  maxWork: true,
  maxPbkdf2Iterations: true,
  minWork: true,
  minPbkdf2Iterations: true,
} as const satisfies Record<keyof DecryptKdfLimits, true>;

const METADATA_KEYS = {
  filename: true,
  mime: true,
} as const satisfies Record<keyof ContainerMetadataInput, true>;

const RETRY_KEYS = {
  maxRetries: true,
  baseDelay: true,
  shouldRetry: true,
} as const satisfies Record<keyof RetryConfig, true>;

const PATH_KEYS = {
  allowedRoot: true,
} as const satisfies Record<keyof ValidatePathOptions, true>;

function keysOf<T extends object>(map: T): (keyof T & string)[] {
  return Object.keys(map) as (keyof T & string)[];
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Run `body` while `Object.prototype` carries `values`, exactly as a polluted
 * host would, and always remove them again.
 */
async function whilePolluted<T>(
  values: Record<string, unknown>,
  body: () => T | Promise<T>
): Promise<T> {
  const root = Object.prototype as unknown as Record<string, unknown>;
  try {
    for (const key of Object.keys(values)) {
      root[key] = values[key];
    }
    return await body();
  } finally {
    for (const key of Object.keys(values)) {
      delete root[key];
    }
  }
}

/** A copy of `source` without `key`: the caller who never passed that option. */
function without<T extends object>(source: T, key: string): Partial<T> {
  const copy = { ...source } as Record<string, unknown>;
  delete copy[key];
  return copy as Partial<T>;
}

/** The value a call produced, or the type and code of its `CryptoError`. */
function outcome<T>(call: () => T): T | string {
  try {
    return call();
  } catch (error) {
    if (error instanceof CryptoError) {
      return `${error.type}/${error.code}`;
    }
    throw error;
  }
}

async function outcomeAsync<T>(call: () => Promise<T>): Promise<T | string> {
  try {
    return await call();
  } catch (error) {
    if (error instanceof CryptoError) {
      return `${error.type}/${error.code}`;
    }
    throw error;
  }
}

/** Everything a manager reports about its own configuration. */
interface ManagerReport {
  parameters: EncryptionParameters;
  limits: ResolvedDecryptKdfLimits;
  level: SecurityLevel;
  legacyMode: LegacyMode;
  hasDefaultPassphrase: boolean;
}

function describeManager(
  manager: CryptoManager | BrowserCryptoManager
): ManagerReport {
  return {
    parameters: manager.getParameters(),
    limits: manager.getDecryptKdfLimits(),
    level: manager.getSecurityLevel(),
    legacyMode: manager.getLegacyMode(),
    hasDefaultPassphrase: manager.hasDefaultPassphrase(),
  };
}

function stripHeader(ciphertext: string): string {
  return Buffer.from(ciphertext, 'base64url')
    .subarray(HEADER_LENGTH)
    .toString('base64url');
}

afterEach(() => {
  jest.restoreAllMocks();
  // A leaked pollution would silently change every later test.
  expect(Object.keys(Object.prototype)).toEqual([]);
});

describe('The key maps in this suite', () => {
  it('compile, so every option of every interface above has a case here', () => {
    const root = process.cwd();
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [
        join(root, 'node_modules', 'typescript', 'bin', 'tsc'),
        '--ignoreConfig',
        '--noEmit',
        '--strict',
        '--skipLibCheck',
        '--esModuleInterop',
        '--target',
        'es2022',
        '--module',
        'esnext',
        '--moduleResolution',
        'bundler',
        '--types',
        'node',
        join(root, 'src', '__tests__', 'option-pollution.test.ts'),
      ],
      { cwd: root, encoding: 'utf8' }
    );
    expect({ status, stdout, stderr }).toEqual({
      status: 0,
      stdout: '',
      stderr: '',
    });
  }, 60_000);
});

// ---------------------------------------------------------------------------
// CryptoManagerOptions
// ---------------------------------------------------------------------------

type ManagerCases = {
  [K in keyof typeof MANAGER_KEYS]: {
    /** A VALID value that differs from the default: the dangerous kind. */
    poison: NonNullable<CryptoManagerOptions[K]>;
    /** Builds a real manager and returns what this option governs, or a promise. */
    observe: (options: CryptoManagerOptions) => unknown;
  };
};

const reportedConfiguration = (options: CryptoManagerOptions): unknown =>
  describeManager(new CryptoManager(options));

const MANAGER_CASES: ManagerCases = {
  memoryCost: { poison: 4096, observe: reportedConfiguration },
  timeCost: { poison: 7, observe: reportedConfiguration },
  parallelism: { poison: 2, observe: reportedConfiguration },
  legacyMode: { poison: 'reject', observe: reportedConfiguration },
  // Above the 2 000 000 baseline, so it widens the reported PBKDF2 ceiling.
  legacyPbkdf2Iterations: {
    poison: 3_000_000,
    observe: reportedConfiguration,
  },
  decryptKdfLimits: {
    poison: {
      maxMemoryCost: 2 ** 22,
      maxTimeCost: 100,
      maxParallelism: 64,
      maxWork: 2 ** 22 * 100,
    },
    observe: reportedConfiguration,
  },
  aad: {
    poison: 'attacker-context',
    // A manager with the default context must be able to read the output.
    observe: options => {
      const sealed = new CryptoManager(options).encryptTextSync('x', PASSWORD);
      const reader = new CryptoManager({
        ...CHEAP,
        aad: 'secure-crypto-tool-v2',
      });
      return outcome(() => reader.decryptTextSync(sealed, PASSWORD));
    },
  },
  defaultPassphrase: {
    poison: INJECTED_PASSPHRASE,
    observe: options => {
      const manager = new CryptoManager(options);
      return {
        has: manager.hasDefaultPassphrase(),
        encryptWithoutPassword: outcome(() => {
          manager.encryptTextSync('x');
          return 'encrypted';
        }),
      };
    },
  },
  pbkdf2Iterations: {
    poison: 2000,
    observe: options => {
      const manager = new CryptoManager(options);
      return manager.inspectHeader(manager.encryptTextSync('x', PASSWORD));
    },
  },
  skipPasswordValidation: {
    poison: true,
    observe: options =>
      outcome(() => {
        new CryptoManager({ ...options, defaultPassphrase: 'weak' });
        return 'constructed';
      }),
  },
  legacyHeaderAad: {
    poison: true,
    // With header binding off, deleting the header turns a v1 ciphertext into a
    // v0 one that still authenticates. The producer must be built under the
    // same conditions, because the binding is applied while encrypting.
    observe: options => {
      const manager = new CryptoManager(options);
      const sealed = manager.encryptTextSync('x', PASSWORD);
      return outcome(() =>
        manager.decryptTextSync(stripHeader(sealed), PASSWORD)
      );
    },
  },
  strictEncoding: {
    poison: true,
    // A padded string opens only while the option is off.
    observe: options => {
      const manager = new CryptoManager(options);
      const sealed = manager.encryptTextSync('x', PASSWORD);
      return outcome(() => manager.decryptTextSync(`${sealed}=`, PASSWORD));
    },
  },
  keyCommitment: {
    poison: true,
    observe: async options => {
      const manager = new CryptoManager(options);
      return manager.inspectHeader(await manager.encryptText('x', PASSWORD));
    },
  },
  requireKeyCommitment: {
    poison: true,
    // Alone it would be refused at construction, so its partner is a real option.
    observe: async options => {
      const manager = new CryptoManager({ ...options, keyCommitment: true });
      const v1 = await new CryptoManager(CHEAP).encryptText('x', PASSWORD);
      return outcomeAsync(() => manager.decryptText(v1, PASSWORD));
    },
  },
};

describe('CryptoManagerOptions inherited from Object.prototype', () => {
  it.each(keysOf(MANAGER_KEYS))(
    'ignores a polluted %s, and still honours it as a real option',
    async key => {
      const { poison, observe } = MANAGER_CASES[key];
      const base = without(CHEAP, key);

      const clean = await observe(base);
      const polluted = await whilePolluted({ [key]: poison }, () =>
        observe(base)
      );
      const configured = await observe({ ...base, [key]: poison });

      expect(polluted).toEqual(clean);
      expect(configured).not.toEqual(clean);
    }
  );

  it('refuses a header-stripped v1 ciphertext with DECRYPTION_FAILED while header binding is polluted off', async () => {
    const refused = await whilePolluted({ legacyHeaderAad: true }, () =>
      MANAGER_CASES.legacyHeaderAad.observe(CHEAP)
    );
    expect(refused).toBe('DECRYPTION_FAILED/DECRYPTION_FAILED');
  });

  it('never stores a polluted defaultPassphrase, during the pollution or after it', async () => {
    const [manager, during] = await whilePolluted(
      { defaultPassphrase: INJECTED_PASSPHRASE },
      () => {
        const built = new CryptoManager(CHEAP);
        return [built, built.hasDefaultPassphrase()] as const;
      }
    );
    expect(during).toBe(false);
    expect(manager.hasDefaultPassphrase()).toBe(false);
  });

  it('does not let a default passphrase appear on a manager built BEFORE the pollution', async () => {
    const manager = new CryptoManager(CHEAP);
    const observed = await whilePolluted(
      { defaultPassphrase: INJECTED_PASSPHRASE },
      () => ({
        has: manager.hasDefaultPassphrase(),
        encrypt: outcome(() => {
          manager.encryptTextSync('x');
          return 'encrypted';
        }),
      })
    );
    expect(observed).toEqual({
      has: false,
      encrypt: 'INVALID_INPUT/INVALID_PASSWORD',
    });
  });

  it.each([
    ['Node', CryptoManager],
    ['browser', BrowserCryptoManager],
  ] as const)(
    'gives a %s manager its clean configuration and header binding when EVERY option is polluted at once',
    async (_name, Manager) => {
      const everything = Object.fromEntries(
        keysOf(MANAGER_KEYS).map(key => [key, MANAGER_CASES[key].poison])
      );
      const costs = { memoryCost: 64, timeCost: 1, parallelism: 1 };
      const data = new Uint8Array([1, 2, 3]);

      const run = async (): Promise<Record<string, unknown>> => {
        const manager = new Manager(costs);
        const sealed = await manager.encryptBytes(data, PASSWORD);
        return {
          configuration: describeManager(new Manager()),
          header: manager.inspectHeader(sealed),
          opened: Array.from(await manager.decryptBytes(sealed, PASSWORD)),
          stripped: await outcomeAsync(() =>
            manager.decryptBytes(sealed.slice(HEADER_LENGTH), PASSWORD)
          ),
          noPassword: await outcomeAsync(() => manager.encryptBytes(data)),
        };
      };

      const clean = await run();
      const polluted = await whilePolluted(everything, run);

      expect(clean['stripped']).toBe('DECRYPTION_FAILED/DECRYPTION_FAILED');
      expect(clean['noPassword']).toBe('INVALID_INPUT/INVALID_PASSWORD');
      expect(polluted).toEqual(clean);
    }
  );
});

describe('Option objects that are not plain literals', () => {
  /** Getters backed by private fields: they only work on the instance itself. */
  class BaseConfig {
    #memoryCost = 4096;
    #passphrase = PASSWORD;
    get memoryCost(): number {
      return this.#memoryCost;
    }
    get defaultPassphrase(): string {
      return this.#passphrase;
    }
  }
  class ServiceConfig extends BaseConfig {
    #limits = { maxMemoryCost: 8192 };
    get timeCost(): number {
      return 2;
    }
    get legacyMode(): 'strict' {
      return 'strict';
    }
    get decryptKdfLimits(): DecryptKdfLimits {
      return this.#limits;
    }
  }

  const read = (options: CryptoManagerOptions): Record<string, unknown> => {
    const report = describeManager(new CryptoManager(options));
    return {
      memoryCost: report.parameters.argon2Options.memoryCost,
      timeCost: report.parameters.argon2Options.timeCost,
      parallelism: report.parameters.argon2Options.parallelism,
      legacyMode: report.legacyMode,
      maxMemoryCost: report.limits.maxMemoryCost,
      hasDefaultPassphrase: report.hasDefaultPassphrase,
    };
  };
  const EXPECTED = {
    memoryCost: 4096,
    timeCost: 2,
    parallelism: 1,
    legacyMode: 'strict',
    maxMemoryCost: 8192,
    hasDefaultPassphrase: true,
  };
  const POLLUTION = {
    memoryCost: 64,
    timeCost: 9,
    parallelism: 4,
    legacyMode: 'auto',
    defaultPassphrase: '',
    decryptKdfLimits: { maxMemoryCost: 2 ** 22 },
  };

  it('honours prototype getters of a class instance, clean and polluted', async () => {
    expect(read(new ServiceConfig())).toEqual(EXPECTED);
    expect(
      await whilePolluted(POLLUTION, () => read(new ServiceConfig()))
    ).toEqual(EXPECTED);
  });

  it('honours values inherited from another plain object, clean and polluted', async () => {
    const shared = {
      memoryCost: 4096,
      timeCost: 2,
      legacyMode: 'strict',
      defaultPassphrase: PASSWORD,
      decryptKdfLimits: { maxMemoryCost: 8192 },
    };
    const derived = Object.create(shared) as CryptoManagerOptions;
    expect(read(derived)).toEqual(EXPECTED);
    expect(await whilePolluted(POLLUTION, () => read(derived))).toEqual(
      EXPECTED
    );
  });

  it('honours an object without a prototype, clean and polluted', async () => {
    const bare = Object.assign(
      Object.create(null) as CryptoManagerOptions,
      {
        memoryCost: 4096,
        timeCost: 2,
        legacyMode: 'strict',
        defaultPassphrase: PASSWORD,
        decryptKdfLimits: { maxMemoryCost: 8192 },
      } as const
    );
    expect(read(bare)).toEqual(EXPECTED);
    expect(await whilePolluted(POLLUTION, () => read(bare))).toEqual(EXPECTED);
  });

  it('still reads an options Proxy that only answers property reads', () => {
    const values: Record<PropertyKey, unknown> = {
      memoryCost: 4096,
      legacyMode: 'strict',
    };
    const proxy = new Proxy({} as CryptoManagerOptions, {
      get: (_target, key): unknown => values[key],
    });
    expect(read(proxy)).toMatchObject({
      memoryCost: 4096,
      legacyMode: 'strict',
    });
  });

  it('reads every option and every limit exactly once, so a changing getter cannot pass validation with one value and be used with another', () => {
    const reads: string[] = [];
    const counting = (values: object): object => {
      const target = {};
      for (const [key, value] of Object.entries(values)) {
        Object.defineProperty(target, key, {
          get: (): unknown => {
            reads.push(key);
            return value;
          },
        });
      }
      return target;
    };
    const limits = counting({
      maxMemoryCost: 8192,
      maxTimeCost: 10,
      maxParallelism: 16,
      maxWork: 81920,
      maxPbkdf2Iterations: 5000,
      minWork: 1,
      minPbkdf2Iterations: 1,
    } satisfies Required<DecryptKdfLimits>);
    const options = counting({
      ...CHEAP,
      aad: 'context',
      defaultPassphrase: PASSWORD,
      legacyMode: 'strict',
      skipPasswordValidation: false,
      legacyHeaderAad: false,
      strictEncoding: false,
      keyCommitment: true,
      requireKeyCommitment: true,
      decryptKdfLimits: limits as DecryptKdfLimits,
    } satisfies Required<CryptoManagerOptions>);

    new CryptoManager(options as CryptoManagerOptions);

    expect([...reads].sort()).toEqual(
      [...keysOf(MANAGER_KEYS), ...keysOf(LIMIT_KEYS)].sort()
    );
  });
});

// ---------------------------------------------------------------------------
// DecryptKdfLimits
// ---------------------------------------------------------------------------

const LIMIT_POISON: { [K in keyof typeof LIMIT_KEYS]: number } = {
  maxMemoryCost: 2 ** 22,
  maxTimeCost: 100,
  maxParallelism: 64,
  maxWork: 2 ** 22 * 100,
  maxPbkdf2Iterations: 10_000_000,
  minWork: 1,
  minPbkdf2Iterations: 1,
};

describe('DecryptKdfLimits inherited from Object.prototype', () => {
  // A limits object must be present: with none, no field is ever read.
  const observe = (limits: DecryptKdfLimits): ResolvedDecryptKdfLimits =>
    new CryptoManager({ decryptKdfLimits: limits }).getDecryptKdfLimits();

  it.each(keysOf(LIMIT_KEYS))(
    'ignores a polluted %s, and still honours it as a real limit',
    async key => {
      const poison = LIMIT_POISON[key];
      const clean = observe({});
      const polluted = await whilePolluted({ [key]: poison }, () =>
        observe({})
      );

      expect(polluted).toEqual(clean);
      expect(observe({ [key]: poison })).toEqual({ ...clean, [key]: poison });
      expect(clean[key]).not.toBe(poison);
    }
  );

  it('keeps every limit the caller set while the others are polluted', async () => {
    const limits = { maxMemoryCost: 2 ** 18, minWork: 1024 };
    const clean = observe(limits);
    const polluted = await whilePolluted(LIMIT_POISON, () => observe(limits));
    expect(clean).toMatchObject(limits);
    expect(polluted).toEqual(clean);
  });

  it('honours limits exposed as prototype getters of a class instance', async () => {
    class Budget {
      #ceiling = 2 ** 18;
      get maxMemoryCost(): number {
        return this.#ceiling;
      }
    }
    const polluted = await whilePolluted(LIMIT_POISON, () =>
      observe(new Budget())
    );
    expect(observe(new Budget()).maxMemoryCost).toBe(2 ** 18);
    expect(polluted).toEqual(observe(new Budget()));
  });
});

// ---------------------------------------------------------------------------
// ContainerMetadataInput
// ---------------------------------------------------------------------------

const METADATA_POISON: { [K in keyof typeof METADATA_KEYS]: string } = {
  filename: '../../attacker.sh',
  mime: 'text/html',
};

describe('Container metadata inherited from Object.prototype', () => {
  const data = new Uint8Array([1, 2, 3]);
  const manager = new CryptoManager(CHEAP);

  it.each(keysOf(METADATA_KEYS))(
    'does not seal a polluted %s into a container, and still seals a real one',
    async key => {
      const poison = METADATA_POISON[key];
      const sealed = await whilePolluted({ [key]: poison }, () =>
        manager.encryptContainer(data, PASSWORD, {})
      );
      const opened = await manager.decryptContainer(sealed, PASSWORD);
      expect(opened.meta).toStrictEqual({ size: data.length });

      const real = await manager.decryptContainer(
        await manager.encryptContainer(data, PASSWORD, { [key]: poison }),
        PASSWORD
      );
      expect(real.meta).toStrictEqual({ size: data.length, [key]: poison });
    }
  );

  it.each(keysOf(METADATA_KEYS))(
    'does not report a polluted %s as authenticated metadata when decrypting',
    async key => {
      const sealed = await manager.encryptContainer(data, PASSWORD);
      const opened = await whilePolluted({ [key]: METADATA_POISON[key] }, () =>
        manager.decryptContainer(sealed, PASSWORD)
      );
      expect(opened.meta).toStrictEqual({ size: data.length });
      expect(Array.from(opened.data)).toEqual([1, 2, 3]);
    }
  );

  it('honours metadata exposed as prototype getters of a class instance', async () => {
    class Upload {
      #name = 'report.pdf';
      get filename(): string {
        return this.#name;
      }
    }
    const sealed = await whilePolluted(METADATA_POISON, () =>
      manager.encryptContainer(data, PASSWORD, new Upload())
    );
    const opened = await manager.decryptContainer(sealed, PASSWORD);
    expect(opened.meta).toStrictEqual({
      size: data.length,
      filename: 'report.pdf',
    });
  });
});

// ---------------------------------------------------------------------------
// RetryConfig
// ---------------------------------------------------------------------------

describe('RetryConfig inherited from Object.prototype', () => {
  const RETRY_POISON: {
    [K in keyof typeof RETRY_KEYS]: NonNullable<RetryConfig[K]>;
  } = {
    maxRetries: 1,
    baseDelay: 9000,
    shouldRetry: () => false,
  };

  /** Runs an always-failing call; timers fire at once and are only recorded. */
  const observe = async (
    config?: RetryConfig,
    error = new Error('down')
  ): Promise<{ calls: number; delays: unknown[]; message: string }> => {
    const delays: unknown[] = [];
    const timer = jest.spyOn(globalThis, 'setTimeout').mockImplementation(((
      callback: () => void,
      delay: number
    ) => {
      delays.push(delay);
      callback();
      return 0;
    }) as unknown as typeof globalThis.setTimeout);
    let calls = 0;
    let message = 'resolved';
    try {
      await retryWithBackoff(async () => {
        calls += 1;
        throw error;
      }, config);
    } catch (caught) {
      message = (caught as Error).message;
    } finally {
      timer.mockRestore();
    }
    return { calls, delays, message };
  };

  it.each(keysOf(RETRY_KEYS))(
    'ignores a polluted %s, and still honours it as a real setting',
    async key => {
      const poison = RETRY_POISON[key];
      const base = without(
        { maxRetries: 2, baseDelay: 5 },
        key
      ) as unknown as RetryConfig;

      const clean = await observe(base);
      const polluted = await whilePolluted({ [key]: poison }, () =>
        observe(base)
      );
      const configured = await observe({ ...base, [key]: poison });

      expect(polluted).toEqual(clean);
      expect(configured).not.toEqual(clean);
    }
  );

  it('never calls a polluted shouldRetry, with or without a config argument', async () => {
    const injected = jest.fn(() => true);
    const weak = new CryptoError(
      'weak',
      nodeEntry.CryptoErrorType.INVALID_PASSWORD,
      'WEAK_PASSWORD'
    );
    const [withConfig, withDefaults] = await whilePolluted(
      { shouldRetry: injected },
      async () => [
        await observe({ maxRetries: 2, baseDelay: 5 }, weak),
        await observe(undefined, weak),
      ]
    );
    // The built-in policy gives up on a weak password after one call.
    expect(withConfig).toEqual({ calls: 1, delays: [], message: 'weak' });
    expect(withDefaults).toEqual({ calls: 1, delays: [], message: 'weak' });
    expect(injected).not.toHaveBeenCalled();
  });

  // The default policy retries a CryptoError only for a transient `cause.code`.
  // Inherited values must not turn every failure into a transient one.
  it.each<[string, Record<string, unknown>, ErrorOptions | undefined]>([
    ['cause', { cause: { code: 'EBUSY' } }, undefined],
    ['code', { code: 'EBUSY' }, { cause: new Error('bad tag') }],
  ])(
    'does not take a polluted %s for a transient failure',
    async (_key, poison, options) => {
      const failed = Object.assign(
        new CryptoError(
          'wrong password',
          nodeEntry.CryptoErrorType.DECRYPTION_FAILED,
          'DECRYPTION_FAILED'
        ),
        options
      );
      const config = { maxRetries: 2, baseDelay: 5 };
      expect(
        await whilePolluted(poison, () => observe(config, failed))
      ).toEqual({ calls: 1, delays: [], message: 'wrong password' });
    }
  );

  // A decrypt method gives a failed key derivation another type. Doing so must
  // not make an inherited cause the error's own.
  it('does not copy a polluted cause into a re-typed key-derivation error', async () => {
    const manager = new nodeEntry.CryptoManager(CHEAP);
    const sealed = await manager.encryptBytes(new Uint8Array(1), PASSWORD);
    jest
      .spyOn(
        manager as unknown as { deriveKeyBytes: () => Promise<Uint8Array> },
        'deriveKeyBytes'
      )
      .mockRejectedValue(
        new CryptoError(
          'Key derivation failed',
          nodeEntry.CryptoErrorType.ENCRYPTION_FAILED,
          'KEY_DERIVATION_FAILED'
        )
      );
    const error = await whilePolluted({ cause: { code: 'EBUSY' } }, () =>
      manager.decryptBytes(sealed, PASSWORD).catch((e: unknown) => e)
    );
    expect(error).toMatchObject({
      type: nodeEntry.CryptoErrorType.DECRYPTION_FAILED,
      code: 'KEY_DERIVATION_FAILED',
    });
    expect(
      Object.getOwnPropertyDescriptor(error as object, 'cause')?.value
    ).toBeUndefined();
  });

  it('reads every setting once, so changing the config during the retries has no effect', async () => {
    const config: RetryConfig = {
      maxRetries: 2,
      baseDelay: 5,
      shouldRetry: (): boolean => {
        config.maxRetries = 0;
        config.baseDelay = 9000;
        config.shouldRetry = (): boolean => false;
        return true;
      },
    };
    expect(await observe(config)).toEqual({
      calls: 3,
      delays: [5, 10],
      message: 'down',
    });
  });

  it('honours settings exposed as prototype getters of a class instance', async () => {
    class Policy {
      #retries = 2;
      get maxRetries(): number {
        return this.#retries;
      }
      get baseDelay(): number {
        return 5;
      }
    }
    const polluted = await whilePolluted(RETRY_POISON, () =>
      observe(new Policy())
    );
    expect(polluted).toEqual({ calls: 3, delays: [5, 10], message: 'down' });
  });
});

// ---------------------------------------------------------------------------
// ValidatePathOptions
// ---------------------------------------------------------------------------

describe('ValidatePathOptions inherited from Object.prototype', () => {
  const PATH_POISON: { [K in keyof typeof PATH_KEYS]: string } = {
    allowedRoot: '/attacker/root',
  };

  it.each(keysOf(PATH_KEYS))(
    'ignores a polluted %s, and still honours it as a real option',
    async key => {
      const observe = (options: ValidatePathOptions): ValidationResult =>
        validatePath('/srv/data/report.txt', options);
      const polluted = await whilePolluted({ [key]: PATH_POISON[key] }, () =>
        observe({})
      );
      expect(polluted).toEqual({ isValid: true });
      expect(observe({ [key]: PATH_POISON[key] })).toEqual({
        isValid: false,
        error: 'Path is outside the allowed root',
      });
    }
  );
});

// ---------------------------------------------------------------------------
// Option objects this library hands to the Argon2id providers
// ---------------------------------------------------------------------------

describe('Argon2id inputs inherited from Object.prototype', () => {
  // RFC 9106 has two optional inputs this library never uses. Every provider
  // reads `secret` from the object it is given, and the native addon and the
  // built-in read `associatedData` as well, so an inherited value
  // would silently derive a DIFFERENT key: data sealed during the pollution
  // could not be opened after it.
  const POISON = { secret: 'pepper-pepper', associatedData: 'context-context' };
  const COSTS = { memoryCost: 64, timeCost: 1, parallelism: 1, hashLength: 32 };
  const salt = new Uint8Array(32).fill(7);

  const deriveBoth = async (
    engine: CryptoEngine
  ): Promise<{ clean: string; polluted: Record<string, string> }> => {
    const derive = async (): Promise<string> =>
      Buffer.from(await engine.deriveArgon2id(PASSWORD, salt, COSTS)).toString(
        'hex'
      );
    const clean = await derive();
    const polluted: Record<string, string> = {};
    for (const [key, value] of Object.entries(POISON)) {
      polluted[key] = await whilePolluted({ [key]: value }, () =>
        derive().catch((error: Error) => `threw: ${error.message}`)
      );
    }
    return { clean, polluted };
  };

  const unavailable = (): never => {
    throw new Error('hidden for this test');
  };

  /** Loads a fresh Node engine with the listed providers made unavailable. */
  const loadNodeEngine = async (hidden: {
    native: boolean;
    builtin: boolean;
  }): Promise<{ provider: string; engine: CryptoEngine }> => {
    jest.resetModules();
    if (hidden.native) {
      jest.unstable_mockModule('argon2', unavailable);
    }
    const descriptor = Object.getOwnPropertyDescriptor(nodeCrypto, 'argon2');
    try {
      if (hidden.builtin && descriptor) {
        Reflect.deleteProperty(nodeCrypto, 'argon2');
      }
      const engine = await import('../engine.node');
      return {
        provider: await engine.getArgon2Provider(),
        engine: engine.nodeEngine,
      };
    } finally {
      if (hidden.builtin && descriptor) {
        Object.defineProperty(nodeCrypto, 'argon2', descriptor);
      }
      if (hidden.native) {
        jest.unstable_unmockModule('argon2');
      }
      jest.resetModules();
    }
  };

  it.each([
    ['preferred', { native: false, builtin: false }],
    ['second', { native: true, builtin: false }],
    ['last', { native: true, builtin: true }],
  ] as const)(
    'derives the same key through the %s Node provider',
    async (position, hidden) => {
      const { provider, engine } = await loadNodeEngine(hidden);
      const { clean, polluted } = await deriveBoth(engine);
      expect(polluted).toEqual({ secret: clean, associatedData: clean });
      if (position === 'last') {
        expect(provider).toBe('wasm');
      }
      if (position === 'second') {
        // Node < 24.7 has no built-in, so the chain moves on to the last one.
        expect(provider).toBe('argon2' in nodeCrypto ? 'node' : 'wasm');
      }
    }
  );

  it('derives the same key through the Web engine', async () => {
    const { webEngine } = await import('../engine.web');
    const { clean, polluted } = await deriveBoth(webEngine);
    expect(polluted).toEqual({ secret: clean, associatedData: clean });
  });
});

// ---------------------------------------------------------------------------
// Option objects the file methods hand to Node
// ---------------------------------------------------------------------------

describe('Node stream options inherited from Object.prototype', () => {
  // Node copies a stream's options into an object of its own and reads every
  // setting from there, inherited ones included. An inherited `encoding` used to
  // make `encryptFile` seal the wrong bytes and report success; an inherited
  // `fd` made `decryptFile` write the plaintext into whatever file that
  // descriptor belonged to.
  //
  // A cipher or decipher is a stream too (a Transform), and the async file
  // methods pipe through one. Its options object (`GCM_OPTIONS` in
  // `engine.node.ts`) has a null prototype, so it passes on none of these. One
  // that inherits would: measured with a plain `{ authTagLength: 16 }`, an
  // inherited `flush` made `decryptFile` accept a tampered file and an inherited
  // `transform` made `encryptFile` write the plaintext, and spreading
  // `NO_INHERITED_STREAM_OPTIONS` into it still left `transform` open. The file
  // streams are different: Node copies their options into a plain object of its
  // own, so they keep the spread.
  //
  // This runs in a real Node process, not in Jest: Jest gives a test its own
  // `Object.prototype`, so the objects Node creates internally would not see the
  // pollution and the test would pass against broken code.
  type StreamOptions<T extends (...args: never[]) => unknown> = Exclude<
    Parameters<T>[1],
    string | undefined
  >;
  type StreamKey =
    | keyof StreamOptions<typeof nodeFs.createReadStream>
    | keyof StreamOptions<typeof nodeFs.createWriteStream>;

  const STREAM_POISON: Record<StreamKey, unknown> = {
    autoClose: false,
    emitClose: false,
    encoding: 'hex',
    end: 10,
    fd: 'DECOY', // replaced by the descriptor of a second open file
    flags: 'r',
    flush: 'FUNCTION', // a write stream rejects any non-boolean; a Transform calls it
    fs: {},
    highWaterMark: 'large',
    mode: 0o640, // neither the default nor the 0600 of a private file
    signal: 'not a signal',
    start: 5,
  };
  // Read by Node although its type declarations do not list them.
  const UNDECLARED_POISON: Record<string, unknown> = {
    autoDestroy: false,
    captureRejections: 'yes',
    construct: 'FUNCTION', // replaced by a function that throws
    defaultEncoding: 'no such encoding',
    destroy: 'FUNCTION',
    final: 'FUNCTION',
    objectMode: true,
    read: 'FUNCTION',
    windowsHandle: 'handle',
    write: 'FUNCTION',
    writev: 'FUNCTION',
  };
  // Read from the options of a Transform such as a cipher, and declared there.
  // `NO_INHERITED_STREAM_OPTIONS` lists none of them.
  const TRANSFORM_POISON: Record<string, unknown> = {
    readableHighWaterMark: 'large',
    transform: 'FUNCTION',
    writableHighWaterMark: 'large',
  };
  // Node reads these two again from objects it creates itself, which no caller
  // can prevent. Failing cleanly is the most the async methods can do.
  const ALSO_READ_INSIDE_NODE = ['end', 'signal'];

  const PROBE = `
    import fs from 'node:fs';
    import path from 'node:path';
    const [dist, dir, poisonJson, optionsJson] = process.argv.slice(2);
    const { CryptoManager } = await import(dist);
    const PASSWORD = 'correct horse battery staple';
    const manager = new CryptoManager({
      memoryCost: 64, timeCost: 1, parallelism: 1, pbkdf2Iterations: 1000,
      ...JSON.parse(optionsJson),
    });
    // Not valid UTF-8, so any trip through a string changes it.
    const plain = Buffer.from(Array.from({ length: 1000 }, (_, i) => (i * 7) & 255));
    const input = path.join(dir, 'plain');
    fs.writeFileSync(input, plain);
    const sealed = { File: path.join(dir, 'a'), FileSync: path.join(dir, 's') };
    await manager.encryptFile(input, sealed.File, PASSWORD);
    manager.encryptFileSync(input, sealed.FileSync, PASSWORD);

    // The async methods read through a FileHandle and write through a path, so
    // a FileHandle that is flushed is the input. Windows refuses that (EPERM);
    // Linux and macOS allow it, so there only this count can show it.
    const handle = await fs.promises.open(input);
    const FileHandle = Object.getPrototypeOf(handle);
    await handle.close();
    const sync = FileHandle.sync;
    let inputFlushes = 0;
    FileHandle.sync = function () {
      inputFlushes += 1;
      return sync.call(this);
    };

    let count = 0;
    async function run(operation, kind, key, value) {
      count += 1;
      inputFlushes = 0;
      const folder = path.join(dir, 'new-' + count);
      const output = path.join(folder, 'out');
      const decoy = path.join(dir, 'decoy-' + count);
      const descriptor = fs.openSync(decoy, 'w');
      const source = operation === 'encrypt' ? input : sealed[kind];
      let error = null;
      if (key) {
        Object.prototype[key] =
          value === 'DECOY' ? descriptor
          : value === 'FUNCTION' ? () => { throw new Error('inherited ' + key); }
          : value;
      }
      try {
        await manager[operation + kind](source, output, PASSWORD);
      } catch (caught) {
        error = caught.code + ': ' + caught.message;
      } finally {
        if (key) delete Object.prototype[key];
      }
      let result = error === null ? fs.readFileSync(output) : null;
      if (result && operation === 'encrypt') {
        const back = output + '.back';
        try {
          await manager['decrypt' + kind](output, back, PASSWORD);
          result = fs.readFileSync(back);
        } catch (caught) {
          error = 'output is unreadable: ' + caught.code;
        }
      }
      const report = {
        error,
        inputFlushes,
        intact: result !== null && result.equals(plain),
        bytesInOtherFile: fs.statSync(decoy).size,
        fileMode: fs.existsSync(output) ? fs.statSync(output).mode & 0o777 : null,
        folderMode: fs.existsSync(folder) ? fs.statSync(folder).mode & 0o777 : null,
        folder: fs.existsSync(folder) ? fs.readdirSync(folder).sort() : null,
      };
      try { fs.closeSync(descriptor); } catch { report.otherFileClosed = true; }
      return report;
    }

    const report = {};
    for (const operation of ['encrypt', 'decrypt']) {
      for (const kind of ['File', 'FileSync']) {
        const method = operation + kind;
        report[method] = { clean: await run(operation, kind), polluted: {} };
        for (const [key, value] of Object.entries(JSON.parse(poisonJson))) {
          report[method].polluted[key] = await run(operation, kind, key, value);
        }
      }
    }
    console.log(JSON.stringify(report));
  `;

  const directory = mkdtempSync(join(tmpdir(), 'crypto-option-pollution-'));
  afterAll(() => {
    rmSync(directory, { recursive: true, force: true });
  });

  // In format v3 `decryptFile` pipes through a Transform of its own.
  const FORMATS = [
    ['v1', {}, 'FILE_DECRYPTION_FAILED'],
    ['v3', { keyCommitment: true }, 'DECRYPTION_FAILED'],
  ] as const;

  it.each(FORMATS)(
    'leave every file method writing the same bytes in format %s, to the same file, with the same permissions',
    (...[format, options]) => {
      const work = mkdtempSync(join(directory, `${format}-`));
      const poison = {
        ...STREAM_POISON,
        ...UNDECLARED_POISON,
        ...TRANSFORM_POISON,
      };
      const probe = join(work, 'probe.mjs');
      writeFileSync(probe, PROBE);
      const { status, stdout, stderr } = spawnSync(
        process.execPath,
        [
          probe,
          pathToFileURL(join(process.cwd(), 'dist', 'crypto-manager.js')).href,
          work,
          JSON.stringify(poison),
          JSON.stringify(options),
        ],
        { encoding: 'utf8', timeout: 30_000 }
      );
      expect({ status, stderr }).toEqual({ status: 0, stderr: '' });

      const report = JSON.parse(stdout) as Record<
        string,
        {
          clean: Record<string, unknown>;
          polluted: Record<string, Record<string, unknown>>;
        }
      >;
      expect(Object.keys(report)).toHaveLength(4);
      for (const [method, { clean, polluted }] of Object.entries(report)) {
        expect(clean).toMatchObject({
          error: null,
          inputFlushes: 0,
          intact: true,
          bytesInOtherFile: 0,
        });
        const refused = {
          ...clean,
          error: expect.stringMatching(/^FILE_(EN|DE)CRYPTION_FAILED: /),
          intact: false,
          fileMode: null,
          folder: [],
        };
        const expected = Object.fromEntries(
          Object.keys(poison).map(key => [
            key,
            ALSO_READ_INSIDE_NODE.includes(key) &&
            polluted[key]?.['error'] !== null
              ? refused
              : clean,
          ])
        );
        expect({ method, polluted }).toEqual({ method, polluted: expected });
      }
    },
    60_000
  );

  // Were a cipher ever handed an options object that inherits, the throwing
  // callbacks above would make it fail loudly. These are the ones an attacker
  // would plant instead, because they fail silently: a `flush` that never checks
  // the authentication tag, and a `transform` that passes the data through
  // unencrypted.
  const CALLBACK_PROBE = `
    import fs from 'node:fs';
    import path from 'node:path';
    const [dist, dir, optionsJson] = process.argv.slice(2);
    const { CryptoManager } = await import(dist);
    const PASSWORD = 'correct horse battery staple';
    const manager = new CryptoManager({
      memoryCost: 64, timeCost: 1, parallelism: 1, ...JSON.parse(optionsJson),
    });
    const plain = Buffer.from(Array.from({ length: 1000 }, (_, i) => (i * 7) & 255));
    const input = path.join(dir, 'plain');
    fs.writeFileSync(input, plain);
    const sealed = path.join(dir, 'sealed');
    await manager.encryptFile(input, sealed, PASSWORD);
    // One flipped byte in the encrypted body, which starts at byte 66, in v3 at 98.
    const tampered = path.join(dir, 'tampered');
    const bytes = fs.readFileSync(sealed);
    bytes[200] ^= 1;
    fs.writeFileSync(tampered, bytes);

    const CALLBACKS = {
      none: undefined,
      flush: callback => callback(),
      transform: (chunk, encoding, callback) => callback(null, chunk),
    };
    const report = {};
    for (const [key, value] of Object.entries(CALLBACKS)) {
      const folder = path.join(dir, key);
      fs.mkdirSync(folder);
      const run = async (method, source, output) => {
        try {
          await manager[method](source, path.join(folder, output), PASSWORD);
          return 'ok';
        } catch (caught) {
          return caught.code;
        }
      };
      const read = name => {
        const file = path.join(folder, name);
        return fs.existsSync(file) ? fs.readFileSync(file) : null;
      };
      const result = {};
      if (value) Object.prototype[key] = value;
      try {
        result.encrypted = await run('encryptFile', input, 'encrypted');
        result.decrypted = await run('decryptFile', sealed, 'decrypted');
        result.tampered = await run('decryptFile', tampered, 'forged');
      } finally {
        if (value) delete Object.prototype[key];
      }
      // Everything below is judged after the pollution has been removed.
      result.sealedHoldsPlaintext =
        read('encrypted')?.includes(plain.subarray(0, 64)) ?? null;
      result.roundTrip = await run('decryptFile', path.join(folder, 'encrypted'), 'back');
      result.backIntact = read('back')?.equals(plain) ?? false;
      result.decryptedIntact = read('decrypted')?.equals(plain) ?? false;
      result.folder = fs.readdirSync(folder).sort();
      report[key] = result;
    }
    console.log(JSON.stringify(report));
  `;

  it.each(FORMATS)(
    'leave decryptFile refusing a tampered %s file and encryptFile writing no plaintext when a no-op flush or a pass-through transform is inherited',
    (_format, options, tamperedCode) => {
      const work = mkdtempSync(join(directory, 'callbacks-'));
      const probe = join(work, 'probe.mjs');
      writeFileSync(probe, CALLBACK_PROBE);
      const { status, stdout, stderr } = spawnSync(
        process.execPath,
        [
          probe,
          pathToFileURL(join(process.cwd(), 'dist', 'crypto-manager.js')).href,
          work,
          JSON.stringify(options),
        ],
        { encoding: 'utf8', timeout: 30_000 }
      );
      expect({ status, stderr }).toEqual({ status: 0, stderr: '' });

      const unaffected = {
        encrypted: 'ok',
        decrypted: 'ok',
        tampered: tamperedCode,
        sealedHoldsPlaintext: false,
        roundTrip: 'ok',
        backIntact: true,
        decryptedIntact: true,
        // No forged output and no temp file left behind.
        folder: ['back', 'decrypted', 'encrypted'],
      };
      expect(JSON.parse(stdout)).toEqual({
        none: unaffected,
        flush: unaffected,
        transform: unaffected,
      });
    },
    60_000
  );

  // Before the rename the methods look at the file they replace, to keep its
  // permissions. `lstat` takes these two settings from an options object.
  const LOOKUP_PROBE = `
    import fs from 'node:fs';
    import path from 'node:path';
    const [dist, dir] = process.argv.slice(2);
    const { CryptoManager } = await import(dist);
    const PASSWORD = 'correct horse battery staple';
    const manager = new CryptoManager({
      memoryCost: 64, timeCost: 1, parallelism: 1, pbkdf2Iterations: 1000,
    });
    const input = path.join(dir, 'plain');
    fs.writeFileSync(input, 'some plaintext');
    const sealed = { File: path.join(dir, 'a'), FileSync: path.join(dir, 's') };
    await manager.encryptFile(input, sealed.File, PASSWORD);
    manager.encryptFileSync(input, sealed.FileSync, PASSWORD);

    const report = {};
    for (const key of ['none', 'bigint', 'throwIfNoEntry']) {
      report[key] = {};
      for (const operation of ['encrypt', 'decrypt']) {
        for (const kind of ['File', 'FileSync']) {
          for (const place of ['new', 'taken']) {
            const name = operation + kind + '-' + place;
            const output = path.join(dir, key + '-' + name);
            if (place === 'taken') {
              fs.writeFileSync(output, 'written earlier');
              fs.chmodSync(output, 0o640);
            }
            const source = operation === 'encrypt' ? input : sealed[kind];
            let result = 'ok';
            if (key !== 'none') Object.prototype[key] = true;
            try {
              await manager[operation + kind](source, output, PASSWORD);
            } catch (caught) {
              result = caught.code + ': ' + caught.message;
            } finally {
              delete Object.prototype[key];
            }
            report[key][name] = [result, fs.statSync(output, { throwIfNoEntry: false })?.mode & 0o777];
          }
        }
      }
    }
    console.log(JSON.stringify(report));
  `;

  it('leave every file method able to look up the file it replaces', () => {
    const work = mkdtempSync(join(directory, 'lookup-'));
    const probe = join(work, 'probe.mjs');
    writeFileSync(probe, LOOKUP_PROBE);
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [
        probe,
        pathToFileURL(join(process.cwd(), 'dist', 'crypto-manager.js')).href,
        work,
      ],
      { encoding: 'utf8', timeout: 30_000 }
    );
    expect({ status, stderr }).toEqual({ status: 0, stderr: '' });

    const { none, ...polluted } = JSON.parse(stdout) as Record<
      string,
      Record<string, [result: string, mode: number]>
    >;
    expect(Object.values(none ?? {}).map(([result]) => result)).toEqual(
      Array(8).fill('ok')
    );
    expect(polluted).toEqual({ bigint: none, throwIfNoEntry: none });
  }, 60_000);

  // An inherited `readable: false` makes Node's own `pipeline()` report success
  // before the cipher's output has been written (measured on Node 24.22.3;
  // other versions reject or never settle). The early success is replayed here
  // so that every Node version checks it.
  it.each([
    ['encryptFile', 'v1', CHEAP],
    ['decryptFile', 'v1', CHEAP],
    ['decryptFile', 'v3', { ...CHEAP, keyCommitment: true }],
  ] as const)(
    '%s in format %s refuses a pipeline that reports success before the data was written',
    async (method, format, options) => {
      const prefix = `${method}-${format}-`;
      const plain = join(directory, `${prefix}plain`);
      const sealed = join(directory, `${prefix}sealed`);
      const output = join(directory, `${prefix}output`);
      writeFileSync(plain, 'some plaintext');
      await new CryptoManager(options).encryptFile(plain, sealed, PASSWORD);

      jest.resetModules();
      jest.unstable_mockModule('node:stream/promises', () => ({
        pipeline: async (
          input: AsyncIterable<Buffer>,
          ...stages: Duplex[]
        ): Promise<void> => {
          // The last three arguments are the cipher, the output and the
          // options; `encryptFile` has its size guard in front of them.
          const cipher = stages.at(-3) as Duplex;
          for await (const chunk of input) cipher.write(chunk);
          await new Promise<void>(resolve => {
            cipher.end(resolve);
          });
          // Finalised, but its output was never read.
        },
      }));
      try {
        const fresh = await import('../crypto-manager');
        const input = method === 'encryptFile' ? plain : sealed;
        await expect(
          new fresh.CryptoManager(CHEAP)[method](input, output, PASSWORD)
        ).rejects.toMatchObject({
          code:
            method === 'encryptFile'
              ? 'FILE_ENCRYPTION_FAILED'
              : 'FILE_DECRYPTION_FAILED',
          message: expect.stringContaining(
            'before all of its data was written'
          ),
        });
      } finally {
        jest.unstable_unmockModule('node:stream/promises');
        jest.resetModules();
      }
      expect(
        readdirSync(directory).filter(name => name.startsWith(prefix))
      ).toEqual([`${prefix}plain`, `${prefix}sealed`]);
    }
  );
});

describe('the HMAC key the Web engine imports', () => {
  // `length` is an optional setting of this import, in bits. Inherited, 249 drops
  // the last 7 bits of a 32-byte key: every MAC comes out different, and data
  // sealed during the pollution could not be opened after it. 8 and 512 make the
  // import fail. Web Crypto belongs to Node here, so this needs a real process.
  it('ignores a `length` inherited from Object.prototype', () => {
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '--eval',
        `const { webEngine } = await import(process.argv[1]);
         const key = new Uint8Array(32).fill(0xff);
         const data = new Uint8Array(3);
         const run = async () => {
           const mac = await webEngine.hmacSha256(key, data);
           return [
             Buffer.from(mac).toString('hex'),
             await webEngine.hmacSha256Verify(key, data, mac),
           ].join();
         };
         const clean = await run();
         const same = [];
         for (const length of [249, 8, 512]) {
           Object.prototype.length = length;
           let polluted;
           try { polluted = await run(); } catch (e) { polluted = e.name; }
           delete Object.prototype.length;
           same.push(polluted === clean);
         }
         console.log(same.join() + ' ' + clean.endsWith(',true'));`,
        pathToFileURL(join(process.cwd(), 'dist', 'engine.web.js')).href,
      ],
      { encoding: 'utf8', timeout: 30_000 }
    );
    expect({ status, stdout: stdout.trim(), stderr }).toEqual({
      status: 0,
      stdout: 'true,true,true true',
      stderr: '',
    });
  });
});

describe('the text decoder built when the library loads', () => {
  it('ignores a `fatal` setting inherited from Object.prototype', () => {
    // The decoder is created once, at import, so the pollution has to come
    // first: that takes a fresh process.
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '--eval',
        `Object.prototype.fatal = true;
         const { utf8Decode } = await import(process.argv[1]);
         delete Object.prototype.fatal;
         console.log(JSON.stringify(utf8Decode(Uint8Array.of(0x61, 0xff))));`,
        pathToFileURL(join(process.cwd(), 'dist', 'index.js')).href,
      ],
      { encoding: 'utf8', timeout: 30_000 }
    );
    expect({ status, stdout: stdout.trim(), stderr }).toEqual({
      status: 0,
      stdout: '"a\ufffd"',
      stderr: '',
    });
  });
});

// ---------------------------------------------------------------------------
// MAGIC_BYTES
// ---------------------------------------------------------------------------

describe('The exported MAGIC_BYTES', () => {
  it.each([
    ['Node', nodeEntry.MAGIC_BYTES as Uint8Array],
    ['browser', browserEntry.MAGIC_BYTES],
  ])(
    'is a copy on the %s entry: writing to it changes no classification and no output',
    async (_name, magic) => {
      const data = new Uint8Array([1, 2, 3]);
      const manager = new CryptoManager(CHEAP);
      const v1 = await manager.encryptBytes(data, PASSWORD);
      const v2 = await manager.encryptContainer(data, PASSWORD);

      const observe = async (): Promise<Record<string, unknown>> => ({
        nodeHasMagic: nodeEntry.hasMagic(Buffer.from(v1)),
        browserHasMagic: browserEntry.hasMagic(v1),
        inspected: manager.inspectHeader(v1),
        parsed: outcome(() => browserEntry.parseHeader(v1)),
        packed: Array.from(
          browserEntry.packHeader(browserEntry.KDF_ID_ARGON2ID, {
            kind: 'argon2id',
            memoryCost: 64,
            timeCost: 1,
            parallelism: 1,
          })
        ),
        opened: await outcomeAsync(async () =>
          Array.from(await manager.decryptBytes(v1, PASSWORD))
        ),
        openedContainer: await outcomeAsync(async () =>
          Array.from((await manager.decryptContainer(v2, PASSWORD)).data)
        ),
        v1Header: Array.from(
          (await manager.encryptBytes(data, PASSWORD)).slice(0, HEADER_LENGTH)
        ),
        v2Header: Array.from(
          (await manager.encryptContainer(data, PASSWORD)).slice(
            0,
            HEADER_LENGTH
          )
        ),
      });

      const clean = await observe();
      const original = Uint8Array.from(magic);
      let mutated: Record<string, unknown>;
      try {
        magic.fill(0);
        mutated = await observe();
      } finally {
        magic.set(original);
      }

      expect(clean['nodeHasMagic']).toBe(true);
      expect(clean['inspected']).not.toBeNull();
      expect(clean['opened']).toEqual([1, 2, 3]);
      expect((clean['v2Header'] as number[]).slice(0, 5)).toEqual([
        0x48, 0x50, 0x43, 0x52, 2,
      ]);
      expect(mutated).toEqual(clean);
    }
  );
});
