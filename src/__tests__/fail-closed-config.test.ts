/**
 * Security configuration fails closed.
 *
 * A caller who asks for a protection and makes a mistake in the asking must hear
 * about it. Each part of this suite covers one place where the mistake used to be
 * accepted in silence, with the protection off:
 *
 *  - `validatePath` with a root that is `undefined`, as an environment variable
 *    is that was never set, or with options that are not an options object;
 *  - an option name of the constructor with a typing mistake in it, and any name
 *    in `decryptKdfLimits` that is not the name of a limit;
 *  - `assertKdfWithinDecryptLimits` with a table that lacks a limit, or that holds
 *    something no number can be compared with.
 *
 * The other half matters as much: whatever is not such a mistake is accepted as
 * before. Those rows pass with and without the checks. They are here to fail when
 * a check reaches too far.
 *
 * The near misses are generated from the option names, at the first, a middle and
 * the last position, because an error by one position in the comparison shows only
 * at the ends. A test compares the names used here with the declarations in
 * `types.ts`, so an option that is added later is covered or reported.
 *
 * The last part belongs to `legacyHeaderAad`. That option keeps its behaviour, and
 * the tests hold the two facts its documentation states.
 */
import { afterEach, describe, expect, it } from '@jest/globals';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { CryptoManager } from '../crypto-manager';
import { CryptoManager as BrowserCryptoManager } from '../crypto-manager.browser';
import {
  assertKdfWithinDecryptLimits,
  DEFAULT_DECRYPT_KDF_LIMITS,
  resolveDecryptKdfLimits,
} from '../format-core';
import type { KdfHeaderParams } from '../format-core';
import { CryptoError, CryptoErrorType } from '../types';
import type {
  CryptoManagerOptions,
  DecryptKdfLimits,
  ResolvedDecryptKdfLimits,
} from '../types';
import { validatePath } from '../utils';
import type { ValidatePathOptions } from '../utils';

const PASSWORD = 'correct horse battery staple';
/** Stands for a value that must never reach an error message. */
const SECRET = 'do-not-print-this-value';

/** Test-only costs. Never use values this low outside a test. */
const CHEAP = {
  memoryCost: 64,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 1000,
  legacyPbkdf2Iterations: 1000,
} as const;

/** Every constructor option with a value the constructor accepts. */
const OPTIONS: Required<CryptoManagerOptions> = {
  ...CHEAP,
  aad: 'context',
  defaultPassphrase: PASSWORD,
  legacyMode: 'strict',
  skipPasswordValidation: true,
  legacyHeaderAad: true,
  strictEncoding: true,
  keyCommitment: true,
  requireKeyCommitment: true,
  decryptKdfLimits: { maxTimeCost: 5 },
};
const OPTION_NAMES = Object.keys(OPTIONS) as (keyof CryptoManagerOptions)[];

/** A complete table of limits, as `getDecryptKdfLimits()` returns one. */
const LIMITS: ResolvedDecryptKdfLimits = {
  maxMemoryCost: 2 ** 16,
  maxTimeCost: 10,
  maxParallelism: 4,
  maxWork: 2 ** 18,
  maxPbkdf2Iterations: 500_000,
  minWork: 0,
  minPbkdf2Iterations: 0,
};
const LIMIT_NAMES = Object.keys(LIMITS) as (keyof ResolvedDecryptKdfLimits)[];

const BUILDS = [
  {
    build: 'Node',
    make: (options?: CryptoManagerOptions): CryptoManager =>
      new CryptoManager(options),
  },
  {
    build: 'browser',
    make: (options?: CryptoManagerOptions): BrowserCryptoManager =>
      new BrowserCryptoManager(options),
  },
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** The names an interface in `types.ts` declares, read from the source. */
function declaredNames(interfaceName: string): string[] {
  const source = readFileSync(
    path.join(process.cwd(), 'src', 'types.ts'),
    'utf8'
  );
  const start = source.indexOf(`export interface ${interfaceName} {`);
  const body = source.slice(start, source.indexOf('\n}', start));
  return [...body.matchAll(/^ {2}(\w+)\??: /gm)].map(match => match[1] ?? '');
}

/** The `CryptoError` that `call` throws. Anything else fails the test. */
function refusal(call: () => unknown): CryptoError {
  let thrown: unknown;
  try {
    call();
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(CryptoError);
  return thrown as CryptoError;
}

/**
 * Run `body` while `Object.prototype` carries the properties of `values`, getters
 * and setters included, then remove them.
 */
function whilePolluted<T>(values: object, body: () => T): T {
  const root = Object.prototype as unknown as Record<string, unknown>;
  try {
    Object.defineProperties(root, Object.getOwnPropertyDescriptors(values));
    return body();
  } finally {
    for (const key of Object.keys(values)) {
      delete root[key];
    }
  }
}

/** A copy of `source` without `key`. */
function without(source: object, key: string): object {
  const copy = { ...source } as Record<string, unknown>;
  delete copy[key];
  return copy;
}

/** `call` as a value: what it returned, or the code of its `CryptoError`. */
function outcome(call: () => unknown): unknown {
  try {
    return call();
  } catch (error) {
    if (error instanceof CryptoError) {
      return error.code;
    }
    throw error;
  }
}

/** Everything a manager says about its configuration. */
function describeManager(
  manager: CryptoManager | BrowserCryptoManager
): object {
  return {
    parameters: manager.getParameters(),
    limits: manager.getDecryptKdfLimits(),
    legacyMode: manager.getLegacyMode(),
    hasDefaultPassphrase: manager.hasDefaultPassphrase(),
  };
}

afterEach(() => {
  // A leaked pollution would silently change every later test.
  expect(Object.keys(Object.prototype)).toEqual([]);
});

describe('The names in this suite', () => {
  it('are all options and all limits that types.ts declares', () => {
    expect([...OPTION_NAMES].sort()).toEqual(
      declaredNames('CryptoManagerOptions').sort()
    );
    expect([...LIMIT_NAMES].sort()).toEqual(
      declaredNames('DecryptKdfLimits').sort()
    );
    expect(declaredNames('ResolvedDecryptKdfLimits').sort()).toEqual(
      declaredNames('DecryptKdfLimits').sort()
    );
  });
});

// ---------------------------------------------------------------------------
// validatePath
// ---------------------------------------------------------------------------

describe('validatePath with a containment root it cannot use', () => {
  const ROOT = path.resolve('uploads');
  const INSIDE = path.join(ROOT, 'report.txt');
  const OUTSIDE = '/etc/passwd';
  const BAD_ROOT = {
    isValid: false,
    error: 'allowedRoot must be a non-empty string',
  };
  const BAD_OPTIONS = {
    isValid: false,
    error: 'options must be an object such as { allowedRoot }',
  };
  const check = (options: unknown, file = OUTSIDE): unknown =>
    validatePath(file, options as ValidatePathOptions);

  it.each([
    ['undefined, as from an environment variable that is not set', undefined],
    ['null', null],
    ['a number', 42],
    ['NaN', Number.NaN],
    ['false', false],
    ['an empty string', ''],
    ['an array', [ROOT]],
    ['an object', {}],
    ['a symbol', Symbol('root')],
  ])('refuses every path when allowedRoot is %s', (_label, allowedRoot) => {
    expect(check({ allowedRoot })).toEqual(BAD_ROOT);
    expect(check({ allowedRoot }, INSIDE)).toEqual(BAD_ROOT);
  });

  it('refuses a root that a config class reads from an unset variable', () => {
    class Config {
      get allowedRoot(): string | undefined {
        return undefined;
      }
    }
    class ServiceConfig extends Config {}
    expect(check(new ServiceConfig())).toEqual(BAD_ROOT);
  });

  it.each([
    ['the root itself, as a string', '/tmp'],
    ['an empty string', ''],
    ['null', null],
    ['a number', 7],
    ['zero', 0],
    ['true', true],
    ['false', false],
    ['a symbol', Symbol('root')],
    ['a function', (): string => ROOT],
    ['an array', [ROOT]],
  ])('refuses every path when the options are %s', (_label, options) => {
    expect(check(options)).toEqual(BAD_OPTIONS);
    expect(check(options, INSIDE)).toEqual(BAD_OPTIONS);
  });

  it('gives the reason for an unusable path first', () => {
    expect(check(null, '../up.txt')).toEqual({
      isValid: false,
      error: 'Path traversal is not allowed',
    });
    expect(check({ allowedRoot: undefined }, '')).toEqual({
      isValid: false,
      error: 'File path must be a non-empty string',
    });
  });

  it('asks for no containment when the caller asked for none', () => {
    expect(validatePath(OUTSIDE)).toEqual({ isValid: true });
    expect(check(undefined)).toEqual({ isValid: true });
    expect(check({})).toEqual({ isValid: true });
    expect(check(Object.create(null))).toEqual({ isValid: true });
    expect(check({ logger: 'console' })).toEqual({ isValid: true });
  });

  it.each([
    ['one letter missing', 'allowdRoot'],
    ['one letter too many', 'allowedRoots'],
    ['one wrong letter', 'allowedRoat'],
    ['other case', 'allowedroot'],
    ['the spelling of an environment variable', 'ALLOWED_ROOT'],
    ['a hyphen', 'allowed-root'],
  ])('refuses every path when allowedRoot is misspelled: %s', (_label, key) => {
    const refused = {
      isValid: false,
      error:
        `Unknown option "${key}". Did you mean "allowedRoot"? Without it no ` +
        'containment would be checked.',
    };
    expect(check({ [key]: ROOT })).toEqual(refused);
    expect(check({ [key]: ROOT }, INSIDE)).toEqual(refused);
    expect(check({ logger: 'console', [key]: undefined })).toEqual(refused);
  });

  it('does not read the value under a misspelled allowedRoot', () => {
    let reads = 0;
    const options = {
      get allowdRoot(): string {
        reads++;
        return ROOT;
      },
    };
    expect(check(options)).toMatchObject({ isValid: false });
    expect(reads).toBe(0);
  });

  it('lets a misspelled name pass beside a root that is in force', () => {
    // `{ ...process.env, allowedRoot }` is the usual reason for one.
    const options = { ALLOWED_ROOT: '/', allowdRoot: '/', allowedRoot: ROOT };
    expect(check(options, INSIDE)).toEqual({ isValid: true });
    expect(check(options)).toEqual({
      isValid: false,
      error: 'Path is outside the allowed root',
    });
  });

  it('does not take a name that only Object.prototype carries for a mistake', () => {
    expect(
      whilePolluted({ allowdRoot: ROOT }, () => [
        check({}),
        check({ logger: 'console' }),
      ])
    ).toEqual([{ isValid: true }, { isValid: true }]);
  });

  it('keeps a usable root working in both directions, wherever it is found', () => {
    class Config {
      get allowedRoot(): string {
        return ROOT;
      }
    }
    for (const options of [
      { allowedRoot: ROOT },
      new Config(),
      Object.create({ allowedRoot: ROOT }),
      new Proxy({}, { get: (): string => ROOT }),
    ]) {
      expect(check(options, INSIDE)).toEqual({ isValid: true });
      expect(check(options)).toEqual({
        isValid: false,
        error: 'Path is outside the allowed root',
      });
    }
  });

  it('ignores a root that only Object.prototype carries, whatever it is', () => {
    const results = [ROOT, undefined, null, 42].map(allowedRoot =>
      whilePolluted({ allowedRoot }, () => [
        check({}),
        check(undefined),
        check({ allowedRoot: undefined }),
        check({ allowedRoot: ROOT }, INSIDE),
      ])
    );
    for (const result of results) {
      expect(result).toEqual([
        { isValid: true },
        { isValid: true },
        BAD_ROOT,
        { isValid: true },
      ]);
    }
  });

  it('reads the root once, so it cannot change between the check and the use', () => {
    const answers = [ROOT, undefined, '/'];
    let reads = 0;
    const options = {
      get allowedRoot(): string | undefined {
        return answers[reads++];
      },
    };
    expect(check(options)).toEqual({
      isValid: false,
      error: 'Path is outside the allowed root',
    });
    expect(reads).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Option names of the constructor
// ---------------------------------------------------------------------------

/** `name` with one character inserted, removed or replaced, at three places. */
function oneEdit(name: string): string[] {
  const middle = Math.floor(name.length / 2);
  return [
    ...[0, middle, name.length].map(
      at => `${name.slice(0, at)}q${name.slice(at)}`
    ),
    ...[0, middle, name.length - 1].flatMap(at => [
      name.slice(0, at) + name.slice(at + 1),
      `${name.slice(0, at)}q${name.slice(at + 1)}`,
    ]),
  ];
}

/** `name` with two such edits: far apart, side by side, and two letters swapped. */
function twoEdits(name: string): string[] {
  const middle = Math.floor(name.length / 2);
  const before = name.slice(0, middle);
  return [
    `q${name}q`,
    `${name}qq`,
    name.slice(1, -1),
    name.slice(2),
    `q${name.slice(1, -1)}q`,
    `q${name.slice(0, -1)}`,
    // One character for two, two for one, two for two.
    `${before}qq${name.slice(middle + 1)}`,
    `${before}q${name.slice(middle + 2)}`,
    `${before}qq${name.slice(middle + 2)}`,
    before +
      name.charAt(middle + 1) +
      name.charAt(middle) +
      name.slice(middle + 2),
  ];
}

/** `name` in other letter cases and with separators. */
function otherSpellings(name: string): string[] {
  const words = name.replace(/[A-Z]/g, letter => ` ${letter.toLowerCase()}`);
  return [
    name.toLowerCase(),
    name.toUpperCase(),
    name.charAt(0).toUpperCase() + name.slice(1),
    words.replaceAll(' ', '_'),
    words.replaceAll(' ', '-'),
    words.replaceAll(' ', '_').toUpperCase(),
    `_${name}`,
    `--${name}`,
  ];
}

/** `[key, the option it looks like]` for every generated near miss. */
const NEAR_MISSES = OPTION_NAMES.flatMap(name =>
  [...otherSpellings(name), ...(name.length >= 5 ? oneEdit(name) : [])]
    .filter(key => !(OPTION_NAMES as string[]).includes(key))
    .map(key => [key, name] as const)
);

describe.each(BUILDS)('The option names of the $build manager', ({ make }) => {
  const given = (options: object): (() => unknown) => {
    return () => make(options as CryptoManagerOptions);
  };

  it.each([
    ['requireKeycommitment', 'requireKeyCommitment'],
    ['strictencoding', 'strictEncoding'],
    ['legacy_mode', 'legacyMode'],
    ['memoryCosts', 'memoryCost'],
    ['Aad', 'aad'],
  ])('refuses %s and points to %s', (key, name) => {
    const error = refusal(given({ [key]: SECRET }));
    expect(error.code).toBe('UNKNOWN_OPTION');
    expect(error.type).toBe(CryptoErrorType.INVALID_INPUT);
    expect(error.message).toContain(`"${key}"`);
    expect(error.message).toContain(`"${name}"`);
    expect(error.message).not.toContain(SECRET);
  });

  it('refuses every option with one character wrong, or in another spelling', () => {
    // Nine edits for each of the 13 long names, and more than five spellings each.
    expect(NEAR_MISSES.length).toBeGreaterThan(13 * 9 + 14 * 5);
    const answers = NEAR_MISSES.map(([key, name]) => {
      const answer = outcome(given({ [key]: SECRET }));
      return [key, name, answer === 'UNKNOWN_OPTION' ? answer : 'accepted'];
    });
    expect(answers).toEqual(
      NEAR_MISSES.map(([key, name]) => [key, name, 'UNKNOWN_OPTION'])
    );
  });

  it('refuses a misspelled option beside correct ones, and one set to undefined', () => {
    // The first is the case that left a service open to v1 ciphertexts.
    for (const options of [
      { keyCommitment: true, requireKeycommitment: true },
      { requireKeyCommitment: true, keyCommitment: true, keycommitment: true },
      { ...CHEAP, strictEncodin: undefined },
    ]) {
      expect(refusal(given(options)).code).toBe('UNKNOWN_OPTION');
    }
  });

  it('does not read the value of a misspelled option', () => {
    let reads = 0;
    const options = {
      get defaultPassphrases(): string {
        reads += 1;
        return SECRET;
      },
    };
    expect(refusal(given(options)).code).toBe('UNKNOWN_OPTION');
    expect(reads).toBe(0);
  });

  it('ignores every other unknown name, as 1.x always has', () => {
    const unrelated = [
      // One character from `aad`, which is too short for that rule.
      ...['aud', 'add', 'pad', 'aa', 'ad', 'aads', 'aaad'],
      ...['label', 'logger', 'mode', 'cost', 'timeout', 'password', ''],
      // Names every object inherits, and one that sets a prototype.
      ...['constructor', 'toString', 'hasOwnProperty', '__proto__'],
      // Neither rule alone matches: other letter case and a missing letter.
      ...['strict_encodng', 'KEYCOMMITMENTS'],
      // Two characters more, and they repeat the end of the name.
      ...['timeCostst', 'defaultPassphrasese'],
      ...OPTION_NAMES.filter(name => name.length >= 5).flatMap(twoEdits),
    ];
    const plain = describeManager(make());
    for (const key of unrelated) {
      const options = {};
      Object.defineProperty(options, key, {
        value: SECRET,
        enumerable: true,
      });
      expect([key, describeManager(make(options))]).toEqual([key, plain]);
    }
  });

  it('accepts nothing, an empty object and one without a prototype', () => {
    const plain = describeManager(make());
    expect(describeManager(make(undefined))).toEqual(plain);
    expect(describeManager(make({}))).toEqual(plain);
    expect(
      describeManager(make(Object.create(null) as CryptoManagerOptions))
    ).toEqual(plain);
  });

  it.each(OPTION_NAMES)('accepts the documented option %s', name => {
    const needed =
      name === 'requireKeyCommitment' ? { keyCommitment: true } : {};
    expect(given({ ...needed, [name]: OPTIONS[name] })).not.toThrow();
    expect(given({ [name]: undefined })).not.toThrow();
  });

  it('accepts all documented options together, and uses them', () => {
    expect(describeManager(make(OPTIONS))).toMatchObject({
      parameters: {
        argon2Options: { memoryCost: 64, timeCost: 1, parallelism: 1 },
      },
      limits: { maxTimeCost: 5 },
      legacyMode: 'strict',
      hasDefaultPassphrase: true,
    });
  });

  it('looks only at the own names of the options object', () => {
    const plain = describeManager(make());
    const inherited = Object.create({
      memorycost: SECRET,
    }) as CryptoManagerOptions;
    expect(describeManager(make(inherited))).toEqual(plain);
    // Otherwise a polluted prototype would stop every manager from being made.
    const polluted = whilePolluted({ memorycost: SECRET }, () =>
      describeManager(make({}))
    );
    expect(polluted).toEqual(plain);
    // And a mistake stays one when the prototype carries the same name.
    const own = whilePolluted({ memorycost: 1 }, () =>
      outcome(given({ memorycost: SECRET }))
    );
    expect(own).toBe('UNKNOWN_OPTION');
  });

  it('accepts a config class whose getter reads a field with an underscore', () => {
    class Config {
      _memoryCost = 128;
      get memoryCost(): number {
        return this._memoryCost;
      }
    }
    class ServiceConfig extends Config {
      timeCost_ = 2;
      get timeCost(): number {
        return this.timeCost_;
      }
    }
    const literal = {
      __parallelism: 2,
      get parallelism(): number {
        return this.__parallelism;
      },
    };
    const optionsOf = (options: object): object =>
      make(options as CryptoManagerOptions).getParameters().argon2Options;
    expect(optionsOf(new ServiceConfig())).toMatchObject({
      memoryCost: 128,
      timeCost: 2,
    });
    expect(optionsOf(literal)).toMatchObject({ parallelism: 2 });
  });

  it('refuses such a field when no getter turns it into the option', () => {
    class Config {
      get memoryCost(): number {
        return 128;
      }
    }
    // Reading the option gives `undefined`, so the default would be used.
    class WriteOnly {
      _memoryCost = 128;
      set memoryCost(value: number) {
        this._memoryCost = value;
      }
    }
    const defaults = { strictEncoding: false, memoryCost: 64 };
    const cases = [
      // Nothing but the field, also without a prototype to search.
      { _memoryCost: 128 },
      Object.assign(Object.create(null) as object, { _memoryCost: 128 }),
      new WriteOnly(),
      // The option itself is there as well, so the field is not behind it.
      Object.assign(Object.create(defaults) as object, { _memoryCost: 128 }),
      { memoryCost: 64, _memoryCost: 128 },
      // A real mistake beside a getter or beside inherited defaults.
      Object.assign(new Config(), { memorycost: 128 }),
      Object.assign(new Config(), { memoryCosts: 128 }),
      Object.assign(new Config(), { _timeCost: 2 }),
      Object.assign(new Config(), { memory_Cost: 128 }),
      Object.assign(Object.create(defaults) as object, {
        strictencoding: true,
      }),
    ];
    for (const options of cases) {
      expect([options, outcome(given(options))]).toEqual([
        options,
        'UNKNOWN_OPTION',
      ]);
    }
    // A polluted prototype does not make a getter of the caller's: not with a
    // getter for the option, and not with `get`, which descriptors inherit.
    const planted = {
      get memoryCost(): number {
        return 64;
      },
    };
    const mistake = Object.assign(Object.create(defaults) as object, {
      _memoryCost: 128,
    });
    expect([
      whilePolluted(planted, () => outcome(given({ _memoryCost: 128 }))),
      whilePolluted({ get: () => 64 }, () => outcome(given(mistake))),
    ]).toEqual(['UNKNOWN_OPTION', 'UNKNOWN_OPTION']);
  });
});

// ---------------------------------------------------------------------------
// Limit names
// ---------------------------------------------------------------------------

describe('The names in decryptKdfLimits', () => {
  const OWN = {
    memoryCost: 64,
    timeCost: 1,
    parallelism: 1,
    pbkdf2Iterations: 1000,
    legacyPbkdf2Iterations: 1000,
  };
  const resolve = (limits: object): unknown =>
    resolveDecryptKdfLimits(
      limits as DecryptKdfLimits,
      DEFAULT_DECRYPT_KDF_LIMITS.node,
      OWN
    );

  it.each([
    'maxMemorycost',
    'max_work',
    'maxTimeCosts',
    'memoryCost',
    'logger',
    'toString',
    '',
  ])('refuses %j, which is not a limit', key => {
    const limits = { maxWork: 2 ** 18, [key]: SECRET };
    for (const call of [
      (): unknown => resolve(limits),
      ...BUILDS.map(({ make }) => (): unknown => {
        return make({ decryptKdfLimits: limits as DecryptKdfLimits });
      }),
    ]) {
      const error = refusal(call);
      expect(error.code).toBe('INVALID_DECRYPT_KDF_LIMITS');
      expect(error.type).toBe(CryptoErrorType.INVALID_INPUT);
      expect(error.message).toContain(`"${key}"`);
      expect(error.message).not.toContain(SECRET);
    }
  });

  it('refuses an unknown name whose value is undefined', () => {
    expect(outcome(() => resolve({ maxMemorycost: undefined }))).toBe(
      'INVALID_DECRYPT_KDF_LIMITS'
    );
  });

  it.each(LIMIT_NAMES)('accepts the documented limit %s', name => {
    expect(resolve({ [name]: 50 })).toMatchObject({ [name]: 50 });
    expect(resolve({ [name]: undefined })).toEqual(resolve({}));
  });

  it('accepts an empty object, both default tables and a manager’s own table', () => {
    expect(resolve({})).toEqual(DEFAULT_DECRYPT_KDF_LIMITS.node);
    for (const { make } of BUILDS) {
      for (const table of [
        DEFAULT_DECRYPT_KDF_LIMITS.node,
        DEFAULT_DECRYPT_KDF_LIMITS.browser,
        make({ ...CHEAP, decryptKdfLimits: LIMITS }).getDecryptKdfLimits(),
      ]) {
        const manager = make({ decryptKdfLimits: table });
        expect(manager.getDecryptKdfLimits()).toEqual(table);
      }
    }
  });

  it('accepts a class whose getter reads a field with an underscore, and no other field', () => {
    class Budget {
      _maxWork = 2 ** 18;
      get maxWork(): number {
        return this._maxWork;
      }
    }
    // Reading the limit gives `undefined`, so the default would be used.
    class WriteOnly {
      _maxWork = 2 ** 18;
      set maxWork(value: number) {
        this._maxWork = value;
      }
    }
    expect(resolve(new Budget())).toMatchObject({ maxWork: 2 ** 18 });
    for (const limits of [
      { _maxWork: 2 ** 18 },
      Object.assign(Object.create(null) as object, { _maxWork: 2 ** 18 }),
      new WriteOnly(),
      { maxWork: 2 ** 18, _maxWork: 2 ** 18 },
      Object.assign(new Budget(), { _minWork: 1 }),
      Object.assign(new Budget(), { maxwork: 1 }),
      Object.assign(new Budget(), { max_Work: 1 }),
      Object.assign(new Budget(), { maxWorkers: 1 }),
      Object.assign(Object.create({ maxWork: 2 ** 18 }) as object, {
        _maxWork: 1,
      }),
    ]) {
      expect([limits, outcome(() => resolve(limits))]).toEqual([
        limits,
        'INVALID_DECRYPT_KDF_LIMITS',
      ]);
    }
  });

  it('does not take a getter on a polluted Object.prototype for one of the caller', () => {
    const planted = {
      get maxWork(): number {
        return Infinity;
      },
    };
    const mistake = { maxWork: 2 ** 18, _maxWork: 1 };
    expect([
      whilePolluted(planted, () => outcome(() => resolve({ _maxWork: 1 }))),
      whilePolluted({ get: () => 1 }, () => outcome(() => resolve(mistake))),
    ]).toEqual(['INVALID_DECRYPT_KDF_LIMITS', 'INVALID_DECRYPT_KDF_LIMITS']);
  });

  it('ignores an unknown name that the object only inherits', () => {
    const polluted = whilePolluted({ maxMemorycost: 1 }, () => resolve({}));
    expect(polluted).toEqual(resolve({}));
    expect(resolve(Object.create({ maxMemorycost: 1 }) as object)).toEqual(
      resolve({})
    );
  });
});

// ---------------------------------------------------------------------------
// getCommitmentPolicy
// ---------------------------------------------------------------------------

describe.each(BUILDS)(
  'getCommitmentPolicy of the $build manager',
  ({ make }) => {
    it.each([
      [{}, false, false],
      [{ keyCommitment: false, requireKeyCommitment: false }, false, false],
      [{ keyCommitment: true }, true, false],
      [{ keyCommitment: true, requireKeyCommitment: true }, true, true],
    ])('of %j', (options, keyCommitment, requireKeyCommitment) => {
      expect(make(options).getCommitmentPolicy()).toEqual({
        keyCommitment,
        requireKeyCommitment,
      });
    });

    it('gives a copy: changing it does not change what the manager refuses', async () => {
      const strict = make({
        ...CHEAP,
        keyCommitment: true,
        requireKeyCommitment: true,
      });
      const v1 = await make(CHEAP).encryptText('text', PASSWORD);

      const policy = strict.getCommitmentPolicy();
      policy.keyCommitment = false;
      policy.requireKeyCommitment = false;

      expect(strict.getCommitmentPolicy()).toEqual({
        keyCommitment: true,
        requireKeyCommitment: true,
      });
      await expect(strict.decryptText(v1, PASSWORD)).rejects.toMatchObject({
        code: 'KEY_COMMITMENT_REQUIRED',
      });
    });
  }
);

// ---------------------------------------------------------------------------
// assertKdfWithinDecryptLimits
// ---------------------------------------------------------------------------

describe('assertKdfWithinDecryptLimits with arguments it cannot compare', () => {
  const ARGON2ID = {
    kind: 'argon2id',
    memoryCost: 64,
    timeCost: 1,
    parallelism: 1,
  };
  const PBKDF2 = { kind: 'pbkdf2-sha256', iterations: 1000 };
  const HEADERS = [ARGON2ID, PBKDF2];
  const NOT_NUMBERS = [undefined, null, Number.NaN, '10', 10n, true, [10], {}];

  const check = (params: unknown, limits: unknown, ...codes: string[]): void =>
    assertKdfWithinDecryptLimits(
      params as KdfHeaderParams,
      limits as ResolvedDecryptKdfLimits,
      ...codes
    );
  const expectMalformed = (call: () => void): CryptoError => {
    const error = refusal(call);
    expect(error.code).toBe('INVALID_DECRYPT_KDF_LIMITS');
    expect(error.type).toBe(CryptoErrorType.INVALID_INPUT);
    return error;
  };

  it.each([undefined, null, {}, [], '', 'limits', 7, true])(
    'refuses %j as the table of limits',
    limits => {
      for (const params of HEADERS) {
        expectMalformed(() => check(params, limits));
      }
    }
  );

  it.each(LIMIT_NAMES)(
    'refuses a table without %s, or with something else than a number there',
    name => {
      const partial = without(LIMITS, name);
      for (const params of HEADERS) {
        // Whichever kind of header it is: the next one may be of the other kind.
        const missing = expectMalformed(() => check(params, partial));
        expect(missing.message).toContain(name);
        for (const value of NOT_NUMBERS) {
          expectMalformed(() => check(params, { ...LIMITS, [name]: value }));
        }
      }
    }
  );

  it('refuses the header that a table without maxWork let through', () => {
    const partial = without(DEFAULT_DECRYPT_KDF_LIMITS.node, 'maxWork');
    const expensive = { ...ARGON2ID, memoryCost: 2 ** 19, timeCost: 9 };
    expectMalformed(() => check(expensive, partial));
    expect(
      refusal(() => check(expensive, { ...partial, maxWork: 1 })).code
    ).toBe('KDF_COST_EXCEEDS_DECRYPT_LIMITS');
  });

  it.each([
    ['undefined', undefined],
    ['null', null],
    ['a string', 'argon2id'],
    ['an object without kind', { memoryCost: 64, timeCost: 1, parallelism: 1 }],
    ['iterations without kind', { iterations: 1000 }],
    ['an unknown kind', { ...ARGON2ID, kind: 'scrypt' }],
    ['a kind in capitals', { ...ARGON2ID, kind: 'ARGON2ID' }],
    ['a kind every object inherits', { ...ARGON2ID, kind: 'constructor' }],
  ])('refuses header parameters that are %s', (_label, params) => {
    expectMalformed(() => check(params, LIMITS));
  });

  it('refuses header parameters without a number for each cost', () => {
    for (const params of HEADERS) {
      for (const name of Object.keys(params).filter(key => key !== 'kind')) {
        for (const value of NOT_NUMBERS) {
          const error = expectMalformed(() =>
            check({ ...params, [name]: value }, LIMITS)
          );
          expect(error.message).toContain(name);
        }
      }
    }
  });

  it('refuses costs whose product is not a number, since no work limit can stop them', () => {
    const open = { ...LIMITS, maxMemoryCost: Infinity, maxTimeCost: Infinity };
    for (const costs of [
      { memoryCost: Infinity, timeCost: 0 },
      { memoryCost: 0, timeCost: Infinity },
    ]) {
      const params = { ...ARGON2ID, ...costs };
      for (const limits of [open, { ...open, minWork: 1000 }]) {
        expectMalformed(() => check(params, limits));
      }
    }
    expect(
      refusal(() => check({ ...ARGON2ID, memoryCost: Infinity }, open)).code
    ).toBe('KDF_COST_EXCEEDS_DECRYPT_LIMITS');
  });

  it('keeps its own code when the caller supplies the other two', () => {
    expectMalformed(() => check(ARGON2ID, {}, 'OVER', 'UNDER'));
    expectMalformed(() => check({}, LIMITS, 'OVER', 'UNDER'));
  });

  it('does not take a missing field from a polluted Object.prototype', () => {
    const partial = without(LIMITS, 'maxWork');
    const cheaper = without(ARGON2ID, 'timeCost');
    const unnamed = without(ARGON2ID, 'kind');
    const answers = whilePolluted(
      { maxWork: Infinity, timeCost: 1, kind: 'argon2id' },
      () => [
        outcome(() => check(ARGON2ID, partial)),
        outcome(() => check(cheaper, LIMITS)),
        outcome(() => check(unnamed, LIMITS)),
        outcome(() => check(ARGON2ID, LIMITS)),
      ]
    );
    expect(answers).toEqual([
      ...Array<string>(3).fill('INVALID_DECRYPT_KDF_LIMITS'),
      undefined,
    ]);
  });

  it('compares with the real limit when Object.prototype intercepts writes to it', () => {
    const planted = {
      get maxWork(): number {
        return Infinity;
      },
      set maxWork(_value: number) {
        // Swallows it.
      },
    };
    const expensive = { ...ARGON2ID, memoryCost: 2 ** 16, timeCost: 10 };
    const code = whilePolluted(planted, () =>
      outcome(() => check(expensive, LIMITS))
    );
    expect(code).toBe('KDF_COST_EXCEEDS_DECRYPT_LIMITS');
  });

  it('reads each field once, so it cannot change between the check and the use', () => {
    const reads: string[] = [];
    /** Gives the listed value on the first read and `later` after that. */
    const changing = (values: object, later: unknown): object => {
      const target = {};
      for (const [key, value] of Object.entries(values)) {
        Object.defineProperty(target, key, {
          enumerable: true,
          get: (): unknown => {
            const first = !reads.includes(key);
            reads.push(key);
            return first ? value : later;
          },
        });
      }
      return target;
    };
    const over = { ...ARGON2ID, timeCost: 11 };
    const code = outcome(() =>
      check(changing(over, 1), changing(LIMITS, Infinity))
    );
    expect(code).toBe('KDF_COST_EXCEEDS_DECRYPT_LIMITS');
    expect([...reads].sort()).toEqual(
      [...Object.keys(over), ...LIMIT_NAMES].sort()
    );
  });

  it('accepts complete tables, and Infinity as a ceiling', () => {
    const tables: ResolvedDecryptKdfLimits[] = [
      LIMITS,
      DEFAULT_DECRYPT_KDF_LIMITS.node,
      DEFAULT_DECRYPT_KDF_LIMITS.browser,
      ...BUILDS.map(({ make }) => make().getDecryptKdfLimits()),
    ];
    for (const table of tables) {
      for (const params of HEADERS) {
        expect(outcome(() => check(params, table))).toBeUndefined();
      }
    }
    const open = {
      maxMemoryCost: Infinity,
      maxTimeCost: Infinity,
      maxParallelism: Infinity,
      maxWork: Infinity,
      maxPbkdf2Iterations: Infinity,
      minWork: 0,
      minPbkdf2Iterations: 0,
    };
    for (const params of [
      { ...ARGON2ID, memoryCost: 2 ** 22, timeCost: 100, parallelism: 64 },
      { ...PBKDF2, iterations: 10_000_000 },
    ]) {
      expect(outcome(() => check(params, open))).toBeUndefined();
    }
  });

  it('still refuses a header outside a complete table, with the same codes', () => {
    const floors = { ...LIMITS, minWork: 1000, minPbkdf2Iterations: 5000 };
    for (const [params, limits, code] of [
      [
        { ...ARGON2ID, memoryCost: 2 ** 17 },
        LIMITS,
        'KDF_COST_EXCEEDS_DECRYPT_LIMITS',
      ],
      [
        { ...PBKDF2, iterations: 500_001 },
        LIMITS,
        'KDF_COST_EXCEEDS_DECRYPT_LIMITS',
      ],
      [ARGON2ID, floors, 'KDF_COST_BELOW_DECRYPT_MINIMUM'],
      [PBKDF2, floors, 'KDF_COST_BELOW_DECRYPT_MINIMUM'],
    ] as const) {
      expect(refusal(() => check(params, limits)).code).toBe(code);
    }
    expect(
      refusal(() => check({ ...ARGON2ID, timeCost: 11 }, LIMITS, 'OVER')).code
    ).toBe('OVER');
  });
});

// ---------------------------------------------------------------------------
// legacyHeaderAad: what its documentation says
// ---------------------------------------------------------------------------

describe('A manager with legacyHeaderAad', () => {
  const withOption = new CryptoManager({ ...CHEAP, legacyHeaderAad: true });
  const byDefault = new CryptoManager(CHEAP);

  it('also writes v1 data without the header binding, which a default manager refuses', async () => {
    const sealed = await withOption.encryptText('text', PASSWORD);
    const sealedSync = withOption.encryptTextSync('text', PASSWORD);
    expect(byDefault.inspectHeader(sealed)?.version).toBe(1);

    await expect(byDefault.decryptText(sealed, PASSWORD)).rejects.toMatchObject(
      {
        code: 'DECRYPTION_FAILED',
      }
    );
    expect(
      refusal(() => byDefault.decryptTextSync(sealedSync, PASSWORD)).code
    ).toBe('DECRYPTION_FAILED');
    // The data is not lost: the option still opens it.
    expect(await withOption.decryptText(sealed, PASSWORD)).toBe('text');
    expect(withOption.decryptTextSync(sealedSync, PASSWORD)).toBe('text');
  });

  it('migrates old data when a second manager without the option encrypts', async () => {
    // The first manager writes what version 1.0.0 wrote.
    const old = await withOption.encryptText('text', PASSWORD);

    const plaintext = await withOption.decryptText(old, PASSWORD);
    const migrated = await byDefault.encryptText(plaintext, PASSWORD);

    expect(await byDefault.decryptText(migrated, PASSWORD)).toBe('text');
    await expect(
      withOption.decryptText(migrated, PASSWORD)
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });
  });
});
