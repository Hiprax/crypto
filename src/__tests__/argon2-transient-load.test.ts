/**
 * A native `argon2` package that fails to load for a moment is tried again.
 *
 * Whatever loads first answers for the life of the process. So one missing file
 * descriptor at the first derivation used to leave a service on a slower provider
 * until it was restarted, on Node 22 on `hash-wasm`, which blocks the event loop.
 * Now one load tries the package a second time after 25 ms and a third time after
 * 100 ms, but only if the first failure is one that passes: one of six system
 * errors, or "No native build was found", behind which `node-gyp-build` hides any
 * error it meets while it looks for the binary.
 *
 * All cases but those of the last block are a Node process of their own on a copy of
 * `dist/` (build first), with the real loader of Node. That matters: Node keeps an
 * `import()` whose package threw, Jest runs the package again. Only the `argon2`
 * package is a stand-in. It writes down every run and fails as often as it is
 * told. `hash-wasm` is the installed one, and Node's built-in Argon2 is removed, so
 * that every version of Node behaves like Node 22 here.
 */
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  jest,
} from '@jest/globals';
import { spawnSync } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

// The first import of the library compiles it. It happens here and not inside a
// test, so that the compile time does not count against the time limit of that
// test. The tests below that load it in this process reset the registry first.
await import('../crypto-manager');

const TEST_DIR = mkdtempSync(path.join(tmpdir(), 'argon2-transient-'));
afterAll(() => {
  rmSync(TEST_DIR, { recursive: true, force: true });
});

/** The stand-in for the native package. Each key it derives is 32 times 7. */
const FAKE_ARGON2 = `
  const fs = require('node:fs');
  fs.appendFileSync(process.env.RUNS_FILE, 'x');
  const run = fs.readFileSync(process.env.RUNS_FILE, 'utf8').length;
  const failure = JSON.parse(process.env.FAILURES)[run - 1];
  if (failure?.passesByItself && globalThis.shortage !== false) {
    if (run === 1) require('node:timers').setTimeout(() => { globalThis.shortage = false; }, 1);
    throw Object.assign(new Error(failure.message), { code: failure.code });
  }
  if (failure?.throws === 'null') throw null;
  if (failure?.throws === 'undefined') throw undefined;
  if (failure?.throws === 'an error without a message') throw new Error();
  if (failure !== undefined && !failure.hasNoHash && !failure.passesByItself) {
    const error = new Error(failure.message);
    if (failure.code !== undefined) error.code = failure.code;
    if (failure.inheritedCode !== undefined) {
      Object.setPrototypeOf(error, { __proto__: Error.prototype, code: failure.inheritedCode });
    }
    throw error;
  }
  module.exports = failure?.hasNoHash
    ? {}
    : { hash: async (password, options) => Buffer.alloc(options.hashLength, 7) };
`;

/** Loads the provider in the way `STEPS` says and prints what happened. */
const CHILD = `
  import nodeCrypto from 'node:crypto';
  import Module from 'node:module';

  delete nodeCrypto.argon2;
  const delays = [];
  const { setTimeout } = globalThis;
  globalThis.setTimeout = (callback, delay, ...rest) => {
    delays.push(delay);
    return setTimeout(callback, delay, ...rest);
  };
  let requires = 0;
  const load = Module._load;
  Module._load = function (request, ...rest) {
    if (request === 'argon2') requires += 1;
    return load.call(this, request, ...rest);
  };

  const { CryptoManager, getArgon2Provider } = await import('@hiprax/crypto/crypto-manager');
  const cm = new CryptoManager({ memoryCost: 64, timeCost: 1, parallelism: 1 });
  const steps = {
    ask: () => getArgon2Provider().catch(({ code, message }) => ({ code, message })),
    burst: async () => {
      const calls = Array.from({ length: 8 }, () => cm.encryptText('a text', 'Correct-Horse-9'));
      return (await Promise.allSettled(calls)).map(call => call.status).join();
    },
    derive: async () => (await cm.deriveKey('Correct-Horse-9', Buffer.alloc(32))).toString('hex'),
    breakRequire: () => {
      Module.createRequire = () => { throw new Error('no require here'); };
      Module.syncBuiltinESMExports();
    },
    pollute: () => {
      Object.prototype.default = { hash: async () => Buffer.alloc(32, 9) };
    },
  };
  const answers = [];
  for (const step of JSON.parse(process.env.STEPS)) {
    const answer = await steps[step]();
    if (answer !== undefined) answers.push(answer);
  }
  console.log(JSON.stringify({ answers, delays, requires }));
`;

const FOLDERS = {
  complete: { argon2: true, hashWasm: true },
  withoutArgon2: { argon2: false, hashWasm: true },
  withoutHashWasm: { argon2: true, hashWasm: false },
} as const;
type Folder = keyof typeof FOLDERS;

beforeAll(() => {
  const root = process.cwd();
  if (!existsSync(path.join(root, 'dist', 'crypto-manager.js'))) {
    throw new Error('dist/ is missing: run `npm run build` first');
  }
  for (const [folder, { argon2, hashWasm }] of Object.entries(FOLDERS)) {
    const modules = path.join(TEST_DIR, folder, 'node_modules');
    const library = path.join(modules, '@hiprax', 'crypto');
    cpSync(path.join(root, 'dist'), path.join(library, 'dist'), {
      recursive: true,
    });
    cpSync(path.join(root, 'package.json'), path.join(library, 'package.json'));
    if (argon2) {
      mkdirSync(path.join(modules, 'argon2'));
      writeFileSync(
        path.join(modules, 'argon2', 'package.json'),
        '{ "name": "argon2", "version": "0.0.0", "main": "index.cjs" }'
      );
      writeFileSync(path.join(modules, 'argon2', 'index.cjs'), FAKE_ARGON2);
    }
    if (hashWasm) {
      // A junction needs no privilege on Windows. Elsewhere it is a plain link.
      symlinkSync(
        path.join(root, 'node_modules', 'hash-wasm'),
        path.join(modules, 'hash-wasm'),
        'junction'
      );
    }
    writeFileSync(path.join(TEST_DIR, folder, 'child.mjs'), CHILD);
  }
});

interface Failure {
  message: string;
  code?: string;
  /** Not on the error itself but on its prototype. */
  inheritedCode?: string;
  /** What is thrown instead of an error with a message. */
  throws?: 'an error without a message' | 'null' | 'undefined';
  /** It lasts until a timer of 1 ms, set at the first run, has fired. */
  passesByItself?: true;
  /** Nothing is thrown, but the package has no `hash`. */
  hasNoHash?: true;
}

type Step = 'ask' | 'breakRequire' | 'burst' | 'derive' | 'pollute';
type Answer = string | { code: string; message: string };

interface Observed {
  /** One for each step: the provider, or the error, or the outcome of a call. */
  answers: Answer[];
  /** Every timer that was set, in milliseconds. */
  delays: number[];
  /** How often `argon2` was loaded with `require`. */
  requires: number;
  /** How often the code of the package ran. */
  runs: number;
}

let children = 0;

/** @param failures - what the first runs of the package throw, one after another */
function load(
  failures: readonly Failure[],
  steps: readonly Step[] = ['ask'],
  folder: Folder = 'complete'
): Observed {
  children += 1;
  const runsFile = path.join(TEST_DIR, `runs-${children}`);
  writeFileSync(runsFile, '');
  const { status, signal, stdout, stderr } = spawnSync(
    process.execPath,
    [path.join(TEST_DIR, folder, 'child.mjs')],
    {
      encoding: 'utf8',
      timeout: 120_000, // only for a process that hangs
      env: {
        ...process.env,
        NODE_OPTIONS: '',
        RUNS_FILE: runsFile,
        FAILURES: JSON.stringify(failures),
        STEPS: JSON.stringify(steps),
      },
    }
  );
  // It ends by itself: no timer and no handle is left.
  expect({ status, signal, stderr }).toEqual({
    status: 0,
    signal: null,
    stderr: '',
  });
  return {
    ...(JSON.parse(stdout) as Omit<Observed, 'runs'>),
    runs: readFileSync(runsFile, 'utf8').length,
  };
}

const EMFILE: Failure = {
  code: 'EMFILE',
  message: 'EMFILE: too many open files, open argon2.cjs',
};
/** What `node-gyp-build` throws; it sets no code. */
const NO_BUILD: Failure = {
  message: 'No native build was found for platform=linux arch=x64 runtime=node',
};
const FOREVER = 50;
const times = (count: number, failure: Failure): Failure[] =>
  Array.from({ length: count }, () => failure);

/** The error of a load that found no provider. */
const notAvailable = (nativeError: string): unknown => ({
  code: 'ARGON2_NOT_AVAILABLE',
  message: expect.stringContaining(`Native error: ${nativeError}. `),
});

const PASSING_CODES = [
  'EMFILE',
  'ENFILE',
  'EAGAIN',
  'EBUSY',
  'EINTR',
  'ETIMEDOUT',
];
const PASSING: Array<[string, Failure]> = [
  ...PASSING_CODES.map((code): [string, Failure] => [
    code,
    { code, message: `${code}: a system error` },
  ]),
  ['"No native build was found" without a code', NO_BUILD],
];

describe('a native package that fails for a moment', () => {
  it('is loaded once and at once if nothing fails', () => {
    expect(load([])).toEqual({
      answers: ['native'],
      delays: [],
      requires: 0,
      runs: 1,
    });
  });

  it.each(PASSING)('is loaded by the second try after %s', (_, failure) => {
    expect(load([failure])).toEqual({
      answers: ['native'],
      delays: [25],
      requires: 1,
      runs: 2,
    });
  });

  it.each([
    ['EMFILE', EMFILE],
    ['"No native build was found"', NO_BUILD],
  ])('is loaded by the third try after %s twice', (_, failure) => {
    expect(load(times(2, failure))).toEqual({
      answers: ['native'],
      delays: [25, 100],
      requires: 2,
      runs: 3,
    });
  });

  it('is tried a third time whatever the second try failed with', () => {
    // As long as descriptors are short, Node reports the package as missing or its
    // package.json as invalid when it is loaded with `require`.
    const failures = [
      EMFILE,
      { code: 'MODULE_NOT_FOUND', message: "Cannot find module 'argon2'" },
    ];
    expect(load(failures)).toEqual({
      answers: ['native'],
      delays: [25, 100],
      requires: 2,
      runs: 3,
    });
  });

  // Timers fire in the order of their time, so the one of 1 ms is always first.
  // Without the wait, the next tries would run before any timer can fire.
  it('is not tried again before the wait is over', () => {
    const failure: Failure = { ...EMFILE, passesByItself: true };
    expect(load(times(FOREVER, failure))).toEqual({
      answers: ['native'],
      delays: [25],
      requires: 1,
      runs: 2,
    });
  });

  it('is loaded once for all calls that arrive meanwhile, and none of them fails', () => {
    expect(load(times(2, EMFILE), ['burst', 'ask'])).toEqual({
      answers: [Array(8).fill('fulfilled').join(), 'native'],
      delays: [25, 100],
      requires: 2,
      runs: 3,
    });
  });

  it('derives with the package itself, not with a `default` from a polluted prototype', () => {
    expect(load([EMFILE], ['pollute', 'derive'])).toEqual({
      answers: ['07'.repeat(32)],
      delays: [25],
      requires: 1,
      runs: 2,
    });
  });
});

describe('a native package that goes on failing', () => {
  it('leaves the answer to hash-wasm after three tries, for the life of the process', () => {
    expect(load(times(FOREVER, EMFILE), ['ask', 'ask'])).toEqual({
      answers: ['wasm', 'wasm'],
      delays: [25, 100],
      requires: 2,
      runs: 3,
    });
  });

  it('is reported with its first error, and tried again by the next call, if no other provider loads', () => {
    const failures = [
      EMFILE,
      { code: 'MODULE_NOT_FOUND', message: 'the second error' },
      { code: 'MODULE_NOT_FOUND', message: 'the third error' },
    ];

    const { answers, ...rest } = load(
      failures,
      ['ask', 'ask'],
      'withoutHashWasm'
    );

    expect(answers).toEqual([notAvailable(EMFILE.message), 'native']);
    expect((answers[0] as { message: string }).message).not.toMatch(
      /the (second|third) error/
    );
    // The second call gets the first error once more from `import()`, which does
    // not run the package again, and then loads it with `require`.
    expect(rest).toEqual({ delays: [25, 100, 25], requires: 3, runs: 4 });
  });

  it('is reported with its first error if there is no `require`, as in some bundles', () => {
    expect(load([EMFILE], ['breakRequire', 'ask'], 'withoutHashWasm')).toEqual({
      answers: [notAvailable(EMFILE.message)],
      delays: [25, 100],
      requires: 0,
      runs: 1,
    });
  });

  it('is not used if a later try loads it without a `hash` function', () => {
    const failures: Failure[] = [EMFILE, { message: '', hasNoHash: true }];
    expect(load(failures, ['ask'], 'withoutHashWasm')).toEqual({
      answers: [notAvailable('`argon2` loaded but exposes no `hash` function')],
      delays: [25],
      requires: 1,
      runs: 2,
    });
  });
});

describe('a failure that does not pass', () => {
  it.each<[string, Failure]>([
    ['no code', { message: 'ENOSPC: temporary disk full' }],
    ['another system error', { code: 'EACCES', message: 'permission denied' }],
    [
      'a file that cannot be linked',
      { code: 'ERR_DLOPEN_FAILED', message: 'invalid ELF header' },
    ],
    [
      'a package.json that Node could not read',
      { code: 'ERR_INVALID_PACKAGE_CONFIG', message: 'Invalid package config' },
    ],
    [
      'a dependency that is missing',
      { code: 'MODULE_NOT_FOUND', message: "Cannot find module '@phc/format'" },
    ],
    [
      'a code that it only inherits',
      { inheritedCode: 'EMFILE', message: 'an error of its own kind' },
    ],
    [
      'the known message in another place',
      { message: 'Error: No native build was found' },
    ],
  ])('is not waited for: %s', (_, failure) => {
    expect(load([failure])).toEqual({
      answers: ['wasm'],
      delays: [],
      requires: 0,
      runs: 1,
    });
  });

  it('is not waited for: the package is not installed', () => {
    expect(load([], ['ask'], 'withoutArgon2')).toEqual({
      answers: ['wasm'],
      delays: [],
      requires: 0,
      runs: 0,
    });
  });

  it.each([
    ['null', 'null'],
    ['undefined', 'undefined'],
    ['an error without a message', ''],
  ] as const)(
    'is not waited for, and is reported as it is: %s',
    (throws, reported) => {
      const failure: Failure = { message: '', throws };
      expect(load([failure], ['ask'], 'withoutHashWasm')).toEqual({
        answers: [notAvailable(reported)],
        delays: [],
        requires: 0,
        runs: 1,
      });
    }
  );
});

/**
 * The same decision on the sources, because Jest measures no coverage in the
 * processes above. In Jest both `import()` and `require` reach the stand-in.
 */
describe('a native package that fails for a moment, inside this process', () => {
  const builtin = Object.getOwnPropertyDescriptor(nodeCrypto, 'argon2');

  beforeEach(() => {
    delete (nodeCrypto as { argon2?: unknown }).argon2;
    jest.resetModules();
  });
  afterEach(() => {
    if (builtin !== undefined) {
      Object.defineProperty(nodeCrypto, 'argon2', builtin);
    }
    jest.dontMock('argon2');
    jest.unstable_unmockModule('argon2');
    jest.resetModules();
  });

  it.each([
    { failures: 0, provider: 'native', runs: 1 },
    { failures: 1, provider: 'native', runs: 2 },
    { failures: 2, provider: 'native', runs: 3 },
    { failures: 3, provider: 'wasm', runs: 3 },
  ])(
    'answers with $provider after $failures failures',
    async ({ failures, provider, runs }) => {
      let run = 0;
      const standIn = (): object => {
        run += 1;
        if (run <= failures) {
          throw Object.assign(new Error(EMFILE.message), { code: 'EMFILE' });
        }
        return { hash: async () => Buffer.alloc(32, 7) };
      };
      jest.unstable_mockModule('argon2', standIn);
      jest.doMock('argon2', standIn);
      const { getArgon2Provider } = await import('../crypto-manager');

      expect(await getArgon2Provider()).toBe(provider);
      expect(run).toBe(runs);
    }
  );
});
