/**
 * A manager does not show the passphrase it holds.
 *
 * A manager can hold a `defaultPassphrase`. Managers end up in log lines, error
 * reports and copies made with a spread, and none of these may carry the
 * passphrase along. Code that reads the property on purpose, as a subclass may,
 * still gets it.
 *
 *  - Every way of showing a manager must also show the properties around the
 *    passphrase. Otherwise output that was cut short would pass without proving
 *    anything.
 *  - Nothing is replaced: the managers, both engines and the key derivation are
 *    the real ones, at a low cost.
 *  - The cases that need a plain JavaScript class or a polluted
 *    `Object.prototype` run in a child process on `dist/`: build first.
 */
import { describe, expect, it } from '@jest/globals';
import assert from 'node:assert';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { inspect } from 'node:util';
import { CryptoManager as NodeCryptoManager } from '../crypto-manager';
import { CryptoManager as BrowserCryptoManager } from '../crypto-manager.browser';
import type { CryptoError } from '../types';

const HELD = 'held server passphrase, long enough';
const OTHER = 'another passphrase, also long enough';
const PLAINTEXT = 'sealed without a password argument';

/**
 * The first property of a manager and a late one. As an ordinary field,
 * `defaultPassphrase` stands between them, in the order of creation and in
 * alphabetical order.
 */
const WHOLE_MANAGER = /aes-256-gcm[^]*requireKeyCommitment/;

/** Test-only costs. Never use values this low outside a test. */
const CHEAP = { memoryCost: 64, timeCost: 1, parallelism: 1 } as const;

type SharedManager = NodeCryptoManager | BrowserCryptoManager;

const RUNTIMES = [
  ['Node', NodeCryptoManager, 'crypto-manager.js'],
  ['browser', BrowserCryptoManager, 'crypto-manager.browser.js'],
] as const;

/** All of a value, however deep, with every getter called. */
const everythingIn = (value: unknown): string =>
  inspect(value, {
    depth: null,
    showHidden: true,
    getters: true,
    maxArrayLength: null,
    maxStringLength: null,
  });

/** `structuredClone` refuses functions, and the engine consists of them. */
const withoutEngine = (manager: SharedManager): Record<string, unknown> => {
  const copy = { ...manager } as unknown as Record<string, unknown>;
  delete copy['engine'];
  return copy;
};

const messageOfFailedAssertion = (manager: SharedManager): string => {
  try {
    assert.deepStrictEqual(manager, {});
  } catch (error) {
    return (error as Error).message;
  }
  throw new Error('the assertion was expected to fail');
};

const WAYS_TO_SHOW_IT: ReadonlyArray<
  readonly [string, (manager: SharedManager) => string]
> = [
  ['util.inspect', (manager): string => inspect(manager)],
  [
    'util.inspect with showHidden',
    (manager): string => inspect(manager, { showHidden: true }),
  ],
  ['JSON.stringify', (manager): string => JSON.stringify(manager)],
  ['a spread copy', (manager): string => everythingIn({ ...manager })],
  [
    'an Object.assign copy',
    (manager): string => everythingIn(Object.assign({}, manager)),
  ],
  [
    'Object.entries',
    (manager): string => everythingIn(Object.entries(manager)),
  ],
  [
    'a structured clone of a spread copy',
    (manager): string =>
      everythingIn(globalThis.structuredClone(withoutEngine(manager))),
  ],
  [
    'an object the manager is nested in',
    (manager): string => inspect({ service: { crypto: manager } }),
  ],
  [
    'an error it is the cause of',
    (manager): string =>
      inspect(new Error('request failed', { cause: manager })),
  ],
  ['the message of a failed assertion', messageOfFailedAssertion],
];

const WAYS_TO_REACH_IT: ReadonlyArray<
  readonly [string, (manager: SharedManager) => SharedManager]
> = [
  ['directly', (manager): SharedManager => manager],
  ['through a Proxy', (manager): SharedManager => new Proxy(manager, {})],
];

/** Write to the property as untyped code can: it is `protected readonly`. */
const assignPassphrase = (target: object, passphrase: string): void => {
  (target as { defaultPassphrase?: string }).defaultPassphrase = passphrase;
};

/** Which of the two passphrases opens what the manager seals without one. */
async function openedBy(manager: SharedManager): Promise<string[]> {
  const sealed = await manager.encryptText(PLAINTEXT);
  const reader = new NodeCryptoManager(CHEAP);
  const openers: string[] = [];
  for (const candidate of [HELD, OTHER]) {
    try {
      expect(await reader.decryptText(sealed, candidate)).toBe(PLAINTEXT);
      openers.push(candidate);
    } catch (error) {
      if ((error as CryptoError).code !== 'DECRYPTION_FAILED') {
        throw error;
      }
    }
  }
  return openers;
}

/** Run an ES module on one built manager and return the JSON it prints. */
function runOnDist(file: string, script: string): unknown {
  const { status, stdout, stderr } = spawnSync(
    process.execPath,
    [
      '--input-type=module',
      '--eval',
      script,
      pathToFileURL(join(process.cwd(), 'dist', file)).href,
      JSON.stringify({ CHEAP, HELD, OTHER, PLAINTEXT }),
    ],
    // A guard against a hang, not a time limit: a busy host may be slow.
    { encoding: 'utf8', timeout: 240_000 }
  );
  expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
  return JSON.parse(stdout);
}

describe.each(RUNTIMES)(
  'a %s manager that holds a defaultPassphrase',
  (_runtime, Manager, distFile) => {
    const holding = (): SharedManager =>
      new Manager({ ...CHEAP, defaultPassphrase: HELD });

    it.each(WAYS_TO_SHOW_IT)('does not show it in %s', (_way, show) => {
      const shown = show(holding());

      expect(shown).toMatch(WHOLE_MANAGER);
      expect(shown).not.toContain(HELD);
    });

    it.each(WAYS_TO_REACH_IT)(
      'does not show one that was assigned later %s, nor the one it replaced',
      (_how, reach) => {
        const manager = holding();
        assignPassphrase(reach(manager), OTHER);

        for (const shown of [
          inspect(manager, { showHidden: true }),
          JSON.stringify(manager),
        ]) {
          expect(shown).toMatch(WHOLE_MANAGER);
          expect(shown).not.toContain(OTHER);
          expect(shown).not.toContain(HELD);
        }
      }
    );

    it('hides it again when one is assigned after the property was made visible', async () => {
      const manager = new Manager({ ...CHEAP, defaultPassphrase: HELD });
      Object.defineProperty(manager, 'defaultPassphrase', { enumerable: true });
      // The control: now it is shown, because the caller asked for that.
      expect(JSON.stringify(manager)).toContain(HELD);

      assignPassphrase(manager, OTHER);

      const shown = JSON.stringify(manager);
      expect(shown).toMatch(WHOLE_MANAGER);
      expect(shown).not.toContain(OTHER);
      expect(shown).not.toContain(HELD);
      expect(await openedBy(manager)).toEqual([OTHER]);
    });

    it('does not show one that is written through the manager to an object with a visible property of that name', async () => {
      const manager = new Manager({ ...CHEAP, defaultPassphrase: HELD });
      const copy: { defaultPassphrase?: string } = {};
      copy.defaultPassphrase = 'visible before';

      expect(Reflect.set(manager, 'defaultPassphrase', OTHER, copy)).toBe(true);

      expect(copy.defaultPassphrase).toBe(OTHER);
      expect(JSON.stringify(copy)).toBe('{}');
      expect(await openedBy(manager)).toEqual([HELD]);
    });

    it('does not show one that was assigned to an object inheriting from the manager', () => {
      const heir = Object.create(holding()) as SharedManager;
      assignPassphrase(heir, OTHER);

      expect(JSON.stringify(heir)).toBe('{}');
      expect(inspect(heir, { showHidden: true })).not.toContain(OTHER);
    });

    it.each(WAYS_TO_REACH_IT)(
      'encrypts and decrypts with it, and with no other, when called %s without a password',
      async (_how, reach) => {
        const manager = reach(holding());

        expect(manager.hasDefaultPassphrase()).toBe(true);
        expect(await openedBy(manager)).toEqual([HELD]);
        expect(
          await manager.decryptText(await manager.encryptText(PLAINTEXT))
        ).toBe(PLAINTEXT);
      }
    );

    it.each(WAYS_TO_REACH_IT)(
      'uses one that was assigned later %s',
      async (_how, reach) => {
        const manager = holding();
        assignPassphrase(reach(manager), OTHER);

        expect(await openedBy(manager)).toEqual([OTHER]);
      }
    );

    it.each([
      ['frozen', Object.freeze],
      ['sealed', Object.seal],
    ])(
      'refuses another one, and keeps its own, when it is %s',
      async (_state, close) => {
        const manager = holding();
        close(manager);

        expect(() => {
          assignPassphrase(manager, OTHER);
        }).toThrow(TypeError);
        expect(await openedBy(manager)).toEqual([HELD]);
      }
    );

    it.each([
      [
        'an object that inherits from it',
        (manager: SharedManager): SharedManager =>
          Object.create(manager) as SharedManager,
      ],
      [
        'a clone made from its property descriptors',
        (manager: SharedManager): SharedManager =>
          Object.create(
            Object.getPrototypeOf(manager) as object,
            Object.getOwnPropertyDescriptors(manager)
          ) as SharedManager,
      ],
    ])(
      'keeps its own when another one is assigned to %s',
      async (_what, derive) => {
        const manager = holding();
        const derived = derive(manager);
        expect(await openedBy(derived)).toEqual([HELD]);

        assignPassphrase(derived, OTHER);

        expect(await openedBy(derived)).toEqual([OTHER]);
        expect(await openedBy(manager)).toEqual([HELD]);
      }
    );

    // TypeScript and the Jest transform can turn a class field into an
    // assignment. Plain JavaScript defines the field, which only works while
    // the property the constructor made is configurable.
    it('lets a JavaScript subclass read it, assign another one or declare its own', () => {
      const report = runOnDist(
        distFile,
        `const { CryptoManager } = await import(process.argv[1]);
         const { CHEAP, HELD, OTHER, PLAINTEXT } = JSON.parse(process.argv[2]);
         class Reads extends CryptoManager {
           get held() { return this.defaultPassphrase; }
         }
         class Assigns extends Reads {
           constructor(options) { super(options); this.defaultPassphrase = OTHER; }
         }
         class Declares extends CryptoManager {
           defaultPassphrase = OTHER;
           get held() { return this.defaultPassphrase; }
         }
         const reader = new CryptoManager(CHEAP);
         const report = {};
         for (const Subclass of [Reads, Assigns, Declares]) {
           const manager = new Subclass({ ...CHEAP, defaultPassphrase: HELD });
           const sealed = await manager.encryptText(PLAINTEXT);
           const opened = await reader.decryptText(sealed, manager.held);
           report[Subclass.name] = [manager.held, opened];
         }
         console.log(JSON.stringify(report));`
      );

      expect(report).toEqual({
        Reads: [HELD, PLAINTEXT],
        Assigns: [OTHER, PLAINTEXT],
        Declares: [OTHER, PLAINTEXT],
      });
    }, 300_000);
  }
);

describe.each(RUNTIMES)(
  'a %s manager while Object.prototype is polluted',
  (_runtime, _Manager, distFile) => {
    // The first name is the option itself. The others are settings of a property
    // descriptor: an inherited `value` or `writable` beside a getter, or an
    // inherited `get` or `set` beside a value, makes `defineProperty` throw.
    it('finds no passphrase it was not given, and holds and replaces the one it was given', () => {
      const names = ['defaultPassphrase', 'value', 'writable', 'get', 'set'];
      const report = runOnDist(
        distFile,
        `const { CryptoManager } = await import(process.argv[1]);
         const { CHEAP, HELD, OTHER, PLAINTEXT } = JSON.parse(process.argv[2]);
         const planted = 'attacker chosen passphrase';
         const poison = {
           defaultPassphrase: planted, value: planted, writable: true,
           get: () => planted, set: () => {},
         };
         const withoutPassword = async manager => {
           try { await manager.encryptText(PLAINTEXT); return 'encrypted'; }
           catch (error) { return error.type + '/' + error.code; }
         };
         const report = {};
         for (const name of ${JSON.stringify(names)}) {
           const seen = {};
           const builtBefore = new CryptoManager(CHEAP);
           Object.prototype[name] = poison[name];
           try {
             const empties = {
               builtBefore,
               builtDuring: new CryptoManager(CHEAP),
               givenAnEmptyOne: new CryptoManager({ ...CHEAP, defaultPassphrase: '' }),
             };
             for (const [label, manager] of Object.entries(empties)) {
               seen[label] = [manager.hasDefaultPassphrase(), await withoutPassword(manager)];
             }
             const holding = new CryptoManager({ ...CHEAP, defaultPassphrase: HELD });
             seen.held = holding.defaultPassphrase;
             holding.defaultPassphrase = OTHER;
             seen.replaced = holding.defaultPassphrase;
           } catch (error) {
             seen.failed = String(error);
           } finally {
             delete Object.prototype[name];
           }
           report[name] = seen;
         }
         console.log(JSON.stringify(report));`
      );

      const none = [false, 'INVALID_INPUT/INVALID_PASSWORD'];
      const unaffected = {
        builtBefore: none,
        builtDuring: none,
        givenAnEmptyOne: none,
        held: HELD,
        replaced: OTHER,
      };
      expect(report).toEqual(
        Object.fromEntries(names.map(name => [name, unaffected]))
      );
    }, 300_000);
  }
);

describe('the published type of defaultPassphrase', () => {
  it('is a protected property, not an accessor', () => {
    // A subclass that reads or redeclares it must keep compiling. TypeScript
    // refuses to redeclare an accessor as a property (TS2610).
    const declarations = readFileSync(
      join(process.cwd(), 'dist', 'core.d.ts'),
      'utf8'
    );
    expect(declarations).toContain(
      '\n    protected readonly defaultPassphrase?: string;\n'
    );
  });
});
