/**
 * `hash-wasm` derives one key at a time, and a derivation uses the salt and the
 * cost it was called with.
 *
 *  - Every derivation on `hash-wasm` allocates its full memory, 128 MiB at the
 *    default cost and up to 512 MiB for a ciphertext that the default limits
 *    accept. Derivations that were started together all held theirs at once:
 *    twelve of 512 MiB took 6.1 GiB. Now each engine starts the next one when the
 *    one before has settled, however that ended.
 *  - The native package and Node's built-in run on the thread pool, which has a
 *    limit of its own, so their derivations still overlap.
 *  - The provider is loaded before the key is derived, so the caller's code runs
 *    in between. A salt that the caller overwrote in that time gave another key,
 *    without an error and with every provider.
 *
 * All providers are replaced by a stand-in that holds each derivation open until
 * the test lets it go. Its key depends on the password, the salt and the cost, and
 * it reads the salt as late as possible, as `hash-wasm` does.
 */
import { afterAll, afterEach, describe, expect, it, jest } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const PASSWORD = 'a passphrase of more than twenty characters';
/** Test-only costs. Never use values this low outside a test. */
const COST = { memoryCost: 64, timeCost: 1, parallelism: 1 } as const;
type Cost = { memoryCost: number; timeCost: number; parallelism: number };

const CALLS = 8;
/** Only for a test that would otherwise never end. Nothing here is timed. */
const HANG_GUARD_MS = 60_000;
jest.setTimeout(2 * HANG_GUARD_MS);

const TEST_DIR = mkdtempSync(path.join(tmpdir(), 'argon2-queue-'));
afterAll(() => {
  rmSync(TEST_DIR, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// The stand-in for all three providers
// ---------------------------------------------------------------------------

/** What the stand-in derives: another key for any other input. */
const keyFor = (password: string, salt: Uint8Array, cost: Cost): Buffer =>
  nodeCrypto
    .createHash('sha256')
    .update(
      JSON.stringify([
        password,
        Buffer.from(salt).toString('hex'),
        cost.memoryCost,
        cost.timeCost,
        cost.parallelism,
      ])
    )
    .digest();

interface OpenCall {
  readonly finish: () => void;
  readonly fail: (error: Error) => void;
}

/** Derivations that have started and not ended, oldest first. */
let open: OpenCall[] = [];
/** The most derivations that were open at one time. */
let peak = 0;
/** The password of every derivation, in the order they started. */
let started: string[] = [];
/** While false, a derivation ends at once and is not counted. */
let holding = false;
/** When set, thrown by the next derivation before it returns a promise. */
let throwAtOnce: Error | null = null;

function standIn(
  password: string,
  salt: Uint8Array,
  cost: Cost
): Promise<Buffer> {
  const { memoryCost, timeCost, parallelism } = cost;
  const derive = (): Buffer =>
    keyFor(password, salt, { memoryCost, timeCost, parallelism });
  if (!holding) {
    return Promise.resolve(derive());
  }
  started.push(password);
  if (throwAtOnce !== null) {
    const error = throwAtOnce;
    throwAtOnce = null;
    throw error;
  }
  return new Promise<Buffer>((resolve, reject) => {
    open.push({ finish: () => resolve(derive()), fail: reject });
    peak = Math.max(peak, open.length);
  });
}

type Provider = 'native' | 'node' | 'wasm';
let provider: Provider = 'wasm';

jest.unstable_mockModule('argon2', () => ({
  default: {
    // Read on every load, so that one file can use all three providers.
    get hash(): unknown {
      return provider === 'native'
        ? (
            password: string,
            options: Cost & { salt: Uint8Array }
          ): Promise<Buffer> => standIn(password, options.salt, options)
        : undefined;
    },
  },
}));
jest.unstable_mockModule('hash-wasm', () => ({
  argon2id: (options: {
    password: string;
    salt: Uint8Array;
    memorySize: number;
    iterations: number;
    parallelism: number;
  }): Promise<Uint8Array> =>
    standIn(options.password, options.salt, {
      memoryCost: options.memorySize,
      timeCost: options.iterations,
      parallelism: options.parallelism,
    }),
}));

const {
  CryptoManager: NodeCryptoManager,
  __peekArgon2ProviderForTesting,
  __resetArgon2ModuleCacheForTesting,
} = await import('../crypto-manager');
const { CryptoManager: BrowserCryptoManager } =
  await import('../crypto-manager.browser');
const { nodeEngine } = await import('../engine.node');
const { webEngine } = await import('../engine.web');
const { CryptoError } = await import('../types');

const builtin = Object.getOwnPropertyDescriptor(nodeCrypto, 'argon2');

/** Make `name` the provider that answers; the Node engine loads it anew. */
function use(name: Provider): void {
  provider = name;
  delete (nodeCrypto as { argon2?: unknown }).argon2;
  if (name === 'node') {
    const stub: typeof nodeCrypto.argon2 = (_algorithm, options, callback) => {
      void standIn(
        options.message as string,
        options.nonce as Uint8Array,
        // The names of the built-in for the same three costs.
        {
          memoryCost: options.memory,
          timeCost: options.passes,
          parallelism: options.parallelism,
        }
      ).then(
        key => callback(null, key),
        (error: Error) => callback(error, Buffer.alloc(0))
      );
    };
    Object.defineProperty(nodeCrypto, 'argon2', {
      value: stub,
      writable: true,
      configurable: true,
      enumerable: true,
    });
  }
  __resetArgon2ModuleCacheForTesting();
}

afterEach(() => {
  holding = false;
  throwAtOnce = null;
  for (const call of open) {
    call.finish();
  }
  open = [];
  peak = 0;
  started = [];
  delete (nodeCrypto as { argon2?: unknown }).argon2;
  if (builtin !== undefined) {
    Object.defineProperty(nodeCrypto, 'argon2', builtin);
  }
  __resetArgon2ModuleCacheForTesting();
});

// ---------------------------------------------------------------------------
// Driving it
// ---------------------------------------------------------------------------

/** Let everything run that does not wait for the test to end a derivation. */
async function settleDown(): Promise<void> {
  for (let i = 0; i < 10; i += 1) {
    await new Promise(resolve => globalThis.setTimeout(resolve, 0));
  }
}

/** Wait until a derivation is open. */
async function untilOneIsOpen(): Promise<void> {
  const giveUpAt = Date.now() + HANG_GUARD_MS;
  while (open.length === 0) {
    if (Date.now() > giveUpAt) {
      throw new Error(`No derivation started; before: ${started.join()}`);
    }
    await settleDown();
  }
}

/**
 * End the open derivations, the oldest first and one per round, until all of
 * `calls` have settled. In each round, everything that can start has started
 * before one ends, so `peak` is what a burst really reaches.
 *
 * @param failing - gets this error instead of a key: the derivation that started
 *   as number `index`
 */
async function endOneByOne<T>(
  calls: ReadonlyArray<Promise<T>>,
  failing?: { index: number; error: Error }
): Promise<Array<PromiseSettledResult<T>>> {
  let settled = false;
  const results = Promise.allSettled(calls).then(all => {
    settled = true;
    return all;
  });
  let ended = 0;
  let giveUpAt = Date.now() + HANG_GUARD_MS;
  for (;;) {
    await settleDown();
    const call = open.shift();
    if (call !== undefined) {
      if (ended === failing?.index) {
        call.fail(failing.error);
      } else {
        call.finish();
      }
      ended += 1;
      giveUpAt = Date.now() + HANG_GUARD_MS;
    } else if (settled) {
      return results;
    } else if (Date.now() > giveUpAt) {
      throw new Error(`Only ${started.length} derivations started`);
    }
  }
}

const valuesOf = <T>(results: Array<PromiseSettledResult<T>>): unknown[] =>
  results.map(result =>
    result.status === 'fulfilled' ? result.value : result.reason
  );

type SharedManager =
  | InstanceType<typeof NodeCryptoManager>
  | InstanceType<typeof BrowserCryptoManager>;

const ENGINES = [
  {
    engine: 'Node engine',
    make: (): SharedManager => new NodeCryptoManager(COST),
    deriveArgon2id: nodeEngine.deriveArgon2id,
  },
  {
    engine: 'web engine',
    make: (): SharedManager => new BrowserCryptoManager(COST),
    deriveArgon2id: webEngine.deriveArgon2id,
  },
] as const;

/** Different data under a different password for each call. */
const passwordOf = (i: number): string => `${PASSWORD}, number ${i}`;
const dataOf = (i: number): Uint8Array => new Uint8Array([i, 1, 2, 3]);

/** `CALLS` ciphertexts of {@link dataOf}, made without holding a derivation. */
async function sealedByAll(make: () => SharedManager): Promise<Uint8Array[]> {
  const cm = make();
  return Promise.all(
    Array.from({ length: CALLS }, (_, i) =>
      cm.encryptBytes(dataOf(i), passwordOf(i))
    )
  );
}

const salt = (): Buffer => Buffer.alloc(32, 0x5a);

// ---------------------------------------------------------------------------

describe.each(ENGINES)(
  'derivations started together on hash-wasm, $engine',
  ({ make }) => {
    it('run one at a time, in the order of the calls, and each call gets its own result', async () => {
      use('wasm');
      const sealed = await sealedByAll(make);
      // Two managers: the queue belongs to the engine, not to an instance.
      const managers = [make(), make()] as const;

      holding = true;
      const results = await endOneByOne(
        sealed.map((blob, i) =>
          managers[i % 2 === 0 ? 0 : 1].decryptBytes(blob, passwordOf(i))
        )
      );

      expect(peak).toBe(1);
      expect(started).toEqual(sealed.map((_, i) => passwordOf(i)));
      expect(valuesOf(results).map(v => Array.from(v as Uint8Array))).toEqual(
        sealed.map((_, i) => Array.from(dataOf(i)))
      );
    });

    it.each([
      { which: 'the first', index: 0 },
      { which: 'the fourth', index: 3 },
    ])(
      'go on when $which rejects, and only its own call fails',
      async ({ index }) => {
        use('wasm');
        const sealed = await sealedByAll(make);
        const cm = make();
        const error = new RangeError('WebAssembly.Memory(): out of memory');

        holding = true;
        const results = await endOneByOne(
          sealed.map((blob, i) => cm.decryptBytes(blob, passwordOf(i))),
          { index, error }
        );

        expect(peak).toBe(1);
        expect(started).toHaveLength(CALLS);
        const failed = results[index];
        expect(failed).toMatchObject({
          status: 'rejected',
          reason: { code: 'KEY_DERIVATION_FAILED', type: 'DECRYPTION_FAILED' },
        });
        const { reason } = failed as PromiseRejectedResult;
        expect(reason).toBeInstanceOf(CryptoError);
        expect((reason as Error).cause).toBe(error);
        expect(
          results.map(result =>
            result.status === 'fulfilled' ? Array.from(result.value) : null
          )
        ).toEqual(
          sealed.map((_, i) => (i === index ? null : Array.from(dataOf(i))))
        );
      }
    );

    it('go on when one throws before it has returned a promise', async () => {
      use('wasm');
      const sealed = await sealedByAll(make);
      const cm = make();
      const error = new TypeError('the module threw');

      holding = true;
      throwAtOnce = error;
      const results = await endOneByOne(
        sealed.map((blob, i) => cm.decryptBytes(blob, passwordOf(i)))
      );

      expect(peak).toBe(1);
      expect(results.map(result => result.status)).toEqual([
        'rejected',
        ...Array.from({ length: CALLS - 1 }, () => 'fulfilled'),
      ]);
      expect((results[0] as PromiseRejectedResult).reason).toMatchObject({
        code: 'KEY_DERIVATION_FAILED',
        cause: error,
      });
    });
  }
);

describe('the queue of the Node engine', () => {
  it('holds for every method that derives a key, the file methods included', async () => {
    use('wasm');
    const cm = new NodeCryptoManager(COST);
    const file = (name: string): string => path.join(TEST_DIR, name);
    writeFileSync(file('plain'), 'the contents');
    await cm.encryptFile(file('plain'), file('sealed'), PASSWORD);
    const text = await cm.encryptText('a text', PASSWORD);
    const container = await cm.encryptContainer(dataOf(1), PASSWORD);

    holding = true;
    const results = await endOneByOne<unknown>([
      cm.decryptText(text, PASSWORD),
      cm.decryptContainer(container, PASSWORD).then(({ data }) => data[0]),
      cm.deriveKey(PASSWORD, salt()).then(key => key.toString('hex')),
      cm.decryptFile(file('sealed'), file('opened'), PASSWORD),
      cm.encryptFile(file('plain'), file('sealed-2'), PASSWORD),
      cm.encryptText('another text', PASSWORD).then(typeOf),
    ]);

    expect(peak).toBe(1);
    expect(started).toHaveLength(6);
    expect(valuesOf(results)).toEqual([
      'a text',
      1,
      keyFor(PASSWORD, salt(), COST).toString('hex'),
      undefined,
      undefined,
      'string',
    ]);
    expect(readFileSync(file('opened'), 'utf8')).toBe('the contents');
  });

  it('makes a provider that was loaded anew wait for a derivation of the one before', async () => {
    use('wasm');
    const cm = new NodeCryptoManager(COST);

    holding = true;
    const before = cm.deriveKey(passwordOf(0), salt());
    await untilOneIsOpen();
    __resetArgon2ModuleCacheForTesting();
    const after = cm.deriveKey(passwordOf(1), salt());
    await settleDown();

    // The second one is loaded and waits. It has not started.
    expect(await __peekArgon2ProviderForTesting()).toBe('wasm');
    expect(started).toEqual([passwordOf(0)]);

    const results = await endOneByOne([before, after]);
    expect(peak).toBe(1);
    expect(valuesOf(results)).toEqual([
      keyFor(passwordOf(0), salt(), COST),
      keyFor(passwordOf(1), salt(), COST),
    ]);
  });

  it.each(['native', 'node'] as const)(
    'does not hold back the provider "%s", whose derivations overlap',
    async name => {
      use(name);
      const cm = new NodeCryptoManager(COST);
      const sealed = await sealedByAll(() => cm);

      holding = true;
      const results = await endOneByOne(
        sealed.map((blob, i) => cm.decryptBytes(blob, passwordOf(i)))
      );

      expect(await __peekArgon2ProviderForTesting()).toBe(name);
      expect(peak).toBe(CALLS);
      expect(valuesOf(results).map(v => Array.from(v as Uint8Array))).toEqual(
        sealed.map((_, i) => Array.from(dataOf(i)))
      );
    }
  );
});

/** What a caller may do to the salt while the promise is pending. */
const CHANGES = [
  {
    change: 'overwrites',
    apply: (bytes: Uint8Array): void => {
      bytes.fill(0xff);
    },
  },
  {
    change: 'transfers',
    apply: (bytes: Uint8Array): void => {
      globalThis.structuredClone(bytes, {
        transfer: [bytes.buffer as ArrayBuffer],
      });
    },
  },
] as const;

const WHEN = [
  { when: 'before the provider is loaded', loaded: false },
  { when: 'with the provider loaded', loaded: true },
] as const;

const PROVIDERS = ['native', 'node', 'wasm'] as const;

const cases = PROVIDERS.flatMap(name =>
  CHANGES.flatMap(change => WHEN.map(when => ({ name, ...change, ...when })))
);

/**
 * Derives a key with each engine and prints whether the garbage collector could
 * have it. The key that the script holds itself is the control: if that one were
 * gone too, the answer about the others would mean nothing.
 */
const KEY_WATCHER = `
  import nodeCrypto from 'node:crypto';
  import { setImmediate as turn } from 'node:timers/promises';

  delete nodeCrypto.argon2;
  const { getArgon2Provider } = await import('./dist/crypto-manager.js');
  const { nodeEngine } = await import('./dist/engine.node.js');
  const { webEngine } = await import('./dist/engine.web.js');
  const derive = engine =>
    engine.deriveArgon2id('a passphrase of more than twenty characters', new Uint8Array(32), {
      memoryCost: 64, timeCost: 1, parallelism: 1, hashLength: 32,
    });
  const watch = async engine => new WeakRef(await derive(engine));

  const held = await derive(nodeEngine);
  const control = new WeakRef(held);
  const node = await watch(nodeEngine);
  const web = await watch(webEngine);
  const isGone = key => key.deref() === undefined;
  for (let round = 0; round < 100 && !(isGone(node) && isGone(web)); round += 1) {
    await turn();
    globalThis.gc();
  }
  console.log(JSON.stringify({
    provider: await getArgon2Provider(),
    node: isGone(node),
    web: isGone(web),
    control: isGone(control),
    held: held.length,
  }));
`;

describe('a derivation that has ended', () => {
  // In a Node process of its own on a copy of `dist/` (build first), in a folder
  // where only `hash-wasm` is installed.
  it('leaves no key behind in the queue of either engine', () => {
    const app = path.join(TEST_DIR, 'app');
    const modules = path.join(app, 'node_modules');
    mkdirSync(modules, { recursive: true });
    cpSync(path.join(process.cwd(), 'dist'), path.join(app, 'dist'), {
      recursive: true,
    });
    writeFileSync(path.join(app, 'package.json'), '{ "type": "module" }');
    writeFileSync(path.join(app, 'child.js'), KEY_WATCHER);
    // A junction needs no privilege on Windows. Elsewhere it is a plain link.
    symlinkSync(
      path.join(process.cwd(), 'node_modules', 'hash-wasm'),
      path.join(modules, 'hash-wasm'),
      'junction'
    );

    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      ['--expose-gc', path.join(app, 'child.js')],
      { encoding: 'utf8', timeout: HANG_GUARD_MS }
    );

    expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
    expect(JSON.parse(stdout)).toEqual({
      provider: 'wasm',
      node: true,
      web: true,
      control: false,
      held: 32,
    });
  });
});

describe('the inputs of a derivation are those of the call', () => {
  it.each(cases)(
    'deriveKey on "$name" uses the salt it was given, although the caller $change it $when',
    async ({ name, apply, loaded }) => {
      use(name);
      const cm = new NodeCryptoManager(COST);
      if (loaded) {
        await cm.deriveKey(PASSWORD, salt());
      }

      const mine = salt();
      const pending = cm.deriveKey(PASSWORD, mine);
      apply(mine);
      const asTheCallerLeftIt = Buffer.from(mine);
      const key = await pending;

      expect(await __peekArgon2ProviderForTesting()).toBe(name);
      expect(key.toString('hex')).toBe(
        keyFor(PASSWORD, salt(), COST).toString('hex')
      );
      // The library has not written to the caller's memory either.
      expect(mine).toEqual(asTheCallerLeftIt);
    }
  );

  it.each(PROVIDERS)(
    'deriveKey on "%s" uses the cost it was given, although the caller changes the object',
    async name => {
      use(name);
      const cm = new NodeCryptoManager(COST);
      const cost = { memoryCost: 128, timeCost: 2, parallelism: 1 };

      const pending = cm.deriveKey(PASSWORD, salt(), cost);
      cost.memoryCost = 4096;
      cost.timeCost = 9;

      expect((await pending).toString('hex')).toBe(
        keyFor(PASSWORD, salt(), {
          memoryCost: 128,
          timeCost: 2,
          parallelism: 1,
        }).toString('hex')
      );
    }
  );

  it.each(
    ENGINES.flatMap(engine =>
      (['decryptBytes', 'decryptContainer'] as const).map(method => ({
        method,
        ...engine,
      }))
    )
  )(
    '$method does not open another ciphertext that the caller writes over the first one, $engine',
    async ({ method, make }) => {
      use('wasm');
      const cm = make();
      const seal =
        method === 'decryptBytes' ? 'encryptBytes' : 'encryptContainer';
      const first = await cm[seal](dataOf(1), PASSWORD);
      const other = await cm[seal](dataOf(2), PASSWORD);

      const pending = cm[method](first, PASSWORD);
      first.set(other);

      // Both have the same password, but the key is that of the first one.
      await expect(pending).rejects.toMatchObject({
        type: 'DECRYPTION_FAILED',
      });
      // The control: what was written there does open.
      const opened = await cm[method](first, PASSWORD);
      const data = opened instanceof Uint8Array ? opened : opened.data;
      expect(Array.from(data)).toEqual(Array.from(dataOf(2)));
    }
  );

  it.each([
    ...PROVIDERS.map(name => ({ name, ...ENGINES[0] })),
    { name: 'wasm' as const, ...ENGINES[1] },
  ])(
    '$engine on "$name" derives with the salt of the call, also when it had to wait',
    async ({ name, deriveArgon2id }) => {
      use(name);
      const params = { ...COST, hashLength: 32 };
      const early = salt();
      const late = salt();

      holding = true;
      const pending = [
        deriveArgon2id(passwordOf(0), early, params),
        deriveArgon2id(passwordOf(1), late, params),
      ];
      early.fill(0xff); // right after the call
      await untilOneIsOpen();
      late.fill(0xff); // on hash-wasm: while the call is waiting
      const results = await endOneByOne(pending);

      expect(
        valuesOf(results).map(key => Buffer.from(key as Uint8Array))
      ).toEqual([
        keyFor(passwordOf(0), salt(), COST),
        keyFor(passwordOf(1), salt(), COST),
      ]);
    }
  );
});

function typeOf(value: unknown): string {
  return typeof value;
}
