/**
 * Which password does a call use?
 *
 * A manager can hold a `defaultPassphrase`. Leaving the `password` argument out
 * (or passing `undefined`) selects it. Anything else the caller passes is the
 * caller's answer, and an unusable answer (`''`, `null`, `0`, `false`, ...) is
 * refused. It must never fall through to the held passphrase: a service that
 * forwards an empty form field would otherwise hand out data sealed under its
 * own secret.
 *
 * How a refusal is proven to have cost nothing:
 *
 *  - Key derivation. `argon2` (Node) and `hash-wasm` (browser build) are
 *    replaced by a cheap stand-in that records the password it is given, and
 *    `pbkdf2Sync` is spied on and still runs. The stand-in's key depends on the
 *    password, so a call that used the wrong one cannot round-trip. The same
 *    records show exactly one derivation when a call is accepted, so an empty
 *    record is not a broken counter.
 *  - Files. The output path lies in a directory that does not exist. The file
 *    methods create that directory before the temp file, and never remove it, so
 *    its absence shows that no temp file was created either, not even one that
 *    was cleaned up again.
 *
 * The fixtures are sealed under the held passphrase, with the password omitted.
 */
import {
  describe,
  it,
  expect,
  beforeAll,
  beforeEach,
  afterAll,
  afterEach,
  jest,
} from '@jest/globals';
import nodeCrypto from 'node:crypto';
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { CryptoError, CryptoErrorType } from '../types';
import { MAX_GCM_PLAINTEXT_BYTES } from '../format-core';

// ---------------------------------------------------------------------------
// Key-derivation recorders
// ---------------------------------------------------------------------------

interface Derivation {
  readonly kdf: 'argon2id' | 'pbkdf2';
  readonly password: unknown;
}

/** Every key derivation since the last reset, in order. */
let derivations: Derivation[] = [];

/** A cheap KDF whose key depends on the password. Returns a fresh buffer. */
function standInArgon2id(password: string, salt: Uint8Array): Buffer {
  derivations.push({ kdf: 'argon2id', password });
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

const nodeModule = await import('../crypto-manager');
const browserModule = await import('../crypto-manager.browser');

type NodeManager = InstanceType<typeof nodeModule.CryptoManager>;
type BrowserManager = InstanceType<typeof browserModule.CryptoManager>;
type SharedManager = NodeManager | BrowserManager;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const HELD = 'held server passphrase, long enough';
const OTHER = 'another caller passphrase, long enough';
const PLAINTEXT = 'sealed under the held passphrase';
const PLAINTEXT_BYTES = new TextEncoder().encode(PLAINTEXT);

/** The derivation itself is a stand-in or cheap; only the plumbing matters. */
const LOW_COST = {
  memoryCost: 2 ** 14,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 1000,
} as const;

const TEST_DIR = mkdtempSync(path.join(tmpdir(), 'password-resolution-test-'));

/** Ciphertexts sealed by a manager holding {@link HELD}, password omitted. */
interface Sealed {
  readonly text: string;
  readonly textSync: string;
  readonly bytes: Uint8Array;
  readonly container: Uint8Array;
  readonly file: Buffer;
  readonly fileSync: Buffer;
}
let sealed: Sealed;

/** One test's private directory: inputs exist, `output`'s folder does not. */
interface Workspace {
  readonly dir: string;
  readonly plain: string;
  readonly encrypted: string;
  readonly encryptedSync: string;
  readonly output: string;
}

function newWorkspace(): Workspace {
  const dir = mkdtempSync(path.join(TEST_DIR, 'case-'));
  const ws = {
    dir,
    plain: path.join(dir, 'plain.txt'),
    encrypted: path.join(dir, 'encrypted.bin'),
    encryptedSync: path.join(dir, 'encrypted-sync.bin'),
    output: path.join(dir, 'not-created-yet', 'output.bin'),
  };
  writeFileSync(ws.plain, PLAINTEXT);
  writeFileSync(ws.encrypted, sealed.file);
  writeFileSync(ws.encryptedSync, sealed.fileSync);
  return ws;
}

/** Every path below `dir`, relative and sorted. */
function listTree(dir: string): string[] {
  return (readdirSync(dir, { recursive: true }) as string[]).sort();
}

// ---------------------------------------------------------------------------
// The methods under test
// ---------------------------------------------------------------------------

/** `[]` leaves the argument out; `[value]` passes it, whatever its type. */
type PasswordArgument = [] | [unknown];

/** Hand a value of any type to a parameter declared `password?: string`. */
const asPassword = (argument: PasswordArgument): [password?: string] =>
  argument as [password?: string];

interface PasswordMethod<M> {
  readonly name: string;
  readonly kdf: Derivation['kdf'];
  /** Call the method with valid arguments; resolve to what it produced. */
  readonly call: (
    cm: M,
    ws: Workspace,
    ...password: PasswordArgument
  ) => Promise<string | Uint8Array>;
  /** Encrypt methods: recover the plaintext of `call`'s result. */
  readonly open?: (
    cm: M,
    ws: Workspace,
    produced: string | Uint8Array,
    password: string
  ) => Promise<string>;
  /** Decrypt methods: the code a wrong password is reported under. */
  readonly wrongPasswordCode?: string;
}

const decode = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

/** The six methods both runtimes share. */
const SHARED_METHODS: ReadonlyArray<PasswordMethod<SharedManager>> = [
  {
    name: 'encryptText',
    kdf: 'argon2id',
    call: (cm, _ws, ...pw) => cm.encryptText(PLAINTEXT, ...asPassword(pw)),
    open: (cm, _ws, out, pw) => cm.decryptText(out as string, pw),
  },
  {
    name: 'decryptText',
    kdf: 'argon2id',
    call: (cm, _ws, ...pw) => cm.decryptText(sealed.text, ...asPassword(pw)),
    wrongPasswordCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'encryptBytes',
    kdf: 'argon2id',
    call: (cm, _ws, ...pw) =>
      cm.encryptBytes(PLAINTEXT_BYTES, ...asPassword(pw)),
    open: async (cm, _ws, out, pw) =>
      decode(await cm.decryptBytes(out as Uint8Array, pw)),
  },
  {
    name: 'decryptBytes',
    kdf: 'argon2id',
    call: async (cm, _ws, ...pw) =>
      decode(await cm.decryptBytes(sealed.bytes, ...asPassword(pw))),
    wrongPasswordCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'encryptContainer',
    kdf: 'argon2id',
    call: (cm, _ws, ...pw) =>
      cm.encryptContainer(PLAINTEXT_BYTES, ...asPassword(pw)),
    open: async (cm, _ws, out, pw) =>
      decode((await cm.decryptContainer(out as Uint8Array, pw)).data),
  },
  {
    name: 'decryptContainer',
    kdf: 'argon2id',
    call: async (cm, _ws, ...pw) =>
      decode(
        (await cm.decryptContainer(sealed.container, ...asPassword(pw))).data
      ),
    wrongPasswordCode: 'DECRYPTION_FAILED',
  },
];

/** The six Node-only ones: the sync text pair and the four file methods. */
const NODE_ONLY_METHODS: ReadonlyArray<PasswordMethod<NodeManager>> = [
  {
    name: 'encryptTextSync',
    kdf: 'pbkdf2',
    call: async (cm, _ws, ...pw) =>
      cm.encryptTextSync(PLAINTEXT, ...asPassword(pw)),
    open: async (cm, _ws, out, pw) => cm.decryptTextSync(out as string, pw),
  },
  {
    name: 'decryptTextSync',
    kdf: 'pbkdf2',
    call: async (cm, _ws, ...pw) =>
      cm.decryptTextSync(sealed.textSync, ...asPassword(pw)),
    wrongPasswordCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'encryptFile',
    kdf: 'argon2id',
    call: async (cm, ws, ...pw): Promise<Uint8Array> => {
      await cm.encryptFile(ws.plain, ws.output, ...asPassword(pw));
      return readFileSync(ws.output);
    },
    open: async (cm, ws, _out, pw): Promise<string> => {
      const opened = path.join(ws.dir, 'opened.txt');
      await cm.decryptFile(ws.output, opened, pw);
      return readFileSync(opened, 'utf8');
    },
  },
  {
    name: 'decryptFile',
    kdf: 'argon2id',
    call: async (cm, ws, ...pw): Promise<string> => {
      await cm.decryptFile(ws.encrypted, ws.output, ...asPassword(pw));
      return readFileSync(ws.output, 'utf8');
    },
    wrongPasswordCode: 'FILE_DECRYPTION_FAILED',
  },
  {
    name: 'encryptFileSync',
    kdf: 'pbkdf2',
    call: async (cm, ws, ...pw): Promise<Uint8Array> => {
      cm.encryptFileSync(ws.plain, ws.output, ...asPassword(pw));
      return readFileSync(ws.output);
    },
    open: async (cm, ws, _out, pw): Promise<string> => {
      const opened = path.join(ws.dir, 'opened.txt');
      cm.decryptFileSync(ws.output, opened, pw);
      return readFileSync(opened, 'utf8');
    },
  },
  {
    name: 'decryptFileSync',
    kdf: 'pbkdf2',
    call: async (cm, ws, ...pw): Promise<string> => {
      cm.decryptFileSync(ws.encryptedSync, ws.output, ...asPassword(pw));
      return readFileSync(ws.output, 'utf8');
    },
    wrongPasswordCode: 'SYNC_FILE_DECRYPTION_FAILED',
  },
];

const NODE_METHODS: ReadonlyArray<PasswordMethod<NodeManager>> = [
  ...SHARED_METHODS,
  ...NODE_ONLY_METHODS,
];

// ---------------------------------------------------------------------------
// Observation
// ---------------------------------------------------------------------------

interface Refusal {
  readonly type: string;
  readonly code: string;
}

interface Observation {
  /** `{ refused }` with the typed error, or `{ returned }` with the result. */
  readonly outcome:
    { readonly refused: Refusal } | { readonly returned: string | Uint8Array };
  readonly derivations: Derivation[];
  /** Paths that exist after the call and did not before. */
  readonly created: string[];
}

async function observe<M>(
  method: PasswordMethod<M>,
  cm: M,
  ws: Workspace,
  ...password: PasswordArgument
): Promise<Observation> {
  return observeCall(ws, () => method.call(cm, ws, ...password));
}

async function observeCall(
  ws: Workspace,
  call: () => Promise<string | Uint8Array>
): Promise<Observation> {
  const before = new Set(listTree(ws.dir));
  derivations = [];
  let outcome: Observation['outcome'];
  try {
    outcome = { returned: await call() };
  } catch (error) {
    // Anything but the library's own error type is a defect: let it surface.
    if (!(error instanceof CryptoError)) throw error;
    outcome = { refused: { type: error.type, code: error.code } };
  }
  return {
    outcome,
    derivations,
    created: listTree(ws.dir).filter(entry => !before.has(entry)),
  };
}

/** The whole observable result of a refusal that did no work. */
const refusedWithoutWork = (type: string, code: string): Observation => ({
  outcome: { refused: { type, code } },
  derivations: [],
  created: [],
});

const PASSWORD_REFUSED = refusedWithoutWork(
  CryptoErrorType.INVALID_INPUT,
  'INVALID_PASSWORD'
);

/** Falsy, so `password || defaultPassphrase` replaced each one silently. */
const FALSY_PASSWORDS: ReadonlyArray<readonly [string, unknown]> = [
  ["''", ''],
  ['null', null],
  ['0', 0],
  ['false', false],
  ['NaN', Number.NaN],
  ['0n', 0n],
];

/** Truthy but not strings. These were refused before the fix as well. */
const TRUTHY_NON_STRINGS: ReadonlyArray<readonly [string, unknown]> = [
  ['a number', 12345],
  ['true', true],
  ['an object', { password: OTHER }],
  ['an array', [OTHER]],
  ['a String object', Object(OTHER)],
];

/** `[method, label, value]` rows for `it.each`. */
function matrix<M>(
  methods: ReadonlyArray<PasswordMethod<M>>,
  values: ReadonlyArray<readonly [string, unknown]>
): Array<[string, string, PasswordMethod<M>, unknown]> {
  return methods.flatMap(method =>
    values.map(
      ([label, value]): [string, string, PasswordMethod<M>, unknown] => [
        method.name,
        label,
        method,
        value,
      ]
    )
  );
}

const rows = <M>(
  methods: ReadonlyArray<PasswordMethod<M>>
): Array<[string, PasswordMethod<M>]> =>
  methods.map((method): [string, PasswordMethod<M>] => [method.name, method]);

const holding = (): NodeManager =>
  new nodeModule.CryptoManager({ ...LOW_COST, defaultPassphrase: HELD });
const withoutDefault = (): NodeManager =>
  new nodeModule.CryptoManager(LOW_COST);
const browserHolding = (): BrowserManager =>
  new browserModule.CryptoManager({
    memoryCost: LOW_COST.memoryCost,
    timeCost: LOW_COST.timeCost,
    parallelism: LOW_COST.parallelism,
    defaultPassphrase: HELD,
  });

beforeAll(async () => {
  nodeModule.__resetArgon2ModuleCacheForTesting();
  const cm = holding();
  const plain = path.join(TEST_DIR, 'fixture.txt');
  const file = path.join(TEST_DIR, 'fixture.bin');
  const fileSync = path.join(TEST_DIR, 'fixture-sync.bin');
  writeFileSync(plain, PLAINTEXT);
  await cm.encryptFile(plain, file);
  cm.encryptFileSync(plain, fileSync);
  sealed = {
    text: await cm.encryptText(PLAINTEXT),
    textSync: cm.encryptTextSync(PLAINTEXT),
    bytes: await cm.encryptBytes(PLAINTEXT_BYTES),
    container: await cm.encryptContainer(PLAINTEXT_BYTES),
    file: readFileSync(file),
    fileSync: readFileSync(fileSync),
  };
});

beforeEach(() => {
  const realPbkdf2Sync = nodeCrypto.pbkdf2Sync;
  jest
    .spyOn(nodeCrypto, 'pbkdf2Sync')
    .mockImplementation((password, salt, iterations, keylen, digest) => {
      // The library hands over bytes and zeroes them right after the call, so
      // their text is taken here. `fatal`: other bytes than UTF-8 fail the test.
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
      derivations.push({
        kdf: 'pbkdf2',
        password: text.decode(password as Uint8Array),
      });
      return realPbkdf2Sync(password, salt, iterations, keylen, digest);
    });
});

afterEach(() => {
  jest.restoreAllMocks();
});

afterAll(() => {
  nodeModule.__resetArgon2ModuleCacheForTesting();
  rmSync(TEST_DIR, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------

describe('password argument on a manager that holds a defaultPassphrase', () => {
  it('covers every public encrypt/decrypt method that takes a password', () => {
    // encryptData / decryptData take a key, not a password.
    const names = [
      nodeModule.CryptoManager.prototype,
      Object.getPrototypeOf(nodeModule.CryptoManager.prototype) as object,
    ]
      .flatMap(prototype => Object.getOwnPropertyNames(prototype))
      .filter(name => /^(en|de)crypt/.test(name) && !/cryptData$/.test(name));

    expect([...new Set(names)].sort()).toEqual(
      NODE_METHODS.map(method => method.name).sort()
    );
  });

  describe('an explicit value that is not a usable password', () => {
    it.each(matrix(NODE_METHODS, FALSY_PASSWORDS))(
      '%s refuses %s without deriving a key or writing a file',
      async (_name, _label, method, value) => {
        expect(await observe(method, holding(), newWorkspace(), value)).toEqual(
          PASSWORD_REFUSED
        );
      }
    );

    it.each(matrix(NODE_METHODS, TRUTHY_NON_STRINGS))(
      '%s refuses %s without deriving a key or writing a file',
      async (_name, _label, method, value) => {
        expect(await observe(method, holding(), newWorkspace(), value)).toEqual(
          PASSWORD_REFUSED
        );
      }
    );

    it('is told how to select the default, and is not echoed back', async () => {
      const error = await holding()
        .decryptText(sealed.text, [OTHER] as unknown as string)
        .catch((caught: unknown) => caught);

      expect(error).toBeInstanceOf(CryptoError);
      const { message } = error as CryptoError;
      expect(message).toMatch(/omit the argument or pass undefined/i);
      expect(message).not.toContain(OTHER);
      expect(message).not.toContain(HELD);
    });
  });

  describe('an omitted password', () => {
    it.each(
      matrix(NODE_METHODS, [
        ['left out', []],
        ['undefined', [undefined]],
      ])
    )(
      '%s uses the held passphrase when it is %s',
      async (_name, _label, method, argument) => {
        const ws = newWorkspace();

        const seen = await observe(
          method,
          holding(),
          ws,
          ...(argument as PasswordArgument)
        );

        expect(seen.derivations).toEqual([{ kdf: method.kdf, password: HELD }]);
        if (!('returned' in seen.outcome)) {
          throw new Error(`refused: ${JSON.stringify(seen.outcome.refused)}`);
        }
        const plaintext = method.open
          ? await method.open(withoutDefault(), ws, seen.outcome.returned, HELD)
          : seen.outcome.returned;
        expect(plaintext).toBe(PLAINTEXT);
      }
    );
  });

  describe('an explicit usable password', () => {
    it.each(rows(NODE_METHODS.filter(method => method.open)))(
      '%s seals under it, not under the held passphrase',
      async (_name, method) => {
        const ws = newWorkspace();

        const seen = await observe(method, holding(), ws, OTHER);

        expect(seen.derivations).toEqual([
          { kdf: method.kdf, password: OTHER },
        ]);
        if (!('returned' in seen.outcome)) {
          throw new Error(`refused: ${JSON.stringify(seen.outcome.refused)}`);
        }
        expect(
          await method.open?.(
            withoutDefault(),
            ws,
            seen.outcome.returned,
            OTHER
          )
        ).toBe(PLAINTEXT);
      }
    );

    it.each(rows(NODE_METHODS.filter(method => !method.open)))(
      '%s fails when it is the wrong one, and never tries the held passphrase',
      async (_name, method) => {
        const seen = await observe(method, holding(), newWorkspace(), OTHER);

        expect(seen.outcome).toEqual({
          refused: {
            type: CryptoErrorType.DECRYPTION_FAILED,
            code: method.wrongPasswordCode,
          },
        });
        expect(seen.derivations).toEqual([
          { kdf: method.kdf, password: OTHER },
        ]);
        // The file methods create the output folder first; nothing goes in it.
        expect(
          seen.created.filter(entry => entry !== 'not-created-yet')
        ).toEqual([]);
      }
    );

    it.each(rows(NODE_METHODS.filter(method => method.open)))(
      '%s refuses a weak one instead of using the held passphrase',
      async (_name, method) => {
        expect(
          await observe(method, holding(), newWorkspace(), 'weak')
        ).toEqual(
          refusedWithoutWork(CryptoErrorType.INVALID_PASSWORD, 'WEAK_PASSWORD')
        );
      }
    );
  });
});

describe('password argument on a manager without a usable default', () => {
  it.each(rows(NODE_METHODS))(
    '%s refuses an omitted password',
    async (_name, method) => {
      expect(await observe(method, withoutDefault(), newWorkspace())).toEqual(
        PASSWORD_REFUSED
      );
    }
  );

  // The constructor's strength check is the only thing that rejects a default
  // that is not a string, and `skipPasswordValidation` turns that check off.
  it.each(rows(NODE_METHODS))(
    '%s refuses an omitted password when the stored default is not a string',
    async (_name, method) => {
      const cm = new nodeModule.CryptoManager({
        ...LOW_COST,
        defaultPassphrase: null as unknown as string,
        skipPasswordValidation: true,
      });

      expect(await observe(method, cm, newWorkspace())).toEqual(
        PASSWORD_REFUSED
      );
    }
  );

  it('says that a password or a default passphrase is needed', async () => {
    await expect(withoutDefault().encryptText(PLAINTEXT)).rejects.toThrow(
      'Password is required. Either provide a password parameter or set a default passphrase in the constructor.'
    );
  });
});

describe('file methods called with a progress callback', () => {
  type FileCall = (
    cm: NodeManager,
    ws: Workspace,
    output: string,
    password: string | undefined,
    progress?: (done: number, total: number) => void
  ) => Promise<void>;

  const FILE_CALLS: ReadonlyArray<readonly [string, FileCall]> = [
    [
      'encryptFile',
      (cm, ws, output, pw, progress): Promise<void> =>
        cm.encryptFile(ws.plain, output, pw, progress),
    ],
    [
      'decryptFile',
      (cm, ws, output, pw, progress): Promise<void> =>
        cm.decryptFile(ws.encrypted, output, pw, progress),
    ],
    [
      'encryptFileSync',
      async (cm, ws, output, pw, progress): Promise<void> =>
        cm.encryptFileSync(ws.plain, output, pw, progress),
    ],
    [
      'decryptFileSync',
      async (cm, ws, output, pw, progress): Promise<void> =>
        cm.decryptFileSync(ws.encryptedSync, output, pw, progress),
    ],
  ];

  it.each(FILE_CALLS)(
    '%s refuses null as a placeholder and reports no progress',
    async (_name, call) => {
      const ws = newWorkspace();
      const events: number[] = [];

      const seen = await observeCall(ws, async () => {
        await call(
          holding(),
          ws,
          ws.output,
          null as unknown as string,
          done => void events.push(done)
        );
        return 'completed';
      });

      expect(seen).toEqual(PASSWORD_REFUSED);
      expect(events).toEqual([]);
    }
  );

  it.each(FILE_CALLS)(
    '%s accepts undefined as the placeholder and reports progress to the end',
    async (_name, call) => {
      const ws = newWorkspace();
      const events: Array<[number, number]> = [];
      derivations = [];

      await call(
        holding(),
        ws,
        ws.output,
        undefined,
        (done, total) => void events.push([done, total])
      );

      expect(derivations.map(entry => entry.password)).toEqual([HELD]);
      const [done, total] = events.at(-1) ?? [];
      expect(total).toBeGreaterThan(0);
      expect(done).toBe(total);
    }
  );

  it.each(FILE_CALLS)(
    '%s leaves an existing output untouched when the password is empty',
    async (_name, call) => {
      const ws = newWorkspace();
      const outputDir = path.join(ws.dir, 'existing');
      const output = path.join(outputDir, 'output.bin');
      mkdirSync(outputDir);
      writeFileSync(output, 'previous content');

      const seen = await observeCall(ws, async () => {
        await call(holding(), ws, output, '');
        return 'completed';
      });

      expect(seen).toEqual(PASSWORD_REFUSED);
      expect(readFileSync(output, 'utf8')).toBe('previous content');
    }
  );
});

describe('order of validation errors when the password is empty', () => {
  type Attempt = (cm: NodeManager, ws: Workspace) => Promise<unknown>;

  /** A length past the GCM bound, without allocating 64 GiB. */
  const oversized = (): Uint8Array =>
    Object.defineProperty(new Uint8Array(1), 'length', {
      value: MAX_GCM_PLAINTEXT_BYTES + 1,
    });
  const notText = 5 as unknown as string;
  const notBytes = 'text' as unknown as Uint8Array;

  const EARLIER: ReadonlyArray<readonly [string, string, Attempt]> = [
    [
      'encryptText',
      'INVALID_TEXT',
      (cm): Promise<unknown> => cm.encryptText(notText, ''),
    ],
    [
      'decryptText',
      'INVALID_ENCRYPTED_TEXT',
      (cm): Promise<unknown> => cm.decryptText('', ''),
    ],
    [
      'encryptBytes',
      'INVALID_DATA',
      (cm): Promise<unknown> => cm.encryptBytes(notBytes, ''),
    ],
    [
      'encryptBytes',
      'DATA_TOO_LARGE_FOR_GCM',
      (cm): Promise<unknown> => cm.encryptBytes(oversized(), ''),
    ],
    [
      'decryptBytes',
      'INVALID_ENCRYPTED_DATA',
      (cm): Promise<unknown> => cm.decryptBytes(notBytes, ''),
    ],
    [
      'encryptContainer',
      'INVALID_DATA',
      (cm): Promise<unknown> => cm.encryptContainer(notBytes, ''),
    ],
    [
      'decryptContainer',
      'INVALID_ENCRYPTED_DATA',
      (cm): Promise<unknown> => cm.decryptContainer(notBytes, ''),
    ],
    [
      'encryptTextSync',
      'INVALID_TEXT',
      async (cm): Promise<unknown> => cm.encryptTextSync(notText, ''),
    ],
    [
      'decryptTextSync',
      'INVALID_ENCRYPTED_TEXT',
      async (cm): Promise<unknown> => cm.decryptTextSync('', ''),
    ],
    [
      'encryptFile',
      'MISSING_REQUIRED_PARAMS',
      (cm, ws): Promise<unknown> => cm.encryptFile(ws.plain, '', ''),
    ],
    [
      'decryptFile',
      'MISSING_REQUIRED_PARAMS',
      (cm, ws): Promise<unknown> => cm.decryptFile(ws.encrypted, '', ''),
    ],
    [
      'encryptFileSync',
      'MISSING_REQUIRED_PARAMS',
      async (cm, ws): Promise<unknown> => cm.encryptFileSync(ws.plain, '', ''),
    ],
    [
      'decryptFileSync',
      'MISSING_REQUIRED_PARAMS',
      async (cm, ws): Promise<unknown> =>
        cm.decryptFileSync(ws.encryptedSync, '', ''),
    ],
  ];

  it.each(EARLIER)(
    '%s still reports %s first',
    async (_name, code, attempt) => {
      const ws = newWorkspace();

      const seen = await observeCall(ws, async () => {
        await attempt(holding(), ws);
        return 'completed';
      });

      expect(seen).toEqual(
        refusedWithoutWork(CryptoErrorType.INVALID_INPUT, code)
      );
    }
  );

  const missing = (ws: Workspace): string => path.join(ws.dir, 'missing.bin');
  const garbage = new Uint8Array([1, 2, 3]);

  const LATER: ReadonlyArray<readonly [string, string, Attempt]> = [
    [
      'decryptText',
      'a malformed ciphertext',
      (cm): Promise<unknown> => cm.decryptText('AQID', ''),
    ],
    [
      'decryptBytes',
      'a malformed ciphertext',
      (cm): Promise<unknown> => cm.decryptBytes(garbage, ''),
    ],
    [
      'encryptContainer',
      'invalid metadata',
      (cm): Promise<unknown> =>
        cm.encryptContainer(PLAINTEXT_BYTES, '', {
          filename: 5 as unknown as string,
        }),
    ],
    [
      'decryptContainer',
      'a malformed container',
      (cm): Promise<unknown> => cm.decryptContainer(garbage, ''),
    ],
    [
      'decryptTextSync',
      'a malformed ciphertext',
      async (cm): Promise<unknown> => cm.decryptTextSync('AQID', ''),
    ],
    [
      'encryptFile',
      'a missing input file',
      (cm, ws): Promise<unknown> => cm.encryptFile(missing(ws), ws.output, ''),
    ],
    [
      'decryptFile',
      'a missing input file',
      (cm, ws): Promise<unknown> => cm.decryptFile(missing(ws), ws.output, ''),
    ],
    [
      'encryptFileSync',
      'a missing input file',
      async (cm, ws): Promise<unknown> =>
        cm.encryptFileSync(missing(ws), ws.output, ''),
    ],
    [
      'decryptFileSync',
      'a missing input file',
      async (cm, ws): Promise<unknown> =>
        cm.decryptFileSync(missing(ws), ws.output, ''),
    ],
  ];

  it.each(LATER)(
    '%s reports the password before %s',
    async (_name, _problem, attempt) => {
      const ws = newWorkspace();

      const seen = await observeCall(ws, async () => {
        await attempt(holding(), ws);
        return 'completed';
      });

      expect(seen).toEqual(PASSWORD_REFUSED);
    }
  );
});

describe('the browser manager follows the same rule', () => {
  it.each(matrix(SHARED_METHODS, FALSY_PASSWORDS))(
    '%s refuses %s without deriving a key',
    async (_name, _label, method, value) => {
      expect(
        await observe(method, browserHolding(), newWorkspace(), value)
      ).toEqual(PASSWORD_REFUSED);
    }
  );

  it.each(rows(SHARED_METHODS))(
    '%s uses the held passphrase when the password is omitted',
    async (_name, method) => {
      const ws = newWorkspace();
      const cm = browserHolding();

      const seen = await observe(method, cm, ws);

      expect(seen.derivations).toEqual([{ kdf: 'argon2id', password: HELD }]);
      if (!('returned' in seen.outcome)) {
        throw new Error(`refused: ${JSON.stringify(seen.outcome.refused)}`);
      }
      const plaintext = method.open
        ? await method.open(cm, ws, seen.outcome.returned, HELD)
        : seen.outcome.returned;
      expect(plaintext).toBe(PLAINTEXT);
    }
  );
});
