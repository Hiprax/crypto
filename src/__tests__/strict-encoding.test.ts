/**
 * How many strings open the same ciphertext?
 *
 * A base64url decoder that skips what it does not know, stops at `=` and accepts
 * `+` and `/` reads one ciphertext from any number of different strings. The
 * text methods are that lenient by default, so that a ciphertext that was
 * line-wrapped or converted on its way still opens. An application that
 * recognises a ciphertext by its string, in a deny-list or a cache, is fooled
 * by it: anyone can write a used token in a new way, without the password.
 * `strictEncoding: true` makes the text methods accept only the exact string
 * that encrypting produced.
 *
 * How a refusal is proven to be about the spelling, and to have cost nothing:
 *
 *  - Every rewritten string is first shown to be a real alias: it differs from
 *    the original, decodes to the same bytes, and opens on a manager without the
 *    option.
 *  - `argon2` (Node) and `hash-wasm` (browser build) are replaced by a cheap
 *    stand-in that records each call, and `pbkdf2Sync` is spied on and still
 *    runs. The same records show exactly one derivation whenever a string is
 *    accepted, so an empty record is not a broken counter.
 *
 * The random bytes of the fixtures are pinned, so the strings are the same on
 * every run and always contain the characters a rewrite needs.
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
import { CryptoError, CryptoErrorType } from '../types';
import type { CryptoManagerOptions } from '../types';

// ---------------------------------------------------------------------------
// Key-derivation recorders
// ---------------------------------------------------------------------------

type Kdf = 'argon2id' | 'pbkdf2';

/** Every key derivation since the last reset, in order. */
let derivations: Kdf[] = [];

/** A cheap KDF whose key depends on the password. Returns a fresh buffer. */
function standInArgon2id(password: string, salt: Uint8Array): Buffer {
  derivations.push('argon2id');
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

// ---------------------------------------------------------------------------
// Managers
// ---------------------------------------------------------------------------

const PASSWORD = 'correct horse battery staple';
const WRONG_PASSWORD = 'incorrect zebra piano lantern';
const HEADER_LENGTH = 22;

/** The derivation itself is a stand-in or cheap; only the plumbing matters. */
const LOW_COST = {
  memoryCost: 2 ** 14,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 1000,
  legacyPbkdf2Iterations: 1000,
} as const;

/** `[]` leaves the option out; `[value]` passes it, whatever its type. */
type StrictEncoding = [] | [unknown];

/** A cast, so that a value the type forbids can be passed. */
const withStrictEncoding = (setting: StrictEncoding): CryptoManagerOptions =>
  ({
    ...LOW_COST,
    ...(setting.length === 0 ? {} : { strictEncoding: setting[0] }),
  }) as unknown as CryptoManagerOptions;

/** Every method that decrypts a string, on both builds. */
interface TextMethod {
  readonly name: string;
  readonly kdf: Kdf;
  readonly open: (
    setting: StrictEncoding,
    text: string,
    password?: string
  ) => Promise<string>;
}

const TEXT_METHODS: ReadonlyArray<TextMethod> = [
  {
    name: 'decryptText',
    kdf: 'argon2id',
    open: async (setting, text, password = PASSWORD) =>
      new nodeModule.CryptoManager(withStrictEncoding(setting)).decryptText(
        text,
        password
      ),
  },
  {
    name: 'decryptTextSync',
    kdf: 'pbkdf2',
    open: async (setting, text, password = PASSWORD) =>
      new nodeModule.CryptoManager(withStrictEncoding(setting)).decryptTextSync(
        text,
        password
      ),
  },
  {
    name: 'decryptText (browser build)',
    kdf: 'argon2id',
    open: async (setting, text, password = PASSWORD) =>
      new browserModule.CryptoManager(withStrictEncoding(setting)).decryptText(
        text,
        password
      ),
  },
];

const METHOD_ROWS = TEXT_METHODS.map((method): [string, TextMethod] => [
  method.name,
  method,
]);

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/**
 * A ciphertext is 82 bytes longer than its text, and base64 encodes three bytes
 * at a time. The three lengths cover every way the last group can end.
 */
const LENGTHS = {
  /** 172 bytes: the last character carries 2 data bits and 4 spare ones. */
  fourSpareBits: 90,
  /** 173 bytes: the last character carries 4 data bits and 2 spare ones. */
  twoSpareBits: 91,
  /** 174 bytes: whole groups only. */
  noSpareBits: 92,
} as const;
type LengthName = keyof typeof LENGTHS;
const LENGTH_NAMES = Object.keys(LENGTHS) as LengthName[];

const plaintextOf = (length: LengthName): string =>
  'one token, one string; '.repeat(8).slice(0, LENGTHS[length]);

/** What `encryptText` / `encryptTextSync` returned, by KDF and length. */
const canonical = {} as Record<Kdf, Record<LengthName, string>>;
/** The same with the header removed: a ciphertext from before version 1.0.0. */
const headerless = {} as Record<Kdf, string>;

/** What `text` decodes to. Newer Node versions skip a character above U+00FF. */
const bytesOf = (text: string): Buffer =>
  Buffer.from(
    text.replace(/[\u0100-\uffff]/g, unit =>
      String.fromCharCode(unit.charCodeAt(0) & 0xff)
    ),
    'base64url'
  );

/** Replaces `randomBytes` by a fixed sequence of different bytes. */
function pinRandomBytes(): void {
  let block = 0;
  const pinned = (size: number): Buffer => {
    const parts: Buffer[] = [];
    for (let have = 0; have < size; have += 32) {
      block += 1;
      parts.push(
        nodeCrypto.createHash('sha256').update(`pinned ${block}`).digest()
      );
    }
    return Buffer.concat(parts).subarray(0, size);
  };
  jest
    .spyOn(nodeCrypto, 'randomBytes')
    .mockImplementation(pinned as unknown as typeof nodeCrypto.randomBytes);
}

async function sealAll(cm: NodeManager): Promise<typeof canonical> {
  const sealed = { argon2id: {}, pbkdf2: {} } as typeof canonical;
  for (const length of LENGTH_NAMES) {
    const text = plaintextOf(length);
    sealed.argon2id[length] = await cm.encryptText(text, PASSWORD);
    sealed.pbkdf2[length] = cm.encryptTextSync(text, PASSWORD);
  }
  return sealed;
}

beforeAll(async () => {
  nodeModule.__resetArgon2ModuleCacheForTesting();
  pinRandomBytes();
  Object.assign(
    canonical,
    await sealAll(new nodeModule.CryptoManager(LOW_COST))
  );
  // Without header binding, what follows the header is a valid headerless one.
  const unbound = await sealAll(
    new nodeModule.CryptoManager({ ...LOW_COST, legacyHeaderAad: true })
  );
  for (const kdf of ['argon2id', 'pbkdf2'] as const) {
    headerless[kdf] = bytesOf(unbound[kdf].fourSpareBits)
      .subarray(HEADER_LENGTH)
      .toString('base64url');
  }
  jest.restoreAllMocks();
});

beforeEach(() => {
  const realPbkdf2Sync = nodeCrypto.pbkdf2Sync;
  jest
    .spyOn(nodeCrypto, 'pbkdf2Sync')
    .mockImplementation((password, salt, iterations, keylen, digest) => {
      derivations.push('pbkdf2');
      return realPbkdf2Sync(password, salt, iterations, keylen, digest);
    });
});

afterEach(() => {
  jest.restoreAllMocks();
});

afterAll(() => {
  nodeModule.__resetArgon2ModuleCacheForTesting();
});

// ---------------------------------------------------------------------------
// Other spellings of the same ciphertext
// ---------------------------------------------------------------------------

const ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** The next character of the alphabet: only the lowest bit of it changes. */
const flipLowestBit = (text: string): string =>
  text.slice(0, -1) + ALPHABET.charAt(ALPHABET.indexOf(text.slice(-1)) ^ 1);

const insertAt = (text: string, index: number, what: string): string =>
  text.slice(0, index) + what + text.slice(index);

interface Alias {
  readonly name: string;
  readonly length?: LengthName;
  readonly write: (text: string) => string;
}

const ALIASES: ReadonlyArray<Alias> = [
  { name: 'an inserted line break', write: t => insertAt(t, 40, '\n') },
  {
    name: 'inserted spaces and a tab',
    write: t => insertAt(insertAt(t, 80, ' \t'), 40, '  '),
  },
  {
    name: 'CRLF after every 76 characters',
    write: t => t.replace(/.{76}/g, '$&\r\n'),
  },
  { name: 'a leading space', write: t => ` ${t}` },
  { name: 'a trailing line break', write: t => `${t}\n` },
  { name: 'padding', write: t => `${t}==` },
  { name: 'other text after an =', write: t => `${t}=NOT-PART-OF-IT` },
  { name: '+ in place of one -', write: t => t.replace('-', '+') },
  { name: '/ in place of one _', write: t => t.replace('_', '/') },
  {
    name: 'standard base64, as versions up to 0.9.0 wrote it',
    write: t => bytesOf(t).toString('base64'),
  },
  {
    name: 'U+0141 in place of one A',
    write: t => t.replace('A', '\u0141'),
  },
  {
    name: 'an inserted zero-width space',
    write: t => insertAt(t, 40, '\u200b'),
  },
  { name: 'an inserted !', write: t => insertAt(t, 40, '!') },
  {
    name: 'one of 4 spare bits set in the last character',
    length: 'fourSpareBits',
    write: flipLowestBit,
  },
  {
    name: 'one of 2 spare bits set in the last character',
    length: 'twoSpareBits',
    write: flipLowestBit,
  },
  {
    name: 'one more character than whole bytes need',
    length: 'noSpareBits',
    write: t => `${t}A`,
  },
];

const ALIAS_ROWS = TEXT_METHODS.flatMap(method =>
  ALIASES.map((alias): [string, string, TextMethod, Alias] => [
    method.name,
    alias.name,
    method,
    alias,
  ])
);

/** An alias, with the string and the text it stands for. */
function writeAlias(
  method: TextMethod,
  alias: Alias
): { original: string; rewritten: string; plaintext: string } {
  const length = alias.length ?? 'fourSpareBits';
  const original = canonical[method.kdf][length];
  return {
    original,
    rewritten: alias.write(original),
    plaintext: plaintextOf(length),
  };
}

// ---------------------------------------------------------------------------
// Observation
// ---------------------------------------------------------------------------

interface Observation {
  readonly outcome:
    | { readonly returned: string }
    | { readonly refused: { readonly type: string; readonly code: string } };
  readonly derivations: Kdf[];
}

async function observe(call: () => Promise<string>): Promise<Observation> {
  derivations = [];
  let outcome: Observation['outcome'];
  try {
    outcome = { returned: await call() };
  } catch (error) {
    // Anything but the library's own error type is a defect: let it surface.
    if (!(error instanceof CryptoError)) throw error;
    outcome = { refused: { type: error.type, code: error.code } };
  }
  return { outcome, derivations };
}

const opened = (method: TextMethod, plaintext: string): Observation => ({
  outcome: { returned: plaintext },
  derivations: [method.kdf],
});

const refusedWithoutWork = (code: string): Observation => ({
  outcome: { refused: { type: CryptoErrorType.INVALID_INPUT, code } },
  derivations: [],
});

// ---------------------------------------------------------------------------

describe('a ciphertext string written in another way', () => {
  it('covers every public method that decrypts a string', () => {
    const names = [
      nodeModule.CryptoManager.prototype,
      Object.getPrototypeOf(nodeModule.CryptoManager.prototype) as object,
    ]
      .flatMap(prototype => Object.getOwnPropertyNames(prototype))
      .filter(name => /^decrypt.*Text/.test(name));

    expect([...new Set(names)].sort()).toEqual(
      [...new Set(TEXT_METHODS.map(({ name }) => name.split(' ')[0]))].sort()
    );
  });

  it.each(ALIAS_ROWS)(
    '%s with strictEncoding refuses %s before deriving a key',
    async (_name, _alias, method, alias) => {
      const { rewritten } = writeAlias(method, alias);

      expect(await observe(() => method.open([true], rewritten))).toEqual(
        refusedWithoutWork('INVALID_BASE64URL')
      );
    }
  );

  it.each(ALIAS_ROWS)(
    '%s without strictEncoding opens %s',
    async (_name, _alias, method, alias) => {
      const { original, rewritten, plaintext } = writeAlias(method, alias);
      // The premise of the test above: another string, the same ciphertext.
      expect(rewritten).not.toBe(original);
      expect(bytesOf(rewritten).equals(bytesOf(original))).toBe(true);

      const settings: StrictEncoding[] = [[], [false], [undefined]];
      for (const setting of settings) {
        expect(await observe(() => method.open(setting, rewritten))).toEqual(
          opened(method, plaintext)
        );
      }
    }
  );

  it.each(METHOD_ROWS)(
    '%s names the option in the error and does not repeat the input',
    async (_name, method) => {
      const rewritten = `${canonical[method.kdf].fourSpareBits}=`;

      const error: unknown = await method
        .open([true], rewritten)
        .catch((caught: unknown) => caught);

      expect(error).toBeInstanceOf(CryptoError);
      const { message, cause } = error as CryptoError;
      expect(message).toContain('strictEncoding');
      expect(message).not.toContain(rewritten.slice(0, 16));
      expect(cause).toBeUndefined();
    }
  );
});

describe('the exact string that encrypting produced', () => {
  it.each(
    TEXT_METHODS.flatMap(method =>
      LENGTH_NAMES.map((length): [string, LengthName, TextMethod] => [
        method.name,
        length,
        method,
      ])
    )
  )(
    '%s opens it with and without strictEncoding (%s)',
    async (_name, length, method) => {
      const settings: StrictEncoding[] = [[true], [false], []];
      for (const setting of settings) {
        expect(
          await observe(() =>
            method.open(setting, canonical[method.kdf][length])
          )
        ).toEqual(opened(method, plaintextOf(length)));
      }
    }
  );

  it.each(METHOD_ROWS)(
    '%s with strictEncoding opens a headerless one too',
    async (_name, method) => {
      expect(
        await observe(() => method.open([true], headerless[method.kdf]))
      ).toEqual(opened(method, plaintextOf('fourSpareBits')));
    }
  );

  it.each(METHOD_ROWS)(
    '%s with strictEncoding still reports a wrong password as DECRYPTION_FAILED',
    async (_name, method) => {
      expect(
        await observe(() =>
          method.open(
            [true],
            canonical[method.kdf].fourSpareBits,
            WRONG_PASSWORD
          )
        )
      ).toEqual({
        outcome: {
          refused: {
            type: CryptoErrorType.DECRYPTION_FAILED,
            code: 'DECRYPTION_FAILED',
          },
        },
        derivations: [method.kdf],
      });
    }
  );

  it('is what a strict manager produces itself, on both builds', async () => {
    const options = withStrictEncoding([true]);
    const node = new nodeModule.CryptoManager(options);
    const browser = new browserModule.CryptoManager(options);
    const text = plaintextOf('twoSpareBits');

    expect(
      await browser.decryptText(
        await node.encryptText(text, PASSWORD),
        PASSWORD
      )
    ).toBe(text);
    expect(
      await node.decryptText(
        await browser.encryptText(text, PASSWORD),
        PASSWORD
      )
    ).toBe(text);
    expect(
      node.decryptTextSync(node.encryptTextSync(text, PASSWORD), PASSWORD)
    ).toBe(text);
  });
});

describe('a value that is not a ciphertext string', () => {
  it.each(
    TEXT_METHODS.flatMap(method =>
      (
        [
          ["''", ''],
          ['null', null],
          ['a number', 42],
          ['bytes', new Uint8Array(100)],
        ] as ReadonlyArray<readonly [string, unknown]>
      ).map(([label, value]): [string, string, TextMethod, unknown] => [
        method.name,
        label,
        method,
        value,
      ])
    )
  )(
    '%s with strictEncoding reports %s as INVALID_ENCRYPTED_TEXT',
    async (_name, _label, method, value) => {
      expect(await observe(() => method.open([true], value as string))).toEqual(
        refusedWithoutWork('INVALID_ENCRYPTED_TEXT')
      );
    }
  );
});

describe('the strictEncoding option', () => {
  const MANAGERS = [
    ['Node', nodeModule.CryptoManager],
    ['browser', browserModule.CryptoManager],
  ] as const;

  /** Quietly reading one of these as "off" would leave the caller unprotected. */
  const NOT_BOOLEANS: ReadonlyArray<readonly [string, unknown]> = [
    ["'yes'", 'yes'],
    ["'true'", 'true'],
    ["'false'", 'false'],
    ["''", ''],
    ['1', 1],
    ['0', 0],
    ['null', null],
    ['an object', {}],
    ['a Boolean object', Object(true)],
  ];

  it.each(
    MANAGERS.flatMap(([build, Manager]) =>
      NOT_BOOLEANS.map(
        ([label, value]) => [build, label, Manager, value] as const
      )
    )
  )(
    'makes the %s constructor refuse %s with INVALID_STRICT_ENCODING',
    (_build, _label, Manager, value) => {
      let outcome: unknown = 'constructed';
      try {
        new Manager(withStrictEncoding([value]));
      } catch (error) {
        outcome = error;
      }

      expect(outcome).toBeInstanceOf(CryptoError);
      expect(outcome).toMatchObject({
        type: CryptoErrorType.INVALID_INPUT,
        code: 'INVALID_STRICT_ENCODING',
        message: 'strictEncoding must be a boolean',
      });
    }
  );
});
