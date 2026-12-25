/**
 * One gate stands between a password and every key derivation.
 *
 * Passwords are normalised to Unicode NFC before a key is derived from them.
 * That has two weak points, and the gate refuses both before it normalises:
 *
 *  - Normalising a long run of characters that join the one before them can take
 *    time that grows with the square of the run, on the calling thread. A password
 *    of 100 KB can stop the process for seconds. Most of these characters are
 *    combining marks, and some are letters: see `joiningCharacters`.
 *  - A lone surrogate has no UTF-8 form. Every encoder writes U+FFFD for it, so
 *    passwords that differ only there would derive one key.
 *
 * How a refusal is proven to have cost nothing, without measuring time:
 *
 *  - Normalisation. `String.prototype.normalize` is replaced by a recorder that
 *    still normalises. A refused password never reaches it.
 *  - Key derivation. `argon2` (Node) and `hash-wasm` (browser build) are replaced
 *    by a cheap stand-in that records the password it is given, and `pbkdf2Sync`
 *    is spied on and still runs. The rows with an accepted password show exactly
 *    one derivation, so an empty record is not a broken recorder.
 *  - Files. The output file exists. The folder is compared byte for byte, before
 *    and after, so a temp file left behind or a changed output would show. None is
 *    made in between either: every file method derives before it opens one.
 *
 * The frozen vectors need the real key derivation. They are opened by a child
 * process on `dist/`: build first.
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
import fc from 'fast-check';
import { spawnSync } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import {
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { CryptoError, CryptoErrorType } from '../types';
import type { CryptoManagerOptions } from '../types';
import { sha256 } from '../utils';

// ---------------------------------------------------------------------------
// Recorders
// ---------------------------------------------------------------------------

interface Derivation {
  readonly kdf: 'argon2id' | 'pbkdf2';
  readonly password: unknown;
}

/** Every key derivation since the last reset, in order. */
let derivations: Derivation[] = [];
/** Every string that was normalised since the last reset, in order. */
let normalised: string[] = [];

/** A cheap KDF whose key depends on the password, encoded as UTF-8. */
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

const realPbkdf2Sync = nodeCrypto.pbkdf2Sync;
const realNormalize = String.prototype.normalize;

// ---------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------

const PASSWORD = 'an ordinary passphrase, long enough';

/** Five marks whose canonical combining classes fall: 240, 230, 220, 202, 10. */
const FALLING = ['\u0345', '\u0301', '\u0316', '\u0327', '\u05b0'];
/** A nonspacing, a spacing and an enclosing mark, and two beyond U+FFFF. */
const OTHER_MARKS = ['\u034f', '\u0903', '\u20dd', '\u{1d165}', '\u{1e8d0}'];

/**
 * Letters that join the one before them, though they are no marks: the first and
 * last vowel and final consonant of Hangul that do.
 */
const JOINING_LETTERS = ['\u1161', '\u1175', '\u11a8', '\u11c2'];
/** The two vowel signs of Kirat Rai that do, letters too. Unicode 16 added them. */
const VOWEL_SIGNS = ['\u{16d67}', '\u{16d68}'];
const VOWEL_SIGN = '\u{16d67}';
/** The Korean syllable `han`, as one character and as the three it stands for. */
const SYLLABLE = '\ud55c';
const SYLLABLE_IN_LETTERS = '\u1112\u1161\u11ab';

/** `count` marks: first all of the highest class, then the next ones. */
function fallingMarks(count: number): string {
  const each = Math.ceil(count / FALLING.length);
  return FALLING.map(mark => mark.repeat(each))
    .join('')
    .slice(0, count);
}

/** `count` marks of every kind, in turn. */
function mixedMarks(count: number): string {
  const all = [...FALLING, ...OTHER_MARKS];
  return Array.from({ length: count }, (_, i) => all[i % all.length]).join('');
}

const NOT_WELL_FORMED = 'PASSWORD_NOT_WELL_FORMED';
const TOO_MANY_MARKS = 'PASSWORD_TOO_MANY_COMBINING_MARKS';

/** Passwords with a lone surrogate. All meet the strength rules. */
const ILL_FORMED: ReadonlyArray<readonly [string, string]> = [
  ['a lone high surrogate at the start', `\ud800${PASSWORD}`],
  ['a lone high surrogate in the middle', `${PASSWORD}\udbff${PASSWORD}`],
  ['a lone high surrogate at the end', `${PASSWORD}\ud83d`],
  ['a lone low surrogate at the start', `\udc00${PASSWORD}`],
  ['a lone low surrogate in the middle', `${PASSWORD}\udfff${PASSWORD}`],
  ['a lone low surrogate at the end', `${PASSWORD}\udd10`],
  ['a surrogate pair in the wrong order', `${PASSWORD}\udd10\ud83d`],
];

/** `[label, password, code]`. All meet the strength rules. */
const REFUSED: ReadonlyArray<readonly [string, string, string]> = [
  ...ILL_FORMED.map(([label, password]): [string, string, string] => [
    label,
    password,
    NOT_WELL_FORMED,
  ]),
  [
    '129 combining marks at the start',
    `${fallingMarks(129)}${PASSWORD}`,
    TOO_MANY_MARKS,
  ],
  [
    '129 combining marks at the end',
    `${PASSWORD}${mixedMarks(129)}`,
    TOO_MANY_MARKS,
  ],
  [
    '129 combining marks beyond U+FFFF',
    `${PASSWORD}${'\u{1d165}'.repeat(129)}${PASSWORD}`,
    TOO_MANY_MARKS,
  ],
  [
    '129 letters that join the one before them',
    `${PASSWORD}${VOWEL_SIGN.repeat(129)}${PASSWORD}`,
    TOO_MANY_MARKS,
  ],
  [
    '128 combining marks and a Hangul vowel',
    `${PASSWORD}${fallingMarks(128)}\u1161`,
    TOO_MANY_MARKS,
  ],
  [
    'a lone surrogate behind 129 combining marks',
    `${PASSWORD}${fallingMarks(129)}\ud800`,
    NOT_WELL_FORMED,
  ],
];

const ACCEPTED: ReadonlyArray<readonly [string, string]> = [
  ['128 combining marks at the start', `${fallingMarks(128)}${PASSWORD}`],
  ['128 combining marks at the end', `${PASSWORD}${mixedMarks(128)}`],
  [
    '128 combining marks beyond U+FFFF',
    `${PASSWORD}${'\u{1d165}'.repeat(128)}`,
  ],
  [
    '128 combining marks, a letter and 128 more',
    `${PASSWORD}${fallingMarks(128)}x${fallingMarks(128)}`,
  ],
  [
    '128 letters that join the one before them',
    `${PASSWORD}${VOWEL_SIGN.repeat(128)}`,
  ],
  [
    '100 Korean syllables in 300 letters',
    `${SYLLABLE_IN_LETTERS.repeat(100)}: ${PASSWORD}`,
  ],
  ['valid surrogate pairs', `\u{1f510}${PASSWORD}\u{1f510}\u{10ffff}`],
  ['decomposed letters', `cafe\u0301, u\u0308ber: ${PASSWORD}`],
  // NFKC would turn these into `fi` and `2`, and old data would not open.
  ['a ligature and a superscript', `\ufb01ve\u00b2: ${PASSWORD}`],
];

/** `[label, password]`. The gate must refuse these before it normalises them. */
const ENDLESS: ReadonlyArray<readonly [string, string]> = [
  ['50,000 combining marks of falling classes', `a${fallingMarks(50_000)}`],
  ['50,000 letters that join the one before them', VOWEL_SIGN.repeat(50_000)],
  [
    'a Hangul vowel behind every 128 combining marks, 50,000 characters',
    `a${`${fallingMarks(128)}\u1161`.repeat(388)}`,
  ],
];

const isMark = /^\p{M}$/u;

/**
 * Every character that can join the one before it, asked of the `normalize` of
 * this runtime: whatever stands behind the first character of a decomposition that
 * composes again, and whatever decomposes into such a character first. All marks
 * are added, though many never join, because the gate counts them too. Between two
 * other characters nothing is sorted or composed, so the time that normalising
 * takes depends on how many of these stand in a row.
 */
function joiningCharacters(): Set<string> {
  const characters: string[] = [];
  for (let code = 0; code <= 0x10ffff; code++) {
    if (code === 0xd800) code = 0xe000;
    characters.push(String.fromCodePoint(code));
  }
  const decompose = (char: string): string[] => [
    ...realNormalize.call(char, 'NFD'),
  ];
  const composing = new Set<string>();
  for (const char of characters) {
    const [, ...rest] = decompose(char);
    if (
      rest.length > 0 &&
      realNormalize.call(decompose(char).join(''), 'NFC') === char
    ) {
      rest.forEach(part => composing.add(part));
    }
  }
  return new Set(
    characters.filter(
      char => isMark.test(char) || composing.has(decompose(char)[0] ?? '')
    )
  );
}

/** What the README tells the owner of data sealed by 1.10.0 or older to do. */
const recovered = (value: string): string =>
  value.replace(/\p{Surrogate}/gu, '\uFFFD');

// ---------------------------------------------------------------------------
// The methods under test
// ---------------------------------------------------------------------------

/** The derivation itself is a stand-in or cheap; only the plumbing matters. */
const LOW_COST = {
  memoryCost: 2 ** 14,
  timeCost: 1,
  parallelism: 1,
} as const;
const NODE_LOW_COST = { ...LOW_COST, pbkdf2Iterations: 1 } as const;

const nodeManager = (options: CryptoManagerOptions = {}): NodeManager =>
  new nodeModule.CryptoManager({ ...NODE_LOW_COST, ...options });
const browserManager = (options: CryptoManagerOptions = {}): BrowserManager =>
  new browserModule.CryptoManager({ ...LOW_COST, ...options });

const PLAINTEXT = 'what the password protects';
const PLAINTEXT_BYTES = new TextEncoder().encode(PLAINTEXT);
const PREVIOUS = 'what the output file held before';
const SALT = nodeCrypto.createHash('sha256').update('a fixed salt').digest();
const decode = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

const TEST_DIR = mkdtempSync(path.join(tmpdir(), 'password-gate-test-'));

interface Workspace {
  readonly dir: string;
  readonly plain: string;
  readonly encrypted: string;
  readonly encryptedSync: string;
  /** Exists, and holds {@link PREVIOUS}. */
  readonly output: string;
  readonly opened: string;
  readonly text: string;
  readonly textSync: string;
  readonly bytes: Uint8Array;
  readonly container: Uint8Array;
}

/** A private folder, with everything a decrypt method opens sealed by `cm`. */
async function newWorkspace(
  cm: NodeManager,
  password: string
): Promise<Workspace> {
  const dir = mkdtempSync(path.join(TEST_DIR, 'case-'));
  const file = (name: string): string => path.join(dir, name);
  writeFileSync(file('plain.txt'), PLAINTEXT);
  await cm.encryptFile(file('plain.txt'), file('async.bin'), password);
  cm.encryptFileSync(file('plain.txt'), file('sync.bin'), password);
  writeFileSync(file('output.bin'), PREVIOUS);
  return {
    dir,
    plain: file('plain.txt'),
    encrypted: file('async.bin'),
    encryptedSync: file('sync.bin'),
    output: file('output.bin'),
    opened: file('opened.txt'),
    text: await cm.encryptText(PLAINTEXT, password),
    textSync: cm.encryptTextSync(PLAINTEXT, password),
    bytes: await cm.encryptBytes(PLAINTEXT_BYTES, password),
    container: await cm.encryptContainer(PLAINTEXT_BYTES, password),
  };
}

interface GatedMethod<M> {
  readonly name: string;
  readonly kdf: Derivation['kdf'];
  readonly call: (cm: M, ws: Workspace, password: string) => Promise<unknown>;
  /** Encrypt methods: recover the plaintext of what `call` produced. */
  readonly open?: (
    cm: M,
    ws: Workspace,
    produced: unknown,
    password: string
  ) => Promise<string>;
}

const SHARED_METHODS: ReadonlyArray<GatedMethod<SharedManager>> = [
  {
    name: 'encryptText',
    kdf: 'argon2id',
    call: (cm, _ws, pw) => cm.encryptText(PLAINTEXT, pw),
    open: (cm, _ws, out, pw) => cm.decryptText(out as string, pw),
  },
  {
    name: 'decryptText',
    kdf: 'argon2id',
    call: (cm, ws, pw) => cm.decryptText(ws.text, pw),
  },
  {
    name: 'encryptBytes',
    kdf: 'argon2id',
    call: (cm, _ws, pw) => cm.encryptBytes(PLAINTEXT_BYTES, pw),
    open: async (cm, _ws, out, pw) =>
      decode(await cm.decryptBytes(out as Uint8Array, pw)),
  },
  {
    name: 'decryptBytes',
    kdf: 'argon2id',
    call: async (cm, ws, pw) => decode(await cm.decryptBytes(ws.bytes, pw)),
  },
  {
    name: 'encryptContainer',
    kdf: 'argon2id',
    call: (cm, _ws, pw) => cm.encryptContainer(PLAINTEXT_BYTES, pw),
    open: async (cm, _ws, out, pw) =>
      decode((await cm.decryptContainer(out as Uint8Array, pw)).data),
  },
  {
    name: 'decryptContainer',
    kdf: 'argon2id',
    call: async (cm, ws, pw) =>
      decode((await cm.decryptContainer(ws.container, pw)).data),
  },
];

const NODE_ONLY_METHODS: ReadonlyArray<GatedMethod<NodeManager>> = [
  {
    name: 'encryptTextSync',
    kdf: 'pbkdf2',
    call: async (cm, _ws, pw) => cm.encryptTextSync(PLAINTEXT, pw),
    open: async (cm, _ws, out, pw) => cm.decryptTextSync(out as string, pw),
  },
  {
    name: 'decryptTextSync',
    kdf: 'pbkdf2',
    call: async (cm, ws, pw) => cm.decryptTextSync(ws.textSync, pw),
  },
  {
    name: 'encryptFile',
    kdf: 'argon2id',
    call: (cm, ws, pw) => cm.encryptFile(ws.plain, ws.output, pw),
    open: async (cm, ws, _out, pw): Promise<string> => {
      await cm.decryptFile(ws.output, ws.opened, pw);
      return readFileSync(ws.opened, 'utf8');
    },
  },
  {
    name: 'decryptFile',
    kdf: 'argon2id',
    call: async (cm, ws, pw): Promise<string> => {
      await cm.decryptFile(ws.encrypted, ws.output, pw);
      return readFileSync(ws.output, 'utf8');
    },
  },
  {
    name: 'encryptFileSync',
    kdf: 'pbkdf2',
    call: async (cm, ws, pw) => cm.encryptFileSync(ws.plain, ws.output, pw),
    open: async (cm, ws, _out, pw): Promise<string> => {
      cm.decryptFileSync(ws.output, ws.opened, pw);
      return readFileSync(ws.opened, 'utf8');
    },
  },
  {
    name: 'decryptFileSync',
    kdf: 'pbkdf2',
    call: async (cm, ws, pw): Promise<string> => {
      cm.decryptFileSync(ws.encryptedSync, ws.output, pw);
      return readFileSync(ws.output, 'utf8');
    },
  },
];

/** These two return a key, so no plaintext can be compared. */
const KEY_METHODS: ReadonlyArray<GatedMethod<NodeManager>> = [
  {
    name: 'deriveKey',
    kdf: 'argon2id',
    call: (cm, _ws, pw) => cm.deriveKey(pw, SALT),
  },
  {
    name: 'deriveKeySync',
    kdf: 'pbkdf2',
    call: async (cm, _ws, pw) => cm.deriveKeySync(pw, SALT),
  },
];

const NODE_DATA_METHODS: ReadonlyArray<GatedMethod<NodeManager>> = [
  ...SHARED_METHODS,
  ...NODE_ONLY_METHODS,
];
const NODE_METHODS: ReadonlyArray<GatedMethod<NodeManager>> = [
  ...NODE_DATA_METHODS,
  ...KEY_METHODS,
];

/** `[method name, label, method, ...rest of the row]` for `it.each`. */
function matrix<M, R extends readonly unknown[]>(
  methods: ReadonlyArray<GatedMethod<M>>,
  values: ReadonlyArray<readonly [string, ...R]>
): Array<[string, string, GatedMethod<M>, ...R]> {
  return methods.flatMap(method =>
    values.map(([label, ...rest]): [string, string, GatedMethod<M>, ...R] => [
      method.name,
      label,
      method,
      ...rest,
    ])
  );
}

// ---------------------------------------------------------------------------
// Observation
// ---------------------------------------------------------------------------

interface Observation {
  readonly outcome:
    | { readonly refused: { readonly type: string; readonly code: string } }
    | { readonly returned: unknown };
  readonly derivations: Derivation[];
  /** How often the password was normalised. */
  readonly normalisations: number;
  /** The files that are new, gone or different after the call. */
  readonly changedFiles: string[];
}

/** Every file in `dir` with its content. */
const filesIn = (dir: string): Map<string, string> =>
  new Map(
    readdirSync(dir).map((name): [string, string] => [
      name,
      readFileSync(path.join(dir, name), 'base64'),
    ])
  );

async function observe<M>(
  method: GatedMethod<M>,
  cm: M,
  ws: Workspace,
  password: string
): Promise<Observation> {
  const before = filesIn(ws.dir);
  derivations = [];
  normalised = [];
  let outcome: Observation['outcome'];
  try {
    outcome = { returned: await method.call(cm, ws, password) };
  } catch (error) {
    // Anything but the library's own error type is a defect: let it surface.
    if (!(error instanceof CryptoError)) throw error;
    outcome = { refused: { type: error.type, code: error.code } };
  }
  const after = filesIn(ws.dir);
  return {
    outcome,
    derivations,
    normalisations: normalised.filter(value => value === password).length,
    changedFiles: [...new Set([...before.keys(), ...after.keys()])].filter(
      name => before.get(name) !== after.get(name)
    ),
  };
}

/** The whole observable result of a password the gate refuses. */
const refusedAtTheGate = (code: string): Observation => ({
  outcome: { refused: { type: CryptoErrorType.INVALID_INPUT, code } },
  derivations: [],
  normalisations: 0,
  changedFiles: [],
});

/** The error a call throws. Fails if it throws none. */
async function errorOf(call: () => unknown): Promise<CryptoError> {
  try {
    await call();
  } catch (error) {
    expect(error).toBeInstanceOf(CryptoError);
    return error as CryptoError;
  }
  throw new Error('the call was expected to throw');
}

/** Everything about an error that could end up in a log. */
const everythingSaid = (error: CryptoError): string =>
  [error.message, error.stack, JSON.stringify(error), String(error)].join('\n');

let workspace: Workspace;

beforeAll(async () => {
  nodeModule.__resetArgon2ModuleCacheForTesting();
  workspace = await newWorkspace(nodeManager(), PASSWORD);
});

beforeEach(() => {
  derivations = [];
  normalised = [];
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
  jest.spyOn(String.prototype, 'normalize').mockImplementation(function (
    this: string,
    form?: string
  ): string {
    normalised.push(String(this));
    return realNormalize.call(this, form);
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

describe('a password in front of a key derivation', () => {
  it('is tested on every public method that takes one', () => {
    // encryptData / decryptData take a key, not a password.
    const names = [
      nodeModule.CryptoManager.prototype,
      Object.getPrototypeOf(nodeModule.CryptoManager.prototype) as object,
    ]
      .flatMap(prototype => Object.getOwnPropertyNames(prototype))
      .filter(
        name =>
          /^(?:(?:en|de)crypt|deriveKey(?:Sync)?$)/.test(name) &&
          !/cryptData$/.test(name)
      );

    expect([...new Set(names)].sort()).toEqual(
      NODE_METHODS.map(method => method.name).sort()
    );
  });

  describe('the Node manager', () => {
    it.each(matrix(NODE_METHODS, REFUSED))(
      '%s refuses %s before it normalises it, derives a key or touches a file',
      async (_name, _label, method, password, code) => {
        expect(
          await observe(method, nodeManager(), workspace, password)
        ).toEqual(refusedAtTheGate(code));
      }
    );

    it.each(matrix(NODE_DATA_METHODS, ACCEPTED))(
      '%s accepts %s and derives one key from the NFC form',
      async (_name, _label, method, password) => {
        const cm = nodeManager();
        const ws = await newWorkspace(cm, password);

        const seen = await observe(method, cm, ws, password);

        expect(seen.derivations).toEqual([
          { kdf: method.kdf, password: realNormalize.call(password, 'NFC') },
        ]);
        expect(seen.normalisations).toBe(1);
        if (!('returned' in seen.outcome)) {
          throw new Error(`refused: ${JSON.stringify(seen.outcome.refused)}`);
        }
        expect(
          method.open
            ? await method.open(cm, ws, seen.outcome.returned, password)
            : seen.outcome.returned
        ).toBe(PLAINTEXT);
      }
    );

    it.each(matrix(KEY_METHODS, ACCEPTED))(
      '%s accepts %s and gives the same key for the NFC form',
      async (_name, _label, method, password) => {
        const nfc = realNormalize.call(password, 'NFC');

        const seen = await observe(method, nodeManager(), workspace, password);

        expect(seen.derivations).toEqual([{ kdf: method.kdf, password: nfc }]);
        expect(seen).toEqual(
          await observe(method, nodeManager(), workspace, nfc)
        );
      }
    );

    // One method for each place where a password is normalised. Without the gate
    // a call can take seconds, so the whole table would take minutes to fail.
    it.each(
      matrix(
        NODE_METHODS.filter(({ name }) =>
          ['encryptBytes', 'deriveKey', 'deriveKeySync'].includes(name)
        ),
        ENDLESS
      )
    )(
      '%s refuses %s without normalising them',
      async (_name, _label, method, password) => {
        expect(
          await observe(method, nodeManager(), workspace, password)
        ).toEqual(refusedAtTheGate(TOO_MANY_MARKS));
      },
      300_000
    );

    it('deriveKey looks at the password before it looks for an Argon2 provider', async () => {
      nodeModule.__resetArgon2ModuleCacheForTesting();
      const cm = nodeManager();

      const error = await errorOf(() => cm.deriveKey('\ud800', SALT));

      expect(error.code).toBe(NOT_WELL_FORMED);
      expect(await nodeModule.__peekArgon2ProviderForTesting()).toBeNull();
      // The control: a password that is accepted does load one.
      await cm.deriveKey(PASSWORD, SALT);
      expect(await nodeModule.__peekArgon2ProviderForTesting()).toBe('native');
    });

    it('still reports a weak password first when it encrypts, and an unusable salt first when it derives', async () => {
      const cm = nodeManager();
      const shortSalt = Buffer.alloc(8);

      expect((await errorOf(() => cm.encryptText('x', '\ud800'))).code).toBe(
        'WEAK_PASSWORD'
      );
      expect(
        (await errorOf(() => cm.deriveKey('\ud800', shortSalt))).code
      ).toBe('INVALID_SALT');
      expect(
        (await errorOf(() => cm.deriveKeySync('\ud800', shortSalt))).code
      ).toBe('INVALID_SALT');
      expect(derivations).toEqual([]);
    });
  });

  describe('the browser manager', () => {
    it.each(matrix(SHARED_METHODS, REFUSED))(
      '%s refuses %s before it normalises it or derives a key',
      async (_name, _label, method, password, code) => {
        expect(
          await observe(method, browserManager(), workspace, password)
        ).toEqual(refusedAtTheGate(code));
      }
    );

    it.each(matrix(SHARED_METHODS, ACCEPTED))(
      '%s accepts %s and derives one key from the NFC form',
      async (_name, _label, method, password) => {
        const ws = await newWorkspace(nodeManager(), password);
        const cm = browserManager();

        const seen = await observe(method, cm, ws, password);

        expect(seen.derivations).toEqual([
          { kdf: 'argon2id', password: realNormalize.call(password, 'NFC') },
        ]);
        if (!('returned' in seen.outcome)) {
          throw new Error(`refused: ${JSON.stringify(seen.outcome.refused)}`);
        }
        expect(
          method.open
            ? await method.open(cm, ws, seen.outcome.returned, password)
            : seen.outcome.returned
        ).toBe(PLAINTEXT);
      }
    );
  });

  describe('is judged by the characters that join the one before them', () => {
    let joining: Set<string>;
    beforeAll(() => {
      // The gate counts the vowel signs on a runtime that is older than they are.
      joining = new Set([...joiningCharacters(), ...VOWEL_SIGNS]);
    });
    /** What becomes of a password: a key, or the code of the refusal. */
    const answerTo = (cm: NodeManager, password: string): string => {
      try {
        cm.deriveKeySync(password, SALT);
        return 'derived';
      } catch (error) {
        return (error as CryptoError).code;
      }
    };

    it('and allows 128 in a row of every one that this runtime knows, not 129', () => {
      const cm = nodeManager();
      const hangul = Array.from(
        { length: 0x11c2 - 0x1161 + 1 },
        (_, i) => 0x1161 + i
      ).filter(code => code <= 0x1175 || code >= 0x11a8);

      // The control: the search did find the letters, not only the marks.
      expect(
        hangul.filter(code => !joining.has(String.fromCodePoint(code)))
      ).toEqual([]);
      expect(hangul).toHaveLength(21 + 27);
      // A newer Unicode version may add letters: add them to the gate as well.
      expect(
        [...joining]
          .filter(
            char =>
              answerTo(cm, `a${char.repeat(128)}a`) !== 'derived' ||
              answerTo(cm, `a${char.repeat(129)}a`) !== TOO_MANY_MARKS
          )
          .map(char => char.codePointAt(0)?.toString(16))
      ).toEqual([]);
    });

    it.each([
      ['a Hangul first consonant', '\u1112'],
      ['the character before the Hangul vowels that join', '\u1160'],
      ['the character behind them', '\u1176'],
      ['the character before the Hangul final consonants', '\u11a7'],
      ['the character behind them', '\u11c3'],
      ['the character before the vowel signs of Kirat Rai', '\u{16d66}'],
      ['the character behind them', '\u{16d69}'],
      ['a whole Korean syllable', SYLLABLE],
    ])('and does not count %s (%j)', (_what, char) => {
      const cm = nodeManager();

      expect(answerTo(cm, char.repeat(129))).toBe('derived');
      expect(answerTo(cm, `${char}${fallingMarks(128)}`.repeat(3))).toBe(
        'derived'
      );
      expect(answerTo(cm, `${char}${fallingMarks(129)}`)).toBe(TOO_MANY_MARKS);
    });

    it('and refused exactly when more than 128 of them are in a row, or when it is ill-formed', () => {
      const cm = nodeManager();
      /** The rule once more, one code point at a time. */
      const expected = (password: string): string => {
        let run = 0;
        let longest = 0;
        for (const char of password) {
          const code = char.codePointAt(0) ?? 0;
          if (code >= 0xd800 && code <= 0xdfff) return NOT_WELL_FORMED;
          run = joining.has(char) ? run + 1 : 0;
          longest = Math.max(longest, run);
        }
        return longest > 128 ? TOO_MANY_MARKS : 'derived';
      };
      const runs = fc
        .tuple(
          fc.constantFrom(
            ...[FALLING, OTHER_MARKS, JOINING_LETTERS, VOWEL_SIGNS].flat()
          ),
          fc.constantFrom(1, 63, 64, 65, 127, 128, 129)
        )
        .map(([char, count]) => char.repeat(count));
      // Two halves that meet make a valid pair.
      const half = fc.constantFrom('\ud83d', '\udd10');
      const other = fc.constantFrom(
        ...['a', '\u00e9', ' ', '\u200d', '\u{1f510}', SYLLABLE],
        // The neighbours of the letters that are counted.
        ...['\u1112', '\u1160', '\u1176', '\u11a7', '\u11c3', '\u{16d69}']
      );
      const seen = new Set<string>();

      fc.assert(
        fc.property(
          fc
            .array(
              fc.oneof(
                { weight: 6, arbitrary: runs },
                { weight: 4, arbitrary: other },
                { weight: 1, arbitrary: half }
              ),
              { minLength: 1, maxLength: 6 }
            )
            .map(parts => parts.join('')),
          password => {
            const answer = answerTo(cm, password);
            seen.add(answer);
            expect(answer).toBe(expected(password));
          }
        ),
        { numRuns: 500, seed: 0x5f15 }
      );
      expect([...seen].sort()).toEqual([
        NOT_WELL_FORMED,
        TOO_MANY_MARKS,
        'derived',
      ]);
    });
  });

  it.each([
    [NOT_WELL_FORMED, `${PASSWORD}\ud800`, /surrogate/i],
    [TOO_MANY_MARKS, `${PASSWORD}${fallingMarks(129)}`, /128.*combining mark/i],
  ])(
    'gets an error %s that names the rule and not the password',
    async (code, password, rule) => {
      const cm = nodeManager();
      for (const call of [
        (): unknown => cm.encryptText(PLAINTEXT, password),
        (): unknown => cm.decryptText(workspace.text, password),
        (): unknown => cm.decryptTextSync(workspace.textSync, password),
        (): unknown => cm.deriveKeySync(password, SALT),
      ]) {
        const error = await errorOf(call);

        expect(error.code).toBe(code);
        expect(error.message).toMatch(rule);
        expect(everythingSaid(error)).not.toContain(PASSWORD);
        expect(error.cause).toBeUndefined();
      }
    }
  );

  it('is normalised in one place of the source', () => {
    const src = path.join(process.cwd(), 'src');
    const places = readdirSync(src)
      .filter(name => name.endsWith('.ts'))
      .flatMap(name =>
        Array.from(
          readFileSync(path.join(src, name), 'utf8').matchAll(
            /(?<!\bpath)\.normalize\(/g
          ),
          () => name
        )
      );

    expect(places).toEqual(['core.ts']);
  });
});

describe('a v3 ciphertext sealed under a password that contains U+FFFD', () => {
  const COMMITTING = { keyCommitment: true, requireKeyCommitment: true };
  const passwordWith = (character: string): string =>
    `strong passphrase ${character} with a replacement character`;
  const sealing = passwordWith('\uFFFD');

  it.each([
    ['a lone high surrogate', passwordWith('\ud800')],
    ['a lone low surrogate', passwordWith('\udfff')],
  ])('does not open with %s in its place', async (_what, other) => {
    const ws = await newWorkspace(nodeManager(COMMITTING), sealing);
    const attempts: Array<[string, Observation, Observation]> = [];
    for (const method of NODE_DATA_METHODS.filter(entry => !entry.open)) {
      const cm = nodeManager(COMMITTING);
      attempts.push([
        `Node ${method.name}`,
        await observe(method, cm, ws, other),
        await observe(method, cm, ws, sealing),
      ]);
    }
    for (const method of SHARED_METHODS.filter(entry => !entry.open)) {
      const cm = browserManager(COMMITTING);
      attempts.push([
        `browser ${method.name}`,
        await observe(method, cm, ws, other),
        await observe(method, cm, ws, sealing),
      ]);
    }

    expect(attempts).toHaveLength(9);
    for (const [name, withOther, withSealing] of attempts) {
      expect([name, withOther]).toEqual([
        name,
        refusedAtTheGate(NOT_WELL_FORMED),
      ]);
      expect([name, withSealing.outcome]).toEqual([
        name,
        { returned: PLAINTEXT },
      ]);
    }
  });
});

describe.each([
  ['Node', nodeManager],
  ['browser', browserManager],
] as const)('constructing a %s manager', (_runtime, manager) => {
  describe('with a defaultPassphrase', () => {
    it.each(
      REFUSED.flatMap(([label, passphrase, code]) =>
        [false, true].map((skip): [string, boolean, string, string] => [
          label,
          skip,
          passphrase,
          code,
        ])
      )
    )(
      'refuses %s (skipPasswordValidation: %s)',
      async (_label, skipPasswordValidation, defaultPassphrase, code) => {
        const error = await errorOf(() =>
          manager({ defaultPassphrase, skipPasswordValidation })
        );

        expect({ type: error.type, code: error.code }).toEqual({
          type: CryptoErrorType.INVALID_INPUT,
          code,
        });
        expect(error.message).toMatch(/^defaultPassphrase /);
        expect(everythingSaid(error)).not.toContain(PASSWORD);
        expect(normalised).toEqual([]);
        expect(derivations).toEqual([]);
      }
    );

    it('judges the strength first, unless told to skip that', async () => {
      const defaultPassphrase = '\ud800';

      const judged = await errorOf(() => manager({ defaultPassphrase }));
      const skipped = await errorOf(() =>
        manager({ defaultPassphrase, skipPasswordValidation: true })
      );

      expect(judged.code).toBe('WEAK_PASSWORD');
      expect(skipped.code).toBe(NOT_WELL_FORMED);
    });

    it('leaves one that is assigned later to the first call, which refuses it', async () => {
      const cm = manager({ defaultPassphrase: PASSWORD });
      (cm as unknown as { defaultPassphrase: string }).defaultPassphrase =
        `${PASSWORD}\ud800`;

      const error = await errorOf(() => cm.encryptText(PLAINTEXT));

      expect(error.code).toBe(NOT_WELL_FORMED);
      expect(derivations).toEqual([]);
    });

    it.each(ACCEPTED)('accepts %s and uses it', async (_label, passphrase) => {
      const cm = manager({ defaultPassphrase: passphrase });

      const sealed = await cm.encryptText(PLAINTEXT);

      expect(derivations).toEqual([
        { kdf: 'argon2id', password: realNormalize.call(passphrase, 'NFC') },
      ]);
      expect(await manager().decryptText(sealed, passphrase)).toBe(PLAINTEXT);
    });

    it.each([
      ['null', null],
      ['a number', 12345],
      ['an array with a lone surrogate', ['\ud800']],
      ['an object that reads as one', { toString: (): string => '\ud800' }],
    ])(
      'leaves %s to the first call, which refuses it',
      async (_label, value) => {
        const cm = manager({
          defaultPassphrase: value as unknown as string,
          skipPasswordValidation: true,
        });

        const error = await errorOf(() => cm.encryptText(PLAINTEXT));

        expect({ type: error.type, code: error.code }).toEqual({
          type: CryptoErrorType.INVALID_INPUT,
          code: 'INVALID_PASSWORD',
        });
        expect(derivations).toEqual([]);
      }
    );
  });

  describe('with an aad', () => {
    it.each([
      ['a lone high surrogate at the start', '\ud800tenant'],
      ['a lone high surrogate in the middle', 'ten\udbffant'],
      ['a lone high surrogate at the end', 'tenant\ud83d'],
      ['a lone low surrogate at the start', '\udc00tenant'],
      ['a lone low surrogate in the middle', 'ten\udfffant'],
      ['a lone low surrogate at the end', 'tenant\udd10'],
    ])(
      'refuses %s, whatever skipPasswordValidation is',
      async (_label, aad) => {
        for (const skipPasswordValidation of [false, true]) {
          const error = await errorOf(() =>
            manager({ aad, skipPasswordValidation })
          );

          expect({ type: error.type, code: error.code }).toEqual({
            type: CryptoErrorType.INVALID_INPUT,
            code: 'INVALID_AAD',
          });
          expect(error.message).toMatch(/lone surrogate.*README/);
        }
      }
    );

    // The aad is not normalised, so a run of marks costs nothing.
    it.each([
      ['the default', undefined],
      ['an empty one', ''],
      ['an emoji', 'tenant \u{1f510}'],
      ['129 combining marks', `tenant${fallingMarks(129)}`],
    ])('accepts %s and binds the data to it', async (_label, aad) => {
      const options = aad === undefined ? {} : { aad };

      const sealed = await manager(options).encryptText(PLAINTEXT, PASSWORD);

      expect(await manager(options).decryptText(sealed, PASSWORD)).toBe(
        PLAINTEXT
      );
      expect(
        (
          await errorOf(() =>
            manager({ aad: 'tenant \uFFFD' }).decryptText(sealed, PASSWORD)
          )
        ).code
      ).toBe('DECRYPTION_FAILED');
    });
  });
});

it('the constructor does not call a gate that a subclass replaced', () => {
  const calls: string[] = [];
  class Replaced extends nodeModule.CryptoManager {
    protected override normalizePassword(password: string): string {
      calls.push(password);
      return super.normalizePassword(password);
    }
  }

  const cm = new Replaced({ ...NODE_LOW_COST, defaultPassphrase: PASSWORD });
  expect(calls).toEqual([]);

  // The control: every derivation does go through it.
  cm.encryptTextSync(PLAINTEXT);
  expect(calls).toEqual([PASSWORD]);
});

describe('data sealed by 1.10.0 or older with a lone surrogate', () => {
  it.each(ILL_FORMED)(
    'under a password with %s: the recovered password gives the old key',
    async (_label, password) => {
      // What 1.10.0 did: normalise the ill-formed string, then encode it.
      const asBefore = realNormalize.call(password, 'NFC');
      const cm = nodeManager();

      expect(cm.deriveKeySync(recovered(password), SALT)).toEqual(
        realPbkdf2Sync(asBefore, SALT, 1, 32, 'sha256')
      );
      expect(await cm.deriveKey(recovered(password), SALT)).toEqual(
        standInArgon2id(asBefore, SALT)
      );
    }
  );

  it('under a password: so it does with every real Argon2id provider', () => {
    const passwords = ILL_FORMED.map(([, password]) => ({
      asBefore: realNormalize.call(password, 'NFC'),
      recovered: recovered(password),
    }));

    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '--eval',
        `import crypto from 'node:crypto';
         const [, built, json] = process.argv;
         const passwords = JSON.parse(json);
         const { CryptoManager } = await import(built);
         const salt = Buffer.alloc(32, 5);
         const cost = { memoryCost: 8, timeCost: 1, parallelism: 1 };
         const find = name => import(name).catch(() => undefined);
         const native = await find('argon2');
         const wasm = await find('hash-wasm');
         const providers = {
           native: native && (password => native.default.hash(password,
             { ...cost, salt, type: 2, hashLength: 32, raw: true })),
           node: crypto.argon2Sync && (password => crypto.argon2Sync('argon2id',
             { message: password, nonce: salt, memory: 8, passes: 1, parallelism: 1, tagLength: 32 })),
           wasm: wasm && (password => wasm.argon2id({ password, salt,
             memorySize: 8, iterations: 1, parallelism: 1, hashLength: 32, outputType: 'binary' })),
         };
         const hex = bytes => Buffer.from(bytes).toString('hex');
         const cm = new CryptoManager(cost);
         const now = [];
         for (const { recovered } of passwords) now.push(hex(await cm.deriveKey(recovered, salt)));
         const before = {};
         for (const [name, derive] of Object.entries(providers)) {
           if (!derive) continue;
           before[name] = [];
           for (const { asBefore } of passwords) before[name].push(hex(await derive(asBefore)));
         }
         console.log(JSON.stringify({ now, before }));`,
        pathToFileURL(path.join(process.cwd(), 'dist', 'crypto-manager.js'))
          .href,
        // Lone surrogates survive the way there because JSON escapes them.
        JSON.stringify(passwords),
      ],
      // A guard against a hang, not a time limit: a busy host may be slow.
      { encoding: 'utf8', timeout: 240_000 }
    );

    expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
    const { now, before } = JSON.parse(stdout) as {
      now: string[];
      before: Record<string, string[]>;
    };
    expect(new Set(now).size).toBe(
      new Set(passwords.map(password => password.recovered)).size
    );
    expect(Object.keys(before).length).toBeGreaterThan(0);
    for (const [provider, keys] of Object.entries(before)) {
      expect([provider, keys]).toEqual([provider, now]);
    }
  }, 300_000);

  it('under such an aad: the recovered aad opens it', () => {
    const illFormed = 'tenant \ud800 of \udc00 old';
    const key = Buffer.alloc(32, 7);
    const iv = Buffer.alloc(12, 9);
    const cipher = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(new TextEncoder().encode(illFormed));
    const sealed = Buffer.concat([cipher.update(PLAINTEXT), cipher.final()]);
    const tag = cipher.getAuthTag();

    const opened = nodeManager({ aad: recovered(illFormed) }).decryptData(
      sealed,
      key,
      iv,
      tag
    );

    expect(opened.toString('utf8')).toBe(PLAINTEXT);
  });
});

describe('text that is not a password', () => {
  // Cutting a string can split an emoji, so these are not refused in 1.x.
  const cut = 'half an emoji: \ud83d';
  const replaced = 'half an emoji: \uFFFD';

  it('comes back, or is hashed, with U+FFFD for a lone surrogate', async () => {
    const cm = nodeManager();

    expect(
      await cm.decryptText(await cm.encryptText(cut, PASSWORD), PASSWORD)
    ).toBe(replaced);
    expect(
      cm.decryptTextSync(cm.encryptTextSync(cut, PASSWORD), PASSWORD)
    ).toBe(replaced);
    const { meta } = await cm.decryptContainer(
      await cm.encryptContainer(PLAINTEXT_BYTES, PASSWORD, {
        filename: cut,
        mime: cut,
      }),
      PASSWORD
    );
    expect(meta).toEqual({
      filename: replaced,
      mime: replaced,
      size: PLAINTEXT_BYTES.length,
    });
    expect(sha256(cut)).toBe(sha256(replaced));
  });
});

describe.each([
  ['Node', 'crypto-manager.js'],
  ['browser', 'crypto-manager.browser.js'],
])('the %s build', (_runtime, file) => {
  it('opens every frozen vector of v1, v2 and v3 with the real key derivation', () => {
    const fixtures = path.join(process.cwd(), 'src', '__tests__', 'fixtures');
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '--eval',
        `import { readFileSync } from 'node:fs';
         const [, built, v1AndV2, v3] = process.argv;
         const { CryptoManager } = await import(built);
         const read = file => JSON.parse(readFileSync(file, 'utf8'));
         const frozen = read(v1AndV2);
         const report = { v1: [], v2: [], v3: [] };
         for (const [format, vectors] of [['v1', frozen.vectors], ['v3', read(v3).vectors]]) {
           for (const { password, ciphertext, plaintext, aad } of vectors) {
             const cm = new CryptoManager(aad === undefined ? {} : { aad });
             report[format].push(await cm.decryptText(ciphertext, password) === plaintext);
           }
         }
         for (const { password, container, plaintextBase64url, meta } of frozen.containers) {
           const opened = await new CryptoManager()
             .decryptContainer(Buffer.from(container, 'base64url'), password);
           report.v2.push(
             Buffer.from(opened.data).toString('base64url') === plaintextBase64url &&
             opened.meta.filename === meta.filename && opened.meta.mime === meta.mime);
         }
         console.log(JSON.stringify(report));`,
        pathToFileURL(path.join(process.cwd(), 'dist', file)).href,
        path.join(fixtures, 'node-vectors.json'),
        path.join(fixtures, 'node-vectors-v3.json'),
      ],
      // A guard against a hang, not a time limit: a busy host may be slow.
      { encoding: 'utf8', timeout: 240_000 }
    );

    expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
    expect(JSON.parse(stdout)).toEqual({
      v1: Array(6).fill(true),
      v2: Array(4).fill(true),
      v3: Array(6).fill(true),
    });
  }, 300_000);
});
