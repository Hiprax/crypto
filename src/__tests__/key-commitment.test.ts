/**
 * One ciphertext, one password (SF-03).
 *
 * AES-GCM does not commit to its key. Whoever knows two passwords can build one
 * ciphertext that authenticates under both, and a service that decrypts what
 * strangers send it then tests two guesses with one attempt. Format v3 closes
 * this: next to the ciphertext it stores a MAC of everything in front of it under
 * the key derived from the password, and that MAC is checked before anything is
 * decrypted.
 *
 * How the cases are built:
 *
 *  - The two-password ciphertext is made here, from the published algebra of GCM
 *    (NIST SP 800-38D). It is not a stored blob, so it is shown to work each time:
 *    a manager without the new options opens it under both passwords.
 *  - The v3 ciphertexts the library is compared with are put together here from
 *    `node:crypto` alone, with the labels and the header written out as literals.
 *    A constant of the library that changed would not go unnoticed.
 *  - The Argon2id providers of both builds are a cheap stand-in that counts its
 *    calls. Its key depends on the password, the salt and the costs. Which key a
 *    password gives is not what is tested here, only whether one is derived.
 *  - "Without decrypting" is counted as well: `createDecipheriv` in Node and
 *    `subtle.decrypt` in the browser build.
 *  - The synchronous and the file methods exist in Node only and have a part of
 *    their own at the end. PBKDF2 is the real one there, at one iteration. A
 *    temporary file is counted when it is opened: afterwards the folder looks the
 *    same whether none was made or one was deleted again.
 */
import {
  afterAll,
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  jest,
} from '@jest/globals';
import nodeCrypto from 'node:crypto';
import * as realFs from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { open as openHandle } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';

// ---------------------------------------------------------------------------
// The key derivation stand-in
// ---------------------------------------------------------------------------

interface Costs {
  readonly memoryCost: number;
  readonly timeCost: number;
  readonly parallelism: number;
}

let kdfCalls = 0;

/** What the stand-in derives; calling this directly is not counted. */
function keyOf(password: string, salt: Uint8Array, costs: Costs): Buffer {
  const { memoryCost, timeCost, parallelism } = costs;
  return nodeCrypto
    .createHash('sha256')
    .update(`${password}|${memoryCost}|${timeCost}|${parallelism}|`)
    .update(salt)
    .digest();
}

jest.unstable_mockModule('argon2', () => ({
  argon2id: 2,
  hash: async (
    password: string,
    options: Costs & { salt: Uint8Array }
  ): Promise<Buffer> => {
    kdfCalls += 1;
    return keyOf(password, options.salt, options);
  },
}));
jest.unstable_mockModule('hash-wasm', () => ({
  argon2id: async (options: {
    password: string;
    salt: Uint8Array;
    memorySize: number;
    iterations: number;
    parallelism: number;
  }): Promise<Uint8Array> => {
    kdfCalls += 1;
    return new Uint8Array(
      keyOf(options.password, options.salt, {
        memoryCost: options.memorySize,
        timeCost: options.iterations,
        parallelism: options.parallelism,
      })
    );
  },
}));

// ---------------------------------------------------------------------------
// The file system: the real one, with a count of the temporary files opened and
// two switches that make it fail
// ---------------------------------------------------------------------------

let tempFiles = 0;
/** When set, writing plaintext to a temporary file fails with this. */
let writeFailure: Error | null = null;
/** When set, the synchronous methods fail with this when they read a body. */
let readFailure: Error | null = null;

jest.unstable_mockModule('node:fs', () => ({
  ...realFs,
  createWriteStream: (
    ...args: Parameters<typeof realFs.createWriteStream>
  ): realFs.WriteStream => {
    tempFiles += 1;
    const stream = realFs.createWriteStream(...args);
    const failure = writeFailure;
    if (failure !== null) {
      stream._write = (_chunk, _encoding, callback): void => callback(failure);
    }
    return stream;
  },
  openSync: (...args: Parameters<typeof realFs.openSync>): number => {
    if (args[1] === 'wx') tempFiles += 1;
    return realFs.openSync(...args);
  },
  writeFileSync: (...args: Parameters<typeof realFs.writeFileSync>): void => {
    if (writeFailure !== null) throw writeFailure;
    realFs.writeFileSync(...args);
  },
  readSync: (
    fd: number,
    buffer: Buffer,
    offset: number,
    length: number,
    position: number
  ): number => {
    // The front is read from 0 and the tag has 16 bytes.
    if (readFailure !== null && position > 0 && length !== 16) {
      throw readFailure;
    }
    return realFs.readSync(fd, buffer, offset, length, position);
  },
}));

const { CryptoManager: NodeCryptoManager } = await import('../crypto-manager');
const { CryptoManager: BrowserCryptoManager } =
  await import('../crypto-manager.browser');
const { CryptoError } = await import('../types');

type Options = NonNullable<ConstructorParameters<typeof NodeCryptoManager>[0]>;
type Manager = Pick<
  InstanceType<typeof NodeCryptoManager>,
  | 'encryptBytes'
  | 'decryptBytes'
  | 'encryptText'
  | 'decryptText'
  | 'encryptContainer'
  | 'decryptContainer'
  | 'inspectHeader'
>;

/** The builds that share the in-memory methods. */
const BUILDS: ReadonlyArray<{
  build: string;
  make: (options: Options) => Manager;
}> = [
  { build: 'Node', make: options => new NodeCryptoManager(options) },
  { build: 'browser', make: options => new BrowserCryptoManager(options) },
];

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/** Kept from before the spies, so that a fixture does not count as a call. */
const realPbkdf2Sync = nodeCrypto.pbkdf2Sync;

const PASSWORD = 'correct horse battery staple';
const SECOND = 'incorrect zebra piano lantern';
const THIRD = 'neither of the two passwords above';
const DEFAULT_AAD = 'secure-crypto-tool-v2';

/** The cheapest costs the format allows, which is what an attacker would pick. */
const COSTS: Costs = { memoryCost: 8, timeCost: 1, parallelism: 1 };

const COMMITTING = { ...COSTS, keyCommitment: true } as Options;
const REQUIRING = { ...COMMITTING, requireKeyCommitment: true } as Options;

const PLAINTEXT = Buffer.from(
  'long enough for a v1 body to be as long as the smallest v3 one'
);

const SALT_AT = 22;
const IV_AT = SALT_AT + 32;
const COMMITMENT_AT = IV_AT + 12;
const TAG_AT = COMMITMENT_AT + 32;
const BODY_AT = TAG_AT + 16;

/** An Argon2id header, field by field. */
function header(version: number, costs: Costs = COSTS): Buffer {
  const bytes = Buffer.from(
    '48504352000000000000000000000000000000000000',
    'hex'
  );
  bytes.writeUInt8(version, 4);
  bytes.writeUInt32BE(costs.memoryCost, 6);
  bytes.writeUInt32BE(costs.timeCost, 10);
  bytes.writeUInt16BE(costs.parallelism, 14);
  return bytes;
}

/** A PBKDF2 header, field by field. */
function pbkdf2Header(version: number, iterations = 1): Buffer {
  const bytes = Buffer.from(
    '48504352000100000000000000000000000000000000',
    'hex'
  );
  bytes.writeUInt8(version, 4);
  bytes.writeUInt32BE(iterations, 6);
  return bytes;
}

/** A key derivation with its costs: the header it has and the key it gives. */
interface Kdf {
  readonly header: (version: number) => Buffer;
  readonly key: (password: string, salt: Uint8Array) => Buffer;
}
const argon2id = (costs: Costs = COSTS): Kdf => ({
  header: version => header(version, costs),
  key: (password, salt) => keyOf(password, salt, costs),
});
const pbkdf2 = (iterations = 1): Kdf => ({
  header: version => pbkdf2Header(version, iterations),
  key: (password, salt) =>
    realPbkdf2Sync(password, salt, iterations, 32, 'sha256'),
});

/** Where the tag goes: before the ciphertext in memory, behind it in a file. */
type Layout = 'text' | 'file';
const arrange = (
  layout: Layout,
  front: Uint8Array,
  tag: Uint8Array,
  ciphertext: Uint8Array
): Buffer =>
  Buffer.concat(
    layout === 'text' ? [front, tag, ciphertext] : [front, ciphertext, tag]
  );

const hmac = (key: Uint8Array, ...parts: Uint8Array[]): Buffer =>
  nodeCrypto.createHmac('sha256', key).update(Buffer.concat(parts)).digest();

/** The AES key of a v3 ciphertext, from the derived key. */
const encryptionKey = (derived: Uint8Array): Buffer =>
  hmac(derived, Buffer.from('@hiprax/crypto v3 enc\x01', 'latin1'));

/** The commitment field of a v3 ciphertext. */
const commitmentFor = (
  derived: Uint8Array,
  front: Uint8Array,
  aad: string
): Buffer =>
  hmac(
    derived,
    Buffer.from('@hiprax/crypto v3 commit\x00', 'latin1'),
    front,
    Buffer.from(aad)
  );

function gcm(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): { ciphertext: Buffer; tag: Buffer } {
  const cipher = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { ciphertext, tag: cipher.getAuthTag() };
}

interface SealOptions {
  readonly password?: string;
  readonly plaintext?: Uint8Array;
  readonly aad?: string;
  readonly kdf?: Kdf;
  readonly layout?: Layout;
  readonly salt?: Uint8Array;
  readonly iv?: Uint8Array;
}

/** A v3 ciphertext, made from the format's description. */
function sealV3(options: SealOptions = {}): Buffer {
  const {
    password = PASSWORD,
    plaintext = PLAINTEXT,
    aad = DEFAULT_AAD,
    kdf = argon2id(),
    layout = 'text',
    salt = nodeCrypto.randomBytes(32),
    iv = nodeCrypto.randomBytes(12),
  } = options;
  const derived = kdf.key(password, salt);
  const front = Buffer.concat([kdf.header(3), salt, iv]);
  const { ciphertext, tag } = gcm(
    encryptionKey(derived),
    iv,
    plaintext,
    Buffer.concat([Buffer.from(aad), kdf.header(3)])
  );
  return arrange(
    layout,
    Buffer.concat([front, commitmentFor(derived, front, aad)]),
    tag,
    ciphertext
  );
}

/**
 * The v1 layout behind a header of the given version, or (`null`) behind none,
 * which is v0. The header, if there is one, is authenticated as v1 does it.
 */
function sealWithoutCommitment(
  version: number | null,
  kdf: Kdf = argon2id(),
  layout: Layout = 'text',
  salt: Buffer = nodeCrypto.randomBytes(32)
): Buffer {
  const front = version === null ? Buffer.alloc(0) : kdf.header(version);
  const iv = nodeCrypto.randomBytes(12);
  const { ciphertext, tag } = gcm(
    kdf.key(PASSWORD, salt),
    iv,
    PLAINTEXT,
    Buffer.concat([Buffer.from(DEFAULT_AAD), front])
  );
  return arrange(layout, Buffer.concat([front, salt, iv]), tag, ciphertext);
}

/** A salt that starts like a v3 header, but with a KDF id that does not exist. */
const UNREADABLE_SALT = Buffer.concat([
  Buffer.from('4850435203ff', 'hex'),
  Buffer.alloc(26, 0x5a),
]);

// ---------------------------------------------------------------------------
// One ciphertext for two keys. GF(2^128) as in NIST SP 800-38D, section 6.3,
// with a block read as a big-endian integer.
// ---------------------------------------------------------------------------

const REDUCTION = 0xe1n << 120n;
/** The multiplicative identity: only the leftmost bit is set. */
const ONE = 1n << 127n;

function multiply(x: bigint, y: bigint): bigint {
  let product = 0n;
  let v = y;
  for (let bit = 127n; bit >= 0n; bit -= 1n) {
    if ((x >> bit) & 1n) product ^= v;
    v = v & 1n ? (v >> 1n) ^ REDUCTION : v >> 1n;
  }
  return product;
}

/** a^(2^128 - 2), the inverse of `a` in a field of 2^128 elements. */
function inverse(a: bigint): bigint {
  let result = ONE;
  let power = a;
  for (let i = 1; i < 128; i += 1) {
    power = multiply(power, power);
    result = multiply(result, power);
  }
  return result;
}

const toInteger = (block: Uint8Array): bigint =>
  BigInt(`0x${Buffer.from(block).toString('hex')}`);
const toBlock = (value: bigint): Buffer =>
  Buffer.from(value.toString(16).padStart(32, '0'), 'hex');

/**
 * A one-block ciphertext and a tag that AES-256-GCM accepts under both keys.
 *
 * For one block X the tag is `M ^ A*H^2 ^ X*H^2 ^ L*H`: M is the encrypted
 * counter block, H the hash key, A the hash of the associated data and L the
 * block of lengths. Setting the tags of both keys equal leaves one linear
 * equation in X.
 */
function collide(
  keys: readonly [Uint8Array, Uint8Array],
  iv: Uint8Array,
  aad: Uint8Array
): { ciphertext: Buffer; tag: Buffer } {
  const lengths = Buffer.alloc(16);
  lengths.writeBigUInt64BE(BigInt(aad.length) * 8n, 0);
  lengths.writeBigUInt64BE(128n, 8);
  const padded = Buffer.alloc(Math.ceil(aad.length / 16) * 16);
  padded.set(aad);

  const [first, second] = keys.map(key => {
    const encryptBlock = (block: Buffer): bigint => {
      const cipher = nodeCrypto.createCipheriv('aes-256-ecb', key, null);
      return toInteger(cipher.update(block));
    };
    const h = encryptBlock(Buffer.alloc(16));
    const h2 = multiply(h, h);
    let hashedAad = 0n;
    for (let at = 0; at < padded.length; at += 16) {
      hashedAad = multiply(
        hashedAad ^ toInteger(padded.subarray(at, at + 16)),
        h
      );
    }
    return {
      h2,
      /** The tag, but for the part that depends on X. */
      rest:
        encryptBlock(Buffer.concat([iv, Buffer.from([0, 0, 0, 1])])) ^
        multiply(hashedAad, h2) ^
        multiply(toInteger(lengths), h),
    };
  }) as [{ h2: bigint; rest: bigint }, { h2: bigint; rest: bigint }];

  const x = multiply(first.rest ^ second.rest, inverse(first.h2 ^ second.h2));
  const tag = first.rest ^ multiply(x, first.h2);
  // The equation was solved: the second key gives the same tag.
  expect(second.rest ^ multiply(x, second.h2)).toBe(tag);
  return { ciphertext: toBlock(x), tag: toBlock(tag) };
}

/** A v1 ciphertext of 98 bytes that opens under PASSWORD and under SECOND. */
function twoPasswordV1(kdf: Kdf = argon2id(), layout: Layout = 'text'): Buffer {
  const salt = nodeCrypto.randomBytes(32);
  const iv = nodeCrypto.randomBytes(12);
  const { ciphertext, tag } = collide(
    [kdf.key(PASSWORD, salt), kdf.key(SECOND, salt)],
    iv,
    Buffer.concat([Buffer.from(DEFAULT_AAD), kdf.header(1)])
  );
  const front = Buffer.concat([kdf.header(1), salt, iv]);
  return arrange(layout, front, tag, ciphertext);
}

/**
 * The same attempt against v3: ciphertext and tag fit the encryption keys of both
 * passwords. The commitment can only be the one of `committedTo`.
 */
function twoPasswordV3(
  committedTo: string,
  kdf: Kdf = argon2id(),
  layout: Layout = 'text'
): Buffer {
  const salt = nodeCrypto.randomBytes(32);
  const iv = nodeCrypto.randomBytes(12);
  const front = Buffer.concat([kdf.header(3), salt, iv]);
  const { ciphertext, tag } = collide(
    [
      encryptionKey(kdf.key(PASSWORD, salt)),
      encryptionKey(kdf.key(SECOND, salt)),
    ],
    iv,
    Buffer.concat([Buffer.from(DEFAULT_AAD), kdf.header(3)])
  );
  const commitment = commitmentFor(
    kdf.key(committedTo, salt),
    front,
    DEFAULT_AAD
  );
  return arrange(layout, Buffer.concat([front, commitment]), tag, ciphertext);
}

// ---------------------------------------------------------------------------
// Observation
// ---------------------------------------------------------------------------

let decipherings: () => number;
let pbkdf2Calls: () => number;

beforeEach(() => {
  kdfCalls = 0;
  tempFiles = 0;
  writeFailure = null;
  readFailure = null;
  const decipher = jest.spyOn(nodeCrypto, 'createDecipheriv');
  const subtle = jest.spyOn(globalThis.crypto.subtle, 'decrypt');
  const pbkdf2Spy = jest.spyOn(nodeCrypto, 'pbkdf2Sync');
  decipherings = (): number =>
    decipher.mock.calls.length + subtle.mock.calls.length;
  pbkdf2Calls = (): number => pbkdf2Spy.mock.calls.length;
});
afterEach(() => {
  jest.restoreAllMocks();
});

interface Observed {
  /** The plaintext in hex, or `TYPE/CODE` of the `CryptoError`. */
  readonly outcome: string;
  readonly derivations: number;
  readonly decipherings: number;
  /** Temporary files opened. */
  readonly tempFiles: number;
}

async function observe(
  run: () => Promise<Uint8Array | string>
): Promise<Observed> {
  const derivedBefore = kdfCalls + pbkdf2Calls();
  const decipheredBefore = decipherings();
  const tempFilesBefore = tempFiles;
  let outcome: string;
  try {
    const result = await run();
    outcome = Buffer.from(result as Uint8Array).toString('hex');
  } catch (error) {
    if (!(error instanceof CryptoError)) throw error;
    outcome = `${error.type}/${error.code}`;
  }
  return {
    outcome,
    derivations: kdfCalls + pbkdf2Calls() - derivedBefore,
    decipherings: decipherings() - decipheredBefore,
    tempFiles: tempFiles - tempFilesBefore,
  };
}

const opened = (plaintext: Uint8Array): Observed => ({
  outcome: Buffer.from(plaintext).toString('hex'),
  derivations: 1,
  decipherings: 1,
  tempFiles: 0,
});
/** Refused for what it is, before any work. */
const refused = (outcome: string): Observed => ({
  outcome,
  derivations: 0,
  decipherings: 0,
  tempFiles: 0,
});
/** The key was derived, did not fit the commitment, and nothing was decrypted. */
const NOT_COMMITTED: Observed = {
  outcome: 'DECRYPTION_FAILED/DECRYPTION_FAILED',
  derivations: 1,
  decipherings: 0,
  tempFiles: 0,
};
const COMMITMENT_REQUIRED = refused('INVALID_INPUT/KEY_COMMITMENT_REQUIRED');

// ---------------------------------------------------------------------------

describe.each(BUILDS)('the $build build', ({ make }) => {
  describe('a v1 ciphertext made to fit two passwords', () => {
    it('opens under both, and only those, on a manager without the options', async () => {
      const blob = twoPasswordV1();
      expect(blob).toHaveLength(98);
      const cm = make(COSTS);
      const [first, second, third] = [
        await observe(() => cm.decryptBytes(blob, PASSWORD)),
        await observe(() => cm.decryptBytes(blob, SECOND)),
        await observe(() => cm.decryptBytes(blob, THIRD)),
      ];
      // 16 bytes each time, and not the same ones.
      expect(first.outcome).toMatch(/^[0-9a-f]{32}$/);
      expect(second.outcome).toMatch(/^[0-9a-f]{32}$/);
      expect(second.outcome).not.toBe(first.outcome);
      expect(third.outcome).toBe('DECRYPTION_FAILED/DECRYPTION_FAILED');
    });

    it.each([PASSWORD, SECOND])(
      'is refused under "%s" with requireKeyCommitment, before a key is derived',
      async password => {
        const blob = twoPasswordV1();
        const cm = make(REQUIRING);
        expect(await observe(() => cm.decryptBytes(blob, password))).toEqual(
          COMMITMENT_REQUIRED
        );
        expect(
          await observe(() =>
            cm.decryptText(blob.toString('base64url'), password)
          )
        ).toEqual(COMMITMENT_REQUIRED);
      }
    );
  });

  describe('requireKeyCommitment', () => {
    /** `opens`: the same input opens on a manager that does not require it. */
    const OTHER_FORMATS: ReadonlyArray<{
      what: string;
      opens: boolean;
      blob: () => Buffer | Promise<Buffer>;
    }> = [
      { what: 'v1', opens: true, blob: () => sealWithoutCommitment(1) },
      { what: 'v0', opens: true, blob: () => sealWithoutCommitment(null) },
      {
        what: 'a v0 one whose salt starts like an unreadable header',
        opens: true,
        blob: () =>
          sealWithoutCommitment(null, argon2id(), 'text', UNREADABLE_SALT),
      },
      {
        what: 'a v1 one with an unknown KDF id',
        opens: false,
        blob: (): Buffer => {
          const blob = sealWithoutCommitment(1);
          blob[5] = 9;
          return blob;
        },
      },
      {
        what: 'a v1 one with a memory cost of zero',
        opens: false,
        blob: (): Buffer => {
          const blob = sealWithoutCommitment(1);
          blob.writeUInt32BE(0, 6);
          return blob;
        },
      },
      {
        what: 'a header that breaks off',
        opens: false,
        blob: () => header(3).subarray(0, 21),
      },
      {
        what: 'v1 with PBKDF2, which the async methods do not read',
        opens: false,
        blob: () =>
          Buffer.concat([pbkdf2Header(1), nodeCrypto.randomBytes(100)]),
      },
      {
        what: 'v3 with PBKDF2, which the async methods do not read',
        opens: false,
        blob: () =>
          Buffer.concat([pbkdf2Header(3), nodeCrypto.randomBytes(100)]),
      },
      {
        what: 'a v2 container',
        opens: false,
        blob: async (): Promise<Buffer> =>
          Buffer.from(await make(COSTS).encryptContainer(PLAINTEXT, PASSWORD)),
      },
      {
        what: 'four arbitrary bytes',
        opens: false,
        blob: () => Buffer.from([1, 2, 3, 4]),
      },
    ];

    it.each(OTHER_FORMATS)(
      'refuses $what before a key is derived, in the default auto mode',
      async ({ opens, blob }) => {
        const input = await blob();
        const plain = await observe(() =>
          make(COSTS).decryptBytes(input, PASSWORD)
        );
        expect(plain.outcome === PLAINTEXT.toString('hex')).toBe(opens);
        expect(plain.outcome).not.toContain('KEY_COMMITMENT');

        expect(
          await observe(() => make(REQUIRING).decryptBytes(input, PASSWORD))
        ).toEqual(COMMITMENT_REQUIRED);
      }
    );

    it.each([
      ['strict', 'DECRYPTION_FAILED/LEGACY_FORMAT_REJECTED'],
      ['reject', 'DECRYPTION_FAILED/UNSUPPORTED_FORMAT'],
    ] as const)(
      'leaves the more specific refusals of %s mode in place',
      async (legacyMode, headerless) => {
        const cm = make({ ...REQUIRING, legacyMode });
        const badKdf = sealWithoutCommitment(1);
        badKdf[5] = 9;
        const seen = [
          sealWithoutCommitment(1),
          sealWithoutCommitment(null),
          badKdf,
        ].map(blob => observe(() => cm.decryptBytes(blob, PASSWORD)));
        expect(await Promise.all(seen)).toEqual([
          COMMITMENT_REQUIRED,
          refused(headerless),
          refused('DECRYPTION_FAILED/UNSUPPORTED_KDF'),
        ]);
      }
    );

    it('is asked before the decrypt budget, which still applies to v3', async () => {
      const costly = { ...COSTS, memoryCost: 4096 };
      const tight = make({
        ...REQUIRING,
        decryptKdfLimits: { maxMemoryCost: 64 },
      });
      const floored = make({
        ...REQUIRING,
        memoryCost: 1024,
        decryptKdfLimits: { minWork: 1024 },
      });
      const v1 = Buffer.concat([
        header(1, costly),
        nodeCrypto.randomBytes(100),
      ]);
      const run = (cm: Manager, blob: Buffer): Promise<Observed> =>
        observe(() => cm.decryptBytes(blob, PASSWORD));

      expect(await run(tight, v1)).toEqual(COMMITMENT_REQUIRED);
      expect(await run(tight, sealV3({ kdf: argon2id(costly) }))).toEqual(
        refused('INVALID_INPUT/KDF_COST_EXCEEDS_DECRYPT_LIMITS')
      );
      expect(await run(floored, sealV3())).toEqual(
        refused('INVALID_INPUT/KDF_COST_BELOW_DECRYPT_MINIMUM')
      );
      const tooMuch = Buffer.concat([
        header(3, { ...COSTS, memoryCost: 2 ** 22 + 1 }),
        nodeCrypto.randomBytes(100),
      ]);
      expect(await run(make(REQUIRING), tooMuch)).toEqual(
        refused('INVALID_INPUT/KDF_PARAMS_OUT_OF_BOUNDS')
      );
    });

    it('opens what the same manager and a merely committing one produce', async () => {
      const cm = make(REQUIRING);
      for (const producer of [cm, make(COMMITTING)]) {
        const blob = await producer.encryptBytes(PLAINTEXT, PASSWORD);
        expect(await observe(() => cm.decryptBytes(blob, PASSWORD))).toEqual(
          opened(PLAINTEXT)
        );
      }
    });

    it('does not apply to containers', async () => {
      const cm = make(REQUIRING);
      const container = await make(COSTS).encryptContainer(PLAINTEXT, PASSWORD);
      const { data } = await cm.decryptContainer(container, PASSWORD);
      expect(PLAINTEXT.equals(data)).toBe(true);
      expect((await cm.encryptContainer(PLAINTEXT, PASSWORD))[4]).toBe(2);
    });
  });

  describe('keyCommitment', () => {
    it.each([0, 1, 15, 16, 17, 1000])(
      'writes %i bytes as v3, exactly as the format describes it',
      async length => {
        const plaintext = nodeCrypto.randomBytes(length);
        const blob = Buffer.from(
          await make(COMMITTING).encryptBytes(plaintext, PASSWORD)
        );
        expect(blob).toHaveLength(BODY_AT + length);
        const expected = sealV3({
          plaintext,
          salt: blob.subarray(SALT_AT, IV_AT),
          iv: blob.subarray(IV_AT, COMMITMENT_AT),
        });
        expect(blob.toString('hex')).toBe(expected.toString('hex'));
      }
    );

    it('commits to the configured aad and costs too, whatever legacyHeaderAad says', async () => {
      const costs = { memoryCost: 64, timeCost: 2, parallelism: 3 };
      const aad = 'tenant-42 — ünïcode';
      for (const legacyHeaderAad of [false, true]) {
        const blob = Buffer.from(
          await make({
            ...COMMITTING,
            ...costs,
            aad,
            legacyHeaderAad,
          }).encryptBytes(PLAINTEXT, PASSWORD)
        );
        const expected = sealV3({
          aad,
          kdf: argon2id(costs),
          salt: blob.subarray(SALT_AT, IV_AT),
          iv: blob.subarray(IV_AT, COMMITMENT_AT),
        });
        expect(blob.toString('hex')).toBe(expected.toString('hex'));
      }
    });

    it('covers encryptText, and inspectHeader reports version 3', async () => {
      const cm = make(COMMITTING);
      const text = await cm.encryptText('café — 世界', PASSWORD);
      const params = { kind: 'argon2id', ...COSTS };
      const expected = { version: 3, kdfId: 0, params, headerLen: 22 };
      expect(cm.inspectHeader(text)).toEqual(expected);
      expect(cm.inspectHeader(Buffer.from(text, 'base64url'))).toEqual(
        expected
      );
      expect(await cm.decryptText(text, PASSWORD)).toBe('café — 世界');
    });

    it.each([
      ['left out', {}],
      ['undefined', { keyCommitment: undefined }],
      ['false', { keyCommitment: false, requireKeyCommitment: false }],
    ])('still writes v1 when it is %s', async (_how, options) => {
      const blob = Buffer.from(
        await make({ ...COSTS, ...options } as Options).encryptBytes(
          PLAINTEXT,
          PASSWORD
        )
      );
      expect(blob.subarray(0, 22).equals(header(1))).toBe(true);
      expect(blob).toHaveLength(22 + 32 + 12 + 16 + PLAINTEXT.length);
    });

    it('uses a new salt and IV each time', async () => {
      const cm = make(COMMITTING);
      const [a, b] = [
        await cm.encryptBytes(PLAINTEXT, PASSWORD),
        await cm.encryptBytes(PLAINTEXT, PASSWORD),
      ];
      for (const [from, to] of [
        [SALT_AT, IV_AT],
        [IV_AT, COMMITMENT_AT],
        [COMMITMENT_AT, TAG_AT],
      ] as const) {
        expect(
          Buffer.from(a.subarray(from, to)).equals(b.subarray(from, to))
        ).toBe(false);
      }
    });
  });

  describe('a v3 ciphertext', () => {
    it.each([
      ['no option at all', {}],
      ['keyCommitment', { keyCommitment: true }],
      ['both options', { keyCommitment: true, requireKeyCommitment: true }],
      ['legacyHeaderAad', { legacyHeaderAad: true }],
      ['legacyMode strict', { legacyMode: 'strict' }],
      ['other costs of its own', { memoryCost: 256, timeCost: 3 }],
    ])('opens on a manager with %s', async (_what, options) => {
      const cm = make({ ...COSTS, ...options } as Options);
      const blob = sealV3();
      const before = Buffer.from(blob);
      expect(await observe(() => cm.decryptBytes(blob, PASSWORD))).toEqual(
        opened(PLAINTEXT)
      );
      expect(blob.equals(before)).toBe(true);
      expect(
        await observe(async () =>
          Buffer.from(
            await cm.decryptText(blob.toString('base64url'), PASSWORD)
          )
        )
      ).toEqual(opened(PLAINTEXT));
    });

    it('is refused without decrypting for a wrong password, and under another aad', async () => {
      const blob = sealV3();
      expect(
        await observe(() => make(COSTS).decryptBytes(blob, SECOND))
      ).toEqual(NOT_COMMITTED);
      expect(
        await observe(() =>
          make({ ...COSTS, aad: 'another application' }).decryptBytes(
            blob,
            PASSWORD
          )
        )
      ).toEqual(NOT_COMMITTED);
    });

    it('reports a wrong password and changed data with the same error', async () => {
      const blob = sealV3();
      const changedAt = (offset: number): Uint8Array => {
        const copy = Uint8Array.from(blob);
        copy[offset] = (copy[offset] as number) ^ 1;
        return copy;
      };
      const errorOf = async (
        input: Uint8Array,
        password: string
      ): Promise<Record<string, unknown>> => {
        const error: unknown = await make(REQUIRING)
          .decryptBytes(input, password)
          .catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(CryptoError);
        const { type, code, message } = error as InstanceType<
          typeof CryptoError
        >;
        // `cause` would hold the platform's own error, so its presence tells too.
        return {
          type,
          code,
          message,
          hasCause: Object.hasOwn(error as object, 'cause'),
        };
      };

      const expected = {
        type: 'DECRYPTION_FAILED',
        code: 'DECRYPTION_FAILED',
        message: 'Decryption failed: unable to authenticate data',
        hasCause: false,
      };
      // [header 22][salt 32][iv 12][commitment 32][tag 16][ciphertext]
      expect({
        wrongPassword: await errorOf(blob, SECOND),
        salt: await errorOf(changedAt(22), PASSWORD),
        iv: await errorOf(changedAt(54), PASSWORD),
        commitment: await errorOf(changedAt(66), PASSWORD),
        tag: await errorOf(changedAt(98), PASSWORD),
        ciphertext: await errorOf(changedAt(114), PASSWORD),
      }).toEqual({
        wrongPassword: expected,
        salt: expected,
        iv: expected,
        commitment: expected,
        tag: expected,
        ciphertext: expected,
      });
    });

    it.each([
      [PASSWORD, SECOND],
      [SECOND, PASSWORD],
    ])(
      'made to fit two passwords opens only under "%s", the one it commits to',
      async (committed, other) => {
        const blob = twoPasswordV3(committed);
        const cm = make(REQUIRING);
        const seen = await observe(() => cm.decryptBytes(blob, committed));
        // Ciphertext and tag do fit; that is what the commitment is there for.
        expect(seen).toEqual({
          outcome: expect.stringMatching(/^[0-9a-f]{32}$/),
          derivations: 1,
          decipherings: 1,
          tempFiles: 0,
        });
        expect(await observe(() => cm.decryptBytes(blob, other))).toEqual(
          NOT_COMMITTED
        );
      }
    );

    it.each(['auto', 'strict'] as const)(
      'that has the v1 layout behind its header is refused without decrypting in %s mode',
      async legacyMode => {
        // The same construction labelled v1 opens.
        const cm = make({ ...COSTS, legacyMode });
        expect(
          await observe(() =>
            cm.decryptBytes(sealWithoutCommitment(1), PASSWORD)
          )
        ).toEqual(opened(PLAINTEXT));
        expect(
          await observe(() =>
            cm.decryptBytes(sealWithoutCommitment(3), PASSWORD)
          )
        ).toEqual(NOT_COMMITTED);
      }
    );

    it('is refused when any one byte is changed, and before the tag without decrypting', async () => {
      const cm = make({ ...COSTS, legacyMode: 'strict' });
      const blob = sealV3({ plaintext: Buffer.from('short') });
      const wrong: number[] = [];
      for (let at = 0; at < blob.length; at += 1) {
        const changed = Buffer.from(blob);
        changed[at] = (changed[at] ?? 0) ^ 1;
        const seen = await observe(() => cm.decryptBytes(changed, PASSWORD));
        const failed = /^(DECRYPTION_FAILED|INVALID_INPUT)\//.test(
          seen.outcome
        );
        if (!failed || seen.decipherings !== (at < TAG_AT ? 0 : 1)) {
          wrong.push(at);
        }
      }
      expect(wrong).toEqual([]);
    });

    it('must have at least 114 bytes, which is an empty plaintext', async () => {
      const cm = make(COSTS);
      const smallest = sealV3({ plaintext: Buffer.alloc(0) });
      expect(smallest).toHaveLength(114);
      expect(await observe(() => cm.decryptBytes(smallest, PASSWORD))).toEqual(
        opened(Buffer.alloc(0))
      );
      for (const length of [22, 81, 82, 98, 113]) {
        expect(
          await observe(() =>
            cm.decryptBytes(smallest.subarray(0, length), PASSWORD)
          )
        ).toEqual(refused('INVALID_INPUT/INVALID_ENCRYPTED_DATA_SIZE'));
      }
    });
  });

  describe('the options at construction', () => {
    const failure = (options: object): unknown => {
      try {
        make({ ...COSTS, ...options } as Options);
        return 'constructed';
      } catch (error) {
        expect(error).toBeInstanceOf(CryptoError);
        const { type, code } = error as InstanceType<typeof CryptoError>;
        return `${type}/${code}`;
      }
    };

    it.each(['true', 1, 0, null, '', {}, []])(
      'refuses the non-boolean %p for either of them',
      value => {
        const expected = 'INVALID_INPUT/INVALID_KEY_COMMITMENT';
        expect(failure({ keyCommitment: value })).toBe(expected);
        expect(
          failure({ keyCommitment: true, requireKeyCommitment: value })
        ).toBe(expected);
      }
    );

    it('refuses to require what the manager itself does not write', () => {
      const expected = 'INVALID_INPUT/INVALID_KEY_COMMITMENT_OPTIONS';
      expect(failure({ requireKeyCommitment: true })).toBe(expected);
      expect(
        failure({ requireKeyCommitment: true, keyCommitment: undefined })
      ).toBe(expected);
      expect(
        failure({ requireKeyCommitment: true, keyCommitment: false })
      ).toBe(expected);
    });

    it('accepts every other combination', () => {
      for (const options of [
        {},
        { keyCommitment: false, requireKeyCommitment: false },
        { keyCommitment: true },
        { keyCommitment: true, requireKeyCommitment: false },
        { keyCommitment: true, requireKeyCommitment: true },
      ]) {
        expect(failure(options)).toBe('constructed');
      }
    });
  });
});

it('a v3 ciphertext of either build opens in the other', async () => {
  const [node, browser] = BUILDS.map(({ make }) => make(REQUIRING)) as [
    Manager,
    Manager,
  ];
  for (const [producer, reader] of [
    [node, browser],
    [browser, node],
  ] as const) {
    const blob = await producer.encryptBytes(PLAINTEXT, PASSWORD);
    expect(PLAINTEXT.equals(await reader.decryptBytes(blob, PASSWORD))).toBe(
      true
    );
    const text = await producer.encryptText('text', PASSWORD);
    expect(await reader.decryptText(text, PASSWORD)).toBe('text');
  }
});

// ---------------------------------------------------------------------------
// The methods that only the Node build has
// ---------------------------------------------------------------------------

type NodeManager = InstanceType<typeof NodeCryptoManager>;
type Progress = (processed: number, total: number) => void;

const TEST_DIR = realFs.mkdtempSync(
  path.join(tmpdir(), 'hpcr-key-commitment-')
);
afterAll(() => {
  realFs.rmSync(TEST_DIR, { recursive: true, force: true });
});

const PREVIOUS = 'the previous output';

/**
 * Runs a file method over an output that already exists. A call that fails must
 * leave that output as it was, and no other file.
 */
async function throughFiles(
  content: Uint8Array,
  run: (input: string, output: string) => Promise<void> | void
): Promise<Buffer> {
  const dir = realFs.mkdtempSync(path.join(TEST_DIR, 'case-'));
  const input = path.join(dir, 'input');
  const output = path.join(dir, 'output');
  realFs.writeFileSync(input, content);
  realFs.writeFileSync(output, PREVIOUS);
  try {
    await run(input, output);
  } catch (error) {
    expect(realFs.readFileSync(output, 'utf8')).toBe(PREVIOUS);
    expect(realFs.readdirSync(dir).sort()).toEqual(['input', 'output']);
    throw error;
  }
  expect(realFs.readdirSync(dir).sort()).toEqual(['input', 'output']);
  return realFs.readFileSync(output);
}

/** One pair of methods: what it derives its key with, and how it is called. */
interface NodePair {
  readonly name: string;
  readonly kdf: Kdf;
  /** The key derivation it does not read. */
  readonly otherKdf: Kdf;
  readonly layout: Layout;
  /** Its code for an input too short to be a ciphertext. */
  readonly tooSmall: string;
  readonly seal: (
    cm: NodeManager,
    plaintext: Uint8Array,
    progress?: Progress
  ) => Promise<Buffer>;
  readonly open: (
    cm: NodeManager,
    blob: Uint8Array,
    password?: string,
    progress?: Progress
  ) => Promise<Buffer>;
}

const TEXT_SYNC: NodePair = {
  name: 'encryptTextSync and decryptTextSync',
  kdf: pbkdf2(),
  otherKdf: argon2id(),
  layout: 'text',
  tooSmall: 'INVALID_ENCRYPTED_DATA_SIZE',
  seal: async (cm, plaintext) =>
    Buffer.from(
      cm.encryptTextSync(Buffer.from(plaintext).toString('utf8'), PASSWORD),
      'base64url'
    ),
  open: async (cm, blob, password = PASSWORD) =>
    Buffer.from(
      cm.decryptTextSync(Buffer.from(blob).toString('base64url'), password)
    ),
};
const FILE_ASYNC: NodePair = {
  name: 'encryptFile and decryptFile',
  kdf: argon2id(),
  otherKdf: pbkdf2(),
  layout: 'file',
  tooSmall: 'INVALID_ENCRYPTED_FILE_SIZE',
  seal: (cm, plaintext, progress) =>
    throughFiles(plaintext, (input, output) =>
      cm.encryptFile(input, output, PASSWORD, progress)
    ),
  open: (cm, blob, password = PASSWORD, progress = undefined) =>
    throughFiles(blob, (input, output) =>
      cm.decryptFile(input, output, password, progress)
    ),
};
const FILE_SYNC: NodePair = {
  name: 'encryptFileSync and decryptFileSync',
  kdf: pbkdf2(),
  otherKdf: argon2id(),
  layout: 'file',
  tooSmall: 'INVALID_ENCRYPTED_FILE_SIZE',
  seal: (cm, plaintext, progress) =>
    throughFiles(plaintext, (input, output) =>
      cm.encryptFileSync(input, output, PASSWORD, progress)
    ),
  open: (cm, blob, password = PASSWORD, progress = undefined) =>
    throughFiles(blob, (input, output) =>
      cm.decryptFileSync(input, output, password, progress)
    ),
};

/** One PBKDF2 iteration, for v0 input too. */
const ONCE = { pbkdf2Iterations: 1, legacyPbkdf2Iterations: 1 };
const nodeManager = (options: object = {}): NodeManager =>
  new NodeCryptoManager({ ...COSTS, ...ONCE, ...options } as Options);
const COMMIT = { keyCommitment: true };
const REQUIRE = { keyCommitment: true, requireKeyCommitment: true };

describe.each([TEXT_SYNC, FILE_ASYNC, FILE_SYNC])('$name', pair => {
  const { kdf, otherKdf, layout } = pair;
  /** What a call that succeeds does: a file method also makes one temp file. */
  const success = (outcome: unknown): unknown => ({
    outcome,
    derivations: 1,
    decipherings: 1,
    tempFiles: layout === 'file' ? 1 : 0,
  });
  const openedAs = (plaintext: Uint8Array): unknown =>
    success(Buffer.from(plaintext).toString('hex'));
  const open = (
    cm: NodeManager,
    blob: Uint8Array,
    password?: string
  ): Promise<Observed> => observe(() => pair.open(cm, blob, password));
  const seal = (options: SealOptions = {}): Buffer =>
    sealV3({ kdf, layout, ...options });
  const uncommitted = (version: number | null): Buffer =>
    sealWithoutCommitment(version, kdf, layout);

  describe('a v1 ciphertext made to fit two passwords', () => {
    it('opens under both, and only those, on a manager without the options', async () => {
      const blob = twoPasswordV1(kdf, layout);
      expect(blob).toHaveLength(98);
      // `decryptTextSync` turns the 16 bytes into a string, so bytes that are not
      // UTF-8 come back as replacement characters: compare the call, not them.
      const done = success(expect.stringMatching(/^[0-9a-f]{32,}$/));
      const cm = nodeManager();
      const first = await open(cm, blob, PASSWORD);
      const second = await open(cm, blob, SECOND);
      expect([first, second]).toEqual([done, done]);
      expect(first.outcome).not.toBe(second.outcome);
      expect((await open(cm, blob, THIRD)).outcome).toMatch(
        /^DECRYPTION_FAILED\//
      );
    });

    it('is refused under both with requireKeyCommitment, before a key is derived or a file opened', async () => {
      const blob = twoPasswordV1(kdf, layout);
      const cm = nodeManager(REQUIRE);
      expect([
        await open(cm, blob, PASSWORD),
        await open(cm, blob, SECOND),
      ]).toEqual([COMMITMENT_REQUIRED, COMMITMENT_REQUIRED]);
    });
  });

  describe('requireKeyCommitment', () => {
    /** `opens`: the same input opens on a manager that does not require it. */
    const OTHER_FORMATS: ReadonlyArray<{
      what: string;
      opens: boolean;
      blob: () => Buffer | Promise<Buffer>;
    }> = [
      { what: 'v1', opens: true, blob: () => uncommitted(1) },
      { what: 'v0', opens: true, blob: () => uncommitted(null) },
      {
        what: 'a v0 one whose salt starts like an unreadable header',
        opens: true,
        blob: () => sealWithoutCommitment(null, kdf, layout, UNREADABLE_SALT),
      },
      {
        what: 'a v1 one with an unknown KDF id',
        opens: false,
        blob: (): Buffer => {
          const blob = uncommitted(1);
          blob[5] = 9;
          return blob;
        },
      },
      {
        what: 'a header that breaks off',
        opens: false,
        blob: () => kdf.header(3).subarray(0, 21),
      },
      {
        what: 'v1 with the KDF this method does not read',
        opens: false,
        blob: () => sealWithoutCommitment(1, otherKdf, layout),
      },
      {
        what: 'v3 with the KDF this method does not read',
        opens: false,
        blob: () => sealV3({ kdf: otherKdf, layout }),
      },
      {
        what: 'a v2 container',
        opens: false,
        blob: async (): Promise<Buffer> =>
          Buffer.from(
            await nodeManager().encryptContainer(PLAINTEXT, PASSWORD)
          ),
      },
      {
        what: 'four arbitrary bytes',
        opens: false,
        blob: () => Buffer.from([1, 2, 3, 4]),
      },
    ];

    it.each(OTHER_FORMATS)(
      'refuses $what before a key is derived or a file opened, in the default auto mode',
      async ({ opens, blob }) => {
        const input = await blob();
        const plain = await open(nodeManager(), input);
        expect(plain.outcome === PLAINTEXT.toString('hex')).toBe(opens);
        expect(plain.outcome).not.toContain('KEY_COMMITMENT');

        expect(await open(nodeManager(REQUIRE), input)).toEqual(
          COMMITMENT_REQUIRED
        );
      }
    );

    it.each([
      ['strict', 'DECRYPTION_FAILED/LEGACY_FORMAT_REJECTED'],
      ['reject', 'DECRYPTION_FAILED/UNSUPPORTED_FORMAT'],
    ] as const)(
      'leaves the more specific refusals of %s mode in place',
      async (legacyMode, headerless) => {
        const cm = nodeManager({ ...REQUIRE, legacyMode });
        const badKdf = uncommitted(1);
        badKdf[5] = 9;
        expect([
          await open(cm, uncommitted(1)),
          await open(cm, uncommitted(null)),
          await open(cm, badKdf),
          await open(cm, sealV3({ kdf: otherKdf, layout })),
        ]).toEqual([
          COMMITMENT_REQUIRED,
          refused(headerless),
          refused('DECRYPTION_FAILED/UNSUPPORTED_KDF'),
          refused('DECRYPTION_FAILED/KDF_MISMATCH'),
        ]);
      }
    );

    it('is asked before the decrypt budget, which still applies to v3', async () => {
      const costly =
        kdf === FILE_ASYNC.kdf
          ? argon2id({ ...COSTS, memoryCost: 4096 })
          : pbkdf2(5000);
      const cm = nodeManager({
        ...REQUIRE,
        decryptKdfLimits: { maxMemoryCost: 64, maxPbkdf2Iterations: 100 },
      });
      expect(await open(cm, sealWithoutCommitment(1, costly, layout))).toEqual(
        COMMITMENT_REQUIRED
      );
      expect(await open(cm, seal({ kdf: costly }))).toEqual(
        refused('INVALID_INPUT/KDF_COST_EXCEEDS_DECRYPT_LIMITS')
      );
    });

    it('opens what the same manager and a merely committing one produce', async () => {
      const cm = nodeManager(REQUIRE);
      for (const producer of [cm, nodeManager(COMMIT)]) {
        const blob = await pair.seal(producer, PLAINTEXT);
        expect(await open(cm, blob)).toEqual(openedAs(PLAINTEXT));
      }
    });
  });

  describe('keyCommitment', () => {
    // 65 536 bytes are one step of the file loops, 100 000 are two.
    it.each([0, 1, 16, 65_535, 65_536, 65_537, 100_000])(
      'writes %i bytes as v3, exactly as the format describes it',
      async length => {
        const plaintext = Buffer.alloc(
          length,
          'plain text, not random bytes. '
        );
        const blob = await pair.seal(nodeManager(COMMIT), plaintext);
        expect(blob).toHaveLength(BODY_AT + length);
        const expected = seal({
          plaintext,
          salt: blob.subarray(SALT_AT, IV_AT),
          iv: blob.subarray(IV_AT, COMMITMENT_AT),
        });
        expect(blob.equals(expected)).toBe(true);
        expect(await open(nodeManager(REQUIRE), expected)).toEqual(
          openedAs(plaintext)
        );
      }
    );

    it('commits to the configured aad and costs too, whatever legacyHeaderAad says', async () => {
      const costs = { memoryCost: 64, timeCost: 2, parallelism: 3 };
      const aad = 'tenant-42 — ünïcode';
      const costly = kdf === FILE_ASYNC.kdf ? argon2id(costs) : pbkdf2(7);
      for (const legacyHeaderAad of [false, true]) {
        const cm = nodeManager({
          ...REQUIRE,
          ...costs,
          pbkdf2Iterations: 7,
          aad,
          legacyHeaderAad,
        });
        const blob = await pair.seal(cm, PLAINTEXT);
        const expected = seal({
          aad,
          kdf: costly,
          salt: blob.subarray(SALT_AT, IV_AT),
          iv: blob.subarray(IV_AT, COMMITMENT_AT),
        });
        expect(blob.toString('hex')).toBe(expected.toString('hex'));
        expect(await open(cm, expected)).toEqual(openedAs(PLAINTEXT));
      }
    });

    it.each([
      ['left out', {}],
      ['false', { keyCommitment: false, requireKeyCommitment: false }],
    ])('still writes v1 when it is %s', async (_how, options) => {
      const blob = await pair.seal(nodeManager(options), PLAINTEXT);
      expect(blob.subarray(0, 22).equals(kdf.header(1))).toBe(true);
      expect(blob).toHaveLength(22 + 32 + 12 + 16 + PLAINTEXT.length);
    });

    it('uses a new salt and IV each time', async () => {
      const cm = nodeManager(COMMIT);
      const a = await pair.seal(cm, PLAINTEXT);
      const b = await pair.seal(cm, PLAINTEXT);
      for (const [from, to] of [
        [SALT_AT, IV_AT],
        [IV_AT, COMMITMENT_AT],
        [COMMITMENT_AT, TAG_AT],
      ] as const) {
        expect(a.subarray(from, to).equals(b.subarray(from, to))).toBe(false);
      }
    });
  });

  describe('a v3 ciphertext', () => {
    it.each([
      ['no option at all', {}],
      ['keyCommitment', COMMIT],
      ['both options', REQUIRE],
      ['legacyHeaderAad', { legacyHeaderAad: true }],
      ['legacyMode strict', { legacyMode: 'strict' }],
      ['other costs of its own', { memoryCost: 256, pbkdf2Iterations: 9 }],
    ])('opens on a manager with %s', async (_what, options) => {
      expect(await open(nodeManager(options), seal())).toEqual(
        openedAs(PLAINTEXT)
      );
    });

    it('is refused for a wrong password, and under another aad, without decrypting or opening a file', async () => {
      const blob = seal();
      expect(await open(nodeManager(), blob, SECOND)).toEqual(NOT_COMMITTED);
      expect(
        await open(nodeManager({ aad: 'another application' }), blob)
      ).toEqual(NOT_COMMITTED);
    });

    it.each([
      ['a short body', PLAINTEXT],
      ['an empty body', Buffer.alloc(0)],
    ])(
      'with %s reports a wrong password and changed data with the same error',
      async (_what, plaintext) => {
        const blob = seal({ plaintext });
        const changedAt = (offset: number): Buffer => {
          const copy = Buffer.from(blob);
          copy.writeUInt8(copy.readUInt8(offset) ^ 1, offset);
          return copy;
        };
        const errorOf = async (
          input: Uint8Array,
          password: string
        ): Promise<unknown> => {
          const error: unknown = await pair
            .open(nodeManager(REQUIRE), input, password)
            .catch((caught: unknown) => caught);
          expect(error).toBeInstanceOf(CryptoError);
          const { type, code, message } = error as InstanceType<
            typeof CryptoError
          >;
          // `cause` would hold the platform's own error, so its presence tells too.
          const hasCause = Object.hasOwn(error as object, 'cause');
          return { type, code, message, hasCause };
        };

        const seen = [
          await errorOf(blob, SECOND),
          // Salt, IV, commitment, and the first and last byte behind it: in a
          // text the tag and the ciphertext, in a file the other way round.
          await errorOf(changedAt(22), PASSWORD),
          await errorOf(changedAt(54), PASSWORD),
          await errorOf(changedAt(66), PASSWORD),
          await errorOf(changedAt(98), PASSWORD),
          await errorOf(changedAt(blob.length - 1), PASSWORD),
        ];
        expect(seen).toEqual(
          Array(6).fill({
            type: 'DECRYPTION_FAILED',
            code: 'DECRYPTION_FAILED',
            message: 'Decryption failed: unable to authenticate data',
            hasCause: false,
          })
        );
      }
    );

    it.each([
      [PASSWORD, SECOND],
      [SECOND, PASSWORD],
    ])(
      'made to fit two passwords opens only under "%s", the one it commits to',
      async (committed, other) => {
        const blob = twoPasswordV3(committed, kdf, layout);
        const cm = nodeManager(REQUIRE);
        expect(await open(cm, blob, committed)).toEqual(
          success(expect.stringMatching(/^[0-9a-f]{32,}$/))
        );
        expect(await open(cm, blob, other)).toEqual(NOT_COMMITTED);
      }
    );

    it.each(['auto', 'strict'] as const)(
      'that has the v1 layout behind its header is refused without decrypting in %s mode',
      async legacyMode => {
        // The same construction labelled v1 opens.
        const cm = nodeManager({ legacyMode });
        expect(await open(cm, uncommitted(1))).toEqual(openedAs(PLAINTEXT));
        expect(await open(cm, uncommitted(3))).toEqual(NOT_COMMITTED);
      }
    );

    it('is refused when any one byte is changed, and in front of the body without decrypting', async () => {
      const cm = nodeManager({ legacyMode: 'strict' });
      const blob = seal({ plaintext: Buffer.from('short') });
      const wrong: number[] = [];
      for (let at = 0; at < blob.length; at += 1) {
        const changed = Buffer.from(blob);
        changed[at] = (changed[at] ?? 0) ^ 1;
        const seen = await open(cm, changed);
        const failed = /^(DECRYPTION_FAILED|INVALID_INPUT)\//.test(
          seen.outcome
        );
        if (!failed || seen.decipherings !== (at < TAG_AT ? 0 : 1)) {
          wrong.push(at);
        }
      }
      expect(wrong).toEqual([]);
    });

    it('must have at least 114 bytes, which is an empty plaintext', async () => {
      const cm = nodeManager();
      const smallest = seal({ plaintext: Buffer.alloc(0) });
      expect(smallest).toHaveLength(114);
      expect(await open(cm, smallest)).toEqual(openedAs(Buffer.alloc(0)));
      for (const length of [22, 81, 82, 97, 98, 113]) {
        expect(await open(cm, smallest.subarray(0, length))).toEqual(
          refused(`INVALID_INPUT/${pair.tooSmall}`)
        );
      }
    });
  });
});

describe.each([
  {
    pair: FILE_ASYNC,
    failureCode: 'FILE_DECRYPTION_FAILED',
    failReads: (failure: Error): Promise<void> => failBodyStream(failure),
  },
  {
    pair: FILE_SYNC,
    failureCode: 'SYNC_FILE_DECRYPTION_FAILED',
    failReads: async (failure: Error): Promise<void> => {
      readFailure = failure;
    },
  },
])('a v3 file opened with $pair.name', ({ pair, failureCode, failReads }) => {
  const plaintext = Buffer.alloc(100_000, 'plain text, not random bytes. ');
  const blob = (): Buffer =>
    sealV3({ kdf: pair.kdf, layout: 'file', plaintext });

  it('counts the commitment as part of the front in its progress events', async () => {
    const seen: Array<[number, number]> = [];
    const record: Progress = (...event) => void seen.push(event);

    const sealed = await pair.seal(nodeManager(COMMIT), plaintext, record);
    // Plaintext bytes; `encryptFileSync` reports the two ends only.
    expect(seen).toEqual([
      [0, 100_000],
      ...(pair === FILE_ASYNC
        ? [
            [65_536, 100_000],
            [100_000, 100_000],
          ]
        : []),
      [100_000, 100_000],
    ]);

    seen.length = 0;
    await pair.open(nodeManager(REQUIRE), sealed, PASSWORD, record);
    expect(seen).toEqual([
      [0, 100_114],
      [114 + 65_536, 100_114],
      [100_114, 100_114],
      [100_114, 100_114],
    ]);

    // Nothing has begun when the password turns out to be wrong.
    seen.length = 0;
    await expect(
      pair.open(nodeManager(REQUIRE), sealed, SECOND, record)
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });
    expect(seen).toEqual([]);
  });

  // Only a rejected tag is an authentication failure. An error of the file system
  // keeps its own code and its cause, which is what a retry is decided on.
  it.each(['write', 'read'] as const)(
    'reports a failed %s as what it is',
    async kind => {
      const input = blob();
      const failure = Object.assign(new Error('ENOSPC or EIO, simulated'), {
        code: 'EIO',
      });
      if (kind === 'write') {
        writeFailure = failure;
      } else {
        await failReads(failure);
      }
      const error: unknown = await pair
        .open(nodeManager(REQUIRE), input)
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        type: 'DECRYPTION_FAILED',
        code: failureCode,
        cause: failure,
      });
    }
  );

  it('throws what the progress callback threw, unchanged', async () => {
    const thrown = new RangeError('from the callback');
    let calls = 0;
    const error: unknown = await pair
      .open(nodeManager(REQUIRE), blob(), PASSWORD, () => {
        calls += 1;
        if (calls === 2) throw thrown;
      })
      .catch((caught: unknown) => caught);
    expect(error).toBe(thrown);
    expect(calls).toBe(2);
  });
});

/** Makes the stream an async file method reads the body from fail. */
async function failBodyStream(failure: Error): Promise<void> {
  const handle = await openHandle(process.execPath, 'r');
  const prototype = Object.getPrototypeOf(handle) as FileHandle;
  await handle.close();
  jest.spyOn(prototype, 'createReadStream').mockImplementation(
    () =>
      new Readable({
        read(): void {
          this.destroy(failure);
        },
      }) as ReturnType<FileHandle['createReadStream']>
  );
}

it('a v3 text and a v3 file have the same fields, with the tag at different ends', async () => {
  // So one cannot be opened as the other, although their headers are the same.
  const cm = nodeManager(REQUIRE);
  const [text, file] = [
    await TEXT_SYNC.seal(cm, PLAINTEXT),
    await FILE_SYNC.seal(cm, PLAINTEXT),
  ];
  expect(text.subarray(0, 22).equals(file.subarray(0, 22))).toBe(true);
  for (const [pair, blob] of [
    [TEXT_SYNC, file],
    [FILE_SYNC, text],
  ] as const) {
    expect((await observe(() => pair.open(cm, blob))).outcome).toBe(
      'DECRYPTION_FAILED/DECRYPTION_FAILED'
    );
  }
});
