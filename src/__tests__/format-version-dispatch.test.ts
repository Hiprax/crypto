/**
 * No decrypt method takes a ciphertext of version 0x03 for one of version 0x01.
 *
 * `parseHeader` reads two versions, 0x01 and 0x03 (the key-committing format), but
 * the two are laid out and authenticated differently. A decrypt method that took a
 * 0x03 blob for a v1 one would skip everything the new version adds. So each of
 * them looks at the parsed version, reads such a blob as v3 and finds no valid
 * commitment in it.
 *
 * Changing byte 4 of an ordinary ciphertext would prove nothing here: the header is
 * part of the authenticated data, so such a blob fails anyway. The blobs in this
 * suite DO open as v1 for a method that ignores the version, because they are
 * sealed that way: once by hand with the 0x03 header authenticated, and once by the
 * library itself with `legacyHeaderAad`, which leaves the header unauthenticated.
 * Each has a twin with version 0x01 that has to open, so a mistake in the
 * construction cannot pass for a refusal.
 *
 * The Argon2id provider is a stand-in that counts its calls. The key derivation is
 * not what is tested here, only whether it runs.
 */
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
import {
  afterAll,
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  jest,
} from '@jest/globals';

let argon2Calls = 0;

const standInHash = async (
  password: string,
  options: {
    memoryCost: number;
    timeCost: number;
    parallelism: number;
    salt: Buffer;
  }
): Promise<Buffer> => {
  argon2Calls += 1;
  const { memoryCost, timeCost, parallelism, salt } = options;
  return nodeCrypto
    .createHash('sha256')
    .update(`${password}|${memoryCost}|${timeCost}|${parallelism}|`)
    .update(salt)
    .digest();
};

jest.unstable_mockModule('argon2', () => ({
  default: { hash: standInHash, argon2id: 2 },
  hash: standInHash,
  argon2id: 2,
}));

const { CryptoManager } = await import('../crypto-manager');
const { CryptoManager: BrowserCryptoManager } =
  await import('../crypto-manager.browser');
const { CryptoError, CryptoErrorType } = await import('../types');
const {
  packHeader,
  MAGIC_LENGTH,
  MAX_ARGON2_MEMORY_COST,
  MAX_PBKDF2_ITERATIONS,
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2_SHA256,
} = await import('../format');

type Manager = InstanceType<typeof CryptoManager>;
type Options = ConstructorParameters<typeof CryptoManager>[0];

const V1 = 0x01;
const V3 = 0x03;
const PASSWORD = 'correct horse battery staple';
// Long enough for these blobs to have the minimum size of a v3 ciphertext, so that
// it is not their length that a method which reads v3 objects to.
const PLAINTEXT =
  'sealed under the v1 layout, with room for a commitment of 32 bytes';
const OPTIONS = {
  memoryCost: 64,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 10,
  legacyPbkdf2Iterations: 10,
} as const;
const DEFAULT_AAD = 'secure-crypto-tool-v2';

const TEST_DIR = mkdtempSync(path.join(tmpdir(), 'hpcr-version-dispatch-'));
let testCase = 0;

beforeEach(() => {
  argon2Calls = 0;
});
afterEach(() => {
  jest.restoreAllMocks();
});
afterAll(() => {
  rmSync(TEST_DIR, { recursive: true, force: true });
});

/** One decrypt method: how its input is laid out, and how it is called. */
interface DecryptPath {
  name: string;
  kdf: 'argon2id' | 'pbkdf2';
  /** Where the tag goes: before the ciphertext in memory, after it in a file. */
  layout: 'text' | 'file';
  seal: (cm: Manager) => Promise<Buffer> | Buffer;
  open: (cm: Manager, blob: Buffer) => Promise<string>;
}

/**
 * Runs a file method over an output that already exists. Whatever a refused call
 * leaves behind is a failure: a changed output, a temporary file.
 */
async function throughFiles(
  blob: Buffer,
  run: (input: string, output: string) => Promise<void> | void
): Promise<string> {
  const dir = mkdtempSync(path.join(TEST_DIR, `case-${(testCase += 1)}-`));
  const input = path.join(dir, 'input.enc');
  const output = path.join(dir, 'output.txt');
  writeFileSync(input, blob);
  writeFileSync(output, 'the previous output');
  try {
    await run(input, output);
  } catch (error) {
    expect(readFileSync(output, 'utf8')).toBe('the previous output');
    expect(readdirSync(dir).sort()).toEqual(['input.enc', 'output.txt']);
    throw error;
  }
  return readFileSync(output, 'utf8');
}

function sealThroughFiles(
  run: (input: string, output: string) => Promise<void> | void
): Promise<Buffer> {
  const dir = mkdtempSync(path.join(TEST_DIR, `seal-${(testCase += 1)}-`));
  const input = path.join(dir, 'plain.txt');
  const output = path.join(dir, 'plain.enc');
  writeFileSync(input, PLAINTEXT);
  return Promise.resolve(run(input, output)).then(() => readFileSync(output));
}

const PATHS: DecryptPath[] = [
  {
    name: 'decryptBytes',
    kdf: 'argon2id',
    layout: 'text',
    seal: async cm =>
      Buffer.from(await cm.encryptBytes(Buffer.from(PLAINTEXT), PASSWORD)),
    open: async (cm, blob) =>
      Buffer.from(await cm.decryptBytes(blob, PASSWORD)).toString('utf8'),
  },
  {
    name: 'decryptText',
    kdf: 'argon2id',
    layout: 'text',
    seal: async cm =>
      Buffer.from(await cm.encryptText(PLAINTEXT, PASSWORD), 'base64url'),
    open: (cm, blob) => cm.decryptText(blob.toString('base64url'), PASSWORD),
  },
  {
    name: 'decryptTextSync',
    kdf: 'pbkdf2',
    layout: 'text',
    seal: cm =>
      Buffer.from(cm.encryptTextSync(PLAINTEXT, PASSWORD), 'base64url'),
    open: async (cm, blob) =>
      cm.decryptTextSync(blob.toString('base64url'), PASSWORD),
  },
  {
    name: 'decryptFile',
    kdf: 'argon2id',
    layout: 'file',
    seal: cm =>
      sealThroughFiles((input, output) =>
        cm.encryptFile(input, output, PASSWORD)
      ),
    open: (cm, blob) =>
      throughFiles(blob, (input, output) =>
        cm.decryptFile(input, output, PASSWORD)
      ),
  },
  {
    name: 'decryptFileSync',
    kdf: 'pbkdf2',
    layout: 'file',
    seal: cm =>
      sealThroughFiles((input, output) =>
        cm.encryptFileSync(input, output, PASSWORD)
      ),
    open: (cm, blob) =>
      throughFiles(blob, (input, output) =>
        cm.decryptFileSync(input, output, PASSWORD)
      ),
  },
];

/** A v1 header for this path's KDF, with the version byte replaced. */
function headerFor(
  kdf: DecryptPath['kdf'],
  version: number,
  cost?: number
): Buffer {
  const header =
    kdf === 'argon2id'
      ? packHeader(KDF_ID_ARGON2ID, {
          kind: 'argon2id',
          memoryCost: cost ?? OPTIONS.memoryCost,
          timeCost: OPTIONS.timeCost,
          parallelism: OPTIONS.parallelism,
        })
      : packHeader(KDF_ID_PBKDF2_SHA256, {
          kind: 'pbkdf2-sha256',
          iterations: cost ?? OPTIONS.pbkdf2Iterations,
        });
  header[MAGIC_LENGTH] = version;
  return header;
}

/** Seals PLAINTEXT by hand: `front`, IV, tag and ciphertext in this path's order. */
async function sealByHand(
  target: DecryptPath,
  front: Buffer,
  salt: Buffer,
  aad: Buffer
): Promise<Buffer> {
  const cm = new CryptoManager(OPTIONS);
  const iv = nodeCrypto.randomBytes(12);
  const key =
    target.kdf === 'argon2id'
      ? await cm.deriveKey(PASSWORD, salt)
      : cm.deriveKeySync(PASSWORD, salt, OPTIONS.pbkdf2Iterations);
  const { encrypted, tag } = cm.encryptData(
    Buffer.from(PLAINTEXT),
    key,
    iv,
    aad
  );
  return Buffer.concat(
    target.layout === 'text'
      ? [front, iv, tag, encrypted]
      : [front, iv, encrypted, tag]
  );
}

/** The two ways to build a blob that a version-blind v1 method would open. */
const FORGERIES: Array<{
  how: string;
  options: Options;
  build: (target: DecryptPath, version: number) => Promise<Buffer>;
}> = [
  {
    how: 'whose header is authenticated',
    options: OPTIONS,
    build: (target, version): Promise<Buffer> => {
      const header = headerFor(target.kdf, version);
      const salt = nodeCrypto.randomBytes(32);
      return sealByHand(
        target,
        Buffer.concat([header, salt]),
        salt,
        Buffer.concat([Buffer.from(DEFAULT_AAD), header])
      );
    },
  },
  {
    how: 'made from a v1 one under legacyHeaderAad',
    options: { ...OPTIONS, legacyHeaderAad: true },
    build: async (target, version): Promise<Buffer> => {
      const blob = await target.seal(
        new CryptoManager({ ...OPTIONS, legacyHeaderAad: true })
      );
      blob[MAGIC_LENGTH] = version;
      return blob;
    },
  },
];

/** What a v3 ciphertext that cannot be authenticated gives, in every method. */
const NOT_AUTHENTIC = {
  type: CryptoErrorType.DECRYPTION_FAILED,
  code: 'DECRYPTION_FAILED',
};

/** The plaintext, or the type and code of the `CryptoError`. */
async function outcomeOf(run: () => Promise<string>): Promise<unknown> {
  try {
    return await run();
  } catch (error) {
    if (!(error instanceof CryptoError)) {
      throw error;
    }
    return { type: error.type, code: error.code };
  }
}

describe.each(PATHS)('$name', target => {
  describe.each(FORGERIES)('given a v3-labelled blob $how', forgery => {
    it.each(['strict', 'reject'] as const)(
      'refuses it in %s mode without decrypting',
      async legacyMode => {
        const cm = new CryptoManager({ ...forgery.options, legacyMode });
        const blob = await forgery.build(target, V3);
        argon2Calls = 0;
        const pbkdf2 = jest.spyOn(nodeCrypto, 'pbkdf2Sync');
        const decipher = jest.spyOn(nodeCrypto, 'createDecipheriv');

        expect(await outcomeOf(() => target.open(cm, blob))).toEqual(
          NOT_AUTHENTIC
        );
        // Checking the commitment takes the key, once. The cost is the one in the
        // header, so it was read as a header and not as the salt of a v0 blob.
        expect(argon2Calls).toBe(target.kdf === 'argon2id' ? 1 : 0);
        expect(pbkdf2).toHaveBeenCalledTimes(target.kdf === 'pbkdf2' ? 1 : 0);
        expect(decipher).not.toHaveBeenCalled();
      }
    );

    it('does not open it in auto mode either', async () => {
      const cm = new CryptoManager(forgery.options);
      const blob = await forgery.build(target, V3);
      const decipher = jest.spyOn(nodeCrypto, 'createDecipheriv');
      expect(await outcomeOf(() => target.open(cm, blob))).toEqual(
        NOT_AUTHENTIC
      );
      // Not tried as v0 afterwards.
      expect(decipher).not.toHaveBeenCalled();
    });

    it('opens its twin labelled v1', async () => {
      const cm = new CryptoManager({
        ...forgery.options,
        legacyMode: 'strict',
      });
      const blob = await forgery.build(target, V1);
      argon2Calls = 0;
      const pbkdf2 = jest.spyOn(nodeCrypto, 'pbkdf2Sync');
      const decipher = jest.spyOn(nodeCrypto, 'createDecipheriv');
      expect(await outcomeOf(() => target.open(cm, blob))).toBe(PLAINTEXT);
      // The counter that stays at 0 for a refusal does count.
      expect(argon2Calls + pbkdf2.mock.calls.length).toBe(1);
      expect(decipher).toHaveBeenCalledTimes(1);
    });
  });

  it.each([
    [V3, true],
    [V1, false],
  ])(
    'opens the version %i that its encrypt method writes with keyCommitment %s',
    async (version, keyCommitment) => {
      const cm = new CryptoManager({ ...OPTIONS, keyCommitment });
      const blob = await target.seal(cm);
      expect(blob[MAGIC_LENGTH]).toBe(version);
      // Header, salt, IV, tag, and in v3 the commitment.
      expect(blob).toHaveLength(
        22 + 32 + 12 + 16 + (keyCommitment ? 32 : 0) + PLAINTEXT.length
      );
      expect(await outcomeOf(() => target.open(cm, blob))).toBe(PLAINTEXT);
    }
  );

  it('refuses a v3 header above the format caps, in auto mode too, before deriving a key', async () => {
    const cost =
      (target.kdf === 'argon2id'
        ? MAX_ARGON2_MEMORY_COST
        : MAX_PBKDF2_ITERATIONS) + 1;
    const blob = Buffer.concat([
      headerFor(target.kdf, V3, cost),
      nodeCrypto.randomBytes(64),
    ]);
    const pbkdf2 = jest.spyOn(nodeCrypto, 'pbkdf2Sync');
    expect(
      await outcomeOf(() => target.open(new CryptoManager(OPTIONS), blob))
    ).toEqual({
      type: CryptoErrorType.INVALID_INPUT,
      code: 'KDF_PARAMS_OUT_OF_BOUNDS',
    });
    expect(argon2Calls).toBe(0);
    expect(pbkdf2).not.toHaveBeenCalled();
  });

  // About one v0 salt in 2^32 starts with the four magic bytes. In auto mode a
  // blob that cannot be read as a versioned one is retried as v0. One that can is
  // not: a salt that looks like a valid v3 header is taken for one, as a salt that
  // looks like a valid v1 header always was.
  it.each([
    ['takes', 'a valid v3 header for one', V3, false],
    ['retries', 'a header of an unknown version as v0', 0x04, true],
  ])(
    '%s a v0 ciphertext whose random salt looks like %s',
    async (_verb, _what, version, opens) => {
      const salt = Buffer.concat([
        headerFor(target.kdf, version),
        nodeCrypto.randomBytes(10),
      ]);
      const blob = await sealByHand(
        target,
        salt,
        salt,
        Buffer.from(DEFAULT_AAD)
      );
      expect(
        await outcomeOf(() => target.open(new CryptoManager(OPTIONS), blob))
      ).toEqual(opens ? PLAINTEXT : NOT_AUTHENTIC);
    }
  );
});

describe('a version that the parser may learn to read one day', () => {
  // No ciphertext gets here: today `parseHeader` refuses all but 0x01 and 0x03. The
  // decrypt methods share this check so that adding a version to the parser alone
  // does not make them read it with the layout of another.
  class Exposed extends CryptoManager {
    public formatOf(version: number): string {
      return this.bodyFormatOf({
        version,
        kdfId: KDF_ID_ARGON2ID,
        params: { kind: 'argon2id', ...OPTIONS },
        headerLen: 22,
      });
    }
  }

  it('is refused by the check that every decrypt method makes', async () => {
    const cm = new Exposed(OPTIONS);
    const seen = [];
    for (const version of [0x00, V1, 0x02, V3, 0x04, 0xff]) {
      seen.push(await outcomeOf(async () => cm.formatOf(version)));
    }
    const refused = {
      type: CryptoErrorType.DECRYPTION_FAILED,
      code: 'UNSUPPORTED_VERSION',
    };
    expect(seen).toEqual([refused, 'v1', refused, 'v3', refused, refused]);
  });
});

describe('inspectHeader', () => {
  it.each([
    ['Node', new CryptoManager(OPTIONS)],
    ['browser', new BrowserCryptoManager(OPTIONS)],
  ])('reports version 3 in the %s build, for bytes and text', (_name, cm) => {
    const argon2 = Buffer.concat([
      headerFor('argon2id', V3),
      nodeCrypto.randomBytes(92),
    ]);
    const pbkdf2 = Buffer.concat([
      headerFor('pbkdf2', V3),
      nodeCrypto.randomBytes(92),
    ]);
    const expected = [
      {
        version: 3,
        kdfId: KDF_ID_ARGON2ID,
        params: {
          kind: 'argon2id',
          memoryCost: OPTIONS.memoryCost,
          timeCost: OPTIONS.timeCost,
          parallelism: OPTIONS.parallelism,
        },
        headerLen: 22,
      },
      {
        version: 3,
        kdfId: KDF_ID_PBKDF2_SHA256,
        params: {
          kind: 'pbkdf2-sha256',
          iterations: OPTIONS.pbkdf2Iterations,
        },
        headerLen: 22,
      },
    ];
    for (const read of [
      (blob: Buffer): unknown => cm.inspectHeader(new Uint8Array(blob)),
      (blob: Buffer): unknown => cm.inspectHeader(blob.toString('base64url')),
    ]) {
      expect([argon2, pbkdf2].map(read)).toEqual(expected);
    }
  });
});
