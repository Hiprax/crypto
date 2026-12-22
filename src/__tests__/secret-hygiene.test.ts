/**
 * What is left in memory after a call, and which GCM tags are accepted
 * (SF-04, SF-11).
 *
 * Buffers. A derived key, a container's data key and a decrypted plaintext pass
 * through more than one buffer: the KDF provider's own output, the output of
 * `decipher.update()`, the chunk the synchronous file loop reuses. Whether the
 * call returns or throws, each of them must be zero afterwards, except the one
 * handed to the caller and the ones the caller passed in.
 *
 * How the cases observe that:
 *
 *  - The three Argon2id providers are replaced by a cheap stand-in that keeps a
 *    reference to every buffer it returns. Its key depends on the password, so a
 *    wrong password fails authentication as it would with the real one.
 *    `pbkdf2Sync` is spied on and still runs.
 *  - `createCipheriv` / `createDecipheriv` are spied on and still run. The spy
 *    records the options and the key, and every `update()` / `final()` input and
 *    output, each with a copy of what it held at that moment. `createHmac` is
 *    spied on for its key: in format v3 the derived key goes there, and the cipher
 *    gets another one that is made from it.
 *  - The container keeps further copies (the digest of the plaintext, the file
 *    name). Those cases record every array made with `new Uint8Array` or
 *    `TextEncoder` and search them all for the secret, in both builds. A Node
 *    `Buffer` is not seen that way; the browser build has none.
 *
 * A recorded buffer must have held something first, and the number recorded is
 * exact; otherwise "all zero" would also be true of a buffer nobody filled.
 *
 * Not covered: the chunks of the async file methods. They belong to the streams they
 * pass through, and nothing clears them (README "Memory Security" says so).
 *
 * Tag length. AES-GCM also defines tags shorter than 16 bytes, and Node accepts
 * them unless it is told the length to expect. Every cipher must be told.
 */
import { afterAll, afterEach, describe, expect, it, jest } from '@jest/globals';
import nodeCrypto from 'node:crypto';
import * as realFs from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------------

/** A buffer the library handled, and a copy of what it held when recorded. */
interface Seen {
  readonly label: string;
  readonly buffer: Uint8Array;
  readonly held: Buffer;
}

interface GcmCall {
  readonly algorithm: string;
  readonly options: unknown;
}

let kdfOutputs: Seen[] = [];
let keys: Seen[] = [];
let inputs: Seen[] = [];
let outputs: Seen[] = [];
let cipherCalls: GcmCall[] = [];
let decipherCalls: GcmCall[] = [];
/** When > 0, `final()` hands out that many bytes `update()` held back. */
let heldBackBytes = 0;
/** When set, the `update()` call with this number throws this error. */
let updateFailure: { call: number; error: Error } | null = null;
/** When set, turning the output of `update()` into a string throws this. */
let decodingFailure: Error | null = null;

function see(list: Seen[], what: string, buffer: Uint8Array): void {
  list.push({
    label: `${what} #${list.length + 1} (${buffer.length} bytes)`,
    buffer,
    held: Buffer.from(buffer),
  });
}

function resetRecords(): void {
  kdfOutputs = [];
  keys = [];
  inputs = [];
  outputs = [];
  cipherCalls = [];
  decipherCalls = [];
}

const isZero = (bytes: Uint8Array): boolean => bytes.every(b => b === 0);

/** The recorded buffers that still hold anything, by name. */
const notZero = (...lists: Seen[][]): string[] =>
  lists
    .flat()
    .filter(seen => !isZero(seen.buffer))
    .map(seen => seen.label);

/** The recorded buffers that no longer hold what they held, by name. */
const changed = (list: Seen[]): string[] =>
  list.filter(seen => !seen.held.equals(seen.buffer)).map(seen => seen.label);

// ---------------------------------------------------------------------------
// Stand-ins for the KDF providers, and a switch on the synchronous writes
// ---------------------------------------------------------------------------

/** A cheap KDF whose key depends on the password; its output is recorded. */
function standInArgon2id(password: string, salt: Uint8Array): Buffer {
  if (kdfFails) {
    throw new Error('the stand-in KDF was told to fail');
  }
  const key = Buffer.alloc(32);
  nodeCrypto
    .createHash('sha256')
    .update(salt)
    .update(password)
    .digest()
    .copy(key);
  see(kdfOutputs, 'provider output', key);
  return key;
}

let nativeAvailable = true;
/** Makes the stand-in fail, as a provider that runs out of memory would. */
let kdfFails = false;

jest.unstable_mockModule('argon2', () => ({
  default: {
    // Read on every load attempt, so one test file can use all three providers.
    get hash(): unknown {
      return nativeAvailable
        ? async (
            password: string,
            options: { salt: Uint8Array }
          ): Promise<Buffer> => standInArgon2id(password, options.salt)
        : undefined;
    },
  },
}));
jest.unstable_mockModule('hash-wasm', () => ({
  argon2id: async (options: {
    password: string;
    salt: Uint8Array;
  }): Promise<Uint8Array> => {
    const key = standInArgon2id(options.password, options.salt);
    // hash-wasm returns a plain Uint8Array, not a Buffer.
    return new Uint8Array(key.buffer, key.byteOffset, key.length);
  },
}));

/** When set, runs before each synchronous write the library makes. */
let beforeWrite: (() => void) | null = null;

jest.unstable_mockModule('node:fs', () => ({
  ...realFs,
  writeFileSync: (...args: Parameters<typeof realFs.writeFileSync>): void => {
    beforeWrite?.();
    realFs.writeFileSync(...args);
  },
}));

const {
  CryptoManager,
  __peekArgon2ProviderForTesting,
  __resetArgon2ModuleCacheForTesting,
} = await import('../crypto-manager');
const { CryptoManager: BrowserCryptoManager } =
  await import('../crypto-manager.browser');
const { nodeEngine } = await import('../engine.node');
const { parseV2Meta, serializeV2Meta } = await import('../core');
const { CryptoError } = await import('../types');

type Argon2 = typeof nodeCrypto.argon2;

/**
 * Run `fn` with `crypto.argon2` replaced by `stub`, or absent when `stub` is
 * `undefined`, and put the original property back afterwards. Duplicated per
 * suite on purpose: any `.ts` file under `src/__tests__/` is collected as a
 * suite, so there is no shared helper file.
 */
async function withNodeBuiltinArgon2Stub<T>(
  stub: Argon2 | undefined,
  fn: () => Promise<T>
): Promise<T> {
  const original = Object.getOwnPropertyDescriptor(nodeCrypto, 'argon2');
  delete (nodeCrypto as { argon2?: Argon2 }).argon2;
  if (stub !== undefined) {
    Object.defineProperty(nodeCrypto, 'argon2', {
      value: stub,
      writable: true,
      configurable: true,
      enumerable: true,
    });
  }
  try {
    return await fn();
  } finally {
    delete (nodeCrypto as { argon2?: Argon2 }).argon2;
    if (original !== undefined) {
      Object.defineProperty(nodeCrypto, 'argon2', original);
    }
  }
}

const builtinStub = ((
  _algorithm: string,
  parameters: { message: string; nonce: Uint8Array },
  callback: (error: Error | null, key: Buffer) => void
): void => {
  callback(null, standInArgon2id(parameters.message, parameters.nonce));
}) as unknown as Argon2;

type Provider = 'native' | 'node' | 'wasm';

/** Run `fn` with exactly `provider` answering, and prove that it did. */
async function withProvider<T>(
  provider: Provider,
  fn: () => Promise<T>
): Promise<T> {
  nativeAvailable = provider === 'native';
  __resetArgon2ModuleCacheForTesting();
  try {
    return await withNodeBuiltinArgon2Stub(
      provider === 'node' ? builtinStub : undefined,
      async () => {
        const result = await fn();
        expect(await __peekArgon2ProviderForTesting()).toBe(provider);
        return result;
      }
    );
  } finally {
    nativeAvailable = true;
    __resetArgon2ModuleCacheForTesting();
  }
}

// ---------------------------------------------------------------------------
// The spies
// ---------------------------------------------------------------------------

const realCreateCipheriv = nodeCrypto.createCipheriv;
const realCreateDecipheriv = nodeCrypto.createDecipheriv;
const realCreateHmac = nodeCrypto.createHmac;
const realPbkdf2Sync = nodeCrypto.pbkdf2Sync;

type Transform = nodeCrypto.CipherGCM | nodeCrypto.DecipherGCM;

/** Record what goes into and comes out of one cipher or decipher. */
function record(transform: Transform): void {
  const update = transform.update.bind(transform) as (d: Uint8Array) => Buffer;
  const final = transform.final.bind(transform) as () => Buffer;
  let heldBack = Buffer.alloc(0);
  const patched = {
    update: (data: Uint8Array): Buffer => {
      see(inputs, 'input', data);
      if (inputs.length === updateFailure?.call) {
        throw updateFailure.error;
      }
      let out = update(data);
      if (heldBackBytes > 0) {
        const whole = out;
        out = Buffer.from(whole.subarray(0, whole.length - heldBackBytes));
        heldBack = Buffer.from(whole.subarray(whole.length - heldBackBytes));
      }
      see(outputs, 'update() output', out);
      const failure = decodingFailure;
      if (failure !== null) {
        out.toString = (): never => {
          throw failure;
        };
      }
      return out;
    },
    final: (): Buffer => {
      const rest = final();
      if (heldBack.length === 0) {
        return rest;
      }
      see(outputs, 'final() output', heldBack);
      return heldBack;
    },
  };
  Object.assign(transform, patched);
}

function installSpies(): void {
  resetRecords();
  jest.spyOn(nodeCrypto, 'createCipheriv').mockImplementation(((
    ...args: Parameters<typeof realCreateCipheriv>
  ) => {
    cipherCalls.push({ algorithm: args[0], options: args[3] });
    see(keys, 'cipher key', args[1] as Uint8Array);
    const cipher = realCreateCipheriv(...args);
    record(cipher as nodeCrypto.CipherGCM);
    return cipher;
  }) as unknown as typeof realCreateCipheriv);
  jest.spyOn(nodeCrypto, 'createDecipheriv').mockImplementation(((
    ...args: Parameters<typeof realCreateDecipheriv>
  ) => {
    decipherCalls.push({ algorithm: args[0], options: args[3] });
    see(keys, 'decipher key', args[1] as Uint8Array);
    const decipher = realCreateDecipheriv(...args);
    record(decipher as nodeCrypto.DecipherGCM);
    return decipher;
  }) as unknown as typeof realCreateDecipheriv);
  jest.spyOn(nodeCrypto, 'createHmac').mockImplementation(((
    ...args: Parameters<typeof realCreateHmac>
  ) => {
    see(keys, 'HMAC key', args[1] as Uint8Array);
    return realCreateHmac(...args);
  }) as typeof realCreateHmac);
  jest.spyOn(nodeCrypto, 'pbkdf2Sync').mockImplementation(((
    ...args: Parameters<typeof realPbkdf2Sync>
  ) => {
    const key = realPbkdf2Sync(...args);
    see(kdfOutputs, 'pbkdf2Sync output', key);
    return key;
  }) as typeof realPbkdf2Sync);
}

const TEST_DIR = realFs.mkdtempSync(
  path.join(tmpdir(), 'secret-hygiene-test-')
);

afterEach(() => {
  jest.restoreAllMocks();
  beforeWrite = null;
  heldBackBytes = 0;
  updateFailure = null;
  decodingFailure = null;
  kdfFails = false;
});
afterAll(() => {
  realFs.rmSync(TEST_DIR, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const PASSWORD = 'the right passphrase, long enough';
const WRONG = 'the wrong passphrase, long enough';
const PLAINTEXT = 'a plaintext of more than thirty-two bytes, all of them set';
const PLAINTEXT_BYTES = Buffer.from(PLAINTEXT, 'utf8');
const CHUNK = 64 * 1024;
/** Two rounds of the synchronous file loop, the second one short. */
const FILE_BYTES = Buffer.alloc(CHUNK + 1000, 'file plaintext ');
const FILENAME = 'confidential-file-name.pdf';
const MIME = 'application/x-confidential';

const LOW_COST = {
  memoryCost: 2 ** 14,
  timeCost: 1,
  parallelism: 1,
  pbkdf2Iterations: 1000,
} as const;

type NodeManager = InstanceType<typeof CryptoManager>;
const newManager = (options: object = {}): NodeManager =>
  new CryptoManager({ ...LOW_COST, ...options });
/** Makes every encrypt method but `encryptContainer` write format v3. */
const V3 = { keyCommitment: true };

let fileCount = 0;
const newPath = (): string => path.join(TEST_DIR, `file-${(fileCount += 1)}`);
function newFile(content: Uint8Array): string {
  const file = newPath();
  realFs.writeFileSync(file, content);
  return file;
}

/** A copy with the last byte changed: the tag check, and only it, fails. */
function tampered(bytes: Uint8Array): Buffer {
  const copy = Buffer.from(bytes);
  copy[copy.length - 1] = (copy[copy.length - 1] ?? 0) ^ 1;
  return copy;
}

/** How one decrypt method is called, and what it is expected to touch. */
interface DecryptMethod {
  readonly name: string;
  /** `null`: the method derives no key; the caller supplies it. */
  readonly kdf: 'argon2id' | 'pbkdf2' | null;
  /** Options of the manager, besides the costs. */
  readonly options?: object;
  readonly seal: (cm: NodeManager) => Promise<Buffer>;
  /** Decrypt; resolve to the caller's own buffer, or null when there is none. */
  readonly open: (
    cm: NodeManager,
    sealed: Buffer,
    password: string
  ) => Promise<Uint8Array | null>;
  readonly plaintext: Buffer;
  /** `update()` calls when it succeeds / is given a wrong key / is tampered. */
  readonly updates: readonly [number, number, number];
  /** Keys handed to a cipher or a MAC, likewise, where it is not one per cipher. */
  readonly keyUses?: readonly [number, number, number];
  /** The bytes given to `update()` belong to the caller, so they must survive. */
  readonly callerOwnsInput: boolean;
  readonly failureCode: string;
}

const CALLER_IV = Buffer.alloc(12, 0x21);
const callerKey = (password: string): Buffer =>
  nodeCrypto.createHash('sha256').update(password).digest();

const DECRYPT_METHODS: readonly DecryptMethod[] = [
  {
    name: 'decryptText',
    kdf: 'argon2id',
    seal: async (cm): Promise<Buffer> =>
      Buffer.from(await cm.encryptText(PLAINTEXT, PASSWORD), 'base64url'),
    open: async (cm, sealed, password): Promise<Uint8Array | null> => {
      const text = await cm.decryptText(sealed.toString('base64url'), password);
      expect(text).toBe(PLAINTEXT);
      return null;
    },
    plaintext: PLAINTEXT_BYTES,
    updates: [1, 1, 1],
    callerOwnsInput: false,
    failureCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'decryptBytes',
    kdf: 'argon2id',
    seal: async (cm): Promise<Buffer> =>
      Buffer.from(await cm.encryptBytes(PLAINTEXT_BYTES, PASSWORD)),
    open: (cm, sealed, password) => cm.decryptBytes(sealed, password),
    plaintext: PLAINTEXT_BYTES,
    updates: [1, 1, 1],
    callerOwnsInput: true,
    failureCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'decryptText of a v3 ciphertext',
    kdf: 'argon2id',
    options: V3,
    seal: async (cm): Promise<Buffer> =>
      Buffer.from(await cm.encryptText(PLAINTEXT, PASSWORD), 'base64url'),
    open: async (cm, sealed, password): Promise<Uint8Array | null> => {
      const text = await cm.decryptText(sealed.toString('base64url'), password);
      expect(text).toBe(PLAINTEXT);
      return null;
    },
    plaintext: PLAINTEXT_BYTES,
    updates: [1, 0, 1],
    // The derived key checks the commitment and gives the encryption key, which
    // the cipher gets. A wrong password is noticed at the first of the three.
    keyUses: [3, 1, 3],
    callerOwnsInput: false,
    failureCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'decryptBytes of a v3 ciphertext',
    kdf: 'argon2id',
    options: V3,
    seal: async (cm): Promise<Buffer> =>
      Buffer.from(await cm.encryptBytes(PLAINTEXT_BYTES, PASSWORD)),
    open: (cm, sealed, password) => cm.decryptBytes(sealed, password),
    plaintext: PLAINTEXT_BYTES,
    updates: [1, 0, 1],
    keyUses: [3, 1, 3],
    callerOwnsInput: true,
    failureCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'decryptContainer',
    kdf: 'argon2id',
    seal: async (cm): Promise<Buffer> =>
      Buffer.from(
        await cm.encryptContainer(PLAINTEXT_BYTES, PASSWORD, {
          filename: FILENAME,
          mime: MIME,
        })
      ),
    open: async (cm, sealed, password): Promise<Uint8Array | null> => {
      const { data, meta } = await cm.decryptContainer(sealed, password);
      expect(meta).toEqual({
        filename: FILENAME,
        mime: MIME,
        size: PLAINTEXT_BYTES.length,
      });
      return data;
    },
    plaintext: PLAINTEXT_BYTES,
    // The data key, the metadata block and the payload. A changed last byte
    // fails the payload only, when the first two are already decrypted.
    updates: [3, 1, 3],
    callerOwnsInput: true,
    failureCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'decryptData',
    kdf: null,
    // Layout of this fixture only: ciphertext, then the tag.
    seal: async (cm): Promise<Buffer> => {
      const { encrypted, tag } = cm.encryptData(
        PLAINTEXT_BYTES,
        callerKey(PASSWORD),
        CALLER_IV
      );
      return Buffer.concat([encrypted, tag]);
    },
    open: async (cm, sealed, password): Promise<Uint8Array | null> => {
      const split = sealed.length - 16;
      return cm.decryptData(
        sealed.subarray(0, split),
        callerKey(password),
        CALLER_IV,
        sealed.subarray(split)
      );
    },
    plaintext: PLAINTEXT_BYTES,
    updates: [1, 1, 1],
    callerOwnsInput: true,
    failureCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'decryptTextSync',
    kdf: 'pbkdf2',
    seal: async (cm): Promise<Buffer> =>
      Buffer.from(cm.encryptTextSync(PLAINTEXT, PASSWORD), 'base64url'),
    open: async (cm, sealed, password): Promise<Uint8Array | null> => {
      const text = cm.decryptTextSync(sealed.toString('base64url'), password);
      expect(text).toBe(PLAINTEXT);
      return null;
    },
    plaintext: PLAINTEXT_BYTES,
    updates: [1, 1, 1],
    callerOwnsInput: false,
    failureCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'decryptTextSync of a v3 ciphertext',
    kdf: 'pbkdf2',
    options: V3,
    seal: async (cm): Promise<Buffer> =>
      Buffer.from(cm.encryptTextSync(PLAINTEXT, PASSWORD), 'base64url'),
    open: async (cm, sealed, password): Promise<Uint8Array | null> => {
      const text = cm.decryptTextSync(sealed.toString('base64url'), password);
      expect(text).toBe(PLAINTEXT);
      return null;
    },
    plaintext: PLAINTEXT_BYTES,
    updates: [1, 0, 1],
    keyUses: [3, 1, 3],
    callerOwnsInput: false,
    failureCode: 'DECRYPTION_FAILED',
  },
  {
    name: 'decryptFileSync',
    kdf: 'pbkdf2',
    seal: async (cm): Promise<Buffer> => {
      const out = newPath();
      cm.encryptFileSync(newFile(FILE_BYTES), out, PASSWORD);
      return realFs.readFileSync(out);
    },
    open: async (cm, sealed, password): Promise<Uint8Array | null> => {
      const out = newPath();
      try {
        cm.decryptFileSync(newFile(sealed), out, password);
      } catch (error) {
        expect(realFs.existsSync(out)).toBe(false);
        throw error;
      }
      expect(realFs.readFileSync(out).equals(FILE_BYTES)).toBe(true);
      return null;
    },
    plaintext: FILE_BYTES,
    updates: [2, 2, 2],
    callerOwnsInput: false,
    failureCode: 'SYNC_FILE_DECRYPTION_FAILED',
  },
  {
    name: 'decryptFileSync of a v3 file',
    kdf: 'pbkdf2',
    options: V3,
    seal: async (cm): Promise<Buffer> => {
      const out = newPath();
      cm.encryptFileSync(newFile(FILE_BYTES), out, PASSWORD);
      return realFs.readFileSync(out);
    },
    open: async (cm, sealed, password): Promise<Uint8Array | null> => {
      const out = newPath();
      try {
        cm.decryptFileSync(newFile(sealed), out, password);
      } catch (error) {
        expect(realFs.existsSync(out)).toBe(false);
        throw error;
      }
      expect(realFs.readFileSync(out).equals(FILE_BYTES)).toBe(true);
      return null;
    },
    plaintext: FILE_BYTES,
    updates: [2, 0, 2],
    keyUses: [3, 1, 3],
    callerOwnsInput: false,
    failureCode: 'DECRYPTION_FAILED',
  },
];

/** `{ type, code }` of the CryptoError `call` rejects with. */
async function failureOf(
  call: () => Promise<unknown>
): Promise<{ type: string; code: string }> {
  try {
    await call();
  } catch (error) {
    expect(error).toBeInstanceOf(CryptoError);
    const { type, code } = error as InstanceType<typeof CryptoError>;
    return { type, code };
  }
  throw new Error('expected the call to fail, but it succeeded');
}

/** What must hold after any decrypt, returned or thrown. */
function expectNothingLeft(
  method: DecryptMethod,
  updates: number,
  returned: Uint8Array | null,
  keyUses?: number
): void {
  // Every list was really filled, with bytes that were not zero to begin with.
  expect(kdfOutputs).toHaveLength(method.kdf === null ? 0 : 1);
  expect(outputs).toHaveLength(updates);
  expect(inputs).toHaveLength(updates);
  if (keyUses !== undefined) {
    expect(keys).toHaveLength(keyUses);
  }
  for (const seen of [...kdfOutputs, ...keys, ...inputs, ...outputs]) {
    expect({ [seen.label]: isZero(seen.held) }).toEqual({
      [seen.label]: false,
    });
  }

  expect(
    notZero(
      kdfOutputs,
      outputs.filter(seen => seen.buffer !== returned)
    )
  ).toEqual([]);

  if (method.kdf === null) {
    expect(changed(keys)).toEqual([]);
  } else {
    expect(notZero(keys)).toEqual([]);
  }
  if (method.callerOwnsInput) {
    expect(changed(inputs)).toEqual([]);
  } else {
    expect(notZero(inputs)).toEqual([]);
  }
}

// ---------------------------------------------------------------------------
// Decrypting
// ---------------------------------------------------------------------------

const PROVIDERS: readonly Provider[] = ['native', 'node', 'wasm'];

/** Every method, and the ones that use Argon2id once per provider. */
const DECRYPT_CASES = DECRYPT_METHODS.flatMap(method =>
  (method.kdf === 'argon2id' ? PROVIDERS : (['native'] as const)).map(
    provider => ({
      title:
        method.kdf === 'argon2id'
          ? `${method.name} (${provider} provider)`
          : method.name,
      method,
      provider,
    })
  )
);

/** Run a decrypt case; methods without Argon2id load no provider at all. */
const inProvider = <T>(
  method: DecryptMethod,
  provider: Provider,
  fn: () => Promise<T>
): Promise<T> =>
  method.kdf === 'argon2id' ? withProvider(provider, fn) : fn();

describe('a decrypt that returns', () => {
  it.each(DECRYPT_CASES)(
    '$title leaves no key and no plaintext behind, except the buffer it returns',
    async ({ method, provider }) => {
      const cm = newManager(method.options);
      const sealed = await method.seal(cm);
      installSpies();

      const returned = await inProvider(method, provider, () =>
        method.open(cm, sealed, PASSWORD)
      );

      expectNothingLeft(
        method,
        method.updates[0],
        returned,
        method.keyUses?.[0]
      );
      if (returned !== null) {
        // It is the decipher's own output, not a second copy of it...
        expect(returned === outputs.at(-1)?.buffer).toBe(true);
        // ...and it still holds the plaintext.
        expect(Buffer.from(returned).equals(method.plaintext)).toBe(true);
      }
    }
  );
});

describe('a decrypt that fails', () => {
  it.each(DECRYPT_CASES)(
    '$title leaves nothing behind after a wrong password',
    async ({ method, provider }) => {
      const cm = newManager(method.options);
      const sealed = await method.seal(cm);
      installSpies();

      const failure = await inProvider(method, provider, () =>
        failureOf(() => method.open(cm, sealed, WRONG))
      );

      expect(failure).toEqual({
        type: 'DECRYPTION_FAILED',
        code: method.failureCode,
      });
      expectNothingLeft(method, method.updates[1], null, method.keyUses?.[1]);
    }
  );

  it.each(DECRYPT_CASES)(
    '$title leaves nothing behind after the ciphertext was changed',
    async ({ method, provider }) => {
      const cm = newManager(method.options);
      const sealed = tampered(await method.seal(cm));
      installSpies();

      const failure = await inProvider(method, provider, () =>
        failureOf(() => method.open(cm, sealed, PASSWORD))
      );

      expect(failure).toEqual({
        type: 'DECRYPTION_FAILED',
        code: method.failureCode,
      });
      expectNothingLeft(method, method.updates[2], null, method.keyUses?.[2]);
      // The right key was used, so what was wiped really was the plaintext.
      const recovered = outputs.at(-1)?.held ?? Buffer.alloc(0);
      expect(recovered.length).toBeGreaterThan(0);
      expect(method.plaintext.includes(recovered.subarray(0, 32))).toBe(true);
    }
  );

  it('decryptFileSync leaves nothing behind when the plaintext cannot be written', async () => {
    const cm = newManager();
    const out = newPath();
    const encrypted = newPath();
    cm.encryptFileSync(newFile(FILE_BYTES), encrypted, PASSWORD);
    installSpies();
    beforeWrite = (): void => {
      throw new Error('ENOSPC: no space left on device');
    };

    const failure = await failureOf(async () =>
      cm.decryptFileSync(encrypted, out, PASSWORD)
    );

    expect(failure).toEqual({
      type: 'DECRYPTION_FAILED',
      code: 'SYNC_FILE_DECRYPTION_FAILED',
    });
    expect(outputs).toHaveLength(1);
    expect(outputs[0]?.held.equals(FILE_BYTES.subarray(0, CHUNK))).toBe(true);
    expect(notZero(kdfOutputs, keys, inputs, outputs)).toEqual([]);
    const leftOver = realFs
      .readdirSync(TEST_DIR)
      .filter(name => name.startsWith(path.basename(out)));
    expect(leftOver).toEqual([]);
  });
});

describe('a container whose payload does not match its digest', () => {
  // Both are authenticated, so in practice the producer sealed a wrong digest;
  // here the one computed from the payload is replaced. The mismatch is noticed
  // when the whole payload has been decrypted.
  it('decryptContainer leaves no key and no plaintext behind', async () => {
    const method = DECRYPT_METHODS.find(
      candidate => candidate.name === 'decryptContainer'
    ) as DecryptMethod;
    const cm = newManager();
    const sealed = await method.seal(cm);
    installSpies();
    jest
      .spyOn(nodeEngine, 'sha256')
      .mockResolvedValueOnce(new Uint8Array(32).fill(1));

    const failure = await failureOf(() => method.open(cm, sealed, PASSWORD));

    expect(failure).toEqual({
      type: 'DECRYPTION_FAILED',
      code: 'CONTAINER_INTEGRITY_FAILED',
    });
    expect(outputs.at(-1)?.held.equals(PLAINTEXT_BYTES)).toBe(true);
    expectNothingLeft(method, 3, null);
  });
});

describe('a decrypted text that cannot be turned into a string', () => {
  // The last step, after the tag has been accepted. No input is known that makes
  // it fail (the text always fits: its ciphertext was a string too, and a longer
  // one), so the failure is simulated. `decryptText` decodes with `TextDecoder`,
  // `decryptTextSync` with the buffer's own `toString()`.
  it.each([
    ['decryptText', 'TEXT_DECRYPTION_FAILED'],
    ['decryptTextSync', 'SYNC_TEXT_DECRYPTION_FAILED'],
  ])('%s leaves no key and no plaintext behind', async (name, code) => {
    const method = DECRYPT_METHODS.find(
      candidate => candidate.name === name
    ) as DecryptMethod;
    const cm = newManager();
    const sealed = await method.seal(cm);
    const failure = new Error('simulated decoding failure');
    installSpies();
    decodingFailure = failure;
    jest.spyOn(TextDecoder.prototype, 'decode').mockImplementation(() => {
      throw failure;
    });

    const error: unknown = await method
      .open(cm, sealed, PASSWORD)
      .catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(CryptoError);
    expect(error).toMatchObject({ type: 'DECRYPTION_FAILED', code });
    expect((error as Error).cause).toBe(failure);
    expect(outputs[0]?.held.equals(PLAINTEXT_BYTES)).toBe(true);
    expectNothingLeft(method, 1, null);
  });
});

describe('a decipher that holds bytes back until final()', () => {
  // GCM never does, on any supported Node. The code still has to join the two
  // parts in the right order and wipe both, so the spy splits the output.
  const HELD_BACK = [
    {
      name: 'decryptBytes',
      run: async (cm: NodeManager): Promise<Uint8Array> => {
        const sealed = await cm.encryptBytes(PLAINTEXT_BYTES, PASSWORD);
        installSpies();
        return cm.decryptBytes(sealed, PASSWORD);
      },
    },
    {
      name: 'decryptData',
      run: async (cm: NodeManager): Promise<Uint8Array> => {
        const key = callerKey(PASSWORD);
        const { encrypted, tag } = cm.encryptData(
          PLAINTEXT_BYTES,
          key,
          CALLER_IV
        );
        installSpies();
        return cm.decryptData(encrypted, key, CALLER_IV, tag);
      },
    },
    {
      name: 'decryptFileSync',
      run: async (cm: NodeManager): Promise<Uint8Array> => {
        const encrypted = newPath();
        const out = newPath();
        cm.encryptFileSync(newFile(PLAINTEXT_BYTES), encrypted, PASSWORD);
        installSpies();
        cm.decryptFileSync(encrypted, out, PASSWORD);
        return realFs.readFileSync(out);
      },
    },
  ];

  it('decryptFile produces the whole plaintext of a v3 file', async () => {
    const cm = newManager(V3);
    const encrypted = newPath();
    const out = newPath();
    await cm.encryptFile(newFile(PLAINTEXT_BYTES), encrypted, PASSWORD);
    installSpies();
    heldBackBytes = 3;
    await cm.decryptFile(encrypted, out, PASSWORD);
    expect(realFs.readFileSync(out).equals(PLAINTEXT_BYTES)).toBe(true);
    expect(outputs.map(seen => seen.held.length)).toEqual([
      PLAINTEXT_BYTES.length - 3,
      3,
    ]);
  });

  it.each(HELD_BACK)(
    '$name produces the whole plaintext and wipes both parts',
    async ({ run }) => {
      heldBackBytes = 3;
      const result = await run(newManager());

      expect(PLAINTEXT_BYTES.equals(result)).toBe(true);
      expect(outputs.map(seen => seen.held.length)).toEqual([
        PLAINTEXT_BYTES.length - 3,
        3,
      ]);
      expect(notZero(outputs)).toEqual([]);
    }
  );
});

// ---------------------------------------------------------------------------
// Keys and plaintext on the way in
// ---------------------------------------------------------------------------

describe('deriveKey', () => {
  it.each(PROVIDERS)(
    'wipes the %s provider output and returns a key that does not share its memory',
    async provider => {
      const cm = newManager();
      const salt = Buffer.alloc(32, 7);
      resetRecords();

      const key = await withProvider(provider, () =>
        cm.deriveKey(PASSWORD, salt)
      );

      expect(kdfOutputs).toHaveLength(1);
      const provided = kdfOutputs[0] as Seen;
      expect(isZero(provided.held)).toBe(false);
      expect(notZero(kdfOutputs)).toEqual([]);
      // The caller's key is intact.
      expect(key.equals(provided.held)).toBe(true);
      expect(key.buffer === provided.buffer.buffer).toBe(false);
    }
  );
});

interface EncryptMethod {
  readonly name: string;
  readonly provider: Provider | null;
  /** Options of the manager, besides the costs. */
  readonly options?: object;
  readonly run: (cm: NodeManager) => Promise<unknown>;
  /** Inputs of `update()`, by position, that belong to the caller. */
  readonly callerInputs: readonly number[];
  readonly inputCount: number;
}

const ENCRYPT_METHODS: readonly EncryptMethod[] = [
  {
    name: 'encryptText',
    provider: 'native',
    run: cm => cm.encryptText(PLAINTEXT, PASSWORD),
    callerInputs: [],
    inputCount: 1,
  },
  {
    name: 'encryptBytes',
    provider: 'native',
    run: cm => cm.encryptBytes(PLAINTEXT_BYTES, PASSWORD),
    callerInputs: [0],
    inputCount: 1,
  },
  {
    name: 'encryptText in format v3',
    provider: 'native',
    options: V3,
    run: cm => cm.encryptText(PLAINTEXT, PASSWORD),
    callerInputs: [],
    inputCount: 1,
  },
  {
    name: 'encryptBytes in format v3',
    provider: 'native',
    options: V3,
    run: cm => cm.encryptBytes(PLAINTEXT_BYTES, PASSWORD),
    callerInputs: [0],
    inputCount: 1,
  },
  {
    name: 'encryptContainer',
    provider: 'native',
    run: cm =>
      cm.encryptContainer(PLAINTEXT_BYTES, PASSWORD, { filename: FILENAME }),
    // The data key, the metadata block, then the caller's payload.
    callerInputs: [2],
    inputCount: 3,
  },
  {
    name: 'encryptTextSync',
    provider: null,
    run: async cm => cm.encryptTextSync(PLAINTEXT, PASSWORD),
    callerInputs: [],
    inputCount: 1,
  },
  {
    name: 'encryptTextSync in format v3',
    provider: null,
    options: V3,
    run: async cm => cm.encryptTextSync(PLAINTEXT, PASSWORD),
    callerInputs: [],
    inputCount: 1,
  },
  {
    name: 'encryptFileSync',
    provider: null,
    run: async cm =>
      cm.encryptFileSync(newFile(FILE_BYTES), newPath(), PASSWORD),
    callerInputs: [],
    inputCount: 2,
  },
  {
    name: 'encryptFileSync in format v3',
    provider: null,
    options: V3,
    run: async cm =>
      cm.encryptFileSync(newFile(FILE_BYTES), newPath(), PASSWORD),
    callerInputs: [],
    inputCount: 2,
  },
];

describe('an encrypt that returns', () => {
  it.each(ENCRYPT_METHODS)(
    '$name leaves no key and no copy of the plaintext behind',
    async ({ provider, options, run, callerInputs, inputCount }) => {
      const cm = newManager(options);
      installSpies();

      await (provider === null
        ? run(cm)
        : withProvider(provider, () => run(cm)));

      expect(kdfOutputs).toHaveLength(1);
      expect(inputs).toHaveLength(inputCount);
      expect(notZero(kdfOutputs, keys)).toEqual([]);
      expect(
        notZero(inputs.filter((_seen, i) => !callerInputs.includes(i)))
      ).toEqual([]);
      expect(
        changed(inputs.filter((_seen, i) => callerInputs.includes(i)))
      ).toEqual([]);
    }
  );
});

describe('an encryptContainer that fails after the key derivation', () => {
  // It encrypts three things, in this order: the data key under the derived
  // key, then the metadata block and the payload under the data key.
  it.each([
    ['data key', 1],
    ['metadata block', 2],
    ['payload', 3],
  ])(
    'while encrypting the %s leaves no key and no metadata behind',
    async (_part, call) => {
      const cm = newManager();
      const failure = new Error('simulated cipher failure');
      installSpies();
      updateFailure = { call, error: failure };

      const error: unknown = await cm
        .encryptContainer(PLAINTEXT_BYTES, PASSWORD, {
          filename: FILENAME,
          mime: MIME,
        })
        .catch((caught: unknown) => caught);

      expect(error).toBeInstanceOf(CryptoError);
      expect(error).toMatchObject({
        type: 'ENCRYPTION_FAILED',
        code: 'CONTAINER_ENCRYPTION_FAILED',
      });
      expect((error as Error).cause).toBe(failure);

      // What there was to clear: one key per cipher, and the inputs so far.
      const [dataKey, metadata, payload] = inputs;
      expect(kdfOutputs).toHaveLength(1);
      expect(keys).toHaveLength(call);
      expect(inputs).toHaveLength(call);
      for (const seen of [...kdfOutputs, ...keys, dataKey as Seen]) {
        expect(isZero(seen.held)).toBe(false);
      }
      expect(metadata?.held.includes(FILENAME)).toBe(
        call > 1 ? true : undefined
      );

      expect(notZero(kdfOutputs, keys, inputs.slice(0, 2))).toEqual([]);
      // The payload belongs to the caller.
      expect(payload?.buffer).toBe(call > 2 ? PLAINTEXT_BYTES : undefined);
      expect(PLAINTEXT_BYTES.equals(Buffer.from(PLAINTEXT, 'utf8'))).toBe(true);
    }
  );
});

describe('an encryptBytes in format v3 that fails', () => {
  // The derived key is used twice, for the commitment and for the encryption key,
  // and the encryption key once.
  it.each([
    ['computing the commitment', 1],
    ['deriving the encryption key', 2],
    ['encrypting', 3],
  ])('while %s leaves no key behind', async (_step, step) => {
    const cm = newManager(V3);
    const failure = new Error('simulated failure');
    installSpies();
    if (step === 3) {
      updateFailure = { call: 1, error: failure };
    } else {
      const realHmac = nodeEngine.hmacSha256;
      let calls = 0;
      jest.spyOn(nodeEngine, 'hmacSha256').mockImplementation((key, data) => {
        calls += 1;
        return calls === step ? Promise.reject(failure) : realHmac(key, data);
      });
    }

    const error: unknown = await cm
      .encryptBytes(PLAINTEXT_BYTES, PASSWORD)
      .catch((caught: unknown) => caught);

    expect(error).toMatchObject({
      type: 'ENCRYPTION_FAILED',
      code: 'ENCRYPTION_FAILED',
      cause: failure,
    });
    // The key that was derived, and those that were handed on before the failure.
    expect(kdfOutputs).toHaveLength(1);
    expect(keys).toHaveLength(step === 3 ? 3 : step - 1);
    for (const seen of [...kdfOutputs, ...keys]) {
      expect(isZero(seen.held)).toBe(false);
    }
    expect(notZero(kdfOutputs, keys)).toEqual([]);
    expect(PLAINTEXT_BYTES.toString('utf8')).toBe(PLAINTEXT);
  });
});

describe('a synchronous or file method in format v3 that fails', () => {
  // Encrypting computes the commitment and then the encryption key; decrypting
  // checks the commitment and then computes the same key.
  const sealedFor = async (cm: NodeManager, sync: boolean): Promise<string> => {
    const sealed = newPath();
    if (sync) cm.encryptFileSync(newFile(FILE_BYTES), sealed, PASSWORD);
    else await cm.encryptFile(newFile(FILE_BYTES), sealed, PASSWORD);
    return sealed;
  };
  const CASES: ReadonlyArray<{
    name: string;
    code: string;
    prepare: (cm: NodeManager) => Promise<() => Promise<unknown>>;
  }> = [
    {
      name: 'encryptTextSync',
      code: 'SYNC_TEXT_ENCRYPTION_FAILED',
      prepare: async cm => async (): Promise<unknown> =>
        cm.encryptTextSync(PLAINTEXT, PASSWORD),
    },
    {
      name: 'encryptFile',
      code: 'FILE_ENCRYPTION_FAILED',
      prepare: async cm => (): Promise<unknown> =>
        cm.encryptFile(newFile(FILE_BYTES), newPath(), PASSWORD),
    },
    {
      name: 'encryptFileSync',
      code: 'SYNC_FILE_ENCRYPTION_FAILED',
      prepare: async cm => async (): Promise<unknown> =>
        cm.encryptFileSync(newFile(FILE_BYTES), newPath(), PASSWORD),
    },
    {
      name: 'decryptTextSync',
      code: 'SYNC_TEXT_DECRYPTION_FAILED',
      prepare: async (cm): Promise<() => Promise<unknown>> => {
        const text = cm.encryptTextSync(PLAINTEXT, PASSWORD);
        return async () => cm.decryptTextSync(text, PASSWORD);
      },
    },
    {
      name: 'decryptFile',
      code: 'FILE_DECRYPTION_FAILED',
      prepare: async (cm): Promise<() => Promise<unknown>> => {
        const sealed = await sealedFor(cm, false);
        return () => cm.decryptFile(sealed, newPath(), PASSWORD);
      },
    },
    {
      name: 'decryptFileSync',
      code: 'SYNC_FILE_DECRYPTION_FAILED',
      prepare: async (cm): Promise<() => Promise<unknown>> => {
        const sealed = await sealedFor(cm, true);
        return async () => cm.decryptFileSync(sealed, newPath(), PASSWORD);
      },
    },
  ];

  it.each(CASES.flatMap(entry => [1, 2].map(step => ({ ...entry, step }))))(
    '$name leaves no key behind when its MAC number $step fails',
    async ({ code, prepare, step }) => {
      const run = await prepare(newManager(V3));
      const failure = new Error('simulated failure');
      installSpies();
      const spy = jest.mocked(nodeCrypto.createHmac);
      const recordingHmac =
        spy.getMockImplementation() as typeof realCreateHmac;
      let calls = 0;
      spy.mockImplementation(((...args: Parameters<typeof realCreateHmac>) => {
        const mac = recordingHmac(...args);
        calls += 1;
        if (calls === step) throw failure;
        return mac;
      }) as typeof realCreateHmac);

      const error: unknown = await run().catch((caught: unknown) => caught);

      expect(error).toMatchObject({ code, cause: failure });
      expect(kdfOutputs).toHaveLength(1);
      expect(keys).toHaveLength(step);
      for (const seen of [...kdfOutputs, ...keys]) {
        expect(isZero(seen.held)).toBe(false);
      }
      expect(notZero(kdfOutputs, keys)).toEqual([]);
      expect(cipherCalls.length + decipherCalls.length).toBe(0);
    }
  );
});

describe('the async file methods', () => {
  it.each([
    // One key for the cipher and each decipher.
    { format: 'v1', options: {}, code: 'FILE_DECRYPTION_FAILED', uses: 4 },
    // Two MACs and one cipher each time, but for the wrong password: one MAC.
    { format: 'v3', options: V3, code: 'DECRYPTION_FAILED', uses: 10 },
  ])(
    'leave no key behind in format $format when they return and when authentication fails',
    async ({ options, code, uses }) => {
      const cm = newManager(options);
      const plain = newFile(FILE_BYTES);
      const encrypted = newPath();
      const out = newPath();
      installSpies();

      await withProvider('native', async () => {
        await cm.encryptFile(plain, encrypted, PASSWORD);
        await cm.decryptFile(encrypted, out, PASSWORD);
        const changedFile = newFile(tampered(realFs.readFileSync(encrypted)));
        for (const [input, password] of [
          [encrypted, WRONG],
          [changedFile, PASSWORD],
        ] as const) {
          const failure = await failureOf(() =>
            cm.decryptFile(input, newPath(), password)
          );
          expect(failure.code).toBe(code);
        }
      });

      expect(realFs.readFileSync(out).equals(FILE_BYTES)).toBe(true);
      expect(kdfOutputs).toHaveLength(4);
      expect(keys).toHaveLength(uses);
      expect(notZero(kdfOutputs, keys)).toEqual([]);
    }
  );
});

// ---------------------------------------------------------------------------
// The container's further copies, in both builds
// ---------------------------------------------------------------------------

/** Every array the library makes while `fn` runs, `TextEncoder` included. */
async function arraysMadeBy<T>(
  fn: () => Promise<T>
): Promise<{ result: T; made: Uint8Array[] }> {
  const made: Uint8Array[] = [];
  const RealUint8Array = globalThis.Uint8Array;
  const recording: typeof Uint8Array = new Proxy(RealUint8Array, {
    construct(target, args, newTarget): object {
      const array = Reflect.construct(
        target,
        args,
        newTarget === recording ? target : newTarget
      ) as Uint8Array;
      made.push(array);
      return array;
    },
  });
  const realEncode = TextEncoder.prototype.encode;
  const encodeSpy = jest
    .spyOn(TextEncoder.prototype, 'encode')
    .mockImplementation(function (this: TextEncoder, text?: string) {
      const bytes = realEncode.call(this, text);
      made.push(bytes);
      return bytes;
    } as typeof realEncode);
  globalThis.Uint8Array = recording;
  try {
    return { result: await fn(), made };
  } finally {
    globalThis.Uint8Array = RealUint8Array;
    encodeSpy.mockRestore();
  }
}

const holding = (made: Uint8Array[], secret: Uint8Array): number =>
  made.filter(array => Buffer.from(array).includes(Buffer.from(secret))).length;

const BUILDS = [
  { build: 'Node', make: (): SharedManager => new CryptoManager(LOW_COST) },
  {
    build: 'browser',
    make: (): SharedManager => new BrowserCryptoManager(LOW_COST),
  },
] as const;
type SharedManager = Pick<
  NodeManager,
  'encryptContainer' | 'decryptContainer' | 'encryptBytes' | 'decryptBytes'
>;

describe.each([
  { build: 'Node', make: (): SharedManager => newManager(V3) },
  {
    build: 'browser',
    make: (): SharedManager => new BrowserCryptoManager({ ...LOW_COST, ...V3 }),
  },
])('a v3 ciphertext in the $build build', ({ make }) => {
  it('leaves no copy of the derived key or of the encryption key, whether it opens or not', async () => {
    const cm = make();
    const sealed = Buffer.from(
      await cm.encryptBytes(PLAINTEXT_BYTES, PASSWORD)
    );
    const runs: Array<[string, () => Promise<unknown>]> = [
      [
        'encrypt',
        (): Promise<unknown> => cm.encryptBytes(PLAINTEXT_BYTES, PASSWORD),
      ],
      ['decrypt', (): Promise<unknown> => cm.decryptBytes(sealed, PASSWORD)],
      [
        'wrong password',
        (): Promise<unknown> => failureOf(() => cm.decryptBytes(sealed, WRONG)),
      ],
      [
        'tampered',
        (): Promise<unknown> =>
          failureOf(() => cm.decryptBytes(tampered(sealed), PASSWORD)),
      ],
    ];
    for (const [name, run] of runs) {
      resetRecords();
      const { made } = await arraysMadeBy(run);
      const derived = kdfOutputs[0]?.held as Buffer;
      const encryptionKey = realCreateHmac('sha256', derived)
        .update('@hiprax/crypto v3 enc\x01')
        .digest();
      expect({
        name,
        derivations: kdfOutputs.length,
        recorded: made.length > 0,
        derived: holding(made, derived),
        encryptionKey: holding(made, encryptionKey),
      }).toEqual({
        name,
        derivations: 1,
        recorded: true,
        derived: 0,
        encryptionKey: 0,
      });
    }
  });
});

describe.each(BUILDS)('a container in the $build build', ({ make }) => {
  const digest = nodeCrypto
    .createHash('sha256')
    .update(PLAINTEXT_BYTES)
    .digest();
  const names = [Buffer.from(FILENAME), Buffer.from(MIME)];
  const meta = { filename: FILENAME, mime: MIME };

  it('encryptContainer keeps no copy of the digest, the file name or the MIME type', async () => {
    const cm = make();
    const { result, made } = await arraysMadeBy(() =>
      cm.encryptContainer(PLAINTEXT_BYTES, PASSWORD, meta)
    );

    // The recorder saw the library at work: the container itself is in there.
    expect(made.some(array => array === result)).toBe(true);
    expect(holding(made, digest)).toBe(0);
    expect(names.map(name => holding(made, name))).toEqual([0, 0]);
    const opened = await cm.decryptContainer(result, PASSWORD);
    expect(opened.meta).toEqual({ ...meta, size: PLAINTEXT_BYTES.length });
  });

  it('encryptContainer keeps no copy of the names when the key derivation fails', async () => {
    const cm = make();
    kdfFails = true;
    const { result: failure, made } = await arraysMadeBy(() =>
      failureOf(() => cm.encryptContainer(PLAINTEXT_BYTES, PASSWORD, meta))
    );

    expect(failure.code).toBe('KEY_DERIVATION_FAILED');
    expect(made.length).toBeGreaterThan(0);
    expect(names.map(name => holding(made, name))).toEqual([0, 0]);
  });

  it('decryptContainer keeps no copy of the digest when it returns', async () => {
    const cm = make();
    const sealed = await cm.encryptContainer(PLAINTEXT_BYTES, PASSWORD, meta);
    const { result, made } = await arraysMadeBy(() =>
      cm.decryptContainer(sealed, PASSWORD)
    );

    expect(Buffer.from(result.data).equals(PLAINTEXT_BYTES)).toBe(true);
    expect(made.length).toBeGreaterThan(0);
    expect(holding(made, digest)).toBe(0);
    expect(names.map(name => holding(made, name))).toEqual([0, 0]);
  });

  it('decryptContainer keeps no copy of the digest when the payload fails', async () => {
    const cm = make();
    const sealed = tampered(
      await cm.encryptContainer(PLAINTEXT_BYTES, PASSWORD, meta)
    );
    const { result: failure, made } = await arraysMadeBy(() =>
      failureOf(() => cm.decryptContainer(sealed, PASSWORD))
    );

    expect(failure.code).toBe('DECRYPTION_FAILED');
    expect(made.length).toBeGreaterThan(0);
    expect(holding(made, digest)).toBe(0);
    expect(names.map(name => holding(made, name))).toEqual([0, 0]);
  });
});

describe('the browser engine', () => {
  // `importKey` gets a copy of the key, because clearing the original is up to
  // its owner. The copy has to be cleared here.
  it('clears its own copy of every key it imports', async () => {
    const cm = new BrowserCryptoManager(LOW_COST);
    resetRecords();
    const { subtle } = globalThis.crypto;
    const realImportKey = subtle.importKey.bind(subtle) as (
      ...args: unknown[]
    ) => Promise<unknown>;
    jest.spyOn(subtle, 'importKey').mockImplementation(((
      ...args: unknown[]
    ) => {
      see(keys, 'imported key', args[1] as Uint8Array);
      return realImportKey(...args);
    }) as unknown as typeof subtle.importKey);

    const sealed = await cm.encryptContainer(PLAINTEXT_BYTES, PASSWORD);
    await cm.decryptContainer(sealed, PASSWORD);

    // Each call imports the derived key once and the data key twice.
    expect(kdfOutputs).toHaveLength(2);
    const [encryptKdf, decryptKdf] = kdfOutputs as [Seen, Seen];
    expect(keys).toHaveLength(6);
    expect(keys[0]?.held.equals(encryptKdf.held)).toBe(true);
    expect(keys[3]?.held.equals(decryptKdf.held)).toBe(true);
    expect(keys.filter(seen => isZero(seen.held))).toEqual([]);
    expect(notZero(kdfOutputs, keys)).toEqual([]);
  });
});

describe('parseV2Meta', () => {
  it('keeps no copy of the digest when it refuses a malformed block', async () => {
    const digest = nodeCrypto.createHash('sha256').update('payload').digest();
    const block = serializeV2Meta({
      size: 7,
      sha256: digest,
      filename: undefined,
      mime: undefined,
    });
    const { result: failure, made } = await arraysMadeBy(() =>
      failureOf(async () =>
        parseV2Meta(Buffer.concat([block, Buffer.from([1])]))
      )
    );
    const { result: parsed, made: madeWhenValid } = await arraysMadeBy(
      async () => parseV2Meta(block)
    );

    expect(failure).toEqual({
      type: 'DECRYPTION_FAILED',
      code: 'CONTAINER_METADATA_MALFORMED',
    });
    expect(holding(made, digest)).toBe(0);
    // The recorder does see that copy when the block is valid.
    expect(digest.equals(parsed.sha256)).toBe(true);
    expect(holding(madeWhenValid, digest)).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Tag length
// ---------------------------------------------------------------------------

describe('GCM tag length', () => {
  const key = Buffer.alloc(32, 0x42);
  const iv = Buffer.alloc(12, 0x24);
  const aad = Buffer.from('tag-length-context');

  // Every length SP 800-38D allows below 16 bytes, and one it does not.
  it.each([12, 13, 14, 15, 8, 4, 0])(
    'nodeEngine.aeadDecrypt refuses the first %i bytes of a valid tag',
    async length => {
      const { ciphertext, tag } = await nodeEngine.aeadEncrypt(
        key,
        iv,
        PLAINTEXT_BYTES,
        aad
      );
      expect(tag).toHaveLength(16);
      // The same tag, whole, is accepted: only its length is at fault below.
      const opened = await nodeEngine.aeadDecrypt(
        key,
        iv,
        ciphertext,
        tag,
        aad
      );
      expect(PLAINTEXT_BYTES.equals(opened)).toBe(true);

      const failure = await failureOf(() =>
        nodeEngine.aeadDecrypt(
          key,
          iv,
          ciphertext,
          tag.subarray(0, length),
          aad
        )
      );

      expect(failure).toEqual({
        type: 'DECRYPTION_FAILED',
        code: 'DECRYPTION_FAILED',
      });
    }
  );

  // [ciphers, deciphers] each method creates.
  const GCM_CALLS: Readonly<Record<string, readonly [number, number]>> = {
    encryptText: [1, 0],
    encryptBytes: [1, 0],
    encryptContainer: [3, 0],
    encryptData: [1, 0],
    encryptTextSync: [1, 0],
    encryptFile: [1, 0],
    encryptFileSync: [1, 0],
    decryptText: [0, 1],
    decryptBytes: [0, 1],
    decryptContainer: [0, 3],
    decryptData: [0, 1],
    decryptTextSync: [0, 1],
    decryptFile: [0, 1],
    decryptFileSync: [0, 1],
  };

  it('is stated as 16, on an object that inherits nothing, by every method', async () => {
    const cm = newManager();
    const plain = newFile(PLAINTEXT_BYTES);
    const encrypted = newPath();
    const encryptedSync = newPath();
    const text = await cm.encryptText(PLAINTEXT, PASSWORD);
    const textSync = cm.encryptTextSync(PLAINTEXT, PASSWORD);
    const bytes = await cm.encryptBytes(PLAINTEXT_BYTES, PASSWORD);
    const container = await cm.encryptContainer(PLAINTEXT_BYTES, PASSWORD);
    const raw = cm.encryptData(PLAINTEXT_BYTES, key, iv);
    const calls: Record<string, () => unknown> = {
      encryptText: () => cm.encryptText(PLAINTEXT, PASSWORD),
      encryptBytes: () => cm.encryptBytes(PLAINTEXT_BYTES, PASSWORD),
      encryptContainer: () => cm.encryptContainer(PLAINTEXT_BYTES, PASSWORD),
      encryptData: () => cm.encryptData(PLAINTEXT_BYTES, key, iv),
      encryptTextSync: () => cm.encryptTextSync(PLAINTEXT, PASSWORD),
      encryptFile: () => cm.encryptFile(plain, encrypted, PASSWORD),
      encryptFileSync: () => cm.encryptFileSync(plain, encryptedSync, PASSWORD),
      decryptText: () => cm.decryptText(text, PASSWORD),
      decryptBytes: () => cm.decryptBytes(bytes, PASSWORD),
      decryptContainer: () => cm.decryptContainer(container, PASSWORD),
      decryptData: () => cm.decryptData(raw.encrypted, key, iv, raw.tag),
      decryptTextSync: () => cm.decryptTextSync(textSync, PASSWORD),
      decryptFile: () => cm.decryptFile(encrypted, newPath(), PASSWORD),
      decryptFileSync: () =>
        cm.decryptFileSync(encryptedSync, newPath(), PASSWORD),
    };

    const expected: Record<string, unknown> = {};
    const actual: Record<string, unknown> = {};
    const strict = {
      algorithm: 'aes-256-gcm',
      prototype: null,
      settings: [['authTagLength', 16]],
    };
    for (const [name, call] of Object.entries(calls)) {
      installSpies();
      await call();
      jest.restoreAllMocks();
      const describeCall = ({ algorithm, options }: GcmCall): unknown => ({
        algorithm,
        prototype:
          options === undefined
            ? 'no options'
            : (Object.getPrototypeOf(options) as unknown),
        settings: Object.entries(options ?? {}),
      });
      actual[name] = [
        cipherCalls.map(describeCall),
        decipherCalls.map(describeCall),
      ];
      const [ciphers, deciphers] = GCM_CALLS[name] as readonly [number, number];
      expected[name] = [
        Array.from({ length: ciphers }, () => strict),
        Array.from({ length: deciphers }, () => strict),
      ];
    }
    expect(actual).toEqual(expected);

    // A new encrypt or decrypt method needs a row above.
    const methods = new Set<string>();
    for (
      let proto: object | null = CryptoManager.prototype as object;
      proto !== null && proto !== Object.prototype;
      proto = Object.getPrototypeOf(proto) as object | null
    ) {
      for (const name of Object.getOwnPropertyNames(proto)) {
        if (/^(en|de)crypt[A-Z]/.test(name)) methods.add(name);
      }
    }
    expect([...methods].sort()).toEqual(Object.keys(calls).sort());
  });
});
