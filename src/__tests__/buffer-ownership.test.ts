/**
 * Which bytes a call works on, and whose memory they are in.
 *
 * 1. `encryptBytes` and `encryptContainer` derive a key before they encrypt, and
 *    the caller's code runs in the meantime. What is sealed must be what the array
 *    held when the method was called, whatever happens to it afterwards.
 * 2. Node cuts small Buffers out of one block of memory that all code in the
 *    process shares (its size is `Buffer.poolSize`). Whoever is given such a
 *    Buffer can read the whole block through `.buffer`, and `structuredClone` and
 *    `postMessage` copy all of it. So a value the library returns must have memory
 *    of its own, and no key, and on the synchronous path no password, may be left
 *    in the block.
 * 3. `secureClear` clears every byte array it is given, also one of another realm.
 *
 * Both managers and their engines are the real ones, with real key derivations at
 * a low cost. Three things are replaced, each only where a case says so: an engine
 * method that must fail, `globalThis.Uint8Array` to record the arrays the library
 * makes, and a cipher that holds bytes back until `final()`, which AES-GCM in Node
 * never does.
 *
 * The last block runs in a real Node process on `dist/` (build first). In Jest an
 * error thrown by a typed array is of another realm, so `instanceof TypeError` is
 * false for it here and true there.
 */
import { afterAll, afterEach, describe, expect, it, jest } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import vm from 'node:vm';
import { CryptoManager as NodeCryptoManager } from '../crypto-manager';
import { CryptoManager as BrowserCryptoManager } from '../crypto-manager.browser';
import * as nodeEngineModule from '../engine.node';
import { webEngine } from '../engine.web';
import { MAGIC_BYTES, packHeader } from '../format';
import {
  FORMAT_VERSION_COMMITTED,
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2_SHA256,
  MAGIC_BYTES as CORE_MAGIC_BYTES,
  packHeader as corePackHeader,
} from '../format-core';
import { CryptoError } from '../types';
import { isValidBase64 } from '../utils';

const { nodeEngine } = nodeEngineModule;

const PASSWORD = 'a passphrase of more than twenty characters';
/** Long enough to be strong; the lone surrogate is refused by the password gate. */
const ILL_FORMED_PASSWORD = `${PASSWORD} \uD800`;
const FILENAME = 'confidential-file-name.pdf';
const MIME = 'application/confidential';

/** Test-only costs. Never use values this low outside a test. */
const CHEAP = { memoryCost: 64, timeCost: 1, parallelism: 1 } as const;

type SharedManager = NodeCryptoManager | BrowserCryptoManager;

const RUNTIMES = [
  {
    runtime: 'Node',
    make: (options: object = {}): SharedManager =>
      new NodeCryptoManager({ ...CHEAP, ...options }),
    engine: nodeEngine,
  },
  {
    runtime: 'browser',
    make: (options: object = {}): SharedManager =>
      new BrowserCryptoManager({ ...CHEAP, ...options }),
    engine: webEngine,
  },
] as const;

/** `length` bytes, none of them zero, so that a cleared or grown array shows. */
const pattern = (length: number): Uint8Array => {
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    bytes[i] = 1 + ((i * 7) % 251);
  }
  return bytes;
};
const LENGTH = 100;
const ORIGINAL = pattern(LENGTH);

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

/** How each method that encrypts a caller's array is called, and undone. */
interface Method {
  readonly method: string;
  readonly options: object;
  readonly seal: (
    cm: SharedManager,
    data: Uint8Array,
    password?: string
  ) => Promise<Uint8Array>;
  readonly open: (
    cm: SharedManager,
    sealed: Uint8Array
  ) => Promise<{ data: Uint8Array; size: number }>;
  /** The code of an error that is not a `CryptoError` already. */
  readonly failureCode: string;
}

const openBytes: Method['open'] = async (cm, sealed) => {
  const data = await cm.decryptBytes(sealed, PASSWORD);
  return { data, size: data.length };
};

const METHODS: readonly Method[] = [
  {
    method: 'encryptBytes',
    options: {},
    seal: (cm, data, password = PASSWORD) => cm.encryptBytes(data, password),
    open: openBytes,
    failureCode: 'ENCRYPTION_FAILED',
  },
  {
    method: 'encryptBytes in format v3',
    options: { keyCommitment: true },
    seal: (cm, data, password = PASSWORD) => cm.encryptBytes(data, password),
    open: openBytes,
    failureCode: 'ENCRYPTION_FAILED',
  },
  {
    method: 'encryptContainer',
    options: {},
    seal: (cm, data, password = PASSWORD) =>
      cm.encryptContainer(data, password, { filename: FILENAME, mime: MIME }),
    open: async (cm, sealed): Promise<{ data: Uint8Array; size: number }> => {
      const { data, meta } = await cm.decryptContainer(sealed, PASSWORD);
      expect(meta).toMatchObject({ filename: FILENAME, mime: MIME });
      return { data, size: meta.size };
    },
    failureCode: 'CONTAINER_ENCRYPTION_FAILED',
  },
];

const CASES = RUNTIMES.flatMap(runtime =>
  METHODS.map(method => ({ ...runtime, ...method }))
);

/** Move the memory of `bytes` elsewhere, as `postMessage` with a transfer does. */
function transfer(bytes: Uint8Array): void {
  globalThis.structuredClone(bytes, {
    transfer: [bytes.buffer as ArrayBuffer],
  });
  // The array is still a `Uint8Array`, but it has no memory any more.
  expect(bytes.length).toBe(0);
}

/** `ES2022` does not know the resizable form yet; Node 22 and browsers have it. */
type Resizable = ArrayBuffer & { resize(byteLength: number): void };
const resizable = (length: number, maxByteLength: number): Resizable =>
  Reflect.construct(ArrayBuffer, [length, { maxByteLength }]) as Resizable;

/** The caller's array, and what the caller does to it right after the call. */
const CHANGES: ReadonlyArray<{
  readonly change: string;
  readonly newArray: () => Uint8Array;
  readonly apply: (data: Uint8Array) => void;
}> = [
  {
    change: 'overwrites',
    newArray: () => new Uint8Array(LENGTH),
    apply: data => data.fill(0xff),
  },
  {
    change: 'overwrites (a small Buffer)',
    newArray: () => Buffer.allocUnsafe(LENGTH),
    apply: data => data.fill(0xff),
  },
  {
    change: 'overwrites (a view of shared memory)',
    newArray: () => new Uint8Array(new SharedArrayBuffer(LENGTH)),
    apply: data => data.fill(0xff),
  },
  {
    change: 'transfers',
    newArray: () => new Uint8Array(LENGTH),
    apply: transfer,
  },
  {
    change: 'shrinks',
    newArray: () => new Uint8Array(resizable(LENGTH, LENGTH)),
    apply: data => (data.buffer as Resizable).resize(LENGTH - 60),
  },
  {
    change: 'grows',
    newArray: () => new Uint8Array(resizable(LENGTH, LENGTH + 60)),
    apply: data => (data.buffer as Resizable).resize(LENGTH + 60),
  },
];

/** What a call rejected with. */
async function rejectionOf(call: Promise<unknown>): Promise<CryptoError> {
  const outcome: unknown = await call.then(
    () => 'resolved',
    (error: unknown) => error
  );
  expect(outcome).toBeInstanceOf(CryptoError);
  return outcome as CryptoError;
}

/** An array made while a call ran, with what it held at that moment. */
interface Made {
  readonly array: Uint8Array;
  readonly held: Uint8Array;
}

/**
 * Run `fn` and record every array made with `new Uint8Array` or `TextEncoder`.
 * `failCopyOf` makes the copy of that one array fail with `failure`.
 */
async function recordingArrays<T>(
  fn: () => Promise<T>,
  failCopyOf?: Uint8Array,
  failure?: Error
): Promise<{ result: T; made: Made[] }> {
  const made: Made[] = [];
  const RealUint8Array = globalThis.Uint8Array;
  const see = (array: Uint8Array): void => {
    made.push({ array, held: RealUint8Array.from(array) });
  };
  const recording: typeof Uint8Array = new Proxy(RealUint8Array, {
    construct(target, args, newTarget): object {
      if (failCopyOf !== undefined && args[0] === failCopyOf) {
        throw failure;
      }
      const array = Reflect.construct(
        target,
        args,
        newTarget === recording ? target : newTarget
      ) as Uint8Array;
      see(array);
      return array;
    },
  });
  const realEncode = TextEncoder.prototype.encode;
  const encodeSpy = jest
    .spyOn(TextEncoder.prototype, 'encode')
    .mockImplementation(function (this: TextEncoder, text?: string) {
      const bytes = realEncode.call(this, text);
      see(bytes);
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

/** The arrays that held exactly `secret` when they were made. */
const copiesOf = (made: Made[], secret: Uint8Array): Uint8Array[] =>
  made
    .filter(({ held }) => hex(held) === hex(secret))
    .map(({ array }) => array);

const isZero = (bytes: Uint8Array): boolean => bytes.every(byte => byte === 0);

const TEST_DIR = mkdtempSync(path.join(tmpdir(), 'buffer-ownership-test-'));

afterEach(() => {
  jest.restoreAllMocks();
});
afterAll(() => {
  rmSync(TEST_DIR, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// 1. The plaintext is taken when the method is called
// ---------------------------------------------------------------------------

describe('the plaintext that is sealed', () => {
  describe.each(CASES)(
    '$runtime manager, $method',
    ({ make, options, seal, open }) => {
      it.each(CHANGES)(
        'is what the array held at the call, although the caller $change it afterwards',
        async ({ newArray, apply }) => {
          const cm = make(options);
          const data = newArray();
          data.set(ORIGINAL);

          const pending = seal(cm, data);
          apply(data);
          const opened = await open(cm, await pending);

          expect(hex(opened.data)).toBe(hex(ORIGINAL));
          expect(opened.size).toBe(LENGTH);
        }
      );

      it("leaves the caller's array as it was, also when the call fails", async () => {
        const cm = make(options);
        const data = pattern(LENGTH);

        await seal(cm, data);
        expect(hex(data)).toBe(hex(ORIGINAL));

        const error = await rejectionOf(seal(cm, data, ILL_FORMED_PASSWORD));
        expect(error.code).toBe('PASSWORD_NOT_WELL_FORMED');
        expect(hex(data)).toBe(hex(ORIGINAL));
      });

      it('may be empty', async () => {
        const cm = make(options);

        const opened = await open(cm, await seal(cm, new Uint8Array(0)));

        expect(opened.data).toHaveLength(0);
        expect(opened.size).toBe(0);
      });
    }
  );
});

describe('an array whose memory is gone before the call', () => {
  // It reports length 0, so without a check it would be sealed as an empty
  // message, and the caller would only find out when the data is needed.
  const GONE: ReadonlyArray<readonly [string, () => Uint8Array]> = [
    [
      'was transferred',
      (): Uint8Array => {
        const data = pattern(LENGTH);
        transfer(data);
        return data;
      },
    ],
    [
      'lies outside its resized buffer',
      (): Uint8Array => {
        const buffer = resizable(LENGTH, LENGTH);
        const data = new Uint8Array(buffer, 50, 50);
        buffer.resize(20);
        expect(data.length).toBe(0);
        return data;
      },
    ],
  ];

  it.each(
    CASES.flatMap(entry =>
      GONE.map(([reason, newArray]) => ({ ...entry, reason, newArray }))
    )
  )(
    '$runtime manager, $method refuses one that $reason, before it derives a key',
    async ({ make, options, engine, seal, newArray }) => {
      const cm = make(options);
      const data = newArray();
      const derive = jest.spyOn(engine, 'deriveArgon2id');

      const error = await rejectionOf(seal(cm, data));

      expect({ type: error.type, code: error.code }).toEqual({
        type: 'INVALID_INPUT',
        code: 'INVALID_DATA',
      });
      expect((error.cause as Error).name).toBe('TypeError');
      expect(derive).not.toHaveBeenCalled();
    }
  );

  it.each(
    CASES.flatMap(entry =>
      [
        { password: 'weak', code: 'WEAK_PASSWORD' },
        { password: ILL_FORMED_PASSWORD, code: 'PASSWORD_NOT_WELL_FORMED' },
        {
          password: `${PASSWORD}${'\u0301'.repeat(129)}`,
          code: 'PASSWORD_TOO_MANY_COMBINING_MARKS',
        },
      ].map(refused => ({ ...entry, ...refused }))
    )
  )(
    '$runtime manager, $method checks the password first ($code)',
    async ({ make, options, seal, password, code }) => {
      const data = pattern(LENGTH);
      transfer(data);

      const error = await rejectionOf(seal(make(options), data, password));

      expect(error.code).toBe(code);
    }
  );

  it.each(RUNTIMES)(
    '$runtime manager, encryptContainer checks the metadata first',
    async ({ make }) => {
      const data = pattern(LENGTH);
      transfer(data);

      const error = await rejectionOf(
        make().encryptContainer(data, PASSWORD, {
          filename: 7 as unknown as string,
        })
      );

      expect(error.code).toBe('INVALID_CONTAINER_META');
    }
  );
});

describe('the copy of the plaintext', () => {
  it.each(CASES)(
    '$runtime manager, $method clears it when it returns',
    async ({ make, options, seal, open }) => {
      const cm = make(options);
      const data = pattern(LENGTH);

      const { result, made } = await recordingArrays(() => seal(cm, data));

      const copies = copiesOf(made, ORIGINAL);
      expect(copies).toHaveLength(1);
      expect(copies.every(isZero)).toBe(true);
      // Not cleared too early: the ciphertext holds the data.
      expect(hex((await open(cm, result)).data)).toBe(hex(ORIGINAL));
    }
  );

  const FAILURES = CASES.flatMap(entry => [
    { ...entry, step: 'the key derivation fails', target: 'deriveArgon2id' },
    { ...entry, step: 'the encryption fails', target: 'aeadEncrypt' },
  ]) as ReadonlyArray<
    (typeof CASES)[number] & {
      step: string;
      target: 'deriveArgon2id' | 'aeadEncrypt';
    }
  >;

  it.each(FAILURES)(
    '$runtime manager, $method clears it when $step',
    async ({ make, options, engine, seal, target, failureCode }) => {
      const cm = make(options);
      const data = pattern(LENGTH);
      const failure = new Error('simulated failure');
      jest.spyOn(engine, target).mockRejectedValue(failure);

      const { result: error, made } = await recordingArrays(() =>
        rejectionOf(seal(cm, data))
      );

      const expectedCode = {
        deriveArgon2id: 'KEY_DERIVATION_FAILED',
        aeadEncrypt: failureCode,
      }[target];
      expect(error.code).toBe(expectedCode);
      expect(error.cause).toBe(failure);
      const copies = copiesOf(made, ORIGINAL);
      expect(copies).toHaveLength(1);
      expect(copies.every(isZero)).toBe(true);
      expect(hex(data)).toBe(hex(ORIGINAL));
    }
  );

  it.each(CASES)(
    '$runtime manager, $method makes none when it refuses the password',
    async ({ make, options, seal }) => {
      const cm = make(options);
      const data = pattern(LENGTH);

      const { result: error, made } = await recordingArrays(() =>
        rejectionOf(seal(cm, data, ILL_FORMED_PASSWORD))
      );

      expect(error.code).toBe('PASSWORD_NOT_WELL_FORMED');
      expect(error.cause).toBeUndefined();
      expect(copiesOf(made, ORIGINAL)).toHaveLength(0);
      expect(hex(data)).toBe(hex(ORIGINAL));
    }
  );

  it.each(CASES)(
    '$runtime manager, $method reports a lack of memory for it as a failure, not as wrong data',
    async ({ make, options, engine, seal, failureCode }) => {
      const cm = make(options);
      const data = pattern(LENGTH);
      const outOfMemory = new RangeError('Array buffer allocation failed');
      const derive = jest.spyOn(engine, 'deriveArgon2id');

      const { result: error, made } = await recordingArrays(
        () => rejectionOf(seal(cm, data)),
        data,
        outOfMemory
      );

      expect({ type: error.type, code: error.code }).toEqual({
        type: 'ENCRYPTION_FAILED',
        code: failureCode,
      });
      expect(error.cause).toBe(outOfMemory);
      expect(derive).not.toHaveBeenCalled();
      // The metadata was encoded before the copy failed.
      for (const text of [FILENAME, MIME]) {
        const encoded = copiesOf(made, new TextEncoder().encode(text));
        expect(encoded).toHaveLength(
          failureCode.startsWith('CONTAINER') ? 1 : 0
        );
        expect(encoded.every(isZero)).toBe(true);
      }
    }
  );

  it.each(RUNTIMES)(
    '$runtime manager, encryptContainer clears the encoded file name when it refuses the MIME type',
    async ({ make }) => {
      const { result: error, made } = await recordingArrays(() =>
        rejectionOf(
          make().encryptContainer(pattern(LENGTH), PASSWORD, {
            filename: FILENAME,
            mime: 7 as unknown as string,
          })
        )
      );

      expect(error.code).toBe('INVALID_CONTAINER_META');
      const names = copiesOf(made, new TextEncoder().encode(FILENAME));
      expect(names).toHaveLength(1);
      expect(names.every(isZero)).toBe(true);
      expect(copiesOf(made, ORIGINAL)).toHaveLength(0);
    }
  );

  it.each(RUNTIMES)(
    '$runtime manager, encryptContainer clears an encoded string that it refuses as too long',
    async ({ make }) => {
      const mime = 'm'.repeat(0xffff + 1);

      const { result: error, made } = await recordingArrays(() =>
        rejectionOf(
          make().encryptContainer(pattern(LENGTH), PASSWORD, { mime })
        )
      );

      expect(error.code).toBe('CONTAINER_METADATA_TOO_LARGE');
      const encoded = copiesOf(made, new TextEncoder().encode(mime));
      expect(encoded).toHaveLength(1);
      expect(encoded.every(isZero)).toBe(true);
    }
  );

  it.each(
    RUNTIMES.flatMap(runtime =>
      (['filename', 'mime'] as const).map(field => ({ ...runtime, field }))
    )
  )(
    '$runtime manager, encryptContainer checks the size after the $field, which can run code of the caller, was read',
    async ({ make, engine, field }) => {
      const data = pattern(LENGTH);
      const derive = jest.spyOn(engine, 'deriveArgon2id');

      const error = await rejectionOf(
        make().encryptContainer(data, PASSWORD, {
          get [field](): string {
            // Stands for a buffer that is made larger than 4 GiB here.
            Object.defineProperty(data, 'length', { value: 2 ** 32 });
            return MIME;
          },
        })
      );

      expect(error.code).toBe('CONTAINER_DATA_TOO_LARGE');
      expect(derive).not.toHaveBeenCalled();
    }
  );

  it.each(RUNTIMES)(
    '$runtime manager, encryptText makes two copies of the text, one of them for encryptBytes, and clears both',
    async ({ make }) => {
      const cm = make();
      const text = 'a text that is encoded once and then copied once';

      const { result, made } = await recordingArrays(() =>
        cm.encryptText(text, PASSWORD)
      );

      const copies = copiesOf(made, new TextEncoder().encode(text));
      expect(copies).toHaveLength(2);
      expect(copies.every(isZero)).toBe(true);
      expect(await cm.decryptText(result, PASSWORD)).toBe(text);
    }
  );
});

// ---------------------------------------------------------------------------
// 2. Memory of its own
// ---------------------------------------------------------------------------

const newNodeManager = (options: object = {}): NodeCryptoManager =>
  new NodeCryptoManager({ ...CHEAP, pbkdf2Iterations: 1, ...options });

const KEY = Buffer.alloc(32, 0x11);
const IV = Buffer.alloc(12, 0x22);
const SALT = Buffer.alloc(32, 0x33);
const ARGON2_PARAMS = { kind: 'argon2id', ...CHEAP } as const;
const PBKDF2_PARAMS = { kind: 'pbkdf2-sha256', iterations: 7 } as const;

/** Fails unless `value` is all there is in its memory, for a clone as well. */
function expectOwnMemory(value: Uint8Array): void {
  expect({
    byteOffset: value.byteOffset,
    memory: value.buffer.byteLength,
    cloned: globalThis.structuredClone(value).buffer.byteLength,
  }).toEqual({ byteOffset: 0, memory: value.length, cloned: value.length });
}

describe('a value that is handed to the caller has memory of its own', () => {
  it('the scan can tell: a small Buffer made with Buffer.from has not', () => {
    const pooled = Buffer.from('small');
    expect(
      globalThis.structuredClone(pooled).buffer.byteLength
    ).toBeGreaterThan(1000);
    expect(() => {
      expectOwnMemory(pooled);
    }).toThrow();
  });

  it('deriveKey', async () => {
    const key = await newNodeManager().deriveKey(PASSWORD, SALT);
    expect(key).toHaveLength(32);
    expect(isZero(key)).toBe(false);
    expectOwnMemory(key);
  });

  it('deriveKeySync and generateSecureRandom', () => {
    const cm = newNodeManager();
    expectOwnMemory(cm.deriveKeySync(PASSWORD, SALT));
    expectOwnMemory(cm.generateSecureRandom(12));
  });

  it.each([0, 1, 15, 16, 17, 100, 5000, 100_000])(
    'encryptData and decryptData, for %d bytes',
    length => {
      const cm = newNodeManager();
      const data = Buffer.from(pattern(length));

      const { encrypted, tag } = cm.encryptData(data, KEY, IV);
      const decrypted = cm.decryptData(encrypted, KEY, IV, tag);

      expect(encrypted).toHaveLength(length);
      expect(hex(decrypted)).toBe(hex(data));
      expectOwnMemory(encrypted);
      expectOwnMemory(tag);
      expectOwnMemory(decrypted);
    }
  );

  it('what the Node engine returns when it encrypts and decrypts', async () => {
    const aad = new Uint8Array(4);
    const data = pattern(LENGTH);

    const sealed = await nodeEngine.aeadEncrypt(KEY, IV, data, aad);
    const opened = await nodeEngine.aeadDecrypt(
      KEY,
      IV,
      sealed.ciphertext,
      sealed.tag,
      aad
    );

    expect(hex(opened)).toBe(hex(data));
    expectOwnMemory(sealed.ciphertext);
    expectOwnMemory(sealed.tag);
    expectOwnMemory(opened);
  });

  it.each(CASES)(
    '$runtime manager, $method and its counterpart',
    async ({ make, options, seal, open }) => {
      const cm = make(options);
      const sealed = await seal(cm, pattern(LENGTH));
      expectOwnMemory(sealed);
      expectOwnMemory((await open(cm, sealed)).data);
    }
  );

  it.each([
    ['Argon2id', KDF_ID_ARGON2ID, ARGON2_PARAMS, undefined],
    ['PBKDF2', KDF_ID_PBKDF2_SHA256, PBKDF2_PARAMS, undefined],
    ['v3', KDF_ID_ARGON2ID, ARGON2_PARAMS, FORMAT_VERSION_COMMITTED],
  ] as const)(
    'packHeader (%s), which still returns a Buffer with the same bytes',
    (_name, kdfId, params, version) => {
      const header = packHeader(kdfId, params, version);

      expect(Buffer.isBuffer(header)).toBe(true);
      expect(hex(header)).toBe(hex(corePackHeader(kdfId, params, version)));
      expectOwnMemory(header);

      // No memory in common with the next one either.
      header.fill(0xff);
      expect(hex(packHeader(kdfId, params, version))).toBe(
        hex(corePackHeader(kdfId, params, version))
      );
    }
  );

  it('MAGIC_BYTES, which is still a Buffer and not a view of the one in format-core', () => {
    expect(Buffer.isBuffer(MAGIC_BYTES)).toBe(true);
    expect(MAGIC_BYTES.toString('ascii')).toBe('HPCR');
    expectOwnMemory(MAGIC_BYTES);
    expect(MAGIC_BYTES.buffer).not.toBe(CORE_MAGIC_BYTES.buffer);
  });
});

describe('a cipher that holds bytes back until final()', () => {
  // In GCM Node returns every byte from `update()`. The library must neither lose
  // the rest, should that change, nor join the parts in shared memory.
  const HELD_BACK = 5;

  /** Make the real cipher or decipher hand out its last bytes in `final()`. */
  function holdBack(transform: nodeCrypto.CipherGCM | nodeCrypto.DecipherGCM): {
    parts: Buffer[];
  } {
    const update = transform.update.bind(transform) as (
      data: Uint8Array
    ) => Buffer;
    const final = transform.final.bind(transform) as () => Buffer;
    const parts: Buffer[] = [];
    Object.assign(transform, {
      update: (data: Uint8Array): Buffer => {
        const whole = update(data);
        const cut = whole.length - HELD_BACK;
        parts.push(
          Buffer.concat([whole.subarray(0, cut)]),
          Buffer.concat([whole.subarray(cut)])
        );
        return parts[0] as Buffer;
      },
      final: (): Buffer => {
        final();
        return parts[1] as Buffer;
      },
    });
    return { parts };
  }

  it('encryptData and encryptBytes return the whole ciphertext, encryptData in memory of its own', async () => {
    const cm = newNodeManager();
    const data = Buffer.from(ORIGINAL);
    const expected = cm.encryptData(data, KEY, IV);
    const realCreateCipheriv = nodeCrypto.createCipheriv;
    let ciphers = 0;
    jest.spyOn(nodeCrypto, 'createCipheriv').mockImplementation(((
      ...args: Parameters<typeof realCreateCipheriv>
    ) => {
      ciphers += 1;
      const cipher = realCreateCipheriv(...args) as nodeCrypto.CipherGCM;
      holdBack(cipher);
      return cipher;
    }) as unknown as typeof realCreateCipheriv);

    const { encrypted, tag } = cm.encryptData(data, KEY, IV);
    const sealed = await cm.encryptBytes(data, PASSWORD);

    expect(ciphers).toBe(2);
    expect(hex(encrypted)).toBe(hex(expected.encrypted));
    expect(hex(tag)).toBe(hex(expected.tag));
    expectOwnMemory(encrypted);
    expect(hex(await cm.decryptBytes(sealed, PASSWORD))).toBe(hex(ORIGINAL));
  });

  it('decryptData returns the whole plaintext in memory of its own and clears both parts', () => {
    const cm = newNodeManager();
    const { encrypted, tag } = cm.encryptData(Buffer.from(ORIGINAL), KEY, IV);
    const realCreateDecipheriv = nodeCrypto.createDecipheriv;
    let parts: Buffer[] = [];
    jest.spyOn(nodeCrypto, 'createDecipheriv').mockImplementation(((
      ...args: Parameters<typeof realCreateDecipheriv>
    ) => {
      const decipher = realCreateDecipheriv(...args) as nodeCrypto.DecipherGCM;
      ({ parts } = holdBack(decipher));
      return decipher;
    }) as unknown as typeof realCreateDecipheriv);

    const decrypted = cm.decryptData(encrypted, KEY, IV, tag);

    expect(hex(decrypted)).toBe(hex(ORIGINAL));
    expectOwnMemory(decrypted);
    expect(parts.map(part => part.length)).toEqual([
      LENGTH - HELD_BACK,
      HELD_BACK,
    ]);
    expect(parts.every(isZero)).toBe(true);
  });
});

/**
 * A strong password that no source file contains. Node reads files through the
 * same shared block, so one written down here could be found there anyway.
 */
const newPassword = (): string => `Pw-${nodeCrypto.randomUUID()}`;

/** The block Node cuts small Buffers from at the moment. */
const sharedMemory = (): ArrayBuffer => Buffer.from('x').buffer as ArrayBuffer;

/** Use up the current block, so that nothing from before is in the next one. */
function startNewBlock(): void {
  const used = sharedMemory();
  while (sharedMemory() === used) {
    Buffer.allocUnsafe(1000);
  }
}

/**
 * Whether `password` is in the shared block after `call`. Node may start a new
 * block while it runs, so the one from before is searched as well.
 */
function leftInSharedBlock(password: string, call: () => void): boolean {
  const before = sharedMemory();
  call();
  // Not `Buffer.from(password)`: that would put it there.
  return [before, sharedMemory()].some(block =>
    new TextDecoder('latin1').decode(block).includes(password)
  );
}

let fileCount = 0;
const newPath = (): string => path.join(TEST_DIR, `file-${(fileCount += 1)}`);

/** The methods that derive their key with PBKDF2, each prepared to be called. */
const SYNC_METHODS: ReadonlyArray<{
  readonly method: string;
  readonly prepare: (cm: NodeCryptoManager, password: string) => () => unknown;
}> = [
  {
    method: 'deriveKeySync',
    prepare: (cm, password) => () => cm.deriveKeySync(password, SALT),
  },
  {
    method: 'encryptTextSync',
    prepare: (cm, password) => () => cm.encryptTextSync('text', password),
  },
  {
    method: 'decryptTextSync',
    prepare: (cm, password) => {
      const sealed = cm.encryptTextSync('text', password);
      return () => {
        expect(cm.decryptTextSync(sealed, password)).toBe('text');
      };
    },
  },
  {
    method: 'encryptFileSync',
    prepare: (cm, password) => {
      const input = newPath();
      writeFileSync(input, ORIGINAL);
      return () => cm.encryptFileSync(input, newPath(), password);
    },
  },
  {
    method: 'decryptFileSync',
    prepare: (cm, password) => {
      const input = newPath();
      const sealed = newPath();
      writeFileSync(input, ORIGINAL);
      cm.encryptFileSync(input, sealed, password);
      return () => cm.decryptFileSync(sealed, newPath(), password);
    },
  },
];

describe('a password on the synchronous path', () => {
  it('would be found: a string given to pbkdf2Sync stays in the shared block', () => {
    const password = newPassword();
    expect(
      leftInSharedBlock(password, () => {
        nodeCrypto.pbkdf2Sync(password, SALT, 1, 32, 'sha256');
      })
    ).toBe(true);
  });

  it.each(SYNC_METHODS)(
    '$method does not leave it in the shared block',
    ({ prepare }) => {
      const cm = newNodeManager();
      const password = newPassword();
      const call = prepare(cm, password);
      // Whatever the preparation left there must not count.
      startNewBlock();

      expect(leftInSharedBlock(password, () => void call())).toBe(false);
    }
  );

  /** Record the password bytes, with what they held when they were handed over. */
  function recordPbkdf2(failure?: Error): Made[] {
    const received: Made[] = [];
    const realPbkdf2Sync = nodeCrypto.pbkdf2Sync;
    jest
      .spyOn(nodeCrypto, 'pbkdf2Sync')
      .mockImplementation((password, ...rest) => {
        const array = password as Uint8Array;
        received.push({ array, held: Uint8Array.from(array) });
        if (failure !== undefined) {
          throw failure;
        }
        return realPbkdf2Sync(password, ...rest);
      });
    return received;
  }

  it.each(SYNC_METHODS)(
    '$method hands it to PBKDF2 as bytes and clears them',
    ({ prepare }) => {
      const password = newPassword();
      const call = prepare(newNodeManager(), password);
      const received = recordPbkdf2();

      call();

      expect(received).toHaveLength(1);
      const [{ array, held }] = received as [Made];
      expect(Buffer.from(held).toString('utf8')).toBe(password);
      expectOwnMemory(array);
      expect(isZero(array)).toBe(true);
    }
  );

  it('is cleared as well when the derivation throws', () => {
    const cm = newNodeManager();
    const failure = new Error('simulated failure');
    const received = recordPbkdf2(failure);
    let error: unknown;

    try {
      cm.deriveKeySync(PASSWORD, SALT);
    } catch (caught) {
      error = caught;
    }

    expect(error).toBeInstanceOf(CryptoError);
    expect(error).toMatchObject({
      type: 'ENCRYPTION_FAILED',
      code: 'SYNC_KEY_DERIVATION_FAILED',
      cause: failure,
    });
    expect(received).toHaveLength(1);
    const [{ array, held }] = received as [Made];
    expect(Buffer.from(held).toString('utf8')).toBe(PASSWORD);
    expect(isZero(array)).toBe(true);
  });

  it.each([
    ['ASCII', 'Plain-Password-1!'],
    ['two, three and four bytes per character', 'Pässwörd-日本-🔐-1A!'],
    ['a zero byte', 'Before\0after-1!'],
    ['more than a shared block', 'Long-1!'.repeat(20_000)],
  ])(
    'gives the key it gave as a string (%s), so old data still opens',
    (_name, password) => {
      expect(hex(newNodeManager().deriveKeySync(password, SALT))).toBe(
        hex(nodeCrypto.pbkdf2Sync(password, SALT, 1, 32, 'sha256'))
      );
    }
  );
});

describe('isValidBase64, which may be given an encoded key', () => {
  it.each([
    ['valid', '', true],
    ['not valid', '!', false],
  ])(
    'does not leave the decoded bytes in the shared block (%s)',
    (_name, suffix, valid) => {
      // 39 characters, so the encoded form has no padding.
      const encode = (text: string): string =>
        `${globalThis.btoa(text)}${suffix}`;
      // The control: a plain decode is found, so the check below can fail.
      const other = newPassword();
      const encodedOther = encode(other);
      startNewBlock();
      expect(
        leftInSharedBlock(other, () => void Buffer.from(encodedOther, 'base64'))
      ).toBe(true);

      const secret = newPassword();
      const encoded = encode(secret);
      startNewBlock();

      let answer: boolean | undefined;
      const left = leftInSharedBlock(secret, () => {
        answer = isValidBase64(encoded);
      });

      expect({ answer, left }).toEqual({ answer: valid, left: false });
    }
  );
});

describe('withPasswordBytes', () => {
  const TEXT = 'Pässwörd 🔐';
  const TEXT_HEX = Buffer.from(TEXT, 'utf8').toString('hex');
  const failure = new Error('simulated failure');

  it('hands over the UTF-8 bytes in memory of their own and clears them when the function returns', () => {
    let bytes: Uint8Array = new Uint8Array(0);
    let during = '';

    const returned = nodeEngineModule.withPasswordBytes(TEXT, given => {
      bytes = given;
      during = hex(given);
      return 'the key';
    });

    expect(returned).toBe('the key');
    expect(during).toBe(TEXT_HEX);
    expectOwnMemory(bytes);
    expect(isZero(bytes)).toBe(true);
  });

  it('clears them when the function throws, and passes the error on', () => {
    let bytes: Uint8Array = new Uint8Array(0);

    expect(() =>
      nodeEngineModule.withPasswordBytes(TEXT, given => {
        bytes = given;
        throw failure;
      })
    ).toThrow(failure);

    expect(bytes).toHaveLength(TEXT_HEX.length / 2);
    expect(isZero(bytes)).toBe(true);
  });

  it.each([
    ['resolves', false],
    ['rejects', true],
  ])(
    'keeps them until a promise %s, and clears them then',
    async (_outcome, rejects) => {
      let bytes: Uint8Array = new Uint8Array(0);
      let settle = (): void => undefined;

      const pending = nodeEngineModule.withPasswordBytes(TEXT, given => {
        bytes = given;
        return new Promise<string>((resolve, reject) => {
          settle = (): void => {
            if (rejects) {
              reject(failure);
            } else {
              resolve('the key');
            }
          };
        });
      });
      const outcome = pending.then(
        value => value,
        (error: unknown) => error
      );
      await Promise.resolve();
      expect(hex(bytes)).toBe(TEXT_HEX);

      settle();

      expect(await outcome).toBe(rejects ? failure : 'the key');
      expect(isZero(bytes)).toBe(true);
    }
  );
});

// ---------------------------------------------------------------------------
// 3. secureClear
// ---------------------------------------------------------------------------

describe.each(RUNTIMES)('secureClear of the $runtime manager', ({ make }) => {
  /** `code` evaluated where `Uint8Array` and the others are not ours. */
  const elsewhere = <T>(code: string): T => vm.runInNewContext(code) as T;

  it('clears a Uint8Array of another realm', () => {
    const foreign = elsewhere<Uint8Array>('new Uint8Array([1, 2, 3, 4])');
    expect(foreign instanceof Uint8Array).toBe(false);

    make().secureClear(foreign);

    expect([...foreign]).toEqual([0, 0, 0, 0]);
  });

  it('clears only the bytes the array covers', () => {
    const [whole, part] = elsewhere<[Uint8Array, Uint8Array]>(
      'const a = new Uint8Array([1, 2, 3, 4]); [a, a.subarray(1, 3)]'
    );

    make().secureClear(part);

    expect([...whole]).toEqual([1, 0, 0, 4]);
  });

  // It is public, so an application may have replaced it, by one that logs what it
  // clears for example. An error in there would hide why the password was refused.
  it('is handed nothing but byte arrays, also when there is no copy to clear', async () => {
    const cm = make();
    const handed = jest.spyOn(cm, 'secureClear');
    const password = 'correct horse battery staple';
    const calls = [
      (pw: string): Promise<Uint8Array> => cm.encryptBytes(ORIGINAL, pw),
      (pw: string): Promise<Uint8Array> => cm.encryptContainer(ORIGINAL, pw),
    ];
    for (const call of calls) {
      handed.mockClear();
      await expect(call(`${password}\ud800`)).rejects.toMatchObject({
        code: 'PASSWORD_NOT_WELL_FORMED',
      });
      await call(password);
      expect(handed.mock.calls.length).toBeGreaterThan(0);
      expect(
        handed.mock.calls.filter(([value]) => !(value instanceof Uint8Array))
      ).toEqual([]);
    }
  });

  it('still clears a Buffer, and a subclass that calls itself something else', () => {
    class NamedBytes extends Uint8Array {
      override get [Symbol.toStringTag](): 'Uint8Array' {
        return 'NamedBytes' as 'Uint8Array';
      }
    }
    const named = NamedBytes.from([1, 2, 3]);
    const buffer = Buffer.from([1, 2, 3]);
    const cm = make();

    cm.secureClear(named);
    cm.secureClear(buffer);

    expect([...named, ...buffer]).toEqual([0, 0, 0, 0, 0, 0]);
  });

  it('clears an array that reports another length than it has', () => {
    const { buffer } = new Uint8Array([1, 2, 3]);
    const misleading = Object.defineProperty(new Uint8Array(buffer), 'length', {
      value: 0,
    });

    make().secureClear(misleading);

    // Read through another view: this one hides its bytes.
    expect([...new Uint8Array(buffer)]).toEqual([0, 0, 0]);
  });

  it('clears such a subclass of another realm', () => {
    const named = elsewhere<Uint8Array>(
      `class NamedBytes extends Uint8Array {
        get [Symbol.toStringTag]() { return 'NamedBytes'; }
      }
      NamedBytes.from([1, 2, 3])`
    );

    make().secureClear(named);

    expect([...named]).toEqual([0, 0, 0]);
  });

  it.each([
    ['of this realm', (): Uint8Array => new Uint8Array([1, 2])],
    [
      'of another realm',
      (): Uint8Array => elsewhere<Uint8Array>('new Uint8Array([1, 2])'),
    ],
  ])(
    'has nothing to clear, and does not throw, for a transferred array %s',
    (_name, newArray) => {
      const data = newArray();
      transfer(data);

      expect(() => {
        make().secureClear(data);
      }).not.toThrow();
    }
  );

  it.each([
    ['a Float64Array', (): unknown => new Float64Array([1, 2])],
    [
      'a Float64Array of another realm',
      (): unknown => elsewhere('new Float64Array([1, 2])'),
    ],
    [
      'a Uint8ClampedArray of another realm',
      (): unknown => elsewhere('new Uint8ClampedArray([1, 2])'),
    ],
    [
      'a Float64Array that calls itself Uint8Array',
      (): unknown =>
        Object.defineProperty(new Float64Array([1, 2]), Symbol.toStringTag, {
          value: 'Uint8Array',
        }),
    ],
    ['a plain array', (): unknown => [1, 2]],
    [
      'an object that calls itself Uint8Array',
      (): unknown => ({
        0: 1,
        1: 2,
        [Symbol.toStringTag]: 'Uint8Array',
        fill(this: Record<number, number>): void {
          this[0] = 0;
        },
      }),
    ],
  ])('ignores %s', (_name, make2) => {
    const value = make2() as Record<number, number>;

    expect(() => {
      make().secureClear(value as unknown as Uint8Array);
    }).not.toThrow();

    expect(value[0]).toBe(1);
    expect(value[1]).toBe(2);
  });

  it.each([
    ['a string', 'secret'],
    ['a number', 7],
    ['null', null],
    ['undefined', undefined],
    ['an ArrayBuffer', new ArrayBuffer(2)],
    ['a DataView', new DataView(new ArrayBuffer(2))],
    [
      'a DataView that calls itself Uint8Array',
      Object.defineProperty(
        new DataView(new ArrayBuffer(2)),
        Symbol.toStringTag,
        { value: 'Uint8Array' }
      ),
    ],
    ['an object that inherits from it', Object.create(Uint8Array.prototype)],
    ['a Proxy of one', new Proxy(new Uint8Array(2), {})],
  ])('ignores %s without an error', (_name, value) => {
    expect(() => {
      make().secureClear(value as unknown as Uint8Array);
    }).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// 4. In a real Node process
// ---------------------------------------------------------------------------

describe('in a real Node process, on dist/', () => {
  const SCRIPT = `
    const [dist] = process.argv.slice(2);
    const report = {};
    for (const [name, file] of [
      ['Node', 'crypto-manager.js'],
      ['browser', 'crypto-manager.browser.js'],
    ]) {
      const { CryptoManager } = await import(new URL(file, dist).href);
      const cm = new CryptoManager({ memoryCost: 64, timeCost: 1, parallelism: 1 });
      const password = 'a passphrase of more than twenty characters';
      const outcome = call =>
        call.then(
          () => 'sealed',
          error => [error.code, error.cause instanceof TypeError]
        );
      const lost = new Uint8Array(100).fill(7);
      structuredClone(lost, { transfer: [lost.buffer] });
      const reused = new Uint8Array(100).fill(7);
      const pending = cm.encryptBytes(reused, password);
      const pendingContainer = cm.encryptContainer(reused, password);
      structuredClone(reused, { transfer: [reused.buffer] });
      const isOriginal = data => data.length === 100 && data.every(b => b === 7);
      report[name] = {
        lost: await outcome(cm.encryptBytes(lost, password)),
        lostContainer: await outcome(cm.encryptContainer(lost, password)),
        reused: isOriginal(await cm.decryptBytes(await pending, password)),
        reusedContainer: isOriginal(
          (await cm.decryptContainer(await pendingContainer, password)).data
        ),
      };
    }
    console.log(JSON.stringify(report));
  `;

  it('both managers refuse a transferred array and seal one that is transferred after the call', () => {
    const file = path.join(TEST_DIR, 'child.mjs');
    writeFileSync(file, SCRIPT);

    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [file, `${pathToFileURL(path.join(process.cwd(), 'dist')).href}/`],
      { encoding: 'utf8', timeout: 120_000 }
    );

    expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
    const expected = {
      lost: ['INVALID_DATA', true],
      lostContainer: ['INVALID_DATA', true],
      reused: true,
      reusedContainer: true,
    };
    expect(JSON.parse(stdout)).toEqual({ Node: expected, browser: expected });
  });
});
