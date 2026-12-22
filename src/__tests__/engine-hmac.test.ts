/**
 * HMAC-SHA-256 in both engines: `hmacSha256` and `hmacSha256Verify`.
 *
 * The key-committing format derives its AES key and its commitment with this
 * primitive, so a mistake here would either lock data out or weaken the check. The
 * expected values are the published ones, copied from the RFC texts:
 *
 *   - RFC 4231, sections 4.2 to 4.5, test cases 1 to 4 (HMAC-SHA-256 lines);
 *   - RFC 5869, appendix A.1. HKDF-Expand computes T(1) = HMAC(PRK, info | 0x01),
 *     and those are the first 32 of the 42 bytes of output keying material.
 */
import nodeCrypto from 'node:crypto';
import { afterEach, describe, expect, it, jest } from '@jest/globals';
import fc from 'fast-check';
import { nodeEngine } from '../engine.node';
import { webEngine } from '../engine.web';

const hex = (text: string): Uint8Array =>
  Uint8Array.from(Buffer.from(text.replace(/\s/g, ''), 'hex'));
const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

const VECTORS = [
  {
    name: 'RFC 4231 test case 1',
    key: hex('0b'.repeat(20)),
    data: hex('4869205468657265'), // "Hi There"
    mac: 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
  },
  {
    name: 'RFC 4231 test case 2',
    key: hex('4a656665'), // "Jefe"
    data: hex('7768617420646f2079612077616e7420 666f72206e6f7468696e673f'),
    mac: '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
  },
  {
    name: 'RFC 4231 test case 3',
    key: hex('aa'.repeat(20)),
    data: hex('dd'.repeat(50)),
    mac: '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe',
  },
  {
    name: 'RFC 4231 test case 4',
    key: hex('0102030405060708090a0b0c0d0e0f10 111213141516171819'),
    data: hex('cd'.repeat(50)),
    mac: '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b',
  },
  {
    name: 'RFC 5869 A.1, the first block of HKDF-Expand',
    key: hex(
      '077709362c2e32df0ddc3f0dc47bba63 90b6c73bb50f9c3122ec844ad7c2b3e5'
    ),
    data: hex('f0f1f2f3f4f5f6f7f8f9 01'),
    mac: '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf',
  },
];

const ENGINES = [
  { name: 'nodeEngine', engine: nodeEngine },
  { name: 'webEngine', engine: webEngine },
];

afterEach(() => {
  jest.restoreAllMocks();
});

describe.each(ENGINES)('$name', ({ engine }) => {
  it.each(VECTORS)(
    'computes and accepts the MAC of $name',
    async ({ key, data, mac }) => {
      expect(toHex(await engine.hmacSha256(key, data))).toBe(mac);
      expect(await engine.hmacSha256Verify(key, data, hex(mac))).toBe(true);
    }
  );

  const { key, data, mac } = VECTORS[4] as (typeof VECTORS)[number];

  it('refuses a MAC that is wrong in any one bit', async () => {
    const answers: boolean[] = [];
    for (let bit = 0; bit < 256; bit += 1) {
      const wrong = hex(mac);
      wrong[bit >> 3] = (wrong[bit >> 3] ?? 0) ^ (1 << (bit & 7));
      answers.push(await engine.hmacSha256Verify(key, data, wrong));
    }
    expect(answers).toEqual(new Array(256).fill(false));
  });

  it('answers false, without throwing, for a MAC of any other length', async () => {
    const whole = hex(mac);
    const longer = new Uint8Array(64);
    longer.set(whole);
    for (const length of [0, 1, 16, 31, 33, 64]) {
      // A correct beginning, so only the length is wrong.
      const wrong = longer.subarray(0, length);
      expect([length, await engine.hmacSha256Verify(key, data, wrong)]).toEqual(
        [length, false]
      );
    }
  });

  it('refuses the right MAC under another key or for another message', async () => {
    const otherKey = Uint8Array.from(key);
    otherKey[31] = (otherKey[31] ?? 0) ^ 1; // the last bit of the key counts too
    expect(await engine.hmacSha256Verify(otherKey, data, hex(mac))).toBe(false);
    expect(
      await engine.hmacSha256Verify(key, data.subarray(0, 10), hex(mac))
    ).toBe(false);
  });

  it('reads arrays that are a window into a larger buffer', async () => {
    const window = (bytes: Uint8Array): Uint8Array => {
      const larger = new Uint8Array(bytes.length + 12).fill(0xee);
      larger.set(bytes, 5);
      return larger.subarray(5, 5 + bytes.length);
    };
    expect(toHex(await engine.hmacSha256(window(key), window(data)))).toBe(mac);
    expect(
      await engine.hmacSha256Verify(window(key), window(data), window(hex(mac)))
    ).toBe(true);
  });

  it('leaves its inputs alone and returns a buffer of its own', async () => {
    const [k, d, m] = [Uint8Array.from(key), Uint8Array.from(data), hex(mac)];
    const first = await engine.hmacSha256(k, d);
    await engine.hmacSha256Verify(k, d, m);
    expect([toHex(k), toHex(d), toHex(m)]).toEqual([
      toHex(key),
      toHex(data),
      mac,
    ]);
    // The caller clears the result when it is a key. That must reach all of it,
    // and nothing else.
    expect(first).toBeInstanceOf(Uint8Array);
    expect(first).toHaveLength(32);
    first.fill(0);
    expect(toHex(await engine.hmacSha256(k, d))).toBe(mac);
  });
});

it('both engines agree for keys and messages of any length', async () => {
  await fc.assert(
    fc.asyncProperty(
      // Around 64 bytes, the block size of SHA-256: a longer key is hashed first.
      fc.integer({ min: 1, max: 131 }),
      fc.integer({ min: 0, max: 300 }),
      fc.integer({ min: 0, max: 255 }),
      async (keyLength, dataLength, start) => {
        const key = Uint8Array.from(
          { length: keyLength },
          (_, i) => (start + i * 7) & 0xff
        );
        const data = Uint8Array.from(
          { length: dataLength },
          (_, i) => (start + i * 13) & 0xff
        );
        const fromNode = await nodeEngine.hmacSha256(key, data);
        const fromWeb = await webEngine.hmacSha256(key, data);
        expect(toHex(fromWeb)).toBe(toHex(fromNode));
        expect(await webEngine.hmacSha256Verify(key, data, fromNode)).toBe(
          true
        );
        expect(await nodeEngine.hmacSha256Verify(key, data, fromWeb)).toBe(
          true
        );
      }
    ),
    { numRuns: 200, seed: 0x4231 }
  );
});

// A comparison that stops at the first difference tells an attacker, by its
// duration, how much of a guess was right. A result cannot show that, so what is
// checked here is that the platform's own constant-time comparison decides.
describe('the comparison is the constant-time one of the platform', () => {
  const { key, data, mac } = VECTORS[0] as (typeof VECTORS)[number];

  it('nodeEngine asks crypto.timingSafeEqual, and only for 32 bytes', async () => {
    const compare = jest.spyOn(nodeCrypto, 'timingSafeEqual');
    await nodeEngine.hmacSha256Verify(key, data, hex(mac).subarray(1));
    expect(compare).not.toHaveBeenCalled();

    compare.mockReturnValue(false);
    expect(await nodeEngine.hmacSha256Verify(key, data, hex(mac))).toBe(false);
    expect(compare).toHaveBeenCalledTimes(1);

    // A wrong MAC gets there too: nothing cheaper may refuse it first.
    const wrong = hex(mac);
    wrong[0] = (wrong[0] ?? 0) ^ 1;
    expect(await nodeEngine.hmacSha256Verify(key, data, wrong)).toBe(false);
    expect(compare).toHaveBeenCalledTimes(2);
  });

  it('webEngine asks subtle.verify, and never computes a MAC to compare', async () => {
    const { subtle } = globalThis.crypto;
    const sign = jest.spyOn(subtle, 'sign');
    const verify = jest.spyOn(subtle, 'verify').mockResolvedValue(false);
    expect(await webEngine.hmacSha256Verify(key, data, hex(mac))).toBe(false);
    expect(verify).toHaveBeenCalledTimes(1);
    expect(sign).not.toHaveBeenCalled();
  });
});

describe('the copy of the key that webEngine imports', () => {
  const { key, data, mac } = VECTORS[4] as (typeof VECTORS)[number];
  type ImportKey = (...args: unknown[]) => Promise<unknown>;

  const CALLS = [
    [
      'hmacSha256',
      'sign',
      (): Promise<unknown> => webEngine.hmacSha256(key, data),
    ],
    [
      'hmacSha256Verify',
      'verify',
      (): Promise<unknown> => webEngine.hmacSha256Verify(key, data, hex(mac)),
    ],
  ] as const;

  it.each(CALLS)(
    '%s imports a copy for one use only, and clears it',
    async (_name, usage, call) => {
      const { subtle } = globalThis.crypto;
      const realImportKey = subtle.importKey.bind(subtle) as ImportKey;
      const seen: Array<{ copy: Uint8Array; held: string; rest: unknown[] }> =
        [];
      jest.spyOn(subtle, 'importKey').mockImplementation(((
        ...args: unknown[]
      ) => {
        const copy = args[1] as Uint8Array;
        seen.push({ copy, held: toHex(copy), rest: args.slice(3) });
        return realImportKey(...args);
      }) as unknown as typeof subtle.importKey);

      await call();

      expect(seen).toHaveLength(1);
      expect(seen[0]?.held).toBe(toHex(key));
      expect(seen[0]?.copy).not.toBe(key);
      expect(seen[0]?.rest).toEqual([false, [usage]]);
      expect(toHex(seen[0]?.copy as Uint8Array)).toBe('00'.repeat(32));
    }
  );

  it.each(CALLS)(
    '%s clears it when the import fails too',
    async (_name, _usage, call) => {
      const { subtle } = globalThis.crypto;
      const failure = new Error('import refused');
      let copy: Uint8Array | undefined;
      jest.spyOn(subtle, 'importKey').mockImplementation(((
        ...args: unknown[]
      ) => {
        copy = args[1] as Uint8Array;
        expect(toHex(copy)).toBe(toHex(key));
        return Promise.reject(failure);
      }) as unknown as typeof subtle.importKey);

      await expect(call()).rejects.toBe(failure);
      expect(toHex(copy as Uint8Array)).toBe('00'.repeat(32));
    }
  );
});
