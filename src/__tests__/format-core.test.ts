/**
 * Tests for the pure `Uint8Array`/`DataView` format layer (`src/format-core.ts`).
 *
 * `format-core.ts` holds the real header logic; `format.ts` is a thin Node
 * `Buffer` wrapper over it. These tests assert two things the split must
 * guarantee:
 *
 *   1. **Byte identity** — `format-core.packHeader` produces byte-for-byte the
 *      same header as the `format.ts` wrapper, for both KDFs and many params.
 *   2. **Pooled-buffer safety** — `parseHeader` reads through
 *      `new DataView(buf.buffer, buf.byteOffset, buf.byteLength)`, so it parses
 *      a header living at a NON-ZERO `byteOffset` (a `subarray()` view or a
 *      Node-pooled `Buffer`) correctly. A regression to `new DataView(buf.buffer)`
 *      would read from the start of the shared backing store and fail here.
 *
 * Plus: parity of every constant/type/error code with `format.ts`, round-trip
 * pack->parse, and the full documented error-code set.
 */
import { describe, it, expect } from '@jest/globals';
import { CryptoError, CryptoErrorType } from '../types';
import {
  packHeader as packHeaderCore,
  parseHeader as parseHeaderCore,
  hasMagic as hasMagicCore,
  MAGIC_BYTES as MAGIC_BYTES_CORE,
  HEADER_LENGTH,
  MAGIC_LENGTH,
  FORMAT_VERSION,
  FORMAT_VERSION_COMMITTED,
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2_SHA256,
  DEFAULT_DECRYPT_KDF_LIMITS,
  resolveDecryptKdfLimits,
  assertKdfWithinDecryptLimits,
  MAX_ARGON2_MEMORY_COST,
  MAX_ARGON2_TIME_COST,
  MAX_ARGON2_PARALLELISM,
  MAX_PBKDF2_ITERATIONS,
} from '../format-core';
import {
  packHeader as packHeaderBuf,
  parseHeader as parseHeaderBuf,
  hasMagic as hasMagicBuf,
  MAGIC_BYTES as MAGIC_BYTES_BUF,
  HEADER_LENGTH as HEADER_LENGTH_BUF,
  FORMAT_VERSION_COMMITTED as FORMAT_VERSION_COMMITTED_BUF,
} from '../format';

/** A representative spread of Argon2id header params. */
const ARGON2_CASES = [
  { memoryCost: 8, timeCost: 1, parallelism: 1 },
  { memoryCost: 2 ** 14, timeCost: 3, parallelism: 1 },
  { memoryCost: 2 ** 17, timeCost: 3, parallelism: 1 },
  { memoryCost: 2 ** 19, timeCost: 4, parallelism: 4 },
  { memoryCost: MAX_ARGON2_MEMORY_COST, timeCost: 100, parallelism: 64 },
] as const;

/** A representative spread of PBKDF2 iteration counts. */
const PBKDF2_CASES = [1, 1000, 100000, 600000, MAX_PBKDF2_ITERATIONS] as const;

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

describe('format-core: constant parity with format.ts', () => {
  it('shares identical numeric constants', () => {
    expect(HEADER_LENGTH).toBe(HEADER_LENGTH_BUF);
    expect(HEADER_LENGTH).toBe(22);
    expect(MAGIC_LENGTH).toBe(4);
    expect(FORMAT_VERSION).toBe(0x01);
    expect(FORMAT_VERSION_COMMITTED).toBe(0x03);
    expect(FORMAT_VERSION_COMMITTED_BUF).toBe(FORMAT_VERSION_COMMITTED);
    expect(KDF_ID_ARGON2ID).toBe(0x00);
    expect(KDF_ID_PBKDF2_SHA256).toBe(0x01);
    expect(MAX_ARGON2_MEMORY_COST).toBe(2 ** 22);
    expect(MAX_ARGON2_TIME_COST).toBe(100);
    expect(MAX_ARGON2_PARALLELISM).toBe(64);
    expect(MAX_PBKDF2_ITERATIONS).toBe(10_000_000);
  });

  it('MAGIC_BYTES is the ASCII "HPCR" bytes as a plain Uint8Array', () => {
    expect(Array.from(MAGIC_BYTES_CORE)).toEqual([0x48, 0x50, 0x43, 0x52]);
    expect(MAGIC_BYTES_CORE).toBeInstanceOf(Uint8Array);
    // The wrapper re-exports a byte-identical Node Buffer copy.
    expect(Buffer.isBuffer(MAGIC_BYTES_BUF)).toBe(true);
    expect(bytesEqual(MAGIC_BYTES_CORE, MAGIC_BYTES_BUF)).toBe(true);
  });
});

describe('format-core: packHeader byte-identity with format.ts', () => {
  it('produces byte-identical Argon2id headers', () => {
    for (const params of ARGON2_CASES) {
      const core = packHeaderCore(KDF_ID_ARGON2ID, {
        kind: 'argon2id',
        ...params,
      });
      const buf = packHeaderBuf(KDF_ID_ARGON2ID, {
        kind: 'argon2id',
        ...params,
      });
      expect(core.length).toBe(HEADER_LENGTH);
      expect(bytesEqual(core, buf)).toBe(true);
    }
  });

  it('produces byte-identical PBKDF2 headers', () => {
    for (const iterations of PBKDF2_CASES) {
      const core = packHeaderCore(KDF_ID_PBKDF2_SHA256, {
        kind: 'pbkdf2-sha256',
        iterations,
      });
      const buf = packHeaderBuf(KDF_ID_PBKDF2_SHA256, {
        kind: 'pbkdf2-sha256',
        iterations,
      });
      expect(core.length).toBe(HEADER_LENGTH);
      expect(bytesEqual(core, buf)).toBe(true);
    }
  });

  it('the core packHeader returns a plain Uint8Array, the wrapper a Buffer', () => {
    const core = packHeaderCore(KDF_ID_ARGON2ID, {
      kind: 'argon2id',
      memoryCost: 2 ** 14,
      timeCost: 1,
      parallelism: 1,
    });
    const buf = packHeaderBuf(KDF_ID_ARGON2ID, {
      kind: 'argon2id',
      memoryCost: 2 ** 14,
      timeCost: 1,
      parallelism: 1,
    });
    expect(core).toBeInstanceOf(Uint8Array);
    expect(Buffer.isBuffer(core)).toBe(false);
    expect(Buffer.isBuffer(buf)).toBe(true);
  });

  it('zero-fills the reserved bytes for both KDFs', () => {
    const argon = packHeaderCore(KDF_ID_ARGON2ID, {
      kind: 'argon2id',
      memoryCost: 1,
      timeCost: 1,
      parallelism: 1,
    });
    // Argon2id uses 10 of 16 param bytes; the last 6 must be zero.
    for (let i = 6 + 10; i < 6 + 16; i += 1) {
      expect(argon[i]).toBe(0);
    }
    const pbkdf2 = packHeaderCore(KDF_ID_PBKDF2_SHA256, {
      kind: 'pbkdf2-sha256',
      iterations: 1,
    });
    // PBKDF2 uses 4 of 16 param bytes; the last 12 must be zero.
    for (let i = 6 + 4; i < 6 + 16; i += 1) {
      expect(pbkdf2[i]).toBe(0);
    }
  });
});

describe('format-core: pack -> parse round-trip', () => {
  it('round-trips Argon2id params', () => {
    for (const params of ARGON2_CASES) {
      const header = packHeaderCore(KDF_ID_ARGON2ID, {
        kind: 'argon2id',
        ...params,
      });
      const parsed = parseHeaderCore(header);
      expect(parsed.version).toBe(FORMAT_VERSION);
      expect(parsed.kdfId).toBe(KDF_ID_ARGON2ID);
      expect(parsed.headerLen).toBe(HEADER_LENGTH);
      expect(parsed.params).toEqual({ kind: 'argon2id', ...params });
    }
  });

  it('round-trips PBKDF2 iterations', () => {
    for (const iterations of PBKDF2_CASES) {
      const header = packHeaderCore(KDF_ID_PBKDF2_SHA256, {
        kind: 'pbkdf2-sha256',
        iterations,
      });
      const parsed = parseHeaderCore(header);
      expect(parsed.kdfId).toBe(KDF_ID_PBKDF2_SHA256);
      expect(parsed.params).toEqual({ kind: 'pbkdf2-sha256', iterations });
    }
  });

  it('the core and wrapper parse to deep-equal results', () => {
    const header = packHeaderCore(KDF_ID_ARGON2ID, {
      kind: 'argon2id',
      memoryCost: 2 ** 17,
      timeCost: 3,
      parallelism: 2,
    });
    expect(parseHeaderCore(header)).toEqual(
      parseHeaderBuf(Buffer.from(header))
    );
  });
});

describe('format-core: pooled-buffer / non-zero byteOffset safety', () => {
  it('parses a header at a non-zero byteOffset in a shared Uint8Array', () => {
    const header = packHeaderCore(KDF_ID_ARGON2ID, {
      kind: 'argon2id',
      memoryCost: 2 ** 16,
      timeCost: 3,
      parallelism: 1,
    });
    // Place the header inside a larger backing store at offset 7 and hand
    // parseHeader the subarray view — this is exactly the shape a pooled
    // Node Buffer or a `.subarray()` slice has.
    const backing = new Uint8Array(64);
    backing.fill(0xcd); // poison the surrounding bytes
    backing.set(header, 7);
    const view = backing.subarray(7, 7 + HEADER_LENGTH);
    expect(view.byteOffset).toBe(7);
    expect(view.length).toBe(HEADER_LENGTH);

    const parsed = parseHeaderCore(view);
    expect(parsed.params).toEqual({
      kind: 'argon2id',
      memoryCost: 2 ** 16,
      timeCost: 3,
      parallelism: 1,
    });
    expect(hasMagicCore(view)).toBe(true);
  });

  it('parses a header from a pooled Node Buffer (non-zero byteOffset)', () => {
    const header = packHeaderCore(KDF_ID_PBKDF2_SHA256, {
      kind: 'pbkdf2-sha256',
      iterations: 600000,
    });
    const backingBuf = Buffer.alloc(64, 0xcd);
    Buffer.from(header).copy(backingBuf, 5);
    const pooled = backingBuf.subarray(5, 5 + HEADER_LENGTH);
    expect(pooled.byteOffset).toBe(5);

    // Both the core parser and the wrapper must read the right region.
    expect(parseHeaderCore(pooled).params).toEqual({
      kind: 'pbkdf2-sha256',
      iterations: 600000,
    });
    expect(parseHeaderBuf(pooled).params).toEqual({
      kind: 'pbkdf2-sha256',
      iterations: 600000,
    });
    expect(hasMagicBuf(pooled)).toBe(true);
  });

  it('parses a plain Uint8Array header (byteOffset 0)', () => {
    const header = packHeaderCore(KDF_ID_ARGON2ID, {
      kind: 'argon2id',
      memoryCost: 2 ** 15,
      timeCost: 3,
      parallelism: 1,
    });
    const plain = Uint8Array.from(header);
    expect(plain.byteOffset).toBe(0);
    expect(plain).toBeInstanceOf(Uint8Array);
    expect(Buffer.isBuffer(plain)).toBe(false);
    expect(parseHeaderCore(plain).params).toEqual({
      kind: 'argon2id',
      memoryCost: 2 ** 15,
      timeCost: 3,
      parallelism: 1,
    });
  });
});

describe('format-core: hasMagic', () => {
  it('detects the magic on Uint8Array, Buffer, and views', () => {
    expect(hasMagicCore(new Uint8Array([0x48, 0x50, 0x43, 0x52]))).toBe(true);
    expect(hasMagicCore(new Uint8Array([0x48, 0x50, 0x43]))).toBe(false); // too short
    expect(hasMagicCore(new Uint8Array([0x58, 0x58, 0x58, 0x58]))).toBe(false);
    expect(hasMagicCore(new Uint8Array(0))).toBe(false);
    expect(hasMagicCore(Buffer.from('HPCR'))).toBe(true);
    expect(hasMagicCore(Buffer.from('nope'))).toBe(false);
  });
});

describe('format-core: preserved error codes and types', () => {
  function craftHeader(): Buffer {
    // Valid Argon2id header as a mutable Buffer for negative-case tweaks.
    return Buffer.from(
      packHeaderCore(KDF_ID_ARGON2ID, {
        kind: 'argon2id',
        memoryCost: 2 ** 14,
        timeCost: 3,
        parallelism: 1,
      })
    );
  }

  function expectCryptoError(
    fn: () => unknown,
    code: string,
    type?: CryptoErrorType
  ): void {
    expect(fn).toThrow(CryptoError);
    try {
      fn();
    } catch (error) {
      expect(error).toBeInstanceOf(CryptoError);
      expect((error as CryptoError).code).toBe(code);
      if (type !== undefined) {
        expect((error as CryptoError).type).toBe(type);
      }
    }
  }

  it('INVALID_HEADER_INPUT for a non-Uint8Array input', () => {
    expectCryptoError(
      () => parseHeaderCore([] as unknown as Uint8Array),
      'INVALID_HEADER_INPUT',
      CryptoErrorType.INVALID_INPUT
    );
  });

  it('TRUNCATED_HEADER for a short input', () => {
    expectCryptoError(
      () => parseHeaderCore(new Uint8Array(HEADER_LENGTH - 1)),
      'TRUNCATED_HEADER',
      CryptoErrorType.INVALID_INPUT
    );
  });

  it('INVALID_MAGIC for a full-length header without the magic', () => {
    expectCryptoError(
      () => parseHeaderCore(new Uint8Array(HEADER_LENGTH)),
      'INVALID_MAGIC',
      CryptoErrorType.DECRYPTION_FAILED
    );
  });

  it('UNSUPPORTED_VERSION for a bad version byte', () => {
    const buf = craftHeader();
    buf.writeUInt8(0x99, MAGIC_LENGTH);
    expectCryptoError(
      () => parseHeaderCore(buf),
      'UNSUPPORTED_VERSION',
      CryptoErrorType.DECRYPTION_FAILED
    );
  });

  it('UNSUPPORTED_KDF for an unknown kdfId byte', () => {
    const buf = craftHeader();
    buf.writeUInt8(0x77, MAGIC_LENGTH + 1);
    expectCryptoError(
      () => parseHeaderCore(buf),
      'UNSUPPORTED_KDF',
      CryptoErrorType.DECRYPTION_FAILED
    );
  });

  it('INVALID_HEADER_PARAM for zero Argon2id params', () => {
    const buf = Buffer.from(
      packHeaderCore(KDF_ID_ARGON2ID, {
        kind: 'argon2id',
        memoryCost: 1,
        timeCost: 1,
        parallelism: 1,
      })
    );
    buf.fill(0, 6); // zero the whole 16-byte param block
    expectCryptoError(
      () => parseHeaderCore(buf),
      'INVALID_HEADER_PARAM',
      CryptoErrorType.DECRYPTION_FAILED
    );
  });

  it('INVALID_HEADER_PARAM for the RFC 9106 memoryCost < 8*parallelism floor', () => {
    const buf = craftHeader();
    buf.writeUInt32BE(8, 6); // memoryCost = 8
    buf.writeUInt32BE(1, 10); // timeCost = 1
    buf.writeUInt16BE(64, 14); // parallelism = 64 -> floor 512 > 8
    expectCryptoError(
      () => parseHeaderCore(buf),
      'INVALID_HEADER_PARAM',
      CryptoErrorType.DECRYPTION_FAILED
    );
  });

  it('KDF_PARAMS_OUT_OF_BOUNDS for Argon2id memoryCost above the cap', () => {
    const buf = craftHeader();
    buf.writeUInt32BE(MAX_ARGON2_MEMORY_COST + 1, 6);
    buf.writeUInt32BE(1, 10);
    buf.writeUInt16BE(1, 14);
    expectCryptoError(
      () => parseHeaderCore(buf),
      'KDF_PARAMS_OUT_OF_BOUNDS',
      CryptoErrorType.INVALID_INPUT
    );
  });

  it('KDF_PARAMS_OUT_OF_BOUNDS for PBKDF2 iterations above the cap', () => {
    const buf = Buffer.from(
      packHeaderCore(KDF_ID_PBKDF2_SHA256, {
        kind: 'pbkdf2-sha256',
        iterations: 1000,
      })
    );
    buf.writeUInt32BE(MAX_PBKDF2_ITERATIONS + 1, 6);
    expectCryptoError(
      () => parseHeaderCore(buf),
      'KDF_PARAMS_OUT_OF_BOUNDS',
      CryptoErrorType.INVALID_INPUT
    );
  });

  it('HEADER_KDF_MISMATCH when packHeader kdfId and params.kind disagree', () => {
    expectCryptoError(
      () =>
        packHeaderCore(KDF_ID_ARGON2ID, {
          kind: 'pbkdf2-sha256',
          iterations: 1,
        }),
      'HEADER_KDF_MISMATCH',
      CryptoErrorType.INVALID_INPUT
    );
    expectCryptoError(
      () =>
        packHeaderCore(KDF_ID_PBKDF2_SHA256, {
          kind: 'argon2id',
          memoryCost: 1,
          timeCost: 1,
          parallelism: 1,
        }),
      'HEADER_KDF_MISMATCH',
      CryptoErrorType.INVALID_INPUT
    );
  });

  it('UNSUPPORTED_KDF when packHeader is given an unknown kdfId', () => {
    expectCryptoError(
      () =>
        packHeaderCore(0x09 as unknown as typeof KDF_ID_ARGON2ID, {
          kind: 'argon2id',
          memoryCost: 1,
          timeCost: 1,
          parallelism: 1,
        }),
      'UNSUPPORTED_KDF',
      CryptoErrorType.INVALID_INPUT
    );
  });

  it('INVALID_HEADER_PARAM when packHeader gets an out-of-range u32/u16', () => {
    expectCryptoError(
      () =>
        packHeaderCore(KDF_ID_ARGON2ID, {
          kind: 'argon2id',
          memoryCost: 0xffffffff + 1,
          timeCost: 3,
          parallelism: 1,
        }),
      'INVALID_HEADER_PARAM',
      CryptoErrorType.INVALID_INPUT
    );
    expectCryptoError(
      () =>
        packHeaderCore(KDF_ID_ARGON2ID, {
          kind: 'argon2id',
          memoryCost: 1,
          timeCost: 1,
          parallelism: 0x10000,
        }),
      'INVALID_HEADER_PARAM',
      CryptoErrorType.INVALID_INPUT
    );
  });
});

/**
 * Header version 0x03, the key-committing format.
 *
 * It is the v1 header with another version byte: same length, same KDF ids, same
 * parameter blocks. So every check the parser makes on a v1 header has to hold for
 * this one too. The headers here are v1 headers with byte 4 overwritten, so that
 * they do not depend on `packHeader` knowing the version.
 */
describe('format-core: header version 0x03', () => {
  const V3 = 0x03;

  const ARGON2_PARAMS = {
    kind: 'argon2id',
    memoryCost: 2 ** 14,
    timeCost: 3,
    parallelism: 2,
  } as const;
  const PBKDF2_PARAMS = { kind: 'pbkdf2-sha256', iterations: 1000 } as const;

  function relabel(header: Uint8Array, version: number): Buffer {
    const buf = Buffer.from(header);
    buf.writeUInt8(version, MAGIC_LENGTH);
    return buf;
  }

  function argon2V3(edit: (buf: Buffer) => void = () => undefined): Buffer {
    const buf = relabel(packHeaderCore(KDF_ID_ARGON2ID, ARGON2_PARAMS), V3);
    edit(buf);
    return buf;
  }

  function pbkdf2V3(edit: (buf: Buffer) => void = () => undefined): Buffer {
    const buf = relabel(
      packHeaderCore(KDF_ID_PBKDF2_SHA256, PBKDF2_PARAMS),
      V3
    );
    edit(buf);
    return buf;
  }

  /** What a call did, as plain data: the value, or the error's type and code. */
  function outcomeOf(fn: () => unknown): unknown {
    try {
      return fn();
    } catch (error) {
      if (!(error instanceof CryptoError)) {
        throw error;
      }
      return { type: error.type, code: error.code };
    }
  }

  const PARSERS = [
    ['format-core', parseHeaderCore],
    ['format', parseHeaderBuf as (buf: Uint8Array) => unknown],
  ] as const;

  it.each(PARSERS)(
    '%s parses it for both KDFs and reports version 3',
    (_name, parse) => {
      expect(parse(argon2V3())).toEqual({
        version: V3,
        kdfId: KDF_ID_ARGON2ID,
        params: ARGON2_PARAMS,
        headerLen: HEADER_LENGTH,
      });
      expect(parse(pbkdf2V3())).toEqual({
        version: V3,
        kdfId: KDF_ID_PBKDF2_SHA256,
        params: PBKDF2_PARAMS,
        headerLen: HEADER_LENGTH,
      });
    }
  );

  it('accepts versions 0x01 and 0x03 and refuses the other 254', () => {
    const accepted: number[] = [];
    const refusals = new Set<string>();
    for (let version = 0; version <= 0xff; version += 1) {
      const header = relabel(
        packHeaderCore(KDF_ID_ARGON2ID, ARGON2_PARAMS),
        version
      );
      const outcome = outcomeOf(() => parseHeaderCore(header)) as {
        version?: number;
      };
      if (outcome.version === undefined) {
        refusals.add(JSON.stringify(outcome));
      } else {
        expect(outcome.version).toBe(version);
        accepted.push(version);
      }
    }
    expect(accepted).toEqual([0x01, V3]);
    expect([...refusals]).toEqual([
      JSON.stringify({
        type: CryptoErrorType.DECRYPTION_FAILED,
        code: 'UNSUPPORTED_VERSION',
      }),
    ]);
  });

  // Bytes 6..9 memoryCost or iterations, 10..13 timeCost, 14..15 parallelism.
  const TOO_COSTLY = {
    type: CryptoErrorType.INVALID_INPUT,
    code: 'KDF_PARAMS_OUT_OF_BOUNDS',
  };
  const BAD_PARAM = {
    type: CryptoErrorType.DECRYPTION_FAILED,
    code: 'INVALID_HEADER_PARAM',
  };

  it.each([
    [
      'memoryCost one above the cap',
      argon2V3(b => b.writeUInt32BE(MAX_ARGON2_MEMORY_COST + 1, 6)),
      TOO_COSTLY,
    ],
    [
      'timeCost one above the cap',
      argon2V3(b => b.writeUInt32BE(MAX_ARGON2_TIME_COST + 1, 10)),
      TOO_COSTLY,
    ],
    [
      'parallelism one above the cap',
      argon2V3(b => b.writeUInt16BE(MAX_ARGON2_PARALLELISM + 1, 14)),
      TOO_COSTLY,
    ],
    [
      'iterations one above the cap',
      pbkdf2V3(b => b.writeUInt32BE(MAX_PBKDF2_ITERATIONS + 1, 6)),
      TOO_COSTLY,
    ],
    ['memoryCost 0', argon2V3(b => b.writeUInt32BE(0, 6)), BAD_PARAM],
    ['timeCost 0', argon2V3(b => b.writeUInt32BE(0, 10)), BAD_PARAM],
    ['parallelism 0', argon2V3(b => b.writeUInt16BE(0, 14)), BAD_PARAM],
    ['iterations 0', pbkdf2V3(b => b.writeUInt32BE(0, 6)), BAD_PARAM],
    [
      'memoryCost one below 8 * parallelism',
      argon2V3(b => b.writeUInt32BE(8 * ARGON2_PARAMS.parallelism - 1, 6)),
      BAD_PARAM,
    ],
    [
      'an unknown KDF id',
      argon2V3(b => b.writeUInt8(0x02, MAGIC_LENGTH + 1)),
      { type: CryptoErrorType.DECRYPTION_FAILED, code: 'UNSUPPORTED_KDF' },
    ],
    [
      'one byte missing',
      argon2V3().subarray(0, HEADER_LENGTH - 1),
      { type: CryptoErrorType.INVALID_INPUT, code: 'TRUNCATED_HEADER' },
    ],
  ])('refuses %s, as in a v1 header', (_name, header, expected) => {
    expect(outcomeOf(() => parseHeaderCore(header))).toEqual(expected);
    if (header.length === HEADER_LENGTH) {
      const v1 = relabel(header, FORMAT_VERSION);
      expect(outcomeOf(() => parseHeaderCore(v1))).toEqual(expected);
    }
  });

  it('accepts costs exactly at the caps and exactly at the memory floor', () => {
    const atCaps = argon2V3(b => {
      b.writeUInt32BE(MAX_ARGON2_MEMORY_COST, 6);
      b.writeUInt32BE(MAX_ARGON2_TIME_COST, 10);
      b.writeUInt16BE(MAX_ARGON2_PARALLELISM, 14);
    });
    expect(parseHeaderCore(atCaps)).toMatchObject({
      version: V3,
      params: {
        memoryCost: MAX_ARGON2_MEMORY_COST,
        timeCost: MAX_ARGON2_TIME_COST,
        parallelism: MAX_ARGON2_PARALLELISM,
      },
    });
    const atFloor = argon2V3(b => b.writeUInt32BE(16, 6));
    expect(parseHeaderCore(atFloor)).toMatchObject({
      version: V3,
      params: { memoryCost: 16, parallelism: 2 },
    });
    const iterations = pbkdf2V3(b => b.writeUInt32BE(MAX_PBKDF2_ITERATIONS, 6));
    expect(parseHeaderCore(iterations)).toMatchObject({
      version: V3,
      params: { iterations: MAX_PBKDF2_ITERATIONS },
    });
  });

  it('ignores the reserved bytes, which the parser leaves to authentication', () => {
    expect(parseHeaderCore(argon2V3(b => b.fill(0xff, 16)))).toEqual(
      parseHeaderCore(argon2V3())
    );
    expect(parseHeaderCore(pbkdf2V3(b => b.fill(0xff, 10)))).toEqual(
      parseHeaderCore(pbkdf2V3())
    );
  });

  // `packHeader` with a version. The casts keep these compiling, and failing for
  // the right reason, against a `packHeader` that takes two arguments.
  type PackWithVersion = (
    kdfId: number,
    params: unknown,
    version?: unknown
  ) => Uint8Array;
  const PACKERS = [
    ['format-core', packHeaderCore as unknown as PackWithVersion],
    ['format', packHeaderBuf as unknown as PackWithVersion],
  ] as const;

  it.each(PACKERS)(
    '%s.packHeader writes the version it is given and nothing else differs',
    (_name, pack) => {
      for (const [kdfId, params] of [
        [KDF_ID_ARGON2ID, ARGON2_PARAMS],
        [KDF_ID_PBKDF2_SHA256, PBKDF2_PARAMS],
      ] as const) {
        const v3 = pack(kdfId, params, V3);
        expect(v3[MAGIC_LENGTH]).toBe(V3);
        const v1 = pack(kdfId, params);
        expect(v1[MAGIC_LENGTH]).toBe(FORMAT_VERSION);
        expect(bytesEqual(relabel(v3, FORMAT_VERSION), v1)).toBe(true);
        expect(bytesEqual(pack(kdfId, params, FORMAT_VERSION), v1)).toBe(true);
        expect(bytesEqual(pack(kdfId, params, undefined), v1)).toBe(true);
        expect(parseHeaderCore(v3)).toMatchObject({
          version: V3,
          kdfId,
          params,
        });
      }
    }
  );

  it.each(PACKERS)(
    '%s.packHeader refuses a version it could not read back',
    (_name, pack) => {
      // 0x02 is the container, 0x101 and 0x103 would be written as 0x01 and 0x03.
      for (const version of [
        0,
        2,
        4,
        0x101,
        0x103,
        1.5,
        NaN,
        null,
        '3',
        true,
      ]) {
        expect(
          outcomeOf(() => pack(KDF_ID_ARGON2ID, ARGON2_PARAMS, version))
        ).toEqual({
          type: CryptoErrorType.INVALID_INPUT,
          code: 'UNSUPPORTED_VERSION',
        });
      }
    }
  );
});

describe('format.ts wrapper: preserves the Buffer-only input contract', () => {
  it('wrapper hasMagic/parseHeader reject a plain Uint8Array; core accepts it', () => {
    const header = packHeaderCore(KDF_ID_ARGON2ID, {
      kind: 'argon2id',
      memoryCost: 2 ** 14,
      timeCost: 3,
      parallelism: 1,
    });
    const plain = Uint8Array.from(header); // genuine Uint8Array, NOT a Buffer
    expect(Buffer.isBuffer(plain)).toBe(false);

    // The Node Buffer wrapper keeps its ORIGINAL contract: a non-Buffer input
    // is rejected exactly as before (false / INVALID_HEADER_INPUT).
    expect(hasMagicBuf(plain as unknown as Buffer)).toBe(false);
    expect(() => parseHeaderBuf(plain as unknown as Buffer)).toThrow(
      CryptoError
    );
    try {
      parseHeaderBuf(plain as unknown as Buffer);
    } catch (error) {
      expect((error as CryptoError).code).toBe('INVALID_HEADER_INPUT');
      expect((error as CryptoError).type).toBe(CryptoErrorType.INVALID_INPUT);
    }

    // The pure core INTENTIONALLY accepts any Uint8Array (isomorphic use).
    expect(hasMagicCore(plain)).toBe(true);
    expect(parseHeaderCore(plain).params).toEqual({
      kind: 'argon2id',
      memoryCost: 2 ** 14,
      timeCost: 3,
      parallelism: 1,
    });

    // A real Buffer round-trips through the wrapper as it always has.
    const asBuffer = Buffer.from(header);
    expect(hasMagicBuf(asBuffer)).toBe(true);
    expect(parseHeaderBuf(asBuffer).params).toEqual({
      kind: 'argon2id',
      memoryCost: 2 ** 14,
      timeCost: 3,
      parallelism: 1,
    });
  });
});

describe('decrypt-side KDF cost policy (pure layer)', () => {
  /**
   * Local copy of the assertion helper: the one in the error-codes block above
   * is scoped to that describe, and `jest.config.js`'s `testMatch` collects any
   * `.ts` under `__tests__/`, so a shared module there would be picked up as a
   * suite with no tests. Same reason the Argon2-provider helpers are duplicated.
   */
  function expectPolicyError(
    fn: () => unknown,
    code: string,
    type?: CryptoErrorType
  ): void {
    expect(fn).toThrow(CryptoError);
    try {
      fn();
    } catch (error) {
      expect((error as CryptoError).code).toBe(code);
      if (type !== undefined) {
        expect((error as CryptoError).type).toBe(type);
      }
    }
  }

  const OWN = {
    memoryCost: 2 ** 14,
    timeCost: 1,
    parallelism: 1,
    pbkdf2Iterations: 1000,
    legacyPbkdf2Iterations: 100,
  } as const;

  it('freezes DEFAULT_DECRYPT_KDF_LIMITS recursively so an untyped consumer cannot widen it', () => {
    expect(Object.isFrozen(DEFAULT_DECRYPT_KDF_LIMITS)).toBe(true);
    expect(Object.isFrozen(DEFAULT_DECRYPT_KDF_LIMITS.node)).toBe(true);
    expect(Object.isFrozen(DEFAULT_DECRYPT_KDF_LIMITS.browser)).toBe(true);
    const nodeTable = DEFAULT_DECRYPT_KDF_LIMITS.node as unknown as Record<
      string,
      number
    >;
    expect(() => {
      nodeTable['maxMemoryCost'] = 2 ** 22;
    }).toThrow(TypeError);
    expect(DEFAULT_DECRYPT_KDF_LIMITS.node.maxMemoryCost).toBe(2 ** 19);
  });

  it('keeps the browser budget strictly tighter than Node on both bounded axes', () => {
    expect(DEFAULT_DECRYPT_KDF_LIMITS.browser.maxMemoryCost).toBeLessThan(
      DEFAULT_DECRYPT_KDF_LIMITS.node.maxMemoryCost
    );
    expect(DEFAULT_DECRYPT_KDF_LIMITS.browser.maxWork).toBeLessThan(
      DEFAULT_DECRYPT_KDF_LIMITS.node.maxWork
    );
    // Both floors ship disabled: a floor cannot be defaulted on without
    // refusing legitimate low-cost ciphertext.
    expect(DEFAULT_DECRYPT_KDF_LIMITS.node.minWork).toBe(0);
    expect(DEFAULT_DECRYPT_KDF_LIMITS.browser.minWork).toBe(0);
  });

  it('accepts every tier this library recommends under the Node default budget', () => {
    const node = DEFAULT_DECRYPT_KDF_LIMITS.node;
    // ULTRA (2**19 / t4), HIGH (2**17 / t3), MEDIUM (2**14 / t2), browser (2**15 / t3).
    for (const [memoryCost, timeCost] of [
      [2 ** 19, 4],
      [2 ** 17, 3],
      [2 ** 14, 2],
      [2 ** 15, 3],
    ] as const) {
      expect(() =>
        assertKdfWithinDecryptLimits(
          { kind: 'argon2id', memoryCost, timeCost, parallelism: 1 },
          node
        )
      ).not.toThrow();
    }
  });

  it('widens an omitted ceiling to the instance own cost but never narrows it', () => {
    const resolved = resolveDecryptKdfLimits(
      undefined,
      DEFAULT_DECRYPT_KDF_LIMITS.node,
      { ...OWN, memoryCost: 2 ** 21, timeCost: 40 }
    );
    expect(resolved.maxMemoryCost).toBe(2 ** 21);
    expect(resolved.maxTimeCost).toBe(40);
    expect(resolved.maxWork).toBe(2 ** 21 * 40);
    // A cheap instance keeps the runtime baseline rather than shrinking to it.
    const cheap = resolveDecryptKdfLimits(
      undefined,
      DEFAULT_DECRYPT_KDF_LIMITS.node,
      OWN
    );
    expect(cheap.maxMemoryCost).toBe(
      DEFAULT_DECRYPT_KDF_LIMITS.node.maxMemoryCost
    );
    expect(cheap.maxPbkdf2Iterations).toBe(
      DEFAULT_DECRYPT_KDF_LIMITS.node.maxPbkdf2Iterations
    );
  });

  it('honours an explicit ceiling exactly, even below the instance own cost', () => {
    const resolved = resolveDecryptKdfLimits(
      { maxMemoryCost: 2 ** 12 },
      DEFAULT_DECRYPT_KDF_LIMITS.node,
      { ...OWN, memoryCost: 2 ** 21 }
    );
    expect(resolved.maxMemoryCost).toBe(2 ** 12);
  });

  it('reports the offending axis by name, so a caller knows which limit to raise', () => {
    const limits = resolveDecryptKdfLimits(
      {
        maxMemoryCost: 2 ** 14,
        maxTimeCost: 2,
        maxParallelism: 2,
        maxWork: 2 ** 15,
      },
      DEFAULT_DECRYPT_KDF_LIMITS.node,
      OWN
    );
    const cases: ReadonlyArray<[Record<string, number>, RegExp]> = [
      [{ memoryCost: 2 ** 15, timeCost: 1, parallelism: 1 }, /maxMemoryCost/],
      [{ memoryCost: 2 ** 12, timeCost: 3, parallelism: 1 }, /maxTimeCost/],
      [{ memoryCost: 2 ** 12, timeCost: 1, parallelism: 3 }, /maxParallelism/],
    ];
    for (const [params, axis] of cases) {
      expectPolicyError(
        () =>
          assertKdfWithinDecryptLimits(
            {
              kind: 'argon2id',
              ...(params as unknown as {
                memoryCost: number;
                timeCost: number;
                parallelism: number;
              }),
            },
            limits
          ),
        'KDF_COST_EXCEEDS_DECRYPT_LIMITS',
        CryptoErrorType.INVALID_INPUT
      );
      let message = '';
      try {
        assertKdfWithinDecryptLimits(
          {
            kind: 'argon2id',
            ...(params as unknown as {
              memoryCost: number;
              timeCost: number;
              parallelism: number;
            }),
          },
          limits
        );
      } catch (error) {
        message = (error as CryptoError).message;
      }
      expect(message).toMatch(axis);
    }
  });

  it('never fires a floor that is left at zero', () => {
    expect(() =>
      assertKdfWithinDecryptLimits(
        { kind: 'argon2id', memoryCost: 8, timeCost: 1, parallelism: 1 },
        DEFAULT_DECRYPT_KDF_LIMITS.node
      )
    ).not.toThrow();
    expect(() =>
      assertKdfWithinDecryptLimits(
        { kind: 'pbkdf2-sha256', iterations: 1 },
        DEFAULT_DECRYPT_KDF_LIMITS.node
      )
    ).not.toThrow();
    // Not even for a cost below zero. No header can hold one, and that a cost is
    // positive is checked by the parsers, not here: 0 means "no floor".
    const { node } = DEFAULT_DECRYPT_KDF_LIMITS;
    const argon2id = { kind: 'argon2id', timeCost: 1, parallelism: 1 } as const;
    const pbkdf2 = { kind: 'pbkdf2-sha256' } as const;
    for (const cost of [-1, 0]) {
      const params = [
        { ...argon2id, memoryCost: cost },
        { ...pbkdf2, iterations: cost },
      ];
      for (const one of params) {
        expect(() => assertKdfWithinDecryptLimits(one, node)).not.toThrow();
      }
    }
    // A floor of 1 does fire for the same costs.
    const floors = { ...node, minWork: 1, minPbkdf2Iterations: 1 };
    for (const one of [
      { ...argon2id, memoryCost: 0 },
      { ...pbkdf2, iterations: 0 },
    ]) {
      expect(() => assertKdfWithinDecryptLimits(one, floors)).toThrow(
        expect.objectContaining({ code: 'KDF_COST_BELOW_DECRYPT_MINIMUM' })
      );
    }
  });

  it('uses the caller-supplied codes instead of the defaults when given them', () => {
    // A satisfiable policy: with maxTimeCost at its default of 10 the largest
    // reachable work is 2 ** 14 * 10 = 163 840, comfortably above the floor.
    const limits = resolveDecryptKdfLimits(
      { maxMemoryCost: 2 ** 14, minWork: 2 ** 13 },
      DEFAULT_DECRYPT_KDF_LIMITS.node,
      OWN
    );
    expectPolicyError(
      () =>
        assertKdfWithinDecryptLimits(
          {
            kind: 'argon2id',
            memoryCost: 2 ** 15,
            timeCost: 1,
            parallelism: 1,
          },
          limits,
          'CUSTOM_OVER',
          'CUSTOM_UNDER'
        ),
      'CUSTOM_OVER'
    );
    expectPolicyError(
      () =>
        assertKdfWithinDecryptLimits(
          {
            kind: 'argon2id',
            memoryCost: 2 ** 12,
            timeCost: 1,
            parallelism: 1,
          },
          limits,
          'CUSTOM_OVER',
          'CUSTOM_UNDER'
        ),
      'CUSTOM_UNDER'
    );
  });
});
