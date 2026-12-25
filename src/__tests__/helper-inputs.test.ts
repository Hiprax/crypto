/**
 * What the small helpers do with inputs their authors did not think of first:
 *
 *   - `validatePath` compares a path with `allowedRoot` on Windows without
 *     taking one directory for another;
 *   - a path with `link/..` in it is safe only if the path that `realpath`
 *     returned is the one that is opened;
 *   - `bytesToHex`, `bytesToBase64url` and `concatBytes` refuse a value that is
 *     not a byte array, instead of returning the same result for all of them;
 *   - `createBackupPath` returns a name that fits into 255 bytes;
 *   - `formatFileSize` has a unit for sizes below one byte.
 *
 * The browser build runs the same codec; `browser/interop.browser.test.ts` checks
 * the refusals there.
 */
import { describe, it, expect, beforeAll, afterAll, jest } from '@jest/globals';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { realpath } from 'node:fs/promises';
import { webcrypto } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import fc from 'fast-check';
import { bytesToBase64url, bytesToHex, concatBytes } from '../codec';
import { CryptoError, CryptoErrorType } from '../types';
import {
  createBackupPath,
  formatFileSize,
  validateFile,
  validatePath,
} from '../utils';

const TEST_DIR = mkdtempSync(path.join(os.tmpdir(), 'hiprax-crypto-helpers-'));

/** Creating a symbolic link needs a privilege on Windows. */
const ON_POSIX = process.platform !== 'win32';

afterAll(() => {
  rmSync(TEST_DIR, { recursive: true, force: true });
});

// Copied before anything is replaced, so that the replacements below do not call
// themselves on Windows, where `path` and `path.win32` are the same object.
const PATH_RULES = {
  win32: { ...path.win32 },
  linux: { ...path.posix },
};

/**
 * Run `check` with the platform name and the `node:path` functions of
 * `validatePath` taken from `platform`, so that both sets of rules are tested on
 * every machine (the technique of `utils.test.ts`).
 */
function underPathRulesOf(
  platform: keyof typeof PATH_RULES,
  check: () => void
): void {
  const rules = PATH_RULES[platform];
  const realPlatform = Object.getOwnPropertyDescriptor(
    process,
    'platform'
  ) as PropertyDescriptor;
  const separator = jest.replaceProperty(path, 'sep', rules.sep);
  const normalize = jest
    .spyOn(path, 'normalize')
    .mockImplementation(rules.normalize);
  const resolve = jest.spyOn(path, 'resolve').mockImplementation(rules.resolve);
  Object.defineProperty(process, 'platform', {
    ...realPlatform,
    value: platform,
  });
  try {
    check();
  } finally {
    Object.defineProperty(process, 'platform', realPlatform);
    resolve.mockRestore();
    normalize.mockRestore();
    separator.restore();
  }
}

const INSIDE = { isValid: true };
const OUTSIDE = {
  isValid: false,
  error: 'Path is outside the allowed root',
};

describe('validatePath: containment on Windows', () => {
  it.each([
    ['KELVIN SIGN and k', 'bac\u212Aup', 'backup'],
    ['ANGSTROM SIGN and a with ring', '\u212Bngstrom', '\u00E5ngstrom'],
    ['OHM SIGN and omega', '\u2126', '\u03C9'],
    ['capital and small sharp s', 'stra\u1E9Ee', 'stra\u00DFe'],
    ['I with a dot, and i with a combining dot', '\u0130', 'i\u0307'],
  ])(
    'does not take a look-alike directory for the root: %s',
    (_, one, other) => {
      underPathRulesOf('win32', () => {
        for (const [root, name] of [
          [other, one],
          [one, other],
        ] as const) {
          const allowedRoot = `C:\\${root}`;
          expect(validatePath(`C:\\${name}`, { allowedRoot })).toEqual(OUTSIDE);
          expect(validatePath(`C:\\${name}\\x.txt`, { allowedRoot })).toEqual(
            OUTSIDE
          );
          // The same root still holds what is really in it.
          expect(validatePath(`C:\\${root}\\x.txt`, { allowedRoot })).toEqual(
            INSIDE
          );
        }
      });
    }
  );

  it('ignores the case of the letters A to Z, all of them', () => {
    const small = 'abcdefghijklmnopqrstuvwxyz';
    underPathRulesOf('win32', () => {
      for (const [candidate, allowedRoot] of [
        ['C:\\USERS\\x', 'c:\\users'],
        ['c:\\users\\x', 'C:\\USERS'],
        ['c:/Users/x', 'C:\\uSERS'],
        ['C:\\USERS', 'c:\\users'],
        [`C:\\${small.toUpperCase()}\\x`, `C:\\${small}`],
        [`C:\\${small}\\x`, `C:\\${small.toUpperCase()}`],
        // ASCII letters around one that is spelled the same in both.
        ['c:\\\u00C4RGER\\x', 'C:\\\u00C4rger'],
      ] as const) {
        expect(validatePath(candidate, { allowedRoot })).toEqual(INSIDE);
      }
    });
  });

  it('keeps apart the signs that stand 32 places from another, as capitals do', () => {
    underPathRulesOf('win32', () => {
      for (const [one, other] of [
        ['@', '`'],
        ['[', '{'],
        [']', '}'],
        ['^', '~'],
      ] as const) {
        expect(
          validatePath(`C:\\a${one}\\x`, { allowedRoot: `C:\\a${other}` })
        ).toEqual(OUTSIDE);
        expect(
          validatePath(`C:\\a${other}\\x`, { allowedRoot: `C:\\a${one}` })
        ).toEqual(OUTSIDE);
      }
    });
  });

  it('refuses a root that differs in the case of any other letter', () => {
    // Every character outside ASCII that another case exists for. Windows treats
    // some of these pairs as one name and some as two, and the list depends on the
    // file system, so none of them is accepted.
    const wronglyInside: string[] = [];
    let pairs = 0;
    underPathRulesOf('win32', () => {
      for (let code = 0x80; code <= 0x1ffff; code += 1) {
        if (code >= 0xd800 && code <= 0xdfff) continue;
        const char = String.fromCodePoint(code);
        for (const other of [char.toLowerCase(), char.toUpperCase()]) {
          if (other === char) continue;
          pairs += 1;
          const verdict = validatePath(`C:\\x${char}\\f`, {
            allowedRoot: `C:\\x${other}`,
          });
          if (verdict.isValid) wronglyInside.push(code.toString(16));
        }
      }
    });
    expect(pairs).toBeGreaterThan(2000);
    expect(wronglyInside).toEqual([]);
  });

  it('elsewhere, every letter counts as it is', () => {
    underPathRulesOf('linux', () => {
      const allowedRoot = '/srv/data';
      expect(validatePath('/srv/data/x', { allowedRoot })).toEqual(INSIDE);
      expect(validatePath('/srv/DATA/x', { allowedRoot })).toEqual(OUTSIDE);
    });
  });

  it('accepts network and device paths only without a root, as documented', () => {
    underPathRulesOf('win32', () => {
      for (const candidate of [
        '\\\\server\\share\\f.txt',
        '//server/share/f.txt',
        '\\\\.\\pipe\\x',
        '\\\\.\\PhysicalDrive0',
      ]) {
        expect(validatePath(candidate)).toEqual(INSIDE);
        expect(validatePath(candidate, { allowedRoot: 'C:\\data' })).toEqual(
          OUTSIDE
        );
      }
    });
  });

  it('accepts a name that starts with a hyphen, with a root as well, as documented', () => {
    expect(validatePath('-rf')).toEqual(INSIDE);
    expect(
      validatePath(path.join(TEST_DIR, '-rf'), { allowedRoot: TEST_DIR })
    ).toEqual(INSIDE);
  });
});

describe('a path that leads through a symbolic link', () => {
  // `root/link` leads to `outside/deep`, so for the operating system
  // `root/link/../f.txt` is `outside/f.txt`. Read as text it is `root/f.txt`.
  let root = '';
  const at = (...names: string[]): string => [root, ...names].join(path.sep);

  beforeAll(async () => {
    // With the same `realpath` as the recipe: the temp directory can itself be a
    // link (macOS), and on Windows it can have a short name (`RUNNER~1`), which
    // `realpathSync` would keep.
    const base = await realpath(TEST_DIR);
    root = path.join(base, 'root');
    mkdirSync(path.join(root, 'docs'), { recursive: true });
    mkdirSync(path.join(base, 'outside', 'deep'), { recursive: true });
    writeFileSync(path.join(root, 'f.txt'), 'inside');
    writeFileSync(path.join(base, 'outside', 'f.txt'), 'outside');
    writeFileSync(path.join(base, 'outside', 'deep', 'g.txt'), 'outside');
  });

  /** The recipe of README "Input Validation" for a file that is read. */
  async function sourceInside(name: string): Promise<string> {
    const inside = (file: string): string => {
      const check = validatePath(file, { allowedRoot: root });
      if (!check.isValid) throw new Error(check.error);
      return file;
    };
    return inside(await realpath(inside(path.resolve(root, name))));
  }

  it('the documented recipe returns a path that holds the checked file', async () => {
    for (const name of ['f.txt', 'docs/../f.txt']) {
      const source = await sourceInside(name);
      expect(source).toBe(at('f.txt'));
      expect(readFileSync(source, 'utf8')).toBe('inside');
    }
    await expect(sourceInside('../outside/f.txt')).rejects.toThrow(
      OUTSIDE.error
    );

    if (ON_POSIX) {
      symlinkSync(path.join(path.dirname(root), 'outside', 'deep'), at('link'));
      const raw = at('link', '..', 'f.txt');

      // Why the advice is needed: the text passes, and the file is another one.
      expect(validatePath(raw, { allowedRoot: root })).toEqual(INSIDE);
      expect(readFileSync(raw, 'utf8')).toBe('outside');

      // Resolved by the operating system, the path is outside and is refused.
      const resolved = await realpath(raw);
      expect(resolved).toBe(path.join(path.dirname(root), 'outside', 'f.txt'));
      expect(validatePath(resolved, { allowedRoot: root })).toEqual(OUTSIDE);

      // The variants of `realpath` do not agree about `link/..`. What each of them
      // returned is still the file that the check was about.
      for (const variant of [realpathSync, realpathSync.native]) {
        const returned = variant(raw);
        expect(validatePath(returned, { allowedRoot: root }).isValid).toBe(
          readFileSync(returned, 'utf8') === 'inside'
        );
      }

      // The recipe refuses the link, and never reads the file behind `link/..`.
      await expect(sourceInside('link/g.txt')).rejects.toThrow(OUTSIDE.error);
      const source = await sourceInside('link/../f.txt');
      expect(source).toBe(at('f.txt'));
      expect(readFileSync(source, 'utf8')).toBe('inside');
    }
  });

  it('createBackupPath names the directory of the file once its path is resolved as documented', async () => {
    // Without a link, `..` read as text already leads to the right directory.
    expect(path.dirname(createBackupPath(at('docs', '..', 'f.txt')))).toBe(
      root
    );

    if (ON_POSIX) {
      const outside = path.join(path.dirname(root), 'outside');
      symlinkSync(path.join(outside, 'deep'), at('backup-link'));
      const raw = at('backup-link', '..', 'f.txt');
      expect(readFileSync(raw, 'utf8')).toBe('outside');

      // Why the advice is needed: the backup would not be beside the file.
      expect(path.dirname(createBackupPath(raw))).toBe(root);

      for (const resolved of [await realpath(raw), realpathSync.native(raw)]) {
        expect(readFileSync(resolved, 'utf8')).toBe('outside');
        expect(path.dirname(createBackupPath(resolved))).toBe(outside);
      }
    }
  });

  it('validateFile accepts a directory, as documented', async () => {
    expect(await validateFile(root)).toEqual({ isValid: true });
    expect((await validateFile(at('missing'))).isValid).toBe(false);
  });
});

describe('codec helpers: what is not a byte array is refused', () => {
  const HELPERS: Array<[string, (value: unknown) => unknown]> = [
    ['bytesToHex', (value): string => bytesToHex(value as Uint8Array)],
    [
      'bytesToBase64url',
      (value): string => bytesToBase64url(value as Uint8Array),
    ],
    ['concatBytes', (value): Uint8Array => concatBytes(value as Uint8Array)],
  ];
  const memory = new Uint8Array([1, 2, 3]).buffer;
  const NOT_BYTES: Array<[string, unknown]> = [
    ['an ArrayBuffer', memory],
    ['an empty ArrayBuffer', new ArrayBuffer(0)],
    ['a SharedArrayBuffer', new SharedArrayBuffer(3)],
    ['a DataView', new DataView(memory)],
    ['null', null],
    ['undefined', undefined],
    ['a string', 'top-secret'],
    ['an empty string', ''],
    ['a number', 7],
    ['a function with two parameters', (a: number, b: number): number => a + b],
    ['an object', {}],
    ['a Set', new Set([1, 2])],
    ['a length of -1', { length: -1 }],
    ['a length of 1.5', { length: 1.5 }],
    ['a length of NaN', { length: Number.NaN }],
    ['a length that is a string', { length: '2', 0: 1, 1: 2 }],
    [
      // Without the check, `bytesToHex` runs until the process is out of memory.
      'a length of Infinity',
      {
        length: Number.POSITIVE_INFINITY,
        get 0(): number {
          throw new Error('an element was read');
        },
      },
    ],
  ];

  /** What `run` threw. */
  function thrownBy(run: () => unknown): unknown {
    try {
      run();
    } catch (error) {
      return error;
    }
    throw new Error('nothing was thrown');
  }

  function expectInvalidBytes(error: unknown): void {
    expect(error).toBeInstanceOf(CryptoError);
    expect(error).toMatchObject({
      type: CryptoErrorType.INVALID_INPUT,
      code: 'INVALID_BYTES',
    });
    // The value may be a secret, so the message must not repeat it.
    expect((error as CryptoError).message).not.toContain('top-secret');
  }

  describe.each(HELPERS)('%s', (_, helper) => {
    it.each(NOT_BYTES)('refuses %s', (__, value) => {
      expectInvalidBytes(thrownBy(() => helper(value)));
    });

    it('looks at the length a fixed number of times, however long the value is', () => {
      const readsFor = (size: number): number => {
        let reads = 0;
        helper({
          get length(): number {
            reads += 1;
            return size;
          },
        });
        return reads;
      };
      expect(readsFor(5000)).toBe(readsFor(2));
    });
  });

  it('refuses a digest that is still an ArrayBuffer, and encodes its bytes', async () => {
    // Without the refusal, any two digests give the same text and so look equal.
    const digest = await webcrypto.subtle.digest(
      'SHA-256',
      new Uint8Array([0x61, 0x62, 0x63])
    );
    for (const [, helper] of HELPERS) {
      expectInvalidBytes(thrownBy(() => helper(digest)));
    }
    expect(bytesToHex(new Uint8Array(digest))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );
  });

  it('concatBytes checks every part, not only the first', () => {
    const good = new Uint8Array([1, 2]);
    for (const parts of [
      [memory, good, good],
      [good, memory, good],
      [good, good, memory],
    ]) {
      expectInvalidBytes(
        thrownBy(() => concatBytes(...(parts as unknown as Uint8Array[])))
      );
    }
  });

  it.each([
    ['a Uint8Array', new Uint8Array([1, 2])],
    [
      'a view into a larger buffer',
      new Uint8Array([9, 1, 2, 9]).subarray(1, 3),
    ],
    ['a Buffer', Buffer.from([1, 2])],
    ['a Uint8ClampedArray', new Uint8ClampedArray([1, 2])],
    ['a plain array', [1, 2]],
    ['an array-like object', { length: 2, 0: 1, 1: 2 }],
  ])('still accepts %s', (_, value) => {
    const bytes = value as unknown as Uint8Array;
    expect(bytesToHex(bytes)).toBe('0102');
    expect(bytesToBase64url(bytes)).toBe('AQI');
    const joined = concatBytes(bytes, new Uint8Array([3]));
    expect(Object.prototype.toString.call(joined)).toBe('[object Uint8Array]');
    expect(Array.from(joined)).toEqual([1, 2, 3]);
  });

  it.each([
    ['a Uint8Array', new Uint8Array(0)],
    ['a Buffer', Buffer.alloc(0)],
    ['a plain array', []],
  ])('still accepts %s without elements', (_, value) => {
    const bytes = value as unknown as Uint8Array;
    expect(bytesToHex(bytes)).toBe('');
    expect(bytesToBase64url(bytes)).toBe('');
    expect(concatBytes(bytes)).toHaveLength(0);
    expect(concatBytes()).toHaveLength(0);
  });
});

describe('createBackupPath: the name fits into 255 bytes', () => {
  const STAMP = String.raw`_\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}_[0-9a-f]{6}`;
  /** Bytes of the timestamp and the random part. */
  const STAMP_BYTES = 27;
  const HAN = '\u6F22'; // three bytes, one UTF-16 unit
  const ASTRAL = '\u{1F4A5}'; // four bytes, two UTF-16 units
  const backupName = (original: string, suffix?: string): string =>
    path.basename(createBackupPath(path.join('dir', original), suffix));

  it('shortens a name of 80 Chinese characters, so that the file can be written', () => {
    const backup = createBackupPath(
      path.join(TEST_DIR, `${HAN.repeat(80)}.txt`)
    );
    const name = path.basename(backup);
    expect(name).toMatch(
      new RegExp(`^${HAN}{72}${STAMP}\\.backup\\.txt$`, 'u')
    );
    expect(Buffer.byteLength(name)).toBe(254);
    expect(path.dirname(backup)).toBe(TEST_DIR);

    writeFileSync(backup, 'copy', { flag: 'wx' });
    expect(readFileSync(backup, 'utf8')).toBe('copy');
  });

  it('keeps a name whose backup has 254 bytes, and cuts one of 255 or 256', () => {
    // One byte stays free for the `_` in front of a name like `CON.a`.
    const room = 254 - STAMP_BYTES - '.backup.txt'.length;
    for (const [bytes, kept] of [
      [254, room],
      [255, room],
      [256, room],
    ] as const) {
      const length = bytes - STAMP_BYTES - '.backup.txt'.length;
      const name = backupName(`${'a'.repeat(length)}.txt`);
      expect(name).toMatch(new RegExp(`^a{${kept}}${STAMP}\\.backup\\.txt$`));
      expect(Buffer.byteLength(name)).toBe(254);
    }
  });

  it.each([
    ['three', HAN, 3],
    ['four', ASTRAL, 4],
  ])(
    'cuts between characters of %s bytes, wherever the limit falls',
    (_, char, size) => {
      const room = 254 - STAMP_BYTES - '.backup.txt'.length;
      for (let shift = 0; shift < size; shift += 1) {
        const start = 'a'.repeat(shift);
        const count = Math.floor((room - shift) / size);
        expect(backupName(`${start}${char.repeat(100)}.txt`)).toMatch(
          new RegExp(`^${start}${char}{${count}}${STAMP}\\.backup\\.txt$`, 'u')
        );
      }
    }
  );

  it('has room for the prefix of a reserved name', () => {
    const ascii = backupName(`CON.${'a'.repeat(300)}.txt`);
    expect(ascii).toMatch(new RegExp(`^_CON\\.a{212}${STAMP}\\.backup\\.txt$`));
    expect(Buffer.byteLength(ascii)).toBe(255);

    const han = backupName(`CON.${HAN.repeat(100)}.txt`);
    expect(han).toMatch(
      new RegExp(`^_CON\\.${HAN}{70}${STAMP}\\.backup\\.txt$`, 'u')
    );
  });

  it('counts the bytes of a long extension and of a long suffix', () => {
    const longExtension = backupName(`report.${HAN.repeat(100)}`);
    expect(longExtension).toMatch(
      new RegExp(`^${STAMP}\\.backup\\.${HAN}{73}$`, 'u')
    );
    const longSuffix = backupName('report.txt', `.${HAN.repeat(100)}`);
    expect(longSuffix).toMatch(
      new RegExp(`^${STAMP}\\.${HAN}{74}\\.txt$`, 'u')
    );
    for (const name of [longExtension, longSuffix]) {
      expect(Buffer.byteLength(name)).toBe(254);
    }
  });

  it.each([
    // The suffix has more characters, the extension more bytes (151 to 181).
    ['.', 's', 150, HAN, 60, '', 150, 25],
    // The same, and here the suffix has to stay whole (181 to 184).
    ['.', 's', 180, HAN, 61, '', 180, 15],
    // The extension has more characters, the suffix more bytes (181 to 101). A
    // character of three bytes does not fit into the last two: the name gets them.
    ['.', HAN, 60, 'e', 100, 're', 41, 100],
    ['.backup', 's', 1, HAN, 100, 're', 1, 72],
  ])(
    'cuts the one that has more bytes when suffix and extension do not both fit: %s%s x %i and .%s x %i',
    (
      start,
      inSuffix,
      suffixCount,
      inExt,
      extCount,
      name,
      suffixLeft,
      extLeft
    ) => {
      expect(
        backupName(
          `report.${inExt.repeat(extCount)}`,
          `${start}${inSuffix.repeat(suffixCount)}`
        )
      ).toMatch(
        new RegExp(
          `^${name}${STAMP}\\${start}${inSuffix}{${suffixLeft}}\\.${inExt}{${extLeft}}$`,
          'u'
        )
      );
    }
  );

  it('keeps every promise for arbitrary names and suffixes', () => {
    const piece = fc.oneof(
      fc.constantFrom('.', '..', ' ', 'CON', 'nul', '\u0000', '\u200b'),
      fc
        .tuple(
          fc.constantFrom('a', '\u00E9', HAN, ASTRAL, '\u{E0041}'),
          fc.integer({ min: 0, max: 130 })
        )
        .map(([unit, count]) => unit.repeat(count))
    );
    const text = fc
      .array(piece, { minLength: 1, maxLength: 5 })
      .map(pieces => pieces.join(''));

    fc.assert(
      fc.property(text, text, (original, suffix) => {
        const name = backupName(`x${original}`, suffix);
        expect(Buffer.byteLength(name)).toBeLessThanOrEqual(255);
        expect(name).toMatch(new RegExp(STAMP));
        // No input holds half of a surrogate pair, so no result may.
        expect(name).not.toMatch(/\p{Cs}/u);
      }),
      { seed: 0x5f19, numRuns: 3000 }
    );
  });

  it('resolves `..` in the text of the directory, as documented', () => {
    const backup = createBackupPath(path.join('b', 'f.txt'));
    expect(path.dirname(backup)).toBe('b');
    expect(path.dirname(createBackupPath('a/../b/f.txt'))).toBe('b');
  });
});

describe('formatFileSize: sizes below one kilobyte', () => {
  it.each([
    [0, '0 Bytes'],
    [Number.MIN_VALUE, '0 Bytes'],
    [0.5, '0.5 Bytes'],
    [0.999, '1 Bytes'],
    [1, '1 Bytes'],
    [1023.5, '1023.5 Bytes'],
    [1024, '1 KB'],
  ])('formats %d as %j', (size, expected) => {
    expect(formatFileSize(size)).toBe(expected);
  });

  it('has a number and a unit for every power of two a number can hold', () => {
    const malformed: string[] = [];
    for (let exponent = -1074; exponent <= 52; exponent += 1) {
      const text = formatFileSize(2 ** exponent);
      const [amount, unit, ...rest] = text.split(' ');
      if (
        !(Number(amount) >= 0 && Number(amount) < 1024 * 1024) ||
        !['Bytes', 'KB', 'MB', 'GB', 'TB'].includes(unit ?? '') ||
        rest.length > 0
      ) {
        malformed.push(`2 ** ${exponent}: ${text}`);
      }
    }
    expect(malformed).toEqual([]);
  });
});
