/**
 * Byte layout of the key-committing format, version 0x03.
 *
 * A round trip cannot notice a changed layout, because the code that writes and
 * the code that reads change together. So the bytes are pinned here, in a file of
 * their own: the snapshots of the v1 ciphertext and the v2 container are frozen and
 * stay as they are.
 *
 * Every layout is pinned twice. The literal in the test was written by hand from the
 * format's description, not copied from the output, so the snapshot cannot turn a
 * mistake into the specification.
 */
import { describe, it, expect } from '@jest/globals';
import {
  packHeader,
  parseHeader,
  HEADER_LENGTH,
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2_SHA256,
} from '../format';

// `packHeader` with its third argument, so that this suite compiles, and fails for
// the right reason, against a version of it that takes two.
const pack = packHeader as unknown as (
  kdfId: number,
  params: object,
  version: number
) => Buffer;

describe('v3 header layout', () => {
  it.each([
    [
      'Argon2id',
      KDF_ID_ARGON2ID,
      {
        kind: 'argon2id',
        memoryCost: 0x00020304,
        timeCost: 5,
        parallelism: 6,
      },
      [
        '48504352', // "HPCR"
        '03', // version
        '00', // Argon2id
        '00020304', // memoryCost, u32 big-endian
        '00000005', // timeCost, u32
        '0006', // parallelism, u16
        '000000000000', // reserved
      ],
    ],
    [
      'PBKDF2-SHA256',
      KDF_ID_PBKDF2_SHA256,
      { kind: 'pbkdf2-sha256', iterations: 0x000927c0 },
      [
        '48504352', // "HPCR"
        '03', // version
        '01', // PBKDF2-SHA256
        '000927c0', // iterations (600 000), u32 big-endian
        '000000000000000000000000', // reserved
      ],
    ],
  ] as const)('%s', (_name, kdfId, params, fields) => {
    const header = pack(kdfId, params, 0x03);
    expect(header.toString('hex')).toBe(fields.join(''));
    expect(header).toHaveLength(HEADER_LENGTH);
    expect(header.toString('hex')).toMatchSnapshot();
    expect(parseHeader(header)).toEqual({
      version: 3,
      kdfId,
      params,
      headerLen: HEADER_LENGTH,
    });
  });
});
