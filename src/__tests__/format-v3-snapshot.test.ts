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
 * mistake into the specification. The commitment, tag and ciphertext were computed
 * from that description with Python (`hmac` and `cryptography`), 2026-12-22.
 */
import { describe, it, expect, jest } from '@jest/globals';

// The key does not depend on the password here, so that the layout does not depend
// on Argon2id. Keys that are really derived are in `fixtures/node-vectors-v3.json`.
jest.unstable_mockModule('argon2', () => ({
  argon2id: 2,
  hash: async (): Promise<Buffer> => Buffer.alloc(32, 0xcc),
}));

const { CryptoManager } = await import('../crypto-manager');
const { nodeEngine } = await import('../engine.node');
const {
  packHeader,
  parseHeader,
  HEADER_LENGTH,
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2_SHA256,
} = await import('../format');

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

describe('v3 ciphertext layout', () => {
  it('in memory: header, salt, IV, commitment, tag, ciphertext', async () => {
    const random = jest
      .spyOn(nodeEngine, 'randomBytes')
      .mockImplementation(length =>
        Buffer.alloc(length, length === 32 ? 0xaa : 0xbb)
      );
    const cm = new CryptoManager({
      memoryCost: 2 ** 14,
      timeCost: 1,
      parallelism: 1,
      keyCommitment: true,
    });
    const text = await cm.encryptText(
      'snapshot-fixed-plaintext',
      'SnapshotTestP@ssw0rd123!'
    );
    expect(random.mock.calls).toEqual([[32], [12]]);
    random.mockRestore();

    const bytes = Buffer.from(text, 'base64url').toString('hex');
    expect(bytes).toBe(
      [
        '48504352030000004000000000010001000000000000', // header, as above
        'aa'.repeat(32), // salt
        'bb'.repeat(12), // IV
        '1863204182fdee77f2c6ce6edc354a8b26cf15c4bb85e70fd76bce0f926bb8cf', // commitment
        '60221a4901dc10d578b1fd8fc3175ef5', // tag
        '6e24adb255537aaa11be3f302cb62544d1e4f6712377fbee', // ciphertext
      ].join('')
    );
    expect(bytes).toMatchSnapshot();
  });
});
