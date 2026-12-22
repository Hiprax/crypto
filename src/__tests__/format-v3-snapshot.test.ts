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
import { afterAll, describe, it, expect, jest } from '@jest/globals';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

// An Argon2id key does not depend on the password here, so that the layout does not
// depend on Argon2id. PBKDF2 is the real one, at 1000 iterations. Argon2id keys that are really derived are in `fixtures/node-vectors-v3.json`.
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

  const PLAINTEXT = 'snapshot-fixed-plaintext';
  const PASSWORD = 'SnapshotTestP@ssw0rd123!';
  const TEST_DIR = mkdtempSync(path.join(tmpdir(), 'hpcr-v3-snapshot-'));
  afterAll(() => {
    rmSync(TEST_DIR, { recursive: true, force: true });
  });

  type Manager = InstanceType<typeof CryptoManager>;
  /** Runs a file method; resolves to the content of the file it wrote. */
  async function writtenBy(
    run: (input: string, output: string) => Promise<void> | void
  ): Promise<Buffer> {
    const input = path.join(TEST_DIR, 'plain');
    const output = path.join(TEST_DIR, 'sealed');
    writeFileSync(input, PLAINTEXT);
    await run(input, output);
    return readFileSync(output);
  }

  const ARGON2ID = {
    header: '48504352030000004000000000010001000000000000',
    commitment:
      '1863204182fdee77f2c6ce6edc354a8b26cf15c4bb85e70fd76bce0f926bb8cf',
    tag: '60221a4901dc10d578b1fd8fc3175ef5',
    ciphertext: '6e24adb255537aaa11be3f302cb62544d1e4f6712377fbee',
  };
  const PBKDF2 = {
    header: '485043520301000003e8000000000000000000000000',
    commitment:
      '81125c8a405138182f627d014fa46585dcb955bc9c29d7b8a645fd9351dc0d9c',
    tag: '7944bf9e9857d0be90417e8c849c0a06',
    ciphertext: '5660ec90d43cf438bf5d183d2f5c96c96783c2d1235b50fb',
  };

  it.each([
    {
      name: 'encryptTextSync: as in memory',
      fields: PBKDF2,
      tagLast: false,
      write: async (cm: Manager): Promise<Buffer> =>
        Buffer.from(cm.encryptTextSync(PLAINTEXT, PASSWORD), 'base64url'),
    },
    {
      name: 'encryptFile: header, salt, IV, commitment, ciphertext, tag',
      fields: ARGON2ID,
      tagLast: true,
      write: (cm: Manager): Promise<Buffer> =>
        writtenBy((input, output) => cm.encryptFile(input, output, PASSWORD)),
    },
    {
      name: 'encryptFileSync: header, salt, IV, commitment, ciphertext, tag',
      fields: PBKDF2,
      tagLast: true,
      write: (cm: Manager): Promise<Buffer> =>
        writtenBy((input, output) =>
          cm.encryptFileSync(input, output, PASSWORD)
        ),
    },
  ])('$name', async ({ fields, tagLast, write }) => {
    const cm = new CryptoManager({
      memoryCost: 2 ** 14,
      timeCost: 1,
      parallelism: 1,
      pbkdf2Iterations: 1000,
      keyCommitment: true,
    });
    const random = jest
      .spyOn(cm, 'generateSecureRandom')
      .mockImplementation(length =>
        Buffer.alloc(length, length === 32 ? 0xaa : 0xbb)
      );
    const bytes = (await write(cm)).toString('hex');
    expect(random.mock.calls).toEqual([[32], [12]]);

    const { header, commitment, tag, ciphertext } = fields;
    expect(bytes).toBe(
      [
        header,
        'aa'.repeat(32), // salt
        'bb'.repeat(12), // IV
        commitment,
        ...(tagLast ? [ciphertext, tag] : [tag, ciphertext]),
      ].join('')
    );
    expect(bytes).toMatchSnapshot();
  });
});
