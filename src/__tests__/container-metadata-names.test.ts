/**
 * The file name and the MIME type inside a v2 container are chosen by whoever
 * sealed it. "Authenticated" means that nobody changed them on the way, not that
 * they are safe to use. This suite pins both halves of the contract:
 *
 *  - `decryptContainer` returns them exactly as sealed. It must not rewrite
 *    authenticated data, or a caller could not tell what the sender wrote.
 *  - `sanitizeFilename(meta.filename)` is a name that stays in the directory it
 *    is joined to, on every platform.
 *
 * Both runtimes run here: the container code is shared, and the browser manager
 * works under Node.
 */
import { describe, it, expect, afterAll } from '@jest/globals';
import {
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { CryptoManager as NodeCryptoManager } from '../crypto-manager';
import { CryptoManager as BrowserCryptoManager } from '../crypto-manager.browser';
import { sanitizeFilename } from '../utils';

const PASSWORD = 'correct horse battery staple';
const CHEAP = { memoryCost: 64, timeCost: 1, parallelism: 1 } as const;
const DATA = new TextEncoder().encode('payload');

/** What the sender wrote, and the name it may become. */
const NAMES: ReadonlyArray<readonly [sealed: string, safe: string]> = [
  ['../../.ssh/authorized_keys', '______.ssh_authorized_keys'],
  ['/etc/cron.d/job', '_etc_cron.d_job'],
  ['a\u0000b.txt', 'a_b.txt'],
  ['report\u202Etxt.exe', 'report_txt.exe'],
  ['CON', '_CON'],
  ['NUL.txt', '_NUL.txt'],
  ['trailing.', 'trailing'],
  ['.', 'file'],
  ['x\u001b[2Jy', 'x_[2Jy'],
];

const TEST_DIR = mkdtempSync(path.join(tmpdir(), 'container-names-'));
afterAll(() => {
  rmSync(TEST_DIR, { recursive: true, force: true });
});

describe.each([
  ['Node', NodeCryptoManager],
  ['browser', BrowserCryptoManager],
] as const)('container metadata names (%s manager)', (_runtime, Manager) => {
  const manager = new Manager(CHEAP);

  it.each(NAMES)(
    'returns the sealed name %j unchanged, and it sanitizes to %j',
    async (sealed, safe) => {
      const container = await manager.encryptContainer(DATA, PASSWORD, {
        filename: sealed,
        mime: sealed,
      });
      const { data, meta } = await manager.decryptContainer(
        container,
        PASSWORD
      );

      expect(meta).toEqual({
        filename: sealed,
        mime: sealed,
        size: DATA.length,
      });
      expect(data).toEqual(DATA);
      expect(sanitizeFilename(meta.filename ?? '')).toBe(safe);
      expect(sanitizeFilename(meta.mime ?? '')).toBe(safe);
    }
  );

  it('gives a name to a container that was sealed without one', async () => {
    const container = await manager.encryptContainer(DATA, PASSWORD);
    const { meta } = await manager.decryptContainer(container, PASSWORD);

    expect(meta).toEqual({ size: DATA.length });
    expect(sanitizeFilename(meta.filename ?? '')).toBe('file');
  });
});

describe('writing under a sanitized container name', () => {
  it('puts every file in the chosen directory and nowhere else', async () => {
    const manager = new NodeCryptoManager(CHEAP);
    const outer = mkdtempSync(path.join(TEST_DIR, 'outer-'));
    const inbox = mkdtempSync(path.join(outer, 'inbox-'));

    for (const [sealed] of NAMES) {
      const { data, meta } = await manager.decryptContainer(
        await manager.encryptContainer(DATA, PASSWORD, { filename: sealed }),
        PASSWORD
      );
      const target = path.join(inbox, sanitizeFilename(meta.filename ?? ''));
      // `wx`: a name the sender picked must not replace an existing file.
      writeFileSync(target, data, { flag: 'wx' });
      expect(new Uint8Array(readFileSync(target))).toEqual(DATA);
    }

    expect(readdirSync(inbox).sort()).toEqual(
      NAMES.map(([, safe]) => safe).sort()
    );
    expect(readdirSync(outer)).toEqual([path.basename(inbox)]);
  });
});
