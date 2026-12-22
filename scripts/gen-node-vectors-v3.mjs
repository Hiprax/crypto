#!/usr/bin/env node
/**
 * Generator of the golden vectors of format v3, the key-committing one.
 *
 *   npm run build && node scripts/gen-node-vectors-v3.mjs
 *
 * Writes `src/__tests__/fixtures/node-vectors-v3.json`: ciphertexts of
 * `encryptText()` of the Node build with `keyCommitment: true`. The browser build
 * has to open each of them (`src/__tests__/browser/interop.browser.test.ts` in
 * Chromium, `src/__tests__/interop.test.ts` in Node).
 *
 * The file is a promise to everyone who stores such ciphertexts. Do not run this
 * again to make a failing test pass: a vector that no longer opens means that the
 * format changed. Salt and IV are random, so a new run changes every ciphertext.
 * The vectors of v1 and v2 have their own file and their own generator, which this
 * one does not touch.
 *
 * That the library can read what it wrote would prove little. So each ciphertext
 * is also put together a second time, from the description of the format, with
 * `node:crypto` and the labels written out below, and has to come out the same.
 * Only the key derivation is taken from the library (`deriveKey`).
 *
 * All vectors use Argon2id, because the browser build has no PBKDF2. The costs are
 * for tests only; never use costs this low for data that matters.
 */
import { createCipheriv, createHmac } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repoRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..'
);
const distEntry = path.join(repoRoot, 'dist', 'index.js');
const fixturePath = path.join(
  repoRoot,
  'src',
  '__tests__',
  'fixtures',
  'node-vectors-v3.json'
);

if (!existsSync(distEntry)) {
  console.error(
    `[gen-node-vectors-v3] ${distEntry} not found. Run \`npm run build\` first.`
  );
  process.exit(1);
}
const { CryptoManager } = await import(pathToFileURL(distEntry).href);

const LOW_COST = { memoryCost: 2 ** 14, timeCost: 1, parallelism: 1 };
const DEFAULT_AAD = 'secure-crypto-tool-v2';

const INPUTS = [
  {
    description: 'empty string (the shortest v3 ciphertext, 114 bytes)',
    password: 'correct horse battery staple',
    plaintext: '',
  },
  {
    description: 'exactly 16 bytes (AES block boundary)',
    password: 'Tr0ub4dour&3xample!',
    plaintext: 'exactly-sixteen!',
  },
  {
    description: 'multi-byte unicode in the plaintext and the password',
    password: 'pässwörd — 世界 — long enough',
    plaintext: 'café — 世界 — 🔐 — Ω≈ç√∫ — Здравствуй',
  },
  {
    description: 'long ascii (multi-block)',
    password: 'correct horse battery staple',
    plaintext: 'The quick brown fox jumps over the lazy dog. '.repeat(40),
  },
  {
    description: 'a context string (aad) of its own',
    password: 'S3cure-Passphrase#2026',
    plaintext: 'bound to another context',
    aad: 'tenant-42 — ünïcode',
  },
  {
    description: 'costs that differ in all three parameters',
    password: 'correct horse battery staple',
    plaintext: 'the header says how the key was derived',
    costs: { memoryCost: 1024, timeCost: 2, parallelism: 4 },
  },
];

/** `[header 22][salt 32][iv 12][commitment 32][tag 16][ciphertext]` */
function assemble({ key, salt, iv, plaintext, aad, costs }) {
  const header = Buffer.alloc(22);
  header.write('HPCR', 0, 'latin1');
  header.writeUInt8(0x03, 4);
  header.writeUInt8(0x00, 5); // Argon2id
  header.writeUInt32BE(costs.memoryCost, 6);
  header.writeUInt32BE(costs.timeCost, 10);
  header.writeUInt16BE(costs.parallelism, 14);
  const hmac = (...parts) =>
    createHmac('sha256', key).update(Buffer.concat(parts)).digest();
  const context = Buffer.from(aad, 'utf8');

  const encryptionKey = hmac(Buffer.from('@hiprax/crypto v3 enc\x01'));
  const commitment = hmac(
    Buffer.from('@hiprax/crypto v3 commit\x00'),
    header,
    salt,
    iv,
    context
  );
  const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv);
  cipher.setAAD(Buffer.concat([context, header]));
  const ciphertext = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ]);
  return Buffer.concat([
    header,
    salt,
    iv,
    commitment,
    cipher.getAuthTag(),
    ciphertext,
  ]);
}

const vectors = [];
for (const input of INPUTS) {
  const aad = input.aad ?? DEFAULT_AAD;
  const costs = input.costs ?? LOW_COST;
  const cm = new CryptoManager({ ...costs, aad, keyCommitment: true });
  const ciphertext = await cm.encryptText(input.plaintext, input.password);

  const blob = Buffer.from(ciphertext, 'base64url');
  const salt = blob.subarray(22, 54);
  const expected = assemble({
    key: await cm.deriveKey(input.password, salt),
    salt,
    iv: blob.subarray(54, 66),
    plaintext: input.plaintext,
    aad,
    costs,
  });
  if (!expected.equals(blob)) {
    console.error(
      `[gen-node-vectors-v3] "${input.description}" does not match the format.`
    );
    process.exit(1);
  }
  if ((await cm.decryptText(ciphertext, input.password)) !== input.plaintext) {
    console.error(
      `[gen-node-vectors-v3] "${input.description}" does not open again.`
    );
    process.exit(1);
  }

  vectors.push({
    description: input.description,
    password: input.password,
    plaintext: input.plaintext,
    ...(input.aad === undefined ? {} : { aad }),
    ...costs,
    ciphertext,
  });
}

const { name, version } = JSON.parse(
  readFileSync(path.join(repoRoot, 'package.json'), 'utf8')
);
const fixture = {
  _comment:
    'Golden vectors of format v3 (key-committing), produced by encryptText() of ' +
    'the Node build with keyCommitment: true. Both builds must open every one. ' +
    'Do not regenerate this file to make a test pass: a vector that no longer ' +
    'opens means that the format changed. `aad` is given where it is not the ' +
    'default. The costs are for tests only.',
  _generator: 'scripts/gen-node-vectors-v3.mjs',
  _checked:
    'The generator assembled each ciphertext a second time from the description ' +
    'of the format with node:crypto, and the two were identical.',
  _version:
    'The version is what package.json said at the time. The format came after the published 1.9.1, which cannot read it.',
  generatedWith: { package: name, version, kdf: 'argon2id' },
  vectors,
};
writeFileSync(fixturePath, `${JSON.stringify(fixture, null, 2)}\n`, 'utf8');
console.log(
  `[gen-node-vectors-v3] Wrote ${vectors.length} vectors to ` +
    `${path.relative(repoRoot, fixturePath)}.`
);
