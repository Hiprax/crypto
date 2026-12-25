/**
 * Examples of README.md that people copy.
 *
 * Two that go into a service facing untrusted input, run as they are printed there:
 *
 *   - the manager of "Deployment rule: a held passphrase facing untrusted input"
 *     refuses a header that asks for more than the manager's own cost, on every
 *     axis, before it derives a key, and opens nothing but v3 under its own `aad`;
 *   - `boundedDecrypt` of "What this does not buy you" never runs more decrypts at
 *     once than its limit, and does not let its queue grow without end.
 *
 * The code is taken from README.md, never from a copy: it is found by the heading
 * above it, checked and compiled by the installed TypeScript, and run in a Node
 * process of its own, in the folder of an application that has the built package
 * installed.
 *
 * Replaced: the `argon2` package, by a stand-in that records what it is asked to
 * do. The costs in question are up to 512 MiB and eight passes, and what counts is
 * whether a derivation starts. For `boundedDecrypt` also the manager, because the
 * subject is the code around it.
 *
 * And the two that build a `Blob`, compiled as a browser application compiles them.
 */
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import {
  cpSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';

const REPO_ROOT = process.cwd();
const APP = mkdtempSync(path.join(tmpdir(), 'hiprax-crypto-readme-'));

/** Starting a process on a busy machine takes a while. A hang guard, no more. */
const CHILD_TIMEOUT_MS = 240_000;
const HOOK_TIMEOUT_MS = 300_000;

/** The passphrase the service of the example holds. */
const HELD = 'correct horse battery staple';

const DEPLOYMENT_RULE =
  '#### Deployment rule: a held passphrase facing untrusted input';
const LIMITS_OF_THE_BUDGET = '#### What this does not buy you';
const BROWSER_USAGE = '### Browser usage (and `Blob` output)';
const CONTAINER_USAGE = '### Usage';

/** The TypeScript blocks of the README section with this heading. */
function readmeExamples(heading: string): string[] {
  const readme = readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
  const [, section, ...more] = readme.split(`\n${heading}\n`);
  if (section === undefined || more.length > 0) {
    throw new Error(`README.md must have the heading ${heading} exactly once`);
  }
  const [text] = section.split(/\n#{1,6} /) as [string];
  // A block inside a list item is indented as far as its fence.
  return [
    ...text.matchAll(/\n( *)```(?:typescript|ts)\n([\s\S]*?)\n\1```(?=\n|$)/g),
  ].map(([, indent, code]) =>
    (code as string)
      .split('\n')
      .map(line => line.replace(new RegExp(`^ {0,${indent?.length ?? 0}}`), ''))
      .join('\n')
  );
}

/** The one block of a section that contains `part`. */
function readmeExample(heading: string, part: string): string {
  const found = readmeExamples(heading).filter(code => code.includes(part));
  expect(found).toHaveLength(1);
  return found[0] as string;
}

/** Type-check `source` as a module of the application, and write its JavaScript. */
function compile(name: string, source: string): void {
  const file = path.join(APP, `${name}.ts`);
  writeFileSync(file, source);
  const program = ts.createProgram([file], {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    strict: true,
    skipLibCheck: true,
    types: ['node'],
    typeRoots: [path.join(REPO_ROOT, 'node_modules', '@types')],
    rootDir: APP,
    outDir: APP,
  });
  expect(problemsOf(program)).toEqual([]);
  program.emit();
}

/** What TypeScript has to say about a program. */
function problemsOf(program: ts.Program): string[] {
  return ts
    .getPreEmitDiagnostics(program)
    .map(({ messageText }) =>
      ts.flattenDiagnosticMessageText(messageText, ' ')
    );
}

/**
 * What TypeScript finds in `source` in an application for browsers: the types of
 * the DOM, the browser build of the package, and no Node types.
 */
function problemsInBrowser(name: string, source: string): string[] {
  const file = path.join(APP, `${name}.ts`);
  writeFileSync(file, source);
  return problemsOf(
    ts.createProgram([file], {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ESNext,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      customConditions: ['browser'],
      lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
      strict: true,
      noEmit: true,
      types: [],
    })
  );
}

/** Run a program in the application; what it prints is JSON. */
function run<T>(program: string): T {
  const file = path.join(APP, 'main.mjs');
  writeFileSync(file, program);
  const { status, stdout, stderr } = spawnSync(
    process.execPath,
    ['--import', pathToFileURL(path.join(APP, 'recorder.mjs')).href, file],
    {
      cwd: APP,
      encoding: 'utf8',
      env: { ...process.env, NODE_OPTIONS: '', TOKEN_PASSPHRASE: HELD },
      timeout: CHILD_TIMEOUT_MS,
    }
  );
  expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
  return JSON.parse(stdout) as T;
}

beforeAll(() => {
  const installed = path.join(APP, 'node_modules', '@hiprax', 'crypto');
  mkdirSync(installed, { recursive: true });
  cpSync(path.join(REPO_ROOT, 'dist'), path.join(installed, 'dist'), {
    recursive: true,
  });
  copyFileSync(
    path.join(REPO_ROOT, 'package.json'),
    path.join(installed, 'package.json')
  );
  writeFileSync(
    path.join(APP, 'package.json'),
    '{"private":true,"type":"module"}'
  );

  // Every derivation of the process goes into `globalThis.derivations`.
  writeFileSync(
    path.join(APP, 'recorder.mjs'),
    `import crypto from 'node:crypto';
     import { syncBuiltinESMExports } from 'node:module';
     globalThis.derivations = [];
     const real = crypto.pbkdf2Sync;
     crypto.pbkdf2Sync = (...args) => {
       derivations.push({ iterations: args[2] });
       return real(...args);
     };
     syncBuiltinESMExports();`
  );
  const argon2 = path.join(APP, 'node_modules', 'argon2');
  mkdirSync(argon2);
  writeFileSync(
    path.join(argon2, 'package.json'),
    '{"name":"argon2","version":"0.0.0","main":"index.cjs"}'
  );
  // Another password, salt or cost gives another key, as with the real one.
  writeFileSync(
    path.join(argon2, 'index.cjs'),
    `const { createHash } = require('node:crypto');
     exports.argon2id = 2;
     exports.hash = async (password, { memoryCost, timeCost, parallelism, salt }) => {
       const cost = { memoryCost, timeCost, parallelism };
       derivations.push(cost);
       return createHash('sha256').update(JSON.stringify(cost)).update(salt).update(password).digest();
     };`
  );
}, HOOK_TIMEOUT_MS);

afterAll(() => {
  rmSync(APP, { recursive: true, force: true });
});

describe('README: the manager of the deployment rule', () => {
  /** The cost the example spells out: the defaults of the Node build. */
  const OWN = { memoryCost: 2 ** 17, timeCost: 3, parallelism: 1 };
  const OWN_WORK = OWN.memoryCost * OWN.timeCost;
  const OWN_ITERATIONS = 600_000;

  interface Case {
    name: string;
    /** What the header of the message asks for. */
    asks: Partial<typeof OWN> & { pbkdf2Iterations?: number };
    code: string;
    /** The limit that the message names. */
    limit: string;
  }

  const EXCEEDS = 'KDF_COST_EXCEEDS_DECRYPT_LIMITS';
  const BELOW = 'KDF_COST_BELOW_DECRYPT_MINIMUM';

  /**
   * Every ceiling has a header here that only this ceiling can refuse: it asks for
   * no more than the manager's own cost on each other axis. The exception is
   * `maxWork`, which the memory and the time ceiling imply; the test of the whole
   * budget below covers it.
   */
  const CASES: Case[] = [
    {
      name: '512 MiB, 8 passes and 16 threads, all within the default budget',
      asks: { memoryCost: 2 ** 19, timeCost: 8, parallelism: 16 },
      code: EXCEEDS,
      limit: 'maxMemoryCost',
    },
    {
      name: 'more memory, for the same work',
      asks: { memoryCost: (OWN.memoryCost * 3) / 2, timeCost: 2 },
      code: EXCEEDS,
      limit: 'maxMemoryCost',
    },
    {
      name: 'more passes, for the same work',
      asks: { memoryCost: (OWN.memoryCost * 3) / 4, timeCost: 4 },
      code: EXCEEDS,
      limit: 'maxTimeCost',
    },
    {
      name: 'one more thread',
      asks: { ...OWN, parallelism: 2 },
      code: EXCEEDS,
      limit: 'maxParallelism',
    },
    {
      name: 'one more PBKDF2 iteration, on the synchronous path',
      asks: { pbkdf2Iterations: OWN_ITERATIONS + 1 },
      code: EXCEEDS,
      limit: 'maxPbkdf2Iterations',
    },
    {
      name: 'one pass less',
      asks: { ...OWN, timeCost: 2 },
      code: BELOW,
      limit: 'minWork',
    },
    {
      name: 'one PBKDF2 iteration less, on the synchronous path',
      asks: { pbkdf2Iterations: OWN_ITERATIONS - 1 },
      code: BELOW,
      limit: 'minPbkdf2Iterations',
    },
  ];

  interface Report {
    withoutPassphrase: string;
    budget: Record<string, number>;
    refusals: unknown[];
    otherwise: Record<string, unknown>;
    own: Record<string, { derivations: unknown[]; opened: string }>;
  }

  let report: Report;

  beforeAll(() => {
    const example = readmeExample(DEPLOYMENT_RULE, 'new CryptoManager(');
    const aad = /\baad: '([^']+)'/.exec(example)?.[1];
    expect(aad).toBeDefined();
    compile('deployment', `${example}\nexport { tokens };\n`);
    report = run<Report>(`
      import { CryptoError, CryptoManager } from '@hiprax/crypto';

      const held = process.env.TOKEN_PASSPHRASE;
      delete process.env.TOKEN_PASSPHRASE;
      const withoutPassphrase = await import('./deployment.js?without').then(
        () => 'started', error => error.message);
      process.env.TOKEN_PASSPHRASE = held;
      const { tokens } = await import('./deployment.js');

      /** What the derivations since the last call were. */
      const taken = () => derivations.splice(0);

      /** What became of a message, and what it cost. */
      const attempt = async open => {
        taken();
        let outcome;
        try {
          outcome = { opened: await open() };
        } catch (error) {
          outcome = {
            isCryptoError: error instanceof CryptoError,
            type: error.type,
            code: error.code,
            limit: /(?:exceeds|below) (m(?:ax|in)\\w+)/.exec(error.message)?.[1],
          };
        }
        return { outcome, derivations: taken() };
      };

      // A stranger seals a v3 message at a cost and with a password of their own.
      const refusals = [];
      for (const asks of ${JSON.stringify(CASES.map(({ asks }) => asks))}) {
        const stranger = new CryptoManager({ ...asks, keyCommitment: true });
        const sync = 'pbkdf2Iterations' in asks;
        const message = sync
          ? stranger.encryptTextSync('text', 'the passphrase of a stranger')
          : await stranger.encryptText('text', 'the passphrase of a stranger');
        refusals.push(await attempt(() =>
          sync ? tokens.decryptTextSync(message) : tokens.decryptText(message)));
      }

      // At the right cost and under the right passphrase, but not as this service seals.
      const v1 = await new CryptoManager(${JSON.stringify({ aad })}).encryptText('text', held);
      const foreign = await new CryptoManager({ keyCommitment: true }).encryptText('text', held);
      const otherwise = {
        v1: await attempt(() => tokens.decryptText(v1)),
        headerless: await attempt(() => tokens.decryptText('A'.repeat(200))),
        foreign: await attempt(() => tokens.decryptText(foreign)),
      };

      const own = {};
      taken();
      const sealed = await tokens.encryptText('own data');
      own.async = { opened: await tokens.decryptText(sealed), derivations: taken() };
      const sealedSync = tokens.encryptTextSync('own data');
      own.sync = { opened: tokens.decryptTextSync(sealedSync), derivations: taken() };

      console.log(JSON.stringify({
        withoutPassphrase, budget: tokens.getDecryptKdfLimits(), refusals, otherwise, own }));`);
  }, HOOK_TIMEOUT_MS);

  it.each(CASES.map(({ name, ...rest }, index) => ({ name, index, ...rest })))(
    'refuses a header that asks for $name, and derives no key',
    ({ index, code, limit }) => {
      expect(report.refusals[index]).toEqual({
        outcome: { isCryptoError: true, type: 'INVALID_INPUT', code, limit },
        derivations: [],
      });
    }
  );

  it('sets every limit to its own cost, and none beyond it', () => {
    expect(report.budget).toEqual({
      maxMemoryCost: OWN.memoryCost,
      maxTimeCost: OWN.timeCost,
      maxParallelism: OWN.parallelism,
      maxWork: OWN_WORK,
      maxPbkdf2Iterations: OWN_ITERATIONS,
      minWork: OWN_WORK,
      minPbkdf2Iterations: OWN_ITERATIONS,
    });
  });

  it('opens nothing without a commitment, and derives no key for it', () => {
    const refusal = { isCryptoError: true };
    expect(report.otherwise['v1']).toEqual({
      outcome: {
        ...refusal,
        type: 'INVALID_INPUT',
        code: 'KEY_COMMITMENT_REQUIRED',
      },
      derivations: [],
    });
    expect(report.otherwise['headerless']).toEqual({
      outcome: {
        ...refusal,
        type: 'DECRYPTION_FAILED',
        code: 'LEGACY_FORMAT_REJECTED',
      },
      derivations: [],
    });
  });

  it('does not open what another application sealed under the same passphrase', () => {
    expect(report.otherwise['foreign']).toEqual({
      outcome: {
        isCryptoError: true,
        type: 'DECRYPTION_FAILED',
        code: 'DECRYPTION_FAILED',
      },
      derivations: [OWN],
    });
  });

  it('opens what it has sealed, at exactly that cost', () => {
    const iterations = { iterations: OWN_ITERATIONS };
    expect(report.own).toEqual({
      async: { opened: 'own data', derivations: [OWN, OWN] },
      sync: { opened: 'own data', derivations: [iterations, iterations] },
    });
  });

  it('does not start without its passphrase', () => {
    expect(report.withoutPassphrase).toBe('TOKEN_PASSPHRASE is not set');
  });
});

describe('README: boundedDecrypt', () => {
  /** What the README promises: so many run, so many wait, the next is refused. */
  const RUNNING = 2;
  const WAITING = 100;

  beforeAll(() => {
    const example = readmeExample(LIMITS_OF_THE_BUDGET, 'boundedDecrypt(');
    // The sketch uses the manager `cm` of the text around it.
    compile(
      'bounded-decrypt',
      `import type { CryptoManager } from '@hiprax/crypto';
       declare const cm: CryptoManager;
       ${example}
       export { boundedDecrypt };`
    );
  }, HOOK_TIMEOUT_MS);

  const COMMON = `
    const { boundedDecrypt } = await import('./bounded-decrypt.js');
    const turn = () => new Promise(resolve => setImmediate(resolve));
    /** Give the calls turns until \`done\`; a call that hangs is an error. */
    const until = async (done, before = () => {}) => {
      for (let turns = 0; !done(); turns += 1) {
        if (turns === 10_000) throw new Error('a call never ended');
        before();
        await turn();
      }
    };
    const text = blob => 'opened ' + blob[0];

    /** Calls of the stand-in that have begun, and how to end those still open. */
    const begun = [];
    const held = [];
    const holding = async blob => {
      begun.push(blob[0]);
      await new Promise(resolve => held.push(resolve));
      return blob;
    };`;

  it('never runs more than two at once, whenever a call arrives, and a failed one gives its slot back', () => {
    const CALLS = 60;
    const report = run<{
      most: number;
      outcomes: string[];
      openAfterwards: number;
    }>(`${COMMON}
      let open = 0;
      let most = 0;
      const outcomes = [];
      const start = id => {
        outcomes[id] = boundedDecrypt(Uint8Array.of(id)).then(text, error => error.message);
      };

      // Half of the calls come later, each some microtasks after another call has
      // ended: before, while and after its slot goes to someone who waits.
      const late = Array.from({ length: ${CALLS / 2} }, (_, i) => ${CALLS / 2} + i);
      const startLate = id => {
        let step = Promise.resolve();
        for (let i = 0; i < id % 6; i += 1) step = step.then(() => {});
        step.then(() => start(id));
      };
      globalThis.cm = {
        async decryptBytes(blob) {
          open += 1;
          most = Math.max(most, open);
          await turn();
          open -= 1;
          if (late.length > 0) startLate(late.shift());
          if (blob[0] % 5 === 4) throw new Error('failed ' + blob[0]);
          return blob;
        },
      };
      for (let id = 0; id < ${CALLS / 2}; id += 1) start(id);
      let ended = 0;
      const count = () => (ended += 1);
      await until(() => Object.keys(outcomes).length === ${CALLS});
      for (const call of outcomes) void call.then(count);
      await until(() => ended === ${CALLS});
      const settled = await Promise.all(outcomes);

      // Both slots are free again, and there are still no more than these two.
      globalThis.cm = { decryptBytes: holding };
      for (let id = 0; id < 5; id += 1) void boundedDecrypt(Uint8Array.of(id));
      await turn();
      console.log(JSON.stringify({ most, outcomes: settled, openAfterwards: begun.length }));`);

    expect(report).toEqual({
      most: RUNNING,
      outcomes: Array.from({ length: CALLS }, (_, id) =>
        id % 5 === 4 ? `failed ${id}` : `opened ${id}`
      ),
      openAfterwards: RUNNING,
    });
  });

  it('refuses a call at once when a hundred are waiting, and serves those in order', () => {
    const ACCEPTED = RUNNING + WAITING;
    const report = run<{
      surplus: string[];
      begunWhileFull: number;
      outcomes: string[];
      order: number[];
      later: string;
    }>(`${COMMON}
      globalThis.cm = { decryptBytes: holding };
      const state = call => Promise.race([
        call.then(text, error => error.message),
        turn().then(() => 'accepted'),
      ]);
      const accepted = Array.from({ length: ${ACCEPTED} }, (_, id) =>
        boundedDecrypt(Uint8Array.of(id)).then(text, error => error.message));

      // Nothing has ended yet, so an answer now is the refusal.
      const surplus = await Promise.all(
        [200, 201, 202].map(id => state(boundedDecrypt(Uint8Array.of(id)))));
      const begunWhileFull = begun.length;

      let done = 0;
      for (const call of accepted) void call.then(() => (done += 1));
      await until(() => done === ${ACCEPTED}, () => held.shift()?.());
      const outcomes = await Promise.all(accepted);
      const order = begun.slice(0, ${ACCEPTED});

      // The queue is empty again, so the next caller is served.
      const next = boundedDecrypt(Uint8Array.of(203)).then(text);
      await until(() => held.length === 0, () => held.shift()());
      console.log(JSON.stringify({
        surplus, begunWhileFull, outcomes, order, later: await next }));`);

    const ids = Array.from({ length: ACCEPTED }, (_, id) => id);
    expect(report).toEqual({
      surplus: Array.from({ length: 3 }, () => 'Too many decrypts are waiting'),
      begunWhileFull: RUNNING,
      outcomes: ids.map(id => `opened ${id}`),
      order: ids,
      later: 'opened 203',
    });
  });
});

describe('README: the examples that build a Blob', () => {
  it('compile in a browser application: encryptBytes and decryptBytes', () => {
    const example = readmeExample(BROWSER_USAGE, 'new Blob(');

    expect(problemsInBrowser('blob-bytes', `${example}\nexport {};\n`)).toEqual(
      []
    );
  });

  it('compile in a browser application: encryptContainer', () => {
    const example = readmeExample(CONTAINER_USAGE, 'new Blob(');
    // The first half of the block is for Node and has its own imports.
    const [, forBrowsers, ...more] = example.split('// Browser');
    expect(more).toEqual([]);

    // What the text of the section supplies: a manager, a payload, its name.
    expect(
      problemsInBrowser(
        'blob-container',
        `import type { CryptoManager } from '@hiprax/crypto';
         declare const cm: CryptoManager;
         declare const bytes: Uint8Array;
         declare const password: string;
         declare const filename: string;
         // Browser${forBrowsers}
         export { blob };`
      )
    ).toEqual([]);
  });
});
