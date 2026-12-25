/**
 * Gate-surface tests.
 *
 * The project's quality gates are only worth what they are still configured to
 * run. Two of them are one edit away from being silently hollowed out:
 *
 *   1. `prepublishOnly` and the everyday gate command. They used to be two
 *      hand-chained lists of the same scripts, which is a drift hazard: adding
 *      a gate to one and forgetting the other means a release ships without a
 *      check that every working session ran. `prepublishOnly` is now defined as
 *      exactly `npm run verify`, and this suite pins that, plus the exact set
 *      and order of the gates `verify` chains, plus the existence of every
 *      script it names.
 *
 *   2. The Jest coverage thresholds. They are a ONE-WAY RATCHET holding the
 *      measured `All files` values floored to integers. Lowering one, or adding
 *      a `collectCoverageFrom` exclusion to shrink the denominator, is the
 *      cheapest possible way to turn a red run green while making the suite
 *      weaker. Both moves fail here.
 *
 *      The time limit of a test stands beside them. It is there to end a hang.
 *      Set close to the usual duration, it turns red whenever the machine is
 *      busy, and a gate that is red for no reason is a gate people stop reading.
 *
 *   3. The dependency `overrides`. A floor written as `>=x`, or placed on a
 *      package its parents need at another major, silently installs a release
 *      those parents were never built for.
 *
 *   4. The SECURITY tier (`check:security`). It needs tools and a network that
 *      the CI legs and the release job do not have, so it stays outside
 *      `verify`; and the two secret-scanner exceptions must not become three.
 *
 *   5. Which test files `npm test` runs. One ignore pattern in `jest.config.js`
 *      takes a suite out of every gate, and the run is still green, only shorter.
 *
 *   6. The links inside `README.md`. No other gate reads them, and one that
 *      leads nowhere looks the same as one that works until somebody clicks it.
 *
 * All read the real repo-root files (not a fixture), because the shipped
 * configuration is the thing under test.
 */
import { describe, it, expect } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import {
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

// jest sets cwd to the project root; `__dirname` is not reliably defined in
// jest's ESM mode (same convention as esm-smoke.test.ts).
const REPO_ROOT = process.cwd();

/**
 * The gates `npm run verify` must chain, in order.
 *
 * Order is asserted, not just membership, and it is load-bearing:
 * `lint`/`type-check` run before `build` so a syntactically broken `src/` is
 * reported by the tools that explain it rather than by `tsc`'s emit, and the
 * four `check:*` gates run last because all four read the freshly built
 * `dist/`. A `verify` that ran `check:browser` before `build` would be
 * validating the PREVIOUS build's output.
 */
const VERIFY_GATES = [
  'lint',
  'type-check',
  'build',
  'test',
  'check:browser',
  'check:types:browser',
  'check:exports',
  'check:tarball',
] as const;

/**
 * The ratchet floor. These are the measured `All files` coverage values floored
 * to integers (2026-12-25: statements 98.93, branches 94.77, functions 98.97,
 * lines 98.95 over 53 suites / 4574 tests). The configured thresholds may be
 * RAISED above these when a run measures higher; they may never fall below them.
 *
 * The same measurement on Node v22.23.2 returned byte-identical figures, which
 * is the fact that makes this floor safe to hold: CI collects coverage on its
 * ubuntu / Node 22 leg, where `crypto.argon2` does not exist, and the adapter
 * for that provider is covered through a stubbed primitive as well as a real
 * one. A floor raised on a Node-24-only number would be red on the machine
 * that actually enforces it.
 */
const COVERAGE_FLOOR = {
  statements: 98,
  branches: 94,
  functions: 98,
  lines: 98,
} as const;

/**
 * The only coverage exclusions this project has agreed to: declaration files,
 * the test files themselves, and the `__tests__` directory (which may hold
 * non-`.test.ts` helpers). Anything else excluded is a shrunken denominator.
 */
const ALLOWED_COVERAGE_EXCLUSIONS = [
  '!src/**/*.d.ts',
  '!src/**/*.test.ts',
  '!src/**/*.spec.ts',
  '!src/__tests__/**',
];

/**
 * The suites that hold the regression tests of the security fixes made after
 * v1.10.0. The names are literals, so deleting or renaming one fails here as well.
 */
const REGRESSION_SUITES = [
  'argon2-queue',
  'argon2-transient-load',
  'buffer-ownership',
  'fail-closed-config',
  'held-passphrase',
  'helper-inputs',
  'output-cleanup',
  'output-target',
  'password-gate',
  'progress-abort',
  'readme-examples',
  'retry-policy',
  'utils',
  'workflow-hardening',
] as const;

type PackageJson = {
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  overrides?: Record<string, unknown>;
};

type LockedPackage = {
  version?: string;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
};

const readPackageJson = (): PackageJson =>
  JSON.parse(
    readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')
  ) as PackageJson;

/**
 * `npm run a && npm test` -> `['a', 'test']`.
 *
 * `npm test` is npm's built-in alias for `npm run test`, and that is the form
 * the chain actually uses, so both spellings resolve to the same script name.
 */
const parseNpmRunChain = (command: string): string[] =>
  command
    .split('&&')
    .map(part => part.trim())
    .map(part => /^npm (?:run\s+(\S+)|(test|start))$/.exec(part))
    .map(match => (match ? ((match[1] ?? match[2]) as string) : ''))
    .filter(name => name.length > 0);

/** The ways a command discards its own non-zero exit code. */
const SWALLOWED_FAILURE = [
  /\|\|\s*true/, // `cmd || true`
  /\|\|\s*:/, // `cmd || :` (the `:` builtin, a quieter `true`)
  /\|\|\s*exit\s+0/, // `cmd || exit 0`
  /;\s*exit\s+0/, // `cmd ; exit 0`
  /set\s+\+e/, // disables abort-on-error for the rest of the script
  /--exit-zero/, // ruff/clippy-style "report but never fail"
  /--passWithNoTests/, // an empty suite is a green suite
  /continue-on-error/,
];

describe('gate surface: npm scripts', () => {
  it('defines `verify` as exactly the eight gates, in the order that keeps them meaningful', () => {
    const scripts = readPackageJson().scripts ?? {};
    const verify = scripts['verify'];
    expect(typeof verify).toBe('string');

    expect(parseNpmRunChain(verify as string)).toEqual([...VERIFY_GATES]);

    // Every segment is an `npm run <script>` joined by `&&`: no `;`, no `||`,
    // no `|| true`, no backgrounding. A `;` or `||` between two gates makes a
    // failing gate non-fatal, which is exactly the silent-hollowing this suite
    // exists to catch.
    expect(verify).not.toMatch(/\|\|/);
    expect(verify).not.toMatch(/;/);
    expect(verify).not.toMatch(/--passWithNoTests|--exit-zero|\bexit 0\b/);

    // Each named gate must actually exist as a script, otherwise `verify`
    // fails for the wrong reason (or, worse, npm's error is mistaken for the
    // gate's own failure).
    for (const gate of VERIFY_GATES) {
      expect(Object.keys(scripts)).toContain(gate);
      expect(scripts[gate]).toBeTruthy();
    }
  });

  it('defines `prepublishOnly` as `npm run verify` so the release gate cannot drift from the session gate', () => {
    const scripts = readPackageJson().scripts ?? {};

    // The negative that matters: `prepublishOnly` must NOT re-chain the gates
    // itself. A hand-written copy is what allowed the two to diverge before,
    // and a copy that merely happens to match today is still a drift hazard —
    // so this asserts delegation, not equivalence.
    expect(scripts['prepublishOnly']).toBe('npm run verify');
  });

  it('keeps every gate script able to fail: no swallowed failure, no committed test filter', () => {
    const scripts = readPackageJson().scripts ?? {};

    // Pinning the CHAIN is only half the job. `verify` can name all eight
    // gates and still gate nothing if one of the gates itself is hollowed out
    // — `"lint": "eslint src || true"` leaves every assertion above green
    // while removing lint from the gauntlet entirely. So each gate's own
    // command body is checked for the ways a non-zero exit gets discarded.
    for (const gate of VERIFY_GATES) {
      const body = scripts[gate];
      expect(typeof body).toBe('string');
      for (const pattern of SWALLOWED_FAILURE) {
        expect(body as string).not.toMatch(pattern);
      }
    }

    // A filter flag committed into the test gate silently shrinks the suite to
    // whatever subset the flag names, which is a deleted test wearing a
    // disguise. (`--coverage` and `--ci` are fine; only selection is banned.)
    const testScript = scripts['test'] as string;
    for (const filterFlag of [
      /(^|\s)-t(\s|=)/,
      /--testNamePattern/,
      /--testPathPattern/,
      /(^|\s)--grep(\s|=)/,
      /(^|\s)--onlyFailures(\s|$)/,
    ]) {
      expect(testScript).not.toMatch(filterFlag);
    }
  });

  it('lets no lint warning pass', () => {
    // ESLint exits 0 on warnings, however many there are. The whole command,
    // because an ignore pattern or `--quiet` would weaken it as well.
    expect(readPackageJson().scripts?.['lint']).toBe(
      'eslint src --max-warnings 0'
    );
  });

  it('keeps the four static packaging gates in the chain', () => {
    // This is NOT redundant with the exact-chain assertion above, and it must
    // not be "simplified" away. That one compares against the VERIFY_GATES
    // constant declared in THIS file, so an edit that drops a gate from
    // `package.json` AND from the constant keeps it green. These four names
    // are literals, so the same edit fails here. They are also the four gates
    // with no local developer habit behind them — nobody runs `attw` or packs
    // a tarball by hand — so if one quietly leaves `verify`, nothing else in
    // the repo notices.
    const verify = readPackageJson().scripts?.['verify'] ?? '';
    const chain = parseNpmRunChain(verify);
    expect(chain).toContain('check:browser');
    expect(chain).toContain('check:types:browser');
    expect(chain).toContain('check:exports');
    expect(chain).toContain('check:tarball');
  });
});

describe('gate surface: the suites that run', () => {
  /**
   * What Jest itself says it would run, as paths from the root of the project.
   * Asked and not worked out from `jest.config.js`, because `testMatch`,
   * `testPathIgnorePatterns`, `roots` and several more settings decide together.
   */
  const collectedByJest = (): string[] => {
    const cache = mkdtempSync(path.join(tmpdir(), 'gate-surface-'));
    try {
      const { status, stdout, stderr } = spawnSync(
        process.execPath,
        [
          path.join(REPO_ROOT, 'node_modules', 'jest', 'bin', 'jest.js'),
          '--listTests',
          '--json',
          `--cacheDirectory=${cache}`,
        ],
        { cwd: REPO_ROOT, encoding: 'utf8', timeout: 120_000 }
      );
      if (status !== 0) {
        throw new Error(`jest --listTests ended with ${status}: ${stderr}`);
      }
      const root = realpathSync.native(REPO_ROOT);
      return (JSON.parse(stdout) as string[])
        .map(file => path.relative(root, file).split(path.sep).join('/'))
        .sort();
    } finally {
      rmSync(cache, { recursive: true, force: true });
    }
  };

  it('are all test files there are, except those for the browser, and every regression suite is one of them', () => {
    const collected = collectedByJest();

    // An ignore pattern or a narrower `testMatch` in `jest.config.js` makes this
    // list shorter than the folder.
    const there = readdirSync(path.join(REPO_ROOT, 'src'), { recursive: true })
      .map(file => `src/${String(file).split(path.sep).join('/')}`)
      .filter(file => /\.(test|spec)\.ts$/.test(file))
      .filter(file => !file.startsWith('src/__tests__/browser/'))
      .sort();
    expect(collected).toEqual(there);

    expect(
      REGRESSION_SUITES.filter(
        name => !collected.includes(`src/__tests__/${name}.test.ts`)
      )
    ).toEqual([]);
  });

  it('are not selected on the command line either', () => {
    // The whole command, because there are more ways to leave a suite out than a
    // list of flags could name: a path, `--shard`, `--testPathIgnorePatterns`.
    const scripts = readPackageJson().scripts ?? {};
    // `--all` wins over `onlyChanged` and its relatives in `jest.config.js`, with
    // which Jest can run nothing, this suite included, and still exit 0.
    const command =
      'cross-env NODE_OPTIONS=--experimental-vm-modules jest --all';
    expect(scripts['test']).toBe(command);
    expect(scripts['test:coverage']).toBe(`${command} --coverage`);
  });

  it('are not cut down inside the files by the configuration', async () => {
    // Jest takes these from `jest.config.js` too. A name pattern leaves out tests
    // and not files, so the list that Jest prints does not show it. The others
    // choose by what failed or changed last, so the list differs from day to day.
    const configUrl = pathToFileURL(
      path.join(REPO_ROOT, 'jest.config.js')
    ).href;
    const { default: config } = (await import(configUrl)) as {
      default: Record<string, unknown>;
    };
    expect(Object.keys(config)).toContain('testMatch');
    for (const setting of [
      ...['testNamePattern', 'onlyFailures', 'onlyChanged'],
      ...['lastCommit', 'changedSince', 'changedFilesWithAncestor'],
    ]) {
      expect(Object.keys(config)).not.toContain(setting);
    }
  });
});

describe('gate surface: SECURITY tier', () => {
  const scripts = readPackageJson().scripts ?? {};

  it('runs the scanners through one command that can fail', () => {
    const body = scripts['check:security'];
    expect(body).toBe('node scripts/check-security.mjs');
    for (const pattern of SWALLOWED_FAILURE) {
      expect(body).not.toMatch(pattern);
    }
  });

  it('stays out of the gates that run without the scanners, and leaves those as they were', () => {
    // Literals on purpose, like the four names above: VERIFY_GATES can be
    // edited together with `package.json`, this text only knowingly.
    expect(scripts['verify']).toBe(
      'npm run lint && npm run type-check && npm run build && npm test && ' +
        'npm run check:browser && npm run check:types:browser && ' +
        'npm run check:exports && npm run check:tarball'
    );
    expect(scripts['prepublishOnly']).toBe('npm run verify');

    const others = Object.entries(scripts).filter(
      ([name]) => name !== 'check:security'
    );
    for (const [, body] of others) {
      expect(body).not.toMatch(/check[:-]security/);
    }
    const workflows = path.join(REPO_ROOT, '.github', 'workflows');
    const files = readdirSync(workflows);
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      expect(readFileSync(path.join(workflows, file), 'utf8')).not.toMatch(
        /check[:-]security/
      );
    }
  });

  it('lets the secret scanner ignore two findings, each by its full fingerprint', () => {
    // A commit, a file, a rule and a line: it can match nothing else. Neither is
    // a secret. A third line here is a new exception and needs the owner's
    // decision.
    const lines = readFileSync(path.join(REPO_ROOT, '.gitleaksignore'), 'utf8')
      .split('\n')
      .map(line => line.trim())
      .filter(line => line !== '' && !line.startsWith('#'));
    expect(lines).toEqual([
      'd009b7d53e1a17c41cc084804874c99500363198:README.md:generic-api-key:831',
      '28aa9fa4f6ce023879880bdf3acb4e5bc6004168:src/__tests__/browser/interop.browser.test.ts:generic-api-key:570',
    ]);
  });
});

describe('gate surface: coverage ratchet', () => {
  it('holds every coverage threshold at or above the measured floor', async () => {
    const configUrl = pathToFileURL(
      path.join(REPO_ROOT, 'jest.config.js')
    ).href;
    const mod = (await import(configUrl)) as {
      default: {
        coverageThreshold?: { global?: Record<string, number> };
        collectCoverageFrom?: string[];
      };
    };
    const global = mod.default.coverageThreshold?.global;
    expect(global).toBeDefined();

    for (const [metric, floor] of Object.entries(COVERAGE_FLOOR)) {
      const configured = (global as Record<string, number>)[metric];
      expect(typeof configured).toBe('number');
      expect(configured).toBeGreaterThanOrEqual(floor);
    }

    // The ratchet is meaningless if the denominator can be shrunk instead:
    // excluding a poorly covered source file raises every percentage without
    // testing a single line. Only the agreed exclusions may appear.
    const patterns = mod.default.collectCoverageFrom ?? [];
    expect(patterns).toContain('src/**/*.ts');
    expect(patterns.filter(p => p.startsWith('!'))).toEqual(
      ALLOWED_COVERAGE_EXCLUSIONS
    );
  });

  it('ends a hanging test only after a time no busy machine needs', async () => {
    const configUrl = pathToFileURL(
      path.join(REPO_ROOT, 'jest.config.js')
    ).href;
    const mod = (await import(configUrl)) as {
      default: { testTimeout?: number };
    };
    // Two key derivations take about 1 s, and 18 s were measured for them on
    // one CPU shared with 15 other processes (2026-12-25).
    expect(mod.default.testTimeout).toBeGreaterThanOrEqual(120_000);
  });

  it('README states the enforced thresholds, and no others, wherever it names them', async () => {
    const configUrl = pathToFileURL(
      path.join(REPO_ROOT, 'jest.config.js')
    ).href;
    const mod = (await import(configUrl)) as {
      default: { coverageThreshold: { global: Record<string, number> } };
    };
    const { statements, branches, functions, lines } =
      mod.default.coverageThreshold.global;

    const readme = readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
    const stated = [
      ...readme.matchAll(
        /(\d+)% statements\W+(\d+)% branches\W+(\d+)% functions\W+(\d+)% lines/g
      ),
    ].map(([, ...figures]) => figures.map(Number));

    // "Features" and "Testing". A third mention, or a reworded one that the
    // pattern no longer sees, has to be looked at.
    expect(stated).toEqual([
      [statements, branches, functions, lines],
      [statements, branches, functions, lines],
    ]);
  });
});

describe('gate surface: dependency overrides', () => {
  const manifest = readPackageJson();
  const { packages } = JSON.parse(
    readFileSync(path.join(REPO_ROOT, 'package-lock.json'), 'utf8')
  ) as { packages: Record<string, LockedPackage> };
  const overrides = Object.entries(manifest.overrides ?? {});

  it.each(overrides)(
    'holds %s at a caret floor that moves no parent to another major',
    (name, floor) => {
      // `>=x` or `*` would let npm jump to the next major.
      expect(floor).toMatch(/^\^\d+\.\d+\.\d+$/);
      const wanted = (floor as string).slice(1).split('.').map(Number);
      const major = wanted[0] as number;

      // A direct dependency is raised in its own range, never overridden.
      expect({
        ...manifest.dependencies,
        ...manifest.devDependencies,
        ...manifest.optionalDependencies,
      }).not.toHaveProperty([name]);

      // Every installed copy sits on the floor's major, at or above the floor.
      // No copy at all means the override is stale and should be removed.
      const versions = Object.entries(packages)
        .filter(([location]) => location.endsWith(`node_modules/${name}`))
        .map(([, locked]) => locked.version ?? '');
      expect(versions.length).toBeGreaterThan(0);
      for (const version of versions) {
        expect(version).toMatch(/^\d+\.\d+\.\d+$/);
        const got = version.split('.').map(Number);
        expect(got[0]).toBe(major);
        const firstDifference = got
          .map((part, i) => part - (wanted[i] as number))
          .find(difference => difference !== 0);
        expect(firstDifference ?? 0).toBeGreaterThanOrEqual(0);
      }

      // The rule against a blanket floor on a package used at several majors:
      // each parent's own declared range must admit the floor's major. Caret,
      // tilde, exact and `>=` spellings count; peer ranges are not read.
      const admitsMajor = new RegExp(`^(\\^|~|>=)?\\s*${major}(\\.|$)`);
      const parentsOffThisMajor = Object.entries(packages)
        .map(([location, locked]) => ({
          location,
          range: { ...locked.optionalDependencies, ...locked.dependencies }[
            name
          ],
        }))
        .filter(({ range }) => range !== undefined)
        .filter(
          ({ range }) =>
            !(range as string)
              .split('||')
              .some(part => admitsMajor.test(part.trim()))
        );
      expect(parentsOffThisMajor).toEqual([]);
    }
  );
});

describe('README: links inside the page', () => {
  /**
   * The anchor GitHub gives a heading. An emoji is dropped, but the invisible
   * variation selector U+FE0F that follows some of them is a mark and stays, so
   * a link to such a heading leads nowhere unless it carries it too.
   */
  const anchorOf = (heading: string): string =>
    heading
      .toLowerCase()
      .replace(/[^\p{L}\p{N}\p{M}\s_-]/gu, '')
      .replace(/ /g, '-');

  it('each lead to a heading that exists', () => {
    const readme = readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
    // Without the code blocks: a `#` comment in one is not a heading.
    const text = readme
      .split(/^```/m)
      .filter((_, index) => index % 2 === 0)
      .join('');

    const anchors = new Set<string>();
    for (const [, heading] of text.matchAll(/^#{1,6} (.+)$/gm)) {
      // A repeated heading gets a number.
      const anchor = anchorOf(heading as string);
      let unique = anchor;
      for (let n = 1; anchors.has(unique); n += 1) unique = `${anchor}-${n}`;
      anchors.add(unique);
    }

    const links = [...text.matchAll(/\]\(#([^)]+)\)/g)].map(([, to]) => to);
    expect(links.length).toBeGreaterThan(100);
    expect(links.filter(to => !anchors.has(to as string))).toEqual([]);
  });
});
