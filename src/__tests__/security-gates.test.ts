/**
 * Specification of the verdicts of `npm run check:security`.
 *
 * `scripts/security-gates.mjs` decides, from what a scanner printed, whether a
 * gate passes. The suite runs no scanner: the fixtures have the shape that the
 * recorded versions really print, cut down to the fields that are read.
 *
 * Most cases are about a gate that must FAIL. A scanner that found nothing and
 * a scanner that looked at nothing print almost the same, and only the first
 * one is a pass.
 */
import { describe, it, expect } from '@jest/globals';
import { execFile } from 'node:child_process';
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
// @ts-expect-error -- declaration-less ESM helper; this suite is its spec.
import * as gates from '../../scripts/security-gates.mjs';

type Finding = {
  rule: string;
  file: string;
  location: string;
  detail: string;
};
type Verdict = {
  gate: string;
  ok: boolean;
  problems: string[];
  findings: Finding[];
  notes: string[];
};
type Outcome = {
  status: number | null;
  stdout: string;
  stderr: string;
  error?: string;
  report?: string;
};

const TODAY = '2026-12-22';

const outcome = (
  status: number | null,
  stdout: unknown = '',
  rest: Partial<Outcome> = {}
): Outcome => ({
  status,
  stdout: typeof stdout === 'string' ? stdout : JSON.stringify(stdout),
  stderr: '',
  ...rest,
});
const MISSING = outcome(null, '', { error: 'ENOENT' });
const STOPPED = outcome(null);

const expectPass = (verdict: Verdict): void => {
  expect(verdict.problems).toEqual([]);
  expect(verdict.findings).toEqual([]);
  expect(verdict.ok).toBe(true);
};

/** Fails for a stated problem, and without inventing a finding. */
const expectProblem = (verdict: Verdict, problem: RegExp | string): void => {
  expect(verdict.ok).toBe(false);
  expect(verdict.findings).toEqual([]);
  expect(verdict.problems).toHaveLength(1);
  if (typeof problem === 'string') {
    expect(verdict.problems[0]).toBe(problem);
  } else {
    expect(verdict.problems[0]).toMatch(problem);
  }
};

const expectFindings = (
  verdict: Verdict,
  expected: [rule: string, file: string, location: string][]
): void => {
  expect(verdict.ok).toBe(false);
  expect(verdict.problems).toEqual([]);
  expect(
    verdict.findings.map(({ rule, file, location }) => [rule, file, location])
  ).toEqual(expected);
};

const entry = (
  rule: string,
  file: string,
  location: string,
  rest: Record<string, unknown> = {}
): Record<string, unknown> => ({
  rule,
  file,
  location,
  reason: 'no fixed release',
  date: '2026-12-01',
  expires: '2027-06-01',
  judges: ['first', 'second'],
  ...rest,
});

// ---------------------------------------------------------------------------
// Fixtures: what each tool prints
// ---------------------------------------------------------------------------

const LOCKFILE = {
  packages: {
    'node_modules/glob': { version: '13.0.7' },
    'node_modules/a/node_modules/glob': { version: '10.5.0' },
  },
};

const HOST = { os: 'linux', cpu: 'x64', libc: 'glibc' };
type Tree = { packages: Record<string, Record<string, unknown>> };
/** A lockfile. */
const TREE: Tree = {
  packages: {
    '': {
      devDependencies: { a: '^1.0.0' },
      optionalDependencies: { argon2: '^1.0.0' },
    },
    'node_modules/a': { version: '1.0.0', dependencies: { b: '^2.0.0' } },
    'node_modules/a/node_modules/b': { version: '2.0.0' },
    'node_modules/b': { version: '1.0.0' },
    'node_modules/argon2': {
      version: '1.0.0',
      optional: true,
      dependencies: { b: '^1.0.0' },
    },
  },
};

/** npm's record of what is installed: the same list, but without the root. */
const installedTree = ({ packages }: Tree): Tree => {
  const { '': _root, ...rest } = packages;
  expect(_root).toBeDefined();
  return { packages: rest };
};

const advisory = (severity: string): Record<string, unknown> => ({
  source: 1250742,
  name: 'glob',
  title: 'a title',
  url: 'https://github.com/advisories/GHSA-3g3m-2fjr-6pw4',
  severity,
  range: '>=9.0.0',
});

const audit = (
  severity?: string,
  vulnerable: Record<string, unknown> = severity
    ? {
        glob: {
          severity,
          via: [advisory(severity)],
          range: '>=9.0.0',
          nodes: ['node_modules/glob'],
        },
        jest: {
          severity,
          via: ['glob'],
          range: '*',
          nodes: ['node_modules/jest'],
        },
      }
    : {}
): Record<string, unknown> => ({
  auditReportVersion: 2,
  vulnerabilities: vulnerable,
  metadata: {
    vulnerabilities: {
      info: 0,
      low: 0,
      moderate: 0,
      high: 0,
      critical: 0,
      total: Object.keys(vulnerable).length,
      ...(severity ? { [severity]: 2 } : {}),
    },
    dependencies: { total: 583 },
  },
});

const osvPackage = (
  name: string,
  version: string,
  rating?: { score?: string; word?: string; ids?: string[] }
): Record<string, unknown> => ({
  package: { name, version, ecosystem: 'npm' },
  ...(rating
    ? {
        groups: [
          {
            ids: rating.ids ?? ['GHSA-aaaa-bbbb-cccc'],
            max_severity: rating.score ?? '',
          },
        ],
        vulnerabilities: [
          {
            id: (rating.ids ?? ['GHSA-aaaa-bbbb-cccc'])[0],
            database_specific: rating.word ? { severity: rating.word } : {},
          },
        ],
      }
    : {}),
});
const osv = (...packages: unknown[]): Record<string, unknown> => ({
  results: [{ source: { path: 'package-lock.json' }, packages }],
});

const COMMIT = 'c0ffee';
const leak = (file: string, line = 7): Record<string, unknown> => ({
  RuleID: 'generic-api-key',
  File: file,
  StartLine: line,
  Commit: COMMIT,
  Fingerprint: `${COMMIT}:${file}:generic-api-key:${line}`,
});
const gitleaks = (
  status: number,
  leaks: unknown[] | string,
  stderr: string
): Outcome =>
  outcome(status, '', {
    stderr,
    report: typeof leaks === 'string' ? leaks : JSON.stringify(leaks),
  });
const HISTORY_LOG = '1:14PM INF 121 commits scanned.\n1:14PM INF scanned ~9 b';

const WORKFLOW = '.github/workflows/ci.yml';
const zizmorFinding = (
  ident: string,
  step: number,
  file = WORKFLOW
): Record<string, unknown> => ({
  ident,
  desc: 'a description',
  determinations: { confidence: 'High', severity: 'High' },
  locations: [
    {
      symbolic: {
        kind: 'Related',
        key: { Local: { verbatim_path: 'elsewhere.yml' } },
        route: { route: [] },
      },
    },
    {
      symbolic: {
        kind: 'Primary',
        key: { Local: { verbatim_path: file } },
        route: {
          route: [
            { Key: 'jobs' },
            { Key: 'test' },
            { Key: 'steps' },
            { Index: step },
          ],
        },
      },
    },
  ],
});
const zizmor = (status: number, findings: unknown[]): Outcome =>
  outcome(status, findings, {
    stderr: ` INFO zizmor: v1.33.1\n INFO audit: zizmor: completed ${WORKFLOW}\n`,
  });

const semgrepResult = (
  file: string,
  line = 3,
  rule = 'a.rule'
): Record<string, unknown> => ({
  check_id: rule,
  path: file,
  start: { line },
  extra: { severity: 'ERROR', message: 'first line\nsecond line' },
});
const semgrep = (
  results: unknown[],
  scanned: string[],
  rest: Record<string, unknown> = {}
): Outcome =>
  outcome(0, {
    version: '1.179.0',
    results,
    errors: [],
    paths: { scanned },
    time: { fixpoint_timeouts: [] },
    ...rest,
  });

// ---------------------------------------------------------------------------

describe('tools: every scanner present, at its recorded version', () => {
  const VERSION_OUTPUT: Record<string, string> = {
    gitleaks: '8.30.1\n',
    'osv-scanner':
      'osv-scanner version: 2.4.0\nosv-scalibr version: 0.4.5\ncommit: b56b\n',
    semgrep:
      '\nA new version of Semgrep is available. See https://x\n1.179.0\n',
    actionlint: '1.7.12\ninstalled by downloading\nbuilt with go1.26.1\n',
    shellcheck: 'ShellCheck - shell script analysis tool\nversion: 0.11.0\n',
    zizmor: 'zizmor 1.33.1\n',
  };
  const installed = (): Record<string, Outcome> =>
    Object.fromEntries(
      Object.entries(VERSION_OUTPUT).map(([name, text]) => [
        name,
        outcome(0, text),
      ])
    );

  it('passes when each tool prints exactly the recorded version', () => {
    expect(Object.keys(gates.TOOLS)).toEqual(Object.keys(VERSION_OUTPUT));
    const verdict = gates.toolsVerdict(installed()) as Verdict;
    expectPass(verdict);
    expect(verdict.notes).toContain('semgrep 1.179.0');
  });

  it.each(Object.keys(VERSION_OUTPUT))(
    'fails with an install hint when %s is missing',
    name => {
      const verdict = gates.toolsVerdict({
        ...installed(),
        [name]: MISSING,
      }) as Verdict;
      expectProblem(verdict, /could not be started \(ENOENT\)\. Install: \S/);
      expect(verdict.problems[0]).toContain(
        `${name} ${gates.TOOLS[name].version} is required`
      );
    }
  );

  it.each(Object.keys(VERSION_OUTPUT))(
    'fails when %s has another version, newer or older',
    name => {
      const { version } = gates.TOOLS[name] as { version: string };
      for (const other of [`${version}1`, `9${version}`, '0.0.1']) {
        const text = (VERSION_OUTPUT[name] as string).replace(version, other);
        const verdict = gates.toolsVerdict({
          ...installed(),
          [name]: outcome(0, text),
        }) as Verdict;
        expectProblem(verdict, /re-baseline deliberately/);
        expect(verdict.problems[0]).toContain(`${name} is ${other}`);
      }
    }
  );

  it('fails when a version cannot be read, or a tool was never asked', () => {
    expectProblem(
      gates.toolsVerdict({ ...installed(), zizmor: outcome(0, 'hello') }),
      /^zizmor is of an unknown version/
    );
    const { semgrep: _left, ...rest } = installed();
    expect(_left).toBeDefined();
    expectProblem(gates.toolsVerdict(rest), /`semgrep` was not asked/);
  });
});

describe('how the tools are called', () => {
  it('asks npm for every package, online, whatever the environment or an .npmrc says', () => {
    const everything = [
      '--include=dev',
      '--include=optional',
      '--include=peer',
      '--offline=false',
    ];
    expect(gates.ARGS.npmAudit()).toEqual([
      'audit',
      '--audit-level=high',
      ...everything,
      '--json',
    ]);
    expect(gates.ARGS.npmSignatures()).toEqual([
      'audit',
      'signatures',
      ...everything,
      '--json',
    ]);
    // The optional packages are what a consumer installs.
    expect(gates.ARGS.npmAuditProd()).toEqual([
      'audit',
      '--omit=dev',
      '--include=optional',
      '--include=peer',
      '--offline=false',
      '--json',
    ]);
  });

  it('switches off what would let a comment or a file hide a finding', () => {
    // In full: an added option can narrow a scan as well as a missing one.
    const gitleaksOptions = [
      '--redact',
      '--no-banner',
      '--no-color',
      '--ignore-gitleaks-allow',
      // 1 also means "gitleaks failed", so leaks get a code of their own.
      '--exit-code',
      '10',
      '--report-format',
      'json',
      '--report-path',
      'r.json',
    ];
    expect(gates.ARGS.gitleaksHistory('r.json')).toEqual([
      'git',
      '.',
      '--log-opts=--all --text --diff-merges=remerge',
      '--platform',
      'none',
      ...gitleaksOptions,
    ]);
    expect(gates.ARGS.gitleaksPackage('/tmp/neutral', 'r.json')).toEqual([
      'dir',
      '/tmp/neutral',
      ...gitleaksOptions,
    ]);
    expect(gates.ARGS.osvScanner('package-lock.json', 'empty.toml')).toEqual([
      'scan',
      'source',
      '--offline-vulnerabilities',
      '--download-offline-databases',
      '--all-packages',
      '--config',
      'empty.toml',
      '-L',
      'package-lock.json',
      '--format',
      'json',
    ]);
    expect(gates.ARGS.zizmor()).toEqual([
      'zizmor@1.33.1',
      '--offline',
      '--no-config',
      '--no-ignores',
      '--strict-collection',
      '--format',
      'json',
      '.github/workflows',
    ]);
    expect(gates.ARGS.actionlint(['a.yml', 'b.yml'])).toEqual([
      '-pyflakes=',
      '-format',
      '{{json .}}',
      'a.yml',
      'b.yml',
    ]);
  });

  it('gives semgrep all seven rule packs, and nothing that narrows them', () => {
    const packs = [
      'p/javascript',
      'p/typescript',
      'p/nodejs',
      'p/secrets',
      'p/owasp-top-ten',
      'p/security-audit',
      'p/github-actions',
    ];
    expect(gates.ARGS.semgrep('shipped')).toEqual([
      'scan',
      '--metrics',
      'off',
      '--disable-version-check',
      '--disable-nosem',
      '--max-target-bytes=0',
      '--jobs=4',
      '--timeout=60',
      '--timeout-threshold=0',
      '--json',
      ...packs.flatMap(pack => ['--config', pack]),
      'shipped',
    ]);
  });

  it('keeps the environment, except for what changes a scanner', () => {
    const env = {
      PATH: '/bin',
      HOME: '/home/x',
      npm_execpath: '/npm-cli.js',
      NODE_ENV: 'production',
      SHELLCHECK_OPTS: '-e SC2086',
      GITLEAKS_CONFIG: 'x.toml',
      GITLEAKS_CONFIG_TOML: 'x',
      SEMGREP_RULES: 'r/none',
      ZIZMOR_CONFIG: 'x.yml',
    };
    expect(gates.cleanEnv(env)).toEqual({
      PATH: '/bin',
      HOME: '/home/x',
      npm_execpath: '/npm-cli.js',
    });
    expect(env.NODE_ENV).toBe('production');
  });
});

describe('every scanner: no result is not a pass', () => {
  const judge: Record<string, (result: Outcome) => Verdict> = {
    'npm-audit': result => gates.npmAuditVerdict(result, LOCKFILE, []),
    'npm-audit-prod': result => gates.npmAuditProdVerdict(result),
    'npm-signatures': result =>
      gates.npmSignaturesVerdict(result, TREE, TREE, HOST),
    'gitleaks-history': result =>
      gates.gitleaksHistoryVerdict(
        { ...result, stderr: result.stderr || HISTORY_LOG },
        { shallow: false, ignoreFile: '' }
      ),
    'gitleaks-package': result =>
      gates.gitleaksPackageVerdict(
        { ...result, stderr: result.stderr || 'scanned ~5 bytes' },
        { names: { a: 'a' }, bytes: 5 }
      ),
    'osv-scanner': result => gates.osvVerdict(result, []),
    zizmor: result => gates.zizmorVerdict(result, [WORKFLOW], []),
    actionlint: result => gates.actionlintVerdict(result, [WORKFLOW]),
    'semgrep-tree': result =>
      gates.semgrepVerdict('semgrep-tree', result, ['src/a.ts'], []),
    'semgrep-package': result =>
      gates.semgrepVerdict('semgrep-package', result, ['shipped/a.js']),
  };

  describe.each(Object.keys(judge))('%s', name => {
    const verdictOf = judge[name] as (result: Outcome) => Verdict;

    it('fails when the tool is missing, was stopped or crashed', () => {
      expectProblem(verdictOf(MISSING), /could not be started \(ENOENT\)$/);
      expectProblem(verdictOf(STOPPED), /was stopped before it finished$/);
      const crashed = outcome(127, '', { stderr: 'loading\nno database\n' });
      expectProblem(
        verdictOf(crashed),
        /failed with exit code 127: no database$/
      );
    });

    it('fails on output that is not the report, though the exit code is 0', () => {
      for (const text of ['', 'all good', '{}', 'null', '"text"']) {
        const verdict = verdictOf(outcome(0, text, { report: text }));
        expect(verdict.gate).toBe(name);
        expectProblem(verdict, 'printed no report of the expected shape');
      }
    });
  });

  it('names no gate that this table forgets', () => {
    const others = ['tools', 'scanner-config', 'baseline', 'package'];
    expect([...others, ...Object.keys(judge)].sort()).toEqual(
      [...gates.GATES].sort()
    );
  });
});

describe('npm audit', () => {
  it('passes with nothing found, and with only moderate advisories', () => {
    expectPass(gates.npmAuditVerdict(outcome(0, audit()), LOCKFILE, []));
    const verdict = gates.npmAuditVerdict(
      outcome(0, audit('moderate')),
      LOCKFILE,
      []
    ) as Verdict;
    expectPass(verdict);
    expect(verdict.notes).toEqual(['2 affected packages: 0 high, 0 critical']);
  });

  it.each(['high', 'critical', 'a-new-word'])(
    'fails on an advisory of severity %s, once, at the installed version',
    severity => {
      const verdict = gates.npmAuditVerdict(
        outcome(1, audit(severity)),
        LOCKFILE,
        []
      ) as Verdict;
      expectFindings(verdict, [
        ['GHSA-3g3m-2fjr-6pw4', 'package-lock.json', 'glob@13.0.7'],
      ]);
      expect(verdict.findings[0]?.detail).toBe(`${severity}: a title`);
    }
  );

  it('accepts exactly the advisory and version of a baseline entry', () => {
    const report = audit('high', {
      glob: {
        severity: 'high',
        via: [advisory('high')],
        nodes: ['node_modules/glob', 'node_modules/a/node_modules/glob'],
      },
    });
    const at = (version: string): Record<string, unknown> =>
      entry('GHSA-3g3m-2fjr-6pw4', 'package-lock.json', `glob@${version}`);
    const result = outcome(1, report);
    expectFindings(gates.npmAuditVerdict(result, LOCKFILE, [at('13.0.7')]), [
      ['GHSA-3g3m-2fjr-6pw4', 'package-lock.json', 'glob@10.5.0'],
    ]);
    expectPass(
      gates.npmAuditVerdict(result, LOCKFILE, [at('13.0.7'), at('10.5.0')])
    );
  });

  it('fails when a high advisory is counted but none can be named', () => {
    const report = audit('high', {});
    expectProblem(
      gates.npmAuditVerdict(outcome(1, report), LOCKFILE, []),
      /names none/
    );
    expectProblem(
      gates.npmAuditVerdict(outcome(0, report), LOCKFILE, []),
      /names none/
    );
    expectProblem(
      gates.npmAuditVerdict(outcome(1, audit()), LOCKFILE, []),
      /names none/
    );
    expectProblem(
      gates.npmAuditVerdict(outcome(0, audit('critical', {})), LOCKFILE, []),
      /names none/
    );
  });

  it('fails on a report of another format version, or without a total', () => {
    const { metadata, ...rest } = audit();
    const withoutTotal = {
      ...(metadata as Record<string, unknown>),
      vulnerabilities: { high: 0, critical: 0 },
    };
    for (const report of [
      { ...audit(), auditReportVersion: 3 },
      { ...rest, metadata: withoutTotal },
    ]) {
      const result = outcome(0, report);
      expectProblem(
        gates.npmAuditVerdict(result, LOCKFILE, []),
        /no report of the expected shape/
      );
      expectProblem(
        gates.npmAuditProdVerdict(result),
        /no report of the expected shape/
      );
    }
  });

  it('fails on the answer npm gives without a network, and on an empty tree', () => {
    expectProblem(
      gates.npmAuditVerdict(
        outcome(1, { message: 'ECONNREFUSED', error: { summary: '' } }),
        LOCKFILE,
        []
      ),
      /no report/
    );
    const empty = audit();
    (empty['metadata'] as Record<string, unknown>)['dependencies'] = {
      total: 0,
    };
    expectProblem(
      gates.npmAuditVerdict(outcome(0, empty), LOCKFILE, []),
      /no report/
    );
  });

  it('allows no vulnerability of any severity in what a consumer installs', () => {
    expectPass(gates.npmAuditProdVerdict(outcome(0, audit())));
    expectFindings(gates.npmAuditProdVerdict(outcome(1, audit('low'))), [
      ['vulnerable-dependency', 'package-lock.json', 'glob'],
      ['vulnerable-dependency', 'package-lock.json', 'jest'],
    ]);
    expectProblem(gates.npmAuditProdVerdict(outcome(1, audit())), /names none/);
  });

  const signatures = (
    lockfile: unknown,
    installed: unknown,
    host: unknown = HOST
  ): Verdict =>
    gates.npmSignaturesVerdict(
      outcome(0, { invalid: [], missing: [] }),
      lockfile,
      (installed as Tree | null)?.packages?.['']
        ? installedTree(installed as Tree)
        : installed,
      host
    );
  /** TREE with some packages replaced, or left out when `undefined`. */
  const tree = (
    changes: Record<string, Record<string, unknown> | undefined>
  ): Tree => ({
    packages: Object.fromEntries(
      Object.entries({ ...TREE.packages, ...changes }).filter(
        (item): item is [string, Record<string, unknown>] =>
          item[1] !== undefined
      )
    ),
  });

  it('fails when node_modules is not what the lockfile names', () => {
    const cases: [string, Tree, Tree][] = [
      // The lockfile changed and nobody ran `npm ci`.
      ['b', tree({ 'node_modules/b': { version: '1.0.1' } }), TREE],
      ['a', TREE, tree({ 'node_modules/a': undefined })],
      // `npm ci --omit=optional`: the package a consumer installs.
      ['argon2', TREE, tree({ 'node_modules/argon2': undefined })],
      // The nested copy is the one `a` loads; the other `b` does not stand in.
      [
        'a/node_modules/b',
        TREE,
        tree({ 'node_modules/a/node_modules/b': undefined }),
      ],
      ['b', TREE, tree({ 'node_modules/b': undefined })],
      ['extra', TREE, tree({ 'node_modules/extra': { version: '1.0.0' } })],
    ];
    for (const [name, lockfile, installed] of cases) {
      expectProblem(
        signatures(lockfile, installed),
        `node_modules is not what the lockfile names, so run \`npm ci\`: ${name}`
      );
    }
  });

  it('accepts a missing package only if it is optional and for another platform', () => {
    const lockfile = (rest: Record<string, unknown>): Tree =>
      tree({
        '': { optionalDependencies: { native: '1' } },
        'node_modules/native': {
          version: '1.0.0',
          optional: true,
          dependencies: { helper: '1' },
          ...rest,
        },
        // Only `native` needs it, so it is not looked for either.
        'node_modules/helper': { version: '1.0.0', optional: true },
      });
    for (const rest of [
      { os: ['darwin'] },
      { os: ['!linux'] },
      { cpu: ['arm64', 'arm'] },
      { os: ['linux'], cpu: ['x64'], libc: ['musl'] },
    ]) {
      expectPass(signatures(lockfile(rest), TREE));
      expectProblem(
        signatures(lockfile({ ...rest, optional: false }), TREE),
        /: native$/
      );
    }
    for (const rest of [
      {},
      { os: ['linux', 'darwin'] },
      { os: ['!win32'] },
      { os: ['linux'], cpu: ['x64'], libc: ['glibc'] },
    ]) {
      expectProblem(signatures(lockfile(rest), TREE), /: native$/);
    }
  });

  it('looks for what a package needs as a peer, too', () => {
    const lockfile = tree({
      'node_modules/a': {
        version: '1.0.0',
        dependencies: { b: '^2.0.0' },
        peerDependencies: { peer: '1', 'not-locked': '1' },
      },
      'node_modules/peer': { version: '1.0.0', peer: true },
    });
    expectPass(signatures(lockfile, lockfile));
    expectProblem(signatures(lockfile, TREE), /: peer$/);
  });

  it('fails when the installed packages are unknown or none, and shortens a long list', () => {
    expect(signatures(TREE, TREE).notes).toEqual(['4 packages']);
    for (const unknown of [null, {}, []]) {
      expectProblem(signatures(TREE, unknown), /cannot be compared/);
      expectProblem(signatures(unknown, TREE), /cannot be compared/);
    }
    expectProblem(
      signatures({ packages: { '': {} } }, { packages: {} }),
      'no package is installed'
    );
    const many = Object.fromEntries(
      [1, 2, 3, 4, 5, 6, 7].map(i => [`node_modules/x${i}`, { version: '1' }])
    );
    expectProblem(signatures(TREE, tree(many)), /x4, x5 and 2 more$/);
  });

  it('fails on an invalid and on a missing registry signature', () => {
    const pkg = { name: 'a', version: '1.0.0', registry: 'https://r/' };
    expectPass(signatures(TREE, TREE));
    for (const kind of ['invalid', 'missing']) {
      expectFindings(
        gates.npmSignaturesVerdict(
          outcome(1, { invalid: [], missing: [], [kind]: [pkg] }),
          TREE,
          TREE,
          HOST
        ),
        [[`${kind}-signature`, 'package-lock.json', 'a@1.0.0']]
      );
    }
    expectProblem(
      gates.npmSignaturesVerdict(
        outcome(1, { invalid: [], missing: [] }),
        TREE,
        TREE,
        HOST
      ),
      /names no package/
    );
  });
});

describe('gitleaks', () => {
  const history = (result: Outcome, shallow: unknown = false): Verdict =>
    gates.gitleaksHistoryVerdict(result, { shallow, ignoreFile: '' });

  it('passes on a scanned history without a leak', () => {
    const verdict = history(gitleaks(0, [], HISTORY_LOG));
    expectPass(verdict);
    expect(verdict.notes[0]).toBe('121 commits');
  });

  it('says how many entries .gitleaksignore has', () => {
    for (const [text, count] of [
      ['', 0],
      ['# a comment\n\n  # another\na:b:c:1\n', 1],
      ['a:b:c:1\r\n  d:e:f:2', 2],
    ]) {
      const { notes } = gates.gitleaksHistoryVerdict(
        gitleaks(0, [], HISTORY_LOG),
        { shallow: false, ignoreFile: text }
      ) as Verdict;
      expect(notes[1]).toBe(`entries in .gitleaksignore: ${count}`);
    }
  });

  it('fails on a leak that .gitleaksignore does not list, and prints its fingerprint', () => {
    const verdict = history(gitleaks(10, [leak('README.md')], HISTORY_LOG));
    expectFindings(verdict, [['generic-api-key', 'README.md', 'c0ffee:7']]);
    expect(verdict.findings[0]?.detail).toBe(
      'fingerprint c0ffee:README.md:generic-api-key:7'
    );
  });

  it('fails outside a repository, where gitleaks itself reports success', () => {
    const log =
      '1:17PM ERR [git] fatal: not a git repository\n1:17PM INF 0 commits scanned.\n1:17PM INF no leaks found';
    expectProblem(history(gitleaks(0, [], log)), /reported an error/);
    expectProblem(
      history(gitleaks(0, [], `${HISTORY_LOG}\nWRN partial scan`)),
      /was not scanned/
    );
    expectProblem(
      history(gitleaks(0, [], '1:17PM INF 0 commits scanned.')),
      'no commit was scanned'
    );
    expectProblem(history(gitleaks(0, [], '')), 'no commit was scanned');
  });

  it('fails in a shallow clone, and when that is not known', () => {
    for (const shallow of [true, undefined]) {
      expectProblem(
        gates.gitleaksHistoryVerdict(gitleaks(0, [], HISTORY_LOG), {
          shallow,
          ignoreFile: '',
        }),
        /shallow/
      );
    }
  });

  it('fails when the exit code and the report disagree', () => {
    expectProblem(history(gitleaks(10, [], HISTORY_LOG)), /disagree/);
    const verdict = history(gitleaks(0, [leak('a')], HISTORY_LOG));
    expect(verdict.ok).toBe(false);
    expect(verdict.problems).toEqual(['exit code and report disagree']);
  });

  it('names the published file, not the neutral copy that was scanned', () => {
    const packed = {
      names: { '0001-index_browser.js': 'dist/x.js' },
      bytes: 9,
    };
    const log = '1:14PM INF scanned ~9 bytes (9 bytes) in 1ms';
    expectPass(gates.gitleaksPackageVerdict(gitleaks(0, [], log), packed));
    expectFindings(
      gates.gitleaksPackageVerdict(
        gitleaks(10, [leak('/tmp/w/neutral/0001-index_browser.js')], log),
        packed
      ),
      [['generic-api-key', 'dist/x.js', 'line 7']]
    );
  });

  it('fails when a published file was skipped, or nothing was packed', () => {
    const packed = { names: { a: 'a' }, bytes: 10 };
    const judge = (bytes: number, log: string): Verdict =>
      gates.gitleaksPackageVerdict(gitleaks(0, [], log), { ...packed, bytes });
    expectProblem(judge(10, 'scanned ~9 bytes'), /^only 9 of 10 bytes/);
    expectPass(judge(10, 'scanned ~10 bytes'));
    expectProblem(judge(10, 'no leaks found'), /^only 0 of 10 bytes/);
    expectProblem(judge(0, 'scanned ~0 bytes'), /^only 0 of 0 bytes/);
  });

  it('gives every published file a name without an archive extension inside', () => {
    const cases: [string, string][] = [
      ['dist/index.browser.js', '0007-index_browser.js'],
      ['dist/crypto-manager.browser.d.ts', '0007-crypto-manager_browser_d.ts'],
      ['LICENSE', '0007-LICENSE'],
      ['a/.env', '0007-_env'],
    ];
    for (const [file, name] of cases) {
      expect(gates.neutralName(7, file)).toBe(name);
    }
    expect(gates.neutralName(1, 'a/x.js')).not.toBe(
      gates.neutralName(2, 'b/x.js')
    );
  });
});

describe('osv-scanner', () => {
  it('passes with clean packages and with ratings below 7.0', () => {
    expectPass(gates.osvVerdict(outcome(0, osv(osvPackage('a', '1.0.0'))), []));
    const verdict = gates.osvVerdict(
      outcome(
        1,
        osv(
          osvPackage('a', '1.0.0', { score: '6.9', word: 'MODERATE' }),
          osvPackage('b', '1.0.0', { word: 'LOW' })
        )
      ),
      []
    ) as Verdict;
    expectPass(verdict);
    expect(verdict.notes).toEqual(['2 packages, 2 advisories below high']);
  });

  it.each([
    ['a score of 7.0', { score: '7.0' }],
    ['a score of 9.8', { score: '9.8', word: 'MODERATE' }],
    ['the word HIGH beside a lower score', { score: '6.0', word: 'HIGH' }],
    ['the word CRITICAL beside one', { score: '6.0', word: 'CRITICAL' }],
    ['the word CRITICAL alone', { word: 'CRITICAL' }],
    ['no rating at all', {}],
    ['a rating nobody knows', { word: 'UNKNOWN' }],
  ])('fails on %s', (_name, rating) => {
    expectFindings(
      gates.osvVerdict(outcome(1, osv(osvPackage('a', '1.0.0', rating))), []),
      [['GHSA-aaaa-bbbb-cccc', 'package-lock.json', 'a@1.0.0']]
    );
  });

  it('names the GHSA id of a group when it has one', () => {
    const ids = ['CVE-2026-1', 'GHSA-xxxx-yyyy-zzzz'];
    for (const [given, rule] of [
      [ids, 'GHSA-xxxx-yyyy-zzzz'],
      [['MAL-2026-1'], 'MAL-2026-1'],
    ] as [string[], string][]) {
      expectFindings(
        gates.osvVerdict(
          outcome(1, osv(osvPackage('a', '1.0.0', { score: '8', ids: given }))),
          []
        ),
        [[rule, 'package-lock.json', 'a@1.0.0']]
      );
    }
  });

  it('fails when no package was scanned, and when code and report disagree', () => {
    expectProblem(
      gates.osvVerdict(outcome(0, { results: [] }), []),
      'no package was scanned'
    );
    expectProblem(
      gates.osvVerdict(outcome(1, osv(osvPackage('a', '1.0.0'))), []),
      /disagree/
    );
    // Below the limit, so that only the disagreement can fail it.
    const low = osv(osvPackage('a', '1.0.0', { score: '3.0' }));
    expectProblem(gates.osvVerdict(outcome(0, low), []), /disagree/);
    const ungrouped = {
      ...osvPackage('a', '1.0.0', { score: '9' }),
      groups: [],
    };
    expect(gates.osvVerdict(outcome(1, osv(ungrouped)), []).problems).toContain(
      'a: vulnerabilities without a rating group'
    );
  });
});

describe('zizmor and actionlint', () => {
  it('pass when every workflow was read and nothing was found', () => {
    expectPass(gates.zizmorVerdict(zizmor(0, []), [WORKFLOW], []));
    expectPass(gates.actionlintVerdict(outcome(0, []), [WORKFLOW]));
  });

  it.each([10, 11, 12, 13, 14])(
    'zizmor fails on an unpinned action (exit code %i)',
    status => {
      expectFindings(
        gates.zizmorVerdict(
          zizmor(status, [zizmorFinding('unpinned-uses', 0)]),
          [WORKFLOW],
          []
        ),
        [['unpinned-uses', WORKFLOW, 'jobs.test.steps[0]']]
      );
    }
  );

  it('zizmor fails when a workflow was not read, or there is none', () => {
    const other = '.github/workflows/release.yml';
    expectProblem(
      gates.zizmorVerdict(zizmor(0, []), [WORKFLOW, other], []),
      `${other} was not scanned`
    );
    expectProblem(
      gates.zizmorVerdict(zizmor(0, []), [], []),
      'there is no workflow to scan'
    );
  });

  it('zizmor fails when the exit code and the report disagree', () => {
    expectProblem(
      gates.zizmorVerdict(zizmor(13, []), [WORKFLOW], []),
      /disagree/
    );
    const found = zizmor(0, [zizmorFinding('unpinned-uses', 0)]);
    expect(gates.zizmorVerdict(found, [WORKFLOW], []).problems).toEqual([
      'exit code and report disagree',
    ]);
  });

  it('actionlint fails on a finding, without a workflow, and on a disagreement', () => {
    const found = {
      kind: 'expression',
      filepath: WORKFLOW,
      line: 8,
      message: 'potentially untrusted',
    };
    expectFindings(gates.actionlintVerdict(outcome(1, [found]), [WORKFLOW]), [
      ['expression', WORKFLOW, 'line 8'],
    ]);
    expectProblem(gates.actionlintVerdict(outcome(0, []), []), /no workflow/);
    expectProblem(
      gates.actionlintVerdict(outcome(1, []), [WORKFLOW]),
      /disagree/
    );
    expect(
      gates.actionlintVerdict(outcome(0, [found]), [WORKFLOW]).problems
    ).toEqual(['exit code and report disagree']);
  });
});

describe('semgrep', () => {
  const tree = (result: Outcome, entries: unknown[] = []): Verdict =>
    gates.semgrepVerdict('semgrep-tree', result, ['src/a.ts'], entries);

  it('passes when every expected file was read and nothing was found', () => {
    const verdict = tree(semgrep([], ['src/a.ts', 'README.md']));
    expectPass(verdict);
    expect(verdict.notes).toEqual(['semgrep 1.179.0, 2 files']);
    expectPass(tree(semgrep([], ['src\\a.ts'])));
  });

  it('fails on a finding, although semgrep exits 0', () => {
    const verdict = tree(semgrep([semgrepResult('src/a.ts')], ['src/a.ts']));
    expectFindings(verdict, [['a.rule', 'src/a.ts', 'line 3']]);
    expect(verdict.findings[0]?.detail).toBe('ERROR: first line');
  });

  it('must have read all code, the configuration files and the workflows', () => {
    for (const file of [
      'src/core.ts',
      'src/__tests__/a.test.ts',
      'scripts/a.mjs',
      'bench/a.mjs',
      '.github/workflows/ci.yml',
      'jest.config.js',
      'eslint.config.ts',
      'a.cjs',
    ]) {
      expect([file, gates.isCode(file)]).toEqual([file, true]);
    }
    for (const file of ['README.md', 'package.json', 'docs/a.js', 'a.jsx']) {
      expect([file, gates.isCode(file)]).toEqual([file, false]);
    }
  });

  it('fails when a file was not read, and when there is none', () => {
    expectProblem(tree(semgrep([], ['README.md'])), 'src/a.ts was not scanned');
    expectProblem(
      gates.semgrepVerdict('semgrep-package', semgrep([], ['x']), []),
      'there is no file to scan'
    );
  });

  it('fails on an error inside the report and on a report of another version', () => {
    expectProblem(
      tree(
        semgrep([], ['src/a.ts'], {
          errors: [{ level: 'warn', message: 'Syntax error\nat 3' }],
        })
      ),
      'semgrep error: Syntax error'
    );
    expectProblem(
      tree(semgrep([], ['src/a.ts'], { version: '1.180.0' })),
      'the report comes from semgrep 1.180.0'
    );
  });

  it('fails when semgrep gave up analysing code, which its errors do not say', () => {
    const gaveUp = (file: string): Record<string, unknown> => ({
      time: {
        fixpoint_timeouts: [
          {
            severity: 'warn',
            message: `Fixpoint timeout at ${file}:1:0 [rules: 4, first: a.b]`,
            location: { path: file, start: { line: 1 } },
          },
        ],
      },
    });
    for (const file of ['src/a.ts', 'scripts/a.mjs', 'shipped/a.js']) {
      const verdict = gates.semgrepVerdict(
        'semgrep-tree',
        semgrep([], [file], gaveUp(file)),
        [file]
      ) as Verdict;
      expectProblem(verdict, /was not analysed completely \(4 rule/);
      expect(verdict.problems[0]).toContain(file);
    }
    // A very large suite runs out of time on every run. That is said, not hidden.
    const suite = 'src/__tests__/a.test.ts';
    const verdict = tree(semgrep([], ['src/a.ts', suite], gaveUp(suite)));
    expectPass(verdict);
    expect(verdict.notes).toContain(`${suite}: 4 rule(s) ran out of time`);
    expectProblem(
      tree(semgrep([], ['src/a.ts'], { time: {} })),
      'printed no report of the expected shape'
    );
  });

  it('says so when semgrep skipped a rule', () => {
    const verdict = tree(semgrep([], ['src/a.ts'], { skipped_rules: [{}] }));
    expectPass(verdict);
    expect(verdict.notes).toContain('1 rule(s) skipped');
  });
});

describe('the identity baseline', () => {
  const known = entry('unpinned-uses', WORKFLOW, 'jobs.test.steps[0]');
  const judge = (findings: unknown[], entries: unknown[]): Verdict =>
    gates.zizmorVerdict(
      zizmor(findings.length > 0 ? 14 : 0, findings),
      [WORKFLOW],
      entries
    );

  it('covers the finding it names', () => {
    const verdict = judge([zizmorFinding('unpinned-uses', 0)], [known]);
    expectPass(verdict);
    expect(verdict.notes).toContain('1 finding(s) covered by the baseline');
  });

  it('fails when a new finding replaces a baselined one, though the count is the same', () => {
    const verdict = judge([zizmorFinding('template-injection', 0)], [known]);
    expect(verdict.ok).toBe(false);
    expect(verdict.findings.map(({ rule }) => rule)).toEqual([
      'template-injection',
    ]);
    expect(verdict.problems).toHaveLength(1);
    expect(verdict.problems[0]).toMatch(/unpinned-uses.*remove it$/);
  });

  it.each([
    ['rule', zizmorFinding('artipacked', 0)],
    ['step', zizmorFinding('unpinned-uses', 1)],
    ['file', zizmorFinding('unpinned-uses', 0, '.github/workflows/b.yml')],
  ])('does not cover a finding that differs in its %s', (_what, other) => {
    const verdict = judge([zizmorFinding('unpinned-uses', 0), other], [known]);
    expect(verdict.ok).toBe(false);
    expect(verdict.problems).toEqual([]);
    expect(verdict.findings).toHaveLength(1);
  });

  it('covers one finding per entry, not every finding that looks the same', () => {
    const twice = [
      zizmorFinding('unpinned-uses', 0),
      zizmorFinding('unpinned-uses', 0),
    ];
    expect(judge(twice, [known]).findings).toHaveLength(1);
    expectPass(judge(twice, [known, known]));
  });

  it('fails on an entry that nothing needs any more', () => {
    expectProblem(judge([], [known]), /no longer reported: remove it$/);
  });

  it('is never consulted for the package that would be published', () => {
    const result = semgrep([semgrepResult('shipped/a.js')], ['shipped/a.js']);
    expect(
      gates.semgrepVerdict('semgrep-package', result, ['shipped/a.js']).findings
    ).toHaveLength(1);
  });

  describe('the file itself', () => {
    const file = (
      rest: Record<string, unknown> = {}
    ): Record<string, unknown> => ({
      'npm-audit': [],
      'osv-scanner': [],
      zizmor: [],
      semgrep: [],
      ...rest,
    });
    const check = (value: unknown, today = TODAY): Verdict =>
      gates.baselineVerdict(value, today);

    it('is empty today: no finding is allowed to pre-exist', () => {
      const real: unknown = JSON.parse(
        readFileSync(
          path.join(process.cwd(), 'scripts/security-baseline.json'),
          'utf8'
        )
      );
      expect(real).toEqual(file());
      expectPass(check(real));
    });

    it('accepts a complete entry up to and including its last day', () => {
      const value = file({ zizmor: [known] });
      expectPass(check(value, '2027-06-01'));
      expectProblem(
        check(value, '2027-06-02'),
        'zizmor[0]: expired on 2027-06-01'
      );
    });

    it.each(['rule', 'file', 'location', 'reason', 'date', 'expires'])(
      'refuses an entry without %s',
      field => {
        for (const value of [undefined, '', ' ', 5]) {
          expectProblem(
            check(file({ zizmor: [{ ...known, [field]: value }] })),
            `zizmor[0]: needs ${field}`
          );
        }
      }
    );

    it('refuses an entry that two judges did not approve', () => {
      for (const judges of [undefined, 'two', [], ['a'], ['a', 'a']]) {
        expectProblem(
          check(file({ zizmor: [{ ...known, judges }] })),
          /needs the two judges/
        );
      }
    });

    it('refuses a date that is none', () => {
      for (const expires of ['2027-02-30', '2027-13-01', 'never', '2027']) {
        expectProblem(
          check(file({ zizmor: [{ ...known, expires }] })),
          /must be YYYY-MM-DD$/
        );
      }
    });

    it('refuses a semgrep entry for code: code is fixed instead', () => {
      expectPass(check(file({ semgrep: [entry('r', WORKFLOW, 'line 3')] })));
      for (const place of ['src/a.ts', 'scripts/a.mjs', 'shipped/a.js']) {
        expectProblem(
          check(file({ semgrep: [entry('r', place, 'line 3')] })),
          /only a workflow finding/
        );
      }
    });

    it('refuses a file of another shape, a missing one and an unknown tool', () => {
      for (const value of [null, [], 'x']) {
        expectProblem(check(value), 'is not a JSON object');
      }
      expectProblem(check(file({ gitleaks: [] })), /exactly the keys/);
      expectProblem(check(file({ zizmor: {} })), 'zizmor: is not a list');
      expectProblem(check(file({ zizmor: ['x'] })), /is not an object/);
      const { zizmor: _left, ...rest } = file();
      expect(_left).toEqual([]);
      expect(check(rest).problems).toHaveLength(2);
    });
  });
});

describe('scanner configuration and package', () => {
  it.each([
    '.gitleaks.toml',
    'osv-scanner.toml',
    '.semgrepignore',
    'src/.semgrepignore',
    'zizmor.yml',
    '.github/zizmor.yaml',
    '.github/actionlint.yaml',
    '.github/actionlint.yml',
  ])('fails when %s exists, because it can hide a finding', file => {
    expectFindings(gates.scannerConfigVerdict(['README.md', file]), [
      ['suppression-file', file, '-'],
    ]);
  });

  it('passes on ordinary files, .gitleaksignore included', () => {
    expectProblem(gates.scannerConfigVerdict(null), /cannot be listed$/);
    expectPass(
      gates.scannerConfigVerdict([
        '.gitleaksignore',
        'src/zizmor.ts',
        '.github/workflows/actionlint-notes.yml',
      ])
    );
  });

  it('fails when a step of building the package failed, or it is empty', () => {
    const step = (name: string, result: Outcome): unknown => ({
      name,
      outcome: result,
    });
    const built = step('npm run build', outcome(0));
    expectPass(gates.packageVerdict([built], ['dist/index.js']));
    expectProblem(
      gates.packageVerdict(
        [step('npm run build', outcome(2, '', { stderr: 'TS1' })), built],
        ['dist/index.js']
      ),
      'npm run build failed with exit code 2: TS1'
    );
    expectProblem(
      gates.packageVerdict([built], ['README.md']),
      /holds no dist/
    );
  });
});

describe('the result of the whole run', () => {
  const passed = (): Verdict[] =>
    (gates.GATES as string[]).map(gate => ({
      gate,
      ok: true,
      problems: [],
      findings: [],
      notes: [],
    }));

  it('passes only when every gate reported once and passed', () => {
    expect(gates.overallVerdict(passed())).toEqual({
      ok: true,
      failed: [],
      problems: [],
    });
    expect(gates.overallVerdict([]).ok).toBe(false);
  });

  it.each(gates.GATES as string[])(
    'fails when %s fails, is left out or reports twice',
    gate => {
      const failing = passed().map(v =>
        v.gate === gate ? { ...v, ok: false } : v
      );
      expect(gates.overallVerdict(failing)).toEqual({
        ok: false,
        failed: [gate],
        problems: [],
      });
      const without = passed().filter(v => v.gate !== gate);
      expect(gates.overallVerdict(without)).toEqual({
        ok: false,
        failed: [],
        problems: [`${gate} did not report`],
      });
      const extra = passed().filter(v => v.gate === gate);
      expect(gates.overallVerdict([...passed(), ...extra]).ok).toBe(false);
    }
  );

  it('fails on a gate it does not know, and on a verdict that is not true', () => {
    const [first, ...rest] = passed();
    expect(
      gates.overallVerdict([...passed(), { ...first, gate: 'new' }]).problems
    ).toEqual(['new is unknown or reported twice']);
    expect(gates.overallVerdict([{ ...first, ok: 'yes' }, ...rest]).ok).toBe(
      false
    );
  });

  it('prints one line per gate and one per reason', () => {
    const verdict = gates.npmAuditVerdict(outcome(1, audit('high')), LOCKFILE, [
      entry('GHSA-gone', 'package-lock.json', 'x@1.0.0'),
    ]);
    const lines = gates.describeVerdict(verdict) as string[];
    expect(lines).toHaveLength(3);
    expect(lines[0]).toBe(
      'FAIL  npm-audit (2 affected packages: 2 high, 0 critical)'
    );
    expect(lines[1]).toContain('remove it');
    expect(lines[2]).toContain('GHSA-3g3m-2fjr-6pw4');
    expect(gates.describeVerdict(passed()[0])).toEqual(['PASS  tools']);
  });
});

describe('the command itself, on a machine without any of the tools', () => {
  it('reports every gate, fails, and cleans up', async () => {
    const root = mkdtempSync(path.join(tmpdir(), 'crypto-check-security-'));
    try {
      const temporary = path.join(root, 'tmp');
      const scripts = path.join(root, 'scripts');
      mkdirSync(temporary);
      mkdirSync(scripts);
      for (const name of [
        'check-security.mjs',
        'security-gates.mjs',
        'security-baseline.json',
      ]) {
        copyFileSync(
          path.join(process.cwd(), 'scripts', name),
          path.join(scripts, name)
        );
      }
      // Stands in for npm, so that nothing is built and no registry is asked.
      const npm = path.join(root, 'npm.js');
      writeFileSync(npm, 'process.exitCode = 1;');

      const { code, stdout } = await new Promise<{
        code: unknown;
        stdout: string;
      }>(resolve => {
        execFile(
          process.execPath,
          [path.join(scripts, 'check-security.mjs')],
          {
            cwd: root,
            env: {
              ...process.env,
              NODE_OPTIONS: '',
              PATH: path.join(root, 'nothing-here'),
              npm_execpath: npm,
              TMPDIR: temporary,
              TEMP: temporary,
              TMP: temporary,
            },
          },
          (error, out) => resolve({ code: error?.code ?? 0, stdout: out })
        );
      });

      expect(code).toBe(1);
      const lines = stdout
        .split('\n')
        .map(line => /^(PASS|FAIL) {2}(\S+)/.exec(line))
        .filter(match => match !== null)
        .map(([, result, gate]) => [gate, result]);
      // The baseline is the only gate that needs no tool.
      expect(lines).toEqual(
        (gates.GATES as string[]).map(gate => [
          gate,
          gate === 'baseline' ? 'PASS' : 'FAIL',
        ])
      );
      expect(stdout).toContain('Install: https://github.com/gitleaks/');
      expect(stdout).not.toContain('OK:');

      // The reports stay, the working copy does not.
      const left = readdirSync(temporary);
      expect(left).toHaveLength(1);
      const summary = JSON.parse(
        readFileSync(
          path.join(temporary, String(left[0]), 'summary.json'),
          'utf8'
        )
      ) as { ok: boolean; failed: string[] };
      expect(summary.ok).toBe(false);
      expect(summary.failed).toHaveLength(gates.GATES.length - 1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('README: REMOTE TEST EXECUTION GUIDE', () => {
  const README = readFileSync(path.join(process.cwd(), 'README.md'), 'utf8');
  const guide =
    /^## REMOTE TEST EXECUTION GUIDE\n([\s\S]*?)^## /m.exec(README)?.[1] ?? '';

  // Where the guide names a version of a tool: in what it downloads or installs.
  const INSTALLED: Record<string, RegExp> = {
    gitleaks:
      /gitleaks_(\d[\d.]*\d)_linux|gitleaks\/releases\/download\/v([\d.]+)\//g,
    'osv-scanner': /osv-scanner\/releases\/download\/v([\d.]+)\//g,
    semgrep: /semgrep==([\d.]+)/g,
    actionlint:
      /actionlint_(\d[\d.]*\d)_linux|actionlint\/releases\/download\/v([\d.]+)\//g,
    shellcheck:
      /shellcheck-v(\d[\d.]*\d)\.linux|shellcheck\/releases\/download\/v([\d.]+)\//g,
    zizmor: /zizmor (\d[\d.]*\d)/g,
  };

  it('covers every tool that check:security requires', () => {
    expect(Object.keys(INSTALLED)).toEqual(Object.keys(gates.TOOLS));
  });

  it.each(Object.keys(INSTALLED))(
    'installs %s at the version the gates require, and at no other',
    name => {
      const named = [...guide.matchAll(INSTALLED[name] as RegExp)].map(
        match => match[1] ?? match[2]
      );
      expect([...new Set(named)]).toEqual([gates.TOOLS[name].version]);
    }
  );

  it('installs semgrep with the command that a failed gate prints', () => {
    expect(guide.split('\n')).toContain(gates.TOOLS.semgrep.hint);
  });

  it('runs only npm scripts that exist', () => {
    const { scripts } = JSON.parse(
      readFileSync(path.join(process.cwd(), 'package.json'), 'utf8')
    ) as { scripts: Record<string, string> };
    const used = new Set(
      [...guide.matchAll(/npm run ([\w:-]+)/g)].map(match => String(match[1]))
    );
    for (const gate of [
      'verify',
      'test:coverage',
      'test:browser',
      'check:security',
    ]) {
      expect(used).toContain(gate);
    }
    expect([...used].filter(name => !(name in scripts))).toEqual([]);
  });
});
