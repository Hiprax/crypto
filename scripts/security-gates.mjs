/**
 * Pure logic of the SECURITY tier (`npm run check:security`): which tools it
 * needs, how each one is called, and what each one's output means.
 *
 * Nothing here touches the file system, the network, the clock or a process.
 * `check-security.mjs` does that and hands the results in, so that every
 * verdict can be tested on fixtures (`src/__tests__/security-gates.test.ts`).
 *
 * The rule behind every verdict is that a scanner's silence is not a pass.
 * Each of these was measured with the versions recorded below:
 *
 *   - `gitleaks git` outside a repository exits 0 and says "no leaks found".
 *   - `gitleaks dir` skips a file whose NAME contains `.br`, `.gz` and so on,
 *     because it takes it for an archive. `index.browser.js` is one.
 *   - `npm audit` reports 0 vulnerabilities, and `npm audit signatures` checks
 *     13 packages of 493, when `NODE_ENV=production` is set.
 *   - `npm audit` reports 0 vulnerabilities when npm's `offline` setting is on.
 *   - `npm audit signatures` checks what is installed, not what the lockfile
 *     names, and does not say how much that was.
 *   - `osv-scanner` drops whatever an `osv-scanner.toml` beside the lockfile
 *     tells it to drop.
 *   - `semgrep` exits 0 when it has findings, and when it gave up analysing a
 *     file, which only `time.fixpoint_timeouts` tells.
 *   - `actionlint` leaves out its shell checks when `shellcheck` is missing.
 *
 * So a verdict reads the report, checks that the exit code agrees with it, and
 * wants proof that the scanner looked at what it was given.
 */

/** Every tool, the one version its results were recorded with, and its source. */
export const TOOLS = {
  gitleaks: {
    version: '8.30.1',
    command: 'gitleaks',
    versionArgs: ['version'],
    pattern: /^v?(\d+\.\d+\.\d+)$/m,
    hint: 'https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1',
  },
  'osv-scanner': {
    version: '2.4.0',
    command: 'osv-scanner',
    versionArgs: ['--version'],
    pattern: /^osv-scanner version: (\d+\.\d+\.\d+)$/m,
    hint: 'https://github.com/google/osv-scanner/releases/tag/v2.4.0',
  },
  // Python 3.13: one of its dependencies has no ready-made build for 3.15, which
  // uv would choose, and compiling it needs a C compiler.
  semgrep: {
    version: '1.179.0',
    command: 'semgrep',
    versionArgs: ['--version'],
    pattern: /^(\d+\.\d+\.\d+)$/m,
    hint: 'uv tool install --python 3.13 semgrep==1.179.0',
  },
  actionlint: {
    version: '1.7.12',
    command: 'actionlint',
    versionArgs: ['-version'],
    pattern: /^v?(\d+\.\d+\.\d+)$/m,
    hint: 'https://github.com/rhysd/actionlint/releases/tag/v1.7.12',
  },
  shellcheck: {
    version: '0.11.0',
    command: 'shellcheck',
    versionArgs: ['--version'],
    pattern: /^version: (\d+\.\d+\.\d+)$/m,
    hint: 'https://github.com/koalaman/shellcheck/releases/tag/v0.11.0',
  },
  zizmor: {
    version: '1.33.1',
    command: 'uvx',
    versionArgs: ['zizmor@1.33.1', '--version'],
    pattern: /^zizmor (\d+\.\d+\.\d+)$/m,
    hint: 'uv from https://docs.astral.sh/uv/ (uvx then fetches zizmor 1.33.1)',
  },
};

/** The gates a complete run reports, each exactly once. */
export const GATES = [
  'tools',
  'scanner-config',
  'baseline',
  'package',
  'npm-audit',
  'npm-audit-prod',
  'npm-signatures',
  'gitleaks-history',
  'gitleaks-package',
  'osv-scanner',
  'zizmor',
  'actionlint',
  'semgrep-tree',
  'semgrep-package',
];

export const WORKFLOWS_DIR = '.github/workflows';

/** gitleaks uses 1 for "leaks" and for "failed"; this keeps the two apart. */
const LEAKS_FOUND = 10;

const SEMGREP_PACKS = [
  'p/javascript',
  'p/typescript',
  'p/nodejs',
  'p/secrets',
  'p/owasp-top-ten',
  'p/security-audit',
  'p/github-actions',
];

// These outrank NODE_ENV, the environment and every .npmrc.
const ONLINE = '--offline=false';
const EVERY_DEPENDENCY = [
  '--include=dev',
  '--include=optional',
  '--include=peer',
  ONLINE,
];

const gitleaksOptions = report => [
  '--redact',
  '--no-banner',
  '--no-color',
  '--ignore-gitleaks-allow',
  '--exit-code',
  String(LEAKS_FOUND),
  '--report-format',
  'json',
  '--report-path',
  report,
];

/** Argument lists. Paths come from the runner; nothing is ever a shell string. */
export const ARGS = {
  npmAudit: () => [
    'audit',
    '--audit-level=high',
    ...EVERY_DEPENDENCY,
    '--json',
  ],
  npmAuditProd: () => [
    'audit',
    '--omit=dev',
    '--include=optional',
    '--include=peer',
    ONLINE,
    '--json',
  ],
  npmSignatures: () => ['audit', 'signatures', ...EVERY_DEPENDENCY, '--json'],
  // `--text`: git shows no content for a file it takes for binary, and one NUL
  // byte is enough for that. `remerge` (git 2.36) shows what somebody added while
  // resolving a conflict, which git leaves out by default. `--platform none`: no
  // links in the report. To make them gitleaks parses the URL of the remote, and
  // it logs an error, which fails the gate, for an SSH alias such as `git@my_host:`.
  gitleaksHistory: report => [
    'git',
    '.',
    '--log-opts=--all --text --diff-merges=remerge',
    '--platform',
    'none',
    ...gitleaksOptions(report),
  ],
  gitleaksPackage: (directory, report) => [
    'dir',
    directory,
    ...gitleaksOptions(report),
  ],
  // `--config` names an empty file, so that no other one is looked for.
  osvScanner: (lockfile, emptyConfig) => [
    'scan',
    'source',
    '--offline-vulnerabilities',
    '--download-offline-databases',
    '--all-packages',
    '--config',
    emptyConfig,
    '-L',
    lockfile,
    '--format',
    'json',
  ],
  zizmor: () => [
    `zizmor@${TOOLS.zizmor.version}`,
    '--offline',
    '--no-config',
    '--no-ignores',
    '--strict-collection',
    '--format',
    'json',
    WORKFLOWS_DIR,
  ],
  actionlint: workflows => [
    '-pyflakes=',
    '-format',
    '{{json .}}',
    ...workflows,
  ],
  // The default of 5 seconds per rule and file is too short on a busy machine.
  // More than 4 threads are not faster, and more analyses run out of time.
  semgrep: target => [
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
    ...SEMGREP_PACKS.flatMap(pack => ['--config', pack]),
    target,
  ],
};

/** The environment without the variables that change what a scanner reports. */
export const cleanEnv = env =>
  Object.fromEntries(
    Object.entries(env).filter(
      ([name]) =>
        name !== 'NODE_ENV' &&
        name !== 'SHELLCHECK_OPTS' &&
        !/^(GITLEAKS|SEMGREP|ZIZMOR)_/.test(name)
    )
  );

/**
 * The name a published file is scanned under. gitleaks looks for an archive
 * extension anywhere in the name, so only the last dot is kept.
 */
export const neutralName = (index, file) => {
  const base = file.split('/').pop();
  const dot = base.lastIndexOf('.');
  const stem = dot > 0 ? base.slice(0, dot) : base;
  const extension = dot > 0 ? base.slice(dot) : '';
  const number = String(index).padStart(4, '0');
  return `${number}-${stem.replaceAll('.', '_')}${extension}`;
};

/** Code and workflows: the files of the repository semgrep must have read. */
export const isCode = file =>
  /^(src|scripts|bench|\.github)\/|^[^/]+\.[cm]?[jt]s$/.test(file);

const slashes = file => file.replaceAll('\\', '/').replace(/^\.\//, '');

const verdict = (gate, { problems = [], findings = [], notes = [] }) => ({
  gate,
  ok: problems.length === 0 && findings.length === 0,
  problems,
  findings,
  notes,
});

/** Why a command's output cannot be used, or null. */
const failure = (outcome, allowed) => {
  if (outcome.error) return `could not be started (${outcome.error})`;
  if (outcome.status === null) return 'was stopped before it finished';
  if (allowed.includes(outcome.status)) return null;
  const last = outcome.stderr.trim().split('\n').pop();
  return `failed with exit code ${outcome.status}${last ? `: ${last}` : ''}`;
};

const parse = text => {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
};

const isRecord = value =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const UNREADABLE = 'printed no report of the expected shape';

// ---------------------------------------------------------------------------
// Baseline
// ---------------------------------------------------------------------------

/** The tools that may have entries at all. gitleaks has `.gitleaksignore`. */
export const BASELINE_TOOLS = ['npm-audit', 'osv-scanner', 'zizmor', 'semgrep'];

const ENTRY_TEXT = ['rule', 'file', 'location', 'reason', 'date', 'expires'];

const isDate = value =>
  /^\d{4}-\d{2}-\d{2}$/.test(value) &&
  !Number.isNaN(Date.parse(value)) &&
  new Date(value).toISOString().startsWith(value);

/** Checks `security-baseline.json`. `today` is an ISO date (YYYY-MM-DD). */
export const baselineVerdict = (baseline, today) => {
  const problems = [];
  if (!isRecord(baseline)) {
    return verdict('baseline', { problems: ['is not a JSON object'] });
  }
  if (
    Object.keys(baseline).sort().join() !== [...BASELINE_TOOLS].sort().join()
  ) {
    problems.push(`must have exactly the keys ${BASELINE_TOOLS.join(', ')}`);
  }
  for (const tool of BASELINE_TOOLS) {
    const entries = baseline[tool];
    if (!Array.isArray(entries)) {
      problems.push(`${tool}: is not a list`);
      continue;
    }
    entries.forEach((entry, index) => {
      const at = `${tool}[${index}]`;
      if (!isRecord(entry)) {
        problems.push(`${at}: is not an object`);
        return;
      }
      const empty = ENTRY_TEXT.filter(
        key => typeof entry[key] !== 'string' || entry[key].trim() === ''
      );
      if (empty.length > 0) {
        problems.push(`${at}: needs ${empty.join(', ')}`);
        return;
      }
      if (!Array.isArray(entry.judges) || new Set(entry.judges).size < 2) {
        problems.push(`${at}: needs the two judges who approved it`);
      }
      if (!isDate(entry.date) || !isDate(entry.expires)) {
        problems.push(`${at}: date and expires must be YYYY-MM-DD`);
      } else if (entry.expires < today) {
        problems.push(`${at}: expired on ${entry.expires}`);
      }
      // Code is fixed, never baselined.
      if (tool === 'semgrep' && !entry.file.startsWith(`${WORKFLOWS_DIR}/`)) {
        problems.push(`${at}: only a workflow finding may have an entry`);
      }
    });
  }
  return verdict('baseline', { problems });
};

const identity = ({ rule, file, location }) =>
  JSON.stringify([rule, file, location]);

/**
 * Takes the baselined findings out. One entry covers one finding, so a second
 * finding of the same identity stays; and an entry that covers nothing is a
 * problem, so the file can only shrink.
 */
const withBaseline = (gate, findings, entries, rest = {}) => {
  const open = entries.map(identity);
  const outside = findings.filter(finding => {
    const index = open.indexOf(identity(finding));
    if (index === -1) return true;
    open.splice(index, 1);
    return false;
  });
  const problems = [
    ...(rest.problems ?? []),
    ...open.map(
      entry => `baseline entry ${entry} is no longer reported: remove it`
    ),
  ];
  const covered = findings.length - outside.length;
  const notes = [
    ...(rest.notes ?? []),
    ...(covered > 0 ? [`${covered} finding(s) covered by the baseline`] : []),
  ];
  return verdict(gate, { problems, findings: outside, notes });
};

// ---------------------------------------------------------------------------
// Before the scanners
// ---------------------------------------------------------------------------

/** `outcomes` maps each name in TOOLS to the outcome of its version command. */
export const toolsVerdict = outcomes => {
  const problems = [];
  const notes = [];
  for (const [name, tool] of Object.entries(TOOLS)) {
    const outcome = outcomes[name];
    const why = outcome ? failure(outcome, [0]) : 'was not asked';
    if (why) {
      problems.push(
        `${name} ${tool.version} is required, but \`${tool.command}\` ${why}. Install: ${tool.hint}`
      );
      continue;
    }
    const found = tool.pattern.exec(outcome.stdout)?.[1];
    if (found === tool.version) {
      notes.push(`${name} ${found}`);
    } else {
      problems.push(
        `${name} is ${found ?? 'of an unknown version'}, but the results are recorded for ${tool.version}: ` +
          're-baseline deliberately (read what the new version reports, then change TOOLS)'
      );
    }
  }
  return verdict('tools', { problems, notes });
};

/** Files that tell a scanner to leave something out, wherever they are. */
const SUPPRESSION_FILES =
  /(^|\/)(\.gitleaks\.toml|osv-scanner\.toml|\.semgrepignore|zizmor\.ya?ml|actionlint\.ya?ml)$/;

/** `files` is null when they could not be listed. */
export const scannerConfigVerdict = files =>
  verdict('scanner-config', {
    problems: files ? [] : ['the files of the repository cannot be listed'],
    findings: (files ?? [])
      .map(slashes)
      .filter(file => SUPPRESSION_FILES.test(file))
      .map(file => ({
        rule: 'suppression-file',
        file,
        location: '-',
        detail: 'can hide findings from a scanner',
      })),
  });

/** `steps` lists the build, pack and unpack commands with their outcomes. */
export const packageVerdict = (steps, files) => {
  const problems = steps
    .map(({ name, outcome }) => [name, failure(outcome, [0])])
    .filter(([, why]) => why !== null)
    .map(([name, why]) => `${name} ${why}`);
  if (problems.length === 0 && !files.some(f => f.startsWith('dist/'))) {
    problems.push('the package holds no dist/ file');
  }
  return verdict('package', { problems, notes: [`${files.length} files`] });
};

// ---------------------------------------------------------------------------
// npm
// ---------------------------------------------------------------------------

const HARMLESS = ['info', 'low', 'moderate'];

const isAudit = report =>
  isRecord(report) &&
  report.auditReportVersion === 2 &&
  isRecord(report.vulnerabilities) &&
  Number.isInteger(report.metadata?.vulnerabilities?.total) &&
  report.metadata.dependencies?.total > 0;

/** Every advisory of high or critical (or unknown) severity, per version. */
const auditFindings = (report, lockfile) => {
  const found = new Map();
  for (const [name, entry] of Object.entries(report.vulnerabilities)) {
    for (const advisory of entry.via) {
      // A string only names the package the problem comes from.
      if (typeof advisory === 'string') continue;
      if (HARMLESS.includes(advisory.severity)) continue;
      const rule =
        /GHSA(-[0-9a-z]{4}){3}/.exec(advisory.url)?.[0] ??
        String(advisory.source);
      for (const node of entry.nodes) {
        const version = lockfile.packages?.[node]?.version ?? 'unknown';
        const finding = {
          rule,
          file: 'package-lock.json',
          location: `${name}@${version}`,
          detail: `${advisory.severity}: ${advisory.title}`,
        };
        found.set(identity(finding), finding);
      }
    }
  }
  return [...found.values()];
};

export const npmAuditVerdict = (outcome, lockfile, entries) => {
  const gate = 'npm-audit';
  const why = failure(outcome, [0, 1]);
  if (why) return verdict(gate, { problems: [`npm audit ${why}`] });
  const report = parse(outcome.stdout);
  if (!isAudit(report)) return verdict(gate, { problems: [UNREADABLE] });

  const findings = auditFindings(report, lockfile);
  const counts = report.metadata.vulnerabilities;
  const problems = [];
  if (
    findings.length === 0 &&
    (outcome.status !== 0 || counts.high > 0 || counts.critical > 0)
  ) {
    problems.push('counts a high or critical vulnerability but names none');
  }
  return withBaseline(gate, findings, entries, {
    problems,
    notes: [
      `${counts.total} affected packages: ${counts.high} high, ${counts.critical} critical`,
    ],
  });
};

export const npmAuditProdVerdict = outcome => {
  const gate = 'npm-audit-prod';
  const why = failure(outcome, [0, 1]);
  if (why) return verdict(gate, { problems: [`npm audit ${why}`] });
  const report = parse(outcome.stdout);
  if (!isAudit(report)) return verdict(gate, { problems: [UNREADABLE] });

  const findings = Object.entries(report.vulnerabilities).map(
    ([name, entry]) => ({
      rule: 'vulnerable-dependency',
      file: 'package-lock.json',
      location: name,
      detail: `${entry.severity}: ${entry.range}`,
    })
  );
  const { total } = report.metadata.vulnerabilities;
  const problems =
    findings.length === 0 && (total !== 0 || outcome.status !== 0)
      ? ['counts a vulnerability but names none']
      : [];
  return verdict(gate, { problems, findings });
};

/** npm's own reading of `os`, `cpu` and `libc`: `!x` excludes x. */
const admits = (list, value) => {
  if (list === undefined || list.includes(value)) return true;
  return (
    !list.includes(`!${value}`) && list.every(item => item.startsWith('!'))
  );
};

/**
 * Where `node_modules` differs from the lockfile. `host` is `{ os, cpu, libc }`.
 * A locked package may be absent if it is optional and made for another
 * platform; what only such a package needs is then not looked for.
 */
const installationDrift = (lockfile, installed, host) => {
  const locked = lockfile.packages;
  const drift = new Set();
  for (const [place, { version }] of Object.entries(installed.packages)) {
    if (locked[place]?.version !== version) drift.add(place);
  }
  // The copy that `from` would load: its own, or that of the nearest folder up.
  const target = (from, name) => {
    const folders = from === '' ? [] : from.split('/node_modules/');
    for (let depth = folders.length; depth >= 0; depth -= 1) {
      const place = [...folders.slice(0, depth), name].join('/node_modules/');
      const key = depth === 0 ? `node_modules/${name}` : place;
      if (locked[key]) return key;
    }
    return null;
  };
  for (const place of ['', ...Object.keys(installed.packages)]) {
    const wanted = locked[place] ?? {};
    for (const name of Object.keys({
      ...wanted.dependencies,
      ...wanted.devDependencies,
      ...wanted.optionalDependencies,
      ...wanted.peerDependencies,
    })) {
      const needed = target(place, name);
      if (needed === null || installed.packages[needed]) continue;
      const { optional, os, cpu, libc } = locked[needed];
      const fits =
        admits(os, host.os) && admits(cpu, host.cpu) && admits(libc, host.libc);
      if (fits || !optional) drift.add(needed);
    }
  }
  return [...drift].map(place => place.replace(/^node_modules\//, '')).sort();
};

/** `installed` is `node_modules/.package-lock.json`, npm's record of the tree. */
export const npmSignaturesVerdict = (outcome, lockfile, installed, host) => {
  const gate = 'npm-signatures';
  const why = failure(outcome, [0, 1]);
  const report = parse(outcome.stdout);
  if (why) return verdict(gate, { problems: [`npm audit signatures ${why}`] });
  if (!Array.isArray(report?.invalid) || !Array.isArray(report?.missing)) {
    return verdict(gate, { problems: [UNREADABLE] });
  }
  const findings = ['invalid', 'missing'].flatMap(kind =>
    report[kind].map(entry => ({
      rule: `${kind}-signature`,
      file: 'package-lock.json',
      location: `${entry.name}@${entry.version}`,
      detail: entry.registry ?? '',
    }))
  );
  const problems =
    findings.length === 0 && outcome.status !== 0
      ? [`failed with exit code ${outcome.status} but names no package`]
      : [];
  if (!isRecord(lockfile?.packages) || !isRecord(installed?.packages)) {
    problems.push('what is installed cannot be compared with the lockfile');
    return verdict(gate, { problems, findings });
  }
  const count = Object.keys(installed.packages).length;
  const drift = installationDrift(lockfile, installed, host);
  if (count === 0) problems.push('no package is installed');
  if (drift.length > 0) {
    problems.push(
      `node_modules is not what the lockfile names, so run \`npm ci\`: ${drift.slice(0, 5).join(', ')}` +
        (drift.length > 5 ? ` and ${drift.length - 5} more` : '')
    );
  }
  return verdict(gate, { problems, findings, notes: [`${count} packages`] });
};

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

/** `outcome.report` is the text of the file named by `--report-path`. */
const readGitleaks = outcome => {
  const why = failure(outcome, [0, LEAKS_FOUND]);
  if (why) return { problems: [`gitleaks ${why}`] };
  const leaks = parse(outcome.report ?? '');
  if (!Array.isArray(leaks)) return { problems: [UNREADABLE] };
  const problems = [];
  if (leaks.length > 0 !== (outcome.status === LEAKS_FOUND)) {
    problems.push('exit code and report disagree');
  }
  if (/\bERR\b|partial scan/.test(outcome.stderr)) {
    problems.push('gitleaks reported an error, so part was not scanned');
  }
  return { problems, leaks };
};

/** `ignoreFile` is the text of `.gitleaksignore`, only to say what it holds. */
export const gitleaksHistoryVerdict = (outcome, { shallow, ignoreFile }) => {
  const gate = 'gitleaks-history';
  const { problems, leaks = [] } = readGitleaks(outcome);
  const commits = Number(/(\d+) commits scanned/.exec(outcome.stderr)?.[1]);
  if (problems.length === 0 && !(commits > 0)) {
    problems.push('no commit was scanned');
  }
  const ignored = ignoreFile
    .split('\n')
    .filter(line => /^[^#\s]/.test(line.trim())).length;
  if (shallow !== false) {
    problems.push('the clone is shallow, so its history is incomplete');
  }
  return verdict(gate, {
    problems,
    findings: leaks.map(leak => ({
      rule: leak.RuleID,
      file: leak.File,
      location: `${leak.Commit}:${leak.StartLine}`,
      detail: `fingerprint ${leak.Fingerprint}`,
    })),
    notes: [
      `${commits || 0} commits`,
      `entries in .gitleaksignore: ${ignored}`,
    ],
  });
};

/** `names` maps each neutral name to the published path; `bytes` is their size. */
export const gitleaksPackageVerdict = (outcome, { names, bytes }) => {
  const gate = 'gitleaks-package';
  const { problems, leaks = [] } = readGitleaks(outcome);
  const scanned = Number(/scanned ~(\d+) bytes/.exec(outcome.stderr)?.[1]);
  if (problems.length === 0 && !(bytes > 0 && scanned >= bytes)) {
    problems.push(
      `only ${scanned || 0} of ${bytes} bytes were scanned: a file was skipped`
    );
  }
  return verdict(gate, {
    problems,
    findings: leaks.map(leak => {
      const name = slashes(leak.File).split('/').pop();
      return {
        rule: leak.RuleID,
        file: names[name] ?? leak.File,
        location: `line ${leak.StartLine}`,
        detail: 'in a file that would be published',
      };
    }),
    notes: [`${Object.keys(names).length} files, ${scanned || 0} bytes`],
  });
};

// ---------------------------------------------------------------------------
// osv-scanner
// ---------------------------------------------------------------------------

/** High, critical, or not rated at all (as reports of malware often are). */
const isSevere = (group, vulnerabilities) => {
  const score = Number.parseFloat(group.max_severity);
  const words = vulnerabilities
    .filter(({ id }) => group.ids.includes(id))
    .map(v => String(v.database_specific?.severity ?? '').toLowerCase());
  if (score >= 7 || words.includes('high') || words.includes('critical')) {
    return true;
  }
  return Number.isNaN(score) && !words.some(word => HARMLESS.includes(word));
};

export const osvVerdict = (outcome, entries) => {
  const gate = 'osv-scanner';
  const why = failure(outcome, [0, 1]);
  if (why) return verdict(gate, { problems: [`osv-scanner ${why}`] });
  const report = parse(outcome.stdout);
  if (!Array.isArray(report?.results)) {
    return verdict(gate, { problems: [UNREADABLE] });
  }
  const packages = report.results.flatMap(result => result.packages ?? []);
  const problems = [];
  if (packages.length === 0) problems.push('no package was scanned');

  const findings = [];
  let rated = 0;
  for (const { package: pkg, groups, vulnerabilities } of packages) {
    if ((vulnerabilities?.length ?? 0) > 0 && !(groups?.length > 0)) {
      problems.push(`${pkg.name}: vulnerabilities without a rating group`);
    }
    for (const group of groups ?? []) {
      rated += 1;
      if (!isSevere(group, vulnerabilities ?? [])) continue;
      findings.push({
        rule: group.ids.find(id => id.startsWith('GHSA-')) ?? group.ids[0],
        file: 'package-lock.json',
        location: `${pkg.name}@${pkg.version}`,
        detail: `severity ${group.max_severity || 'unknown'}`,
      });
    }
  }
  if (rated > 0 !== (outcome.status === 1)) {
    problems.push('exit code and report disagree');
  }
  return withBaseline(gate, findings, entries, {
    problems,
    notes: [
      `${packages.length} packages, ${rated - findings.length} advisories below high`,
    ],
  });
};

// ---------------------------------------------------------------------------
// Workflows
// ---------------------------------------------------------------------------

/** `[{Key:'jobs'},{Key:'a'},{Index:0}]` -> `jobs.a[0]` */
const routeText = route =>
  route
    .map(part => ('Index' in part ? `[${part.Index}]` : `.${part.Key}`))
    .join('')
    .replace(/^\./, '') || '-';

export const zizmorVerdict = (outcome, workflows, entries) => {
  const gate = 'zizmor';
  const why = failure(outcome, [0, 10, 11, 12, 13, 14]);
  if (why) return verdict(gate, { problems: [`zizmor ${why}`] });
  const report = parse(outcome.stdout);
  if (!Array.isArray(report)) return verdict(gate, { problems: [UNREADABLE] });

  const problems = [];
  if (report.length > 0 !== outcome.status >= 10) {
    problems.push('exit code and report disagree');
  }
  const completed = outcome.stderr
    .split('\n')
    .map(line => slashes(/completed (\S+)\s*$/.exec(line)?.[1] ?? ''));
  if (workflows.length === 0) problems.push('there is no workflow to scan');
  for (const file of workflows) {
    if (!completed.includes(file)) problems.push(`${file} was not scanned`);
  }
  const findings = report.map(({ ident, desc, determinations, locations }) => {
    const { symbolic } =
      locations.find(l => l.symbolic.kind === 'Primary') ?? locations[0];
    return {
      rule: ident,
      file: slashes(symbolic.key.Local?.verbatim_path ?? 'unknown'),
      location: routeText(symbolic.route.route),
      detail: `${determinations.severity}: ${desc}`,
    };
  });
  return withBaseline(gate, findings, entries, {
    problems,
    notes: [`${workflows.length} workflows`],
  });
};

export const actionlintVerdict = (outcome, workflows) => {
  const gate = 'actionlint';
  const why = failure(outcome, [0, 1]);
  if (why) return verdict(gate, { problems: [`actionlint ${why}`] });
  const report = parse(outcome.stdout);
  if (!Array.isArray(report)) return verdict(gate, { problems: [UNREADABLE] });

  const problems = [];
  if (report.length > 0 !== (outcome.status === 1)) {
    problems.push('exit code and report disagree');
  }
  if (workflows.length === 0) problems.push('there is no workflow to scan');
  return verdict(gate, {
    problems,
    findings: report.map(({ kind, filepath, line, message }) => ({
      rule: kind,
      file: slashes(filepath),
      location: `line ${line}`,
      detail: message,
    })),
    notes: [`${workflows.length} workflows`],
  });
};

// ---------------------------------------------------------------------------
// semgrep
// ---------------------------------------------------------------------------

const TEST_FILE = /^src\/__tests__\//;

/**
 * `expected` lists the files that must have been read. `entries` is given for
 * the tree only: a finding in the package has no baseline.
 */
export const semgrepVerdict = (gate, outcome, expected, entries = []) => {
  const why = failure(outcome, [0]);
  if (why) return verdict(gate, { problems: [`semgrep ${why}`] });
  const report = parse(outcome.stdout);
  if (
    !Array.isArray(report?.results) ||
    !Array.isArray(report.errors) ||
    !Array.isArray(report.paths?.scanned) ||
    !Array.isArray(report.time?.fixpoint_timeouts)
  ) {
    return verdict(gate, { problems: [UNREADABLE] });
  }
  const problems = report.errors.map(
    error => `semgrep error: ${String(error.message).split('\n')[0]}`
  );
  if (report.version !== TOOLS.semgrep.version) {
    problems.push(`the report comes from semgrep ${report.version}`);
  }
  const scanned = new Set(report.paths.scanned.map(slashes));
  if (expected.length === 0) problems.push('there is no file to scan');
  for (const file of expected) {
    if (!scanned.has(file)) problems.push(`${file} was not scanned`);
  }
  // Data-flow rules that ran out of time on a file. A very large test file does
  // so on every run, so those are only named; anywhere else it is a failure.
  const incomplete = report.time.fixpoint_timeouts.map(
    ({ location, message }) => ({
      file: slashes(location.path),
      rules: /\[rules: (\d+)/.exec(message)?.[1] ?? 'some',
    })
  );
  const inTests = incomplete.filter(({ file }) => TEST_FILE.test(file));
  for (const { file, rules } of incomplete) {
    if (TEST_FILE.test(file)) continue;
    problems.push(
      `${file} was not analysed completely (${rules} rule(s) ran out of time): ` +
        'run it again when the machine is less busy'
    );
  }
  const findings = report.results.map(result => ({
    rule: result.check_id,
    file: slashes(result.path),
    location: `line ${result.start.line}`,
    detail: `${result.extra.severity}: ${result.extra.message.split('\n')[0]}`,
  }));
  const skipped = report.skipped_rules?.length ?? 0;
  return withBaseline(gate, findings, entries, {
    problems,
    notes: [
      `semgrep ${report.version}, ${scanned.size} files`,
      ...(skipped > 0 ? [`${skipped} rule(s) skipped`] : []),
      ...inTests.map(
        ({ file, rules }) => `${file}: ${rules} rule(s) ran out of time`
      ),
    ],
  });
};

// ---------------------------------------------------------------------------
// Result
// ---------------------------------------------------------------------------

/** Passes only when every gate in GATES reported once, and each one passed. */
export const overallVerdict = verdicts => {
  const names = verdicts.map(({ gate }) => gate);
  const problems = [
    ...GATES.filter(gate => !names.includes(gate)).map(
      gate => `${gate} did not report`
    ),
    ...names
      .filter((n, i) => !GATES.includes(n) || names.indexOf(n) !== i)
      .map(name => `${name} is unknown or reported twice`),
  ];
  const failed = verdicts.filter(({ ok }) => ok !== true).map(v => v.gate);
  return { ok: problems.length === 0 && failed.length === 0, failed, problems };
};

/** One line for the verdict, and one for each thing that made it fail. */
export const describeVerdict = ({ gate, ok, problems, findings, notes }) => [
  `${ok ? 'PASS' : 'FAIL'}  ${gate}${notes.length > 0 ? ` (${notes.join('; ')})` : ''}`,
  ...problems.map(problem => `        ${problem}`),
  ...findings.map(
    ({ rule, file, location, detail }) =>
      `        ${rule}  ${file}  ${location}  ${detail}`
  ),
];
