#!/usr/bin/env node
/**
 * The SECURITY tier: runs every security scanner of this project once. It
 * fails on a high or critical advisory (on any advisory in what a consumer
 * installs), on a secret, on a finding in a workflow or in the code, and if a
 * scanner is missing, has another version than the recorded one, or did not
 * look at what it was given. Lower advisories are counted, not failed.
 *
 *   npm run check:security
 *
 * This file only runs commands and reads files. What to call and what the
 * output means is in `security-gates.mjs`, which is tested.
 *
 * It needs the network (npm registry, OSV database, semgrep rules, the first
 * download of zizmor) and tools that `npm ci` does not install, so it is not
 * part of `verify`, `prepublishOnly` or any workflow. It builds first, because
 * it scans the package that would be published. The reports stay in a new
 * temporary directory, whose path is printed; found secrets are redacted.
 */
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as gates from './security-gates.mjs';

const TAG = '[check:security]';
const COMMAND_TIMEOUT_MS = 5 * 60 * 1000;
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const env = gates.cleanEnv(process.env);
const today = new Date().toISOString().slice(0, 10);

// On Linux a package can be made for one C library only.
const libc = process.report.getReport().header.glibcVersionRuntime
  ? 'glibc'
  : 'musl';
const host = { os: process.platform, cpu: process.arch, libc };

const reports = fs.mkdtempSync(path.join(os.tmpdir(), 'crypto-security-'));
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'crypto-security-work-'));

/** Runs one command without a shell. Never rejects: a failure is an outcome. */
const run = (command, args, cwd = root) =>
  new Promise(resolve => {
    const child = execFile(
      command,
      args,
      {
        cwd,
        env,
        encoding: 'utf8',
        maxBuffer: 256 * 1024 * 1024,
        timeout: COMMAND_TIMEOUT_MS,
      },
      (error, stdout, stderr) => {
        const status = error ? error.code : 0;
        resolve({
          // A string (`ENOENT`, a full buffer) is not an exit code.
          status: typeof status === 'number' ? status : null,
          error: typeof status === 'string' ? status : undefined,
          stdout,
          stderr,
        });
      }
    );
    child.stdin?.end();
  });

// `npm run` names npm's own entry point, so no `npm.cmd` and no shell on Windows.
const npmCli = process.env['npm_execpath'];
const npm = args =>
  npmCli?.endsWith('.js')
    ? run(process.execPath, [npmCli, ...args])
    : run('npm', args);

const save = (name, outcome) => {
  fs.writeFileSync(path.join(reports, `${name}.json`), outcome.stdout);
  fs.writeFileSync(path.join(reports, `${name}.log`), outcome.stderr);
  return outcome;
};

const readJson = file => {
  try {
    return JSON.parse(fs.readFileSync(path.join(root, file), 'utf8'));
  } catch {
    return null;
  }
};

const filesUnder = directory =>
  fs
    .readdirSync(directory, { recursive: true, withFileTypes: true })
    .filter(entry => !entry.isDirectory())
    .map(entry =>
      path
        .relative(directory, path.join(entry.parentPath, entry.name))
        .replaceAll('\\', '/')
    )
    .sort();

/** The files of the repository, or null if git does not answer. */
const listFiles = async (...options) => {
  const outcome = await run('git', ['ls-files', '-z', '--cached', ...options]);
  if (outcome.status !== 0) return null;
  return [...new Set(outcome.stdout.split('\0'))].filter(
    file => file !== '' && fs.existsSync(path.join(root, file))
  );
};

/** Builds, packs and unpacks; copies the files out under neutral names. */
const preparePackage = async () => {
  const unpacked = path.join(work, 'unpacked');
  const neutral = path.join(work, 'neutral');
  const shipped = path.join(work, 'semgrep', 'shipped');
  for (const directory of [unpacked, neutral, shipped]) {
    fs.mkdirSync(directory, { recursive: true });
  }

  const steps = [
    { name: 'npm run build', outcome: await npm(['run', 'build']) },
    {
      name: 'npm pack',
      outcome: await npm([
        'pack',
        '--ignore-scripts',
        '--pack-destination',
        work,
      ]),
    },
  ];
  const tarball = fs.readdirSync(work).find(name => name.endsWith('.tgz'));
  steps.push({
    name: 'tar',
    outcome: await run(
      'tar',
      ['-xzf', tarball ?? 'no-tarball.tgz', '-C', 'unpacked'],
      work
    ),
  });

  const directory = path.join(unpacked, 'package');
  const files = fs.existsSync(directory) ? filesUnder(directory) : [];
  const names = {};
  let bytes = 0;
  files.forEach((file, index) => {
    const source = path.join(directory, file);
    const name = gates.neutralName(index, file);
    names[name] = file;
    bytes += fs.statSync(source).size;
    fs.copyFileSync(source, path.join(neutral, name));
  });
  if (files.some(file => file.startsWith('dist/'))) {
    fs.cpSync(path.join(directory, 'dist'), shipped, { recursive: true });
  }
  return { steps, files, names, bytes, neutral, shipped };
};

const gitleaks = async (name, args) => {
  const report = path.join(reports, `${name}.json`);
  const outcome = await run('gitleaks', args(report));
  fs.writeFileSync(path.join(reports, `${name}.log`), outcome.stderr);
  return {
    ...outcome,
    report: fs.existsSync(report) ? fs.readFileSync(report, 'utf8') : '',
  };
};

/**
 * npm's record of what is installed, without the packages whose folder is gone:
 * npm skips those silently when it checks signatures.
 */
const readInstalled = () => {
  const record = readJson('node_modules/.package-lock.json');
  if (!record?.packages) return null;
  return {
    packages: Object.fromEntries(
      Object.entries(record.packages).filter(([place]) =>
        fs.existsSync(path.join(root, place, 'package.json'))
      )
    ),
  };
};

const main = async () => {
  const started = Date.now();
  const packed = await preparePackage();
  const files = (await listFiles('--others', '--exclude-standard')) ?? [];
  const everyFile = await listFiles('--others', '--exclude=node_modules');
  const workflows = files.filter(
    file => file.startsWith(`${gates.WORKFLOWS_DIR}/`) && /\.ya?ml$/.test(file)
  );
  const baseline = readJson('scripts/security-baseline.json');
  const entries = tool =>
    Array.isArray(baseline?.[tool]) ? baseline[tool] : [];
  const { ARGS, TOOLS } = gates;

  const checks = {
    tools: async () => {
      const outcomes = await Promise.all(
        Object.entries(TOOLS).map(async ([name, { command, versionArgs }]) => [
          name,
          await run(command, versionArgs),
        ])
      );
      return gates.toolsVerdict(Object.fromEntries(outcomes));
    },
    'scanner-config': () => gates.scannerConfigVerdict(everyFile),
    baseline: () => gates.baselineVerdict(baseline, today),
    package: () => gates.packageVerdict(packed.steps, packed.files),
    'npm-audit': async () =>
      gates.npmAuditVerdict(
        save('npm-audit', await npm(ARGS.npmAudit())),
        readJson('package-lock.json') ?? {},
        entries('npm-audit')
      ),
    'npm-audit-prod': async () =>
      gates.npmAuditProdVerdict(
        save('npm-audit-prod', await npm(ARGS.npmAuditProd()))
      ),
    'npm-signatures': async () =>
      gates.npmSignaturesVerdict(
        save('npm-signatures', await npm(ARGS.npmSignatures())),
        readJson('package-lock.json'),
        readInstalled(),
        host
      ),
    'gitleaks-history': async () => {
      const [outcome, shallow] = await Promise.all([
        gitleaks('gitleaks-history', ARGS.gitleaksHistory),
        run('git', ['rev-parse', '--is-shallow-repository']),
      ]);
      return gates.gitleaksHistoryVerdict(outcome, {
        shallow: shallow.stdout.trim() !== 'false',
        ignoreFile: fs.readFileSync(path.join(root, '.gitleaksignore'), 'utf8'),
      });
    },
    'gitleaks-package': async () =>
      gates.gitleaksPackageVerdict(
        await gitleaks('gitleaks-package', report =>
          ARGS.gitleaksPackage(packed.neutral, report)
        ),
        packed
      ),
    'osv-scanner': async () => {
      const emptyConfig = path.join(work, 'empty.toml');
      fs.writeFileSync(emptyConfig, '');
      return gates.osvVerdict(
        save(
          'osv-scanner',
          await run(
            'osv-scanner',
            ARGS.osvScanner('package-lock.json', emptyConfig)
          )
        ),
        entries('osv-scanner')
      );
    },
    zizmor: async () =>
      gates.zizmorVerdict(
        save('zizmor', await run('uvx', ARGS.zizmor())),
        workflows,
        entries('zizmor')
      ),
    actionlint: async () =>
      gates.actionlintVerdict(
        save('actionlint', await run('actionlint', ARGS.actionlint(workflows))),
        workflows
      ),
    'semgrep-tree': async () =>
      gates.semgrepVerdict(
        'semgrep-tree',
        save('semgrep-tree', await run('semgrep', ARGS.semgrep('.'))),
        files.filter(gates.isCode),
        entries('semgrep')
      ),
    'semgrep-package': async () =>
      gates.semgrepVerdict(
        'semgrep-package',
        save(
          'semgrep-package',
          await run(
            'semgrep',
            ARGS.semgrep('shipped'),
            path.dirname(packed.shipped)
          )
        ),
        filesUnder(packed.shipped).map(file => `shipped/${file}`)
      ),
  };

  // All at once: they do not depend on each other, and one that fails or
  // throws must not keep the others from reporting.
  const verdicts = await Promise.all(
    Object.entries(checks).map(async ([gate, check]) => {
      const start = Date.now();
      let verdict;
      try {
        verdict = await check();
      } catch (error) {
        verdict = {
          gate,
          ok: false,
          problems: [`could not be judged: ${error}`],
          findings: [],
          notes: [],
        };
      }
      return { ...verdict, seconds: (Date.now() - start) / 1000 };
    })
  );

  const result = gates.overallVerdict(verdicts);
  fs.writeFileSync(
    path.join(reports, 'summary.json'),
    `${JSON.stringify({ date: today, ...result, verdicts }, null, 2)}\n`
  );
  for (const verdict of verdicts) {
    for (const line of gates.describeVerdict(verdict)) console.log(line);
  }
  for (const problem of result.problems) console.log(`FAIL  ${problem}`);
  const seconds = ((Date.now() - started) / 1000).toFixed(1);
  console.log(`\n${TAG} reports: ${reports}`);
  console.log(
    result.ok
      ? `${TAG} OK: ${verdicts.length} gates passed in ${seconds} s.`
      : `${TAG} FAILED in ${seconds} s: ${result.failed.join(', ')}`
  );
  return result.ok;
};

try {
  process.exitCode = (await main()) ? 0 : 1;
} catch (error) {
  console.error(`${TAG} FAILED: ${error.stack}`);
  process.exitCode = 1;
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
