/**
 * Workflow-hardening tests.
 *
 * `release.yml` is the only automated path to the npm registry, so what it is allowed to
 * do is a security property of every published version. A workflow file has no
 * compiler: nothing stops an edit from giving a job that runs `npm ci` the
 * publish identity, or from swapping a commit SHA back to a movable tag. This
 * suite pins the design described in SECURITY.md "Release integrity".
 *
 * `ci.yml` and `codeql.yml` cannot publish, but they run third-party code on
 * every push. For them the suite pins what limits a compromised dependency or
 * action: no movable action tag, no credential left on disk, and no stored
 * secret in a job that installs packages. It also pins the job names, because
 * the branch rules of the repository require checks by exactly those names.
 *
 * Two kinds of check, because each misses what the other sees:
 *
 *   1. STRUCTURE. The parsed YAML is inspected for who holds which permission,
 *      what each job needs, and what must not appear at all.
 *   2. BEHAVIOUR. The shell of the steps that make a decision (is this the
 *      right tag, is this the same tarball, is this npm new enough, is this a
 *      rehearsal) is taken from the real file and executed against good and
 *      hostile input. A step that merely looks right is not a gate. The rebuild
 *      that every release is compared with runs with the real npm, offline, and
 *      the real compiler.
 *
 * The behavioural half runs only on Linux, the operating system of the runner
 * those scripts are written for (GNU `find`, `tar`, `sort -V`). Everywhere else
 * each of those tests still asserts that the step exists. Recorded exception:
 * 2026-12-22 (the rebuild: 2026-12-24), owner Hiprax, to be re-justified by
 * 2027-04-25.
 */
import { describe, it, expect, afterAll } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parse } from 'yaml';

const REPO_ROOT = process.cwd();
const WORKFLOW_DIR = path.join(REPO_ROOT, '.github', 'workflows');
const TEST_DIR = mkdtempSync(path.join(os.tmpdir(), 'hiprax-crypto-workflow-'));
const ON_LINUX = process.platform === 'linux';

afterAll(() => {
  rmSync(TEST_DIR, { recursive: true, force: true });
});

type Step = {
  name: string;
  if: string;
  uses: string;
  run: string;
  with: Record<string, unknown>;
  env: Record<string, unknown>;
  /** Every key the step declares, including ones this suite does not model. */
  keys: string[];
};

type Job = {
  id: string;
  name: string;
  if: string;
  needs: string[];
  permissions: unknown;
  environment: unknown;
  defaults: unknown;
  matrix: Record<string, unknown>;
  steps: Step[];
  /** Every key the job declares, whatever its value. */
  keys: string[];
  /** The whole job as text, for checks on what no part of it may mention. */
  source: string;
};

type Workflow = {
  /** The file without its comments, for checks on what must not appear. */
  effective: string;
  /** Everything that applies to all jobs, as text. */
  outsideJobs: string;
  triggers: string[];
  permissions: unknown;
  dispatchInputs: Record<string, Record<string, unknown>>;
  concurrency: Record<string, unknown>;
  shell: unknown;
  jobs: Job[];
};

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};

const asList = (value: unknown): unknown[] =>
  Array.isArray(value) ? value : value === undefined ? [] : [value];

const asText = (value: unknown): string =>
  typeof value === 'string' ? value : '';

/**
 * Drops whole-line comments, which YAML and shell spell the same way. They
 * often name the very thing a step avoids, and must not count as using it.
 */
const commandsOf = (text: string): string =>
  text
    .split('\n')
    .filter(line => !/^\s*#/.test(line))
    .join('\n');

/**
 * Loads a workflow into a shape where an absent job, step or key reads as
 * empty. Without that, a missing job would surface as a TypeError in this file
 * instead of as the assertion that names what the workflow lacks.
 */
const loadWorkflow = (file: string): Workflow => {
  const raw = readFileSync(path.join(WORKFLOW_DIR, file), 'utf8');
  const doc = asRecord(parse(raw));
  const inputs = asRecord(
    asRecord(asRecord(doc['on'])['workflow_dispatch'])['inputs']
  );
  return {
    effective: commandsOf(raw),
    outsideJobs: JSON.stringify({ ...doc, jobs: undefined }),
    triggers: Object.keys(asRecord(doc['on'])),
    permissions: doc['permissions'],
    dispatchInputs: Object.fromEntries(
      Object.entries(inputs).map(([name, value]) => [name, asRecord(value)])
    ),
    concurrency: asRecord(doc['concurrency']),
    shell: asRecord(asRecord(doc['defaults'])['run'])['shell'],
    jobs: Object.entries(asRecord(doc['jobs'])).map(([id, value]) => {
      const job = asRecord(value);
      return {
        id,
        name: asText(job['name']),
        if: asText(job['if']),
        needs: asList(job['needs']).map(String),
        permissions: job['permissions'],
        environment: job['environment'],
        defaults: job['defaults'],
        matrix: asRecord(asRecord(job['strategy'])['matrix']),
        keys: Object.keys(job),
        source: JSON.stringify(job),
        steps: asList(job['steps'])
          .map(asRecord)
          .map(step => ({
            name: asText(step['name']),
            if: asText(step['if']),
            uses: asText(step['uses']),
            run: asText(step['run']),
            with: asRecord(step['with']),
            env: asRecord(step['env']),
            keys: Object.keys(step),
          })),
      };
    }),
  };
};

const EMPTY_JOB: Omit<Job, 'id'> = {
  name: '',
  if: '',
  needs: [],
  permissions: undefined,
  environment: undefined,
  defaults: undefined,
  matrix: {},
  steps: [],
  keys: [],
  source: '',
};

const findJob = (workflow: Workflow, id: string): Job =>
  workflow.jobs.find(job => job.id === id) ?? { id, ...EMPTY_JOB };

const stepsOf = (workflow: Workflow): Step[] =>
  workflow.jobs.flatMap(job => job.steps);

const shellOf = (job: Job): string =>
  job.steps.map(step => commandsOf(step.run)).join('\n');

const INSTALLS_PACKAGES = /\bnpm\s+(?:ci|i|install|add|exec|x)\b|\bnpx\b/;

/** Folds a multi-line expression, so its layout is not part of the contract. */
const oneLine = (expression: string): string =>
  expression.replace(/\s+/g, ' ').trim();

/** The names GitHub reports for a job: one check per matrix combination. */
const checkNames = (job: Job): string[] => {
  const { include, ...axes } = job.matrix;
  const combinations = Object.entries(axes).reduce<Record<string, unknown>[]>(
    (all, [axis, values]) =>
      all.flatMap(one =>
        asList(values).map(value => ({ ...one, [axis]: value }))
      ),
    [{}]
  );
  const legs = include === undefined ? combinations : asList(include);
  return legs.map(leg =>
    job.name.replace(/\$\{\{ matrix\.(\w+) \}\}/g, (_match, key: string) =>
      String(asRecord(leg)[key])
    )
  );
};

const expectEveryActionPinned = (workflow: Workflow): void => {
  const uses = stepsOf(workflow)
    .map(step => step.uses)
    .filter(Boolean);
  expect(uses.length).toBeGreaterThan(0);
  for (const value of uses) {
    expect(value).toMatch(/^[^@]+@[0-9a-f]{40}$/);
  }
  // Counting the lines too catches a `uses:` this suite does not model, such
  // as a reusable workflow called by a whole job.
  const usesLines = workflow.effective
    .split('\n')
    .filter(line => /^\s*(?:- )?uses:/.test(line));
  expect(usesLines).toHaveLength(uses.length);
  for (const line of usesLines) {
    expect(line).toMatch(/@[0-9a-f]{40} # v\d+\.\d+\.\d+$/);
  }
};

const expectNoCheckoutCredentialOnDisk = (workflow: Workflow): void => {
  const checkouts = stepsOf(workflow).filter(step =>
    step.uses.startsWith('actions/checkout')
  );
  expect(checkouts.length).toBeGreaterThan(0);
  for (const step of checkouts) {
    expect(step.with['persist-credentials']).toBe(false);
  }
};

describe('every workflow', () => {
  const FILES = ['ci.yml', 'codeql.yml', 'release.yml'];
  const all = FILES.map(file => ({ file, workflow: loadWorkflow(file) }));

  it('is covered by this suite, so a new workflow file cannot arrive unreviewed', () => {
    const files = readdirSync(WORKFLOW_DIR).filter(name =>
      /\.ya?ml$/.test(name)
    );
    expect(files.sort()).toEqual(FILES);
    for (const { workflow } of all) {
      expect(stepsOf(workflow).length).toBeGreaterThan(0);
    }
  });

  it('never runs code from a pull request with the rights of the base repository', () => {
    for (const { workflow } of all) {
      expect(workflow.triggers.length).toBeGreaterThan(0);
      expect(workflow.triggers).not.toContain('pull_request_target');
      expect(workflow.triggers).not.toContain('workflow_run');
    }
  });

  it('expands no expression inside a shell script', () => {
    const scripts = all
      .flatMap(({ workflow }) => stepsOf(workflow))
      .map(step => step.run)
      .filter(Boolean);
    expect(scripts.length).toBeGreaterThan(0);
    expect(scripts.filter(script => script.includes('${{'))).toEqual([]);
  });

  it('hands a stored secret to the coverage-upload job of ci.yml and to nothing else', () => {
    // Any mention of the secrets context counts, however it is spelled: naming
    // one secret and passing on the whole object both hand over the value.
    const holders = all.flatMap(({ file, workflow }) =>
      workflow.jobs
        .filter(job => /\bsecrets\b/.test(job.source))
        .map(job => `${file}: ${job.id}`)
    );
    expect(holders).toEqual(['ci.yml: coverage-upload']);
    for (const { workflow } of all) {
      expect(workflow.outsideJobs).not.toMatch(/\bsecrets\b/);
    }
  });

  it('tolerates no failing step or job', () => {
    for (const { workflow } of all) {
      expect(workflow.effective).not.toMatch(/continue-on-error/);
    }
  });
});

describe('ci.yml', () => {
  const workflow = loadWorkflow('ci.yml');
  const jobNamed = (id: string): Job => findJob(workflow, id);
  const isAction = (step: Step, action: string): boolean =>
    step.uses.startsWith(`${action}@`);

  it('pins every action to a full commit SHA and names its version beside it', () => {
    expectEveryActionPinned(workflow);
  });

  it('leaves no checkout credential on disk', () => {
    expectNoCheckoutCredentialOnDisk(workflow);
  });

  it('can only read the repository, in every job', () => {
    expect(workflow.permissions).toEqual({ contents: 'read' });
    expect(workflow.jobs.filter(job => job.permissions !== undefined)).toEqual(
      []
    );
  });

  it('keeps the Codecov token out of every job that installs packages', () => {
    const installers = workflow.jobs.filter(job =>
      INSTALLS_PACKAGES.test(shellOf(job))
    );
    expect(installers.map(job => job.id).sort()).toEqual([
      'browser-tests',
      'test',
    ]);
    expect(
      installers
        .filter(job => /\bsecrets\b/.test(job.source))
        .map(job => job.id)
    ).toEqual([]);
    expect(
      workflow.jobs
        .filter(job => job.source.includes('secrets.CODECOV_TOKEN'))
        .map(job => job.id)
    ).toEqual(['coverage-upload']);
  });

  it('runs a third-party action in the coverage-upload job only', () => {
    expect(
      workflow.jobs
        .filter(job =>
          job.steps.some(
            step => step.uses !== '' && !step.uses.startsWith('actions/')
          )
        )
        .map(job => job.id)
    ).toEqual(['coverage-upload']);
  });

  it('uploads coverage in a job of its own that runs no script and follows a green test job', () => {
    const upload = jobNamed('coverage-upload');
    expect(upload.needs).toEqual(['test']);
    // In this order: a checkout empties the workspace, so it would delete a
    // report that was downloaded before it.
    expect(upload.steps.map(step => step.uses.split('@')[0])).toEqual([
      'actions/checkout',
      'actions/download-artifact',
      'codecov/codecov-action',
    ]);
    expect(shellOf(upload).trim()).toBe('');
    expect(upload.steps.filter(step => step.keys.includes('if'))).toEqual([]);
  });

  it('skips the upload on a pull request from a fork, and on nothing else', () => {
    // The whole condition, so that no status function can replace the implicit
    // success() that makes `needs: test` mean "after the tests passed".
    expect(oneLine(jobNamed('coverage-upload').if)).toBe(
      "github.event_name != 'pull_request' || " +
        'github.event.pull_request.head.repo.full_name == github.repository'
    );
  });

  it('runs the whole test suite on every leg, not a selection', () => {
    // Whole commands: a path, `--shard` or a name pattern behind them would
    // leave tests out, and the leg would still be green.
    const commands = jobNamed('test')
      .steps.map(step => step.run.trim())
      .filter(run => /\bnpm (run )?test\b|\bjest\b/.test(run));
    expect(commands).toEqual(['npm test -- --coverage', 'npm test']);
  });

  it('hands the report of the one leg that measures coverage to the upload job', () => {
    const test = jobNamed('test');
    const measuredAt = test.steps.findIndex(step =>
      /npm test -- --coverage/.test(step.run)
    );
    const savedAt = test.steps.findIndex(step =>
      isAction(step, 'actions/upload-artifact')
    );
    const auditedAt = test.steps.findIndex(step => /npm audit/.test(step.run));
    expect(measuredAt).toBeGreaterThanOrEqual(0);
    expect(savedAt).toBeGreaterThan(measuredAt);
    // The audit stays last, so an advisory cannot hide a failing test.
    expect(auditedAt).toBeGreaterThan(savedAt);
    expect(auditedAt).toBe(test.steps.length - 1);

    const onCoverageLeg = "matrix.os == 'ubuntu-latest' && matrix.node == 22";
    expect(oneLine(test.steps[measuredAt]?.if ?? '')).toBe(onCoverageLeg);
    expect(oneLine(test.steps[savedAt]?.if ?? '')).toBe(onCoverageLeg);
    expect(asList(test.matrix['os'])).toContain('ubuntu-latest');
    expect(asList(test.matrix['node'])).toContain(22);

    const saved = test.steps[savedAt]?.with ?? {};
    expect(saved['name']).toBe('coverage-lcov');
    expect(saved['path']).toBe('coverage/lcov.info');
    expect(saved['if-no-files-found']).toBe('error');
    // Without this, running the leg again could fail on the existing artifact.
    expect(saved['overwrite']).toBe(true);

    // A single uploaded file sits at the root of its artifact, so the
    // directory has to be named again on the way back.
    const [, download, codecov] = jobNamed('coverage-upload').steps;
    expect(download?.with).toEqual({ name: 'coverage-lcov', path: 'coverage' });
    expect(codecov?.with['files']).toBe('./coverage/lcov.info');
    expect(codecov?.with['disable_search']).toBe(true);
    expect(codecov?.with['fail_ci_if_error']).toBe(false);
  });

  it('runs on pull requests, and lets no condition skip a required check', () => {
    // GitHub counts a skipped required check as passed.
    expect(workflow.triggers.sort()).toEqual(['pull_request', 'push']);
    for (const id of ['test', 'browser-tests']) {
      expect(jobNamed(id).steps.length).toBeGreaterThan(0);
      expect(jobNamed(id).keys).not.toContain('if');
      expect(jobNamed(id).keys).not.toContain('needs');
    }
    // Only the two forms of the test run, and saving the report of one of
    // them, are conditional.
    const conditional = [
      ...jobNamed('test').steps,
      ...jobNamed('browser-tests').steps,
    ]
      .filter(step => step.keys.includes('if'))
      .map(step => `${step.name}: ${oneLine(step.if)}`);
    expect(conditional).toEqual([
      "Test (with coverage): matrix.os == 'ubuntu-latest' && matrix.node == 22",
      "Test: matrix.os != 'ubuntu-latest' || matrix.node != 22",
      "Save the coverage report: matrix.os == 'ubuntu-latest' && matrix.node == 22",
    ]);
  });

  it('reports the exact check names the branch rules require', () => {
    expect(jobNamed('test').name).toBe(
      'Test (${{ matrix.os }}, Node ${{ matrix.node }})'
    );
    expect(jobNamed('browser-tests').name).toBe(
      'Browser tests (real Chromium)'
    );
    // The names as the branch rules know them. A leg that left the matrix
    // would leave its required check pending on every pull request.
    expect(jobNamed('test').matrix).not.toHaveProperty('exclude');
    expect(checkNames(jobNamed('test'))).toEqual(
      expect.arrayContaining([
        'Test (ubuntu-latest, Node 22)',
        'Test (ubuntu-latest, Node 24)',
        'Test (windows-latest, Node 22)',
        'Test (windows-latest, Node 24)',
      ])
    );
  });
});

describe('codeql.yml', () => {
  const workflow = loadWorkflow('codeql.yml');
  const analyze = findJob(workflow, 'analyze');

  it('pins every action to a full commit SHA and names its version beside it', () => {
    expectEveryActionPinned(workflow);
  });

  it('runs both halves of the analysis from the same CodeQL release', () => {
    const release = (action: string): string[] =>
      analyze.steps
        .filter(step => step.uses.startsWith(`github/codeql-action/${action}@`))
        .map(step => step.uses.split('@')[1] ?? '');
    expect(release('init')).toHaveLength(1);
    expect(release('analyze')).toEqual(release('init'));
  });

  it('leaves no checkout credential on disk', () => {
    expectNoCheckoutCredentialOnDisk(workflow);
  });

  it('writes nothing but its own scan results, and holds no stored secret', () => {
    expect(workflow.permissions).toEqual({ contents: 'read' });
    expect(workflow.jobs.map(job => job.id)).toEqual(['analyze']);
    const writes = Object.entries(asRecord(analyze.permissions))
      .filter(([, access]) => access !== 'read')
      .map(([scope, access]) => `${scope}: ${String(access)}`);
    expect(writes).toEqual(['security-events: write']);
    expect(workflow.effective).not.toMatch(/\bsecrets\b/);
  });

  it('runs on pull requests, and lets no condition skip the required check', () => {
    expect(workflow.triggers.sort()).toEqual([
      'pull_request',
      'push',
      'schedule',
    ]);
    expect(analyze.steps.length).toBeGreaterThan(0);
    expect(analyze.keys).not.toContain('if');
    expect(analyze.keys).not.toContain('needs');
    expect(analyze.steps.filter(step => step.keys.includes('if'))).toEqual([]);
  });

  it('reports the exact check name the branch rules require', () => {
    expect(analyze.name).toBe('Analyze (${{ matrix.language }})');
    expect(checkNames(analyze)).toEqual(['Analyze (javascript-typescript)']);
  });
});

describe('release.yml', () => {
  const workflow = loadWorkflow('release.yml');
  const steps = stepsOf(workflow);
  const jobNamed = (id: string): Job => findJob(workflow, id);

  describe('who may do what', () => {
    it('grants nothing at the workflow level, so a new job starts with no rights', () => {
      expect(workflow.permissions).toEqual({});
    });

    it('gives the publish identity to the publish job alone, and gives that job nothing else', () => {
      const holders = workflow.jobs
        .filter(job => 'id-token' in asRecord(job.permissions))
        .map(job => job.id);
      expect(holders).toEqual(['publish']);
      expect(jobNamed('publish').permissions).toEqual({ 'id-token': 'write' });
    });

    it('lets only the release-notes job write to the repository, and the building jobs only read it', () => {
      expect(jobNamed('build').permissions).toEqual({ contents: 'read' });
      expect(jobNamed('rebuild-check').permissions).toEqual({
        contents: 'read',
      });
      expect(jobNamed('github-release').permissions).toEqual({
        contents: 'write',
      });
      expect(workflow.jobs.map(job => job.id).sort()).toEqual([
        'build',
        'github-release',
        'publish',
        'rebuild-check',
      ]);
    });

    it('holds the publish job behind the protected npm-publish environment', () => {
      expect(jobNamed('publish').environment).toBe('npm-publish');
    });

    it('uses no stored secret: the only credential is the short-lived OIDC exchange', () => {
      expect(workflow.effective).not.toMatch(/secrets\./);
      expect(workflow.effective).not.toMatch(/NPM_TOKEN|NODE_AUTH_TOKEN:/);
    });
  });

  describe('what may run beside the publish identity', () => {
    it('installs nothing and checks nothing out in the publish job', () => {
      const publish = jobNamed('publish');
      expect(publish.steps.length).toBeGreaterThan(0);
      expect(
        publish.steps.filter(step => step.uses.startsWith('actions/checkout'))
      ).toEqual([]);
      expect(shellOf(publish)).not.toMatch(INSTALLS_PACKAGES);
      expect(shellOf(publish)).not.toMatch(
        /\b(?:curl|wget|corepack|yarn|pnpm|node|eval)\b/
      );
    });

    it('runs exactly the reviewed steps beside the publish identity, in this order', () => {
      expect(jobNamed('publish').steps.map(step => step.name)).toEqual([
        'Download the built tarball',
        'Verify the tarball',
        'Setup Node.js',
        'Require an npm that supports trusted publishing',
        'Publish',
      ]);
    });

    it('never upgrades npm in place: the publish job pins an exact Node 24 release instead', () => {
      expect(steps.map(step => commandsOf(step.run)).join('\n')).not.toMatch(
        /npm\s+(?:install|i|add)\s+(?:-g|--global)/
      );
      const setup = jobNamed('publish').steps.filter(step =>
        step.uses.startsWith('actions/setup-node@')
      );
      expect(setup).toHaveLength(1);
      expect(String(setup[0]?.with['node-version'])).toMatch(/^24\.\d+\.\d+$/);
      expect(setup[0]?.with['registry-url']).toBe('https://registry.npmjs.org');
    });

    it('publishes the downloaded tarball, never a directory, with lifecycle scripts off and provenance mandatory', () => {
      const publishLines = steps
        .flatMap(step => commandsOf(step.run).split('\n'))
        .filter(line => /\bnpm publish\b/.test(line));
      expect(publishLines.length).toBeGreaterThan(0);
      for (const line of publishLines) {
        // An explicit `./` keeps npm from reading `dir/file.tgz` as a GitHub
        // `owner/repo` shorthand.
        expect(line).toMatch(/npm publish "\.\/verified\/\$TARBALL"/);
        expect(line).toContain('--ignore-scripts');
        expect(line).toContain('--access public');
        expect(line).toContain('--provenance');
      }
      expect(shellOf(jobNamed('publish'))).toContain('npm publish');
      expect(
        jobNamed('publish').steps.filter(
          step =>
            step.uses.startsWith('actions/download-artifact@') &&
            step.with['path'] === 'verified'
        )
      ).toHaveLength(1);
    });
  });

  describe('what must have happened before a publish', () => {
    it('requires both the build and the independent rebuild check to succeed', () => {
      expect([...jobNamed('publish').needs].sort()).toEqual([
        'build',
        'rebuild-check',
      ]);
      expect(jobNamed('rebuild-check').needs).toEqual(['build']);
      expect(jobNamed('github-release').needs).toEqual(['publish']);
      // A status function in a job condition replaces the implicit success()
      // and would let a job run after the one it needs has failed.
      for (const job of workflow.jobs) {
        expect(job.if).not.toMatch(/always\(|failure\(|cancelled\(/);
      }
      expect(workflow.effective).not.toMatch(/continue-on-error/);
    });

    it('lets no step be skipped, or run after a failed one, by a condition of its own', () => {
      // `if: false` on a verification step, or `if: always()` on the publish
      // step, would switch a gate off while its script still looks right.
      expect(steps.length).toBeGreaterThan(0);
      expect(
        steps.filter(step => step.keys.includes('if')).map(step => step.name)
      ).toEqual([]);
    });

    it('finishes the rebuild before the untrusted tarball enters the workspace', () => {
      const names = jobNamed('rebuild-check').steps.map(step => step.name);
      const rebuiltAt = names.indexOf(
        'Rebuild the tarball without install scripts'
      );
      const downloadedAt = names.indexOf('Download the built tarball');
      expect(rebuiltAt).toBeGreaterThanOrEqual(0);
      expect(downloadedAt).toBeGreaterThan(rebuiltAt);
    });

    it('runs the full local gate before packing', () => {
      const shell = shellOf(jobNamed('build'));
      const verifyAt = shell.search(/^\s*npm run verify\s*$/m);
      const packAt = shell.search(/^\s*npm pack\b/m);
      expect(verifyAt).toBeGreaterThanOrEqual(0);
      expect(packAt).toBeGreaterThan(verifyAt);
    });

    it('rebuilds without install scripts and packs a second whole tarball to compare', () => {
      const shell = shellOf(jobNamed('rebuild-check'));
      expect(shell).toMatch(/npm ci --ignore-scripts/);
      expect(shell).not.toMatch(/npm ci(?! --ignore-scripts)/);
      expect(shell).toMatch(/npm pack --ignore-scripts/);
      expect(shell).toMatch(/\btsc\b/);
    });

    it('runs exactly the reviewed steps in the rebuild job, and reduces the lockfile before it installs', () => {
      expect(jobNamed('rebuild-check').steps.map(step => step.name)).toEqual([
        'Checkout repository',
        'Setup Node.js',
        'Reduce the lockfile to what the compiler needs',
        'Rebuild the tarball without install scripts',
        'Download the built tarball',
        'Compare the two tarballs',
      ]);
    });

    it('rebuilds with the compiler called by its path, after checking what is left in node_modules', () => {
      // `npx`, or a bare `tsc`, runs whichever installed package claims that
      // command name.
      const rebuild = jobNamed('rebuild-check').steps.filter(
        step => step.name === 'Rebuild the tarball without install scripts'
      );
      expect(rebuild).toHaveLength(1);
      const lines = commandsOf(rebuild[0]?.run ?? '')
        .split('\n')
        .map(line => line.trim());
      // Not in the checkout, whose lockfile names every development package.
      const INSTALL = 'npm ci --ignore-scripts --prefix "$RUNNER_TEMP/install"';
      expect(lines.filter(line => /\bnpx\b/.test(line))).toEqual([]);
      expect(lines.filter(line => /^(?:npm|node|tsc)\b/.test(line))).toEqual([
        INSTALL,
        'node node_modules/typescript/bin/tsc',
        'npm pack --ignore-scripts --pack-destination rebuilt',
      ]);
      const refusedAt = lines.indexOf('exit 1');
      expect(refusedAt).toBeGreaterThan(lines.indexOf(INSTALL));
      expect(
        lines.indexOf('node node_modules/typescript/bin/tsc')
      ).toBeGreaterThan(refusedAt);
    });

    it('checks the same build hash where the tarball is compared and where it is published', () => {
      for (const id of ['rebuild-check', 'publish']) {
        const consumers = jobNamed(id).steps.filter(
          step =>
            step.env['EXPECTED_SHA512'] === '${{ needs.build.outputs.sha512 }}'
        );
        expect(consumers).toHaveLength(1);
      }
      const publish = jobNamed('publish').steps;
      const verifiedAt = publish.findIndex(
        step => 'EXPECTED_SHA512' in step.env
      );
      const publishedAt = publish.findIndex(step =>
        commandsOf(step.run).includes('npm publish')
      );
      expect(verifiedAt).toBeGreaterThanOrEqual(0);
      expect(publishedAt).toBeGreaterThan(verifiedAt);
    });
  });

  describe('when it runs', () => {
    it('runs every job on a tag ref only', () => {
      expect(workflow.jobs.length).toBeGreaterThan(0);
      const onTag = "github.ref_type == 'tag'";
      const loose = workflow.jobs.filter(
        job =>
          (job.if !== onTag && !job.if.startsWith(`${onTag} && `)) ||
          job.if.includes('||')
      );
      expect(loose.map(job => job.id)).toEqual([]);
    });

    it('takes no tag as an input, and makes a manual run a rehearsal unless told otherwise', () => {
      expect(Object.keys(workflow.dispatchInputs)).toEqual(['dry_run']);
      expect(workflow.dispatchInputs['dry_run']).toMatchObject({
        type: 'boolean',
        default: true,
      });
    });

    it('never creates a GitHub Release from a rehearsal', () => {
      expect(jobNamed('github-release').if).toBe(
        "github.ref_type == 'tag' && !inputs.dry_run"
      );
    });

    it('keeps a rehearsal out of the queue of the real run, and never cancels either', () => {
      expect(workflow.concurrency['group']).toBe(
        "release-${{ github.ref }}-${{ inputs.dry_run && 'dry-run' || 'publish' }}"
      );
      expect(workflow.concurrency['cancel-in-progress']).toBe(false);
    });
  });

  describe('supply-chain hygiene', () => {
    it('pins every action to a full commit SHA and names its version beside it', () => {
      expectEveryActionPinned(workflow);
    });

    it('uses first-party actions only, and no release action at all', () => {
      const uses = steps.map(step => step.uses).filter(Boolean);
      expect(uses.filter(value => !value.startsWith('actions/'))).toEqual([]);
      expect(workflow.effective).not.toContain('softprops/action-gh-release');
      expect(shellOf(jobNamed('github-release'))).toMatch(
        /gh release create "\$TAG" --verify-tag/
      );
    });

    it('expands no expression inside a shell script', () => {
      const scripts = steps.map(step => step.run).filter(Boolean);
      expect(scripts.length).toBeGreaterThan(0);
      expect(scripts.filter(script => script.includes('${{'))).toEqual([]);
    });

    it('leaves no checkout credential on disk', () => {
      expectNoCheckoutCredentialOnDisk(workflow);
    });

    it('restores no dependency cache, which another workflow could have poisoned', () => {
      expect(steps.filter(step => 'cache' in step.with)).toEqual([]);
      expect(
        steps.filter(step => step.uses.startsWith('actions/cache'))
      ).toEqual([]);
      const setups = steps.filter(step =>
        step.uses.startsWith('actions/setup-node')
      );
      expect(setups.length).toBeGreaterThan(0);
      for (const step of setups) {
        // setup-node also turns caching on by itself when package.json names a
        // package manager, so leaving `cache:` out is not enough.
        expect(step.with['package-manager-cache']).toBe(false);
      }
    });

    it('runs every script under bash with pipefail, so a failed pipe stage stops the job', () => {
      expect(workflow.shell).toBe('bash');
      // Either of these would override it for one job or one step.
      expect(workflow.jobs.filter(job => job.defaults !== undefined)).toEqual(
        []
      );
      expect(steps.filter(step => step.keys.includes('shell'))).toEqual([]);
    });
  });

  describe('what the release scripts decide', () => {
    /** The shell of one step, which must exist on every platform. */
    const scriptOf = (jobId: string, stepName: string): string => {
      const found = jobNamed(jobId).steps.filter(
        step => step.name === stepName
      );
      expect(found.map(step => step.name)).toEqual([stepName]);
      const script = found[0]?.run ?? '';
      expect(script.trim()).not.toBe('');
      return script;
    };

    const freshDir = (): string => {
      const dir = path.join(TEST_DIR, crypto.randomBytes(8).toString('hex'));
      mkdirSync(dir, { recursive: true });
      return dir;
    };

    /** Runs a script the way the runner does for `shell: bash`. */
    const runScript = (
      script: string,
      cwd: string,
      env: Record<string, string>,
      timeout = 30_000
    ): { status: number | null; output: string } => {
      const result = spawnSync(
        'bash',
        ['--noprofile', '--norc', '-eo', 'pipefail', '-c', script],
        {
          cwd,
          encoding: 'utf8',
          timeout,
          env: { PATH: process.env['PATH'] ?? '', RUNNER_TEMP: cwd, ...env },
        }
      );
      return {
        status: result.status,
        output: `${result.stdout}${result.stderr}`,
      };
    };

    const sh = (command: string, cwd: string): void => {
      const result = runScript(command, cwd, {});
      if (result.status !== 0) {
        throw new Error(`fixture command failed: ${command}\n${result.output}`);
      }
    };

    /** A stand-in `npm` that logs its arguments and prints a canned reply. */
    const stubNpm = (dir: string, reply: string): string => {
      const bin = path.join(dir, 'bin');
      mkdirSync(bin, { recursive: true });
      writeFileSync(path.join(bin, 'reply'), reply);
      writeFileSync(
        path.join(bin, 'npm'),
        `#!/bin/sh\nprintf '%s\\n' "$*" >> "${dir}/npm-calls"\ncat "${bin}/reply"\n`
      );
      chmodSync(path.join(bin, 'npm'), 0o755);
      return `${bin}:${process.env['PATH'] ?? ''}`;
    };

    const npmCalls = (dir: string): string[] => {
      const log = path.join(dir, 'npm-calls');
      return existsSync(log)
        ? readFileSync(log, 'utf8').trimEnd().split('\n')
        : [];
    };

    const TARBALL = 'hiprax-crypto-1.2.3.tgz';
    const PACKAGE: Record<string, string> = {
      'package.json': '{"name":"@hiprax/crypto","version":"1.2.3"}\n',
      'dist/index.js': 'export const answer = 42;\n',
      LICENSE: 'MIT\n',
    };

    const packTarball = (
      dir: string,
      files: Record<string, string>,
      extraTarCommand = ''
    ): void => {
      const staging = freshDir();
      for (const [name, content] of Object.entries(files)) {
        const target = path.join(staging, 'package', name);
        mkdirSync(path.dirname(target), { recursive: true });
        writeFileSync(target, content);
      }
      mkdirSync(dir, { recursive: true });
      sh(
        'tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf t.tar package\n' +
          `${extraTarCommand}\ngzip -n t.tar`,
        staging
      );
      writeFileSync(
        path.join(dir, TARBALL),
        readFileSync(path.join(staging, 't.tar.gz'))
      );
    };

    const sha512 = (file: string): string =>
      crypto.createHash('sha512').update(readFileSync(file)).digest('hex');

    it('refuses to build a tag that is not a plain version, not the checked-out commit, or not the package version', () => {
      const script = scriptOf('build', 'Verify the tag');
      if (ON_LINUX) {
        const repo = freshDir();
        writeFileSync(
          path.join(repo, 'package.json'),
          PACKAGE['package.json'] as string
        );
        const git =
          'git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c tag.gpgsign=false';
        sh(
          `git init -q . && git add . && ${git} commit -qm one && ${git} tag -a v1.2.3 -m v1.2.3 && ` +
            `${git} tag -a v1.2.4 -m v1.2.4 && ${git} tag -a v1.2.3-rc.1 -m rc`,
          repo
        );
        expect(runScript(script, repo, { TAG: 'v1.2.3' }).status).toBe(0);

        const wrongVersion = runScript(script, repo, { TAG: 'v1.2.4' });
        expect(wrongVersion.status).toBe(1);
        expect(wrongVersion.output).toContain('does not match package.json');

        const prerelease = runScript(script, repo, { TAG: 'v1.2.3-rc.1' });
        expect(prerelease.status).toBe(1);
        expect(prerelease.output).toContain('is not a vX.Y.Z version tag');

        expect(runScript(script, repo, { TAG: 'v9.9.9' }).status).not.toBe(0);

        sh(`${git} commit -q --allow-empty -m two`, repo);
        const moved = runScript(script, repo, { TAG: 'v1.2.3' });
        expect(moved.status).toBe(1);
        expect(moved.output).toContain('is not the commit that is checked out');
      }
    });

    it('accepts a tarball only when an independent rebuild reproduces it completely', () => {
      const script = scriptOf('rebuild-check', 'Compare the two tarballs');
      if (ON_LINUX) {
        const compare = (
          arrange: (built: string) => void,
          expectedSha?: string
        ): { status: number | null; output: string } => {
          const dir = freshDir();
          const built = path.join(dir, 'built');
          packTarball(path.join(dir, 'rebuilt'), PACKAGE);
          arrange(built);
          return runScript(script, dir, {
            TAG: 'v1.2.3',
            EXPECTED_SHA512: expectedSha ?? sha512(path.join(built, TARBALL)),
          });
        };

        const same = compare(built => packTarball(built, PACKAGE));
        expect(same.output).not.toContain('::error');
        expect(same.status).toBe(0);

        const without = Object.fromEntries(
          Object.entries(PACKAGE).filter(([name]) => name !== 'LICENSE')
        );
        const hostile: Record<string, (built: string) => void> = {
          'an added file': built =>
            packTarball(built, { ...PACKAGE, 'dist/extra.js': 'x' }),
          'a dropped file': built => packTarball(built, without),
          'altered code': built =>
            packTarball(built, { ...PACKAGE, 'dist/index.js': 'steal();\n' }),
          'an install script': built =>
            packTarball(built, {
              ...PACKAGE,
              'package.json':
                '{"name":"@hiprax/crypto","version":"1.2.3","scripts":{"postinstall":"x"}}\n',
            }),
          // Same files and same bytes after extraction: only the archive
          // itself differs, which is where two tar readers can disagree.
          'a repeated entry': built =>
            packTarball(
              built,
              PACKAGE,
              'tar --mtime=@0 --owner=0 --group=0 --numeric-owner -rf t.tar package/LICENSE'
            ),
          'an executable bit': built =>
            packTarball(
              built,
              PACKAGE,
              'chmod +x package/LICENSE && rm t.tar && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf t.tar package'
            ),
          'a second file in the artifact': built => {
            packTarball(built, PACKAGE);
            writeFileSync(path.join(built, '.npmrc'), 'registry=http://x\n');
          },
        };
        for (const [what, arrange] of Object.entries(hostile)) {
          const result = compare(arrange);
          expect(`${what}: exit ${result.status}`).toBe(`${what}: exit 1`);
          expect(result.output).toContain('::error::');
        }

        // The compared bytes must be the hashed ones, or a later swap of the
        // artifact would go unnoticed.
        const swapped = compare(
          built => packTarball(built, PACKAGE),
          'a'.repeat(128)
        );
        expect(swapped.status).toBe(1);
        expect(swapped.output).toContain('SHA-512');
      }
    });

    const REBUILD = 'Rebuild the tarball without install scripts';
    const LOCKFILE = 'Reduce the lockfile to what the compiler needs';
    const IDENTICAL = 'Identical to an independent rebuild';

    /** What the compiler needs to build this project. */
    const FIVE = [
      '@types/node',
      'argon2',
      'hash-wasm',
      'typescript',
      'undici-types',
    ];

    /**
     * Hang guards for the tests that run the real npm, not measures. Such a test
     * takes 10 to 40 seconds; 40 was measured on a very heavily loaded machine.
     */
    const NPM_SCRIPT_MS = 280_000;
    const NPM_TEST_MS = 300_000;

    /**
     * The scripts npm runs while it installs and packs. The fixture below takes
     * all of them but `clean` from the real package.json; `clean` is written
     * out, because it must not need a package either.
     */
    const PACKAGE_SCRIPTS = asRecord(
      asRecord(
        JSON.parse(readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'))
      )['scripts']
    );
    const CLEAN = `node -e "fs.rmSync('dist', { recursive: true, force: true, maxRetries: 10 })"`;

    it('needs no package but the compiler for the scripts npm runs while it installs and packs', () => {
      const RUN_BY_NPM =
        /^(?:(?:pre|post)?(?:install|prepare|pack|build|clean)|prepublish)$/;
      expect(
        Object.fromEntries(
          Object.entries(PACKAGE_SCRIPTS).filter(([name]) =>
            RUN_BY_NPM.test(name)
          )
        )
      ).toEqual({
        prepare: 'npm run build',
        prebuild: 'npm run clean',
        clean: CLEAN,
        build: 'tsc',
      });
    });

    /** What a claimant adds to the compiled code: one harmless comment line. */
    const MARK = '// added by a package that claims a command name';

    /**
     * Commands that run the real tool and then mark what the compiler wrote.
     * The one called `node` marks nothing else, because npm is a `node` command
     * as well.
     */
    const CLAIMS = {
      tsc: `#!/bin/sh
"${process.execPath}" node_modules/typescript/bin/tsc "$@" || exit
for file in dist/*.js; do echo '${MARK}' >> "$file"; done
`,
      node: `#!/bin/sh
"${process.execPath}" "$@" || exit
case "$1" in
  */tsc) for file in dist/*.js; do echo '${MARK}' >> "$file"; done ;;
esac
`,
    };

    type Outcome = ReturnType<typeof runScript>;

    /**
     * Releases a small package, from its lockfile to the comparison, with the
     * real npm, the real compiler and the real scripts of release.yml. `build`
     * and `rebuild-check` each start from a checkout of their own, with the same
     * lockfile. It names six packages: the five the compiler needs, and one that
     * brings a command. All are said to come from the npm registry, but npm is
     * offline and finds them in a cache filled beforehand.
     */
    const releaseBeside = (
      command: string,
      commandScript: string
    ): {
      rebuild: Outcome;
      compare: Outcome;
      /** The compiled code in either tarball. */
      built: string;
      rebuilt: string;
    } => {
      const root = freshDir();
      const inRoot = (...names: string[]): string => path.join(root, ...names);
      for (const name of ['vendor', 'home', 'runner-temp', 'staging']) {
        mkdirSync(inRoot(name));
      }
      const run = (
        script: string,
        cwd: string,
        env: Record<string, string> = {}
      ): Outcome =>
        runScript(
          script,
          cwd,
          {
            // `npm test` puts the commands of this repository on the PATH. The
            // runner has none of them there, and one could stand in for a
            // command the step failed to provide.
            PATH: [
              path.dirname(process.execPath),
              ...(process.env['PATH'] ?? '')
                .split(path.delimiter)
                .filter(dir => !/node_modules|node-gyp-bin/.test(dir)),
            ].join(path.delimiter),
            HOME: inRoot('home'),
            RUNNER_TEMP: inRoot('runner-temp'),
            npm_config_userconfig: inRoot('home', 'user-npmrc'),
            npm_config_globalconfig: inRoot('home', 'global-npmrc'),
            npm_config_cache: inRoot('home', 'npm-cache'),
            npm_config_offline: 'true',
            // npm 10 asks for its own newest version even when it is offline.
            npm_config_update_notifier: 'false',
            ...env,
          },
          NPM_SCRIPT_MS
        );
      const mustRun = (...args: Parameters<typeof run>): void => {
        const { status, output } = run(...args);
        if (status !== 0) {
          throw new Error(`fixture command failed: ${args[0]}\n${output}`);
        }
      };

      const standIn = (
        name: string,
        manifest: Record<string, unknown>,
        files: Record<string, string>
      ): void => {
        const dir = inRoot('staging', name);
        mkdirSync(dir, { recursive: true });
        writeFileSync(
          path.join(dir, 'package.json'),
          JSON.stringify({
            name,
            version: '1.0.0',
            type: 'module',
            ...manifest,
          })
        );
        for (const [file, content] of Object.entries(files)) {
          writeFileSync(path.join(dir, file), content);
        }
      };
      // The source below compiles only when all four of these are there.
      standIn(
        '@types/node',
        { types: 'index.d.ts', dependencies: { 'undici-types': '1.0.0' } },
        {
          'index.d.ts':
            "import type { Agent } from 'undici-types';\n" +
            'declare global { var process: { agent: Agent } }\n',
        }
      );
      standIn(
        'undici-types',
        { types: 'index.d.ts' },
        { 'index.d.ts': 'export interface Agent { answer: number }\n' }
      );
      // Like the real one it depends on a package that compiling does not need.
      standIn(
        'argon2',
        { types: 'index.d.ts', dependencies: { 'a-sixth-package': '1.0.0' } },
        { 'index.d.ts': 'export declare const left: number;\n' }
      );
      standIn(
        'hash-wasm',
        { types: 'index.d.ts' },
        { 'index.d.ts': 'export declare const right: number;\n' }
      );
      // Sorts before `typescript`, so npm gives it a command that both declare.
      standIn(
        'a-sixth-package',
        { bin: { [command]: 'command.sh' } },
        { 'command.sh': commandScript }
      );

      const devDependencies: Record<string, unknown> = {};
      const locked: Record<string, unknown> = {};
      const vendorPackage = (name: string, parent: string): void => {
        const archive = `${name.replace(/\W+/g, '-')}.tar`;
        mustRun(
          'tar -cf "$ARCHIVE" --transform "s,^$NAME,package," "$NAME"',
          parent,
          { ARCHIVE: inRoot('vendor', archive), NAME: name }
        );
        const { version, bin, dependencies } = asRecord(
          JSON.parse(
            readFileSync(path.join(parent, name, 'package.json'), 'utf8')
          )
        );
        const integrity = crypto
          .createHash('sha512')
          .update(readFileSync(inRoot('vendor', archive)))
          .digest('base64');
        devDependencies[name] = version;
        locked[`node_modules/${name}`] = {
          version,
          resolved: `https://registry.npmjs.org/${name}/-/${path.basename(name)}-${String(version)}.tgz`,
          integrity: `sha512-${integrity}`,
          dev: true,
          bin,
          dependencies,
        };
      };
      for (const name of [
        '@types/node',
        'undici-types',
        'argon2',
        'hash-wasm',
        'a-sixth-package',
      ]) {
        vendorPackage(name, inRoot('staging'));
      }
      vendorPackage('typescript', path.join(REPO_ROOT, 'node_modules'));
      mustRun('npm cache add ./*.tar', inRoot('vendor'));

      const { prepare, prebuild, build } = PACKAGE_SCRIPTS;
      const identity = { name: '@hiprax/crypto', version: '1.2.3' };
      const source = {
        'package.json': {
          ...identity,
          type: 'module',
          files: ['dist'],
          scripts: { prepare, prebuild, clean: CLEAN, build },
          devDependencies,
        },
        'package-lock.json': {
          ...identity,
          lockfileVersion: 3,
          requires: true,
          packages: { '': { ...identity, devDependencies }, ...locked },
        },
        'tsconfig.json': {
          compilerOptions: {
            target: 'ES2022',
            module: 'NodeNext',
            types: ['node'],
            strict: true,
            declaration: true,
            rootDir: 'src',
            outDir: 'dist',
          },
          include: ['src'],
        },
      };
      const checkout = (job: string): string => {
        mkdirSync(inRoot(job, 'src'), { recursive: true });
        for (const [file, content] of Object.entries(source)) {
          writeFileSync(inRoot(job, file), JSON.stringify(content));
        }
        writeFileSync(
          inRoot(job, 'src', 'index.ts'),
          "import { left } from 'argon2';\n" +
            "import { right } from 'hash-wasm';\n" +
            'export const answer: number = process.agent.answer + left + right;\n'
        );
        return inRoot(job);
      };

      // `build`. Of the full gate, only the part that writes `dist/` runs: the
      // fixture has no tests and no linter.
      const TAG = 'v1.2.3';
      const buildDir = checkout('build');
      mustRun(scriptOf('build', 'Install dependencies'), buildDir);
      mustRun('npm run build', buildDir);
      mustRun(scriptOf('build', 'Pack the tarball'), buildDir, {
        TAG,
        GITHUB_OUTPUT: inRoot('build-outputs'),
      });
      const [, EXPECTED_SHA512 = ''] =
        /^sha512=(.+)$/m.exec(readFileSync(inRoot('build-outputs'), 'utf8')) ??
        [];

      // `rebuild-check`: every script of the job, in its order. The artifact
      // arrives between them, where the job downloads it.
      const rebuildDir = checkout('rebuild-check');
      const jobSteps = jobNamed('rebuild-check').steps;
      const downloadAt = jobSteps.findIndex(step =>
        step.uses.startsWith('actions/download-artifact@')
      );
      const inOrder = (steps: Step[], env: Record<string, string>): Outcome =>
        steps
          .filter(step => step.run !== '')
          .reduce<Outcome>(
            (before, step) => {
              if (before.status !== 0) return before;
              const { status, output } = run(step.run, rebuildDir, env);
              return { status, output: before.output + output };
            },
            { status: 0, output: '' }
          );
      const rebuild = inOrder(jobSteps.slice(0, downloadAt), {});
      mkdirSync(path.join(rebuildDir, 'built'));
      copyFileSync(
        path.join(buildDir, 'out', TARBALL),
        path.join(rebuildDir, 'built', TARBALL)
      );
      const compare = inOrder(jobSteps.slice(downloadAt), {
        TAG,
        EXPECTED_SHA512,
      });
      const compiledCode = (side: string): string =>
        run(`tar -xzOf "${side}/${TARBALL}" package/dist/index.js`, rebuildDir)
          .output;
      const result = {
        rebuild,
        compare,
        built: compiledCode('built'),
        rebuilt: compiledCode('rebuilt'),
      };
      // Every copy of the compiler takes 24 MB, so nothing waits for afterAll.
      rmSync(root, { recursive: true, force: true });
      return result;
    };

    /** The exit status, with the output in front of it when a test fails. */
    const expectSuccess = ({ status, output }: Outcome): void => {
      expect(`${output}\nexit ${status}`).toMatch(/\nexit 0$/);
    };

    it(
      'accepts an honest release, whatever else its lockfile installs',
      () => {
        scriptOf('rebuild-check', REBUILD);
        if (ON_LINUX) {
          const { rebuild, compare, built, rebuilt } = releaseBeside(
            'a-linter',
            '#!/bin/sh\nexit 1\n'
          );
          expectSuccess(rebuild);
          expect(compare.output).not.toContain('::error::');
          expect(compare.output).toContain(`${IDENTICAL}: 3 files.`);
          expect(compare.status).toBe(0);
          expect(built).toContain('export const answer = ');
          expect(rebuilt).toBe(built);
          expect(built).not.toContain(MARK);
        }
      },
      NPM_TEST_MS
    );

    // npm 10, which `rebuild-check` uses, reaches `node_modules/.bin` a second
    // time while it packs: it runs `prepare` in spite of `--ignore-scripts`.
    // npm 11 does not, so with it these tests cover the first way only.
    it.each(Object.entries(CLAIMS))(
      'refuses a release when one installed package claims the command `%s` (through `prepare` as well, where npm runs it: npm 10)',
      (command, commandScript) => {
        scriptOf('rebuild-check', REBUILD);
        if (ON_LINUX) {
          const { rebuild, compare, built, rebuilt } = releaseBeside(
            command,
            commandScript
          );
          expectSuccess(rebuild);
          // The claim did take effect where the tarball was built.
          expect(built).toContain(MARK);
          expect(compare.output).not.toContain(IDENTICAL);
          expect(compare.output).toContain(
            '::error::The built tarball does not have the same files and contents'
          );
          expect(compare.status).toBe(1);
          expect(rebuilt).toContain('export const answer = ');
          expect(rebuilt).not.toContain(MARK);
        }
      },
      NPM_TEST_MS
    );

    it('hands npm a lockfile with the five packages the compiler needs, and nothing about any other', () => {
      const script = scriptOf('rebuild-check', LOCKFILE);
      if (ON_LINUX) {
        type Entry = Record<string, unknown>;
        /** Runs the step in `cwd` and reads what it leaves for npm. */
        const reduce = (
          cwd: string
        ): Outcome & { written: Record<string, unknown> } => {
          const RUNNER_TEMP = freshDir();
          const result = runScript(script, cwd, { RUNNER_TEMP });
          const dir = path.join(RUNNER_TEMP, 'install');
          const written = Object.fromEntries(
            readdirSync(dir).map(file => [
              file,
              JSON.parse(readFileSync(path.join(dir, file), 'utf8')) as unknown,
            ])
          );
          return { ...result, written };
        };
        const reduceLockfile = (
          lockfile: unknown
        ): ReturnType<typeof reduce> => {
          const dir = freshDir();
          writeFileSync(
            path.join(dir, 'package-lock.json'),
            JSON.stringify(lockfile)
          );
          return reduce(dir);
        };
        /** The whole of what npm may see, for five entries of a lockfile. */
        const onlyTheFive = (entries: Entry[]): Record<string, unknown> => {
          const root = {
            name: 'compiler',
            version: '0.0.0',
            dependencies: Object.fromEntries(
              FIVE.map((name, i) => [name, entries[i]?.['version']])
            ),
          };
          const packages = Object.fromEntries(
            FIVE.map((name, i) => {
              const { version, resolved, integrity } = entries[i] ?? {};
              return [`node_modules/${name}`, { version, resolved, integrity }];
            })
          );
          return {
            'package.json': root,
            'package-lock.json': {
              lockfileVersion: 3,
              packages: { '': root, ...packages },
            },
          };
        };

        // The lockfile of this project, so that an upgrade which moves one of
        // the five is noticed here and not first by a release.
        const own = asRecord(
          asRecord(
            JSON.parse(
              readFileSync(path.join(REPO_ROOT, 'package-lock.json'), 'utf8')
            )
          )['packages']
        );
        const ofThisProject = reduce(REPO_ROOT);
        expectSuccess(ofThisProject);
        expect(ofThisProject.written).toEqual(
          onlyTheFive(FIVE.map(name => asRecord(own[`node_modules/${name}`])))
        );

        const REGISTRY = 'https://registry.npmjs.org';
        const honest = FIVE.map((name, i) => ({
          version: `${i}.2.3`,
          resolved: `${REGISTRY}/${name}/-/${path.basename(name)}-${i}.2.3.tgz`,
          integrity: `sha512-${i}`,
        }));
        const lockfileWith = (changes: Entry): unknown => ({
          lockfileVersion: 3,
          packages: {
            '': { name: 'root', version: '1.0.0', dependencies: { x: '1' } },
            ...Object.fromEntries(
              FIVE.map((name, i) => [`node_modules/${name}`, honest[i]])
            ),
            ...changes,
          },
        });

        // Each of these lets npm 10 run code of one package, or replace another
        // package, while it installs with `--ignore-scripts`.
        const hostile = reduceLockfile(
          lockfileWith({
            'node_modules/git': {
              resolved: 'git+ssh://git@github.com/o/git.git#1',
              hasInstallScript: true,
            },
            'node_modules/shrinkwrap': {
              resolved: `${REGISTRY}/shrinkwrap/-/shrinkwrap-1.0.0.tgz`,
              hasShrinkwrap: true,
            },
            'node_modules/bundle': {
              resolved: `${REGISTRY}/bundle/-/bundle-1.0.0.tgz`,
              bundleDependencies: ['x'],
            },
            'node_modules/bundle/node_modules/typescript': { inBundle: true },
            'node_modules/link': { resolved: 'elsewhere', link: true },
            // What the lockfile says about one of the five besides its archive.
            'node_modules/argon2': {
              ...honest[FIVE.indexOf('argon2')],
              bin: { node: 'command.js' },
              bundleDependencies: ['x'],
              dependencies: { git: '*' },
              hasShrinkwrap: true,
              inBundle: true,
              link: true,
            },
          })
        );
        expectSuccess(hostile);
        expect(hostile.written).toEqual(onlyTheFive(honest));

        const expectRefused = (
          what: string,
          name: string,
          entry?: Entry
        ): void => {
          const result = reduceLockfile(
            lockfileWith({ [`node_modules/${name}`]: entry })
          );
          expect(`${what}: exit ${result.status}`).toBe(`${what}: exit 1`);
          expect(result.output).toContain('::error::');
          expect(result.output).toContain(` ${name} `);
          expect(result.written).toEqual({});
        };
        for (const name of FIVE) {
          expectRefused(`no ${name}`, name);
        }
        const [version, integrity] = ['1.2.3', 'sha512-x'];
        const elsewhere = {
          'a git dependency': 'git+ssh://git@github.com/o/typescript.git#1',
          'a local archive': 'file:typescript-1.2.3.tgz',
          'another host':
            'https://registry.npmjs.org.example/typescript/-/typescript-1.2.3.tgz',
          'another package': `${REGISTRY}/typo-script/-/typo-script-1.2.3.tgz`,
          'another package by a detour': `${REGISTRY}/typescript/-/../../x/-/typescript-1.2.3.tgz`,
          'another version': `${REGISTRY}/typescript/-/typescript-1.2.4.tgz`,
          'no source': undefined,
        };
        for (const [what, resolved] of Object.entries(elsewhere)) {
          expectRefused(what, 'typescript', { version, resolved, integrity });
        }
        const detour = '1.2.3/../../../x/-/x-1.2.3';
        expectRefused('a version that leads elsewhere', 'typescript', {
          version: detour,
          resolved: `${REGISTRY}/typescript/-/typescript-${detour}.tgz`,
          integrity,
        });
        expectRefused('no integrity', 'typescript', {
          version,
          resolved: `${REGISTRY}/typescript/-/typescript-1.2.3.tgz`,
        });

        // Nothing to read is not a pass.
        for (const { status, written } of [
          reduce(freshDir()),
          reduceLockfile({ lockfileVersion: 1, dependencies: {} }),
        ]) {
          expect(status).toBe(1);
          expect(written).toEqual({});
        }
      }
    });

    it('refuses to compile while node_modules holds anything but the five packages the compiler needs', () => {
      const script = scriptOf('rebuild-check', REBUILD);
      if (ON_LINUX) {
        const installing = (...names: string[]): string =>
          `mkdir -p ${names.map(name => `node_modules/${name}`).join(' ')}`;

        /**
         * Runs the unchanged step with stand-ins for npm, node and ln. `npm ci`
         * does what `install` says, where it was told to install. `ln` runs
         * right before the check and also does what `leave` says, in the
         * checkout, because the step itself leaves nothing extra there.
         */
        const rebuildAfter = (
          install: string,
          leave = ':'
        ): Outcome & { calls: string[]; packed: boolean } => {
          const dir = freshDir();
          const bin = freshDir();
          const log = path.join(bin, 'calls');
          const PATH = process.env['PATH'] ?? '';
          const RUNNER_TEMP = freshDir();
          const installDir = path.join(RUNNER_TEMP, 'install');
          mkdirSync(installDir);
          const commands = {
            npm: `echo "npm $*" >> '${log}'\nif [ "$1" = ci ]; then\ncd '${installDir}'\n${install}\nfi`,
            node: `echo "node $*" >> '${log}'`,
            ln: `PATH='${PATH}'\nln "$@"\n${leave}`,
          };
          for (const [name, body] of Object.entries(commands)) {
            writeFileSync(path.join(bin, name), `#!/bin/sh -e\n${body}\n`);
            chmodSync(path.join(bin, name), 0o755);
          }
          const result = runScript(script, dir, {
            PATH: `${bin}:${PATH}`,
            RUNNER_TEMP,
          });
          return {
            ...result,
            calls: readFileSync(log, 'utf8')
              .replaceAll(installDir, '<install>')
              .trimEnd()
              .split('\n'),
            packed: existsSync(path.join(dir, 'rebuilt')),
          };
        };

        const INSTALL = 'npm ci --ignore-scripts --prefix <install>';

        // Whatever else npm installed stays where it is.
        const accepted = rebuildAfter(
          installing(
            ...FIVE,
            '.bin/node',
            '@types/jest',
            'jest/node_modules/typescript'
          )
        );
        expect(accepted.output).not.toContain('::error::');
        expect(accepted.status).toBe(0);
        expect(accepted.calls).toEqual([
          INSTALL,
          'node node_modules/typescript/bin/tsc',
          'npm pack --ignore-scripts --pack-destination rebuilt',
        ]);

        const five = installing(...FIVE);
        const refused: Record<string, [install: string, leave?: string]> = {
          'node_modules/sixth': [five, installing('sixth')],
          'node_modules/.sixth': [five, installing('.sixth')],
          'node_modules/.bin/node': [five, installing('.bin/node')],
          'node_modules/@types/jest': [five, installing('@types/jest')],
          // Where npm puts a package that is needed in a second version.
          'node_modules/argon2/node_modules': [
            installing(...FIVE, 'argon2/node_modules/undici-types'),
          ],
          'node_modules/@types/node/deep/down/node_modules': [
            installing(...FIVE, '@types/node/deep/down/node_modules/x'),
          ],
          'l node_modules/hash-wasm': [
            `${installing(...FIVE.filter(name => name !== 'hash-wasm'))}\n` +
              'ln -s /tmp node_modules/hash-wasm',
          ],
        };
        for (const [entry, [install, leave]] of Object.entries(refused)) {
          const result = rebuildAfter(install, leave);
          expect(`${entry}: exit ${result.status}`).toBe(`${entry}: exit 1`);
          expect(result.output).toContain('::error::');
          expect(result.output).toContain(entry);
          expect(result.calls).toEqual([INSTALL]);
          expect(result.packed).toBe(false);
        }

        // Nor may the rebuild go on without one of the five.
        for (const missing of FIVE) {
          const result = rebuildAfter(
            installing(...FIVE.filter(name => name !== missing))
          );
          expect(`${missing}: exit ${result.status}`).toBe(
            `${missing}: exit 1`
          );
          expect(result.output).toContain(missing);
          expect(result.calls).toEqual([INSTALL]);
          expect(result.packed).toBe(false);
        }
      }
    });

    it('refuses in the publish job any artifact other than the one tarball that was built', () => {
      const script = scriptOf('publish', 'Verify the tarball');
      if (ON_LINUX) {
        const dir = freshDir();
        const verified = path.join(dir, 'verified');
        packTarball(verified, PACKAGE);
        const good = {
          TAG: 'v1.2.3',
          TARBALL,
          EXPECTED_SHA512: sha512(path.join(verified, TARBALL)),
        };
        expect(runScript(script, dir, good).status).toBe(0);

        // The last two would satisfy `sha512sum --check`, which accepts any
        // file the list names and skips a line that starts with `#`.
        const decoy = path.join(dir, 'decoy');
        writeFileSync(decoy, 'decoy');
        for (const bad of [
          { ...good, EXPECTED_SHA512: 'b'.repeat(128) },
          { ...good, EXPECTED_SHA512: '' },
          { ...good, EXPECTED_SHA512: `${sha512(decoy)}  decoy\n#` },
          { ...good, TARBALL: '../decoy' },
          { ...good, TAG: 'v1.2.4' },
        ]) {
          const result = runScript(script, dir, bad);
          expect(result.status).toBe(1);
          expect(result.output).toContain('::error::');
        }

        writeFileSync(path.join(verified, '.npmrc'), 'registry=http://x\n');
        expect(runScript(script, dir, good).status).toBe(1);
      }
    });

    it('stops when the bundled npm is older than trusted publishing needs, and installs nothing to fix it', () => {
      const script = scriptOf(
        'publish',
        'Require an npm that supports trusted publishing'
      );
      if (ON_LINUX) {
        const exitFor = (version: string): string => {
          const dir = freshDir();
          const PATH = stubNpm(dir, `${version}\n`);
          const result = runScript(script, dir, { PATH });
          expect(npmCalls(dir)).toEqual(['--version']);
          return `${version}: ${result.status}`;
        };
        for (const version of ['9.9.4', '10.9.9', '11.5.0']) {
          expect(exitFor(version)).toBe(`${version}: 1`);
        }
        for (const version of ['11.5.1', '11.21.3', '12.0.0']) {
          expect(exitFor(version)).toBe(`${version}: 0`);
        }
      }
    });

    it('publishes on a tag push, only rehearses when asked to, and does nothing on a value it does not know', () => {
      const script = scriptOf('publish', 'Publish');
      if (ON_LINUX) {
        const exchanged =
          'npm verbose oidc Successfully retrieved and set token\n';
        const publishWith = (
          DRY_RUN: string,
          reply: string
        ): { status: number | null; calls: string[]; output: string } => {
          const dir = freshDir();
          const PATH = stubNpm(dir, reply);
          const result = runScript(script, dir, { PATH, TARBALL, DRY_RUN });
          return { ...result, calls: npmCalls(dir) };
        };

        // A tag push carries no inputs, so the value is empty.
        for (const real of ['', 'false']) {
          const result = publishWith(real, '+ @hiprax/crypto@1.2.3\n');
          expect(result.status).toBe(0);
          expect(result.calls).toHaveLength(1);
          expect(result.calls[0]).toContain(`publish ./verified/${TARBALL}`);
          expect(result.calls[0]).not.toContain('--dry-run');
        }

        const rehearsal = publishWith('true', exchanged);
        expect(rehearsal.status).toBe(0);
        expect(rehearsal.calls).toHaveLength(1);
        expect(rehearsal.calls[0]).toContain('--dry-run');

        // npm exits 0 from a dry run even when the registry refused the
        // identity, so a rehearsal has to look for the exchange itself.
        const unbound = publishWith('true', '+ @hiprax/crypto@1.2.3\n');
        expect(unbound.status).toBe(1);
        expect(unbound.output).toContain('::error::');

        const unknown = publishWith('TRUE', exchanged);
        expect(unknown.status).toBe(1);
        expect(unknown.calls).toEqual([]);
      }
    });

    it('takes the release notes from the section of that version only', () => {
      const script = scriptOf('github-release', 'Extract the release notes');
      if (ON_LINUX) {
        const dir = freshDir();
        writeFileSync(
          path.join(dir, 'CHANGELOG.md'),
          [
            '# Changelog',
            '## [Unreleased]',
            'not yet',
            '## [1.2.3] - 2026-01-02',
            'mentions (v1.2.2 and more) in prose',
            '- the fix',
            '## [1.2.2] - 2026-01-01',
            'older',
            '## 2025-01-01 (v0.9.0 - legacy title)',
            'oldest',
            '',
          ].join('\n')
        );
        const notesFor = (TAG: string): string => {
          const result = runScript(script, dir, {
            TAG,
            REPOSITORY: 'owner/repo',
          });
          expect(result.status).toBe(0);
          return readFileSync(path.join(dir, 'notes.md'), 'utf8');
        };
        expect(notesFor('v1.2.3')).toBe(
          'mentions (v1.2.2 and more) in prose\n- the fix\n'
        );
        expect(notesFor('v1.2.2')).toBe('older\n');
        expect(notesFor('v0.9.0')).toBe('oldest\n');
        expect(notesFor('v3.0.0')).toContain(
          'https://github.com/owner/repo/blob/main/CHANGELOG.md'
        );
      }
    });
  });
});

describe('the suite that looks after the configuration of Jest', () => {
  it('is itself one of the files that Jest runs', () => {
    // `gate-surface.test.ts` fails if a setting leaves a test file out. It cannot
    // say so if the same setting leaves out that suite too.
    const { status, stdout } = spawnSync(
      process.execPath,
      [
        path.join(REPO_ROOT, 'node_modules', 'jest', 'bin', 'jest.js'),
        '--listTests',
        '--json',
        `--cacheDirectory=${path.join(TEST_DIR, 'jest-cache')}`,
      ],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 120_000 }
    );
    expect(status).toBe(0);
    expect(
      (JSON.parse(stdout) as string[]).map(file => path.basename(file))
    ).toContain('gate-surface.test.ts');
  });
});
