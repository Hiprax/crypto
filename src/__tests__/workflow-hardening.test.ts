/**
 * Workflow-hardening tests.
 *
 * `release.yml` is the only automated path to the npm registry, so what it is allowed to
 * do is a security property of every published version. A workflow file has no
 * compiler: nothing stops an edit from giving a job that runs `npm ci` the
 * publish identity, or from swapping a commit SHA back to a movable tag. This
 * suite pins the design described in SECURITY.md "Release integrity".
 *
 * Two kinds of check, because each misses what the other sees:
 *
 *   1. STRUCTURE. The parsed YAML is inspected for who holds which permission,
 *      what each job needs, and what must not appear at all.
 *   2. BEHAVIOUR. The shell of the steps that make a decision (is this the
 *      right tag, is this the same tarball, is this npm new enough, is this a
 *      rehearsal) is taken from the real file and executed against good and
 *      hostile input. A step that merely looks right is not a gate.
 *
 * The behavioural half runs only on Linux, the operating system of the runner
 * those scripts are written for (GNU `find`, `tar`, `sort -V`). Everywhere else
 * each of those tests still asserts that the step exists. Recorded exception:
 * 2026-12-22, owner Hiprax, to be re-justified by 2027-04-25.
 */
import { describe, it, expect, afterAll } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parse } from 'yaml';

const REPO_ROOT = process.cwd();
const TEST_DIR = mkdtempSync(path.join(os.tmpdir(), 'hiprax-crypto-workflow-'));
const ON_LINUX = process.platform === 'linux';

afterAll(() => {
  rmSync(TEST_DIR, { recursive: true, force: true });
});

type Step = {
  name: string;
  uses: string;
  run: string;
  with: Record<string, unknown>;
  env: Record<string, unknown>;
  /** Every key the step declares, including ones this suite does not model. */
  keys: string[];
};

type Job = {
  id: string;
  if: string;
  needs: string[];
  permissions: unknown;
  environment: unknown;
  defaults: unknown;
  steps: Step[];
};

type Workflow = {
  /** The file without its comments, for checks on what must not appear. */
  effective: string;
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
  const raw = readFileSync(
    path.join(REPO_ROOT, '.github', 'workflows', file),
    'utf8'
  );
  const doc = asRecord(parse(raw));
  const inputs = asRecord(
    asRecord(asRecord(doc['on'])['workflow_dispatch'])['inputs']
  );
  return {
    effective: commandsOf(raw),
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
        if: asText(job['if']),
        needs: asList(job['needs']).map(String),
        permissions: job['permissions'],
        environment: job['environment'],
        defaults: job['defaults'],
        steps: asList(job['steps'])
          .map(asRecord)
          .map(step => ({
            name: asText(step['name']),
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
  if: '',
  needs: [],
  permissions: undefined,
  environment: undefined,
  defaults: undefined,
  steps: [],
};

const shellOf = (job: Job): string =>
  job.steps.map(step => commandsOf(step.run)).join('\n');

const INSTALLS_PACKAGES = /\bnpm\s+(?:ci|i|install|add|exec|x)\b|\bnpx\b/;

describe('release.yml', () => {
  const workflow = loadWorkflow('release.yml');
  const steps = workflow.jobs.flatMap(job => job.steps);
  const jobNamed = (id: string): Job =>
    workflow.jobs.find(job => job.id === id) ?? { id, ...EMPTY_JOB };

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
      const uses = steps.map(step => step.uses).filter(Boolean);
      expect(uses.length).toBeGreaterThan(0);
      for (const value of uses) {
        expect(value).toMatch(/^[^@]+@[0-9a-f]{40}$/);
      }
      const usesLines = workflow.effective
        .split('\n')
        .filter(line => /^\s*(?:- )?uses:/.test(line));
      expect(usesLines).toHaveLength(uses.length);
      for (const line of usesLines) {
        expect(line).toMatch(/@[0-9a-f]{40} # v\d+\.\d+\.\d+$/);
      }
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
      const checkouts = steps.filter(step =>
        step.uses.startsWith('actions/checkout')
      );
      expect(checkouts.length).toBeGreaterThan(0);
      for (const step of checkouts) {
        expect(step.with['persist-credentials']).toBe(false);
      }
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
      env: Record<string, string>
    ): { status: number | null; output: string } => {
      const result = spawnSync(
        'bash',
        ['--noprofile', '--norc', '-eo', 'pipefail', '-c', script],
        {
          cwd,
          encoding: 'utf8',
          timeout: 30_000,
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
