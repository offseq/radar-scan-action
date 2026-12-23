import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { commit, git, mockRadar, repo, runScript, stubBin, tmp } from './helpers.mjs';

const MANIFEST = '{\n    "name": "web",\n    "dependencies": {\n        "lodash": "^4.17.15"\n    }\n}\n';
const lock = (lodash, qs) => JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { dependencies: { lodash: '^4.17.15' } },
    'node_modules/lodash': { version: lodash },
    'node_modules/body/node_modules/qs': { version: qs }
  }
}, null, 2) + '\n';

const PLAN = {
  plan: [
    { name: 'lodash', from: '4.17.15', to: '4.17.21', direct: true, major: false, strategy: 'bump', findings: ['CVE-2021-23337'] },
    { name: 'qs', from: '6.5.2', to: '6.5.3', direct: false, major: false, strategy: 'update', findings: ['CVE-2022-24999'] }
  ],
  skipped: [{ name: 'local-thing', reason: 'file: dependency' }],
  manifestPatch: { dependencies: { lodash: '^4.17.21' } }
};

async function setup({ planRoute = { status: 200, body: { success: true, data: PLAN } }, newLock = lock('4.17.21', '6.5.3'), prList = '', dirs = ['web'], rules = [] } = {}) {
  const remote = tmp();
  git(remote, 'init', '-q', '--bare', '-b', 'main');
  const root = repo();
  const start = commit(root, {
    ...Object.fromEntries(dirs.flatMap(d => [[`${d}/package.json`, MANIFEST], [`${d}/package-lock.json`, lock('4.17.15', '6.5.2')]])),
    '.github/radar.yml': 'fixes:\n  enabled: true\n'
  });
  git(root, 'remote', 'add', 'origin', remote);
  git(root, 'push', '-q', 'origin', 'main');
  const scratch = tmp();
  const files = join(scratch, 'files.json');
  writeFileSync(files, JSON.stringify({ files: [...dirs.map(d => `${d}/package-lock.json`), 'yarn.lock'].map(filename => ({ filename, mode: 'full' })) }));
  const report = join(scratch, 'report.json');
  writeFileSync(report, JSON.stringify({ data: { findings: [{ purl: 'pkg:npm/lodash@4.17.15', cveId: 'CVE-2021-23337', kev: true, exploited: true, file: 'web/package-lock.json' }] } }));
  writeFileSync(join(scratch, 'new-lock.json'), newLock);
  const radar = await mockRadar({ '/api/v1/fix/plan': planRoute });
  const bin = stubBin([
    ...rules,
    { match: '^gh api repos/acme/app --jq .default_branch$', stdout: 'main\n' },
    { match: '^gh pr list', stdout: prList },
    { match: '^gh pr create', stdout: 'https://github.com/acme/app/pull/9\n' },
    { match: '^gh pr edit', stdout: '' },
    { match: '^npm install --package-lock-only --ignore-scripts --no-audit --no-fund$', copy: [join(scratch, 'new-lock.json'), 'package-lock.json'] },
    { match: '^npm update [^ ]+ --package-lock-only --ignore-scripts --no-audit --no-fund$', stdout: '' }
  ]);
  const env = {
    GH_TOKEN: 't', GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main', RADAR_API_KEY: 'k', RADAR_URL: radar.url,
    RADAR_CONFIG: '.github/radar.yml', RADAR_ALLOW_MAJOR: 'false', RADAR_FILES: files, RADAR_REPORT: report
  };
  return { root, remote, start, radar, bin, env };
}

test('opens one fix PR per npm lockfile from the default branch without touching it', async () => {
  const { root, remote, start, radar, bin, env } = await setup();
  const r = await runScript('fix-prs.sh', { cwd: root, path: bin.dir, env });
  radar.close();
  assert.equal(r.code, 0, r.stdout + r.stderr);

  const [req] = radar.requests;
  assert.equal(req.headers['x-api-key'], 'k');
  assert.deepEqual(Object.keys(req.body).sort(), ['allowMajor', 'config', 'filename', 'lockfile', 'manifest']);
  assert.equal(req.body.allowMajor, false);
  assert.equal(req.body.filename, 'web/package-lock.json');
  assert.equal(req.body.config, 'fixes:\n  enabled: true\n');

  assert.equal(git(remote, 'rev-parse', 'main'), start);
  const branch = 'offseq-radar/fix/web';
  assert.equal(git(remote, 'rev-parse', `${branch}^`), start);
  assert.equal(git(remote, 'log', '-1', '--format=%an <%ae>|%s', branch),
    'github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>|Radar: fix 2 vulnerabilities in web/package-lock.json');
  const manifest = git(remote, 'show', `${branch}:web/package.json`);
  assert.match(manifest, /\n {8}"lodash": "\^4\.17\.21"\n/);
  assert.doesNotMatch(manifest, /minimist/);
  assert.match(git(remote, 'show', `${branch}:web/package-lock.json`), /"version": "4\.17\.21"/);

  assert.equal(git(root, 'symbolic-ref', '--short', 'HEAD'), 'main');
  assert.equal(git(root, 'rev-parse', 'HEAD'), start);
  assert.equal(git(root, 'status', '--porcelain'), '');
  assert.equal(readFileSync(join(root, 'web/package.json'), 'utf8'), MANIFEST);

  const create = bin.calls().find(c => c.bin === 'gh' && c.args[1] === 'create');
  assert.deepEqual(create.args.slice(0, 10), ['pr', 'create', '--repo', 'acme/app', '--base', 'main', '--head', branch, '--title', 'Radar: fix 2 vulnerabilities in web/package-lock.json']);
  const body = readFileSync(join(r.runner, 'radar-fix', 'body.md'), 'utf8');
  assert.match(body, /\| `lodash` \| 4\.17\.15 \| 4\.17\.21 \| CVE-2021-23337 \| CISA KEV, exploited, direct \|/);
  assert.match(body, /`local-thing`: file: dependency/);
  assert.deepEqual(JSON.parse(r.outputs['fix-prs']), ['https://github.com/acme/app/pull/9']);
});

test('an existing fix PR is updated and unresolved upgrades are dropped', async () => {
  const { root, radar, bin, env } = await setup({ planRoute: { status: 200, body: PLAN }, newLock: lock('4.17.21', '6.5.2'), prList: 'https://github.com/acme/app/pull/3 Radar: fix 2 vulnerabilities in web/package-lock.json\n' });
  const r = await runScript('fix-prs.sh', { cwd: root, path: bin.dir, env });
  radar.close();
  assert.equal(r.code, 0, r.stdout + r.stderr);
  const edit = bin.calls().find(c => c.bin === 'gh' && c.args[1] === 'edit');
  assert.deepEqual(edit.args.slice(0, 5), ['pr', 'edit', 'https://github.com/acme/app/pull/3', '--title', 'Radar: fix 1 vulnerability in web/package-lock.json']);
  assert.match(readFileSync(join(r.runner, 'radar-fix', 'body.md'), 'utf8'), /`qs`: npm did not resolve 6\.5\.3 or later/);
  assert.match(r.stdout, /Not fixed: qs: npm did not resolve 6\.5\.3 or later/);
  assert.deepEqual(JSON.parse(r.outputs['fix-prs']), ['https://github.com/acme/app/pull/3']);
});

const hashed = dir => `offseq-radar/fix/${dir.replaceAll('/', '-')}-${execFileSync('git', ['hash-object', '--stdin'], { input: dir, encoding: 'utf8' }).slice(0, 8)}`;

test('directories that differ only in special characters get their own branch', async () => {
  const { root, remote, radar, bin, env } = await setup({ dirs: ['a-b', 'a/b'] });
  const r = await runScript('fix-prs.sh', { cwd: root, path: bin.dir, env });
  radar.close();
  assert.equal(r.code, 0, r.stdout + r.stderr);
  for (const [branch, dir] of [['offseq-radar/fix/a-b', 'a-b'], [hashed('a/b'), 'a/b']]) {
    assert.equal(git(remote, 'diff', '--name-only', 'main', branch), `${dir}/package-lock.json\n${dir}/package.json`);
  }
});

test('a pull request opened under the unhashed branch keeps it only for its own lockfile', async () => {
  for (const [dir, branch, url] of [['a/b', 'offseq-radar/fix/a-b', 'pull/4'], ['a_b/c', hashed('a_b/c'), 'pull/9']]) {
    const { root, remote, radar, bin, env } = await setup({
      dirs: [dir],
      rules: [{ match: '^gh pr list .*--head offseq-radar/fix/(a-b|a_b-c) ', stdout: 'https://github.com/acme/app/pull/4 Radar: fix 1 vulnerability in a/b/package-lock.json\n' }]
    });
    const r = await runScript('fix-prs.sh', { cwd: root, path: bin.dir, env });
    radar.close();
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.equal(git(remote, 'for-each-ref', '--format=%(refname:short)', 'refs/heads/offseq-radar'), branch);
    assert.deepEqual(JSON.parse(r.outputs['fix-prs']), [`https://github.com/acme/app/${url}`]);
  }
});

test('a fork pull request from a branch of the same name is never taken over', async () => {
  const { root, radar, bin, env } = await setup();
  const r = await runScript('fix-prs.sh', { cwd: root, path: bin.dir, env });
  radar.close();
  assert.equal(r.code, 0, r.stdout + r.stderr);
  const { args } = bin.calls().find(c => c.args[1] === 'list');
  assert.match(args[args.indexOf('--json') + 1], /isCrossRepository/);
  const pick = prs => execFileSync('jq', ['-r', args[args.indexOf('--jq') + 1]], { input: JSON.stringify(prs), encoding: 'utf8' });
  const fork = { url: 'u/1', title: 'fork', isCrossRepository: true };
  assert.equal(pick([fork]), '');
  assert.equal(pick([fork, { url: 'u/2', title: 'own', isCrossRepository: false }]), 'u/2 own\n');
});

test('a free plan warns without failing or pushing', async () => {
  const { root, remote, radar, bin, env } = await setup({ planRoute: { status: 403, body: { error: 'Paid plan required', message: 'Fix PRs need Pro.' } } });
  const r = await runScript('fix-prs.sh', { cwd: root, path: bin.dir, env });
  radar.close();
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /::warning::Fix PRs need a paid Radar plan: Fix PRs need Pro\./);
  assert.equal(git(remote, 'branch', '--list', 'offseq-radar/*'), '');
  assert.deepEqual(JSON.parse(r.outputs['fix-prs']), []);
});

test('only runs on the default branch outside pull requests', async () => {
  const { root, radar, bin, env } = await setup();
  for (const extra of [{ GITHUB_EVENT_NAME: 'pull_request' }, { GITHUB_REF: 'refs/heads/feature' }]) {
    const r = await runScript('fix-prs.sh', { cwd: root, path: bin.dir, env: { ...env, ...extra } });
    assert.equal(r.code, 0);
    assert.match(r.stdout, /fix-prs runs on/);
    assert.equal(r.outputs['fix-prs'], '[]');
  }
  radar.close();
  assert.equal(radar.requests.length, 0);
});

test('a lockfile npm leaves unchanged opens no PR', async () => {
  const plan = { plan: [{ name: 'gone', from: '1.0.0', to: '1.0.1', direct: false, strategy: 'update', findings: ['CVE-1'] }], skipped: [], manifestPatch: {} };
  const { root, remote, radar, bin, env } = await setup({ planRoute: { status: 200, body: plan }, newLock: lock('4.17.15', '6.5.2') });
  const r = await runScript('fix-prs.sh', { cwd: root, path: bin.dir, env });
  radar.close();
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /web\/package-lock\.json is already up to date/);
  assert.equal(git(remote, 'branch', '--list', 'offseq-radar/*'), '');
  assert.ok(bin.calls().some(c => c.bin === 'npm' && c.args.join(' ').startsWith('update gone ')));
});

test('a malformed plan response fails the step', async () => {
  const { root, radar, bin, env } = await setup({ planRoute: { status: 200, body: { success: true } } });
  const r = await runScript('fix-prs.sh', { cwd: root, path: bin.dir, env });
  radar.close();
  assert.equal(r.code, 1);
  assert.match(r.stderr, /::error::The fix plan response has no plan/);
  assert.equal(git(root, 'status', '--porcelain'), '');
});

test('allow-major is passed on, and a major upgrade in the plan reaches the pull request', async () => {
  const major = { name: 'lodash', from: '3.10.1', to: '4.17.21', direct: true, major: true, strategy: 'bump', findings: ['CVE-2021-23337'] };
  const { root, remote, radar, bin, env } = await setup({ planRoute: { status: 200, body: { data: { ...PLAN, plan: [major] } } } });
  const r = await runScript('fix-prs.sh', { cwd: root, path: bin.dir, env: { ...env, RADAR_ALLOW_MAJOR: 'true' } });
  radar.close();
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.equal(radar.requests[0].body.allowMajor, true);
  assert.match(git(remote, 'show', 'offseq-radar/fix/web:web/package.json'), /"lodash": "\^4\.17\.21"/);
});
