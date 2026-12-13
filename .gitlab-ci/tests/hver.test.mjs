import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('../hver-version.mjs', import.meta.url));
const resolver = fileURLToPath(new URL('../resolve-version.sh', import.meta.url));
const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
function run(cwd, env, mode) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, [script, ...(mode ? [mode] : [])], { cwd, env: { ...process.env, ...env } });
    let output = ''; child.stdout.on('data', d => output += d); child.stderr.on('data', d => output += d);
    child.on('close', code => resolve({ code, output }));
  });
}

test('allocation, retry and promotion preserve the core across days and gates', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'hver-ci-'));
  const bare = path.join(root, 'origin.git'), repo = path.join(root, 'repo');
  git(root, 'init', '--bare', bare); git(root, 'clone', bare, repo);
  git(repo, 'config', 'user.name', 'Test'); git(repo, 'config', 'user.email', 'test@example.invalid');
  writeFileSync(path.join(repo, 'a'), 'content'); writeFileSync(path.join(repo, 'package.json'), '{"version":"1.0.0"}'); git(repo, 'add', 'a', 'package.json'); git(repo, 'commit', '-m', 'develop');
  git(repo, 'push', 'origin', 'HEAD:refs/heads/develop');
  const sha = git(repo, 'rev-parse', 'HEAD');
  const mock = path.join(root, 'mock-fetch.mjs');
  writeFileSync(mock, `import { execFileSync } from 'node:child_process';
    globalThis.fetch = async (_url, options) => {
      const data = JSON.parse(options.body);
      try {
        execFileSync('git', ['tag', data.tag_name, data.ref]);
        execFileSync('git', ['push', 'origin', 'refs/tags/' + data.tag_name], { stdio: 'ignore' });
        return { ok: true, status: 201, text: async () => '' };
      } catch (error) { return { ok: false, status: 500, text: async () => error.message }; }
    };`);
  const common = { NODE_OPTIONS: `--import=${mock}`, CI_API_V4_URL: 'https://example.invalid/api/v4', CI_PROJECT_ID: '1', CI_COMMIT_SHA: sha, CI_DEFAULT_BRANCH: 'main', GITLAB_PERSONAL_ACCESS_TOKEN: 'fake', VERSION_TIMEZONE: 'UTC', VERSION_OVERRIDE: '0' };
  try {
    let result = await run(repo, { ...common, CI_PIPELINE_ID: '1', CI_COMMIT_BRANCH: 'develop' }); assert.equal(result.code, 0, result.output);
    const core = readFileSync(path.join(repo, 'hver.env'), 'utf8').trim().split('=')[1];
    result = await run(repo, { ...common, CI_PIPELINE_ID: '1', CI_COMMIT_BRANCH: 'develop' }); assert.equal(result.code, 0, result.output);
    assert.equal(readFileSync(path.join(repo, 'hver.env'), 'utf8').trim(), `HVER_CORE=${core}`);
    result = await run(repo, { ...common, CI_PIPELINE_ID: '2', CI_COMMIT_BRANCH: 'testing' }); assert.equal(result.code, 0, result.output);
    assert.equal(readFileSync(path.join(repo, 'hver.env'), 'utf8').trim(), `HVER_CORE=${core}`);
    result = await run(repo, { ...common, CI_PIPELINE_ID: '3', CI_COMMIT_BRANCH: 'main' }); assert.notEqual(result.code, 0);
    result = await run(repo, { ...common, CI_PIPELINE_ID: '2', CI_COMMIT_BRANCH: 'testing', HVER_CORE: core }, 'qa'); assert.equal(result.code, 0, result.output);
    result = await run(repo, { ...common, CI_PIPELINE_ID: '3', CI_COMMIT_BRANCH: 'main' }); assert.equal(result.code, 0, result.output);
    assert.equal(readFileSync(path.join(repo, 'hver.env'), 'utf8').trim(), `HVER_CORE=${core}`);
    result = await run(repo, { ...common, CI_PIPELINE_ID: '4', CI_COMMIT_BRANCH: 'develop' }); assert.equal(result.code, 0, result.output);
    const next = readFileSync(path.join(repo, 'hver.env'), 'utf8').trim().split('=')[1];
    assert.equal(BigInt(next.split('.')[2]), BigInt(core.split('.')[2]) + 1n);
    for (const [environment, suffix] of [['e1', '-develop'], ['e2', '-testing'], ['e3', '']]) {
      const version = execFileSync('sh', [resolver, environment], { encoding: 'utf8', env: { ...process.env, VERSION_OVERRIDE: '0', HVER_CORE: core } }).trim();
      assert.equal(version, core + suffix);
    }
    result = await run(repo, { ...common, CI_PIPELINE_ID: '5', CI_COMMIT_BRANCH: 'main', VERSION_OVERRIDE: '1', E3_VERSION: '2026.366.0' }); assert.notEqual(result.code, 0);
    writeFileSync(path.join(repo, 'a'), 'different content'); git(repo, 'add', 'a'); git(repo, 'commit', '-m', 'unvalidated change');
    const changed = git(repo, 'rev-parse', 'HEAD');
    result = await run(repo, { ...common, CI_COMMIT_SHA: changed, CI_PIPELINE_ID: '6', CI_COMMIT_BRANCH: 'main' }); assert.notEqual(result.code, 0);
    rmSync(path.join(repo, 'package.json')); git(repo, 'add', '-u'); git(repo, 'commit', '-m', 'non-node project');
    const nonNode = git(repo, 'rev-parse', 'HEAD');
    result = await run(repo, { ...common, CI_COMMIT_SHA: nonNode, CI_PIPELINE_ID: '7', CI_COMMIT_BRANCH: 'develop' }); assert.equal(result.code, 0, result.output);
    result = await run(repo, { ...common, CI_COMMIT_SHA: nonNode, CI_PIPELINE_ID: '8', CI_COMMIT_BRANCH: 'main', HVER_RELEASE_MODE: 'direct' }); assert.equal(result.code, 0, result.output);
    const direct = readFileSync(path.join(repo, 'hver.env'), 'utf8');
    result = await run(repo, { ...common, CI_COMMIT_SHA: nonNode, CI_PIPELINE_ID: '8', CI_COMMIT_BRANCH: 'main', HVER_RELEASE_MODE: 'direct' }); assert.equal(result.code, 0, result.output);
    assert.equal(readFileSync(path.join(repo, 'hver.env'), 'utf8'), direct);

  } finally { rmSync(root, { recursive: true, force: true }); }
});
