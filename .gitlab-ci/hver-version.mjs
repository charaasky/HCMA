import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const token = process.env.GITLAB_PERSONAL_ACCESS_TOKEN || process.env.GITLAB_TOKEN || process.env.GITLAB_ACCESS_TOKEN;
const { CI_API_V4_URL: api, CI_PROJECT_ID: project, CI_PIPELINE_ID: pipeline, CI_COMMIT_SHA: commit, CI_COMMIT_BRANCH: branch, CI_DEFAULT_BRANCH: main = 'main' } = process.env;
const kind = process.argv[2] || 'resolve';
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
const pattern = /^hver\/(attempt|qa)\/(\d+)\/(\d{4}\.[1-9]\d*\.(?:0|[1-9]\d*))$/;

function tags() {
  return git('tag', '--list', 'hver/*').split('\n').filter(Boolean).map(name => {
    const match = name.match(pattern);
    return match && { name, kind: match[1], pipeline: BigInt(match[2]), core: match[3] };
  }).filter(Boolean);
}
function dateBase() {
  const zone = process.env.VERSION_TIMEZONE || 'UTC';
  const formatter = new Intl.DateTimeFormat('en-CA', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit' });
  const parts = Object.fromEntries(formatter.formatToParts(new Date()).map(p => [p.type, p.value]));
  const year = Number(parts.year), month = Number(parts.month), day = Number(parts.day);
  const doy = Math.floor((Date.UTC(year, month - 1, day) - Date.UTC(year, 0, 1)) / 86400000) + 1;
  return `${year}.${doy}`;
}
function compare(a, b) {
  const aa = a.split('.').map(BigInt), bb = b.split('.').map(BigInt);
  for (let i = 0; i < 3; i++) if (aa[i] !== bb[i]) return aa[i] > bb[i] ? 1 : -1;
  return 0;
}
function isAncestor(ref) {
  try { execFileSync('git', ['merge-base', '--is-ancestor', ref, commit], { stdio: 'ignore' }); return true; }
  catch { return false; }
}
async function createTag(name) {
  if (!token || !api || !project) throw new Error('A GitLab project API token and CI_API_V4_URL/CI_PROJECT_ID are required to persist HVer assignments.');
  const response = await fetch(`${api}/projects/${encodeURIComponent(project)}/repository/tags`, {
    method: 'POST', headers: { 'PRIVATE-TOKEN': token, 'Content-Type': 'application/json' },
    body: JSON.stringify({ tag_name: name, ref: commit }),
  });
  if (!response.ok) throw new Error(`Could not create HVer reservation (GitLab HTTP ${response.status}): ${await response.text()}`);
}
function validateCore(core) {
  if (!/^\d{4}\.[1-9]\d*\.(?:0|[1-9]\d*)$/.test(core)) throw new Error('Invalid HVer numeric core.');
  const [year, day] = core.split('.').map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  if (!year || day > (leap ? 366 : 365)) throw new Error('Invalid HVer calendar date.');
  return core;
}
function legacyReleaseCore(tag) {
  const match = tag.match(/^(\d{4})\.(\d+)\.(\d+)$/);
  if (!match) return null;
  try { return validateCore(`${match[1]}.${BigInt(match[2])}.${BigInt(match[3])}`); }
  catch { return null; }
}
function selectAncestor(list, tagKind) {
  const tree = git('rev-parse', `${commit}^{tree}`);
  const candidates = list.filter(t => t.kind === tagKind && isAncestor(t.name) && git('rev-parse', `${t.name}^{tree}`) === tree).sort((a, b) => a.pipeline > b.pipeline ? -1 : a.pipeline < b.pipeline ? 1 : 0);
  if (!candidates.length) throw new Error(`No ${tagKind} HVer reservation with identical source content found in this commit's history; promote a validated version first.`);
  return candidates[0].core;
}
async function run() {
  if (!pipeline || !commit || !branch) throw new Error('Missing CI_PIPELINE_ID, CI_COMMIT_SHA or CI_COMMIT_BRANCH.');
  git('fetch', '--tags', 'origin');
  const list = tags();
  if (kind === 'qa') {
    const core = validateCore(process.env.HVER_CORE || '');
    const name = `hver/qa/${pipeline}/${core}`;
    if (list.some(t => t.name === name)) {
      if (git('rev-list', '-n', '1', name) !== commit) throw new Error('Existing QA marker belongs to another commit.');
    } else await createTag(name);
    return;
  }
  let core;
  if (process.env.VERSION_OVERRIDE === '1') {
    const variable = branch === main ? process.env.E3_VERSION : branch === 'testing' ? process.env.E2_VERSION : process.env.E1_VERSION;
    if (!variable) throw new Error('VERSION_OVERRIDE=1 requires the corresponding E1_VERSION, E2_VERSION or E3_VERSION.');
    core = validateCore(variable.replace(/-(develop|testing|staging)$/, ''));
  } else if (branch === 'develop' || (branch === main && process.env.HVER_RELEASE_MODE === 'direct')) {
    const previous = list.find(t => t.kind === 'attempt' && t.pipeline === BigInt(pipeline));
    if (previous) {
      if (git('rev-list', '-n', '1', previous.name) !== commit) throw new Error('Existing attempt reservation belongs to another commit.');
      core = previous.core;
    }
    else {
      const base = dateBase();
      const manifestVersion = existsSync('package.json') ? JSON.parse(readFileSync('package.json', 'utf8')).version || '' : '';
      const manifestCore = legacyReleaseCore(manifestVersion.replace(/-(develop|testing|staging)$/, ''));
      const candidates = [...list.filter(t => t.kind === 'attempt').map(t => t.core), ...git('tag', '--list').split('\n').map(legacyReleaseCore).filter(Boolean), ...[manifestCore].filter(Boolean)];
      const latest = candidates.sort(compare).at(-1);
      if (latest && compare(`${base}.0`, latest) < 0 && !latest.startsWith(`${base}.`)) throw new Error('Current date is earlier than the latest HVer allocation.');
      const next = latest?.startsWith(`${base}.`) ? BigInt(latest.split('.')[2]) + 1n : 0n;
      core = `${base}.${next}`;
      await createTag(`hver/attempt/${pipeline}/${core}`);
    }
  } else if (branch === 'testing') core = selectAncestor(list, 'attempt');
  else if (branch === main) core = selectAncestor(list, 'qa');
  else throw new Error(`Unsupported HVer branch: ${branch}`);
  validateCore(core);
  writeFileSync('hver.env', `HVER_CORE=${core}\n`);
  console.log(`HVer core: ${core}`);
}
run().catch(error => { console.error(`HVer: ${error.message}`); process.exitCode = 1; });
