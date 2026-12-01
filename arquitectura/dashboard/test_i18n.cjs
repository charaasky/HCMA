// Run with: node arquitectura/dashboard/test_i18n.cjs
// Exercise the actual embedded catalogs and resolver without starting the dashboard.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const mainScript = html.match(/<script>\s*([\s\S]*?)<\/script>/);
assert.ok(mainScript, 'dashboard script not found');
new vm.Script(mainScript[1], {filename:'index.html'});
const start = html.indexOf('const LANGS =');
const end = html.indexOf('function langOptions()');
assert(start !== -1 && end > start, 'dashboard localization code not found');
const localization = html.slice(start, end);

function load(saved) {
  const context = { localStorage: { getItem: () => saved } };
  vm.runInNewContext(localization + '\nthis.api = { LANGS, I18N, getLang: () => LANG, setLang: l => { LANG = l; }, t, formatMessage };', context);
  return context.api;
}

const fresh = load(null);
assert.equal(fresh.getLang(), 'en');
assert.equal(load('invalid-locale').getLang(), 'en');
for (const {code} of fresh.LANGS) assert.equal(load(code).getLang(), code);
assert.equal(load('es').t('iniciar_sesion'), 'Iniciar sesión');
assert.equal(load('es').t('Motivo legal del borrado del árbol:'), 'Motivo legal del borrado del árbol:');
assert.equal(fresh.t('Motivo legal del borrado del árbol:'), 'Legal reason for deleting the tree:');
assert.equal(fresh.t('propuesta de borrado registrada'), 'deletion proposal recorded');
assert.equal(fresh.t('ejecutada'), 'executed');
assert.match(fresh.t('Categoría (etica|moral|peligroso|error|pii|legal|otro):'), /etica\|moral\|peligroso\|error\|pii\|legal\|otro/);

// A missing translation uses English, while an unknown key remains observable.
fresh.I18N.en.__fallback_test = 'English fallback';
fresh.setLang('fr');
assert.equal(fresh.t('__fallback_test'), 'English fallback');
assert.equal(fresh.t('__missing_test'), '__missing_test');

// Stable messages have complete English/Spanish entries and matching variables.
const stableKeys = Object.keys(fresh.I18N.en).filter(k => k.startsWith('service.') || k.startsWith('vm.'));
const placeholders = s => [...s.matchAll(/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/g)].map(m => m[1]).sort();
for (const key of stableKeys) {
  assert.ok(key in fresh.I18N.es, `missing Spanish entry: ${key}`);
  assert.deepEqual(placeholders(fresh.I18N.en[key]), placeholders(fresh.I18N.es[key]), `placeholder mismatch: ${key}`);
}
fresh.setLang('en');
assert.equal(fresh.formatMessage('service.confirm', {action: 'Start', service: '{action}'}), 'Start service {action}?');
assert.equal(fresh.formatMessage('vm.maximum', {}), 'max {max}');
fresh.setLang('fr');
assert.equal(fresh.t('vm.save_restart'), 'Save and restart VM');
fresh.setLang('en');

// All static labels and literal t() calls need English entries. Product names
// are deliberately passed through unchanged rather than translated.
const staticKeys = [...html.matchAll(/data-i18n="([^"]+)"/g)].map(m => m[1]);
const literalKeys = [...html.matchAll(/\bt\(\s*(['"])((?:\\.|(?!\1).)*)\1\s*\)/g)].map(m => m[2]);
const unchanged = new Set(['hcma-monitor', 'hcma-proxy', 'gVisor (runsc)']);
const missing = [...new Set([...staticKeys, ...literalKeys].filter(k => !(k in fresh.I18N.en) && !unchanged.has(k)))];
assert.deepEqual(missing, [], 'missing English message keys');

// Exercise the real confirmation and request paths with mocked I/O. No service
// or VM is touched, and cancel must not send a request.
async function checkControls() {
  const controls = html.slice(html.indexOf('async function accionServicio('), html.indexOf('async function loadOverview()'));
  let accepted = false, prompt = '', requests = [];
  const elements = {vm_vcpu:{value:'2'}, vm_mem:{value:'512'}, vm_smt:{checked:true}};
  const context = {
    t:fresh.t, formatMessage:fresh.formatMessage, $:id => elements[id],
    confirm:message => {prompt = message; return accepted;},
    fetch:async (url, opts) => {requests.push({url, body:JSON.parse(opts.body)}); return {json:async () => ({ok:true})};},
    toast:() => {}, setTimeout:() => {}, loadServicios:() => {},
  };
  vm.runInNewContext(controls + '\nthis.controls = {accionServicio, saveVmConfig};', context);
  await context.controls.saveVmConfig();
  assert.match(prompt, /Running workloads will be terminated/);
  assert.equal(requests.length, 0);
  accepted = true;
  await context.controls.saveVmConfig();
  assert.deepEqual(requests.pop(), {url:'/api/vm/config', body:{vcpu_count:2, mem_size_mib:512, smt:true}});
  accepted = false;
  await context.controls.accionServicio('hcma-monitor', 'restart');
  assert.equal(prompt, 'Restart service hcma-monitor?');
  assert.equal(requests.length, 0);
  accepted = true;
  await context.controls.accionServicio('hcma-monitor', 'restart');
  assert.deepEqual(requests.pop(), {url:'/api/servicio/accion', body:{servicio:'hcma-monitor', accion:'restart'}});
  fresh.setLang('es');
  accepted = false;
  await context.controls.saveVmConfig();
  assert.match(prompt, /Se terminarán las cargas en ejecución/);
  assert.equal(requests.length, 0);
}
checkControls().then(() => console.log('Dashboard localization checks passed')).catch(err => {console.error(err); process.exitCode = 1;});
