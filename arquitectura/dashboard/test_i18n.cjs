// Run with: node arquitectura/dashboard/test_i18n.cjs
// Exercise the actual embedded catalogs and resolver without starting the dashboard.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const start = html.indexOf('const LANGS =');
const end = html.indexOf('function langOptions()');
assert(start !== -1 && end > start, 'dashboard localization code not found');
const localization = html.slice(start, end);

function load(saved) {
  const context = { localStorage: { getItem: () => saved } };
  vm.runInNewContext(localization + '\nthis.api = { LANGS, I18N, getLang: () => LANG, setLang: l => { LANG = l; }, t };', context);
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

// All static labels and literal t() calls need English entries. Product names
// are deliberately passed through unchanged rather than translated.
const staticKeys = [...html.matchAll(/data-i18n="([^"]+)"/g)].map(m => m[1]);
const literalKeys = [...html.matchAll(/\bt\(\s*(['"])((?:\\.|(?!\1).)*)\1\s*\)/g)].map(m => m[2]);
const unchanged = new Set(['hcma-monitor', 'hcma-proxy', 'gVisor (runsc)']);
const missing = [...new Set([...staticKeys, ...literalKeys].filter(k => !(k in fresh.I18N.en) && !unchanged.has(k)))];
assert.deepEqual(missing, [], 'missing English message keys');
console.log('Dashboard localization checks passed');
