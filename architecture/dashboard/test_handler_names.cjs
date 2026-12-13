// Validate the actual classic-script globals used by inline and delegated controls.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const dir = __dirname;
const script = fs.readFileSync(path.join(dir, 'assets/dashboard.js'), 'utf8');
const html = fs.readFileSync(path.join(dir, 'index.html'), 'utf8');
const catalog = fs.readFileSync(path.join(dir, 'assets/catalogs.js'), 'utf8');
const marker = "$('mem_q').addEventListener";
assert.ok(script.includes(marker));
const listeners = {};
const context = {document:{addEventListener:(event, fn) => {listeners[event] = fn;}}, localStorage:{getItem:() => null}};
context.window = context;
vm.runInNewContext(catalog + '\n' + script.slice(0, script.indexOf(marker)), context);
const row = context.normalizeTableRow({estado:'bloqueado', fuente:'usuario'});
assert.equal(row.status, 'bloqueado');
assert.equal(row.source, 'usuario');
assert.equal(row.estado, 'bloqueado');
assert.ok(context.parseQuery('status=bloqueado')(row));
assert.ok(context.parseQuery('estado=bloqueado')(row));
const glossary = vm.runInNewContext('GLOSSARY', context);
assert.equal(glossary[0].term, 'fact');
assert.equal(glossary[0].es.term, 'hecho (fact)');
assert.match(script, /LANG === 'es' \? g\.es : g/);
assert.doesNotMatch(script, /^var legacy_\w+ =/m);
for (const [, handler] of script.matchAll(/data-action="([A-Za-z_$][\w$]*)"/g)) {
  if (handler === 'fn') continue; // documentation example
  assert.equal(typeof context[handler], 'function', `missing delegated handler ${handler}`);
}
for (const [, handler] of html.matchAll(/(?:onclick|oninput|onchange)="([A-Za-z_$][\w$]*)\(/g)) {
  if (handler === '$') continue;
  assert.equal(typeof context[handler], 'function', `missing inline handler ${handler}`);
}
let dispatched;
context.testHandler = (el, event) => {dispatched = [el, event];};
const el = {getAttribute:() => 'testHandler'};
const event = {target:{closest:() => el}};
listeners.click(event);
assert.equal(dispatched[0], el);
assert.equal(dispatched[1], event);
console.log('Validated dashboard handlers and table queries');
