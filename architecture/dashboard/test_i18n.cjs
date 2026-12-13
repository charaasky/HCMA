// Run with: node architecture/dashboard/test_i18n.cjs
// Exercise the dashboard catalogs and resolver without starting the dashboard.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const catalog = fs.readFileSync(path.join(__dirname, 'assets', 'catalogs.js'), 'utf8');
const mainScript = fs.readFileSync(path.join(__dirname, 'assets', 'dashboard.js'), 'utf8');
new vm.Script(catalog, {filename:'catalogs.js'});
new vm.Script(mainScript, {filename:'dashboard.js'});
const end = mainScript.indexOf('function langOptions()');
assert(end !== -1, 'dashboard localization code not found');
const localization = catalog + '\n' + mainScript.slice(mainScript.indexOf('const savedLang'), end);

function load(saved) {
  const context = { localStorage: { getItem: () => saved } };
  vm.runInNewContext(localization + '\nthis.api = { LANGS, I18N, getLang: () => LANG, setLang: l => { LANG = l; }, t, messageKey, SOURCE_MESSAGE_KEYS, formatMessage, displayUserRole, displayAuthError, AUTH_ERROR_MESSAGES };', context);
  return context.api;
}

const fresh = load(null);
// Catalog keys are canonical even when server values use source-language text.
for (const [language, messages] of Object.entries(fresh.I18N)) {
  for (const key of Object.keys(messages)) {
    assert.ok(!Object.hasOwn(fresh.SOURCE_MESSAGE_KEYS, key), `legacy catalog key in ${language}: ${key}`);
  }
}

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
assert.equal(fresh.displayUserRole('usuario'), 'User');
assert.equal(fresh.displayUserRole('visor'), 'Viewer');
assert.equal(fresh.displayUserRole('new-role'), 'new-role');
assert.equal(fresh.displayAuthError('credenciales inválidas'), 'Invalid credentials');
assert.equal(fresh.displayAuthError('Invalid credentials'), 'Invalid credentials');
assert.equal(fresh.displayAuthError('Unknown error detail'), 'Unknown error detail');
for (const error of fresh.AUTH_ERROR_MESSAGES) assert.ok(Object.hasOwn(fresh.I18N.en, fresh.messageKey(error)), `missing English error: ${error}`);
fresh.setLang('es');
assert.equal(fresh.displayUserRole('usuario'), 'Usuario');
assert.equal(fresh.displayAuthError('credenciales inválidas'), 'credenciales inválidas');
assert.equal(fresh.displayAuthError('Invalid credentials'), 'credenciales inválidas');
fresh.setLang('fr');
assert.equal(fresh.displayAuthError('credenciales inválidas'), 'Invalid credentials');
fresh.setLang('en');
assert.equal(fresh.formatMessage('service.confirm', {action: 'Start', service: '{action}'}), 'Start service {action}?');
assert.equal(fresh.formatMessage('vm.maximum', {}), 'max {max}');
fresh.setLang('fr');
assert.equal(fresh.t('vm.save_restart'), 'Save and restart VM');
fresh.setLang('en');

// All static labels and literal t() calls need English entries. Product names
// are deliberately passed through unchanged rather than translated.
const staticKeys = [...html.matchAll(/data-i18n="([^"]+)"/g)].map(m => m[1]);
const literalKeys = [...mainScript.matchAll(/\bt\(\s*(['"])((?:\\.|(?!\1).)*)\1\s*\)/g)].map(m => m[2]);
const unchanged = new Set(['hcma-monitor', 'hcma-proxy', 'gVisor (runsc)']);
const missing = [...new Set([...staticKeys, ...literalKeys].filter(k => !(fresh.messageKey(k) in fresh.I18N.en) && !unchanged.has(k)))];
assert.deepEqual(missing, [], 'missing English message keys');

// Table labels and tooltips use metadata passed to t(), not literal t() calls.
const spanishWords = /\b(?:de|la|el|por|para|con|los|las|un|una|del|en|sin|que|se|al|más|último|usuario|estado|resultado|evento|origen|modelo|memoria|acción|nombre)\b|[áéíóúñ]/i;
const missingMetadata = [...mainScript.matchAll(/\b(?:label|help|title|desc):\s*(['"])((?:\\.|(?!\1).)*)\1/g)]
  .map(m => m[2]).filter(value => spanishWords.test(value) && !(fresh.messageKey(value) in fresh.I18N.en));
assert.deepEqual([...new Set(missingMetadata)], [], 'missing English table metadata');

for (const tab of ['overview', 'memory', 'security', 'tools']) {
  assert.ok(html.includes(`data-tab="${tab}"`), `missing English tab: ${tab}`);
}
const tabInit = mainScript.slice(mainScript.indexOf('const savedTab ='), mainScript.indexOf('function switchTab('));
for (const [oldName, newName] of Object.entries({resumen:'overview', memoria:'memory', seguridad:'security', herramientas:'tools'})) {
  const context = {localStorage:{getItem:() => oldName}};
  vm.runInNewContext(tabInit + '\nthis.tab = ACTIVE_TAB;', context);
  assert.equal(context.tab, newName);
}
const filterSource = mainScript.slice(mainScript.indexOf('function filterCell('), mainScript.indexOf('function renderHead('));
const filterContext = {t:fresh.t, esc:s => String(s), distinctValues:() => []};
vm.runInNewContext(filterSource + '\nthis.filterCell = filterCell;', filterContext);
const filterMarkup = filterContext.filterCell({id:'table', filters:{status:'bloqueado'}},
  {key:'status', filter:'select', options:['bloqueado']});
assert.match(filterMarkup, /value="bloqueado"\s+selected>blocked<\/option>/i);

// Exercise the real confirmation and request paths with mocked I/O. No service
// or VM is touched, and cancel must not send a request.
async function checkControls() {
  const controls = mainScript.slice(mainScript.indexOf('async function serviceAction('), mainScript.indexOf('async function loadOverview()'));
  let accepted = false, prompt = '', requests = [];
  const elements = {vm_vcpu:{value:'2'}, vm_mem:{value:'512'}, vm_smt:{checked:true}};
  const context = {
    t:fresh.t, formatMessage:fresh.formatMessage, $:id => elements[id],
    confirm:message => {prompt = message; return accepted;},
    fetch:async (url, opts) => {requests.push({url, body:JSON.parse(opts.body)}); return {json:async () => ({ok:true})};},
    toast:() => {}, setTimeout:() => {}, loadServices:() => {},
  };
  vm.runInNewContext(controls + '\nthis.controls = {serviceAction, saveVmConfig};', context);
  await context.controls.saveVmConfig();
  assert.match(prompt, /Running workloads will be terminated/);
  assert.equal(requests.length, 0);
  accepted = true;
  await context.controls.saveVmConfig();
  assert.deepEqual(requests.pop(), {url:'/api/vm/config', body:{vcpu_count:2, mem_size_mib:512, smt:true}});
  accepted = false;
  await context.controls.serviceAction({dataset:{service:'hcma-monitor', op:'restart'}});
  assert.equal(prompt, 'Restart service hcma-monitor?');
  assert.equal(requests.length, 0);
  accepted = true;
  await context.controls.serviceAction({dataset:{service:'hcma-monitor', op:'restart'}});
  assert.deepEqual(requests.pop(), {url:'/api/service/action', body:{service:'hcma-monitor', action:'restart'}});
  fresh.setLang('es');
  accepted = false;
  await context.controls.saveVmConfig();
  assert.match(prompt, /Se terminarán las cargas en ejecución/);
  assert.equal(requests.length, 0);
}

async function checkAuthAndUsers() {
  fresh.setLang('en');
  const authCode = mainScript.slice(mainScript.indexOf('async function loginStep()'), mainScript.indexOf('function showChangePassword('));
  const userCode = mainScript.slice(mainScript.indexOf('let _USERS = []'), mainScript.indexOf('function editUser('));
  const elements = Object.fromEntries(['lg_user','lg_pass','lg_code','login_err','nu_user','nu_pass','nu_role','nu_ips','users_wrap'].map(id => [id,{value:'',textContent:'',innerHTML:''}]));
  elements.lg_user.value='alice'; elements.lg_pass.value='password'; elements.lg_code.value='123456';
  elements.nu_user.value='bob'; elements.nu_pass.value='password'; elements.nu_role.value='usuario'; elements.nu_ips.value='';
  const requests=[];
  const context={
    $:id => elements[id], t:fresh.t, displayAuthError:fresh.displayAuthError, displayUserRole:fresh.displayUserRole,
    isAdmin:()=>true, esc:s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),
    fetch:async (url,opts) => {requests.push({url,body:opts?.body ? JSON.parse(opts.body) : null});
      if(url==='/api/login') return {json:async()=>({ok:false,error:'código 2FA inválido'})};
      if(url==='/api/users' && !opts) return {json:async()=>({users:[{username:'bob',role:'usuario'}]})};
      return {json:async()=>({ok:false,error:'el usuario ya existe'})};},
    toast:message => {context.lastToast=message;},
  };
  vm.runInNewContext(authCode+'\n'+userCode+'\nthis.handlers={loginFinish,loadUsers,createUser};',context);
  await context.handlers.loginFinish();
  assert.equal(elements.login_err.textContent,'Invalid 2FA code');
  assert.deepEqual(requests.pop(),{url:'/api/login',body:{username:'alice',password:'password',code:'123456'}});
  await context.handlers.loadUsers();
  assert.match(elements.users_wrap.innerHTML, /<td>User<\/td>/);
  requests.length=0;
  await context.handlers.createUser();
  assert.deepEqual(requests.pop(),{url:'/api/users',body:{username:'bob',password:'password',role:'usuario',allowed_ips:''}});
  assert.match(context.lastToast,/User already exists/);
  fresh.setLang('es');
  await context.handlers.loginFinish();
  assert.equal(elements.login_err.textContent,'código 2FA inválido');
}
checkControls().then(checkAuthAndUsers).then(() => console.log('Dashboard localization checks passed')).catch(err => {console.error(err); process.exitCode = 1;});
