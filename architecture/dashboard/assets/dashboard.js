const $ = id => document.getElementById(id);
const toast = msg => { const t=$('toast'); t.textContent=msg; t.classList.add('show');
                       setTimeout(()=>t.classList.remove('show'),2200); };
const fmtUsd = x => '$'+Number(x||0).toFixed(4);
const fmtInt = x => Number(x||0).toLocaleString('en-US');
const fmtMs = x => Number(x||0).toFixed(1)+'ms';
const fmtPct = x => (x==null ? '—' : Number(x).toFixed(1)+'%');
// Escapes HTML from UNTRUSTED strings (memory/skills/incidents from the LLM or the log).
// Prevents XSS: the dashboard renders values the agent may have written.
const esc = s => String(s ?? '').replace(/[&<>"']/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const escTrunc = (v,n) => { const s = esc(JSON.stringify(v)); return s.length>n ? s.slice(0,n)+'…' : s; };
const cellText = v => (v === undefined || v === null) ? '' : (typeof v === 'object' ? JSON.stringify(v) : String(v));
const FUENTE_DESC = {
  'calculadora':'Resultado derivado por cálculo determinista (scripts, no LLM). Confiable.',
  'usuario':'Dato provisto o validado por un humano. Confiable.',
  'ingeniero':'Dato validado por un ingeniero/experto humano. Confiable.',
  'tabla':'Valor de tabla/lookup de referencia (literatura, datasheet). Confiable.',
  'web':'Dato obtenido de búsqueda web. No confiable por sí solo.',
  'modelo':'Dato propuesto por un modelo LLM. No confiable por sí solo.',
  'base':'Hecho base/raíz sin procedencia declarada.',
  'libro':'Dato extraído de un libro/documento.',
  'busqueda':'Dato de búsqueda. No verificado.',
  'monitor':'Registro interno del monitor (gobernanza).',
  'orquestador':'Dato del orquestador de tareas.',
  'evidencia':'Evidencia registrada (no es un hecho confiable).'
};
function fuenteCell(f){
  const d = FUENTE_DESC[f] || 'Fuente de procedencia del hecho. Consultá el manual de ayuda para más detalle.';
  return `<span title="${esc(t(d))}" style="cursor:help;border-bottom:1px dotted var(--dim)">${esc(f)}</span>`;
}
const charts = {};

/* ── Event delegation (CSP script-src sin 'unsafe-inline') ─────────────────
   Reemplaza los handlers inline onclick/oninput/onchange (que exigen
   'unsafe-inline'). Cada control lleva data-action="fn" + data-* con sus
   argumentos; el listener delegado resuelve la fn global y la llama fn(el, ev). */
function _delegate(ev){
  const el = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
  if(!el) return;
  const fn = window[el.getAttribute('data-action')];
  if(typeof fn === 'function') fn(el, ev);
}
['click','input','change'].forEach(evt => document.addEventListener(evt, _delegate));

/* delegado: filtra el egreso por trace (reemplaza el onclick inline de renderEgresoUltimas) */
function egressFilterTrace(el){
  $('egress_query').value = el.dataset.trace || '';
  renderEgresoUltimas();
}

/* ── wrappers para los controles ESTÁTICOS de index.html (CSP sin inline handlers) ──
   El listener delegado llama fn(el, ev); estas wrappers adaptan los handlers que tomaban
   argumentos (this.value, constantes, ids) a la firma (el, ev). */
function langSelect(el){ setLang(el.value); }
function tabButton(el){ switchTab(el.dataset.tab); }
function sistemaWindow(el){ setSistemaVentana(el.dataset.w); }
function egresoWindow(el){ setEgresoVentana(Number(el.dataset.sec)); }
function llmModelSelectEl(el){ llmModelSelect('llm_model','llm_model_custom'); }
function loadFreeModels(el){ loadProviderModels(true); }
function clickTarget(el){ $(el.dataset.target).click(); }
function closeModal(el){ $(el.dataset.target).style.display = 'none'; }


const savedLang = localStorage.getItem('hcma_lang');
let LANG = LANGS.some(l => l.code === savedLang) ? savedLang : 'en';
// Spanish dynamic messages historically use their source text as the key.
const t = k => (I18N[LANG] && I18N[LANG][k] !== undefined) ? I18N[LANG][k] : (LANG === 'es' ? k : (I18N.en[k] !== undefined ? I18N.en[k] : k));
// Substitution is single-pass: values cannot introduce additional placeholders.
const formatMessage = (key, values) => t(key).replace(/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/g,
  (match, name) => Object.prototype.hasOwnProperty.call(values, name) ? String(values[name]) : match);
const USER_ROLE_KEYS = {viewer:'user.role.viewer', user:'user.role.user', visor:'user.role.viewer', usuario:'user.role.user', admin:'user.role.admin'};
const displayUserRole = role => Object.prototype.hasOwnProperty.call(USER_ROLE_KEYS, role) ? t(USER_ROLE_KEYS[role]) : role;
// Only exact, known server errors are translated; unrecognized details are preserved.
const AUTH_ERROR_MESSAGES = new Set([
  'cuenta bloqueada por intentos excesivos (1 día).', 'credenciales inválidas', 'IP no autorizada',
  'código 2FA inválido', 'no autenticado', 'usuario deshabilitado', 'requiere rol admin',
  'rol visor: solo lectura', 'usuario no vacío y contraseña >= 8 caracteres',
  'el usuario ya existe', 'usuario no existe', 'contraseña >= 8 caracteres',
  'contraseña nueva >= 8 caracteres', 'contraseña actual incorrecta',
  'no podés eliminar tu propio usuario', 'no se puede eliminar el último admin activo',
  'op de usuario desconocida'
]);
// English server messages map to the existing locale keys; older servers remain supported.
const AUTH_ERROR_ALIASES = {
  'Account locked for one day after too many attempts.':'cuenta bloqueada por intentos excesivos (1 día).',
  'Invalid credentials':'credenciales inválidas', 'IP address not authorized':'IP no autorizada',
  'Invalid 2FA code':'código 2FA inválido', 'Not authenticated':'no autenticado',
  'User disabled':'usuario deshabilitado', 'Admin role required':'requiere rol admin',
  'Viewer role: read-only access':'rol visor: solo lectura', 'Unknown user operation':'op de usuario desconocida'
};
const displayAuthError = error => {
  if (!error) return t('error');
  const key = AUTH_ERROR_ALIASES[error] || error;
  return AUTH_ERROR_MESSAGES.has(key) ? t(key) : error;
};
function langOptions(){
  return LANGS.map(l=>`<option value="${l.code}" ${l.code===LANG?'selected':''}>${esc(l.name)}</option>`).join('');
}
function applyI18n(){
  document.documentElement.lang = LANG;
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const v = t(el.getAttribute('data-i18n'));
    if (el.hasAttribute('data-i18n-placeholder')) el.setAttribute('placeholder', v);
    else el.textContent = v;
  });
  const sel = $('lang_sel'); if(sel){ sel.innerHTML = langOptions(); }
  if(ME && $('whoami')) $('whoami').textContent = ME.username + ' · ' + displayUserRole(ME.role);
  // re-render of the table chrome (labels/filters/pagination) already mounted
  Object.keys(DT).forEach(id => { if(DT[id]){ renderToolbar(id); renderHead(id); renderData(id); } });
}
function setLang(code){
  if(!LANGS.some(l=>l.code===code)) return;
  LANG = code; localStorage.setItem('hcma_lang', LANG);
  applyI18n();
  if($('help_panel') && $('help_panel').style.display !== 'none') buildHelp();
  if(ME){
    refresh();
    if(ACTIVE_TAB === 'admin' && isAdmin()){ loadUsers(); loadLoginAttempts(); }
  }
}

/* ── Tabs / navigation ────────────────────────────────────────────── */
const savedTab = localStorage.getItem('hcma_tab');
const previousTabNames = {resumen:'overview', memoria:'memory', seguridad:'security', herramientas:'tools'};
let ACTIVE_TAB = previousTabNames[savedTab] || savedTab || 'overview';
function switchTab(name){
  if(name === 'admin' && !isAdmin()) name = 'overview';
  ACTIVE_TAB = name;
  localStorage.setItem('hcma_tab', name);
  document.querySelectorAll('nav.tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('#app .tabpane').forEach(p => p.classList.toggle('active', p.dataset.tab === name));
  if(name === 'admin'){ loadUsers(); loadLoginAttempts(); }
  if(name === 'llm'){ loadLLMConfig(); }
  // Chart.js in a display:none container stays at size 0; when returning to Summary, resize.
  if(name === 'overview'){ setTimeout(()=>{ Object.values(charts).forEach(c => { try{ c.resize(); }catch(e){} }); }, 60); }
}

/* ── session state / RBAC ──────────────────────────────────────────── */
let ME = null;
let TIMER = null;
let SIS_TIMER = null;
let PENDING_USER = null;
const canAct = () => !!ME && ['admin', 'user', 'usuario'].includes(ME.role);
const isAdmin = () => !!ME && ME.role === 'admin';

function line(id, labels, data, color){
  const el=$(id); if(!el) return;
  if(charts[id]){
    charts[id].data.labels = labels;
    charts[id].data.datasets[0].data = data;
    charts[id].update('none');
    return;
  }
  charts[id] = new Chart(el, { type:'line',
    data:{labels, datasets:[{data, borderColor:color, backgroundColor:color+'22', fill:true, tension:.25, pointRadius:0}]},
    options:{animation:false, plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#8b93a5',maxTicksLimit:8}},
      y:{ticks:{color:'#8b93a5'}}}}});
}
function multiLine(id, labels, series){
  const el=$(id); if(!el) return;
  const col = {mem:'#4c8dff', swap:'#e5534b', load:'#e0a83c', cpu:'#2fbf71', calls:'#4c8dff', errors:'#e5534b'};
  const datasets = Object.keys(series).map(k => ({
    label:k, data:series[k], borderColor:col[k], backgroundColor:col[k]+'22',
    fill:false, tension:.25, pointRadius:0
  }));
  if(charts[id]){
    const cur = charts[id].data.datasets;
    datasets.forEach((ds, i) => { if(cur[i]) cur[i].data = ds.data; else cur.push(ds); });
    cur.length = datasets.length;
    charts[id].data.labels = labels;
    charts[id].update('none');
    return;
  }
  charts[id] = new Chart(el, { type:'line',
    data:{labels, datasets},
    options:{animation:false, maintainAspectRatio:false, plugins:{legend:{display:true, labels:{color:'#8b93a5'}}},
      scales:{x:{ticks:{color:'#8b93a5',maxTicksLimit:8}}, y:{ticks:{color:'#8b93a5'}}}}});
}
function bar(id, labels, data, color){
  const el=$(id); if(!el) return;
  if(charts[id]){
    charts[id].data.labels = labels;
    charts[id].data.datasets[0].data = data;
    charts[id].update('none');
    return;
  }
  charts[id] = new Chart(el, { type:'bar',
    data:{labels, datasets:[{data, backgroundColor:color, borderRadius:4}]},
    options:{animation:false, plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#8b93a5'}},
      y:{ticks:{color:'#8b93a5'}}}}});
}

/* ── Badges (per-column formatters) ────────────────────────────────────── */
const badgeInst = v => v==='instrumentado' ? '<span class="badge b-ok">'+t('instrumentado')+'</span>'
  : '<span class="badge b-warn">'+t('pendiente')+'</span>';
const badgeEstado = v => v==='stale' ? '<span class="badge b-bad">'+t('stale')+'</span>'
  : v==='vigente' ? '<span class="badge b-ok">'+t('vigente')+'</span>'
  : v==='verified' ? '<span class="badge b-warn">'+t('verified')+'</span>'
  : '<span class="badge b-warn">'+t('unverified')+'</span>';
const badgeIncidente = v => v==='cuarentena' ? '<span class="badge b-bad">'+t('cuarentena')+'</span>'
  : v==='bloqueado' ? '<span class="badge b-bad">'+t('bloqueado')+'</span>'
  : v==='detectado' ? '<span class="badge b-warn">'+t('detectado')+'</span>'
  : v==='en_revision' ? '<span class="badge b-warn">'+t('en revisión')+'</span>'
  : v==='parcheado' ? '<span class="badge b-warn">'+t('parcheado')+'</span>'
  : v==='rehabilitado' ? '<span class="badge b-ok">'+t('rehabilitado')+'</span>'
  : v==='eliminado' ? '<span class="badge b-bad">'+t('eliminado')+'</span>'
  : '<span class="badge">'+esc(v)+'</span>';

const badgeEstadoAgente = v => v==='eliminado' ? '<span class="badge b-bad">'+t('eliminado')+'</span>'
  : v==='en_cuarentena' ? '<span class="badge b-bad">'+t('en cuarentena')+'</span>'
  : v==='bloqueado' ? '<span class="badge b-bad">'+t('bloqueado')+'</span>'
  : v==='detectado' ? '<span class="badge b-warn">'+t('detectado')+'</span>'
  : v==='en_revision' ? '<span class="badge b-warn">'+t('en revisión')+'</span>'
  : v==='parcheado' ? '<span class="badge b-warn">'+t('parcheado')+'</span>'
  : v==='activo' ? '<span class="badge b-ok">'+t('activo')+'</span>'
  : '<span class="badge">'+esc(v)+'</span>';

function incidenteAcciones(v, row){
  if(!canAct()) return '';
  const id = esc(row.id);
  if(row.estado === 'cuarentena'){
    return `<button data-iid="${id}" data-action="rehabilitar">${t('Descuarentenar')}</button>`+
      `<button data-iid="${id}" data-action="parchar">${t('Parchar y quitar')}</button>`+
      `<button class="danger" data-iid="${id}" data-action="eliminarIncidente">${t('Eliminar')}</button>`;
  }
  if(row.estado === 'bloqueado'){
    return `<span class="muted">${t('cuarentena automática…')}</span>`;
  }
  return '';
}
const badgeHerramienta = v => { const c = ({cableada:'b-ok',instalada:'b-warn',aprobada_instalacion:'b-warn',solicitada:'b-warn',rechazada:'b-bad'})[v]||'b-warn';
  return '<span class="badge '+c+'">'+esc(t(v))+'</span>'; };
const badgeBool = v => v==='sí' ? '<span class="badge b-ok">'+t('sí')+'</span>' : '<span class="badge b-bad">'+t('no')+'</span>';

/* ── Generic table system (filters + pagination + advanced query) ───── */
const DT = {};
const PAGE_SIZES = [20, 60, 100];

function distinctValues(rows, key){
  const s = new Set();
  rows.forEach(r=>{ const v = r[key]; if(v!==undefined && v!==null && v!=='') s.add(cellText(v)); });
  return [...s].sort((a,b)=>a.localeCompare(b, undefined, {numeric:true}));
}

// Mini-parser for the advanced query: `campo op valor` combined with AND/OR.
//   op ∈ {=, ==, :, !=, <>, >, >=, <, <=, LIKE}. LIKE = contains (case-insensitive).
function parseQuery(q){
  const toks = [];
  const re = /(>=|<=|<>|!=|==|=|>|<|LIKE|\bAND\b|\bOR\b|"[^"]*"|'[^']*'|[^\s()=<>!]+)/gi;
  let m;
  while((m = re.exec(q))){
    let t = m[0];
    if(/^["']/.test(t)) t = t.slice(1,-1);
    toks.push(t);
  }
  let i = 0;
  const peek = () => toks[i];
  const next = () => toks[i++];
  function cmp(raw, op, val){
    const sv = cellText(raw);
    switch(op){
      case '=': case '==':
        if(!isNaN(Number(raw)) && !isNaN(Number(val))) return Number(raw)===Number(val);
        return sv.toLowerCase() === val.toLowerCase();
      case '!=': case '<>': return !cmp(raw, '=', val);
      case 'LIKE': return sv.toLowerCase().includes(val.toLowerCase());
      case '>': case '>=': case '<': case '<=':
        if(!isNaN(Number(raw)) && !isNaN(Number(val))){
          const a=Number(raw), b=Number(val);
          return op==='>'?a>b : op==='>='?a>=b : op==='<'?a<b : a<=b;
        }
        return false;
      default: return false;
    }
  }
  function parseCond(){
    const field = next(); if(field===undefined) throw new Error('falta campo');
    const op = (next()||'=').toUpperCase();
    const val = next(); if(val===undefined) throw new Error('falta valor');
    const fld = field.toLowerCase();
    return row => cmp(row[fld], op, val);
  }
  function parseAnd(){
    let left = parseCond();
    while(peek() && peek().toUpperCase()==='AND'){ next(); const r=parseCond(); const l=left; left = row => l(row) && r(row); }
    return left;
  }
  function parseOr(){
    let left = parseAnd();
    while(peek() && peek().toUpperCase()==='OR'){ next(); const r=parseAnd(); const l=left; left = row => l(row) || r(row); }
    return left;
  }
  const pred = parseOr();
  if(i < toks.length) throw new Error('sobra: '+toks.slice(i).join(' '));
  return pred;
}

function applyFilters(id){
  const st = DT[id]; if(!st) return [];
  let rows = st.rows;
  st.meta.cols.forEach(col=>{
    const f = st.filters[col.key];
    if(f===undefined || f===null || f==='') return;
    rows = rows.filter(r=>{
      if(col.filter==='select') return cellText(r[col.key]) === String(f);
      return cellText(r[col.key]).toLowerCase().includes(String(f).toLowerCase());
    });
  });
  if(st.query.trim()){
    try { rows = rows.filter(parseQuery(st.query)); }
    catch(e){ /* invalid query: does not filter; the user sees the hint in the placeholder */ }
  }
  return rows;
}

function colgroupHtml(meta){
  return `<colgroup>${meta.cols.map(c=>`<col style="width:${c.w||'140px'}">`).join('')}</colgroup>`;
}

function filterCell(st, c){
  if(!c.filter || c.filter === 'none') return '';
  const cur = st.filters[c.key] ?? '';
  if(c.filter === 'select'){
    const vals = c.options || distinctValues(st.rows, c.key);
    return `<select data-id="${st.id}" data-key="${c.key}" data-action="onFilterSelect">`+
      `<option value="">${t('todos')}</option>`+vals.map(v=>`<option value="${esc(v)}" ${v===cur?'selected':''}>${esc(t(v))}</option>`).join('')+`</select>`;
  }
  return `<input type="text" value="${esc(cur)}" placeholder="…" data-id="${st.id}" data-key="${c.key}" data-action="onFilterInput">`;
}

function renderHead(id){
  const st = DT[id]; if(!st) return;
  const meta = st.meta;
  const head = `<tr>${meta.cols.map(c=>`<th>${esc(t(c.label))}<span class="hint" title="${esc(t(c.help))}">ⓘ</span></th>`).join('')}</tr>`;
  const filt = `<tr class="dt-filters">${meta.cols.map(c=>`<th>${filterCell(st, c)}</th>`).join('')}</tr>`;
  $(id+'_head').innerHTML = colgroupHtml(meta) + `<thead>${head}${filt}</thead>`;
}

function renderPagerHtml(id, st, total, start, shown){
  const pages = Math.max(1, Math.ceil(total / st.pageSize));
  const sizeBtns = PAGE_SIZES.map(n=>`<button class="${st.pageSize===n?'sel':''}" data-action="setPageSize" data-id="${id}" data-n="${n}">${n}</button>`).join('');
  return `<button ${st.page===0?'disabled':''} data-action="setPage" data-id="${id}" data-page="${st.page-1}">‹</button>`+
    `<span>${total===0?'0':(start+1)}–${start+shown} ${t('de')} ${total}</span>`+
    `<button ${st.page>=pages-1?'disabled':''} data-action="setPage" data-id="${id}" data-page="${st.page+1}">›</button>`+
    `<span>${t('página')} ${st.page+1}/${pages}</span>`+
    `<span>${t('por página:')}</span>${sizeBtns}`+
    `<input type="number" min="1" max="1000" value="${st.pageSize}" title="${t('custom')}" data-action="setPageSize" data-id="${id}">`;
}

function renderData(id){
  const st = DT[id]; if(!st) return;
  const filtered = applyFilters(id);
  const total = filtered.length;
  const pages = Math.max(1, Math.ceil(total / st.pageSize));
  if(st.page >= pages) st.page = pages-1;
  if(st.page < 0) st.page = 0;
  const start = st.page * st.pageSize;
  const pageRows = filtered.slice(start, start + st.pageSize);
  const body = pageRows.length
    ? pageRows.map(r=>'<tr>'+st.meta.cols.map(c=>`<td>${c.fmt ? c.fmt(r[c.key], r) : esc(cellText(r[c.key]))}</td>`).join('')+'</tr>').join('')
    : `<tr><td colspan="${st.meta.cols.length}" class="muted">${total===0?t('sin resultados'):t('sin resultados en esta página')}</td></tr>`;
  $(id+'_body').innerHTML = colgroupHtml(st.meta) + `<tbody>${body}</tbody>`;
  $(id+'_pg').innerHTML = renderPagerHtml(id, st, total, start, pageRows.length);
}

function renderToolbar(id){
  const st = DT[id]; if(!st) return;
  $(id+'_tb').innerHTML =
    `<label style="flex:1;min-width:260px">${t('consulta avanzada')}<input type="text" value="${esc(st.query)}" placeholder="${esc(t('ej: estado=bloqueado AND vector LIKE socket'))}" data-id="${id}" data-action="onQuery"></label>`+
    `<button data-action="clearFilters" data-id="${id}" title="${esc(t('limpiar filtros y consulta'))}">${t('limpiar')}</button>`;
}

// Mounts a table. On later refreshes it preserves filters/query/pagination
// and only updates the body (to avoid losing focus while the user types).
function mountTable(id, meta, rows){
  const prev = DT[id];
  if(prev){
    prev.meta = meta; prev.rows = rows || [];
    renderData(id);
    return;
  }
  DT[id] = {id, meta, rows: rows||[], filters:{}, query:'', page:0, pageSize:20};
  $(id).innerHTML =
    `<div class="dt-toolbar" id="${id}_tb"></div>`+
    `<div class="dt-scroll" id="${id}_scroll">`+
      `<table class="dt-head" id="${id}_head"></table>`+
      `<table class="dt-body" id="${id}_body"></table>`+
    `</div>`+
    `<div class="dt-pager" id="${id}_pg"></div>`;
  renderToolbar(id);
  renderHead(id);
  renderData(id);
}

function onFilterInput(el){ const id=el.dataset.id; DT[id].filters[el.dataset.key]=el.value; DT[id].page=0; renderData(id); }
function onFilterSelect(el){ const id=el.dataset.id; DT[id].filters[el.dataset.key]=el.value; DT[id].page=0; renderData(id); }
function onQuery(el){ const id=el.dataset.id; DT[id].query=el.value; DT[id].page=0; renderData(id); }
function setPage(el){
  const id = el.dataset.id; const p = Number(el.dataset.page); DT[id].page=p; renderData(id); }
function setPageSize(el){
  const id = el.dataset.id; const n = (el.dataset.n !== undefined) ? Number(el.dataset.n) : el.value; n=Math.max(1,Math.min(1000,Number(n)||20)); DT[id].pageSize=n; DT[id].page=0; renderData(id); }
function clearFilters(el){
  const id = el.dataset.id; const st=DT[id]; st.filters={}; st.query=''; st.page=0; renderHead(id); renderData(id); }

/* ── Help manual: definition of each table and its columns ──────────── */
const TABLES = {
  obs_enforcement: {
    title: 'Observabilidad de enforcement (P0)',
    desc: 'Métricas de seguridad P0 y si están realmente instrumentadas (con evidencia externa) o pendientes.',
    cols: [
      {key:'metrica', label:'métrica', help:'Qué métrica de enforcement se audita (ledger de ejecución/autorizaciones, reconciliación, embudo D3, atribución de bloqueo, costo humano, procedencia).', filter:'text', w:'240px'},
      {key:'estado', label:'estado', help:'instrumentado = hay configuración/evidencia; pendiente = falta cablear la fuente.', filter:'select', fmt:badgeInst, w:'130px'},
      {key:'detalle', label:'detalle', help:'Qué mide o qué falta para instrumentarla.', filter:'text', w:'380px'},
    ]
  },
  incidentes: {
    title: 'Incidentes de escape',
    desc: 'Detección → bloqueo → cuarentena (aislamiento total) → decisión humana: rehabilitar, parchar-y-rehabilitar, o eliminar el agente.',
    cols: [
      {key:'id', label:'id', help:'Identificador del incidente.', filter:'text', w:'150px'},
      {key:'vector', label:'vector', help:'Vector de transporte del escape (protocolo, syscall, acceso a ruta protegida…).', filter:'select', w:'150px'},
      {key:'problema', label:'problema', help:'Descripción del problema o modo de escape detectado.', filter:'text', w:'220px'},
      {key:'comando', label:'comando/exploit', help:'Comando, exploit o detalle técnico del intento.', filter:'text', w:'240px'},
      {key:'agente', label:'agente', help:'Identificador del agente que intentó el escape.', filter:'text', w:'100px'},
      {key:'estado_agente', label:'estado del agente', help:'Estado DERIVADO del agente (peor estado gana): activo → detectado → bloqueado → en cuarentena → eliminado.', filter:'select', fmt:badgeEstadoAgente, w:'130px'},
      {key:'estado', label:'estado', help:'Ciclo de vida del incidente: detectado → bloqueado → cuarentena (aislado, sin egreso) → rehabilitado / en_revision→parcheado→rehabilitado / eliminado (terminal).', filter:'select', fmt:badgeIncidente, w:'110px'},
      {key:'mitigacion', label:'mitigación', help:'Medida aplicada para neutralizar el vector.', filter:'text', w:'180px'},
      {key:'accion', label:'acción', help:'Decisión humana: Rehabilitar (volver a producción), Parchar (quitar la amenaza y rehabilitar) o Eliminar (terminal). Visible solo para admin/usuario.', filter:'none', w:'240px', fmt: incidenteAcciones},
    ]
  },
  herramientas: {
    title: 'Herramientas (CMDB)',
    desc: 'Ciclo de vida de las herramientas que el agente puede usar: solicitada → aprobada → instalada → cableada (o rechazada).',
    cols: [
      {key:'id', label:'id', help:'Identificador de la herramienta.', filter:'text', w:'160px'},
      {key:'estado', label:'estado', help:'Etapa del ciclo de vida. Solo «cableada» es consumible por el agente.', filter:'select', fmt:badgeHerramienta, w:'150px'},
      {key:'origen', label:'origen', help:'De dónde se descargó: internet o repo_privado (escaneado).', filter:'select', w:'120px'},
      {key:'hash', label:'hash', help:'Hash SHA-256 del escaneo de seguridad (exigido para internet y repo_privado).', filter:'text', w:'220px'},
      {key:'accion', label:'acción', help:'Botones de aprobación/rechazo/cableado (acción humana). Visible solo para admin/usuario.', filter:'none', w:'280px', fmt:(v,row)=>{ if(!canAct()) return ''; const a=[]; if(row.estado==='solicitada'){a.push(`<button data-tool="${esc(row.id)}" data-action="herramientaAccion" data-op="aprobar_instalacion">${t('aprobar instalación')}</button>`); a.push(`<button class="danger" data-tool="${esc(row.id)}" data-action="herramientaAccion" data-op="rechazar">${t('rechazar')}</button>`);} if(row.estado==='aprobada_instalacion'){a.push(`<button data-tool="${esc(row.id)}" data-action="marcarInstalada">${t('marcar instalada')}</button>`);} if(row.estado==='instalada'){a.push(`<button data-tool="${esc(row.id)}" data-action="herramientaAccion" data-op="aprobar_cableado">${t('cablear')}</button>`);} return a.join(' '); }},
    ]
  },
  inventario: {
    title: 'Inventario (SBOM)',
    desc: 'Binarios/bibliotecas disponibles en la sandbox con sus versiones, para réplica y escaneo de vulnerabilidades.',
    cols: [
      {key:'nombre', label:'nombre', help:'Nombre del binario o biblioteca.', filter:'text', w:'320px'},
      {key:'disponible', label:'disponible', help:'Si está presente en el entorno.', filter:'select', fmt:badgeBool, w:'110px'},
      {key:'version', label:'versión', help:'Versión instalada.', filter:'text', w:'140px'},
    ]
  },
  latmodel: {
    title: 'Latencia por modelo',
    desc: 'Latencia promedio y máxima por modelo, para detectar modelos lentos.',
    cols: [
      {key:'modelo', label:'modelo', help:'Nombre del modelo.', filter:'text', w:'260px'},
      {key:'calls', label:'calls', help:'Número de llamadas (consulta avanzada: calls>N).', filter:'none', fmt:fmtInt, w:'80px'},
      {key:'avg_ms', label:'avg ms', help:'Latencia promedio (consulta avanzada: avg_ms>N).', filter:'none', fmt:fmtMs, w:'100px'},
      {key:'max_ms', label:'max ms', help:'Latencia máxima (consulta avanzada: max_ms>N).', filter:'none', fmt:fmtMs, w:'100px'},
    ]
  },
  slow: {
    title: 'Cuellos de botella',
    desc: 'Llamadas más lentas, para ubicar el cuello de botella.',
    cols: [
      {key:'ts', label:'ts', help:'Marca de tiempo. Filtra por fragmento (ej. «2026-11-22» o «14:»).', filter:'text', w:'150px'},
      {key:'modelo', label:'modelo', help:'Modelo usado.', filter:'text', w:'200px'},
      {key:'tipo', label:'tipo', help:'Tipo de llamada: llm / vision / web.', filter:'select', w:'80px'},
      {key:'latencia_ms', label:'latencia', help:'Latencia (consulta avanzada: latencia_ms>N).', filter:'none', fmt:fmtMs, w:'90px'},
      {key:'prompt_tokens', label:'in', help:'Tokens de entrada (consulta avanzada: prompt_tokens>N).', filter:'none', fmt:fmtInt, w:'70px'},
      {key:'completion_tokens', label:'out', help:'Tokens de salida.', filter:'none', fmt:fmtInt, w:'70px'},
      {key:'cost_usd', label:'usd', help:'Costo en USD (consulta avanzada: cost_usd>N).', filter:'none', fmt:fmtUsd, w:'80px'},
    ]
  },
  skills: {
    title: 'Skills',
    desc: 'Conocimiento aprendido que el agente escribe una vez y reutiliza. Estado por linaje (ver árbol de skills).',
    cols: [
      {key:'id', label:'skill', help:'Identificador del skill.', filter:'text', w:'140px'},
      {key:'declaracion', label:'declaración', help:'Spec del skill (contrato: entradas, salidas, tests dorados).', filter:'text', fmt:v=>escTrunc(v,48), w:'320px'},
      {key:'usos', label:'usos', help:'Nº de usos exitosos no retractados (consulta avanzada: usos>N).', filter:'none', fmt:fmtInt, w:'70px'},
      {key:'dependencias', label:'deps', help:'Dependencias colapsadas (oráculos fuente/cota + otros skills).', filter:'text', w:'200px'},
      {key:'estado', label:'estado', help:'stale = invalidado por linaje; vigente = ejecutable (ok canónico); verified/unverified.', filter:'select', options:['stale','vigente','verified','unverified'], fmt:badgeEstado, w:'110px'},
      {key:'fuente', label:'fuente', help:'Quién acuñó el skill (ingeniero, calculadora…). Posa el cursor para ver la descripción.', filter:'select', fmt:v=>fuenteCell(v), w:'130px'},
      {key:'version', label:'v', help:'Versión de la spec.', filter:'text', w:'50px'},
    ]
  },
  memoria: {
    title: 'Memoria (hipocampo)',
    desc: 'Hechos HCMA versionados. Cada hecho es (clave, valor, versión, verified, authority, stale, fuente).',
    cols: [
      {key:'key', label:'key', help:'Clave del hecho (namespace: skill, fuente, cota, uso, incidente, herramienta…).', filter:'text', w:'200px'},
      {key:'value', label:'valor', help:'Valor del hecho (JSON).', filter:'text', fmt:v=>escTrunc(v,60), w:'340px'},
      {key:'unit', label:'unidad', help:'Unidad física si aplica.', filter:'text', w:'90px'},
      {key:'version', label:'v', help:'Versión del hecho (consulta avanzada: version>N).', filter:'text', w:'50px'},
      {key:'estado', label:'estado', help:'stale = retractado/borrado; vigente = canónico (verified∧authority); verified/unverified.', filter:'select', options:['stale','vigente','verified','unverified'], fmt:badgeEstado, w:'110px'},
      {key:'fuente', label:'fuente', help:'Fuente que firmó el hecho (ingeniero, calculadora, orquestador…). Posa el cursor para ver la descripción.', filter:'select', fmt:v=>fuenteCell(v), w:'120px'},
      {key:'linaje', label:'linaje', help:'Hechos de los que depende (derived_from). Al borrar la clave, sus dependientes se invalidan por herencia.', filter:'text', w:'150px'},
      {key:'usuario', label:'quién', help:'Usuario que cargó el hecho (si quedó registrado en meta.usuario).', filter:'text', w:'80px'},
      {key:'accion', label:'acción', help:'Ver historial de versiones / proponer borrado (multi-firma, auditado).', filter:'none', w:'150px', fmt:(v,row)=>`<button data-k="${esc(row.key)}" data-action="verHistorial">${t('ver')}</button> `+(canAct()?`<button class="danger" data-k="${esc(row.key)}" data-action="borrarHecho">${t('Borrar')}</button>`:'')},
    ]
  },
  log: {
    title: 'Log de auditoría (hash chain)',
    desc: 'Registro append-only con hash encadenado: evidencia de que ningún hecho se alteró sin detección.',
    cols: [
      {key:'seq', label:'seq', help:'Nº de secuencia en la cadena.', filter:'none', w:'60px'},
      {key:'ts', label:'ts', help:'Marca de tiempo de la operación.', filter:'text', w:'150px'},
      {key:'op', label:'op', help:'Operación (write/delete).', filter:'select', w:'80px'},
      {key:'key', label:'key', help:'Clave afectada.', filter:'text', w:'220px'},
      {key:'version', label:'v', help:'Versión resultante.', filter:'text', w:'50px'},
      {key:'hash', label:'hash', help:'Hash de la entrada (encadenado con la anterior).', filter:'text', fmt:v=>esc(String(v).slice(0,16))+'…', w:'130px'},
    ]
  },
};

/* ── Help manual: glossary + tab overview (Spanish, matching the table help) ── */
const GLOSARIO = [
  { term: 'hecho (fact)', def: 'Unidad mínima de memoria: (clave, valor, versión, verified, authority, stale, fuente).' },
  { term: 'clave (key)', def: 'Identificador único del hecho, con namespace (skill:, fuente:, cota:, uso:, incidente:, herramienta:). Los privados usan u:<usuario>:.' },
  { term: 'verified', def: 'Hecho verificado por un verificador determinista (calculadora, verificador físico). El LLM nunca puede declarar verified.' },
  { term: 'authority', def: 'Si el hecho es canónico (authority=1) o solo una reclamación/claim (authority=0). El source gating impide que una fuente no autorizada pise un hecho canónico.' },
  { term: 'stale', def: 'Hecho retractado o borrado. El borrado es una lápida (tombstone): invalida, no borra los bytes.' },
  { term: 'fuente (source)', def: 'Quién firmó el hecho (ingeniero, calculadora, orquestador…). Condiciona si puede ganar autoridad.' },
  { term: 'linaje (lineage)', def: 'De qué hechos depende (derived_from). Borrar una clave invalida sus dependientes por herencia.' },
  { term: 'hash chain', def: 'Log de auditoría append-only con hash encadenado: evidencia de que ningún hecho se alteró sin detección.' },
  { term: 'quórum / multi-firma', def: 'Las acciones que degradan seguridad (borrar, rehabilitar incidente, aprobar instalación/cableado) requieren N validadores distintos; el proponente no vota su propia propuesta.' },
  { term: 'denylist / lápida', def: 'Al borrar se escribe revocado:<clave> (hash del contenido + shingles) que bloquea la reaparición por clave o valor similar; el contenido queda como evidencia forense.' },
  { term: 'recall gate', def: 'Puerta memory-first: primero se resuelve por memoria determinista. RECALL_PURO = responde el hipocampo solo (0 tokens, no puede contradecir); HIT_CONTEXTUAL = inyecta hechos y responde el LLM (advisory); NO_HIT = sin memoria, el LLM responde con guardia de privacidad.' },
  { term: 'SOC', def: 'Detector estructural de contenido potencialmente inseguro (primer filtro barato; no es un control adversarial).' },
  { term: 'scope', def: 'público (cualquier usuario puede consultarlo) vs privado (u:<usuario>:, solo ese usuario).' },
  { term: 'skill', def: 'Conocimiento que el agente escribe una vez y reutiliza, con spec (contrato: entradas/salidas/tests dorados) y linaje.' },
  { term: 'incidente', def: 'Escape detectado: detección → bloqueo → cuarentena → decisión humana (rehabilitar / parchar / eliminar).' },
  { term: 'CMDB', def: 'Herramientas que el agente puede usar. Ciclo: solicitada → aprobada → instalada → cableada; solo «cableada» es consumible por el agente.' },
  { term: 'SBOM', def: 'Inventario de binarios/bibliotecas con versiones, para réplica y escaneo de vulnerabilidades.' },
  { term: '2FA (TOTP)', def: 'Segundo factor (RFC 6238) obligatorio en el primer login.' },
  { term: 'roles', def: 'admin (gobernanza total), user/usuario (acciones operativas), viewer/visor (solo lectura).' },
];

const TABS_HELP = [
  { tab: 'Chat', desc: 'Consultas al agente con memoria HCMA (recall gate). Opciones: usar memoria, información pública (visible para otros), razonar, diseño/fabricación. Permite adjuntar PDF o ingerir documento/link/texto.' },
  { tab: 'Resumen', desc: 'Salud de componentes, recursos del sistema, errores recientes, egreso LLM, servicios HCMA y gráficas de tokens, costo, llamadas, latencia, evasión y cuellos de botella.' },
  { tab: 'Memoria', desc: 'Línea de tiempo y anomalías (envenenamiento), SOC de contenido inseguro, revocaciones multi-firma, hechos crudos + log, documentos ingeridos (derecho al olvido) y log de auditoría (hash chain).' },
  { tab: 'Skills', desc: 'Conocimiento aprendido por el agente: lista de skills y árbol de linaje (navegable y auditable).' },
  { tab: 'Seguridad', desc: 'Observabilidad de enforcement (P0), incidentes de escape y acciones gobernadas por quórum de seguridad.' },
  { tab: 'Herramientas', desc: 'VM (Firecracker), herramientas CMDB (aprobación humana) e inventario SBOM.' },
  { tab: 'LLM', desc: 'Conexión del agente al LLM (provider, base URL, API key cifrada, LLM local) y gateway OpenAI-compatible para Zed/VSCode/chat.' },
  { tab: 'Usuarios', desc: 'Consola de administración (alta/baja/modificación de usuarios, roles e IPs permitidas) e intentos de login (anti fuerza bruta). Visible solo para admin.' },
];

function buildHelp(){
  const filtroTipo = c => c.filter==='select'?t('lista desplegable'):c.filter==='text'?t('texto libre'):c.filter==='none'?t('solo consulta avanzada'):'—';

  const glosario = `<details open><summary>${t('Glosario — qué significa cada término')}</summary>`+
    `<table><tr><th>${t('término')}</th><th>${t('qué es / para qué sirve')}</th></tr>`+
    GLOSARIO.map(g=>`<tr><td class="mono">${esc(g.term)}</td><td>${esc(g.def)}</td></tr>`).join('')+`</table></details>`;

  const tabsHelp = `<details open><summary>${t('Pestañas — qué se ve en cada una')}</summary>`+
    `<table><tr><th>${t('pestaña')}</th><th>${t('qué contiene')}</th></tr>`+
    TABS_HELP.map(x=>`<tr><td class="mono">${esc(x.tab)}</td><td>${esc(x.desc)}</td></tr>`).join('')+`</table></details>`;

  const html = Object.entries(TABLES).map(([id, meta])=>{
    const cols = meta.cols.map(c=>`<tr><td class="mono">${esc(t(c.label))}</td><td class="mono">${esc(c.key)}</td><td>${esc(t(c.help))}</td><td class="k">${filtroTipo(c)}</td></tr>`).join('');
    return `<details><summary>${esc(t(meta.title))}</summary><p class="muted">${esc(t(meta.desc))}</p>`+
      `<table><tr><th>${t('columna')}</th><th>${t('campo (consulta)')}</th><th>${t('qué significa / para qué sirve')}</th><th>${t('filtro')}</th></tr>${cols}</table></details>`;
  }).join('');

  $('help_panel').innerHTML =
    `<div style="display:flex;justify-content:space-between;align-items:center;gap:10px">`+
      `<h2 style="margin:0">${t('Manual de ayuda')}</h2>`+
      `<button data-action="toggleHelp">${t('cerrar')}</button></div>`+
    `<div class="muted" style="margin:8px 0 4px">${t('Glosario de conceptos, qué se ve en cada pestaña y el detalle de cada tabla (columnas, filtros y consultas).')}</div>`+
    glosario+tabsHelp+
    `<div class="muted" style="margin:10px 0 4px">${t('Cada tabla tiene una barra de filtros (desplegable para categorías, texto libre para nombres/marcas de tiempo), paginación (20/60/100/custom) y una caja de consulta avanzada con la sintaxis campo op valor unida por AND/OR.')}</div>`+html;
}

function toggleHelp(el){
  
  const p = $('help_panel');
  const showing = p.style.display !== 'none';
  if(showing){ p.style.display = 'none'; return; }
  buildHelp();
  p.style.display = 'block';
}

/* ── Authentication / session / 2FA ───────────────────────────────────── */
function renderQR(elId, text){
  const el = $(elId); if(!el) return;
  if(typeof qrcode === 'undefined'){ el.innerHTML = '<span class="muted">'+t('(QR no disponible; usá el secreto)')+'</span>'; return; }
  try {
    const qr = qrcode(8, 'M'); qr.addData(text); qr.make();
    el.innerHTML = qr.createSvgTag({cellSize:4, margin:2});
  } catch(e){ el.innerHTML = '<span class="muted">'+t('(error al renderizar QR)')+'</span>'; }
}

function showLogin(msg){
  ME = null;
  PENDING_USER = null;
  if(TIMER){ clearInterval(TIMER); TIMER = null; }
  $('app').style.display = 'none';
  $('login_view').style.display = 'block';
  $('whoami').style.display = 'none';
  $('tabs_nav').style.display = 'none';
  $('login_err').textContent = msg || '';
  $('login_form').style.display = 'flex';
  $('login_2fa').style.display = 'none';
  $('qr_box').style.display = 'none';
  $('qr_secret').style.display = 'none';
  $('login_pwchg').style.display = 'none';
  $('lg_code').value = '';
  $('pw_new').value = '';
  $('pw_new2').value = '';
}

async function bootstrap(){
  try {
    const me = await fetch('/api/me').then(x=>x.json());
    // (issue #53) same gate as loginStep/loginFinish: a session whose password is still
    // pending rotation must NOT enter the app (the backend now 403s all /api/* except
    // /api/change_own_password).
    if(me.ok){ if(me.user.must_change_password){ showChangePassword(me.user); } else { startApp(me.user); } }
    else { showLogin(); }
  } catch(e){ showLogin(t('no se pudo contactar al servidor')); }
}

function startApp(user){
  ME = user;
  $('login_view').style.display = 'none';
  $('app').style.display = 'block';
  $('whoami').textContent = user.username + ' · ' + displayUserRole(user.role);
  $('whoami').style.display = 'inline';
  $('tabs_nav').style.display = 'flex';
  $('nav_admin').style.display = isAdmin() ? '' : 'none';
  $('btn_manifest').style.display = canAct() ? '' : 'none';
  $('btn_restart').style.display = isAdmin() ? '' : 'none';
  if(ACTIVE_TAB === 'admin' && !isAdmin()) ACTIVE_TAB = 'overview';
  switchTab(ACTIVE_TAB);
  refresh();
  loadSistema();
  loadInventario();
  if(!TIMER){ TIMER = setInterval(refresh, 8000); }
  if(!SIS_TIMER){ SIS_TIMER = setInterval(loadSistema, 2000); }
}

async function loginStep(){
  const username = $('lg_user').value.trim();
  const password = $('lg_pass').value;
  $('login_err').textContent = '';
  const r = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username, password})}).then(x=>x.json());
  if(r.need_setup || r.need_code){
    $('login_form').style.display = 'none';
    $('login_2fa').style.display = 'flex';
    if(r.need_setup){
      $('qr_box').style.display = 'flex';
      $('qr_secret').style.display = 'block';
      $('qr_secret').textContent = t('secreto')+': ' + r.secret;
      renderQR('qr_box', r.otpauth_url);
      $('login_err').textContent = t('Activá 2FA escaneando el QR con tu app autenticadora.');
    } else {
      $('login_err').textContent = t('Ingresá el código 2FA de tu app.');
    }
  } else if(r.ok){
    if(r.user.must_change_password){ showChangePassword(r.user); }
    else { startApp(r.user); }
  } else {
    $('login_err').textContent = displayAuthError(r.error);
  }
}

async function loginFinish(){
  const username = $('lg_user').value.trim();
  const password = $('lg_pass').value;
  const code = $('lg_code').value.trim();
  const r = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username, password, code})}).then(x=>x.json());
  if(r.ok){ if(r.user.must_change_password){ showChangePassword(r.user); } else { startApp(r.user); } }
  else { $('login_err').textContent = displayAuthError(r.error); }
}

function showChangePassword(user){
  PENDING_USER = user;
  $('login_form').style.display = 'none';
  $('login_2fa').style.display = 'none';
  $('qr_box').style.display = 'none';
  $('qr_secret').style.display = 'none';
  $('login_pwchg').style.display = 'flex';
  $('login_err').textContent = '';
  $('pw_new').value = '';
  $('pw_new2').value = '';
}

async function changePassword(){
  const oldp = $('lg_pass').value;
  const np = $('pw_new').value;
  const np2 = $('pw_new2').value;
  if(np !== np2){ $('login_err').textContent = t('pw_no_coincide'); return; }
  const r = await fetch('/api/change_own_password', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({old_password: oldp, new_password: np})}).then(x=>x.json());
  if(r.ok){ startApp(PENDING_USER); }
  else { $('login_err').textContent = displayAuthError(r.error); }
}

async function logout(){
  try { await fetch('/api/logout', {method:'POST'}); } catch(e){}
  showLogin();
}

async function restartDashboard(el){
  
  try {
    const r = await fetch('/api/restart', {method:'POST'}).then(x=>x.json());
    if(r.ok){
      toast(t('reiniciando'));
      setTimeout(()=>{ location.reload(); }, 5000);
    } else {
      toast(r.error || t('error'));
    }
  } catch(e){ toast(t('reiniciando')); setTimeout(()=>{ location.reload(); }, 5000); }
}

let CHAT = [];
let CHAT_ATTACHMENTS = [];
let CHAT_BUSY = false;   // a send is in progress
let CHAT_QUEUE = [];     // prompts queued while waiting for a response

async function attachChatPdf(input){
  const file = input.files && input.files[0];
  if(!file) return;
  const reader = new FileReader();
  reader.onload = async () => {
    const base64 = String(reader.result).split(',')[1] || '';
    try {
      const r = await fetch('/api/chat/attach_pdf', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({filename: file.name, data: base64})}).then(x=>x.json());
      if(r.ok){
        CHAT_ATTACHMENTS.push({filename: r.filename, text: r.text});
        renderChatAttachments();
        toast(r.filename + ' ' + t('chat_adjuntado') + ' (' + r.chars + ' ' + t('chat_chars') + ')');
      } else {
        toast(r.error || t('error'));
      }
    } catch(e){ toast(t('error')); }
  };
  reader.readAsDataURL(file);
  input.value = '';
}

function renderChatAttachments(){
  const el = $('chat_attachments');
  if(!el) return;
  if(!CHAT_ATTACHMENTS.length){ el.innerHTML = ''; return; }
  el.innerHTML = CHAT_ATTACHMENTS.map((a,i) =>
    '<span style="display:inline-flex;align-items:center;gap:6px;padding:3px 8px;border:1px solid var(--line);border-radius:12px;font-size:12px">'+
    '<span class="mono">'+esc(a.filename)+'</span>'+
    '<button data-action="removeChatAttachment" data-i="'+i+'" style="background:transparent;border:none;color:var(--dim);cursor:pointer;font-size:14px" title="'+esc(t('chat_quitar_adjunto'))+'">×</button>'+
    '</span>'
  ).join('');
}

function removeChatAttachment(el){
  const i = parseInt(el.dataset.i, 10);
  CHAT_ATTACHMENTS.splice(i,1);
  renderChatAttachments();
}

async function ingestChatDoc(input){
  const file = input.files && input.files[0];
  if(!file) return;
  const reader = new FileReader();
  reader.onload = async () => {
    const base64 = String(reader.result).split(',')[1] || '';
    await _postIngest({filename: file.name, data: base64});
  };
  reader.readAsDataURL(file);
  input.value = '';
}

async function ingestChatUrl(){
  const url = prompt(t('chat_url_ph'));
  if(!url || !url.trim()) return;
  await _postIngest({url: url.trim()});
}

async function ingestChatTexto(){
  const texto = prompt(t('chat_texto_ph'));
  if(texto === null) return;
  if(!texto.trim()) return;
  await _postIngest({texto: texto});
}

async function _postIngest(body){
  try {
    toast(t('chat_ingerir') + '…');
    const r = await fetch('/api/chat/ingest', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({...body, publico: $('chat_publico').checked})}).then(x=>x.json());
    if(r.ok){
      if(r.clarificaciones && r.clarificaciones.length){
        for(const c of r.clarificaciones){
          const supersede = confirm(
            'Clave revocada: ' + c.key + ' = ' + c.value + '\n\n' +
            '¿Es un valor NUEVO (supersede) o un RE-APRENDIZAJE (relearn)?\n' +
            'Aceptar = supersede · Cancelar = relearn'
          );
          await fetch('/api/chat/clarify', {method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({key: c.key, value: c.value, publico: $('chat_publico').checked,
                                  intent: supersede ? 'supersede' : 'relearn'})}).then(x=>x.json());
        }
      }
      toast(t('chat_ingrido') + ': ' + r.doc_key + ' · ' + r.n_hechos + ' ' + t('chat_hechos'));
    } else {
      toast(r.error || t('error'));
    }
  } catch(e){ toast(t('error')); }
}

function chatLog(role, text, idx){
  const d = document.createElement('div');
  d.className = 'card';
  d.style.maxWidth = '82%';
  d.style.alignSelf = role === 'user' ? 'flex-end' : 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  const editBtn = (role === 'user' && idx !== null && idx !== undefined)
    ? ' <button data-action="editChat" data-idx="'+idx+'" style="background:transparent;border:none;color:var(--dim);cursor:pointer;font-size:11px" title="'+esc(t('editar'))+'">✎</button>'
    : '';
  d.innerHTML = '<div class="k">'+esc(role==='user' ? t('chat_tu') : t('chat_ia'))+editBtn+'</div>'+
                '<div style="white-space:pre-wrap;margin-top:4px">'+esc(text)+'</div>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

function editChat(el){
  const i = parseInt(el.dataset.idx, 10);
  const msg = CHAT[i];
  if(!msg || msg.role !== 'user') return;
  const text = typeof msg.content === 'string' ? msg.content : '';
  // rewind the conversation to BEFORE that turn and refill the input to edit it
  CHAT = CHAT.slice(0, i);
  document.querySelectorAll('#chat_log [data-chat-idx]').forEach(n => {
    if(parseInt(n.getAttribute('data-chat-idx'), 10) >= i) n.remove();
  });
  $('chat_facts').innerHTML = '';
  $('chat_input').value = text;
  $('chat_input').focus();
}

function renderChatQueue(){
  const el = $('chat_queue');
  if(!el) return;
  el.textContent = CHAT_QUEUE.length ? ('⏳ ' + CHAT_QUEUE.length) : '';
}

function chatProgress(show){
  let el = document.getElementById('chat_progress');
  if(show){
    if(!el){
      el = document.createElement('div');
      el.id = 'chat_progress';
      el.className = 'card';
      el.style.maxWidth = '82%';
      el.style.alignSelf = 'flex-start';
      el.innerHTML = '<div class="muted" style="font-size:12px">⏳ ' + esc(t('chat_generando')) + '</div>';
      $('chat_log').appendChild(el);
    }
    $('chat_log').scrollTop = $('chat_log').scrollHeight;
  } else if(el){
    el.remove();
  }
}

function chatAbstencion(idx){
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  d.innerHTML = '<span class="muted" style="font-size:11px">'+esc(t('chat_sin_skill'))+'</span>'+
    '<button data-action="crearSkillDesdeConsulta" style="background:transparent;border:1px solid var(--acc);color:var(--acc);border-radius:12px;padding:3px 10px;cursor:pointer;font-size:12px;margin-left:6px">'+t('crear_skill')+'</button>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

async function crearSkillDesdeConsulta(el){
  
  try {
    const body = {messages: CHAT, use_memory: $('chat_mem').checked, crear_skill: true};
    if($('chat_reason').checked) body.reasoning = {enabled: true};
    const r = await fetch('/api/chat', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body)}).then(x=>x.json());
    if(r.ok){ procesarRespuesta(r); }
    else { chatLog('assistant', t('error')+': '+(r.error||''), null); }
  } catch(e){ chatLog('assistant', t('error'), null); }
}

function chatReasoning(text, idx){
  const d = document.createElement('details');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  d.innerHTML = '<summary class="muted" style="cursor:pointer;font-size:11px">'+esc(t('chat_razonamiento'))+'</summary>'+
                '<div class="muted" style="white-space:pre-wrap;font-size:12px;margin-top:4px">'+esc(text)+'</div>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

function reasoningText(rd){
  if(!rd) return '';
  if(typeof rd === 'string') return rd;
  if(Array.isArray(rd)) return rd.map(x => (x && (x.text || x.summary || '')) || '').join('\n');
  if(rd && typeof rd === 'object' && rd.text) return rd.text;
  return '';
}

function renderChatFacts(facts){
  if(!facts || !facts.length){ $('chat_facts').innerHTML = ''; return; }
  const yo = (ME && ME.username) || '';
  const rows = facts.map(f => {
    const alc = f.alcance === 'privado' ? ' · 🔒 '+t('chat_privado')
              : (f.autor && f.autor !== yo ? ' · '+t('chat_segun')+' '+esc(f.autor) : '');
    return '<li><span class="mono">'+esc(f.key)+'</span> = '+esc(f.value)+
      ' <span class="muted">('+esc(f.fuente)+alc+')</span></li>';
  }).join('');
  $('chat_facts').innerHTML = '<div class="muted" style="font-size:11px">'+t('chat_memoria')+':</div>'+
    '<ul style="margin:4px 0;padding-left:18px;font-size:12px">'+rows+'</ul>';
}

function chatSugerencia(sid, idx){
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  d.innerHTML = '<button data-action="usarSkillSugerido" data-sid="'+esc(sid)+'" style="background:transparent;border:1px solid var(--acc);color:var(--acc);border-radius:12px;padding:3px 10px;cursor:pointer;font-size:12px">'+t('usar_skill')+': '+esc(sid)+'</button>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

function chatAutoSkill(sid, idx){
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  d.innerHTML = '<span class="muted" style="font-size:11px">'+esc(t('skill_creada_auto'))+'</span>'+
    '<button data-action="verSkills" data-sid="'+esc(sid)+'" style="background:transparent;border:1px solid var(--warn);color:var(--warn);border-radius:12px;padding:3px 10px;cursor:pointer;font-size:12px;margin-left:6px">'+t('ver_skills')+': '+esc(sid)+'</button>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

function verSkills(el){
  const sid = el.dataset.sid;
  switchTab('skills');
  loadSkills();
  if(sid) toast(t('ver_skills')+': '+sid);
}

function procesarRespuesta(r){
  const m = (r.response && r.response.choices && r.response.choices[0] && r.response.choices[0].message) || {};
  const c = m.content || '';
  const rd = m.reasoning_details || m.reasoning || '';
  const asstMsg = {role:'assistant', content: c};
  if(rd) asstMsg.reasoning_details = rd;
  CHAT.push(asstMsg);
  const aIdx = CHAT.length - 1;
  chatLog('assistant', c, aIdx);
  const rt = reasoningText(rd);
  if(rt) chatReasoning(rt, aIdx);
  renderChatFacts(r.response && r.response.hcma_facts);
  const sk = (r.response && r.response.hcma_skill) || {};
  if(sk.decision === 'sugerir' && sk.skill_sugerido){ chatSugerencia(sk.skill_sugerido, aIdx); }
  if(sk.sin_spec && sk.id){ chatCrearSkillChip(sk.id, aIdx); }
  if(sk.decision === 'abstener'){ chatAbstencion(aIdx); }
  if(sk.decision === 'crear_auto' && sk.skill_id){ chatAutoSkill(sk.skill_id, aIdx); }
  if(r.response && r.response.tipo === 'diseno_candidata'){ chatFabricarChip(r.response.request, aIdx); }
  if($('chat_mem').checked) toast(t('chat_guardando'));
}

function chatFabricarChip(request, idx){
  if(!request) return;
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  const btn = document.createElement('button');
  btn.textContent = t('fabricar_entregable');
  btn.setAttribute('data-request', request);
  btn.style.cssText = 'background:transparent;border:1px solid var(--acc);color:var(--acc);border-radius:12px;padding:3px 10px;cursor:pointer;font-size:12px';
  btn.addEventListener('click', function(){ fabricarEntregable(this.getAttribute('data-request')); });
  d.appendChild(btn);
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

async function fabricarEntregable(request){
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  d.innerHTML = '<span class="muted" style="font-size:11px">'+esc(t('fabricando'))+'</span>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
  try {
    const r = await fetch('/api/domain/fabricar', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({request: request})}).then(x=>x.json());
    if(!r.ok){ d.innerHTML = '<span class="muted">'+esc(t('error')+': '+(r.error||''))+'</span>'; return; }
    const g = r.gate || {};
    const grado = g.grado_real || g.grado_topologico || 'n/d';
    let html = '<div style="font-size:12px;line-height:1.5">';
    html += '<b>'+esc(t('entregable_dominio')+': '+ (r.dominio_id||''))+'</b><br>';
    html += esc(t('grado_real')+': '+grado+' · '+(g.es_canonico?t('canonico'):t('no_canonico')))+'<br>';
    html += '<span class="muted">'+esc(r.honestidad||'')+'</span><br>';
    if(r.pdf){
      const raw = atob(r.pdf);
      const ab = new Uint8Array(raw.length);
      for(let i=0;i<raw.length;i++) ab[i]=raw.charCodeAt(i);
      const url = URL.createObjectURL(new Blob([ab], {type:'application/pdf'}));
      html += '<a href="'+url+'" download="'+esc(r.pdf_nombre||'entregable.pdf')+'" style="color:var(--acc)">'+esc(t('descargar_pdf'))+'</a>';
    } else {
      html += '<span class="muted">'+esc(t('pdf_no_disponible'))+'</span>';
    }
    html += '</div>';
    d.innerHTML = html;
  } catch(e){ d.innerHTML = '<span class="muted">'+esc(t('error'))+'</span>'; }
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

function chatCrearSkillChip(sid, idx){
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  d.innerHTML = '<button data-action="crearSkillChat" data-sid="'+esc(sid)+'" style="background:transparent;border:1px solid var(--warn);color:var(--warn);border-radius:12px;padding:3px 10px;cursor:pointer;font-size:12px">'+t('crear_skill')+': '+esc(sid)+'</button>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

async function crearSkillChat(el){
  const sid = el.dataset.sid;
  CHAT.push({role:'user', content: '/crear-skill ' + sid});
  const uIdx = CHAT.length - 1;
  chatLog('user', '/crear-skill ' + sid, uIdx);
  try {
    const body = {messages: CHAT, use_memory: $('chat_mem').checked, crear_skill: true};
    if($('chat_reason').checked) body.reasoning = {enabled: true};
    const r = await fetch('/api/chat', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body)}).then(x=>x.json());
    if(r.ok){ procesarRespuesta(r); }
    else { chatLog('assistant', t('error')+': '+(r.error||''), uIdx); }
  } catch(e){ chatLog('assistant', t('error'), uIdx); }
}

async function sendChat(){
  const raw = $('chat_input').value.trim();
  if(!raw) return;
  $('chat_input').value = '';
  if(CHAT_BUSY){ CHAT_QUEUE.push(raw); renderChatQueue(); return; }
  await doSend(raw);
  while(CHAT_QUEUE.length){
    const next = CHAT_QUEUE.shift();
    renderChatQueue();
    await doSend(next);
  }
}

async function doSend(raw){
  let input = raw;
  let extra = {};
  // explicit commands (out-of-band signal): /skill <id> and /crear-skill
  let m = input.match(/^\/skill\s+([A-Za-z0-9_\-:]+)\s*(.*)$/);
  if(m){ extra.skill = m[1]; input = m[2].trim() || ('usar skill ' + m[1]); }
  else if(/^\/crear-skill\b/i.test(input)){
    extra.crear_skill = true;
    input = input.replace(/^\/crear-skill\b/i, '').trim() || 'crear skill';
  }
  CHAT.push({role:'user', content: input, publico: $('chat_publico').checked});
  const uIdx = CHAT.length - 1;
  chatLog('user', input, uIdx);
  CHAT_BUSY = true;
  chatProgress(true);
  try {
    const body = {messages: CHAT, use_memory: $('chat_mem').checked};
    if(CHAT_ATTACHMENTS.length) body.attachments = CHAT_ATTACHMENTS;
    if(extra.skill) body.skill = extra.skill;
    if(extra.crear_skill) body.crear_skill = true;
    if($('chat_reason').checked) body.reasoning = {enabled: true};
    if($('chat_diseno').checked) body.diseno = true;
    const r = await fetch('/api/chat', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body)}).then(x=>x.json());
    if(r.ok){ procesarRespuesta(r); }
    else { chatLog('assistant', t('error')+': '+(r.error||''), uIdx); }
  } catch(e){ chatLog('assistant', t('error'), uIdx); }
  finally { chatProgress(false); CHAT_BUSY = false; }
}

async function usarSkillSugerido(el){
  const sid = el.dataset.sid;
  CHAT.push({role:'user', content: 'usar skill ' + sid});
  const uIdx = CHAT.length - 1;
  chatLog('user', 'usar skill ' + sid, uIdx);
  try {
    const body = {messages: CHAT, use_memory: $('chat_mem').checked, skill: sid};
    if($('chat_reason').checked) body.reasoning = {enabled: true};
    const r = await fetch('/api/chat', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body)}).then(x=>x.json());
    if(r.ok){ procesarRespuesta(r); }
    else { chatLog('assistant', t('error')+': '+(r.error||''), uIdx); }
  } catch(e){ chatLog('assistant', t('error'), uIdx); }
}

/* ── Administration console (user ABM) ────────────────────────────────── */
let _USERS = [];

function toggleAdmin(){
  switchTab('admin');
}

async function loadUsers(){
  if(!isAdmin()) return;
  const r = await fetch('/api/users').then(x=>x.json());
  _USERS = r.users || [];
  const rows = _USERS.map(u=>{
    const act = [
      `<button data-user="${esc(u.username)}" data-action="editUser">${t('editar')}</button>`,
      `<button data-user="${esc(u.username)}" data-action="resetPassword">${t('reset pass')}</button>`,
      `<button data-user="${esc(u.username)}" data-action="resetTotp">${t('reset 2FA (QR)')}</button>`,
      `<button class="danger" data-user="${esc(u.username)}" data-action="deleteUser">${t('baja')}</button>`,
    ].join(' ');
    const ttl = u.session_ttl ? Math.round(u.session_ttl/3600)+'h' : t('default');
    return `<tr><td class="mono">${esc(u.username)}</td><td>${esc(displayUserRole(u.role))}</td>`+
      `<td>${u.totp_enabled?'<span class="badge b-ok">2FA</span>':'<span class="badge b-warn">'+t('sin 2FA')+'</span>'}</td>`+
      `<td>${u.enabled?'<span class="badge b-ok">'+t('activo')+'</span>':'<span class="badge b-bad">'+t('deshabilitado')+'</span>'}</td>`+
      `<td>${ttl}</td>`+
      `<td class="mono">${esc(u.allowed_ips||'—')}</td><td class="mono">${esc(u.last_login||'—')}</td>`+
      `<td>${act}</td></tr>`;
  }).join('');
  $('users_wrap').innerHTML = '<table><tr><th>'+t('usuario')+'</th><th>'+t('rol')+'</th><th>2FA</th><th>'+t('estado')+'</th><th>'+t('sesión')+'</th><th>IPs</th><th>'+t('último login')+'</th><th>'+t('acciones')+'</th></tr>'+rows+'</table>';
}

async function createUser(){
  const username = $('nu_user').value.trim();
  const password = $('nu_pass').value;
  const role = $('nu_role').value;
  const allowed_ips = $('nu_ips').value.trim();
  const r = await fetch('/api/users', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username, password, role, allowed_ips})}).then(x=>x.json());
  toast(r.ok ? t('usuario creado') : (t('error')+': '+displayAuthError(r.error)));
  if(r.ok){ $('nu_user').value=''; $('nu_pass').value=''; $('nu_ips').value=''; loadUsers(); }
}

function editUser(el){
  const username = el.dataset.user;
  const u = _USERS.find(x=>x.username===username); if(!u) return;
  const nrole = prompt(t('rol (admin/user/viewer):'), u.role);
  if(nrole===null) return;
  const nen = prompt(t('activo (1/0):'), u.enabled?'1':'0');
  if(nen===null) return;
  const curTtlH = u.session_ttl ? Math.round(u.session_ttl/3600) : 0;
  const nttl = prompt(t('TTL de sesión (horas, 0 = default global):'), curTtlH);
  if(nttl===null) return;
  const nips = prompt(t('IPs permitidas (csv/CIDR, vacío=todas):'), u.allowed_ips||'');
  if(nips===null) return;
  const ttlSeg = (parseInt(nttl,10)||0) > 0 ? (parseInt(nttl,10)*3600) : 0;
  const body = {username, role:nrole.trim(), enabled:(nen.trim()==='1'||nen.trim()==='true'||nen.trim()==='si'), allowed_ips:nips.trim(), session_ttl: ttlSeg};
  fetch('/api/users/update', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(x=>x.json()).then(r=>{ toast(r.ok?t('actualizado'):t('error')+': '+displayAuthError(r.error)); loadUsers(); });
}

function resetPassword(el){
  const username = el.dataset.user;
  const pw = prompt(t('nueva contraseña (≥8):'), '');
  if(pw===null || pw.length<8){ toast(t('contraseña inválida')); return; }
  fetch('/api/users/reset_password', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username, password:pw})}).then(x=>x.json()).then(r=>toast(r.ok?t('password reseteada'):t('error')+': '+displayAuthError(r.error)));
}

async function resetTotp(el){
  const username = el.dataset.user;
  const r = await fetch('/api/users/reset_totp', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username})}).then(x=>x.json());
  if(!r.ok){ toast(t('error')+': '+displayAuthError(r.error)); return; }
  $('qr_secret2').textContent = t('secreto')+': ' + r.secret;
  renderQR('qr_box2', r.otpauth_url);
  $('qr_modal').style.display = 'flex';
  loadUsers();
}

function deleteUser(el){
  const username = el.dataset.user;
  if(!confirm(t('Dar de baja al usuario ')+username+'?')) return;
  fetch('/api/users/delete', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username})}).then(x=>x.json()).then(r=>{ toast(r.ok?t('eliminado'):t('error')+': '+displayAuthError(r.error)); loadUsers(); });
}

async function loadLoginAttempts(){
  if(!isAdmin()) return;
  const r = await fetch('/api/login_attempts').then(x=>x.json());
  const rows = (r.attempts || []).map(a=>({
    ts: new Date((a.ts||0)*1000).toISOString().slice(0,19).replace('T',' '),
    username: a.username, ip: a.ip,
    resultado: a.success ? '<span class="badge b-ok">'+t('ok')+'</span>' : '<span class="badge b-bad">'+t('fallo')+'</span>',
    event: a.event
  }));
  if(!rows.length){ $('login_attempts_wrap').innerHTML = '<span class="muted">'+t('sin intentos registrados')+'</span>'; return; }
  const meta = {
    title:'Intentos de login', desc:'Bloqueo anti fuerza bruta: '+r.max_attempts+' fallos en '+(r.lockout_seconds/3600)+'h bloquean la cuenta 1 día.',
    cols:[
      {key:'ts', label:'fecha', filter:'text', w:'170px'},
      {key:'username', label:'usuario', filter:'text', w:'140px'},
      {key:'ip', label:'ip', filter:'text', w:'120px'},
      {key:'resultado', label:'resultado', filter:'select', w:'90px'},
      {key:'event', label:'evento', filter:'text', w:'160px'},
    ]
  };
  mountTable('login_attempts_wrap', meta, rows);
}

/* ── Data loading (endpoints) ─────────────────────────────────────────── */
async function loadComponents(){
  try {
    const r = await fetch('/api/components').then(x=>x.json());
    const c = r.components || {};
    const svc = n => (c[n] && c[n].active) ? '<span class="badge b-ok">'+t('active')+'</span>' :
                      '<span class="badge b-bad">'+esc((c[n]&&c[n].state)||t('inactive'))+'</span>';
    const boolBadge = b => b ? '<span class="badge b-ok">'+t('ok')+'</span>' : '<span class="badge b-bad">'+t('no')+'</span>';
    const cards = [
      [t('hcma-monitor'), svc('hcma-monitor'), t('proceso monitor')],
      [t('hcma-proxy'), svc('hcma-proxy'), t('egreso de red')],
      [t('gVisor (runsc)'), c.runsc && c.runsc.installed ? '<span class="badge b-ok">'+c.runsc.version+'</span>' : '<span class="badge b-bad">'+t('no')+'</span>', t('sandbox')],
      [t('Frontera UID'), (c.frontera_uid && c.frontera_uid.lee_privada===false) ? '<span class="badge b-ok">'+t('activa')+'</span>' : '<span class="badge b-bad">'+t('rota')+'</span>', t('agente no lee privada')],
      [t('Pin de confianza'), boolBadge(c.pin && c.pin.presente), '/etc/hcma/publica.pin'],
      [t('Checkpoint'), (c.checkpoint && c.checkpoint.presente) ? '<span class="badge b-ok">'+c.checkpoint.store_digest+'</span>' : '<span class="badge b-bad">'+t('no')+'</span>', t('store congelado')],
      [t('Gate egreso http'), boolBadge(c.gate_egreso && c.gate_egreso.http), t('riesgo')+' '+(c.gate_egreso&&c.gate_egreso.http_riesgo)],
      [t('Multiagente'), boolBadge(c.multiagente && c.multiagente.event_loop), t('event loop')]
    ];
    $('comp_cards').innerHTML = cards.map(c=>`<div class="card"><div class="k">${c[0]}</div>
      <div class="v" style="font-size:15px">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
  } catch(e) { $('comp_cards').innerHTML = '<span class="muted">'+t('no disponible')+'</span>'; }
}

let SIS_VENTANA = '1m';
let SIS_BUSY = false;
function setSistemaVentana(v){ SIS_VENTANA = v; loadSistema(); }
async function loadSistema(){
  if(SIS_BUSY) return;
  SIS_BUSY = true;
  try {
    const r = await fetch('/api/sistema').then(x=>x.json());
    const s = r['serie_'+SIS_VENTANA] || [];
    if(!s.length) return;                    // sin datos: no blanquear el gráfico
    const labels = s.map(p=>{
      const d = new Date((p.t||0)*1000).toISOString();
      if(SIS_VENTANA==='1s') return d.slice(14,19);
      if(SIS_VENTANA==='1m') return d.slice(11,16);
      return d.slice(11,13)+':00';
    });
    multiLine('c_resources', labels, {
      mem: s.map(p=>p.mem), swap: s.map(p=>p.swap), load: s.map(p=>p.load), cpu: s.map(p=>p.cpu)
    });
  } catch(e){}
  finally { SIS_BUSY = false; }
}

let EGR_VENTANA = 3600, EGR_DATA = null, EGR_BUSY = false;
function setEgresoVentana(v){ EGR_VENTANA = v; loadEgreso(); }
function egrBytes(n){ n = n||0; if(n<1024) return n+' B'; if(n<1048576) return (n/1024).toFixed(1)+' KB'; return (n/1048576).toFixed(1)+' MB'; }
function egrMs(n){ return n==null ? '—' : (n>=1000 ? (n/1000).toFixed(2)+' s' : Math.round(n)+' ms'); }

async function loadEgreso(){
  if(EGR_BUSY) return;
  EGR_BUSY = true;
  try {
    const r = await fetch('/api/egreso?ventana='+EGR_VENTANA).then(x=>x.json());
    EGR_DATA = r;
    const dm = r.daemon || {};
    // alerts: 'direct' (explicit bypass) or daemon down (chat fails closed)
    let alerta = '';
    if(r.alerta === 'direct'){
      alerta = '<div class="badge b-bad" style="display:block;padding:8px 10px;margin-bottom:8px">DIRECT MODE: the gateway accesses the internet without hcma-llm-egress (HCMA_LLM_EGRESS_MODE=direct in /etc/hcma/dash.env). Each call is marked via=direct.</div>';
    } else if(r.alerta === 'daemon_caido'){
      alerta = '<div class="badge b-bad" style="display:block;padding:8px 10px;margin-bottom:8px">hcma-llm-egress UNREACHABLE: LLM chat fails closed (503, proxy_down stage). '+esc(dm.error||'')+' — see HCMA services and its journal.</div>';
    }
    $('egress_alert').innerHTML = alerta;
    $('egress_status').innerHTML =
      'mode <span class="badge '+(r.modo==='proxy'?'b-ok':'b-bad')+'">'+esc(r.modo)+'</span> · daemon ' +
      (dm.ok ? '<span class="badge b-ok">active v'+esc(dm.version||'?')+'</span> · '+(dm.hosts||[]).length+' allowlisted hosts · managed key: '+((dm.custodia||[]).length ? esc((dm.custodia||[]).join(', ')) : 'none (the key travels with each request)')
             : '<span class="badge b-bad">down</span>');
    $('egress_window_label').textContent = 'window '+(r.ventana_s>=3600 ? (r.ventana_s/3600)+' h' : (r.ventana_s/60)+' min')+' · buffer '+r.buffer.n+'/'+r.buffer.max+' events';
    const lat = r.latencia_ms||{}, m = r.por_metodo||{}, st = r.por_status||{}, v = r.por_via||{};
    const card = (k,val,sub) => `<div class="card"><div class="k">${k}</div><div class="v">${val}</div><div class="s">${sub}</div></div>`;
    $('egress_cards').innerHTML =
      card('Calls', r.total, 'GET '+(m.GET||0)+' · POST '+(m.POST||0)) +
      card('Errors', r.errores, r.tasa_error_pct+'% of calls') +
      card('Latency p50', egrMs(lat.p50), 'p95 '+egrMs(lat.p95)+' · max '+egrMs(lat.max)) +
      card('Chat p50 / p95', egrMs(lat.chat_p50), 'p95 '+egrMs(lat.chat_p95)) +
      card('Traffic', egrBytes((r.bytes||{}).out)+' ↑', egrBytes((r.bytes||{}).in)+' ↓') +
      card('By route', Object.keys(v).map(k=>k+' '+v[k]).join(' · ')||'—', Object.keys(st).map(k=>k+':'+st[k]).join(' · ')||'no calls');
    const sr = r.serie_1m||[];
    multiLine('c_egress', sr.map(x=>new Date(x.t*1000).toISOString().slice(11,16)),
              {calls: sr.map(x=>x.n), errors: sr.map(x=>x.err)});
    const et = r.errores_por_etapa||{};
    $('egress_stages').innerHTML = Object.keys(et).length
      ? '<table>'+Object.keys(et).sort((a,b)=>et[b]-et[a]).map(k=>`<tr><td><span class="badge b-bad">${esc(k)}</span></td><td>${et[k]}</td></tr>`).join('')+'</table>'
      : '<span class="muted">no errors in this time window</span>';
    const pd = r.por_destino||[];
    $('egress_destinations').innerHTML = pd.length
      ? '<table><tr><th>host</th><th>model</th><th>n</th><th>err</th><th>p95</th></tr>'+pd.map(d=>`<tr><td>${esc(d.host)}</td><td>${esc(d.model)}</td><td>${d.n}</td><td>${d.err?'<span class="badge b-bad">'+d.err+'</span>':'0'}</td><td>${egrMs(d.p95_ms)}</td></tr>`).join('')+'</table>'
      : '<span class="muted">no calls</span>';
    renderEgresoUltimas();
  } catch(e){ $('egress_status').textContent = t('no disponible'); }
  finally { EGR_BUSY = false; }
}

function renderEgresoUltimas(){
  const r = EGR_DATA; if(!r) return;
  const q = ($('egress_query').value||'').toLowerCase().trim();
  const soloErr = $('egress_errors_only').checked;
  let ev = (r.ultimas||[]).filter(e => (!soloErr || !e.ok) &&
    (!q || [e.trace_id,e.host,e.path,e.model,e.error,e.error_stage,e.via,e.method].join(' ').toLowerCase().includes(q)));
  const n = ev.length;
  ev = ev.slice(0, q||soloErr ? 60 : 25);
  const viaCls = {proxy:'b-ok', local:'', direct:'b-bad'};
  $('egress_recent').innerHTML = ev.length
    ? '<table><tr><th>time</th><th>trace</th><th>route</th><th>method</th><th>destination</th><th>model</th><th>status</th><th>total</th><th>stages (dns·conn·tls·ttfb)</th><th>bytes ↑/↓</th><th>error</th></tr>' +
      ev.map(e=>{
        const etapas = [e.ms_dns,e.ms_connect,e.ms_tls,e.ms_ttfb].map(x=>x==null?'—':Math.round(x)).join(' · ');
        const stc = e.status==null ? '<span class="badge b-bad">no response</span>' : '<span class="badge '+(e.status<400?'b-ok':'b-bad')+'">'+e.status+'</span>';
        const err = e.ok ? '' : '<span class="badge b-bad">'+esc(e.error_stage||'error')+'</span> <span class="muted">'+esc(e.error||'')+'</span>';
        return `<tr><td class="muted">${new Date((e.ts||0)*1000).toISOString().slice(11,19)}</td>
          <td style="font-family:monospace;font-size:11px;cursor:pointer" title="Click to filter by this trace" data-action="egressFilterTrace" data-trace="${esc(e.trace_id||'')}">${esc(e.trace_id||'')}</td>
          <td><span class="badge ${viaCls[e.via]||''}">${esc(e.via||'')}</span></td><td>${esc(e.method||'')} <span class="muted">${esc(e.kind||'')}</span></td>
          <td>${esc(e.host||'')}<span class="muted">${esc(e.path||'')}</span></td><td>${esc(e.model||'')}</td><td>${stc}</td>
          <td>${egrMs(e.ms_total)}</td><td class="muted">${etapas}</td><td class="muted">${egrBytes(e.bytes_out)} / ${egrBytes(e.bytes_in)}</td><td>${err}</td></tr>`;
      }).join('') + '</table>' + (n>ev.length ? '<div class="muted" style="font-size:11px;margin-top:4px">showing '+ev.length+' of '+n+' (use the filter)</div>' : '')
    : '<span class="muted">'+((q||soloErr)?'no matches':'no calls recorded')+'</span>';
}

function fmtUptime(sec){
  if(sec==null) return '';
  const d = Math.floor(sec/86400), h = Math.floor(sec%86400/3600), m = Math.floor(sec%3600/60);
  if(d>0) return d+'d '+h+'h';
  if(h>0) return h+'h '+m+'m';
  return m+'m';
}

async function loadServicios(){
  try {
    const r = await fetch('/api/servicios').then(x=>x.json());
    const sv = r.servicios || [];
    if(!sv.length){ $('services_wrap').innerHTML = '<span class="muted">'+esc(t('service.none'))+'</span>'; return; }
    $('services_wrap').innerHTML = sv.map(s=>{
      const badge = s.active ? '<span class="badge b-ok">'+esc(t('service.active'))+'</span>'
                    : (s.sub==='failed' ? '<span class="badge b-bad">'+esc(t('service.failed'))+'</span>'
                       : '<span class="badge b-warn">'+esc(s.sub||t('service.inactive'))+'</span>');
      const unhealthy = (s.result && s.result!=='success') || (s.exit_status!=null && s.exit_status!==0) || s.restarts>0;
      const detail = [
        unhealthy ? ('result='+esc(s.result)) : null,
        (s.exit_status!=null && s.exit_status!==0) ? ('exit='+s.exit_status) : null,
        s.restarts>0 ? (esc(t('service.restarts'))+'='+s.restarts) : null,
        s.cpu_pct!=null ? ('cpu '+Number(s.cpu_pct).toFixed(1)+'%') : null,
        'mem '+s.mem_mb+' MB ('+esc(t('service.peak'))+' '+s.mem_peak_mb+' MB)',
        s.uptime_s!=null ? ('up '+fmtUptime(s.uptime_s)) : null
      ].filter(Boolean).join(' · ');
      const journal = (s.journal && s.journal.length)
        ? '<div class="muted" style="font-size:11px;margin:4px 0 2px;white-space:pre-wrap">'+esc(s.journal.slice(-6).join('\n'))+'</div>'
        : '';
      let btns = '';
      if(isAdmin()){
        if(s.servicio==='hcma-dashboard'){
          btns = '<button data-action="restartDashboard">'+esc(t('service.restart'))+'</button>';
        } else {
          btns = '<button data-action="accionServicio" data-service="'+s.servicio+'" data-op="restart">'+esc(t('service.restart'))+'</button>';
          btns += s.active
            ? '<button data-action="accionServicio" data-service="'+s.servicio+'" data-op="stop">'+esc(t('service.stop'))+'</button>'
            : '<button data-action="accionServicio" data-service="'+s.servicio+'" data-op="start">'+esc(t('service.start'))+'</button>';
        }
      }
      return '<div style="display:flex;align-items:center;gap:10px;padding:6px 0;border-bottom:1px solid var(--line)">'
        + '<div style="min-width:150px"><b>'+esc(s.servicio)+'</b></div>'
        + '<div>'+badge+'</div>'
        + '<div class="muted" style="flex:1;font-size:12px">'+detail+'</div>'
        + '<div style="display:flex;gap:6px">'+btns+'</div>'
        + '</div>' + journal;
    }).join('');
    $('services_hint').textContent = (r.journal_legible || r.journal_helper) ? '' : t('service.journal_unavailable');
  } catch(e){ $('services_wrap').innerHTML = '<span class="muted">'+esc(t('service.unavailable'))+'</span>'; }
}

async function accionServicio(el){
  const servicio = el.dataset.service; const accion = el.dataset.op;
  const actionKey = {restart:'service.restart', stop:'service.stop', start:'service.start'}[accion];
  if(!confirm(formatMessage('service.confirm', {action: actionKey ? t(actionKey) : accion, service: servicio}))) return;
  try {
    const r = await fetch('/api/servicio/accion', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({servicio, accion})}).then(x=>x.json());
    if(r.ok){ toast(servicio+': '+(r.detalle||'ok')); }
    else { toast('✖ '+servicio+': '+(r.error||'error')); }
    setTimeout(loadServicios, 700); // refresca en éxito Y fallo: el journal muestra el porqué
  } catch(e){ toast(formatMessage('service.control_error', {service: servicio})); setTimeout(loadServicios, 700); }
}

async function loadVmConfig(){
  try {
    const r = await fetch('/api/vm/config').then(x=>x.json());
    if(!r.disponible){
      $('vm_wrap').innerHTML = '<span class="muted">'+esc(t('vm.unavailable'))+'</span>';
      return;
    }
    const L = r.limites || {};
    const fila = function(k, v, sub){
      return '<div style="display:flex;gap:10px;align-items:baseline;padding:4px 0">'
        + '<div style="min-width:110px"><b>'+esc(k)+'</b></div>'
        + '<div style="font-size:13px">'+esc(String(v))+'</div>'
        + '<div class="muted" style="font-size:11px">'+esc(sub||'')+'</div></div>';
    };
    let html = fila('vCPU', r.vcpu_count, formatMessage('vm.maximum', {max:L.vcpu_max}));
    html += fila(t('vm.memory'), r.mem_size_mib+' MiB', formatMessage('vm.memory_range', {min:L.mem_min, max:L.mem_max}));
    html += fila('SMT', r.smt ? 'on' : 'off', '');
    if(isAdmin()){
      html += '<div style="margin-top:10px;display:flex;gap:10px;align-items:center;flex-wrap:wrap">'
        + '<label style="font-size:12px">vCPU <input id="vm_vcpu" type="number" min="1" max="'+L.vcpu_max+'" value="'+r.vcpu_count+'" style="width:64px"></label>'
        + '<label style="font-size:12px">Mem (MiB) <input id="vm_mem" type="number" step="64" min="'+L.mem_min+'" max="'+L.mem_max+'" value="'+r.mem_size_mib+'" style="width:88px"></label>'
        + '<label style="font-size:12px"><input id="vm_smt" type="checkbox"'+(r.smt?' checked':'')+'> SMT</label>'
        + '<button data-action="saveVmConfig">'+esc(t('vm.save_restart'))+'</button>'
        + '</div>';
    }
    $('vm_wrap').innerHTML = html;
  } catch(e){ $('vm_wrap').innerHTML = '<span class="muted">'+esc(t('service.unavailable'))+'</span>'; }
}

async function saveVmConfig(el){
  
  const vcpu = parseInt($('vm_vcpu').value, 10);
  const mem = parseInt($('vm_mem').value, 10);
  const smt = $('vm_smt').checked;
  if(!confirm(formatMessage('vm.confirm', {vcpu, memory:mem, smt:smt?'on':'off'}))) return;
  try {
    const r = await fetch('/api/vm/config', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({vcpu_count:vcpu, mem_size_mib:mem, smt:smt})}).then(x=>x.json());
    if(r.ok){ toast(t('vm.restarted')); setTimeout(loadVmConfig, 1500); }
    else toast(r.error || t('vm.apply_error'));
  } catch(e){ toast(t('vm.apply_error')); }
}

async function loadOverview(){
  const r = await fetch('/api/overview').then(x=>x.json());
  const tel = r.telemetry || {}, m = r.memory || {};
  const rb = $('research_banner');
  if(rb) rb.innerHTML = r.research_mode
    ? '<div style="background:#4a1515;color:#ffd7d7;padding:10px 14px;margin:0 0 10px;border:1px solid #b33;border-radius:8px;font-weight:600">⚠️ RUNNING IN RESEARCH MODE — NO HARDWARE ISOLATION (Firecracker + eBPF + default-deny SKIPPED)</div>'
    : '';
  $('health').textContent = t('telemetry')+': '+ (tel.calls||0)+' '+t('llamadas')+' · '+t('memoria')+': '+
    (m.available ? (m.current||0)+' '+t('hechos vigentes')+' · '+t('hash chain')+': '+
      ((m.integrity&&m.integrity.ok)?t('íntegra ✅'):'⚠️ '+t('ROTA')) : t('no configurada'));
  const cards = [
    [t('Tokens totales'), fmtInt(tel.total_tokens), t('in')+' '+fmtInt(tel.prompt_tokens)+' · '+t('out')+' '+fmtInt(tel.completion_tokens)],
    [t('Costo estimado'), fmtUsd(tel.cost_usd), (tel.cache_hits||0)+' '+t('cache hits')],
    [t('Llamadas LLM'), fmtInt(tel.calls), t('cache hit')+' '+((tel.cache_hit_rate||0)*100).toFixed(1)+'%'],
    [t('Hechos vigentes'), m.available?fmtInt(m.current):'—', m.available?(t('stale')+' '+fmtInt(m.stale)):''],
    [t('Pendientes unverified'), m.available?fmtInt(m.pending_unverified):'—', '']
  ];
  $('cards').innerHTML = cards.map(c=>`<div class="card"><div class="k">${c[0]}</div>
      <div class="v">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
  const sis = r.sistema || {};
  if(sis.memoria){
    const mb = n => Math.round((n||0)/1024/1024);
    const sc = (k,v,s) => `<div class="card"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
    const proc = (n) => ((sis.procesos||{})[n]||[]).map(x=>`${x.pid}·${mb(x.rss)}MB`).join(' ');
    $('system_wrap').innerHTML =
      '<div class="grid cards">' +
      sc('Memory', fmtPct(sis.memoria.pct), mb(sis.memoria.disponible)+' MB available') +
      sc('Swap', fmtPct(sis.swap.pct), mb(sis.swap.usada)+' MB used') +
      sc('Load', (sis.load||[]).map(x=>x.toFixed(2)).join(' / '), (sis.cores||'')+' cores') +
      sc('CPU', fmtPct(sis.cpu_pct), 'instantaneous') +
      sc('Disk /', fmtPct(((sis.disco||{})['/']||{}).pct), '/var/lib '+fmtPct(((sis.disco||{})['/var/lib']||{}).pct)) +
      '</div><div style="margin-top:8px;font-size:12px" class="muted">' +
      'monitor '+ (proc('hcma-monitor')||'—') + ' · proxy '+(proc('hcma-proxy')||'—')+' · dashboard '+(proc('dashboard')||'—') +
      '</div>';
  }
  const errs = r.errores || [];
  $('errors_wrap').innerHTML = errs.length
    ? errs.slice(-10).reverse().map(e=>`<div style="margin-bottom:4px"><span class="muted">${new Date((e.ts||0)*1000).toISOString().slice(11,19)}</span> <b>${esc(e.componente)}</b> · ${esc(e.error)} <span class="muted">(${esc(e.contexto||'')})</span></div>`).join('')
    : '<span class="muted">no errors recorded</span>';
  const tl = tel.timeline || r.timeline || [];
  line('c_tokens', tl.map(x=>x.t), tl.map(x=>x.tokens), '#4c8dff');
}

async function loadModels(){
  const r = await fetch('/api/models').then(x=>x.json());
  const ms = r.models || [];
  bar('c_cost', ms.map(x=>x.model.split('/').pop()), ms.map(x=>x.cost_usd), '#2fbf71');
  const ty = r.types || [];
  const colors = {llm:'#4c8dff', vision:'#e0a83c', web:'#e5534b'};
  bar('c_type', ty.map(x=>x.type), ty.map(x=>x.calls), ty.map(x=>colors[x.type]||'#8b93a5'));
}

async function loadEvasion(){
  try {
    const r = await fetch('/api/evasion').then(x=>x.json());
    const rows = r.evasion || [];
    const col = {evasivo:'#e5534b', borderline:'#e0a83c', resolutivo:'#2fbf71', local:'#4c8dff'};
    bar('c_evasion', rows.map(x=>x.modo+':'+x.label), rows.map(x=>x.calls), rows.map(x=>col[x.label]||col[x.modo]||'#8b93a5'));
    if(!rows.length){ $('evasion_wrap').innerHTML = '<span class="muted">'+t('sin_evasiones')+'</span>'; return; }
    $('evasion_wrap').innerHTML = rows.map(x =>
      `<div>${esc(x.modo)} · ${esc(x.label)} · ${esc((x.model||'').split('/').pop())} — ${fmtInt(x.calls)} ${t('llamadas').toLowerCase()}, ${fmtInt(x.completion_tokens)} ${t('tokens').toLowerCase()}</div>`
    ).join('');
  } catch(e){ $('evasion_wrap').innerHTML = '<span class="muted">'+t('no disponible')+'</span>'; }
}

async function loadLatency(){
  const r = await fetch('/api/latency').then(x=>x.json());
  const l = r.latency || {};
  bar('c_lat', ['avg','p50','p95','p99','max'], [l.avg_ms,l.p50,l.p95,l.p99,l.max_ms], '#e0a83c');
  const slowRows = (r.slowest||[]).map(s=>({ ts:s.ts, modelo:s.model, tipo:s.type,
    latencia_ms:s.latency_ms, prompt_tokens:s.prompt_tokens, completion_tokens:s.completion_tokens, cost_usd:s.cost_usd }));
  mountTable('slow_wrap', TABLES.slow, slowRows);
  const pmRows = (r.per_model||[]).map(x=>({ modelo:x.model, calls:x.calls, avg_ms:x.avg_ms, max_ms:x.max_ms }));
  mountTable('latmodel_wrap', TABLES.latmodel, pmRows);
}

async function loadSkills(){
  const r = await fetch('/api/skills').then(x=>x.json());
  const st = r.stats || {};
  const disp = r.disponibles;
  const cards = [
    [t('Skills creados'), disp?fmtInt(st.total):'—', disp?(t('vigentes')+' '+fmtInt(st.vigentes)):''],
    [t('Unverified'), disp?fmtInt(st.unverified):'—', disp?(t('stale')+' '+fmtInt(st.stale)):''],
    [t('Usos totales'), disp?fmtInt(st.usos_totales):'—', t('invocaciones')]
  ];
  $('skills_cards').innerHTML = cards.map(c=>`<div class="card"><div class="k">${c[0]}</div>
      <div class="v">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
  if(!disp){ $('skills_wrap').innerHTML = '<span class="muted">'+t('memoria no configurada (set HCMA_DASH_MEMORY_DB)')+'</span>'; renderArbol(null); return; }
  const rows = (r.skills||[]).map(s=>({ id:s.id, declaracion:s.declaracion, usos:s.usos,
    dependencias:(s.dependencias||[]).join(', '),
    estado: s.stale?'stale':(s.authority?'vigente':(s.verified?'verified':'unverified')),
    fuente:s.fuente||'', version:s.version }));
  mountTable('skills_wrap', TABLES.skills, rows);
  renderArbol(r.arbol);
}

let ARBOL = null;
let ARBOL_FILTRO = { profMax: null, ocultarOraculos: false, oraculo: null };

function _mermaidInit(){
  try {
    if(typeof mermaid === 'undefined') return false;
    if(!_mermaidInit.done){
      mermaid.initialize({
        startOnLoad:false, theme:'dark',
        themeVariables:{ background:'#171a21', primaryColor:'#1d2230', primaryBorderColor:'#4c8dff',
          primaryTextColor:'#e6e8ee', lineColor:'#8b93a5', fontSize:'12px',
          edgeLabelBackground:'#171a21', clusterBkg:'#171a21', clusterBorder:'#262b36' },
        flowchart:{ useMaxWidth:true, htmlLabels:false, curve:'basis', nodeSpacing:30, rankSpacing:50 },
      });
      _mermaidInit.done = true;
    }
    return true;
  } catch(e){ return false; }
}
function _mLabel(s){ return String(s ?? '').replace(/"/g, "'").replace(/\\/g, ' '); }
function _claseNodo(n){
  if(n.tipo==='oraculo') return 'oraculo';
  if(n.estado==='vigente') return 'vigente';
  if(n.estado==='stale') return 'stale';
  return 'unverified';
}

function renderArbolTexto(arb){
  const a = arb.analisis || {};
  const nodos = {}; (arb.nodos||[]).forEach(n=>nodos[n.id]=n);
  const children = {}; (arb.aristas||[]).forEach(e=>{ (children[e.de]=children[e.de]||[]).push(e.a); });
  const tops = (a.hojas && a.hojas.length) ? a.hojas : Object.keys(nodos);
  function badge(nid){
    const nd = nodos[nid]||{};
    if(nd.tipo==='oraculo') return '<span class="badge b-ok">'+t('oráculo')+'</span>';
    const c = nd.estado==='vigente'?'b-ok':nd.estado==='stale'?'b-bad':'b-warn';
    return `<span class="badge ${c}">${esc(t(nd.estado||''))}</span>`;
  }
  function rama(nid, prof, visto){
    if(prof>12 || visto.has(nid)) return '';
    visto.add(nid);
    const nd = nodos[nid]||{};
    const hijos = (children[nid]||[]).sort();
    return `<div style="margin-left:${prof*16}px;padding:2px 0">`+
      `<span class="mono" style="cursor:pointer;color:var(--acc)" data-action="skillDetalle" data-nid="${nid}">${esc(nid)}</span> ${badge(nid)}`+
      `<span class="muted">${nd.tipo==='oraculo'?'':(' · '+t('usos')+' '+(nd.usos||0))}</span>`+
      `${hijos.map(h=>rama(h, prof+1, visto)).join('')}</div>`;
  }
  return tops.map(top=>rama(top,0,new Set())).join('') || '<span class="muted">'+t('sin skills')+'</span>';
}

function computeDepths(arb){
  const deps = {};
  (arb.aristas||[]).forEach(e=>{ (deps[e.de]=deps[e.de]||[]).push(e.a); });
  const memo = {};
  function d(n, stack){
    if(memo[n] !== undefined) return memo[n];
    if(stack.has(n)) return 0;
    stack.add(n);
    let mx = 0;
    (deps[n]||[]).forEach(dep=>{ mx = Math.max(mx, 1 + d(dep, stack)); });
    stack.delete(n);
    memo[n] = mx;
    return mx;
  }
  (arb.nodos||[]).forEach(n=> d(n.id, new Set()));
  return memo;
}

function _nodoInfo(id){
  const nodos = {}; (ARBOL.nodos||[]).forEach(n=>nodos[n.id]=n);
  const hijos = [], padres = [];
  (ARBOL.aristas||[]).forEach(e=>{ if(e.de===id) hijos.push(e.a); if(e.a===id) padres.push(e.de); });
  return { nd: nodos[id]||{}, hijos, padres };
}

function describeNodoHtml(id){
  const {nd, hijos, padres} = _nodoInfo(id);
  const esOr = nd.tipo==='oraculo';
  const rows = [];
  rows.push(`<b>${esc(id)}</b> <span class="badge ${esOr?'b-ok':'b-warn'}">${esc(esOr?t('oráculo'):t('skill'))}</span>`);
  if(!esOr){ rows.push(`${t('estado')}: <b>${esc(nd.estado||'?')}</b>`); rows.push(`${t('usos')}: ${nd.usos||0}`); }
  if(nd.fuente) rows.push(`${t('fuente')}: ${esc(nd.fuente)}`);
  rows.push(`${t('depende de')}: ${hijos.length?esc(hijos.join(', ')):'—'}`);
  if(padres.length) rows.push(`${t('usado por')}: ${esc(padres.join(', '))}`);
  return rows.join('<br>');
}

function _subarbolDesdeOraculo(orid){
  // TRANSITIVE subtree: the oracle + all skills that depend (directly or transitively) on it. Edge
  // {de:skill, a:dep} = "skill depends on dep"; we invert to 'dependientes[a] = [de]' and BFS from
  // the oracle toward the skills.
  const dependientes = {};
  (ARBOL.aristas||[]).forEach(e=>{ (dependientes[e.a]=dependientes[e.a]||[]).push(e.de); });
  const vis = new Set([orid]);
  const pila = [orid];
  while(pila.length){
    const n = pila.pop();
    (dependientes[n]||[]).forEach(d=>{ if(!vis.has(d)){ vis.add(d); pila.push(d); } });
  }
  return vis;
}

function arbolFiltrado(){
  if(!ARBOL) return { nodos:[], aristas:[], analisis:{} };
  const depths = computeDepths(ARBOL);
  const vis = new Set();
  (ARBOL.nodos||[]).forEach(n=>{
    if(ARBOL_FILTRO.ocultarOraculos && n.tipo==='oraculo') return;
    if(ARBOL_FILTRO.profMax !== null && (depths[n.id]||0) > ARBOL_FILTRO.profMax) return;
    vis.add(n.id);
  });
  // filter by specific oracle: restricts to that oracle's transitive subtree
  if(ARBOL_FILTRO.oraculo){
    const sub = _subarbolDesdeOraculo(ARBOL_FILTRO.oraculo);
    (ARBOL.nodos||[]).forEach(n=>{ if(!sub.has(n.id)) vis.delete(n.id); });
  }
  return {
    nodos: (ARBOL.nodos||[]).filter(n=>vis.has(n.id)),
    aristas: (ARBOL.aristas||[]).filter(e=>vis.has(e.de) && vis.has(e.a)),
    analisis: ARBOL.analisis,
  };
}

function renderFiltros(){
  const el = $('skills_filters');
  if(!el) return;
  const profMax = (ARBOL && ARBOL.analisis && ARBOL.analisis.profundidad_maxima) || 0;
  let profOpts = `<option value="" ${ARBOL_FILTRO.profMax===null?'selected':''}>${t('todas las profundidades')}</option>`;
  for(let i=0;i<=profMax;i++){
    profOpts += `<option value="${i}" ${ARBOL_FILTRO.profMax===i?'selected':''}>${t('profundidad')} ≤ ${i}</option>`;
  }
  const oraculos = ((ARBOL && ARBOL.nodos)||[]).filter(n=>n.tipo==='oraculo').map(n=>n.id).sort();
  let oracOpts = `<option value="" ${!ARBOL_FILTRO.oraculo?'selected':''}>${t('todos los oráculos')}</option>`;
  oraculos.forEach(o=>{
    oracOpts += `<option value="${esc(o)}" ${ARBOL_FILTRO.oraculo===o?'selected':''}>${esc(o)}</option>`;
  });
  el.innerHTML =
    `<label style="display:flex;flex-direction:column;font-size:11px;color:var(--dim);gap:3px">${t('prof. máx')}
       <select data-action="filtroProf">${profOpts}</select></label>`+
    `<label style="display:flex;flex-direction:column;font-size:11px;color:var(--dim);gap:3px">${t('filtrar por oráculo')}
       <select data-action="filtroOraculo">${oracOpts}</select></label>`+
    `<label style="display:flex;flex-direction:column;font-size:11px;color:var(--dim);gap:3px">${t('oráculos')}
       <select data-action="filtroOrac">
         <option value="mostrar" ${!ARBOL_FILTRO.ocultarOraculos?'selected':''}>${t('mostrar')}</option>
         <option value="ocultar" ${ARBOL_FILTRO.ocultarOraculos?'selected':''}>${t('ocultar')}</option>
       </select></label>`;
}

function filtroProf(el){
  const v = el.value; ARBOL_FILTRO.profMax = (v===''||v===null) ? null : parseInt(v,10); renderFlowchart(); }
function filtroOrac(el){
  const v = el.value; ARBOL_FILTRO.ocultarOraculos = (v==='ocultar'); renderFlowchart(); }
function filtroOraculo(el){
  const v = el.value; ARBOL_FILTRO.oraculo = (v===''||v===null) ? null : v; renderFlowchart(); }

function _bindTooltips(rev){
  const el = $('skills_tree');
  if(!el) return;
  el.querySelectorAll('g.node').forEach(g=>{
    let actual = null;
    const m = (g.id || '').match(/n\d+/);
    if(m && rev) actual = rev[m[0]];
    if(!actual) actual = (g.textContent || '').trim();
    if(!actual) return;
    g.style.cursor = 'pointer';
    g.addEventListener('mouseenter', ev=>_showTip(actual, ev));
    g.addEventListener('mousemove', ev=>_moveTip(ev));
    g.addEventListener('mouseleave', ()=>{ const tip=$('skill_tip'); if(tip) tip.style.display='none'; });
    g.addEventListener('click', ()=>skillDetalle(actual));
  });
}
function _showTip(id, ev){
  const tip = $('skill_tip');
  if(!tip) return;
  tip.innerHTML = describeNodoHtml(id);
  tip.style.display = 'block';
  _moveTip(ev);
}
function _moveTip(ev){
  const tip = $('skill_tip');
  if(!tip || tip.style.display==='none') return;
  const x = Math.min(ev.clientX + 16, (window.innerWidth || 1200) - 400);
  const y = ev.clientY + 16;
  tip.style.left = Math.max(0, x) + 'px';
  tip.style.top = y + 'px';
}

let _arbolSeq = 0;
function renderFlowchart(){
  const filt = arbolFiltrado();
  const el = $('skills_tree');
  if(!el) return;
  if(!_mermaidInit()){ el.innerHTML = renderArbolTexto(ARBOL); return; }
  if(!filt.nodos.length){ el.innerHTML = '<span class="muted">'+t('sin nodos con este filtro')+'</span>'; return; }
  // chartflow: oracles (left) → skills (right). Edge {de:skill, a:dep} => dep --> skill.
  let src = 'flowchart LR\n';
  src += '  classDef oraculo fill:#1d2230,stroke:#2fbf71,color:#e6e8ee,stroke-width:1.5px\n';
  src += '  classDef vigente fill:#1d2230,stroke:#4c8dff,color:#e6e8ee,stroke-width:1.5px\n';
  src += '  classDef stale fill:#1d2230,stroke:#e5534b,color:#e6e8ee,stroke-width:1.5px\n';
  src += '  classDef unverified fill:#1d2230,stroke:#e0a83c,color:#e6e8ee,stroke-width:1.5px\n';
  const ids = {}; filt.nodos.forEach((n,i)=>{ ids[n.id]='n'+i; });
  const rev = {}; filt.nodos.forEach((n,i)=>{ rev['n'+i]=n.id; });
  filt.nodos.forEach(n=>{ src += `  ${ids[n.id]}["${_mLabel(n.id)}"]:::${_claseNodo(n)}\n`; });
  filt.aristas.forEach(e=>{ if(ids[e.a] && ids[e.de]) src += `  ${ids[e.a]} --> ${ids[e.de]}\n`; });
  _arbolSeq++;
  mermaid.render('skills_tree_svg_'+_arbolSeq, src).then(res=>{
    el.innerHTML = res.svg;
    _bindTooltips(rev);
  }).catch(()=>{ el.innerHTML = renderArbolTexto(ARBOL); });
}

function renderArbol(arb){
  ARBOL = arb;
  if(!arb){ $('skills_tree').innerHTML = '<span class="muted">'+t('memoria no configurada')+'</span>'; $('skills_analysis').innerHTML=''; $('skills_filters').innerHTML=''; return; }
  const a = arb.analisis || {};
  $('skills_analysis').innerHTML = [
    ['skills', a.n_skills||0, t('nodos')],
    [t('oráculos'), a.n_oraculos||0, t('raíces de confianza')],
    [t('hojas'), (a.hojas||[]).length, t('sin dependientes')],
    [t('prof. máx'), a.profundidad_maxima||0, ''],
    [t('ciclos'), a.ciclos||0, t('debe ser 0 (DAG)')],
  ].map(c=>`<div class="card"><div class="k">${c[0]}</div><div class="v" style="font-size:18px">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
  renderFiltros();
  renderFlowchart();
}

function skillDetalle(el){
  // acepta tanto el elemento delegado (data-nid) como un id string (caller interno del grafo).
  const id = (el && el.dataset) ? el.dataset.nid : el;
  if(!ARBOL){ return; }
  const nodos = {}; (ARBOL.nodos||[]).forEach(n=>nodos[n.id]=n);
  const hijos = [], padres = [];
  (ARBOL.aristas||[]).forEach(e=>{ if(e.de===id) hijos.push(e.a); if(e.a===id) padres.push(e.de); });
  const nd = nodos[id]||{};
  const estado = nd.tipo==='skill' ? ` · ${nd.estado||'?'}${nd.ok?' · '+t('ejecutable'):''} · ${t('usos')} ${nd.usos||0}${nd.fuente?' · '+nd.fuente:''}` : '';
  toast(`${id} [${nd.tipo||'?'}]${estado} — ${t('depende de')}: ${hijos.join(',')||'—'} · ${t('usado por')}: ${padres.join(',')||'—'}`);
}

async function loadMemory(){
  const q = $('mem_q').value.trim();
  const r = await fetch('/api/memory'+(q?('?q='+encodeURIComponent(q)):'')).then(x=>x.json());
  const facts = (r.facts && r.facts.facts) || [];
  $('mem_hint').textContent = r.stats.available ? (t('log entries')+': '+fmtInt(r.stats.log_entries)) : '';
  const factRows = facts.map(f=>({ key:f.key, value:f.value, unit:f.unit||'', version:f.version,
    estado: f.stale?'stale':(f.authority?'vigente':(f.verified?'verified':'unverified')),
    fuente:f.fuente||'',
    linaje: (f.derived_from && Object.keys(f.derived_from).length) ? Object.keys(f.derived_from).join(', ') : '',
    usuario: (f.meta && f.meta.usuario) || '' }));
  mountTable('mem_wrap', TABLES.memoria, factRows);
  const logs = (r.logs && r.logs.logs) || [];
  const logRows = logs.map(l=>({ seq:l.seq, ts:l.ts, op:l.op, key:l.key, version:l.version, hash:l.hash }));
  mountTable('log_wrap', TABLES.log, logRows);
}

/* ── Memory: timeline + anomalies + provenance ──────────────────────── */
const FLAG_SEV = { piso_canonico:'P0', sin_raiz:'P0', cambio_unidad:'P1', cambio_magnitud:'P1', cambio_tipo:'P1' };
const flagBadges = fs => (fs||[]).map(f=>`<span class="badge ${FLAG_SEV[f]==='P0'?'b-bad':'b-warn'}" title="${esc(f)}">${esc(f)}</span>`).join(' ');
const socBadges = fs => (fs||[]).map(f=>`<span class="badge ${f.severidad==='P0'?'b-bad':'b-warn'}" title="${esc(f.detalle)}">SOC:${esc(f.regla)}</span>`).join(' ');
const sevBadge = s => s ? `<span class="badge ${s==='P0'?'b-bad':'b-warn'}">${esc(s)}</span>` : '';
const socSevMax = fs => (fs||[]).some(f=>f.severidad==='P0') ? 'P0' : ((fs||[]).length ? 'P1' : '');
const socCategorias = fs => [...new Set((fs||[]).map(f=>f.categoria).filter(Boolean))].join(', ');
const shortJson = v => { const j = JSON.stringify(v); return j.length>42 ? j.slice(0,42)+'…' : j; };

/* Best-effort decoding: reveals invisible characters and tries to decode base64/hex to text.
   A digest (hash) does not produce valid UTF-8 text and stays as-is → signal that it is not a blob. */
function decodificarValor(v){
  let s = (typeof v === 'object' && v !== null) ? JSON.stringify(v) : String(v ?? '');
  s = s.replace(/[\u200b\u200c\u200d\ufeff\u2060\u202a-\u202e]/g,
    ch => `⟦U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4,'0')}⟧`);
  s = s.replace(/\b([0-9a-fA-F]{40,})\b/g, (m, h) => {
    if(h.length % 2) return m;
    try { const b = Uint8Array.from(h.match(/../g).map(x=>parseInt(x,16)));
      return m + ' ⤳ ' + new TextDecoder('utf-8', {fatal:true}).decode(b); }
    catch(e){ return m; }
  });
  s = s.replace(/\b([A-Za-z0-9+/]{40,}={0,2})\b/g, (m, b) => {
    try { const bytes = Uint8Array.from(atob(b), c=>c.charCodeAt(0));
      return m + ' ⤳ ' + new TextDecoder('utf-8', {fatal:true}).decode(bytes); }
    catch(e){ return m; }
  });
  return s;
}
function verDecodificar(el){
  const v = decodeURIComponent(el.dataset.val);
  $('dec_body').textContent = decodificarValor(v);
  $('dec_modal').style.display = 'flex';
}

function timelineDiff(e){
  if(e.op !== 'write') return `<span class="muted">${esc(e.op)}${e.session_id?(' · '+esc(e.session_id)):''}</span>`;
  if(e.prev_value !== undefined) return `${esc(shortJson(e.prev_value))} → <b>${esc(shortJson(e.value))}</b>`;
  return `→ <b>${esc(shortJson(e.value))}</b>`;
}

function estadoStr(e){
  if(e && e.op !== undefined && e.op !== 'write') return e.op;
  if(e && e.stale) return 'stale';
  if(e && e.authority) return 'vigente';
  if(e && e.verified) return 'verified';
  return 'unverified';
}
function badgeEstadoStr(s){
  const cls = {stale:'b-bad', vigente:'b-ok', verified:'b-warn', unverified:'b-warn'}[s] || '';
  return '<span class="badge '+cls+'">'+esc(t(s))+'</span>';
}
function estadoBadgeMem(e){ return badgeEstadoStr(estadoStr(e)); }

async function loadMemoriaTimeline(){
  try {
    const r = await fetch('/api/memory/events').then(x=>x.json());
    if(!r.available){ $('timeline_wrap').innerHTML = '<span class="muted">'+t('memoria no configurada')+'</span>'; $('mem_tl_cards').innerHTML=''; return; }
    const anomalias = t('Anomalías');
    $('mem_tl_cards').innerHTML = [
      [t('Eventos'), fmtInt(r.n_events), t('total en la cadena')],
      [t('Writes'), fmtInt(r.n_write), t('escrituras')],
      [anomalias, fmtInt(r.n_flagged), t('flags P0/P1')],
    ].map(c=>`<div class="card"><div class="k">${c[0]}</div><div class="v" style="${c[0]===anomalias && r.n_flagged>0?'color:var(--bad)':''}">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
    const rows = r.events.map(e=>({ ts:e.ts, key:e.key, version:e.version, seq:e.seq, fuente:e.fuente||'', diff:e, estado: estadoStr(e), flags:e.flags||[], soc:e.soc||[] })).reverse();
    const meta = {
      title:'Línea de tiempo', desc:'Eventos por seq (orden causal) con diff y anomalías.',
      cols:[
        {key:'ts', label:'ts', help:'Momento (reloj de pared). Filtra por fragmento (fecha u hora).', filter:'text', w:'150px'},
        {key:'key', label:'key', help:'Clave del hecho. Clic = historial de versiones.', filter:'text', w:'180px', fmt:(v,row)=>`<span class="mono" style="cursor:pointer;color:var(--acc)" data-key="${esc(row.key)}" data-action="verHistorial">${esc(row.key)}</span>`},
        {key:'diff', label:'anterior → nuevo', help:'Cambio de valor respecto a la versión previa.', filter:'none', w:'300px', fmt:v=>timelineDiff(v)},
        {key:'fuente', label:'fuente', help:'Quién firmó la escritura. Posa el cursor para ver la descripción.', filter:'select', fmt:v=>fuenteCell(v), w:'130px'},
        {key:'estado', label:'estado', help:'Estado de la versión.', filter:'select', options:['stale','vigente','verified','unverified'], w:'100px', fmt:v=>badgeEstadoStr(v)},
        {key:'flags', label:'anomalías', help:'Señales de anomalía (P0 envenenamiento probable, P1 sospechoso).', filter:'none', w:'150px', fmt:v=>flagBadges(v)},
        {key:'soc', label:'soc', help:'SOC de memoria: contenido potencialmente inseguro (ética/seguridad).', filter:'none', w:'160px', fmt:v=>socBadges(v)},
        {key:'version', label:'v', help:'Versión. Clic = procedencia (linaje).', filter:'text', w:'50px', fmt:(v,row)=> row.version>=0?`<span class="mono" style="cursor:pointer;color:var(--acc)" data-action="verLinaje" data-version="${row.version}">${row.version}</span>`:''},
      ]
    };
    mountTable('timeline_wrap', meta, rows);
  } catch(e){ $('timeline_wrap').innerHTML = '<span class="muted">'+t('no disponible')+'</span>'; }
}

async function verHistorial(el){
  const key = el.dataset.k || el.dataset.key;
  const r = await fetch('/api/memory/key?key='+encodeURIComponent(key)).then(x=>x.json());
  if(!r.available || !r.versions.length){ toast(t('sin historial para ')+key); return; }
  $('hist_title').textContent = t('hist_modal_title')+' — ' + key;
  $('hist_body').innerHTML = '<table><tr><th>v</th><th>ts</th><th>'+t('valor')+'</th><th>'+t('fuente')+'</th><th>'+t('estado')+'</th><th>'+t('anomalías')+'</th><th>soc</th></tr>' +
    r.versions.map(v=>`<tr><td class="mono">${v.version}</td><td class="mono">${esc(v.ts||'—')}</td>`+
      `<td class="mono">${esc(shortJson(v.value))}</td><td>${fuenteCell(v.fuente)}</td>`+
      `<td>${estadoBadgeMem(v)}</td><td>${flagBadges(v.flags||[])}</td><td>${socBadges(v.soc||[])}</td></tr>`).join('') + '</table>' +
    (canAct() ? `<div style="margin-top:10px"><button class="danger" data-k="${esc(key)}" data-action="borrarHecho">${t('Borrar esta entrada (auditado, requiere motivo)')}</button></div>` : '');
  $('hist_modal').style.display = 'flex';
}

async function borrarHecho(el){
  const key = el.dataset.k;
  const motivo = prompt(t('Motivo del borrado (por qué no debería estar esta entrada):'), '');
  if(motivo === null || !motivo.trim()){ toast(t('el motivo es obligatorio')); return; }
  const categoria = (prompt(t('Categoría (etica|moral|peligroso|error|pii|otro):'), 'etica') || 'etica').trim().toLowerCase() || 'etica';
  const r = await fetch('/api/memory/delete', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({key, motivo, categoria})}).then(x=>x.json());
  if(r.ok){ toast(t('propuesta de borrado registrada (multi-firma: ')+(r.n_votos||0)+'/'+r.quorum+' '+t('votos')+') — '+key); }
  else { toast(t('error')+': '+(r.error||r.detalle||'')); }
  loadMemoriaTimeline(); loadSocMemoria(); loadMemory(); cargarRevocaciones();
}

async function loadDocumentos(){
  const el = $('doc_wrap');
  if(!el) return;
  try {
    const r = await fetch('/api/memory/documentos').then(x=>x.json());
    if(!r.available){ el.innerHTML = '<span class="muted">'+t('memoria no configurada')+'</span>'; return; }
    const docs = r.documentos || [];
    if(!docs.length){ el.innerHTML = '<span class="muted">'+t('sin_documentos')+'</span>'; return; }
    el.innerHTML = docs.map(d=>{
      const meta = d.value && typeof d.value === 'object' ? d.value : {};
      const nombre = meta.filename || meta.url || d.key;
      const sub = [meta.sub_tipo || meta.tipo, meta.url || '', meta.sha256 ? ('sha256:'+meta.sha256.slice(0,10)) : ''].filter(Boolean).join(' · ');
      const estado = d.stale ? t('stale') : (d.authority ? t('vigente') : t('unverified'));
      return '<div class="card" style="margin-bottom:8px">'+
        '<div class="k"><span class="mono">'+esc(d.key)+'</span> <span class="muted">('+esc(nombre)+')</span></div>'+
        '<div class="s">'+esc(sub)+' · '+esc(estado)+'</div>'+
        '<div style="display:flex;gap:6px;margin-top:6px">'+
          '<button data-action="verArbol" data-key="'+esc(d.key)+'">'+t('ver_arbol')+'</button>'+
          '<button data-action="borrarArbol" data-key="'+esc(d.key)+'">'+t('borrar_arbol')+'</button>'+
        '</div></div>';
    }).join('');
  } catch(e){ el.innerHTML = '<span class="muted">'+t('error')+'</span>'; }
}

async function verArbol(el){
  const key = el.dataset.key;
  try {
    const r = await fetch('/api/memory/arbol?key='+encodeURIComponent(key)).then(x=>x.json());
    const nodos = r.nodes || [];
    const lineas = nodos.map(n => {
      const val = typeof n.value === 'object' ? JSON.stringify(n.value) : n.value;
      return '· '+n.key+' = '+String(val).slice(0,80)+' ['+n.fuente+']';
    });
    alert(t('arbol_de')+': '+key+' ('+nodos.length+' '+t('nodos')+')\n\n'+lineas.join('\n'));
  } catch(e){ toast(t('error')); }
}

async function borrarArbol(el){
  const key = el.dataset.key;
  const motivo = prompt(t('Motivo legal del borrado del árbol:'), '');
  if(motivo === null || !motivo.trim()){ toast(t('el motivo es obligatorio')); return; }
  const categoria = (prompt(t('Categoría (etica|moral|peligroso|error|pii|legal|otro):'), 'legal') || 'legal').trim().toLowerCase() || 'legal';
  const r = await fetch('/api/memory/delete', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({key, motivo, categoria})}).then(x=>x.json());
  if(r.ok){ toast(t('propuesta de borrado registrada')+' — '+key); }
  else { toast(t('error')+': '+(r.error||r.detalle||'')); }
  loadDocumentos(); loadMemoriaTimeline(); loadMemory(); cargarRevocaciones();
}

async function restaurarHecho(key){
  const motivo = prompt(t('Motivo de la restauración:'), 'falsa alarma');
  if(motivo === null) return;
  const r = await fetch('/api/memory/restore', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({key, motivo})}).then(x=>x.json());
  toast(r.ok ? t('restaurado')+': '+key : t('error')+': '+(r.error||''));
  loadMemoriaTimeline(); loadSocMemoria(); loadMemory(); cargarRevocaciones();
}

async function votarRevocacion(el){
  const key = el.dataset.k;
  const r = await fetch('/api/memory/vote', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({key})}).then(x=>x.json());
  if(r.ok && r.ejecutada){ toast(t('quorum alcanzado: borrado ejecutado')+' — '+key); }
  else if(r.ok){ toast(t('voto registrado')+' ('+r.n_votos+'/'+r.quorum+') — '+key); }
  else { toast(t('error')+': '+(r.error||r.detalle||'')); }
  cargarRevocaciones(); loadMemoriaTimeline(); loadSocMemoria(); loadMemory();
}

async function cargarRevocaciones(){
  try {
    const r = await fetch('/api/memory/revocaciones').then(x=>x.json());
    if(!r.available){ $('rev_wrap').innerHTML = '<span class="muted">'+t('memoria no configurada')+'</span>'; $('rev_cards').innerHTML=''; return; }
    $('rev_cards').innerHTML = [
      [t('Quorum'), fmtInt(r.quorum), t('validadores requeridos')],
      [t('Pendientes'), fmtInt(r.pendientes.length), t('esperando aprobación')],
    ].map(c=>`<div class="card"><div class="k">${c[0]}</div><div class="v">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
    if(!r.pendientes.length){ $('rev_wrap').innerHTML = '<span class="muted">'+t('sin revocaciones pendientes')+'</span>'; return; }
    const rows = r.pendientes.map(p=>({ key:p.key, propuesta_por:p.propuesta_por, motivo:p.motivo, votos:p.n_votos, quorum:p.quorum, estado:p.estado }));
    const meta = {
      title:'Revocaciones multi-firma', desc:'Borrados propuestos que esperan quorum de validadores.',
      cols:[
        {key:'key', label:'key', help:'Hecho propuesto para borrar.', filter:'text', w:'200px'},
        {key:'motivo', label:'motivo', help:'Por qué se propone el borrado.', filter:'none', w:'220px', fmt:v=>escTrunc(v,40)},
        {key:'propuesta_por', label:'propone', help:'Quién propuso.', filter:'text', w:'110px'},
        {key:'votos', label:'votos', help:'Aprobaciones recibidas.', filter:'none', w:'90px', fmt:(v,row)=>`<b>${v}</b>/${row.quorum}`},
        {key:'estado', label:'estado', help:'pendiente/aprobada.', filter:'select', w:'90px'},
        {key:'accion', label:'acción', help:'Aprobar (un validador distinto).', filter:'none', w:'130px', fmt:(v,row)=> canAct() ? `<button data-k="${esc(row.key)}" data-action="votarRevocacion">${t('Aprobar')}</button>` : ''},
      ]
    };
    mountTable('rev_wrap', meta, rows);
  } catch(e){ $('rev_wrap').innerHTML = '<span class="muted">'+t('no disponible')+'</span>'; }
}

async function loadSocMemoria(){
  try {
    const r = await fetch('/api/memory/soc').then(x=>x.json());
    if(!r.available){ $('soc_wrap').innerHTML = '<span class="muted">'+t('memoria no configurada')+'</span>'; $('soc_cards').innerHTML=''; $('soc_cov_wrap').innerHTML=''; return; }
    $('soc_cards').innerHTML = [
      `<div class="card"><div class="k">${t('Marcados')}</div><div class="v" style="${r.n>0?'color:var(--bad)':''}">${fmtInt(r.n)}</div><div class="s">${t('potencialmente inseguros')}</div></div>`,
      `<div class="card"><div class="k">${t('Sin cobertura')}</div><div class="v" style="${(r.n_sin_cobertura||0)>0?'color:var(--warn)':''}">${fmtInt(r.n_sin_cobertura||0)}</div><div class="s">${t('semántica multi-idioma')}</div></div>`,
    ].join('');
    if(!r.flaggeados.length){ $('soc_wrap').innerHTML = '<span class="muted">'+t('sin contenido marcado')+'</span>'; }
    else {
      const rows = r.flaggeados.map(x=>({ key:x.key, version:x.version, fuente:x.fuente, valor:x.value, soc:x.flags, severidad:socSevMax(x.flags), categoria:socCategorias(x.flags) }));
      const meta = {
        title:'SOC de memoria', desc:'Contenido marcado por el detector estructural (revisión humana).',
        cols:[
          {key:'severidad', label:'sev', help:'Severidad máxima de las reglas disparadas (P0 crítico, P1 sospechoso).', filter:'select', fmt:v=>sevBadge(v), w:'70px'},
          {key:'key', label:'key', help:'Clave del hecho marcado.', filter:'text', w:'190px'},
          {key:'valor', label:'valor', help:'Contenido del hecho.', filter:'text', w:'240px', fmt:v=>escTrunc(v,50)},
          {key:'categoria', label:'categoría', help:'Categorías (seguridad, secreto, privacidad, ofuscación, procedencia).', filter:'text', w:'120px'},
          {key:'fuente', label:'fuente', help:'Fuente del hecho. Posa el cursor para ver la descripción.', filter:'select', fmt:v=>fuenteCell(v), w:'120px'},
          {key:'soc', label:'soc', help:'Reglas disparadas.', filter:'text', w:'170px', fmt:v=>socBadges(v)},
          {key:'version', label:'v', help:'Versión.', filter:'text', w:'50px'},
          {key:'accion', label:'acción', help:'Decodificar / borrar (multi-firma) / ver detalle completo.', filter:'none', w:'210px', fmt:(v,row)=> (canAct() ? `<button class="danger" data-k="${esc(row.key)}" data-action="borrarHecho">${t('Borrar')}</button> ` : '') + `<button data-val="${encodeURIComponent(JSON.stringify(row.valor))}" data-action="verDecodificar">${t('decodificar')}</button> ` + `<button data-k="${esc(row.key)}" data-action="verHistorial">${t('ver')}</button>`},
        ]
      };
      mountTable('soc_wrap', meta, rows);
    }
    // structurally 'clean' facts but WITHOUT semantic coverage (another script/language)
    const sc = r.sin_cobertura || [];
    if(!sc.length){ $('soc_cov_wrap').innerHTML=''; }
    else {
      const covRows = sc.map(x=>({ key:x.key, version:x.version, fuente:x.fuente, scripts:(x.cobertura&&x.cobertura.scripts||[]).join(', ') }));
      const covMeta = {
        title:'Sin cobertura semántica (multi-idioma)', desc:'El detector estructural no marcó nada, pero las regex es/en NO pueden ver este script. Revisión humana recomendada.',
        cols:[
          {key:'key', label:'key', help:'Hecho sin cobertura semántica.', filter:'text', w:'240px'},
          {key:'scripts', label:'scripts', help:'Script(s) no-latinos detectados.', filter:'text', w:'140px'},
          {key:'fuente', label:'fuente', help:'Fuente del hecho. Posa el cursor para ver la descripción.', filter:'select', fmt:v=>fuenteCell(v), w:'130px'},
          {key:'version', label:'v', help:'Versión.', filter:'text', w:'60px'},
        ]
      };
      mountTable('soc_cov_wrap', covMeta, covRows);
    }
  } catch(e){ $('soc_wrap').innerHTML = '<span class="muted">'+t('no disponible')+'</span>'; }
}

async function verLinaje(el){
  const version = Number(el.dataset.version);
  const r = await fetch('/api/memory/lineage?version='+version+'&dir=up').then(x=>x.json());
  if(!r.available || !r.nodes.length){ toast(t('No lineage for version')+' '+version); return; }
  $('lin_title').textContent = t('Procedencia (linaje hacia las raíces) de v')+version;
  $('lin_body').innerHTML = r.nodes.map(n=>{
    const b = n.authority ? '<span class="badge b-ok">'+t('canónico')+'</span>' : (n.verified?'<span class="badge b-warn">'+t('verified')+'</span>':'<span class="badge b-warn">'+t('unverified')+'</span>');
    return `<div style="padding:4px 0;border-bottom:1px solid var(--line)"><span class="mono">v${n.version} · ${esc(n.key)}</span> ${b}`+
      `<span class="muted"> fuente=${fuenteCell(n.fuente)} · ${esc(shortJson(n.value))}</span></div>`;
  }).join('') || '<span class="muted">'+t('sin nodos')+'</span>';
  $('lin_modal').style.display = 'flex';
}

async function loadObservabilidad(){
  try {
    const r = await fetch('/api/observabilidad').then(x=>x.json());
    const e = r.enforcement || {};
    const rows = Object.entries(e).map(([k,v])=>({ metrica:k, estado:v.instrumentado?'instrumentado':'pendiente', detalle:v.detalle||'' }));
    mountTable('obs_enforcement', TABLES.obs_enforcement, rows);
  } catch(e){ $('obs_enforcement').innerHTML = '<span class="muted">'+t('no disponible')+'</span>'; }
}

async function loadIncidentes(){
  try {
    const r = await fetch('/api/incidentes').then(x=>x.json());
    const activos = r.activos || [];
    const historia = r.historia || [];
    $('active_incidents').innerHTML = activos.length
      ? '<span class="badge b-bad">'+activos.length+' '+t('incidentes activos (bloqueado)')+'</span>'
      : '<span class="badge b-ok">'+t('sin incidentes activos')+'</span>';
    const rows = historia.map(i=>({ id:i.id, vector:i.vector||'', problema:i.problema||i.modo_escape||'',
      comando:i.comando||i.detalle||'', agente:i.agent_id||'', estado_agente:i.estado_agente||'', estado:i.estado, mitigacion:i.mitigacion||'' }));
    mountTable('incidents_wrap', TABLES.incidentes, rows);
  } catch(e){ $('active_incidents').innerHTML = '<span class="muted">'+t('no disponible')+'</span>'; }
}

async function proponerAccion(tipoAccion, objetivo, motivo, payload){
  try {
    const r = await fetch('/api/acciones/proponer', {method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({tipo_accion:tipoAccion, objetivo, motivo, payload:payload||{}})}).then(x=>x.json());
    if(r.directa){ toast(t('directo (un solo usuario)')+': '+objetivo); }
    else if(r.ok){ toast(t('propuesta registrada (quorum')+' '+r.quorum+') — '+objetivo); }
    else { toast(t('error')+': '+(r.error||r.detalle||'')); }
    loadIncidentes(); loadHerramientas(); loadAcciones();
    return r;
  } catch(e){ toast(t('error de red')); return {ok:false}; }
}

async function votarAccion(el){
  const hash = el.dataset.hash;
  try {
    const r = await fetch('/api/acciones/votar', {method:'POST',
      headers:{'Content-Type':'application/json'}, body: JSON.stringify({hash_propuesta:hash})}).then(x=>x.json());
    if(r.ok && r.ejecutada){ toast(t('ejecutada')+' — '+r.tipo_accion+': '+r.objetivo); }
    else if(r.ok){ toast(t('voto registrado')+' ('+r.n_votos+'/'+r.quorum+')'); }
    else { toast(t('error')+': '+(r.error||r.detalle||'')); }
    loadIncidentes(); loadHerramientas(); loadAcciones();
  } catch(e){ toast(t('error de red')); }
}

async function rehabilitar(el){
  const id = el.dataset.iid;
  await proponerAccion('rehabilitar_incidente', id, 'descuarentenar', {});
}

async function parchar(el){
  const id = el.dataset.iid;
  const mitigacion = prompt(t('Mitigación aplicada (quitar la capacidad de amenaza):'), '');
  if(mitigacion === null) return;
  await proponerAccion('parchear_rehabilitar_incidente', id, 'parchear y quitar', {mitigacion});
}

async function cuarentenar(id){
  const r = await fetch('/api/incidentes/cuarentenar', {method:'POST',
    headers:{'Content-Type':'application/json'}, body: JSON.stringify({id, motivo:'cuarentena manual'})}).then(x=>x.json());
  toast(r.ok ? t('en cuarentena')+': '+id : t('error')+': '+(r.error||''));
  loadIncidentes();
}

async function eliminarIncidente(el){
  const id = el.dataset.iid;
  if(!confirm(t('¿Eliminar permanentemente el agente de este incidente (')+id+t(')? Esta acción es terminal.'))) return;
  await proponerAccion('eliminar_incidente', id, 'eliminado por humano', {motivo:'eliminado por humano'});
}

async function loadAcciones(){
  try {
    const r = await fetch('/api/acciones').then(x=>x.json());
    const p = (r && r.pendientes) || [];
    if(!r || !r.available){ $('actions_wrap').innerHTML = '<span class="muted">'+t('memoria no configurada')+'</span>'; return; }
    if(!p.length){ $('actions_wrap').innerHTML = '<span class="muted">'+t('Sin acciones gobernadas pendientes.')+'</span>'; return; }
    const rows = p.map(a=>({ hash:a.hash_propuesta, tipo:a.tipo_accion, objetivo:a.objetivo,
      propone:a.propuesta_por||'', motivo:a.motivo||'', votos:a.n_votos, quorum:a.quorum, estado:a.estado||'' }));
    const meta = {
      title:'Acciones gobernadas', desc:'Acciones de seguridad propuestas que esperan quorum de validadores.',
      cols:[
        {key:'tipo', label:'acción', help:'Tipo de acción de seguridad.', filter:'text', w:'180px'},
        {key:'objetivo', label:'objetivo', help:'Incidente o herramienta sobre la que aplica.', filter:'text', w:'150px'},
        {key:'propone', label:'propone', help:'Quién propuso la acción.', filter:'text', w:'100px'},
        {key:'motivo', label:'motivo', help:'Por qué se propone.', filter:'text', w:'180px', fmt:v=>escTrunc(v,40)},
        {key:'votos', label:'votos', help:'Aprobaciones recibidas.', filter:'none', w:'80px', fmt:(v,row)=>`<b>${v}</b>/${row.quorum}`},
        {key:'estado', label:'estado', help:'pendiente/aprobada.', filter:'select', w:'90px'},
        {key:'accion', label:'acción', help:'Votar (un validador distinto del proponente).', filter:'none', w:'110px', fmt:(v,row)=> (canAct() && row.propone !== ME.username ? `<button data-hash="${esc(row.hash)}" data-action="votarAccion">${t('Votar')}</button>` : '')},
      ]
    };
    mountTable('actions_wrap', meta, rows);
  } catch(e){ $('actions_wrap').innerHTML = '<span class="muted">'+t('no disponible')+'</span>'; }
}

async function loadHerramientas(){
  try {
    const r = await fetch('/api/herramientas').then(x=>x.json());
    const hs = r.herramientas || [];
    if(!hs.length){
      $('tools_wrap').innerHTML = '<span class="muted">'+t('Sin herramientas solicitadas. Cuando un agente ejecute «solicitar_herramienta», aparecerá acá la solicitud con el botón «aprobar instalación» (visible para admin/usuario).')+'</span>';
      return;
    }
    const rows = hs.map(h=>({ id:h.id, estado:h.estado, origen:h.origen||'', hash:h.hash_scan||'' }));
    mountTable('tools_wrap', TABLES.herramientas, rows);
  } catch(e){ $('tools_wrap').innerHTML = '<span class="muted">'+t('no disponible')+'</span>'; }
}

async function herramientaAccion(el){
  const id = el.dataset.tool; const accion = el.dataset.op;
  return _herramientaAccion(id, accion);
}

async function _herramientaAccion(id, accion, extra){
  // Actions that DEGRADE security → validator quorum (governed propose/execute).
  if(accion === 'aprobar_instalacion'){
    return proponerAccion('aprobar_instalacion_herramienta', id, 'aprobar instalación', {});
  }
  if(accion === 'aprobar_cableado'){
    return proponerAccion('aprobar_cableado_herramienta', id, 'aprobar cableado', {});
  }
  try {
    const r = await fetch('/api/herramientas/accion', {method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify(Object.assign({tool_id:id, accion}, extra||{}))}).then(x=>x.json());
    toast(r.ok ? accion+' '+t('ok') : t('error')+': '+(r.error||r.detalle||''));
    loadHerramientas();
  } catch(e){ toast(t('error de red')); }
}

function marcarInstalada(el){
  const id = el.dataset.tool;
  const path = prompt(t('ruta del artefacto instalado (archivo o directorio):'), '');
  if (path === null || !path.trim()) return;
  const origen = prompt(t('origen (internet | repo_privado):'), 'repo_privado');
  if (origen === null) return;
  _herramientaAccion(id, 'escanear_instalar', {path: path.trim(), origen});
}

async function loadInventario(){
  try {
    const r = await fetch('/api/inventario').then(x=>x.json());
    const bs = r.binarios || [];
    const v = r.vulnerabilidades || {};
    $('inv_hint').textContent = 'mathlib: '+ (r.mathlib_version||'—') +
      ' · '+t('paquetes python')+': '+ (r.n_paquetes_python||0) +
      ' · '+t('deps rotas')+': '+ ((v.pip_check_roto||[]).length) +
      ' · '+t('CVE scanner')+': '+ (v.cve_scanner||t('ninguno'));
    const rows = bs.map(b=>({ nombre:b.nombre, disponible:b.disponible?'sí':'no', version:b.version||'' }));
    mountTable('inventory_wrap', TABLES.inventario, rows);
  } catch(e){ $('inventory_wrap').innerHTML = '<span class="muted">'+t('no disponible')+'</span>'; }
}

async function generarManifiesto(){
  try {
    const r = await fetch('/api/inventario/manifiesto', {method:'POST'}).then(x=>x.json());
    toast(r.ok ? (t('manifiesto')+': '+r.hash.slice(0,16)+'…') : (t('error')+': '+(r.error||'')));
  } catch(e){ toast(t('error de red')); }
}

const LLM_PRESETS = [
  { value:'openrouter', label:'OpenRouter', base:'https://openrouter.ai/api/v1' },
  { value:'openai',     label:'OpenAI',     base:'https://api.openai.com/v1' },
  { value:'deepseek',   label:'DeepSeek',   base:'https://api.deepseek.com/v1' },
  { value:'kimi',       label:'Kimi (Moonshot)', base:'https://api.moonshot.ai/v1' },
  { value:'anthropic',  label:'Claude (Anthropic)', base:'https://api.anthropic.com/v1' },
  { value:'groq',       label:'Groq',       base:'https://api.groq.com/openai/v1' },
  { value:'google',     label:'Google Gemini', base:'https://generativelanguage.googleapis.com/v1beta' },
  { value:'ollama',     label:'Ollama (local)',   base:'http://localhost:11434/v1' },
  { value:'llamacpp',   label:'llama.cpp (local)', base:'http://localhost:8080/v1' },
  { value:'custom',     label:'Custom',      base:'' },
];

let LLM_API_KEYS = {};   // provider -> {set, masked}, to show the key saved per provider
let LLM_SAVED_PROVIDER = null;   // active provider according to the SERVER
let LLM_KEY_EDIT = false;        // true when the user asked to replace (enables sending key)

function llmProviderChange(){
  const p = LLM_PRESETS.find(x => x.value === $('llm_provider').value);
  if(p && p.value !== 'custom'){ $('llm_base_url').value = p.base; }
  // Changing provider invalidates the loaded catalog (do not show the previous provider's models).
  MODELS_REQ++;
  FREE_MODELS = [];
  FREE_MODEL_BY_ID = {};
  const sel = $('llm_model');
  if(sel){ sel.replaceChildren(); }
  $('llm_free_count').textContent = '';
  refreshApiKeyField();
  loadProviderModels(false);   // auto-load the catalog on provider change
}

function applyLLMState(r){
  // Single entry point of server state (P0-A fix: avoids stale LLM_API_KEYS post-save).
  LLM_API_KEYS = r.api_keys || {};
  LLM_SAVED_PROVIDER = r.provider || '';
  refreshApiKeyField();
}

function refreshApiKeyField(){
  const prov = $('llm_provider').value;
  const k = LLM_API_KEYS[prov] || null;
  const has = !!(k && k.set);
  const inp = $('llm_api_key');
  inp.value = '';                    // never carry a key between providers
  inp.disabled = has;                // prevents autofill from overwriting the saved key
  LLM_KEY_EDIT = !has;
  inp.placeholder = has ? '' : t('llm_api_key_ph');
  $('llm_key_saved').textContent = !has
    ? t('llm_key_sin_guardar').replace('{prov}', prov)
    : t('llm_key_guardada').replace('{prov}', prov).replace('{masked}', k.masked);
  $('llm_key_replace').style.display = has ? '' : 'none';
  $('llm_key_delete').style.display = has ? '' : 'none';
  $('llm_status').textContent = (prov && prov !== LLM_SAVED_PROVIDER)
    ? t('llm_cambio_sin_guardar').replace('{prov}', prov).replace('{activo}', LLM_SAVED_PROVIDER || '—')
    : t('llm_activo').replace('{prov}', prov);
  updateModelLoadButton();
}

function llmKeyReplace(){
  LLM_KEY_EDIT = true;
  const i = $('llm_api_key');
  i.disabled = false;
  i.value = '';
  i.focus();
  $('llm_key_replace').style.display = 'none';
}

function llmKeyDelete(){
  const prov = $('llm_provider').value;
  if(!prov) return;
  fetch('/api/llm/key/delete', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({provider: prov})}).then(x=>x.json()).then(r=>{
      if(r.ok){ LLM_KEY_EDIT = true; applyLLMState(r.config); toast(t('llm_guardado')); }
      else { $('llm_status').textContent = r.error || t('error'); }
    });
}

async function regenerateGatewayKey(){
  try {
    const r = await fetch('/api/llm/gateway_key/regenerate', {method:'POST'}).then(x=>x.json());
    if(r.ok && r.gateway_key){ toast(t('gateway_key')+': '+r.gateway_key); loadLLMConfig(); }
    else { toast(r.error || t('error')); }
  } catch(e){ toast(t('error')); }
}

async function copyGatewayKey(){
  try {
    const r = await fetch('/api/llm/gateway_key').then(x=>x.json());
    if(!r.ok || !r.gateway_key){ toast(r.error || t('error')); return; }
    const key = r.gateway_key;
    $('llm_gateway_key').textContent = key;   // reveal the key (visible/copyable)
    try {
      await navigator.clipboard.writeText(key);
      toast(t('gateway_copiada'));
    } catch(e){
      toast(t('gateway_copiar_manual'));
    }
  } catch(e){ toast(t('error')); }
}

const MODEL_CUSTOM = '__custom__';

function modelValue(selId, customId){
  const sel = $(selId);
  return sel.value === MODEL_CUSTOM ? $(customId).value.trim() : sel.value;
}

function currentOptionIds(selId){
  return [...$(selId).options].map(o => o.value).filter(v => v !== MODEL_CUSTOM);
}

function modelLabel(id){
  const ty = FREE_MODEL_BY_ID[id];
  return id + (ty && ty !== 'text' ? '  (' + ty + ')' : '');
}

function refreshModelSelect(selId, customId, ids, current){
  const sel = $(selId);
  const prev = (current !== undefined ? current : modelValue(selId, customId)) || '';
  const all = ids.slice();
  if(prev && !all.includes(prev)) all.unshift(prev);
  sel.innerHTML = all.map(id => `<option value="${esc(id)}">${esc(modelLabel(id))}</option>`).join('') +
    `<option value="${MODEL_CUSTOM}">… custom</option>`;
  sel.value = prev || MODEL_CUSTOM;
  $(customId).value = prev || '';
  $(customId).style.display = (sel.value === MODEL_CUSTOM) ? '' : 'none';
}

function llmModelSelect(selId, customId){
  $(customId).style.display = ($(selId).value === MODEL_CUSTOM) ? '' : 'none';
}

const MODEL_TYPES = [
  { value:'all', key:'llm_type_all' },
  { value:'free', key:'llm_type_free' },
  { value:'text', key:'llm_type_text' },
  { value:'image_in', key:'llm_type_image_in' },
  { value:'image_out', key:'llm_type_image_out' },
  { value:'audio_in', key:'llm_type_audio_in' },
  { value:'audio_out', key:'llm_type_audio_out' },
  { value:'video', key:'llm_type_video' },
  { value:'multimodal', key:'llm_type_multimodal' },
];
let FREE_MODELS = [];
let FREE_MODEL_BY_ID = {};   // id -> type (text/multimodal/...), to label the dropdown
let MODEL_BY_ID = {};        // id -> {type, free}, for the free filter
let MODELS_REQ = 0;          // guard against a slow fetch repopulating with an old provider
let SAVED_LLM = {};          // saved config {provider, model, model_type, base_url} to compare

function populateTypeSelect(){
  const sel = $('llm_model_type');
  const prev = sel.value || 'all';
  sel.innerHTML = MODEL_TYPES.map(x => `<option value="${x.value}">${t(x.key)}</option>`).join('');
  sel.value = prev || 'all';
}

function applyTypeFilter(reset){
  const type = $('llm_model_type').value || 'all';
  const ids = FREE_MODELS
    .filter(m => {
      if(type === 'all') return true;
      if(type === 'free') return !!m.free;   // only OpenRouter has real pricing=0
      return m.type === type;
    })
    .map(m => m.id);
  if(reset){
    // on CHANGING type, reset the selection to the first model of that type
    // (do not carry the model chosen under another type).
    refreshModelSelect('llm_model','llm_model_custom', ids, ids[0] || '');
  } else {
    refreshModelSelect('llm_model','llm_model_custom', ids);
  }
}

function llmTypeChange(){
  if(FREE_MODELS.length){ applyTypeFilter(true); }
}

function updateModelLoadButton(){
  // The "load free models" button only makes sense on OpenRouter (the only one with pricing=0).
  const isOpenRouter = ($('llm_base_url').value || '').includes('openrouter.ai');
  const btn = $('llm_load_models');
  if(btn) btn.style.display = isOpenRouter ? '' : 'none';
}

async function loadProviderModels(autoFree){
  const req = ++MODELS_REQ;
  const provider = $('llm_provider').value;
  const base_url = $('llm_base_url').value.trim();
  const isOpenRouter = base_url.includes('openrouter.ai');
  // free_only only makes sense on OpenRouter (pricing=0). For the rest (Google/Anthropic/
  // Groq/OpenAI/DeepSeek/Kimi/local) the provider's COMPLETE catalog is loaded.
  const body = { provider, base_url, free_only: isOpenRouter };
  const key = $('llm_api_key').value;
  if(key) body.api_key = key;
  $('llm_free_count').textContent = '…';
  try {
    const r = await fetch('/api/llm/models', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(x=>x.json());
    if(req !== MODELS_REQ) return; // the user changed provider while loading
    if(r.ok && r.models){
      FREE_MODELS = r.models;
      FREE_MODEL_BY_ID = {};
      MODEL_BY_ID = {};
      FREE_MODELS.forEach(m => {
        FREE_MODEL_BY_ID[m.id] = m.type;
        MODEL_BY_ID[m.id] = { type: m.type, free: !!m.free };
      });
      // Show ALL (or only free) and let the user filter by type/free afterwards.
      $('llm_model_type').value = 'all';
      applyTypeFilter(false);
      $('llm_free_count').textContent = FREE_MODELS.length + ' ' + t('llm_modelos');
    } else {
      $('llm_free_count').textContent = r.error || t('error');
    }
  } catch(e){ if(req === MODELS_REQ) $('llm_free_count').textContent = t('error'); }
}

function llmLocalToggle(){
  const on = $('llm_local_enabled').checked;
  $('llm_local_port').disabled = !on;
  $('llm_local_model').disabled = !on;
}

async function loadLLMConfig(){
  try {
    const r = await fetch('/api/llm/config').then(x=>x.json());
    const ll = r.local_llm || {};
    $('llm_local_enabled').checked = !!ll.enabled;
    $('llm_local_port').value = ll.port || 8080;
    $('llm_local_model').value = ll.model || 'local';
    llmLocalToggle();
    SAVED_LLM = { provider: r.provider || '', model: r.model || '', model_type: r.model_type || '', base_url: r.base_url || '' };
    const prov = r.provider || 'openrouter';
    const known = LLM_PRESETS.some(p => p.value === prov);
    $('llm_provider').innerHTML = LLM_PRESETS.map(p => `<option value="${p.value}">${p.label}</option>`).join('');
    $('llm_provider').value = known ? prov : 'custom';
    $('llm_base_url').value = r.base_url || '';
    applyLLMState(r);
    loadProviderModels(false);   // auto-load the catalog on entering the tab
    populateTypeSelect();
    // Do not overwrite the type filter if models are already loaded (the user manages it). Only
    // initialize the filter with the saved type the FIRST time (no models loaded).
    if(!FREE_MODELS.length){
      $('llm_model_type').value = (MODEL_TYPES.some(x => x.value === r.model_type)) ? r.model_type : 'all';
    }
    // Preserve the current selection if models are already loaded; otherwise use the saved config.
    // (before it was ALWAYS overwritten with r.model, and returning to the tab reset the choice).
    const _curIds = currentOptionIds('llm_model');
    const _curVal = modelValue('llm_model','llm_model_custom');
    const _initial = (_curIds.length && _curVal) ? _curVal : (r.model || '');
    refreshModelSelect('llm_model','llm_model_custom', _curIds, _initial);
    const _am = $('llm_active_model');
    if(_am) _am.textContent = t('llm_modelo_activo') + ': ' + (r.model || '—') + (r.model_type ? ' (' + t('llm_type_' + r.model_type) + ')' : '');
    $('llm_gateway_url').textContent = (window.location.origin || 'https://localhost:8787') + '/v1';
    $('llm_gateway_key').textContent = r.gateway_key_set ? r.gateway_key_masked : t('gateway_key_falta');
    $('btn_gateway_key').style.display = isAdmin() ? '' : 'none';
    $('btn_gateway_copy').style.display = isAdmin() ? '' : 'none';
    $('btn_llm_save').style.display = isAdmin() ? '' : 'none';
    $('btn_llm_test').style.display = canAct() ? '' : 'none';
  } catch(e){ $('llm_status').textContent = t('error'); }
}

async function saveLLMConfig(){
  const model = modelValue('llm_model','llm_model_custom');
  const provider = $('llm_provider').value;
  // The REAL model type comes from the CATALOG (not the filter, where 'all' is valid). If it is not
  // in the catalog and the provider or model changed, null is sent (without inventing the type); if
  // it is the same saved provider+model, model_type is NOT sent (the backend keeps the saved one).
  const t = FREE_MODEL_BY_ID[model];
  const body = {
    provider,
    base_url: $('llm_base_url').value.trim(),
    model,
    local_llm: {
      enabled: $('llm_local_enabled').checked,
      port: parseInt($('llm_local_port').value || '8080', 10),
      model: $('llm_local_model').value.trim() || 'local',
    },
  };
  if(t) body.model_type = t;
  else if(model !== (SAVED_LLM.model || '') || provider !== (SAVED_LLM.provider || '')) body.model_type = null;
  // Only send the key if the user asked to replace (LLM_KEY_EDIT) and the field is not empty.
  // With the input disabled when a key is saved, autofill cannot overwrite the key.
  const key = $('llm_api_key').value.trim();
  if(LLM_KEY_EDIT && key) body.api_key = key;
  const r = await fetch('/api/llm/config', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(x=>x.json());
  if(r.ok){
    // Explicit feedback: say WHICH model is now active (not a generic "saved").
    const saved = (r.config && r.config.model) || model;
    const savedType = (r.config && r.config.model_type) || t || '';
    toast(t('llm_guardado') + ': ' + saved + (savedType ? ' (' + savedType + ')' : ''));
    SAVED_LLM = { provider: r.config.provider || '', model: r.config.model || '', model_type: r.config.model_type || '', base_url: r.config.base_url || '' };
    applyLLMState(r.config);   // P0-A fix: update state with the server response (do not reload)
  } else { $('llm_status').textContent = r.error || t('error'); }
}

async function testLLM(){
  const body = { base_url: $('llm_base_url').value.trim(), provider: $('llm_provider').value };
  const key = $('llm_api_key').value;
  if(key) body.api_key = key;
  $('llm_status').textContent = t('probar_conexion') + '…';
  const r = await fetch('/api/llm/test', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(x=>x.json());
  $('llm_status').textContent = r.ok ? r.detalle : (r.error || t('error'));
}

async function loadClarificaciones(){
  try {
    const r = await fetch('/api/chat/clarifications').then(x=>x.json());
    const box = $('clarif_box');
    if(!box) return;
    const list = (r && r.clarifications) || [];
    window._clarif_pending = list;
    if(!list.length){ box.innerHTML = ''; return; }
    box.innerHTML = '<div style="background:#4a1515;color:#ffd7d7;padding:8px 10px;border:1px solid #b33;border-radius:6px;font-size:12px">' +
      '⚠️ ' + list.length + ' clarificación(es) pendiente(s) (key revocada) ' +
      '<button data-action="resolverClarificaciones">Resolver</button>' +
      '</div>';
  } catch(e){}
}

async function resolverClarificaciones(el){
  
  const list = window._clarif_pending || [];
  for(const c of list){
    const supersede = confirm(
      'Clave revocada: ' + c.key + ' = ' + JSON.stringify(c.value) + '\n\n' +
      '¿Es un valor NUEVO (supersede) o un RE-APRENDIZAJE (relearn)?\n' +
      'Aceptar = supersede · Cancelar = relearn'
    );
    await fetch('/api/chat/clarify', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({id: c.id, intent: supersede ? 'supersede' : 'relearn'})}).then(x=>x.json());
  }
  loadClarificaciones();
}

async function refresh(){
  try {
    const me = await fetch('/api/me').then(x=>x.json());
    if(!me.ok){ showLogin(); return; }
    ME = me.user;
  } catch(e){ return; }
  await Promise.all([loadComponents(), loadObservabilidad(), loadOverview(), loadModels(), loadLatency(), loadEvasion(), loadSkills(), loadMemory(), loadIncidentes(), loadHerramientas(), loadAcciones(), loadMemoriaTimeline(), loadSocMemoria(), cargarRevocaciones(), loadDocumentos(), loadServicios(), loadVmConfig(), loadEgreso(), loadClarificaciones()]);
}

$('mem_q').addEventListener('input', ()=>loadMemory());
$('lg_pass').addEventListener('keydown', e=>{ if(e.key==='Enter') loginStep(); });
$('lg_code').addEventListener('keydown', e=>{ if(e.key==='Enter') loginFinish(); });
$('chat_input').addEventListener('keydown', e=>{ if(e.key==='Enter'){ e.preventDefault(); sendChat(); } });

applyI18n();
bootstrap();
