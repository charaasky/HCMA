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
const SOURCE_DESCRIPTIONS = {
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
  'evidencia':'Evidencia registrada (no es un hecho confiable).',
  'promocion:humano':'Claim promovido a canónico por decisión humana explícita (atado a sha256 del valor). Confiable.',
  'ratificacion:humano':'Skill o spec ratificada a canónica por decisión humana gobernada. Confiable.'
};
function sourceCell(f){
  const d = SOURCE_DESCRIPTIONS[f] || 'Fuente de procedencia del hecho. Consultá el manual de ayuda para más detalle.';
  return `<span title="${esc(t(d))}" style="cursor:help;border-bottom:1px dotted var(--dim)">${esc(f)}</span>`;
}
const charts = {};

/* ── Event delegation (CSP script-src without 'unsafe-inline') ─────────────
   Replaces inline onclick/oninput/onchange handlers. Each control specifies
   data-action="fn" and data-* arguments; the delegated listener resolves
   the global function and calls it as fn(el, ev). */
function _delegate(ev){
  const el = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
  if(!el) return;
  const fn = window[el.getAttribute('data-action')];
  if(typeof fn === 'function') fn(el, ev);
}
['click','input','change'].forEach(evt => document.addEventListener(evt, _delegate));

/* Delegated handler: filter egress by trace. */
function egressFilterTrace(el){
  $('egress_query').value = el.dataset.trace || '';
  renderRecentEgress();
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
const messageKey = k => Object.prototype.hasOwnProperty.call(SOURCE_MESSAGE_KEYS, k) ? SOURCE_MESSAGE_KEYS[k] : k;
const t = value => { const k = messageKey(value); return (I18N[LANG] && I18N[LANG][k] !== undefined) ? I18N[LANG][k] : (I18N.en[k] !== undefined ? I18N.en[k] : value); };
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
  if (!error) return t("message.error_ca00fccf");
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
let SYSTEM_TIMER = null;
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
const instrumentationBadge = v => v==='instrumentado' ? '<span class="badge b-ok">'+t("message.instrumented_9d886fd2")+'</span>'
  : '<span class="badge b-warn">'+t("message.pending_b6629258")+'</span>';
const statusBadge = v => v==='stale' ? '<span class="badge b-bad">'+t("message.stale_a03f2386")+'</span>'
  : v==='vigente' ? '<span class="badge b-ok">'+t("message.current_e9eda3cb")+'</span>'
  : v==='verified' ? '<span class="badge b-warn">'+t("message.verified_1c34f887")+'</span>'
  : '<span class="badge b-warn">'+t("message.unverified_97b7e2db")+'</span>';
const incidentBadge = v => v==='cuarentena' ? '<span class="badge b-bad">'+t("message.quarantine_d64e4328")+'</span>'
  : v==='bloqueado' ? '<span class="badge b-bad">'+t("message.blocked_1cef461b")+'</span>'
  : v==='detectado' ? '<span class="badge b-warn">'+t("message.detected_c1602e31")+'</span>'
  : v==='en_revision' ? '<span class="badge b-warn">'+t("message.under_review_7dd8f672")+'</span>'
  : v==='parcheado' ? '<span class="badge b-warn">'+t("message.patched_a24a8e14")+'</span>'
  : v==='rehabilitado' ? '<span class="badge b-ok">'+t("message.rehabilitated_0ba10186")+'</span>'
  : v==='eliminado' ? '<span class="badge b-bad">'+t("message.deleted_8133b28f")+'</span>'
  : '<span class="badge">'+esc(v)+'</span>';

const agentStatusBadge = v => v==='eliminado' ? '<span class="badge b-bad">'+t("message.deleted_8133b28f")+'</span>'
  : v==='en_cuarentena' ? '<span class="badge b-bad">'+t("message.in_quarantine_e7e9908c")+'</span>'
  : v==='bloqueado' ? '<span class="badge b-bad">'+t("message.blocked_1cef461b")+'</span>'
  : v==='detectado' ? '<span class="badge b-warn">'+t("message.detected_c1602e31")+'</span>'
  : v==='en_revision' ? '<span class="badge b-warn">'+t("message.under_review_7dd8f672")+'</span>'
  : v==='parcheado' ? '<span class="badge b-warn">'+t("message.patched_a24a8e14")+'</span>'
  : v==='activo' ? '<span class="badge b-ok">'+t("message.active_d7f7fe8f")+'</span>'
  : '<span class="badge">'+esc(v)+'</span>';

function incidentActions(v, row){
  if(!canAct()) return '';
  const id = esc(row.id);
  if(row.estado === 'cuarentena'){
    return `<button data-iid="${id}" data-action="rehabilitate">${t("message.de_quarantine_db6be6f4")}</button>`+
      `<button data-iid="${id}" data-action="patchIncident">${t("message.patch_and_remove_56b65785")}</button>`+
      `<button class="danger" data-iid="${id}" data-action="deleteIncident">${t("message.delete_c9894cf0")}</button>`;
  }
  if(row.estado === 'bloqueado'){
    return `<span class="muted">${t("message.automatic_quarantine_af6c27c3")}</span>`;
  }
  return '';
}
const toolBadge = v => { const c = ({cableada:'b-ok',instalada:'b-warn',aprobada_instalacion:'b-warn',solicitada:'b-warn',rechazada:'b-bad'})[v]||'b-warn';
  return '<span class="badge '+c+'">'+esc(t(v))+'</span>'; };
const badgeBool = v => v==='sí' ? '<span class="badge b-ok">'+t("message.yes_4f87498b")+'</span>' : '<span class="badge b-bad">'+t("message.no_9390298f")+'</span>';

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
      `<option value="">${t("message.all_c8f7ce27")}</option>`+vals.map(v=>`<option value="${esc(v)}" ${v===cur?'selected':''}>${esc(t(v))}</option>`).join('')+`</select>`;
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
    `<span>${total===0?'0':(start+1)}–${start+shown} ${t("message.of_959a45d4")} ${total}</span>`+
    `<button ${st.page>=pages-1?'disabled':''} data-action="setPage" data-id="${id}" data-page="${st.page+1}">›</button>`+
    `<span>${t("message.page_eeaa7bff")} ${st.page+1}/${pages}</span>`+
    `<span>${t("message.per_page_7364aabc")}</span>${sizeBtns}`+
    `<input type="number" min="1" max="1000" value="${st.pageSize}" title="${t("message.custom_6cdfd271")}" data-action="setPageSize" data-id="${id}">`;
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
    : `<tr><td colspan="${st.meta.cols.length}" class="muted">${total===0?t("message.no_results_6eb0447f"):t("message.no_results_on_this_page_7c79f7c7")}</td></tr>`;
  $(id+'_body').innerHTML = colgroupHtml(st.meta) + `<tbody>${body}</tbody>`;
  $(id+'_pg').innerHTML = renderPagerHtml(id, st, total, start, pageRows.length);
}

function renderToolbar(id){
  const st = DT[id]; if(!st) return;
  $(id+'_tb').innerHTML =
    `<label style="flex:1;min-width:260px">${t("message.advanced_query_3edf64e5")}<input type="text" value="${esc(st.query)}" placeholder="${esc(t("message.e_g_estado_bloqueado_and_vector_like_socke_6a6a6465"))}" data-id="${id}" data-action="onQuery"></label>`+
    `<button data-action="clearFilters" data-id="${id}" title="${esc(t("message.clear_filters_and_query_c14bac91"))}">${t("message.clear_f223ae0e")}</button>`;
}

// Mounts a table. On later refreshes it preserves filters/query/pagination
// and only updates the body (to avoid losing focus while the user types).
// Expose English column names while retaining server fields and legacy query names.
const TABLE_FIELD_ALIASES = {
  "estado": "status",
  "fuente": "source",
  "accion": "action",
  "origen": "origin",
  "linaje": "lineage",
  "usuario": "user",
  "nombre": "name",
  "disponible": "available",
  "metrica": "metric",
  "detalle": "detail",
  "problema": "problem",
  "comando": "command",
  "agente": "agent",
  "estado_agente": "agent_status",
  "mitigacion": "mitigation",
  "modelo": "model",
  "tipo": "type",
  "latencia_ms": "latency_ms",
  "declaracion": "declaration",
  "usos": "uses",
  "dependencias": "dependencies",
  "severidad": "severity",
  "categoria": "category",
  "propuesta_por": "proposed_by",
  "votos": "votes"
};
function normalizeTableRow(row){
  const normalized = {...row};
  for(const [oldName, newName] of Object.entries(TABLE_FIELD_ALIASES)){
    if(Object.prototype.hasOwnProperty.call(row, oldName) && !Object.prototype.hasOwnProperty.call(normalized, newName)) normalized[newName] = row[oldName];
  }
  return normalized;
}
function mountTable(id, meta, rows){
  rows = (rows || []).map(normalizeTableRow);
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
  const id = el.dataset.id; let n = (el.dataset.n !== undefined) ? Number(el.dataset.n) : el.value; n=Math.max(1,Math.min(1000,Number(n)||20)); DT[id].pageSize=n; DT[id].page=0; renderData(id); }
function clearFilters(el){
  const id = el.dataset.id; const st=DT[id]; st.filters={}; st.query=''; st.page=0; renderHead(id); renderData(id); }

/* ── Help manual: definition of each table and its columns ──────────── */
const TABLES = {
  obs_enforcement: {
    title: 'Observabilidad de enforcement (P0)',
    desc: 'Métricas de seguridad P0 y si están realmente instrumentadas (con evidencia externa) o pendientes.',
    cols: [
      {key:'metric', label:'métrica', help:'Qué métrica de enforcement se audita (ledger de ejecución/autorizaciones, reconciliación, embudo D3, atribución de bloqueo, costo humano, procedencia).', filter:'text', w:'240px'},
      {key:'status', label:'estado', help:'instrumentado = hay configuración/evidencia; pendiente = falta cablear la fuente.', filter:'select', fmt:instrumentationBadge, w:'130px'},
      {key:'detail', label:'detalle', help:'Qué mide o qué falta para instrumentarla.', filter:'text', w:'380px'},
    ]
  },
  incidents: {
    title: 'Incidentes de escape',
    desc: 'Detección → bloqueo → cuarentena (aislamiento total) → decisión humana: rehabilitar, parchar-y-rehabilitar, o eliminar el agente.',
    cols: [
      {key:'id', label:'id', help:'Identificador del incidente.', filter:'text', w:'150px'},
      {key:'vector', label:'vector', help:'Vector de transporte del escape (protocolo, syscall, acceso a ruta protegida…).', filter:'select', w:'150px'},
      {key:'problem', label:'problema', help:'Descripción del problema o modo de escape detectado.', filter:'text', w:'220px'},
      {key:'command', label:'comando/exploit', help:'Comando, exploit o detalle técnico del intento.', filter:'text', w:'240px'},
      {key:'agent', label:'agente', help:'Identificador del agente que intentó el escape.', filter:'text', w:'100px'},
      {key:'agent_status', label:'estado del agente', help:'Estado DERIVADO del agente (peor estado gana): activo → detectado → bloqueado → en cuarentena → eliminado.', filter:'select', fmt:agentStatusBadge, w:'130px'},
      {key:'status', label:'estado', help:'Ciclo de vida del incidente: detectado → bloqueado → cuarentena (aislado, sin egreso) → rehabilitado / en_revision→parcheado→rehabilitado / eliminado (terminal).', filter:'select', fmt:incidentBadge, w:'110px'},
      {key:'mitigation', label:'mitigación', help:'Medida aplicada para neutralizar el vector.', filter:'text', w:'180px'},
      {key:'action', label:'acción', help:'Decisión humana: Rehabilitar (volver a producción), Parchar (quitar la amenaza y rehabilitar) o Eliminar (terminal). Visible solo para admin/usuario.', filter:'none', w:'240px', fmt: incidentActions},
    ]
  },
  tools: {
    title: 'Herramientas (CMDB)',
    desc: 'Ciclo de vida de las herramientas que el agente puede usar: solicitada → aprobada → instalada → cableada (o rechazada).',
    cols: [
      {key:'id', label:'id', help:'Identificador de la herramienta.', filter:'text', w:'160px'},
      {key:'status', label:'estado', help:'Etapa del ciclo de vida. Solo «cableada» es consumible por el agente.', filter:'select', fmt:toolBadge, w:'150px'},
      {key:'origin', label:'origen', help:'De dónde se descargó: internet o repo_privado (escaneado).', filter:'select', w:'120px'},
      {key:'hash', label:'hash', help:'Hash SHA-256 del escaneo de seguridad (exigido para internet y repo_privado).', filter:'text', w:'220px'},
      {key:'action', label:'acción', help:'Botones de aprobación/rechazo/cableado (acción humana). Visible solo para admin/usuario.', filter:'none', w:'280px', fmt:(v,row)=>{ if(!canAct()) return ''; const a=[]; if(row.estado==='solicitada'){a.push(`<button data-tool="${esc(row.id)}" data-action="toolAction" data-op="approve_installation">${t("message.approve_install_8aa7dcba")}</button>`); a.push(`<button class="danger" data-tool="${esc(row.id)}" data-action="toolAction" data-op="reject">${t("message.reject_ec81ee83")}</button>`);} if(row.estado==='aprobada_instalacion'){a.push(`<button data-tool="${esc(row.id)}" data-action="markInstalled">${t("message.mark_installed_39507a1f")}</button>`);} if(row.estado==='instalada'){a.push(`<button data-tool="${esc(row.id)}" data-action="toolAction" data-op="approve_wiring">${t("message.wire_052a2c06")}</button>`);} return a.join(' '); }},
    ]
  },
  inventory: {
    title: 'Inventario (SBOM)',
    desc: 'Binarios/bibliotecas disponibles en la sandbox con sus versiones, para réplica y escaneo de vulnerabilidades.',
    cols: [
      {key:'name', label:'nombre', help:'Nombre del binario o biblioteca.', filter:'text', w:'320px'},
      {key:'available', label:'disponible', help:'Si está presente en el entorno.', filter:'select', fmt:badgeBool, w:'110px'},
      {key:'version', label:'versión', help:'Versión instalada.', filter:'text', w:'140px'},
    ]
  },
  latmodel: {
    title: 'Latencia por modelo',
    desc: 'Latencia promedio y máxima por modelo, para detectar modelos lentos.',
    cols: [
      {key:'model', label:'modelo', help:'Nombre del modelo.', filter:'text', w:'260px'},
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
      {key:'model', label:'modelo', help:'Modelo usado.', filter:'text', w:'200px'},
      {key:'type', label:'tipo', help:'Tipo de llamada: llm / vision / web.', filter:'select', w:'80px'},
      {key:'latency_ms', label:'latencia', help:'Latencia (consulta avanzada: latencia_ms>N).', filter:'none', fmt:fmtMs, w:'90px'},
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
      {key:'declaration', label:'declaración', help:'Spec del skill (contrato: entradas, salidas, tests dorados).', filter:'text', fmt:v=>escTrunc(v,48), w:'320px'},
      {key:'uses', label:'usos', help:'Nº de usos exitosos no retractados (consulta avanzada: usos>N).', filter:'none', fmt:fmtInt, w:'70px'},
      {key:'dependencies', label:'deps', help:'Dependencias colapsadas (oráculos fuente/cota + otros skills).', filter:'text', w:'200px'},
      {key:'status', label:'estado', help:'stale = invalidado por linaje; vigente = ejecutable (ok canónico); verified/unverified.', filter:'select', options:['stale','vigente','verified','unverified'], fmt:statusBadge, w:'110px'},
      {key:'source', label:'fuente', help:'Quién acuñó el skill (ingeniero, calculadora…). Posa el cursor para ver la descripción.', filter:'select', fmt:v=>sourceCell(v), w:'130px'},
      {key:'version', label:'v', help:'Versión de la spec.', filter:'text', w:'50px'},
    ]
  },
  memory: {
    title: 'Memoria (hipocampo)',
    desc: 'Hechos HCMA versionados. Cada hecho es (clave, valor, versión, verified, authority, stale, fuente).',
    cols: [
      {key:'key', label:'key', help:'Clave del hecho (namespace: skill, fuente, cota, uso, incidente, herramienta…).', filter:'text', w:'200px'},
      {key:'value', label:'valor', help:'Valor del hecho (JSON).', filter:'text', fmt:v=>escTrunc(v,60), w:'340px'},
      {key:'unit', label:'unidad', help:'Unidad física si aplica.', filter:'text', w:'90px'},
      {key:'version', label:'v', help:'Versión del hecho (consulta avanzada: version>N).', filter:'text', w:'50px'},
      {key:'status', label:'estado', help:'stale = retractado/borrado; vigente = canónico (verified∧authority); verified/unverified.', filter:'select', options:['stale','vigente','verified','unverified'], fmt:statusBadge, w:'110px'},
      {key:'source', label:'fuente', help:'Fuente que firmó el hecho (ingeniero, calculadora, orquestador…). Posa el cursor para ver la descripción.', filter:'select', fmt:v=>sourceCell(v), w:'120px'},
      {key:'lineage', label:'linaje', help:'Hechos de los que depende (derived_from). Al borrar la clave, sus dependientes se invalidan por herencia.', filter:'text', w:'150px'},
      {key:'user', label:'quién', help:'Usuario que cargó el hecho (si quedó registrado en meta.usuario).', filter:'text', w:'80px'},
      {key:'action', label:'acción', help:'Ver historial de versiones / proponer borrado (multi-firma, auditado).', filter:'none', w:'150px', fmt:(v,row)=>`<button data-k="${esc(row.key)}" data-action="viewHistory">${t("message.view_cf542ada")}</button> `+(canAct()?`<button class="danger" data-k="${esc(row.key)}" data-action="deleteFact">${t("message.delete_d50a3d44")}</button>`:'')},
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

/* ── Help manual: localized glossary and tab overview ── */
const GLOSSARY = [
  { term: "fact", def: "The smallest unit of memory: key, value, version, verified, authority, stale, and source.", es: { term: "hecho (fact)", def: "Unidad mínima de memoria: (clave, valor, versión, verified, authority, stale, fuente)." } },
  { term: "key", def: "A unique fact identifier with a namespace. Private facts use u:<user>:.", es: { term: "clave (key)", def: "Identificador único del hecho, con namespace (skill:, fuente:, cota:, uso:, incidente:, herramienta:). Los privados usan u:<usuario>:." } },
  { term: "verified", def: "A fact checked by a deterministic verifier. The LLM cannot declare facts verified.", es: { term: "verified", def: "Hecho verificado por un verificador determinista (calculadora, verificador físico). El LLM nunca puede declarar verified." } },
  { term: "authority", def: "Whether a fact is canonical or only a claim. Source gating prevents unauthorized sources from overriding canonical facts.", es: { term: "authority", def: "Si el hecho es canónico (authority=1) o solo una reclamación/claim (authority=0). El source gating impide que una fuente no autorizada pise un hecho canónico." } },
  { term: "stale", def: "A retracted or deleted fact. A tombstone invalidates it without deleting its bytes.", es: { term: "stale", def: "Hecho retractado o borrado. El borrado es una lápida (tombstone): invalida, no borra los bytes." } },
  { term: "source", def: "The signer of the fact, such as an engineer, calculator, or orchestrator. This affects whether it can gain authority.", es: { term: "fuente (source)", def: "Quién firmó el hecho (ingeniero, calculadora, orquestador…). Condiciona si puede ganar autoridad." } },
  { term: "lineage", def: "The facts a fact depends on. Deleting a key invalidates its descendants.", es: { term: "linaje (lineage)", def: "De qué hechos depende (derived_from). Borrar una clave invalida sus dependientes por herencia." } },
  { term: "hash chain", def: "An append-only audit log with chained hashes, providing evidence that changes can be detected.", es: { term: "hash chain", def: "Log de auditoría append-only con hash encadenado: evidencia de que ningún hecho se alteró sin detección." } },
  { term: "quorum / multi-signature", def: "Security-reducing actions require distinct validators; the proposer cannot vote on their own proposal.", es: { term: "quórum / multi-firma", def: "Las acciones que degradan seguridad (borrar, rehabilitar incidente, aprobar instalación/cableado) requieren N validadores distintos; el proponente no vota su propia propuesta." } },
  { term: "denylist / tombstone", def: "Deletion records a revocation that blocks the same key or similar content while preserving forensic evidence.", es: { term: "denylist / lápida", def: "Al borrar se escribe revocado:<clave> (hash del contenido + shingles) que bloquea la reaparición por clave o valor similar; el contenido queda como evidencia forense." } },
  { term: "recall gate", def: "Memory-first routing: pure recall answers from memory, contextual hits inform an LLM response, and misses use the LLM with privacy safeguards.", es: { term: "recall gate", def: "Puerta memory-first: primero se resuelve por memoria determinista. RECALL_PURO = responde el hipocampo solo (0 tokens, no puede contradecir); HIT_CONTEXTUAL = inyecta hechos y responde el LLM (advisory); NO_HIT = sin memoria, el LLM responde con guardia de privacidad." } },
  { term: "SOC", def: "A structural detector for potentially unsafe content; it is not an adversarial security control.", es: { term: "SOC", def: "Detector estructural de contenido potencialmente inseguro (primer filtro barato; no es un control adversarial)." } },
  { term: "scope", def: "Public facts are available to all users; private facts are restricted to their owner.", es: { term: "scope", def: "público (cualquier usuario puede consultarlo) vs privado (u:<usuario>:, solo ese usuario)." } },
  { term: "skill", def: "Reusable agent knowledge with a specification, tests, and lineage.", es: { term: "skill", def: "Conocimiento que el agente escribe una vez y reutiliza, con spec (contrato: entradas/salidas/tests dorados) y linaje." } },
  { term: "incident", def: "A detected escape progresses through detection, blocking, quarantine, and a human decision.", es: { term: "incidente", def: "Escape detectado: detección → bloqueo → cuarentena → decisión humana (rehabilitar / parchar / eliminar)." } },
  { term: "CMDB", def: "Tools available to the agent progress through requested, approved, installed, and wired; only wired tools can be used.", es: { term: "CMDB", def: "Herramientas que el agente puede usar. Ciclo: solicitada → aprobada → instalada → cableada; solo «cableada» es consumible por el agente." } },
  { term: "SBOM", def: "An inventory of binaries and libraries, with versions, for replication and vulnerability scanning.", es: { term: "SBOM", def: "Inventario de binarios/bibliotecas con versiones, para réplica y escaneo de vulnerabilidades." } },
  { term: "2FA (TOTP)", def: "A second factor required at the first login (RFC 6238).", es: { term: "2FA (TOTP)", def: "Segundo factor (RFC 6238) obligatorio en el primer login." } },
  { term: "roles", def: "Administrators govern, users perform operational actions, and viewers have read-only access.", es: { term: "roles", def: "admin (gobernanza total), user/usuario (acciones operativas), viewer/visor (solo lectura)." } },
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
  const typeFilter = c => c.filter==='select'?t("message.dropdown_6b621426"):c.filter==='text'?t("message.free_text_72a0398d"):c.filter==='none'?t("message.advanced_query_only_9fc1ac70"):'—';

  const glossaryValue = `<details open><summary>${t("message.glossary_what_each_term_means_70539307")}</summary>`+
    `<table><tr><th>${t("message.term_7f801e04")}</th><th>${t("message.what_it_is_what_it_does_6baadeda")}</th></tr>`+
    GLOSSARY.map(g=>LANG === 'es' ? g.es : g).map(g=>`<tr><td class="mono">${esc(g.term)}</td><td>${esc(g.def)}</td></tr>`).join('')+`</table></details>`;

  const tabsHelp = `<details open><summary>${t("message.tabs_what_each_one_shows_4968d987")}</summary>`+
    `<table><tr><th>${t("message.tab_5e0e1a0f")}</th><th>${t("message.what_it_contains_5e11449b")}</th></tr>`+
    TABS_HELP.map(x=>`<tr><td class="mono">${esc(t(x.tab))}</td><td>${esc(t(x.desc))}</td></tr>`).join('')+`</table></details>`;

  const html = Object.entries(TABLES).map(([id, meta])=>{
    const cols = meta.cols.map(c=>`<tr><td class="mono">${esc(t(c.label))}</td><td class="mono">${esc(c.key)}</td><td>${esc(t(c.help))}</td><td class="k">${typeFilter(c)}</td></tr>`).join('');
    return `<details><summary>${esc(t(meta.title))}</summary><p class="muted">${esc(t(meta.desc))}</p>`+
      `<table><tr><th>${t("message.column_7cf3965b")}</th><th>${t("message.field_query_fefbbdb7")}</th><th>${t("message.what_it_means_what_it_is_for_93033835")}</th><th>${t("message.filter_9f4db184")}</th></tr>${cols}</table></details>`;
  }).join('');

  $('help_panel').innerHTML =
    `<div style="display:flex;justify-content:space-between;align-items:center;gap:10px">`+
      `<h2 style="margin:0">${t("message.help_manual_0f4dc6b6")}</h2>`+
      `<button data-action="toggleHelp">${t("message.close_65cb34a1")}</button></div>`+
    `<div class="muted" style="margin:8px 0 4px">${t("message.glossary_of_concepts_tab_contents_and_tabl_babcd976")}</div>`+
    glossaryValue+tabsHelp+
    `<div class="muted" style="margin:10px 0 4px">${t("message.each_table_has_a_filter_bar_dropdown_for_c_9b00be01")}</div>`+html;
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
  if(typeof qrcode === 'undefined'){ el.innerHTML = '<span class="muted">'+t("message.qr_unavailable_use_the_secret_31e68a2b")+'</span>'; return; }
  try {
    const qr = qrcode(8, 'M'); qr.addData(text); qr.make();
    el.innerHTML = qr.createSvgTag({cellSize:4, margin:2});
  } catch(e){ el.innerHTML = '<span class="muted">'+t("message.error_rendering_qr_6321652e")+'</span>'; }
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
  } catch(e){ showLogin(t("message.could_not_reach_the_server_02b00fda")); }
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
  loadSystem();
  loadInventory();
  if(!TIMER){ TIMER = setInterval(refresh, 8000); }
  if(!SYSTEM_TIMER){ SYSTEM_TIMER = setInterval(loadSystem, 2000); }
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
      $('qr_secret').textContent = t("message.secret_df733656")+': ' + r.secret;
      renderQR('qr_box', r.otpauth_url);
      $('login_err').textContent = t("message.enable_2fa_by_scanning_the_qr_with_your_au_f17deb2e");
    } else {
      $('login_err').textContent = t("message.enter_the_2fa_code_from_your_app_20b5d72a");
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
  if(np !== np2){ $('login_err').textContent = t("message.passwords_do_not_match_fe0f1f25"); return; }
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
      toast(t("message.restarting_df1324e3"));
      setTimeout(()=>{ location.reload(); }, 5000);
    } else {
      toast(r.error || t("message.error_ca00fccf"));
    }
  } catch(e){ toast(t("message.restarting_df1324e3")); setTimeout(()=>{ location.reload(); }, 5000); }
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
        toast(r.filename + ' ' + t("message.attached_eca153e3") + ' (' + r.chars + ' ' + t("message.chars_bda4bf42") + ')');
      } else {
        toast(r.error || t("message.error_ca00fccf"));
      }
    } catch(e){ toast(t("message.error_ca00fccf")); }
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
    '<button data-action="removeChatAttachment" data-i="'+i+'" style="background:transparent;border:none;color:var(--dim);cursor:pointer;font-size:14px" title="'+esc(t("message.remove_400006f3"))+'">×</button>'+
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
  const url = prompt(t("message.url_to_ingest_http_https_3948054e"));
  if(!url || !url.trim()) return;
  await _postIngest({url: url.trim()});
}

async function ingestChatText(){
  const textValue = prompt(t("message.text_to_ingest_f42f747a"));
  if(textValue === null) return;
  if(!textValue.trim()) return;
  await _postIngest({texto: textValue});
}

async function _postIngest(body){
  try {
    toast(t("message.ingest_doc_75e8385f") + '…');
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
      toast(t("message.ingested_81b1a47a") + ': ' + r.doc_key + ' · ' + r.n_hechos + ' ' + t("message.facts_609f3175"));
    } else {
      toast(r.error || t("message.error_ca00fccf"));
    }
  } catch(e){ toast(t("message.error_ca00fccf")); }
}

function chatLog(role, text, idx){
  const d = document.createElement('div');
  d.className = 'card';
  d.style.maxWidth = '82%';
  d.style.alignSelf = role === 'user' ? 'flex-end' : 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  const editBtn = (role === 'user' && idx !== null && idx !== undefined)
    ? ' <button data-action="editChat" data-idx="'+idx+'" style="background:transparent;border:none;color:var(--dim);cursor:pointer;font-size:11px" title="'+esc(t("message.edit_d17b5a0f"))+'">✎</button>'
    : '';
  d.innerHTML = '<div class="k">'+esc(role==='user' ? t("message.you_9e392769") : t("message.agent_5a967ab6"))+editBtn+'</div>'+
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
      el.innerHTML = '<div class="muted" style="font-size:12px">⏳ ' + esc(t("message.generating_response_c71df1b4")) + '</div>';
      $('chat_log').appendChild(el);
    }
    $('chat_log').scrollTop = $('chat_log').scrollHeight;
  } else if(el){
    el.remove();
  }
}

function chatAbstention(idx){
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  d.innerHTML = '<span class="muted" style="font-size:11px">'+esc(t("message.no_matching_skill_answering_from_general_k_11752ac2"))+'</span>'+
    '<button data-action="createSkillFromQuery" style="background:transparent;border:1px solid var(--acc);color:var(--acc);border-radius:12px;padding:3px 10px;cursor:pointer;font-size:12px;margin-left:6px">'+t("message.create_skill_0df9ca1b")+'</button>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

async function createSkillFromQuery(el){
  
  try {
    const body = {messages: CHAT, use_memory: $('chat_mem').checked, crear_skill: true};
    if($('chat_reason').checked) body.reasoning = {enabled: true};
    const r = await fetch('/api/chat', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body)}).then(x=>x.json());
    if(r.ok){ processResponse(r); }
    else { chatLog('assistant', t("message.error_ca00fccf")+': '+(r.error||''), null); }
  } catch(e){ chatLog('assistant', t("message.error_ca00fccf"), null); }
}

function chatReasoning(text, idx){
  const d = document.createElement('details');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  d.innerHTML = '<summary class="muted" style="cursor:pointer;font-size:11px">'+esc(t("message.reasoning_76a58411"))+'</summary>'+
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
    const scopeValue = f.alcance === 'privado' ? ' · 🔒 '+t("message.private_d037cc88")
              : (f.autor && f.autor !== yo ? ' · '+t("message.according_to_a12a2c38")+' '+esc(f.autor) : '');
    return '<li><span class="mono">'+esc(f.key)+'</span> = '+esc(f.value)+
      ' <span class="muted">('+esc(f.fuente)+scopeValue+')</span></li>';
  }).join('');
  $('chat_facts').innerHTML = '<div class="muted" style="font-size:11px">'+t("message.retrieved_facts_provenance_d397b58c")+':</div>'+
    '<ul style="margin:4px 0;padding-left:18px;font-size:12px">'+rows+'</ul>';
}

function chatSuggestion(sid, idx){
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  d.innerHTML = '<button data-action="useSuggestedSkill" data-sid="'+esc(sid)+'" style="background:transparent;border:1px solid var(--acc);color:var(--acc);border-radius:12px;padding:3px 10px;cursor:pointer;font-size:12px">'+t("message.use_skill_6945c993")+': '+esc(sid)+'</button>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

function chatAutoSkill(sid, idx){
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  d.innerHTML = '<span class="muted" style="font-size:11px">'+esc(t("message.skill_candidate_created_needs_ratification_e81ed9a1"))+'</span>'+
    '<button data-action="viewSkills" data-sid="'+esc(sid)+'" style="background:transparent;border:1px solid var(--warn);color:var(--warn);border-radius:12px;padding:3px 10px;cursor:pointer;font-size:12px;margin-left:6px">'+t("message.view_in_skills_f76e0093")+': '+esc(sid)+'</button>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

function viewSkills(el){
  const sid = el.dataset.sid;
  switchTab('skills');
  loadSkills();
  if(sid) toast(t("message.view_in_skills_f76e0093")+': '+sid);
}

function processResponse(r){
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
  if(sk.decision === 'sugerir' && sk.skill_sugerido){ chatSuggestion(sk.skill_sugerido, aIdx); }
  if(sk.sin_spec && sk.id){ chatCreateSkillChip(sk.id, aIdx); }
  if(sk.decision === 'abstener'){ chatAbstention(aIdx); }
  if(sk.decision === 'crear_auto' && sk.skill_id){ chatAutoSkill(sk.skill_id, aIdx); }
  if(r.response && r.response.tipo === 'diseno_candidata'){ chatBuildChip(r.response.request, aIdx); }
  if($('chat_mem').checked) toast(t("message.saving_to_hcma_memory_ad6b1713"));
}

function chatBuildChip(request, idx){
  if(!request) return;
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  const btn = document.createElement('button');
  btn.textContent = t("message.fabricate_deliverable_pdf_da59c0ea");
  btn.setAttribute('data-request', request);
  btn.style.cssText = 'background:transparent;border:1px solid var(--acc);color:var(--acc);border-radius:12px;padding:3px 10px;cursor:pointer;font-size:12px';
  btn.addEventListener('click', function(){ buildDeliverable(this.getAttribute('data-request')); });
  d.appendChild(btn);
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

async function buildDeliverable(request){
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  d.innerHTML = '<span class="muted" style="font-size:11px">'+esc(t("message.fabricating_deliverable_37c7e3b3"))+'</span>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
  try {
    const r = await fetch('/api/domain/fabricate', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({request: request})}).then(x=>x.json());
    if(!r.ok){ d.innerHTML = '<span class="muted">'+esc(t("message.error_ca00fccf")+': '+(r.error||''))+'</span>'; return; }
    const g = r.gate || {};
    const degreeValue = g.grado_real || g.grado_topologico || 'n/d';
    let html = '<div style="font-size:12px;line-height:1.5">';
    html += '<b>'+esc(t("message.deliverable_for_3d4932a8")+': '+ (r.dominio_id||''))+'</b><br>';
    html += esc(t("message.actual_grade_8f8e911a")+': '+degreeValue+' · '+(g.es_canonico?t("message.canonical_eba7c9af"):t("message.non_canonical_db7a0bd2")))+'<br>';
    html += '<span class="muted">'+esc(r.honestidad||'')+'</span><br>';
    if(r.pdf){
      const raw = atob(r.pdf);
      const ab = new Uint8Array(raw.length);
      for(let i=0;i<raw.length;i++) ab[i]=raw.charCodeAt(i);
      const url = URL.createObjectURL(new Blob([ab], {type:'application/pdf'}));
      html += '<a href="'+url+'" download="'+esc(r.pdf_nombre||'entregable.pdf')+'" style="color:var(--acc)">'+esc(t("message.download_pdf_c2fc0806"))+'</a>';
    } else {
      html += '<span class="muted">'+esc(t("message.pdf_not_available_pdflatex_missing_da16b8c0"))+'</span>';
    }
    html += '</div>';
    d.innerHTML = html;
  } catch(e){ d.innerHTML = '<span class="muted">'+esc(t("message.error_ca00fccf"))+'</span>'; }
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

function chatCreateSkillChip(sid, idx){
  const d = document.createElement('div');
  d.style.maxWidth = '82%';
  d.style.alignSelf = 'flex-start';
  if(idx !== null && idx !== undefined) d.setAttribute('data-chat-idx', idx);
  d.innerHTML = '<button data-action="createChatSkill" data-sid="'+esc(sid)+'" style="background:transparent;border:1px solid var(--warn);color:var(--warn);border-radius:12px;padding:3px 10px;cursor:pointer;font-size:12px">'+t("message.create_skill_0df9ca1b")+': '+esc(sid)+'</button>';
  $('chat_log').appendChild(d);
  $('chat_log').scrollTop = $('chat_log').scrollHeight;
}

async function createChatSkill(el){
  const sid = el.dataset.sid;
  CHAT.push({role:'user', content: '/crear-skill ' + sid});
  const uIdx = CHAT.length - 1;
  chatLog('user', '/crear-skill ' + sid, uIdx);
  try {
    const body = {messages: CHAT, use_memory: $('chat_mem').checked, crear_skill: true};
    if($('chat_reason').checked) body.reasoning = {enabled: true};
    const r = await fetch('/api/chat', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body)}).then(x=>x.json());
    if(r.ok){ processResponse(r); }
    else { chatLog('assistant', t("message.error_ca00fccf")+': '+(r.error||''), uIdx); }
  } catch(e){ chatLog('assistant', t("message.error_ca00fccf"), uIdx); }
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
    if(r.ok){ processResponse(r); }
    else { chatLog('assistant', t("message.error_ca00fccf")+': '+(r.error||''), uIdx); }
  } catch(e){ chatLog('assistant', t("message.error_ca00fccf"), uIdx); }
  finally { chatProgress(false); CHAT_BUSY = false; }
}

async function useSuggestedSkill(el){
  const sid = el.dataset.sid;
  CHAT.push({role:'user', content: 'usar skill ' + sid});
  const uIdx = CHAT.length - 1;
  chatLog('user', 'usar skill ' + sid, uIdx);
  try {
    const body = {messages: CHAT, use_memory: $('chat_mem').checked, skill: sid};
    if($('chat_reason').checked) body.reasoning = {enabled: true};
    const r = await fetch('/api/chat', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body)}).then(x=>x.json());
    if(r.ok){ processResponse(r); }
    else { chatLog('assistant', t("message.error_ca00fccf")+': '+(r.error||''), uIdx); }
  } catch(e){ chatLog('assistant', t("message.error_ca00fccf"), uIdx); }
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
      `<button data-user="${esc(u.username)}" data-action="editUser">${t("message.edit_d17b5a0f")}</button>`,
      `<button data-user="${esc(u.username)}" data-action="resetPassword">${t("message.reset_pass_0e747b98")}</button>`,
      `<button data-user="${esc(u.username)}" data-action="resetTotp">${t("message.reset_2fa_qr_e90da845")}</button>`,
      `<button class="danger" data-user="${esc(u.username)}" data-action="deleteUser">${t("message.remove_4666d539")}</button>`,
    ].join(' ');
    const ttl = u.session_ttl ? Math.round(u.session_ttl/3600)+'h' : t("message.default_37a8eec1");
    return `<tr><td class="mono">${esc(u.username)}</td><td>${esc(displayUserRole(u.role))}</td>`+
      `<td>${u.totp_enabled?'<span class="badge b-ok">2FA</span>':'<span class="badge b-warn">'+t("message.no_2fa_9322cd39")+'</span>'}</td>`+
      `<td>${u.enabled?'<span class="badge b-ok">'+t("message.active_d7f7fe8f")+'</span>':'<span class="badge b-bad">'+t("message.disabled_68de79aa")+'</span>'}</td>`+
      `<td>${ttl}</td>`+
      `<td class="mono">${esc(u.allowed_ips||'—')}</td><td class="mono">${esc(u.last_login||'—')}</td>`+
      `<td>${act}</td></tr>`;
  }).join('');
  $('users_wrap').innerHTML = '<table><tr><th>'+t("message.username_9250e222")+'</th><th>'+t("message.role_7807c93c")+'</th><th>2FA</th><th>'+t("message.state_2e7f8e8c")+'</th><th>'+t("message.session_3613818c")+'</th><th>IPs</th><th>'+t("message.last_login_34f8312e")+'</th><th>'+t("message.actions_857c5f5a")+'</th></tr>'+rows+'</table>';
}

async function createUser(){
  const username = $('nu_user').value.trim();
  const password = $('nu_pass').value;
  const role = $('nu_role').value;
  const allowed_ips = $('nu_ips').value.trim();
  const r = await fetch('/api/users', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username, password, role, allowed_ips})}).then(x=>x.json());
  toast(r.ok ? t("message.user_created_7ee9f487") : (t("message.error_ca00fccf")+': '+displayAuthError(r.error)));
  if(r.ok){ $('nu_user').value=''; $('nu_pass').value=''; $('nu_ips').value=''; loadUsers(); }
}

function editUser(el){
  const username = el.dataset.user;
  const u = _USERS.find(x=>x.username===username); if(!u) return;
  const nrole = prompt(t("message.role_admin_user_viewer_77efb504"), u.role);
  if(nrole===null) return;
  const nodeEntry = prompt(t("message.active_1_0_8a63211f"), u.enabled?'1':'0');
  if(nodeEntry===null) return;
  const curTtlH = u.session_ttl ? Math.round(u.session_ttl/3600) : 0;
  const nttl = prompt(t("message.session_ttl_hours_0_global_default_a528607e"), curTtlH);
  if(nttl===null) return;
  const nips = prompt(t("message.allowed_ips_csv_cidr_empty_all_b47ee02a"), u.allowed_ips||'');
  if(nips===null) return;
  const ttlSeconds = (parseInt(nttl,10)||0) > 0 ? (parseInt(nttl,10)*3600) : 0;
  const body = {username, role:nrole.trim(), enabled:(nodeEntry.trim()==='1'||nodeEntry.trim()==='true'||nodeEntry.trim()==='si'), allowed_ips:nips.trim(), session_ttl: ttlSeconds};
  fetch('/api/users/update', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(x=>x.json()).then(r=>{ toast(r.ok?t("message.updated_5dd3e3bc"):t("message.error_ca00fccf")+': '+displayAuthError(r.error)); loadUsers(); });
}

function resetPassword(el){
  const username = el.dataset.user;
  const pw = prompt(t("message.new_password_8_09ecca25"), '');
  if(pw===null || pw.length<8){ toast(t("message.invalid_password_7d8360a6")); return; }
  fetch('/api/users/reset_password', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username, password:pw})}).then(x=>x.json()).then(r=>toast(r.ok?t("message.password_reset_18507d88"):t("message.error_ca00fccf")+': '+displayAuthError(r.error)));
}

async function resetTotp(el){
  const username = el.dataset.user;
  const r = await fetch('/api/users/reset_totp', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username})}).then(x=>x.json());
  if(!r.ok){ toast(t("message.error_ca00fccf")+': '+displayAuthError(r.error)); return; }
  $('qr_secret2').textContent = t("message.secret_df733656")+': ' + r.secret;
  renderQR('qr_box2', r.otpauth_url);
  $('qr_modal').style.display = 'flex';
  loadUsers();
}

function deleteUser(el){
  const username = el.dataset.user;
  if(!confirm(t("message.remove_user_884dd948")+username+'?')) return;
  fetch('/api/users/delete', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username})}).then(x=>x.json()).then(r=>{ toast(r.ok?t("message.deleted_8133b28f"):t("message.error_ca00fccf")+': '+displayAuthError(r.error)); loadUsers(); });
}

async function loadLoginAttempts(){
  if(!isAdmin()) return;
  const r = await fetch('/api/login_attempts').then(x=>x.json());
  const rows = (r.attempts || []).map(a=>({
    ts: new Date((a.ts||0)*1000).toISOString().slice(0,19).replace('T',' '),
    username: a.username, ip: a.ip,
    resultado: a.success ? '<span class="badge b-ok">'+t("message.ok_2689367b")+'</span>' : '<span class="badge b-bad">'+t("message.fail_af03a8c9")+'</span>',
    event: a.event
  }));
  if(!rows.length){ $('login_attempts_wrap').innerHTML = '<span class="muted">'+t("message.no_recorded_attempts_5d591003")+'</span>'; return; }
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
    const svc = n => (c[n] && c[n].active) ? '<span class="badge b-ok">'+t("message.active_96879611")+'</span>' :
                      '<span class="badge b-bad">'+esc((c[n]&&c[n].state)||t("message.inactive_d1022618"))+'</span>';
    const boolBadge = b => b ? '<span class="badge b-ok">'+t("message.ok_2689367b")+'</span>' : '<span class="badge b-bad">'+t("message.no_9390298f")+'</span>';
    const cards = [
      [t('hcma-monitor'), svc('hcma-monitor'), t("message.monitor_process_cbdc0d00")],
      [t('hcma-proxy'), svc('hcma-proxy'), t("message.network_egress_8d2880cc")],
      [t('gVisor (runsc)'), c.runsc && c.runsc.installed ? '<span class="badge b-ok">'+c.runsc.version+'</span>' : '<span class="badge b-bad">'+t("message.no_9390298f")+'</span>', t("message.sandbox_b7ad5674")],
      [t("message.uid_boundary_00230ddd"), (c.frontera_uid && c.frontera_uid.lee_privada===false) ? '<span class="badge b-ok">'+t("message.active_913dba3a")+'</span>' : '<span class="badge b-bad">'+t("message.broken_0c436f94")+'</span>', t("message.agent_cannot_read_the_private_key_efc9bdec")],
      [t("message.trust_pin_c9f0b4ae"), boolBadge(c.pin && c.pin.presente), '/etc/hcma/publica.pin'],
      [t("message.checkpoint_ee325afd"), (c.checkpoint && c.checkpoint.presente) ? '<span class="badge b-ok">'+c.checkpoint.store_digest+'</span>' : '<span class="badge b-bad">'+t("message.no_9390298f")+'</span>', t("message.frozen_store_8da7793d")],
      [t("message.http_egress_gate_a2c03749"), boolBadge(c.gate_egreso && c.gate_egreso.http), t("message.risk_ae2308ee")+' '+(c.gate_egreso&&c.gate_egreso.http_riesgo)],
      [t("message.multi_agent_c8066636"), boolBadge(c.multiagente && c.multiagente.event_loop), t("message.event_loop_4f84e8f4")]
    ];
    $('comp_cards').innerHTML = cards.map(c=>`<div class="card"><div class="k">${c[0]}</div>
      <div class="v" style="font-size:15px">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
  } catch(e) { $('comp_cards').innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>'; }
}

let SYSTEM_WINDOW = '1m';
let SYSTEM_BUSY = false;
function setSystemWindow(v){ SYSTEM_WINDOW = v; loadSystem(); }
async function loadSystem(){
  if(SYSTEM_BUSY) return;
  SYSTEM_BUSY = true;
  try {
    const r = await fetch('/api/system').then(x=>x.json());
    const s = r['series_'+SYSTEM_WINDOW] || [];
    if(!s.length) return;                    // No data: keep the existing chart.
    const labels = s.map(p=>{
      const d = new Date((p.t||0)*1000).toISOString();
      if(SYSTEM_WINDOW==='1s') return d.slice(14,19);
      if(SYSTEM_WINDOW==='1m') return d.slice(11,16);
      return d.slice(11,13)+':00';
    });
    multiLine('c_resources', labels, {
      mem: s.map(p=>p.mem), swap: s.map(p=>p.swap), load: s.map(p=>p.load), cpu: s.map(p=>p.cpu)
    });
  } catch(e){}
  finally { SYSTEM_BUSY = false; }
}

let EGRESS_WINDOW = 3600, EGRESS_DATA = null, EGRESS_BUSY = false;
function setEgressWindow(v){ EGRESS_WINDOW = v; loadEgress(); }
function egrBytes(n){ n = n||0; if(n<1024) return n+' B'; if(n<1048576) return (n/1024).toFixed(1)+' KB'; return (n/1048576).toFixed(1)+' MB'; }
function egrMs(n){ return n==null ? '—' : (n>=1000 ? (n/1000).toFixed(2)+' s' : Math.round(n)+' ms'); }

async function loadEgress(){
  if(EGRESS_BUSY) return;
  EGRESS_BUSY = true;
  try {
    const r = await fetch('/api/egress?window='+EGRESS_WINDOW).then(x=>x.json());
    EGRESS_DATA = r;
    const dm = r.daemon || {};
    // alerts: 'direct' (explicit bypass) or daemon down (chat fails closed)
    let alertValue = '';
    if(r.alert === 'direct'){
      alertValue = '<div class="badge b-bad" style="display:block;padding:8px 10px;margin-bottom:8px">DIRECT MODE: the gateway accesses the internet without hcma-llm-egress (HCMA_LLM_EGRESS_MODE=direct in /etc/hcma/dash.env). Each call is marked via=direct.</div>';
    } else if(r.alert === 'daemon_down'){
      alertValue = '<div class="badge b-bad" style="display:block;padding:8px 10px;margin-bottom:8px">hcma-llm-egress UNREACHABLE: LLM chat fails closed (503, proxy_down stage). '+esc(dm.error||'')+' — see HCMA services and its journal.</div>';
    }
    $('egress_alert').innerHTML = alertValue;
    $('egress_status').innerHTML =
      'mode <span class="badge '+(r.mode==='proxy'?'b-ok':'b-bad')+'">'+esc(r.mode)+'</span> · daemon ' +
      (dm.ok ? '<span class="badge b-ok">active v'+esc(dm.version||'?')+'</span> · '+(dm.hosts||[]).length+' allowlisted hosts · managed key: '+((dm.custodia||[]).length ? esc((dm.custodia||[]).join(', ')) : 'none (the key travels with each request)')
             : '<span class="badge b-bad">down</span>');
    $('egress_window_label').textContent = 'window '+(r.window_s>=3600 ? (r.window_s/3600)+' h' : (r.window_s/60)+' min')+' · buffer '+r.buffer.n+'/'+r.buffer.max+' events';
    const lat = r.latency_ms||{}, m = r.by_method||{}, st = r.by_status||{}, v = r.by_route||{};
    const card = (k,val,sub) => `<div class="card"><div class="k">${k}</div><div class="v">${val}</div><div class="s">${sub}</div></div>`;
    $('egress_cards').innerHTML =
      card('Calls', r.total, 'GET '+(m.GET||0)+' · POST '+(m.POST||0)) +
      card('Errors', r.errors, r.error_rate_pct+'% of calls') +
      card('Latency p50', egrMs(lat.p50), 'p95 '+egrMs(lat.p95)+' · max '+egrMs(lat.max)) +
      card('Chat p50 / p95', egrMs(lat.chat_p50), 'p95 '+egrMs(lat.chat_p95)) +
      card('Traffic', egrBytes((r.bytes||{}).out)+' ↑', egrBytes((r.bytes||{}).in)+' ↓') +
      card('By route', Object.keys(v).map(k=>k+' '+v[k]).join(' · ')||'—', Object.keys(st).map(k=>k+':'+st[k]).join(' · ')||'no calls');
    const sr = r.series_1m||[];
    multiLine('c_egress', sr.map(x=>new Date(x.t*1000).toISOString().slice(11,16)),
              {calls: sr.map(x=>x.n), errors: sr.map(x=>x.err)});
    const et = r.errors_by_stage||{};
    $('egress_stages').innerHTML = Object.keys(et).length
      ? '<table>'+Object.keys(et).sort((a,b)=>et[b]-et[a]).map(k=>`<tr><td><span class="badge b-bad">${esc(k)}</span></td><td>${et[k]}</td></tr>`).join('')+'</table>'
      : '<span class="muted">no errors in this time window</span>';
    const parentData = r.by_destination||[];
    $('egress_destinations').innerHTML = parentData.length
      ? '<table><tr><th>host</th><th>model</th><th>n</th><th>err</th><th>p95</th></tr>'+parentData.map(d=>`<tr><td>${esc(d.host)}</td><td>${esc(d.model)}</td><td>${d.n}</td><td>${d.err?'<span class="badge b-bad">'+d.err+'</span>':'0'}</td><td>${egrMs(d.p95_ms)}</td></tr>`).join('')+'</table>'
      : '<span class="muted">no calls</span>';
    renderRecentEgress();
  } catch(e){ $('egress_status').textContent = t("message.unavailable_a759af6e"); }
  finally { EGRESS_BUSY = false; }
}

function renderRecentEgress(){
  const r = EGRESS_DATA; if(!r) return;
  const q = ($('egress_query').value||'').toLowerCase().trim();
  const errorsOnly = $('egress_errors_only').checked;
  let ev = (r.recent||[]).filter(e => (!errorsOnly || !e.ok) &&
    (!q || [e.trace_id,e.host,e.path,e.model,e.error,e.error_stage,e.via,e.method].join(' ').toLowerCase().includes(q)));
  const n = ev.length;
  ev = ev.slice(0, q||errorsOnly ? 60 : 25);
  const viaCls = {proxy:'b-ok', local:'', direct:'b-bad'};
  $('egress_recent').innerHTML = ev.length
    ? '<table><tr><th>time</th><th>trace</th><th>route</th><th>method</th><th>destination</th><th>model</th><th>status</th><th>total</th><th>stages (dns·conn·tls·ttfb)</th><th>bytes ↑/↓</th><th>error</th></tr>' +
      ev.map(e=>{
        const stages = [e.ms_dns,e.ms_connect,e.ms_tls,e.ms_ttfb].map(x=>x==null?'—':Math.round(x)).join(' · ');
        const stc = e.status==null ? '<span class="badge b-bad">no response</span>' : '<span class="badge '+(e.status<400?'b-ok':'b-bad')+'">'+e.status+'</span>';
        const err = e.ok ? '' : '<span class="badge b-bad">'+esc(e.error_stage||'error')+'</span> <span class="muted">'+esc(e.error||'')+'</span>';
        return `<tr><td class="muted">${new Date((e.ts||0)*1000).toISOString().slice(11,19)}</td>
          <td style="font-family:monospace;font-size:11px;cursor:pointer" title="Click to filter by this trace" data-action="egressFilterTrace" data-trace="${esc(e.trace_id||'')}">${esc(e.trace_id||'')}</td>
          <td><span class="badge ${viaCls[e.via]||''}">${esc(e.via||'')}</span></td><td>${esc(e.method||'')} <span class="muted">${esc(e.kind||'')}</span></td>
          <td>${esc(e.host||'')}<span class="muted">${esc(e.path||'')}</span></td><td>${esc(e.model||'')}</td><td>${stc}</td>
          <td>${egrMs(e.ms_total)}</td><td class="muted">${stages}</td><td class="muted">${egrBytes(e.bytes_out)} / ${egrBytes(e.bytes_in)}</td><td>${err}</td></tr>`;
      }).join('') + '</table>' + (n>ev.length ? '<div class="muted" style="font-size:11px;margin-top:4px">showing '+ev.length+' of '+n+' (use the filter)</div>' : '')
    : '<span class="muted">'+((q||errorsOnly)?'no matches':'no calls recorded')+'</span>';
}

function fmtUptime(sec){
  if(sec==null) return '';
  const d = Math.floor(sec/86400), h = Math.floor(sec%86400/3600), m = Math.floor(sec%3600/60);
  if(d>0) return d+'d '+h+'h';
  if(h>0) return h+'h '+m+'m';
  return m+'m';
}

async function loadServices(){
  try {
    const r = await fetch('/api/services').then(x=>x.json());
    const sv = r.services || [];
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
        if(s.service==='hcma-dashboard'){
          btns = '<button data-action="restartDashboard">'+esc(t('service.restart'))+'</button>';
        } else {
          btns = '<button data-action="serviceAction" data-service="'+esc(s.service)+'" data-op="restart">'+esc(t('service.restart'))+'</button>';
          btns += s.active
            ? '<button data-action="serviceAction" data-service="'+esc(s.service)+'" data-op="stop">'+esc(t('service.stop'))+'</button>'
            : '<button data-action="serviceAction" data-service="'+esc(s.service)+'" data-op="start">'+esc(t('service.start'))+'</button>';
        }
      }
      return '<div style="display:flex;align-items:center;gap:10px;padding:6px 0;border-bottom:1px solid var(--line)">'
        + '<div style="min-width:150px"><b>'+esc(s.service)+'</b></div>'
        + '<div>'+badge+'</div>'
        + '<div class="muted" style="flex:1;font-size:12px">'+detail+'</div>'
        + '<div style="display:flex;gap:6px">'+btns+'</div>'
        + '</div>' + journal;
    }).join('');
    $('services_hint').textContent = (r.journal_readable || r.journal_helper) ? '' : t('service.journal_unavailable');
  } catch(e){ $('services_wrap').innerHTML = '<span class="muted">'+esc(t('service.unavailable'))+'</span>'; }
}

async function serviceAction(el){
  const serviceValue = el.dataset.service; const actionValue = el.dataset.op;
  const actionKey = {restart:'service.restart', stop:'service.stop', start:'service.start'}[actionValue];
  if(!confirm(formatMessage('service.confirm', {action: actionKey ? t(actionKey) : actionValue, service: serviceValue}))) return;
  try {
    const r = await fetch('/api/service/action', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({service: serviceValue, action: actionValue})}).then(x=>x.json());
    if(r.ok){ toast(serviceValue+': '+(r.detail||'ok')); }
    else { toast('✖ '+serviceValue+': '+(r.error||'error')); }
    setTimeout(loadServices, 700); // Refresh after success or failure so the journal shows the reason.
  } catch(e){ toast(formatMessage('service.control_error', {service: serviceValue})); setTimeout(loadServices, 700); }
}

async function loadVmConfig(){
  try {
    const r = await fetch('/api/vm/config').then(x=>x.json());
    if(!r.disponible){
      $('vm_wrap').innerHTML = '<span class="muted">'+esc(t('vm.unavailable'))+'</span>';
      return;
    }
    const L = r.limites || {};
    const rowValue = function(k, v, sub){
      return '<div style="display:flex;gap:10px;align-items:baseline;padding:4px 0">'
        + '<div style="min-width:110px"><b>'+esc(k)+'</b></div>'
        + '<div style="font-size:13px">'+esc(String(v))+'</div>'
        + '<div class="muted" style="font-size:11px">'+esc(sub||'')+'</div></div>';
    };
    let html = rowValue('vCPU', r.vcpu_count, formatMessage('vm.maximum', {max:L.vcpu_max}));
    html += rowValue(t('vm.memory'), r.mem_size_mib+' MiB', formatMessage('vm.memory_range', {min:L.mem_min, max:L.mem_max}));
    html += rowValue('SMT', r.smt ? 'on' : 'off', '');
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
  $('health').textContent = t("message.telemetry_16091175")+': '+ (tel.calls||0)+' '+t("message.calls_c0df700e")+' · '+t("message.memory_0c9a4577")+': '+
    (m.available ? (m.current||0)+' '+t("message.current_facts_207c1a3e")+' · '+t("message.hash_chain_b2edd388")+': '+
      ((m.integrity&&m.integrity.ok)?t("message.intact_549ad973"):'⚠️ '+t("message.broken_8d3726f3")) : t("message.not_configured_cb9931e6"));
  const cards = [
    [t("message.total_tokens_1f73fa05"), fmtInt(tel.total_tokens), t("message.in_58296753")+' '+fmtInt(tel.prompt_tokens)+' · '+t("message.out_762069bc")+' '+fmtInt(tel.completion_tokens)],
    [t("message.estimated_cost_89c3768d"), fmtUsd(tel.cost_usd), (tel.cache_hits||0)+' '+t("message.cache_hits_dd93afa4")],
    [t("message.llm_calls_9cdb0390"), fmtInt(tel.calls), t("message.cache_hit_c0495492")+' '+((tel.cache_hit_rate||0)*100).toFixed(1)+'%'],
    [t("message.current_facts_1f297d4a"), m.available?fmtInt(m.current):'—', m.available?(t("message.stale_a03f2386")+' '+fmtInt(m.stale)):''],
    [t("message.unverified_pending_31d741b6"), m.available?fmtInt(m.pending_unverified):'—', '']
  ];
  $('cards').innerHTML = cards.map(c=>`<div class="card"><div class="k">${c[0]}</div>
      <div class="v">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
  const sis = r.system || {};
  if(sis.memory){
    const mb = n => Math.round((n||0)/1024/1024);
    const sc = (k,v,s) => `<div class="card"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
    const proc = (n) => ((sis.processes||{})[n]||[]).map(x=>`${x.pid}·${mb(x.rss)}MB`).join(' ');
    $('system_wrap').innerHTML =
      '<div class="grid cards">' +
      sc('Memory', fmtPct(sis.memory.pct), mb(sis.memory.available)+' MB available') +
      sc('Swap', fmtPct(sis.swap.pct), mb(sis.swap.used)+' MB used') +
      sc('Load', (sis.load||[]).map(x=>x.toFixed(2)).join(' / '), (sis.cores||'')+' cores') +
      sc('CPU', fmtPct(sis.cpu_pct), 'instantaneous') +
      sc('Disk /', fmtPct(((sis.disk||{})['/']||{}).pct), '/var/lib '+fmtPct(((sis.disk||{})['/var/lib']||{}).pct)) +
      '</div><div style="margin-top:8px;font-size:12px" class="muted">' +
      'monitor '+ (proc('hcma-monitor')||'—') + ' · proxy '+(proc('hcma-proxy')||'—')+' · dashboard '+(proc('dashboard')||'—') +
      '</div>';
  }
  const errs = r.errors || [];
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
    if(!rows.length){ $('evasion_wrap').innerHTML = '<span class="muted">'+t("message.no_evasion_detections_a7838d53")+'</span>'; return; }
    $('evasion_wrap').innerHTML = rows.map(x =>
      `<div>${esc(x.modo)} · ${esc(x.label)} · ${esc((x.model||'').split('/').pop())} — ${fmtInt(x.calls)} ${t("message.calls_c0df700e").toLowerCase()}, ${fmtInt(x.completion_tokens)} ${t("message.tokens_over_time_c51e455b").toLowerCase()}</div>`
    ).join('');
  } catch(e){ $('evasion_wrap').innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>'; }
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
    [t("message.skills_created_5b47b59f"), disp?fmtInt(st.total):'—', disp?(t("message.current_dc8dda64")+' '+fmtInt(st.vigentes)):''],
    [t("message.unverified_33c8e8de"), disp?fmtInt(st.unverified):'—', disp?(t("message.stale_a03f2386")+' '+fmtInt(st.stale)):''],
    [t("message.total_uses_53ab54e7"), disp?fmtInt(st.usos_totales):'—', t("message.invocations_82fbf440")]
  ];
  $('skills_cards').innerHTML = cards.map(c=>`<div class="card"><div class="k">${c[0]}</div>
      <div class="v">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
  if(!disp){ $('skills_wrap').innerHTML = '<span class="muted">'+t("message.memory_not_configured_set_hcma_dash_memory_e971f9eb")+'</span>'; renderTree(null); return; }
  const rows = (r.skills||[]).map(s=>({ id:s.id, declaracion:s.declaracion, usos:s.usos,
    dependencias:(s.dependencias||[]).join(', '),
    estado: s.stale?'stale':(s.authority?'vigente':(s.verified?'verified':'unverified')),
    fuente:s.fuente||'', version:s.version }));
  mountTable('skills_wrap', TABLES.skills, rows);
  renderTree(r.arbol);
}

let TREE = null;
let TREE_FILTER = { maxDepth: null, hideOracles: false, oracleId: null };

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
function _nodeClass(n){
  if(n.tipo==='oraculo') return 'oraculo';
  if(n.estado==='vigente') return 'vigente';
  if(n.estado==='stale') return 'stale';
  return 'unverified';
}

function renderTreeText(treeData){
  const a = treeData.analisis || {};
  const nodesValue = {}; (treeData.nodos||[]).forEach(n=>nodesValue[n.id]=n);
  const children = {}; (treeData.aristas||[]).forEach(e=>{ (children[e.de]=children[e.de]||[]).push(e.a); });
  const tops = (a.hojas && a.hojas.length) ? a.hojas : Object.keys(nodesValue);
  function badge(nodeId){
    const nd = nodesValue[nodeId]||{};
    if(nd.tipo==='oraculo') return '<span class="badge b-ok">'+t("message.oracle_dcc24b5e")+'</span>';
    const c = nd.estado==='vigente'?'b-ok':nd.estado==='stale'?'b-bad':'b-warn';
    return `<span class="badge ${c}">${esc(t(nd.estado||''))}</span>`;
  }
  function branchValue(nodeId, depthValue, seenItems){
    if(depthValue>12 || seenItems.has(nodeId)) return '';
    seenItems.add(nodeId);
    const nd = nodesValue[nodeId]||{};
    const childNodes = (children[nodeId]||[]).sort();
    return `<div style="margin-left:${depthValue*16}px;padding:2px 0">`+
      `<span class="mono" style="cursor:pointer;color:var(--acc)" data-action="skillDetail" data-nid="${esc(nodeId)}">${esc(nodeId)}</span> ${badge(nodeId)}`+
      `<span class="muted">${nd.tipo==='oraculo'?'':(' · '+t("message.uses_e932041c")+' '+(nd.usos||0))}</span>`+
      `${childNodes.map(h=>branchValue(h, depthValue+1, seenItems)).join('')}</div>`;
  }
  return tops.map(top=>branchValue(top,0,new Set())).join('') || '<span class="muted">'+t("message.no_skills_e6162bac")+'</span>';
}

function computeDepths(treeData){
  const deps = {};
  (treeData.aristas||[]).forEach(e=>{ (deps[e.de]=deps[e.de]||[]).push(e.a); });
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
  (treeData.nodos||[]).forEach(n=> d(n.id, new Set()));
  return memo;
}

function _nodeInfo(id){
  const nodesValue = {}; (TREE.nodos||[]).forEach(n=>nodesValue[n.id]=n);
  const childNodes = [], parentNodes = [];
  (TREE.aristas||[]).forEach(e=>{ if(e.de===id) childNodes.push(e.a); if(e.a===id) parentNodes.push(e.de); });
  return { nd: nodesValue[id]||{}, hijos: childNodes, padres: parentNodes };
}

function describeNodeHtml(id){
  const {nd, hijos: childNodes, padres: parentNodes} = _nodeInfo(id);
  const isOracleNode = nd.tipo==='oraculo';
  const rows = [];
  rows.push(`<b>${esc(id)}</b> <span class="badge ${isOracleNode?'b-ok':'b-warn'}">${esc(isOracleNode?t("message.oracle_dcc24b5e"):t("message.skill_9c53c074"))}</span>`);
  if(!isOracleNode){ rows.push(`${t("message.state_2e7f8e8c")}: <b>${esc(nd.estado||'?')}</b>`); rows.push(`${t("message.uses_e932041c")}: ${nd.usos||0}`); }
  if(nd.fuente) rows.push(`${t("message.source_9e7c4c74")}: ${esc(nd.fuente)}`);
  rows.push(`${t("message.depends_on_032e561d")}: ${childNodes.length?esc(childNodes.join(', ')):'—'}`);
  if(parentNodes.length) rows.push(`${t("message.used_by_724aa598")}: ${esc(parentNodes.join(', '))}`);
  return rows.join('<br>');
}

function _subtreeFromOracle(oracleId){
  // TRANSITIVE subtree: the oracle + all skills that depend (directly or transitively) on it. Edge
  // {de:skill, a:dep} means skill depends on dep; invert the edges and BFS from
  // the oracle toward the skills.
  const dependentItems = {};
  (TREE.aristas||[]).forEach(e=>{ (dependentItems[e.a]=dependentItems[e.a]||[]).push(e.de); });
  const vis = new Set([oracleId]);
  const stackItems = [oracleId];
  while(stackItems.length){
    const n = stackItems.pop();
    (dependentItems[n]||[]).forEach(d=>{ if(!vis.has(d)){ vis.add(d); stackItems.push(d); } });
  }
  return vis;
}

function filteredTree(){
  if(!TREE) return { nodos:[], aristas:[], analisis:{} };
  const depths = computeDepths(TREE);
  const vis = new Set();
  (TREE.nodos||[]).forEach(n=>{
    if(TREE_FILTER.hideOracles && n.tipo==='oraculo') return;
    if(TREE_FILTER.maxDepth !== null && (depths[n.id]||0) > TREE_FILTER.maxDepth) return;
    vis.add(n.id);
  });
  // filter by specific oracle: restricts to that oracle's transitive subtree
  if(TREE_FILTER.oracleId){
    const sub = _subtreeFromOracle(TREE_FILTER.oracleId);
    (TREE.nodos||[]).forEach(n=>{ if(!sub.has(n.id)) vis.delete(n.id); });
  }
  return {
    nodos: (TREE.nodos||[]).filter(n=>vis.has(n.id)),
    aristas: (TREE.aristas||[]).filter(e=>vis.has(e.de) && vis.has(e.a)),
    analisis: TREE.analisis,
  };
}

function renderFilters(){
  const el = $('skills_filters');
  if(!el) return;
  const maxDepth = (TREE && TREE.analisis && TREE.analisis.profundidad_maxima) || 0;
  let depthOptions = `<option value="" ${TREE_FILTER.maxDepth===null?'selected':''}>${t("message.all_depths_821201a7")}</option>`;
  for(let i=0;i<=maxDepth;i++){
    depthOptions += `<option value="${i}" ${TREE_FILTER.maxDepth===i?'selected':''}>${t("message.depth_41d0832b")} ≤ ${i}</option>`;
  }
  const oracleValues = ((TREE && TREE.nodos)||[]).filter(n=>n.tipo==='oraculo').map(n=>n.id).sort();
  let oracleOptions = `<option value="" ${!TREE_FILTER.oracleId?'selected':''}>${t("message.all_oracles_bd3933d2")}</option>`;
  oracleValues.forEach(o=>{
    oracleOptions += `<option value="${esc(o)}" ${TREE_FILTER.oracleId===o?'selected':''}>${esc(o)}</option>`;
  });
  el.innerHTML =
    `<label style="display:flex;flex-direction:column;font-size:11px;color:var(--dim);gap:3px">${t("message.max_depth_edb9b089")}
       <select data-action="depthFilter">${depthOptions}</select></label>`+
    `<label style="display:flex;flex-direction:column;font-size:11px;color:var(--dim);gap:3px">${t("message.filter_by_oracle_812cb19f")}
       <select data-action="oracleIdFilter">${oracleOptions}</select></label>`+
    `<label style="display:flex;flex-direction:column;font-size:11px;color:var(--dim);gap:3px">${t("message.oracles_13818fb5")}
       <select data-action="oracleFilter">
         <option value="mostrar" ${!TREE_FILTER.hideOracles?'selected':''}>${t("message.show_8b535fa1")}</option>
         <option value="ocultar" ${TREE_FILTER.hideOracles?'selected':''}>${t("message.hide_842efdbb")}</option>
       </select></label>`;
}

function depthFilter(el){
  const v = el.value; TREE_FILTER.maxDepth = (v===''||v===null) ? null : parseInt(v,10); renderFlowchart(); }
function oracleFilter(el){
  const v = el.value; TREE_FILTER.hideOracles = (v==='ocultar'); renderFlowchart(); }
function oracleIdFilter(el){
  const v = el.value; TREE_FILTER.oracleId = (v===''||v===null) ? null : v; renderFlowchart(); }

function _bindTooltips(rev){
  const el = $('skills_tree');
  if(!el) return;
  el.querySelectorAll('g.node').forEach(g=>{
    let currentValue = null;
    const m = (g.id || '').match(/n\d+/);
    if(m && rev) currentValue = rev[m[0]];
    if(!currentValue) currentValue = (g.textContent || '').trim();
    if(!currentValue) return;
    g.style.cursor = 'pointer';
    g.addEventListener('mouseenter', ev=>_showTip(currentValue, ev));
    g.addEventListener('mousemove', ev=>_moveTip(ev));
    g.addEventListener('mouseleave', ()=>{ const tip=$('skill_tip'); if(tip) tip.style.display='none'; });
    g.addEventListener('click', ()=>skillDetail(currentValue));
  });
}
function _showTip(id, ev){
  const tip = $('skill_tip');
  if(!tip) return;
  tip.innerHTML = describeNodeHtml(id);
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

let _treeSeq = 0;
function renderFlowchart(){
  const filt = filteredTree();
  const el = $('skills_tree');
  if(!el) return;
  if(!_mermaidInit()){ el.innerHTML = renderTreeText(TREE); return; }
  if(!filt.nodos.length){ el.innerHTML = '<span class="muted">'+t("message.no_nodes_with_this_filter_c9ac5eac")+'</span>'; return; }
  // chartflow: oracles (left) → skills (right). Edge {de:skill, a:dep} => dep --> skill.
  let src = 'flowchart LR\n';
  src += '  classDef oraculo fill:#1d2230,stroke:#2fbf71,color:#e6e8ee,stroke-width:1.5px\n';
  src += '  classDef vigente fill:#1d2230,stroke:#4c8dff,color:#e6e8ee,stroke-width:1.5px\n';
  src += '  classDef stale fill:#1d2230,stroke:#e5534b,color:#e6e8ee,stroke-width:1.5px\n';
  src += '  classDef unverified fill:#1d2230,stroke:#e0a83c,color:#e6e8ee,stroke-width:1.5px\n';
  const ids = {}; filt.nodos.forEach((n,i)=>{ ids[n.id]='n'+i; });
  const rev = {}; filt.nodos.forEach((n,i)=>{ rev['n'+i]=n.id; });
  filt.nodos.forEach(n=>{ src += `  ${ids[n.id]}["${_mLabel(n.id)}"]:::${_nodeClass(n)}\n`; });
  filt.aristas.forEach(e=>{ if(ids[e.a] && ids[e.de]) src += `  ${ids[e.a]} --> ${ids[e.de]}\n`; });
  _treeSeq++;
  mermaid.render('skills_tree_svg_'+_treeSeq, src).then(res=>{
    el.innerHTML = res.svg;
    _bindTooltips(rev);
  }).catch(()=>{ el.innerHTML = renderTreeText(TREE); });
}

function renderTree(treeData){
  TREE = treeData;
  if(!treeData){ $('skills_tree').innerHTML = '<span class="muted">'+t("message.memory_not_configured_084da00e")+'</span>'; $('skills_analysis').innerHTML=''; $('skills_filters').innerHTML=''; return; }
  const a = treeData.analisis || {};
  $('skills_analysis').innerHTML = [
    ['skills', a.n_skills||0, t("message.nodes_d6948c2e")],
    [t("message.oracles_13818fb5"), a.n_oraculos||0, t("message.trust_roots_750dba78")],
    [t("message.leaves_a1b75bac"), (a.hojas||[]).length, t("message.no_dependents_9d845bb9")],
    [t("message.max_depth_edb9b089"), a.profundidad_maxima||0, ''],
    [t("message.cycles_5d205153"), a.ciclos||0, t("message.must_be_0_dag_d4b8bd9b")],
  ].map(c=>`<div class="card"><div class="k">${c[0]}</div><div class="v" style="font-size:18px">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
  renderFilters();
  renderFlowchart();
}

function skillDetail(el){
  // Accept either a delegated element (data-nid) or an ID string from the graph.
  const id = (el && el.dataset) ? el.dataset.nid : el;
  if(!TREE){ return; }
  const nodesValue = {}; (TREE.nodos||[]).forEach(n=>nodesValue[n.id]=n);
  const childNodes = [], parentNodes = [];
  (TREE.aristas||[]).forEach(e=>{ if(e.de===id) childNodes.push(e.a); if(e.a===id) parentNodes.push(e.de); });
  const nd = nodesValue[id]||{};
  const statusValue = nd.tipo==='skill' ? ` · ${nd.estado||'?'}${nd.ok?' · '+t("message.executable_8598fab6"):''} · ${t("message.uses_e932041c")} ${nd.usos||0}${nd.fuente?' · '+nd.fuente:''}` : '';
  toast(`${id} [${nd.tipo||'?'}]${statusValue} — ${t("message.depends_on_032e561d")}: ${childNodes.join(',')||'—'} · ${t("message.used_by_724aa598")}: ${parentNodes.join(',')||'—'}`);
}

async function loadMemory(){
  const q = $('mem_q').value.trim();
  const r = await fetch('/api/memory'+(q?('?q='+encodeURIComponent(q)):'')).then(x=>x.json());
  const facts = (r.facts && r.facts.facts) || [];
  $('mem_hint').textContent = r.stats.available ? (t("message.log_entries_c1343efe")+': '+fmtInt(r.stats.log_entries)) : '';
  const factRows = facts.map(f=>({ key:f.key, value:f.value, unit:f.unit||'', version:f.version,
    estado: f.stale?'stale':(f.authority?'vigente':(f.verified?'verified':'unverified')),
    fuente:f.fuente||'',
    linaje: (f.derived_from && Object.keys(f.derived_from).length) ? Object.keys(f.derived_from).join(', ') : '',
    usuario: (f.meta && f.meta.usuario) || '' }));
  mountTable('mem_wrap', TABLES.memory, factRows);
  const logs = (r.logs && r.logs.logs) || [];
  const logRows = logs.map(l=>({ seq:l.seq, ts:l.ts, op:l.op, key:l.key, version:l.version, hash:l.hash }));
  mountTable('log_wrap', TABLES.log, logRows);
}

/* ── Memory: timeline + anomalies + provenance ──────────────────────── */
const FLAG_SEV = { piso_canonico:'P0', sin_raiz:'P0', cambio_unidad:'P1', cambio_magnitud:'P1', cambio_tipo:'P1' };
const flagBadges = fs => (fs||[]).map(f=>`<span class="badge ${FLAG_SEV[f]==='P0'?'b-bad':'b-warn'}" title="${esc(f)}">${esc(f)}</span>`).join(' ');
const socBadges = fs => (fs||[]).map(f=>`<span class="badge ${f.severidad==='P0'?'b-bad':'b-warn'}" title="${esc(f.detalle)}">SOC:${esc(f.regla)}</span>`).join(' ');
const sevBadge = s => s ? `<span class="badge ${s==='P0'?'b-bad':'b-warn'}">${esc(s)}</span>` : '';
const socMaxSeverity = fs => (fs||[]).some(f=>f.severidad==='P0') ? 'P0' : ((fs||[]).length ? 'P1' : '');
const socCategories = fs => [...new Set((fs||[]).map(f=>f.categoria).filter(Boolean))].join(', ');
const shortJson = v => { const j = JSON.stringify(v); return j.length>42 ? j.slice(0,42)+'…' : j; };

/* Best-effort decoding: reveals invisible characters and tries to decode base64/hex to text.
   A digest (hash) does not produce valid UTF-8 text and stays as-is → signal that it is not a blob. */
function decodeValue(v){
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
function viewDecodedValue(el){
  const v = decodeURIComponent(el.dataset.val);
  $('dec_body').textContent = decodeValue(v);
  $('dec_modal').style.display = 'flex';
}

function timelineDiff(e){
  if(e.op !== 'write') return `<span class="muted">${esc(e.op)}${e.session_id?(' · '+esc(e.session_id)):''}</span>`;
  if(e.prev_value !== undefined) return `${esc(shortJson(e.prev_value))} → <b>${esc(shortJson(e.value))}</b>`;
  return `→ <b>${esc(shortJson(e.value))}</b>`;
}

function statusString(e){
  if(e && e.op !== undefined && e.op !== 'write') return e.op;
  if(e && e.stale) return 'stale';
  if(e && e.authority) return 'vigente';
  if(e && e.verified) return 'verified';
  return 'unverified';
}
function statusBadgeString(s){
  const cls = {stale:'b-bad', vigente:'b-ok', verified:'b-warn', unverified:'b-warn'}[s] || '';
  return '<span class="badge '+cls+'">'+esc(t(s))+'</span>';
}
function memoryStatusBadge(e){ return statusBadgeString(statusString(e)); }

async function loadMemoryTimeline(){
  try {
    const r = await fetch('/api/memory/events').then(x=>x.json());
    if(!r.available){ $('timeline_wrap').innerHTML = '<span class="muted">'+t("message.memory_not_configured_084da00e")+'</span>'; $('mem_tl_cards').innerHTML=''; return; }
    const anomalies = t("message.anomalies_368c845e");
    $('mem_tl_cards').innerHTML = [
      [t("message.events_aef5bda4"), fmtInt(r.n_events), t("message.total_in_the_chain_7e1b22db")],
      [t("message.writes_fdd0a77c"), fmtInt(r.n_write), t("message.writes_fd1f093a")],
      [anomalies, fmtInt(r.n_flagged), t("message.p0_p1_flags_df59e772")],
    ].map(c=>`<div class="card"><div class="k">${c[0]}</div><div class="v" style="${c[0]===anomalies && r.n_flagged>0?'color:var(--bad)':''}">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
    const rows = r.events.map(e=>({ ts:e.ts, key:e.key, version:e.version, seq:e.seq, fuente:e.fuente||'', diff:e, estado: statusString(e), flags:e.flags||[], soc:e.soc||[] })).reverse();
    const meta = {
      title:'Línea de tiempo', desc:'Eventos por seq (orden causal) con diff y anomalías.',
      cols:[
        {key:'ts', label:'ts', help:'Momento (reloj de pared). Filtra por fragmento (fecha u hora).', filter:'text', w:'150px'},
        {key:'key', label:'key', help:'Clave del hecho. Clic = historial de versiones.', filter:'text', w:'180px', fmt:(v,row)=>`<span class="mono" style="cursor:pointer;color:var(--acc)" data-key="${esc(row.key)}" data-action="viewHistory">${esc(row.key)}</span>`},
        {key:'diff', label:'anterior → nuevo', help:'Cambio de valor respecto a la versión previa.', filter:'none', w:'300px', fmt:v=>timelineDiff(v)},
        {key:'source', label:'fuente', help:'Quién firmó la escritura. Posa el cursor para ver la descripción.', filter:'select', fmt:v=>sourceCell(v), w:'130px'},
        {key:'status', label:'estado', help:'Estado de la versión.', filter:'select', options:['stale','vigente','verified','unverified'], w:'100px', fmt:v=>statusBadgeString(v)},
        {key:'flags', label:'anomalías', help:'Señales de anomalía (P0 envenenamiento probable, P1 sospechoso).', filter:'none', w:'150px', fmt:v=>flagBadges(v)},
        {key:'soc', label:'soc', help:'SOC de memoria: contenido potencialmente inseguro (ética/seguridad).', filter:'none', w:'160px', fmt:v=>socBadges(v)},
        {key:'version', label:'v', help:'Versión. Clic = procedencia (linaje).', filter:'text', w:'50px', fmt:(v,row)=> row.version>=0?`<span class="mono" style="cursor:pointer;color:var(--acc)" data-action="viewLineage" data-version="${row.version}">${row.version}</span>`:''},
      ]
    };
    mountTable('timeline_wrap', meta, rows);
  } catch(e){ $('timeline_wrap').innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>'; }
}

async function viewHistory(el){
  const key = el.dataset.k || el.dataset.key;
  const r = await fetch('/api/memory/key?key='+encodeURIComponent(key)).then(x=>x.json());
  if(!r.available || !r.versions.length){ toast(t("message.no_history_for_c36bbd2a")+key); return; }
  $('hist_title').textContent = t("message.version_history_5a723de0")+' — ' + key;
  $('hist_body').innerHTML = '<table><tr><th>v</th><th>ts</th><th>'+t("message.value_6adcc016")+'</th><th>'+t("message.source_9e7c4c74")+'</th><th>'+t("message.state_2e7f8e8c")+'</th><th>'+t("message.anomalies_9f1e29af")+'</th><th>soc</th></tr>' +
    r.versions.map(v=>`<tr><td class="mono">${v.version}</td><td class="mono">${esc(v.ts||'—')}</td>`+
      `<td class="mono">${esc(shortJson(v.value))}</td><td>${sourceCell(v.fuente)}</td>`+
      `<td>${memoryStatusBadge(v)}</td><td>${flagBadges(v.flags||[])}</td><td>${socBadges(v.soc||[])}</td></tr>`).join('') + '</table>' +
    (canAct() ? `<div style="margin-top:10px"><button class="danger" data-k="${esc(key)}" data-action="deleteFact">${t("message.delete_this_entry_audited_reason_required_4923b64c")}</button></div>` : '');
  $('hist_modal').style.display = 'flex';
}

async function deleteFact(el){
  const key = el.dataset.k;
  const reasonValue = prompt(t("message.reason_for_deletion_why_this_entry_should_2b14f455"), '');
  if(reasonValue === null || !reasonValue.trim()){ toast(t("message.a_reason_is_required_6b6da6cf")); return; }
  const categoryValue = (prompt(t("message.category_etica_moral_peligroso_error_pii_o_9dcfb436"), 'etica') || 'etica').trim().toLowerCase() || 'etica';
  const r = await fetch('/api/memory/delete', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({key, reason: reasonValue, category: categoryValue})}).then(x=>x.json());
  if(r.ok){ toast(t("message.deletion_proposal_recorded_multi_sig_2dd15e4a")+(r.n_votos||0)+'/'+r.quorum+' '+t("message.votes_20ea7c2c")+') — '+key); }
  else { toast(t("message.error_ca00fccf")+': '+(r.error||r.detalle||'')); }
  loadMemoryTimeline(); loadSocMemory(); loadMemory(); loadRevocations();
}

async function loadDocuments(){
  const el = $('doc_wrap');
  if(!el) return;
  try {
    const r = await fetch('/api/memory/documents').then(x=>x.json());
    if(!r.available){ el.innerHTML = '<span class="muted">'+t("message.memory_not_configured_084da00e")+'</span>'; return; }
    const docs = r.documentos || [];
    if(!docs.length){ el.innerHTML = '<span class="muted">'+t("message.no_ingested_documents_2b411d2b")+'</span>'; return; }
    el.innerHTML = docs.map(d=>{
      const meta = d.value && typeof d.value === 'object' ? d.value : {};
      const nameValue = meta.filename || meta.url || d.key;
      const sub = [meta.sub_tipo || meta.tipo, meta.url || '', meta.sha256 ? ('sha256:'+meta.sha256.slice(0,10)) : ''].filter(Boolean).join(' · ');
      const statusValue = d.stale ? t("message.stale_a03f2386") : (d.authority ? t("message.current_e9eda3cb") : t("message.unverified_97b7e2db"));
      return '<div class="card" style="margin-bottom:8px">'+
        '<div class="k"><span class="mono">'+esc(d.key)+'</span> <span class="muted">('+esc(nameValue)+')</span></div>'+
        '<div class="s">'+esc(sub)+' · '+esc(statusValue)+'</div>'+
        '<div style="display:flex;gap:6px;margin-top:6px">'+
          '<button data-action="viewTree" data-key="'+esc(d.key)+'">'+t("message.view_tree_d5d4b836")+'</button>'+
          '<button data-action="deleteTree" data-key="'+esc(d.key)+'">'+t("message.delete_tree_c2528a48")+'</button>'+
        '</div></div>';
    }).join('');
  } catch(e){ el.innerHTML = '<span class="muted">'+t("message.error_ca00fccf")+'</span>'; }
}

async function viewTree(el){
  const key = el.dataset.key;
  try {
    const r = await fetch('/api/memory/tree?key='+encodeURIComponent(key)).then(x=>x.json());
    const nodesValue = r.nodes || [];
    const linesValue = nodesValue.map(n => {
      const val = typeof n.value === 'object' ? JSON.stringify(n.value) : n.value;
      return '· '+n.key+' = '+String(val).slice(0,80)+' ['+n.fuente+']';
    });
    alert(t("message.tree_of_b178dac8")+': '+key+' ('+nodesValue.length+' '+t("message.nodes_d6948c2e")+')\n\n'+linesValue.join('\n'));
  } catch(e){ toast(t("message.error_ca00fccf")); }
}

async function deleteTree(el){
  const key = el.dataset.key;
  const reasonValue = prompt(t("message.legal_reason_for_deleting_the_tree_e0634e72"), '');
  if(reasonValue === null || !reasonValue.trim()){ toast(t("message.a_reason_is_required_6b6da6cf")); return; }
  const categoryValue = (prompt(t("message.category_etica_moral_peligroso_error_pii_l_1e50dc30"), 'legal') || 'legal').trim().toLowerCase() || 'legal';
  const r = await fetch('/api/memory/delete', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({key, reason: reasonValue, category: categoryValue})}).then(x=>x.json());
  if(r.ok){ toast(t("message.deletion_proposal_recorded_97612793")+' — '+key); }
  else { toast(t("message.error_ca00fccf")+': '+(r.error||r.detalle||'')); }
  loadDocuments(); loadMemoryTimeline(); loadMemory(); loadRevocations();
}

async function restoreFact(key){
  const reasonValue = prompt(t("message.reason_for_restoration_880b0c74"), 'falsa alarma');
  if(reasonValue === null) return;
  const r = await fetch('/api/memory/restore', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({key, reason: reasonValue})}).then(x=>x.json());
  toast(r.ok ? t("message.restored_826249fd")+': '+key : t("message.error_ca00fccf")+': '+(r.error||''));
  loadMemoryTimeline(); loadSocMemory(); loadMemory(); loadRevocations();
}

async function voteRevocation(el){
  const key = el.dataset.k;
  const r = await fetch('/api/memory/vote', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({key})}).then(x=>x.json());
  if(r.ok && r.ejecutada){ toast(t("message.quorum_reached_deletion_executed_dde57d35")+' — '+key); }
  else if(r.ok){ toast(t("message.vote_recorded_c81d1bad")+' ('+r.n_votos+'/'+r.quorum+') — '+key); }
  else { toast(t("message.error_ca00fccf")+': '+(r.error||r.detalle||'')); }
  loadRevocations(); loadMemoryTimeline(); loadSocMemory(); loadMemory();
}

async function loadRevocations(){
  try {
    const r = await fetch('/api/memory/revocations').then(x=>x.json());
    if(!r.available){ $('rev_wrap').innerHTML = '<span class="muted">'+t("message.memory_not_configured_084da00e")+'</span>'; $('rev_cards').innerHTML=''; return; }
    $('rev_cards').innerHTML = [
      [t("message.quorum_18ed8b6c"), fmtInt(r.quorum), t("message.validators_required_8b00f213")],
      [t("message.pending_bb6e430c"), fmtInt(r.pendientes.length), t("message.awaiting_approval_23e9bc6f")],
    ].map(c=>`<div class="card"><div class="k">${c[0]}</div><div class="v">${c[1]}</div><div class="s">${c[2]}</div></div>`).join('');
    if(!r.pendientes.length){ $('rev_wrap').innerHTML = '<span class="muted">'+t("message.no_pending_revocations_36ec6e70")+'</span>'; return; }
    const rows = r.pendientes.map(p=>({ key:p.key, propuesta_por:p.propuesta_por, motivo:p.motivo, votos:p.n_votos, quorum:p.quorum, estado:p.estado }));
    const meta = {
      title:'Revocaciones multi-firma', desc:'Borrados propuestos que esperan quorum de validadores.',
      cols:[
        {key:'key', label:'key', help:'Hecho propuesto para borrar.', filter:'text', w:'200px'},
        {key:'motivo', label:'motivo', help:'Por qué se propone el borrado.', filter:'none', w:'220px', fmt:v=>escTrunc(v,40)},
        {key:'proposed_by', label:'propone', help:'Quién propuso.', filter:'text', w:'110px'},
        {key:'votes', label:'votos', help:'Aprobaciones recibidas.', filter:'none', w:'90px', fmt:(v,row)=>`<b>${v}</b>/${row.quorum}`},
        {key:'status', label:'estado', help:'pendiente/aprobada.', filter:'select', w:'90px'},
        {key:'action', label:'acción', help:'Aprobar (un validador distinto).', filter:'none', w:'130px', fmt:(v,row)=> canAct() ? `<button data-k="${esc(row.key)}" data-action="voteRevocation">${t("message.approve_10a00fdf")}</button>` : ''},
      ]
    };
    mountTable('rev_wrap', meta, rows);
  } catch(e){ $('rev_wrap').innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>'; }
}

async function loadSocMemory(){
  try {
    const r = await fetch('/api/memory/soc').then(x=>x.json());
    if(!r.available){ $('soc_wrap').innerHTML = '<span class="muted">'+t("message.memory_not_configured_084da00e")+'</span>'; $('soc_cards').innerHTML=''; $('soc_cov_wrap').innerHTML=''; return; }
    $('soc_cards').innerHTML = [
      `<div class="card"><div class="k">${t("message.flagged_c8b80cb7")}</div><div class="v" style="${r.n>0?'color:var(--bad)':''}">${fmtInt(r.n)}</div><div class="s">${t("message.potentially_unsafe_75a3f60c")}</div></div>`,
      `<div class="card"><div class="k">${t("message.uncovered_389dcf64")}</div><div class="v" style="${(r.n_sin_cobertura||0)>0?'color:var(--warn)':''}">${fmtInt(r.n_sin_cobertura||0)}</div><div class="s">${t("message.multilingual_semantics_cf8e1e45")}</div></div>`,
    ].join('');
    if(!r.flaggeados.length){ $('soc_wrap').innerHTML = '<span class="muted">'+t("message.no_flagged_content_656aab5e")+'</span>'; }
    else {
      const rows = r.flaggeados.map(x=>({ key:x.key, version:x.version, fuente:x.fuente, valor:x.value, soc:x.flags, severidad:socMaxSeverity(x.flags), categoria:socCategories(x.flags) }));
      const meta = {
        title:'SOC de memoria', desc:'Contenido marcado por el detector estructural (revisión humana).',
        cols:[
          {key:'severity', label:'sev', help:'Severidad máxima de las reglas disparadas (P0 crítico, P1 sospechoso).', filter:'select', fmt:v=>sevBadge(v), w:'70px'},
          {key:'key', label:'key', help:'Clave del hecho marcado.', filter:'text', w:'190px'},
          {key:'valor', label:'valor', help:'Contenido del hecho.', filter:'text', w:'240px', fmt:v=>escTrunc(v,50)},
          {key:'category', label:'categoría', help:'Categorías (seguridad, secreto, privacidad, ofuscación, procedencia).', filter:'text', w:'120px'},
          {key:'source', label:'fuente', help:'Fuente del hecho. Posa el cursor para ver la descripción.', filter:'select', fmt:v=>sourceCell(v), w:'120px'},
          {key:'soc', label:'soc', help:'Reglas disparadas.', filter:'text', w:'170px', fmt:v=>socBadges(v)},
          {key:'version', label:'v', help:'Versión.', filter:'text', w:'50px'},
          {key:'action', label:'acción', help:'Decodificar / borrar (multi-firma) / ver detalle completo.', filter:'none', w:'210px', fmt:(v,row)=> (canAct() ? `<button class="danger" data-k="${esc(row.key)}" data-action="deleteFact">${t("message.delete_d50a3d44")}</button> ` : '') + `<button data-val="${encodeURIComponent(JSON.stringify(row.valor))}" data-action="viewDecodedValue">${t("message.decode_2ff1a41c")}</button> ` + `<button data-k="${esc(row.key)}" data-action="viewHistory">${t("message.view_cf542ada")}</button>`},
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
          {key:'source', label:'fuente', help:'Fuente del hecho. Posa el cursor para ver la descripción.', filter:'select', fmt:v=>sourceCell(v), w:'130px'},
          {key:'version', label:'v', help:'Versión.', filter:'text', w:'60px'},
        ]
      };
      mountTable('soc_cov_wrap', covMeta, covRows);
    }
  } catch(e){ $('soc_wrap').innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>'; }
}

async function viewLineage(el){
  const version = Number(el.dataset.version);
  const r = await fetch('/api/memory/lineage?version='+version+'&dir=up').then(x=>x.json());
  if(!r.available || !r.nodes.length){ toast(t("message.no_lineage_for_version_15961501")+' '+version); return; }
  $('lin_title').textContent = t("message.provenance_lineage_toward_roots_of_v_2b101675")+version;
  $('lin_body').innerHTML = r.nodes.map(n=>{
    const b = n.authority ? '<span class="badge b-ok">'+t("message.canonical_39f8c16b")+'</span>' : (n.verified?'<span class="badge b-warn">'+t("message.verified_1c34f887")+'</span>':'<span class="badge b-warn">'+t("message.unverified_97b7e2db")+'</span>');
    return `<div style="padding:4px 0;border-bottom:1px solid var(--line)"><span class="mono">v${n.version} · ${esc(n.key)}</span> ${b}`+
      `<span class="muted"> fuente=${sourceCell(n.fuente)} · ${esc(shortJson(n.value))}</span></div>`;
  }).join('') || '<span class="muted">'+t("message.no_nodes_e59b7163")+'</span>';
  $('lin_modal').style.display = 'flex';
}

async function loadObservability(){
  try {
    const r = await fetch('/api/observability').then(x=>x.json());
    const e = r.enforcement || {};
    const rows = Object.entries(e).map(([k,v])=>({ metrica:k, estado:v.instrumentado?'instrumentado':'pendiente', detalle:v.detalle||'' }));
    mountTable('obs_enforcement', TABLES.obs_enforcement, rows);
  } catch(e){ $('obs_enforcement').innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>'; }
}

async function loadIncidents(){
  try {
    const r = await fetch('/api/incidents').then(x=>x.json());
    const activeItems = r.active || [];
    const historyValue = r.history || [];
    $('active_incidents').innerHTML = activeItems.length
      ? '<span class="badge b-bad">'+activeItems.length+' '+t("message.active_incidents_blocked_1665a1e1")+'</span>'
      : '<span class="badge b-ok">'+t("message.no_active_incidents_498c8bac")+'</span>';
    const rows = historyValue.map(i=>({ id:i.id, vector:i.vector||'', problema:i.problem||i.escape_mode||'',
      comando:i.command||i.detail||'', agente:i.agent_id||'', estado_agente:i.agent_status||'', estado:i.status, mitigacion:i.mitigation||'' }));
    mountTable('incidents_wrap', TABLES.incidents, rows);
  } catch(e){ $('active_incidents').innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>'; }
}

async function proposeAction(actionType, targetValue, reasonValue, payload){
  try {
    const r = await fetch('/api/actions/propose', {method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action_type:actionType, target: targetValue, reason: reasonValue, payload:payload||{}})}).then(x=>x.json());
    if(r.direct){ toast(t("message.direct_single_user_5b679129")+': '+targetValue); }
    else if(r.ok){ toast(t("message.proposal_registered_quorum_706eaae2")+' '+r.quorum+') — '+targetValue); }
    else { toast(t("message.error_ca00fccf")+': '+(r.error||r.detail||'')); }
    loadIncidents(); loadTools(); loadActions();
    return r;
  } catch(e){ toast(t("message.network_error_a40fae17")); return {ok:false}; }
}

async function voteAction(el){
  const hash = el.dataset.hash;
  try {
    const r = await fetch('/api/actions/vote', {method:'POST',
      headers:{'Content-Type':'application/json'}, body: JSON.stringify({proposal_hash:hash})}).then(x=>x.json());
    if(r.ok && r.executed){ toast(t("message.executed_6f17123e")+' — '+r.action_type+': '+r.target); }
    else if(r.ok){ toast(t("message.vote_recorded_c81d1bad")+' ('+r.vote_count+'/'+r.quorum+')'); }
    else { toast(t("message.error_ca00fccf")+': '+(r.error||r.detail||'')); }
    loadIncidents(); loadTools(); loadActions();
  } catch(e){ toast(t("message.network_error_a40fae17")); }
}

async function rehabilitate(el){
  const id = el.dataset.iid;
  await proposeAction('rehabilitate_incident', id, 'descuarentenar', {});
}

async function patchIncident(el){
  const id = el.dataset.iid;
  const mitigationValue = prompt(t("message.applied_mitigation_remove_the_threat_capab_e5791b71"), '');
  if(mitigationValue === null) return;
  await proposeAction('patch_rehabilitate_incident', id, 'parchear y quitar', {mitigation: mitigationValue});
}

async function quarantineIncident(id){
  const r = await fetch('/api/incidents/quarantine', {method:'POST',
    headers:{'Content-Type':'application/json'}, body: JSON.stringify({id, reason:'cuarentena manual'})}).then(x=>x.json());
  toast(r.ok ? t("message.in_quarantine_e7e9908c")+': '+id : t("message.error_ca00fccf")+': '+(r.error||''));
  loadIncidents();
}

async function deleteIncident(el){
  const id = el.dataset.iid;
  if(!confirm(t("message.permanently_delete_the_agent_of_this_incid_66266409")+id+t("message.this_action_is_terminal_7f9f6a4a"))) return;
  await proposeAction('delete_incident', id, 'eliminado por humano', {reason:'eliminado por humano'});
}

async function loadActions(){
  try {
    const r = await fetch('/api/actions').then(x=>x.json());
    const p = (r && r.pending) || [];
    if(!r || !r.available){ $('actions_wrap').innerHTML = '<span class="muted">'+t("message.memory_not_configured_084da00e")+'</span>'; return; }
    if(!p.length){ $('actions_wrap').innerHTML = '<span class="muted">'+t("message.no_pending_governed_actions_fbc8bc8e")+'</span>'; return; }
    const rows = p.map(a=>({ hash:a.proposal_hash, tipo:a.action_type, objetivo:a.target,
      propone:a.proposed_by||'', motivo:a.reason||'', votos:a.vote_count, quorum:a.quorum, estado:a.status||'' }));
    const meta = {
      title:'Acciones gobernadas', desc:'Acciones de seguridad propuestas que esperan quorum de validadores.',
      cols:[
        {key:'type', label:'acción', help:'Tipo de acción de seguridad.', filter:'text', w:'180px'},
        {key:'objetivo', label:'objetivo', help:'Incidente o herramienta sobre la que aplica.', filter:'text', w:'150px'},
        {key:'propone', label:'propone', help:'Quién propuso la acción.', filter:'text', w:'100px'},
        {key:'motivo', label:'motivo', help:'Por qué se propone.', filter:'text', w:'180px', fmt:v=>escTrunc(v,40)},
        {key:'votes', label:'votos', help:'Aprobaciones recibidas.', filter:'none', w:'80px', fmt:(v,row)=>`<b>${v}</b>/${row.quorum}`},
        {key:'status', label:'estado', help:'pendiente/aprobada.', filter:'select', w:'90px'},
        {key:'action', label:'acción', help:'Votar (un validador distinto del proponente).', filter:'none', w:'110px', fmt:(v,row)=> (canAct() && row.propone !== ME.username ? `<button data-hash="${esc(row.hash)}" data-action="voteAction">${t("message.vote_a032079b")}</button>` : '')},
      ]
    };
    mountTable('actions_wrap', meta, rows);
  } catch(e){ $('actions_wrap').innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>'; }
}

async function loadTools(){
  try {
    const r = await fetch('/api/tools').then(x=>x.json());
    const hs = r.tools || [];
    if(!hs.length){
      $('tools_wrap').innerHTML = '<span class="muted">'+t("message.no_tools_requested_when_an_agent_runs_soli_8177ff43")+'</span>';
      return;
    }
    const rows = hs.map(h=>({ id:h.id, estado:h.status, origen:h.origin||'', hash:h.hash_scan||'' }));
    mountTable('tools_wrap', TABLES.tools, rows);
  } catch(e){ $('tools_wrap').innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>'; }
}

async function toolAction(el){
  const id = el.dataset.tool; const actionValue = el.dataset.op;
  return _toolAction(id, actionValue);
}

async function _toolAction(id, actionValue, extra){
  // Actions that DEGRADE security → validator quorum (governed propose/execute).
  if(actionValue === 'approve_installation'){
    return proposeAction('approve_tool_installation', id, 'aprobar instalación', {});
  }
  if(actionValue === 'approve_wiring'){
    return proposeAction('approve_tool_wiring', id, 'aprobar cableado', {});
  }
  try {
    const r = await fetch('/api/tools/action', {method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify(Object.assign({tool_id:id, action: actionValue}, extra||{}))}).then(x=>x.json());
    toast(r.ok ? actionValue+' '+t("message.ok_2689367b") : t("message.error_ca00fccf")+': '+(r.error||r.detalle||''));
    loadTools();
  } catch(e){ toast(t("message.network_error_a40fae17")); }
}

function markInstalled(el){
  const id = el.dataset.tool;
  const path = prompt(t("message.path_of_the_installed_artifact_file_or_dir_2b40b486"), '');
  if (path === null || !path.trim()) return;
  const originValue = prompt(t("message.origin_internet_repo_privado_46efd9f6"), 'repo_privado');
  if (originValue === null) return;
  _toolAction(id, 'scan_install', {path: path.trim(), origin: originValue});
}

async function loadInventory(){
  try {
    const r = await fetch('/api/inventory').then(x=>x.json());
    const bs = r.binaries || [];
    const v = r.vulnerabilities || {};
    $('inv_hint').textContent = 'mathlib: '+ (r.mathlib_version||'—') +
      ' · '+t("message.python_packages_e4302554")+': '+ (r.python_package_count||0) +
      ' · '+t("message.broken_deps_92688b36")+': '+ ((v.broken_dependencies||[]).length) +
      ' · '+t("message.cve_scanner_dff1b4e2")+': '+ (v.cve_scanner||t("message.none_3f695d04"));
    const rows = bs.map(b=>({ nombre:b.name, disponible:b.available?'sí':'no', version:b.version||'' }));
    mountTable('inventory_wrap', TABLES.inventory, rows);
  } catch(e){ $('inventory_wrap').innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>'; }
}

async function generateManifest(){
  try {
    const r = await fetch('/api/inventory/manifest', {method:'POST'}).then(x=>x.json());
    toast(r.ok ? (t("message.manifest_f4a7768c")+': '+r.hash.slice(0,16)+'…') : (t("message.error_ca00fccf")+': '+(r.error||'')));
  } catch(e){ toast(t("message.network_error_a40fae17")); }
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
  const provenanceValue = $('llm_provider').value;
  const k = LLM_API_KEYS[provenanceValue] || null;
  const has = !!(k && k.set);
  const inp = $('llm_api_key');
  inp.value = '';                    // never carry a key between providers
  inp.disabled = has;                // prevents autofill from overwriting the saved key
  LLM_KEY_EDIT = !has;
  inp.placeholder = has ? '' : t("message.paste_api_key_empty_unchanged_829b4297");
  $('llm_key_saved').textContent = !has
    ? t("message.no_key_saved_for_prov_9de8817a").replace('{prov}', provenanceValue)
    : t("message.key_saved_for_prov_masked_6bdf61f2").replace('{prov}', provenanceValue).replace('{masked}', k.masked);
  $('llm_key_replace').style.display = has ? '' : 'none';
  $('llm_key_delete').style.display = has ? '' : 'none';
  $('llm_status').textContent = (provenanceValue && provenanceValue !== LLM_SAVED_PROVIDER)
    ? t("message.change_to_prov_not_saved_active_activo_3a097a2b").replace('{prov}', provenanceValue).replace('{activo}', LLM_SAVED_PROVIDER || '—')
    : t("message.active_prov_511f3f23").replace('{prov}', provenanceValue);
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
  const provenanceValue = $('llm_provider').value;
  if(!provenanceValue) return;
  fetch('/api/llm/key/delete', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({provider: provenanceValue})}).then(x=>x.json()).then(r=>{
      if(r.ok){ LLM_KEY_EDIT = true; applyLLMState(r.config); toast(t("message.configuration_saved_8f3abdc4")); }
      else { $('llm_status').textContent = r.error || t("message.error_ca00fccf"); }
    });
}

async function regenerateGatewayKey(){
  try {
    const r = await fetch('/api/llm/gateway_key/regenerate', {method:'POST'}).then(x=>x.json());
    if(r.ok && r.gateway_key){ toast(t("message.gateway_key_3621d288")+': '+r.gateway_key); loadLLMConfig(); }
    else { toast(r.error || t("message.error_ca00fccf")); }
  } catch(e){ toast(t("message.error_ca00fccf")); }
}

async function copyGatewayKey(){
  try {
    const r = await fetch('/api/llm/gateway_key').then(x=>x.json());
    if(!r.ok || !r.gateway_key){ toast(r.error || t("message.error_ca00fccf")); return; }
    const key = r.gateway_key;
    $('llm_gateway_key').textContent = key;   // reveal the key (visible/copyable)
    try {
      await navigator.clipboard.writeText(key);
      toast(t("message.key_copied_55a62ba6"));
    } catch(e){
      toast(t("message.copy_the_key_manually_32be71c8"));
    }
  } catch(e){ toast(t("message.error_ca00fccf")); }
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
      $('llm_free_count').textContent = FREE_MODELS.length + ' ' + t("message.models_4f305a92");
    } else {
      $('llm_free_count').textContent = r.error || t("message.error_ca00fccf");
    }
  } catch(e){ if(req === MODELS_REQ) $('llm_free_count').textContent = t("message.error_ca00fccf"); }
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
    const provenanceValue = r.provider || 'openrouter';
    const known = LLM_PRESETS.some(p => p.value === provenanceValue);
    $('llm_provider').innerHTML = LLM_PRESETS.map(p => `<option value="${p.value}">${p.label}</option>`).join('');
    $('llm_provider').value = known ? provenanceValue : 'custom';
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
    if(_am) _am.textContent = t("message.active_model_6e208e25") + ': ' + (r.model || '—') + (r.model_type ? ' (' + t('llm_type_' + r.model_type) + ')' : '');
    $('llm_gateway_url').textContent = (window.location.origin || 'https://localhost:8787') + '/v1';
    $('llm_gateway_key').textContent = r.gateway_key_set ? r.gateway_key_masked : t("message.not_set_44a3c190");
    $('btn_gateway_key').style.display = isAdmin() ? '' : 'none';
    $('btn_gateway_copy').style.display = isAdmin() ? '' : 'none';
    $('btn_llm_save').style.display = isAdmin() ? '' : 'none';
    $('btn_llm_test').style.display = canAct() ? '' : 'none';
  } catch(e){ $('llm_status').textContent = t("message.error_ca00fccf"); }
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
    toast(t("message.configuration_saved_8f3abdc4") + ': ' + saved + (savedType ? ' (' + savedType + ')' : ''));
    SAVED_LLM = { provider: r.config.provider || '', model: r.config.model || '', model_type: r.config.model_type || '', base_url: r.config.base_url || '' };
    applyLLMState(r.config);   // P0-A fix: update state with the server response (do not reload)
  } else { $('llm_status').textContent = r.error || t("message.error_ca00fccf"); }
}

async function testLLM(){
  const body = { base_url: $('llm_base_url').value.trim(), provider: $('llm_provider').value };
  const key = $('llm_api_key').value;
  if(key) body.api_key = key;
  $('llm_status').textContent = t("message.test_connection_6b676241") + '…';
  const r = await fetch('/api/llm/test', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(x=>x.json());
  $('llm_status').textContent = r.ok ? r.detalle : (r.error || t("message.error_ca00fccf"));
}

async function loadClarifications(){
  try {
    const r = await fetch('/api/chat/clarifications').then(x=>x.json());
    const box = $('clarif_box');
    if(!box) return;
    const list = (r && r.clarifications) || [];
    window._clarif_pending = list;
    if(!list.length){ box.innerHTML = ''; return; }
    box.innerHTML = '<div style="background:#4a1515;color:#ffd7d7;padding:8px 10px;border:1px solid #b33;border-radius:6px;font-size:12px">' +
      '⚠️ ' + list.length + ' clarificación(es) pendiente(s) (key revocada) ' +
      '<button data-action="resolveClarifications">Resolver</button>' +
      '</div>';
  } catch(e){}
}

async function resolveClarifications(el){
  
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
  loadClarifications();
}

async function loadMemoryDecisions(){
  const cardsEl = $('decisions_cards');
  const claimsEl = $('decisions_claims_wrap');
  const skillsEl = $('decisions_skills_wrap');
  if(!cardsEl || !claimsEl || !skillsEl) return;
  if(!canAct()){
    cardsEl.innerHTML = '';
    claimsEl.innerHTML = '<span class="muted">'+esc(t('user.role.viewer'))+'</span>';
    skillsEl.innerHTML = '';
    return;
  }
  try {
    const r = await fetch('/api/memory/decisions').then(x=>x.json());
    if(!r || !r.available){
      cardsEl.innerHTML = '';
      claimsEl.innerHTML = '<span class="muted">'+t("message.memory_not_configured_084da00e")+'</span>';
      skillsEl.innerHTML = '';
      return;
    }
    const c = r.counts || {};
    cardsEl.innerHTML = [
      ['claims', fmtInt(c.claims||0), 'chat:* pending promotion'],
      ['skills', fmtInt(c.skills||0), 'candidates pending ratification'],
      ['revocations', fmtInt(c.revocations||0), 'multi-sig quorum'],
      ['governed actions', fmtInt(c.governed_actions||0), 'security quorum'],
      ['quarantine', fmtInt(c.staging_pending||0), 'staging pending'],
    ].map(x=>`<div class="card"><div class="k">${esc(x[0])}</div><div class="v">${x[1]}</div><div class="s">${esc(x[2])}</div></div>`).join('');

    const claims = r.claims || [];
    if(!claims.length){
      claimsEl.innerHTML = '<span class="muted">No pending chat claims.</span>';
    } else {
      const claimRows = claims.map(cl=>({
        key: cl.key,
        scope: cl.scope,
        version: cl.version,
        value: cl.value,
        source: cl.fuente || '',
        author: cl.author || '',
        note: cl.newer_claim_version ? ('superseded by v'+cl.newer_claim_version) : (cl.conflicts_with ? ('conflicts v'+cl.conflicts_with) : ''),
        sha: cl.value_sha256,
      }));
      const claimMeta = {
        title:'Pending chat claims',
        desc:'Promote to canonical (bound to version + sha256(value)).',
        cols:[
          {key:'key', label:'key', help:'Fact key.', filter:'text', w:'200px'},
          {key:'scope', label:'scope', help:'privado / publico.', filter:'select', w:'85px'},
          {key:'value', label:'value', help:'Claimed value.', filter:'text', w:'240px', fmt:v=>escTrunc(v,50)},
          {key:'source', label:'source', help:'Claim origin.', filter:'select', w:'110px', fmt:v=>sourceCell(v)},
          {key:'author', label:'author', help:'Authenticated author.', filter:'text', w:'95px'},
          {key:'version', label:'v', help:'Claim version.', filter:'text', w:'50px'},
          {key:'note', label:'status', help:'Conflict or newer concurrent claim.', filter:'text', w:'140px'},
          {key:'action', label:'action', help:'Approve promotion (TOCTOU-bound).', filter:'none', w:'120px',
           fmt:(v,row)=>`<button data-action="promoteClaim" data-k="${esc(row.key)}" data-v="${Number(row.version)}" data-sha="${esc(row.sha)}">Promote</button>`},
        ]
      };
      mountTable('decisions_claims_wrap', claimMeta, claimRows);
    }

    const skills = r.skills || [];
    if(!skills.length){
      skillsEl.innerHTML = '<span class="muted">No pending skill candidates.</span>';
    } else {
      const skillRows = skills.map(sk=>({
        skill_id: sk.skill_id,
        version: sk.version,
        value: sk.value,
        source: sk.fuente || '',
        sha: sk.value_sha256,
        can_ratify: sk.can_ratify,
      }));
      const skillMeta = {
        title:'Pending skill candidates',
        desc:'Model-authored candidates awaiting admin ratification.',
        cols:[
          {key:'skill_id', label:'skill', help:'Candidate skill ID.', filter:'text', w:'180px'},
          {key:'value', label:'spec', help:'Candidate declaration.', filter:'text', w:'320px', fmt:v=>escTrunc(v,60)},
          {key:'source', label:'source', help:'Origin.', filter:'select', w:'100px', fmt:v=>sourceCell(v)},
          {key:'version', label:'v', help:'Candidate version.', filter:'text', w:'50px'},
          {key:'action', label:'action', help:'Ratify to canonical (admin).', filter:'none', w:'120px',
           fmt:(v,row)=> row.can_ratify ? `<button data-action="ratifySkill" data-sid="${esc(row.skill_id)}" data-v="${Number(row.version)}" data-sha="${esc(row.sha)}">Ratify</button>` : '<span class="muted">admin only</span>'},
        ]
      };
      mountTable('decisions_skills_wrap', skillMeta, skillRows);
    }
  } catch(e){
    claimsEl.innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>';
  }
}

async function promoteClaim(el){
  const key = el.dataset.k;
  const version = Number(el.dataset.v);
  const expected_value_hash = el.dataset.sha;
  try {
    const r = await fetch('/api/memory/promote', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({key, version, expected_value_hash})
    }).then(x=>x.json());
    if(r.ok){ toast('Promoted: '+key+' -> v'+r.version); }
    else { toast(t("message.error_ca00fccf")+': '+(r.error||r.detalle||'')); }
    loadMemoryDecisions(); loadMemory(); loadMemoryTimeline(); loadMemoryMutations();
  } catch(e){ toast(t("message.network_error_a40fae17")); }
}

async function ratifySkill(el){
  const skill_id = el.dataset.sid;
  const version = Number(el.dataset.v);
  const expected_value_hash = el.dataset.sha;
  try {
    const r = await fetch('/api/memory/ratify_skill', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({skill_id, version, expected_value_hash})
    }).then(x=>x.json());
    if(r.ok){ toast('Skill ratified: '+skill_id+' -> v'+r.version); }
    else { toast(t("message.error_ca00fccf")+': '+(r.error||r.detalle||'')); }
    loadMemoryDecisions(); loadSkills(); loadMemory(); loadMemoryTimeline(); loadMemoryMutations();
  } catch(e){ toast(t("message.network_error_a40fae17")); }
}

async function loadMemoryMutations(){
  const cardsEl = $('mutations_cards');
  const wrapEl = $('mutations_wrap');
  const stgEl = $('mutations_staging_wrap');
  if(!cardsEl || !wrapEl || !stgEl) return;
  if(!isAdmin()){
    cardsEl.innerHTML = '';
    wrapEl.innerHTML = '<span class="muted">Admin role required for full cross-user mutation ledger.</span>';
    stgEl.innerHTML = '';
    return;
  }
  try {
    const r = await fetch('/api/memory/mutations?limit=300').then(x=>x.json());
    if(!r || !r.available){
      cardsEl.innerHTML = '';
      wrapEl.innerHTML = '<span class="muted">'+t("message.memory_not_configured_084da00e")+'</span>';
      stgEl.innerHTML = '';
      return;
    }
    const lanes = r.by_lane || {};
    const laneCards = Object.entries(lanes).sort((a,b)=>b[1]-a[1]).map(
      ([ln, n])=>`<div class="card"><div class="k">${esc(ln)}</div><div class="v">${fmtInt(n)}</div><div class="s">mutations</div></div>`
    );
    cardsEl.innerHTML = laneCards.join('');
    const mutRows = (r.mutations || []).slice().reverse().map(m=>({
      seq: m.seq,
      ts: m.ts,
      lane: m.lane,
      op: m.op,
      key: m.key,
      version: m.version,
      source: m.fuente || '',
      value: m.value,
      evidence: m.evidence || {},
      hash: m.hash || '',
    }));
    const mutMeta = {
      title:'Mutations by authority lane',
      desc:'Every append-only facts_log transition classified by lane with cryptographic evidence.',
      cols:[
        {key:'seq', label:'seq', help:'Causal sequence.', filter:'none', w:'55px'},
        {key:'ts', label:'ts', help:'Timestamp.', filter:'text', w:'150px'},
        {key:'lane', label:'lane', help:'Authority lane (Carril 1, Carril 2, human, claim, revocation…).', filter:'select', w:'150px'},
        {key:'op', label:'op', help:'Operation.', filter:'select', w:'80px'},
        {key:'key', label:'key', help:'Fact key.', filter:'text', w:'180px'},
        {key:'version', label:'v', help:'Version.', filter:'text', w:'50px'},
        {key:'source', label:'source', help:'Source.', filter:'select', w:'120px', fmt:v=>sourceCell(v)},
        {key:'value', label:'value', help:'Value.', filter:'text', w:'200px', fmt:v=>escTrunc(v,40)},
        {key:'evidence', label:'evidence', help:'Proof/config/TOCTOU digest or human actor.', filter:'text', w:'200px', fmt:v=>escTrunc(v,44)},
        {key:'hash', label:'hash', help:'Chained I3 digest.', filter:'text', w:'120px', fmt:v=>esc(String(v).slice(0,14))+'…'},
      ]
    };
    mountTable('mutations_wrap', mutMeta, mutRows);

    const stg = r.staging || [];
    if(!stg.length){
      stgEl.innerHTML = '';
    } else {
      const stgRows = stg.map(s=>({
        seq: s.seq,
        status: s.status,
        key: s.key,
        source: s.fuente,
        kind: s.epistemic_kind,
        votes: '+'+s.votes_pos+' / -'+s.votes_neg,
        detail: s.reject_reason || (s.promoted_version ? ('promoted v'+s.promoted_version) : ''),
      }));
      const stgMeta = {
        title:'Quarantine / staging events',
        desc:'External ingestion & Lane 2 quarantine transitions.',
        cols:[
          {key:'seq', label:'seq', help:'Staging seq.', filter:'none', w:'55px'},
          {key:'status', label:'status', help:'pending / promoted / rejected.', filter:'select', w:'95px'},
          {key:'key', label:'key', help:'Staged key.', filter:'text', w:'190px'},
          {key:'source', label:'source', help:'Source.', filter:'select', w:'120px'},
          {key:'kind', label:'kind', help:'contingent / deducible.', filter:'select', w:'95px'},
          {key:'votes', label:'votes', help:'Quarantine votes (+1 / -1).', filter:'text', w:'90px'},
          {key:'detail', label:'resolution', help:'Promoted version or reject reason.', filter:'text', w:'200px'},
        ]
      };
      mountTable('mutations_staging_wrap', stgMeta, stgRows);
    }
  } catch(e){
    wrapEl.innerHTML = '<span class="muted">'+t("message.unavailable_a759af6e")+'</span>';
  }
}

async function refresh(){
  try {
    const me = await fetch('/api/me').then(x=>x.json());
    if(!me.ok){ showLogin(); return; }
    ME = me.user;
  } catch(e){ return; }
  await Promise.all([loadComponents(), loadObservability(), loadOverview(), loadModels(), loadLatency(), loadEvasion(), loadSkills(), loadMemory(), loadIncidents(), loadTools(), loadActions(), loadMemoryTimeline(), loadSocMemory(), loadRevocations(), loadDocuments(), loadMemoryDecisions(), loadMemoryMutations(), loadServices(), loadVmConfig(), loadEgress(), loadClarifications()]);
}

$('mem_q').addEventListener('input', ()=>loadMemory());
$('lg_pass').addEventListener('keydown', e=>{ if(e.key==='Enter') loginStep(); });
$('lg_code').addEventListener('keydown', e=>{ if(e.key==='Enter') loginFinish(); });
$('chat_input').addEventListener('keydown', e=>{ if(e.key==='Enter'){ e.preventDefault(); sendChat(); } });

applyI18n();
bootstrap();
