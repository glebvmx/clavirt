package httpserver

import (
	"net/http"
	"strings"
)

// Static assets only. Tenant data/effects use the unchanged authenticated /v1 API.
// This is reached only in explicit Project mode, before any staff/UI handler.
func serveTenantAssets(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path {
		return false
	}
	var body, kind string
	switch r.URL.Path {
	case "/tenant", "/tenant/":
		body, kind = tenantHTML, "text/html; charset=utf-8"
	case "/tenant/app.js":
		body, kind = tenantJS, "text/javascript; charset=utf-8"
	case "/tenant/style.css":
		body, kind = operatorCSS+tenantCSS, "text/css; charset=utf-8"
	default:
		return false
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(body))
	}
	return true
}

const tenantHTML = `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Clavirt — проект</title><link rel="stylesheet" href="/tenant/style.css"><script src="/tenant/app.js" defer></script></head>
<body><main><header><div><p class="eyebrow">CLAVIRT · ПРОЕКТ</p><h1 id="project-title">Ваша инфраструктура</h1><p id="identity" class="muted">Подключитесь с ключом проекта</p></div><button id="logout" class="subtle" hidden>Отключиться</button></header>
<form id="login" class="panel"><label>Ключ доступа проекта<input id="credential" type="password" autocomplete="off" required spellcheck="false"></label><button class="button">Подключиться</button><p class="muted">Ключ хранится только в памяти этой вкладки. После перезагрузки подключитесь снова с тем же ключом для проверки незавершённого запроса.</p></form>
<p id="notice" role="status" class="notice" hidden></p>
<section id="workspace" hidden><div class="toolbar"><button id="refresh" class="subtle">Обновить</button><button id="tenant-pg-nav" class="subtle" hidden>PostgreSQL</button></div><div id="quota" class="panel"></div>
<section id="pending" class="notice" hidden><h2>Исходный запрос</h2><p id="pending-text" role="status"></p><button id="reconcile" class="subtle">Проверить результат</button><button id="acknowledge" class="subtle" hidden>Завершить просмотр</button></section>
<section id="inventory"><div class="section-title"><h2>Виртуальные машины</h2></div><div id="vms" class="vm-grid"></div>
<div id="project-table" class="vm-table-panel" hidden><table class="vm-table" aria-label="Виртуальные машины">
<thead><tr><th scope="col">Имя</th><th scope="col">Состояние</th><th scope="col">IP-адрес</th><th scope="col">vCPU</th><th scope="col">Память</th><th scope="col">Действия</th></tr></thead>
<tbody id="project-rows"></tbody></table></div></section>
<section id="vm-detail" class="panel" hidden>
<button id="back-to-vms" type="button" class="subtle">Все виртуальные машины</button>
<div id="vm-detail-header"></div>
<nav aria-label="Разделы виртуальной машины" class="vm-actions">
<button id="vm-tab-overview" type="button" class="subtle" aria-pressed="true">Обзор</button>
<button id="vm-tab-operations" type="button" class="subtle" aria-pressed="false">Операции</button>
<button id="vm-tab-console" type="button" class="subtle" aria-pressed="false" hidden>Серийная консоль</button>
</nav>
<div id="vm-overview"></div>
<div id="vm-operation-history" hidden></div>
<div id="vm-console" hidden>
<div class="vm-actions"><button id="console-open" type="button" class="button">Подключиться</button><button id="console-close" type="button" class="subtle" hidden>Отключиться</button></div>
<p id="console-status" role="status" class="muted"></p>
<div class="console-frame"><div id="console-terminal"></div></div>
<p class="muted">Для входа используйте локальную учётную запись Linux. Перед отключением завершите сеанс в госте командой exit.</p>
</div>
</section>
<details id="create-section" class="panel"><summary>Создать виртуальную машину</summary><form id="create"><label>Имя<input id="name" required pattern="[a-z0-9]+(-[a-z0-9]+)*" maxlength="24" placeholder="web-01"></label><label id="subnet-field" hidden>Сеть<select id="subnet"></select></label><label id="ip-field">Адрес в сети проекта<input id="ip" required placeholder="10.50.11.20"></label><label>Образ<select id="image" required></select></label><div class="detail-grid"><label>vCPU<input id="vcpus" type="number" min="1" value="1" required></label><label>Память, MiB<input id="memory" type="number" min="1" value="512" required></label><label>OS, GiB<input id="disk" type="number" min="1" value="10" required></label><label>DATA, GiB<input id="data" type="number" min="0" value="1" required></label></div><label><span id="ssh-key-label">SSH-ключ Ed25519</span><textarea id="ssh-key" rows="3" required spellcheck="false" placeholder="ssh-ed25519 …"></textarea></label><label><input id="protect" type="checkbox" checked> Защитить DATA от quarantine</label><button id="create-button" class="button">Создать VM</button></form></details>
<section id="project-vpc" hidden><h2>VPC и подсети</h2>
<div id="project-networks" class="panel" aria-live="polite"></div>
<details class="panel"><summary>Создать сеть</summary><form id="network-create">
<label>Тип<select id="network-parent"><option value="">VPC</option></select></label>
<label>Имя<input name="name" required maxlength="63" pattern="[a-z0-9]+(-[a-z0-9]+)*"></label>
<label>IPv4 CIDR<input name="cidr" required placeholder="10.50.0.0/24"></label>

<button class="button">Создать</button></form></details></section>
<section id="project-ssh" hidden><h2>SSH-ключи</h2>
<p class="muted">Ключи для входа под именем <strong>ansible</strong> на ВМ проекта. Списком управляет Terraform.</p>
<div id="project-ssh-list" aria-live="polite"></div></section>
<section id="project-albs" hidden><h2>Балансировщики</h2><div id="project-alb-list" class="panel" aria-live="polite"></div></section>
<section id="project-postgresql" hidden><h2>PostgreSQL</h2>
<details id="pg-provision" class="panel" hidden><summary>Создать кластер</summary>
<form id="pg-create">
<label>Имя кластера<input name="name" required maxlength="63" pattern="[a-z0-9]+(-[a-z0-9]+)*"></label>
<label>VPC<select id="pg-vpc" required></select></label>
<label>Подсеть приложения<select id="pg-apps-subnet" required></select></label>
<label>Подсеть БД<select id="pg-db-subnet" required></select></label>
<label>SG приложения<select id="pg-apps-group" required></select></label>
<div class="detail-grid"><label>vCPU на участника<input name="vcpu" type="number" min="1" value="1" required></label>
<label>RAM, MiB на участника<input name="memory" type="number" min="1" value="512" required></label>
<label>DATA, GiB на участника<input name="disk" type="number" min="1" value="2" required></label></div>
<button type="submit" class="button">Запросить создание</button>
</form></details>
<div id="postgresql-clusters" class="panel" aria-live="polite"></div></section>
<section id="project-operations"><div class="section-title"><h2>Операции проекта</h2></div><div id="operations" class="panel"></div></section><section id="audit-section" hidden><div class="section-title"><h2>Журнал доступа</h2></div><div id="audit" class="panel"></div></section></section>
<dialog id="confirm-dialog"><form id="confirm-form"><h2 id="confirm-title"></h2><p id="confirm-prompt">Для подтверждения введите имя VM</p><input id="confirm-name" autocomplete="off" required><div class="dialog-buttons"><button id="cancel" type="button" class="subtle">Отмена</button><button id="confirm" class="button" disabled>Подтвердить</button></div></form></dialog>
<footer>Clavirt · Сохранённые DATA и лимиты не освобождаются автоматически после quarantine.</footer></main></body></html>`

const tenantCSS = `main{margin:0 auto;max-width:1120px;min-width:0}header>div,.panel,.vm-card{min-width:0;overflow-wrap:anywhere}input,select,textarea{min-width:0;width:100%}input[type=checkbox]{width:auto}textarea{font:inherit;color:var(--text);background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:12px;max-width:100%;resize:vertical}label:has(input[type=checkbox]){display:flex;align-items:center}pre{white-space:pre-wrap;overflow-wrap:anywhere}.vm-card{cursor:default}.vm-actions{display:flex;flex-wrap:wrap;gap:8px}summary{cursor:pointer}#create-section{margin-top:24px}dialog{max-width:calc(100vw - 32px)}[hidden]{display:none!important}
#workspace.portal>.toolbar:empty{display:none}
.portal #inventory>.section-title{display:flex;align-items:center;gap:10px;margin:24px 0 14px}.portal #inventory>.section-title h2{margin:0 auto 0 0}
.portal #create-section:not([open]){display:none}
#project-table{overflow-x:auto}#project-table table{min-width:850px}
.portal #quota{display:flex;align-items:baseline;flex-wrap:wrap;gap:6px 16px;padding:12px 16px}.portal #quota h2,.portal #quota p{font-size:14px;margin:0}.portal #quota small{flex-basis:100%;color:var(--muted)}
.portal #create-section{margin:16px 0;padding:12px 16px}
#project-table td{white-space:nowrap}#project-table .vm-name{border:0;padding:0;background:transparent;color:var(--accent)}.vm-state-progress{display:block}
.vm-detail-heading,.operation-heading{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.vm-summary{display:flex;align-items:baseline;flex-wrap:wrap;gap:8px 16px}.vm-name{font-weight:650;color:var(--text);text-decoration:underline;text-underline-offset:4px}.vm-name:hover{color:var(--accent)}.vm-state{font-weight:600}.vm-state-active{color:#8bd9aa}.vm-state-stopped{color:var(--muted)}.vm-state-progress{color:#efca82}#vm-detail h2{margin:0}#vm-detail nav{margin:18px 0;border-bottom:1px solid var(--border);padding-bottom:10px}#vm-detail nav [aria-pressed=true]{border-color:var(--accent)}.vm-specs{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(140px,100%),1fr));gap:12px;margin:20px 0}.vm-specs div{padding:12px;border:1px solid var(--border);border-radius:8px}.vm-specs dd{margin:6px 0 0;font-weight:600}.operation-row{border-top:1px solid var(--border);padding:12px 0}.operation-row:first-child{border-top:0}.operation-row p{margin:8px 0 0}.operation-meta{color:var(--muted);font-size:.875rem}#console-terminal{height:clamp(280px,55vh,620px)}.console-frame{min-width:0;overflow:hidden;background:#101317;border:1px solid var(--border);border-radius:8px;padding:8px}`

const projectDesktopCSS = `
.desktop-project{color-scheme:light;--bg:#f5f7fa;--panel:#fff;--text:#19283a;--muted:#526379;--border:#d8e0e9;--accent:#036e97;font-family:system-ui,sans-serif}
.desktop-project button,.desktop-project input,.desktop-project select{font-family:inherit}
.desktop-project main{max-width:none;margin:0 0 0 208px;padding:0 32px 32px}
.desktop-project main>header{background:#16283b;color:white;margin:0 -32px 28px;padding:12px 32px;align-items:center}
.desktop-project header>div{display:flex;align-items:center;gap:16px}.desktop-project header h1{font-size:19px;margin:0}.desktop-project header .eyebrow{display:none}.desktop-project header .muted{margin:0;color:#bdcbd8}
.desktop-project .project-sidebar{position:fixed;inset:0 auto 0 0;width:208px;background:#152537;padding:20px 12px;color:white}.project-brand{font-size:24px;font-weight:700;padding:0 12px 24px;color:#e6f6ff}
.project-sidebar nav{display:grid;gap:5px;margin:0}.project-sidebar button{font-size:14px;border:0;border-radius:6px;background:transparent;text-align:left;color:#d4e2ee;padding:10px 12px}.project-sidebar button[aria-current=page]{background:#22405c;color:#a1e6ff}
.desktop-project .button{color:white;background:#047ca3}.desktop-project button.subtle,.desktop-project input,.desktop-project select{background:#fff;color:var(--text);border-color:var(--border)}
.desktop-project .list-filters{display:flex;gap:10px;margin:12px 0}.list-filters input{max-width:320px}.list-filters select{max-width:190px}
.desktop-project .vm-table th{background:#edf2f7}.desktop-project .vm-table tr:hover{background:#f0f6fa}.desktop-project .vm-state{border-radius:12px;padding:3px 9px;background:#edf1f5;font-size:13px}.desktop-project .vm-state-active{color:#136944;background:#def5e8}.desktop-project .vm-state-progress{color:#805000}
.desktop-project #vm-detail{background:transparent;border:0;padding:0}.desktop-project #vm-overview{display:grid;grid-template-columns:minmax(0,2fr) minmax(180px,1fr);align-items:start;gap:16px}
.desktop-project .panel,.desktop-project .vm-table-panel{box-shadow:none}.desktop-project .notice{background:#eaf3fa}.desktop-project #vm-detail nav [aria-pressed=true]{color:var(--accent);border-color:var(--accent)}
#project-ssh-list{display:grid;gap:16px}#project-ssh h3{margin:0}#project-ssh details{margin-top:12px}#project-ssh summary{color:var(--accent)}#project-ssh code{user-select:all}
.desktop-project #vm-console:fullscreen{background:#101317;color:#e9eef4;padding:16px}.desktop-project #vm-console:fullscreen #console-terminal{height:calc(100vh - 180px)}`

const tenantJS = `'use strict';
(() => {
const $ = id => document.getElementById(id);
const sessionMode = location.pathname === '/ui/project';
let projectSection = 'inventory';
if (sessionMode) {
  $('workspace').classList.add('portal');
  const inventory = $('inventory');
  const title = inventory.querySelector('.section-title');
  const createToggle = document.createElement('button');
  createToggle.id = 'new-vm';
  createToggle.type = 'button';
  createToggle.className = 'button';
  createToggle.textContent = 'Создать ВМ';
  createToggle.setAttribute('aria-controls','create-section');
  createToggle.setAttribute('aria-expanded','false');
  createToggle.hidden = true;
  title.append(createToggle);
  const createSection = $('create-section');
  createSection.querySelector('summary').hidden = true;
  createSection.ontoggle = () => createToggle.setAttribute('aria-expanded',String(createSection.open));
  createToggle.onclick = () => {
    createSection.open = !createSection.open;
    if (createSection.open) $('name').focus();
  };
  title.after(createSection);
  $('vms').hidden = true;
  $('project-table').hidden = false;
}
let csrf = '', consoleEnabled = false;
let serialVM = '', serialID = '', serialAttempt = 0, serialTimer = 0, serialClient = null, serialResize = null;
let serialInput = '', serialRequest = false;
let token = '', meta = null, pending = null, corrupt = false, terminal = false, busy = false, choice = null;
const phases = {pending:'Ожидает',running:'Выполняется',blocked:'Заблокирована — требуется оператор',failed:'Ошибка',succeeded:'Завершена',resolved:'Разрешена'};
let vmList = [], vmDetails = null, history = [], vmHistory = [], historyCursor = '', selectedVM = '', selectedTab = 'overview', expandedOperation = '';
let currentView = false, retryTimer = 0, retryDelay = 3000, storageChanged = false, operatorNeeded = false;
const actionNames = {'grow-disk':'Увеличение системного диска',create:'Создание',start:'Запуск',stop:'Остановка',quarantine:'Карантин',retire:'Вывод из эксплуатации',project_network:'Изменение сети',resolve_power:'Разбор операции',promote:'Переключение primary',backup:'Резервное копирование',managed_postgresql_backup_request:'Резервное копирование',provision:'Создание кластера',managed_postgresql_create_request:'Создание кластера',restore:'Восстановление',managed_postgresql_restore_request:'Восстановление'};
const vmStates = {active:'Работает',stopped:'Остановлена',quarantined:'В карантине',unknown:'Состояние неизвестно'};
const progress = {'grow-disk':'Диск увеличивается…',create:'Создаётся…',start:'Запускается…',stop:'Останавливается…'};
const reasons = {usage:'Проверьте параметры запроса',policy_deny:'Действие запрещено политикой проекта',not_found:'Ресурс не найден',conflict:'Действие конфликтует с текущим состоянием',occ_conflict:'Состояние ВМ изменилось. Проверьте его перед следующим действием',data_protected:'Данные защищены',foreign_resource:'Ресурс вне проекта',ownership_failed:'Принадлежность ВМ не подтверждена',storage_full:'Недостаточно места',unavailable:'Сервис временно недоступен'};
const labels = {'grow-disk':'Увеличить диск',create:'Создать',start:'Запустить',stop:'Остановить',quarantine:'Quarantine',retire:'Отправить в карантин',network_create:'Создать сеть',egress_create:'Создать исходящий доступ',egress_update:'Изменить исходящий доступ',egress_delete:'Удалить исходящий доступ',network_update:'Изменить группы безопасности',promote:'Переключить primary',backup:'Запросить копию',provision:'Запросить создание',restore:'Запросить PITR'};
const isPostgreSQLAction = kind => kind === 'promote' || kind === 'backup' || kind === 'restore';
const isNetworkAction = kind => kind === 'network_create' || kind === 'network_update' || kind.startsWith('egress_');
const isProvision = kind => kind === 'provision';
const supported = () => !!(navigator.locks && crypto.randomUUID);
const key = () => 'clavirt-tenant-intent-v1:' + meta.authority_sha256 + ':' + meta.actor;
const writable = () => meta && ['operator','owner'].includes(meta.role) && supported() && !pending && !corrupt && !busy && (!sessionMode || currentView);
function notice(text) { $('notice').textContent = text; $('notice').hidden = !text; }
function text(tag, value, cls) { const n = document.createElement(tag); n.textContent = String(value); if (cls) n.className = cls; return n; }
function setBusy(value) {
  busy = value;
  for (const control of document.querySelectorAll('[data-project-section], .vm-name, #back-to-vms, #vm-tab-console')) {
    control.disabled = busy;
  }
  if (!busy && sessionMode) scheduleCheck();
  for (const id of ['logout','refresh','reconcile','acknowledge']) $(id).disabled = busy;
  $('login').querySelector('button').disabled = busy;
  for (const n of $('create').querySelectorAll('input,textarea,select,button')) n.disabled = !writable() || sessionMode && !projectNetworkAvailable;
  for (const n of document.querySelectorAll('#pg-create input, #pg-create select, #pg-create button, #network-create input, #network-create select, #network-create button, [data-network-rule]')) n.disabled = !writable();
  for (const n of document.querySelectorAll('[data-power]')) n.disabled = !writable() || n.dataset.refused === 'true';
  for (const n of document.querySelectorAll('[data-pg-promote], [data-pg-backup], [data-pg-restore]')) n.disabled = !writable() || n.dataset.refused === 'true';
}
async function api(method, path, body) {
  const controller = new AbortController(), timer = setTimeout(() => controller.abort(), path.endsWith('/promote') ? 120000 : 30000);
  try {
    const r = await fetch(sessionMode ? '/ui/api/project' + path.slice(3) : path, {method, headers:sessionMode ? {'X-CSRF-Token':csrf, 'Content-Type':'application/json'} : {Authorization:'Bearer ' + token, 'Content-Type':'application/json'}, body:body === undefined ? undefined : JSON.stringify(body), credentials:sessionMode ? 'same-origin' : 'omit', mode:'same-origin', redirect:'error', cache:'no-store', referrerPolicy:'no-referrer', signal:controller.signal});
    if (sessionMode && r.status === 401) { location.assign('/ui/login'); throw Error(); }
    return {code:r.status, body:await r.json()};
  } finally { clearTimeout(timer); }
}
function loadPending() {
  pending = null; corrupt = false; terminal = false;
  try {
    const raw = localStorage.getItem(key()); if (!raw) return;
    const p = JSON.parse(raw);
    const id = isPostgreSQLAction(p.kind) ? p.cluster_id : p.vm_id;
    if (p.schema !== 1 || p.authority !== meta.authority_sha256 || p.actor !== meta.actor || !Object.hasOwn(labels,p.kind) || !p.body || typeof p.body.client_token !== 'string' || !/^tenant-[a-f0-9-]{36}$/.test(p.body.client_token) || p.kind !== 'create' && p.kind !== 'network_create' && !isProvision(p.kind) && (typeof id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$/.test(id))) throw Error();
    pending = p;
  } catch (_) { corrupt = true; }
}
function pendingView(message) {
  $('pending').hidden = !pending && !corrupt;
  $('pending-text').textContent = corrupt ? 'Сохранённый запрос повреждён или недоступен. Новые операции заблокированы; обратитесь к оператору.' : message || (pending ? labels[pending.kind] + ': проверьте результат исходного запроса. Повторная отправка не выполняется.' : '');
  $('reconcile').hidden = corrupt || terminal; $('acknowledge').hidden = sessionMode || !terminal; setBusy(busy);
}
function postgreSQLReceipt(body) {
  if (/^pg-[a-f0-9]{32}$/.test(body.cluster_id || '')) return ' · Кластер ' + body.cluster_id;
  if (/^[0-9]{8}-[0-9]{6}F$/.test(body.backup_label || '')) return ' · Копия ' + body.backup_label;
  return '';
}
async function reconcile(observeDisk = false) {
  if (!pending || corrupt) { operatorNeeded = false; pendingView(); return; }
  terminal = false;
  operatorNeeded = false;
  const original = pending;
  pendingView('Проверяем результат исходного запроса…');
  const request = {op_type:pending.kind,request:pending.body};
  if (isPostgreSQLAction(pending.kind)) {
    request.op_type = {backup:'managed_postgresql_backup_request',promote:'managed_postgresql_promote',
      restore:'managed_postgresql_restore_request'}[pending.kind];
    request.cluster_id = pending.cluster_id;
  } else if (isProvision(pending.kind)) request.op_type = 'managed_postgresql_create_request';
  else if (pending.kind !== 'create') request.vm_id = pending.vm_id;
  try {
    const r = isNetworkAction(original.kind)
      ? await api('POST','/v1/project-network-intents/lookup',{client_token:original.body.client_token})
      : await api('POST','/v1/operations/lookup',request);
    if (r.code === 200 && r.body.operation) {
      if (observeDisk && original.kind === 'grow-disk' && ['running','blocked'].includes(r.body.operation.status)) {
        const path = '/v1/vms/' + encodeURIComponent(original.vm_id) + '/grow-disk';
        await api('POST',path,{...original.body,reconcile:'observe'});
        return reconcile();
      }
      const op = r.body.operation; terminal = ['succeeded','failed','resolved'].includes(op.status);
      operatorNeeded = op.status === 'blocked';
      let receipt = terminal ? postgreSQLReceipt(r.body) : '';
      if (pending.kind === 'grow-disk' && op.status === 'succeeded') {
        receipt = ' · ' + pending.body.size_gb + ' ГиБ. Проверьте раздел и файловую систему внутри ВМ.';
      }
      if (sessionMode && terminal) return {original, operation:op, receipt};
      pendingView(op.operation_id + ' · ' + (phases[op.status] || op.status) + receipt + (terminal ? '. Результат подтверждён; можно завершить просмотр.' : '. Запрос сохранён; новые действия заблокированы.'));
    } else if (r.code === 404 && r.body.intent_lookup_contract === 'v1' && r.body.error && r.body.error.code === 'not_found' && pending.known_refusal) {
      terminal = true;
      if (sessionMode) return {original, refusal:original.refusal_code || original.known_refusal};
      pendingView('Сервер подтвердил отказ (' + pending.known_refusal + ') и отсутствие исходной операции. Можно завершить просмотр.');
    } else pendingView('Результат пока не подтверждён. Запрос сохранён; проверьте снова с тем же ключом доступа.');
  } catch (_) { pendingView('Сервер недоступен или ответ потерян. Запрос сохранён; повторно проверьте результат.'); }
}
function displayName(name) {
  const prefix = 'p-' + meta.project_id + '--';
  return sessionMode && name.startsWith(prefix) && name.length > prefix.length ? name.slice(prefix.length) : name;
}
function vmActions(vm) {
  const actions = text('div','','vm-actions');
  if (sessionMode && !['operator','owner'].includes(meta.role)) return actions;
  const allowed = sessionMode
    ? (vm.state === 'stopped' ? ['start',...(!vm.data_protected && meta.vm_retirement_contract ? ['retire'] : [])] : vm.state === 'active' ? ['stop'] : [])
    : ['start','stop','quarantine'];
  for (const action of allowed) {
    const button = text('button',labels[action],'subtle');
    button.type = 'button';
    button.dataset.power = action;
    button.dataset.refused = String(vm.state === 'quarantined' || action === 'quarantine' && vm.data_protected);
    button.onclick = () => {
      const body = {expected_version:vm.version};
      if (action === 'retire') body.retirement_contract = meta.vm_retirement_contract;
      prepare(action,vm.vm_id,vm.name,body);
    };
    actions.append(button);
  }
  return actions;
}
function appendDiskGrowth(container, vm) {
  if (meta.os_disk_grow_contract !== 'v1-online' || meta.role === 'viewer' || vm.state !== 'active') return;
  const form = document.createElement('form');
  const label = text('label','Новый размер системного диска, ГиБ');
  const size = document.createElement('input');
  size.type = 'number';
  size.min = String(vm.disk_gb + 1);
  size.step = '1';
  size.required = true;
  const grow = text('button',labels['grow-disk'],'subtle');
  grow.type = 'submit';
  grow.dataset.power = 'grow-disk';
  label.append(size);
  form.append(label,grow);
  form.onsubmit = event => {
    event.preventDefault();
    const target = size.valueAsNumber;
    if (Number.isSafeInteger(target) && target > vm.disk_gb) {
      prepare('grow-disk',vm.vm_id,vm.name,{expected_version:vm.version,size_gb:target});
    }
  };
  container.append(form);
}
function vmState(vm) {
  const state = text('span',vmStates[vm.state] || 'Состояние неизвестно','vm-state vm-state-' + vm.state);
  if (pending && pending.vm_id === vm.vm_id) {
    state.append(text('small',operatorNeeded ? 'Требуется оператор' : progress[pending.kind] || 'Проверяем результат…','vm-state-progress'));
  }
  return state;
}
function openVM(id, tab = 'overview', operation = '') {
  if (busy) return;
  if (id !== selectedVM || tab !== 'console') leaveConsole();
  selectedVM = id;
  selectedTab = tab;
  vmDetails = null;
  vmHistory = [];
  historyCursor = '';
  expandedOperation = operation;
  renderPortal();
  if (id) void updatePortal();
}
function operationRow(op, includeVM) {
  const row = text('article','','operation-row');
  const vm = vmList.find(item => item.vm_id === op.vm_id);
  const action = actionNames[op.op_type] || op.op_type;
  const heading = text('div','','operation-heading');
  heading.append(text('strong',action + (includeVM && vm ? ' · ' + displayName(vm.name) : '')),
    text('span',phases[op.status] || op.status));
  if (Number.isFinite(op.created_at)) {
    const date = new Date(op.created_at * 1000);
    if (!Number.isNaN(date.getTime())) heading.append(text('time',date.toLocaleString('ru-RU'),'operation-meta'));
  }
  row.append(heading);
  if (op.error_code) row.append(text('p',reasons[op.error_code] || 'Код ошибки: ' + op.error_code));
  const details = text('details','');
  details.open = expandedOperation === op.operation_id;
  details.append(text('summary','Подробности'));
  if (op.stage) details.append(text('p','Этап: ' + op.stage));
  details.append(text('p',op.operation_id,'operation-meta'));
  row.append(details);
  return row;
}
function renderHistory(container, rows, includeVM) {
  container.replaceChildren(...rows.map(op => operationRow(op, includeVM)));
  if (!rows.length) container.append(text('p','Операций пока нет.','muted'));
}
function renderPortal() {
  const vm = vmList.find(item => item.vm_id === selectedVM);
  if (vm) projectSection = 'inventory';
  for (const link of document.querySelectorAll('[data-project-section]')) {
    link.setAttribute('aria-current',link.dataset.projectSection === projectSection ? 'page' : 'false');
  }
  $('quota').hidden = !!vm || projectSection !== 'quota';
  $('vm-detail').hidden = !vm;
  $('inventory').hidden = !!vm || projectSection !== 'inventory';
  if (vm || projectSection !== 'inventory') $('workspace').querySelector('.toolbar').append($('refresh'));
  else $('new-vm').before($('refresh'));
  $('project-operations').hidden = !!vm || projectSection !== 'project-operations';
  $('project-vpc').hidden = !!vm || projectSection !== 'project-vpc';
  $('project-albs').hidden = !!vm || projectSection !== 'project-albs';
  $('ssh-nav').hidden = meta.ssh_access_contract !== 'v1';
  $('project-ssh').hidden = !!vm || projectSection !== 'project-ssh' || $('ssh-nav').hidden;
  $('pg-nav').hidden = meta.managed_postgresql_contract !== 'v1';
  $('project-postgresql').hidden = !!vm || projectSection !== 'project-postgresql' || $('pg-nav').hidden;
  $('create-section').hidden = meta.role === 'viewer';
  $('new-vm').hidden = meta.role === 'viewer';
  const rows = $('project-rows');
  rows.replaceChildren();
  const query = $('vm-search').value.trim().toLowerCase();
  const matches = vmList.filter(item => (displayName(item.name) + ' ' + (item.ip || '')).toLowerCase().includes(query)
    && (!$('state-filter').value || item.state === $('state-filter').value));
  if (!matches.length) {
    const empty = text('td',vmList.length ? 'ВМ не найдены. ' : 'В этом проекте пока нет ВМ.','muted');
    if (vmList.length) {
      const reset = text('button','Сбросить фильтры','subtle');
      reset.onclick = () => { $('vm-search').value = ''; $('state-filter').value = ''; renderPortal(); };
      empty.append(reset);
    }
    empty.colSpan = 6;
    rows.insertRow().append(empty);
  }
  for (const item of matches) {
    const row = rows.insertRow();
    row.dataset.vm = item.vm_id;
    const name = text('button',displayName(item.name),'subtle vm-name');
    name.type = 'button';
    name.onclick = () => openVM(item.vm_id);
    row.insertCell().append(name);
    row.insertCell().append(vmState(item));
    row.insertCell().textContent = item.ip || 'Без адреса';
    row.insertCell().textContent = item.vcpus;
    row.insertCell().textContent = item.memory_mb + ' МиБ';
    row.insertCell().append(vmActions(item));
  }
  renderHistory($('operations'),history,true);
  if (vm) {
    const title = text('div','','vm-summary');
    title.append(text('h2',displayName(vm.name)),vmState(vm),text('span',vm.vcpus + ' vCPU · ' + vm.memory_mb + ' МиБ · ' + (vm.ip || 'Без адреса'),'muted'));
    const header = text('div','','vm-detail-heading');
    header.append(title,$('refresh'));
    const power = $('vm-power');
    power.replaceChildren(text('h3','Питание'),vmActions(vm));
    power.hidden = meta.role === 'viewer';
    $('vm-network').replaceChildren(text('h3','Сеть проекта'),text('p','IP-адрес: ' + (vm.ip || 'Без адреса')),
      text('p','Подсеть: ' + meta.network.cidr));
    $('vm-detail-header').replaceChildren(header);
    const grid = text('dl','','vm-specs');
    const dataSize = vmDetails && Number.isInteger(vmDetails.data_disk_gb) ? (vmDetails.data_disk_gb ? vmDetails.data_disk_gb + ' ГиБ' : 'Нет диска') : 'Размер недоступен';
    for (const [label,value] of [['CPU',vm.vcpus + ' vCPU'],['Память',vm.memory_mb + ' МиБ'],['Системный диск',vm.disk_gb + ' ГиБ'],['DATA',dataSize]]) {
      const block = text('div','');
      block.append(text('dt',label,'muted'),text('dd',value));
      grid.append(block);
    }
    const specs = $('vm-specifications');
    specs.replaceChildren(text('h3','Характеристики'),grid);
    appendDiskGrowth(specs,vm);
    if (vm.ip) specs.append(text('p','SSH: '),text('code','ssh <пользователь образа>@' + vm.ip));
    specs.append(text('p',vm.data_protected ? 'DATA защищены от помещения в карантин.' : 'DATA сохраняются при помещении в карантин.','muted'));
    const log = $('vm-operation-history');
    renderHistory(log,vmHistory,false);
    if (historyCursor) {
      const more = text('button','Показать ещё','subtle');
      more.type = 'button';
      more.onclick = async () => {
        if (busy) return;
        setBusy(true);
        try {
          await loadVMHistory(historyCursor);
          renderPortal();
        } catch (_) {
          notice('Не удалось загрузить историю ВМ.');
        } finally { setBusy(false); }
      };
      log.append(more);
    }
  }
  $('vm-tab-console').hidden = !consoleEnabled;
  $('console-open').disabled = vm?.state !== 'active' || serialRequest;
  for (const [tab,panel] of [['overview','vm-overview'],['operations','vm-operation-history'],['network','vm-network'],['console','vm-console']]) {
    $('vm-tab-' + tab).setAttribute('aria-pressed',String(tab === selectedTab));
    $(panel).hidden = tab !== selectedTab;
  }
  setBusy(busy);
}
const serialPath = id => '/v1/vms/' + encodeURIComponent(id) + '/console';
const serialBytes = value => Uint8Array.from(atob(value || ''), char => char.charCodeAt(0));
function serialStatus(message) {
  $('console-status').textContent = message;
}
function serialControls(connected) {
  $('console-open').hidden = connected;
  $('console-close').hidden = !connected;
  if (serialClient) serialClient.options.disableStdin = !connected;
}
function leaveConsole() {
  clearTimeout(serialTimer);
  serialAttempt++;
  const id = serialID, vm = serialVM;
  serialID = ''; serialVM = ''; serialInput = ''; serialRequest = false;
  if (serialResize) { serialResize.disconnect(); serialResize = null; }
  if (serialClient) { serialClient.dispose(); serialClient = null; }
  if (id) void api('POST',serialPath(vm),{action:'close',id}).catch(() => {});
  serialControls(false);
}
async function showConsole() {
  if (!selectedVM || !consoleEnabled || busy) return;
  if (serialVM === selectedVM && selectedTab === 'console') return;
  leaveConsole();
  serialVM = selectedVM;
  const attempt = serialAttempt;
  selectedTab = 'console';
  renderPortal();
  serialClient = new Terminal({fontSize:13,scrollback:1000,disableStdin:true,convertEol:true,
    theme:{background:'#101317',foreground:'#e7edf4'}});
  // Guest output cannot create hyperlinks or request clipboard access.
  serialClient.parser.registerOscHandler(8, () => true);
  serialClient.parser.registerOscHandler(52, () => true);
  const terminalPane = $('console-terminal');
  const fit = new FitAddon.FitAddon();
  serialClient.loadAddon(fit);
  serialClient.open(terminalPane);
  fit.fit();
  serialResize = new ResizeObserver(() => fit.fit());
  serialResize.observe(terminalPane);
  serialClient.onData(value => {
    if (!serialID || serialInput.length + value.length > 512) return;
    serialInput += value;
    if (!serialRequest) void exchangeConsole(attempt);
  });
  serialStatus('Загружаем вывод последовательного порта…');
  try {
    const response = await api('GET',serialPath(serialVM));
    if (attempt !== serialAttempt) return;
    if (response.code !== 200) throw Error();
    const data = serialBytes(response.body.output);
    if (data.length) serialClient.write(data);
    serialStatus(data.length ? (response.body.running ? 'Последние сообщения ВМ' : 'ВМ остановлена. Показан сохранённый вывод.') :
      'На последовательном порту пока нет сообщений.');
  } catch (_) {
    if (attempt === serialAttempt) serialStatus('Не удалось прочитать вывод последовательного порта.');
  }
}
async function exchangeConsole(attempt) {
  if (attempt !== serialAttempt || !serialID || serialRequest) return;
  clearTimeout(serialTimer);
  const id = serialID, vm = serialVM, input = serialInput;
  serialInput = '';
  serialRequest = true;
  try {
    const response = await api('POST',serialPath(vm),{action:'exchange',id,input});
    if (attempt !== serialAttempt || id !== serialID) return;
    if (response.code !== 200 || response.body.closed) throw Error();
    serialClient.write(serialBytes(response.body.output));
    serialTimer = setTimeout(() => { void exchangeConsole(attempt); },serialInput ? 0 : 250);
  } catch (_) {
    if (attempt === serialAttempt && id === serialID) {
      serialID = ''; serialInput = '';
      serialControls(false);
      serialStatus('Соединение с последовательным портом закрыто.');
      void api('POST',serialPath(vm),{action:'close',id}).catch(() => {});
    }
  } finally {
    if (attempt === serialAttempt) serialRequest = false;
  }
}
async function connectConsole() {
  if (!serialVM || serialID || serialRequest) return;
  const vm = serialVM, attempt = serialAttempt;
  serialRequest = true;
  $('console-open').disabled = true;
  serialStatus('Подключаемся…');
  try {
    const response = await api('POST',serialPath(vm),{action:'open'});
    if (attempt !== serialAttempt) {
      if (response.body.id) void api('POST',serialPath(vm),{action:'close',id:response.body.id}).catch(() => {});
      return;
    }
    if (response.code !== 200 || !response.body.id) {
      serialStatus(response.code === 409 ? 'Консоль занята или ВМ остановлена.' : 'Последовательный порт недоступен.');
      return;
    }
    serialID = response.body.id;
    serialControls(true);
    serialStatus('Подключено · ttyS0');
    serialClient.focus();
    serialTimer = setTimeout(() => { void exchangeConsole(attempt); },0);
  } catch (_) {
    if (attempt === serialAttempt) serialStatus('Не удалось подтвердить подключение.');
  } finally {
    if (attempt === serialAttempt) {
      serialRequest = false;
      $('console-open').disabled = false;
    }
  }
}
async function disconnectConsole() {
  if (!serialID) return;
  const id = serialID, vm = serialVM;
  serialAttempt++;
  clearTimeout(serialTimer);
  serialID = ''; serialInput = ''; serialRequest = false;
  serialControls(false);
  serialStatus('Отключено');
  try { await api('POST',serialPath(vm),{action:'close',id}); } catch (_) {}
}
function renderVMs(vms) {
  $('vms').replaceChildren();
  if (!vms.length) $('vms').append(text('p','В этом проекте пока нет VM.','muted'));
  for (const vm of vms) {
    const card = text('article','','vm-card'); card.dataset.vm = vm.vm_id;
    card.append(text('h3',vm.name),text('p',(vm.ip || 'Без адреса') + ' · ' + vm.state),text('small','Версия ' + vm.version + (vm.data_protected ? ' · DATA защищены' : ' · DATA сохраняются при quarantine')));
    card.append(vmActions(vm));
    appendDiskGrowth(card,vm);
    $('vms').append(card);
  }
}
// The dispatching tab already owns the lock. Other tabs can read the
// result and may clear only that exact record when the lock is free.
async function clearConfirmed(result, heldLock) {
  if (!result || !supported()) return;
  const storageKey = key();
  const clear = lock => {
    if (!lock || lock.name !== storageKey) return;
    loadPending();
    if (pending?.body.client_token !== result.original.body.client_token) return;
    localStorage.removeItem(storageKey);
    const op = result.operation;
    const vm = vmList.find(item => item.vm_id === (op?.vm_id || result.original.vm_id));
    const name = vm?.name || result.original.body.name || result.original.body.target_name;
    const subject = (actionNames[result.original.kind] || labels[result.original.kind]) + (name ? ' ' + displayName(name) : '');
    const message = op ? phases[op.status] + (op.error_code ? '. ' + (reasons[op.error_code] || op.error_code) : '') : (reasons[result.refusal] || 'В запросе отказано');
    notice(subject + ' · ' + message + ((isPostgreSQLAction(result.original.kind) || isProvision(result.original.kind)) && op ? ' · ' + op.operation_id : '') + (result.receipt || ''));
    if (vm && op && (op.status === 'failed' || op.status === 'resolved')) {
      const details = text('button','Подробнее','subtle');
      details.type = 'button';
      details.onclick = () => openVM(vm.vm_id,'operations',op.operation_id);
      $('notice').append(' ',details);
    }
    retryDelay = 3000;
  };
  if (heldLock) clear(heldLock);
  else await navigator.locks.request(storageKey,{ifAvailable:true},clear);
  loadPending();
  pendingView();
}
function scheduleCheck() {
  clearTimeout(retryTimer);
  if (!meta || busy) return;
  if (storageChanged) retryTimer = setTimeout(updatePortal,0);
  else if (pending && !operatorNeeded) retryTimer = setTimeout(updatePortal,retryDelay);
}
async function updatePortal(observeDisk = false) {
  if (!meta || busy) return;
  storageChanged = false;
  if (projectSection === 'project-ssh') $('project-ssh-list').replaceChildren(text('p','Загрузка SSH-ключей…','muted'));
  setBusy(true);
  try {
    await refresh(undefined,observeDisk);
    retryDelay = Math.min(retryDelay * 2,30000);
  } catch (_) {
    currentView = false;
    $('project-ssh-list').replaceChildren();
    notice('Не удалось обновить состояние проекта. Проверьте связь и обновите страницу.');
    retryDelay = Math.min(retryDelay * 2,30000);
  } finally { setBusy(false); }
}
async function loadVMHistory(cursor = '') {
  const query = new URLSearchParams({vm_id:selectedVM});
  if (cursor) query.set('cursor',cursor);
  const response = await api('GET','/v1/operations?' + query.toString());
  if (response.code !== 200 || !Array.isArray(response.body.operations)) throw Error();
  const rows = response.body.operations;
  vmHistory = cursor ? [...vmHistory,...rows] : rows;
  historyCursor = response.body.next_cursor || '';
}
let pgNetworks = [], projectNetworks = [], projectNetworkAvailable = false;
function fillPGSelect(id, choices) {
  const field = $(id), selected = field.value;
  field.replaceChildren(...choices.map(([value, label]) => {
    const option = text('option',label);
    option.value = value;
    return option;
  }));
  if (choices.some(([value]) => value === selected)) field.value = selected;
}
function renderPGNetwork() {
  const vpc = pgNetworks.find(item => item.id === $('pg-vpc').value);
  const subnets = pgNetworks.filter(item => item.vpc_id && item.vpc_id === vpc?.id).map(item => [item.id,item.name || item.id]);
  fillPGSelect('pg-apps-subnet',subnets);
  fillPGSelect('pg-db-subnet',subnets.filter(([id]) => id !== $('pg-apps-subnet').value));
  const groups = vpc?.groups || vpc?.security_groups?.groups?.map(group => group.name) || [];
  fillPGSelect('pg-apps-group',groups.map(group => [group,group]));
}
function syncSubnetAddress() {
  const automatic = sessionMode && !!$('subnet').value;
  $('ip-field').hidden = automatic;
  $('ip').required = !automatic;
}
function egressEditor(vpc, gateway, row) {
  const details = text('details',''), form = text('form','');
  const kind = gateway ? 'NAT Gateway' : 'группу исходящего доступа';
  details.append(text('summary',row ? 'Изменить ' + row.name : 'Создать ' + kind),form);
  const field = (title,node) => {
    node.dataset.networkRule = '';
    const label = text('label',title);
    label.append(node); form.append(label);
    return node;
  };
  const name = field('Имя',document.createElement('input'));
  name.required = true; name.maxLength = 63; name.value = row?.name || '';
  const subnets = projectNetworks.filter(n => n.vpc_id === vpc.id);
  const choices = gateway ? subnets.map(n => [n.id,n.name + ' · ' + n.cidr]) :
    vmList.filter(vm => subnets.some(n => n.id === vm.subnet_id)).map(vm => [vm.vm_id,displayName(vm.name)]);
  const select = (title,ids = []) => {
    const list = field(title,document.createElement('select'));
    list.multiple = true;
    // Do not silently drop existing members absent from this inventory page.
    const options = new Map(choices);
    for (const id of ids) if (!options.has(id)) options.set(id,'Вне списка');
    for (const [id,label] of options) list.add(new Option(label + ' · ' + id,id,false,ids.includes(id)));
    return list;
  };
  const members = select(gateway ? 'Подсети' : 'ВМ группы',gateway ? row?.subnet_ids : row?.vm_ids);
  members.required = true;
  let peers, rules;
  if (!gateway) {
    peers = select('ВМ назначения для правил peer',row?.peer_vm_ids);
    rules = field('Исходящие правила (JSON)',document.createElement('textarea'));
    rules.rows = 6; rules.required = true;
    rules.value = JSON.stringify(row?.egress || [],null,2);
    form.append(text('p','Цель internet или dns, протокол tcp или udp. Для ВМ назначения укажите peer и tcp. Пример: [{"target":"dns","protocol":"udp","ports":[53]}]','muted'));
  }
  const path = (gateway ? '/v1/project-nat-gateways' : '/v1/project-security-groups') +
    (row ? '/' + encodeURIComponent(row.id) : '');
  const base = {vpc_id:vpc.id,expected_version:row ? row.version : 0};
  const save = text('button',row ? 'Сохранить изменения' : 'Создать','button');
  save.dataset.networkRule = ''; form.append(save);
  const ids = list => Array.from(list.selectedOptions, option => option.value);
  form.onsubmit = event => {
    event.preventDefault();
    if (!writable()) return;
    const body = {...base,name:name.value.trim()};
    if (gateway) body.subnet_ids = ids(members);
    else {
      body.vm_ids = ids(members);
      if (peers.selectedOptions.length) body.peer_vm_ids = ids(peers);
      try { body.egress = JSON.parse(rules.value); }
      catch (_) { notice('Проверьте формат JSON.'); return; }
      if (!Array.isArray(body.egress) || !body.egress.length) { notice('Укажите список исходящих правил.'); return; }
    }
    prepare(row ? 'egress_update' : 'egress_create',row?.id || vpc.id,body.name,body,path);
  };
  if (row) {
    const remove = text('button','Удалить ' + row.name,'subtle');
    remove.type = 'button'; remove.dataset.networkRule = '';
    remove.onclick = () => prepare('egress_delete',row.id,row.name,base,path);
    form.append(remove);
  }
  return details;
}
async function loadProjectNetworks() {
  projectNetworks = [];
  projectNetworkAvailable = false;
  const result = await api('GET','/v1/project-networks');
  const rows = $('project-networks');
  if (result.code !== 200 || !Array.isArray(result.body.networks)) {
    rows.replaceChildren(text('p','Сети проекта недоступны.','muted'));
    return;
  }
  projectNetworkAvailable = true;
  projectNetworks = result.body.networks;
  const networks = projectNetworks;
  const vpcs = networks.filter(network => !network.vpc_id);
  fillPGSelect('subnet',[['','Основная сеть проекта'],...networks.filter(network => network.vpc_id && meta.subnet_create_contract === 'v1-closed').map(network => [network.id,network.name + ' · ' + network.cidr])]);
  $('subnet-field').hidden = $('subnet').options.length === 1;
  syncSubnetAddress();
  if (projectSection !== 'project-vpc') return;
  fillPGSelect('network-parent',[['','VPC'],...vpcs.map(vpc => [vpc.id,'Подсеть в ' + vpc.name])]);
  rows.replaceChildren();
  if (!vpcs.length) rows.append(text('p','В проекте пока нет VPC.','muted'));
  for (const vpc of vpcs) {
    const entry = text('article','','operation-row');
    entry.append(text('h3',vpc.name),text('p',vpc.cidr + ' · ' + vpc.id));
    for (const subnet of networks.filter(network => network.vpc_id === vpc.id)) {
      entry.append(text('p',subnet.name + ' · ' + subnet.cidr + ' · ' + subnet.id));
    }
    const egress = vpc.egress_resources || [];
    const nat = egress.find(r => r.kind === 'nat_gateway');
    entry.append(text('h4', 'Исходящий доступ'), text('p', nat
      ? 'NAT Gateway · ' + nat.name + ' · ' + nat.subnet_ids.map(id => networks.find(n => n.id === id)?.name || id).join(', ')
      : 'NAT выключен'));
    for (const group of egress.filter(r => r.kind === 'security_group')) {
      const rules = group.egress.map(rule => rule.target + ' ' + rule.protocol.toUpperCase() + ' ' + rule.ports.join(', '));
      entry.append(text('p',group.name + ' · ' + rules.join(' · ')));
      for (const id of group.vm_ids) {
        const vm = vmList.find(row => row.vm_id === id);
        if (group.peer_vm_ids?.length) {
          entry.append(text('p',(vm?.name || id) + ' → ' + group.peer_vm_ids.map(key => vmList.find(row => row.vm_id === key)?.name || key).join(', ')));
          continue;
        }
        const active = vm && vm.state === 'active' && nat?.subnet_ids.includes(vm.subnet_id);
        entry.append(text('p',(vm?.name || id) + ' · ' + (active ? 'Подключено к шлюзу' : 'Нет активной привязки')));
      }
    }
    if (sessionMode && meta.role === 'operator') {
      entry.append(egressEditor(vpc,true,nat));
      for (const group of egress.filter(r => r.kind === 'security_group')) entry.append(egressEditor(vpc,false,group));
      entry.append(egressEditor(vpc,false));
    }
    const details = text('details',''), form = text('form',''), label = text('label','Правила групп безопасности (JSON)');
    const editor = document.createElement('textarea');
    editor.rows = 8;
    const policy = vpc.security_groups || {groups:[],members:[]};
    editor.value = JSON.stringify(policy.groups,null,2);
    editor.dataset.networkRule = '';
    const submit = text('button','Сохранить правила','button');
    submit.dataset.networkRule = '';
    label.append(editor);
    form.append(label,submit);
    form.onsubmit = event => {
      event.preventDefault();
      if (!writable()) return;
      let groups;
      try { groups = JSON.parse(editor.value); }
      catch (_) { notice('Проверьте формат JSON.'); return; }
      if (!Array.isArray(groups)) { notice('Укажите список групп.'); return; }
      prepare('network_update',vpc.id,vpc.name,{expected_version:vpc.version,name:vpc.name,
        cidr:vpc.cidr,security_groups:{groups,members:policy.members}});
    };
    details.append(text('summary','Группы безопасности'),form);
    entry.append(details);
    rows.append(entry);
  }
}
async function loadProjectSSH() {
  const list = $('project-ssh-list');
  const response = await api('GET','/v1/project-ssh-access').catch(() => null);
  if (response?.code !== 200 || !Array.isArray(response.body?.keys)) {
    list.replaceChildren(text('p','Не удалось загрузить SSH-ключи. Нажмите «Обновить».','muted'));
    return;
  }
  list.replaceChildren();
  if (!response.body.keys.length) list.append(text('p','В проекте нет закреплённых SSH-ключей.','muted'));
  for (const key of response.body.keys) {
    const card = text('article','','panel');
    const header = text('div','','vm-detail-heading');
    const copy = text('button','Скопировать ключ','subtle');
    copy.setAttribute('aria-label','Скопировать ключ ' + key.name);
    const details = document.createElement('details');
    details.append(text('summary','Публичный ключ'),text('code',key.public_key));
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(key.public_key);
        copy.textContent = 'Скопировано';
        setTimeout(() => {copy.textContent = 'Скопировать ключ';},2000);
      } catch (_) {
        details.open = true;
        copy.textContent = 'Скопируйте ключ вручную';
      }
    };
    header.append(text('h3',key.name),copy);
    card.append(header,text('code',key.fingerprint,'muted'),details);
    list.append(card);
  }
}
async function loadProjectALBs() {
  const list = $('project-alb-list');
  list.replaceChildren(text('p','Загрузка балансировщиков…','muted'));
  const response = await api('GET','/v1/project-albs').catch(() => null);
  if (response?.code !== 200 || !Array.isArray(response.body.albs)) {
    list.replaceChildren(text('p','Не удалось загрузить балансировщики.','muted'));
    return;
  }
  const nameOf = id => {
    const vm = vmList.find(item => item.vm_id === id);
    return vm ? displayName(vm.name) : id;
  };
  list.replaceChildren();
  if (!response.body.albs.length) list.append(text('p','В этом проекте пока нет балансировщиков.','muted'));
  for (const balancer of response.body.albs) {
    const spec = balancer.spec || {};
    const vpc = projectNetworks.find(network => network.id === spec.vpc_id);
    const row = text('article','','operation-row');
    row.append(text('h3',balancer.name),text('p','Адрес: ' + balancer.frontend_ip));
    if (vpc || spec.vpc_id) row.append(text('p','VPC: ' + (vpc?.name || spec.vpc_id)));
    if (spec.proxy_vm_id) row.append(text('p','Прокси: ' + nameOf(spec.proxy_vm_id)));
    const routes = text('ul','');
    const target = item => nameOf(item.vm_id) + ':' + item.port;
    for (const route of spec.http_routes || []) {
      routes.append(text('li','HTTPS ' + route.hostname + (route.path_prefix || '/') + ' → ' + route.targets.map(target).join(', ')));
    }
    if (spec.git_ssh) routes.append(text('li','Git SSH → ' + target(spec.git_ssh)));
    if (routes.childElementCount) row.append(text('h4','Маршруты'),routes);
    list.append(row);
  }
}
async function loadPostgreSQL() {
  $('pg-provision').hidden = true;
  if (meta.managed_postgresql_provision_contract === 'v1' && ['operator','owner'].includes(meta.role)) {
    const networks = await api('GET','/v1/project-networks');
    if (networks.code === 200 && Array.isArray(networks.body.networks)) {
      pgNetworks = networks.body.networks;
      fillPGSelect('pg-vpc',pgNetworks.filter(item => !item.vpc_id).map(item => [item.id,item.name || item.id]));
      renderPGNetwork();
      $('pg-provision').hidden = !$('pg-db-subnet').options.length || !$('pg-apps-group').options.length;
    }
  }
  const container = $('postgresql-clusters');
  const reply = await api('GET','/v1/project-postgresql');
  if (reply.code !== 200 || !Array.isArray(reply.body.clusters)) {
    container.replaceChildren(text('p','Список кластеров недоступен.','muted'));
    return;
  }
  const rows = [];
  for (const cluster of reply.body.clusters) {
    const base = '/v1/project-managed-postgresql/' + encodeURIComponent(cluster.id);
    const status = await api('GET',base + '/status');
    const health = status.code === 200 && status.body.cluster?.id === cluster.id && status.body.cluster.version === cluster.version ? status.body.health : null;
    const row = text('article','','operation-row');
    row.append(text('h3',cluster.name),text('p',cluster.id,'operation-meta'),
      text('p','Endpoint ' + cluster.spec.write_ip + ':5432'),
      text('p','VPC ' + cluster.spec.vpc_id + ' · SG приложения ' + cluster.spec.apps_group));
    const events = text('details','');
    events.append(text('summary','События кластера'));
    events.addEventListener('toggle', async () => {
      if (!events.open || events.children.length > 1) return;
      const list = text('div','');
      list.append(text('p','Загрузка событий…','muted'));
      events.append(list);
      try {
        const detail = await api('GET','/v1/project-postgresql/' + encodeURIComponent(cluster.id));
        if (detail.code !== 200 || detail.body.cluster?.id !== cluster.id || !Array.isArray(detail.body.operations)) throw Error();
        list.replaceChildren();
        if (!detail.body.operations.length) list.append(text('p','Событий пока нет.','muted'));
        for (const event of detail.body.operations) {
          const name = event.op_type === 'project_managed_postgresql' ? 'Создание кластера' :
            actionNames[event.op_type] || 'Изменение кластера';
          const time = new Date(event.created_at * 1000).toLocaleString('ru-RU');
          list.append(text('p',name + ' · ' + (phases[event.status] || event.status) + ' · ' + event.operation_id + ' · ' + time));
        }
      } catch (_) {
        list.replaceChildren(text('p','Журнал недоступен. Откройте события повторно.','muted'));
        events.addEventListener('toggle', () => list.remove(), {once:true});
      }
    });
    row.append(events);
    if (health) {
      row.append(text('p',cluster.spec.primary_vm_id + ' · ' + health.primary_role),text('p',cluster.spec.standby_vm_id + ' · ' + health.standby_role));
      row.append(text('p',Number.isSafeInteger(health.replay_lag_bytes) ? 'Задержка репликации ' + health.replay_lag_bytes.toLocaleString('ru-RU') + ' Б' : 'Задержка репликации не подтверждена','muted'));
    } else row.append(text('p','Состояние участников не подтверждено.','muted'));
    const backup = health?.backup;
    const lastBackup = Number.isSafeInteger(backup?.last_backup_at) ?
      new Date(backup.last_backup_at * 1000).toLocaleString('ru-RU') : 'нет подтверждения';
    row.append(text('p','Последняя успешная копия · ' + lastBackup,'operation-meta'));
    if (backup?.operation_id) row.append(text('p','Операция копии · ' + backup.operation_id,'operation-meta'));
    const wal = backup?.first_wal && backup?.last_wal ?
      backup.first_wal + ' — ' + backup.last_wal : 'нет подтверждения';
    row.append(text('p','Диапазон архива WAL для PITR · ' + wal,'operation-meta'));
    const windowVerified = Number.isSafeInteger(backup?.pitr_from) && Number.isSafeInteger(backup?.pitr_through) &&
      backup.pitr_from < backup.pitr_through;
    if (windowVerified) {
      row.append(text('p','Доступный интервал PITR · ' + new Date(backup.pitr_from * 1000).toISOString() +
        ' — ' + new Date(backup.pitr_through * 1000).toISOString(),'operation-meta'));
    }
    const button = text('button',labels.promote,'subtle');
    button.type = 'button';
    button.dataset.pgPromote = cluster.id;
    button.dataset.refused = String(health?.primary_role !== 'primary' || health?.standby_role !== 'standby' || !Number.isSafeInteger(health.replay_lag_bytes));
    button.disabled = !writable() || button.dataset.refused === 'true';
    button.onclick = () => prepare('promote',cluster.id,cluster.name,{expected_version:cluster.version,vpc_id:cluster.spec.vpc_id,
      source_vm_id:cluster.spec.primary_vm_id,target_vm_id:cluster.spec.standby_vm_id});
    row.append(button);
    if (meta.managed_postgresql_backup_contract === 'v1') {
      const request = text('button',labels.backup,'subtle');
      request.type = 'button';
      request.dataset.pgBackup = cluster.id;
      request.disabled = !writable();
      request.onclick = () => prepare('backup',cluster.id,cluster.name,{expected_version:cluster.version,vpc_id:cluster.spec.vpc_id});
      row.append(request);
    }
    if (meta.managed_postgresql_restore_contract === 'v1' && windowVerified) {
      const details = text('details',''), form = text('form','');
      details.append(text('summary','Восстановить в новый кластер'),form);
      const time = document.createElement('input'), name = document.createElement('input');
      time.type = 'datetime-local'; time.step = '1'; time.required = true;
      name.required = true; name.maxLength = 63; name.pattern = '[a-z0-9]+(-[a-z0-9]+)*';
      const timeLabel = text('label','Момент восстановления по времени браузера');
      const nameLabel = text('label','Имя нового кластера'); timeLabel.append(time); nameLabel.append(name);
      const request = text('button',labels.restore,'button'); request.type = 'submit';
      for (const control of [time,name,request]) {control.dataset.pgRestore = cluster.id; control.disabled = !writable();}
      form.append(timeLabel,nameLabel,request);
      form.onsubmit = event => {
        event.preventDefault();
        if (!writable()) return;
        const point = new Date(time.value);
        if (point.getTime() < backup.pitr_from * 1000 || point.getTime() > backup.pitr_through * 1000) {
          notice('Выберите момент в доступном интервале PITR.');
          return;
        }
        prepare('restore',cluster.id,name.value,{expected_version:cluster.version,vpc_id:cluster.spec.vpc_id,
          target_name:name.value,restore_at:point.toISOString()});
      };
      row.append(details);
    }
    rows.push(row);
  }
  container.replaceChildren(...(rows.length ? rows : [text('p','В проекте пока нет кластеров PostgreSQL.','muted')]));
}
async function refresh(heldLock, observeDisk = false) {
  const r = await api('GET','/v1/project'); if (r.code !== 200 || !meta || r.body.authority_sha256 !== meta.authority_sha256 || r.body.actor !== meta.actor || r.body.role !== meta.role) throw Error();
  meta = r.body;
  let result;
  if (sessionMode) {
    loadPending();
    result = await reconcile(observeDisk);
  }
  const [vms,ops] = await Promise.all([api('GET','/v1/vms'),api('GET','/v1/operations')]);
  if (vms.code !== 200 || ops.code !== 200) throw Error();
  $('quota').replaceChildren(text('h2','Лимиты проекта'),text('p','VM ' + meta.usage.reserved_vm_slots + '/' + meta.limits.vm_slots + ' · vCPU ' + meta.usage.reserved_vcpus + '/' + meta.limits.vcpus + ' · память ' + meta.usage.reserved_memory_mb + '/' + meta.limits.memory_mb + ' MiB · диски ' + meta.usage.reserved_disk_gb + '/' + meta.limits.disk_gb + ' GiB'),text('small','Сеть ' + meta.network.cidr + '. Сохранённые ресурсы учитываются в лимите.'));
  if (sessionMode) {
    vmList = vms.body.vms.filter(vm => vm.state !== 'destroyed');
    history = ops.body.operations;
    if (result?.operation && !history.some(op => op.operation_id === result.operation.operation_id)) {
      history = [result.operation,...history];
    }
    if (selectedVM && !vmDetails && vmList.some(vm => vm.vm_id === selectedVM)) {
      const details = await api('GET','/v1/vms/' + encodeURIComponent(selectedVM));
      if (details.code === 200 && details.body.vm?.vm_id === selectedVM) vmDetails = details.body.vm;
    }
    if (selectedVM && selectedTab === 'operations') await loadVMHistory();
    await loadProjectNetworks();
    if (projectSection === 'project-ssh') {
      if (meta.ssh_access_contract === 'v1') await loadProjectSSH();
      else projectSection = 'inventory';
    }
    if (projectSection === 'project-albs') await loadProjectALBs();
    if (projectSection === 'project-postgresql' && meta.managed_postgresql_contract === 'v1') await loadPostgreSQL();
    if (result) await clearConfirmed(result, heldLock);
    currentView = true;
    renderPortal();
  } else {
    renderVMs(vms.body.vms);
    renderHistory($('operations'),ops.body.operations,true);
    const canViewPostgreSQL = meta.managed_postgresql_contract === 'v1';
    const showPostgreSQL = canViewPostgreSQL && projectSection === 'project-postgresql';
    $('tenant-pg-nav').hidden = !canViewPostgreSQL;
    $('tenant-pg-nav').textContent = showPostgreSQL ? 'Виртуальные машины' : 'PostgreSQL';
    $('inventory').hidden = showPostgreSQL;
    $('create-section').hidden = showPostgreSQL || meta.role === 'viewer';
    $('project-postgresql').hidden = !showPostgreSQL;
    if (showPostgreSQL) await loadPostgreSQL();
  }
  $('audit-section').hidden = sessionMode || meta.role !== 'owner';
  if (!sessionMode && meta.role === 'owner') {
    const a = await api('GET','/v1/project/audit'); if (a.code !== 200) throw Error();
    $('audit').replaceChildren(); for (const row of a.body.audit) $('audit').append(text('p',row.actor + ' · ' + row.action + ' · ' + (row.http_status || 'Ожидает завершения')));
  } else $('audit').replaceChildren();
  if (!sessionMode) { loadPending(); await reconcile(); setBusy(busy); }
}
function disconnect() {
  if (serialVM) leaveConsole();
  clearTimeout(retryTimer);
  vmList = []; vmDetails = null; history = []; vmHistory = []; historyCursor = '';
  selectedVM = ''; selectedTab = 'overview'; expandedOperation = '';
  currentView = false; retryDelay = 3000; storageChanged = false; operatorNeeded = false;
  token = ''; meta = null; pending = null; corrupt = false; terminal = false; choice = null;
  $('credential').value = ''; $('login').hidden = sessionMode; $('workspace').hidden = true; $('logout').hidden = true; $('project-title').textContent = 'Ваша инфраструктура'; $('identity').textContent = sessionMode ? 'Подключение к проекту' : 'Подключитесь с ключом проекта';
  for (const id of ['vms','project-rows','operations','audit','quota','postgresql-clusters','project-ssh-list']) $(id).replaceChildren();
  $('create').reset(); $('image').replaceChildren(); $('confirm-dialog').close(); notice('');
}
function prepare(kind,vm_id,name,body,egressPath) {
  if (!writable()) return;
  const shown = egressPath ? name : displayName(name);
  $('confirm-prompt').textContent = (isPostgreSQLAction(kind) || isProvision(kind)) ? 'Для подтверждения введите имя кластера' : egressPath ? 'Для подтверждения введите имя шлюза или группы' : isNetworkAction(kind) ? 'Для подтверждения введите имя сети' : 'Для подтверждения введите имя VM';
  choice = {kind,vm_id,name:shown,body,egressPath}; $('confirm-title').textContent = labels[kind] + ' ' + shown + (kind === 'grow-disk' ? ' до ' + body.size_gb + ' ГиБ' : ''); $('confirm-name').value = ''; $('confirm').disabled = true; $('confirm-dialog').showModal();
}
$('login').onsubmit = async event => {
  event.preventDefault(); if (busy) return;
  const value = $('credential').value.trim(); disconnect(); token = value; setBusy(true);
  try {
    const r = await api('GET','/v1/project'); if (r.code !== 200) throw Error(); meta = r.body;
    if (!/^[a-f0-9]{64}$/.test(meta.authority_sha256) || !/^[a-z][a-z0-9_-]{0,63}$/.test(meta.actor)) throw Error();
    $('project-title').textContent = meta.project_id; $('identity').textContent = meta.actor + ' · ' + meta.role;
    $('login').hidden = true; $('logout').hidden = false; $('workspace').hidden = false; $('create-section').hidden = meta.role === 'viewer';
    const projectSSHSeed = meta.project_ssh_seed_contract === 'v1';
    $('ssh-key').required = !projectSSHSeed;
    $('ssh-key-label').textContent = projectSSHSeed ? 'Дополнительный SSH-ключ Ed25519' : 'SSH-ключ Ed25519';
    $('ip').placeholder = meta.network.cidr;
    if (meta.network.mode === 'shared_lan') {const input = $('ip'), select = document.createElement('select'); select.id = 'ip'; select.required = true; for (const ip of Object.keys(meta.lan_addresses || {})) {const option = text('option',ip); option.value = ip; select.append(option);} input.replaceWith(select);}
    for (const image of meta.image_digests) {const option = text('option',image); option.value = image; $('image').append(option);}
    await refresh();
    if (!supported()) notice('Безопасные операции в этом браузере недоступны. Просмотр работает.');
  } catch (_) { disconnect(); notice(sessionMode ? 'Проект недоступен. Обновите страницу; исходный запрос сохранён.' : 'Подключение не подтверждено. Проверьте ключ проекта и доступность сервера.'); }
  finally { setBusy(false); }
};
$('logout').onclick = async () => {if (busy) return; if (!sessionMode) {disconnect(); return;} try {const response = await fetch('/ui/logout',{method:'POST',credentials:'same-origin',headers:{'X-CSRF-Token':csrf,'Content-Type':'application/json'},body:'{}'}); if (!response.ok) throw Error(); location.assign('/ui/login');} catch (_) {notice('Выход не подтверждён.');}};
$('refresh').onclick = async () => {if (sessionMode) return updatePortal(); if (busy || !meta) return; setBusy(true); try {await refresh(); notice('');} catch (_) {notice('Обновление не подтверждено. Данные могут быть устаревшими; операции заблокированы до подключения.'); disconnect(); notice(sessionMode ? 'Сервер недоступен или доступ изменён. Обновите страницу; исходный запрос сохранён.' : 'Сервер недоступен или доступ изменён. Подключитесь снова; исходный запрос сохранён.');} finally {setBusy(false);}};
$('tenant-pg-nav').onclick = () => {
  if (!meta || busy) return;
  projectSection = projectSection === 'project-postgresql' ? 'inventory' : 'project-postgresql';
  void $('refresh').onclick();
};
$('reconcile').onclick = async () => {
  if (sessionMode) return updatePortal(true);
  if (busy || terminal) return;
  setBusy(true);
  try { await reconcile(true); }
  finally { setBusy(false); }
};
$('back-to-vms').onclick = () => openVM('');
$('vm-tab-overview').onclick = () => { leaveConsole(); selectedTab = 'overview'; renderPortal(); };
$('vm-tab-operations').onclick = () => { leaveConsole(); selectedTab = 'operations'; renderPortal(); void updatePortal(); };
$('vm-tab-console').onclick = showConsole;
$('console-open').onclick = connectConsole;
$('console-close').onclick = disconnectConsole;
$('cancel').onclick = () => {choice = null; $('confirm-dialog').close();};
$('confirm-name').oninput = () => {$('confirm').disabled = !choice || $('confirm-name').value !== choice.name;};
$('create').onsubmit = event => {
  event.preventDefault(); if (!writable() || sessionMode && !projectNetworkAvailable) return;
  const subnet = sessionMode ? $('subnet').value : '';
  let network;
  if (subnet) {
    network = {subnet_id:subnet};
  } else {
    const ip = $('ip').value.trim();
    const bytes = crypto.getRandomValues(new Uint8Array(3));
    let mac = '52:54:00:' + Array.from(bytes,b => b.toString(16).padStart(2,'0')).join(':');
    if (meta.network.mode === 'shared_lan') {
      mac = (meta.lan_addresses || {})[ip];
      if (!mac) { notice('Выберите зарезервированный адрес проекта.'); return; }
    }
    network = {ip,mac};
  }
  const name = 'p-' + meta.project_id + '--' + $('name').value;
  prepare('create',null,name,{name,...network,image_digest:$('image').value,config_hash:'tenant-v1',
    vcpus:Number($('vcpus').value),memory_mb:Number($('memory').value),disk_gb:Number($('disk').value),
    data_disk_gb:Number($('data').value),data_protected:$('protect').checked,
    ssh_authorized_keys:$('ssh-key').value.trim().split(/\n+/).map(k=>k.trim()).filter(Boolean),start_stopped:true});
};
$('subnet').onchange = syncSubnetAddress;
$('network-create').onsubmit = event => {
  event.preventDefault();
  if (!writable()) return;
  const values = new FormData(event.currentTarget);
  const parent = $('network-parent').value;
  const name = values.get('name');
  prepare('network_create',null,name,{name,cidr:values.get('cidr').trim(),expected_version:0,
    ...(parent ? {vpc_id:parent} : {})});
};
$('pg-vpc').onchange = renderPGNetwork;
$('pg-apps-subnet').onchange = renderPGNetwork;
$('pg-create').onsubmit = event => {
  event.preventDefault();
  if (!writable() || $('pg-provision').hidden) return;
  const values = new FormData(event.currentTarget);
  const name = values.get('name');
  prepare('provision',null,name,{name,expected_version:0,engine_version:'17',
    vpc_id:$('pg-vpc').value,apps_subnet_id:$('pg-apps-subnet').value,db_subnet_id:$('pg-db-subnet').value,
    apps_group:$('pg-apps-group').value,database_name:'ctx',app_role:'ctx_app',
    member:{vcpu:Number(values.get('vcpu')),memory_mib:Number(values.get('memory')),data_size_gib:Number(values.get('disk'))},
    backup_retention_days:7,deletion_protection:true});
};
$('confirm-form').onsubmit = async event => {
  event.preventDefault(); if (!choice || $('confirm-name').value !== choice.name || !writable()) return;
  const selected = choice, storageKey = key(); choice = null; $('confirm-dialog').close(); setBusy(true);
  try {
    if (sessionMode) notice('');
    await navigator.locks.request(storageKey,{ifAvailable:true},async lock => {
      if (!lock) {notice('Другой запрос ещё выполняется. Обновите состояние.'); return;}
      loadPending(); if (pending || corrupt) {pendingView(); return;}
      const identity = isPostgreSQLAction(selected.kind) ? {cluster_id:selected.vm_id} : {vm_id:selected.vm_id};
      pending = {schema:1,authority:meta.authority_sha256,actor:meta.actor,kind:selected.kind,...identity,body:{...selected.body,client_token:'tenant-' + crypto.randomUUID()}};
      // Refuse dispatch if durable original-intent storage is unavailable.
      localStorage.setItem(storageKey,JSON.stringify(pending)); pendingView();
      if (sessionMode) {
        retryDelay = 3000;
        operatorNeeded = false;
        renderPortal();
      }
      const path = selected.egressPath ? selected.egressPath : selected.kind === 'create' ? '/v1/vms' :
        selected.kind === 'network_create' ? '/v1/project-networks' :
        selected.kind === 'network_update' ? '/v1/project-networks/' + encodeURIComponent(selected.vm_id) :
        isProvision(selected.kind) ? '/v1/project-managed-postgresql/create-requests' :
        (isPostgreSQLAction(selected.kind) ? '/v1/project-managed-postgresql/' : '/v1/vms/') + encodeURIComponent(selected.vm_id) + '/' + selected.kind;
      try {
        const method = selected.kind === 'egress_delete' ? 'DELETE' :
          ['network_update','egress_update'].includes(selected.kind) ? 'PUT' : 'POST';
        const r = await api(method,path,pending.body);
        if ([400,403,404,409,422].includes(r.code) && r.body.error && ['usage','policy_deny','not_found','conflict','occ_conflict','data_protected','foreign_resource','ownership_failed'].includes(r.body.error.code)) {
          pending.known_refusal = r.code;
          pending.refusal_code = r.body.error.code;
          localStorage.setItem(storageKey,JSON.stringify(pending));
        }
      } catch (_) {notice('Ответ не подтверждён. Проверяется исходная операция; повторной отправки нет.');}
      await refresh(lock);
    });
  } catch (_) {
    if (sessionMode) currentView = false;
    loadPending(); pendingView();
    notice(sessionMode ? 'Не удалось обновить результат. Проверьте связь и обновите страницу.' : 'Запрос сохранён либо запись недоступна. Проверьте исходный результат; новая операция не отправляется.');
  }
  finally {setBusy(false);}
};
$('acknowledge').onclick = async () => {
  if (!terminal || !pending || busy || !supported()) return;
  const original = pending.body.client_token, storageKey = key(); setBusy(true);
  try {await navigator.locks.request(storageKey,{ifAvailable:true},async lock => {if (!lock) return; const stored = JSON.parse(localStorage.getItem(storageKey)); if (stored && stored.body.client_token === original) localStorage.removeItem(storageKey);}); await refresh();}
  catch (_) {notice('Не удалось подтвердить завершение просмотра. Запрос оставлен.');} finally {setBusy(false);}
};
if (sessionMode) {
  for (const link of document.querySelectorAll('[data-project-section]')) {
    link.onclick = () => {
      if (!meta || busy) return;
      projectSection = link.dataset.projectSection;
      openVM('');
      if (['project-postgresql','project-vpc','project-albs','project-ssh'].includes(projectSection)) void updatePortal();
    };
  }
  $('vm-search').oninput = renderPortal;
  $('state-filter').onchange = renderPortal;
  $('vm-tab-network').onclick = () => { leaveConsole(); selectedTab = 'network'; renderPortal(); };
  $('console-expand').onclick = async () => {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await $('vm-console').requestFullscreen();
    } catch (_) { notice('Полноэкранный режим недоступен.'); }
  };
  document.addEventListener('fullscreenchange', () => {
    $('console-expand').textContent = document.fullscreenElement ? 'Свернуть' : 'На весь экран';
  });
  (async () => {try {const response = await fetch('/ui/api/session',{credentials:'same-origin',cache:'no-store'}); if (response.status === 401) {location.assign('/ui/login'); return;} if (!response.ok) throw Error(); const session = await response.json(); csrf = session.csrf; consoleEnabled = session.serial_console === true && typeof Terminal === 'function' && typeof FitAddon !== 'undefined'; await $('login').onsubmit({preventDefault(){}}); } catch (_) {notice('Сессия не подтверждена. Обновите страницу, чтобы повторить вход.');}})();
}
window.addEventListener('storage', event => {
  if (!meta || (event.key !== key() && event.key !== null)) return;
  if (sessionMode) { storageChanged = true; scheduleCheck(); }
  else if (!busy) { loadPending(); pendingView(); }
});
window.addEventListener('online', () => { if (sessionMode && pending) void updatePortal(); });
})();`

// The session variant shares the project form and original-intent implementation.
// No credential input or bearer is delivered by this route.
func uiProjectHTML() string {
	body := strings.ReplaceAll(tenantHTML, "/tenant/", "/ui/project/")
	body = strings.Replace(body, "<body><main>", `<body class="desktop-project"><aside class="project-sidebar"><div class="project-brand">Clavirt</div><nav aria-label="Разделы проекта"><button data-project-section="inventory">Виртуальные машины</button><button data-project-section="project-albs">Балансировщики</button><button data-project-section="project-vpc">VPC и подсети</button><button id="pg-nav" data-project-section="project-postgresql" hidden>PostgreSQL</button><button id="ssh-nav" data-project-section="project-ssh" hidden>SSH-ключи</button><button data-project-section="project-operations">Операции</button><button data-project-section="quota">Лимиты проекта</button></nav></aside><main>`, 1)
	body = strings.Replace(body, `<div id="project-table"`, `<div class="list-filters"><input type="search" id="vm-search" aria-label="Поиск по имени или IP" placeholder="Поиск по имени или IP"><select id="state-filter" aria-label="Состояние ВМ"><option value="">Все состояния</option><option value="active">Работает</option><option value="stopped">Остановлена</option><option value="quarantined">В карантине</option><option value="unknown">Неизвестно</option></select></div><div id="project-table"`, 1)
	body = strings.Replace(body, `<div id="vm-overview"></div>`, `<div id="vm-overview"><section class="panel" id="vm-specifications"></section><section class="panel" id="vm-power"></section></div><section class="panel" id="vm-network" hidden></section>`, 1)
	body = strings.Replace(body, `<button id="vm-tab-operations"`, `<button id="vm-tab-network" type="button" class="subtle" aria-pressed="false">Сеть</button><button id="vm-tab-operations"`, 1)
	body = strings.Replace(body, `<button id="console-close"`, `<button id="console-expand" class="subtle" type="button">На весь экран</button><button id="console-close"`, 1)
	start := strings.Index(body, `<form id="login"`)
	end := strings.Index(body[start:], "</form>") + start + len("</form>")
	body = body[:start] + `<form id="login" hidden><input id="credential" type="hidden"><button type="submit">Подключиться</button></form>` + body[end:]
	body = strings.ReplaceAll(body, "Подключитесь с ключом проекта", "Подключение к проекту")
	body = strings.Replace(body, `id="logout" class="subtle" hidden>Отключиться<`, `id="logout" class="subtle" hidden>Выйти<`, 1)
	return strings.ReplaceAll(body, `<button id="acknowledge" class="subtle" hidden>Завершить просмотр</button>`, `<span id="acknowledge" hidden></span>`)
}
