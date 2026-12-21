package httpserver

import (
	"html/template"

	"github.com/glebvmx/clavirt/internal/buildinfo"
)

var versionFuncs = template.FuncMap{"release": buildinfo.Current}

var operatorTemplate = template.Must(template.New("operator").Funcs(versionFuncs).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><title>Clavirt — твоя инфраструктура</title><link rel="stylesheet" href="/ui/style.css"><script src="/ui/app.js" defer></script></head>
<body><aside><a class="brand" href="#overview">CLAVIRT<span class="brand-dot">●</span></a><p class="aside-caption">Личная инфраструктура</p><nav><a id="project-link" href="/ui/project" hidden>▦ Мой проект</a><a href="#overview" data-nav="overview">◈ Обзор</a><a href="#vms" data-nav="vms">▦ Виртуальные машины</a><a href="#operations" data-nav="operations">↗ Операции</a><a href="#protection" data-nav="protection">◇ Защита</a></nav><div class="aside-bottom"><span id="account">GitLab</span><button id="logout" class="subtle">Выйти</button></div></aside>
<main><header><div><p class="eyebrow">ПЕРСОНАЛЬНАЯ ПАНЕЛЬ</p><h1 id="page-title">Обзор</h1>{{with release}}<small title="{{.commit}}">{{.version}} · {{.channel}} · сборка {{.build}} · <code>{{printf "%.12s" .commit}}</code> · <a href="{{.updates}}" target="_blank" rel="noopener noreferrer">Обновления</a></small>{{end}}</div><div class="sync"><span id="connection" class="badge warn">Загрузка</span><small id="updated">Состояние ещё не получено</small></div></header>
<div id="notice" role="status" class="notice" hidden></div><div id="pending" class="notice warn" hidden><span id="pending-text"></span><button id="retry" class="subtle">Повторить исходный запрос</button></div>
<section id="overview" class="view"><div id="stats" class="stats"></div><div class="section-title"><h2>Виртуальные машины</h2><a href="#vms">Все машины ↗</a></div><div id="overview-vms" class="vm-grid"></div><div class="section-title"><h2>Защита demo</h2><a href="#protection">Подробнее ↗</a></div><div id="backup-overview"></div></section>
<section id="vms" class="view" hidden>
  <div class="toolbar">
    <input id="search" type="search" placeholder="Имя, IP или узел" aria-label="Поиск VM">
    <select id="vm-state" aria-label="Состояние VM">
      <option value="">Все состояния</option>
      <option value="active">Работает</option>
      <option value="stopped">Остановлена</option>
      <option value="quarantined">Карантин</option>
      <option value="unknown">Неизвестно</option>
    </select>
  </div>
  <div class="vm-table-panel">
    <table class="vm-table" aria-label="Виртуальные машины">
      <thead><tr><th scope="col">Имя</th><th scope="col">Состояние</th><th scope="col">IP</th><th scope="col" class="vm-extra">Узел</th><th scope="col" class="vm-extra">vCPU</th><th scope="col" class="vm-extra">RAM</th></tr></thead>
      <tbody id="vm-list"></tbody>
    </table>
  </div>
  <p id="vm-list-empty" class="empty" hidden>VM не найдены</p>
</section>
<section id="vm" class="view" hidden><a class="subtle" href="#vms">← К списку</a><div id="vm-detail" class="panel"></div><div id="vm-interfaces" class="panel" hidden></div></section>
<section id="operations" class="view" hidden><div class="toolbar"><select id="op-filter" aria-label="Состояние операции"><option value="">Все состояния</option><option value="running">Выполняются</option><option value="pending">Ожидают</option><option value="blocked">Заблокированы</option><option value="failed">Ошибки</option><option value="succeeded">Завершены</option><option value="resolved">Разрешены</option></select><button id="op-refresh" class="subtle">Обновить</button></div><div id="operation-detail" class="panel" hidden></div><div id="op-list"></div><button id="op-more" class="subtle" hidden>Ещё операции</button></section>
<section id="protection" class="view" hidden><div id="backup-detail"></div><div class="section-title"><h2>Наблюдение</h2></div><div id="alerts" class="panel"></div><p class="muted">Регулярная защита настроена только для demo. Остальные VM не получают backup автоматически. Сохранение точек — KEEP_ALL.</p></section>
<footer>Clavirt · Локальная сеть · <span id="footer-clock">Данные загружаются</span></footer></main>
<dialog id="power-dialog"><form id="power-form"><p class="eyebrow">УПРАВЛЕНИЕ VM</p><h2 id="power-title"></h2><p id="power-description"></p><label>Введи имя VM для подтверждения<input id="confirm-name" autocomplete="off" required></label><div class="dialog-buttons"><button type="button" id="cancel" class="subtle">Отмена</button><button id="confirm-power" class="button" disabled>Подтвердить</button></div></form></dialog>
</body></html>`))

const dashboardBaseCSS = `:root{color-scheme:dark;--bg:#101317;--panel:#191e24;--border:#2b333c;--muted:#98a5b4;--text:#e7edf4;--accent:#9fe4b4;--warn:#f4cc82;--bad:#ff9c9c}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:inherit;text-decoration:none}button,input,select{font:inherit}button,a,input,select{touch-action:manipulation}button{cursor:pointer}button:disabled{cursor:not-allowed;opacity:.4}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--accent);outline-offset:4px}aside{width:246px;position:fixed;inset:0 auto 0 0;padding:35px 24px;border-right:1px solid var(--border);background:#13171b;display:flex;flex-direction:column}.brand{font-size:23px;font-weight:800;letter-spacing:3px}.brand-dot{color:var(--accent);font-size:12px;margin-left:9px}.aside-caption,.eyebrow{color:var(--muted);font-size:11px;letter-spacing:1.4px}.aside-caption{margin:8px 0 40px;letter-spacing:0}nav{display:grid;gap:8px}nav a{padding:12px 10px;border-radius:9px;color:var(--muted);font-size:14px}nav a.active,nav a:hover{background:#242e29;color:var(--accent)}.aside-bottom{margin-top:auto;display:flex;align-items:center;justify-content:space-between;color:var(--muted);font-size:13px}main{margin-left:246px;max-width:1500px;padding:35px 42px}header{display:flex;justify-content:space-between;gap:20px;align-items:center;margin-bottom:30px}.eyebrow{margin:0 0 9px}h1{font-size:32px;letter-spacing:-1px;line-height:1.2;margin:0}h2{font-size:18px;font-weight:600;letter-spacing:-.3px;margin:0}h3{font-size:18px;margin:0}small{font-size:12px;color:var(--muted)}.sync{display:grid;gap:5px;text-align:right}.badge{display:inline-flex;align-items:center;gap:5px;border-radius:20px;font-size:12px;padding:4px 10px;background:#26382d;color:var(--accent);width:fit-content}.sync .badge{margin-left:auto}.warn{color:var(--warn)!important}.badge.warn{background:#3a3122}.bad{color:var(--bad)!important}.badge.bad{background:#3b2729}.muted{color:var(--muted)}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}.stat,.panel,.vm-card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:22px}.stat small{display:block}.stat strong{display:block;font-size:30px;letter-spacing:-1px;margin:7px 0 0}.section-title{display:flex;justify-content:space-between;align-items:center;margin:30px 0 15px}.section-title a{font-size:13px;color:var(--muted)}.vm-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:16px}.vm-card{display:flex;flex-direction:column;gap:17px;cursor:pointer;transition:border-color .15s}.vm-card:hover{border-color:#668477}.card-top{display:flex;justify-content:space-between;gap:10px}.vm-meta{display:grid;grid-template-columns:1fr 1fr;gap:12px;font-size:13px}.vm-meta small{display:block}.card-bottom{display:flex;justify-content:space-between;color:var(--muted);font-size:12px;border-top:1px solid var(--border);padding-top:12px}.panel p{margin:10px 0}.detail-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:15px;margin:18px 0}.detail-grid small{display:block}.button,.subtle{border:1px solid var(--border);border-radius:8px;padding:9px 14px;display:inline-flex;align-items:center;justify-content:center;gap:8px}.button{background:var(--accent);color:#14211a;font-weight:650}.subtle{background:transparent;color:var(--text)}.subtle:hover{background:#273039}.toolbar{display:flex;gap:12px;margin-bottom:20px}input,select{border:1px solid var(--border);border-radius:8px;background:#151a20;color:var(--text);padding:11px 13px;max-width:100%}.toolbar input{width:100%;max-width:540px}label{display:grid;gap:10px;margin:20px 0}.notice{border:1px solid var(--border);background:#252c32;border-radius:9px;margin:0 0 20px;padding:14px;overflow-wrap:anywhere}.notice button{margin-left:14px}.op-row{display:grid;grid-template-columns:minmax(140px,1.3fr) minmax(100px,1fr) 1fr auto;gap:15px;align-items:center;padding:16px 18px;border:1px solid var(--border);background:var(--panel);border-radius:9px;margin-bottom:10px;cursor:pointer}.op-row small{display:block}.mono{font:12px/1.6 ui-monospace,SFMono-Regular,monospace;overflow-wrap:anywhere}.hash{display:block;color:var(--muted);margin-top:8px}.actions{display:flex;gap:10px;flex-wrap:wrap}.empty{padding:30px;border:1px dashed var(--border);border-radius:10px;color:var(--muted)}footer{color:var(--muted);font-size:12px;border-top:1px solid var(--border);padding:20px 0;margin-top:40px}.view[hidden],[hidden]{display:none!important}#vm-detail,#vm-interfaces{margin-top:20px}#operation-detail{margin-bottom:20px}dialog{border:1px solid #4c5b68;border-radius:16px;max-width:500px;width:calc(100% - 32px);padding:28px;background:var(--panel);color:var(--text)}dialog::backdrop{background:#000a;backdrop-filter:blur(4px)}.dialog-buttons{display:flex;justify-content:flex-end;gap:10px}.login{margin:15vh auto;max-width:500px;border:1px solid var(--border);border-radius:18px;padding:40px;background:var(--panel)}.login h1{margin-top:35px}.login p{color:var(--muted);margin:20px 0 30px}.login .button{width:100%}`

const operatorLayoutCSS = `@media(min-width:1500px){main{margin-right:auto}}@media(max-width:1000px){aside{width:210px;padding:28px 16px}main{margin-left:210px;padding:28px 24px}.stats{grid-template-columns:repeat(2,1fr)}}@media(max-width:680px){aside{position:sticky;top:0;width:100%;height:auto;z-index:5;padding:15px 16px 8px;border-right:0;border-bottom:1px solid var(--border)}.brand{font-size:18px}.aside-caption{display:none}nav{display:flex;gap:4px;margin-top:12px;overflow-x:auto}nav a{white-space:nowrap;padding:8px;font-size:12px}.aside-bottom{position:absolute;right:14px;top:12px;gap:10px;font-size:11px}.aside-bottom button{padding:4px 8px;font-size:11px}main{margin:0;padding:24px 16px}header{align-items:flex-start;margin-bottom:24px}h1{font-size:27px}.sync small{max-width:135px;line-height:1.3}.stats{gap:10px}.stat{padding:16px}.stat strong{font-size:26px}.vm-grid{grid-template-columns:1fr}.panel,.vm-card{padding:18px}.section-title{gap:10px}.op-row{grid-template-columns:1fr auto;gap:8px}.op-row>div:nth-child(2){grid-row:2}.op-row>div:nth-child(3){grid-column:1;grid-row:3}.op-row>.badge{grid-column:2;grid-row:1}.login{margin:12vh 16px;padding:28px}.notice button{margin:10px 0 0}.toolbar{flex-wrap:wrap}footer{margin-top:28px}}`

const inventoryTableCSS = `
.vm-table-panel{border:1px solid var(--border);border-radius:12px;background:var(--panel);overflow:hidden}
.vm-table{width:100%;border-collapse:collapse;text-align:left}
.vm-table th,.vm-table td{padding:13px 16px;border-bottom:1px solid var(--border);overflow-wrap:anywhere}
.vm-table thead th{color:var(--muted);font-size:12px;font-weight:600}
.vm-table tbody tr:last-child>*{border-bottom:0}
.vm-table tbody tr:hover{background:#202830}
.vm-table a{color:var(--accent);font-weight:650;display:inline-block;min-height:24px}
.vm-table a:hover{text-decoration:underline}
.vm-table td:nth-child(3){font-variant-numeric:tabular-nums}
.vm-table td small{display:block}
`

const operatorCSS = dashboardBaseCSS + operatorLayoutCSS + inventoryTableCSS + `@media(max-width:680px){
  .vm-table th,.vm-table td{padding:11px 8px;font-size:13px}
  .vm-table .vm-extra{display:none}
  .vm-table .badge{font-size:11px;padding:3px 6px}
}
`

const operatorJS = `'use strict';
const $=id=>document.getElementById(id), states={active:'Работает',stopped:'Остановлена',quarantined:'Карантин',destroyed:'Удалена',pending:'Ожидает',running:'Выполняется',blocked:'Заблокирована',succeeded:'Завершена',failed:'Ошибка',resolved:'Разрешена',completed:'Завершён',healthy:'В норме',attention:'Требует внимания',unknown:'Неизвестно',no_data:'Нет данных'};
let csrf='',snapshot=null,lastRead=0,opsCursor='',busy=false,selection=null,pending=null,activeOp='';
try{pending=JSON.parse(sessionStorage.getItem('clavirt.intent')||'null')}catch(e){}
function el(tag,text,cls){let e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e}
function badge(state){return el('span',states[state]||state||'Неизвестно','badge '+(['failed','blocked'].includes(state)?'bad':['unknown','no_data','pending','running','stopped'].includes(state)?'warn':''))}
function dt(v){if(!v)return 'Нет данных';let d=typeof v==='number'?new Date(v*1000):new Date(v);return Number.isNaN(d.getTime())?'Неизвестно':d.toLocaleString('ru-RU',{timeZone:'Europe/Moscow',day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'})+' МСК'}
function notice(message){$('notice').textContent=message;$('notice').hidden=!message}
async function api(path,options={}){let r=await fetch(path,{...options,credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf,...options.headers}});if(r.status===401){location.assign('/ui/login');throw Error('Требуется вход')}let b;try{b=await r.json()}catch(e){throw Error('Ответ не получен. Исходный intent сохранён.')}if(!r.ok){let e=Error(typeof b.error==='string'?b.error:'Запрос отклонён ('+r.status+')');e.status=r.status;e.rejected=b.admission_rejected===true;throw e}return b}
function info(label,value){let d=el('div');d.append(el('small',label),el('span',String(value??'—')));return d}
function vmName(id){return snapshot?.vms.find(v=>v.vm_id===id)?.name||id||'Платформа'}
function vmCard(v){
  let card=el('a',undefined,'vm-card');
  card.href='#vms/'+encodeURIComponent(v.vm_id);
  let top=el('div',undefined,'card-top');
  top.append(el('h3',v.name),badge(v.state));
  let meta=el('div',undefined,'vm-meta');
  if(v.ip)meta.append(info('Адрес',v.ip));
  meta.append(info('Узел',v.node_id),info('vCPU',v.vcpus||'—'),info('Память',v.memory_mb?v.memory_mb+' МБ':'—'));
  let bottom=el('div',undefined,'card-bottom');
  bottom.append(el('span',v.data_protected?'Данные защищены':'Защита данных не включена'),el('span',v.backup_configured?'Backup demo':'Backup не настроен'));
  card.append(top,meta,bottom);
  return card;
}
function vmAddresses(vm){
  let result=new Map();
  for(const port of vm.interfaces||[]){
    for(const address of port.addresses||[]){
      let isLAN=['hostbr','br0'].includes(port.network)&&address.ip;
      if(!result.has(address.ip)||isLAN)result.set(address.ip,{...address,isLAN});
    }
  }
  if(vm.ip&&!result.has(vm.ip))result.set(vm.ip,{ip:vm.ip,source:'inventory'});
  return [...result.values()].sort((a,b)=>
    Number(!!b.isLAN)-Number(!!a.isLAN)||
    Number(b.source==='DHCP')-Number(a.source==='DHCP')||
    a.ip.localeCompare(b.ip,'ru',{numeric:true}));
}
function vmRow(vm){
  let row=el('tr');
  let name=el('th');
  name.scope='row';
  let link=el('a',vm.name);
  link.href='#vms/'+encodeURIComponent(vm.vm_id);
  name.append(link);
  let state=el('td');
  state.append(badge(vm.state));
  let addresses=vmAddresses(vm);
  let address=el('td',addresses[0]?.ip||'—');
  if(addresses.length>1)address.append(el('span',' +'+(addresses.length-1),'muted'));
  if(addresses[0])address.append(el('small',addresses[0].source));
  row.append(name,state,address,
    el('td',vm.node_id||'—','vm-extra'),
    el('td',String(vm.vcpus||'—'),'vm-extra'),
    el('td',vm.memory_mb?vm.memory_mb+' МБ':'—','vm-extra'));
  return row;
}
function renderVMs(){
  if(!snapshot)return;
  $('overview-vms').replaceChildren(...snapshot.vms.map(vmCard));
  let query=$('search').value.trim().toLowerCase();
  let state=$('vm-state').value;
  let list=snapshot.vms.filter(vm=>
    (!state||vm.state===state)&&[vm.name,vm.node_id,...vmAddresses(vm).map(address=>address.ip)].some(value=>value?.toLowerCase().includes(query)));
  list.sort((a,b)=>a.name.localeCompare(b.name,'ru',{numeric:true}));
  $('vm-list').replaceChildren(...list.map(vmRow));
  $('vm-list-empty').hidden=!!list.length;
  renderDetail();
}
function renderDetail(){if(!location.hash.startsWith('#vms/'))return;
let box=$('vm-detail');
let v=snapshot?.vms.find(v=>location.hash==='#vms/'+encodeURIComponent(v.vm_id));
if(!v){
  box.textContent=snapshot?'VM не найдена':$('connection').textContent;
  return;
}let title=el('div',undefined,'card-top');title.append(el('h2',v.name),badge(v.state));let grid=el('div',undefined,'detail-grid');grid.append(info('Адрес',v.ip||'IP-адрес отсутствует в inventory'),info('Узел',v.node_id),info('vCPU',v.vcpus||'—'),info('Память',v.memory_mb?v.memory_mb+' МБ':'—'),info('DATA',v.data_protected?'Данные защищены':'Защита данных не включена'),info('Версия inventory',v.version),info('Backup',v.backup_configured?'Регулярный demo':'Не настроен'));let actions=el('div',undefined,'actions');for(let a of ['start','stop']){let b=el('button',a==='start'?'Запустить':'Остановить','subtle');b.disabled=!!v.blocked||!!pending||busy||Date.now()-lastRead>30000||(a==='start'?v.state!=='stopped':v.state!=='active');b.onclick=()=>powerDialog(v,a);actions.append(b)}let hist=el('button','Операции этой VM','subtle');hist.onclick=()=>{opVM=v.vm_id;if(location.hash==='#operations')loadOps(false,opVM);else location.hash='operations'};actions.append(hist);box.replaceChildren(title,grid,el('p',v.vm_id,'mono muted'),actions);if(v.state_consistent===false)box.append(el('p','Состояние VM не совпадает с журналом или не подтверждено. Управление недоступно до сверки.','warn'))}
async function loadInterfaces(hash){
  let box=$('vm-interfaces');
  box.hidden=true;
  let id;
  try{id=decodeURIComponent(hash.slice(5))}catch(e){return}
  if(snapshot&&!snapshot.vms.some(vm=>vm.vm_id===id))return;
  const heading=el('h2','Сетевые интерфейсы');
  try{
    let data=await api('/ui/api/vms/'+encodeURIComponent(id)+'/interfaces');
    if(location.hash!==hash)return;
    box.replaceChildren(heading);
    for(const port of data.interfaces||[]){
      let addresses=(port.addresses||[]).map(a=>a.ip+' ('+a.source+')').join(', ');
      let row=el('div',undefined,'detail-grid');
      row.append(info('Сеть',port.network),info('MAC',port.mac),info('IP',addresses||'Адрес не обнаружен'));
      box.append(row);
    }
    if(!data.interfaces?.length)box.append(el('p','Интерфейсы не найдены'));
  }catch(e){
    if(location.hash!==hash||e.status===404)return;
    box.replaceChildren(heading,el('p','Сведения об интерфейсах недоступны','muted'));
  }
  box.hidden=false;
}
function backupCard(b,detail){let p=el('div',undefined,'panel'),top=el('div',undefined,'card-top');top.append(el('h3','demo'),badge(b.state));let grid=el('div',undefined,'detail-grid');grid.append(info('Расписание',b.schedule),info('Следующее окно',dt(b.next_scheduled_at)),info('Последний capture',dt(b.publication?.vm_captured_at)),info('Публикация VM + CP',dt(b.publication?.published_at)));p.append(top,grid);if(b.completed&&b.publication){p.append(el('p','Исходная операция завершена; независимая публикация подтверждена журналом.'))}else{p.append(el('p','Успешный backup не подтверждён текущей операцией. '+(b.reason||''),'warn'))}if(detail&&b.operation){p.append(el('p','Операция: '+b.operation.operation_id,'mono'));let btn=el('button','Открыть операцию','subtle');btn.onclick=()=>openOp(b.operation.operation_id);p.append(btn);if(b.publication){p.append(el('small','VM binding / CP snapshot'));p.append(el('span',b.publication.source_binding_sha256,'hash mono'),el('span',b.publication.snapshot_sha256,'hash mono'),el('p','Проверка: '+dt(b.publication.verified_at)));}}p.append(el('small','Часы исходного capture/publication не обновляются при просмотре.'));return p}
function renderSummary(){if(!snapshot)return;let vs=snapshot.vms,stats=[['Виртуальных машин',vs.length],['Работают',vs.filter(v=>v.state==='active').length],['Остановлены',vs.filter(v=>v.state==='stopped').length],['Регулярный backup',vs.filter(v=>v.backup_configured).length+' / '+vs.length]];$('stats').replaceChildren(...stats.map(([k,v])=>{let d=el('div',undefined,'stat');d.append(el('small',k),el('strong',String(v)));return d}));renderVMs();$('backup-overview').replaceChildren(backupCard(snapshot.backup,false));$('backup-detail').replaceChildren(backupCard(snapshot.backup,true));let m=snapshot.monitoring,box=$('alerts');box.replaceChildren(badge(m.state),el('p',m.state==='unknown'?'Нет свежего подтверждения observer/alert rules. Последний успешный backup не доказывает текущее здоровье наблюдения.':'Scoped observer и шесть правил demo проверены.'));for(let a of m.alerts||[])box.append(el('p',a.name+' · '+a.state,'warn'));}
async function refresh(){if(document.hidden)return;try{snapshot=await api('/ui/api/summary'+(location.hash==='#vms'?'?interfaces=1':''));lastRead=Date.now();$('connection').textContent='Обновлено';$('connection').className='badge';$('updated').textContent=dt(snapshot.observed_at);$('footer-clock').textContent='Состояние на '+dt(snapshot.observed_at);renderSummary();if(location.hash==='#operations'&&activeOp)await openOp(activeOp,false)}catch(e){$('connection').textContent='Нет свежих данных';$('connection').className='badge warn';lastRead=0;renderDetail()}}
let opVM='';async function loadOps(more=false,vm=opVM){if(!more)opVM=vm;let q=new URLSearchParams({limit:'30'});if($('op-filter').value)q.set('status',$('op-filter').value);if(opVM)q.set('vm_id',opVM);if(more&&opsCursor)q.set('cursor',opsCursor);try{let b=await api('/ui/api/operations?'+q);if(!more)$('op-list').replaceChildren();for(let op of b.operations){let row=el('article',undefined,'op-row');row.tabIndex=0;row.setAttribute('role','button');let title=el('div',op.op_type);title.append(el('small',vmName(op.vm_id)));row.append(title,el('div',dt(op.created_at)),el('div',op.stage,'mono muted'),badge(op.status));row.onclick=()=>openOp(op.operation_id);row.onkeydown=e=>{if(e.key==='Enter')openOp(op.operation_id)};$('op-list').append(row)}if(!b.operations.length&&!more)$('op-list').append(el('div','Операций по этому фильтру нет','empty'));opsCursor=b.next_cursor;$('op-more').hidden=!opsCursor}catch(e){notice(e.message)}}
async function openOp(id,scroll=true){activeOp=id;if(scroll)location.hash='operations';try{let b=await api('/ui/api/operations/'+encodeURIComponent(id)),op=b.operation;let box=$('operation-detail');box.hidden=false;box.replaceChildren(el('h2',op.op_type+' · '+vmName(op.vm_id)),badge(op.status),el('p',op.stage,'mono'),el('p',op.operation_id,'mono muted'));if(op.error_code)box.append(el('p','Причина: '+op.error_code,'bad'));if(['pending','running','blocked'].includes(op.status))box.append(el('p','Операция не завершена. Новое действие не запущено.','warn'));if(scroll)box.scrollIntoView({block:'nearest'})}catch(e){notice(e.message)}}
function setPending(p){pending=p;if(p)sessionStorage.setItem('clavirt.intent',JSON.stringify(p));else sessionStorage.removeItem('clavirt.intent');$('pending').hidden=!p;if(p)$('pending-text').textContent='Сохранён исходный запрос '+p.action+' для '+p.body.confirm_name+'. При неизвестном ответе сохраняем тот же token и версию.';renderDetail()}
function powerDialog(vm,action){if(pending||busy)return;selection={vm,action};$('power-title').textContent=(action==='stop'?'Остановить ':'Запустить ')+vm.name+'?';$('power-description').textContent=action==='stop'?'Штатная остановка сделает сервис внутри VM недоступным.':'VM будет запущена через Clavirt. Сервер проверит версию, ownership и разрешения.';$('confirm-name').value='';$('confirm-power').disabled=true;$('power-dialog').showModal()}
async function reconcilePending(){if(!pending)return;try{let b=await api('/ui/api/intents/'+encodeURIComponent(pending.body.client_token)),op=b.operation;if(op.vm_id!==pending.vm_id||op.op_type!==pending.action||op.expected_version!==pending.body.expected_version){notice('Intent не совпал с журналом. Новые действия заблокированы.');return}setPending(null);await openOp(op.operation_id);await refresh()}catch(e){if(e.status!==404)notice(e.message)}}
async function sendPending(){if(!pending||busy)return;busy=true;renderDetail();try{let b=await api('/ui/api/vms/'+encodeURIComponent(pending.vm_id)+'/'+pending.action,{method:'POST',body:JSON.stringify(pending.body)});setPending(null);notice('Действие принято журналом.');if(b.operation)await openOp(b.operation.operation_id);await refresh()}catch(e){notice(e.message);if(e.rejected){setPending(null);await refresh();notice('Версия VM изменилась. Действие не было принято; проверь новое состояние и подтверди его заново.');return}await reconcilePending();if(pending&&[400,403,404,409,422].includes(e.status)){notice('Запрос отклонён сервером. Исходный token сохранён; повтор использует тот же запрос.')}}finally{busy=false;renderDetail()}}
function route(){let page=location.hash.slice(1)||'overview';if(page.startsWith('vms/'))page='vm';else if(!['overview','vms','operations','protection'].includes(page))page='overview';for(let e of document.querySelectorAll('.view'))e.hidden=e.id!==page;for(let e of document.querySelectorAll('[data-nav]'))e.classList.toggle('active',e.dataset.nav===(page==='vm'?'vms':page));$('page-title').textContent={overview:'Обзор',vms:'Виртуальные машины',vm:'Виртуальная машина',operations:'Операции',protection:'Защита данных'}[page];if(page==='operations')loadOps();if(page==='vm'){renderDetail();loadInterfaces(location.hash);window.scrollTo(0,0)}}
$('search').oninput=renderVMs;$('vm-state').onchange=renderVMs;$('op-filter').onchange=()=>loadOps();$('op-refresh').onclick=()=>loadOps();$('op-more').onclick=()=>loadOps(true);$('cancel').onclick=()=>$('power-dialog').close();$('confirm-name').oninput=()=>{$('confirm-power').disabled=!selection||$('confirm-name').value!==selection.vm.name};$('power-form').onsubmit=async e=>{e.preventDefault();if(!selection||$('confirm-name').value!==selection.vm.name)return;let {vm,action}=selection;$('power-dialog').close();setPending({vm_id:vm.vm_id,action,body:{expected_version:vm.version,client_token:'ui-power-'+crypto.randomUUID(),confirm_name:vm.name}});await sendPending()};$('retry').onclick=async()=>{await reconcilePending();if(pending&&confirm('Повторить тот же исходный запрос с сохранёнными token и версией?'))await sendPending()};$('logout').onclick=async()=>{try{await api('/ui/logout',{method:'POST',body:'{}'});location.assign('/ui/login')}catch(e){notice(e.message)}};document.querySelector('[data-nav=operations]').addEventListener('click',()=>{opVM='';if(location.hash==='#operations')loadOps()});window.onhashchange=()=>{route();if(location.hash==='#vms')refresh()};document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh()});
(async()=>{try{let s=await api('/ui/api/session');csrf=s.csrf;$('project-link').hidden=!s.project_enabled;$('account').textContent=s.username;setPending(pending);route();await refresh();await reconcilePending();setInterval(refresh,10000);setInterval(()=>{if(lastRead&&Date.now()-lastRead>30000){$('connection').textContent='Данные устарели';$('connection').className='badge warn';lastRead=0;renderDetail()}},5000)}catch(e){notice(e.message)}})();`
