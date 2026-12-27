import assert from 'node:assert/strict';
import test from 'node:test';
import {fixture,ssh,login,noop,stamp} from './sirena-studio-fixture.mjs';
import {timedDetection} from './sirena-test-clock.mjs';
import {mount} from '../plugins/sirena/client.mjs';

const brute=(id,ip,count=10,extra={})=>ssh(id,{count,src_ip:ip,...extra});
const alerts=(db,where='')=>db.prepare(`SELECT * FROM plg_sirena_alerts ${where}`).all();
const bruteAlerts=db=>alerts(db,"WHERE rule_id='ssh_bruteforce'");
const pending=db=>JSON.parse(db.prepare("SELECT body FROM plg_sirena_state WHERE key='fail2ban_pending'").get()?.body||'{"items":[]}');
const ageSnap=db=>db.exec("UPDATE plg_sirena_node_fail2ban SET last_checked_at='2000-01-01T00:00:00.000Z'");
const f2bActive=(banned=[],extra={})=>({installed:true,running:true,version:'v1',config:{},jails:[{name:'sshd',currently_failed:0,total_failed:0,currently_banned:banned.length,total_banned:banned.length,banned_ips:banned,...extra}]});

function seedAlert(db,{ip='192.0.2.1',server=1,status='open',rule='ssh_bruteforce',first=stamp(-300000),last=stamp(-10000),sev='high',manual=0,title=null}={}) {
  const info=db.prepare(`INSERT INTO plg_sirena_alerts (server_id,rule_id,fingerprint,severity,status,title,src_ip,first_seen_at,last_seen_at,updated_at,is_manual)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`).run(server,rule,`fp:${ip}:${Math.random()}`,sev,status,title||(ip?`Перебор с ${ip}`:'Инцидент'),ip,first,last,last,manual);
  return Number(info.lastInsertRowid);
}
function seedEvent(db,{ip='192.0.2.1',server=1,type='ssh_failed',cat='ssh',ts=stamp(-20000),count=1,details=null}={}) {
  const info=db.prepare(`INSERT INTO plg_sirena_events (server_id,ts,category,event_type,severity,title,src_ip,count,details_json)
    VALUES (?,?,?,?,?,?,?,?,?)`).run(server,ts,cat,type,'low','Событие',ip,count,JSON.stringify(details||{}));
  return Number(info.lastInsertRowid);
}

test('подсчёт реальных попыток: разные классы причин не суммируются',async t=>{
  const {api,sync,db}=fixture(t);
  // 2 реальные попытки: три агрегата count=2 разных классов — старый подсчёт давал бы 6
  await sync(1,[
    brute(1,'192.0.2.1',2,{details:{reason:'invalid_user'}}),
    brute(2,'192.0.2.1',2,{details:{reason:'failed_password'}}),
    brute(3,'192.0.2.1',2,{details:{reason:'preauth_closed'}}),
  ]);
  assert.equal(bruteAlerts(db).length,0);
  // 6 реальных попыток одного класса — инцидент с реальным числом
  await sync(1,Array.from({length:6},(_,i)=>brute(10+i,'192.0.2.2',1,{details:{reason:'failed_password'}})));
  const rows=bruteAlerts(db).filter(a=>a.src_ip==='192.0.2.2');
  assert.equal(rows.length,1);
  assert.equal(rows[0].event_count,6);
  // события без причины работают как раньше — суммируются
  await sync(1,[brute(20,'192.0.2.3',3),brute(21,'192.0.2.3',3)]);
  assert.equal(bruteAlerts(db).filter(a=>a.src_ip==='192.0.2.3').length,1);
});

test('гейта Fail2ban: одна проверка на синхронизацию, бан предотвращает, ясность и сбой открывают инцидент',async t=>{
  const {api,sync,db,f2bState,f2bCalls}=fixture(t);
  Object.assign(f2bState,f2bActive(['192.0.2.5']));
  // несколько ожидающих адресов — ровно один вызов fail2ban-status на синхронизацию
  const before=f2bCalls.length;
  await sync(1,[brute(1,'192.0.2.5'),brute(2,'192.0.2.6'),brute(3,'192.0.2.7')]);
  assert.equal(f2bCalls.length-before,1);
  assert.equal(bruteAlerts(db).filter(a=>a.src_ip==='192.0.2.5').length,0,'бан предотвращает инцидент');
  assert.equal(pending(db).prevented,1);
  const clearRows=bruteAlerts(db).filter(a=>a.src_ip==='192.0.2.6');
  assert.equal(clearRows.length,1);
  assert.match(clearRows[0].description,/не заблокирован/);
  // сбой проверки: инцидент открывается, синхронизация не падает
  const f2b=await import('./sirena-studio-fixture.mjs');
  const env=fixture(t);
  env.f2bQueue.push({unexpected:true});
  const result=await env.sync(1,[brute(1,'192.0.2.8')]);
  assert.ok(result.ok!==false,'sync ok');
  const rows=bruteAlerts(env.db).filter(a=>a.src_ip==='192.0.2.8');
  assert.equal(rows.length,1);
  assert.match(rows[0].description,/Проверить Fail2ban не удалось/);
});

test('усечённый список банов — неизвестное состояние, свежий absent не требует новой проверки',async t=>{
  const {sync,db,f2bState,f2bCalls}=fixture(t);
  Object.assign(f2bState,f2bActive([],{currently_banned:500,banned_ips:[]}));
  await sync(1,[brute(1,'192.0.2.1')]);
  const rows=bruteAlerts(db);
  assert.equal(rows.length,1);
  assert.match(rows[0].description,/получен не полностью/);
  // absent: первый инцидент после проверки, второй открывается сразу без нового вызова
  const env=fixture(t);
  await env.sync(1,[brute(1,'192.0.2.1')]);
  const callsAfterFirst=env.f2bCalls.length;
  await env.sync(1,[brute(2,'192.0.2.2')]);
  assert.equal(env.f2bCalls.length,callsAfterFirst,'свежий absent — без новой проверки');
  assert.equal(bruteAlerts(env.db).length,2);
});

test('ожидание переживает перезапуск и завершается после устаревания снимка',async t=>{
  const {api,sync,db,restart,f2bState}=fixture(t);
  Object.assign(f2bState,f2bActive([]));
  await api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  await sync(1,[brute(1,'192.0.2.1')]);
  assert.equal(bruteAlerts(db).length,0,'свежий снимок: ждём');
  assert.equal(pending(db).items.length,1);
  restart();
  assert.equal(pending(db).items.length,1,'очередь пережила перезапуск');
  ageSnap(db);
  await sync(1,[]);
  assert.equal(bruteAlerts(db).length,1,'инцидент открыт после проверки');
  assert.equal(pending(db).items.length,0);
});

test('офлайн-тик открывает инциденты, ожидающие дольше 10 минут',async t=>{
  const {api,sync,db,poll,f2bState}=fixture(t);
  Object.assign(f2bState,f2bActive([]));
  await api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  await sync(1,[brute(1,'192.0.2.1')]);
  assert.equal(bruteAlerts(db).length,0);
  const state=pending(db);
  state.items[0].queued_at=new Date(Date.now()-11*60000).toISOString();
  db.prepare("UPDATE plg_sirena_state SET body=? WHERE key='fail2ban_pending'").run(JSON.stringify(state));
  await poll();
  assert.equal(bruteAlerts(db).length,1,'офлайн-тик открыл инцидент');
});

test('первая проверка Fail2ban учитывает полученный maxretry до открытия инцидента',async t=>{
  const {sync,db,f2bState,f2bCalls}=fixture(t);
  Object.assign(f2bState,f2bActive(),{config:{managed:true,maxretry:'10'}});
  await sync(1,[brute(1,'192.0.2.1',8)]);
  assert.equal(f2bCalls.length,1);
  assert.equal(pending(db).items.length,0);
  assert.equal(bruteAlerts(db).length,0);
});

test('maxretry управляемого Fail2ban повышает порог',async t=>{
  const {api,sync,db,f2bState}=fixture(t);
  Object.assign(f2bState,f2bActive([]));
  f2bState.config={managed:true,maxretry:'10'};
  await api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  // 8 попыток при maxretry 10 (порог 11) — нет инцидента
  await sync(1,[brute(1,'192.0.2.1',8)]);
  assert.equal(bruteAlerts(db).length,0);
  ageSnap(db);
  await sync(1,[brute(2,'192.0.2.1',3)]);
  assert.equal(bruteAlerts(db).length,1,'11 попыток — инцидент');
  assert.equal(bruteAlerts(db)[0].event_count,11);
});

test('устаревший снимок не считается доказательством, бан и отмена сравниваются по времени',async t=>{
  const {sync,db,f2bState,f2bQueue}=fixture(t);
  // устаревший снимок с баном не должен подавлять: после проверки видно, что бана нет
  db.prepare(`INSERT INTO plg_sirena_node_fail2ban (server_id,installed,running,version,config_json,jails_json,last_checked_at,last_error)
    VALUES (1,1,1,'v1','{}',?,'2000-01-01T00:00:00.000Z',NULL)`)
    .run(JSON.stringify([{name:'sshd',currently_banned:1,total_banned:1,banned_ips:['192.0.2.1']}]));
  f2bQueue.push(f2bActive([]));
  Object.assign(f2bState,f2bActive([]));
  await sync(1,[brute(1,'192.0.2.1')]);
  assert.equal(bruteAlerts(db).length,1,'устаревший снимок не подавляет инцидент');
  // unban новее снимка отменяет бан; unban старее снимка — нет
  const env=fixture(t);
  const ban=(id,ip,type)=>ssh(id,{category:'firewall',src_ip:ip,event_type:type});
  // сначала unban (старое), затем свежий снимок с баном — бан действует
  await env.sync(1,[ban(1,'192.0.2.4','fail2ban_unban')]);
  Object.assign(env.f2bState,f2bActive(['192.0.2.4']));
  await env.api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  ageSnap(env.db);
  env.db.prepare("UPDATE plg_sirena_events SET ts=? WHERE event_type='fail2ban_unban'").run(stamp(-3600000));
  await env.sync(1,[brute(2,'192.0.2.4')]);
  assert.equal(bruteAlerts(env.db).filter(a=>a.src_ip==='192.0.2.4').length,0,'unban старше снимка — бан действует');
  // unban новее снимка отменяет бан
  const env2=fixture(t);
  Object.assign(env2.f2bState,f2bActive(['192.0.2.4']));
  await env2.api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  await env2.sync(1,[ban(1,'192.0.2.4','fail2ban_unban'),brute(2,'192.0.2.4')].map((e,i)=>i===0?{...e,ts:stamp(5000)}:e));
  Object.assign(env2.f2bState,f2bActive([])); // fail2ban действительно разблокировал адрес
  ageSnap(env2.db);
  await env2.sync(1,[]);
  const rows=bruteAlerts(env2.db).filter(a=>a.src_ip==='192.0.2.4');
  assert.equal(rows.length,1,'unban новее снимка — инцидент открывается');
});

test('jail nginx не влияет на перебор SSH',async t=>{
  const {sync,db,f2bState}=fixture(t);
  Object.assign(env4state(f2bState));
  await sync(1,[brute(1,'192.0.2.1')]);
  assert.equal(bruteAlerts(db).length,1,'бан только в nginx jail не подавляет SSH-инцидент');
  function env4state(st){
    st.installed=true;st.running=true;st.version='v1';st.config={};
    st.jails=[{name:'nginx-http-auth',currently_banned:1,total_banned:1,banned_ips:['192.0.2.1']}];
    return st;
  }
});

test('автозакрытие: бан закрывает инцидент, защита по входу, повторно не закрывает, ack и настройка',async t=>{
  const {api,sync,db,f2bState}=fixture(t);
  // инцидент создан при absent
  await sync(1,[brute(1,'192.0.2.1')]);
  assert.equal(bruteAlerts(db).length,1);
  // приходит бан — инцидент закрывается автоматически
  Object.assign(f2bState,f2bActive(['192.0.2.1']));
  await api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  const row=bruteAlerts(db)[0];
  assert.equal(row.status,'resolved');
  assert.match(row.resolution_note||'',/Fail2ban заблокировал/);
  assert.ok(db.prepare("SELECT 1 FROM plg_sirena_audit_actions WHERE alert_id=? AND action='fail2ban_resolve'").get(row.id));
  // переоткрытый оператором повторно не закрывается
  await api('patch /alerts/:id',{status:'open'},{id:row.id});
  await api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  assert.equal(db.prepare('SELECT status FROM plg_sirena_alerts WHERE id=?').get(row.id).status,'open');
  // ack не закрывается
  const env=fixture(t);
  const ack=seedAlert(env.db,{ip:'192.0.2.2',status:'ack'});
  Object.assign(env.f2bState,f2bActive(['192.0.2.2']));
  await env.api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  assert.equal(env.db.prepare('SELECT status FROM plg_sirena_alerts WHERE id=?').get(ack).status,'ack');
  // успешный вход после начала перебора защищает от закрытия
  const env2=fixture(t);
  const victim=seedAlert(env2.db,{ip:'192.0.2.3',first:stamp(-300000)});
  seedEvent(env2.db,{ip:'192.0.2.3',type:'ssh_login',ts:stamp(-100000)});
  Object.assign(env2.f2bState,f2bActive(['192.0.2.3']));
  await env2.api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  assert.equal(env2.db.prepare('SELECT status FROM plg_sirena_alerts WHERE id=?').get(victim).status,'open','вход защищает от автозакрытия');
  // отключение настройки
  const env3=fixture(t);
  const target=seedAlert(env3.db,{ip:'192.0.2.4'});
  await env3.api('put /settings',{fail2ban_autoclose:false});
  Object.assign(env3.f2bState,f2bActive(['192.0.2.4']));
  await env3.api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  assert.equal(env3.db.prepare('SELECT status FROM plg_sirena_alerts WHERE id=?').get(target).status,'open','настройка выключает автозакрытие');
});

test('массовое закрытие по фильтру: max_id защищает новые, строгая проверка, ложные, оператор',async t=>{
  const {api,db}=fixture(t);
  const first=seedAlert(db,{ip:'192.0.2.1'});
  const second=seedAlert(db,{ip:'192.0.2.2'});
  const list=await api('get /alerts',{groups:'1'});
  assert.ok(list.max_id>=second);
  // неизвестное поле — 400
  await assert.rejects(api('post /alerts/bulk-status',{status:'resolved',filter:{max_id:list.max_id,bogus:1}}),{status:400});
  // без max_id — 400
  await assert.rejects(api('post /alerts/bulk-status',{status:'resolved',filter:{status:'open'}}),{status:400});
  // фильтр с max_id первого инцидента закрывает только его
  const res=await api('post /alerts/bulk-status',{status:'false_positive',note:'разобрались',filter:{status:'open',max_id:first}});
  assert.equal(res.updated,1);
  assert.equal(db.prepare('SELECT status FROM plg_sirena_alerts WHERE id=?').get(first).status,'false_positive');
  assert.equal(db.prepare('SELECT resolution_note FROM plg_sirena_alerts WHERE id=?').get(first).resolution_note,'разобрались');
  assert.equal(db.prepare('SELECT status FROM plg_sirena_alerts WHERE id=?').get(second).status,'open','новый инцидент защищён max_id');
  // уже закрытые не трогаются; оператор допускается
  const res2=await api('post /alerts/bulk-status',{status:'resolved',filter:{status:'open',max_id:list.max_id}}, {}, 'operator');
  assert.equal(res2.updated,1);
  assert.equal(db.prepare('SELECT status FROM plg_sirena_alerts WHERE id=?').get(first).status,'false_positive');
  // поиск и бездействие в GET
  const q=await api('get /alerts',{q:'192.0.2.2',groups:'1'});
  assert.equal(q.alerts.length,1);
  const idle=await api('get /alerts',{idle_hours:'1'});
  assert.equal(idle.alerts.length,0,'last_seen свежий — фильтр бездействия скрывает');
  assert.ok(Array.isArray(q.groups),'группы возвращаются');
});

test('исключения: CIDR v4/v6, срок, редактирование, предпросмотр без записи, категория и мультиип',async t=>{
  const {api,db}=fixture(t);
  // предпросмотр ничего не пишет
  const preview=await api('post /exclusions/preview',{src_ip:'192.0.2.0/24',action:'suppress_alerts'});
  assert.equal(preview.matches,0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM plg_sirena_exclusions').get().n,0,'предпросмотр не создаёт правило');
  // CIDR v4 нормализуется к сети
  const created=await api('post /exclusions',{name:'cidr4',src_ip:'192.0.2.15/24',action:'suppress_alerts',resolve_matching:false});
  assert.equal(created.exclusion.src_ip,'192.0.2.0/24');
  // CIDR v6
  const v6=await api('post /exclusions',{name:'cidr6',src_ip:'2001:db8::1/64',action:'suppress_alerts',resolve_matching:false});
  assert.equal(v6.exclusion.src_ip,'2001:db8::/64');
  // инцидент с адресом внутри подсети закрывается, снаружи — нет
  const inside=seedAlert(db,{ip:'192.0.2.30'});
  const outside=seedAlert(db,{ip:'192.0.3.30'});
  seedEvent(db,{ip:'192.0.2.30'});
  const evIn=db.prepare('SELECT id FROM plg_sirena_events WHERE src_ip=?').get('192.0.2.30').id;
  db.prepare('INSERT INTO plg_sirena_alert_events (alert_id,event_id) VALUES (?,?)').run(inside,evIn);
  const res=await api('post /exclusions',{name:'close-subnet',src_ip:'192.0.2.0/24',action:'suppress_alerts'});
  assert.equal(res.resolved_alerts,1);
  assert.equal(db.prepare('SELECT status FROM plg_sirena_alerts WHERE id=?').get(inside).status,'resolved');
  assert.equal(db.prepare('SELECT status FROM plg_sirena_alerts WHERE id=?').get(outside).status,'open');
  // редактирование частично обновляет поля
  const edited=await api('patch /exclusions/:id',{username:'deploy'},{id:created.exclusion.id});
  assert.equal(edited.exclusion.username,'deploy');
  assert.equal(edited.exclusion.src_ip,'192.0.2.0/24','остальные поля сохранены');
  // срок действия
  const timed=await api('post /exclusions',{name:'timed',src_ip:'203.0.113.1',expires_days:7,resolve_matching:false});
  assert.ok(Date.parse(timed.exclusion.expires_at)>Date.now()+6*86400000);
  await assert.rejects(api('post /exclusions',{name:'bad',src_ip:'203.0.113.2',expires_days:400}),{status:400});
  // истекшее правило игнорируется при приёме
  db.prepare('UPDATE plg_sirena_exclusions SET expires_at=? WHERE id=?').run(stamp(-86400000),timed.exclusion.id);
  // категорийное исключение закрывает инцидент по связанным событиям
  const env=fixture(t);
  const catAlert=seedAlert(env.db,{ip:'192.0.2.9',rule:'custom_5'});
  const ev1=seedEvent(env.db,{ip:'192.0.2.9',cat:'ssh'});
  const ev2=seedEvent(env.db,{ip:'192.0.2.10',cat:'ssh'});
  env.db.prepare('INSERT INTO plg_sirena_alert_events (alert_id,event_id) VALUES (?,?),(?,?)').run(catAlert,ev1,catAlert,ev2);
  const catRes=await env.api('post /exclusions',{name:'cat',category:'ssh',action:'suppress_alerts'});
  assert.equal(catRes.resolved_alerts,1,'все связанные события категории ssh — закрывается');
  // мульти-IP инцидент не закрывается исключением одного адреса
  const env2=fixture(t);
  const multi=seedAlert(env2.db,{ip:null,rule:'custom_5'});
  const m1=seedEvent(env2.db,{ip:'192.0.2.9'});
  const m2=seedEvent(env2.db,{ip:'192.0.2.10'});
  env2.db.prepare('INSERT INTO plg_sirena_alert_events (alert_id,event_id) VALUES (?,?),(?,?)').run(multi,m1,multi,m2);
  const mres=await env2.api('post /exclusions',{name:'one-ip',src_ip:'192.0.2.9',action:'suppress_alerts'});
  assert.equal(mres.resolved_alerts,0,'один адрес из двух не закрывает инцидент');
});

function clientHarness(t,section,fetcher) {
  const listeners={container:{}};
  const container={
    innerHTML:'',
    addEventListener:(type,fn)=>{(listeners.container[type]||=[]).push(fn);},
    removeEventListener:noop,
    querySelector:()=>null,
    querySelectorAll:()=>[],
    contains:()=>true,
  };
  const prevDoc=globalThis.document;
  const prevEl=globalThis.HTMLElement;
  globalThis.document={activeElement:null,addEventListener:noop,removeEventListener:noop};
  globalThis.HTMLElement=class {};
  const dispose=mount(container,{
    pluginId:'sirena',section,readOnly:false,role:'admin',
    apiFetch:fetcher,toast:(message,kind)=>{(clientHarness.toasts||=[]).push([message,kind]);},confirm:async()=>true,
  });
  t.after(()=>{
    dispose();
    if(prevDoc===undefined)delete globalThis.document;else globalThis.document=prevDoc;
    if(prevEl===undefined)delete globalThis.HTMLElement;else globalThis.HTMLElement=prevEl;
  });
  return {container,listeners};
}

test('клиент: группы инцидентов, модальное закрытие и значок Fail2ban',async t=>{
  const {container,listeners}=clientHarness(t,'alerts',async(path)=>{
    if(path.includes('/alerts?')||path.endsWith('/alerts'))return{
      alerts:[{id:1,server_id:1,rule_id:'ssh_bruteforce',severity:'high',status:'open',title:'Перебор паролей SSH с 192.0.2.1',src_ip:'192.0.2.1',first_seen_at:stamp(-1000),last_seen_at:stamp(-100),updated_at:stamp(-100),fail2ban:'banned',tags:[],responses:[]}],
      total:1,counts:{open:1},max_id:1,
      groups:[{rule_id:'ssh_bruteforce',label:'Перебор паролей SSH с 192.0.2.1',count:5,critical:1,ips:3,servers:1,last_seen_at:stamp(-100)}],
      ssh_summary:{alerts:1,ips:1,nodes:1},fail2ban_summary:{inactive:2,nodes:3,prevented:4},
    };
    if(path.endsWith('/session'))return{role:'admin'};
    return{};
  });
  await new Promise(r=>setTimeout(r,40));
  assert.ok(container.innerHTML.includes('Группы по правилам'),'блок групп');
  assert.ok(container.innerHTML.includes('data-group-close="ssh_bruteforce"'),'кнопка закрытия группы');
  assert.ok(container.innerHTML.includes('Закрыть найденные'),'кнопка закрытия выборки');
  assert.ok(container.innerHTML.includes('Fail2ban: забанен'),'значок состояния Fail2ban');
  assert.ok(container.innerHTML.includes('data-nav="fail2ban"'),'ссылка на вкладку Fail2ban');
  assert.ok(container.innerHTML.includes('Выбрать все на странице'),'выбор страницы');
  // клик по «Закрыть группу» открывает модальное окно
  const fakeBtn={
    dataset:{groupClose:'ssh_bruteforce'},
    hasAttribute:(a)=>a==='data-group-close',
    closest:(sel)=>sel.includes('[data-group-close]')?fakeBtn:null,
  };
  for(const fn of listeners.container.click||[])await fn({target:fakeBtn,stopPropagation:noop,preventDefault:noop});
  assert.ok(container.innerHTML.includes('Закрыть группу: ssh_bruteforce'),'модальное окно закрытия открыто');
  assert.ok(container.innerHTML.includes('Ложное срабатывание'),'выбор результата');
  assert.ok(container.innerHTML.includes('критических'),'предупреждение о критических');
});

test('клиент: модальное окно исключения из инцидента с пресетами',async t=>{
  const {container,listeners}=clientHarness(t,'alerts',async(path)=>{
    if(path.includes('/alerts?')||path.endsWith('/alerts'))return{
      alerts:[{id:7,server_id:1,rule_id:'ssh_bruteforce',severity:'high',status:'open',title:'Перебор паролей SSH с 192.0.2.1',src_ip:'192.0.2.1',username:'root',process_name:'sshd',first_seen_at:stamp(-1000),last_seen_at:stamp(-100),updated_at:stamp(-100),tags:[],responses:[]}],
      total:1,counts:{open:1},max_id:7,groups:[],
    };
    if(path.endsWith('/rules'))return{rules:[]};
    if(path.endsWith('/session'))return{role:'admin'};
    return{};
  });
  await new Promise(r=>setTimeout(r,40));
  const fakeBtn={
    dataset:{alertExclude:'7'},
    hasAttribute:(a)=>a==='data-alert-exclude',
    closest:(sel)=>sel.includes('[data-alert-exclude]')?fakeBtn:null,
  };
  for(const fn of listeners.container.click||[])await fn({target:fakeBtn,stopPropagation:noop,preventDefault:noop});
  assert.ok(container.innerHTML.includes('Этот адрес'),'пресет адреса');
  assert.ok(container.innerHTML.includes('Подсеть /24'),'пресет подсети');
  assert.ok(container.innerHTML.includes('Это правило на сервере'),'пресет правила');
  assert.ok(container.innerHTML.includes('Точно такой же'),'точный пресет');
  assert.ok(container.innerHTML.includes('CIDR'),'подсказка CIDR');
  assert.ok(container.innerHTML.includes('Срок действия'),'выбор срока');
  assert.ok(container.innerHTML.includes('data-exm-preview'),'кнопка проверки');
  // по умолчанию нет предзаполненных заголовка и процесса
  assert.ok(!container.innerHTML.includes('value="sshd"'),'процесс не предзаполнен');
});

test('клиент: вкладка Fail2ban с итогами флота, нодами и поиском банов',async t=>{
  const {container}=clientHarness(t,'fail2ban',async(path)=>{
    if(path.endsWith('/fail2ban'))return{
      nodes:[
        {server_id:1,name:'EU-1',host:'10.0.0.1',state:'active',installed:true,running:true,managed:true,maxretry:'5',findtime:'600',bantime:'3600',banned_now:1,banned_total:4,last_checked_at:stamp(-60000),fresh:true,partial:false,jails:[{name:'sshd',currently_banned:1,total_banned:4,banned_ips:['203.0.113.7']}],bans:[{ip:'203.0.113.7',jail:'sshd',server_id:1,server_name:'EU-1'}],config:{}},
        {server_id:2,name:'EU-2',host:'10.0.0.2',state:'not_installed',installed:false,running:false,banned_now:0,banned_total:0,reason:'Fail2ban не установлен',jails:[],bans:[],config:{}},
      ],
      totals:{active:1,not_installed:1,stopped:0,no_ssh_jail:0,not_checked:0,banned_now:1,prevented:3,nodes:2},
    };
    if(path.endsWith('/session'))return{role:'admin'};
    return{};
  });
  await new Promise(r=>setTimeout(r,40));
  assert.ok(container.innerHTML.includes('Активен'),'карточка активных');
  assert.ok(container.innerHTML.includes('Предотвращено инцидентов'),'карточка предотвращённых');
  assert.ok(container.innerHTML.includes('maxretry'),'параметры управляемого конфига');
  assert.ok(container.innerHTML.includes('Проверить все'),'кнопка проверки всех');
  assert.ok(container.innerHTML.includes('203.0.113.7'),'забаненный адрес в поиске');
  assert.ok(container.innerHTML.includes('Разблокировать'),'кнопка разблокировки');
  assert.ok(container.innerHTML.includes('Установить'),'кнопка установки для второй ноды');
});

test('бан в jail nginx в том же пакете не подавляет SSH-инцидент и не закрывает его',async t=>{
  const {sync,db}=fixture(t);
  const nginxBan=(id,ip)=>ssh(id,{category:'firewall',src_ip:ip,event_type:'fail2ban_ban',details:{jail:'nginx-http-auth'},ts:stamp()});
  await sync(1,[nginxBan(1,'192.0.2.1'),brute(2,'192.0.2.1')]);
  const rows=bruteAlerts(db);
  assert.equal(rows.length,1,'бан nginx не отменяет инцидент перебора SSH');
  assert.equal(rows[0].status,'open','и не закрывает его автоматически');
  assert.equal(pending(db).prevented,0);
});

test('ошибка проверки не отменяет журнальный бан, устаревший снимок не скрывает свежие события, горизонт 24 часа',async t=>{
  // ошибочная проверка: строка с last_error не может отбросить более ранний бан из журнала
  const env=fixture(t);
  const banEv=(id,ip,type='fail2ban_ban',extra={})=>ssh(id,{category:'firewall',src_ip:ip,event_type:type,...extra});
  await env.sync(1,[banEv(1,'192.0.2.1')]);
  env.db.prepare(`INSERT INTO plg_sirena_node_fail2ban (server_id,installed,running,version,config_json,jails_json,last_checked_at,last_error)
    VALUES (1,0,0,'','{}','[]',?, 'timeout')`).run(new Date().toISOString());
  await env.sync(1,[brute(2,'192.0.2.1')]);
  assert.equal(bruteAlerts(env.db).length,0,'бан из журнала действует несмотря на ошибку проверки');
  assert.equal(pending(env.db).prevented,1);
  // устаревший снимок (15 минут): бан 12 минут назад старше проверки, но свежий — учитывается
  const env2=fixture(t);
  env2.db.prepare(`INSERT INTO plg_sirena_node_fail2ban (server_id,installed,running,version,config_json,jails_json,last_checked_at,last_error)
    VALUES (1,1,1,'v1','{}',?, ?, NULL)`).run(
    JSON.stringify([{name:'sshd',currently_banned:0,total_banned:0,banned_ips:[]}]),
    new Date(Date.now()-15*60000).toISOString());
  env2.db.prepare(`INSERT INTO plg_sirena_events (server_id,ts,category,event_type,severity,title,src_ip,count,details_json)
    VALUES (1,?,'firewall','fail2ban_ban','low','Бан','192.0.2.1',1,'{}')`).run(stamp(-12*60000));
  Object.assign(env2.f2bState,f2bActive([]));
  await env2.sync(1,[brute(1,'192.0.2.1')]);
  assert.equal(bruteAlerts(env2.db).length,0,'бан 12 минут назад учитывается при устаревшем снимке');
  assert.equal(pending(env2.db).prevented,1);
  // горизонт 24 часа: бан десятидневной давности без отмены ничего не значит
  const env3=fixture(t);
  env3.db.prepare(`INSERT INTO plg_sirena_events (server_id,ts,category,event_type,severity,title,src_ip,count,details_json)
    VALUES (1,?,'firewall','fail2ban_ban','low','Бан','192.0.2.1',1,'{}')`).run(stamp(-10*86400000));
  await env3.sync(1,[brute(1,'192.0.2.1')]);
  assert.equal(bruteAlerts(env3.db).length,1,'старинный бан не подавляет инцидент');
});

test('инцидент в работе (ack) обновляется без отложенной проверки на каждый пакет',async t=>{
  const {sync,db,f2bCalls}=fixture(t);
  const existing=seedAlert(db,{ip:'192.0.2.1',status:'ack'});
  db.prepare('UPDATE plg_sirena_alerts SET fingerprint=? WHERE id=?').run('ssh_bf:1:192.0.2.1',existing);
  const before=f2bCalls.length;
  await sync(1,[brute(1,'192.0.2.1')]);
  assert.equal(pending(db).items.length,0,'ничего не откладывается');
  assert.equal(f2bCalls.length,before,'лишней проверки ноды нет');
  const row=db.prepare('SELECT status,event_count FROM plg_sirena_alerts WHERE id=?').get(existing);
  assert.equal(row.status,'ack','статус сохранён');
});

test('при завершении ожидания число попыток пересчитывается по объединённому окну',async t=>{
  const {api,sync,db,f2bState}=fixture(t);
  Object.assign(f2bState,f2bActive([]));
  await api('post /nodes/:id/fail2ban/refresh',{},{id:1});
  // Both batches must complete foreground detection before the pending window is checked.
  const batch=id=>timedDetection(()=>sync(1,[brute(id,'192.0.2.1',6,{details:{reason:'failed_password'}})]));
  await batch(1);
  assert.equal(bruteAlerts(db).length,0);
  await batch(2);
  assert.equal(bruteAlerts(db).length,0,'второй пакет тоже ждёт');
  assert.equal(pending(db).items.length,1,'один объединённый элемент');
  ageSnap(db);
  await sync(1,[]);
  const rows=bruteAlerts(db);
  assert.equal(rows.length,1);
  assert.equal(rows[0].event_count,12,'попытки обеих пачек учтены');
});

test('предотвращённые считаются раз в час на сервер и адрес',async t=>{
  const {sync,db,f2bState}=fixture(t);
  Object.assign(f2bState,f2bActive(['192.0.2.1','192.0.2.2']));
  await sync(1,[brute(1,'192.0.2.1')]);
  await sync(1,[brute(2,'192.0.2.1'),brute(3,'192.0.2.2')]);
  const st=pending(db);
  assert.equal(st.prevented,2,'повторный адрес не считается дважды, другой адрес считается');
});

test('absent без SSH jail сообщает о выключенной защите SSH',async t=>{
  const {sync,db,f2bState}=fixture(t);
  Object.assign(f2bState,{installed:true,running:true,version:'v1',config:{},jails:[{name:'nginx-http-auth',currently_banned:0,total_banned:0,banned_ips:[]}]});
  await sync(1,[brute(1,'192.0.2.1')]);
  const rows=bruteAlerts(db);
  assert.equal(rows.length,1);
  assert.match(rows[0].description,/В Fail2ban не включена защита SSH/);
});

test('GET /alerts возвращает closable, группы считают closable и критических среди незакрытых',async t=>{
  const {api,db}=fixture(t);
  seedAlert(db,{ip:'192.0.2.1'});
  seedAlert(db,{ip:'192.0.2.2'});
  seedAlert(db,{ip:'192.0.2.3',status:'resolved'});
  seedAlert(db,{ip:'192.0.2.4',status:'false_positive',sev:'critical'});
  seedAlert(db,{ip:'192.0.2.5',status:'open',sev:'critical'});
  const res=await api('get /alerts',{groups:'1'});
  assert.equal(res.total,5);
  assert.equal(res.closable,3,'только незакрытые');
  const group=res.groups.find(g=>g.rule_id==='ssh_bruteforce');
  assert.equal(group.count,5);
  assert.equal(group.closable,3);
  assert.equal(group.critical,1,'критический среди закрытых не учитывается');
});

test('GET /alerts сохраняет группы и предупреждения об открытых критических инцидентах при фильтрации',async t=>{
  const {api,db}=fixture(t);
  seedAlert(db,{ip:'192.0.2.1',sev:'critical'});
  seedAlert(db,{ip:'192.0.2.2',sev:'critical',status:'resolved'});
  seedAlert(db,{ip:'192.0.2.3',sev:'critical',rule:'ssh_compromise_suspected'});
  seedAlert(db,{ip:'192.0.2.4',sev:'high'});
  const open=await api('get /alerts',{groups:'1',status:'open'});
  assert.equal(open.total,3);
  assert.deepEqual(open.groups.map(g=>[g.rule_id,g.count,g.closable,g.critical]),[
    ['ssh_bruteforce',2,2,1],['ssh_compromise_suspected',1,1,1],
  ]);
  // Группы учитывают остальные фильтры, но позволяют переключаться между правилами.
  const filtered=await api('get /alerts',{groups:'1',status:'open',severity:'critical',
    server_id:'1',rule_id:'ssh_bruteforce',q:'192.0.2.'});
  assert.equal(filtered.total,1);
  assert.deepEqual(filtered.groups.map(g=>[g.rule_id,g.count,g.critical]),[
    ['ssh_bruteforce',1,1],['ssh_compromise_suspected',1,1],
  ]);
});

test('клиент: «Проверить все» опрашивает ноды по очереди и переносит ошибки',async t=>{
  const refreshes=[];
  const toasts=[];
  const {container,listeners}=clientHarness(t,'fail2ban',async(path,init)=>{
    if(path.endsWith('/fail2ban'))return{
      nodes:[1,2,3].map(id=>({server_id:id,name:'N'+id,host:'10.0.0.'+id,state:'active',installed:true,running:true,banned_now:0,banned_total:0,last_checked_at:stamp(-60000),fresh:true,partial:false,jails:[],bans:[],config:{}})),
      totals:{active:3,not_installed:0,stopped:0,no_ssh_jail:0,not_checked:0,banned_now:0,prevented:0,nodes:3},
    };
    if(path.includes('/fail2ban/refresh')) {
      const id=Number(path.match(/nodes\/(\d+)/)?.[1]);
      refreshes.push(id);
      if(id===2)throw new Error('узел недоступен');
      return{ok:true};
    }
    if(path.endsWith('/session'))return{role:'admin'};
    return{};
  });
  await new Promise(r=>setTimeout(r,40));
  const fakeBtn={
    dataset:{f2bCheckAll:''},
    hasAttribute:(a)=>a==='data-f2b-check-all',
    closest:(sel)=>sel.includes('[data-f2b-check-all]')?fakeBtn:null,
    disabled:false,
  };
  for(const fn of listeners.container.click||[])await fn({target:fakeBtn,stopPropagation:noop,preventDefault:noop});
  await new Promise(r=>setTimeout(r,200));
  assert.deepEqual(refreshes.sort(),[1,2,3],'все ноды опрошены несмотря на сбой второй');
  const last=(clientHarness.toasts||[]).at(-1);
  assert.ok(last&&last[0].includes('ошибок: 1'),'итог сообщает об ошибке: '+JSON.stringify(last));
  clientHarness.toasts=[];
});
