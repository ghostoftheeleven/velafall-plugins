import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync,spawnSync} from 'node:child_process';
import {gunzipSync,gzipSync} from 'node:zlib';
import {createHash} from 'node:crypto';
import {createSirenaPackage} from '../plugins/sirena/server.mjs';
import {fixture,login,ssh,stamp,protectedFixture} from './sirena-studio-fixture.mjs';
import {timedDetection} from './sirena-test-clock.mjs';

const day=86400000;
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const first='a'.repeat(32), second='b'.repeat(32);
const packages=createSirenaPackage({createHash,gzipSync,gunzipSync});
const adminOrigin={category:'exec',event_type:'suspicious_exec',title:'Процесс',process_name:'example',severity:'high'};
const list=(db,rule)=>db.prepare('SELECT * FROM plg_sirena_alerts WHERE rule_id=? ORDER BY id').all(rule);
const custom={name:'Несколько нод',group_by:['src_ip'],distinct:'server_id',threshold:2,steps:[{event_type:'ssh_failed'}],window_sec:600};
const source=async(api,n=1)=>(await api('get /sources')).nodes.find(row=>row.server_id===n);

test('новая сборка содержит автономный инструмент и все исходные модули',()=>{
  execFileSync(process.execPath,['scripts/build-sirena.mjs','--check'],{cwd:new URL('../',import.meta.url),stdio:'pipe'});
});

test('поздние агрегаты, время получения, оба направления доставки, интервалы и смешанные логины',async t=>{
  const {db,sync,api}=fixture(t,{file:true});
  const base=Date.now()-day;
  const ts=n=>new Date(base+n*1000).toISOString();
  await sync(1,[login(1,{ts:ts(17)})]);
  const result=await sync(1,[ssh(2,{ts:ts(19),count:3,details:{first_ts:ts(0),last_ts:ts(2),user_counts:{demo:2,another:1}}})]);
  assert.equal(result.alerts_created,1);
  const [alert]=list(db,'ssh_compromise_suspected');
  assert.equal(alert.severity,'high');
  const data=await api('get /alerts/:id',{},{id:alert.id});
  assert.equal(data.total_events,2);
  assert.match(data.evidence.reason,/той же учётной записи — 2/);
  assert.match(data.evidence.reason,/разные пользователи/);
  assert.equal(data.evidence.first_ts,ts(0));
  assert.equal(data.evidence.last_ts,ts(17));
  assert.equal(data.events[1].username,null);
  assert.equal(data.events[1].actor_key,'192.0.2.1');
  assert.equal(data.events[1].end_ts,ts(2));
  assert.ok(Date.parse(data.events[1].ingested_at)>Date.parse(ts(19)));
  assert.equal(data.evidence.complete,true);
  await sync(2,[ssh(1,{ts:ts(0),count:3}),login(2,{ts:ts(17)})]);
  assert.equal(list(db,'ssh_compromise_suspected')[1].severity,'critical');
});

test('разрыв, повторная доставка, сброс курсора и ограниченный догоняющий опрос',async t=>{
  const {db,sync,api,calls,queue,poll}=fixture(t);
  await sync(1,[ssh(1),ssh(5)],{generation:first,oldest_id:1,latest_id:9,partial:true,
    diagnostics:{buffer_bytes:65536,dropped:7,parse_errors:2,sources:{ssh:{state:'limited',last_event_at:stamp()}}}});
  const state=await source(api);
  assert.equal(state.gap_count,3);
  assert.equal(state.dropped,7);
  assert.equal(state.sources.ssh.state,'limited');
  assert.equal(state.partial,1);
  assert.equal((await api('get /overview')).sirena.lagging,1);
  db.exec('UPDATE plg_sirena_nodes SET last_cursor=0');
  assert.equal((await sync(1,[ssh(1),ssh(5)],{generation:first})).pulled,0);
  assert.equal((await source(api)).gap_count,3);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_events').get().n,2);
  const reset=await sync(1,[],{generation:second,latest_id:1},{events:[ssh(1)],generation:second});
  assert.equal(reset.pulled,1);
  assert.deepEqual(calls.slice(-2).map(c=>c.args.cursor),['5','0']);
  assert.equal((await source(api)).generations,1);
  await assert.rejects(sync(1,[ssh(2),ssh(2)],{generation:second}),{status:502});
  assert.equal((await source(api)).last_cursor,1);
  queue.push({events:[ssh(2)],generation:second,partial:true},{events:[ssh(3)],generation:second,partial:true},
    {events:[ssh(4)],generation:second,partial:true});
  await poll();
  assert.equal(queue.length,1);
  assert.equal((await source(api)).last_cursor,3);
});

test('после первой замены старого коллектора видит более короткий журнал и неизвестные адреса', async t=>{
  const {db,api,sync,calls}=fixture(t);
  await sync(1,[ssh(100)]);
  const row=ssh(1,{event_type:'ssh_overflow',count:750,src_ip:null,username:null});
  const result=await sync(1,[],{generation:first,latest_id:1},{events:[row],generation:first});
  assert.equal(result.pulled,1);
  assert.deepEqual(calls.slice(-2).map(c=>c.args.cursor),['100','0']);
  const [alert]=list(db,'ssh_overflow');
  assert.equal(alert.event_count,750);
  assert.equal(alert.src_ip,null);
  assert.equal(list(db,'ssh_bruteforce').length,0);
  assert.equal((await api('get /alerts/:id',{},{id:alert.id})).evidence.complete,false);
  const diag=await source(api);
  assert.equal(diag.reduced_ssh,750);
  assert.ok(diag.degraded_until>Date.now());
  await sync(1,[ssh(2,{count:20})],{generation:first});
  assert.equal(db.prepare('SELECT auto_since FROM plg_sirena_events WHERE node_event_id=2').get().auto_since,null);
  assert.equal((await source(api)).reduced_ssh,750);
  const {storage}=await api('get /sources');
  assert.ok(storage.max_events && storage.retention_days);
  assert.equal(storage.daily.reduce((n,d)=>n+d.events,0),3);
});

test('при переходе с 1.4.4 на пустой журнал старый курсор не скрывает первые новые записи',async t=>{
  const {sync,api,calls}=fixture(t);
  await sync(1,[ssh(537)]);
  const empty={generation:first,latest_id:0,oldest_id:0};
  await sync(1,[],empty,{...empty,events:[]});
  assert.equal((await source(api)).last_cursor,0);
  assert.deepEqual(calls.slice(-2).map(c=>c.args.cursor),['537','0']);
  const result=await sync(1,[ssh(1)],{generation:first,latest_id:1,oldest_id:1});
  assert.equal(result.pulled,1);
  assert.equal((await source(api)).last_cursor,1);
});

test('ограничения профилей сохраняют сырые события и различают процесс, ноду и входящие соединения',async t=>{
  const {api,sync,db}=fixture(t);
  const out=(id,ip,ts,direction='out')=>({id,ts,category:'network',event_type:'net_connect',dst_ip:ip,dst_port:80,details:{direction}});
  const proc=(id,name,ts)=>({id,ts,category:'exec',event_type:'execve',process_name:name});
  const rows=[];
  for(let i=1;i<=4;i++){
    const ts=stamp(-(5-i)*day);
    rows.push(out(2*i-1,'192.0.2.1',ts),proc(2*i,'example',ts));
  }
  await sync(1,rows);
  await sync(1,[out(9,'192.0.2.2',stamp()),out(10,'192.0.2.3',stamp(),'in'),proc(11,'another',stamp())]);
  const hits=db.prepare('SELECT kind,value,signal,event_id FROM plg_sirena_signals ORDER BY event_id').all();
  assert.deepEqual(hits.map(h=>[h.kind,h.value,h.signal,h.event_id]),[['host','1','host_endpoint',9],['process','another','program',11]]);
  await sync(2,Array.from({length:300},(_,i)=>out(i+1,'2001:db8::'+(1+i).toString(16),stamp())));
  assert.equal((await api('get /sources')).profile_sampled,true);
  assert.equal(db.prepare("SELECT count(*) n FROM plg_sirena_profiles WHERE dimension='host_endpoint' AND server_id=2 AND value<>''").get().n,256);
  assert.equal(db.prepare("SELECT count(*) n FROM plg_sirena_events WHERE server_id=2").get().n,300);
});

test('очистка маскирует и числовые значения ключей, сохраняя только метку инициатора',()=>{
  assert.deepEqual(packages.mask({actor_key:'apikey:52',label:'API_KEY=1234567890',other:'{"api.key":1234}',actor:'apikey:52x'}),
    {actor_key:'apikey:52',label:'[скрыто]',other:'[скрыто]',actor:'[скрыто]'});
  assert.equal(packages.mask({rule_id:'cron_suspicious_exec',reason:'sensitive'}).reason,'[скрыто]');
});

test('редактор правил хранит версии, конфликт правки, группировку, уникальные ноды и происхождение дела',async t=>{
  const {db,sync,api}=fixture(t,{file:true});
  const {rule}=await api('post /detection',{rule:custom});
  assert.equal(rule.version,1);
  await sync(1,[ssh(1),ssh(2)]);
  assert.equal(list(db,'custom_'+rule.id).length,0);
  await sync(2,[ssh(1)]);
  const [row]=list(db,'custom_'+rule.id);
  const data=await api('get /alerts/:id',{},{id:row.id});
  assert.deepEqual(new Set(data.events.map(e=>e.server_id)),new Set([1,2]));
  assert.equal(data.evidence.group.src_ip,'192.0.2.1');
  const next=await api('post /detection',{id:rule.id,version:1,rule:{...rule,name:'Правка',enabled:false}});
  assert.equal(next.rule.version,2);
  await assert.rejects(api('post /detection',{id:rule.id,version:1,rule}),{status:409});
  await assert.rejects(api('patch /rules/:id',{enabled:true},{id:rule.id}),{status:409});
  const {versions}=await api('get /detection/:id/versions',{},{id:rule.id});
  assert.deepEqual(versions.map(r=>r.version),[2,1]);
  assert.equal(versions[1].rule.name,custom.name);
  assert.equal(db.prepare('SELECT enabled FROM plg_sirena_custom_rules WHERE id=?').get(rule.id).enabled,0);
  const before=JSON.stringify(list(db,'custom_'+rule.id));
  const result=await api('post /detection/replay',{rule,origin:'live',from:stamp(-day),to:stamp()});
  assert.equal(result.matches.length,1);
  assert.equal(JSON.stringify(list(db,'custom_'+rule.id)),before);
  await api('delete /rules/:id',{},{id:rule.id});
  const obj=await api('post /alerts/:id/package',{redact:false},{id:row.id});
  const pkg=packages.unpack(Buffer.from(obj.data,'base64'));
  assert.equal(pkg.rule.name,custom.name);
  assert.equal(pkg.rule.version,1);
});

test('совместимые простые правила, точный счётчик без приписывания последнего IP, подавление, версия правки',async t=>{
  const {db,sync,api}=fixture(t);
  const {rule}=await api('post /rules',{name:'Разные источники',category:'web',threshold:5});
  const web=id=>({id,category:'web',ts:stamp(-10000+id),event_type:'http',src_ip:'192.0.2.'+id});
  await sync(1,[1,2,3,4,5].map(web));
  const [row]=list(db,'custom_'+rule.id);
  assert.equal(row.src_ip,null);
  assert.equal(row.event_count,5);
  assert.equal((await api('get /alerts/:id',{},{id:row.id})).total_events,5);
  await api('patch /rules/:id',{enabled:false},{id:rule.id});
  assert.equal((await api('get /detection/:id/versions',{},{id:rule.id})).versions.length,2);
  await api('post /exclusions',{action:'suppress_alerts',event_type:'ssh_failed',reason:'Тест'});
  await sync(1,[ssh(6,{count:10}),login(7)]);
  assert.equal(list(db,'ssh_bruteforce').length+list(db,'ssh_compromise_suspected').length,0);
});

test('файловый поиск, безопасный DSL, UTF-8, непустые значения, страницы и изоляция сохранённых запросов',async t=>{
  const {api,sync}=fixture(t,{file:true});
  await sync(1,[login(1,{username:'Демо',src_ip:'198.51.100.45',title:'Вход %_-Сеть'}),login(2,{username:'Демо'})],
    {profiles:{'198.51.100.45':{country:'DE',asn:64500}}});
  const q='event.type = ssh_login AND (user = "дЕмо" OR user = nobody) AND source.country != RU LAST 7d';
  const found=await api('post /hunt',{q});
  assert.equal(found.total,1);
  assert.equal(found.events[0].asn,64500);
  assert.equal(found.rule,null);
  assert.equal((await api('post /hunt',{q:'title ~ "%_-"'})).total,1);
  assert.equal((await api('post /hunt',{q:'user ^= де AND user $= МО AND host = 1',offset:1,limit:1})).events.length,1);
  const normal=await api('post /hunt',{q:'event.type = ssh_login AND source.country != RU LAST 7d'});
  assert.equal(normal.rule.steps[0]['country|neq'],'RU');
  assert.equal((await api('post /hunt',{q:'LAST 7d'})).total,2);
  assert.equal((await api('get /events',{q:'%_-сеть'})).total,1);
  assert.equal((await api('get /events',{username:'дЕмО'})).total,2);
  assert.equal((await api('post /hunt',{q:'user = "root OR 1=1"'})).total,0);
  for(const q of ['no_such_field = x','user = x OR 1=1','user =','user = x; SELECT *','host ~ x','((((((((((title=x))))))))))','user = "missing','LAST 0d','__proto__ = x']) {
    await assert.rejects(api('post /hunt',{q}),{status:400});
  }
  const saved=await api('post /hunt/saved',{name:'Вход',q});
  assert.equal((await api('get /hunt/saved')).items.length,1);
  assert.equal((await api('get /hunt/saved',{},{},'operator')).items.length,0);
  await assert.rejects(api('delete /hunt/saved/:id',{},{id:saved.item.id},'operator'),{status:404});
  await api('delete /hunt/saved/:id',{},{id:saved.item.id});
});

test('первый запуск за сутки и поиск IP на разных нодах учитывают прошлое, фильтры, роли и границы импорта',async t=>{
  const {api,sync}=fixture(t,{file:true});
  const exec=(id,process_name,time)=>({id,ts:stamp(time),category:'exec',event_type:'execve',process_name,title:'Процесс'});
  const n1=[exec(1,'usual',-2*day),exec(2,'usual',-500),exec(3,'fresh',-200),exec(4,'fresh',-900),
    ssh(5),ssh(6),ssh(7,{src_ip:'192.0.2.9'})];
  const n2=[exec(1,'usual',-600),ssh(2),login(3,{src_ip:'192.0.2.9'})];
  await sync(1,n1);
  await sync(2,n2);
  const first='FIRST process LAST 24h',spread='event.type=ssh_failed ACROSS 2 HOSTS LAST 7d';
  const recent=await api('post /hunt',{q:first});
  assert.equal(recent.rule,null);
  assert.deepEqual(recent.events.map(e=>[e.server_id,e.process_name,e.node_event_id]),[[2,'usual',1],[1,'fresh',4]]);
  assert.equal((await api('post /hunt',{q:'host=1 AND process=usual '+first})).total,0);
  const cross=await api('post /hunt',{q:spread},{},'operator');
  assert.equal(cross.total,3);
  assert.ok(cross.events.every(e=>e.src_ip==='192.0.2.1'));
  assert.equal((await api('post /hunt',{q:'event.type=ssh_failed ACROSS 3 HOSTS'})).total,0);
  for (const q of ['FIRST ip','ACROSS 1 HOSTS','ACROSS 2.5 HOSTS','ACROSS 2 HOSTS LAST 1h OR user=z']) {
    await assert.rejects(api('post /hunt',{q}),{status:400});
  }
  await assert.rejects(api('post /hunt',{origin:'all',q:first}),{status:400});
  const batch=async rows=>api('post /sources/import',{format:'jsonl',text:rows.map(r=>JSON.stringify(r)).join('\n')});
  const a=await batch(n1.map(r=>({...r,server_id:1})).concat(ssh(9)));
  await batch(n2.map(r=>({...r,server_id:2})));
  const imports={origin:'import',import_id:a.id};
  assert.equal((await api('post /hunt',{...imports,q:first})).total,1);
  assert.equal((await api('post /hunt',{...imports,q:spread})).total,0);
  assert.equal((await api('post /hunt',{origin:'import',q:spread})).total,3);
});

test('изоляция импорта и replay. JSONL с полями по пути, web, syslog и VPN',async t=>{
  const {api,db,calls,writes}=fixture(t,{file:true});
  const ts=stamp(-1000);
  const item={time:ts,type:'ssh_failed',origin:'live',category:'ssh',client:{ip:'198.51.100.1'},count:20,server_id:1};
  const text=JSON.stringify(item)+'\n{broken}';
  const first=await api('post /sources/import',{format:'jsonl',name:'sample',text,mapping:{'event.type':'type','source.ip':'client.ip',ts:'time'}});
  assert.equal(first.inserted,1);
  assert.equal(first.skipped,1);
  const second=await api('post /sources/import',{format:'vpn',text:JSON.stringify({ts,event_type:'vpn_auth_success',username:'demo'})});
  assert.equal(second.inserted,1);
  const sys=await api('post /sources/import',{format:'syslog',text:'<13>1 '+ts+' host sshd - - - Failed password for demo from 192.0.2.5 port 5555'});
  assert.equal(sys.inserted,1);
  const web=await api('post /sources/import',{format:'web',text:'192.0.2.6 - - [10/Oct/2000:13:55:36 -0700] "GET /home?k=abc HTTP/1.1" 404 104'});
  assert.equal(web.inserted,1);
  const found=await api('post /hunt',{origin:'import',import_id:first.id,q:'source.ip=198.51.100.1'});
  assert.equal(found.total,1);
  assert.equal(found.events[0].origin,'import');
  assert.equal(found.events[0].source_origin,'live');
  const historical=await api('post /hunt',{origin:'import',q:'event.type=web_access',from:'2000-10-10T00:00:00Z',to:'2000-10-11T00:00:00Z'});
  assert.equal(historical.events[0].ts,'2000-10-10T20:55:36.000Z');
  const preview=await api('post /detection/replay',{origin:'import',import_id:first.id,rule:{name:'Ошибки',threshold:10,steps:[{event_type:'ssh_failed'}]}});
  assert.equal(preview.matches.length,1);
  assert.equal((await api('post /hunt',{origin:'live'})).total,0);
  assert.equal((await api('post /hunt',{origin:'all'})).total,3);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_alerts').get().n,0);
  assert.equal(calls.length+writes.length,0);
  await assert.rejects(api('post /sources/import',{format:'jsonl',text:'A'.repeat(262145)}),{status:400});
  await assert.rejects(api('post /sources/import',{format:'jsonl',text,mapping:{raw:'__proto__'}}),{status:400});
  await api('delete /sources/import/:id',{},{id:first.id});
  assert.equal((await api('post /hunt',{origin:'import',import_id:first.id})).total,0);
});

test('история панели связывает автора, сервис и порт, помечает неуверенность и отбрасывает сообщения, секреты и петли',async t=>{
  const {panel,sync,api,db}=fixture(t,{file:true});
  const add=panel.prepare(`INSERT INTO events(type,level,entity_kind,entity_id,created_at,audit_actor,audit_ip,audit_service,audit_port,message)
    VALUES(?,'info','server','1',?,'admin:demo','192.0.2.77',?,?,'secret that should not be read')`);
  for(const type of ['server.plugin.updated','auth.login','auth.login_failed','admin_2fa_disabled','apikey.created','sirena','unrelated']) {
    add.run(type,stamp(-15000),type==='auth.login_failed'?'2fa':'metrics',type==='server.plugin.updated'?9090:null);
  }
  await sync(1,[{id:1,ts:stamp(-10000),category:'network',event_type:'listen_added',severity:'high',dst_port:9090,title:'Открыт порт'}]);
  const rows=(await api('post /hunt',{q:'origin=panel'})).events;
  assert.equal(rows.length,5);
  assert.equal(rows.some(r=>r.event_type==='panel_2fa_failed'),true);
  assert.doesNotMatch(JSON.stringify(rows),/secret that/);
  const [alert]=list(db,'new_listen_port');
  const port=(await api('get /alerts/:id',{},{id:alert.id})).events[0];
  assert.match(port.context_note,/admin:demo/);
  assert.match(port.context_note,/Причинная связь требует проверки/);
  assert.ok(list(db,'panel_2fa_disabled').length);
  await sync(1,[]);
  assert.equal((await api('post /hunt',{q:'origin=panel'})).total,5);
});

test('управление VPN связано с нодой, клиентом и инициатором, без текста публичных событий',async t=>{
  const {panel,sync,api}=fixture(t,{file:true});
  const add=panel.prepare(`INSERT INTO events(type,level,entity_kind,entity_id,created_at,audit_actor,audit_ip,audit_service,audit_port,message)
    VALUES(?,'info','server',?,?,'apikey:9','192.0.2.100',?,?,'private-secret')`);
  add.run('vpn.client.created','1',stamp(-9000),'client#23',null);
  add.run('vpn.client.enabled','2',stamp(-8000),'client#29',null);
  add.run('vpn.client.disabled','1',stamp(-7000),'client#23',null);
  add.run('vpn.config.updated','2',stamp(-5000),'awg',51820);
  await sync(1,[]);
  const rows=(await api('post /hunt',{q:'category=vpn AND source_origin=panel'})).events;
  assert.equal(rows.length,4);
  assert.equal(rows.find(e=>e.event_type==='vpn_client_created').entity_id,'client#23');
  assert.equal(rows.find(e=>e.event_type==='vpn_config_updated').dst_port,51820);
  assert.ok(rows.every(e=>e.actor_key==='apikey:9'&&e.origin==='panel'&&e.context_note.includes('журнале панели')));
  assert.doesNotMatch(JSON.stringify(rows),/private-secret/);
  const rule=(await api('get /detection')).templates.find(t=>t.name.startsWith('Выдача доступа VPN'));
  const result=await api('post /detection/replay',{rule,from:stamp(-120000),to:stamp()});
  assert.equal(result.matches.length,1);
  assert.equal(result.matches[0].group.actor_key,'apikey:9');
});

test('скользящие счётчики Windows фиксируют смену состояния, без двойного подсчёта и адреса источника',async t=>{
  const snap={enabled:true,windowMinutes:15,sampledAt:Date.now(),threats:0,defender:true,rdp:false,firewall:true,failedLogons:0,
    response:false,lockouts:4,logClears:2};
  const {api,restart,poll,db}=fixture(t,{windows:()=>[{id:77,name:'Windows',enabled:true,online:true,sirena:snap}]});
  await poll();snap.lockouts=5;restart();await poll();
  const data=await api('post /hunt',{q:'origin=windows'});
  assert.equal(data.total,2);
  assert.ok(data.events.every(e=>e.src_ip===null&&e.server_id===-77&&e.count===1));
  assert.equal(list(db,'windows_lockout').length,1);
  snap.lockouts=0;restart();await poll();
  assert.equal((await api('post /hunt',{q:'event.type=windows_lockout_recovered'})).total,1);
});

test('прерванная запись Windows не фиксирует новое состояние до успешного повтора',async t=>{
  const snap={enabled:true,windowMinutes:15,sampledAt:Date.now(),threats:0,defender:true,rdp:false,firewall:true,failedLogons:0,
    response:false,lockouts:4,logClears:0};
  const {api,restart,poll,db}=fixture(t,{windows:()=>[{id:42,name:'Windows',enabled:true,online:true,sirena:snap}]});
  db.exec("CREATE TRIGGER fail_windows BEFORE INSERT ON plg_sirena_events WHEN NEW.origin='windows' BEGIN SELECT RAISE(ABORT,'test'); END");
  await poll();
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_transitions').get().n,0);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_health').get().n,0);
  db.exec('DROP TRIGGER fail_windows');
  restart();
  await poll();
  assert.equal((await api('post /hunt',{q:'event.type=windows_lockout'})).total,1);
  assert.equal(list(db,'windows_lockout').length,1);
});

test('риск контейнера учитывает запоздалый сигнал и объединяет 500 повторов в одно объяснение',async t=>{
  const {db,sync,api}=fixture(t,{file:true});
  const now=Date.now()-60000;
  const docker=(id,ms=id,container='edge')=>({id,category:'docker',details:{container},ts:new Date(now+ms).toISOString(),
    event_type:id%2?'docker_exec':'docker_restart_burst'});
  await sync(1,[docker(1,15000)]);
  await sync(1,[docker(2,2000)]);
  const first=list(db,'behavior')[0];
  assert.equal((await api('get /alerts/:id',{},{id:first.id})).evidence.group.risk,65);
  const batch=Array.from({length:500},(_,i)=>docker(i+1,i,'web'));
  await sync(2,batch);
  assert.equal(list(db,'behavior').length,2);
  const alert=list(db,'behavior').at(-1);
  const info=await api('get /alerts/:id',{},{id:alert.id});
  assert.equal(info.evidence.group.risk,65);
  assert.equal(info.events.length,2);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_signals WHERE server_id=2').get().n,500);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_signals WHERE alert_id=?').get(alert.id).n,2);
  await sync(1,[docker(3,-3605000,'db'),docker(4,5000,'db')]);
  assert.equal(list(db,'behavior').length,2);
});

test('поведение обучается на предыдущих днях, связывает несколько сигналов, объясняет риск и не управляет хостом',async t=>{
  const {api,sync,db,calls}=fixture(t,{file:true});
  const dates=Array.from({length:6},(_,i)=>new Date(Date.now()-(7-i)*day));
  const trainingHour=(new Date().getUTCHours()+10)%24;
  const training=dates.map((d,i)=>login(i+1,{ts:new Date(d.setUTCHours(trainingHour,0,0,0)).toISOString(),details:{fingerprint:'SHA256:one'}}));
  await sync(1,training);
  assert.equal(list(db,'behavior').length,0);
  const fresh=login(7,{details:{fingerprint:'SHA256:two'},src_ip:'198.51.100.40'});
  await sync(1,[fresh]);
  assert.equal(list(db,'behavior').length,1);
  const user=await api('get /entities/detail',{kind:'user',value:'demo',days:14});
  assert.equal(user.hits,7);
  assert.ok(user.signals>=3);
  assert.ok(user.alerts.length>=1);
  assert.match(user.reasons.join(' '),/отпечаток ключа/);
  const hosts=await api('get /entities',{kind:'host',days:14});
  assert.equal(hosts.items[0].value,'1');
  assert.ok(user.related.some(e=>e.value==='198.51.100.40'));
  assert.ok(calls.every(c=>c.args.mode==='pull'));
  await api('put /behavior',{enabled:false,days:7,threshold:40});
  const n=db.prepare('SELECT count(*) n FROM plg_sirena_profiles').get().n;
  await sync(1,[login(8,{details:{fingerprint:'SHA256:three'}})]);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_profiles').get().n,n);
});

test('оператор работает с карточкой и ограниченной выборкой. Секреты закрыты в поиске, ссылках, отчёте и пакете',async t=>{
  const {api,sync}=fixture(t,{file:true});
  await sync(1,[ssh(1,{...adminOrigin,title:'Образец',details:{token:'hidden-detail'},raw_log:'secret=hidden-log',
    cmdline:'unmarked-sensitive-value',summary:'unmarked-sensitive-value'})]);
  const op=(route,input={},params={})=>api(route,input,params,'operator');
  const list=await op('get /alerts');
  const id=list.alerts[0].id;
  await op('post /alerts/:id/notes',{content:'password=hidden-note',title:'Комментарий'},{id});
  await assert.rejects(op('get /events'),{status:403});
  await assert.rejects(op('get /sources'),{status:403});
  await assert.rejects(op('get /detection'),{status:403});
  await assert.rejects(op('post /sources/import',{format:'web',text:'123'}),{status:403});
  for (const q of ['raw_log ~ token','cmdline ~ foo','summary ~ secret','details_json ~ x'])
    await assert.rejects(op('post /hunt',{q}),{status:400});
  const hunt=await op('post /hunt');
  assert.equal(hunt.events.length,1);
  assert.ok(!('raw_log' in hunt.events[0])&&!('cmdline' in hunt.events[0]));
  const data=await op('get /events',{alert_id:id});
  assert.equal(data.total,1);
  const links=await op('get /alerts/:id',{},{id});
  const pack=await op('post /alerts/:id/package',{redact:false},{id});
  assert.equal(pack.redacted,true);
  const unpacked=packages.unpack(Buffer.from(pack.data,'base64'));
  for(const payload of [data,hunt,links,list,unpacked,await op('get /alerts/:id/export',{format:'json'},{id}),await op('get /overview')]) {
    assert.doesNotMatch(JSON.stringify(payload),/hidden-(?:log|detail|note)|unmarked-sensitive-value/);
  }
  await assert.rejects(api('post /hunt',{},{},'guest'),{status:403});
  await assert.rejects(op('get /packages/tool'),{status:403});
});

test('устойчивый механизм уведомлений различает очередь, отказ, перезапуск, повтор и подтверждение', async t=>{
  let answer=false;
  const {db,sync,api,restart,poll,writes}=fixture(t,{notify:async()=>answer});
  await sync(1,[ssh(1,{count:10})]);
  await tick();
  const [a]=list(db,'ssh_bruteforce');
  assert.equal(a.notified_tg,0);
  assert.equal(writes.length,1);
  assert.deepEqual((await api('get /sources')).notifications,{pending:1,failed:0,sent:0});
  db.exec("UPDATE plg_sirena_outbox SET attempts=5,due='2000-01-01'");
  restart();await poll();await tick();
  assert.equal(writes.length,2);
  assert.equal((await api('get /sources')).notifications.failed,1);
  answer=true;
  const result=await api('post /sources/retry');
  assert.equal(result.queued,1);await tick();
  assert.equal(list(db,'ssh_bruteforce')[0].notified_tg,1);
  assert.deepEqual((await api('get /sources')).notifications,{pending:0,failed:0,sent:1});
  await sync(1,[ssh(2,{count:20})]);await tick();
  assert.equal(writes.length,3);
});

test('срок по категории, морозильный архив, границы часовых поясов, replay из архива, защита активного дела',async t=>{
  const {db,api,sync,poll}=fixture(t,{file:true});
  const old=stamp(-3*day);
  const intake=await timedDetection(()=>sync(1,[ssh(1,{ts:old,count:10}),ssh(2,{ts:old,category:'web',event_type:'web_access'}),
    ssh(3,{ts:old,event_type:'ssh_login',src_ip:'192.0.2.2'}),ssh(4,{ts:old,category:'auth',event_type:'sudo'})]));
  assert.equal(intake.alerts_created,1);
  assert.equal((await api('get /sources')).recheck.pending,0);
  await api('put /sources/policy',{max_gb:0.1,archive_gb:0.1,archive_days:31,category_days:{web:1,ssh:1}});
  await poll();
  const status=await api('get /sources');
  assert.equal(status.storage.archived,2);
  assert.equal(status.storage.protected,1);
  assert.equal(status.storage.events,2);
  const archives=await api('get /sources/archives');
  const file=await api('post /sources/archives/:id',{},{id:archives.items[0].id});
  const events=gunzipSync(Buffer.from(file.data,'base64')).toString().trim().split('\n').map(s=>JSON.parse(s));
  assert.equal(events.length,2);
  const result=await api('post /hunt',{q:'category=web LAST 7d',origin:'archive'});
  assert.equal(result.events[0].origin,'archive');
  assert.equal(result.events[0].source_origin,'live');
  const plus3=new Date(Date.parse(old)+3*3600000).toISOString().replace(/Z$/,'+03:00');
  const replay=await api('post /detection/replay',{origin:'archive',from:plus3,to:plus3,rule:{name:'Web',steps:[{event_type:'web_access'}]}});
  assert.equal(replay.matches.length,1);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_alerts').get().n,1);
  assert.equal((await api('post /hunt',{q:'LAST 7d',origin:'all'})).total,4);
  await assert.rejects(api('put /sources/policy',{max_gb:1,archive_gb:0,archive_days:1,category_days:{web:0}}),{status:400});
});

test('в переполненной базе останавливается приём без сдвига курсора, после освобождения места продолжается',async t=>{
  const {db,api,sync,poll,restart,calls,queue}=fixture(t,{file:true});
  await api('put /sources/policy',{max_gb:0.05,archive_gb:0.1,archive_days:7});
  await sync(1,[ssh(1,{count:10})]);
  db.exec('CREATE TABLE plg_sirena_fixture(body BLOB); INSERT INTO plg_sirena_fixture VALUES(zeroblob(70*1024*1024))');
  assert.equal((await api('get /sources')).storage.paused,true);
  assert.equal((await api('get /overview')).sirena.storage_paused,true);
  await assert.rejects(api('post /sources/import',{text:JSON.stringify(ssh(1))}),{status:507});
  await assert.rejects(api('post /nodes/:id/sync',{},{id:1}),{status:507});
  queue.push({events:[login(2)]});
  await poll();
  assert.equal(calls.length,1);
  assert.equal((await source(api)).last_cursor,1);
  assert.equal((await api('get /sources')).storage.protected,1);
  db.exec('DROP TABLE plg_sirena_fixture');
  restart();
  await poll();
  assert.equal(calls.length,2);
  assert.equal(calls[1].args.cursor,'1');
  assert.equal((await source(api)).last_cursor,2);
  assert.equal((await api('get /sources')).storage.paused,false);
});

test('лимит работы включает проверку защищённых записей, проход завершается и не теряет записи с одинаковым временем',t=>{
  const {db,retention,store}=protectedFixture(t,9400,6800);
  const settings={max_events:5000,retention_days:14};
  let n=0,scanned=0,removed=0;
  for(;;) {
    const stat=retention.batch(settings);
    assert.ok(stat.scanned<=1024 && stat.removed<=500);
    removed+=stat.removed;
    scanned+=stat.scanned;
    assert.ok(++n<20);
    if(!stat.more)break;
  }
  assert.equal(removed,2600);
  assert.ok(scanned<=9406);
  assert.equal(store.size().events,6800);
  assert.equal(store.storage().protected,6800);
  assert.equal(store.size().archived,2600);
  db.exec("UPDATE plg_sirena_alerts SET status='resolved'");
  for(let i=0;i<8;i++)if(!retention.batch(settings,i===0).more)break;
  assert.equal(store.size().events,5000);
  assert.equal(store.size().archived,4400);
  assert.equal(store.storage().skipped_evidence,1800);
});

test('ошибка записи архива сохраняет исходные события и индекс до повторной попытки',async t=>{
  const {db,api,sync,poll,restart}=fixture(t,{file:true});
  await sync(1,[ssh(1,{ts:stamp(-19*day),category:'web',event_type:'web_access',title:'archive-original'})]);
  db.exec("CREATE TRIGGER fail_archive BEFORE INSERT ON plg_sirena_archives BEGIN SELECT RAISE(ABORT,'test'); END");
  await poll();
  const status=await api('get /sources');
  assert.equal(status.storage.events,1);
  assert.equal(status.storage.archived,0);
  assert.equal(status.storage.archive_errors,1);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_search').get().n,1);
  db.exec('DROP TRIGGER fail_archive');
  restart();
  await poll();
  const recovered=await api('get /sources');
  assert.equal(recovered.storage.events,0);
  assert.equal(recovered.storage.archived,1);
  assert.equal((await api('post /hunt',{q:'title=archive-original LAST 30d',origin:'archive'})).total,1);
});

test('пакет с 305 событиями содержит полную историю и ручные связи, проверяет целостность, открывается без панели',async t=>{
  const {db,api,sync,dir}=fixture(t,{file:true});
  const rows=Array.from({length:305},(_,i)=>ssh(i+1,{category:'syslog',event_type:'audit_sample',title:'Проверка <script>alert(1)</script>',username:'demo-'+i}));
  await sync(1,rows);
  const create=title=>api('post /alerts',{title,server_id:1,event_ids:[1]});
  const one=await create('Инцидент один'),two=await create('Инцидент два');
  const id=one.alert.id;
  for(let n=0;n<305;n+=100)await api('post /alerts/:id/events',{event_ids:rows.slice(n,n+100).map(e=>e.id)},{id});
  await api('post /alerts/:id/related',{alert_id:two.alert.id},{id});
  await api('post /alerts/:id/notes',{title:'Сводка',content:'Комментарий оператора'},{id});
  const card=await api('get /alerts/:id',{},{id});
  assert.equal(card.total_events,305);
  assert.ok(card.events.length<305);
  assert.equal(card.evidence.complete,false);
  assert.equal(card.related_alerts.length,1);
  const count=db.prepare('SELECT count(*) n FROM plg_sirena_events').get().n;
  const payload=await api('post /alerts/:id/package',{redact:true},{id});
  const bytes=Buffer.from(payload.data,'base64');
  const data=packages.unpack(bytes);
  assert.equal(data.events.length,305);
  assert.equal(data.manifest.complete,true);
  assert.equal(data.iocs.users.length,305);
  assert.equal(data.related_alerts.length,1);
  assert.equal(data.notes.length,1);
  assert.equal(data.timeline.filter(row=>row.kind==='event').length,305);
  assert.deepEqual(data.evidence.event_ids,[]);
  const preview=await api('post /packages/inspect',{data:payload.data});
  assert.equal(preview.events.length,100);
  assert.equal(preview.manifest.events,305);
  const bad=Buffer.from(bytes);
  bad[bad.length-4]^=1;
  await assert.rejects(api('post /packages/inspect',{data:bad.toString('base64')}),{status:400});
  await assert.rejects(api('post /packages/inspect',{data:'X'.repeat(1400000)}),{status:400});
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_events').get().n,count);
  const tool=await api('get /packages/tool');
  const file=path.join(dir,tool.filename),archive=path.join(dir,'case.sirena');
  fs.writeFileSync(file,Buffer.from(tool.data,'base64'));
  assert.ok(fs.readFileSync(file).equals(fs.readFileSync(new URL('../plugins/sirena/standalone.mjs',import.meta.url))));
  fs.writeFileSync(archive,bytes);
  const run=args=>execFileSync(process.execPath,[file,...args],{cwd:dir,encoding:'utf8',stdio:['ignore','pipe','pipe']});
  assert.match(run(['open',archive]),/305/);
  const html=fs.readFileSync(archive+'.html','utf8');
  assert.match(html,/&lt;script&gt;/);
  assert.doesNotMatch(html,/<script\b/);
  assert.match(html,/default-src 'none'/);
  const offline=JSON.parse(run(['hunt',archive,'--q','user = demo-2']));
  assert.equal(offline.total,1);
  fs.writeFileSync(path.join(dir,'note.txt'),'Проверил двух пользователей.\npassword = sample-passcode');
  const addNote=['note',archive,'--note','note.txt','--case','new.sirena'];
  assert.match(run(addNote),/Заметка добавлена/);
  const changed=packages.unpack(fs.readFileSync(path.join(dir,'new.sirena')));
  assert.ok(fs.readFileSync(archive).equals(bytes));
  assert.equal(changed.events.length,305);
  assert.equal(changed.manifest.redacted,true);
  assert.equal(changed.notes.at(-1).content,'Проверил двух пользователей.\n[скрыто]');
  assert.equal(changed.audit.at(-1).source_sha256,createHash('sha256').update(bytes).digest('hex'));
  assert.ok(changed.timeline.some(e=>e.actor==='offline'&&e.kind==='note'));
  assert.equal(spawnSync(process.execPath,[file,...addNote],{cwd:dir}).status,1);
  assert.equal(spawnSync(process.execPath,[file,'open',archive],{cwd:dir}).status,1,'не перезаписывает готовый отчёт');
  fs.writeFileSync(path.join(dir,'log.jsonl'),[ssh(1),ssh(2)].map(v=>JSON.stringify(v)).join('\n'));
  fs.writeFileSync(path.join(dir,'nodes.jsonl'),[1,1,2].map((server_id,i)=>JSON.stringify(ssh(i+1,{server_id}))).join('\n'));
  assert.equal(JSON.parse(run(['hunt','nodes.jsonl','--q','ACROSS 2 HOSTS LAST 7d'])).total,3);
  fs.writeFileSync(path.join(dir,'rule.json'),JSON.stringify({name:'Два отказа',threshold:2,steps:[{event_type:'ssh_failed'}]}));
  const result=JSON.parse(run(['replay','log.jsonl','--rule','rule.json','--case','result.sirena']));
  assert.equal(result.matches.length,1);
  assert.equal(packages.unpack(fs.readFileSync(path.join(dir,'result.sirena'))).events.length,2);
  await api('post /alerts/:id/related',{alert_id:two.alert.id,unlink:true},{id});
  assert.equal((await api('get /alerts/:id',{},{id:two.alert.id})).related_alerts.length,0);
});

test('пакетная привязка учитывает только новые события, сохраняет источник и атомарно обновляет метки', async t => {
  const { db, api, restart } = fixture(t);
  const event = db.prepare(`INSERT INTO plg_sirena_events(id,server_id,ts,category,event_type,severity,title)
    VALUES(?,1,?,'web','web_access','info','Загрузка')`);
  for (let id = 1; id <= 102; id++) event.run(id, stamp());
  const create = (title, event_ids) => api('post /alerts', { title, server_id: 1, event_ids });
  const a = (await create('Первое дело', [1, '1', 2, 0, 'bad'])).alert.id;
  const b = (await create('Второе дело', [2])).alert.id;
  const tags = id => db.prepare('SELECT incident_tags FROM plg_sirena_events WHERE id=?').get(id).incident_tags;
  const link = (event_ids, role = 'operator') =>
    api('post /alerts/:id/events', { event_ids, note: 'Проверено' }, { id: a }, role);
  const unlink = eventId => api('delete /alerts/:id/events/:eventId', {}, { id: a, eventId }, 'operator');

  assert.equal(tags(2), `inc:${a},inc:${b}`);
  await assert.rejects(link([3], 'guest'), { status: 403 });
  assert.equal((await link([1, 2, 3, 3, 1000])).linked, 1);
  assert.equal((await link([3, 2])).linked, 0);
  assert.equal(tags(3), `inc:${a}`);
  const links = db.prepare('SELECT event_id,link_source,note FROM plg_sirena_alert_events WHERE alert_id=? ORDER BY event_id');
  assert.deepEqual(links.all(a).map(row => Object.values(row)), [
    [1, 'manual', ''], [2, 'manual', ''], [3, 'manual', 'Проверено'],
  ]);

  db.exec("CREATE TRIGGER reject_tags BEFORE UPDATE OF incident_tags ON plg_sirena_events BEGIN SELECT RAISE(ABORT,'no tags'); END");
  await assert.rejects(link([4, 5]), /no tags/);
  await assert.rejects(unlink(2), /no tags/);
  db.exec('DROP TRIGGER reject_tags');
  assert.deepEqual(links.all(a).map(row => row.event_id), [1, 2, 3]);
  await unlink(2);
  await assert.rejects(unlink(2), { status: 404 });
  assert.equal(tags(2), `inc:${b}`);
  const selected = Array.from({ length: 102 }, (_, i) => i + 1);
  assert.equal((await link(selected)).linked, 98);
  assert.equal(links.all(a).length, 100);
  assert.equal(tags(101), '');
  restart();
  assert.equal(tags(2), `inc:${a},inc:${b}`);
  assert.equal(tags(101), '');
});

test('повторная миграция старой схемы сохраняет данные и не дублирует историю', t => {
  const { db, restart } = fixture(t, { seed(db) {
    db.exec(`
      CREATE TABLE plg_sirena_blocks (
        id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, ip TEXT NOT NULL, reason TEXT NOT NULL,
        backend TEXT NOT NULL, expires_at TEXT, created_at TEXT NOT NULL, created_by TEXT NOT NULL,
        active INTEGER NOT NULL, UNIQUE(server_id, ip)
      );
      INSERT INTO plg_sirena_blocks VALUES(1,1,'192.0.2.3','Пример','iptables',NULL,'2026-01-02T03:04:05Z','operator',1);
      CREATE TABLE plg_sirena_alert_events(alert_id INTEGER NOT NULL,event_id INTEGER NOT NULL,
        link_source TEXT NOT NULL DEFAULT 'auto',PRIMARY KEY(alert_id,event_id));
      INSERT INTO plg_sirena_alert_events VALUES(5,7,'manual');
    `);
  } });
  for (let i = 0; i < 2; i++) {
    assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_block_history').get().n, 1);
    assert.deepEqual({ ...db.prepare('SELECT active,country,reason FROM plg_sirena_blocks').get() },
      { active: 1, country: null, reason: 'Пример' });
    assert.deepEqual({ ...db.prepare('SELECT link_source,linked_at,note FROM plg_sirena_alert_events').get() },
      { link_source: 'manual', linked_at: '', note: '' });
    restart();
  }
});
