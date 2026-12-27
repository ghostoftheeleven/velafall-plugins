import assert from 'node:assert/strict';
import test from 'node:test';
import {setTimeout as wait} from 'node:timers/promises';
import {gzipSync} from 'node:zlib';
import {createHash} from 'node:crypto';
import {isIP} from 'node:net';
import {createSirenaStore,createSirenaRetention,createSirenaEvents,createSirenaDetection,createSirenaRecheck,sirenaRecheckMatch} from '../plugins/sirena/server.mjs';
import {fixture,login,ssh} from './sirena-studio-fixture.mjs';
import {timedDetection} from './sirena-test-clock.mjs';

const incident='ssh_compromise_suspected';
const ids=db=>db.prepare('SELECT rule_id FROM plg_sirena_alerts ORDER BY rule_id').all().map(row=>row.rule_id);
const queue=db=>JSON.parse(db.prepare("SELECT body FROM plg_sirena_state WHERE key='correlation_recheck'").get().body);
const put=(db,state)=>db.prepare("UPDATE plg_sirena_state SET body=? WHERE key='correlation_recheck'").run(JSON.stringify(state));
const risk={name:'Проверить вход',group_by:['src_ip','username'],threshold:3,
  steps:[{event_type:'ssh_failed'},{event_type:'ssh_login'}],window_sec:300,enabled:true,notify_tg:false};
const pair=(id=1)=>[ssh(id,{count:3}),login(id+1)];
function preempt(run) {
  return timedDetection(run, tick => tick * 100);
}
function partialWeb(sync) {
  const web=id=>ssh(id,{event_type:'web_access',category:'web',ts:new Date(Date.now()-5000+id).toISOString()});
  // Stop intake after the first row (60 ms) with time left to finish (80 ms).
  return timedDetection(() => sync(1,[web(1),web(2)]), tick => tick >= 6 ? 64 : 0);
}
function directRecheck(t,{apply=()=>0,run=null}={}) {
  const env=fixture(t);
  env.halt();
  const {db,transaction}=env;
  const store=createSirenaStore({db,transaction,codec:createSirenaEvents({isIP})});
  const detection=createSirenaDetection({db});
  const rule={id:7,version:1,name:'Веб-событие',severity:'medium',enabled:true,notify_tg:false,
    server_id:null,mitre_tactic:null,mitre_technique:null,window_sec:300,threshold:1,group_by:['server_id'],distinct:null,
    steps:[{event_type:'web_access'}]};
  const plan={ssh:false,active:[rule],skip:[],bruteId:Number.MAX_SAFE_INTEGER,cfg:{},exclusions:[]};
  const recheck=createSirenaRecheck({db,store,transaction,createHash,policy:()=>plan,detection,apply,
    paused:()=>false,now:()=>new Date().toISOString(),notifyLive(){},
    jobs:{busy:()=>false,run:(name,args)=>run(db,args)}});
  t.after(()=>recheck.dispose());
  return {db,store,recheck,plan};
}
function seedRows(db) {
  const insert=db.prepare(`INSERT INTO plg_sirena_events(id,server_id,ts,end_ts,origin,category,event_type,severity,title,src_ip,username,count)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`);
  const at=delta=>new Date(Date.now()+delta).toISOString();
  insert.run(1,1,at(-10000),at(-9000),'live','ssh','ssh_failed','low','Неудачный вход','192.0.2.1','demo',3);
  insert.run(2,1,at(-3000),at(-3000),'live','web','web_access','low','HTTP','192.0.2.1','demo',1);
  insert.run(3,1,at(-2500),at(-2500),'live','ssh','ssh_login','low','Успешный вход','192.0.2.1','demo',1);
  return db.prepare('SELECT * FROM plg_sirena_events WHERE id IN (2,3) ORDER BY id').all();
}
async function settle(db) {
  const deadline=Date.now()+3000;
  while(Date.now()<deadline){
    if(!queue(db).items.length)return;
    await wait(20);
  }
  assert.fail('Прямая повторная проверка не завершилась');
}

async function drain(api) {
  const deadline=Date.now()+6000;
  while(Date.now()<deadline){
    const state=await api('get /sources');
    if(!state.recheck.pending)return state;
    await wait(30);
  }
  assert.fail('Фоновая проверка не завершилась');
}

test('таймаут в момент записи переживает перезапуск и находит обе цепочки без нового опроса',async t=>{
  const {api,sync,db,restart,calls,writes}=fixture(t,{file:true});
  const {rule}=await api('post /detection',{rule:risk});
  await timedDetection(()=>sync(1,[ssh(1,{count:3})]));
  assert.equal((await api('get /sources')).recheck.pending,0);
  const input=Array.from({length:100},(_,i)=>({id:i+2,category:'docker',event_type:'docker_event',title:'Событие',ts:new Date().toISOString()}));
  input.push(login(102,{raw_log:'private-payload'}));
  const result=await preempt(()=>sync(1,input));
  assert.equal(result.pulled,101);
  assert.equal(result.alerts_created,0);
  assert.equal((await api('get /sources')).recheck.pending,1);
  assert.equal(queue(db).items[0].ids.length,101);
  assert.doesNotMatch(JSON.stringify(queue(db)),/private-payload|192\.0\.2\.1|demo/);
  restart();
  const {recheck,detection}=await drain(api);
  assert.equal(recheck.completed,1);
  assert.equal(recheck.created,2);
  assert.equal(detection.truncated,false);
  assert.deepEqual(ids(db),['custom_'+rule.id,incident]);
  assert.equal(db.prepare('SELECT open_alerts FROM plg_sirena_nodes').get().open_alerts,2);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_alert_events').get().n,4);
  assert.equal(db.prepare('SELECT hit_count FROM plg_sirena_custom_rules').get().hit_count,1);
  assert.equal(calls.length,2);
  assert.equal(writes.length,1);
});

test('повтор уважает исключение отдельного правила и не выполняет команды ноды',async t=>{
  const {api,sync,db,calls}=fixture(t,{file:true});
  const {rule}=await api('post /detection',{rule:risk});
  await api('post /exclusions',{action:'suppress_alerts',rule_id:incident,username:'demo',reason:'Служебный сеанс'});
  await preempt(()=>sync(1,pair()));
  const {recheck}=await drain(api);
  assert.equal(recheck.completed,1);
  assert.deepEqual(ids(db),['custom_'+rule.id]);
  assert.equal(calls.length,1);
});

test('при пересмотре правил встроенная цепочка сохраняется, а новое условие не применяется',async t=>{
  const {api,sync,db}=fixture(t);
  const {rule}=await api('post /detection',{rule:risk});
  await preempt(()=>sync(1,pair()));
  await api('post /detection',{rule:{...rule,enabled:false},id:rule.id,version:1});
  const {detection,recheck}=await drain(api);
  assert.equal(recheck.failed,1);
  assert.match(detection.warnings.join(' '),/изменились/);
  assert.deepEqual(ids(db),[incident]);
});

test('при удалении записей проверка отмечает неполноту и не прикладывает пустые доказательства',async t=>{
  const {api,sync,db}=fixture(t);
  await preempt(()=>sync(1,pair()));
  db.prepare('DELETE FROM plg_sirena_events WHERE id=?').run(2);
  const {detection,recheck}=await drain(api);
  assert.equal(recheck.failed,1);
  assert.equal(detection.truncated,true);
  assert.match(detection.warnings.join(' '),/недоступна/);
  assert.deepEqual(ids(db),[]);
});

test('очистка предыдущего шага цепочки до запуска фонового потока видна в диагностике',async t=>{
  const {api,sync,db,transaction}=fixture(t,{file:true});
  const store=createSirenaStore({db,transaction,codec:createSirenaEvents({isIP})});
  const retention=createSirenaRetention({db,store,transaction,gzipSync});
  await sync(1,[ssh(1,{count:3})]);
  await preempt(()=>sync(1,[login(2)]));
  assert.equal(retention.batch({max_events:1,retention_days:14}).removed,1);
  const {detection,recheck}=await drain(api);
  assert.equal(recheck.failed,1);
  assert.equal(recheck.completed,0);
  assert.ok(detection.truncated);
  assert.match(detection.warnings.join(' '),/удалены события/);
});

test('архивация просроченного события до повтора сохраняет запись и отмечает незавершённую проверку',async t=>{
  const {api,sync,poll,db}=fixture(t,{file:true});
  const ts=new Date(Date.now()-3*86400000).toISOString();
  await preempt(()=>sync(1,[ssh(1,{ts,count:10})]));
  assert.equal(queue(db).items.length,1);
  await api('put /sources/policy',{max_gb:0.1,archive_gb:0.1,archive_days:31,category_days:{ssh:1}});
  await poll();
  const {storage,recheck,detection}=await drain(api);
  assert.equal(storage.archived,1);
  assert.equal(recheck.failed,1);
  assert.equal(recheck.completed,0);
  assert.equal(detection.truncated,true);
  assert.match(detection.warnings.join(' '),/удалены события/);
  assert.deepEqual(ids(db),[]);
  const archive=await api('post /hunt',{q:'category=ssh LAST 7d',origin:'archive'});
  assert.equal(archive.events[0].event_type,'ssh_failed');
  assert.equal(archive.events[0].count,10);
});

test('повтор учитывает блокировки Fail2ban и при приёме, и к моменту решения',async t=>{
  const {api,sync,db}=fixture(t,{file:true});
  const other='192.0.2.2';
  const ban=(id,src_ip,event_type)=>ssh(id,{category:'firewall',src_ip,event_type});
  await sync(1,[ban(1,other,'fail2ban_ban')]);
  await preempt(()=>sync(1,[ssh(2,{count:20}),ssh(3,{src_ip:other,count:20})]));
  await sync(1,[ban(4,'192.0.2.1','fail2ban_ban'),ban(5,other,'fail2ban_unban')]);
  assert.equal((await drain(api)).recheck.completed,1);
  // other был заблокирован уже при приёме пакета, а 192.0.2.1 — к моменту решения: инцидентов нет
  assert.deepEqual(db.prepare("SELECT src_ip FROM plg_sirena_alerts WHERE rule_id='ssh_bruteforce'").all(),[]);
  const pending=JSON.parse(db.prepare("SELECT body FROM plg_sirena_state WHERE key='fail2ban_pending'").get().body);
  assert.equal(pending.prevented,2);
});

test('частичная группа меняет итоговый образец и создаёт ровно одно полное дело',async t=>{
  const {api,sync,db}=fixture(t,{file:true});
  await api('post /detection',{rule:{name:'Проверить HTTP',steps:[{event_type:'web_access'}],group_by:['server_id'],threshold:1}});
  await partialWeb(sync);
  assert.equal(queue(db).items.length,1);
  assert.deepEqual(ids(db),[]);
  const {recheck}=await drain(api);
  assert.equal(recheck.created,1);
  assert.equal(db.prepare('SELECT hit_count FROM plg_sirena_custom_rules').get().hit_count,1);
  assert.equal(db.prepare('SELECT complete FROM plg_sirena_evidence').get().complete,1);
  assert.equal(db.prepare('SELECT src_ip FROM plg_sirena_alerts').get().src_ip,'192.0.2.1');
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_alert_events').get().n,2);
});

test('отложенная проверка не включает новые поступления и не открывает повторно закрытое дело',async t=>{
  const {api,sync,db,writes,restart}=fixture(t,{file:true});
  await preempt(()=>sync(1,pair()));
  const saved=queue(db);
  await drain(api);
  assert.deepEqual(ids(db),[incident]);
  assert.equal(writes.length,1);
  db.exec("UPDATE plg_sirena_alerts SET status='resolved'");
  await sync(1,[login(3,{username:'another'})]);
  assert.equal(ids(db).length,2);
  db.exec("UPDATE plg_sirena_alerts SET status='resolved'");
  const n=writes.length;
  put(db,saved);
  restart();
  const {recheck}=await drain(api);
  assert.equal(recheck.completed,1);
  assert.equal(recheck.created,0);
  assert.equal(ids(db).length,2);
  assert.equal(writes.length,n);
});

test('новое правило не отменяет отложенное частичное совпадение',async t=>{
  const {api,sync,db}=fixture(t,{file:true});
  const {rule}=await api('post /detection',{rule:{name:'Проверить HTTP',steps:[{event_type:'web_access'}],group_by:['server_id'],threshold:1}});
  await partialWeb(sync);
  assert.equal(queue(db).items.length,1);
  await api('post /detection',{rule:{name:'Новое правило',steps:[{event_type:'execve'}],group_by:['server_id'],threshold:1}});
  const {recheck}=await drain(api);
  assert.equal(recheck.completed,1);
  assert.equal(recheck.failed,0);
  assert.deepEqual(db.prepare("SELECT rule_id FROM plg_sirena_alerts").all().map(row=>row.rule_id),['custom_'+rule.id]);
});

test('изменение другого правила не скрывает совпадение неизменного правила',async t=>{
  const {api,sync,db}=fixture(t,{file:true});
  const {rule}=await api('post /detection',{rule:{name:'Проверить HTTP',steps:[{event_type:'web_access'}],group_by:['server_id'],threshold:1}});
  const other=(await api('post /detection',{rule:{name:'Другое правило',steps:[{event_type:'execve'}],group_by:['server_id'],threshold:1}})).rule;
  await partialWeb(sync);
  await api('post /detection',{rule:{...other,enabled:false},id:other.id,version:other.version});
  const {detection,recheck}=await drain(api);
  assert.equal(recheck.failed,1);
  assert.match(detection.warnings.join(' '),/изменились/);
  assert.deepEqual(db.prepare("SELECT rule_id FROM plg_sirena_alerts").all().map(row=>row.rule_id),['custom_'+rule.id]);
});

test('истёкший срок повторной проверки выполняет ограниченный разбор вместо потери пакета',async t=>{
  const {api,sync,db,restart}=fixture(t,{file:true});
  await preempt(()=>sync(1,pair()));
  const state=queue(db);
  state.items[0].ts=new Date(Date.now()-1200000).toISOString();
  put(db,state);
  restart();
  const {recheck}=await drain(api);
  assert.equal(recheck.completed,1);
  assert.equal(queue(db).items.length,0);
  assert.deepEqual(ids(db),[incident]);
});

test('исчерпанные попытки повторной проверки выполняют ограниченный разбор вместо потери пакета',async t=>{
  const {api,sync,db,restart}=fixture(t,{file:true});
  await preempt(()=>sync(1,pair()));
  const state=queue(db);
  state.items[0].attempts=2;
  put(db,state);
  restart();
  const {recheck}=await drain(api);
  assert.equal(recheck.completed,1);
  assert.equal(queue(db).items.length,0);
  assert.deepEqual(ids(db),[incident]);
});

test('повтор по оставшимся событиям создаёт дело с неполными доказательствами',async t=>{
  const {api,sync,db}=fixture(t,{file:true});
  const {rule}=await api('post /detection',{rule:{name:'Проверить HTTP',steps:[{event_type:'web_access'}],group_by:['server_id'],threshold:1}});
  await partialWeb(sync);
  assert.equal(queue(db).items.length,1);
  db.prepare('DELETE FROM plg_sirena_events WHERE id=1').run();
  const {detection,recheck}=await drain(api);
  assert.equal(recheck.failed,1);
  assert.match(detection.warnings.join(' '),/недоступна/);
  assert.deepEqual(db.prepare('SELECT rule_id,sample_event_id FROM plg_sirena_alerts').all().map(row=>({...row})),[{rule_id:'custom_'+rule.id,sample_event_id:2}]);
  assert.equal(db.prepare('SELECT complete FROM plg_sirena_evidence').get().complete,0);
  assert.deepEqual(db.prepare('SELECT event_id FROM plg_sirena_alert_events').all().map(row=>row.event_id),[2]);
});

test('удаление старого доказательства после чтения отбрасывает только его цепочку',async t=>{
  let applied=[],seen=[];
  const harness=directRecheck(t,{
    apply(result){applied=result.matches.map(hit=>({...hit}));return applied.length;},
    async run(db,args){
      const result=sirenaRecheckMatch({db,detection:createSirenaDetection({db}),...args,max_ms:300});
      seen=result.matches.map(hit=>hit.rule_id).sort();
      db.prepare('DELETE FROM plg_sirena_events WHERE id=1').run();
      return result;
    },
  });
  const rows=seedRows(harness.db);
  harness.recheck.enqueue(rows,harness.plan,{ts:new Date().toISOString(),warnings:[]},()=>false);
  await settle(harness.db);
  assert.deepEqual(seen,[incident,'custom_7'].sort());
  assert.equal(applied.length,1);
  assert.equal(applied[0].rule_id,'custom_7');
  assert.equal(applied[0].evidence_truncated,true);
  assert.match(applied[0].reason,/недоступна/);
  assert.equal(queue(harness.db).failed,1);
  assert.equal(queue(harness.db).completed,0);
});

test('ошибка применения ограниченного разбора не оставляет пакет в очереди',async t=>{
  const harness=directRecheck(t,{
    apply(){throw new Error('apply failed');},
    async run(){assert.fail('исчерпанные попытки не должны запускать рабочий поток');},
  });
  const rows=seedRows(harness.db);
  harness.recheck.enqueue(rows,harness.plan,{ts:new Date().toISOString(),warnings:[]},()=>false);
  const state=queue(harness.db);
  state.items[0].attempts=2;
  put(harness.db,state);
  await settle(harness.db);
  const final=queue(harness.db);
  assert.equal(final.items.length,0);
  assert.equal(final.failed,1);
  const diagnostic=JSON.parse(harness.db.prepare("SELECT body FROM plg_sirena_state WHERE key='detection'").get().body);
  assert.match(diagnostic.warnings.join(' '),/Повторная проверка недоступна/);
});

test('лимит очереди сохраняет предупреждение и не создаёт неограниченный фон',async t=>{
  const {api,sync,db}=fixture(t);
  for(let i=0;i<10;i++)await preempt(()=>sync(1,[login(i+1)]));
  assert.equal(queue(db).items.length,8);
  const state=await api('get /sources');
  assert.equal(state.recheck.failed,2);
  assert.match(state.detection.warnings.join(' '),/лимит очереди/);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_events').get().n,10);
});
