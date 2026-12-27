import test from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as flush } from 'node:timers/promises';
import { mount } from '../plugins/sirena/client.mjs';
import { mountSirena } from '../plugins/sirena/ui/entry.mjs';
import { readText, sha256 } from './lib/artifacts.mjs';
import { fixture as runtime } from './sirena-studio-fixture.mjs';

function fixture() {
  const calls = [];
  const nodes = [{server_id:7,name:'edge-02',installed:true,status:'running'}];
  const alert = {id:24,title:'Вход по SSH после трёх ошибок',severity:'critical',status:'open',server_id:7,server_name:'edge-02',username:'demo',
    src_ip:'192.0.2.11',origin:'live',event_count:3,linked_events_count:3,rule_id:'ssh_compromise_suspected',
    first_seen_at:'2026-12-19T03:14:00Z',last_seen_at:'2026-12-19T03:14:17Z'};
  const events = [
    {id:7,event_type:'ssh_failed',category:'ssh',count:3,title:'Три отказа SSH',ts:'2026-12-19T03:14:00Z',end_ts:'2026-12-19T03:14:02Z',ingested_at:'2026-12-19T03:14:19Z'},
    {id:8,event_type:'ssh_login',category:'ssh',title:'Успешный вход по ключу',ts:'2026-12-19T03:14:17Z',ingested_at:'2026-12-19T03:14:17Z'},
    {id:9,event_type:'service_update',category:'docker',title:'Обновление Caddy',origin:'panel',ts:'2026-12-19T03:15:12Z',context_note:'Ожидался перезапуск сервиса.'},
    {id:10,event_type:'drift_ssh_key',category:'fim',title:'Изменение ключей SSH',ts:'2026-12-19T03:16:08Z',file_path:'/home/demo/.ssh/authorized_keys'},
  ].map(ev=>({severity:'high',origin:'live',server_id:7,server_name:'edge-02',username:'demo',src_ip:'192.0.2.11',...ev}));
  const rule = {id:4,version:3,name:'Связанные входы',severity:'high',threshold:3,window_sec:1800,enabled:true,
    group_by:['server_id','src_ip'],steps:[{event_type:'ssh_failed'},{event_type:'ssh_login'}]};
  const entry = {kind:'ip',value:'192.0.2.11',risk:82,nodes:3,hits:13,signals:1,first_seen:events[0].ts,last_seen:events[1].ts};
  const data = {
    alert,events,total_events:305,timeline:events.map(ev=>({...ev,kind:'event'})),
    iocs:{ips:[{ip:alert.src_ip}],users:['demo'],files:['/home/demo/.ssh/authorized_keys'],processes:['sshd'],nodes:[]},
    evidence:{rule_version:4,reason:'Вход по SSH с того же IP после серии отказов.',group:{src_ip:'192.0.2.11'},event_ids:[7,8],complete:true},
    related_alerts:[{...alert,id:37,title:'Серия ошибок'}],
  };
  const batch = {id:14,name:'Загрузка',format:'jsonl',count:4,created_at:'2026-12-19T10:00:00Z',first_ts:events[0].ts,last_ts:events.at(-1).ts};
  const policy = {max_gb:1,archive_gb:3,archive_days:90,category_days:{ssh:14}};
  const sources = {
    nodes:[{...nodes[0],last_sync_at:events[1].ts,gap_count:2,dropped:5,write_errors:1,parse_errors:2,throttled:0,lag_seconds:3,
      buffer_bytes:4096,oldest_id:22,latest_id:111,last_cursor:105,sources:{auth:{state:'ok',last_event_at:events[1].ts}}}],
    storage:{database:'dedicated',bytes:78643200,archived:27,archive_bytes:32768,events:5000,protected:6,discarded:5,skipped_evidence:0,oldest_ts:events[0].ts,policy},
    notifications:{pending:3,failed:1,sent:25},imports:[batch],panel:{gap_count:1,cursor:2,last_sync_at:events[0].ts},
    detection:{truncated:true,scanned:5000,ts:events[2].ts,warnings:['Превышено время анализа']},
  };
  const saved = [{id:12,name:'Входы по ключу',q:'event.type = ssh_login LAST 7d',origin:'live'}];
  const overview = {
    summary:{installed_nodes:2,total_nodes:3,running_nodes:2,open_alerts:4,critical_alerts:1,high_alerts:2,events_24h:38147,active_blocks:3},
    nodes,windows:[],sirena:{gaps:2,lagging:0,undelivered:1,
      priority:[{...alert,risk:92,reason:data.evidence.reason},
        {...alert,id:25,title:'Изменение ключей SSH',risk:65,severity:'high',reason:'Ключ появился после входа.'}],
      signals:[{kind:'ip',value:entry.value,reason:'Ранее не наблюдался на этом сервере',risk:42,server_id:7,ts:events[0].ts}]},
    timeline_24h:Array.from({length:24},(_,i)=>({hour:i+':00',total:(i*17)%47,high_plus: i%7===0?9:0})),
  };
  const routes = {
    '/session':{role:'admin'},'/overview':overview,'/nodes':{nodes},'/alerts':{alerts:[alert],total:1},'/alerts/24':data,
    '/alerts/24/related':data,'/alerts/24/events':{...data,linked:1},'/alerts/24/package':{data:'AAH/',redacted:true,events:305},
    '/events':{events,total:4},'/hunt':{events,total:4,from:events[0].ts,to:events.at(-1).ts,elapsed_ms:8,rule},
    '/hunt/saved':{items:saved},'/entities':{items:[entry],total:1},'/entities/detail':{...entry,events,alerts:[alert],
      reasons:['Три срабатывания за час'],related:[{kind:'user',value:'demo',hits:1}]},
    '/detection':{rules:[rule],templates:[rule],behavior:{enabled:true,days:7,threshold:60}},
    '/detection/4/versions':{versions:[{version:1,actor:'admin',created_at:events[1].ts,rule:{...rule,name:'Начальные условия'}}]},
    '/detection/sigma':{rule},'/detection/replay':{scanned:7,truncated:true,warnings:['Сократите период'],
      matches:[{...alert,count:3,reason:data.evidence.reason,event_ids:[7,8],first_ts:events[0].ts,last_ts:events[1].ts}]},
    '/sources':sources,'/sources/archives':{items:[{...batch,bytes:2034}]},'/sources/import':{id:14,inserted:2,skipped:0,errors:[]},
    '/sources/policy':{policy},'/sources/retry':{queued:1},'/sources/archives/14':{data:'AQID'},
    '/packages/inspect':{alert,manifest:{version:1,created_at:events[1].ts,redacted:true,events:305},events},
    '/packages/tool':{data:'AQID'},
  };
  async function apiFetch(url,init={}) {
    const path = url.replace('/api/p/sirena','').split('?')[0];
    const payload = init.body ? JSON.parse(init.body) : null;
    const method = init.method || 'GET';
    calls.push({url,path,payload,method});
    if (typeof routes[path]==='function') return routes[path](payload);
    if (path==='/detection' && method==='POST') return {rule:{...payload.rule,version:4}};
    if (path==='/behavior') return payload;
    const reply = routes[path];
    return structuredClone(reply || {});
  }
  return {calls,nodes,events,rule,alert,data,overview,routes,apiFetch};
}


// Моделируем только DOM-контракт mount и SDK. Ответы идут через делегированные
// события, без прямого обращения к состоянию экрана или импортов внутренних функций.
class Element {
  events = {};
  dataset = {};
  innerHTML = '';
  addEventListener(name,fn) { (this.events[name] ??= []).push(fn); }
  removeEventListener(name,fn) { this.events[name] = this.events[name].filter(item=>item!==fn); }
  contains() { return true; }
  querySelector() { return null; }
  closest(selector) {
    return selector.split(',').some(attr => this.hasAttribute(attr.slice(1,-1))) ? this : null;
  }
  hasAttribute(name) {
    const key = name.slice(5).replace(/-(\w)/g,(_,letter)=>letter.toUpperCase());
    return name.startsWith('data-') && Object.hasOwn(this.dataset,key);
  }
  remove() {}
}

async function setup(t,section,role='admin',options={}) {
  const mock = fixture();
  const root = new Element();
  const document = new Element();
  const downloads = [], notices = [];
  let tick;
  const previous = {document:globalThis.document,HTMLElement:globalThis.HTMLElement};
  globalThis.HTMLElement = Element;
  globalThis.document = document;
  document.body = {appendChild(){}};
  document.createElement = () => {
    const a = new Element();
    a.click = () => downloads.push({name:a.download,bytes:fetch(a.href).then(res=>res.arrayBuffer())});
    return a;
  };
  t.mock.method(globalThis,'setInterval',fn=>{tick=fn;return 0});
  let destroy;
  t.after(()=>{
    destroy?.();
    for(const [key,value] of Object.entries(previous)) {
      if(value===undefined) delete globalThis[key];
      else globalThis[key]=value;
    }
  });
  const hints = new Element();
  const controls = new Map([['[data-query-hints]',hints]]);
  root.querySelector = selector => controls.get(selector) || null;
  options.prepare?.(mock);
  const mountClient = options.mountClient || mount;
  destroy = mountClient(root,{pluginId:'sirena',version:'2.2.0',section,role,apiFetch:mock.apiFetch,
    toast:(message,type)=>notices.push({message,type}),confirm:async()=>true,...options.ctx});
  async function send(name,dataset,props={},event={}) {
    const target = Object.assign(new Element(),{dataset},props);
    const handler = (name==='keydown'?document:root).events[name][0];
    handler({target,preventDefault(){},stopPropagation(){},...event});
    await flush();
  }
  await flush();
  const click = dataset=>send('click',dataset);
  const act = (sv,value='',extra={})=>click({sv,value:String(value),...extra});
  const field = (svField,value,changed=false)=>send(changed?'change':'input',{svField},
    typeof value==='boolean'?{type:'checkbox',checked:value}:{value:String(value)});
  const file = (svFile,blob)=>send('change',{svFile},{files:[blob]});
  const key = (svField,input)=>send('keydown',{svField},{},input);
  const callsTo = path=>mock.calls.filter(item=>item.path===path);
  return {...mock,notices,act,click,field,key,file,send,downloads,callsTo,hints,controls,
    last:path=>callsTo(path).at(-1),html:()=>root.innerHTML,
    poll:async()=>{tick();await flush()},destroy};
}

test('Бандл и исходные модули дают одинаковую разметку и запросы во всех разделах', async t => {
  const css = '\n' + readText('plugins/sirena/ui/studio.css');
  const native = (root,ctx) => mountSirena(root,ctx,css);
  const sections = ['alerts','events','entities','rules','analytics','security','sources','nodes','ports','fail2ban','response','manage'];
  async function snapshot(t, mountClient) {
    t.mock.timers.enable({ apis:['Date'], now:Date.parse('2026-12-19T10:00:00Z') });
    const ui = await setup(t, 'overview', 'admin', { mountClient, prepare({routes}) {
      routes['/blocks/page'] = { blocks:[], countries:[], active:0, page:0, total:0 };
    } });
    const views = { overview:sha256(ui.html()) };
    for (const nav of sections) {
      await ui.click({nav});
      assert.ok(ui.html().includes('data-sv-section="' + nav + '"'), nav);
      views[nav] = sha256(ui.html());
    }
    return {views, calls:ui.calls, notices:ui.notices};
  }
  let expected;
  await t.test('исходные модули', async t => { expected = await snapshot(t,native); });
  await t.test('модуль для панели', async t => assert.deepEqual(await snapshot(t,mount),expected));
});

test('Обзор загружает только сводку и открывает дело с основаниями, контекстом и двумя шкалами времени',async t=>{
  const ui=await setup(t,'overview');
  assert.deepEqual(ui.calls.map(c=>c.path),['/overview']);
  assert.ok(ui.html().includes(ui.data.evidence.reason));
  assert.ok(ui.html().includes('data-open-case="24"'));
  await ui.click({openCase:'24'});
  assert.equal(ui.last('/alerts/24').method,'GET');
  assert.ok(ui.html().includes('Условия и данные правила'));
  assert.ok(ui.html().includes('v4'));
  const position = id=>ui.html().indexOf(`data-sv="case-trace" data-value="event-${id}"`);
  assert.ok(position(7)>0 && position(7)<position(8));
  await ui.act('case-order','ingest');
  assert.ok(position(8)<position(7));
  await ui.act('case-trace','event-9');
  assert.ok(ui.html().includes(ui.events[2].context_note));
  await ui.poll();
  assert.equal(ui.calls.length,2);
  await ui.act('case-hunt','9');
  const search=ui.last('/hunt').payload;
  assert.equal(search.q,'host = 7');
  assert.equal(Date.parse(search.from),Date.parse(ui.events[2].ts)-3600000);
  assert.equal(Date.parse(search.to),Date.parse(ui.events[2].ts)+3600000);
  assert.ok(ui.html().includes('Вернуться к делу #24'));
});

test('У оператора только разрешённые разделы, поля и действия, в том числе в старой панели',async t=>{
  const ui=await setup(t,'events',null,{prepare:fx=>{
    fx.routes['/session'].role='operator';
    Object.assign(fx.events[0],{cmdline:'private-cmd',raw_log:'private-log',details_json:'{"test":"private-json"}',summary:'private-summary'});
  }});
  assert.equal(ui.calls[0].path,'/session');
  assert.equal(ui.callsTo('/hunt').length,1);
  assert.ok(!ui.callsTo('/events').length);
  assert.ok(!/value="(?:raw_log|cmdline|summary|match_text|details_json)"|data-sv="hunt-rule"/.test(ui.html()));
  await ui.act('hunt-event',0);
  assert.ok(!/data-ev-block|data-ev-kill|private-/.test(ui.html()));
  assert.ok(ui.html().includes('data-sv="case-choose"'));
  await ui.act('case-choose');
  await ui.act('case-attach',24);
  assert.deepEqual(ui.last('/alerts/24/events').payload,{event_ids:[7]});
  assert.ok(!ui.html().includes('data-case-triage='));
  await ui.click({alertEvents:'24',linked:'1'});
  assert.ok(ui.last('/events').url.includes('alert_id=24&linked=1'));
  await ui.click({nav:'rules'});
  assert.ok(ui.html().includes('Раздел доступен администратору'));
  assert.equal(ui.callsTo('/detection').length,0);
});

test('Ошибка определения роли не открывает административный интерфейс',async t=>{
  const ui=await setup(t,'sources',null,{prepare:fx=>{
    fx.routes['/session']=()=>{throw new Error('Войдите снова')};
  }});
  assert.equal(ui.calls.length,1);
  assert.ok(ui.html().includes('Повторить'));
  assert.ok(!ui.html().includes('data-sv="source-view"'));
});

test('Связь дел меняется отдельно от заметок, экспорт .sirena не перекодирует двоичные данные',async t=>{
  const ui=await setup(t,'alerts','operator');
  await ui.click({openCase:'24'});
  await ui.send('input',{cn:'content'},{value:'Черновик аналитика'});
  await ui.click({caseTab:'related'});
  assert.ok(ui.html().includes('Серия ошибок'));
  await ui.field('case-relatedId',38);
  await ui.act('case-link-related');
  assert.deepEqual(ui.last('/alerts/24/related').payload,{alert_id:38});
  await ui.act('case-unlink-related',37);
  assert.deepEqual(ui.last('/alerts/24/related').payload,{alert_id:37,unlink:true});
  await ui.click({caseTab:'timeline'});
  assert.ok(ui.html().includes('Черновик аналитика'));
  await ui.click({caseTab:'export'});
  await ui.act('case-package',24);
  assert.deepEqual(ui.last('/alerts/24/package').payload,{redact:true});
  assert.deepEqual(ui.downloads.map(f=>f.name),['sirena-case-24.sirena']);
  assert.deepEqual([...new Uint8Array(await ui.downloads[0].bytes)],[0,1,255]);
});

test('Готовые запросы охоты и конструктор сохраняют границы поиска по истории',async t=>{
  const ui=await setup(t,'events');
  await ui.act('event-view','hunt');
  await ui.act('hunt-example','first');
  await ui.field('hunt-field','server_id',true);
  await ui.field('hunt-value','12');
  await ui.act('hunt-add');
  await ui.act('hunt-run');
  assert.equal(ui.last('/hunt').payload.q,'host = 12 FIRST process LAST 24h');
  await ui.act('hunt-example','across');
  await ui.act('hunt-period','30d');
  await ui.act('hunt-run');
  assert.equal(ui.last('/hunt').payload.q,'event.type = ssh_failed ACROSS 2 HOSTS LAST 30d');
  await ui.field('query','ACR');
  assert.ok(ui.hints.innerHTML.includes('ACROSS 2 HOSTS'));
  await ui.act('hunt-example','files');
  await ui.act('hunt-run');
  assert.equal(ui.last('/hunt').payload.q,'category = fim AND file ^= "/etc/" LAST 7d');
});

test('Охота подсказывает локально, вставляет условия перед LAST и сохраняет запрос только по команде',async t=>{
  const ui=await setup(t,'events');
  await ui.act('event-view','hunt');
  await ui.field('query','event.');
  assert.ok(ui.hints.innerHTML.includes('event.type'));
  await ui.act('hunt-hint',0);
  await ui.act('hunt-hint',0);
  await ui.act('hunt-hint',0);
  await ui.act('hunt-period','7d');
  await ui.field('hunt-field','username',true);
  await ui.field('hunt-value','demo "test"');
  await ui.act('hunt-add');
  await ui.poll();
  assert.equal(ui.callsTo('/hunt').length,1);
  await ui.key('query',{key:'Enter',ctrlKey:true});
  const q = 'event.type = ssh_login AND user = "demo \\"test\\"" LAST 7d';
  assert.equal(ui.last('/hunt').payload.q,q);
  await ui.field('hunt-name','Мой запрос');
  await ui.act('hunt-save');
  assert.deepEqual(ui.callsTo('/hunt/saved').find(c=>c.method==='POST').payload,{name:'Мой запрос',q,origin:'live'});
  await ui.act('hunt-saved-open',0);
  await ui.act('hunt-run');
  assert.equal(ui.last('/hunt').payload.q,'event.type = ssh_login LAST 7d');
  await ui.act('hunt-saved-delete',0);
  assert.equal(ui.last('/hunt/saved/12').method,'DELETE');
});

test('По страницам Охоты границы первого ответа фиксируются в UTC и снимаются при правке',async t=>{
  const ui=await setup(t,'events','operator',{prepare:fx=>{fx.routes['/hunt'].total=120}});
  await ui.field('query','user = demo LAST 24h');
  await ui.act('hunt-run');
  await ui.act('hunt-page',50);
  const next=ui.last('/hunt').payload;
  assert.equal(next.q,'user = demo');
  assert.equal(next.offset,50);
  assert.equal(next.from,ui.events[0].ts);
  assert.equal(next.to,ui.events.at(-1).ts);
  await ui.field('hunt-from','2026-12-19T00:00',true);
  await ui.field('hunt-to','2026-12-20T03:30',true);
  await ui.act('hunt-run');
  assert.equal(ui.last('/hunt').payload.from,'2026-12-19T00:00:00.000Z');
  assert.equal(ui.last('/hunt').payload.to,'2026-12-20T03:30:00.000Z');
  assert.equal(ui.last('/hunt').payload.offset,0);
  await ui.field('hunt-to','2026-12-18T00:00',true);
  await ui.act('hunt-run');
  assert.equal(ui.callsTo('/hunt').length,4);
  assert.ok(ui.html().includes('role="alert"'));
});

test('Запоздалый результат не заменяет свежий поиск и не становится основанием правила',async t=>{
  const ui=await setup(t,'events');
  await ui.act('event-view','hunt');
  const old=Promise.withResolvers();
  ui.routes['/hunt']=({q})=>q==='user = old'?old.promise:{events:[ui.events[2]],total:1};
  await ui.field('query','user = old');
  await ui.act('hunt-run');
  await ui.field('query','user = demo');
  await ui.act('hunt-run');
  old.resolve({events:[ui.events[0]],total:1,rule:ui.rule});
  await flush();
  assert.ok(ui.html().includes(ui.events[2].title));
  assert.ok(!ui.html().includes('data-sv="hunt-rule"'));
});

test('Объект показывает причины оценки, ведёт к связанному объекту и возвращает период в поиск',async t=>{
  const ui=await setup(t,'entities','operator');
  await ui.act('entity-row',0);
  assert.ok(ui.last('/entities/detail').url.includes('value=192.0.2.11'));
  assert.ok(ui.html().includes('Три срабатывания за час'));
  await ui.act('entity-days',30);
  await ui.act('entity-open','demo',{kind:'user'});
  assert.ok(ui.last('/entities/detail').url.includes('kind=user'));
  await ui.act('entity-back');
  await ui.act('entity-hunt');
  const plan=ui.last('/hunt').payload;
  assert.equal(plan.q,'(source.ip = "192.0.2.11" OR destination.ip = "192.0.2.11")');
  assert.ok(Math.abs(Date.parse(plan.to)-Date.parse(plan.from)-30*86400000)<1000);
  assert.ok(!ui.callsTo('/nodes').length);
});

test('Переход из поиска в редактор переносит период и создаёт отключённый черновик',async t=>{
  const ui=await setup(t,'events');
  await ui.act('event-view','hunt');
  await ui.field('hunt-origin','archive',true);
  await ui.act('hunt-run');
  await ui.act('hunt-rule');
  assert.equal(ui.last('/detection').method,'GET');
  assert.ok(ui.html().includes('data-sv="rule-replay"'));
  await ui.act('rule-replay');
  const replay=ui.last('/detection/replay').payload;
  assert.equal(replay.origin,'archive');
  assert.equal(replay.from,ui.events[0].ts);
  assert.equal(replay.to,ui.events.at(-1).ts);
  assert.equal(replay.rule.enabled,false);
  assert.equal(replay.rule.notify_tg,false);
  assert.ok(ui.html().includes('Сократите период'));
  assert.ok(ui.html().includes(ui.data.evidence.reason));
  assert.equal(ui.callsTo('/detection').length,1);
  await ui.act('rule-save');
  const created=ui.callsTo('/detection').find(c=>c.method==='POST').payload;
  assert.equal(created.id,undefined);
  assert.equal(created.version,undefined);
  assert.equal(created.rule.enabled,false);
});

test('Конструктор сохраняет шаги, альтернативы, межсерверную группу, числовое сравнение и подсчёт уникальных',async t=>{
  const ui=await setup(t,'rules');
  await ui.act('rule-new');
  await ui.field('rule-name','Входы на нескольких узлах');
  await ui.field('rule-threshold',3);
  await ui.field('rule-group-0','src_ip',true);
  await ui.field('rule-distinct','server_id',true);
  await ui.field('rule-step-0-0-value','ssh_failed\nssh_login');
  await ui.act('rule-cond-add',0);
  await ui.field('rule-step-0-1-field','source_origin',true);
  await ui.field('rule-step-0-1-value','live');
  await ui.act('rule-step-add');
  await ui.field('rule-step-1-0-field','dst_port',true);
  await ui.field('rule-step-1-0-op','!=',true);
  await ui.field('rule-step-1-0-value','22');
  await ui.act('rule-replay');
  const {rule}=ui.last('/detection/replay').payload;
  assert.deepEqual(rule.steps,[{event_type:['ssh_failed','ssh_login'],source_origin:'live'},{'dst_port|neq':22}]);
  assert.equal(rule.distinct,'server_id');
  assert.deepEqual(rule.group_by,['src_ip']);
  assert.equal(rule.threshold,3);
  await ui.field('rule-distinct','src_ip',true);
  await ui.act('rule-save');
  assert.ok(ui.html().includes('должны отличаться'));
  assert.equal(ui.callsTo('/detection').length,1);
  await ui.poll();
  assert.equal(ui.callsTo('/detection').length,1);
});

test('Восстановление версии сохраняется поверх текущей, при конфликте черновик остаётся',async t=>{
  const ui=await setup(t,'rules');
  await ui.act('rule-versions',4);
  assert.ok(ui.html().includes('Начальные условия'));
  await ui.act('rule-restore',0);
  ui.routes['/detection']=()=>{throw new Error('Версия изменилась')};
  await ui.act('rule-save');
  const patch=ui.callsTo('/detection').find(c=>c.method==='POST').payload;
  assert.equal(patch.id,4);
  assert.equal(patch.version,3);
  assert.equal(patch.rule.name,'Начальные условия');
  assert.ok(ui.html().includes('Версия изменилась'));
  assert.ok(ui.html().includes('data-sv="rule-save"'));
});

test('Изменение порога во время проверки отбрасывает устаревшие совпадения',async t=>{
  const ui=await setup(t,'rules');
  const pending=Promise.withResolvers();
  ui.routes['/detection/replay']=()=>pending.promise;
  await ui.act('rule-edit',4);
  await ui.act('rule-replay');
  await ui.field('rule-threshold',8);
  pending.resolve({scanned:1,matches:[{title:'Прежний результат',count:3,reason:'Старое условие'}]});
  await flush();
  assert.ok(!ui.html().includes('Старое условие'));
  await ui.act('rule-save');
  const patch=ui.callsTo('/detection').find(c=>c.method==='POST').payload;
  assert.equal(patch.rule.threshold,8);
});

test('Импорт Sigma не создаёт активного правила, настройки поведения обновляются отдельно',async t=>{
  const ui=await setup(t,'rules');
  await ui.act('rule-view','sigma');
  await ui.act('rule-sigma-example');
  await ui.act('rule-sigma-open');
  assert.match(ui.last('/detection/sigma').payload.text,/condition: selection/);
  assert.equal(ui.callsTo('/detection').length,1);
  assert.ok(!/data-sv-field="rule-enabled" checked/.test(ui.html()));
  await ui.act('rule-close');
  await ui.act('rule-view','behavior');
  await ui.field('rule-behavior-days','14',true);
  await ui.field('rule-behavior-enabled',false,true);
  await ui.field('rule-behavior-threshold',9);
  await ui.act('rule-behavior-save');
  assert.equal(ui.callsTo('/behavior').length,0);
  await ui.field('rule-behavior-threshold',70);
  await ui.act('rule-behavior-save');
  assert.deepEqual(ui.last('/behavior').payload,{enabled:false,days:14,threshold:70});
  assert.equal(ui.last('/behavior').method,'PUT');
});

test('Диагностика показывает потери, неполный анализ, заполненные профили и не запускает повтор автоматически',async t=>{
  const ui=await setup(t,'sources','admin',{prepare:fx=>{
    fx.routes['/sources'].profile_full=true;
    fx.routes['/sources'].recheck={pending:1,completed:5,failed:1,created:2};
    Object.assign(fx.routes['/sources'].nodes[0],{degraded_until:Date.now()+500000,reduced_ssh:701});
  }});
  assert.ok(ui.html().includes('блокировки SSH приостановлены'));
  assert.ok(ui.html().includes('без IP и логина'));
  assert.ok(ui.html().includes('701'));
  assert.ok(ui.html().includes('Обнаружены разрывы'));
  assert.ok(ui.html().includes('Превышено время анализа'));
  assert.ok(ui.html().includes('Ожидают повторной проверки в фоне'));
  assert.ok(ui.html().includes('Новых инцидентов при повторе'));
  assert.ok(ui.html().includes('лимит профилей'));
  assert.ok(ui.html().includes('Удалено без архива'));
  await ui.poll();
  assert.deepEqual(ui.calls.map(c=>c.path),['/sources']);
  await ui.act('source-retry');
  assert.equal(ui.last('/sources/retry').method,'POST');
  await ui.act('source-view','storage');
  await ui.field('source-days-ssh',91);
  await ui.act('source-save');
  assert.equal(ui.callsTo('/sources/policy').length,0);
  await ui.field('source-days-ssh','');
  await ui.field('source-days-web',7);
  await ui.field('source-max_gb',0.15);
  await ui.field('source-archive_gb',0);
  await ui.act('source-save');
  assert.equal(ui.last('/sources/policy').method,'PUT');
  assert.deepEqual(ui.last('/sources/policy').payload,{category_days:{web:7},max_gb:0.15,archive_gb:0,archive_days:90});
});

test('Журнал загружается по подтверждению, поиск ограничен ID загрузки и исходным интервалом',async t=>{
  const ui=await setup(t,'sources');
  await ui.act('source-view','import');
  const text='{"type":"ssh_login","client":{"ip":"192.0.2.1"},"time":"2026-12-19T03:14:00Z"}';
  await ui.file('log',new File([text],'данные.jsonl'));
  await ui.act('source-map');
  assert.equal(ui.callsTo('/sources/import').length,0);
  await ui.act('source-import');
  assert.deepEqual(ui.last('/sources/import').payload,{name:'данные.jsonl',format:'jsonl',text,
    mapping:{event_type:'type',src_ip:'client.ip',ts:'time'}});
  await ui.act('source-import-open',14);
  const plan=ui.last('/hunt').payload;
  assert.equal(plan.origin,'import');
  assert.equal(plan.import_id,14);
  assert.equal(plan.from,'2026-12-19T03:14:00.000Z');
  assert.equal(plan.to,'2026-12-19T03:17:00.000Z');
  await ui.act('hunt-event',0);
  assert.ok(ui.html().includes('Только просмотр'));
  assert.ok(!/data-ev-block|data-ev-kill|data-ev-to-case|data-sv="case-choose"/.test(ui.html()));
});

test('Лимит UTF-8 проверяется в байтах, длина журналов и сопоставление проверяются до отправки',async t=>{
  const ui=await setup(t,'sources');
  await ui.act('source-view','import');
  await ui.field('source-name','Журнал');
  await ui.field('source-text','я'.repeat(140000));
  await ui.act('source-import');
  assert.ok(ui.html().includes('ограничена 256 КиБ'));
  await ui.field('source-text','{}\n'.repeat(1001));
  await ui.act('source-import');
  assert.ok(ui.html().includes('ограничена 256 КиБ'));
  await ui.field('source-text','{}');
  await ui.field('source-mapping','[]');
  await ui.act('source-import');
  assert.equal(ui.callsTo('/sources/import').length,0);
  await ui.field('source-format','syslog',true);
  await ui.field('source-text','Dec 17 10:11:12 edge hello: ok');
  await ui.act('source-import');
  assert.equal(ui.last('/sources/import').payload.format,'syslog');
  assert.equal(ui.last('/sources/import').payload.mapping,undefined);
});

test('Архивы запрашиваются по 500 строк, внутри страницы нарезаются локально и открываются только для чтения',async t=>{
  const ui=await setup(t,'sources');
  const row=ui.routes['/sources/archives'].items[0];
  const rows=Array.from({length:500},(_,i)=>({...row,id:501-i}));
  ui.routes['/sources/archives']={items:rows,total:501};
  await ui.act('source-view','archives');
  assert.ok(ui.last('/sources/archives').url.endsWith('offset=0'));
  assert.ok(ui.html().includes('Архив #501'));
  await ui.act('source-archive-page',50);
  assert.ok(ui.html().includes('Архив #451'));
  assert.equal(ui.callsTo('/sources/archives').length,1);
  ui.routes['/sources/archives']={items:[{...row,id:1}],total:501};
  await ui.act('source-archive-page',500);
  assert.ok(ui.last('/sources/archives').url.endsWith('offset=500'));
  await ui.act('source-archive-hunt',1);
  assert.equal(ui.last('/hunt').payload.origin,'archive');
  await ui.act('hunt-event',0);
  assert.ok(ui.html().includes('Только просмотр'));
  assert.ok(!/data-sv="case-choose"|data-ev-block|data-ev-kill/.test(ui.html()));
});

test('Просмотр .sirena не меняет живые данные, отсекает большие файлы и экранирует текст',async t=>{
  const ui=await setup(t,'sources');
  ui.routes['/packages/inspect'].alert.title='<b>Текст</b>';
  await ui.act('source-view','package');
  await ui.file('package',new File([new Uint8Array(1024*1024+1)],'large.sirena'));
  assert.ok(ui.html().includes('Архив больше 1 МиБ'));
  assert.equal(ui.callsTo('/packages/inspect').length,0);
  await ui.file('package',new File([new Uint8Array([0,1,255])],'case.sirena'));
  assert.equal(ui.callsTo('/packages/inspect').length,0);
  await ui.act('source-inspect');
  assert.deepEqual(ui.last('/packages/inspect').payload,{data:'AAH/'});
  assert.ok(ui.html().includes('&lt;b&gt;Текст&lt;/b&gt;'));
  assert.ok(!ui.html().includes('data-open-case'));
  assert.deepEqual(ui.calls.map(c=>c.path),['/sources','/packages/inspect']);
  await ui.act('source-tool');
  assert.deepEqual(ui.downloads.map(f=>f.name),['standalone.mjs']);
  assert.deepEqual([...new Uint8Array(await ui.downloads[0].bytes)],[1,2,3]);
});

test('Проверка из загруженного журнала сохраняет выбор файла до явного снятия, черновик выгружается локально',async t=>{
  const ui=await setup(t,'sources');
  await ui.act('source-view','import');
  await ui.act('source-import-open',14);
  await ui.act('hunt-rule');
  await ui.act('rule-replay');
  const first=ui.last('/detection/replay').payload;
  assert.equal(first.import_id,14);
  assert.equal(first.origin,'import');
  await ui.act('rule-all-imports');
  await ui.act('rule-replay');
  assert.equal(ui.last('/detection/replay').payload.import_id,undefined);
  await ui.act('rule-export');
  assert.equal(ui.downloads[0].name,'rule.json');
  const rule=JSON.parse(new TextDecoder().decode(await ui.downloads[0].bytes));
  assert.deepEqual(rule.steps,ui.rule.steps);
  assert.equal(rule.enabled,false);
  assert.equal(ui.callsTo('/detection').length,1);
});

test('Для дела с ручными привязками основания не включают записи, добавленные аналитиком',async t=>{
  const ui=await setup(t,'overview','admin',{prepare:fx=>{
    fx.events[3].link_source='manual';
    fx.data.evidence.event_ids.push(10);
  }});
  await ui.click({openCase:'24'});
  assert.ok(ui.html().includes('Добавлено вручную'));
  assert.ok(ui.html().includes('#7, #8'));
  assert.ok(!ui.html().includes('#7, #8, #10'));
});

test('Кнопки инцидента передают его ID и статус, пустой ID и служебные поля игнорируются', async t => {
  const ui = await setup(t, 'alerts');
  await ui.click({alertAck:''});
  await ui.click({hostId:'7'});
  assert.equal(ui.calls.filter(call => call.method === 'PATCH').length, 0);
  for (const [action, status] of [['alertAck','ack'], ['alertResolve','resolved'], ['alertReopen','open']]) {
    await ui.click({hostId:'7', [action]:'24'});
    const request = ui.last('/alerts/24');
    assert.equal(request.method, 'PATCH');
    assert.deepEqual(request.payload, {status});
  }
  assert.equal(ui.calls.filter(call => call.method === 'PATCH').length, 3);
});

test('Предпросмотр и создание исключения используют одинаковые условия отбора', async t => {
  const ui = await setup(t, 'alerts');
  await ui.click({alertExclude:'24'});
  for (const [key, value] of Object.entries({
    name:'Тест', server_id:'7', src_ip:' 192.0.2.11 ', title_contains:' SSH ', expires_days:'7',
  })) ui.controls.set(`[data-exm="${key}"]`, {value});
  await ui.click({exmPreview:''});
  const criteria = ui.last('/exclusions/preview').payload;
  assert.deepEqual(criteria, {
    action:'suppress_alerts', server_id:7, rule_id:null, category:null, event_type:null, src_ip:'192.0.2.11',
    username:null, process_name:null, cmdline_contains:null, file_path_contains:null, title_contains:'SSH',
  });
  await ui.click({exmSubmit:''});
  const request = ui.callsTo('/exclusions').find(item => item.method === 'POST');
  assert.deepEqual(request.payload, {...criteria, name:'Тест', expires_days:7, resolve_matching:false});
});

test('Начальный профиль можно расширить перед установкой без обращения к ноде',async t=>{
  const ui=await setup(t,'nodes','admin',{prepare:fx=>{fx.routes['/nodes'].nodes[0].installed=false;}});
  await ui.click({nodeInstall:'7'});
  const selected=()=>[...ui.html().matchAll(/data-im-module="([\w_]+)" checked/g)].map(m=>m[1]).sort();
  assert.deepEqual(selected(),['fim','ssh','systemd']);
  await ui.click({imPreset:'vpn'});
  assert.deepEqual(selected(),['fim','network','ssh','systemd','vpn']);
  await ui.click({imPreset:'containers'});
  assert.deepEqual(selected(),['docker','docker_logs','fim','network','ssh','systemd']);
  await ui.click({imPreset:'full'});
  assert.equal(selected().length,10);
  await ui.click({imPreset:'basic'});
  assert.deepEqual(selected(),['fim','ssh','systemd']);
  assert.equal(ui.calls.filter(c=>c.method!=='GET').length,0);
});

test('Окно установки описывает реальные модули, квоты и границы фонового сбора',async t=>{
  const ui=await setup(t,'nodes');
  await ui.click({nodeInstall:'7'});
  const html=ui.html();
  assert.ok(html.includes('Процессы (выборка /proc, доступный auditd)'));
  assert.ok(!html.includes('Auditd / Exec (автоустановка)'));
  for(const key of ['CPUQuota=10%','MemoryHigh=64M','MemoryMax=96M','nice до 10','docker_logs'])assert.ok(html.includes(key),key);
  assert.equal(ui.calls.filter(c=>c.method!=='GET').length,0);
});

test('Сохранение карточки оставляет черновик заметки, ожидание старого дела не заменяет новое',async t=>{
  const ui=await setup(t,'overview');
  const delayed=Promise.withResolvers();
  ui.routes['/alerts/25']=()=>delayed.promise;
  await ui.click({openCase:'25'});
  await ui.click({openCase:'24'});
  delayed.reject(new Error('Устаревший ответ'));
  await flush();
  assert.ok(ui.html().includes('Дело #24'));
  await ui.send('input',{cn:'content'},{value:'Важный черновик заметки'});
  await ui.click({caseTab:'iocs'});
  const data={title:'Проверка',status:'investigating',severity:'high',hypothesis:'Смена пользователя',tags:'a, b'};
  for(const [key,value] of Object.entries(data))ui.controls.set(`[data-ce="${key}"]`,{value});
  await ui.click({caseSave:'24'});
  const patch=ui.callsTo('/alerts/24').find(c=>c.method==='PATCH').payload;
  assert.deepEqual(patch,{...data,tags:['a','b'],resolution_note:''});
  assert.ok(ui.html().includes('Важный черновик заметки'));
});

test('Отчёт по карточке показывает реальный охват, условия и связанные дела, текст остаётся текстом',async t=>{
  const ui=await setup(t,'alerts','admin',{prepare:fx=>{
    fx.events[1].summary='[текст](пример) <тег>';
    fx.data.notes=[{actor:'аналитик',title:'Проверка',content:'Служебное уточнение',created_at:fx.events[0].ts}];
  }});
  await ui.click({openCase:'24'});
  await ui.click({caseTab:'export'});
  await ui.click({caseExport:'24',caseExportFmt:'md'});
  const report=new TextDecoder().decode(await ui.downloads[0].bytes);
  for(const fragment of ['Загружено событий 4 из 305','История в отчёте неполная','События правила · #7, #8',
    'Серия ошибок','Служебное уточнение','События правила','&lt;тег&gt;','\\[текст\\]'])assert.ok(report.includes(fragment),fragment);
  assert.ok(report.indexOf('Три отказа SSH') < report.indexOf('Успешный вход по ключу'));
});

test('Превышение общего числа событий объясняет защиту активных дел и ограничение резервной копии',async t=>{
  const ui=await setup(t,'sources','admin',{prepare:fx=>{
    Object.assign(fx.routes['/sources'].storage,{max_events:4500,retention_days:17,over_budget:false});
  }});
  assert.ok(ui.html().includes('Превышено число событий'));
  await ui.act('source-view','storage');
  assert.ok(ui.html().includes('17 дн.'));
  assert.ok(ui.html().includes('сохраняются все активные дела'));
  assert.ok(ui.html().includes('360 МиБ'));
  assert.ok(!ui.callsTo('/sources/policy').length);
});

test('Счётчик за сутки открывает те же сутки, пояснение не дублирует заголовок',async t=>{
  const ui=await setup(t,'overview','admin',{prepare:fx=>{
    fx.overview.sirena.priority[0].reason=fx.alert.title;
  }});
  assert.equal(ui.html().split(ui.alert.title).length,2);
  await ui.click({nav:'events'});
  const p=new URL(ui.last('/events').url,'https://panel.test').searchParams;
  assert.ok(Math.abs(Date.parse(p.get('to'))-Date.parse(p.get('from'))-86400000)<1000);
});

test('Аналитика в сводке загружается только по запросу администратора',async t=>{
  const ui=await setup(t,'overview','admin');
  assert.ok(ui.html().includes('Карта и аналитика'));
  assert.equal(ui.calls.filter(c=>c.path.startsWith('/analytics')).length,0);
  await ui.act('overview-analysis');
  assert.equal(ui.last('/analytics').method,'GET');
  assert.ok(ui.html().includes('data-analytics-days="7"'));
  await ui.act('overview-collapse');
  assert.ok(!ui.html().includes('data-analytics-days="7"'));
});

test('Оператор не запускает административную аналитику из сводки',async t=>{
  const op=await setup(t,'overview','operator');
  assert.ok(!op.html().includes('data-sv="overview-analysis"'));
  await op.act('overview-analysis');
  assert.equal(op.calls.filter(c=>c.path.startsWith('/analytics')).length,0);
});

test('Четыре пункта меню сохраняют все адреса и показывают инструменты без опроса серверов',async t=>{
  const {menu}=runtime(t);
  assert.deepEqual(menu.filter(item=>!item.parent).map(item=>item.label),['Сводка','Инциденты','Поиск','Управление']);
  assert.equal(menu.find(item=>item.id==='entities').parent,'events');
  assert.deepEqual(menu.filter(item=>item.parent==='overview').map(item=>item.id).sort(),['analytics','security']);
  assert.equal(menu[12].id,'manage');
  assert.ok(menu.every(item=>item.guestAllowed===false));
  const visited=[];
  const ui=await setup(t,'manage','admin',{ctx:{sectionParent:'manage',onNavigateSection:next=>visited.push(next)}});
  const links=[...ui.html().matchAll(/data-nav="([^"]+)"/g)].map(m=>m[1]).sort();
  assert.deepEqual(links,['fail2ban','nodes','ports','response','rules','sources']);
  assert.deepEqual(links,menu.filter(item=>item.parent==='manage').map(item=>item.id).sort());
  assert.doesNotMatch(ui.html(),/data-refresh|data-toggle-autorefresh/);
  await ui.poll();
  assert.deepEqual(ui.calls,[]);
  await ui.click({nav:'fail2ban'});
  assert.deepEqual(visited,['fail2ban']);
});

test('Вложенный экран показывает возврат вместо второго ряда разделов',async t=>{
  const visited=[];
  const ui=await setup(t,'sources','admin',{ctx:{sectionParent:'manage',onNavigateSection:next=>visited.push(next)}});
  assert.doesNotMatch(ui.html(),/aria-label="Инфраструктура"/);
  assert.match(ui.html(),/data-nav="manage"/);
  assert.match(ui.html(),/data-sv="source-view"/);
  await ui.click({nav:'manage'});
  assert.deepEqual(visited,['manage']);
});

test('Отчёты открываются из пустой сводки, предупреждение о паузе не перекрывается приглашением',async t=>{
  const ui=await setup(t,'overview','admin',{prepare:fx=>{fx.routes['/overview']={summary:{}}}});
  assert.match(ui.html(),/data-nav="security"/);
  assert.match(ui.html(),/Выбрать сервер/);
  assert.deepEqual(ui.calls.map(c=>c.path),['/overview']);
  ui.routes['/overview'].sirena={storage_paused:true};
  await ui.poll();
  assert.match(ui.html(),/Приём событий приостановлен/);
  assert.doesNotMatch(ui.html(),/Выбрать сервер/);
});

test('Оператор без данных видит доступное действие и не получает инструментов администратора',async t=>{
  const ui=await setup(t,'overview','operator',{prepare:fx=>{fx.routes['/overview']={summary:{}}}});
  assert.match(ui.html(),/data-nav="alerts"/);
  assert.doesNotMatch(ui.html(),/Подключите|data-nav="(?:security|nodes|manage)"/);
  await ui.click({nav:'manage'});
  assert.match(ui.html(),/Раздел доступен администратору/);
  assert.doesNotMatch(ui.html(),/data-nav="rules"/);
});

test('Лента, запрос и объекты переключаются в одной группе, смена типа запускает один поиск',async t=>{
  const ui=await setup(t,'events');
  for (const id of ['feed','hunt','entities']) assert.ok(ui.html().includes('data-sv="event-view" data-value="'+id+'"'));
  await ui.act('event-view','entities');
  assert.match(ui.html(),/data-sv-field="entity-kind"/);
  await ui.field('entity-kind','user',true);
  assert.equal(ui.callsTo('/entities').length,2);
  assert.match(ui.last('/entities').url,/kind=user/);
  await ui.act('event-view','hunt');
  assert.ok(ui.last('/hunt'));
  await ui.act('event-view','feed');
  assert.equal(ui.callsTo('/events').length,2);
});

test('В Поиске оператор переходит между запросом и объектами без открытия общей ленты',async t=>{
  const ui=await setup(t,'entities','operator');
  assert.doesNotMatch(ui.html(),/data-value="feed"/);
  await ui.act('event-view','hunt');
  assert.match(ui.html(),/data-sv-field="query"/);
  await ui.act('event-view','feed');
  assert.equal(ui.callsTo('/events').length,0);
});

test('На старой панели все вкладки инфраструктуры доступны среди первых 12 адресов',async t=>{
  const {menu,api}=runtime(t);
  const visited=[];
  const ui=await setup(t,'sources','admin',{ctx:{onNavigateSection:next=>visited.push(next)}});
  assert.match(ui.html(),/aria-label="Инфраструктура"/);
  assert.match(ui.html(),/data-nav="sources" aria-current="page"/);
  const tabs=[...ui.html().matchAll(/data-nav="([^"]+)"/g)].map(m=>m[1]);
  // The host accepts at most twelve menu entries, including nested routes.
  const routes=new Map(menu.slice(0,12).map(m=>[m.id,m]));
  for(const id of ['sources','nodes','ports','fail2ban']){
    assert.ok(tabs.includes(id),id);
    assert.equal(routes.get(id)?.guestAllowed,false,'Маршрут администратора '+id);
  }
  for(const id of tabs)assert.ok(routes.has(id),id);
  for(const role of ['operator','guest'])await assert.rejects(api('get /fail2ban',{},{},role),{status:403});
  assert.equal(ui.callsTo('/ports').length,0);
  await ui.click({nav:'nodes'});
  assert.deepEqual(visited,['nodes']);
});

test('Ссылка из инцидентов открывает зарегистрированный маршрут Fail2ban',async t=>{
  const visited=[];
  const ui=await setup(t,'alerts','admin',{ctx:{onNavigateSection:next=>visited.push(next)},
    prepare:fx=>{fx.routes['/alerts'].fail2ban_summary={inactive:1,nodes:1};}});
  assert.match(ui.html(),/data-nav="fail2ban"/);
  await ui.click({nav:'fail2ban'});
  assert.deepEqual(visited,['fail2ban']);
});

test('Прямая ссылка монтирует Fail2ban без запроса сводки и команд на нодах',async t=>{
  const next=await setup(t,'fail2ban');
  assert.match(next.html(),/data-nav="fail2ban" aria-current="page"/);
  assert.match(next.html(),/Fail2ban на нодах/);
  assert.deepEqual(next.calls.map(c=>[c.method,c.path]),[['GET','/fail2ban']]);
});

test('Инциденты показывают статус и поиск сразу, а фильтры, группы и массовые действия по запросу',async t=>{
  const ui=await setup(t,'alerts','admin',{prepare:fx=>{
    Object.assign(fx.routes['/alerts'],{max_id:24,closable:1,counts:{open:1,ack:2},
      groups:[{rule_id:fx.alert.rule_id,count:1,critical:1,closable:1}],ssh_summary:{alerts:3,ips:2,nodes:1}});
  }});
  const panel = key=>ui.html().match(new RegExp('<details data-panel="'+key+'"\\s+class=[\\s\\S]*?</details>'))?.[0] || '';
  const status=ui.html().match(/<select [^>]*data-af="status"[^>]*>([\s\S]*?)<\/select>/)?.[1];
  assert.deepEqual([...status.matchAll(/<option value="(\w+)"/g)].map(m=>m[1]),
    ['open','investigating','ack','contained','resolved','false_positive','all']);
  assert.match(status,/В работе \(2\)/);
  assert.match(panel('alert-filters'),/data-af="severity"[\s\S]+data-af="server_id"[\s\S]+data-af="idle_hours"/);
  assert.match(panel('alert-groups'),/data-group-show="ssh_compromise_suspected"/);
  assert.match(panel('alert-actions'),/data-alerts-select-page/);
  assert.match(panel('alert-actions'),/data-alerts-close-found/);
  assert.match(panel('alert-actions'),/data-respond-all-ssh/);
  const visible=ui.html().replace(/<details[\s\S]*?<\/details>/g,'');
  assert.match(visible,/data-afq/);
  assert.match(visible,/data-open-case="24"/);
  assert.doesNotMatch(visible,/data-(?:group-close|respond-all-ssh|alerts-close-found)/);

  await ui.send('change',{af:'severity'},{value:'critical'});
  await ui.send('change',{af:'server_id'},{value:'7'});
  await ui.send('change',{af:'idle_hours'},{value:'24'});
  assert.match(panel('alert-filters'),/Фильтры · 3/);
  await ui.click({groupShow:ui.alert.rule_id});
  assert.match(ui.html(),/data-alerts-clear-rule/);
  await ui.click({alertsCloseFound:''});
  assert.match(ui.html(),/критических/);
  assert.equal(ui.calls.filter(c=>c.method!=='GET').length,0);
  await ui.click({caSubmit:''});
  assert.deepEqual(ui.last('/alerts/bulk-status').payload.filter,
    {max_id:24,status:'open',severity:'critical',server_id:7,idle_hours:24,rule_id:ui.alert.rule_id});
});

test('Инциденты сохраняют поиск при опросе и сбрасывают выбор и страницу после смены статуса',async t=>{
  const ui=await setup(t,'alerts','operator',{prepare:fx=>{
    Object.assign(fx.routes['/alerts'],{total:60,ssh_summary:{alerts:3,ips:2,nodes:1},
      groups:[{rule_id:fx.alert.rule_id,count:1}]});
  }});
  assert.doesNotMatch(ui.html(),/data-(?:respond-all-ssh|group-exclude)/);
  const search={focus(){this.focused=true},setSelectionRange(a,b){this.range=[a,b]}};
  ui.controls.set('[data-afq]',search);
  document.activeElement={dataset:{afq:''},value:'edge-02',selectionStart:2,selectionEnd:4};
  await ui.poll();
  document.activeElement=null;
  assert.equal(search.focused,true);
  assert.equal(search.value,'edge-02');
  assert.deepEqual(search.range,[2,4]);

  await ui.click({alertsNext:''});
  assert.match(ui.last('/alerts').url,/offset=50/);
  await ui.send('change',{alertSelect:'24'},{checked:true});
  assert.match(ui.html(),/data-bulk-resolve-selected/);
  await ui.send('change',{af:'status'},{value:'ack'});
  assert.match(ui.last('/alerts').url,/status=ack.*offset=0/);
  assert.doesNotMatch(ui.html(),/data-bulk-resolve-selected/);
  await ui.send('change',{af:'status'},{value:'all'});
  assert.doesNotMatch(ui.last('/alerts').url,/status=/);
  assert.equal(ui.calls.filter(c=>c.method!=='GET').length,0);
});
