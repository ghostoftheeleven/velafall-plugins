import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {isIP} from 'node:net';
import {gzipSync} from 'node:zlib';
import {AGENT_VERSION,register,createSirenaEvents,createSirenaRetention,createSirenaStore} from '../plugins/sirena/server.mjs';

export const stamp=(delta=0)=>new Date(Date.now()+delta).toISOString();
export const noop=()=>{};
export const ssh=(id,change={})=>({id,ts:stamp(-10000),category:'ssh',event_type:'ssh_failed',
  severity:'low',src_ip:'192.0.2.1',username:'demo',process_name:'sshd',count:1,title:'Неудачный вход',...change});
export const login=(id,change={})=>ssh(id,{ts:stamp(-3000),event_type:'ssh_login',title:'Успешный вход',...change});
export function fixture(t,{file=false,notify=async()=>true,windows=()=>[],seed=noop}={}) {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'sirena2-'));
  const name=file?path.join(dir,'sirena.db'):':memory:';
  const db=new DatabaseSync(name);
  db.exec('PRAGMA foreign_keys=ON;PRAGMA journal_mode=WAL');
  const panel=file?new DatabaseSync(path.join(dir,'inventory.db')):db;
  panel.exec(`CREATE TABLE servers(id INTEGER PRIMARY KEY,name TEXT,host TEXT,status TEXT,remote_panel_id INTEGER);
    INSERT INTO servers VALUES(1,'EU-1','node1','online',NULL),(2,'EU-2','node2','online',NULL);
    CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT,level TEXT,type TEXT,entity_kind TEXT,entity_id TEXT,message TEXT,
      created_at TEXT,audit_actor TEXT,audit_ip TEXT,audit_service TEXT,audit_port INTEGER);`);
  if(file)db.prepare('ATTACH DATABASE ? AS panel').run(path.join(dir,'inventory.db'));
  const routes=new Map(),polls=[],queue=[],calls=[],f2bCalls=[],f2bQueue=[],menu=[],settings=new Map(),writes=[];
  const f2bState={installed:false,running:false,version:'',config:{},jails:[]};
  let teardown;
  const ctx={
    db,
    transaction(fn){
      if(db.isTransaction)return fn();
      db.exec('BEGIN');
      try{const x=fn();db.exec('COMMIT');return x;}catch(error){db.exec('ROLLBACK');throw error;}
    },
    router:Object.fromEntries(['get','post','patch','delete','put'].map(k=>[k,(path,cb)=>routes.set(k+' '+path,cb)])),
    asyncHandler:fn=>fn,parseId:Number,HttpError:class extends Error{constructor(status,m){super(m);this.status=status;}},
    getSetting:k=>settings.get(k),setSetting:(k,v)=>settings.set(k,v),getUsedPorts:()=>[{port:9090,protocol:'tcp'}],
    scheduleInterval:cb=>polls.push(cb),registerMenu:m=>menu.push(...m),registerNodeBadges:noop,registerUninstallBlocker:noop,
    registerNodeTeardown:fn=>{teardown=fn;},events:{log:noop},live:{notify:noop},migration:{isBackgroundPaused:()=>false},
    telegram:{notify:async msg=>{writes.push(msg);return notify(msg);}},
    agent:{
      windowsHosts:windows,
      async run(server,operation,args) {
        if(operation==='inspect'&&args.mode==='fail2ban-status'){
          f2bCalls.push({id:server.id,operation,args});
          const value=f2bQueue.shift()||f2bState;
          return {code:0,stdout:'---DEMENTIA_SIRENA_FAIL2BAN---\n'+JSON.stringify(value)+'\n---END_DEMENTIA_SIRENA_FAIL2BAN---'};
        }
        calls.push({id:server.id,operation,args});
        assert.equal(args.mode,'pull');
        const {events=[],...extra}=queue.shift()||{};
        const value={running:true,auditd_mode:'fallback',agent_version:AGENT_VERSION,events,
          cursor:events.at(-1)?.id??Number(args.cursor),...extra};
        return {code:0,stdout:'---DEMENTIA_SIRENA_PULL---\n'+JSON.stringify(value)+'\n---END_DEMENTIA_SIRENA_PULL---'};
      },
    },
    ssh:{runExclusive:(_,fn)=>fn()},
  };
  seed(db);
  let stop=register(ctx);
  function restart(){stop();routes.clear();polls.length=0;stop=register(ctx);}
  function halt(){const current=stop;stop=()=>{};current();}
  t.after(()=>{stop();db.close();if(file)panel.close();fs.rmSync(dir,{recursive:true,force:true});});
  function install(id){
    db.prepare("INSERT OR REPLACE INTO plg_sirena_nodes(server_id,agent_version,installed,status) VALUES(?,?,1,'running')").run(id,AGENT_VERSION);
  }
  async function api(route,body={},params={},role='admin'){
    const fn=routes.get(route);
    assert.ok(fn,'missing: '+route);
    let response;
    const req={body,params,query:route.startsWith('get ')?body:{},user:{role,username:role+'-one'}};
    await fn(req,{json:v=>{response=v;},send:v=>{response=v;},setHeader:noop});
    return response;
  }
  async function sync(id,events,options={},next=null){
    if(!db.prepare('SELECT 1 FROM plg_sirena_nodes WHERE server_id=?').get(id))install(id);
    queue.push({events,...options});
    if(next)queue.push(next);
    return api('post /nodes/:id/sync',{},{id});
  }
  return {api,sync,db,panel,dir,menu,calls,f2bCalls,f2bQueue,f2bState,queue,writes,settings,restart,halt,install,transaction:ctx.transaction,teardown:()=>teardown({id:1}),poll:()=>polls[0]()};
}

// Many ties in ts, with a protected prefix and a small unlinked tail.
export function protectedFixture(t,count,protectedCount) {
  const {db,transaction}=fixture(t,{file:true});
  const ts=stamp(-100000);
  db.prepare(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
    INSERT INTO plg_sirena_events(server_id,node_event_id,ts,category,event_type,severity,title)
      SELECT 1,i,?,'web','web_access','low','Test' FROM n`).run(count,ts);
  db.prepare(`INSERT INTO plg_sirena_alerts(id,server_id,rule_id,fingerprint,severity,title,first_seen_at,last_seen_at,updated_at)
    VALUES(1,1,'sample','sample','high','Test',?,?,?)`).run(ts,ts,ts);
  db.prepare('INSERT INTO plg_sirena_alert_events(alert_id,event_id) SELECT 1,id FROM plg_sirena_events WHERE id<=?').run(protectedCount);
  const store=createSirenaStore({db,transaction,codec:createSirenaEvents({isIP})});
  const retention=createSirenaRetention({db,transaction,store,gzipSync});
  return {db,store,retention};
}
