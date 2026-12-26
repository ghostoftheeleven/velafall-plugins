// Local, synthetic, read-only beyond a private temporary directory. No external
// services or managed machines. Node.js 22.13 or newer.
import {fixture,login,ssh,protectedFixture} from './sirena-studio-fixture.mjs';
import {createSirenaEvents} from '../plugins/sirena/server.mjs';
import {isIP} from 'node:net';
import {performance,monitorEventLoopDelay} from 'node:perf_hooks';
const close=[];
const {db,api,sync,poll}=fixture({after:fn=>close.push(fn)},{file:true});
const codec=createSirenaEvents({isIP});
const now=Date.now();
const stats={node:process.version,input:100000};
const elapsed=async(fn,repeats=3)=>{
  const times=[];
  let result;
  const delay=monitorEventLoopDelay({resolution:10});
  delay.enable();
  await new Promise(resolve=>setTimeout(resolve,30));
  for(let i=0;i<repeats;i++){
    const t=performance.now();
    result=await fn(i);
    times.push(+(performance.now()-t).toFixed(2));
    await new Promise(resolve=>setTimeout(resolve,25));
  }
  delay.disable();
  return {ms:times,median_ms:times.slice().sort((a,b)=>a-b)[Math.floor(times.length/2)],
    max_delay_ms:+(delay.max/1e6).toFixed(2),rows:result.total??result.scanned??result.pulled,
    ...(result.truncated?{truncated:true}:{})};
};
try{
  const time=new Date(now-8640000).toISOString();
  db.prepare(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
    INSERT INTO plg_sirena_events(server_id,node_event_id,ts,category,event_type,severity,title,summary,src_ip,username,process_name,raw_log)
    SELECT 1,i,?,'ssh','ssh_failed','medium','Неудачный вход SSH','Ошибка проверки доступа','192.0.2.'||(i%250+1),'demo','sshd','sshd sample '||i FROM n`)
    .run(stats.input,time);
  const bytes=()=>db.prepare('SELECT page_size*page_count n FROM pragma_page_size,pragma_page_count').get().n;
  stats.db_bytes=bytes();
  const scan=db.prepare('SELECT * FROM plg_sirena_events WHERE id>? ORDER BY id LIMIT 250');
  const index=db.prepare('INSERT INTO plg_sirena_search(id,doc) VALUES(?,?)');
  const build=[];
  for(let i=0;i<stats.input;i+=250) {
    const t=performance.now();
    db.exec('BEGIN');
    for(const row of scan.all(i))index.run(row.id,codec.document(row));
    db.exec('COMMIT');
    build.push(performance.now()-t);
  }
  stats.index_bytes=bytes()-stats.db_bytes;
  stats.index_batch_ms=+build.sort((a,b)=>a-b)[build.length/2].toFixed(2);
  stats.cold_exact=await elapsed(()=>api('get /events',{src_ip:'192.0.2.21'}),1);
  stats.exact=await elapsed(()=>api('get /events',{src_ip:'192.0.2.21'}));
  stats.free_text=await elapsed(()=>api('get /events',{q:'текстбезсовпадений'}));
  stats.hunt_exact=await elapsed(()=>api('post /hunt',{q:'source.ip = 192.0.2.21 LAST 7d'}));
  stats.hunt_text=await elapsed(()=>api('post /hunt',{q:'summary ~ "текстбезсовпадений"'}));
  stats.first_launch=await elapsed(()=>api('post /hunt',{q:'FIRST process LAST 24h'}));
  stats.across_nodes=await elapsed(()=>api('post /hunt',{q:'event.type=ssh_failed ACROSS 2 HOSTS LAST 7d'}));
  stats.entities=await elapsed(()=>api('get /entities',{kind:'ip',days:7}));
  stats.replay=await elapsed(()=>api('post /detection/replay',{rule:{name:'demo',steps:[{event_type:'ssh_login'}]}}));
  stats.overview=await elapsed(()=>api('get /overview'));
  stats.analytics=await elapsed(()=>api('get /analytics',{days:'7'}));
  stats.pull_empty=await elapsed(()=>sync(1,[]));
  stats.pull_window=await elapsed(i=>sync(1,[ssh(i*2+1,{count:3}),login(i*2+2)]));
  const synthetic=(i,start,category)=>Array.from({length:500},(_,j)=>{
    const id=start+500*i+j;
    return {id,ts:new Date(now-300000+j).toISOString(),server_id:1,category,event_type:category==='ssh'?'ssh_failed':'net_connect',
      src_ip:'198.51.100.'+(j%240+1),username:'demo',count:1,dst_ip:'203.0.113.'+(j%128+1),dst_port:443,process_name:category==='ssh'?'sshd':'example'};
  });
  stats.pull_500_ssh=await elapsed(i=>sync(1,synthetic(i,7,'ssh')));
  stats.pull_500_network=await elapsed(i=>sync(1,synthetic(i,1507,'network')));
  stats.pull_500_docker=await elapsed(i=>sync(1,Array.from({length:500},(_,j)=>({
    id:3007+500*i+j,ts:new Date(now-600000+500*i+j).toISOString(),category:'docker',
    event_type:j%2?'docker_exec':'docker_restart_burst',details:{container:'web'},
  }))));
  stats.poll_maintenance=await elapsed(async()=>{await poll();return {};},1);
  stats.quality=(await api('get /sources')).detection;
  stats.memory_mib=Object.fromEntries(Object.entries(process.memoryUsage()).map(([k,v])=>[k,Math.round(v/1048576)]));
  const {retention,store}=protectedFixture({after:fn=>close.push(fn)},100000,99000);
  const times=[];
  let result,scanned=0,removed=0;
  do {
    const start=performance.now();
    result=retention.batch({max_events:5000,retention_days:14});
    times.push(performance.now()-start);
    scanned+=result.scanned;
    removed+=result.removed;
    if(times.length>200)throw Error('unbounded retention');
  }while(result.more);
  stats.protected={slices:times.length,scanned,removed,kept:store.size().events,
    median:+times.sort((a,b)=>a-b)[Math.floor(times.length/2)].toFixed(2),peak:+times.at(-1).toFixed(2)};
  console.log(JSON.stringify(stats,null,2));
}finally{for(const fn of close)fn();}
