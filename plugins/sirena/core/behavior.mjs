// Incremental UTC-day profiles. Only positive observations are compared.
// No task on the managed machine, no model download and no automatic response.
export function createSirenaBehavior({db,store}) {
  const write=db.prepare(`INSERT INTO plg_sirena_profiles(server_id,dimension,scope,value,day,hits,first_ts,last_ts)
    VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(server_id,dimension,scope,value,day) DO UPDATE SET
    first_ts=min(first_ts,excluded.first_ts),last_ts=max(last_ts,excluded.last_ts),hits=hits+excluded.hits RETURNING hits`);
  const known=db.prepare(`SELECT 1 FROM plg_sirena_profiles WHERE server_id=? AND dimension=? AND scope=? AND value=?
    AND day>=? AND day<=? AND first_ts<=? LIMIT 1`);
  const baseline=db.prepare(`SELECT COUNT(*) days, SUM(hits) n, AVG(hits) avg, MAX(hits) peak FROM plg_sirena_profiles
    WHERE server_id=? AND dimension=? AND scope=? AND value='' AND day>=? AND day<?`);
  const today=db.prepare(`SELECT hits FROM plg_sirena_profiles WHERE server_id=? AND dimension=? AND scope=? AND value='' AND day=?`);
  const profiled=db.prepare(`SELECT count(*) n FROM plg_sirena_profiles
    WHERE server_id=? AND dimension=? AND day=? AND value<>''`);
  const record=db.prepare(`INSERT OR IGNORE INTO plg_sirena_signals(server_id,event_id,kind,value,signal,reason,risk,ts)
    VALUES(?,?,?,?,?,?,?,?)`);
  const active=db.prepare(`SELECT id,event_id,signal,risk,reason,ts FROM plg_sirena_signals
    WHERE kind=? AND value=? AND server_id=? AND ts BETWEEN ? AND ? ORDER BY ts DESC,id DESC LIMIT ?`);
  const claim=db.prepare('UPDATE plg_sirena_signals SET alert_id=? WHERE id IN (SELECT value FROM json_each(?)) AND alert_id IS NULL');
  const stamp=ts=>new Date(ts).toISOString();
  const maxRows=150000;
  let capacity=-1;
  const remaining=()=>Math.max(0,maxRows-db.prepare('SELECT count(*) n FROM plg_sirena_profiles').get().n);
  function increment(group,value,day,hits,ts) {
    // SQLite counts a conflict UPDATE as a change too. Only a new row has
    // a total equal to this positive increment. Updating a known profile
    // must remain possible even at the row limit.
    if(write.get(...group,value,day,hits,ts,ts).hits===hits)capacity--;
  }
  function observe(events,emit) {
    const policy=store.behavior();
    if (!policy.enabled || !events.length) return 0;
    let created=0;
    const earliest=stamp(Date.now()-(policy.days+1)*86400000);
    if(capacity<0) capacity=remaining();
    const fresh=events.filter(e=>!e.suppressed && e.origin==='live' && e.ts>=earliest);
    const volume=new Map();
    const touched=new Map();
    const used=new Map();
    let limited=false;
    function signal(e,kind,value,key,reason,risk) {
      if (!value) return;
      const result=record.run(e.server_id,e.id,kind,value,key,reason,risk,e.ts);
      if (!result.changes) return;
      const id=JSON.stringify([kind,value,e.server_id]);
      if(!touched.has(id))touched.set(id,{kind,value,server:e.server_id,ids:new Set(),times:[]});
      const group=touched.get(id);
      group.ids.add(Number(result.lastInsertRowid));
      group.times.push(Date.parse(e.ts));
    }
    function feature(e,key,scope,v,kind,value,risk,reason,min=3) {
      if (!v || !value) return;
      const day=e.ts.slice(0,10),since=stamp(Date.parse(e.ts)-policy.days*86400000).slice(0,10);
      const group=[e.server_id,key,String(scope||'').slice(0,128)], item=String(v).slice(0,192);
      // High-cardinality activity on one host cannot fill the entire profile
      // table. The raw event and ordinary matching are independent of this cap.
      const quota=e.server_id+'/'+key+'/'+day;
      if(!used.has(quota))used.set(quota,profiled.get(e.server_id,key,day).n);
      if(!known.get(...group,item,day,day,day+'T23:59:59.999Z')){
        if(used.get(quota)>=256){limited=true;return;}
        if(capacity<2 && (!capacity || !today.get(...group,day))){limited=true;return;}
        used.set(quota,used.get(quota)+1);
      }
      const prior=baseline.get(...group,since,day);
      if (prior.days>=2 && prior.n>=min && !known.get(...group,item,since,day,e.ts)) {
        signal(e,kind,value,key,reason+' За '+policy.days+' дн. в профиле '+prior.n+' наблюдений.',risk);
      }
      increment(group,'',day,e.count,e.ts);
      increment(group,item,day,e.count,e.ts);
    }
    for (const e of fresh.sort((a,b)=>a.ts<b.ts?-1:a.ts>b.ts?1:a.id-b.id)) {
      const d=JSON.parse(e.details_json);
      if (e.event_type==='ssh_login' && e.username) {
        const u=e.username, hour=e.ts.slice(11,13);
        feature(e,'ssh_key',u,d.fingerprint,'user',u,45,'У пользователя новый отпечаток ключа SSH.',2);
        feature(e,'login_hour',u,hour,'user',u,25,'Вход в необычный час, '+hour+':00 UTC.',5);
        feature(e,'login_source',u,e.src_ip,'user',u,20,'Первый вход с адреса '+e.src_ip+'.');
        feature(e,'login_country',u,e.country,'user',u,20,'Новая страна входа '+e.country+'.');
      }
      if (e.process_name && ['execve','suspicious_exec','listen_added'].includes(e.event_type)) {
        feature(e,'program','',e.process_name,'process',e.process_name,30,'Впервые замечен процесс '+e.process_name+'.');
      }
      if (e.event_type==='net_connect' && e.dst_ip && d.direction!=='in') {
        const endpoint=JSON.stringify([d.protocol||'',e.dst_ip,e.dst_port]);
        const addr=e.dst_ip+' порт '+(e.dst_port||'неизвестен')+'.';
        if(e.process_name)feature(e,'endpoint',e.process_name,endpoint,'process',e.process_name,35,'Новое назначение процесса, '+addr);
        else if(d.direction==='out')feature(e,'host_endpoint','',endpoint,'host',String(e.server_id),20,
          'Новое исходящее подключение ноды, '+addr+' Процесс неизвестен.');
      }
      if (e.category==='docker' && e.entity_id) {
        feature(e,'image',e.entity_id,d.image,'container',e.entity_id,25,'Изменился образ контейнера.',2);
        feature(e,'action',e.entity_id,d.action,'container',e.entity_id,20,'Новый тип действия с контейнером.');
        if (e.event_type==='docker_restart_burst') signal(e,'container',e.entity_id,'restarts','Повторные запуски контейнера.',40);
        if (e.event_type==='docker_exec') signal(e,'container',e.entity_id,'interactive','Запуск программы в работающем контейнере.',25);
      }
      if (e.event_type==='vpn_new_source' && e.src_ip) signal(e,'ip',e.src_ip,'vpn_source','Новый источник VPN.',20);
      const k=e.server_id+'/'+e.category+'/'+e.ts.slice(0,10);
      const item=volume.get(k)||{n:0};
      volume.set(k,{n:item.n+e.count,e});
    }
    for(const {n,e} of volume.values()) {
      const day=e.ts.slice(0,10),since=stamp(Date.parse(e.ts)-policy.days*86400000).slice(0,10);
      const group=[e.server_id,'volume',e.category];
      const prior=baseline.get(...group,since,day);
      const previous=today.get(...group,day)?.hits||0;
      if(!previous && !capacity){limited=true;continue;}
      const limit=Math.ceil(Math.max(30,prior.peak*2,prior.avg*4));
      if(prior.days>=3 && previous<limit && previous+n>=limit) {
        signal(e,'host',String(e.server_id),'volume','Всплеск '+e.category+' за день, '+(previous+n)+' при среднем '+Math.round(prior.avg)+'.',45);
      }
      increment(group,'',day,n,e.ts);
    }
    if(limited)store.set('profile_sampled',Date.now());
    if (!capacity && !store.get('profile_full',false))store.set('profile_full',true);
    // One ordered pass per affected object. Include the following hour for
    // late arrivals. Each kind contributes once, with one representative
    // event as evidence. A burst of repeated signals cannot increase risk.
    const hour=3600000,deadline=performance.now()+60;
    let remainingRows=12000,incomplete=false;
    for(const {kind,value,server,ids:changed,times} of touched.values()) {
      const spans=[];
      for(const ms of times.sort((a,b)=>a-b)) {
        if(spans.length && ms-hour<=spans.at(-1)[1])spans.at(-1)[1]=ms+hour;
        else spans.push([ms-hour,ms+hour]);
      }
      for(const [start,end] of spans) {
        if(!remainingRows || performance.now()>deadline){incomplete=true;remainingRows=0;break;}
        const limit=Math.min(4096,remainingRows);
        const rows=active.all(kind,value,server,stamp(start),stamp(end),limit+1);
        const truncated=rows.length>limit;
        if(truncated){incomplete=true;rows.pop();}
        remainingRows-=rows.length;
        const latest=new Map();
        let best=null,until=0;
        function finish() {
          const {risk,proof}=best;
          const reason=proof.map(r=>r.reason+' (+'+r.risk+')').join(' ');
          const ids=[...new Set(proof.map(r=>r.event_id))];
          const hit=emit({server_id:server,rule_id:'behavior',version:1,fingerprint:'behavior:'+JSON.stringify([server,kind,value]),
            severity:risk>=85?'high':'medium',title:'Изменение поведения · '+value,description:'Риск '+risk+' из 100. '+reason,
            reason,group:{kind,value,risk},count:ids.length,first_ts:proof.at(-1).ts,last_ts:proof[0].ts,
            event_ids:ids,sample_event_id:ids[0],evidence_truncated:truncated,
            username:kind==='user'?value:null,src_ip:kind==='ip'?value:null,process_name:kind==='process'?value:null});
          if(hit?.id)claim.run(hit.id,JSON.stringify(proof.map(r=>r.id)));
          if(hit?.created) created++;
          best=null;
        }
        for(const row of rows.reverse()){
          const at=Date.parse(row.ts);
          if(best && at>until)finish();
          latest.delete(row.signal);
          latest.set(row.signal,{...row,at});
          let risk=0,fresh=false;
          for(const [key,item] of latest){
            if(item.at<at-hour){latest.delete(key);continue;}
            risk+=item.risk;
            fresh ||= changed.has(item.id);
          }
          if(!fresh || risk<policy.threshold || (best && risk<best.risk))continue;
          if(!best)until=at+hour;
          best={risk:Math.min(100,risk),proof:[...latest.values()].reverse()};
        }
        if(best)finish();
      }
      if(!remainingRows)break;
    }
    if(incomplete || !remainingRows)store.set('behavior_incomplete',Date.now());
    return created;
  }
  function cleanup() {
    const cutoff=new Date(Date.now()-31*86400000).toISOString();
    db.prepare('DELETE FROM plg_sirena_profiles WHERE day<?').run(cutoff.slice(0,10));
    db.prepare('DELETE FROM plg_sirena_signals WHERE ts<?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_daily WHERE day<?').run(new Date(Date.now()-90*86400000).toISOString().slice(0,10));
    capacity=remaining();
    store.set('profile_full',!capacity);
  }
  return {observe,cleanup};
}
