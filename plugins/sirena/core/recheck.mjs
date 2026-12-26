// Timeouts during live analysis must not trigger another pull or stall the
// writer. Persist just the affected IDs and per-rule digests of the policy in
// the same transaction as the cursor. Read one batch at a time on the shared reader.
export function createSirenaRecheck({db,store,transaction,jobs,createHash,policy,detection,apply,paused,now,notifyLive}) {
  const key='correlation_recheck';
  const load=()=>store.get(key,{items:[],completed:0,failed:0,created:0});
  const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
  const digest=skip=>hash(skip.map(({hit_count,last_hit_at,...rule})=>rule));
  const ruleHash=rule=>hash(rule);
  const count=db.prepare('SELECT count(*) n FROM plg_sirena_events WHERE id IN (SELECT value FROM json_each(?))');
  let timer=null,working=false,closed=false;
  function status() {
    const {items,...stats}=load();
    return {...stats,pending:items.length};
  }
  function schedule(ms) {
    if(closed||timer||working)return;
    timer=setTimeout(()=>{
      timer=null;
      void next().catch(()=>schedule(5000));
    },ms);
    timer.unref();
  }
  function usable(item,plan) {
    const active=[],valid=new Set(),stored=item.rules||{};
    const known=new Set(plan.active.map(rule=>String(rule.id)));
    let changed=digest(plan.skip)!==item.signature;
    for(const rule of plan.active){
      const prior=stored[rule.id];
      if(prior==null)continue; // created after this batch
      if(prior===ruleHash(rule)) {
        active.push(rule);
        valid.add('custom_'+rule.id);
      } else changed=true;
    }
    for(const id in stored)if(!known.has(id))changed=true;
    return {active,valid,changed};
  }
  function enqueue(rows,plan,diagnostic,banned) {
    const state=load();
    if(state.items.length>=8||rows.length>500) {
      state.failed++;
      state.last_failure=now();
      store.set(key,state);
      diagnostic.warnings.push('Исчерпан лимит очереди повторной проверки');
      return false;
    }
    const span=Math.max(1800,...plan.active.map(r=>r.window_sec||0))*1000+60000;
    const from=new Date(Math.min(...rows.map(r=>Date.parse(r.ts)))-span).toISOString();
    const to=new Date(Math.max(...rows.map(r=>Date.parse(r.end_ts||r.ts)))+span).toISOString();
    // Preserve the original Fail2ban decision without persisting IP addresses.
    const checked=new Set(),blocked=[];
    if(plan.ssh)for(const r of rows){
      if(r.event_type!=='ssh_failed'||r.origin!=='live'||!r.src_ip||r.suppressed)continue;
      const group=r.server_id+'/'+r.src_ip;
      if(checked.has(group))continue;
      checked.add(group);
      if(banned(r.server_id,r.src_ip))blocked.push(r.id);
    }
    state.items.push({ids:rows.map(r=>r.id),from,to,blocked,ssh:plan.ssh,signature:digest(plan.skip),
      rules:Object.fromEntries(plan.active.map(rule=>[rule.id,ruleHash(rule)])),ts:diagnostic.ts,attempts:0});
    store.set(key,state);
    schedule(200);
    return true;
  }
  const present=ids=>{
    const unique=[...new Set(ids)];
    return count.get(JSON.stringify(unique)).n===unique.length;
  };
  function incomplete(hits,text) {
    for(const hit of hits){
      hit.evidence_truncated=true;
      hit.description=hit.reason+=' '+text+'.';
      if(!Object.hasOwn(hit.group,'src_ip'))hit.src_ip=null;
    }
  }
  function finish(item,result,reason) {
    transaction(()=>{
      // Re-read after awaiting the worker. Further batches may have arrived.
      const state=load();
      const current=state.items[0];
      if(!current||current.ids[0]!==item.ids[0]||current.ts!==item.ts)return;
      const plan=policy(item.ssh);
      const currentRules=usable(item,plan);
      if(result) {
        // The policy may have changed while the worker was running. Built-in
        // chains are always valid; custom hits need the unchanged rule digest.
        result.matches=result.matches.filter(hit=>!hit.rule_id.startsWith('custom_')||currentRules.valid.has(hit.rule_id));
        const cited=result.matches.length;
        result.matches=result.matches.filter(hit=>present(hit.event_ids||[]));
        const missing=result.missing||!present(item.ids)||result.matches.length!==cited;
        let incompleteReason=null;
        if(current.history_changed)incompleteReason='За время ожидания удалены события из проверяемого интервала';
        else if(missing)incompleteReason='Часть событий уже недоступна';
        if(incompleteReason)incomplete(result.matches,incompleteReason);
        if(!reason)reason=incompleteReason;
        if(!reason&&currentRules.changed)reason='Правила или исключения изменились';
        if(!reason&&result.truncated)reason='Повторная проверка выполнена частично';
        state.created+=apply(result,plan,current.blocked);
      } else if(!reason&&currentRules.changed)reason='Правила или исключения изменились';
      const diagnostic={ts:now(),scanned:result?.scanned||0,truncated:!!reason,warnings:result?.warnings||[]};
      if(reason) {
        diagnostic.warnings=[reason,...diagnostic.warnings];
        state.failed++;
        state.last_failure=diagnostic.ts;
        store.set('last_incomplete',diagnostic);
      } else {
        state.completed++;
        state.last_success=diagnostic.ts;
      }
      state.items.shift();
      store.set(key,state);
      store.set('detection',diagnostic);
    });
    notifyLive();
  }
  function fallback(item,unavailable) {
    let result=null,reason=unavailable;
    try {
      const plan=policy(item.ssh);
      const currentRules=usable(item,plan);
      result=sirenaRecheckMatch({db,detection,ids:item.ids,active:currentRules.active,
        skip:plan.skip,bruteId:plan.bruteId,max_ms:80});
      if(!result.truncated&&!result.missing)reason=null;
    } catch {result=null;}
    try {finish(item,result,reason);}
    catch(error) {
      if(!result)throw error;
      finish(item,null,unavailable);
    }
  }
  async function next() {
    if(closed||working||!load().items.length)return;
    if(paused()||jobs.busy()){schedule(2000);return;}
    working=true;
    try {
      const state=load(),item=state.items[0];
      if(Date.now()-Date.parse(item.ts)>900000)return fallback(item,'Истёк срок повторной проверки');
      if(item.attempts>=2)return fallback(item,'Повторная проверка недоступна');
      item.attempts++;
      store.set(key,state);
      const plan=policy(item.ssh);
      const currentRules=usable(item,plan);
      const result=await jobs.run('recheck',{ids:item.ids,active:currentRules.active,skip:plan.skip,bruteId:plan.bruteId});
      if(closed||paused())return;
      finish(item,result,null);
    } finally {
      working=false;
      if(!closed&&load().items.length)schedule(2000);
    }
  }
  if(load().items.length)schedule(200);
  return {enqueue,status,dispose(){closed=true;clearTimeout(timer);}};
}
