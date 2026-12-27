export function createSirenaAlerts({db,store,detection,transaction,HttpError,recordAuditAction,
  jobs,createHash,notifyLive,loadEnabledExclusions,
  now,findMatchingExclusion,shouldNotifyTg,telegram,formatTelegram,settings,paused,cleanText,fail2ban}) {
  const ranks={info:0,low:1,medium:2,high:3,critical:4};
  const select=db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id=?');
  const history=db.prepare(`INSERT OR IGNORE INTO plg_sirena_rule_versions(rule_id,version,created_at,actor,rule_json)
    VALUES(?,?,?,?,?)`);
  function canonical(row) {
    if (row.v2_json) return {...JSON.parse(row.v2_json),id:row.id,version:row.version};
    const {v2_json,...simple}=row;
    return detection.normalize(simple);
  }
  function remember(row,actor,stamp=now()) {
    const rule=canonical(row);
    history.run(row.id,rule.version,stamp,actor,JSON.stringify(rule));
    return rule;
  }
  function save(input,id,version,actor) {
    const stamp=now();
    const previous=id?select.get(id):null;
    if(id&&!previous) throw new HttpError(404,'Правило не найдено');
    if(previous&&previous.version!==version)throw new HttpError(409,'Версия изменилась. Обновите правило и проверьте изменения.');
    if(!id && db.prepare('SELECT count(*) n FROM plg_sirena_custom_rules').get().n>=125)throw new HttpError(409,'Достигнут лимит в 125 правил');
    const prepared=detection.normalize({...input,id:id||undefined,version:(previous?.version||0)+1});
    return transaction(()=>{
      if(previous)remember(previous,'migration',previous.created_at);
      // A v1 runtime after a rollback must never mistake a v2 predicate for an
      // unrestricted rule. It only sees a disabled placeholder.
      if(!id) id=Number(db.prepare(`INSERT INTO plg_sirena_custom_rules(name,enabled,event_type,created_at)
        VALUES(?,0,'__sirena_v2__',?)`).run(prepared.name,stamp).lastInsertRowid);
      const rule={...prepared,id};
      db.prepare(`UPDATE plg_sirena_custom_rules SET name=?,enabled=0,event_type='__sirena_v2__',category=NULL,
        match_text='',server_id=?,severity=?,threshold=?,window_sec=?,notify_tg=?,mitre_tactic=?,mitre_technique=?,
        version=?,v2_json=? WHERE id=?`).run(rule.name,rule.server_id,rule.severity,rule.threshold,rule.window_sec,
        Number(rule.notify_tg),rule.mitre_tactic,rule.mitre_technique,rule.version,JSON.stringify(rule),id);
      const result=remember(select.get(id),actor,stamp);
      recordAuditAction(null,actor,previous?'custom_rule_updated':'custom_rule_created','Правило №'+id+' · '+rule.name+' · v'+rule.version,stamp);
      return result;
    });
  }
  function rules(enabled=false) {
    const sql=enabled
      ? 'SELECT * FROM plg_sirena_custom_rules WHERE enabled=1 OR v2_json IS NOT NULL ORDER BY id LIMIT 129'
      : 'SELECT * FROM plg_sirena_custom_rules ORDER BY id';
    return db.prepare(sql).all().flatMap(row=>{
      let rule;
      try {rule=canonical(row);}
      catch(error) {
        if(enabled)return [{id:row.id,name:row.name,enabled:true,steps:[]}]; // the engine records a diagnostic
        return [{id:row.id,name:row.name,version:row.version,enabled:false,error:error.message,steps:[]}];
      }
      if(enabled)return rule.enabled?[rule]:[];
      return [{...rule,created_at:row.created_at,hit_count:row.hit_count,last_hit_at:row.last_hit_at}];
    });
  }
  function versions(id) {
    const row=select.get(id);
    if(row)remember(row,'migration',row.created_at);
    return db.prepare('SELECT * FROM plg_sirena_rule_versions WHERE rule_id=? ORDER BY version DESC').all(id)
      .map(({rule_json,...rest})=>({...rest,rule:JSON.parse(rule_json)}));
  }
  const queued=db.prepare(`INSERT INTO plg_sirena_outbox(alert_id,due,body) VALUES(?,?,?)
    ON CONFLICT(alert_id) DO UPDATE SET body=excluded.body WHERE status='pending'`);
  const next=db.prepare("SELECT * FROM plg_sirena_outbox WHERE status='pending' AND due<=? ORDER BY due,alert_id LIMIT 5");
  let sending=false,closed=false;
  async function deliver() {
    if (sending||closed||paused()||settings().telegram_min_severity==='off') return;
    sending=true;
    try {
      for(const row of next.all(now())){
        if(closed||paused())break;
        const attempt=row.attempts+1;
        const due=new Date(Date.now()+Math.min(3600,30*2**attempt)*1000).toISOString();
        // Lease before sending. A crash retries after the deadline, never on a busy loop.
        if(!db.prepare("UPDATE plg_sirena_outbox SET attempts=?,due=? WHERE alert_id=? AND status='pending' AND due=?")
          .run(attempt,due,row.alert_id,row.due).changes)continue;
        let ok=false;
        try { ok=(await telegram.notify(row.body))===true; } catch { /* leave in outbox */ }
        if(closed)break;
        transaction(()=>{
          if(ok) {
            db.prepare("UPDATE plg_sirena_outbox SET status='sent',sent_at=?,body='' WHERE alert_id=?").run(now(),row.alert_id);
            db.prepare('UPDATE plg_sirena_alerts SET notified_tg=1 WHERE id=?').run(row.alert_id);
          } else if(attempt>=6)db.prepare("UPDATE plg_sirena_outbox SET status='failed' WHERE alert_id=?").run(row.alert_id);
        });
      }
    } finally {sending=false;}
  }
  function flush() {void deliver().catch(()=>{});}
  function counts(){
    const out={pending:0,failed:0,sent:0};
    for(const row of db.prepare('SELECT status,count(*) n FROM plg_sirena_outbox GROUP BY status').all())out[row.status]=row.n;
    return out;
  }
  function retry(){
    const result=db.prepare("UPDATE plg_sirena_outbox SET status='pending',attempts=0,due=? WHERE status='failed'").run(now());
    flush();
    return result.changes;
  }
  const addLinks=db.prepare(`INSERT OR IGNORE INTO plg_sirena_alert_events(alert_id,event_id,linked_at)
    SELECT ?,e.id,? FROM plg_sirena_events e WHERE e.id IN (SELECT value FROM json_each(?))`);
  const tags=db.prepare(`UPDATE plg_sirena_events SET incident_tags=coalesce((
      SELECT group_concat('inc:'||alert_id,',') FROM
       (SELECT alert_id FROM plg_sirena_alert_events WHERE event_id=plg_sirena_events.id ORDER BY alert_id)
    ),'') WHERE id IN (SELECT value FROM json_each(?))`);
  // The caller owns the case transaction. RETURNING selects only newly
  // linked evidence, leaving existing links, notes and their sources intact.
  const manualLinks = db.prepare(`INSERT OR IGNORE INTO plg_sirena_alert_events(alert_id,event_id,link_source,linked_at,note)
    SELECT ?, e.id, 'manual', ?, ? FROM plg_sirena_events e WHERE e.id IN (SELECT value FROM json_each(?))
    RETURNING event_id`);
  function linkManual(alertId, ids, stamp, note = '') {
    if (!ids.length) return 0;
    const added = manualLinks.all(alertId, stamp, note, JSON.stringify(ids));
    if (added.length) tags.run(JSON.stringify(added.map(row => row.event_id)));
    return added.length;
  }
  function unlink(alertId, eventId) {
    const { changes } = db.prepare('DELETE FROM plg_sirena_alert_events WHERE alert_id = ? AND event_id = ?')
      .run(alertId, eventId);
    if (changes) tags.run(JSON.stringify([eventId]));
    return changes;
  }
  const old=db.prepare("SELECT * FROM plg_sirena_alerts INDEXED BY idx_plg_sirena_active_fp WHERE fingerprint=? AND status NOT IN ('resolved','false_positive','dismissed') ORDER BY id DESC LIMIT 1");
  const sample=db.prepare('SELECT ts,coalesce(end_ts,ts) end_ts FROM plg_sirena_events WHERE id=?');
  const add=db.prepare(`INSERT INTO plg_sirena_alerts
    (server_id,server_label,rule_id,fingerprint,severity,status,title,description,src_ip,username,pid,process_name,mitre_tactic,mitre_technique,event_count,sample_event_id,first_seen_at,last_seen_at,updated_at)
    VALUES(?,?,?,?,?,'open',?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  const update=db.prepare(`UPDATE plg_sirena_alerts SET severity=?,event_count=?,first_seen_at=min(first_seen_at,?),
      last_seen_at=max(last_seen_at,?),updated_at=?,description=?,sample_event_id=coalesce(?,sample_event_id),
      src_ip=?,username=?,process_name=? WHERE id=?`);
  const evidence=db.prepare(`INSERT INTO plg_sirena_evidence(alert_id,rule_version,reason,group_json,first_ts,last_ts,complete,sample_id)
    VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(alert_id) DO UPDATE SET
      first_ts=min(first_ts,excluded.first_ts),last_ts=max(last_ts,excluded.last_ts),
      reason=CASE WHEN last_ts<=excluded.last_ts THEN excluded.reason ELSE reason END,
      group_json=CASE WHEN last_ts<=excluded.last_ts THEN excluded.group_json ELSE group_json END,
      complete=min(complete,excluded.complete),sample_id=CASE WHEN last_ts<=excluded.last_ts THEN excluded.sample_id ELSE sample_id END`);
  // One update per matching window. Replaying a range containing old evidence
  // extends the same case without adding the whole previous count again.
  function emit(server,data,cfg,exclusions) {
    if(findMatchingExclusion(exclusions,'suppress_alerts',server.id,data,data.rule_id))return {created:false,id:null};
    const stamp=now(),previous=old.get(data.fingerprint);
    const origin=data.sample_event_id?sample.get(data.sample_event_id):null;
    const first=data.first_ts||origin?.ts||stamp,last=data.last_ts||origin?.end_ts||stamp;
    const count=Math.max(1,Number(data.count)||1);
    const severity=previous&&ranks[previous.severity]>ranks[data.severity]?previous.severity:data.severity;
    const desc=data.description||data.reason||'';
    const id=previous?.id??Number(add.run(server.id,server.name||null,data.rule_id,data.fingerprint,severity,data.title,desc,
      data.src_ip||null,data.username||null,data.pid??null,data.process_name||null,data.mitre_tactic||null,data.mitre_technique||null,
      count,data.sample_event_id??null,first,last,stamp).lastInsertRowid);
    const eventIds=[...new Set((data.event_ids||[data.sample_event_id]).filter(Number.isSafeInteger))];
    const json=JSON.stringify(eventIds);
    const linked=Number(addLinks.run(id,stamp,json).changes);
    if (linked)tags.run(json);
    if(previous){
      const combined=data.event_ids?Math.max(previous.event_count,count):previous.event_count+(linked?count:0);
      const common=k=>previous[k]===(data[k]||null)?previous[k]:null;
      const latest=last>=previous.last_seen_at;
      update.run(severity,combined,first,last,stamp,latest&&desc?desc:previous.description,
        latest?data.sample_event_id??null:null,common('src_ip'),common('username'),common('process_name'),id);
    }
    const reason=data.reason||desc||data.title;
    evidence.run(id,data.version||1,reason,JSON.stringify(data.group||{}),first,last,Number(!data.evidence_truncated),data.sample_event_id??null);
    if(!previous?.notified_tg && data.notify_tg!==false && (!previous||severity!==previous.severity) && shouldNotifyTg(severity,cfg)) {
      queued.run(id,stamp,cleanText(formatTelegram(server,{...data,severity})));
    }
    return {created:!previous,id,linked};
  }
  const countHit=db.prepare('UPDATE plg_sirena_custom_rules SET hit_count=hit_count+1,last_hit_at=? WHERE id=?');
  const bruteId=Number.MAX_SAFE_INTEGER;
  function policy(ssh,cfg=settings(),exclusions=loadEnabledExclusions()) {
    const active=rules(true);
    if(ssh)active.unshift({
      id:bruteId,name:'Перебор паролей SSH',threshold:cfg.ssh_bruteforce_threshold,window_sec:600,
      group_by:['server_id','src_ip'],steps:[{event_type:'ssh_failed',origin:'live'}],
      mitre_tactic:'Credential Access',mitre_technique:'T1110'
    });
    const skip=exclusions.filter(e=>e.action==='suppress_alerts');
    return {ssh,active,skip,bruteId,cfg,exclusions};
  }
  const openBrute=db.prepare("SELECT id FROM plg_sirena_alerts WHERE fingerprint=? AND status NOT IN ('resolved','false_positive','dismissed') LIMIT 1");
  function measureBrute(hit,cfg) {
    const threshold=fail2ban.effectiveThreshold(hit.server_id,cfg.ssh_bruteforce_threshold);
    let from=hit.first_ts,to=hit.last_ts;
    if(Date.parse(to)-Date.parse(from)>600000)from=new Date(Date.parse(to)-600000).toISOString();
    const count=fail2ban.attempts(hit.server_id,hit.src_ip,from,to);
    hit.count=Math.max(count,Number(hit.count)||0);
    hit.severity=hit.count>=threshold*3?'critical':'high';
    hit.description='Зафиксировано '+hit.count+' неудачных попыток входа за 10 мин.';
    return threshold;
  }
  function prepareBrute(hit,cfg,banned) {
    if(!hit.src_ip)return false;
    const threshold=fail2ban.effectiveThreshold(hit.server_id,cfg.ssh_bruteforce_threshold);
    hit.count=fail2ban.attempts(hit.server_id,hit.src_ip,hit.first_ts,hit.last_ts);
    if(hit.count<threshold)return false;
    Object.assign(hit,{rule_id:'ssh_bruteforce',fingerprint:'ssh_bf:'+hit.server_id+':'+hit.src_ip,process_name:'sshd',
      severity:hit.count>=threshold*3?'critical':'high',title:'Перебор паролей SSH с '+hit.src_ip,
      description:'Зафиксировано '+hit.count+' неудачных попыток входа за 10 мин.'});
    if(openBrute.get(hit.fingerprint))return true;
    const state=fail2ban.ban(hit.server_id,hit.src_ip);
    if(state==='banned'||banned(hit.server_id,hit.src_ip)) {
      fail2ban.prevented(hit.server_id,hit.src_ip);
      return false;
    }
    if(state==='absent') {
      hit.description=(hit.description+' '+fail2ban.sentence('absent',{cause:fail2ban.absentCause(hit.server_id)})).trim();
      return true;
    }
    if(fail2ban.defer(hit).pending)return false;
    return true;
  }
  function record(result,cfg,accept,banned) {
    let created=0;
    for(const hit of result.matches) {
      if(hit.rule_id==='custom_'+bruteId&&!prepareBrute(hit,cfg,banned))continue;
      const saved=accept(hit);
      if (saved.created)created++;
      if(saved.id && (saved.created||saved.linked) && hit.rule_id.startsWith('custom_')) {
        const id=Number(hit.rule_id.slice(7));
        const row=select.get(id);
        if(row)remember(row,'migration',row.created_at);
        countHit.run(now(),id);
      }
    }
    return created;
  }
  const prior=db.prepare(`SELECT a.status,a.id FROM plg_sirena_alert_events ae JOIN plg_sirena_alerts a ON a.id=ae.alert_id
    WHERE ae.event_id=? AND a.fingerprint=? ORDER BY a.id DESC LIMIT 1`);
  const label=db.prepare('SELECT id,name,host FROM servers WHERE id=?');
  const updateOpen=db.prepare(`UPDATE plg_sirena_nodes SET open_alerts=(SELECT COUNT(*) FROM plg_sirena_alerts
    WHERE server_id=? AND status='open') WHERE server_id=?`);
  function apply(result,{cfg,exclusions},blocked) {
    const bans=new Set();
    if(blocked.length)for(const row of db.prepare(`SELECT server_id,src_ip FROM plg_sirena_events
      WHERE id IN (SELECT value FROM json_each(?))`).all(JSON.stringify(blocked)))bans.add(row.server_id+'/'+row.src_ip);
    const changed=new Set();
    const created=record(result,cfg,hit=>{
      // A human may already have closed the incident after a partial hit.
      const already=prior.get(hit.sample_event_id,hit.fingerprint);
      if(already&&['resolved','false_positive','dismissed'].includes(already.status))return {created:false};
      const id=hit.server_id;
      const server=label.get(id)||{id,name:id===0?'Панель':id<0?'Windows №'+(-id):'#'+id,host:''};
      const saved=emit(server,hit,cfg,exclusions);
      if(saved.created&&id>0)changed.add(id);
      return saved;
    },(id,ip)=>bans.has(id+'/'+ip));
    for(const id of changed)updateOpen.run(id,id);
    return created;
  }
  const recheck=createSirenaRecheck({db,store,transaction,jobs,createHash,policy,detection,apply,paused,now,
    notifyLive(){flush();notifyLive();}});
  function detect(rows,cfg,exclusions,accept,banned) {
    if(!rows.length)return 0;
    const plan=policy(rows.some(e=>e.event_type==='ssh_failed'&&e.origin==='live'),cfg,exclusions);
    const result=detection.match(rows,plan.active,{max_ms:80,exclude:sirenaRuleFilter(plan.skip,bruteId)});
    const diagnostic={ts:now(),warnings:result.warnings,truncated:result.truncated,scanned:result.scanned};
    const pending=result.timed_out&&recheck.enqueue(rows,plan,diagnostic,banned);
    // A partial group can change its representative sample on retry. Avoid
    // announcing it twice or retaining incomplete evidence after recovery.
    if(pending)result.matches=result.matches.filter(hit=>!hit.evidence_truncated);
    const created=record(result,cfg,accept,banned);
    store.set('detection',diagnostic);
    if(result.truncated&&!pending)store.set('last_incomplete',diagnostic);
    return created;
  }
  return {emit,linkManual,unlink,detect,rules,remember,save,versions,retry,flush,counts,recheckStatus:recheck.status,measureBrute,
    dispose(){closed=true;recheck.dispose();}};
}
