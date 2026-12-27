// Read-only queries shared by production workers and in-memory SDK tests.
export function createSirenaQueries({db,codec,hunt,packages,DatabaseSync,gunzipSync,createDetection}) {
  // The reader owns this SQLite function. Register once per connection.
  db.function('plg_sirena_contains', { deterministic: true },
    (text, needle) => Number(String(text ?? '').toLowerCase().includes(needle)));
  const valid=(n,min,max,fallback)=>Number.isInteger(Number(n))?Math.min(max,Math.max(min,Number(n))):fallback;
  const fail=msg=>{throw new Error(msg);};
  function archived(from,to) {
    const scratch=new DatabaseSync(':memory:');
    try {
      scratch.exec(`CREATE TABLE plg_sirena_events(id INTEGER PRIMARY KEY,${codec.fields});
        CREATE INDEX sirena_tmp_orig ON plg_sirena_events(origin,ts);
        CREATE INDEX sirena_tmp_time ON plg_sirena_events(ts); BEGIN`);
      const put=codec.writer(scratch,'plg_sirena_events',{keepId:true});
      const chunks=db.prepare('SELECT body FROM plg_sirena_archives WHERE last_ts>=? AND first_ts<=? ORDER BY last_ts DESC');
      let truncated=false,n=0,bytes=0;
      for(const row of chunks.iterate(from,to)) {
        const payload=gunzipSync(row.body,{maxOutputLength:4*1024**2});
        bytes+=payload.length;
        if(bytes>32*1024**2) {truncated=true;break;}
        for(const line of payload.toString().trimEnd().split('\n')) {
          const e=JSON.parse(line);
          if(e.ts>=from && e.ts<=to) {
            if (++n>25000) {truncated=true;break;}
            put({...e,source_origin:e.source_origin||e.origin,origin:'archive'});
          }
        }
        if(truncated) break;
      }
      scratch.exec('COMMIT; PRAGMA query_only=ON');
      return {db:scratch,truncated};
    } catch (e) {scratch.close();throw e;}
  }
  function search(input,restricted) {
    const plan=hunt.compile(input,restricted);
    const sources=[];
    if(['live','all'].includes(plan.origin)) sources.push({db});
    if(['import','all'].includes(plan.origin)) sources.push({db,table:'plg_sirena_import_events'});
    if(['archive','all'].includes(plan.origin)) sources.push(archived(plan.from,plan.to));
    try {return hunt.run(plan,sources);}
    finally {for(const s of sources) if (s.db!==db) s.db.close();}
  }
  function replay(input) {
    const origin=input.origin||'live';
    if (!['live','import','archive'].includes(origin)) fail('Выберите один источник событий');
    const range=createDetection({db}).range(input);
    const src=origin==='archive'?archived(range.from,range.to):{db};
    try {
      const result=createDetection({db:src.db,imports:origin==='import'}).replay(input.rule,{
        origin,from:input.from,to:input.to,limit:valid(input.limit,1,10000,5000),import_id:input.import_id,
        max_ms:1000,max_links:6000,max_matches:100});
      if(src.truncated){result.truncated=true;result.warnings.push('Ограничено чтение архива. Сузьте период.');}
      return result;
    } finally {if(src.db!==db)src.db.close();}
  }
  // Internal only. IDs come from one committed live page, never from a
  // user-supplied query. Retention may have run since this job was enqueued.
  function recheck({ids,active,skip,bruteId}) {
    return sirenaRecheckMatch({db,detection:createDetection({db}),ids,active,skip,bruteId,max_ms:300});
  }
  // SQL and parameters for this call are compiled by buildEventFilters in the
  // trusted runtime, never taken from the body of a request.
  function legacy({sql,params,limit,offset,onlyRows=false}) {
    const from=' FROM plg_sirena_events e '+sql;
    const total=onlyRows?null:db.prepare('SELECT count(*) n'+from).get(...params).n;
    const events=[];
    let bytes=0;
    for(const ev of db.prepare('SELECT e.*'+from+' ORDER BY e.ts DESC,e.id DESC LIMIT ? OFFSET ?').iterate(...params,limit,offset)) {
      bytes+=Buffer.byteLength(JSON.stringify(ev));
      if (bytes>24*1024**2) fail('Сузьте выборку до 24 МиБ');
      events.push(ev);
    }
    return {events,total};
  }
  const entityCols={ip:'src_ip',user:'username',process:'process_name',file:'file_path',host:'server_id',container:'entity_id'};
  function values(e) {
    const list=[];
    for (const [kind,col] of Object.entries(entityCols)) {
      if(e[col]!=null && e[col]!=='' && (kind!=='container'||e.category==='docker')) list.push([kind,String(e[col])]);
    }
    if(e.dst_ip && e.dst_ip!==e.src_ip) list.push(['ip',e.dst_ip]);
    return list;
  }
  function entities(input,detail) {
    const kind=input.kind||'ip';
    if (typeof kind!=='string'||!Object.hasOwn(entityCols,kind)) fail('Проверьте тип объекта');
    const value=String(input.value??'').slice(0,320),q=String(input.q||'').trim().toLowerCase().slice(0,128);
    if(detail&&!value) fail('Выберите объект');
    const days=valid(input.days,1,30,7),since=new Date(Date.now()-days*86400000).toISOString();
    const limit=valid(input.limit,1,100,50),offset=valid(input.offset,0,100000,0);
    const c=entityCols[kind];
    const column=kind==='host'?'CAST(e.server_id AS TEXT)':'e.'+c;
    const extra=kind==='container'?" AND category='docker'":'';
    const match=kind==='ip'?'(src_ip=? OR dst_ip=?)':column+'=?';
    const predicates=kind==='ip'?[value,value]:[value];
    const filters=detail?' AND '+match:extra+' AND '+column+' IS NOT NULL AND '+column+"<>''";
    const source=`SELECT id,${column} value,server_id,ts,end_ts,count,severity FROM plg_sirena_events e
      WHERE ts>=?${filters}${detail?extra:''}`;
    const data=kind==='ip'&&!detail ? source+` UNION ALL SELECT id,dst_ip,server_id,ts,end_ts,count,severity
      FROM plg_sirena_events WHERE ts>=? AND dst_ip IS NOT NULL AND dst_ip IS NOT src_ip` : source;
    const args=detail?[since,...predicates]:kind==='ip'?[since,since]:[since];
    if(q) db.function('sirena_fold',{deterministic:true},s=>s==null?null:String(s).toLowerCase());
    const sql=`WITH base AS (${data}), grouped AS (
      SELECT ${detail?'?':'value'} value, min(ts) first_seen,max(coalesce(end_ts,ts)) last_seen,
        sum(count) hits, count(*) rows, count(distinct server_id) nodes,
        max(CASE severity WHEN 'critical' THEN 85 WHEN 'high' THEN 60 WHEN 'medium' THEN 30 WHEN 'low' THEN 10 ELSE 0 END) base_risk
        FROM base ${q&&!detail?'WHERE instr(sirena_fold(value),?)>0':''} ${detail?'HAVING COUNT(*)>0':'GROUP BY value'}),
      scores AS (SELECT value,count(*) n,sum(risk) bonus FROM plg_sirena_signals WHERE kind=? AND ts>=? GROUP BY value)
      SELECT ? kind,g.*,min(100,base_risk+min(50,coalesce(s.bonus,0))) risk,coalesce(n,0) signals, count(*) OVER() total
      FROM grouped g LEFT JOIN scores s ON s.value=g.value ORDER BY risk DESC,hits DESC,last_seen DESC,value LIMIT ? OFFSET ?`;
    const items=db.prepare(sql).all(...args,...(detail?[value]:q?[q]:[]),kind,since,kind,limit,offset);
    if(!detail) return {items,total:items[0]?.total||0};
    const stat=items[0]||{kind,value,risk:0,first_seen:null,last_seen:null,hits:0,nodes:0,signals:0,rows:0};
    const selector=' FROM plg_sirena_events e WHERE ts>=? AND '+match+extra;
    const events=db.prepare('SELECT *'+selector+' ORDER BY ts DESC,id DESC LIMIT 100').all(...args);
    const alerts=db.prepare(`SELECT a.* FROM plg_sirena_alerts a WHERE id IN (SELECT ae.alert_id FROM plg_sirena_alert_events ae
      WHERE ae.event_id IN (SELECT id ${selector})) ORDER BY a.last_seen_at DESC LIMIT 51`).all(...args);
    const reasons=db.prepare('SELECT DISTINCT reason FROM plg_sirena_signals WHERE kind=? AND value=? AND ts>=? ORDER BY ts DESC LIMIT 12')
      .all(kind,value,since).map(r=>r.reason);
    if(stat.base_risk) reasons.unshift('Максимальная критичность событий даёт '+stat.base_risk+' баллов.');
    const seen=new Map();
    for(const event of events) for(const [k,v] of values(event)){
      if (k===kind && v===value) continue;
      const key=k+' '+v,item=seen.get(key)||{kind:k,value:v,hits:0};
      item.hits+=event.count;
      seen.set(key,item);
    }
    return {...stat,events,alerts:alerts.slice(0,50),reasons,
      related:[...seen.values()].sort((a,b)=>b.hits-a.hits).slice(0,30),
      truncated:alerts.length>50||stat.rows>events.length||seen.size>30};
  }
  function fullCase(id,redacted) {
    const alert=db.prepare('SELECT * FROM plg_sirena_alerts WHERE id=?').get(id);
    if (!alert) fail('Инцидент не найден');
    let bytes=0;
    const collect=(sql,...params)=>{
      const rows=[];
      for (const row of db.prepare(sql).iterate(...params)) {
        bytes+=Buffer.byteLength(JSON.stringify(row));
        if (rows.length>=20000||bytes>22*1024**2) fail('Дело слишком большое. Частичная копия не создана.');
        rows.push(row);
      }
      return rows;
    };
    const events=collect(`SELECT e.*,ae.link_source,ae.linked_at,ae.note link_note
      FROM plg_sirena_events e LEFT JOIN plg_sirena_alert_events ae ON ae.event_id=e.id AND ae.alert_id=?
      WHERE e.id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id=? UNION SELECT ?)
      ORDER BY e.ts,e.id`,id,id,alert.sample_event_id);
    const stored=db.prepare('SELECT * FROM plg_sirena_evidence WHERE alert_id=?').get(id);
    const ruleId=/^custom_(\d+)$/.exec(alert.rule_id)?.[1];
    const rule=ruleId?db.prepare('SELECT rule_json FROM plg_sirena_rule_versions WHERE rule_id=? AND version=?').get(Number(ruleId),stored?.rule_version??1):null;
    const evidence={rule_id:alert.rule_id,rule_version:stored?.rule_version??1,reason:stored?.reason||alert.description,group:JSON.parse(stored?.group_json||'{}'),
      first_ts:stored?.first_ts||alert.first_seen_at,last_ts:stored?.last_ts||alert.last_seen_at,
      event_ids:alert.is_manual?[]:events.filter(e=>e.link_source!=='manual').map(e=>e.id),
      complete:!alert.evidence_lost && stored?.complete!==0 && (!alert.sample_event_id||events.some(e=>e.id===alert.sample_event_id)),lost:alert.evidence_lost};
    const payload=packages.assemble({alert,events,evidence,rule:rule?JSON.parse(rule.rule_json):{id:alert.rule_id,version:evidence.rule_version},
      notes:collect('SELECT * FROM plg_sirena_alert_notes WHERE alert_id=? ORDER BY id',id),
      responses:collect('SELECT * FROM plg_sirena_responses WHERE alert_id=? ORDER BY id',id),
      audit:collect('SELECT * FROM plg_sirena_audit_actions WHERE alert_id=? ORDER BY id',id),
      related_alerts:collect('SELECT * FROM plg_sirena_alerts WHERE id IN (SELECT a FROM plg_sirena_relations WHERE b=? UNION SELECT b FROM plg_sirena_relations WHERE a=?)',id,id)});
    return {filename:'sirena-'+id+'.sirena',events:events.length,redacted,data:packages.pack(payload,redacted).toString('base64')};
  }
  function inspect(raw) {
    if(typeof raw!=='string'||raw.length>1398104||!/^[a-zA-Z0-9+/]+={0,2}$/.test(raw)) fail('Для пакетов больше 1 МиБ используйте автономный инструмент');
    const item=packages.unpack(Buffer.from(raw,'base64'),1048576);
    return {manifest:item.manifest,alert:item.alert,events:item.events.slice(0,100),notes:item.notes.slice(0,100),
      responses:item.responses.slice(0,100),related_alerts:item.related_alerts.slice(0,100),evidence:item.evidence};
  }
  return function query(name,args) {
    const start=performance.now();
    let result;
    if(name==='hunt')result=search(args.input,args.restricted);
    else if(name==='replay')result=replay(args);
    else if(name==='recheck')result=recheck(args);
    else if(name==='legacy')result=legacy(args);
    else if(name==='entities')result=entities(args.input,args.detail);
    else if(name==='package')result=fullCase(args.id,args.redacted);
    else if(name==='inspect')result=inspect(args.data);
    else if(['analytics','overview','mitre'].includes(name))return createSirenaReports(db,args.names)[name](args.days);
    else fail('Неизвестная операция');
    return {...result,elapsed_ms:Math.round((performance.now()-start)*10)/10};
  };
}
