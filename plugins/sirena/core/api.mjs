export function registerSirenaApi(env) {
  const {db,router,HttpError,asyncHandler,parseId,transaction}=env.ctx;
  const {requireAdmin,requireOperator,operatorActor,recordAuditAction,buildCasePayload,notifyLive,getSettings,
    codec,packages,store,jobs,alerts,sources,detection,hunt,now}=env;
  const owner=req=>[req.user.role,req.user.id??'',operatorActor(req)].join('/');
  const limited=req=>req.user.role!=='admin';
  const id=v=>{
    const n=parseId(v);
    if(!Number.isSafeInteger(n)||n<=0)throw new HttpError(400,'Проверьте идентификатор');
    return n;
  };
  const clean=(v,n)=>typeof v==='string'?v.replace(/[\x00-\x1f]/g,' ').slice(0,n).trim():'';
  const reject=msg=>{throw new HttpError(400,msg);};
  function scoped(req,value) {
    return limited(req)?packages.mask(value):value;
  }
  function decorate(rows) {
    const names=new Map(db.prepare('SELECT id,name FROM servers').all().map(row=>[row.id,row.name]));
    const cache=new Map();
    return rows.map(ev=>{
      if(!cache.has(ev.server_id))cache.set(ev.server_id,{});
      const e=sources.contextualize(ev,cache.get(ev.server_id));
      return {...e,server_name:['import','archive'].includes(e.origin)?e.server_label:
        names.get(e.server_id)||e.server_label||(e.server_id===0?'Панель':null)};
    });
  }
  function route(method,path,admin,fn) {
    router[method](path,asyncHandler(async (req,res)=>{
      if(admin)requireAdmin(req);else requireOperator(req);
      try {
        const payload=await fn(req,req.body||{},req.query||{});
        res.json(payload);
      } catch(error) {
        if(error instanceof HttpError) throw error;
        if(error.code==='ERR_SQLITE_ERROR') throw new HttpError(500,'Ошибка хранилища Сирены');
        throw new HttpError(400,clean(error.message,400)||'Проверьте параметры запроса');
      }
    }));
  }
  route('get','/session',false,req=>({role:req.user.role,username:operatorActor(req)}));
  route('post','/hunt',false,async(req,input)=>{
    const data=await jobs.run('hunt',{input,restricted:limited(req)});
    return scoped(req,{...data,events:decorate(data.events)});
  });
  route('get','/hunt/saved',false,req=>({
    items:db.prepare('SELECT id,name,q,origin,created_at FROM plg_sirena_saved WHERE owner=? ORDER BY id DESC').all(owner(req))
  }));
  route('post','/hunt/saved',false,(req,b)=>{
    const name=clean(b.name,100);
    if(!name)reject('Назовите запрос');
    const who=owner(req);
    const plan=hunt.compile(b,limited(req));
    if(db.prepare('SELECT count(*) n FROM plg_sirena_saved WHERE owner=?').get(who).n>=100)reject('Сохранено уже 100 запросов');
    const item={name,q:b.q||'',origin:plan.origin,created_at:now()};
    item.id=Number(db.prepare('INSERT INTO plg_sirena_saved(owner,name,q,origin,created_at) VALUES(?,?,?,?,?)')
      .run(who,name,item.q,item.origin,item.created_at).lastInsertRowid);
    return {item};
  });
  route('delete','/hunt/saved/:id',false,req=>{
    if(!db.prepare('DELETE FROM plg_sirena_saved WHERE id=? AND owner=?').run(id(req.params.id),owner(req)).changes)
      throw new HttpError(404,'Запрос не найден');
    return {ok:true};
  });
  for (const detail of [false,true]) route('get',detail?'/entities/detail':'/entities',false,async(req,b,input)=>{
    const result=await jobs.run('entities',{detail,input:{...input}});
    if(result.events)result.events=decorate(result.events);
    return scoped(req,result);
  });
  route('get','/detection',true,()=>({rules:alerts.rules(),templates:detection.templates(),behavior:store.behavior()}));
  route('get','/detection/:id/versions',true,req=>({versions:alerts.versions(id(req.params.id))}));
  route('post','/detection',true,(req,b)=>{
    const rule=alerts.save(b.rule,b.id==null?null:id(b.id),b.version,operatorActor(req));
    notifyLive();
    return {rule};
  });
  route('post','/detection/sigma',true,(req,b)=>({rule:detection.sigma(b.text)}));
  route('post','/detection/replay',true,(req,b)=>jobs.run('replay',b));
  route('put','/behavior',true,(req,b)=>{
    if(typeof b.enabled!=='boolean'||![7,14,30].includes(b.days)||!Number.isInteger(b.threshold)||b.threshold<10||b.threshold>100)
      reject('Выберите профиль на 7, 14 или 30 дней и порог 10–100');
    const policy={enabled:b.enabled,days:b.days,threshold:b.threshold};
    store.set('behavior',policy);
    recordAuditAction(null,operatorActor(req),'behavior_changed',JSON.stringify(policy));
    return policy;
  });
  route('post','/alerts/:id/related',false,(req,b)=>{
    const first=id(req.params.id),second=id(b.alert_id);
    if(first===second)reject('Нельзя связать инцидент с собой');
    const a=Math.min(first,second),z=Math.max(first,second),who=operatorActor(req);
    if (db.prepare('SELECT count(*) n FROM plg_sirena_alerts WHERE id IN (?,?)').get(a,z).n!==2)throw new HttpError(404,'Инцидент не найден');
    transaction(()=>{
      const stamp=now(),unlink=b.unlink===true;
      const result=unlink?db.prepare('DELETE FROM plg_sirena_relations WHERE a=? AND b=?').run(a,z):
        db.prepare('INSERT OR IGNORE INTO plg_sirena_relations(a,b,actor,created_at) VALUES(?,?,?,?)').run(a,z,who,stamp);
      if(result.changes)for(const current of [a,z])recordAuditAction(current,who,unlink?'case_unlinked':'case_linked',
        (unlink?'Убрана связь с делом №':'Связано с делом №')+(current===a?z:a),stamp);
    });
    notifyLive();
    return scoped(req,buildCasePayload(first));
  });
  route('post','/alerts/:id/package',false,async(req,b)=>{
    const alertId=id(req.params.id);
    const data=await jobs.run('package',{id:alertId,redacted:limited(req)||b.redact!==false});
    recordAuditAction(alertId,operatorActor(req),'case_export','Пакет .sirena · '+data.events+' событий · '+(data.redacted?'с маскированием':'исходные данные'));
    return data;
  });
  route('post','/packages/inspect',true,(req,b)=>jobs.run('inspect',{data:b.data}));
  route('get','/packages/tool',true,()=>({filename:'standalone.mjs',data:Buffer.from(sirenaToolSource()).toString('base64')}));
  route('get','/sources',true,()=>{
    const detection=store.get('detection',null);
    const last=store.get('last_incomplete',null);
    const {max_events,retention_days}=getSettings();
    return {nodes:sources.nodes(),storage:{...store.storage(),max_events,retention_days},notifications:alerts.counts(),panel:store.get('panel',null),
      detection:last&&Date.now()-Date.parse(last.ts)<86400000?last:detection,recheck:alerts.recheckStatus(),
      profile_full:store.get('profile_full',false),
      profile_sampled:Date.now()-store.get('profile_sampled',0)<86400000,
      behavior_incomplete:Date.now()-store.get('behavior_incomplete',0)<86400000,
      imports:db.prepare('SELECT * FROM plg_sirena_imports ORDER BY id DESC').all()};
  });
  route('put','/sources/policy',true,(req,b)=>{
    const policy=store.savePolicy(b);
    recordAuditAction(null,operatorActor(req),'storage_policy',JSON.stringify(policy));
    return {policy};
  });
  route('post','/sources/retry',true,req=>{
    const queued=alerts.retry();
    recordAuditAction(null,operatorActor(req),'notification_retry','Возвращено в очередь · '+queued);
    return {queued};
  });
  route('post','/sources/import',true,(req,b)=>{
    if(store.paused())throw new HttpError(507,'Достигнут предел базы Сирены. Проверьте раздел хранения.');
    const p=codec.parse({format:b.format,name:b.name,mapping:b.mapping,text:b.text});
    const used=db.prepare('SELECT count(*) n,coalesce(sum(count),0) total FROM plg_sirena_imports').get();
    if(used.n>=100||used.total+p.rows.length>25000)reject('Лимит 100 загрузок и 25000 строк. Удалите прежние загрузки.');
    if(!p.rows.length)return {id:null,inserted:0,skipped:p.skipped,errors:p.errors};
    const sorted=p.rows.map(e=>e.ts).sort();
    return transaction(()=>{
      const key=Number(db.prepare(`INSERT INTO plg_sirena_imports(name,format,count,created_at,first_ts,last_ts) VALUES(?,?,?,?,?,?)`)
        .run(p.name,p.format,p.rows.length,now(),sorted[0],sorted.at(-1)).lastInsertRowid);
      const put=codec.writer(db,'plg_sirena_import_events',{batch:true});
      for(const row of p.rows)put({...row,batch_id:key});
      recordAuditAction(null,operatorActor(req),'journal_import','Загрузка №'+key+' · '+p.rows.length+' строк');
      return {id:key,inserted:p.rows.length,skipped:p.skipped,errors:p.errors};
    });
  });
  route('delete','/sources/import/:id',true,req=>transaction(()=>{
    const key=id(req.params.id);
    if(!db.prepare('DELETE FROM plg_sirena_imports WHERE id=?').run(key).changes)throw new HttpError(404,'Загрузка не найдена');
    db.prepare('DELETE FROM plg_sirena_import_events WHERE batch_id=?').run(key);
    recordAuditAction(null,operatorActor(req),'journal_delete','Удалена загрузка №'+key);
    return {ok:true};
  }));
  route('get','/sources/archives',true,(req,b,q)=>{
    const offset=Math.min(1000000,Math.max(0,Number(q.offset)||0));
    return {items:db.prepare('SELECT id,first_ts,last_ts,count,bytes,created_at FROM plg_sirena_archives ORDER BY id DESC LIMIT 500 OFFSET ?').all(offset),
      total:db.prepare('SELECT count(*) n FROM plg_sirena_archives').get().n};
  });
  route('post','/sources/archives/:id',true,req=>{
    const key=id(req.params.id);
    const row=db.prepare('SELECT body FROM plg_sirena_archives WHERE id=?').get(key);
    if(!row)throw new HttpError(404,'Архив не найден');
    recordAuditAction(null,operatorActor(req),'archive_export','Выгружен архив №'+key);
    return {filename:'sirena-'+key+'.jsonl.gz',data:Buffer.from(row.body).toString('base64')};
  });
  function overview() {
    const nodes=sources.nodes(),panel=store.get('panel',null),notify=alerts.counts();
    const priority=db.prepare(`SELECT a.id,a.rule_id,a.title,a.severity,a.status,a.server_id,coalesce(s.name,a.server_label) server_name,
      min(100,(CASE a.severity WHEN 'critical' THEN 85 WHEN 'high' THEN 65 WHEN 'medium' THEN 40 ELSE 15 END)
        + CASE WHEN a.status='open' THEN 10 ELSE 0 END + CASE WHEN a.event_count>=5 THEN 5 ELSE 0 END) risk,
      coalesce(v.reason,nullif(a.description,''),a.title) reason
      FROM plg_sirena_alerts a LEFT JOIN plg_sirena_evidence v ON a.id=v.alert_id LEFT JOIN servers s ON s.id=a.server_id
      WHERE a.status IN ('open','ack','investigating','contained') ORDER BY risk DESC,a.last_seen_at DESC LIMIT 12`).all();
    const signals=db.prepare('SELECT * FROM plg_sirena_signals ORDER BY ts DESC LIMIT 12').all();
    const grace=Math.max(90,getSettings().poll_interval_sec*3);
    return {priority,signals,storage_paused:store.paused(),undelivered:notify.pending+notify.failed,
      lagging:nodes.filter(n=>n.partial||n.lag_seconds==null||n.lag_seconds>grace).length,
      gaps:nodes.reduce((s,n)=>s+n.gap_count,panel?.gap_count||0)};
  }
  function evidence(alert) {
    const row=db.prepare('SELECT * FROM plg_sirena_evidence WHERE alert_id=?').get(alert.id);
    const links=db.prepare(`SELECT count(*) n,min(ts) first_ts,max(coalesce(end_ts,ts)) last_ts FROM plg_sirena_events
      WHERE id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id=? UNION SELECT ?)`).get(alert.id,alert.sample_event_id);
    const related_alerts=db.prepare(`SELECT a.id,a.title,a.severity,a.status,a.server_id,coalesce(s.name,a.server_label) server_name,a.last_seen_at
      FROM plg_sirena_alerts a LEFT JOIN servers s ON s.id=a.server_id WHERE a.id IN
       (SELECT a FROM plg_sirena_relations WHERE b=? UNION SELECT b FROM plg_sirena_relations WHERE a=?) ORDER BY last_seen_at DESC`).all(alert.id,alert.id);
    return {total_events:links.n,related_alerts,evidence:{rule_id:alert.rule_id,rule_version:row?.rule_version||1,reason:row?.reason||alert.description,
      group:JSON.parse(row?.group_json||'{}'),first_ts:links.first_ts||row?.first_ts||alert.first_seen_at,
      last_ts:links.last_ts||row?.last_ts||alert.last_seen_at,complete:row?.complete!==0&&!alert.evidence_lost,
      lost:alert.evidence_lost}};
  }
  return {scoped,decorate,evidence,overview};
}
