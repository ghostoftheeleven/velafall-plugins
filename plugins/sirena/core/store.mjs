export function createSirenaStore({db,transaction,codec}) {
  initializeSirenaStorage({db,transaction,codec});
  const reader=db.prepare('SELECT body FROM plg_sirena_state WHERE key=?');
  const writer=db.prepare('INSERT OR REPLACE INTO plg_sirena_state(key,body) VALUES(?,?)');
  function get(key,fallback) {
    const row=reader.get(key);
    return row?JSON.parse(row.body):fallback;
  }
  const set=(key,v)=>writer.run(key,JSON.stringify(v));
  // Retention can remove an earlier step even while the current batch
  // survives. Mark intersecting windows in the deletion transaction.
  function noteRemoval(rows) {
    const state=get('correlation_recheck',null);
    if(!state?.items.length)return;
    let changed=false;
    for(const item of state.items){
      if(item.history_changed)continue;
      if(!rows||rows.some(row=>row.id<=item.ids.at(-1)&&row.ts>=item.from&&row.ts<=item.to)){
        changed=true;
        item.history_changed=true;
      }
    }
    if(changed)set('correlation_recheck',state);
  }
  const index=db.prepare('INSERT OR REPLACE INTO plg_sirena_search(id,doc) VALUES(?,?)');
  const plus=db.prepare(`INSERT INTO plg_sirena_daily(server_id,day,category,events,high) VALUES(?,?,?,1,?)
    ON CONFLICT(day,server_id,category) DO UPDATE SET events=events+1,high=high+excluded.high`);
  function project(row) {
    index.run(row.id,codec.document(row));
    plus.run(row.server_id,row.ts.slice(0,10),row.category,Number(['high','critical'].includes(row.severity)));
  }
  // Old rows remain searchable during the incremental backfill. The cursor is
  // local to Sirena, including in an SDK harness with a single settings slot.
  function backfill(limit=300) {
    const cursor=get('indexed',0);
    if(cursor===-1) return;
    transaction(()=>{
      const old=db.prepare(`SELECT e.* FROM plg_sirena_events e LEFT JOIN plg_sirena_search d ON d.id=e.id
        WHERE e.id>? AND d.id IS NULL ORDER BY e.id LIMIT ?`).all(cursor,limit);
      for(const row of old) project(row);
      set('indexed', old.length<limit?-1:old.at(-1).id);
    });
  }
  const insert=codec.writer(db,'plg_sirena_events');
  function add(event) {
    const id=insert(event);
    if (!id) return null;
    const row={...event,id};
    project(row);
    return row;
  }
  const policy=()=>get('policy',{max_gb:0.125,archive_gb:0.05,archive_days:30,category_days:{}});
  function savePolicy(v) {
    if (![v?.max_gb,v?.archive_gb].every(Number.isFinite)||v.max_gb<0.05||v.max_gb>64||v.archive_gb<0||v.archive_gb>64
      ||!Number.isInteger(v.archive_days)||v.archive_days<1||v.archive_days>365) throw new Error('Проверьте размер базы, архивов и срок хранения');
    const days=v.category_days ?? {};
    if (typeof days!=='object'||Array.isArray(days)||Object.keys(days).length>32
      ||Object.entries(days).some(([k,n])=>!(/^[a-z][a-z0-9_]{0,31}$/.test(k))||!Number.isInteger(n)||n<1||n>90)) throw new Error('Проверьте срок по категориям, от 1 до 90 дней');
    const next={max_gb:v.max_gb,archive_gb:v.archive_gb,archive_days:v.archive_days,category_days:days};
    set('policy',next);
    return next;
  }
  const behavior=()=>get('behavior',{enabled:true,days:14,threshold:65});
  const archiveStats=db.prepare('SELECT COALESCE(SUM(count),0) archived,COALESCE(SUM(bytes),0) archive_bytes FROM plg_sirena_archives');
  const pageStats=db.prepare('SELECT (page_count-freelist_count)*page_size bytes FROM pragma_page_count,pragma_freelist_count,pragma_page_size');
  const embedded=!db.prepare('PRAGMA database_list').all().some(s=>s.name==='panel');
  const total=db.prepare('SELECT COUNT(*) n FROM plg_sirena_events');
  // Soft eviction starts at the configured size. A separate admission guard
  // leaves 16 MiB of headroom for short bursts. If protected evidence alone
  // exhausts the budget, do not grow the DB indefinitely or advance cursors.
  const headroom=16*1024**2;
  function paused() {
    if(embedded)return false;
    const bytes=Number(pageStats.get().bytes),limit=policy().max_gb*1024**3+headroom;
    return bytes>limit && bytes-archiveStats.get().archive_bytes>limit;
  }
  function size() {
    const stats=archiveStats.get(),bytes=Number(pageStats.get().bytes);
    const used=bytes-stats.archive_bytes,limit=policy().max_gb*1024**3;
    return {...stats,bytes,events:Number(total.get().n),database:embedded?'embedded':'dedicated',
      over_budget:!embedded && used>limit,paused:!embedded && used>limit+headroom};
  }
  const protectedIds=`SELECT ae.event_id AS id FROM plg_sirena_alert_events ae JOIN plg_sirena_alerts a ON a.id=ae.alert_id
    WHERE a.status NOT IN ('resolved','false_positive','dismissed')
    UNION SELECT sample_event_id AS id FROM plg_sirena_alerts WHERE sample_event_id IS NOT NULL AND status NOT IN ('resolved','false_positive','dismissed')`;
  function storage() {
    return {...size(),policy:policy(),oldest_ts:db.prepare('SELECT min(ts) t FROM plg_sirena_events').get().t,
      daily:db.prepare('SELECT day,sum(events) events,sum(high) high FROM plg_sirena_daily GROUP BY day ORDER BY day DESC LIMIT 90').all(),
      indexing:get('indexed',0)!==-1,
      protected:db.prepare('SELECT count(*) n FROM ('+protectedIds+')').get().n,
      discarded:get('discarded',0),skipped_evidence:getsLost(),archive_errors:get('archive_errors',0)};
  }
  function getsLost() {return Number(db.prepare('SELECT sum(evidence_lost) n FROM plg_sirena_alerts').get().n||0);}
  return { get,set,add,policy,savePolicy,behavior,size,storage,backfill,embedded,protectedIds,paused,noteRemoval };
}
