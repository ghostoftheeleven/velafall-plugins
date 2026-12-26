export function createSirenaStore({db,transaction,codec}) {
  const columns = (name,defs) => {
    const current=new Set(db.prepare('PRAGMA table_info('+name+')').all().map(row=>row.name));
    for (const [k,d] of Object.entries(defs)) if (!current.has(k)) db.exec('ALTER TABLE '+name+' ADD COLUMN '+k+' '+d);
  };
  transaction(() => {
    columns('plg_sirena_events',{...codec.definition, origin:"TEXT NOT NULL DEFAULT 'live'", generation:"TEXT NOT NULL DEFAULT ''",
      suppressed:"INTEGER NOT NULL DEFAULT 0", context_note:"TEXT NOT NULL DEFAULT ''",server_label:"TEXT NOT NULL DEFAULT ''"});
    columns('plg_sirena_custom_rules',{v2_json:'TEXT',version:'INTEGER NOT NULL DEFAULT 1'});
    columns('plg_sirena_alerts',{server_label:'TEXT',evidence_lost:'INTEGER NOT NULL DEFAULT 0'});
    // SQLite can reverse a (ts,id) range for both retention and newest-first
    // pages. Old DESC-only indexes sort every tie in a burst separately.
    if(/ts DESC/i.test(db.prepare("SELECT sql FROM sqlite_master WHERE name='idx_plg_sirena_events_ts'").get()?.sql||'')){
      db.exec('DROP INDEX idx_plg_sirena_events_ts; CREATE INDEX idx_plg_sirena_events_ts ON plg_sirena_events(ts,id)');
    }
    if(!/severity/i.test(db.prepare("SELECT sql FROM sqlite_master WHERE name='idx_plg_sirena_node_source'").get()?.sql||'')){
      db.exec('DROP INDEX IF EXISTS idx_plg_sirena_node_source; CREATE INDEX idx_plg_sirena_node_source ON plg_sirena_events(server_id,src_ip,severity)');
    }
    db.exec(`
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_ban_state ON plg_sirena_events(server_id,src_ip,id DESC)
        WHERE event_type IN ('fail2ban_ban','fail2ban_unban');
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_ip_time ON plg_sirena_events(server_id,src_ip,ts)
        WHERE event_type='ssh_failed' AND suppressed=0;
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_type_time ON plg_sirena_events(event_type COLLATE NOCASE, ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_exec_first ON plg_sirena_events(server_id,process_name,ts,id)
        WHERE event_type IN ('execve','suspicious_exec') AND process_name<>'';
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_origin_ts ON plg_sirena_events(origin,ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_admin_time ON plg_sirena_events(server_id,ts) WHERE origin='panel';
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_active_fp ON plg_sirena_alerts(fingerprint,id)
        WHERE status NOT IN ('resolved','false_positive','dismissed');
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_sample ON plg_sirena_alerts(sample_event_id) WHERE sample_event_id IS NOT NULL;
      CREATE UNIQUE INDEX IF NOT EXISTS idx_plg_sirena_dedup ON plg_sirena_events(server_id,generation,node_event_id)
        WHERE generation <> '' AND node_event_id > 0;
      CREATE TABLE IF NOT EXISTS plg_sirena_state (key TEXT PRIMARY KEY, body TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_search (id INTEGER PRIMARY KEY, doc TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_diagnostics (
        server_id INTEGER PRIMARY KEY, generation TEXT NOT NULL, oldest_id INTEGER, latest_id INTEGER,
        gap_count INTEGER NOT NULL, body TEXT NOT NULL, last_data_at TEXT, partial INTEGER NOT NULL, last_cursor INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_rule_versions (
        rule_id INTEGER NOT NULL, version INTEGER NOT NULL, created_at TEXT NOT NULL, actor TEXT NOT NULL,
        rule_json TEXT NOT NULL, PRIMARY KEY(rule_id,version));
      CREATE TABLE IF NOT EXISTS plg_sirena_evidence (
        alert_id INTEGER PRIMARY KEY, rule_version INTEGER NOT NULL, reason TEXT NOT NULL, group_json TEXT NOT NULL,
        first_ts TEXT NOT NULL,last_ts TEXT NOT NULL, complete INTEGER NOT NULL, sample_id INTEGER);
      CREATE TABLE IF NOT EXISTS plg_sirena_relations (
        a INTEGER NOT NULL, b INTEGER NOT NULL, actor TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(a,b),CHECK(a<b));
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_related_b ON plg_sirena_relations(b);
      CREATE TABLE IF NOT EXISTS plg_sirena_outbox (
        alert_id INTEGER PRIMARY KEY, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
        due TEXT NOT NULL, body TEXT NOT NULL, sent_at TEXT);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_outbox_due ON plg_sirena_outbox(status,due);
      CREATE TABLE IF NOT EXISTS plg_sirena_saved (
        id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, name TEXT NOT NULL,
        q TEXT NOT NULL, origin TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_imports (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, format TEXT NOT NULL,
        count INTEGER NOT NULL, created_at TEXT NOT NULL, first_ts TEXT, last_ts TEXT);
      CREATE TABLE IF NOT EXISTS plg_sirena_import_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, batch_id INTEGER NOT NULL, ${codec.fields});
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_import_ts ON plg_sirena_import_events(ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_import_origin_ts ON plg_sirena_import_events(origin,ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_import_batch ON plg_sirena_import_events(batch_id,ts);
      CREATE TABLE IF NOT EXISTS plg_sirena_archives (
        id INTEGER PRIMARY KEY AUTOINCREMENT, first_ts TEXT NOT NULL, last_ts TEXT NOT NULL, count INTEGER NOT NULL,
        bytes INTEGER NOT NULL, body BLOB NOT NULL, created_at TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_archive_ts ON plg_sirena_archives(last_ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_archive_size ON plg_sirena_archives(bytes,count);
      CREATE TABLE IF NOT EXISTS plg_sirena_profiles (
        server_id INTEGER NOT NULL, dimension TEXT NOT NULL, scope TEXT NOT NULL, value TEXT NOT NULL,
        day TEXT NOT NULL, hits INTEGER NOT NULL, first_ts TEXT NOT NULL, last_ts TEXT NOT NULL,
        PRIMARY KEY(server_id,dimension,scope,value,day)) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_prof_day ON plg_sirena_profiles(day);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_prof_quota ON plg_sirena_profiles(server_id,dimension,day) WHERE value<>'';
      CREATE TABLE IF NOT EXISTS plg_sirena_signals (
        id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL, event_id INTEGER NOT NULL, alert_id INTEGER,
        kind TEXT NOT NULL,value TEXT NOT NULL, signal TEXT NOT NULL,reason TEXT NOT NULL,risk INTEGER NOT NULL,ts TEXT NOT NULL,
        UNIQUE(event_id,signal));
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_signals_ts ON plg_sirena_signals(ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_signals_object ON plg_sirena_signals(kind,value,server_id,ts);
      CREATE TABLE IF NOT EXISTS plg_sirena_daily (
        server_id INTEGER NOT NULL, day TEXT NOT NULL, category TEXT NOT NULL, events INTEGER NOT NULL, high INTEGER NOT NULL,
        PRIMARY KEY(day,server_id,category)) WITHOUT ROWID;
    `);
  });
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
