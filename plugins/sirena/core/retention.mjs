export function createSirenaRetention({db,store,transaction,gzipSync}) {
  const cutoff=d=>new Date(Date.now()-d*86400000).toISOString();
  const archive=db.prepare('INSERT INTO plg_sirena_archives(first_ts,last_ts,count,bytes,body,created_at) VALUES(?,?,?,?,?,?)');
  const purge=`NOT EXISTS(SELECT 1 FROM plg_sirena_alert_events l JOIN plg_sirena_alerts a ON a.id=l.alert_id
    WHERE l.event_id=e.id AND a.status NOT IN ('resolved','false_positive','dismissed'))
    AND NOT EXISTS(SELECT 1 FROM plg_sirena_alerts a WHERE a.sample_event_id=e.id AND a.status NOT IN ('resolved','false_positive','dismissed'))`;
  const remove=db.prepare('DELETE FROM plg_sirena_events WHERE id IN (SELECT value FROM json_each(?))');
  const mark=db.prepare(`UPDATE plg_sirena_alerts SET evidence_lost=evidence_lost+1
    WHERE id IN (SELECT alert_id FROM plg_sirena_alert_events WHERE event_id=? UNION SELECT id FROM plg_sirena_alerts WHERE sample_event_id=?)`);
  const links=db.prepare('DELETE FROM plg_sirena_alert_events WHERE event_id IN (SELECT value FROM json_each(?))');
  const unindex=db.prepare('DELETE FROM plg_sirena_search WHERE id IN (SELECT value FROM json_each(?))');
  const dropSignal=db.prepare('DELETE FROM plg_sirena_signals WHERE event_id IN (SELECT value FROM json_each(?))');
  const decrement=db.prepare('UPDATE plg_sirena_nodes SET events_total=max(0,events_total-?) WHERE server_id=?');
  function limitArchives(policy,full) {
    if(full) db.prepare('DELETE FROM plg_sirena_archives WHERE id IN (SELECT id FROM plg_sirena_archives WHERE created_at<? LIMIT 1000)').run(cutoff(policy.archive_days));
    let bytes=store.size().archive_bytes;
    const cap=Math.floor(policy.archive_gb*1024**3);
    if(bytes<=cap) return;
    const del=db.prepare('DELETE FROM plg_sirena_archives WHERE id=?');
    const oldest=db.prepare('SELECT id,bytes FROM plg_sirena_archives ORDER BY id LIMIT 1000').all();
    for(const row of oldest) {
      if(bytes<=cap)break;
      del.run(row.id);
      bytes-=row.bytes;
    }
  }
  const select=`SELECT e.ts,e.id,e.category, (${purge}) AS eligible
    FROM plg_sirena_events e INDEXED BY idx_plg_sirena_events_ts WHERE `;
  // With many identical timestamps SQLite can seek only the first field
  // of (ts,id)>(?,?). Split the tie and strictly newer ranges explicitly.
  const tied=db.prepare(select+'e.ts=? AND e.id>? ORDER BY e.id LIMIT ?');
  const newer=db.prepare(select+'e.ts>? AND e.ts<? ORDER BY e.ts,e.id LIMIT ?');
  const body=db.prepare('SELECT * FROM plg_sirena_events WHERE id=?');
  let cursor=null;
  function batch(settings,full=false) {
    const policy=store.policy(),stats=store.size();
    const excess=Math.max(0,stats.events-settings.max_events);
    if (!full && !cursor && !stats.over_budget && !excess) return {more:false,removed:0,scanned:0};
    const target=Math.min(500,stats.over_budget?500:excess);
    const signature=JSON.stringify([settings.retention_days,settings.max_events,policy]);
    const last=cursor?.signature===signature?cursor:null;
    const phase=last?.phase||(full?'age':'pressure');
    const cutoffs=new Map(Object.entries(policy.category_days).map(([name,days])=>[name,cutoff(days)]));
    const defaultCutoff=cutoff(settings.retention_days);
    const oldestBound=[...cutoffs.values(),defaultCutoff].sort().at(-1);
    const rows=[],lines=[],perNode=new Map();
    let bytes=0,scanned=0,next=null;
    // Limit keys inspected, not just rows ultimately removed. An active case
    // can protect the oldest 100k records. Resume after that prefix instead of
    // repeatedly looking at the same linked events for every 500 deletions.
    function visit(mode,limit,position) {
      if(!limit)return;
      const end=mode==='age'?oldestBound:'9999-12-31T23:59:59.999Z';
      const size=1025-scanned;
      const items=position?.id && position.ts<end?tied.all(position.ts,position.id,size):[];
      if(items.length<size)items.push(...newer.all(position?.ts||'',end,size-items.length));
      let saved=position;
      for(const row of items){
        if(scanned>=1024 || rows.length>=limit){next=saved;break;}
        scanned++;
        if(row.eligible && (mode==='pressure' || row.ts<(cutoffs.get(row.category)??defaultCutoff))){
          const event=body.get(row.id);
          const line=JSON.stringify(event)+'\n';
          const len=Buffer.byteLength(line);
          if(bytes+len>512*1024 && rows.length){next=saved;break;}
          bytes+=len;
          lines.push(line);
          rows.push(event);
          perNode.set(event.server_id,(perNode.get(event.server_id)||0)+1);
        }
        saved={signature,phase:mode,ts:row.ts,id:row.id};
      }
      if(mode==='pressure' && !stats.over_budget && rows.length>=excess)next=null;
    }
    if(phase==='age')visit('age',500,last);
    if(!next && target>rows.length) {
      if(phase==='age' && (rows.length || scanned>=1024))next={signature,phase:'pressure',ts:'',id:0};
      else visit('pressure',target,phase==='pressure'?last:null);
    }
    // All selection and deletion take place in one synchronous slice of the
    // sole writer. Publish the cursor only after a successful transaction.
    transaction(()=>{
      if(rows.length && policy.archive_gb>0) {
        const data=gzipSync(lines.join(''),{level:1});
        archive.run(rows[0].ts,rows.at(-1).ts,rows.length,data.length,data,new Date().toISOString());
      } else if(rows.length)store.set('discarded',store.get('discarded',0)+rows.length);
      if(rows.length) {
        store.noteRemoval(rows);
        const ids=JSON.stringify(rows.map(r=>r.id));
        for(const row of rows)mark.run(row.id,row.id);
        links.run(ids);
        unindex.run(ids);
        dropSignal.run(ids);
        remove.run(ids);
      }
      for(const [id,n] of perNode) decrement.run(n,id);
      if(rows.length || (full&&!last))limitArchives(policy,full&&!last);
    });
    cursor=next;
    if(!store.embedded && rows.length)db.exec('PRAGMA incremental_vacuum(32)');
    return {more:!!cursor,removed:rows.length,scanned};
  }
  function orphanCleanup() {
    db.exec(`DELETE FROM plg_sirena_evidence WHERE alert_id NOT IN (SELECT id FROM plg_sirena_alerts);
      DELETE FROM plg_sirena_relations WHERE a NOT IN (SELECT id FROM plg_sirena_alerts) OR b NOT IN (SELECT id FROM plg_sirena_alerts);
      DELETE FROM plg_sirena_outbox WHERE alert_id NOT IN (SELECT id FROM plg_sirena_alerts);
      DELETE FROM plg_sirena_rule_versions WHERE rule_id NOT IN (SELECT id FROM plg_sirena_custom_rules)
        AND NOT EXISTS (SELECT 1 FROM plg_sirena_alerts a WHERE a.rule_id='custom_'||plg_sirena_rule_versions.rule_id);
      DELETE FROM plg_sirena_search WHERE id NOT IN (SELECT id FROM plg_sirena_events);
      DELETE FROM plg_sirena_diagnostics WHERE server_id NOT IN (SELECT server_id FROM plg_sirena_nodes);`);
  }
  return {batch,orphanCleanup};
}
