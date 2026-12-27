import { builtinSignal } from './signals.mjs';
import { normalizeEventIp, nowIso, sanitizeSingleLine } from './shared.mjs';

export function createIngestion({
  ctx, getSettings, readAgentReply, runNodeScript, isStopped, store, sources, loadEnabledExclusions, fail2ban,
  codec, findMatchingExclusion, exclusionMatches, autoCloseFail2ban, settleFail2banPending, logEvent,
  runAutomation, alertEngine, notifyLive,
}) {
  const { db, ssh, HttpError, transaction, migration } = ctx;
  // Walk existing sources in small batches on their original node, including after a DB update.
  const lookupCursor = new Map();
  const priorSources = db.prepare(`SELECT DISTINCT src_ip FROM plg_sirena_events
    WHERE server_id = ? AND src_ip > ? AND severity IN ('medium','high','critical')
    ORDER BY src_ip LIMIT 128`);
  const saveProfile = db.prepare(`INSERT INTO plg_sirena_sources(server_id,ip,country,asn,provider)
    VALUES(?,?,?,?,?) ON CONFLICT(server_id,ip) DO UPDATE SET
    country=COALESCE(excluded.country,country), asn=COALESCE(excluded.asn,asn),
    provider=COALESCE(excluded.provider,provider)`);
  function storeProfiles(serverId, profiles, allowed) {
    if (!profiles || typeof profiles !== 'object') return;
    for (const ip of allowed) {
      const row = profiles[ip];
      if (!row || typeof row !== 'object') continue;
      const code = typeof row.country === 'string' && /^[A-Z]{2}$/.test(row.country) ? row.country : null;
      const asn = Number.isInteger(row.asn) && row.asn > 0 && row.asn <= 4294967295 ? row.asn : null;
      if (code || asn) saveProfile.run(serverId, ip, code, asn, asn ? sanitizeSingleLine(row.provider || '', 120) : null);
    }
  }

  async function pullNodeEvents(server,{catchup=false}={}) {
    return ssh.runExclusive(server.id, async () => {
      const node=db.prepare('SELECT * FROM plg_sirena_nodes WHERE server_id=?').get(server.id);
      if(!node?.installed)return {pulled:0,alerts_created:0};
      const settings=getSettings(),scanCursor=lookupCursor.get(server.id);
      const scan=!scanCursor?.resume||scanCursor.resume<=Date.now();
      const batch=!scan?[]:priorSources.all(server.id,scanCursor?.ip||'');
      const lookup=new Set(batch.map(row=>normalizeEventIp(row.src_ip)).filter(Boolean));
      let pulled=0,created=0,gaps=0,partial=false;
      const start=Date.now();
      const read=async cursor=>readAgentReply(await runNodeScript(server,{
        SIRENA_MODE:'pull',SIRENA_LOOKUP:[...lookup].slice(0,128).join(' '),
        SIRENA_CURSOR:String(cursor),SIRENA_LIMIT:'500'
      },45000),cursor);
      // One normal page. If the node explicitly reports a backlog, a scheduler
      // round can fetch one more page, yielding to other panel requests first.
      for(let page=0;page<(catchup?2:1);page++) {
        if(isStopped() || store.paused())break;
        const previous=sources.previous(server.id);
        let cursor=node.last_cursor||0,payload,reset=false;
        try {
          payload=await read(cursor);
          // First contact after the legacy collector may have an explicitly
          // empty journal. Never attach that generation to an older cursor.
          const changed=previous?.generation ? payload.generation!==previous.generation
            : Number.isSafeInteger(payload.latest_id) && payload.latest_id<cursor;
          if(payload.generation && changed) {
            const generation=payload.generation;
            reset=true;
            if(cursor) {
              cursor=0;
              payload=await read(0);
              if(payload.generation!==generation)throw new HttpError(502,'Сменился журнал агента во время чтения');
            }
          }
        } catch(error) {
          db.prepare("UPDATE plg_sirena_nodes SET status='error',last_error=? WHERE server_id=?")
            .run(sanitizeSingleLine(error.message,400),server.id);
          throw error;
        }
        const incoming=payload.events;
        const excluded=loadEnabledExclusions();
        const samples=new Map(),logins=new Set(),banState=new Map(),rows=[];
        const received=nowIso(),gen=payload.generation||'';
        let quality;
        transaction(()=>{
          const cache={};
          quality=sources.diagnostics(server.id,previous,payload,cursor,reset);
          partial=quality.more;
          gaps+=quality.lost;
          const legacyRepeat=!gen && previous && cursor<previous.last_cursor ? db.prepare(
            'SELECT 1 FROM plg_sirena_events WHERE server_id=? AND ts=? AND node_event_id=? LIMIT 1'
          ) : null;
          for(const input of incoming) {
            // Keep the high-water mark even when an older page has already been archived.
            if(gen && !reset && gen===previous?.generation && input.id<=previous.last_cursor)continue;
            const ip=normalizeEventIp(input.src_ip);
            if(input.event_type==='ssh_login'&&ip)logins.add(ip);
            if(ip && ['fail2ban_ban','fail2ban_unban'].includes(input.event_type) && fail2ban.relevant(input.details?.jail))banState.set(ip,input.event_type==='fail2ban_ban'?'ban':'unban');
            const ev=sources.contextualize(codec.normalize(input,{server,received,generation:gen,profile:ip?payload.profiles?.[ip]:null}),cache);
            if(legacyRepeat && input.id<=previous.last_cursor && legacyRepeat.get(server.id,ev.ts,input.id)) continue;
            if(findMatchingExclusion(excluded,'drop_event',server.id,ev,null))continue;
            if(ip)lookup.add(ip);
            ev.suppressed=Number(!!findMatchingExclusion(excluded,'suppress_alerts',server.id,ev,null));
            const row=store.add(ev);
            if(!row)continue;
            rows.push(row);
            if(row.suppressed)continue;
            const hit = builtinSignal(server, row);
            if (hit && alertEngine.emit(server, hit, settings, excluded).created) created++;
            // Only confirmed, timely samples from a complete, healthy Linux
            // page can feed an explicitly enabled SSH automation.
            if(!quality.degraded&&!partial && incoming.length<500 && payload.running &&
              ev.category==='ssh' && ev.event_type==='ssh_failed' && ip && ev.process_name==='sshd' &&
              Number.isSafeInteger(input.count) && input.count>0 && input.count<=1000000 &&
              Date.parse(input.ts)===Date.parse(ev.end_ts) && !excluded.some(ex=>exclusionMatches(ex,server.id,row,'ssh_bruteforce'))) {
              const first=Date.parse(input.details?.first_ts||input.ts);
              if(first===Date.parse(ev.ts)&&first<=Date.parse(ev.end_ts)&&first>=Date.now()-600000&&Date.parse(ev.end_ts)<=Date.now()){
                db.prepare('UPDATE plg_sirena_events SET auto_since=? WHERE id=?').run(ev.ts,row.id);
                samples.set(ip,row.id);
              }
            }
          }
          created+=sources.evaluate(rows,settings,excluded,server,banState);
          db.prepare(`UPDATE plg_sirena_nodes SET last_cursor=?,last_sync_at=?,last_error=NULL,status=?,auditd_mode=?,
            events_total=events_total+? WHERE server_id=?`)
            .run(payload.cursor,received,payload.running?'running':'stopped',payload.auditd_mode||node.auditd_mode||'unknown',rows.length,server.id);
          storeProfiles(server.id,payload.profiles,lookup);
          if(created)db.prepare(`UPDATE plg_sirena_nodes SET open_alerts=(SELECT COUNT(*) FROM plg_sirena_alerts
            WHERE server_id=? AND status='open') WHERE server_id=?`).run(server.id,server.id);
        });
        pulled+=rows.length;
        node.last_cursor=payload.cursor;
        if([...banState.values()].includes('ban'))autoCloseFail2ban(server.id);
        try {
          const settled=await settleFail2banPending(server);
          created+=settled.created;
        } catch(error) {
          logEvent('warn','Сирена · ошибка проверки Fail2ban · '+sanitizeSingleLine(error?.message,200),server.id);
        }
        if(samples.size&&!store.get('detection',{})?.truncated&&page===0){
          try {await runAutomation(server,samples,logins);}
          catch(error){logEvent('warn','Сирена · ошибка автоматизации · '+sanitizeSingleLine(error?.message,200),server.id);}
        }
        if(!partial||!payload.running||!incoming.length||Date.now()-start>3000||migration.isBackgroundPaused())break;
        if(catchup)await new Promise(resolve=>setImmediate(resolve));
      }
      if(scan)lookupCursor.set(server.id,batch.length===128?{ip:batch.at(-1).src_ip}:{resume:Date.now()+3600000});
      if(created)alertEngine.flush();
      if(pulled||created)notifyLive();
      return {pulled,alerts_created:created,partial,gaps};
    });
  }

  return { pullNodeEvents, forgetNode: id => lookupCursor.delete(id) };
}
