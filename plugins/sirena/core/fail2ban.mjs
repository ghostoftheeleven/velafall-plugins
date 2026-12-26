// Fail2ban evidence, real SSH attempt counting and the deferred incident queue.
export function createSirenaFail2ban({db,store,now}) {
  const stamp=()=>new Date(now()).toISOString();
  const at=value=>Date.parse(value||0)||0;
  const parse=(text,fallback)=>{
    try {const value=JSON.parse(text||'');return value??fallback;} catch {return fallback;}
  };
  const relevant=name=>!name||/ssh|recidive/i.test(String(name));
  function snapshot(serverId) {
    const row=db.prepare('SELECT * FROM plg_sirena_node_fail2ban WHERE server_id=?').get(serverId);
    if(!row)return null;
    return {...row,jails:parse(row.jails_json,[]),config:parse(row.config_json,{})};
  }
  function fresh(row,maxMs=600000) {
    return !!row&&!row.last_error&&at(row.last_checked_at)>0&&Date.now()-at(row.last_checked_at)<=maxMs;
  }
  function sshJails(row) {
    return Array.isArray(row?.jails)?row.jails.filter(j=>relevant(j?.name)):[];
  }
  function snapshotState(row,ip) {
    if(!row)return 'unknown';
    const jails=sshJails(row);
    if(!row.installed||!row.running||!jails.length)return 'absent';
    let partial=false;
    for(const jail of jails) {
      const list=Array.isArray(jail?.banned_ips)?jail.banned_ips.map(String):[];
      if(list.includes(ip))return 'banned';
      if(Number(jail?.currently_banned||0)>list.length)partial=true;
    }
    return partial?'unknown':'clear';
  }
  function details(row) {
    return row?.details_json?parse(row.details_json,{}):{};
  }
  function eventStates(serverId,ip) {
    const rows=db.prepare(`SELECT event_type,ts,id,details_json FROM plg_sirena_events INDEXED BY idx_plg_sirena_ban_state
      WHERE server_id=? AND src_ip=? AND event_type IN ('fail2ban_ban','fail2ban_unban')
      ORDER BY ts DESC,id DESC LIMIT 100`).all(serverId,ip);
    const states=new Map();
    for(const row of rows) {
      const jail=String(details(row).jail||'');
      if(!relevant(jail)||states.has(jail))continue;
      states.set(jail,{type:row.event_type,ts:row.ts,id:row.id,jail});
    }
    return [...states.values()];
  }
  function ban(serverId,ip,batchState=null) {
    if(!ip)return 'unknown';
    if(batchState?.get(ip)==='ban')return 'banned';
    const row=snapshot(serverId);
    // Evidence older than a day says nothing about the current state.
    const horizon=Date.now()-86400000;
    const events=eventStates(serverId,ip).filter(ev=>at(ev.ts)>=horizon);
    const freshRow=fresh(row);
    // Only a fresh snapshot without errors carries data as of last_checked_at.
    // A stale or failed check cannot discard journal evidence.
    const reference=freshRow?at(row.last_checked_at):0;
    const newer=events.filter(ev=>!reference||at(ev.ts)>reference);
    if(newer.some(ev=>ev.type==='fail2ban_ban'))return 'banned';
    if(newer.length) {
      if(freshRow) {
        const base=snapshotState(row,ip);
        if(base==='banned') {
          const still=sshJails(row).some(jail=>{
            const list=Array.isArray(jail?.banned_ips)?jail.banned_ips.map(String):[];
            if(!list.includes(ip))return false;
            const name=String(jail?.name||'');
            return !newer.some(ev=>ev.type==='fail2ban_unban'&&(!ev.jail||ev.jail===name));
          });
          if(still)return 'banned';
        }
        if(base==='absent')return 'absent';
      }
      return newer.every(ev=>ev.type==='fail2ban_unban')?'clear':'unknown';
    }
    if(freshRow)return snapshotState(row,ip);
    return 'unknown';
  }
  function absentCause(serverId) {
    const row=snapshot(serverId);
    if(row?.installed&&row?.running&&!sshJails(row).length)return 'no_jail';
    return 'absent';
  }
  function sentence(state,{checkFailed=false,cause='absent'}={}) {
    if(checkFailed)return 'Проверить Fail2ban не удалось.';
    if(state==='clear')return 'Fail2ban работает, но адрес не заблокирован.';
    if(state==='absent')return cause==='no_jail'?'В Fail2ban не включена защита SSH.':'Fail2ban на сервере не установлен или остановлен.';
    return 'Список блокировок Fail2ban получен не полностью.';
  }
  function effectiveThreshold(serverId,base) {
    const row=snapshot(serverId);
    if(!fresh(row)||!row.installed||!row.running||!sshJails(row).length||!row.config?.managed)return base;
    const retry=Number(row.config?.maxretry);
    return Number.isFinite(retry)&&retry>=1?Math.max(base,Math.floor(retry)+1):base;
  }
  const attemptRows=db.prepare(`SELECT count,details_json FROM plg_sirena_events
    WHERE server_id=? AND src_ip=? AND event_type='ssh_failed' AND origin='live' AND suppressed=0
      AND ts<=? AND COALESCE(end_ts,ts)>=?`);
  function reasonOf(row) {
    const value=details(row).reason;
    if(value==='failed_password'||value==='failed_publickey')return 'auth';
    if(value==='invalid_user')return 'invalid_user';
    if(value==='preauth_closed')return 'preauth_closed';
    return 'other';
  }
  function attempts(serverId,ip,from,to) {
    const classes=new Map();
    for(const row of attemptRows.all(serverId,ip,to,from)) {
      const key=reasonOf(row);
      classes.set(key,(classes.get(key)||0)+Number(row.count||1));
    }
    return Math.max(0,...classes.values());
  }
  const key='fail2ban_pending';
  function state() {
    const value=store.get(key,null);
    return value&&Array.isArray(value.items)?value:{items:[],prevented:0,last_prevented:null};
  }
  function save(value) {store.set(key,value);}
  function pending(serverId=null) {
    const items=state().items;
    return serverId==null?items:items.filter(item=>Number(item.server_id)===Number(serverId));
  }
  function defer(hit) {
    const current=state();
    const serverId=Number(hit.server_id),ip=String(hit.src_ip||'');
    const existing=current.items.find(item=>Number(item.server_id)===serverId&&item.src_ip===ip);
    if(existing) {
      if(at(hit.first_ts)<at(existing.hit.first_ts))existing.hit.first_ts=hit.first_ts;
      if(at(hit.last_ts)>at(existing.hit.last_ts))existing.hit.last_ts=hit.last_ts;
      existing.hit.count=Math.max(Number(existing.hit.count||0),Number(hit.count||0));
      existing.hit.event_ids=[...new Set([...(existing.hit.event_ids||[]),...(hit.event_ids||[])])].slice(0,1000);
      save(current);
      return {pending:true,overflow:false};
    }
    if(current.items.length>=200)return {pending:false,overflow:true};
    current.items.push({server_id:serverId,src_ip:ip,queued_at:stamp(),hit:JSON.parse(JSON.stringify(hit))});
    save(current);
    return {pending:true,overflow:false};
  }
  function remove(item) {
    const current=state();
    const before=current.items.length;
    current.items=current.items.filter(row=>row!==item&&!(Number(row.server_id)===Number(item.server_id)&&row.src_ip===item.src_ip&&row.queued_at===item.queued_at));
    if(current.items.length!==before)save(current);
  }
  function prevented(serverId='',ip='') {
    const current=state();
    const key=`${serverId}/${ip}`;
    const seen=current.prevented_map&&typeof current.prevented_map==='object'?current.prevented_map:{};
    const hour=Date.now()-3600000;
    for(const entry of Object.keys(seen))if(at(seen[entry])<hour)delete seen[entry];
    const duplicate=serverId!==''&&ip&&seen[key]&&at(seen[key])>=hour;
    if(!duplicate) {
      current.prevented=Number(current.prevented||0)+1;
      current.last_prevented=stamp();
    }
    if(serverId!=='') {
      seen[key]=stamp();
      const keys=Object.keys(seen);
      if(keys.length>500)for(const entry of keys.sort((a,b)=>at(seen[a])-at(seen[b])).slice(0,keys.length-500))delete seen[entry];
      current.prevented_map=seen;
    }
    save(current);
    return current.prevented;
  }
  function stats() {
    const current=state();
    return {prevented:Number(current.prevented||0),last_prevented:current.last_prevented||null,pending:current.items.length};
  }
  function expired(maxMs=600000) {
    const cutoff=Date.now()-maxMs;
    return state().items.filter(item=>at(item.queued_at)<=cutoff);
  }
  return {attempts,ban,snapshot,snapshotState,fresh,sshJails,effectiveThreshold,defer,pending,remove,prevented,stats,expired,relevant,absentCause,sentence};
}
