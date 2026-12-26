export function createSirenaSources({db,store,codec,alerts,behavior,transaction,now,getSettings,exclusions,
  findMatchingExclusion,getPanelKnownPorts,isIpBannedByFail2ban,publicText}) {
  const panelCols=new Set(db.prepare('PRAGMA table_info(events)').all().map(row=>row.name));
  const hasPanel=['id','type','level','entity_kind','entity_id','created_at'].every(k=>panelCols.has(k));
  const integer=(n,max=Number.MAX_SAFE_INTEGER)=> Number.isSafeInteger(n)&&n>=0&&n<=max?n:0;
  const stamp=t=>new Date(t).toISOString();
  const labels=db.prepare('SELECT id,name,host FROM servers WHERE id=?');
  function serverFor(id,local) {
    if(id===local?.id)return local;
    return labels.get(id)||{id,name:id===0?'Панель':id<0?'Windows №'+(-id):'#'+id,host:''};
  }
  function evaluate(rows,cfg,excluded,server,banState) {
    if(!rows.length)return 0;
    const accept=hit=>alerts.emit(serverFor(hit.server_id,server),hit,cfg,excluded);
    let created=alerts.detect(rows,cfg,excluded,accept,(id,ip)=>isIpBannedByFail2ban(id,ip,banState));
    created+=behavior.observe(rows,accept);
    return created;
  }
  function append(item,server,origin,cfg,excluded,rows) {
    const ev=codec.normalize(item,{server,origin,generation:origin==='panel'?'panel-v1':''});
    if(findMatchingExclusion(excluded,'drop_event',server.id,ev,null))return null;
    ev.suppressed=Number(!!findMatchingExclusion(excluded,'suppress_alerts',server.id,ev,null));
    const row=store.add(ev);
    if(!row)return null;
    rows.push(row);
    if(!row.suppressed&&['high','critical'].includes(row.severity)){
      alerts.emit(server,{rule_id:ev.event_type,fingerprint:origin+':'+server.id+':'+ev.event_type,
        severity:ev.severity,title:ev.title,description:ev.summary,sample_event_id:row.id,
        src_ip:ev.src_ip,username:ev.username,reason:ev.context_note||ev.summary},cfg,excluded);
    }
    return row;
  }

  // Read only explicitly allowed event types and structured metadata. Messages
  // are intentionally ignored because old versions could include arbitrary text.
  const panelActions={
    'auth.login':['login','Вход администратора'], 'auth.operator_login':['operator_login','Вход оператора'],
    'auth.guest_login':['guest_login','Гостевой вход'], 'auth.login_failed':['login_failed','Неудачный вход','medium'],
    'auth.password_changed':['password_changed','Изменён пароль администратора','medium'],
    'auth.username_changed':['username_changed','Изменён логин администратора','medium'],
    'auth.guest_updated':['guest_updated','Изменён гостевой доступ','medium'],
    'auth.operator_updated':['operator_updated','Изменён доступ оператора','medium'],
    admin_2fa_enabled:['2fa_enabled','Включена двухфакторная аутентификация'],
    admin_2fa_disabled:['2fa_disabled','Отключена двухфакторная аутентификация','high'],
    'apikey.created':['api_key_created','Создан ключ API','medium'],
    'apikey.revoked':['api_key_revoked','Отозван ключ API','medium'],
    'server.plugin.updated':['service_updated','Обновлён сервис ноды'],
    'server.plugin.installed':['service_installed','Установлен сервис ноды'],
    'server.plugin.restarted':['service_restarted','Перезапущен сервис ноды'],
    'server.plugin.removed':['service_removed','Удалён сервис ноды'],
    'plugin.installed':['plugin_installed','Установлен плагин панели'],
    'plugin.uninstalled':['plugin_uninstalled','Отключён плагин панели'],
    'plugin.rollback':['plugin_rollback','Возврат к предыдущей версии плагина','medium'],
    'server.created':['node_created','Добавлена нода'],
    'server.updated':['node_updated','Изменены настройки ноды'],
    'server.deleted':['node_deleted','Удалена нода','medium'],
    'server.installed':['vpn_installed','Установлен сервис VPN'],
    'server.install_failed':['vpn_install_failed','Ошибка установки VPN','medium'],
    'server.cdn_enabled':['vpn_cdn_enabled','Включён вход через CDN','medium'],
    'server.cdn_disabled':['vpn_cdn_disabled','Отключён вход через CDN'],
    'vpn.config.updated':['vpn_config_updated','Изменены параметры VPN'],
    'subscriber.created':['vpn_subscriber_created','Создана подписка VPN'],
    'subscriber.updated':['vpn_subscriber_updated','Изменена подписка VPN'],
    'subscriber.archived':['vpn_subscriber_archived','Подписка перенесена в архив'],
    'subscriber.unarchived':['vpn_subscriber_unarchived','Подписка возвращена из архива'],
    'subscriber.deleted':['vpn_subscriber_deleted','Удалена подписка VPN','medium'],
    'subscriber.token_reset':['vpn_token_reset','Перевыпущена подписка VPN','medium'],
    'vpn.subscriber.enabled':['vpn_subscriber_enabled','Открыт доступ по подписке','medium'],
    'vpn.subscriber.disabled':['vpn_subscriber_disabled','Отключён доступ по подписке'],
    'vpn.client.created':['vpn_client_created','Создан VPN-клиент','medium'],
    'vpn.client.enabled':['vpn_client_enabled','Включён VPN-клиент','medium'],
    'vpn.client.disabled':['vpn_client_disabled','Отключён VPN-клиент'],
    'vpn.client.deleted':['vpn_client_deleted','Удалён VPN-клиент'],
  };
  const names=Object.keys(panelActions);
  const optional=['audit_actor','audit_ip','audit_service','audit_port'].map(k=>panelCols.has(k)?k:'NULL AS '+k);
  const readPanel=hasPanel?db.prepare(`SELECT id,type,entity_kind,entity_id,created_at,${optional.join(',')} FROM events
    WHERE id>? AND type IN (${names.map(()=>'?').join(',')}) ORDER BY id LIMIT 250`):null;
  function readJournal() {
    if(!readPanel)return;
    const prev=store.get('panel',{cursor:0,gap_count:0});
    const range=db.prepare('SELECT (SELECT min(id) FROM events) oldest,(SELECT max(id) FROM events) latest').get();
    if(!range.latest||range.latest<=prev.cursor)return;
    const gap=prev.cursor?Math.max(0,range.oldest-prev.cursor-1):0;
    const batch=readPanel.all(prev.cursor,...names);
    const rows=[],cfg=getSettings(),excluded=exclusions();
    transaction(()=>{
      for(const row of batch) {
        const [type,title,severity='info']=panelActions[row.type];
        const id=row.entity_kind==='server'?integer(Number(row.entity_id)):0;
        const actor=/^apikey:\d+$/.test(row.audit_actor||'')?row.audit_actor
          :publicText(row.audit_actor||(row.entity_kind==='admin'?'admin#'+row.entity_id:''));
        const service=row.audit_service||(row.entity_kind==='subscriber'&&integer(Number(row.entity_id))?'subscriber#'+row.entity_id:null);
        const second=type==='login_failed'&&service==='2fa';
        const raw=String(row.created_at);
        const ts=/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(raw)?raw.replace(' ','T')+'Z':raw;
        const vpn=type.startsWith('vpn_');
        append({id:row.id,ts,category:vpn?'vpn':'panel',event_type:vpn?type:second?'panel_2fa_failed':'panel_'+type,
          severity,title:second?'Неудачная проверка второго фактора':title,summary:[actor,service,row.audit_port].filter(Boolean).join(' · '),
          username:actor.split(':').slice(1).join(':')||null,actor_key:actor||null,src_ip:row.audit_ip,
          entity_id:service||null,dst_port:row.audit_port,details:{panel_id:row.id,action:row.type,service,port:row.audit_port},
          context_note:row.audit_actor?.startsWith('attempt:')?'Имя из запроса, личность не подтверждена.':actor?'Действие зафиксировано в журнале панели.':'Журнал панели не указал инициатора.'},
          serverFor(id), 'panel',cfg,excluded,rows);
      }
      evaluate(rows,cfg,excluded);
      store.set('panel',{cursor:batch.length===250?batch.at(-1).id:range.latest,gap_count:prev.gap_count+gap,last_sync_at:now()});
    });
  }
  function windows(changes) {
    if(!changes.length)return;
    const cfg=getSettings(),excluded=exclusions(),rows=[];
    const types={threats:'defender_threats',defender:'defender',lockouts:'lockout',logClears:'log_clear',
      failedLogons:'failed_logons',firewall:'firewall',rdp:'rdp'};
    // Called inside monitorFleet's transaction, together with the threshold
    // state. A failed append must leave the same snapshot eligible for retry.
    for(const {host,check,state,title} of changes) {
        const key=types[check.key];
        if(!key) continue;
        const aggregate=['threats','lockouts','logClears','failedLogons'].includes(check.key);
        const note=aggregate?'Переход порога за скользящие 15 минут. Время снимка, точные события и адреса неизвестны.':
          'Состояние на момент снимка Windows.';
        // The numeric value belongs to the window. It is not an event count.
        append({ts:host.sampledAt,category:'windows',event_type:'windows_'+key+(state?'':'_recovered'),
          title:(state?'Предупреждение · ':'Восстановлено · ')+title,
          severity:state?check.level==='high'?'high':'medium':'info',context_note:note,
          summary:[String(check.value),note,check.fix].filter(Boolean).join(' · '),count:1,
          details:{window_minutes:aggregate?15:null,value:check.value,active:state,sampled_at:host.sampledAt}},
          {id:-host.id,name:host.name,host:''},'windows',cfg,excluded,rows);
    }
    evaluate(rows,cfg,excluded);
  }
  const action=db.prepare(`SELECT ts,actor_key,entity_id,dst_port,title FROM plg_sirena_events INDEXED BY idx_plg_sirena_admin_time
    WHERE server_id=? AND origin='panel' AND event_type IN ('panel_service_installed','panel_service_updated','panel_service_restarted',
      'vpn_installed','vpn_config_updated','vpn_cdn_enabled','vpn_cdn_disabled','panel_node_updated')
    AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 10`);
  function contextualize(ev,cache={}) {
    if(ev.origin!=='live'||(!['listen_added','docker_event','docker_exec','docker_restart_burst','docker_network','docker_access_changed','systemd_event'].includes(ev.event_type)))return ev;
    const at=Date.parse(ev.ts);
    if(!Number.isFinite(at))return ev;
    const notes=[ev.context_note];
    if(ev.event_type==='listen_added' && ev.dst_port) {
      cache.ports??=getPanelKnownPorts(ev.server_id);
      let protocol='tcp';
      try {protocol=JSON.parse(ev.details_json).protocol||protocol;}catch{}
      if(cache.ports.has(protocol+':'+ev.dst_port))notes.push('Порт есть в реестре панели.');
    }
    const actions=action.all(ev.server_id,stamp(at-300000),stamp(at+300000));
    const related=actions.find(a=>(a.dst_port && ev.dst_port===a.dst_port) ||
      (a.entity_id && [a.entity_id,'velafall-'+a.entity_id,'dementia-'+a.entity_id].includes(ev.entity_id)));
    const near=related||actions[0];
    if(near) {
      notes.push([near.title,near.entity_id,near.actor_key,near.ts].filter(Boolean).join(' · ')+'.');
      notes.push(related?'Совпали нода, время и порт или сервис. Причинная связь требует проверки.':'Совпали только нода и время. Связь с действием не подтверждена.');
    }
    return {...ev,context_note:[...new Set(notes.filter(Boolean))].join(' ')};
  }
  const diag=db.prepare('SELECT * FROM plg_sirena_diagnostics WHERE server_id=?');
  const write=db.prepare(`INSERT OR REPLACE INTO plg_sirena_diagnostics
    (server_id,generation,oldest_id,latest_id,gap_count,body,last_data_at,partial,last_cursor)
    VALUES(?,?,?,?,?,?,?,?,?)`);
  function diagnostics(serverId,prev,payload,cursor,reset) {
    const d=payload.diagnostics;
    const body={sources:{}};
    for(const k of ['buffer_bytes','dropped','write_errors','parse_errors','throttled'])body[k]=integer(d?.[k]);
    if(typeof d?.sampled_at==='string')body.sampled_at=d.sampled_at.slice(0,40);
    for(const [key,value] of Object.entries(d?.sources||{}).slice(0,32)) {
      if(!/^[a-z][a-z0-9_]{0,40}$/.test(key)||typeof value?.state!=='string') continue;
      body.sources[key]={state:value.state.slice(0,30),last_event_at:typeof value.last_event_at==='string'?value.last_event_at.slice(0,40):null};
    }
    const previous=prev?JSON.parse(prev.body):{};
    body.generations=(previous.generations||0)+Number(reset);
    body.reduced_ssh=previous.reduced_ssh||0;
    // Re-reading a page after a manual cursor reset must not charge the gap twice.
    let lost=0,last=reset?cursor:Math.max(cursor,prev?.last_cursor||0);
    for(const event of payload.events){
      if(event.id>last && event.category==='ssh' && event.event_type==='ssh_overflow') {
        body.reduced_ssh+=integer(event.count,1000000);
      }
      lost+=Math.max(0,event.id-last-1);
      last=Math.max(last,event.id);
    }
    const newest=payload.events.at(-1)?.ts;
    const lastData=typeof newest==='string'?newest.slice(0,40):reset?null:prev?.last_data_at||null;
    const more=!!payload.partial||integer(payload.latest_id)>payload.cursor;
    const degraded=lost>0 || reset || body.dropped>(previous.dropped||0)||body.write_errors>(previous.write_errors||0)
      || body.parse_errors>(previous.parse_errors||0) || body.reduced_ssh>(previous.reduced_ssh||0)
      || ['ssh','journal'].some(k=>['unavailable','limited'].includes(body.sources[k]?.state));
    if(degraded)body.degraded_until=Date.now()+600000;
    else if(previous.degraded_until>Date.now())body.degraded_until=previous.degraded_until;
    write.run(serverId,payload.generation||prev?.generation||'',integer(payload.oldest_id),integer(payload.latest_id)||last,
      (prev?.gap_count||0)+lost,JSON.stringify(body),lastData,Number(more),last);
    return {lost,more,degraded:!!body.degraded_until};
  }
  function nodes() {
    return db.prepare(`SELECT n.server_id,s.name,n.status,n.last_error,n.last_sync_at,n.last_cursor,d.partial,d.oldest_id,d.latest_id,
      d.gap_count,d.body,d.last_data_at FROM plg_sirena_nodes n LEFT JOIN servers s ON s.id=n.server_id
      LEFT JOIN plg_sirena_diagnostics d ON d.server_id=n.server_id WHERE n.installed=1 ORDER BY n.server_id`).all()
      .map(({body,...row})=>{
        const synced=Date.parse(row.last_sync_at),latest=Date.parse(row.last_data_at);
        const stamp=row.partial&&Number.isFinite(latest)?Math.min(synced,latest):synced;
        return {...row,...JSON.parse(body||'{"sources":{}}'),gap_count:row.gap_count||0,
          lag_seconds:Number.isFinite(stamp)?Math.max(0,Math.round((Date.now()-stamp)/1000)):null};
      });
  }
  return {readJournal,windows,contextualize,evaluate,diagnostics,nodes,previous:id=>diag.get(id)};
}
