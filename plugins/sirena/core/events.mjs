// Shared by the signed bundle and the offline tool. No filesystem or network access.
export function createSirenaEvents({ isIP }) {
  const definition = {
    server_id:'INTEGER', node_event_id:'INTEGER', ts:'TEXT', end_ts:'TEXT', ingested_at:'TEXT',
    origin:'TEXT', source_origin:'TEXT', generation:'TEXT', category:'TEXT', event_type:'TEXT', severity:'TEXT', title:'TEXT',
    summary:'TEXT', src_ip:'TEXT', dst_ip:'TEXT', src_port:'INTEGER', dst_port:'INTEGER',
    username:'TEXT', pid:'INTEGER', process_name:'TEXT', cmdline:'TEXT', file_path:'TEXT', mitre_tactic:'TEXT',
    mitre_technique:'TEXT', count:'INTEGER', details_json:'TEXT', raw_log:'TEXT',
    actor_key:'TEXT', entity_id:'TEXT', country:'TEXT', asn:'INTEGER', suppressed:'INTEGER', context_note:'TEXT',
    incident_tags:'TEXT', server_label:'TEXT',
  };
  const columns = Object.keys(definition);
  const fields = columns.map(k => k + ' ' + definition[k]).join(',');
  const aliases = { 'event.type':'event_type', user:'username', 'source.country':'country', 'source.ip':'src_ip',
    'source.port':'src_port','source.asn':'asn','destination.ip':'dst_ip','destination.port':'dst_port',
    host:'server_id', process:'process_name', file:'file_path', container:'entity_id', actor:'actor_key' };
  const allowed = new Set(columns.concat(['id']));
  const name = key => Object.hasOwn(aliases,key) ? aliases[key] : allowed.has(key) ? key : null;
  const severities = new Set(['info','low','medium','high','critical']);
  const categories = new Set(['ssh','auth','exec','network','fim','docker','systemd','firewall','anomaly','web',
    'wordpress','database','mail','vpn','dns','ftp','waf','malware','kernel','panel','windows','syslog']);
  const cut = (v, max) => (v == null || typeof v === 'object' ? '' : String(v).replaceAll('\0','').slice(0,max));
  const int = (v, min=1, max=Number.MAX_SAFE_INTEGER) => Number.isSafeInteger(v) && v >= min && v <= max ? v : null;
  const ip = v => typeof v === 'string' && isIP(v.trim()) ? v.trim() : null;
  const date = v => typeof v === 'string' && v.length <= 60 ? Date.parse(v) : NaN;
  const obj = v => v && typeof v === 'object' && !Array.isArray(v);
  const encoded = d => {
    const s = JSON.stringify(obj(d) ? d : {});
    return s.length <= 16384 ? s : JSON.stringify({truncated:true,preview:s.slice(0,4096)});
  };
  const clean = (v, max) => cut(v,max).replace(/[\u0000-\u001f\u007f]/g,' ').trim();
  function normalize(ev, { server, origin='live', generation='', received=new Date().toISOString(), profile }={}) {
    const d = obj(ev.details) ? ev.details : {};
    const historical = origin === 'import' || origin === 'archive';
    const now = date(received);
    const valid = n => Number.isFinite(n) && (historical || (n <= now + 300000 && n >= now - 31536000000));
    const nominal = date(ev.ts);
    const explicitEnd = date(d.last_ts ?? ev.end_ts);
    const end = valid(explicitEnd) && valid(nominal) && Math.abs(explicitEnd - nominal) <= 86400000
      ? explicitEnd : valid(nominal) ? nominal : now;
    const start = date(d.first_ts ?? ev.ts);
    const first = valid(start) && start <= end && end-start <= 86400000 ? start : end;
    const src = ip(ev.src_ip);
    const eventType = clean(ev.event_type,64) || 'generic';
    const category = categories.has(ev.category) ? ev.category : 'anomaly';
    const mixed=eventType==='ssh_failed'&&((Array.isArray(d.usernames)&&d.usernames.length>1)
      || (obj(d.user_counts)&&Object.keys(d.user_counts).length>1)||d.unattributed_count>0);
    const username = mixed ? null : clean(ev.username,64) || null;
    const entity = category === 'docker' ? d.container_name || d.container || d.name || d.container_id : null;
    const country = profile?.country ?? ev.country;
    const clockNote = !valid(nominal) ? 'Исходное время неизвестно, использовано время получения.' :
      origin === 'live' && !generation && d.first_ts && !d.last_ts ? 'Старый агент, время окончания агрегата приблизительное.' : '';
    return {
      server_id: server.id, node_event_id:int(ev.id) ?? 0, server_label:clean(server.name,120), generation,
      ts:new Date(first).toISOString(), end_ts:new Date(end).toISOString(), ingested_at:received, origin,
      source_origin:historical ? (['live','panel','windows'].includes(ev.source_origin||ev.origin) ? ev.source_origin||ev.origin : null) : origin,
      category, event_type:eventType, severity:severities.has(ev.severity) ? ev.severity : 'info',
      title:cut(ev.title || 'Событие',240), summary:cut(ev.summary,600),
      src_ip:src, dst_ip:ip(ev.dst_ip), src_port:int(ev.src_port,1,65535), dst_port:int(ev.dst_port,1,65535),
      username, pid:int(ev.pid,0), process_name:clean(ev.process_name,120) || null,
      cmdline:cut(ev.cmdline,1000) || null, file_path:cut(ev.file_path,300) || null,
      mitre_tactic:clean(ev.mitre_tactic,80) || null, mitre_technique:clean(ev.mitre_technique,32) || null,
      count:Math.min(1000000,int(ev.count) || 1), details_json:encoded(d), raw_log:cut(ev.raw_log,2000),
      actor_key:clean(ev.actor_key,120) || username || src, entity_id:clean(ev.entity_id || entity,160) || null,
      country:typeof country === 'string' && /^[a-z]{2}$/i.test(country) ? country.toUpperCase() : null,
      asn:int(profile?.asn ?? ev.asn,1,4294967295), suppressed:0, incident_tags:'',
      context_note:[clockNote, clean(ev.context_note,300)].filter(Boolean).join(' '),
    };
  }
  function writer(db, table, { keepId=false, batch=false }={}) {
    if (!['plg_sirena_events','plg_sirena_import_events'].includes(table)) throw new Error('Неизвестный журнал');
    const keys = [...(keepId ? ['id'] : []), ...(batch ? ['batch_id'] : []), ...columns];
    const insert = db.prepare('INSERT INTO ' + table + '(' + keys.join(',') + ') VALUES ('
      + keys.map(() => '?').join(',') + ') ON CONFLICT DO NOTHING');
    return ev => {
      const row = insert.run(...keys.map(k => ev[k] ?? null));
      return row.changes ? Number(row.lastInsertRowid) : null;
    };
  }
  const docFields = ['title','summary','cmdline','file_path','raw_log','src_ip','dst_ip','username','process_name',
    'event_type','category','mitre_technique','mitre_tactic','details_json'];
  const document = row => docFields.map(k => row[k] || '').join('\u001e').toLowerCase();
  const invalid = s => { throw new Error(s); };
  const month = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
  function syslog(s, received) {
    const modern = /^(?:<\d{1,3}>)?(?:1 )?(\d{4}-\d\d-\d\dT\S+)\s+(\S+)\s+(\S+?)[: ]\s*(.*)$/.exec(s);
    const old = /^(?:<\d{1,3}>)?([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d:\d\d:\d\d) (\S+) ([^: ]+):\s*(.*)$/.exec(s);
    if (!modern && !old) invalid('неизвестный формат syslog');
    let ts = modern?.[1];
    if (old) {
      const year = new Date(received).getUTCFullYear(), m = month.indexOf(old[1])+1;
      const base = '-' + String(m).padStart(2,'0') + '-' + old[2].padStart(2,'0') + 'T' + old[3] + 'Z';
      ts = (date(year+base) > date(received)+86400000 ? year-1 : year) + base;
    }
    const host = modern ? modern[2] : old[4], process = (modern ? modern[3] : old[5]).split('[')[0];
    const message = modern ? modern[4] : old[6];
    const ssh = process === 'sshd' && /(Failed|Accepted) \S+ for (?:invalid user )?(\S+) from (\S+)/.exec(message);
    return { ts, server_label:host, category:ssh ? 'ssh':'syslog', event_type:ssh ? ssh[1] === 'Accepted' ? 'ssh_login':'ssh_failed' : 'syslog',
      title:process, process_name:process, summary:message, src_ip:ssh ? ssh[3] : null, username:ssh ? ssh[2] : null,
      context_note:old ? 'Год определён по дате импорта, часовой пояс принят за UTC.' : '' };
  }
  function web(s) {
    const match = /^(\S+) \S+ (\S+) \[(\d\d)\/(\w{3})\/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})\] "([^"]*)" (\d{3}) (\d+|-)(?: |$)/.exec(s);
    if (!match) invalid('ожидается Common или Combined Log Format');
    const [,address,user,d,m,y,t,zone,request,status,size] = match;
    const route = request.split(' ')[1]?.split('?')[0] || '/';
    return { ts:y+'-'+String(month.indexOf(m)+1).padStart(2,'0')+'-'+d+'T'+t+zone, src_ip:address,
      category:'web',event_type:'web_access', username:user === '-' ? null : user, title:'HTTP ' + status,
      summary:request.split(' ')[0] + ' ' + route, details:{status:Number(status),bytes:Number(size)||0} };
  }
  function parse({format='jsonl',text,mapping={},name:label='Журнал',received=new Date().toISOString()}, limits={}) {
    if (!['jsonl','syslog','web','vpn'].includes(format)) invalid('Выберите jsonl, syslog, web или vpn');
    if (typeof text !== 'string' || Buffer.byteLength(text) > (limits.bytes ?? 262144)) invalid('Превышен размер загрузки');
    if (!obj(mapping) || Object.keys(mapping).length > columns.length) invalid('Проверьте сопоставление полей');
    const attrs = Object.entries(mapping).map(([field,path]) => {
      const k = name(field);
      if (!k || ['id','generation','origin','node_event_id','ingested_at','suppressed','incident_tags','details_json','context_note'].includes(k)
        || typeof path !== 'string' || !/^[a-zA-Z0-9_@-]{1,60}(\.[a-zA-Z0-9_@-]{1,60}){0,6}$/.test(path)) invalid('Неизвестное поле или путь в сопоставлении');
      return [k,path.split('.')];
    });
    const lines = text.replace(/^\uFEFF/,'').split(/\r?\n/).filter(s => s.trim());
    if (!lines.length || lines.length > (limits.lines ?? 1000)) invalid('Проверьте число строк в загрузке');
    const rows = [], errors = [];
    let skipped=0;
    for (const [pos,s] of lines.entries()) {
      try {
        if (Buffer.byteLength(s)>32768) invalid('строка больше 32 КиБ');
        const row = format === 'web' ? web(s) : format === 'syslog' ? syslog(s,received) : JSON.parse(s);
        if (!obj(row)) invalid('ожидается объект');
        const ev = { ...row };
        if (typeof ev.details_json==='string' && !ev.details) ev.details=JSON.parse(ev.details_json);
        if (format==='syslog' && ev.category==='ssh')ev.source_origin='live';
        for (const [k,path] of attrs) ev[k] = path.reduce((v,p) => obj(v) && Object.hasOwn(v,p) ? v[p] : undefined, row);
        if (format==='vpn') { ev.category='vpn'; ev.event_type ||= 'vpn_event'; }
        ev.ts ??= ev['@timestamp'] ?? ev.timestamp;
        if (typeof ev.ts === 'number' && Number.isSafeInteger(ev.ts)) ev.ts = new Date(ev.ts < 1e12 ? ev.ts * 1000 : ev.ts).toISOString();
        if (!Number.isFinite(date(ev.ts)) || !/^\d{4}-\d\d-\d\d[T ]\d\d:\d\d/.test(ev.ts)) invalid('укажите время ts в формате ISO 8601');
        if (!/(Z|[+-]\d\d:?\d\d)$/i.test(ev.ts)) ev.ts = ev.ts.replace(' ','T') + 'Z';
        if (!Number.isFinite(date(ev.ts))) invalid('неверное время');
        if ((ev.src_ip && !ip(ev.src_ip)) || (ev.dst_ip && !ip(ev.dst_ip))) invalid('неверный IP');
        for (const k of ['server_id','pid','src_port','dst_port','asn','count']) {
          if (ev[k]!=null && ev[k] !== '') {
            if (typeof ev[k]==='string' && /^-?\d{1,15}$/.test(ev[k])) ev[k] = Number(ev[k]);
            if (int(ev[k],k==='server_id'?-Number.MAX_SAFE_INTEGER:k==='pid'?0:1,k.endsWith('port')?65535:Number.MAX_SAFE_INTEGER)===null) invalid('проверьте числовое поле '+k);
          }
        }
        ev.title ||= ev.event_type || ev.message || 'Импорт';
        ev.summary ||= ev.message;
        ev.raw_log ||= format === 'web' ? '' : s;
        const server = {id:ev.server_id ?? 0,name:ev.server_label || label};
        rows.push(normalize(ev,{server,origin:'import',received}));
      } catch (e) {
        skipped++;
        if (errors.length<20) errors.push('Строка '+(pos+1)+' — '+(e instanceof SyntaxError ? 'некорректный JSON' : cut(e.message,120)));
      }
    }
    return {rows,skipped,errors,format,name:clean(label,100)||'Журнал'};
  }
  return { definition, columns, fields, name, normalize, writer, document, parse };
}
