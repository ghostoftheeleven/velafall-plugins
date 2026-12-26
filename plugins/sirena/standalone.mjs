#!/usr/bin/env node
// Sirena 2 · generated via scripts/build-sirena.mjs · requires Node.js 22.13+
import {isIP} from 'node:net';
import {createHash} from 'node:crypto';
import {gzipSync,gunzipSync} from 'node:zlib';
// core/events.mjs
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

// core/detection.mjs
// Shared by ingestion and offline review. Only reads the supplied event database.
// A live caller must pass newly inserted rows with their panel event IDs.
export function createSirenaDetection({ db, limits = {}, imports = false } = {}) {
  const liveOrigins = ['live', 'windows', 'panel'];
  const textFields = ['title', 'summary', 'cmdline', 'file_path', 'raw_log'];
  const keys = new Set([
    'server_id', 'category', 'event_type', 'severity', 'src_ip', 'dst_ip', 'src_port', 'dst_port',
    'username', 'pid', 'process_name', 'file_path', 'mitre_tactic', 'mitre_technique',
    'actor_key', 'entity_id', 'origin', 'source_origin', 'country', 'asn',
  ]);
  const fields = new Set([...keys, ...textFields, 'match_text']);
  const numeric = new Set(['server_id', 'src_port', 'dst_port', 'pid', 'asn']);
  const severities = new Set(['info', 'low', 'medium', 'high', 'critical']);
  const ruleFields = new Set([
    'id', 'version', 'name', 'enabled', 'severity', 'server_id', 'category', 'event_type', 'match_text',
    'window_sec', 'threshold', 'distinct', 'group_by', 'steps', 'notify_tg', 'mitre_tactic', 'mitre_technique',
    'hit_count', 'last_hit_at', 'created_at', 'updated_at', 'server_name',
  ]);
  const isMap = v => v !== null && typeof v === 'object' && !Array.isArray(v)
    && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
  const values = v => Array.isArray(v) ? v : [v];
  const present = v => v !== null && v !== undefined && v !== '';
  function valueOf(row, field) {
    if (field !== 'source_origin') return row[field];
    if (liveOrigins.includes(row.origin)) return row.origin;
    return liveOrigins.includes(row.source_origin) ? row.source_origin : null;
  }
  const lower = v => String(v).toLowerCase();
  const iso = ms => new Date(ms).toISOString();
  const invalid = msg => { throw new Error(msg); };

  function integer(v, key, min, max) {
    if (typeof v === 'string' && /^-?\d{1,16}$/.test(v)) v = Number(v);
    if (!Number.isSafeInteger(v) || v < min || v > max) invalid('Проверьте значение ' + key + ' (' + min + '…' + max + ')');
    return v;
  }

  function flag(v, fallback, key) {
    if (v === undefined) return fallback;
    if (v === 1 || v === true) return true;
    if (v === 0 || v === false) return false;
    invalid('Проверьте переключатель ' + key);
  }

  function text(v, key, length) {
    if (typeof v !== 'string' || v.length > length || !v.trim() || /[\u0000-\u001f\u007f]/.test(v)) {
      invalid('Укажите ' + key + ' длиной до ' + length + ' символов');
    }
    return v;
  }

  function normalizeValue(field, value, op) {
    if (numeric.has(field)) {
      const min = field === 'server_id' ? -Number.MAX_SAFE_INTEGER : field.endsWith('_port') ? 1 : 0;
      const max = field.endsWith('_port') ? 65535 : field === 'asn' ? 4294967295 : Number.MAX_SAFE_INTEGER;
      return integer(value, field, min, max);
    }
    const val = text(value, field, field === 'file_path' ? 300 : 240);
    if (!op || op === 'neq') {
      if (field === 'severity' && !severities.has(lower(val))) invalid('Неизвестный уровень события');
      if (field === 'origin' && ![...liveOrigins, 'import', 'archive'].includes(lower(val))) invalid('Неизвестный источник');
      if (field === 'source_origin' && !liveOrigins.includes(lower(val))) invalid('Неизвестный исходный источник');
    }
    return val;
  }

  function normalizeStep(raw) {
    if (!isMap(raw) || !Object.keys(raw).length || Object.keys(raw).length > 12) invalid('Шаг должен содержать от 1 до 12 условий');
    const step = {};
    for (const [key, input] of Object.entries(raw)) {
      const [field, op] = key.split('|');
      if (!fields.has(field) || key.split('|').length > 2) invalid('Неизвестное поле или модификатор шага');
      if (op !== undefined && (!['contains', 'startswith', 'endswith', 'neq'].includes(op)
          || field === 'match_text' || (numeric.has(field) && op !== 'neq'))) {
        invalid('Оператор не поддерживается для поля ' + field);
      }
      const list = values(input);
      if (!list.length || list.length > 16) invalid('Укажите от 1 до 16 значений');
      const normalized = list.map(val => normalizeValue(field, val, op));
      step[key] = Array.isArray(input) ? [...new Set(normalized)] : normalized[0];
    }
    return step;
  }

  function normalize(raw) {
    if (!isMap(raw) || Object.keys(raw).some(key => !ruleFields.has(key))) invalid('Неизвестное поле правила');
    if (raw.severity !== undefined && !severities.has(raw.severity)) invalid('Неизвестная критичность правила');
    const simple = Object.fromEntries(['category', 'event_type', 'match_text']
      .filter(k => present(raw[k])).map(k => [k, raw[k]]));
    const steps = raw.steps === undefined ? [simple] : raw.steps;
    if (!Array.isArray(steps) || steps.length < 1 || steps.length > 5) invalid('Укажите от 1 до 5 шагов');
    if (raw.steps !== undefined && Object.keys(simple).some(k => steps[0]?.[k] !== simple[k])) {
      invalid('Условия первого шага расходятся с полями правила');
    }
    const group = raw.group_by ?? [];
    if (!Array.isArray(group) || group.length > 4 || new Set(group).size !== group.length || group.some(k => !keys.has(k))) {
      invalid('Группировка допускает до четырёх разных полей');
    }
    const groupBy = group.length ? group.slice() : ['server_id'];
    const distinct = present(raw.distinct) ? raw.distinct : null;
    if (distinct !== null && (!keys.has(distinct) || groupBy.includes(distinct))) invalid('Выберите отдельное поле для подсчёта разных значений');
    return {
      ...(raw.id == null ? {} : { id: integer(raw.id, 'id', 1, Number.MAX_SAFE_INTEGER) }),
      version: integer(raw.version ?? 1, 'version', 1, Number.MAX_SAFE_INTEGER),
      name: text(raw.name, 'название', 120).trim(),
      severity: raw.severity ?? 'medium',
      enabled: flag(raw.enabled, true, 'enabled'),
      notify_tg: flag(raw.notify_tg, true, 'notify_tg'),
      server_id: present(raw.server_id) ? normalizeValue('server_id', raw.server_id) : null,
      mitre_tactic: present(raw.mitre_tactic) ? text(raw.mitre_tactic, 'тактику', 64) : null,
      mitre_technique: present(raw.mitre_technique) ? text(raw.mitre_technique, 'технику', 32) : null,
      window_sec: integer(raw.window_sec ?? 300, 'window_sec', 10, 86400),
      threshold: integer(raw.threshold ?? 1, 'threshold', 1, 1000),
      group_by: groupBy, distinct, steps: steps.map(normalizeStep),
    };
  }

  function templates() {
    return [
      { name: 'Ошибки и вход SSH в одну учётную запись', severity: 'high', group_by: ['server_id', 'src_ip', 'username'],
        window_sec: 1800, threshold: 3, steps: [{ event_type: 'ssh_failed' }, { event_type: 'ssh_login' }], mitre_technique: 'T1078' },
      { name: 'Ошибки SSH с одного IP на трёх серверах', group_by: ['src_ip'], window_sec: 600, threshold: 3,
        distinct: 'server_id', steps: [{ event_type: 'ssh_failed' }], mitre_technique: 'T1110' },
      { name: 'Отказы для разных логинов SSH', group_by: ['server_id', 'src_ip'], window_sec: 300, threshold: 6,
        distinct: 'username', steps: [{ event_type: 'ssh_failed' }], mitre_technique: 'T1110' },
      { name: 'Вход SSH и изменение ключей на сервере', group_by: ['server_id'], window_sec: 600,
        steps: [{ event_type: 'ssh_login' }, { event_type: 'drift_ssh_key' }], mitre_technique: 'T1098.004' },
      { name: 'Изменение службы и новый слушающий порт', group_by: ['server_id'], window_sec: 300,
        steps: [{ event_type: 'drift_systemd_unit' }, { event_type: 'listen_added' }] },
      { name: 'Выдача доступа VPN на нескольких нодах одним администратором', group_by: ['actor_key'],
        distinct: 'server_id', threshold: 2, window_sec: 600,
        steps: [{ source_origin: 'panel', event_type: ['vpn_client_created','vpn_client_enabled'] }] },
      { name: 'Новый источник VPN после изменения конфигурации на ноде', group_by: ['server_id'], window_sec: 900,
        steps: [{ source_origin: 'panel', event_type: 'vpn_config_updated' }, { event_type: 'vpn_new_source' }] },
      { name: 'Расширение прав контейнера Docker', group_by: ['server_id','entity_id'], severity: 'high',
        steps: [{ category: 'docker', event_type: 'docker_access_changed', severity: 'high' }] },
    ].map(t => normalize({ ...t, enabled: false, notify_tg: false }));
  }

  function compileStep(step) {
    const tests = Object.entries(step).map(([fieldOp, val]) => {
      const [field, op] = fieldOp.split('|');
      const list = values(val).map(lower);
      if (field === 'match_text') return row => textFields.some(k => {
        if (!row[k]) return false;
        const haystack = lower(row[k]);
        return list.some(needle => haystack.includes(needle));
      });
      if (!op || op === 'neq') {
        const choices = new Set(list);
        return row => {
          const value = valueOf(row, field);
          return present(value) && (choices.has(lower(value)) !== (op === 'neq'));
        };
      }
      const method = { startswith: 'startsWith', endswith: 'endsWith', contains: 'includes' }[op];
      return row => {
        const value = valueOf(row, field);
        if (!present(value)) return false;
        const haystack = lower(value);
        return list.some(term => haystack[method](term));
      };
    });
    return row => tests.every(test => test(row));
  }

  const sshRule = normalize({
    name: 'Успешный вход SSH после серии неудачных попыток', severity: 'critical',
    steps: [{ event_type: 'ssh_failed' }, { event_type: 'ssh_login' }], group_by: ['server_id', 'src_ip'],
    threshold: 3, window_sec: 1800, mitre_tactic: 'Initial Access', mitre_technique: 'T1078',
  });

  function compile(rule) {
    const columns = new Set(rule.group_by);
    if (rule.distinct) columns.add(rule.distinct);
    for (const step of rule.steps) {
      for (const key of Object.keys(step)) {
        const [field] = key.split('|');
        if (field === 'match_text') textFields.forEach(f => columns.add(f));
        else columns.add(field);
      }
    }
    return {
      rule,
      id: rule === sshRule ? 'ssh_compromise_suspected' : 'custom_' + (rule.id ?? 'preview'),
      tests: rule.steps.map(compileStep),
      types: rule.steps.every(step => step.event_type)
        ? new Set(rule.steps.flatMap(step => values(step.event_type)).map(lower)) : null,
      byUser: rule.steps.map(s => Object.keys(s).some(k => k.split('|')[0] === 'username')),
      columns,
      duration: rule.window_sec * 1000,
      history: rule.threshold > 1 || rule.steps.length > 1,
      groups: new Map(),
    };
  }

  // Budgets are per call, shared by every rule and group in the batch.
  function budget(options, replay) {
    const cap = (key, ceiling, otherwise = ceiling) => {
      const bound = integer(limits[key] ?? ceiling, key, 1, ceiling);
      return Math.min(bound, integer(options[key] ?? otherwise, key, 1, ceiling));
    };
    const duration = cap('max_ms', 1000, replay ? 300 : 150);
    const deadline = performance.now() + duration;
    const intakeDeadline = deadline - duration / 4;
    const maxRows = cap('limit', 10000, replay ? 5000 : 10000);
    const maxRules = cap('max_rules', 128);
    // A full collector page can legitimately contain 500 independent groups.
    // Keep response previews smaller than the ingestion budget.
    const maxMatches = cap('max_matches', replay ? 100 : 512);
    const maxLinks = cap('max_links', 6000);
    const maxCandidates = cap('max_candidates', 32000);
    const result = { matches: [], scanned: 0, truncated: false, warnings: [] };
    const warn = msg => {
      result.truncated = true;
      if (!result.warnings.includes(msg) && result.warnings.length < 8) result.warnings.push(msg);
    };
    let stopped = false;
    let intakeClosed = false;
    let readingClosed = false;
    let partial = false;
    let bytes = 0;
    let links = 0;
    let candidates = 0;
    function incomplete(msg) {
      partial = true;
      warn(msg);
    }
    function expired() {
      if (!stopped && performance.now() >= deadline) {
        result.timed_out = true;
        warn('Достигнут предел времени корреляции');
        stopped = true;
      }
      return stopped;
    }
    // Reserve part of the time for evaluating already classified evidence.
    // A row can fan out to many usernames and rules, so cap that separately.
    function canClassify() {
      if (!intakeClosed && performance.now() >= intakeDeadline) {
        result.timed_out = true;
        incomplete('Достигнут предел времени отбора событий');
        intakeClosed = true;
      }
      return !stopped && !intakeClosed;
    }
    function candidate() {
      if (++candidates <= maxCandidates) return true;
      incomplete('Достигнут предел числа событий в группах правил');
      intakeClosed = true;
      return false;
    }
    const canRead = () => !readingClosed && canClassify();
    function consume(row) {
      // Cap string storage as well as row count. The caller also bounds a single row.
      if (result.scanned >= maxRows) {
        incomplete('Достигнут предел числа проверяемых записей');
        readingClosed = true;
        return false;
      }
      for (const k in row) if (typeof row[k] === 'string') bytes += row[k].length * 2;
      if (bytes > 16 * 1024 * 1024) {
        incomplete('Достигнут предел объёма данных корреляции');
        readingClosed = true;
        return false;
      }
      ++result.scanned;
      return true;
    }
    function emit(hit) {
      if (result.matches.length >= maxMatches || links + hit.event_ids.length > maxLinks) {
        warn('Достигнут предел результатов или связей с событиями');
        stopped = true;
        return;
      }
      links += hit.event_ids.length;
      if (partial) {
        hit.evidence_truncated = true;
        hit.reason += ' Проверена только часть исходных событий.';
        hit.description = hit.reason;
        if (!Object.hasOwn(hit.group, 'src_ip')) hit.src_ip = null;
      }
      result.matches.push(hit);
    }
    return { result, maxRows, maxRules, untilId: options.until_id ?? Infinity, warn, incomplete, expired, canClassify, canRead, candidate, consume, emit,
      linkSlots: () => maxLinks - links };
  }

  function members(raw, details, count) {
    // Older collectors only sent a list of names. A list with several names
    // establishes one attempt for each, not "count" attempts for the first.
    if (details && Object.hasOwn(details, 'user_counts')) {
      if (!isMap(details.user_counts)) return new Map();
      const names = Object.entries(details.user_counts);
      const unknown = details.unattributed_count ?? 0;
      if (names.length > 12 || !Number.isSafeInteger(unknown) || unknown < 0
        || names.some(([name, n]) => !name || name.length > 64 || !Number.isSafeInteger(n) || n < 1)
        || names.reduce((s, [, n]) => s + n, unknown) > count) return new Map();
      return new Map(names);
    }
    if (Array.isArray(details?.usernames)) {
      const names = [...new Set(details.usernames)];
      if (names.length > 12 || names.length > count || names.some(n => typeof n !== 'string' || n.length > 64 || !n)) return new Map();
      return new Map(names.map(name => [name, names.length === 1 ? count : 1]));
    }
    return new Map(raw.username ? [[raw.username, count]] : []);
  }

  function eventInfo(raw, fresh, b) {
    let at = Date.parse(raw.ts);
    let end = raw.end_ts ? Date.parse(raw.end_ts) : at;
    const count = raw.count ?? 1;
    let users = null;
    let row = raw;
    if (raw.event_type === 'ssh_failed') {
      let details = raw.details;
      if (!details && raw.details_json) {
        try { details = JSON.parse(raw.details_json); } catch { details = { truncated: true }; }
      }
      // Old agents used the flush time for ts and kept the real interval here.
      if (!raw.end_ts && details?.first_ts && details?.last_ts) {
        const first = Date.parse(details.first_ts);
        const last = Date.parse(details.last_ts);
        if (first <= last && last <= at && at - last <= 60000) {
          at = first;
          end = last;
        }
      }
      users = details?.truncated ? new Map() : members(raw, details, count);
      const username = users.size === 1 && users.values().next().value === count ? users.keys().next().value : null;
      if (raw.username !== username) row = { ...raw, username };
    }
    if (!Number.isSafeInteger(raw.id) || raw.id < 1 || !Number.isSafeInteger(raw.server_id)
      || !Number.isFinite(at) || !Number.isFinite(end) || end < at || !Number.isSafeInteger(count) || count < 1 || count > 1000000) {
      b.incomplete('Пропущена запись с некорректным временем, номером или счётчиком');
      return null;
    }
    return { row, at, end, count, users, fresh };
  }

  function included(plan, ev, exclude) {
    const row = ev.row;
    if (plan.rule.server_id !== null && row.server_id !== plan.rule.server_id) return null;
    if (plan.rule === sshRule && (row.origin !== 'live' || row.server_id <= 0 || !row.src_ip
        || !['ssh_failed', 'ssh_login'].includes(row.event_type))) return null;
    if (!exclude) return ev;
    if (exclude(row, plan.id)) return null;
    // Suppressing one name in a shared SSH bucket must not charge those
    // attempts to a different account, nor suppress all other attempts.
    if (!ev.users?.size || row.username) return ev;
    const users = new Map();
    let count = ev.count;
    for (const [username, n] of ev.users) {
      if (exclude({ ...row, username, count: n }, plan.id)) count -= n;
      else users.set(username, n);
    }
    if (!count) return null;
    if (count === ev.count) return ev;
    const username = users.size === 1 && users.values().next().value === count ? users.keys().next().value : null;
    return { ...ev, row: { ...row, count, username }, users, count, named: null };
  }

  function classify(plan, event, b, exclude) {
    const ev = included(plan, event, exclude);
    if (!ev) return;
    const { rule } = plan;
    const groupsByUser = rule.group_by.includes('username');
    const named = ev.users && plan.columns.has('username')
      ? ev.named ??= Array.from(ev.users, ([username, count]) => ({ ...ev.row, username, count })) : null;
    const variants = groupsByUser && named ? named : [ev.row];
    for (const row of variants) {
      const parts = rule.group_by.map(k => valueOf(row, k));
      if (!parts.every(present)) continue;
      const key = JSON.stringify(parts);
      if (!ev.fresh && !plan.groups.has(key)) continue;
      let mask = 0;
      let amount = groupsByUser && named ? row.count : ev.count;
      let names = named;
      for (let i = 0; i < plan.tests.length; i++) {
        const test = plan.tests[i];
        if (!groupsByUser && named && plan.byUser[i]) {
          const selected = named.filter(test);
          if (!selected.length) continue;
          if (i === 0) {
            names = selected;
            amount = selected.reduce((sum, r) => sum + r.count, 0);
          }
        } else if (!test(row)) continue;
        mask |= 1 << i;
      }
      if (!mask) continue;
      let distinct = null;
      if (rule.distinct) {
        const value = valueOf(row, rule.distinct);
        distinct = rule.distinct === 'username' && names ? names.map(r => r.username)
          : present(value) ? [value] : [];
        if (!distinct.length) mask &= ~1;
        if (!mask) continue;
      }
      if (!b.candidate()) return;
      if (!plan.groups.has(key)) {
        const group = Object.fromEntries(rule.group_by.map((k, i) => [k, parts[i]]));
        plan.groups.set(key, { key, group, events: [] });
      }
      plan.groups.get(key).events.push({ ev, mask, amount, distinct, row });
    }
  }

  function readRows(b, columns, selector, terms, from, to, visit, imported = false) {
    if (!terms.length || !b.canRead()) return;
    if (!db?.prepare) invalid('Не подключено хранилище событий');
    // Every branch is an indexed equality followed by a bounded time range.
    // MERGE UNION ALL avoids sorting all occurrences of several origins/types.
    // No negative predicate or user string is interpolated into this SQL.
    const table = imported ? 'plg_sirena_import_events' : 'plg_sirena_events';
    const historical = imported || (selector === 'origin' && !liveOrigins.includes(terms[0]));
    // Older archives can lack the source column. Do not infer the original
    // platform of a historical row from a label or a host number.
    const readSource = historical && columns.has('source_origin')
      && db.prepare('PRAGMA table_info(' + table + ')').all().some(col => col.name === 'source_origin');
    const select = Array.from(columns).filter(k => k !== 'source_origin' || readSource).join(',');
    const where = selector === 'event_type' ? 'event_type COLLATE NOCASE' : selector;
    const prefix = 'SELECT ' + select + ' FROM ' + table + ' WHERE ' + where;
    // A deferred live batch must see its original ID range. Filter inside
    // each index seek so later arrivals cannot exhaust its row allowance.
    const bounded = Number.isSafeInteger(b.untilId);
    const range = ' AND ts >= ? AND ts <= ?' + (bounded ? ' AND id <= ?' : '');
    // Each index ends with an implicit rowid ASC. Reverse both keys together
    // to avoid a temp sort even for a burst sharing one timestamp.
    const tie = selector === 'src_ip' || selector === 'server_id' ? 'ASC' : 'DESC';
    // A wide SSH batch can include hundreds of addresses. Seek once per
    // address in index order instead of scanning every server's SSH history.
    const manyIps = selector === 'src_ip' && terms.length > 8;
    const sql = manyIps
      ? prefix + ' IN (' + terms.map(() => '?').join(',') + ')' + range + ' ORDER BY src_ip, ts DESC, id ASC LIMIT ?'
      : terms.map(() => prefix + ' = ?' + range).join(' UNION ALL ') + ' ORDER BY ts DESC, id ' + tie + ' LIMIT ?';
    const bounds = [iso(from), iso(to)];
    if (bounded) bounds.push(b.untilId);
    const args = manyIps ? [...terms, ...bounds] : terms.flatMap(term => [term, ...bounds]);
    const stmt = db.prepare(sql);
    for (const row of stmt.iterate(...args, Math.max(1, b.maxRows - b.result.scanned + 1))) {
      if (!b.canRead() || !b.consume(row)) break;
      visit(row);
    }
  }

  function columnsFor(plans, exclude) {
    const columns = new Set(['id', 'ts', 'end_ts', 'origin', 'suppressed', 'server_id', 'event_type',
      'src_ip', 'username', 'process_name', 'count']);
    if (exclude) for (const k of ['category', 'title', 'cmdline', 'file_path']) columns.add(k);
    for (const plan of plans) for (const k of plan.columns) columns.add(k);
    // Only SSH aggregates need the extra JSON. This avoids transferring large
    // unrelated payloads for arbitrary filters and for offline playback.
    columns.add("CASE WHEN event_type='ssh_failed' THEN details_json END AS details_json");
    return columns;
  }

  function selectorFor(plans) {
    const uses = key => plans.every(plan => plan.rule.group_by.includes(key));
    const terms = (key, max) => {
      const unique = new Set();
      for (const plan of plans) for (const g of plan.groups.values()) {
        unique.add(g.group[key]);
        if (unique.size > max) return null;
      }
      return [...unique];
    };
    if (uses('src_ip')) {
      const ips = terms('src_ip', 512);
      if (ips) return ['src_ip', ips];
    }
    const all = plans.flatMap(p => p.rule.steps);
    if (all.every(step => step.event_type)) {
      const types = [...new Set(all.flatMap(step => values(step.event_type)).map(lower))];
      if (types.length <= 12 && types.every(v => /^[a-z0-9._-]+$/.test(v))) return ['event_type', types];
    }
    if (uses('server_id')) {
      const servers = terms('server_id', 8);
      if (servers) return ['server_id', servers];
    }
    return ['origin', liveOrigins];
  }

  function liveHistory(plans, incoming, b, exclude) {
    if (!plans.length || !b.canRead()) return;
    const [selector, terms] = selectorFor(plans);
    const projection = columnsFor(plans, exclude);
    const durations = new Map();
    for (const plan of plans) for (const group of plan.groups.values()) {
      for (const { ev, mask } of group.events) {
        if (plan.rule === sshRule && !(mask & 2)) continue;
        durations.set(ev, Math.max(durations.get(ev) ?? 0, plan.duration));
      }
    }
    // Leave headroom for the flush timestamp of pre-2.0 SSH aggregates.
    const onlyLogins = plans.length === 1 && plans[0].rule === sshRule;
    const timeWindows = Array.from(durations, ([ev, duration]) =>
      [ev.end - duration, ev.at + (onlyLogins ? 0 : duration) + 60000]);
    const ranges = [];
    for (const [from, to] of timeWindows.sort((a, b) => a[0] - b[0])) {
      const prev = ranges.at(-1);
      if (prev && from <= prev[1]) prev[1] = Math.max(prev[1], to);
      else ranges.push([from, to]);
    }
    if (ranges.length > 16) b.incomplete('Часть разрозненных интервалов не вошла в проверку');
    for (const [from, to] of ranges.slice(-16).reverse()) {
      if (!b.canRead()) break;
      readRows(b, projection, selector, terms, from, to, row => {
        if (incoming.has(row.id) || row.suppressed || !liveOrigins.includes(row.origin)) return;
        const ev = eventInfo(row, false, b);
        if (!ev) return;
        const type = lower(row.event_type);
        for (const plan of plans) {
          if (plan.types && !plan.types.has(type)) continue;
          if (!b.canClassify()) break;
          classify(plan, ev, b, exclude);
        }
      });
    }
  }

  // In the usual SSH noise-only batch there are no successes to explain.
  // First check the sparse login index, and fetch failures only for groups
  // with a possible terminal event. This also handles a late failure batch.
  function sshHistory(plan, incoming, b, exclude) {
    const waiting = new Map();
    const seen = new Set(incoming);
    let from = Infinity;
    let to = -Infinity;
    for (const [key, g] of plan.groups) {
      // A fresh login for this IP may belong to another window. Any fresh
      // failure can still explain an earlier delivery of a different login.
      let minEnd = Infinity;
      let maxStart = -Infinity;
      for (const { ev, mask } of g.events) {
        if (!(mask & 1)) continue;
        minEnd = Math.min(minEnd, ev.end);
        maxStart = Math.max(maxStart, ev.at);
      }
      if (minEnd === Infinity) continue;
      waiting.set(key, [minEnd, maxStart + plan.duration]);
      from = Math.min(minEnd, from);
      to = Math.max(maxStart + plan.duration, to);
    }
    if (waiting.size) {
      readRows(b, columnsFor([plan], exclude), 'event_type', ['ssh_login'], from, to, row => {
        if (row.suppressed || row.origin !== 'live' || seen.has(row.id)) return;
        const window = waiting.get(JSON.stringify([row.server_id, row.src_ip]));
        if (!window) return;
        const ev = eventInfo(row, false, b);
        if (!ev || ev.at < window[0] || ev.end > window[1]) return;
        seen.add(row.id);
        classify(plan, ev, b, exclude);
      });
      for (const [key, g] of plan.groups) if (!g.events.some(e => e.mask & 2)) plan.groups.delete(key);
    }
    if (plan.groups.size) liveHistory([plan], seen, b, exclude);
  }

  // A group is swept by start time. Entries become eligible for a following
  // step only once their interval has ended. A Fenwick tree over start ranks
  // gives the latest possible start of a qualifying first step in O(log n).
  // For distinct counts, only the most recent occurrence owns each rank.
  function counter(size, threshold) {
    const tree = new Float64Array(size + 1);
    const latest = new Map();
    let total = 0;
    let fresh = -1;
    function update(index, delta) {
      total += delta;
      for (let k = index + 1; k <= size; k += k & -k) tree[k] += delta;
    }
    function add(index, item) {
      if (!(item.mask & 1)) return;
      if (item.ev.fresh) fresh = Math.max(index, fresh);
      if (!item.distinct) return update(index, item.amount);
      for (const value of item.distinct) {
        const previous = latest.get(value);
        if (previous !== undefined) {
          if (previous >= index) continue;
          update(previous, -1);
        }
        latest.set(value, index);
        update(index, 1);
      }
    }
    function start(needFresh) {
      if (total < threshold || (needFresh && fresh < 0)) return -1;
      let rank = total - threshold;
      let index = 0;
      for (let bit = 1 << (31 - Math.clz32(size)); bit; bit >>>= 1) {
        const next = index + bit;
        if (next <= size && tree[next] <= rank) {
          rank -= tree[next];
          index = next;
        }
      }
      return needFresh ? Math.min(fresh, index) : index;
    }
    return { add, start };
  }

  // Keep the latest feasible prefix both with and without a fresh row. An
  // unrelated newly arrived row must never reopen a historic occurrence.
  function chains(plan, events, b) {
    const last = plan.tests.length - 1;
    const counterA = counter(events.length, plan.rule.threshold);
    const byEnd = events.map((_, i) => i).sort((a, z) => events[a].ev.end - events[z].ev.end || a - z);
    const hits = [];
    if (!last) {
      for (let k = 0; k < byEnd.length; ++k) {
        if (!(k & 255) && b.expired()) break;
        const index = byEnd[k];
        const item = events[index];
        counterA.add(index, item);
        const first = counterA.start(true);
        if (first >= 0 && item.ev.end - events[first].ev.at <= plan.duration) hits.push([index]);
      }
      return hits;
    }
    const best = [];
    const recent = [];
    let completed = 0;
    function retain(set, stage, path) {
      if (path && (!set[stage] || path.first >= set[stage].first)) set[stage] = path;
    }
    for (let index = 0; index < events.length; ++index) {
      if (!(index & 255) && b.expired()) break;
      const item = events[index];
      while (completed < byEnd.length && byEnd[completed] < index && events[byEnd[completed]].ev.end <= item.ev.at) {
        const i = byEnd[completed++];
        const done = events[i];
        counterA.add(i, done);
        if (done.paths) for (const [stage, path, fresh] of done.paths) {
          retain(best, stage, path);
          retain(recent, stage, fresh);
        }
      }
      for (let stage = 1; stage <= last; ++stage) {
        if (!(item.mask & (1 << stage))) continue;
        const extend = needFresh => {
          const prefix = stage === 1 ? { first: counterA.start(needFresh), tail: [] }
            : (needFresh ? recent : best)[stage - 1];
          if (!prefix || prefix.first < 0 || item.ev.end - events[prefix.first].ev.at > plan.duration) return null;
          return { first: prefix.first, tail: [...prefix.tail, index] };
        };
        const path = extend(false);
        if (!path) continue;
        const fresh = item.ev.fresh ? path : extend(true);
        if (stage === last) {
          if (fresh) hits.push(fresh.tail);
        } else {
          (item.paths ??= []).push([stage, path, fresh]);
        }
      }
    }
    return hits;
  }

  // When the evidence budget is tight, keep a witness for every required
  // step, its threshold, account attribution and a newly inserted event.
  // If even that will not fit, emit() rejects the result and warns.
  function evidence(rule, eligible, firstN, last, sameAccount, slots) {
    if (eligible.length <= slots) return eligible;
    const chosen = new Set(eligible.slice(firstN));
    chosen.add(last);
    if (![...chosen].some(r => r.ev.fresh)) chosen.add(eligible.find(r => r.ev.fresh));
    const seen = new Set();
    let remaining = rule.threshold;
    let account = sameAccount >= 3 ? 3 : 0;
    function keep(item) {
      chosen.add(item);
      if (item.distinct) {
        for (const value of item.distinct) seen.add(value);
        remaining = rule.threshold - seen.size;
      } else remaining -= item.amount;
      if (account > 0) account -= item.ev.users?.get(last.row.username) ?? 0;
    }
    for (let i = 0; i < firstN; ++i) if (chosen.has(eligible[i])) keep(eligible[i]);
    for (let i = 0; i < firstN && account > 0; ++i) {
      const item = eligible[i];
      if (!chosen.has(item) && item.ev.users?.has(last.row.username)) keep(item);
    }
    for (let i = 0; i < firstN && remaining > 0; ++i) {
      const item = eligible[i];
      if (chosen.has(item) || item.distinct?.every(value => seen.has(value))) continue;
      keep(item);
    }
    for (let i = 0; i < firstN && chosen.size < slots; ++i) chosen.add(eligible[i]);
    return eligible.filter(item => chosen.has(item));
  }

  function occurrence(plan, bucket, tail, b) {
    const { rule } = plan;
    const { group, key, events } = bucket;
    const last = events[tail.at(-1)];
    const fence = events[tail[0]];
    const start = last.ev.end - plan.duration;
    const eligible = [];
    const distinct = new Set();
    let total = 0;
    let sameAccount = 0;
    // Keep every relevant time-bounded observation, including the ones that
    // contributed to a threshold before this batch. Never charge the last
    // source for all observations when the rule is grouped by a wider key.
    let lo = 0, hi = events.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (events[mid].ev.at < start) lo = mid + 1;
      else hi = mid;
    }
    const ordered = rule.steps.length > 1;
    for (let i = lo; i < events.length; ++i) {
      const current = events[i];
      if (ordered ? i >= tail[0] : current.ev.at > last.ev.end) break;
      if (!(current.mask & 1)) continue;
      if (ordered ? current.ev.end > fence.ev.at
        : (current.ev.end > last.ev.end || (current.ev.end === last.ev.end && i > tail[0]))) continue;
      eligible.push(current);
      total += current.amount;
      if (current.distinct) for (const v of current.distinct) distinct.add(v);
      if (rule === sshRule && last.row.username) sameAccount += current.ev.users?.get(last.row.username) ?? 0;
    }
    const count = rule.distinct ? distinct.size : total;
    if (count < rule.threshold) return;
    const firstN = eligible.length;
    if (ordered) for (const index of tail) eligible.push(events[index]);
    if (!eligible.some(r => r.ev.fresh)) return;

    const one = field => {
      const value = eligible[0].row[field];
      return present(value) && eligible.every(e => e.row[field] === value) ? value : null;
    };
    const ssh = rule === sshRule;
    const src = one('src_ip');
    const username = ssh ? last.row.username || null : one('username');
    const fingerprint = ssh ? 'ssh_comp:' + last.row.server_id + ':' + src + ':' + (username || '')
      : 'custom:' + (rule.id ?? 'preview') + ':v' + rule.version + ':' + key;
    let reason = 'Порог — ' + rule.threshold + '. '
      + (rule.distinct ? 'Разных значений ' + rule.distinct : 'Событий первого шага')
      + ' за ' + rule.window_sec + ' с — ' + count + '. Группировка по ' + rule.group_by.join(', ') + '.';
    if (ordered) reason += ' Шагов по порядку — ' + rule.steps.length + '.';
    if (ssh) {
      reason = 'Ошибок с этого IP за 30 минут до входа — ' + total + '. '
        + (sameAccount ? 'Из них для той же учётной записи — ' + sameAccount + '.' : 'Совпал только IP.');
      if (sameAccount < 3) reason += ' За общим адресом могут быть разные пользователи.';
    }
    const proof = evidence(rule, eligible, firstN, last, sameAccount, b.linkSlots());
    if (proof.length < eligible.length) {
      b.warn('Часть записей не вошла в доказательства из-за предела числа связей');
      reason += ' В доказательствах ' + proof.length + ' из ' + eligible.length + ' записей.';
    }
    const serverIds = [...new Set(eligible.map(item => item.row.server_id))];
    b.emit({
      rule_id: plan.id, version: rule.version, fingerprint, server_id: last.row.server_id, server_ids: serverIds,
      severity: ssh && sameAccount < 3 ? 'high' : rule.severity,
      title: ssh ? rule.name + ' (' + src + ')' : rule.name,
      description: reason, reason, src_ip: src, username, process_name: ssh ? 'sshd' : one('process_name'),
      mitre_tactic: rule.mitre_tactic, mitre_technique: rule.mitre_technique, notify_tg: rule.notify_tg,
      count, sample_event_id: last.row.id, event_ids: proof.map(item => item.row.id),
      ...(proof.length < eligible.length ? { evidence_truncated: true } : {}),
      first_ts: iso(eligible[0].ev.at), last_ts: iso(last.ev.end), group,
    });
  }

  function evaluate(plan, b) {
    for (const bucket of plan.groups.values()) {
      if (b.expired()) break;
      const events = bucket.events;
      if (events.length < plan.tests.length) continue;
      if (plan.rule.threshold > 1 && events.reduce((n, e) => n + (e.mask & 1 ? e.amount : 0), 0) < plan.rule.threshold) continue;
      events.sort((a, z) => a.ev.at - z.ev.at || a.ev.end - z.ev.end || a.row.id - z.row.id);
      const hits = chains(plan, events, b);
      hits.sort((a, z) => events[z.at(-1)].ev.end - events[a.at(-1)].ev.end || z.at(-1) - a.at(-1));
      const covered = new Map();
      for (const tail of hits) {
        if (b.expired()) break;
        const last = events[tail.at(-1)];
        const key = plan.rule === sshRule ? last.row.username : '';
        if (last.ev.end >= (covered.get(key) ?? Infinity)) continue;
        occurrence(plan, bucket, tail, b);
        covered.set(key, last.ev.end - plan.duration);
      }
    }
  }

  function finish(b) {
    b.result.matches.sort((a, z) => z.last_ts.localeCompare(a.last_ts) || z.sample_event_id - a.sample_event_id);
    return b.result;
  }

  function match(inserted, rules = [], options = {}) {
    if (!Array.isArray(inserted) || !Array.isArray(rules)) invalid('Ожидаются пакеты событий и правил');
    const b = budget(options, false);
    const incoming = new Set();
    const rows = [];
    const byType = new Map();
    for (const raw of inserted) {
      if (!b.canRead() || !b.consume(raw)) break;
      if (incoming.has(raw.id) || !liveOrigins.includes(raw.origin) || raw.suppressed) continue;
      incoming.add(raw.id);
      const event = eventInfo(raw, true, b);
      if (event) {
        rows.push(event);
        const type = lower(raw.event_type);
        if (!byType.has(type)) byType.set(type, []);
        byType.get(type).push(event);
      }
    }
    const classifyNew = plan => {
      const sources = plan.types ? Array.from(plan.types, key => byType.get(key) ?? []) : [rows];
      for (const source of sources) for (const ev of source) {
        if (!b.canClassify()) return plan;
        classify(plan, ev, b, options.exclude);
      }
      return plan;
    };
    if (options.ssh !== false && (byType.has('ssh_login') || byType.has('ssh_failed'))) {
      const ssh = classifyNew(compile(sshRule));
      sshHistory(ssh, incoming, b, options.exclude);
      evaluate(ssh, b);
    }
    const complex = [];
    let enabled = 0;
    for (const raw of rules) {
      if (raw?.enabled === false || raw?.enabled === 0) continue;
      if (++enabled > b.maxRules) {
        b.warn('Достигнут предел числа активных правил');
        break;
      }
      if (!b.canClassify()) break;
      let rule;
      try { rule = normalize(raw); }
      catch (err) {
        b.warn('Правило ' + (Number.isSafeInteger(raw?.id) ? '№' + raw.id : 'без номера') + ' пропущено. ' + err.message);
        continue;
      }
      const plan = classifyNew(compile(rule));
      if (!plan.groups.size) continue;
      if (plan.history) complex.push(plan);
      else evaluate(plan, b);
    }
    for (const byIp of [true, false]) {
      const plans = complex.filter(p => p.rule.group_by.includes('src_ip') === byIp);
      liveHistory(plans, incoming, b, options.exclude);
    }
    for (const plan of complex) evaluate(plan, b);
    return finish(b);
  }

  function range(options = {}) {
    const date = (value, fallback) => {
      if (value == null || value === '') return fallback;
      if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}(?:T(?:[01]\d|2[0-3]):\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2}))?$/.test(value)) {
        invalid('Укажите дату в ISO 8601 с часовым поясом');
      }
      const time = Date.parse(value);
      const day = value.slice(0, 10);
      if (!Number.isFinite(time) || iso(time).length !== 24 || !iso(Date.parse(day)).startsWith(day)) invalid('Проверьте дату и время');
      return iso(time);
    };
    const from = date(options.from, '0000-01-01T00:00:00.000Z');
    const to = date(options.to, '9999-12-31T23:59:59.999Z');
    if (from > to) invalid('Начало периода позже окончания');
    return { from, to };
  }

  function replay(rule, options = {}) {
    const plan = compile(normalize(rule));
    const b = budget(options, true);
    const origin = options.origin ?? 'live';
    if (!['live', 'import', 'archive'].includes(origin)) invalid('Выберите рабочую историю, импорт или архив');
    const period = range(options);
    const from = Date.parse(period.from), to = Date.parse(period.to);
    const origins = origin === 'live' ? liveOrigins : [origin];
    const imported = imports === true && origin === 'import';
    const batch = options.import_id == null ? null : integer(options.import_id, 'import_id', 1, Number.MAX_SAFE_INTEGER);
    if (batch !== null && !imported) invalid('Пакет доступен только при проверке отдельного журнала импорта');
    const selector = batch === null ? 'origin' : 'batch_id';
    readRows(b, columnsFor([plan], options.exclude), selector, batch === null ? origins : [batch], from, to, row => {
      if (!origins.includes(row.origin) || (row.suppressed && options.include_suppressed !== true)) return;
      const ev = eventInfo(row, true, b);
      if (ev && ev.at >= from && ev.end <= to) classify(plan, ev, b, options.exclude);
    }, imported);
    evaluate(plan, b);
    return finish(b);
  }

  // Deliberately small YAML grammar: indented maps, scalar values, and
  // homogeneous scalar lists. No tags, references, implicit dates, or merges.
  function yaml(source) {
    function split(line, delim) {
      let quote = '', start = 0;
      const out = [];
      for (let i = 0; i < line.length; i++) {
        const c = line[i];
        if (quote) {
          if (c === '\\' && quote === '"') ++i;
          else if (c === "'" && quote === "'" && line[i + 1] === "'") ++i;
          else if (c === quote) quote = '';
        } else if (c === '"' || c === "'") quote = c;
        else if (c === delim) {
          if (delim === '#' && (i === 0 || line[i - 1] === ' ')) return line.slice(0, i);
          if (delim !== '#') {
            out.push(line.slice(start, i).trim());
            start = i + 1;
          }
        }
      }
      if (quote) invalid('Sigma YAML содержит незакрытую кавычку');
      if (delim === '#') return line;
      out.push(line.slice(start).trim());
      return out;
    }

    function scalar(input) {
      if (!input || input.length > 1024) invalid('Некорректное значение Sigma YAML');
      if (input.startsWith('"')) {
        try {
          const value = JSON.parse(input);
          if (typeof value === 'string') return value;
        } catch { /* Invalid double-quoted string. */ }
        invalid('Проверьте двойные кавычки Sigma YAML');
      }
      if (input.startsWith("'")) {
        if (!/^'(?:[^']|'')*'$/.test(input)) invalid('Проверьте одинарные кавычки Sigma YAML');
        return input.slice(1, -1).replaceAll("''", "'");
      }
      if (/^[!&*{}[\]|>@%`~]|^-(?: |$)|:(?: |$)|^(?:true|false|null|yes|no|on|off)$/i.test(input)) {
        invalid('Неподдерживаемая конструкция Sigma YAML');
      }
      if (/^-?(?:0|[1-9]\d*)$/.test(input)) return Number(input);
      return input;
    }

    const lines = [];
    for (const raw of source.split(/\r?\n/)) {
      if (raw.includes('\t') || raw.length > 1024 || lines.length >= 256) invalid('Проверьте длину строк и пробелы в Sigma YAML');
      const line = split(raw, '#').trimEnd();
      if (!line || (!lines.length && line === '---')) continue;
      const body = line.trimStart();
      lines.push({ body, indent: line.length - body.length });
    }
    if (lines.at(-1)?.body === '...') lines.pop();
    let pos = 0;
    function parse(indent, depth) {
      if (depth > 4 || lines[pos]?.indent !== indent) invalid('Проверьте вложенность Sigma YAML');
      const list = lines[pos].body.startsWith('- ');
      const obj = list ? [] : Object.create(null);
      while (pos < lines.length && lines[pos].indent === indent) {
        const { body } = lines[pos++];
        if (list) {
          if (!body.startsWith('- ')) invalid('Ожидается список значений Sigma YAML');
          obj.push(scalar(body.slice(2).trim()));
        } else {
          const pair = /^([a-zA-Z_][a-zA-Z0-9._|-]*):(?: +(.+))?$/.exec(body);
          if (!pair || ['__proto__', 'prototype', 'constructor'].includes(pair[1]) || Object.hasOwn(obj, pair[1])) {
            invalid('Проверьте ключи и повторы в Sigma YAML');
          }
          const [, key, value] = pair;
          if (!value) {
            if (!(lines[pos]?.indent > indent)) invalid('Нет значения поля Sigma YAML');
            obj[key] = parse(lines[pos].indent, depth + 1);
          } else if (value.startsWith('[') && value.endsWith(']')) {
            obj[key] = split(value.slice(1, -1), ',').map(scalar);
          } else obj[key] = scalar(value);
        }
      }
      return obj;
    }
    const result = parse(0, 0);
    if (pos !== lines.length) invalid('Проверьте отступы Sigma YAML');
    return result;
  }

  function sigmaJSON(source) {
    let result;
    try { result = JSON.parse(source); }
    catch { invalid('Некорректный JSON правила Sigma'); }
    // JSON.parse alone quietly replaces earlier values of duplicate keys.
    const stack = [];
    for (const token of source.matchAll(/"(?:[^"\\]|\\.)*"|[{}]/g)) {
      if (token[0] === '{') stack.push(new Set());
      else if (token[0] === '}') stack.pop();
      else if (/^\s*:/.test(source.slice(token.index + token[0].length))) {
        const name = JSON.parse(token[0]);
        if (stack.at(-1)?.has(name)) invalid('Повторяющийся ключ в Sigma JSON');
        stack.at(-1)?.add(name);
      }
    }
    return result;
  }

  function sigma(input) {
    if (typeof input === 'string') {
      if (input.length > 32768) invalid('Правило Sigma превышает 32 768 символов');
      const source = input.trim();
      input = source.startsWith('{') ? sigmaJSON(source) : yaml(source);
    }
    const header = ['title', 'id', 'name', 'status', 'description', 'author', 'references', 'date', 'modified',
      'tags', 'level', 'fields', 'license', 'falsepositives', 'taxonomy', 'logsource', 'detection'];
    if (!isMap(input) || Object.keys(input).some(k => !header.includes(k))
      || (Object.hasOwn(input, 'taxonomy') && input.taxonomy !== 'sigma')) invalid('Неподдерживаемый заголовок Sigma');
    const { logsource: source, detection } = input;
    if (!isMap(source) || Object.keys(source).some(k => !['product', 'service', 'category', 'definition'].includes(k))
      || (Object.hasOwn(source, 'product') && source.product !== 'linux')) invalid('Поддерживается источник Linux');
    if (!isMap(detection) || typeof detection.condition !== 'string'
      || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(detection.condition)
      || !Object.hasOwn(detection, detection.condition) || Object.keys(detection).length !== 2
      || !isMap(detection[detection.condition])) invalid('Поддерживается одно условие Sigma с именем выборки');
    const selection = detection[detection.condition];
    if (!Object.keys(selection).length || Object.keys(selection).length > 12) invalid('Проверьте число условий Sigma');
    const aliases = {
      User: 'username', Image: 'file_path', TargetFilename: 'file_path', CommandLine: 'cmdline',
      ProcessName: 'process_name', ProcessId: 'pid', SourceIp: 'src_ip', SourceIP: 'src_ip', SourcePort: 'src_port',
      DestinationIp: 'dst_ip', DestinationIP: 'dst_ip', DestinationPort: 'dst_port', EventType: 'event_type', Message: 'raw_log',
    };
    const step = {};
    for (const [fieldOp, val] of Object.entries(selection)) {
      const [rawField, ...mods] = fieldOp.split('|');
      const field = Object.hasOwn(aliases, rawField) ? aliases[rawField] : rawField;
      const key = [field, ...mods].join('|');
      if (!fields.has(field) || field === 'match_text' || Object.hasOwn(step, key)
        || mods.length > 1 || values(val).length > 16 || values(val).some(v => typeof v === 'string' && /[*?]/.test(v))) {
        invalid('Проверьте поля и модификаторы Sigma. Маски * и ? не поддерживаются');
      }
      step[key] = val;
    }
    const restrict = (key, val) => {
      if (Object.hasOwn(step, key)) {
        const list = values(step[key]);
        if (!list.length || list.some(v => typeof v !== 'string' || !values(val).includes(lower(v)))) {
          invalid('Условие расходится с источником Sigma');
        }
      } else step[key] = val;
    };
    if (Object.hasOwn(step, 'origin')) restrict('origin', 'live');
    restrict('source_origin', 'live');
    const categories = { process_creation: 'exec', network_connection: 'network', file_event: 'fim' };
    if (Object.hasOwn(source, 'category')) {
      if (typeof source.category !== 'string' || !Object.hasOwn(categories, source.category)) invalid('Неизвестная категория Sigma');
      restrict('category', categories[source.category]);
      if (source.category === 'network_connection') restrict('event_type', 'net_connect');
      if (source.category === 'process_creation') restrict('event_type', ['execve', 'suspicious_exec']);
      if (source.category === 'file_event') restrict('event_type', ['fim_created', 'fim_modified', 'fim_deleted']);
    }
    if (Object.hasOwn(source, 'service')) {
      if (source.service !== 'sshd') invalid('Поддерживается служба sshd');
      restrict('category', 'ssh');
      restrict('process_name', 'sshd');
    }
    if (!source.product && !source.category && !source.service) invalid('Укажите источник Sigma');
    if (input.level !== undefined && !['informational', 'low', 'medium', 'high', 'critical'].includes(input.level)) {
      invalid('Неизвестная критичность Sigma');
    }
    const tags = input.tags ?? [];
    if (!Array.isArray(tags) || tags.length > 64 || tags.some(t => typeof t !== 'string')) invalid('Некорректные теги Sigma');
    const technique = tags.find(t => /^attack\.t\d{4}(?:\.\d{3})?$/i.test(t))?.slice(7).toUpperCase();
    return normalize({
      name: input.title, severity: input.level === 'informational' ? 'info' : input.level,
      enabled: false, notify_tg: false, steps: [step], mitre_technique: technique,
    });
  }

  return { normalize, sigma, templates, match, replay, range };
}

// Shared by the live caller, the read-only retry worker and the standalone tool.
function sirenaIpv4Bits(input) {
  const parts=String(input||'').split('.');
  if(parts.length!==4)return null;
  let value=0n;
  for(const part of parts) {
    if(!/^\d{1,3}$/.test(part))return null;
    const n=Number(part);
    if(n>255)return null;
    value=(value<<8n)+BigInt(n);
  }
  return {version:4,bits:value,width:32};
}
function sirenaIpv6Bits(input) {
  let text=String(input||'');
  if(!text||text.includes('%'))return null;
  if(text.includes('.')) {
    const at=text.lastIndexOf(':');
    if(at<0)return null;
    const v4=sirenaIpv4Bits(text.slice(at+1));
    if(!v4)return null;
    const n=Number(v4.bits);
    text=text.slice(0,at)+':'+((n>>>16)&65535).toString(16)+':'+(n&65535).toString(16);
  }
  const halves=text.split('::');
  if(halves.length>2)return null;
  const parseHalf=part=>!part?[]:part.split(':').map(x=>{
    if(!/^[0-9a-fA-F]{1,4}$/.test(x))return null;
    return parseInt(x,16);
  });
  const head=parseHalf(halves[0]),tailParts=parseHalf(halves[1]||'');
  if(!head||!tailParts||head.some(x=>x==null)||tailParts.some(x=>x==null))return null;
  if(halves.length===1&&head.length!==8)return null;
  if(head.length+tailParts.length>8)return null;
  const zeros=Array(8-head.length-tailParts.length).fill(0);
  const groups=halves.length===1?head:[...head,...zeros,...tailParts];
  if(groups.length!==8)return null;
  let value=0n;
  for(const group of groups)value=(value<<16n)+BigInt(group);
  return {version:6,bits:value,width:128};
}
function sirenaIpBits(input) {
  return sirenaIpv4Bits(input)||sirenaIpv6Bits(input);
}
function sirenaCanonIp(parsed) {
  if(parsed.version===4) {
    const n=Number(parsed.bits);
    return [(n>>>24)&255,(n>>>16)&255,(n>>>8)&255,n&255].join('.');
  }
  const groups=[];
  for(let i=0;i<8;i++)groups.push(Number((parsed.bits>>BigInt((7-i)*16))&0xffffn).toString(16));
  let bestAt=-1,bestLen=0;
  for(let i=0;i<8;) {
    if(groups[i]!=='0'){i++;continue;}
    let end=i;
    while(end<8&&groups[end]==='0')end++;
    if(end-i>bestLen){bestAt=i;bestLen=end-i;}
    i=end;
  }
  if(bestLen<2)return groups.join(':');
  const left=groups.slice(0,bestAt).join(':'),right=groups.slice(bestAt+bestLen).join(':');
  return left+'::'+right;
}
export function sirenaNormalizeIpOrCidr(input) {
  const text=String(input||'').trim();
  if(!text||text.length>80)return null;
  const [addr,prefixText,extra]=text.split('/');
  if(extra!==undefined)return null;
  const parsed=sirenaIpBits(addr);
  if(!parsed)return null;
  if(prefixText===undefined)return sirenaCanonIp(parsed);
  if(!/^\d+$/.test(prefixText))return null;
  const prefix=Number(prefixText);
  const min=parsed.version===4?8:16,max=parsed.version===4?32:128;
  if(prefix<min||prefix>max)return null;
  const shift=BigInt(parsed.width-prefix);
  const network=(parsed.bits>>shift)<<shift;
  return sirenaCanonIp({...parsed,bits:network})+'/'+prefix;
}
function sirenaIpMatches(value,pattern) {
  const ip=sirenaIpBits(value);
  if(!ip)return false;
  const [addr,prefixText]=String(pattern).split('/');
  const network=sirenaIpBits(addr);
  if(!network||network.version!==ip.version)return false;
  if(prefixText===undefined)return ip.bits===network.bits;
  const prefix=Number(prefixText);
  const shift=BigInt(ip.width-prefix);
  return (ip.bits>>shift)===(network.bits>>shift);
}

// Shared by the live caller and the read-only retry worker.
export function sirenaExclusionMatches(ex, serverId, item, ruleId = null) {
  if (ex.server_id !== null && ex.server_id !== undefined && Number(ex.server_id) !== Number(serverId)) return false;
  if (ex.rule_id && ruleId !== null && ex.rule_id !== ruleId) return false;
  if (ex.rule_id && ruleId === null && item.rule_id && ex.rule_id !== item.rule_id) return false;
  if (ex.rule_id && ruleId === null && !item.rule_id) return false;
  if (ex.category && item.category !== ex.category) return false;
  if (ex.event_type && item.event_type !== ex.event_type) return false;
  if (ex.src_ip && !sirenaIpMatches(item.src_ip || '', ex.src_ip)) return false;
  if (ex.username && (item.username || '') !== ex.username) return false;
  if (ex.process_name && (item.process_name || '') !== ex.process_name) return false;
  if (ex.cmdline_contains && !String(item.cmdline || item.description || '').toLowerCase().includes(ex.cmdline_contains.toLowerCase())) return false;
  if (ex.file_path_contains && !String(item.file_path || item.title || '').toLowerCase().includes(ex.file_path_contains.toLowerCase())) return false;
  if (ex.title_contains && !String(item.title || '').toLowerCase().includes(ex.title_contains.toLowerCase())) return false;
  return true;
}

export function sirenaRuleFilter(skip, bruteId) {
  if (!skip.length) return undefined;
  return (ev, id) => skip.some(ex => sirenaExclusionMatches(ex, ev.server_id, ev,
    id === 'custom_' + bruteId ? 'ssh_bruteforce' : id));
}

// Match one persisted ingestion batch. Retention may remove rows between the
// live pass and the retry; evaluate the remainder without moving the upper
// bound, so later arrivals are never joined into old evidence.
export function sirenaRecheckMatch({ db, detection, ids, active = [], skip = [], bruteId, max_ms = 300 }) {
  const empty = { matches: [], scanned: 0, truncated: false, warnings: [], missing: true };
  if (!Array.isArray(ids) || !ids.length || ids.length > 500 || !ids.every(Number.isSafeInteger)) return empty;
  const rows = db.prepare(`SELECT * FROM plg_sirena_events
    WHERE id IN (SELECT value FROM json_each(?)) ORDER BY id`).all(JSON.stringify(ids));
  if (!rows.length) return empty;
  const result = detection.match(rows, active, {
    max_ms, until_id: Math.max(...ids), exclude: sirenaRuleFilter(skip, bruteId),
  });
  return { ...result, missing: rows.length !== ids.length };
}

// core/hunt.mjs
// Deliberately small grammar. All operands become SQLite parameters. A field
// can only come from the schema allowlist and boolean expressions have a budget.
export function createSirenaHunt({ codec, detection }) {
  const fail = s => { throw new Error(s); };
  const time = (v, fallback) => {
    if (v == null || v === '') return fallback;
    if (typeof v !== 'string' || v.length > 40 || !/^\d{4}-\d\d-\d\d[T ]\d\d:\d\d/.test(v) || !Number.isFinite(Date.parse(v))) fail('Укажите границы в формате ISO 8601');
    return Date.parse(v);
  };
  const bound = (n,min,max,defaultValue) => Number.isSafeInteger(n) ? Math.min(max,Math.max(min,n)) : defaultValue;
  function compile(input={}, restricted=false, now=Date.now()) {
    const {q='',origin='live'}=input;
    if (!['live','import','archive','all'].includes(origin)) fail('Проверьте источник');
    if (typeof q !== 'string' || q.length>2048 || /[\u0000-\u0008\u000b-\u001f]/.test(q)) fail('Проверьте текст запроса, максимум 2048 символов');
    const tokens = [];
    let i=0;
    while (i<q.length) {
      if (/\s/.test(q[i])) {i++; continue;}
      if (tokens.length>=160) fail('Слишком много частей запроса');
      const c=q[i];
      if (c==='"' || c==="'") {
        let v='';
        i++;
        while (i<q.length && q[i]!==c) {
          if (q[i]==='\\' && [c,'\\'].includes(q[i+1])) i++;
          v+=q[i++];
        }
        if (q[i++]!==c) fail('Закройте кавычки');
        tokens.push({value:v,quoted:true});
      } else {
        const part = /^(?:!=|\^=|\$=|[()=~]|[^\s()=!~^$"']+)/.exec(q.slice(i))?.[0];
        if (!part) fail('Неизвестный символ на позиции '+(i+1));
        tokens.push({value:part,quoted:false});
        i+=part.length;
      }
    }
    let at=0, duration=null, possible=true, depth=0, terms=0;
    const step={}, params=[];
    const peek = w => tokens[at] && !tokens[at].quoted && tokens[at].value.toUpperCase()===w;
    const take = word => peek(word) && ++at;
    function term() {
      if (take('(')) {
        if (++depth>8) fail('Допускается до 8 уровней скобок');
        const result = or();
        if (!take(')')) fail('Закройте скобку');
        depth--;
        return '('+result+')';
      }
      if (++terms>32) fail('Допускается до 32 условий');
      const field = tokens[at++], op=tokens[at++], val=tokens[at++];
      const k = field&&!field.quoted ? codec.name(field.value.toLowerCase()) : null;
      if (!k || ['generation','suppressed','node_event_id','context_note','ingested_at','incident_tags','end_ts','ts'].includes(k)
        || restricted && ['cmdline','raw_log','summary','details_json'].includes(k)) fail('Неизвестное или недоступное поле');
      if (!op || op.quoted || !['=','!=','~','^=','$='].includes(op.value)) fail('Поддерживаются =, !=, ~, ^= и $=');
      if (!val?.value || val.value.length>300 || !val.quoted && ['(',')','=','!=','~','^=','$=','AND','OR','LAST'].includes(val.value.toUpperCase())) fail('Укажите значение, сложный текст заключите в кавычки');
      const numeric=k==='id'||codec.definition[k]==='INTEGER';
      const text=val.value, value=numeric ? Number(text) : text.toLowerCase();
      const eq=op.value==='='||op.value==='!=';
      if (numeric && (!eq||!/^-?\d+$/.test(text)||!Number.isSafeInteger(value))) fail('Для '+k+' используйте = или != и целое число');
      const key=k+({'=':'','!=':'|neq','~':'|contains','^=':'|startswith','$=':'|endswith'})[op.value];
      if (Object.hasOwn(step,key)) possible=false;
      step[key]=numeric ? value:text;
      const col='e.'+k;
      const simple=['src_ip','dst_ip','event_type','category','severity','origin','country','mitre_technique'].includes(k)
        && /^[\x20-\x7e]*$/.test(value);
      if (eq && (numeric || simple)) {
        params.push(value);
        const binary=numeric||(['src_ip','dst_ip'].includes(k)&&/^[0-9.]+$/.test(value));
        return '('+col+(binary ? '':' COLLATE NOCASE')+(op.value==='='?' = ?':' != ? AND '+col+" <> ''") + ')';
      }
      const folded='sirena_fold('+col+')';
      if (op.value==='$=') {
        params.push(value,value);
        return 'substr('+folded+', -length(?)) = ?';
      }
      params.push(value);
      if (eq) return '('+folded+(op.value==='='?' = ?':' != ? AND '+col+" <> ''") + ')';
      return 'instr('+folded+', ?) '+(op.value==='~'?'> 0':'= 1');
    }
    function and() {
      const parts=[term()];
      while (take('AND')) parts.push(term());
      return parts.join(' AND ');
    }
    function or() {
      const parts=[and()];
      while (take('OR')) { possible=false; parts.push(and()); }
      return parts.join(' OR ');
    }
    const sql=tokens.length && !peek('LAST') && !peek('FIRST') && !peek('ACROSS') ? or() : '1';
    let firstProcess=false,hosts=0;
    if (take('FIRST')) {
      if (!take('PROCESS')) fail('Используйте FIRST process для первого наблюдения запуска на каждой ноде');
      firstProcess=true;
    } else if (take('ACROSS')) {
      const n=tokens[at++];
      if (n?.quoted || !/^\d{1,4}$/.test(n?.value||'') || Number(n.value)<2 || !take('HOSTS')) fail('Укажите от 2 до 9999 узлов, например ACROSS 2 HOSTS');
      hosts=Number(n.value);
    }
    if (firstProcess || hosts) {
      possible=false;
      if (!['live','import'].includes(origin)) fail('Для FIRST и ACROSS выберите основной журнал или импорт');
    }
    if (take('LAST')) {
      const token=tokens[at++];
      const match=!token?.quoted && /^([1-9]\d{0,5})(m|h|d)$/i.exec(token?.value||'');
      if (!match) fail('Укажите интервал, например LAST 24h');
      duration=Number(match[1])*({m:60000,h:3600000,d:86400000})[match[2].toLowerCase()];
      if (duration>366*86400000) fail('Интервал LAST больше года');
    }
    if (at!==tokens.length) fail('Ожидается AND, OR, FIRST process, ACROSS N HOSTS или LAST');
    const to=time(input.to,now);
    const from=time(input.from,to-(duration||86400000));
    if (from>to) fail('Начало интервала позже конца');
    let rule=null;
    if (terms && possible && !restricted) {
      try { rule=detection.normalize({name:'Из поиска',steps:[step],group_by:['server_id'],notify_tg:false}); } catch { /* not a lossless conversion */ }
    }
    const importId=input.import_id;
    if (importId!=null && (origin!=='import'||!Number.isSafeInteger(importId)||importId<=0)) fail('Проверьте номер загрузки');
    return {origin, rule, importId, firstProcess, hosts, from:new Date(from).toISOString(),to:new Date(to).toISOString(),
      where:'e.ts >= ? AND e.ts <= ? AND ('+sql+')', params,offset:bound(input.offset,0,100000,0),limit:bound(input.limit,1,100,50)};
  }

  function run(plan,sources) {
    // Fetch keys before fetching log bodies. Even at offset 100k we need only
    // a page of raw log text. Archived data is mounted in a separate scratch DB.
    const lists=[];
    let total=0;
    for (const [index,source] of sources.entries()) {
      const {db,table='plg_sirena_events'}=source;
      if (!['plg_sirena_events','plg_sirena_import_events'].includes(table)) fail('Недопустимый источник');
      db.function('sirena_fold',{deterministic:true},s=>s==null?null:String(s).toLowerCase());
      let where=plan.where+(plan.importId!=null ? ' AND e.batch_id=?' : '');
      const args=[plan.from,plan.to,...plan.params,...(plan.importId!=null?[plan.importId]:[])];
      // Rank *before* applying the operator's time and text filters. Otherwise
      // a familiar process starting today would also look new. Labelled log
      // files without host IDs can still scope FIRST, but never count as
      // separate hosts for ACROSS (the label might be just a filename).
      if (plan.firstProcess) {
        const labels=plan.origin==='import'?',CASE WHEN server_id=0 THEN server_label END':'';
        where+=' AND e.id IN (SELECT id FROM (SELECT id,row_number() OVER (PARTITION BY server_id'+labels+
          ',process_name ORDER BY ts,id) pos FROM '+table+
          " WHERE event_type IN ('execve','suspicious_exec') AND process_name<>''"+
          (plan.importId!=null?' AND batch_id=?':'')+') WHERE pos=1)';
        if(plan.importId!=null) args.push(plan.importId);
      } else if (plan.hosts) {
        const contacts=where+' AND e.server_id<>0 AND e.src_ip IS NOT NULL';
        where=contacts+' AND e.src_ip IN (SELECT e.src_ip FROM '+table+' e WHERE '+contacts+
          ' GROUP BY e.src_ip HAVING count(DISTINCT e.server_id)>=?)';
        args.push(...args,plan.hosts);
      }
      const tail=' FROM '+table+' e WHERE '+where;
      total+=Number(db.prepare('SELECT count(*) n'+tail).get(...args).n);
      lists.push({db,table,index,rows:db.prepare('SELECT e.id,e.ts'+tail+' ORDER BY e.ts DESC,e.id DESC LIMIT ? OFFSET ?')
        .all(...args,plan.limit+(sources.length>1 ? plan.offset : 0),sources.length>1?0:plan.offset)});
    }
    const all=lists.flatMap(l=>l.rows.map(row=>({id:row.id,ts:row.ts,index:l.index})));
    if (lists.length>1) all.sort((a,b)=>a.ts>b.ts?-1:a.ts<b.ts?1:b.id-a.id||a.index-b.index);
    const skip=lists.length===1 ? 0:plan.offset;
    const fetch=lists.map(l=>l.db.prepare('SELECT * FROM '+l.table+' WHERE id=?'));
    const events=all.slice(skip,skip+plan.limit).map(row=>fetch[row.index].get(row.id)).filter(Boolean);
    return {events,total,from:plan.from,to:plan.to,rule:plan.rule,truncated:sources.some(s=>s.truncated===true)};
  }
  return {compile,run};
}

// core/package.mjs
// A .sirena file is data only. The checksum detects corruption, not provenance.
// No tar entries, paths, active markup, programs or extension code are loaded.
export function createSirenaPackage({ createHash, gzipSync, gunzipSync }) {
  const magic='SIRENA/1\n';
  const hidden='[скрыто]';
  const digest=b=>createHash('sha256').update(b).digest('hex');
  const obj=v=>v && typeof v==='object' && !Array.isArray(v);
  const omit=new Set(['raw_log','cmdline','details','details_json','target_process','top_processes','fingerprint','server_host','generation']);
  const secret=/(?:password|passwd|passphrase|api[._-]?key["']?\s*[:=]|credential|secret|private[._-]?key|token|authorization|cookie|session_id|recovery_code|пароль|токен)/i;
  const protectedField=/^(?:api[._-]?key|password|token|authorization|cookie|private[._-]?key)$/i;
  function clean(s) {
    // Drop a whole suspect line, including quoted, nested or multiline values.
    if (/-----BEGIN [\w ]{0,80}PRIVATE KEY|(?:^|\s)(?:ssh-rsa|ssh-ed25519)\s|(?:[a-z][\w+.-]{0,20}:\/\/)[^/\s@]+@/i.test(s)) return hidden;
    return s.split('\n').map(line=>secret.test(line)||/\b(?:bearer|basic)\s+\S+|\beyJ[\w-]+\.[\w-]+\.[\w-]+|\b(?:gh[pousr]_|sk-)[a-z0-9_-]{12}/i.test(line) ? hidden : line).join('\n');
  }
  function mask(value,depth=0) {
    if (depth>16) return hidden;
    if (Array.isArray(value)) return value.map(v=>mask(v,depth+1));
    if (typeof value==='string') return clean(value);
    if (!obj(value)) return value;
    const out={};
    for (const [k,v] of Object.entries(value)) {
      if (['__proto__','prototype','constructor'].includes(k) || omit.has(k) || omit.has(k.split('|')[0])) continue;
      if (k==='triage' && obj(v)) {out[k]={hostname:clean(String(v.hostname||''))};continue;}
      if ((k==='actor_key'||k==='actor') && typeof v==='string' && /^apikey:\d+$/.test(v)) {out[k]=v;continue;}
      const command=value.category==='exec'||['suspicious_exec','execve','sudo_exec','cron_suspicious','cron_suspicious_exec'].includes(value.event_type||value.rule_id);
      if (protectedField.test(k) || secret.test(k) || (value.kind==='triage' && ['content','summary'].includes(k))
        || (command && ['summary','description','reason'].includes(k))) out[k]=hidden;
      else out[k]=mask(v,depth+1);
    }
    return out;
  }
  function pack(payload,redact=true) {
    if (!obj(payload.alert)||!Array.isArray(payload.events)) throw new Error('В деле отсутствуют данные');
    const data=redact ? mask(payload) : payload;
    const manifest={format:'sirena',version:1,created_at:new Date().toISOString(),redacted:redact,events:data.events.length,
      complete:data.evidence?.complete!==false,alert_id:data.alert.id,checksum:'sha256',plugin_version:'2.0.0'};
    const json=JSON.stringify({...data,manifest});
    if (Buffer.byteLength(json)>24*1024**2) throw new Error('Дело превышает 24 МиБ. Выгрузка прервана, частичная копия не создана.');
    const compressed=gzipSync(json,{level:3});
    return Buffer.concat([Buffer.from(magic+digest(compressed)+'\n'),compressed]);
  }
  function unpack(bytes,maxBytes=32*1024**2) {
    const invalid=()=>{throw new Error('Повреждённый или неподдерживаемый пакет Sirena');};
    const offset=magic.length+65;
    if (!Buffer.isBuffer(bytes)||bytes.length<=offset||bytes.length>maxBytes||bytes.subarray(0,magic.length).toString()!==magic||bytes[offset-1]!==10) invalid();
    const zipped=bytes.subarray(offset);
    if (bytes.subarray(magic.length,offset-1).toString()!==digest(zipped)) throw new Error('Контрольная сумма пакета не совпадает');
    let payload;
    try {
      payload=JSON.parse(gunzipSync(zipped,{maxOutputLength:24*1024**2}).toString('utf8'));
    } catch { invalid(); }
    const m=payload?.manifest;
    if (!obj(m) || m.format!=='sirena' || m.version!==1 || typeof m.redacted!=='boolean'||m.checksum!=='sha256'
      || !Number.isFinite(Date.parse(m.created_at)) || !obj(payload.alert) || !Number.isSafeInteger(payload.alert.id)
      || m.alert_id!==payload.alert.id || !Array.isArray(payload.events) || payload.events.length!==m.events || m.events>20000
      || !payload.events.every(e=>obj(e)&&Number.isSafeInteger(e.id)&&typeof e.ts==='string'&&Number.isFinite(Date.parse(e.ts)))) invalid();
    for (const k of ['notes','audit','responses','related_alerts','timeline']) if(!Array.isArray(payload[k])||!payload[k].every(obj)) invalid();
    let budget=1200000;
    function check(v,n) {
      if (--budget<0 || n>20) invalid();
      if (v && typeof v==='object') for(const [k,item] of Object.entries(v)) {
        if (k==='__proto__'||k==='prototype'||k==='constructor') invalid();
        check(item,n+1);
      }
    }
    check(payload,0);
    return payload;
  }
  function assemble({alert,events,notes=[],responses=[],audit=[],related_alerts=[],evidence={},...extra}) {
    const ips=new Set(),users=new Set(),processes=new Set(),files=new Set(),nodes=new Map();
    for (const ev of [alert,...events]) {
      if(ev.src_ip)ips.add(ev.src_ip);
      if(ev.dst_ip)ips.add(ev.dst_ip);
      if(ev.username)users.add(ev.username);
      if(ev.process_name)processes.add(ev.process_name);
      if(ev.file_path)files.add(ev.file_path);
      nodes.set(ev.server_id,ev.server_name||ev.server_label||nodes.get(ev.server_id)||'#'+ev.server_id);
    }
    const iocs={ips:[...ips],users:[...users],processes:[...processes],files:[...files],
      nodes:[...nodes].map(([server_id,name])=>({server_id,name}))};
    const timeline=[
      ...events.map(e=>({ts:e.ts,end_ts:e.end_ts,ingested_at:e.ingested_at,kind:'event',id:e.id,title:e.title,severity:e.severity})),
      ...notes.map(n=>({ts:n.created_at,kind:n.kind,id:n.id,title:n.title,actor:n.actor})),
      ...responses.map(r=>({ts:r.created_at,kind:'response',id:r.id,title:r.action,actor:r.actor})),
      ...audit.map(a=>({ts:a.created_at,kind:'audit',id:a.id,title:a.action,actor:a.actor})),
    ].sort((a,b)=>a.ts<b.ts?-1:a.ts>b.ts?1:0);
    return {alert,events,notes,responses,audit,related_alerts,evidence,iocs,timeline,...extra};
  }
  function html(data) {
    const esc=v=>String(v??'').replace(/[<>&"']/g,k=>({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;',"'":'&#39;'})[k]);
    const sections=[['Индикаторы',data.iocs],['Обоснование',data.evidence],['Правило',data.rule],['Связанные дела',data.related_alerts],
      ['Заметки и диагностика',data.notes],['Реагирование',data.responses],['Журнал действий',data.audit],['События',data.events],['Манифест',data.manifest]];
    return '<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
      + '<meta http-equiv="Content-Security-Policy" content="default-src \x27none\x27; style-src \x27unsafe-inline\x27; base-uri \x27none\x27; form-action \x27none\x27">'
      + '<title>Sirena · '+esc(data.alert.title)+'</title><style>body{margin:auto;max-width:980px;padding:4vw;color:#e3edf3;background:#111b23;font:16px/1.5 system-ui}h1{font-size:clamp(22px,4vw,36px)}small,time{color:#8fdbca}dt{font-weight:bold}article,details{padding:14px 0;border-top:1px solid #334754}summary{cursor:pointer;font-weight:600}pre,body{overflow-wrap:anywhere;white-space:normal}pre{white-space:pre-wrap;color:#b9cddd}time{font-variant-numeric:tabular-nums}strong{color:#ffc86a}</style>'
      + '<small>SIRENA · ДЕЛО № '+esc(data.alert.id)+' · UTC</small><h1>'+esc(data.alert.title)+'</h1><p>'+esc(data.alert.description)+'</p>'
      + '<strong>'+esc(data.alert.severity)+' · '+esc(data.alert.status)+' · Событий '+esc(data.manifest.events)
      + (data.manifest.complete?'':' · Неполные данные')+(data.manifest.redacted?' · Данные очищены':' · Содержит исходные данные')+'</strong><h2>Хронология</h2>'
      + data.timeline.map(row=>'<article><time>'+esc(row.ts)+'</time> · '+esc(row.kind)+' № '+esc(row.id)+'<br>'+esc(row.title)+'</article>').join('')
      + sections.map(([title,value])=>'<details><summary>'+title+'</summary><pre>'+esc(JSON.stringify(value??null,null,2))+'</pre></details>').join('')+'</html>';
  }
  return {pack,unpack,mask,clean,assemble,html};
}

// core/standalone.mjs
// Exposed both as a single download from the panel and as a self-contained
// file in the release tree. Generation is verified by scripts/build-sirena.mjs.
export async function sirenaOffline(args) {
  const {readFileSync,writeFileSync,statSync}=await import('node:fs');
  const usage=`Sirena 2 · локальный анализ, Node.js 22.13+ · соединения с панелью нет

  node standalone.mjs open case.sirena [--html case.html]
  node standalone.mjs note case.sirena --note comment.txt --case updated.sirena
  node standalone.mjs hunt log.jsonl --q 'user = root AND event.type = ssh_login'
  node standalone.mjs hunt case.sirena --q 'source.ip = 192.0.2.1'
  node standalone.mjs hunt log.jsonl --q 'FIRST process LAST 24h'
  node standalone.mjs hunt log.jsonl --q 'event.type = ssh_failed ACROSS 2 HOSTS LAST 7d'
  node standalone.mjs replay log.jsonl --rule rule.json [--case result.sirena]
  node standalone.mjs replay logs.txt --format syslog --sigma rule.yml

Входные форматы — .sirena, .jsonl, .jsonl.gz, --format syslog|web|vpn.
--mapping fields.json задаёт пути JSONL. --from, --to принимают время ISO 8601.
По умолчанию поиск охватывает весь файл. LAST отсчитывается от последнего события.
--limit ограничивает страницу поиска (1…100) или проверку правил (1…10000).
--offset задаёт смещение в поиске. replay --case сохраняет первое совпадение с маскированием.
note добавляет заметку UTF-8 до 4000 байт в новую копию с маскированием и ссылкой на SHA-256 исходного пакета.
Ограничения — 32 МиБ после распаковки, 25000 строк, 32 КиБ на одну строку.
Полные журналы могут содержать секреты. Новые файлы создаются с правами 0600.`;
  if (!args.length || args[0]==='--help' || args[0]==='help') {console.log(usage);return;}
  const [action,file,...rest]=args;
  if (!file || !['open','hunt','replay','note'].includes(action)) throw new Error(usage);
  const flags=Object.create(null);
  const common=['--from','--to','--limit','--format','--mapping'];
  const allowed={open:['--html'],note:['--note','--case'],hunt:[...common,'--q','--offset'],replay:[...common,'--rule','--sigma','--case']};
  for(let i=0;i<rest.length;i+=2){
    if (!allowed[action].includes(rest[i])
      || rest[i+1]==null || rest[i] in flags) throw new Error('Проверьте параметры. Используйте --help.');
    flags[rest[i]]=rest[i+1];
  }
  const read=(name,cap=32*1024**2)=>{
    const st=statSync(name);
    if(!st.isFile()||st.size>cap)throw new Error('Укажите обычный файл в пределах лимита');
    return readFileSync(name);
  };
  const save=(path,body)=>writeFileSync(path,body,{mode:0o600,flag:'wx'});
  const data=read(file),packages=createSirenaPackage({createHash,gzipSync,gunzipSync});
  const pack=data.subarray(0,7).toString()==='SIRENA/'?packages.unpack(data):null;
  if(action==='note'){
    if(!pack || !flags['--note'] || !flags['--case']) throw new Error('Укажите пакет .sirena, --note и --case для новой копии');
    const content=new TextDecoder('utf-8',{fatal:true}).decode(read(flags['--note'],4000)).trim();
    if (!content || content.includes('\0')) throw new Error('Укажите непустую текстовую заметку');
    const created_at=new Date().toISOString(),actor='offline',alert_id=pack.alert.id;
    const next=rows=>{
      const id=rows.reduce((n,r)=>Number.isSafeInteger(r.id)?Math.max(n,r.id):n,0)+1;
      if(!Number.isSafeInteger(id)||rows.length>=20000) throw new Error('Лимит записей в пакете');
      return id;
    };
    const note={id:next(pack.notes),alert_id,kind:'note',title:'Автономная заметка',actor,created_at,content};
    const audit={id:next(pack.audit),alert_id,action:'offline_note',actor,created_at,note_id:note.id,
      source_sha256:createHash('sha256').update(data).digest('hex')};
    pack.notes.push(note);
    pack.audit.push(audit);
    pack.timeline.push({ts:created_at,kind:'note',id:note.id,title:note.title,actor},
      {ts:created_at,kind:'audit',id:audit.id,title:audit.action,actor});
    pack.timeline.sort((a,b)=>a.ts<b.ts?-1:a.ts>b.ts?1:0);
    const copy=packages.pack(pack,true);
    packages.unpack(copy);
    save(flags['--case'],copy);
    console.log('Заметка добавлена в копию с маскированием. Исходный пакет сохранён.');
    return;
  }
  if(action==='open'){
    if(!pack) throw new Error('Укажите пакет .sirena');
    const target=flags['--html']||file+'.html';
    save(target,packages.html(pack));
    console.log('Проверено событий — '+pack.events.length+'. Откройте в браузере '+target);
    return;
  }
  const codec=createSirenaEvents({isIP});
  const {DatabaseSync}=await import('node:sqlite');
  const db=new DatabaseSync(':memory:');
  try{
    db.exec(`CREATE TABLE plg_sirena_events(id INTEGER PRIMARY KEY,${codec.fields});
      CREATE INDEX offline_origin ON plg_sirena_events(origin,ts);
      CREATE INDEX offline_ts ON plg_sirena_events(ts); BEGIN`);
    const insert=codec.writer(db,'plg_sirena_events',{keepId:!!pack});
    let skipped=0,errors=[];
    if(pack) {
      for(const row of pack.events) {
        const safe=Object.fromEntries(codec.columns.map(k=>[k,['string','number'].includes(typeof row[k])?row[k]:null]));
        if(!insert({...safe,id:row.id,source_origin:safe.source_origin||safe.origin,origin:'import',suppressed:Number(!!safe.suppressed),details_json:safe.details_json||'{}'})) throw new Error('Повторяющийся номер события в пакете');
      }
    } else {
      const bytes=file.endsWith('.gz')?gunzipSync(data,{maxOutputLength:32*1024**2}):data;
      const text=bytes.toString('utf8');
      if(text.split('\n',25002).length>25001) throw new Error('Больше 25000 строк');
      const parsed=codec.parse({format:flags['--format']||'jsonl',text,name:'Импорт',
        mapping:flags['--mapping']?JSON.parse(read(flags['--mapping'],8192).toString()):{}},{bytes:32*1024**2,lines:25000});
      skipped=parsed.skipped;
      errors=parsed.errors;
      for(const row of parsed.rows)insert(row);
    }
    db.exec('COMMIT;PRAGMA query_only=ON');
    const range=db.prepare('SELECT min(ts) start,max(coalesce(end_ts,ts)) end,count(*) count FROM plg_sirena_events').get();
    if(!range.count)throw new Error(errors[0]||'В источнике нет событий');
    const engine=createSirenaDetection({db}),hunt=createSirenaHunt({codec,detection:engine});
    const q=flags['--q']||'',limit=Number(flags['--limit']|| (action==='hunt'?50:5000));
    if(!Number.isSafeInteger(limit)||limit<1||limit>(action==='hunt'?100:10000)) throw new Error('Проверьте --limit');
    if(flags['--offset'] && (!/^\d{1,6}$/.test(flags['--offset']) || Number(flags['--offset'])>100000)) throw new Error('Проверьте --offset');
    const input={q,limit,offset:Number(flags['--offset']||0),origin:'import',
      from:flags['--from']||(/\bLAST\s+\d+[mhd]\s*$/i.test(q)?undefined:range.start),to:flags['--to']||range.end};
    let result;
    if(action==='hunt'){
      result=hunt.run(hunt.compile(input),[{db}]);
    } else {
      if(!!flags['--rule']===!!flags['--sigma']) throw new Error('Укажите один файл --rule или --sigma');
      const rule=flags['--rule']?engine.normalize(JSON.parse(read(flags['--rule'],65536).toString())):engine.sigma(read(flags['--sigma'],65536).toString());
      result=engine.replay(rule,{...input,max_ms:1000,max_matches:100,max_links:6000,limit:Math.min(10000,limit)});
      if(flags['--case']){
        const m=result.matches[0];
        if(!m)throw new Error('Нет совпадения для пакета');
        const fetch=db.prepare('SELECT * FROM plg_sirena_events WHERE id=?');
        const events=m.event_ids.map(id=>fetch.get(id));
        const payload=packages.assemble({alert:{...m,id:1,status:'preview',first_seen_at:m.first_ts,last_seen_at:m.last_ts},
          evidence:{rule_version:m.version,event_ids:m.event_ids,group:m.group,reason:m.reason,complete:!m.evidence_truncated&&!skipped&&!result.truncated},rule,events});
        save(flags['--case'],packages.pack(payload,true));
      }
    }
    console.log(JSON.stringify({input_events:range.count,skipped,errors,...result},null,2));
    if (skipped || result.truncated) process.exitCode=2;
  }finally{db.close();}
}
sirenaOffline(process.argv.slice(2)).catch(err=>{console.error('Sirena · '+err.message);process.exitCode=1;});
