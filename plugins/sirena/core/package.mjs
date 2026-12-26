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
