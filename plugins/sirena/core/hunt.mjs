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
