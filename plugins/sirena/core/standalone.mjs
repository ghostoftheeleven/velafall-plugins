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
