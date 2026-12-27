import {
  ALL_KEYS, BTN, BTN_BAD, BTN_PRIMARY, disclosure, empty, errorNotice, esc, FIELD_LABELS, fmtNum,
  fmtTime, GROUP_KEYS, help, HUNT_ORIGINS, INPUT_CLS, list, num, NUMERIC_KEYS, QUERY_OPS, rowsOf,
  SEV_LABEL, sevBadge, svBtn, svCheck, svFacts, svField, svGroup, svTabs, svText, utcInput, utcStamp,
} from './components.mjs';

const RULE_OPS = {'=':'','!=':'neq','~':'contains','^=':'startswith','$=':'endswith'};

export function buildRule(editor) {
  const {form,conditions} = editor;
  const steps = conditions.map((step,i)=>{
    const fields = {};
    for (const {field,op,value} of step) {
      const key = field==='match_text' || op==='=' ? field : field+'|'+RULE_OPS[op];
      if (!ALL_KEYS.includes(field) || !Object.hasOwn(RULE_OPS,op)) throw new Error('Проверьте поле и условие шага '+(i+1)+'.');
      if (Object.hasOwn(fields,key)) throw new Error('В шаге '+(i+1)+' условие «'+FIELD_LABELS[field]+'» повторяется. Укажите значения на отдельных строках.');
      const entries = value.split(/\r?\n/).filter(v=>v.trim().length);
      if (!entries.length || entries.length>16) throw new Error('В шаге '+(i+1)+' задайте от 1 до 16 значений для «'+FIELD_LABELS[field]+'».');
      if (NUMERIC_KEYS.includes(field) && !entries.every(v=>/^-?\d+$/.test(v.trim()))) throw new Error('Значение поля «'+FIELD_LABELS[field]+'» должно быть целым числом.');
      const normalized = NUMERIC_KEYS.includes(field) ? entries.map(Number) : entries;
      fields[key] = normalized.length===1 ? normalized[0] : normalized;
    }
    return fields;
  });
  const name = form.name.trim();
  if (!name) throw new Error('Введите название правила.');
  if (new Set(form.group_by).size!==form.group_by.length || form.group_by.includes(form.distinct)) {
    throw new Error('Поля группировки и поле подсчёта разных значений должны отличаться.');
  }
  const threshold = Number(form.threshold), window_sec = Number(form.window_sec);
  if (!Number.isInteger(threshold) || threshold<1 || threshold>1000) throw new Error('Укажите порог от 1 до 1000.');
  if (!Number.isInteger(window_sec) || window_sec<10 || window_sec>86400) throw new Error('Укажите окно от 10 до 86 400 секунд.');
  return {
    ...form, name, threshold, window_sec, steps, group_by:[...form.group_by],
    server_id:form.server_id===''?null:Number(form.server_id), distinct:form.distinct || null,
    mitre_tactic:form.mitre_tactic.trim() || null, mitre_technique:form.mitre_technique.trim() || null,
  };
}

// Each mount owns its draft, validation state and last replay.
export function createRuleEditor({ container, render, isBusy }) {
  const detection = {data:null, editor:null, versions:null, view:'rules', sigma:'', behavior:null, query:'', error:''};

  function startRuleEditor(source={},current=null,frame={}) {
    const defaultStep = {event_type:''};
    const steps = list(source.steps).length ? source.steps : [defaultStep];
    const conditions = steps.map(step=>Object.entries(step).map(([fieldOp,raw])=>{
      const [field,op=''] = fieldOp.split('|');
      return {field,op:Object.keys(RULE_OPS).find(key=>RULE_OPS[key]===op) || '=',
        value:Array.isArray(raw)?raw.join('\n'):String(raw ?? '')};
    }));
    detection.editor = {
      id:current?.id, version:current?.version, revision:0, test:null, dirty:false,
      form:{
        name:source.name || '', severity:source.severity || 'medium',
        enabled:Boolean(current && source.enabled),notify_tg:Boolean(current && source.notify_tg),
        server_id:source.server_id ?? '', threshold:source.threshold ?? 1,window_sec:source.window_sec ?? 300,
        distinct:source.distinct || '', mitre_tactic:source.mitre_tactic || '',mitre_technique:source.mitre_technique || '',
        group_by:list(source.group_by).length ? [...source.group_by] : ['server_id'],
      },
      conditions,
      replay:{
        origin:frame.origin || 'live',
        ...(frame.import_id ? {import_id:num(frame.import_id)} : {}),
        from:frame.from || new Date(Date.now()-86400000).toISOString(),
        to:frame.to || new Date().toISOString(),
      },
    };
    detection.error = '';
    detection.versions = null;
  }

  function invalidateReplay(editor,dirty=true) {
    editor.revision++;
    if (dirty) editor.dirty = true;
    editor.test = null;
    detection.error = '';
    const target = container.querySelector('[data-replay-result]');
    if (target) target.innerHTML = '';
  }

  function updateRuleField(el,changed) {
    const key = el.dataset.svField.slice(5);
    const value = el.type==='checkbox' ? el.checked : el.value;
    if (key === 'sigma') { detection.sigma = value; return; }
    if (key === 'query') {
      detection.query = value;
      const listElement = container.querySelector('[data-rule-list]');
      if (listElement) listElement.innerHTML = renderRuleList();
      return;
    }
    if (key.startsWith('behavior-')) {
      detection.behavior[key.slice(9)] = value;
      return;
    }
    const editor = detection.editor;
    if (!editor) return;
    if (key.startsWith('replay-')) {
      editor.replay[key.slice(7)] = key==='replay-origin'?value:utcInput(value);
      if (key==='replay-origin' && value!=='import' && editor.replay.import_id) {
        delete editor.replay.import_id;
        const button = container.querySelector('[data-sv="rule-all-imports"]');
        button?.remove?.();
      }
      invalidateReplay(editor,false);
      return;
    }
    invalidateReplay(editor);
    const [type,i,j,part] = key.split('-');
    if (type==='step') {
      const row = editor.conditions[i][j];
      row[part] = value;
      if (part==='field' && (value==='match_text' || (NUMERIC_KEYS.includes(value) && !['=','!='].includes(row.op)))) row.op = '=';
      if (part==='field' && changed) render();
    } else if (type==='group') {
      editor.form.group_by[i] = value;
      if (changed) render();
    } else if (Object.hasOwn(editor.form,key)) {
      editor.form[key] = value;
    }
  }

  function renderRuleSteps(editor) {
    const steps = editor.conditions;
    return `<section class="sv-panel sv-stack">
      <div>
        <h3 class="sv-title">Последовательность событий</h3>
        ${help('Все условия шага должны совпасть. В одном поле можно перечислить до 16 значений на отдельных строках.')}
      </div>
      ${steps.map((step,i)=>`<div class="sv-stack sv-tight">
        <div class="sv-between"><strong>${i ? 'Затем · шаг '+(i+1) : 'Первый шаг'}</strong>
          ${steps.length>1 ? svBtn('rule-step-delete','Удалить шаг',i,'sv-link') : ''}</div>
        ${step.map(({field,op,value},j)=>{
          const prefix = 'rule-step-'+i+'-'+j+'-';
          const ops = field==='match_text' ? [['=','содержит']] : rowsOf(QUERY_OPS).filter(([id])=>!NUMERIC_KEYS.includes(field) || ['=','!='].includes(id));
          return `<div class="sv-lookup">
            ${svField(prefix+'field','Поле',field,rowsOf(FIELD_LABELS))}
            ${svField(prefix+'op','Условие',op,ops)}
            ${svText(prefix+'value','Значения',value,'rows="'+Math.min(4,value.split('\n').length)+'" maxlength="5000" placeholder="'+esc(field==='event_type'?'ssh_login':field==='severity'?'high':field==='origin'?'live':'Значение')+'"')}
            ${step.length>1 ? svBtn('rule-cond-delete','Удалить',i+'/'+j,BTN) : ''}
          </div>`;
        }).join('')}
        <div class="sv-wrap">${step.length<12?svBtn('rule-cond-add','+ Условие',i,'sv-link'):''}</div>
      </div>`).join('')}
      ${steps.length<5 ? `<div>${svBtn('rule-step-add','+ Следующий шаг')}</div>` : ''}
    </section>`;
  }

  function renderReplayResult(test) {
    if (!test) return '';
    const matches = list(test.matches);
    const warnings = list(test.warnings);
    return `<div class="sv-stack sv-tight" aria-live="polite">
      <div class="sv-wrap"><strong>Совпадений · ${fmtNum(matches.length)}</strong> ${help('Проверено записей · '+fmtNum(test.scanned))}</div>
      ${test.truncated ? `<div class="sv-warning">Частичный результат. ${esc(warnings.join('. ') || 'Сократите период поиска.')}</div>` : ''}
      <div class="sv-list sv-scroll">${matches.map(row=>`<div class="sv-line">
        <div class="sv-grow">
          <div class="sv-wrap">${sevBadge(row.severity)}<strong>${esc(row.title)}</strong></div>
          <div class="sv-caption">${esc(row.reason || row.description)}</div>
          ${svFacts([['Период',[row.first_ts,row.last_ts].filter(Boolean).map(t=>utcStamp(t)).join(' — '),true],
            ['Группа',svGroup(row.group)],['События',list(row.event_ids).map(id=>'#'+num(id)).join(', '),true]])}
        </div>
      </div>`).join('') || empty('Совпадений за этот период нет.')}</div>
    </div>`;
  }

  function renderRuleEditor(editor, nodes) {
    const {form,replay} = editor;
    const nodesForRule = [['','Все серверы'],...nodes.map(n=>[n.server_id,n.name || '#'+n.server_id])];
    if (form.server_id!=='' && !nodesForRule.some(([id])=>String(id)===String(form.server_id))) {
      nodesForRule.push([form.server_id,'#'+form.server_id]);
    }
    const groupKeys = GROUP_KEYS.map(key=>[key,FIELD_LABELS[key]]);
    const busy = isBusy('rule-save') || isBusy('rule-replay');
    const groups = form.group_by;
    return `<fieldset class="sv-stack" ${isBusy('rule-save')?'disabled':''}>
      <div class="sv-between">
        <div><h3 class="sv-title">${editor.id ? 'Изменение правила #'+num(editor.id)+' · версия '+num(editor.version) : 'Новое правило'}</h3>
          ${editor.restored ? help('Загружена версия '+editor.restored+'. Сохранение создаст новую версию.') : ''}</div>
        ${svBtn('rule-close','← К списку','',BTN,busy)}
      </div>
      <section class="sv-panel sv-stack">
        <div class="sv-columns">
          ${svField('rule-name','Название',form.name,null,'maxlength="120" placeholder="Например, вход после серии отказов"')}
          ${svField('rule-severity','Критичность',form.severity,rowsOf(SEV_LABEL))}
          ${svField('rule-server_id','Область действия',form.server_id,nodesForRule)}
        </div>
        <div class="sv-columns">
          ${svField('rule-threshold','Порог первого шага',form.threshold,null,'type="number" min="1" max="1000"')}
          ${svField('rule-window_sec','Окно в секундах',form.window_sec,null,'type="number" min="10" max="86400"')}
          ${svField('rule-distinct','Считать разные значения',form.distinct,[['','Считать все события'],...groupKeys])}
        </div>
        <div>
          <div class="sv-wrap">
            ${groups.map((key,i)=>svField('rule-group-'+i,'Группа '+(i+1),key,groupKeys)).join('')}
            <div class="sv-actions" style="align-self:end">
              ${groups.length<4 ? svBtn('rule-group-add','+ Поле') : ''}
              ${groups.length>1 ? svBtn('rule-group-remove','Убрать последнее') : ''}
            </div>
          </div>
          ${help('Порог и все шаги считаются внутри одной группы. Сгруппируйте только по IP, чтобы искать один адрес на разных серверах.')}
        </div>
        ${disclosure(container,'rule-mitre','MITRE ATT&CK',`<div class="sv-pair">
          ${svField('rule-mitre_tactic','Тактика',form.mitre_tactic,null,'maxlength="64"')}
          ${svField('rule-mitre_technique','Техника',form.mitre_technique,null,'maxlength="32" placeholder="T1078"')}
        </div>`)}
      </section>
      ${renderRuleSteps(editor)}
      <section class="sv-panel sv-stack">
        <div><h3 class="sv-title">Проверить на истории</h3>
          ${help('До 5 000 записей за один запуск. Проверка не создаёт инцидентов и не отправляет уведомлений.')}</div>
        <div class="sv-columns">
          ${svField('rule-replay-origin','Источник',replay.origin,rowsOf(HUNT_ORIGINS).filter(([v])=>v!=='all'))}
          ${svField('rule-replay-from','Начало, UTC',replay.from ? utcStamp(replay.from,'field') : '',null,'type="datetime-local"')}
          ${svField('rule-replay-to','Конец, UTC',replay.to ? utcStamp(replay.to,'field') : '',null,'type="datetime-local"')}
        </div>
        <div class="sv-wrap">
          ${replay.import_id ? svBtn('rule-all-imports','Загрузка #'+replay.import_id+' ×','','sv-quick',busy) : ''}
          ${svBtn('rule-replay',isBusy('rule-replay')?'Проверка…':'Запустить проверку','',BTN,busy)}
          ${svBtn('rule-day','За сутки','1','sv-link',busy)}${svBtn('rule-day','За неделю','7','sv-link',busy)}</div>
        <div data-replay-result>${renderReplayResult(editor.test)}</div>
      </section>
      <section class="sv-panel sv-stack sv-tight">
        <div class="sv-wrap">${svCheck('rule-enabled','Включить обнаружение',form.enabled)}${svCheck('rule-notify_tg','Уведомлять в Telegram',form.notify_tg)}</div>
        ${help('При включении используется рабочий поток событий. Уведомления учитывают общий порог критичности.')}
        ${errorNotice(detection.error)}
        <div class="sv-actions">
          ${svBtn('rule-save',editor.id ? 'Сохранить новую версию' : 'Сохранить правило','',BTN_PRIMARY,busy)}
          ${svBtn('rule-export','Скачать правило JSON','',BTN,busy)}
          ${svBtn('rule-close','Отмена','',BTN,busy)}
        </div>
      </section>
    </fieldset>`;
  }

  function ruleSummary(rule) {
    const group = list(rule.group_by).map(field=>FIELD_LABELS[field] || field).join(' + ');
    return [
      'Шагов '+(list(rule.steps).length || 1),'порог '+num(rule.threshold,1)+' за '+num(rule.window_sec,300)+' с',
      group && 'группа '+group,rule.distinct && 'различать по полю «'+(FIELD_LABELS[rule.distinct]||rule.distinct)+'»',
    ].filter(Boolean).join(' · ');
  }

  function renderRuleList() {
    const templates = detection.view==='templates';
    const items = list(templates ? detection.data?.templates : detection.data?.rules);
    return `<div class="sv-list">${items.map((rule,index)=>{
      if (detection.query && ![rule.name,rule.mitre_technique,JSON.stringify(rule.steps)].join(' ').toLowerCase().includes(detection.query.trim().toLowerCase())) return '';
      return `<div class="sv-line">
        <div class="sv-grow">
          <div class="sv-wrap">${sevBadge(rule.severity)} <strong>${esc(rule.name)}</strong>
            ${templates ? '' : `<span class="text-xs ${rule.enabled?'text-ok':'text-muted'}">${rule.enabled?'Включено':'Выключено'} · v${num(rule.version,1)}</span>`}
          </div>
          ${help(ruleSummary(rule))}
          ${templates ? '' : help('Срабатываний · '+fmtNum(rule.hit_count)+(rule.last_hit_at?' · последнее '+fmtTime(rule.last_hit_at):''))}
        </div>
        <div class="sv-actions">
          ${templates ? svBtn('rule-template','Использовать',index) : `
            ${svBtn('rule-edit','Открыть',rule.id)}
            ${svBtn('rule-versions','Версии',rule.id)}
            ${svBtn('rule-toggle',rule.enabled?'Выключить':'Включить',rule.id,BTN,isBusy('rule-change'))}
            ${svBtn('rule-delete','Удалить',rule.id,BTN_BAD,isBusy('rule-change'))}`}
        </div>
      </div>`;
    }).join('') || empty(items.length?'Ничего не найдено.':'Своих правил пока нет. Создайте правило или выберите шаблон.')}</div>`;
  }

  function renderDetection(nodes, loading) {
    if (!detection.data && !detection.editor) return loading ? help('Загрузка правил…') : '';
    if (detection.editor) return renderRuleEditor(detection.editor, nodes);
    const {versions,view,behavior} = detection;
    if (versions) return `<section class="sv-panel sv-stack">
      <div class="sv-between">
        <h3 class="sv-title">История · ${esc(versions.rule.name)}</h3>
        ${svBtn('rule-versions-close','К списку')}
      </div>
      ${help('Для возврата загрузите условия прежней версии в редактор и сохраните их после проверки.')}
      <div class="sv-list">${versions.items.map((row,index)=>`<div class="sv-line">
        <div class="sv-grow"><strong>Версия ${num(row.version)}</strong> ${esc(row.actor)} · ${esc(fmtTime(row.created_at))}
          ${help(ruleSummary(row.rule || {}))}
          ${disclosure(container,'rule-version-'+num(row.version),'Состав',`<pre class="sv-snippet">${esc(JSON.stringify(row.rule,null,2))}</pre>`)}
        </div>
        ${svBtn('rule-restore','Загрузить в редактор',index)}
      </div>`).join('') || empty('Версий пока нет.')}</div>
    </section>`;
    const tabs = svTabs('rule-view','Разделы правил',[['rules','Мои правила'],['templates','Шаблоны'],['sigma','Sigma'],['behavior','Поведение']],view);
    let content;
    if (view === 'behavior') {
      content = `<div class="sv-stack">
        <div><h3 class="sv-title">Изменения привычного поведения</h3>
          ${help('Сравнение с предыдущими наблюдениями помогает выделить отклонения. Сигналы и их причины появятся в обзоре.')}</div>
        <div class="sv-columns">
          ${svField('rule-behavior-days','Глубина истории',behavior?.days || 7,[[7,'7 дней'],[14,'14 дней'],[30,'30 дней']])}
          ${svField('rule-behavior-threshold','Порог риска',behavior?.threshold ?? 60,null,'type="number" min="10" max="100"')}
          ${svCheck('rule-behavior-enabled','Отмечать отклонения',behavior?.enabled)}
        </div>
        <div class="sv-actions">${svBtn('rule-behavior-save','Сохранить','',BTN_PRIMARY,isBusy('behavior'))}
          <button type="button" class="sv-link" data-nav="entities">Посмотреть объекты →</button></div>
      </div>`;
    } else if (view === 'sigma') {
      content = `<div class="sv-stack">
        <div><h3 class="sv-title">Импорт правила Sigma</h3>
          ${help('Поддерживается ограниченный набор YAML и JSON для Linux. Одна именованная выборка без масок. После преобразования проверьте условия и историю.')}</div>
        ${svText('rule-sigma','Текст правила',detection.sigma,'rows="12" maxlength="32768"')}
        <div class="sv-wrap">${svBtn('rule-sigma-open','Открыть в редакторе','',BTN_PRIMARY,isBusy('rule-sigma'))}
          ${svBtn('rule-sigma-example','Пример YAML','','sv-link')}</div>
      </div>`;
    } else {
      content = `<div class="sv-stack">
        <label class="sv-label"><span>Поиск по названию, технике или условию</span>
          <input type="search" data-sv-field="rule-query" class="${INPUT_CLS}" value="${esc(detection.query)}" placeholder="Например, ssh_login" /></label>
        <div data-rule-list>${renderRuleList()}</div>
      </div>`;
    }
    return `<div class="sv-stack">${tabs}<section class="sv-panel sv-stack">${errorNotice(detection.error)}${content}</section></div>`;
  }

  return { detection, startRuleEditor, updateRuleField, invalidateReplay, renderDetection };
}
