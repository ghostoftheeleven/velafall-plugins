import {
  ALERT_STATUS_LABEL, ALL_KEYS, BTN, BTN_BAD, BTN_PRIMARY, CAT_LABEL, catBadge, disclosure, empty,
  ENTITY_LABELS, errorNotice, esc, evTs, fmtNum, fmtTime, fmtTimeShort, help, HUNT_FIELDS, HUNT_LABELS,
  HUNT_ORIGINS, icon, INPUT_CLS, isEvidence, list, num, NUMERIC_KEYS, ORIGINS, PAGE_SIZE, pill,
  QUERY_OPS, rowsOf, SEV_LABEL, sevBadge, svBtn, svFacts, svField, svOptions, svOrigin, svPager,
  svSignal, svTabs, svText, utcStamp,
} from './components.mjs';

// Feed, saved query and entity results share the same event controls per mount.
export function createSearchView({ container, isAdmin, isBusy, nodeName, initialEventsFilter }) {
  const eventsState = {
    events: [], total: 0, loaded: false,
    filter: initialEventsFilter, request: 0,
  };

  const hunt = {
    q:'', origin:'live', from:'', to:'', import_id:null, result:null, offset:0,
    saved:null, name:'', error:'', request:0, pending:false, committed:null,
    condition:{field:'event_type',op:'=',value:'',join:'AND'}, savedError:'',
  };
  const entity = {kind:'ip',q:'',days:7,offset:0,data:null,detail:null,selected:'',request:0,history:[]};

  function renderSearchModes(section, eventView) {
    const modes = [['hunt','Запрос'],['entities','Объекты']];
    if (isAdmin() || (section === 'events' && eventsState.filter.alert_id)) modes.unshift(['feed','Лента событий']);
    return svTabs('event-view','Режим поиска',modes,section === 'entities' ? 'entities' : eventView);
  }

  function renderEventWorkspace({ eventView, sessionRole, nodes, loadError }) {
    const back = eventView === 'hunt' && hunt.caseId
      ? `<button type="button" class="${BTN}" data-open-case="${num(hunt.caseId)}">← Вернуться к делу #${num(hunt.caseId)}</button>` : '';
    return `<div class="sv-stack">
      ${back || sessionRole === 'operator' ? `<div class="sv-between">${back}
        ${sessionRole === 'operator' ? help('Чувствительные поля скрыты для оператора.') : ''}
      </div>` : ''}
      ${eventView === 'feed' ? renderEvents(nodes, loadError) : renderHunt()}
    </div>`;
  }

  function entityButton(kind,value,label,caseId=null) {
    if (!Object.hasOwn(ENTITY_LABELS,kind) || value == null || value==='') return '';
    return svBtn('entity-open',label || String(value),value,'sv-quick',false,
      `data-kind="${kind}"${caseId?' data-case="'+num(caseId)+'"':''} title="${esc(ENTITY_LABELS[kind])}"`);
  }

  function eventButtons(ev,caseId=null) {
    if (!isEvidence(ev)) return '';
    return [
      entityButton('ip',ev.src_ip,'',caseId),
      ev.dst_ip!==ev.src_ip ? entityButton('ip',ev.dst_ip,ev.dst_ip && '→ '+ev.dst_ip,caseId) : '',
      entityButton('user',ev.username,'',caseId),
      entityButton('process',ev.process_name,'',caseId), entityButton('file',ev.file_path,'',caseId),
      ev.server_id ? entityButton('host',ev.server_id,ev.server_name || nodeName(ev.server_id),caseId) : '',
      ev.entity_id && ev.category==='docker' ? entityButton('container',ev.entity_id,'',caseId) : '',
    ].join('');
  }

  function studioEventRows(rows,action) {
    return `<div class="sv-list">${rows.map((event,index)=>`<button type="button" class="sv-line btn-press" data-sv="${action}" data-value="${index}">
      <span class="sv-grow">
        <span class="sv-wrap">${sevBadge(event.severity)} ${svOrigin(event)}
          <span class="sv-note sv-data">${esc(utcStamp(evTs(event)))}</span>
          ${num(event.count)>1 ? pill('×'+fmtNum(event.count)) : ''}
        </span>
        <span class="block mt-1 text-sm font-medium">${esc(event.title || event.event_type || 'Событие')}</span>
        <span class="sv-caption">${esc([event.server_name || (event.server_id ? nodeName(event.server_id) : ''),event.event_type,event.src_ip,event.username,event.process_name].filter(Boolean).join(' · '))}</span>
        ${event.context_note ? `<span class="sv-caption">${esc(event.context_note)}</span>` : ''}
      </span>
      <span class="text-muted" aria-hidden="true">→</span>
    </button>`).join('')}</div>`;
  }

  function renderHuntResult() {
    if (hunt.pending) return help('Ищем события…');
    if (hunt.error) return errorNotice(hunt.error);
    const result = hunt.result;
    if (!result) return help('Нажмите «Найти» для просмотра событий.');
    const count = num(result.total);
    return `<section class="sv-panel sv-stack">
      <div class="sv-between">
        <div><h3 class="sv-title">События · ${fmtNum(count)}${result.truncated ? '+' : ''}</h3>
          ${help([result.from && utcStamp(result.from),result.to && utcStamp(result.to),result.elapsed_ms!=null && fmtNum(result.elapsed_ms)+' мс'].filter(Boolean).join(' · '))}</div>
        ${isAdmin() && result.rule ? svBtn('hunt-rule','Создать правило') : ''}
      </div>
      ${result.truncated ? '<div class="sv-warning">Достигнут лимит просмотра. Сократите период для точного результата.</div>' : ''}
      ${isAdmin() && !result.rule && hunt.q.trim() ? help('В правило можно перенести запрос с одним набором совместимых условий.') : ''}
      ${list(result.events).length ? studioEventRows(result.events,'hunt-event') : empty('Совпадений нет. Измените период или условия поиска.')}
      ${count>PAGE_SIZE || hunt.offset ? svPager('hunt-page',hunt.offset,count) : ''}
    </section>`;
  }

  function huntFields() {
    const allowed = ALL_KEYS.filter(key=>key!=='match_text' && (isAdmin() || !['cmdline','raw_log','summary'].includes(key)));
    return allowed.concat(['id','count','server_label'],isAdmin()?['details_json']:[]);
  }

  // Дополняем последний токен локально. Полная проверка синтаксиса остаётся на сервере.
  function queryHints() {
    if (!hunt.q || hunt.result || hunt.pending) return [];
    const q = hunt.q;
    const fields = huntFields();
    const prefix = q.match(/[\w.]*$/)[0].toLowerCase();
    const before = q.slice(0,q.length-prefix.length);
    const candidates = (values,base=before,part=prefix) => values
      .filter(token=>token.toLowerCase().startsWith(part)).slice(0,5)
      .map(token=>({token,q:base+token+' '}));
    if (/(?:^|\s)LAST\s+$/i.test(before)) return candidates(['15m','24h','7d','30d']);
    const cohorts = ['live','import'].includes(hunt.origin) ? ['FIRST process','ACROSS 2 HOSTS'] : [];
    if (cohorts.length && /(?:^|\s)FIRST\s+$/i.test(before)) return candidates(['process']);
    if (cohorts.length && /(?:^|\s)ACROSS\s+$/i.test(before)) return candidates(['2 HOSTS','3 HOSTS']);
    if (cohorts.length && /(?:^|\s)ACROSS\s+\d+\s+$/i.test(before)) return candidates(['HOSTS']);
    if (cohorts.length && /(?:^|\s)(FIRST\s+process|ACROSS\s+\d+\s+HOSTS)\s+$/i.test(before)) return candidates(hunt.from || hunt.to ? [] : ['LAST']);
    if (/^\s*$|(?:\bAND\s+|\bOR\s+|\(\s*)$/i.test(before)) {
      return candidates(fields.map(key=>HUNT_FIELDS[key] || key).concat(before.trim()?[]:cohorts));
    }
    const value = before.match(/(?:^|\s|\()([\w.]+)\s*(?:!=|\^=|\$=|=|~)\s*$/);
    if (value) {
      const field = fields.find(k=>(HUNT_FIELDS[k] || k)===value[1] || value[1]===k);
      const values = {origin:Object.keys(ORIGINS),source_origin:['live','windows','panel'],event_type:['ssh_login','ssh_failed','drift_ssh_key'],category:Object.keys(CAT_LABEL),severity:Object.keys(SEV_LABEL)};
      return candidates(values[field] || []);
    }
    if (!prefix) {
      const name = before.match(/(?:^|\s|\()([\w.]+)\s+$/)?.[1];
      const field = fields.find(k=>(HUNT_FIELDS[k] || k)===name || k===name);
      if (field) return candidates(NUMERIC_KEYS.includes(field)?['=','!=']:Object.keys(QUERY_OPS));
    }
    if (/\s$/.test(before) && !/\bLAST\s+\d+[mhd]\s*$/i.test(before)) {
      return candidates((hunt.from || hunt.to ? ['AND','OR'] : ['AND','OR','LAST']).concat(cohorts));
    }
    return [];
  }

  function renderQueryHints() {
    return queryHints().map(({token},i)=>svBtn('hunt-hint',token,i,'sv-quick sv-code')).join('');
  }

  function renderHunt() {
    const b = hunt.condition;
    const fields = huntFields();
    const op = rowsOf(QUERY_OPS).filter(([id])=> !NUMERIC_KEYS.includes(b.field) || ['=','!='].includes(id));
    const builder = `<div class="sv-stack sv-tight">
      <div class="sv-lookup">
        ${svField('hunt-field','Поле',b.field,fields.map(key=>[key,HUNT_LABELS[key]]))}
        ${svField('hunt-op','Оператор',b.op,op)}
        ${svField('hunt-value','Значение',b.value,null,NUMERIC_KEYS.includes(b.field)?'type="number" step="1"':'maxlength="300" placeholder="Например, ssh_login"')}
        ${svBtn('hunt-add','Добавить условие')}
      </div>
      <div class="sv-wrap">
        ${svTabs('hunt-join','Как соединять условия',[['AND','И'],['OR','Или']],b.join)}
        ${help('Условия вставляются перед FIRST, ACROSS и LAST. Для группировки используйте скобки.')}
      </div>
      <div class="sv-actions">
        ${svBtn('hunt-example','Изменения в /etc','files','sv-quick')}
        ${svBtn('hunt-example','Новые процессы','first','sv-quick')}
        ${svBtn('hunt-example','Один IP на нескольких нодах','across','sv-quick')}
      </div>
      ${help('FIRST process ищет первый запуск на ноде в доступной истории. ACROSS 2 HOSTS требует один IP на двух и более нодах с известным номером. Оба режима работают в основном журнале и импорте.')}
      <div class="sv-note">${fields.map(key=>esc(HUNT_FIELDS[key] || key)).join(' · ')}</div>
    </div>`;
    const saved = `<div class="sv-stack sv-tight">
      <div class="sv-columns">
        ${svField('hunt-name','Название поиска',hunt.name,null,'maxlength="80" placeholder="Входы администраторов"')}
        <div>${svBtn('hunt-save','Сохранить запрос','',BTN,isBusy('hunt-save'))}</div>
      </div>
      ${help('Сохраняются условия, LAST и источник. Точные даты и номер загруженного файла действуют только сейчас.')}
      ${errorNotice(hunt.savedError)}
      ${hunt.savedError ? svBtn('hunt-saved-reload','Повторить') : ''}
      <div class="sv-list">${list(hunt.saved).map((item,i)=>`<div class="sv-line"><div class="sv-grow">
          <strong>${esc(item.name)}</strong> ${help(HUNT_ORIGINS[item.origin] || item.origin)}
          <span class="sv-data">${esc(item.q || 'Все события')}</span></div>
          ${svBtn('hunt-saved-open','Открыть',i)}${svBtn('hunt-saved-delete','Удалить',i,BTN_BAD,isBusy('hunt-delete'))}
        </div>`).join('')}</div>
    </div>`;
    const period = `<div class="sv-columns">
      ${svField('hunt-from','Начало, UTC',hunt.from ? utcStamp(hunt.from,'field') : '',null,'type="datetime-local"')}
      ${svField('hunt-to','Конец, UTC',hunt.to ? utcStamp(hunt.to,'field') : '',null,'type="datetime-local"')}
      <div>${svBtn('hunt-reset-time','Очистить период')}</div>
    </div>`;
    return `<div class="sv-stack">
      <section class="sv-panel sv-stack sv-tight">
        ${svText('query','Запрос',hunt.q,'rows="3" maxlength="2048" placeholder="event.type = ssh_login AND user = root LAST 7d"')}
        <div class="sv-actions" role="group" aria-label="Подсказки к запросу" data-query-hints>${renderQueryHints()}</div>
        <div class="sv-between"><div class="sv-actions">
          ${[['15m','15 минут'],['24h','24 часа'],['7d','7 дней'],['30d','30 дней']].map(([duration,label])=>svBtn('hunt-period',label,duration,'sv-quick')).join('')}
          ${svBtn('hunt-example','Пример','0','sv-link')}
        </div>${help('Ctrl + Enter · по умолчанию 24 часа')}</div>
        <div class="sv-between">
          <select aria-label="Источник данных" data-sv-field="hunt-origin" class="${INPUT_CLS}" style="width:auto">${svOptions(rowsOf(HUNT_ORIGINS),hunt.origin)}</select>
          ${hunt.import_id ? svBtn('hunt-clear-import','Загрузка #'+hunt.import_id+' ×','','sv-quick') : ''}
          ${hunt.from||hunt.to ? help([hunt.from&&utcStamp(hunt.from),hunt.to&&utcStamp(hunt.to)].filter(Boolean).join(' — ')) : ''}
          <div class="sv-actions">${svBtn('hunt-clear','Сбросить')}${svBtn('hunt-run',hunt.pending?'Поиск…':'Найти','',BTN_PRIMARY,hunt.pending)}</div>
        </div>
        ${hunt.origin !== 'live' ? help('Импортированные и архивные события открываются только для чтения.') : ''}
        ${disclosure(container,'hunt-builder','Конструктор и поля',builder)}
        ${disclosure(container,'hunt-period','Точный период',period,!!(hunt.from||hunt.to))}
        ${disclosure(container,'hunt-saved','Сохранённые запросы · '+list(hunt.saved).length,saved)}
      </section>
      <div data-hunt-result aria-live="polite">${renderHuntResult()}</div>
    </div>`;
  }

  function objectTitle(kind,value) {
    return kind === 'host' ? nodeName(value) : String(value || '—');
  }

  function svCaseRows(alerts,unlink=false) {
    return `<div class="sv-list">${list(alerts).map(a=>`<div class="sv-line">
      <div class="sv-grow"><div class="sv-wrap">${sevBadge(a.severity)} ${help(ALERT_STATUS_LABEL[a.status] || a.status || '')}</div>
        <button type="button" class="sv-link" data-open-case="${num(a.id)}">#${num(a.id)} · ${esc(a.title)}</button>
        ${help([a.server_name,a.last_seen_at && fmtTime(a.last_seen_at)].filter(Boolean).join(' · '))}</div>
      ${unlink ? svBtn('case-unlink-related','Отвязать',a.id,BTN,isBusy('case-related')) : ''}
    </div>`).join('')}</div>`;
  }

  function renderEntities(loading) {
    const {kind,q,days,selected,detail,data} = entity;
    const span = svTabs('entity-days','Период для объектов',[[1,'Сутки'],[7,'7 дней'],[30,'30 дней']],days);
    const back = entity.caseId ? `<button type="button" data-open-case="${num(entity.caseId)}" class="${BTN}">← К делу #${num(entity.caseId)}</button>` : '';
    if (selected) {
      const row = detail;
      const stats = row ? [
        ['Событий',fmtNum(row.hits)],['Серверов',fmtNum(row.nodes)],['Сигналов',fmtNum(row.signals)],
        ['Первое событие',utcStamp(row.first_seen),true],['Последнее событие',utcStamp(row.last_seen),true],
      ] : [];
      return `<div class="sv-stack">
        <div class="sv-between">
          <div class="sv-actions">${svBtn('entity-back',entity.history.at(-1)?.selected?'← Назад':'← К списку')}${back}</div>
          ${span}
        </div>
        <div class="sv-panel sv-stack">
          <div class="sv-between">
            <div class="sv-grow">
              ${help(ENTITY_LABELS[kind])}
              <h3 class="sv-title sv-mono">${esc(objectTitle(kind,selected))}</h3>
            </div>
            ${row ? `<div class="sv-wrap">${help('Риск')}${svSignal(row)}</div>${svBtn('entity-hunt','Найти события','',BTN_PRIMARY)}` : ''}
          </div>
          ${row ? `<hr class="sv-divider"><div class="sv-pair">
            ${svFacts(stats)}
            <div class="sv-stack sv-tight">
              <strong>Что повлияло на оценку</strong>
              ${list(row.reasons).length ? list(row.reasons).map(msg=>help(msg)).join('') : help('Причины не указаны.')}
            </div>
          </div>` : help(loading ? 'Загрузка объекта…' : 'Данных пока нет.')}
        </div>
        ${row ? `
          ${row.truncated ? '<div class="sv-warning">Показана часть истории. Для уточнения выберите меньший период.</div>' : ''}
          <div class="sv-aside">
            <section class="sv-panel sv-stack">
              <h3 class="sv-title">Последние события</h3>
              ${list(row.events).length ? studioEventRows(row.events,'entity-event') : empty('За этот период событий нет.')}
            </section>
            <div class="sv-stack">
              <section class="sv-panel sv-stack">
                <h3 class="sv-title">Связанные объекты</h3>
                <div class="sv-list">${list(row.related).map(item=>`<div class="sv-line">
                  <div class="sv-grow">${help(ENTITY_LABELS[item.kind] || item.kind)}
                    ${entityButton(item.kind,item.value,objectTitle(item.kind,item.value))}</div>
                  <span class="sv-data">${fmtNum(item.hits)}</span></div>`).join('') || empty('Связи не найдены.')}</div>
              </section>
              <section class="sv-panel sv-stack">
                <h3 class="sv-title">Инциденты</h3>
                ${list(row.alerts).length ? svCaseRows(row.alerts) : empty('Связанных инцидентов нет.')}
              </section>
            </div>
          </div>` : ''}
      </div>`;
    }
    return `<div class="sv-stack">
      <section class="sv-panel sv-stack">
        <div class="sv-wrap">
          <select class="${INPUT_CLS}" aria-label="Тип объекта" data-sv-field="entity-kind">${svOptions(rowsOf(ENTITY_LABELS),kind)}</select>
          <input class="${INPUT_CLS} sv-grow" data-sv-field="entity-q" value="${esc(q)}" maxlength="128" type="search" aria-label="Поиск объектов" placeholder="Поиск по значению" />
          ${svBtn('entity-search','Найти','',BTN_PRIMARY,loading)}
          ${span}
          ${back}
        </div>
        <div class="sv-between"><h3 class="sv-title">Объекты · ${fmtNum(data?.total)}</h3>
          ${help('Нажмите на объект для просмотра истории и оценки риска.')}</div>
        <div class="sv-list">${list(data?.items).map((item,i)=>`<button type="button" class="sv-priority btn-press" data-sv="entity-row" data-value="${i}">
          ${svSignal(item)}
          <span>
            <span class="sv-mono">${esc(objectTitle(kind,item.value))}</span>
            <span class="sv-caption">${fmtNum(item.hits)} событий · серверов ${fmtNum(item.nodes)} · сигналов ${fmtNum(item.signals)}</span>
          </span>
          <span class="sv-note sv-data">${esc(fmtTimeShort(item.last_seen))} →</span>
        </button>`).join('') || empty(loading ? 'Загрузка…' : 'Объекты за этот период не найдены.')}</div>
        ${num(data?.total)>PAGE_SIZE || entity.offset ? svPager('entity-page',entity.offset,num(data?.total)) : ''}
      </section>
    </div>`;
  }

  function eventsQueryString(extraLimit) {
    const f = eventsState.filter;
    const params = new URLSearchParams();
    if (f.alert_id) {
      params.set('alert_id', f.alert_id);
      if (f.linked) params.set('linked','1');
    }
    if (f.from) params.set('from',f.from);
    if (f.to) params.set('to',f.to);
    if (f.server_id) params.set('server_id', f.server_id);
    if (f.category) params.set('category', f.category);
    if (f.severity) params.set('severity', f.severity);
    if (f.src_ip) params.set('src_ip', f.src_ip);
    if (f.username) params.set('username', f.username);
    if (f.q) params.set('q', f.q);
    params.set('limit', String(extraLimit || PAGE_SIZE));
    params.set('offset', String(extraLimit ? 0 : f.offset));
    return params.toString();
  }

  function renderEvents(nodes, loadError) {
    const f = eventsState.filter;
    const nodeOptions = ['<option value="">Все ноды</option>']
      .concat(nodes.map((n) => `<option value="${Number(n.server_id)}" ${String(f.server_id) === String(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
    const catOptions = ['<option value="">Все категории</option>']
      .concat(Object.keys(CAT_LABEL).map((c) => `<option value="${c}" ${f.category === c ? 'selected' : ''}>${esc(CAT_LABEL[c])}</option>`)).join('');
    const sevOptions = ['<option value="">Любая критичность</option>']
      .concat(Object.keys(SEV_LABEL).map((s) => `<option value="${s}" ${f.severity === s ? 'selected' : ''}>${esc(SEV_LABEL[s])}</option>`)).join('');

    const advanced = [f.category, f.src_ip, f.username, f.from, f.to].filter(Boolean).length;
    const filterBar = `<div class="space-y-2">
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <input data-f="q" value="${esc(f.q)}" placeholder="Текст, процесс, IP, #инцидент" aria-label="Поиск событий" class="lg:col-span-2 ${INPUT_CLS}" />
        <select data-f="server_id" aria-label="Сервер" class="${INPUT_CLS}">${nodeOptions}</select>
        <select data-f="severity" aria-label="Критичность" class="${INPUT_CLS}">${sevOptions}</select>
      </div>
      ${disclosure(container, 'filters', advanced ? `Фильтры и экспорт · выбрано ${advanced}` : 'Фильтры и экспорт', `
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
          <select data-f="category" aria-label="Категория" class="${INPUT_CLS}">${catOptions}</select>
          <input data-f="src_ip" value="${esc(f.src_ip)}" placeholder="IP-адрес" aria-label="IP-адрес" class="${INPUT_CLS} font-mono" />
          <input data-f="username" value="${esc(f.username)}" placeholder="Пользователь" aria-label="Пользователь" class="${INPUT_CLS}" />
        </div>
        <div class="flex items-center gap-2 flex-wrap">
          <label class="sv-label">С, UTC <input data-f="from" type="datetime-local" value="${f.from ? utcStamp(f.from,'field') : ''}" class="${INPUT_CLS}" /></label>
          <label class="sv-label">По, UTC <input data-f="to" type="datetime-local" value="${f.to ? utcStamp(f.to,'field') : ''}" class="${INPUT_CLS}" /></label>
          <button type="button" data-events-reset class="${BTN}">Сбросить</button>
          <button type="button" data-export="json" class="${BTN}">${icon('download', 'h-4 w-4')}Экспорт JSON</button>
          <button type="button" data-export="csv" class="${BTN}">${icon('download', 'h-4 w-4')}Экспорт CSV</button>
        </div>
      `, advanced > 0)}
    </div>`;

    const rows = eventsState.events;
    const page = Math.floor(f.offset / PAGE_SIZE) + 1;
    const pages = Math.max(1, Math.ceil(eventsState.total / PAGE_SIZE));

    const rowHtml = (ev) => {
      const count = num(ev.count, 1);
      const mitre = ev.mitre || ev.mitre_technique || ev.technique || '';
      const cmd = ev.cmdline || '';
      return `<div role="button" tabindex="0" data-event-open="${Number(ev.id)}" class="w-full btn-press border border-line rounded-xl p-3 bg-card cursor-pointer" style="text-align:left;">
        <div class="flex items-center gap-2 flex-wrap">
          <span class="font-mono text-xs text-faint tabular-nums">${fmtTime(evTs(ev))}</span>
          ${sevBadge(ev.severity)}
          ${catBadge(ev.category)}
          ${svOrigin(ev)}
          <span class="text-xs text-muted">${esc(ev.server_name || nodeName(ev.server_id))}</span>
          ${count > 1 ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-brand-soft text-ink">×${count}</span>` : ''}
          ${mitre ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-warn-soft text-warn font-mono">${esc(mitre)}</span>` : ''}
          ${Array.isArray(ev.alert_ids) ? ev.alert_ids.map((aid) => `<button type="button" data-alert-events="${Number(aid)}" class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-info-soft text-info font-mono btn-press" title="Показать события инцидента #${Number(aid)}">#${Number(aid)}</button>`).join('') : ''}
        </div>
        <div class="mt-1.5 text-sm text-ink">${esc(ev.title || ev.summary || 'Событие')}</div>
        ${ev.summary && ev.title ? `<div class="mt-0.5 text-xs text-muted truncate">${esc(ev.summary)}</div>` : ''}
        <div class="mt-1.5 flex items-center gap-3 flex-wrap text-xs text-faint">
          ${ev.src_ip ? `<button type="button" data-filter-ip="${esc(ev.src_ip)}" class="font-mono text-info btn-press">${esc(ev.src_ip)}</button>` : ''}
          ${ev.username ? `<span>Пользователь: <span class="text-muted">${esc(ev.username)}</span></span>` : ''}
          ${ev.process_name ? `<span class="font-mono text-muted truncate" style="max-width:16rem;">${esc(ev.process_name)}</span>` : ''}
          ${cmd ? `<span class="font-mono truncate" style="max-width:20rem;">${esc(cmd)}</span>` : ''}
        </div>
      </div>`;
    };

    const list = rows.length === 0
      ? `<div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">${eventsState.loaded ? (f.alert_id && ![f.server_id, f.category, f.severity, f.src_ip, f.username, f.q, f.from, f.to, f.offset].some(Boolean) ? 'Связанные события больше не доступны' : 'События не найдены — измените фильтры') : 'Загрузка событий…'}</div>`
      : `<div class="space-y-2">${rows.map(rowHtml).join('')}</div>`;

    const pager = `<div class="flex items-center justify-between flex-wrap gap-2">
      <div class="text-xs text-muted">Всего: <span class="font-mono tabular-nums">${fmtNum(eventsState.total)}</span> · страница ${page} из ${pages}</div>
      <div class="flex items-center gap-2">
        <button type="button" data-events-prev class="${BTN}" ${f.offset <= 0 ? 'disabled' : ''}>Назад</button>
        <button type="button" data-events-next class="${BTN}" ${f.offset + PAGE_SIZE >= eventsState.total ? 'disabled' : ''}>Вперёд</button>
      </div>
    </div>`;

    const alertBanner = f.alert_id ? `<div class="flex items-center justify-between gap-2 flex-wrap rounded-xl border border-line bg-info-soft px-3.5 py-2.5 text-xs text-info">
      <div class="flex items-center gap-2 min-w-0">
        ${icon('alert', 'h-4 w-4 shrink-0')}
        <span class="truncate">События инцидента <span class="font-mono">#${esc(f.alert_id)}</span>${f.alert_label ? `: <strong class="text-ink font-medium">${esc(f.alert_label)}</strong>` : ''}</span>
      </div>
      <div class="flex items-center gap-3 shrink-0">
        <button type="button" data-open-case="${num(f.alert_id)}" class="text-ink underline btn-press">Вернуться к делу</button>
        <button type="button" data-nav="alerts" class="text-ink underline btn-press">К инцидентам</button>
        <button type="button" data-events-clear-alert class="text-ink underline btn-press">Показать все события</button>
      </div>
    </div>` : '';

    return `<div class="space-y-3">
      ${alertBanner}
      ${filterBar}
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${list}
      ${pager}
    </div>`;
  }

  return {
    eventsState, hunt, entity, eventsQueryString, queryHints, renderQueryHints,
    renderSearchModes, renderEventWorkspace, renderEntities, eventButtons, entityButton, svCaseRows,
  };
}
