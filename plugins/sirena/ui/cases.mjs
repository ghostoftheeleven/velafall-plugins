import {
  ALERT_STATUS_LABEL, BTN, BTN_BAD, BTN_PRIMARY, CAT_LABEL, catBadge, catLabel, disclosure, empty, esc,
  evTs, fmtNum, fmtTime, fmtTimeShort, help, icon, INPUT_CLS, isEvidence, isLinux, list, modalHeader,
  modalShell, num, ORIGINS, pill, SEV_LABEL, sevBadge, svBtn, svFacts, svField, svGroup, svOrigin,
  svPager, svTabs, utcStamp,
} from './components.mjs';

// These functions only use the loaded case, event and selection. Fetching
// evidence, cross-screen navigation and API mutations stay in the entrypoint.
function ruleEventIds(data) {
  if (data.alert?.is_manual) return [];
  const manual = new Set(list(data.events).filter(ev=>ev.link_source==='manual').map(ev=>num(ev.id)));
  return list(data.evidence?.event_ids).map(Number).filter(id=>!manual.has(id));
}

export function traceRows(m) {
  const {events=[],timeline=[]} = m.data;
  const byId = new Map(events.map(ev=>[Number(ev.id),ev]));
  const contributing = new Set(ruleEventIds(m.data));
  const entries = timeline.length ? timeline : events.map(ev=>({...ev,kind:'event'}));
  const rows = entries.map((row,index) => {
    const ev = row.kind==='event' ? byId.get(Number(row.id)) || row : null;
    const isReason = ev && contributing.has(Number(row.id));
    const planned = ev?.origin==='panel';
    const reason = ev?.context_note;
    const tag = isReason ? 'Основание' : planned ? 'Панель' : reason ? 'Контекст' :
      ({note:'Заметка',response:'Мера',audit:'Аудит',triage:'Диагностика'}[row.kind] || (ev?.link_source==='manual' ? 'Добавлено вручную' : 'Проверить'));
    const time = m.order==='ingest' ? ev?.ingested_at || row.ingested_at || row.ts : ev?.ts || row.ts;
    const type = isReason ? 'rule' : planned ? 'panel' : ev ? 'verify' : 'note';
    return {row,ev,type,tag,time,id:row.kind+'-'+(row.id ?? index),isReason};
  });
  return rows.sort((a,b)=>(Date.parse(a.time)||0)-(Date.parse(b.time)||0) || num(a.row.id)-num(b.row.id));
}

export function createCaseView({
  container, isAdmin, isBusy, nodeName, eventButtons, entityButton, svCaseRows,
}) {
  function renderTrace(m) {
    const a = m.data.alert;
    const evidence = m.data.evidence;
    const rows = traceRows(m);
    const total = num(m.data.total_events,m.data.events?.length || 0);
    const selected = rows.find(row=>row.id === m.traceId) || rows.find(row=>row.isReason) || rows[0];
    const pageSize = 25;
    const lastPage = Math.max(0,Math.floor((rows.length-1)/pageSize)*pageSize);
    const page = Math.min(lastPage,m.tracePage ?? Math.max(0,Math.floor(rows.indexOf(selected)/pageSize)*pageSize));
    const visible = rows.slice(page,page+pageSize);
    const current = visible.includes(selected) ? selected : visible[0];
    const group = svGroup(evidence?.group);
    const why = evidence?.reason || a.description || (a.is_manual ? 'Дело создал аналитик.' : '');
    const evidenceIds = ruleEventIds(m.data);
    const facts = svFacts([
      ['Правило',a.rule_id && [a.rule_id,evidence?.rule_version && 'v'+evidence.rule_version].filter(Boolean).join(' · '),true],
      ['Группа',group],['Основания',evidenceIds.length ? evidenceIds.map(id=>'#'+num(id)).join(', ') : '',true],
      ['Начало',evidence?.first_ts && utcStamp(evidence.first_ts),true],['Окончание',evidence?.last_ts && utcStamp(evidence.last_ts),true],
    ]);
    const explanation = `<div class="sv-stack sv-tight">
      <div class="sv-wrap">${sevBadge(a.severity)} ${svOrigin(a)}
        ${a.risk != null ? help('Риск · '+fmtNum(a.risk)) : ''}
        ${a.mitre_technique ? pill(a.mitre_technique,'info') : ''}
      </div>
      ${why ? `<div><h3 class="sv-title">${a.is_manual?'Основание для расследования':'Почему сработало правило'}</h3>
        <p class="mt-1 text-sm text-muted">${esc(why)}</p></div>` : ''}
      ${facts ? disclosure(container,'evidence-'+num(a.id),'Условия и данные правила',facts) : ''}
      ${evidence?.complete === false ? '<div class="sv-warning">Не все события правила доступны. Проверьте полноту источников.</div>' : ''}
      ${total>list(m.data.events).length ? `<div class="sv-warning">В карточке ${fmtNum(m.data.events.length)} из ${fmtNum(total)} событий.
        <button type="button" class="sv-link" data-alert-events="${num(a.id)}" data-linked="1">Открыть все события</button></div>` : ''}
    </div>`;
    const details = current ? traceDetail(current,m) : '';
    const note = `<div class="sv-stack sv-tight">
      <input data-cn="title" type="text" value="${esc(m.noteTitle || '')}" maxlength="140" placeholder="Заголовок заметки (необязательно)" class="${INPUT_CLS}" />
      <textarea data-cn="content" rows="3" maxlength="8000" aria-label="Текст заметки" placeholder="Наблюдения, гипотеза, результаты проверки…" class="${INPUT_CLS}">${esc(m.noteContent || '')}</textarea>
      <div class="sv-actions">
        <button type="button" data-case-add-note="${num(a.id)}" class="${BTN_PRIMARY}" ${isBusy('case-note') ? 'disabled' : ''}>Добавить заметку</button>
        ${isLinux(a) && isAdmin() ? `<button type="button" data-case-triage="${num(a.id)}" class="${BTN}" ${isBusy('case-triage') ? 'disabled' : ''}>${isBusy('case-triage') ? 'Сбор диагностики…' : 'Снять диагностику (Triage) с ноды'}</button>` : ''}
      </div>
    </div>`;
    return `<div class="sv-stack">${explanation}
      <div class="sv-between">
        <h3 class="sv-title">Хронология <span class="sv-note sv-data">UTC</span></h3>
        ${svTabs('case-order','Порядок событий',[['fact','По времени события'],['ingest','По времени приёма']],m.order)}
      </div>
      ${rows.length ? `<div>
        <ol class="sv-trace sv-scroll" data-sv-scroll="trace" aria-label="Хронология дела">
          ${visible.map(({row,ev,id,time,type,tag})=>`<li>
            <button type="button" data-sv="case-trace" data-value="${esc(id)}" data-type="${type}" aria-pressed="${id===current?.id}">
              <time title="${esc(utcStamp(time))}">${esc(utcStamp(time,'clock'))}</time>
              <span class="sv-track" aria-hidden="true"><span class="sv-mark"></span></span>
              <span><strong>${esc(row.title || ev?.event_type || 'Запись')}</strong>
                <span class="sv-caption">${esc([utcStamp(time,'date'),row.server_name,ev?.username || row.actor,ev?.event_type].filter(Boolean).join(' · '))}</span>
              </span>
              <span class="sv-tag">${esc(tag)}</span><span class="sv-arrow" aria-hidden="true"></span>
            </button></li>`).join('')}
        </ol>
        ${rows.length>pageSize ? svPager('case-trace-page',page,rows.length,pageSize) : ''}
      </div>${details}` : empty('Хронология пуста.')}
      ${disclosure(container,'case-note-'+num(a.id),isAdmin() && isLinux(a)?'Заметка и диагностика':'Добавить заметку аналитика',note)}
    </div>`;
  }

  function traceDetail(entry,m) {
    const {row,ev,isReason} = entry;
    const note = ev?.context_note || '';
    const start = ev?.ts || row.ts;
    const end = ev?.end_ts;
    const facts = svFacts([
      ['Время события',utcStamp(start),true],['Последний повтор',end && end!==start && num(ev.count)>1 ? utcStamp(end) : null,true],
      ['Время приёма',ev ? ev.ingested_at ? utcStamp(ev.ingested_at) : 'Нет данных' : '',true],
      ['Количество',num(ev?.count)>1 ? fmtNum(ev.count) : null,true],
      ['Событие',ev?.id ? '#'+ev.id : null,true],['Автор',row.actor],
      ['Основание',isReason ? m.data.evidence?.reason : null],
      ['Контекст',note],['Техника MITRE',ev?.mitre_technique,true],
      ['Код страны',ev?.country],['ASN',ev?.asn,true],['Субъект',ev?.actor_key,true],['Объект',ev?.entity_id,true],
    ]);
    const summary = ev?.summary || row.summary;
    const links = ev ? eventButtons(ev,m.id) : '';
    return `<div class="sv-trace-detail sv-stack sv-tight" aria-live="polite">
      <h3 class="sv-title">${esc(row.title || 'Сведения о событии')}</h3>
      ${summary ? `<div class="sv-note" style="white-space:pre-wrap">${esc(summary)}</div>` : ''}
      ${facts}
      ${ev && !ev.ingested_at ? help('Коллектор не передал отдельную метку времени. При сортировке используется имеющаяся дата.') : ''}
      ${links ? `<div class="sv-actions">${links}</div>` : ''}
      ${ev ? svBtn('case-hunt','Найти события за ±1 час',ev.id,'sv-link') : ''}
    </div>`;
  }

  function renderCaseRelations(m) {
    const related = list(m.data.related_alerts);
    return `<div class="sv-stack">
      <div><h3 class="sv-title">Связанные инциденты</h3>
        ${help('Связь объединяет контекст. Статусы, события и меры каждого инцидента сохраняются отдельно.')}</div>
      ${related.length ? svCaseRows(related,true) : empty('Инциденты пока не связаны.')}
      <div class="sv-wrap">
        ${svField('case-relatedId','Номер инцидента',m.relatedId || '',null,'type="number" min="1" step="1"')}
        <div style="align-self:end">${svBtn('case-link-related','Связать','',BTN_PRIMARY,isBusy('case-related'))}</div>
      </div>
      ${svBtn('case-related-load','Выбрать из недавних','','sv-link',isBusy('case-recent'))}
      ${m.recent ? `<div class="sv-list sv-scroll">${m.recent.filter(a=>a.id!==m.id && !related.some(other=>other.id===a.id)).map(a=>
        svBtn('case-link-related','#'+a.id+' · '+a.title,a.id,'sv-link',isBusy('case-related'))).join('') || empty('Нет других недавних инцидентов.')}</div>` : ''}
    </div>`;
  }

  function caseMarkdown(data) {
    // Заголовки и журналы могут содержать разметку. В отчёте это обычный текст.
    const plain = value => String(value ?? '')
      .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
      .replace(/[\\`*_[\]~|#]/g,'\\$&').replace(/\r?\n/g,'\n  ');
    const a = data.alert;
    const evidence = data.evidence || {};
    const events = list(data.events);
    const total = num(data.total_events,events.length);
    const ids = new Set(ruleEventIds(data));
    const title = `# Дело #${num(a.id)} · ${plain(a.title)}`;
    const status = ALERT_STATUS_LABEL[a.status] || a.status;
    const severity = SEV_LABEL[a.severity] || a.severity;
    const lines = [
      title,'',`${plain(status)} · ${plain(severity)} · ${plain(a.server_name || nodeName(a.server_id))}`,
      '',`Карточка на ${utcStamp(Date.now())}. Загружено событий ${events.length} из ${total}.`,
    ];
    if (total>events.length || evidence.complete===false) {
      lines.push('','**История в отчёте неполная.** Сверьте события с исходными журналами.');
    }
    const add = (heading,body) => {
      if (body) lines.push('','## '+heading,'',body);
    };
    add('Основание',[
      !a.is_manual && a.rule_id ? plain(a.rule_id)+(evidence.rule_version?' · v'+num(evidence.rule_version):'') : '',
      plain(evidence.reason || a.description),plain(svGroup(evidence.group)),
      ids.size ? 'События правила · '+[...ids].map(id=>'#'+id).join(', ') : '',
    ].filter(Boolean).join('\n\n'));
    add('Гипотеза',plain(a.hypothesis));
    add('Выводы',plain(a.resolution_note));
    add('Связанные дела',list(data.related_alerts).map(row=>`- #${num(row.id)} · ${plain(row.title)}`).join('\n'));
    add('Связанные события',events.toSorted((x,y)=>Date.parse(x.ts)-Date.parse(y.ts)).map(ev=>{
      const source = ids.has(num(ev.id)) ? 'основание' : ev.link_source==='manual' ? 'добавлено вручную' : 'контекст';
      const meta = [ev.server_name,ev.src_ip,ev.username,ev.process_name,ev.file_path].filter(Boolean).map(plain);
      return [
        `- #${num(ev.id)} · ${utcStamp(ev.ts)} · ${source} · ${plain(ev.title || ev.event_type)}`,
        ev.ingested_at ? 'Принято '+utcStamp(ev.ingested_at) : '',
        meta.join(' · '),plain(ev.summary),plain(ev.context_note),
      ].filter(Boolean).join('  \n  ');
    }).join('\n'));
    add('Заметки и диагностика',list(data.notes).map(n=>
      `### ${plain(n.title || 'Заметка')} · ${plain(n.actor)} · ${utcStamp(n.created_at)}\n\n${plain(n.content)}`).join('\n\n'));
    add('Принятые меры',list(data.responses).map(row=>
      `- ${utcStamp(row.created_at)} · ${plain(row.actor)} · ${plain(row.action)}`).join('\n'));
    return lines.join('\n')+'\n';
  }

  function renderCaseExport(m) {
    const id = m.id;
    return `<div class="sv-stack">
      <div><h3 class="sv-title">Переносимое дело .sirena</h3>
        ${help('Полная выгрузка связанных событий из базы, заметок, хронологии и сведений о срабатывании. Чувствительные поля скрываются.')}</div>
      <div class="sv-wrap">
        ${svBtn('case-package',isBusy('package')?'Подготовка…':'Скачать .sirena',id,BTN_PRIMARY,isBusy('package'))}
        ${isAdmin() ? svBtn('sources','Открыть архив','package') : ''}
      </div>
      ${help('Для просмотра без подключения к панели откройте файл из папки с автономным инструментом командой')}
      <code class="sv-snippet">node standalone.mjs open case.sirena</code>
      <hr class="sv-divider">
      <div><h3 class="sv-title">Отчёт по карточке</h3>
        ${help('В отчёт входят только загруженные в карточку данные. Событий '+fmtNum(list(m.data.events).length)+' из '+fmtNum(m.data.total_events ?? list(m.data.events).length)+'.')}</div>
      <div class="sv-wrap">
        <button type="button" data-case-export="${id}" data-case-export-fmt="md" class="${BTN}">${icon('download','h-4 w-4')}Отчёт MD</button>
        <button type="button" data-case-export="${id}" data-case-export-fmt="json" class="${BTN}">JSON</button>
      </div>
    </div>`;
  }

  function renderEventCaseLinks(ev, choice, caseId) {
    if (!isEvidence(ev) || !ev.id) return '';
    const links = list(ev.alert_ids).map(id => `<button class="sv-quick" type="button" data-open-case="${num(id)}">Дело #${num(id)}</button>`).join('');
    return `<div class="sv-stack sv-tight">
      <div class="sv-actions">${eventButtons(ev,caseId)}${links}</div>
      <div class="sv-wrap">
        ${svBtn('case-choose','Добавить в дело',ev.id,BTN_PRIMARY,choice?.loading)}
        ${isLinux(ev)?`<button type="button" data-ev-to-case="${num(ev.id)}" class="${BTN}">Новое расследование</button>`:''}
      </div>
      ${choice ? `<div class="sv-panel sv-stack sv-tight">
        <div class="sv-wrap">
          <label class="sv-label">Номер дела<input type="number" min="1" data-case-number class="${INPUT_CLS}" value="${caseId?num(caseId):''}"/></label>
          <div style="align-self:end">${svBtn('case-attach','Привязать','',BTN_PRIMARY,isBusy('case-attach'))}</div>
        </div>
        <div class="sv-list sv-scroll">${choice.loading ? help('Загрузка…') : choice.items.filter(a=>!list(ev.alert_ids).includes(a.id)).map(a=>
          svBtn('case-attach','#'+a.id+' · '+a.title,a.id,'sv-link',isBusy('case-attach'))).join('') || help('Нет доступных дел в последней выборке.')}</div>
      </div>` : ''}
    </div>`;
  }

  function renderCaseDetailModal(m, readOnly) {
    if (!m) return '';
    if (m.loading || !m.data) {
      return modalShell(`${modalHeader(`Расследование #${m.id}`, 'Загрузка карточки…')}<div class="p-6 text-sm text-muted">Загрузка данных инцидента…</div>`, { maxWidth: '58rem' });
    }
    const a = {...m.data.alert,...m.draft};
    const iocs = { ips: [], nodes: [], users: [], processes: [], files: [], ...m.data.iocs };
    const linked = Array.isArray(m.data.events) ? m.data.events : [];
    const timeline = list(m.data.timeline);
    const suggested = list(m.data.suggested_events).filter(isEvidence);

    const tabBtn = (id, label) => {
      const act = m.tab === id;
      return `<button type="button" data-case-tab="${id}" aria-pressed="${act}" class="min-h-10 rounded-lg px-3 text-xs btn-press ${act ? 'bg-brand text-on-accent font-bold' : 'border border-line bg-soft text-muted'}">${esc(label)}</button>`;
    };

    const statusOptions = Object.keys(ALERT_STATUS_LABEL).map((s) => `<option value="${s}" ${a.status === s ? 'selected' : ''}>${esc(ALERT_STATUS_LABEL[s])}</option>`).join('');
    const sevOptions = Object.keys(SEV_LABEL).map((s) => `<option value="${s}" ${a.severity === s ? 'selected' : ''}>${esc(SEV_LABEL[s])}</option>`).join('');

    let tabBody = '';
    if (m.tab === 'timeline') {
      tabBody = renderTrace(m);
    } else if (m.tab === 'related') {
      tabBody = renderCaseRelations(m);
    } else if (m.tab === 'export') {
      tabBody = renderCaseExport(m);
    } else if (m.tab === 'events') {
      const renderEventPickRow = (ev, checked) => `<label class="flex items-start gap-2 bg-paper border border-line rounded-xl p-2.5 cursor-pointer">
        <input type="checkbox" data-case-pick-ev="${Number(ev.id)}" ${checked ? 'checked' : ''} class="mt-1 w-4 h-4 shrink-0" />
        <div class="min-w-0 flex-1">
          <div class="flex items-center gap-2 flex-wrap">
            ${sevBadge(ev.severity)}
            ${catBadge(ev.category)}
            <span class="text-xs font-medium text-ink">${esc(ev.title || ev.event_type)}</span>
            <span class="font-mono text-xs text-faint">${fmtTimeShort(ev.ts)}</span>
          </div>
          <div class="text-xs text-faint mt-0.5 truncate">${esc(ev.server_name || nodeName(ev.server_id))}${ev.src_ip ? ` · ${esc(ev.src_ip)}` : ''}${ev.summary ? ` · ${esc(ev.summary)}` : ''}</div>
        </div>
      </label>`;

      const candidateList = m.searchDone ? m.searchResults : suggested;
      const caseCatOptions = ['<option value="">Все категории</option>']
        .concat(Object.keys(CAT_LABEL).map((c) => `<option value="${c}" ${m.searchCategory === c ? 'selected' : ''}>${esc(CAT_LABEL[c])}</option>`)).join('');
      tabBody = `<div class="space-y-4">
        <div class="space-y-2">
          <div class="flex items-center justify-between gap-2 flex-wrap">
            <div class="text-xs font-semibold text-ink">Привязанные события (${fmtNum(linked.length)}) · тег <span class="font-mono text-info">#${Number(a.id)}</span></div>
            <button type="button" data-alert-events="${Number(a.id)}" data-linked="1" class="${BTN}">${icon('eye', 'h-4 w-4')}Открыть в ленте</button>
          </div>
          ${linked.length === 0 ? '<div class="text-xs text-faint">Событий пока нет</div>' : `<div class="space-y-1.5 sv-scroll" data-sv-scroll="case-events">${linked.map((ev) => `<div class="bg-paper border border-line rounded-xl p-2.5 flex items-center justify-between gap-2 flex-wrap">
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-2 flex-wrap">
                ${sevBadge(ev.severity)}
                ${catBadge(ev.category)}
                <span class="text-xs font-medium text-ink">${esc(ev.title || ev.event_type)}</span>
                <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs bg-soft text-faint">${ev.link_source === 'manual' ? 'вручную' : 'авто'}</span>
                <span class="font-mono text-xs text-faint">${fmtTimeShort(ev.ts)}</span>
              </div>
              <div class="text-xs text-faint mt-0.5 truncate">${esc(ev.server_name || nodeName(ev.server_id))}${ev.src_ip ? ` · ${esc(ev.src_ip)}` : ''}${ev.summary ? ` · ${esc(ev.summary)}` : ''}</div>
            </div>
            ${readOnly ? '' : `<button type="button" data-case-unlink-ev="${Number(ev.id)}" data-case-id="${Number(a.id)}" class="${BTN}">Отвязать</button>`}
          </div>`).join('')}</div>`}
        </div>
        ${readOnly ? '' : `<div class="border-t border-line pt-3 space-y-2">
          <div class="text-xs font-semibold text-ink">Добавить связанные события в карточку</div>
          ${isAdmin() ? '' : help('Поиск оператора ограничен часом до и после события.')}
          ${m.searchDone && m.searchTruncated ? help('Проверены 50 последних совпадений. Уточните фильтр или откройте «Поиск → Запрос».') : ''}
          <div class="flex items-center gap-2 flex-wrap">
            <input data-case-ev-search type="text" value="${esc(m.searchQ)}" placeholder="Текст, IP, процесс, пользователь, #инцидент…" class="${INPUT_CLS} flex-1 min-w-44" />
            <select data-case-ev-cat class="${INPUT_CLS}" style="width:auto;min-width:10rem;">${caseCatOptions}</select>
            <button type="button" data-case-ev-find="${Number(a.id)}" class="${BTN}">Найти</button>
            ${a.src_ip ? `<button type="button" data-case-ev-preset="ip" data-case-id="${Number(a.id)}" class="${BTN}">Тот же IP</button>` : ''}
            <button type="button" data-case-ev-preset="node" data-case-id="${Number(a.id)}" class="${BTN}">Та же нода</button>
            <button type="button" data-case-ev-preset="window" data-case-id="${Number(a.id)}" class="${BTN}">±1 час</button>
            ${m.searchDone ? `<button type="button" data-case-ev-reset="1" class="${BTN}">Сбросить</button>` : ''}
          </div>
          <div class="text-xs text-faint">${m.searchDone ? `Найдено непривязанных: ${fmtNum(m.searchResults.length)}` : `Умные подсказки рядом по времени/IP (${fmtNum(suggested.length)})`}</div>
          ${candidateList.length === 0 ? `<div class="text-xs text-faint">${m.searchDone ? 'По заданным фильтрам непривязанных событий не найдено' : 'Подходящих непривязанных событий не найдено'}</div>` : `<div class="space-y-1.5" style="max-height:14rem;overflow:auto;">${candidateList.map((ev) => renderEventPickRow(ev, m.selectedEventIds.has(Number(ev.id)))).join('')}</div>`}
          <button type="button" data-case-link-selected="${Number(a.id)}" class="${BTN_PRIMARY}" ${m.selectedEventIds.size === 0 || isBusy('case-link') ? 'disabled' : ''}>Привязать выбранные (${fmtNum(m.selectedEventIds.size)})</button>
        </div>`}
      </div>`;
    } else {
      tabBody = `<div class="space-y-3">
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div class="bg-paper border border-line rounded-xl p-3 space-y-2">
            <div class="text-xs font-semibold text-ink">IP-адреса (${fmtNum(iocs.ips.length)})</div>
            ${iocs.ips.length === 0 ? '<div class="text-xs text-faint">—</div>' : iocs.ips.map((x) => `<div class="flex items-center justify-between gap-2 flex-wrap">
              <button type="button" data-pivot-ip="${esc(x.ip)}" class="font-mono text-xs text-info btn-press">${esc(x.ip)}</button>
              ${!isAdmin() || !isLinux(a) ? '' : `<div class="flex items-center gap-1">
                ${x.blocked_on_node ? '<span class="text-xs text-bad">заблокирован</span>' : `<button type="button" data-block-ip="${esc(x.ip)}" data-block-server="${Number(a.server_id)}" class="${BTN_BAD}">Бан</button>`}
                <button type="button" data-global-ban-ip="${esc(x.ip)}" class="${BTN_BAD}">Глобально</button>
              </div>`}
            </div>`).join('')}
          </div>
          <div class="bg-paper border border-line rounded-xl p-3 space-y-1.5 text-xs">
            <div class="font-semibold text-ink">Ноды, пользователи и процессы</div>
            <div class="sv-wrap">
              ${iocs.nodes.map(n => entityButton('host',n.server_id,n.name,a.id)).join('')}
              ${iocs.users.map(user=>entityButton('user',user,'',a.id)).join('')}
              ${iocs.processes.map(process=>entityButton('process',process,'',a.id)).join('')}
              ${iocs.files.map(file=>entityButton('file',file,'',a.id)).join('')}
            </div>
          </div>
        </div>
        ${readOnly ? '' : `<fieldset class="bg-paper border border-line rounded-xl p-3 space-y-2" ${isBusy('case-save')?'disabled':''}>
          <div class="text-xs font-semibold text-ink">Редактирование карточки расследования</div>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <label class="space-y-1 block"><span class="text-xs text-faint">Заголовок</span><input data-ce="title" type="text" maxlength="200" value="${esc(a.title || '')}" class="${INPUT_CLS}" /></label>
            <label class="space-y-1 block"><span class="text-xs text-faint">Теги (через запятую)</span><input data-ce="tags" type="text" value="${esc(m.draft.tagsText ?? (a.tags || []).join(', '))}" placeholder="ssh, lateral, verified" class="${INPUT_CLS}" /></label>
            <label class="space-y-1 block"><span class="text-xs text-faint">Статус</span><select data-ce="status" class="${INPUT_CLS}">${statusOptions}</select></label>
            <label class="space-y-1 block"><span class="text-xs text-faint">Критичность</span><select data-ce="severity" class="${INPUT_CLS}">${sevOptions}</select></label>
          </div>
          <label class="space-y-1 block"><span class="text-xs text-faint">Гипотеза расследования</span><textarea data-ce="hypothesis" rows="2" maxlength="2000" class="${INPUT_CLS}">${esc(a.hypothesis || '')}</textarea></label>
          <label class="space-y-1 block"><span class="text-xs text-faint">Итог / выводы</span><textarea data-ce="resolution_note" rows="2" maxlength="2000" class="${INPUT_CLS}">${esc(a.resolution_note || '')}</textarea></label>
          <button type="button" data-case-save="${Number(a.id)}" class="${BTN_PRIMARY}" ${isBusy('case-save') ? 'disabled' : ''}>Сохранить карточку</button>
        </fieldset>`}
      </div>`;
    }

    return modalShell(`
      ${modalHeader(`Дело #${a.id} · ${m.data.alert.title}`, `${a.server_name || nodeName(a.server_id)} · ${ALERT_STATUS_LABEL[m.data.alert.status] || m.data.alert.status} · ${fmtTimeShort(a.first_seen_at)}`)}
      <div class="p-5 space-y-4 sv-area" style="overflow-y:auto;">
        <div class="sv-wrap">
          ${tabBtn('timeline', `Хронология (${fmtNum(timeline.length)})`)}
          ${tabBtn('events', `События (${fmtNum(m.data.total_events ?? linked.length)})`)}
          ${tabBtn('related', `Связи (${fmtNum(list(m.data.related_alerts).length)})`)}
          ${tabBtn('iocs', 'Карточка и IOC')}
          ${tabBtn('export', 'Выгрузить')}
        </div>
        ${tabBody}
      </div>
    `, { maxWidth: '58rem' });
  }

  function renderNewCaseModal(m, nodes) {
    if (!m) return '';
    const nodeOptions = nodes.map((n) => `<option value="${Number(n.server_id)}" ${Number(m.server_id) === Number(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`).join('');
    const sevOptions = Object.keys(SEV_LABEL).map((s) => `<option value="${s}" ${(m.severity || 'medium') === s ? 'selected' : ''}>${esc(SEV_LABEL[s])}</option>`).join('');
    return modalShell(`
      ${modalHeader('Новое расследование', 'Ручное создание карточки инцидента в Сирене')}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        <label class="space-y-1 block"><span class="text-xs text-muted">Заголовок *</span><input data-nc="title" type="text" maxlength="200" value="${esc(m.title || '')}" placeholder="Например: Подозрительный порт 4444 на ноде" class="${INPUT_CLS}" /></label>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label class="space-y-1 block"><span class="text-xs text-muted">Нода *</span><select data-nc="server_id" class="${INPUT_CLS}">${nodeOptions}</select></label>
          <label class="space-y-1 block"><span class="text-xs text-muted">Критичность</span><select data-nc="severity" class="${INPUT_CLS}">${sevOptions}</select></label>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label class="space-y-1 block"><span class="text-xs text-muted">IP-адрес (необязательно)</span><input data-nc="src_ip" type="text" value="${esc(m.src_ip || '')}" placeholder="203.0.113.10" class="${INPUT_CLS} font-mono" /></label>
          <label class="space-y-1 block"><span class="text-xs text-muted">Теги (через запятую)</span><input data-nc="tags" type="text" value="${esc(m.tags || '')}" placeholder="ports, triage" class="${INPUT_CLS}" /></label>
        </div>
        <label class="space-y-1 block"><span class="text-xs text-muted">Описание</span><textarea data-nc="description" rows="2" maxlength="2000" class="${INPUT_CLS}">${esc(m.description || '')}</textarea></label>
        <label class="space-y-1 block"><span class="text-xs text-muted">Начальная гипотеза</span><textarea data-nc="hypothesis" rows="2" maxlength="2000" class="${INPUT_CLS}">${esc(m.hypothesis || '')}</textarea></label>
        <div class="flex items-center justify-end gap-2 pt-2 border-t border-line">
          <button type="button" data-close-modal class="${BTN}">Отмена</button>
          <button type="button" data-create-case-submit class="${BTN_PRIMARY}" ${isBusy('create-case') ? 'disabled' : ''}>Создать расследование</button>
        </div>
      </div>
    `, { maxWidth: '40rem' });
  }

  function renderEventModal(ev, choice, caseId) {
    if (!ev) return '';
    const details = (() => {
      try {
        const raw = ev.details_json;
        const obj = typeof raw === 'string' ? JSON.parse(raw) : raw;
        return obj && typeof obj === 'object' ? obj : null;
      } catch { return null; }
    })();
    const field = (label, value, mono = true) => value == null || value === '' ? '' : `<div>
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="${mono ? 'font-mono ' : ''}text-sm text-ink break-all">${esc(String(value))}</div>
    </div>`;
    const conn = ev.src_ip && (ev.dst_ip || ev.dst_port)
      ? `${ev.src_ip}${ev.src_port ? `:${ev.src_port}` : ''} → ${ev.dst_ip || ''}${ev.dst_port ? `:${ev.dst_port}` : ''}`
      : '';
    const mitre = [ev.mitre_tactic, ev.mitre_technique || ev.mitre].filter(Boolean).join(' · ');
    const resp = [];
    if (isAdmin() && isLinux(ev)) {
      if (ev.src_ip) {
        resp.push(`<button type="button" data-ev-block-node="${esc(ev.src_ip)}" data-ev-server="${Number(ev.server_id)}" class="${BTN_BAD}">Заблокировать IP на ноде</button>`);
        resp.push(`<button type="button" data-ev-block-all="${esc(ev.src_ip)}" class="${BTN_BAD}">Заблокировать на всех нодах</button>`);
        resp.push(`<button type="button" data-ev-kill-ssh="${esc(ev.src_ip)}" data-ev-server="${Number(ev.server_id)}" class="${BTN}">Завершить SSH-сессии IP</button>`);
      }
      if (num(ev.pid) > 1) {
        resp.push(`<button type="button" data-ev-kill-pid="${num(ev.pid)}" data-ev-server="${Number(ev.server_id)}" class="${BTN_BAD}">Завершить процесс (PID ${num(ev.pid)})</button>`);
      }
      resp.push(`<button type="button" data-ev-exclude="${Number(ev.id)}" class="${BTN}">В исключения</button>`);
    }
    if (isAdmin() && isLinux(ev) && ev.src_ip) {
      resp.push(`<button type="button" data-pivot-ip="${esc(ev.src_ip)}" class="${BTN}">Сводка IP</button>`);
      resp.push(`<button type="button" data-ev-filter-ip="${esc(ev.src_ip)}" class="${BTN}">Фильтровать по IP</button>`);
    }

    return modalShell(`
      ${modalHeader(ev.title || 'Событие', [catLabel(ev.category),ev.server_name || (ev.server_id ? nodeName(ev.server_id) : ''),fmtTime(evTs(ev))].filter(Boolean).join(' · '))}
      <div class="p-5 space-y-4 overflow-x-auto" style="overflow-y:auto;">
        <div class="flex items-center gap-2 flex-wrap">
          ${sevBadge(ev.severity)}
          ${catBadge(ev.category)} ${svOrigin(ev)}
          ${num(ev.count, 1) > 1 ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-brand-soft text-ink">×${num(ev.count)} повторов</span>` : ''}
        </div>
        ${isAdmin() && ev.summary ? `<div class="text-sm text-muted">${esc(ev.summary)}</div>` : ''}
        ${!isEvidence(ev) ? '<div class="sv-warning">Только просмотр. Эта запись не участвует в реагировании и расследованиях.</div>' : ''}
        ${svFacts([['Тип',ev.event_type,true],['Время события',utcStamp(evTs(ev)),true],
          ['Исходный источник',ev.source_origin && ev.source_origin!==ev.origin ? ORIGINS[ev.source_origin] || ev.source_origin : ''],
          ['Конец серии',ev.end_ts && ev.end_ts!==ev.ts && num(ev.count)>1 ? utcStamp(ev.end_ts) : '',true],
          ['Принято',ev.ingested_at ? utcStamp(ev.ingested_at) : '',true],
          ['IP источника',ev.src_ip,true],['Страна',ev.country],['ASN',ev.asn,true],['Субъект',ev.actor_key,true],['Объект',ev.entity_id,true],['Контекст',ev.context_note]])}
        ${renderEventCaseLinks(ev, choice, caseId)}
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          ${field('Пользователь', ev.username)}
          ${field('Процесс', ev.process_name)}
          ${field('PID', ev.pid)}
          ${field('Файл', ev.file_path)}
          ${field('Соединение', conn)}
          ${field('MITRE ATT&CK', mitre)}
        </div>
        ${isAdmin() && ev.cmdline ? `<div>
          <div class="text-xs text-faint">Командная строка</div>
          <pre class="mt-1 font-mono text-xs text-ink bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;">${esc(ev.cmdline)}</pre>
        </div>` : ''}
        ${isAdmin() && details ? `<div>
          <div class="text-xs text-faint">Детали</div>
          <pre class="mt-1 font-mono text-xs text-ink bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;">${esc(JSON.stringify(details, null, 2))}</pre>
        </div>` : ''}
        ${isAdmin() && (ev.raw_log || ev.raw) ? `<div>
          <div class="text-xs text-faint">Сырой журнал</div>
          <pre class="mt-1 font-mono text-xs text-muted bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;max-height:12rem;overflow:auto;">${esc(ev.raw_log || ev.raw)}</pre>
        </div>` : ''}
        ${resp.length ? disclosure(container, 'event-response', 'Реагирование и исключения', `<div class="sv-wrap">${resp.join('')}</div>`) : ''}
      </div>
    `, { maxWidth: '46rem' });
  }

  return { caseMarkdown, renderCaseDetailModal, renderNewCaseModal, renderEventModal };
}
