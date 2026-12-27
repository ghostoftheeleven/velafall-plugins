import {
  ALERT_STATUS_LABEL, BTN, BTN_BAD, BTN_PRIMARY, CAT_LABEL, collectorHelp, disclosure, empty,
  errorNotice, esc, fmtBytes, fmtNum, fmtTime, help, list, num, PAGE_SIZE, rowsOf, sevBadge, svBtn,
  svFacts, svField, svPager, svTabs, svText, utcStamp,
} from './components.mjs';

export const ARCHIVE_BATCH = 500;

export function importSize(text) {
  const lines = text ? text.split(/\r?\n/).filter(line=>line.trim()).length : 0;
  return fmtBytes(new TextEncoder().encode(text).length)+' · строк '+fmtNum(lines);
}

// File reads and network writes belong to the SDK entrypoint. This view
// holds the import draft, current policy and the active archive page.
export function createSourceView({ container, render, isBusy }) {
  const sources = {
    view:'quality', data:null, archives:null, policy:null, inspection:null, error:'', result:null,
    archivePage:0, archiveOffset:0, archiveTotal:0, archiveRequest:0,
    importer:{name:'',format:'jsonl',text:'',mapping:''}, fileName:'',
  };

  function renderSourceDiagnostics(data) {
    const nodes = list(data.nodes);
    const delivery = data.notifications || {};
    const panel = data.panel;
    const run = data.detection;
    const recheck = data.recheck;
    const states = {
      running:'Работает',ok:'Доступен',active:'Подключён',healthy:'В норме',ready:'Готов',
      not_installed:'Нет коллектора',stopped:'Остановлен',error:'Ошибка',unknown:'Нет данных',
      disabled:'Выключен',off:'Выключен',degraded:'Неполные данные',missing:'Не найден',stale:'Данные устарели',
      unavailable:'Недоступен',idle:'Нет новых событий',lagging:'Отстаёт',denied:'Нет доступа',empty:'Нет записей',
      limited:'Действуют ограничения',sampled:'Выборочный сбор',
    };
    const storage = data.storage || {};
    const gapCount = nodes.reduce((n,node)=>n+num(node.gap_count),num(panel?.gap_count));
    const number = value => value == null ? '—' : fmtNum(value);
    const stateLabel = state => Object.hasOwn(states,state) ? states[state] : state || 'Нет данных';
    const nodeList = nodes.map(node=>{
      const errors = num(node.write_errors) + num(node.parse_errors);
      const paused = num(node.degraded_until)>Date.now();
      const issues = num(node.gap_count) || num(node.dropped) || errors || num(node.throttled);
      const lag = node.lag_seconds==null ? 'Нет замера' : number(node.lag_seconds)+' с';
      const diagnostics = svFacts([
        ['Последнее событие',node.last_data_at ? utcStamp(node.last_data_at) : '',true],
        ['Последняя синхронизация',node.last_sync_at ? utcStamp(node.last_sync_at) : 'Нет данных',true],
        ['Диапазон в буфере',number(node.oldest_id)+' — '+number(node.latest_id),true],
        ['Принято до записи',number(node.last_cursor),true],
        ['Буфер',fmtBytes(node.buffer_bytes),true],
        ['Разрывы',number(node.gap_count),true],['Отброшено',number(node.dropped),true],
        ['Ошибки записи',number(node.write_errors),true],['Ошибки разбора',number(node.parse_errors),true],
        ['Ограничено',number(node.throttled),true],
        ['Ошибок SSH без адреса при перегрузке',number(node.reduced_ssh),true],
      ]);
      const streams = Object.entries(node.sources || {});
      return `<article class="sv-stack sv-tight">
        <div class="sv-between">
          <div class="sv-wrap">
            <span class="sv-mark ${issues || paused || ['error','stopped','lagging','stale'].includes(node.status)?'text-warn':node.status==='running'?'text-ok':'text-muted'}" aria-hidden="true"></span>
            <strong>${esc(node.name || '#'+node.server_id)}</strong> ${help(stateLabel(node.status))}
          </div>
          <div class="sv-wrap">${help('Задержка · '+lag)}${svBtn('source-events','События',node.server_id,'sv-link')}</div>
        </div>
        ${node.last_error ? errorNotice(node.last_error) : ''}
        ${node.partial ? '<div class="sv-warning">Синхронизирована только часть буфера.</div>' : ''}
        ${paused ? `<div class="sv-warning">Данные неполны. Новые автоматические блокировки SSH приостановлены до ${esc(utcStamp(node.degraded_until))}.</div>` : ''}
        ${num(node.reduced_ssh) ? `<div class="sv-note">При перегрузке часть ошибок SSH сохранена суммарно без IP и логина. Всего таких попыток за время наблюдения · ${number(node.reduced_ssh)}.</div>` : ''}
        ${issues ? `<div class="sv-warning">Разрывов · ${number(node.gap_count)}  /  отброшено · ${number(node.dropped)}  /  ошибок · ${number(errors)}  /  ограничено · ${number(node.throttled)}</div>` : ''}
        ${disclosure(container,'source-info-'+num(node.server_id),'Диагностика и каналы · '+streams.length,`
          <div class="sv-pair">
            ${diagnostics}
            <div class="sv-list">${streams.map(([name,stream])=>`<div class="sv-line"><div class="sv-grow">
              <strong>${esc(name)}</strong> ${help(stateLabel(stream?.state))}
              ${help(stream?.last_event_at ? 'Последняя запись · '+utcStamp(stream.last_event_at) : 'Нет даты последнего события')}
            </div></div>`).join('') || help('Коллектор не сообщил состояние отдельных каналов.')}</div>
          </div>`)}
      </article>`;
    });
    return `<div class="sv-stack">
      <div class="sv-aside">
        <section class="sv-panel sv-stack">
          <div class="sv-between"><h3 class="sv-title">Состояние сбора · ${fmtNum(nodes.length)}</h3>
            <button type="button" class="sv-link" data-nav="nodes">Серверы и агенты →</button></div>
          ${gapCount ? `<div role="status" class="sv-warning">Обнаружены разрывы · ${fmtNum(gapCount)}. Для части периода события могут отсутствовать.</div>` : ''}
          ${nodeList.join('<hr class="sv-divider">') || help('Нет данных об установленных коллекторах.')}
          ${collectorHelp(container)}
          ${panel?`<hr class="sv-divider"><h3 class="sv-title">Журнал панели</h3>
            ${svFacts([['Последняя запись',number(panel.cursor),true],['Разрывы',number(panel.gap_count),true],
              ['Синхронизация',panel.last_sync_at?utcStamp(panel.last_sync_at):'Нет данных',true]])}`:''}
        </section>
        <div class="sv-stack">
          <section class="sv-panel sv-stack sv-tight">
            <h3 class="sv-title">Проверка правил</h3>
            ${data.profile_full ? '<div class="sv-warning">Достигнут лимит профилей. Для новых объектов анализ поведения может быть неполным.</div>' : ''}
            ${data.profile_sampled ? '<div class="sv-warning">За сутки достигнут предел новых значений профиля на одной из нод. События доступны в журнале.</div>' : ''}
            ${data.behavior_incomplete ? '<div class="sv-warning">За последние сутки расчёт риска достиг лимита. Проверьте сигналы вручную в разделе «Объекты».</div>' : ''}
            ${run?.truncated ? '<div class="sv-warning">Анализ выполнен частично. Часть событий могла остаться без проверки.</div>' : ''}
            ${recheck?.pending ? `<div role="status" class="sv-warning">Ожидают повторной проверки в фоне · ${number(recheck.pending)}</div>` : ''}
            ${recheck && (recheck.completed || recheck.failed) ? svFacts([
              ['Перепроверено пакетов',number(recheck.completed),true],
              ['Новых инцидентов при повторе',number(recheck.created),true],
              ['Незавершённых проверок',number(recheck.failed),true],
              ['Последний успешный повтор',recheck.last_success?utcStamp(recheck.last_success):'Нет данных',true],
            ]) : ''}
            ${run ? svFacts([['Проверено записей',number(run.scanned),true],['Последний запуск',run.ts?utcStamp(run.ts):'Нет данных',true]]) : help('Нет сведений о последней проверке.')}
            ${list(run?.warnings).map(msg=>help(msg)).join('')}
            <div><button type="button" class="sv-link" data-nav="rules">Открыть правила →</button></div>
          </section>
          <section class="sv-panel sv-stack sv-tight">
            <h3 class="sv-title">Уведомления Telegram</h3>
            ${svFacts([['В очереди',number(delivery.pending),true],['С ошибкой',number(delivery.failed),true],['Отправлено',number(delivery.sent),true]])}
            ${num(delivery.failed) ? svBtn('source-retry','Повторить отправку','',BTN,isBusy('source-retry')) : ''}
          </section>
          <section class="sv-panel sv-stack sv-tight">
            <h3 class="sv-title">Покрытие истории</h3>
            ${svFacts([['Старейшая запись',storage.oldest_ts ? utcStamp(storage.oldest_ts) : 'Нет данных',true],
              ['Хранится событий',number(storage.events),true],['Защищено делами',number(storage.protected),true],
              ['Удалено без архива',number(storage.discarded),true],['Пропущено оснований',number(storage.skipped_evidence),true]])}
            ${num(storage.archive_errors) ? `<div class="sv-warning">Ошибки архивации · ${fmtNum(storage.archive_errors)}</div>` : ''}
            ${list(storage.daily).length ? disclosure(container,'daily-coverage','История поступления по дням UTC',
              help('Записи до очистки журнала за последние 90 дней. Включены важные и критические события.'+
                (storage.indexing?' История ещё пополняется.':''))+
              list(storage.daily).map(d=>`<div class="sv-between"><time>${esc(d.day)}</time><span>${fmtNum(d.events)} записей · ${fmtNum(d.high)} важных</span></div>`).join('')) : ''}
            ${storageWarning(storage)}
            <div>${svBtn('source-view','Настроить хранение →','storage','sv-link')}</div>
          </section>
        </div>
      </div>
    </div>`;
  }

  function updateSourceField(el,changed) {
    const key = el.dataset.svField.slice(7);
    if (['name','format','mapping','text'].includes(key)) {
      if (key === 'text') {
        sources.fileName = '';
        const size = container.querySelector('[data-import-size]');
        if (size) size.textContent = importSize(el.value);
      }
      sources.importer[key] = el.value;
      sources.result = null;
      if (key==='format' && changed) render();
      return;
    }
    const p = sources.policy;
    if (!p) return;
    if (key.startsWith('days-')) {
      const field = key.slice(5);
      if (Object.hasOwn(CAT_LABEL,field)) {
        p.category_days ||= {};
        if (el.value==='') delete p.category_days[field];
        else p.category_days[field] = Number(el.value);
      }
    } else if (['archive_days','archive_gb','max_gb'].includes(key)) {
      p[key] = el.value;
      const hint = container.querySelector('[data-storage-reserve]');
      if (hint) hint.innerHTML = storageReserve(p);
    }
  }

  function storageReserve(policy) {
    const size = (num(policy.max_gb)+num(policy.archive_gb))*1024**3;
    const message = 'При сумме лимитов свыше 360 МиБ может понадобиться отдельная резервная копия данных Sirena из-за ограничения размера .dpm.';
    return size>360*1024**2 ? `<div class="sv-warning">Суммарный лимит · ${fmtBytes(size)}. ${message}</div>` : help(message);
  }

  function storageWarning(storage) {
    if(storage.paused)return '<div class="sv-warning" role="alert">Приём событий и импорт приостановлены. Идёт проверка сроков хранения. Если активные дела занимают весь лимит, проверьте их или увеличьте лимит с учётом свободного места. Приём возобновится автоматически. Пока он остановлен, буфер ноды может переполниться.</div>';
    const overCount = num(storage.max_events)>0 && num(storage.events)>num(storage.max_events);
    if (!overCount && !storage.over_budget) return '';
    const reason = overCount ? 'Превышено число событий · '+fmtNum(storage.events)+' из '+fmtNum(storage.max_events)+'.' : 'Превышен лимит хранения.';
    return `<div class="sv-warning">${reason} При очистке сохраняются все активные дела и связанные с ними записи. Проверьте лимиты и объём защищённых событий.</div>`;
  }

  function storageUsage(label,used,limitGB,sub) {
    const limit = num(limitGB)*1024**3;
    const percent = limit > 0 ? Math.max(0,Math.round(100*num(used)/limit)) : 0;
    return `<section class="sv-panel sv-stack sv-tight">
      <h3 class="sv-title">${esc(label)}</h3>
      <div class="sv-wrap"><span class="sv-stat">${fmtBytes(used)}</span> ${limitGB==null?'':help(limit ? 'из '+fmtBytes(limit) : 'архивирование выключено')}</div>
      ${limit ? `<div class="sv-meter ${percent>90?'text-warn':'text-brand'}" aria-label="Заполнение ${percent}%"><span style="width:${Math.min(100,percent)}%"></span></div>` : ''}
      ${help(sub)}
    </section>`;
  }

  function renderStorage(storage) {
    const p = sources.policy;
    if (!p) return empty('Не удалось получить параметры хранения.');
    const saved = storage.policy || {};
    const categories = rowsOf(CAT_LABEL).map(([field,label])=>svField('source-days-'+field,label,p.category_days?.[field] ?? '',null,
      'type="number" step="1" min="1" max="90" placeholder="По умолчанию"')).join('');
    return `<div class="sv-stack">
      <div class="sv-pair">
        ${storage.database==='dedicated'
          ? storageUsage('Рабочая история',Math.max(0,num(storage.bytes)-num(storage.archive_bytes)),saved.max_gb,
            'Событий · '+fmtNum(storage.events)+' / защищено делами · '+fmtNum(storage.protected))
          : storageUsage('База панели целиком',storage.bytes,null,
          'Событий · '+fmtNum(storage.events)+' / защищено делами · '+fmtNum(storage.protected))}
        ${storageUsage('Архивы событий',storage.archive_bytes,saved.archive_gb,'В архиве · '+fmtNum(storage.archived))}
      </div>
      ${storageWarning(storage)}
      <section class="sv-panel sv-stack">
        <h3 class="sv-title">Лимиты и сроки</h3>
        ${svFacts([['Общий срок',storage.retention_days ? fmtNum(storage.retention_days)+' дн.' : ''],
          ['Максимум событий',storage.max_events ? fmtNum(storage.max_events) : '']])}
        <div class="sv-columns">
          ${svField('source-max_gb','Рабочая история, ГиБ',p.max_gb,null,'type="number" min="0.05" max="64" step="0.001"')}
          ${svField('source-archive_gb','Архив, ГиБ',p.archive_gb,null,'type="number" min="0" max="64" step="0.001"')}
          ${svField('source-archive_days','Хранить архив, дней',p.archive_days,null,'type="number" min="1" max="365" step="1"')}
        </div>
        ${storage.database==='embedded' ? help('Лимит рабочей истории в ГиБ применяется к выделенной базе Sirena. Для общей базы действуют сроки и ограничение числа событий.') : ''}
        <div data-storage-reserve aria-live="polite">${storageReserve(p)}</div>
        ${help('Нулевой объём архива отключает архивирование. События открытых дел защищены от штатной очистки.')}
        ${disclosure(container,'category-days','Сроки для отдельных категорий · '+Object.keys(p.category_days || {}).length,
          `<div class="sv-stack">${help('Введите от 1 до 90 дней. Оставьте поле пустым, чтобы применять общий срок хранения.')}
          <div class="sv-columns sv-small">${categories}</div></div>`)}
        <div class="sv-actions">
          ${svBtn('source-save','Сохранить политику','',BTN_PRIMARY,isBusy('source-save'))}
          ${svBtn('source-reset','Вернуть текущие параметры','',BTN,isBusy('source-save'))}
          <button type="button" class="sv-link" data-nav="response">Общие настройки →</button>
        </div>
      </section>
    </div>`;
  }

  function renderImport(data) {
    const {name,format,text,mapping} = sources.importer;
    const formats = {jsonl:'JSONL',syslog:'Syslog',web:'Web · Common / Combined',vpn:'VPN · JSONL'};
    const result = sources.result;
    const mapEditor = ['jsonl','vpn'].includes(format) ? disclosure(container,'import-map','Сопоставление полей',
      `<div class="sv-stack sv-tight">${help('Слева поле Sirena, справа путь к значению в исходной записи. Оставьте пустым для стандартных имён.')}
      ${svText('source-mapping','JSON',mapping,`rows="3" maxlength="8192" placeholder="${esc('{"event_type":"type","src_ip":"client.ip","ts":"time"}')}"`)}
      ${svBtn('source-map','Подставить пример','','sv-link')}</div>`) : '';
    return `<div class="sv-stack">
      <section class="sv-panel sv-stack">
        <div><h3 class="sv-title">Загрузить журнал</h3>
          ${help('До 256 КиБ и 1 000 строк в UTF-8 на файл. Всего до 100 загрузок и 25 000 строк. Записи доступны в поиске и при проверке правил. Они не запускают уведомления или реагирование.')}</div>
        <div class="sv-columns">
          ${svField('source-name','Название загрузки',name,null,'maxlength="100" placeholder="Журнал сервера за 18 декабря"')}
          ${svField('source-format','Формат',format,rowsOf(formats))}
        </div>
        <label class="sv-file"><span>Выбрать файл журнала</span><input type="file" data-sv-file="log" accept=".log,.jsonl,.json,.txt,.ndjson,.syslog,text/plain,application/json" /></label>
        ${sources.fileName?help('Прочитан файл · '+sources.fileName):''}
        ${svText('source-text','Строки журнала',text,'rows="6" maxlength="262144" placeholder="Выберите файл или вставьте записи здесь"')}
        <div class="sv-between">
          <span class="sv-note" data-import-size>${esc(importSize(text))}</span>
          ${help('Содержимое отправится на эту панель после подтверждения.')}
        </div>
        ${mapEditor}
        <div class="sv-actions">
          ${svBtn('source-import',isBusy('source-import')?'Импорт…':'Импортировать','',BTN_PRIMARY,isBusy('source-import'))}
          ${svBtn('source-clear','Очистить','',BTN,isBusy('source-import'))}
        </div>
        ${result ? `<div class="sv-stack sv-tight" role="status">
          <div class="sv-between"><strong>Добавлено · ${fmtNum(result.inserted)} / пропущено · ${fmtNum(result.skipped)}</strong>
            ${result.id && result.inserted ? svBtn('source-import-open','Показать события',result.id) : ''}</div>
          ${list(result.errors).map(error=>help(error)).join('')}
        </div>` : ''}
      </section>
      <section class="sv-panel sv-stack">
        <h3 class="sv-title">История загрузок</h3>
        <div class="sv-list">${list(data.imports).map(row=>`<div class="sv-line">
          <div class="sv-grow"><strong>${esc(row.name)}</strong>
            ${help([formats[row.format] || row.format,fmtNum(row.count)+' событий',fmtTime(row.created_at)].join(' · '))}</div>
          <div class="sv-actions">
            ${svBtn('source-import-open','События',row.id)}
            ${svBtn('source-import-remove','Удалить',row.id,BTN_BAD,isBusy('source-import-remove'))}
          </div>
        </div>`).join('') || empty('Загруженных журналов пока нет.')}</div>
      </section>
    </div>`;
  }

  function renderArchives() {
    const first = sources.archivePage-sources.archiveOffset;
    const page = list(sources.archives).slice(first,first+PAGE_SIZE);
    const pager = sources.archiveTotal>PAGE_SIZE ? svPager('source-archive-page',sources.archivePage,sources.archiveTotal) : '';
    return `<section class="sv-panel sv-stack">
      <div class="sv-between">
        <h3 class="sv-title">Архивы событий</h3>
        ${svBtn('source-archive-hunt',sources.archiveTotal>ARCHIVE_BATCH?'Поиск за загруженный период':'Поиск по архивам')}
      </div>
      ${help('Файлы журналов JSONL сжаты gzip. Поиск по периоду ведётся по архивным данным в режиме чтения.')}
      ${pager}
      <div class="sv-list">${page.map(row=>`<div class="sv-line">
        <div class="sv-grow"><strong>Архив #${num(row.id)}</strong>
          ${help([fmtNum(row.count)+' событий',fmtBytes(row.bytes),fmtTime(row.created_at)].join(' · '))}
          <span class="sv-data">${esc(utcStamp(row.first_ts))} — ${esc(utcStamp(row.last_ts))}</span>
        </div>
        <div class="sv-actions">
          ${svBtn('source-archive-hunt','Искать за период',row.id)}
          ${svBtn('source-archive-get','Скачать .jsonl.gz',row.id,BTN,isBusy('source-download'))}
        </div>
      </div>`).join('') || empty(sources.archives===null && !sources.error ? 'Загрузка…':'Архивов пока нет.')}</div>
      ${pager}
    </section>`;
  }

  function renderPackageInspection() {
    const data = sources.inspection;
    if (!data) return '';
    const manifest = data.manifest || {};
    const rows = list(data.events);
    const notes = list(data.notes);
    const measures = list(data.responses);
    const related = list(data.related_alerts);
    const alert = data.alert || {};
    return `<section class="sv-panel sv-stack">
      <div class="sv-between"><h3 class="sv-title">${esc(alert.title || 'Дело из архива')}</h3>
        ${svBtn('source-package-close','Закрыть архив')}</div>
      ${svFacts([['Формат','.sirena · v'+(manifest.version || '—')],['Подготовлен',utcStamp(manifest.created_at),true],
        ['Чувствительные поля',manifest.redacted?'Скрыты':'Без маскирования'],
        ['События',fmtNum(rows.length)+' из '+fmtNum(manifest.events ?? rows.length)],
        ['Статус',ALERT_STATUS_LABEL[alert.status] || alert.status],['Гипотеза',alert.hypothesis],['Выводы',alert.resolution_note]])}
      ${manifest.complete===false ? '<div class="sv-warning">Выгрузка неполная. Уточните недостающие данные в исходной системе.</div>' : ''}
      ${data.evidence?.reason || alert.description ? help(data.evidence?.reason || alert.description) : ''}
      ${manifest.events>rows.length?help('Показана часть истории. Для полного просмотра откройте файл автономным инструментом.'):''}
      <div class="sv-list sv-scroll">
        ${rows.map(row=>`<div class="sv-line"><div class="sv-grow"><div class="sv-wrap">
          ${sevBadge(row.severity)}<strong>${esc(row.title || row.event_type)}</strong></div>
          <div class="sv-caption">${esc([utcStamp(row.ts),row.server_name,row.src_ip,row.username].filter(Boolean).join(' · '))}</div>
          ${row.summary?help(row.summary):''}</div></div>`).join('') || empty('В деле нет доступных событий.')}
      </div>
      ${notes.length ? disclosure(container,'package-notes','Заметки · '+notes.length,
        notes.map(n=>`<div><strong>${esc(n.title || n.actor)}</strong><pre class="sv-snippet">${esc(n.content)}</pre></div>`).join('')) : ''}
      ${measures.length ? disclosure(container,'package-actions','Меры · '+measures.length,
        measures.map(row=>help([utcStamp(row.created_at),row.actor,row.action].filter(Boolean).join(' · '))).join('')) : ''}
      ${related.length ? disclosure(container,'package-related','Связанные инциденты · '+related.length,
        related.map(row=>help('#'+num(row.id)+' · '+row.title)).join('')) : ''}
    </section>`;
  }

  function renderPackages() {
    const file = sources.packageFile;
    return `<div class="sv-stack">
      <div class="sv-pair">
        <section class="sv-panel sv-stack">
          <div><h3 class="sv-title">Открыть архив .sirena</h3>
            ${help('До 1 МиБ. Файл отправляется на панель только для просмотра после нажатия «Открыть». Записи не добавляются в рабочую историю.')}</div>
          <label class="sv-file"><span>Файл расследования</span>
            <input type="file" data-sv-file="package" accept=".sirena" ${isBusy('source-inspect')?'disabled':''} />
          </label>
          ${file?help(file.name+' · '+fmtBytes(file.size)):''}
          <div class="sv-actions">
            ${svBtn('source-inspect',isBusy('source-inspect')?'Проверка…':'Открыть','',BTN_PRIMARY,!file || isBusy('source-inspect'))}
            ${file?svBtn('source-package-close','Сбросить','',BTN,isBusy('source-inspect')):''}
          </div>
        </section>
        <section class="sv-panel sv-stack">
          <div><h3 class="sv-title">Просмотр без подключения</h3>
            ${help('Скачайте инструмент и откройте терминал в папке с обоими файлами. Укажите имя своего архива вместо case.sirena. Для запуска нужен Node.js 22.13 или новее.')}</div>
          <code class="sv-snippet">node standalone.mjs open case.sirena</code>
          ${disclosure(container,'standalone-help','Поиск и проверка правил локально',`<div class="sv-stack sv-tight">
            ${help('Для поиска укажите имя своего журнала или дела. Остальные параметры доступны через --help.')}
            <code class="sv-snippet">node standalone.mjs hunt log.jsonl --q "event.type = ssh_login LAST 7d"</code>
            ${help('В редакторе правил нажмите «Скачать правило JSON» и положите rule.json рядом с журналом.')}
            <code class="sv-snippet">node standalone.mjs replay log.jsonl --rule rule.json</code>
          </div>`)}
          <div>${svBtn('source-tool','Скачать standalone.mjs','',BTN,isBusy('source-tool'))}</div>
        </section>
      </div>
      ${renderPackageInspection()}
    </div>`;
  }

  function renderSources(loading) {
    const data = sources.data;
    const tabs = svTabs('source-view','Разделы источников',[
      ['quality','Качество данных'],['import','Импорт'],['storage','Хранение'],['archives','Архивы событий'],['package','Дело .sirena'],
    ],sources.view);
    let content = '';
    if (sources.view==='package') content = renderPackages();
    else if (!data) content = loading ? help('Загрузка…') : '';
    else if (sources.view==='storage') content = renderStorage(data.storage || {});
    else if (sources.view==='import') content = renderImport(data);
    else if (sources.view==='archives') content = renderArchives();
    else content = renderSourceDiagnostics(data);
    return `<div class="sv-stack">${tabs}${errorNotice(sources.error)}${content}</div>`;
  }

  return { sources, renderSources, updateSourceField };
}
