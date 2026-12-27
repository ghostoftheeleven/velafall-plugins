import {
  ALERT_CLOSED, ALERT_STATUS_CLASS, ALERT_STATUS_LABEL, BTN, BTN_BAD, BTN_PRIMARY, BUILTIN_RULE_LABEL,
  disclosure, esc, fmtNum, fmtTimeShort, icon, INPUT_CLS, isLinux, modalHeader, modalShell, num,
  PAGE_SIZE, SEV_LABEL, sevBadge, svOrigin,
} from './components.mjs';

// Bulk actions use the last loaded filter, not an unsent search draft.
// The host supplies status updates and response operations as callbacks.
export function createAlertList({ container, isAdmin, nodeName, render }) {
  const alertsState = {
    alerts: [], total: 0, counts: { open: 0, ack: 0, investigating: 0, contained: 0, resolved: 0, false_positive: 0 }, loaded: false,
    sshSummary: null, request: 0, groups: [], maxId: 0, f2bSummary: null,
    filter: { status: 'open', severity: '', server_id: '', rule_id: '', q: '', idle_hours: '', offset: 0 },
  };
  const selectedAlerts = new Set();

  function renderAlerts({ nodes, readOnly, loadError }) {
    const f = alertsState.filter;
    const c = alertsState.counts;
    const statusOptions = [
      ['open','Открытые'], ['investigating','Расследование'], ['ack','В работе'], ['contained','Локализованы'],
      ['resolved','Решённые'], ['false_positive','Ложные'], ['all','Все статусы'],
    ].map(([id,label]) => `<option value="${id}"${f.status === id ? ' selected' : ''}>${label}${id === 'all' ? '' : ` (${fmtNum(c[id])})`}</option>`).join('');
    const nodeOptions = ['<option value="">Все серверы</option>']
      .concat(nodes.map((n) => `<option value="${Number(n.server_id)}" ${String(f.server_id) === String(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
    const sevOptions = ['<option value="">Любая критичность</option>']
      .concat(Object.keys(SEV_LABEL).map((s) => `<option value="${s}" ${f.severity === s ? 'selected' : ''}>${esc(SEV_LABEL[s])}</option>`)).join('');

    const f2bInactive = isAdmin() && num(alertsState.f2bSummary?.inactive) > 0
      ? `<button type="button" data-nav="fail2ban" class="sv-link">Проверить Fail2ban · ${fmtNum(alertsState.f2bSummary.inactive)} →</button>`
      : '';

    const ruleLabel = (ruleId, sample = '') => {
      return BUILTIN_RULE_LABEL[ruleId] || sample || ruleId;
    };
    const groupsBlock = alertsState.groups.length
      ? `<div class="bg-card border border-line rounded-2xl p-4 space-y-2">
        <div class="text-sm font-semibold text-ink">Группы по правилам</div>
        <div class="sv-scroll space-y-2" data-sv-scroll="alert-groups">${alertsState.groups.map((g) => `<div class="flex items-center justify-between gap-2 flex-wrap border border-line rounded-xl px-3 py-2">
          <div class="min-w-0">
            <div class="flex items-center gap-2 flex-wrap">
              <span class="text-sm font-medium text-ink break-all">${esc(ruleLabel(g.rule_id, g.label))}</span>
              <span class="text-xs text-faint font-mono">${esc(g.rule_id)}</span>
            </div>
            <div class="text-xs text-muted mt-0.5">Инцидентов: <span class="font-mono tabular-nums">${fmtNum(g.count)}</span>${num(g.critical) ? ` · критических: <span class="font-mono tabular-nums text-bad">${fmtNum(g.critical)}</span>` : ''} · IP: <span class="font-mono tabular-nums">${fmtNum(g.ips)}</span> · нод: <span class="font-mono tabular-nums">${fmtNum(g.servers)}</span></div>
          </div>
          <div class="sv-wrap">
            <button type="button" data-group-show="${esc(g.rule_id)}" class="${BTN}">Показать</button>
            ${readOnly || !num(g.closable ?? g.count) ? '' : `<button type="button" data-group-close="${esc(g.rule_id)}" class="${BTN}">Закрыть группу</button>`}
            ${isAdmin() ? `<button type="button" data-group-exclude="${esc(g.rule_id)}" class="${BTN}">Исключить</button>` : ''}
          </div>
        </div>`).join('')}</div>
      </div>`
      : '';

    const ssh = isAdmin() && f.status === 'open' && alertsState.sshSummary;
    const sshBar = ssh
      ? `<div class="bg-card border border-line rounded-2xl p-4 flex items-center gap-3 flex-wrap" style="border-left:3px solid var(--color-warn);">
        <div class="min-w-0 flex-1">
          <div class="text-sm font-semibold text-ink">Все открытые переборы SSH без учёта фильтров</div>
          <div class="text-xs text-muted mt-0.5">Инцидентов · ${fmtNum(ssh.alerts)} · IP · ${fmtNum(ssh.ips)} · серверов · ${fmtNum(ssh.nodes)}</div>
        </div>
        <button type="button" data-respond-all-ssh class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Реагировать на все и закрыть</button>
      </div>`
      : '';

    const selCount = selectedAlerts.size;
    const selectableOnPage = alertsState.alerts.filter((a) => !ALERT_CLOSED.has(String(a.status))).map((a) => Number(a.id));
    const allPageSelected = selectableOnPage.length > 0 && selectableOnPage.every((id) => selectedAlerts.has(id));
    const selBar = !readOnly && selCount
      ? `<div class="sv-wrap">
        <span class="text-sm text-ink" role="status">Выбрано · <span class="font-mono tabular-nums">${fmtNum(selCount)}</span></span>
        ${isAdmin() && alertsState.alerts.some((a) => selectedAlerts.has(Number(a.id)) && a.rule_id === 'ssh_bruteforce' && a.src_ip && isLinux(a))
          ? `<button type="button" data-respond-selected class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Реагировать и закрыть</button>` : ''}
        <button type="button" data-bulk-resolve-selected class="${BTN}">Закрыть выбранные</button>
        <button type="button" data-alerts-clear-selection class="${BTN}">Снять выбор</button>
      </div>`
      : '';

    const idleOptions = [['', 'Любой срок'], ['24', '24 часа'], ['168', '7 дней']]
      .map(([v, label]) => `<option value="${v}" ${String(f.idle_hours) === v ? 'selected' : ''}>${label}</option>`).join('');
    const activeFilters = [f.severity, f.server_id, f.idle_hours].filter(Boolean).length;
    const filters = `<div class="sv-columns">
      <label class="sv-label">Критичность<select data-af="severity" class="${INPUT_CLS}">${sevOptions}</select></label>
      <label class="sv-label">Сервер<select data-af="server_id" class="${INPUT_CLS}">${nodeOptions}</select></label>
      <label class="sv-label">Без новых событий<select data-af="idle_hours" class="${INPUT_CLS}">${idleOptions}</select></label>
    </div>`;
    const bulk = readOnly || ALERT_CLOSED.has(f.status) ? '' : `<div class="sv-wrap">
      ${selectableOnPage.length ? `<button type="button" data-alerts-select-page="${allPageSelected ? '0' : '1'}" class="${BTN}">${allPageSelected ? 'Снять выбор страницы' : 'Выбрать все на странице'}</button>` : ''}
      <button type="button" data-alerts-close-found class="${BTN}" ${!alertsState.closable ? 'disabled' : ''}>Закрыть найденные (${fmtNum(alertsState.closable)})</button>
    </div>${sshBar}`;
    const filterBar = `<div class="sv-alert-bar sv-wrap${activeFilters ? ' sv-filtered' : ''}">
      <div class="sv-query">
        <select aria-label="Статус инцидентов" title="Количество по статусам без учёта фильтров" data-af="status" class="${INPUT_CLS}">${statusOptions}</select>
        <input type="search" data-afq value="${esc(f.q || '')}" maxlength="200" placeholder="Поиск" aria-label="Поиск инцидентов" title="Поиск по IP, заголовку, пользователю или серверу" class="${INPUT_CLS}" />
      </div>
      ${disclosure(container,'alert-filters',activeFilters ? 'Фильтры · '+activeFilters : 'Фильтры',filters)}
      ${disclosure(container,'alert-groups','Группы · '+fmtNum(alertsState.groups.length),groupsBlock)}
      ${disclosure(container,'alert-actions','Действия',bulk)}
    </div>`;
    const notices = f.rule_id || ssh || f2bInactive ? `<div class="sv-wrap">
      ${f.rule_id ? `<button type="button" data-alerts-clear-rule class="btn-press rounded-lg bg-info-soft text-info px-2 text-xs" aria-label="Сбросить фильтр правила ${esc(f.rule_id)}">Правило · ${esc(ruleLabel(f.rule_id))} ×</button>` : ''}
      ${ssh ? `<span class="text-xs text-warn">Перебор SSH · ${fmtNum(ssh.alerts)}</span>` : ''}
      ${f2bInactive}
    </div>` : '';

    const card = (a) => {
      const blocked = a.src_ip && a.is_blocked;
      const mitre = a.mitre || a.mitre_technique || a.technique || '';
      const sevColor = { critical: 'var(--color-bad)', high: 'var(--color-warn)', medium: 'var(--color-info)', low: 'var(--color-faint)', info: 'var(--color-faint)' }[String(a.severity || 'info').toLowerCase()] || 'var(--color-faint)';
      const actions = [];
      const responseActions = [];
      const closed = ALERT_CLOSED.has(String(a.status));
      const canRespond = isAdmin() && isLinux(a) && a.rule_id === 'ssh_bruteforce' && a.src_ip && !closed;
      if (!readOnly) {
        if (canRespond) responseActions.push(`<button type="button" data-alert-respond="${Number(a.id)}" class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Заблокировать и закрыть</button>`);
        if (a.status === 'open') actions.push(`<button type="button" data-alert-ack="${Number(a.id)}" class="${BTN}">В работу</button>`);
        if (!closed) actions.push(`<button type="button" data-alert-resolve="${Number(a.id)}" class="${BTN}">Решён</button>`);
        if (closed) actions.push(`<button type="button" data-alert-reopen="${Number(a.id)}" class="${BTN}">Переоткрыть</button>`);
      }
      if (isAdmin() && isLinux(a)) {
        if (a.src_ip && !blocked) responseActions.push(`<button type="button" data-block-ip="${esc(a.src_ip)}" data-block-server="${Number(a.server_id)}" class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Заблокировать IP</button>`);
        if (a.src_ip && blocked) responseActions.push(`<button type="button" data-unblock-ip="${esc(a.src_ip)}" data-unblock-server="${Number(a.server_id)}" class="${BTN}">Разблокировать</button>`);
        if (a.src_ip) responseActions.push(`<button type="button" data-kill-ssh="${esc(a.src_ip)}" data-kill-server="${Number(a.server_id)}" class="${BTN}">Сбросить SSH-сессии</button>`);
        if (num(a.pid) > 1) responseActions.push(`<button type="button" data-kill-pid="${num(a.pid)}" data-kill-server="${Number(a.server_id)}" class="${BTN_BAD}">${icon('zap', 'h-4 w-4')}Убить процесс</button>`);
        responseActions.push(`<button type="button" data-alert-exclude="${Number(a.id)}" class="${BTN}">В исключения</button>`);
      }
      actions.unshift(`<button type="button" data-open-case="${Number(a.id)}" class="${BTN_PRIMARY}">${icon('search', 'h-4 w-4')}Расследование${num(a.notes_count) > 0 ? ` (${num(a.notes_count)})` : ''}</button>`);
      actions.push(`<button type="button" data-alert-events="${Number(a.id)}" data-alert-server="${Number(a.server_id)}" data-alert-ip="${esc(a.src_ip || '')}" class="${BTN}">${icon('eye', 'h-4 w-4')}Показать события</button>`);

      const history = Array.isArray(a.responses) && a.responses.length
        ? `<div class="mt-2 space-y-1">${a.responses.slice(0, 3).map((r) => `<div class="text-xs text-faint">✓ ${esc(r.action)} <span class="text-faint">— ${esc(r.actor)}, ${fmtTimeShort(r.created_at)}</span></div>`).join('')}</div>`
        : '';

      return `<div class="bg-card border border-line rounded-2xl p-4" style="border-left:3px solid ${sevColor};">
        <div class="flex items-center gap-2 flex-wrap">
          ${!readOnly && !closed ? `<input type="checkbox" data-alert-select="${Number(a.id)}" ${selectedAlerts.has(Number(a.id)) ? 'checked' : ''} class="w-4 h-4 shrink-0" aria-label="Выбрать инцидент" />` : ''}
          ${sevBadge(a.severity)} ${svOrigin(a)}
          <span class="text-sm font-semibold text-ink">#${num(a.id)} · ${esc(a.title || 'Инцидент')}</span>
          <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${ALERT_STATUS_CLASS[a.status] || 'bg-soft text-muted'}">${esc(ALERT_STATUS_LABEL[a.status] || a.status || '')}</span>
          ${a.is_manual ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-accent-soft text-accent">Ручной</span>' : ''}
          ${mitre ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-warn-soft text-warn font-mono">${esc(mitre)}</span>` : ''}
          ${blocked ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-bad-soft text-bad">IP заблокирован</span>' : ''}
          ${a.rule_id === 'ssh_bruteforce' && a.fail2ban ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${{ banned: 'bg-ok-soft text-ok', clear: 'bg-warn-soft text-warn', absent: 'bg-soft text-faint', unknown: 'bg-soft text-muted' }[a.fail2ban] || 'bg-soft text-muted'}">${{ banned: 'Fail2ban: забанен', clear: 'Fail2ban: не забанен', absent: 'Fail2ban: нет', unknown: 'Fail2ban: неизвестно' }[a.fail2ban] || 'Fail2ban'}</span>` : ''}
          ${a.notified_tg || a.telegram_sent || a.notified ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-info-soft text-info">Telegram</span>' : ''}
          ${Array.isArray(a.tags) ? a.tags.slice(0, 4).map((t) => `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs bg-soft text-muted">#${esc(t)}</span>`).join('') : ''}
        </div>
        ${a.description ? `<div class="mt-2 text-sm text-muted">${esc(a.description)}</div>` : ''}
        <div class="mt-2 flex items-center gap-3 flex-wrap text-xs text-faint">
          <span>Нода: <span class="text-muted">${esc(a.server_name || nodeName(a.server_id))}</span></span>
          ${a.src_ip ? `<span>IP: <button type="button" data-pivot-ip="${esc(a.src_ip)}" class="font-mono text-info btn-press">${esc(a.src_ip)}</button></span>` : ''}
          ${a.username ? `<span>Пользователь: <span class="text-muted">${esc(a.username)}</span></span>` : ''}
          ${a.process_name ? `<span>Процесс: <span class="font-mono text-muted">${esc(a.process_name)}</span>${num(a.pid) > 1 ? ` (PID ${num(a.pid)})` : ''}</span>` : ''}
          <span>Срабатываний: <span class="font-mono tabular-nums text-muted">${fmtNum(a.event_count)}</span></span>
          <span>Связанных событий: <span class="font-mono tabular-nums text-muted">${fmtNum(a.linked_events_count)}</span></span>
        </div>
        <div class="mt-1 text-xs text-faint">Первое: ${fmtTimeShort(a.first_seen_at || a.first_seen)} · последнее: ${fmtTimeShort(a.last_seen_at || a.last_seen)}</div>
        ${history}
        <div class="mt-3 flex items-center gap-2 flex-wrap">
          ${actions.join('')}
          ${responseActions.length ? disclosure(container, 'response-' + Number(a.id), 'Реагирование и исключения',
            `<div class="flex flex-wrap gap-2">${responseActions.join('')}</div>`) : ''}
        </div>
      </div>`;
    };

    const page = Math.floor(f.offset / PAGE_SIZE) + 1;
    const pages = Math.max(1, Math.ceil(alertsState.total / PAGE_SIZE));
    const list = alertsState.alerts.length === 0
      ? `<div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">${alertsState.loaded ? 'Инциденты не найдены' : 'Загрузка инцидентов…'}</div>`
      : `<div class="space-y-3">${alertsState.alerts.map(card).join('')}</div>`;

    return `<div class="sv-alerts sv-stack sv-tight">
      ${filterBar}
      ${notices}
      ${selBar}
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${list}
      <div class="flex items-center justify-between flex-wrap gap-2">
        <div class="text-xs text-muted">Всего: <span class="font-mono tabular-nums">${fmtNum(alertsState.total)}</span> · страница ${page} из ${pages}</div>
        <div class="flex items-center gap-2">
          <button type="button" data-alerts-prev class="${BTN}" ${f.offset <= 0 ? 'disabled' : ''}>Назад</button>
          <button type="button" data-alerts-next class="${BTN}" ${f.offset + PAGE_SIZE >= alertsState.total ? 'disabled' : ''}>Вперёд</button>
        </div>
      </div>
    </div>`;
  }

  function registerAlertActions({
    onButton, onValue, modals, toast, loadSection, changeAlertStatus, openMassRespond, runMassSteps,
  }) {
    function alertFilterPayload(extra = {}) {
      return { ...(alertsState.loadedFilter || { max_id: alertsState.maxId || 1 }), ...extra };
    }

    function closeWarningStats(scopeFilter = null) {
      let critical = 0, compromise = 0;
      for (const g of alertsState.groups) {
        if (scopeFilter?.rule_id && g.rule_id !== scopeFilter.rule_id) continue;
        critical += num(g.critical);
        if (g.rule_id === 'ssh_compromise_suspected') compromise += num(g.closable ?? g.count);
      }
      return { critical, compromise };
    }

    function openCloseAlerts(scope) {
      modals.closeAlerts = { status: 'resolved', note: '', ...scope };
      render();
    }

    onButton(['alertsPrev', 'alertsNext'], d => {
      const delta = d.alertsPrev !== undefined ? -PAGE_SIZE : PAGE_SIZE;
      alertsState.filter.offset = Math.max(0, alertsState.filter.offset + delta);
      selectedAlerts.clear();
      void loadSection();
    });
    onValue('alertAck', d => changeAlertStatus(d.alertAck, 'ack', 'Инцидент переведён в работу'));
    onValue('alertResolve', d => changeAlertStatus(d.alertResolve, 'resolved', 'Инцидент отмечен как решённый'));
    onValue('alertReopen', d => changeAlertStatus(d.alertReopen, 'open', 'Инцидент переоткрыт'));
    onButton('alertsCloseFound', () => {
      const filter = alertFilterPayload();
      const stats = closeWarningStats(filter.rule_id ? { rule_id: filter.rule_id } : null);
      openCloseAlerts({
        title: 'Закрыть найденные инциденты',
        count: alertsState.closable,
        critical: stats.critical,
        compromise: stats.compromise,
        filter,
      });
    });
    function filterAlertsByRule(ruleId) {
      alertsState.filter.rule_id = ruleId;
      alertsState.filter.offset = 0;
      selectedAlerts.clear();
      void loadSection();
    }
    onButton('alertsClearRule', () => filterAlertsByRule(''));
    onValue('groupShow', d => filterAlertsByRule(d.groupShow));
    onValue('groupClose', d => {
      const filter = alertFilterPayload({ rule_id: d.groupClose });
      const stats = closeWarningStats({ rule_id: d.groupClose });
      const group = alertsState.groups.find((g) => g.rule_id === d.groupClose);
      openCloseAlerts({
        title: `Закрыть группу: ${d.groupClose}`,
        count: num(group?.closable ?? group?.count),
        critical: stats.critical,
        compromise: stats.compromise,
        filter,
      });
    });
    onButton('alertsSelectPage', d => {
      const select = d.alertsSelectPage === '1';
      for (const a of alertsState.alerts) {
        if (ALERT_CLOSED.has(String(a.status))) continue;
        if (select) selectedAlerts.add(Number(a.id)); else selectedAlerts.delete(Number(a.id));
      }
      render();
    });
    // Массовое реагирование на переборы SSH
    onValue('alertRespond', d => { void openMassRespond({ ids: [Number(d.alertRespond)] }); });
    onButton('respondSelected', () => {
      if (!selectedAlerts.size) return;
      const eligible = alertsState.alerts
        .filter((a) => selectedAlerts.has(Number(a.id)) && a.rule_id === 'ssh_bruteforce' && a.src_ip && isLinux(a) && !ALERT_CLOSED.has(String(a.status)))
        .map((a) => Number(a.id));
      if (!eligible.length) {
        toast('Среди выбранных нет открытых инцидентов перебора SSH с адресом', 'info');
        return;
      }
      void openMassRespond({ ids: eligible });
    });
    onButton('respondAllSsh', () => { void openMassRespond({ all_open: true }); });
    onButton('bulkResolveSelected', () => {
      if (!selectedAlerts.size) return;
      const chosen = alertsState.alerts.filter((a) => selectedAlerts.has(Number(a.id)));
      openCloseAlerts({
        title: 'Закрыть выбранные инциденты',
        count: selectedAlerts.size,
        critical: chosen.filter((a) => a.severity === 'critical').length,
        compromise: chosen.filter((a) => a.rule_id === 'ssh_compromise_suspected').length,
        ids: [...selectedAlerts],
      });
    });
    onButton('alertsClearSelection', () => {
      selectedAlerts.clear();
      render();
    });
    onButton('mrDuration', d => {
      if (modals.mass) {
        modals.mass.form.duration = num(d.mrDuration, 1440);
        render();
      }
    });
    onButton('mrSubmit', () => {
      if (!modals.mass) return;
      void runMassSteps();
    });
    onButton('mrRetry', () => {
      if (!modals.mass) return;
      void runMassSteps(true);
    });
  }

  return { alertsState, selectedAlerts, renderAlerts, registerAlertActions };
}

export function renderCloseAlertsModal(m, isBusy) {
  if (!m) return '';
  const warn = [];
  if (num(m.critical)) warn.push(`критических: ${fmtNum(m.critical)}`);
  if (num(m.compromise)) warn.push(`подозрений на компрометацию SSH: ${fmtNum(m.compromise)}`);
  return modalShell(`
      ${modalHeader(m.title || 'Закрыть инциденты', `Будут закрыты только открытые инциденты выборки`)}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        <div class="text-sm text-ink">Инцидентов в выборке: <span class="font-mono tabular-nums font-semibold">${fmtNum(m.count)}</span></div>
        ${warn.length ? `<div class="bg-warn-soft text-warn rounded-xl p-3 text-sm">Внимание: среди них ${warn.join(', ')}. Проверьте перед закрытием.</div>` : ''}
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Результат</span>
          <select data-ca="status" class="${INPUT_CLS}">
            <option value="resolved" ${m.status !== 'false_positive' ? 'selected' : ''}>Решён</option>
            <option value="false_positive" ${m.status === 'false_positive' ? 'selected' : ''}>Ложное срабатывание</option>
          </select>
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Комментарий (необязательно, до 1000 символов)</span>
          <textarea data-ca="note" rows="3" maxlength="1000" class="${INPUT_CLS}" placeholder="Причина закрытия">${esc(m.note || '')}</textarea>
        </label>
        <div class="flex items-center gap-2 pt-1 flex-wrap">
          <button type="button" data-ca-submit class="${BTN_PRIMARY}" ${isBusy('close-alerts') ? 'disabled' : ''}>${isBusy('close-alerts') ? 'Закрытие…' : 'Закрыть инциденты'}</button>
          <button type="button" data-modal-close class="${BTN}">Отмена</button>
        </div>
      </div>
    `, { maxWidth: '30rem' });
}

export function renderMassModal(m) {
  if (!m) return '';

  if (m.phase === 'loading') {
    return modalShell(`
        ${modalHeader('Массовое реагирование', 'Подготовка предпросмотра…')}
        <div class="p-5 text-sm text-muted">Проверяем инциденты, ноды и текущие блокировки…</div>
      `, { maxWidth: '36rem' });
  }

  if (m.phase === 'error') {
    return modalShell(`
        ${modalHeader('Массовое реагирование', 'Ошибка')}
        <div class="p-5 space-y-3">
          <div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(m.error || 'Операция не удалась')}</div>
          <div class="flex items-center gap-2"><button type="button" data-modal-close class="${BTN}">Закрыть</button></div>
        </div>
      `, { maxWidth: '36rem' });
  }

  if (m.phase === 'form' && m.preview) {
    const p = m.preview;
    const stat = (label, value, cls = 'text-ink') => `<div class="bg-soft border border-line rounded-xl px-3 py-2 min-w-0">
        <div class="text-xs text-faint">${esc(label)}</div>
        <div class="text-lg font-bold font-mono tabular-nums ${cls}">${fmtNum(value)}</div>
      </div>`;
    const skipped = (p.skipped || []).slice(0, 6).map((s) => `<div class="text-xs text-muted">• ${esc(s.ip || `#${s.id}`)} — ${esc(s.reason)}</div>`).join('');
    const durBtn = (value, label) => `<button type="button" data-mr-duration="${value}" class="min-h-10 inline-flex items-center rounded-lg px-3 text-xs btn-press ${m.form.duration === value ? 'bg-brand text-on-accent font-bold' : 'border border-line bg-soft text-muted'}">${esc(label)}</button>`;
    return modalShell(`
        ${modalHeader('Реагировать и закрыть', 'Блокировка источников перебора SSH с подтверждением на нодах')}
        <div class="p-5 space-y-4" style="overflow-y:auto;">
          <div class="grid grid-cols-2 md:grid-cols-4 gap-2">
            ${stat('Инцидентов', p.alerts)}
            ${stat('Уникальных IP', p.ips)}
            ${stat('Операций', p.total)}
            ${stat('Уже заблокировано', p.existing, 'text-info')}
          </div>
          ${p.skipped?.length ? `<div class="bg-warn-soft text-warn rounded-xl p-3 space-y-1">
            <div class="text-xs font-semibold">Останутся на ручную проверку: ${fmtNum(p.skipped.length)}</div>
            ${skipped}
          </div>` : ''}
          <div class="space-y-2">
            <div class="text-xs text-muted">Область действия</div>
            <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
              <input type="radio" name="mr-scope" data-mr-scope="affected" ${m.form.allNodes ? '' : 'checked'} class="w-4 h-4" />
              Только на затронутых нодах
            </label>
            <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
              <input type="radio" name="mr-scope" data-mr-scope="all" ${m.form.allNodes ? 'checked' : ''} class="w-4 h-4" />
              На всех нодах Сирены <span class="text-xs text-faint">(инцидент закроется только при подтверждении со всех нод)</span>
            </label>
          </div>
          <div class="space-y-2">
            <div class="text-xs text-muted">Срок блокировки</div>
            <div class="flex items-center gap-2 flex-wrap">${durBtn(60, '1 час')}${durBtn(1440, '24 часа')}${durBtn(10080, '7 дней')}${durBtn(0, 'Навсегда')}</div>
          </div>
          <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
            <input type="checkbox" data-mr-resolve ${m.form.resolve ? 'checked' : ''} class="w-4 h-4" />
            Закрыть успешно обработанные инциденты
          </label>
          <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
            <input type="checkbox" data-mr-resolve-existing ${m.form.resolveExisting ? 'checked' : ''} class="w-4 h-4" />
            Закрыть инциденты уже заблокированных IP
          </label>
          <div class="flex items-center gap-2 pt-1 flex-wrap">
            <button type="button" data-mr-submit class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Реагировать и закрыть</button>
            <button type="button" data-modal-close class="${BTN}">Отмена</button>
          </div>
        </div>
      `, { maxWidth: '40rem' });
  }

  if (m.phase === 'running') {
    const total = Math.max(1, num(m.progress?.total));
    const done = total - num(m.progress?.remaining, total);
    const pct = Math.round((done / total) * 100);
    return modalShell(`
        ${modalHeader('Реагирование выполняется', 'Не закрывайте окно до завершения')}
        <div class="p-5 space-y-3">
          <div class="text-sm text-muted">Обработано операций: <span class="font-mono tabular-nums text-ink">${fmtNum(done)}</span> из <span class="font-mono tabular-nums text-ink">${fmtNum(total)}</span></div>
          <div class="w-full h-2 rounded-full bg-soft overflow-hidden"><div class="h-full bg-brand" style="width:${pct}%;transition:width .3s;"></div></div>
          <div class="text-xs text-faint">Блокировки применяются на нодах по очереди и подтверждаются на каждой ноде.</div>
        </div>
      `, { maxWidth: '36rem' });
  }

  if (m.phase === 'done' && m.result) {
    const r = m.result;
    const stat = (label, value, cls = 'text-ink') => `<div class="bg-soft border border-line rounded-xl px-3 py-2 min-w-0">
        <div class="text-xs text-faint">${esc(label)}</div>
        <div class="text-lg font-bold font-mono tabular-nums ${cls}">${fmtNum(value)}</div>
      </div>`;
    const problems = [...(r.errors || []).map((e) => `• ${esc(e.name)}: ${esc(e.ip)} — ${esc(e.reason)}`),
      ...(r.review || []).slice(0, 8).map((v) => `• ${esc(v.ip || `#${v.id}`)} — ${esc(v.reason)}`)].join('\n');
    const hasFailed = (r.errors || []).length > 0;
    return modalShell(`
        ${modalHeader('Реагирование завершено', hasFailed ? 'Часть операций не удалась' : '')}
        <div class="p-5 space-y-4" style="overflow-y:auto;">
          <div class="grid grid-cols-2 md:grid-cols-4 gap-2">
            ${stat('Заблокировано', r.blocked, 'text-ok')}
            ${stat('Уже было', r.existing, 'text-info')}
            ${stat('Инцидентов закрыто', r.resolved, 'text-ok')}
            ${stat('Требуют внимания', (r.errors || []).length + (r.review || []).length, (r.errors || []).length + (r.review || []).length ? 'text-warn' : 'text-ink')}
          </div>
          ${problems ? `<div class="bg-warn-soft text-warn rounded-xl p-3 text-xs whitespace-pre-line" style="max-height:12rem;overflow-y:auto;">${problems}</div>` : ''}
          <div class="flex items-center gap-2 flex-wrap">
            ${hasFailed ? `<button type="button" data-mr-retry class="${BTN_BAD}">Повторить неудачные</button>` : ''}
            ${(r.review || []).length ? `<button type="button" data-mr-show-review class="${BTN}">Показать открытые</button>` : ''}
            <button type="button" data-modal-close class="${BTN_PRIMARY}">Готово</button>
          </div>
        </div>
      `, { maxWidth: '40rem' });
  }
  return '';
}
