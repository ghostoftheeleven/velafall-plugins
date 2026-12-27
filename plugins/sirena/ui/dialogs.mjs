import {
  BTN, BTN_BAD, BTN_PRIMARY, BUILTIN_RULE_LABEL, CAT_LABEL, collectorHelp, esc, fmtAgo, fmtNum,
  fmtTimeShort, icon, INPUT_CLS, modalHeader, modalShell, num, SEV_LABEL, sevBadge,
} from './components.mjs';
import { COLLECTOR_PROFILES, MODULES } from './nodes.mjs';

export function renderBlockIpModal(m, nodes, isBusy) {
  if (!m) return '';
  const nodeOptions = [`<option value="" ${m.allNodes ? 'selected' : ''}>Все ноды с Сиреной</option>`]
    .concat(nodes.filter((n) => n.installed).map((n) => `<option value="${Number(n.server_id)}" ${!m.allNodes && Number(m.serverId) === Number(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
  return modalShell(`
      ${modalHeader(`Заблокировать ${m.ip}`, 'Активное реагирование — блокировка через nftables/iptables')}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Где блокировать</span>
          <select data-bm="target" class="${INPUT_CLS}">${nodeOptions}</select>
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Срок блокировки</span>
          <select data-bm="duration" class="${INPUT_CLS}">
            <option value="60">1 час</option>
            <option value="1440" selected>24 часа</option>
            <option value="10080">7 дней</option>
            <option value="0">Навсегда</option>
          </select>
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Причина</span>
          <input data-bm="reason" value="${esc(m.reason || '')}" placeholder="Например: SSH brute-force" class="${INPUT_CLS}" />
        </label>
        <div class="flex items-center gap-2 pt-1 flex-wrap">
          <button type="button" data-bm-submit class="${BTN_BAD}" ${isBusy('block-ip') ? 'disabled' : ''}>${icon('ban', 'h-4 w-4')}Заблокировать</button>
          <button type="button" data-modal-close class="${BTN}">Отмена</button>
        </div>
      </div>
    `, { maxWidth: '28rem' });
}

export function renderLogsModal(m, logsData) {
  if (!m) return '';
  const body = logsData.loading
    ? '<div class="text-sm text-muted p-3">Загрузка журнала…</div>'
    : `<pre class="font-mono text-xs text-muted bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;max-height:55vh;overflow:auto;">${esc(logsData.text || 'Журнал пуст')}</pre>`;
  return modalShell(`
      ${modalHeader(`Журнал агента — ${m.name}`, 'Последние строки журнала агента Сирены на ноде')}
      <div class="p-5" style="overflow-y:auto;">${body}</div>
    `, { maxWidth: '46rem' });
}

export function renderInstallModal(m, container, isBusy) {
  if (!m) return '';
  const modState = m.modules && typeof m.modules === 'object' ? m.modules : null;
  const checks = MODULES.map((mod) => {
    const isChecked = modState ? modState[mod.key] !== false : true;
    return `
      <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
        <input type="checkbox" data-im-module="${mod.key}" ${isChecked ? 'checked' : ''} class="w-4 h-4" />
        ${esc(mod.label)}
      </label>`;
  }).join('');
  return modalShell(`
      ${modalHeader(`${m.reinstall ? 'Переустановить' : 'Установить'} агента — ${m.name}`, 'Агент Сирены собирает аудит ноды и передаёт события в панель')}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        <div class="flex flex-wrap gap-2" role="group" aria-label="Наборы модулей">
          ${COLLECTOR_PROFILES.map(([id,name,keys])=>{
          const active=MODULES.every(k=>(modState?.[k.key]!==false)===keys.includes(k.key));
          return `<button type="button" data-im-preset="${id}" aria-pressed="${active}" class="${active ? BTN_PRIMARY:BTN}">${name}</button>`;
        }).join('')}
        </div>
        <p class="text-xs text-muted">${m.reinstall?'При открытии выбраны сохранённые модули. ':''}Для небольшого VPS начните с базового набора. Он следит за входами, файлами и службами. Опрос процессов, сети и Docker включается отдельно.</p>
        <div class="text-xs text-muted">Модули сбора событий</div>
        <div class="space-y-2">${checks}</div>
        ${collectorHelp(container)}
        <div class="flex items-center gap-2 pt-1 flex-wrap">
          <button type="button" data-im-submit="${Number(m.serverId)}" class="${BTN_PRIMARY}" ${isBusy('install') ? 'disabled' : ''}>${m.reinstall ? 'Переустановить' : 'Установить'}</button>
          <button type="button" data-modal-close class="${BTN}">Отмена</button>
        </div>
      </div>
    `, { maxWidth: '28rem' });
}

export function renderExclusionModal(m, nodes, customRules, isBusy) {
  if (!m) return '';
  const editing = !!m.id;
  const nodeOptions = [`<option value="" ${!m.server_id ? 'selected' : ''}>Все ноды</option>`]
    .concat(nodes.map((n) => `<option value="${Number(n.server_id)}" ${Number(m.server_id) === Number(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
  const catOptions = [`<option value="">Любая категория</option>`]
    .concat(Object.entries(CAT_LABEL).map(([k, v]) => `<option value="${k}" ${m.category === k ? 'selected' : ''}>${esc(v)}</option>`)).join('');
  const ruleOptions = ['<option value="">Любое правило</option>']
    .concat(Object.entries(BUILTIN_RULE_LABEL).map(([k, v]) => `<option value="${k}" ${m.rule_id === k ? 'selected' : ''}>${esc(v)}</option>`))
    .concat(customRules.map((r) => {
      const id = 'custom_' + Number(r.id);
      return `<option value="${id}" ${m.rule_id === id ? 'selected' : ''}>${esc(r.name || id)}</option>`;
    }));
  if (m.rule_id && !Object.hasOwn(BUILTIN_RULE_LABEL, m.rule_id) && !customRules.some((r) => 'custom_' + Number(r.id) === m.rule_id)) {
    ruleOptions.push(`<option value="${esc(m.rule_id)}" selected>${esc(m.rule_id)}</option>`);
  }
  const expiryChoices = [['', 'Бессрочно'], ['1', '1 день'], ['7', '7 дней'], ['30', '30 дней'], ['90', '90 дней']];
  if (m.expires_days && !expiryChoices.some(([v]) => v === String(m.expires_days))) {
    expiryChoices.push([String(m.expires_days), `${m.expires_days} дн.`]);
  }
  const expiryOptions = expiryChoices.map(([v, label]) => `<option value="${v}" ${String(m.expires_days ?? '') === v ? 'selected' : ''}>${label}</option>`).join('');
  const presets = m.preset?.ip || m.preset?.rule_id ? `<div class="space-y-1">
      <span class="text-xs text-muted">Область исключения</span>
      <div class="flex items-center gap-2 flex-wrap">
        ${m.preset.ip ? `<button type="button" data-exm-preset="ip" class="${BTN}">Этот адрес</button>
        <button type="button" data-exm-preset="subnet" class="${BTN}">Подсеть ${m.preset.ip.includes(':') ? '/64' : '/24'}</button>` : ''}
        ${m.preset.rule_id ? `<button type="button" data-exm-preset="rule_server" class="${BTN}">Это правило на сервере</button>
        <button type="button" data-exm-preset="exact" class="${BTN}">Точно такой же</button>` : ''}
      </div>
    </div>` : '';
  const broad = (m.rule_id || m.category) && !m.src_ip && !m.server_id
    ? '<div class="bg-warn-soft text-warn rounded-xl p-3 text-xs">Широкое исключение: задано только правило или категория без адреса и ноды — оно скроет совпадения на всех серверах.</div>'
    : '';
  const preview = m.preview
    ? `<div class="text-xs ${num(m.preview.matches) ? 'text-warn' : 'text-muted'}">Закроет открытых инцидентов: <span class="font-mono tabular-nums">${fmtNum(m.preview.matches)}</span>${num(m.preview.critical) ? ` · критических: ${fmtNum(m.preview.critical)}` : ''}</div>`
    : '';
  return modalShell(`
      ${modalHeader(editing ? 'Изменить правило исключения' : 'Добавить правило исключения', 'Легитимные действия больше не будут создавать ложные инциденты')}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        ${presets}
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Название правила</span>
          <input data-exm="name" value="${esc(m.name || '')}" placeholder="Например: Плановый бэкап или скрипт деплоя" class="${INPUT_CLS}" />
        </label>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Действие</span>
            <select data-exm="action" class="${INPUT_CLS}">
              <option value="suppress_alerts" ${m.action !== 'drop_event' ? 'selected' : ''}>Подавлять инциденты (оставить в ленте)</option>
              <option value="drop_event" ${m.action === 'drop_event' ? 'selected' : ''}>Полностью игнорировать событие</option>
            </select>
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Нода</span>
            <select data-exm="server_id" class="${INPUT_CLS}">${nodeOptions}</select>
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Категория</span>
            <select data-exm="category" class="${INPUT_CLS}">${catOptions}</select>
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Правило корреляции</span>
            <select data-exm="rule_id" class="${INPUT_CLS}">${ruleOptions.join('')}</select>
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Тип события</span>
            <input data-exm="event_type" value="${esc(m.event_type || '')}" placeholder="listen_added, sudo_exec…" class="${INPUT_CLS} font-mono" />
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">IP-адрес или подсеть (CIDR)</span>
            <input data-exm="src_ip" value="${esc(m.src_ip || '')}" placeholder="192.0.2.10 или 192.0.2.0/24" class="${INPUT_CLS} font-mono" />
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Пользователь</span>
            <input data-exm="username" value="${esc(m.username || '')}" placeholder="root, www-data…" class="${INPUT_CLS} font-mono" />
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Процесс</span>
            <input data-exm="process_name" value="${esc(m.process_name || '')}" placeholder="sshd, dockerd, nginx…" class="${INPUT_CLS} font-mono" />
          </label>
        </div>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Команда / описание содержит</span>
          <input data-exm="cmdline_contains" value="${esc(m.cmdline_contains || '')}" placeholder="Подстрока в cmdline или описании" class="${INPUT_CLS} font-mono" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Путь к файлу содержит</span>
          <input data-exm="file_path_contains" value="${esc(m.file_path_contains || '')}" placeholder="/etc/systemd/system/my-app.service" class="${INPUT_CLS} font-mono" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Заголовок содержит</span>
          <input data-exm="title_contains" value="${esc(m.title_contains || '')}" placeholder="Подстрока в заголовке" class="${INPUT_CLS}" />
        </label>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Срок действия</span>
            <select data-exm="expires_days" class="${INPUT_CLS}">${expiryOptions}</select>
          </label>
        </div>
        ${broad}
        <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
          <input data-exm="resolve_matching" type="checkbox" ${m.resolve_matching === false ? '' : 'checked'} class="w-4 h-4" />
          Сразу закрыть совпадающие открытые инциденты
        </label>
      </div>
      <div class="px-5 py-3 border-t border-line shrink-0 space-y-2">
        ${preview}
        <div class="flex items-center gap-2 flex-wrap">
          <button type="button" data-exm-submit class="${BTN_PRIMARY}" ${isBusy('ex-save') ? 'disabled' : ''}>${isBusy('ex-save') ? 'Сохранение…' : 'Сохранить исключение'}</button>
          <button type="button" data-exm-preview class="${BTN}" ${isBusy('ex-save') ? 'disabled' : ''}>Проверить</button>
          <button type="button" data-modal-close class="${BTN}">Отмена</button>
        </div>
      </div>
    `, { maxWidth: '40rem' });
}

export function renderFail2banModal(m, isBusy) {
  if (!m) return '';
  const f = m.node || {};
  const cfg = f.config || {};
  const jails = Array.isArray(f.jails) ? f.jails : [];
  const busyKey = `f2b-${m.server_id}`;
  return modalShell(`
      ${modalHeader(`Fail2ban: ${m.name}`, f.installed ? `${f.running ? 'Активен' : 'Остановлен'} ${f.version ? `· ${f.version}` : ''}` : 'Не установлен на ноде')}
      <div class="p-5 space-y-4" style="overflow-y:auto;">
        <div class="flex items-center gap-2 flex-wrap">
          <button type="button" data-f2b-refresh="${Number(m.server_id)}" class="${BTN}" ${isBusy(busyKey) ? 'disabled' : ''}>${icon('refresh', 'h-4 w-4')}Проверить статус</button>
          ${f.installed ? `<button type="button" data-f2b-remove="${Number(m.server_id)}" class="${BTN_BAD}" ${isBusy(busyKey) ? 'disabled' : ''}>Убрать конфиг Сирены</button>` : ''}
        </div>
        ${jails.length > 0 ? `<div class="space-y-2">
          <div class="text-xs font-semibold text-ink">Активные jail'ы (${fmtNum(jails.length)})</div>
          ${jails.map((j) => `<div class="bg-paper border border-line rounded-xl p-3 space-y-2">
            <div class="flex items-center justify-between gap-2 flex-wrap">
              <span class="font-mono text-xs font-semibold text-ink">${esc(j.name)}</span>
              <span class="text-xs text-faint font-mono tabular-nums">забанено сейчас: ${fmtNum(j.currently_banned)} · всего: ${fmtNum(j.total_banned)}</span>
            </div>
            ${Array.isArray(j.banned_ips) && j.banned_ips.length ? `<div class="flex items-center gap-1.5 flex-wrap">${j.banned_ips.slice(0, 30).map((ip) => `<span class="inline-flex items-center gap-1 rounded-lg bg-bad-soft text-bad px-2 py-0.5 text-xs font-mono">${esc(ip)}<button type="button" data-f2b-unban="${esc(ip)}" data-f2b-jail="${esc(j.name)}" data-f2b-server="${Number(m.server_id)}" class="btn-press" title="Разбанить">×</button></span>`).join('')}</div>` : '<div class="text-xs text-faint">Забаненных IP нет</div>'}
          </div>`).join('')}
        </div>` : ''}
        <div class="bg-paper border border-line rounded-xl p-3 space-y-3">
          <div class="text-xs font-semibold text-ink">${f.installed ? 'Настройка jail.d/dementia-sirena.local' : 'Установить и настроить Fail2ban'}</div>
          <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <label class="space-y-1 block"><span class="text-xs text-faint">bantime (сек)</span><input data-f2b="bantime" type="number" value="${esc(cfg.bantime || 3600)}" class="${INPUT_CLS} font-mono" /></label>
            <label class="space-y-1 block"><span class="text-xs text-faint">findtime (сек)</span><input data-f2b="findtime" type="number" value="${esc(cfg.findtime || 600)}" class="${INPUT_CLS} font-mono" /></label>
            <label class="space-y-1 block"><span class="text-xs text-faint">maxretry</span><input data-f2b="maxretry" type="number" value="${esc(cfg.maxretry || 5)}" class="${INPUT_CLS} font-mono" /></label>
          </div>
          <div class="flex items-center gap-4 flex-wrap text-xs text-ink">
            <label class="flex items-center gap-1.5 cursor-pointer"><input data-f2b="sshd_enabled" type="checkbox" ${cfg.sshd_enabled !== false ? 'checked' : ''} class="w-4 h-4" />sshd (автопорт)</label>
            <label class="flex items-center gap-1.5 cursor-pointer"><input data-f2b="bantime_increment" type="checkbox" ${String(cfg['bantime.increment'] ?? 'true').toLowerCase() !== 'false' ? 'checked' : ''} class="w-4 h-4" />Прогрессивный бан</label>
            <label class="flex items-center gap-1.5 cursor-pointer"><input data-f2b="recidive_enabled" type="checkbox" ${cfg.recidive_enabled === true ? 'checked' : ''} class="w-4 h-4" />recidive (рецидивисты)</label>
            <label class="flex items-center gap-1.5 cursor-pointer"><input data-f2b="nginx_enabled" type="checkbox" ${cfg.nginx_enabled === true ? 'checked' : ''} class="w-4 h-4" />nginx-http-auth</label>
          </div>
          <div class="text-xs text-faint">Белый список Сирены и IP панели автоматически добавляются в <span class="font-mono">ignoreip</span>.</div>
          <button type="button" data-f2b-apply="${Number(m.server_id)}" class="${BTN_PRIMARY}" ${isBusy(busyKey) ? 'disabled' : ''}>${isBusy(busyKey) ? 'Применение…' : (f.installed ? 'Применить конфиг' : 'Установить и включить Fail2ban')}</button>
        </div>
      </div>
    `, { maxWidth: '46rem' });
}

export function renderHygieneModal(m, isBusy, renderAuditHistory) {
  if (!m) return '';
  const d = m.data || {};
  const checks = Array.isArray(d.checks) ? d.checks : [];
  const busyKey = `hyg-${m.server_id}`;
  return modalShell(`
      ${modalHeader(`Аудит гигиены: ${m.name}`, d.score != null ? `Оценка: ${d.score}/${d.max_score || 100} · ${fmtTimeShort(d.checked_at)}` : 'Ещё не проверялось')}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        <button type="button" data-hygiene-scan-one="${Number(m.server_id)}" class="${BTN_PRIMARY}" ${isBusy(busyKey) ? 'disabled' : ''}>${isBusy(busyKey) ? 'Проверка…' : 'Запустить проверку'}</button>
        ${renderAuditHistory(m)}
        ${checks.length === 0 ? '<div class="text-sm text-muted">Нажмите «Запустить проверку» для аудита SSH, фаервола, Fail2ban и обновлений.</div>' : `<div class="space-y-2">${checks.map((c) => {
        const stCls = c.status === 'pass' ? 'bg-ok-soft text-ok' : c.status === 'warn' ? 'bg-warn-soft text-warn' : 'bg-bad-soft text-bad';
        const stLbl = c.status === 'pass' ? 'ОК' : c.status === 'warn' ? 'Внимание' : 'Риск';
        return `<div class="bg-paper border border-line rounded-xl p-3">
            <div class="flex items-center justify-between gap-2 flex-wrap">
              <span class="text-sm font-medium text-ink">${esc(c.title)}</span>
              <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${stCls}">${stLbl}</span>
            </div>
            <div class="text-xs text-muted mt-1">${esc(c.detail || '')}</div>
            ${c.fix ? `<div class="text-xs text-info mt-1">Рекомендация: ${esc(c.fix)}</div>` : ''}
          </div>`;
      }).join('')}</div>`}
      </div>
    `, { maxWidth: '44rem' });
}

export function renderPivotModal(m, isBusy, readOnly) {
  if (!m) return '';
  if (m.loading || !m.data) {
    return modalShell(`${modalHeader(`Сводка по IP: ${m.ip}`, 'Кросс-нодовый поиск…')}<div class="p-6 text-sm text-muted">Загрузка…</div>`, { maxWidth: '48rem' });
  }
  const d = m.data;
  return modalShell(`
      ${modalHeader(`Кросс-нодовый Pivot: ${d.ip}`, `Нод: ${fmtNum((d.nodes || []).length)} · Инцидентов: ${fmtNum((d.alerts || []).length)} · Активных банов: ${fmtNum((d.active_blocks || []).length)}`)}
      <div class="p-5 space-y-4" style="overflow-y:auto;">
        <div class="flex items-center gap-2 flex-wrap">
          ${!readOnly && !d.is_protected ? `<button type="button" data-global-ban-ip="${esc(d.ip)}" class="${BTN_BAD}" ${isBusy('global-ban') ? 'disabled' : ''}>${icon('ban', 'h-4 w-4')}Заблокировать на всех нодах</button>` : ''}
          ${d.is_protected ? '<span class="inline-flex items-center rounded-lg px-2.5 py-1 text-xs bg-ok-soft text-ok">Защищённый IP (белый список / локальный)</span>' : ''}
          <button type="button" data-ev-filter-ip="${esc(d.ip)}" class="${BTN}">Открыть события этого IP</button>
        </div>
        <div class="bg-paper border border-line rounded-xl p-3 space-y-1.5">
          <div class="text-xs font-semibold text-ink">Активность по нодам</div>
          ${(d.nodes || []).length === 0 ? '<div class="text-xs text-faint">Событий не найдено</div>' : d.nodes.map((n) => `<div class="flex items-center justify-between text-xs">
            <span class="text-ink">${esc(n.server_name)}</span>
            <span class="font-mono text-muted tabular-nums">${fmtNum(n.events)} событий · ${fmtAgo(n.last_seen)}</span>
          </div>`).join('')}
        </div>
        ${(d.alerts || []).length > 0 ? `<div class="bg-paper border border-line rounded-xl p-3 space-y-1.5">
          <div class="text-xs font-semibold text-ink">Инциденты (${fmtNum(d.alerts.length)})</div>
          ${d.alerts.slice(0, 10).map((a) => `<div class="flex items-center justify-between gap-2 text-xs">
            <button type="button" data-open-case="${Number(a.id)}" class="text-info text-left truncate btn-press">#${a.id} ${esc(a.title)} (${esc(a.server_name || `#${a.server_id}`)})</button>
            <span class="shrink-0">${sevBadge(a.severity)}</span>
          </div>`).join('')}
        </div>` : ''}
      </div>
    `, { maxWidth: '48rem' });
}

export function renderRuleModal(m, nodes, isBusy) {
  if (!m) return '';
  const nodeOptions = ['<option value="">Все ноды</option>']
    .concat(nodes.map((n) => `<option value="${Number(n.server_id)}">${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
  const catOptions = ['<option value="">Любая категория</option>']
    .concat(Object.keys(CAT_LABEL).map((c) => `<option value="${c}">${esc(CAT_LABEL[c])}</option>`)).join('');
  const sevOptions = Object.keys(SEV_LABEL).map((s) => `<option value="${s}" ${s === 'high' ? 'selected' : ''}>${esc(SEV_LABEL[s])}</option>`).join('');
  return modalShell(`
      ${modalHeader('Новое правило корреляции', 'Создание автоматического триггера инцидентов')}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        <label class="space-y-1 block"><span class="text-xs text-muted">Название правила *</span><input data-rl="name" type="text" placeholder="Например: Частые ошибки 500 в Nginx" class="${INPUT_CLS}" /></label>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label class="space-y-1 block"><span class="text-xs text-muted">Нода</span><select data-rl="server_id" class="${INPUT_CLS}">${nodeOptions}</select></label>
          <label class="space-y-1 block"><span class="text-xs text-muted">Категория</span><select data-rl="category" class="${INPUT_CLS}">${catOptions}</select></label>
          <label class="space-y-1 block"><span class="text-xs text-muted">Тип события (event_type)</span><input data-rl="event_type" type="text" placeholder="например: ssh_failed" class="${INPUT_CLS} font-mono" /></label>
          <label class="space-y-1 block"><span class="text-xs text-muted">Критичность</span><select data-rl="severity" class="${INPUT_CLS}">${sevOptions}</select></label>
        </div>
        <label class="space-y-1 block"><span class="text-xs text-muted">Подстрока в заголовке / логе</span><input data-rl="match_text" type="text" placeholder="например: sqlmap или permission denied" class="${INPUT_CLS} font-mono" /></label>
        <div class="grid grid-cols-2 gap-3">
          <label class="space-y-1 block"><span class="text-xs text-muted">Порог (раз)</span><input data-rl="threshold" type="number" value="3" min="1" class="${INPUT_CLS} font-mono" /></label>
          <label class="space-y-1 block"><span class="text-xs text-muted">Окно (сек)</span><input data-rl="window_sec" type="number" value="300" min="10" class="${INPUT_CLS} font-mono" /></label>
        </div>
        <label class="flex items-center gap-2 text-xs text-ink cursor-pointer"><input data-rl="notify_tg" type="checkbox" checked class="w-4 h-4" />Отправлять уведомление в Telegram</label>
        <div class="flex items-center justify-end gap-2 pt-2 border-t border-line">
          <button type="button" data-close-modal class="${BTN}">Отмена</button>
          <button type="button" data-rule-create-submit class="${BTN_PRIMARY}" ${isBusy('rule-create') ? 'disabled' : ''}>Создать правило</button>
        </div>
      </div>
    `, { maxWidth: '40rem' });
}

export function renderBaselineModal(m, nodeName) {
  if (!m) return '';
  return modalShell(`
      ${modalHeader(`Одобрить порт ${String(m.protocol || 'tcp').toUpperCase()}/${m.port}`, `Нода: ${nodeName(m.server_id)}${m.process_name ? ` · ${m.process_name}` : ''}`)}
      <div class="p-5 space-y-3">
        <label class="space-y-1 block"><span class="text-xs text-muted">Комментарий (что это за сервис)</span><input data-bl-comment type="text" placeholder="Например: Prometheus node_exporter" class="${INPUT_CLS}" /></label>
        <div class="flex items-center justify-end gap-2 pt-2 border-t border-line">
          <button type="button" data-close-modal class="${BTN}">Отмена</button>
          <button type="button" data-port-baseline-submit class="${BTN_PRIMARY}">Сохранить в baseline</button>
        </div>
      </div>
    `, { maxWidth: '34rem' });
}
