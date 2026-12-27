import {
  ALERT_STATUS_LABEL, BTN, BTN_BAD, BTN_PRIMARY, catLabel, disclosure, empty, ENTITY_LABELS, esc, fmtAgo,
  fmtNum, fmtTime, fmtTimeShort, help, icon, INPUT_CLS, list, NODE_STATUS_CLASS, NODE_STATUS_LABEL, num,
  pill, PORT_CLASS_LABEL, PORT_CLASS_STYLE, sevBadge, statCard, svBtn, svSignal,
} from './components.mjs';

export const MODULES = [
  { key: 'ssh', label: 'SSH, Auth, PAM и Cron' },
  { key: 'auditd', label: 'Процессы (выборка /proc, доступный auditd)' },
  { key: 'network', label: 'Сеть (ss), события ядра, OOM и межсетевого экрана' },
  { key: 'fim', label: 'FIM (целостность файлов)' },
  { key: 'docker', label: 'Контейнеры, образы, сети и права Docker' },
  { key: 'systemd', label: 'Systemd и ClamAV' },
  { key: 'web', label: 'Веб, WordPress и WAF (Nginx/Apache/Caddy/Traefik/HAProxy/PHP-FPM/ModSecurity)' },
  { key: 'services', label: 'БД, почта и FTP (PG/MySQL/Redis/Mongo/ClickHouse/Mail/FTP)' },
  { key: 'vpn', label: 'VPN и прокси-ноды (Xray/VLESS, AmneziaWG/WG, Docker-прокси)' },
  { key: 'docker_logs', label: 'Журналы Docker (Stalwart, AdGuard, RustDesk, Midnight)' },
];

export const STARTER = ['ssh','fim','systemd'];
export const COLLECTOR_PROFILES = [
  ['basic','Базовый',STARTER],
  ['vpn','Сеть и VPN',[...STARTER,'network','vpn']],
  ['containers','Контейнеры',[...STARTER,'network','docker','docker_logs']],
  ['full','Все модули',MODULES.map(m=>m.key)],
];
export const moduleChecks = keys => Object.fromEntries(MODULES.map(m=>[m.key,keys.includes(m.key)]));

export const winActions = {audit:'Обновить аудит',signatures:'Обновить сигнатуры',quick:'Быстрая проверка',full:'Полная проверка'};
const jobState = {queued:'В очереди',running:'Выполняется',succeeded:'Выполнено',failed:'Ошибка',
  unknown:'Результат неизвестен',denied:'Отклонено',expired:'Истёк срок',cancelled:'Отменено'};
// Node identity and role checks are resolved at render time. The Windows
// form drafts, port filters and Fail2ban view belong to this mount alone.
export function createNodeViews({ container, isAdmin, isBusy, nodeName, isReadOnly }) {
  const windowsDraft = new Map();
  const portsState = {
    ports: [],
    summary: { total: 0, external: 0, unexpected: 0, panel: 0, baseline: 0 },
    loaded: false,
    filter: { server_id: '', protocol: '', classification: '', q: '' },
  };
  const fail2banView = { q: '', checkAll: null };

  function recentHealth(key,history) {
    if (!history?.length) return '';
    return disclosure(container,'changes-'+key,'Изменения состояния',history.map(item =>
      `<div class="text-xs"><span class="text-muted">${fmtTime(item.ts)}</span>
        <strong class="${item.warning ? 'text-warn' : 'text-ok'}">${item.warning ? 'Предупреждение' : 'Восстановлено'}</strong>
        ${esc(item.title)}</div>`).join(''));
  }

  function renderWindowsResponse(h) {
    const id = Number(h.id);
    const pending = h.jobs?.some(j => ['queued','running'].includes(j.state));
    const dis = pending || h.status !== 'active' || isBusy('windows-'+id);
    const actions = !h.enabled || isReadOnly() ? '' : h.auditAvailable ? `
      <div class="flex flex-wrap gap-2">${Object.entries(winActions).filter(([key])=>key==='audit'||h.response).map(([key,label]) =>
        `<button type="button" class="${BTN}" data-win-action="${key}" data-host-id="${id}" ${dis ? 'disabled' : ''}>${label}</button>`).join('')}
      </div>
      ${h.response ? '' : '<p class="text-xs text-muted">Задачи Defender недоступны. Проверьте наличие антивируса и разрешение агента.</p>'}` : '<p class="text-xs text-muted">Для запуска задач дождитесь данных обновлённого агента Windows.</p>';
    const jobs = h.jobs?.length ? disclosure(container,'jobs-'+id,'Задачи Defender',h.jobs.map(j =>
      `<div class="flex flex-wrap gap-2 text-xs"><span class="text-muted">${fmtTime(j.createdAt)}</span>
        ${esc(winActions[j.action] || j.action)} · ${esc(jobState[j.state] || j.state)}
        ${j.finishedAt ? ' · '+fmtTime(j.finishedAt) : ''}</div>`).join(''), pending) : '';
    return actions + jobs + recentHealth('win-'+id,h.history);
  }

  function renderWindows(hosts, summary = false) {
    if (!Array.isArray(hosts) || !hosts.length) return '';
    const enabled = hosts.filter(h => h.enabled);
    const active = enabled.filter(h => h.status === 'active');
    const risk = h => h.checks.filter(c => c.level === 'high' || c.level === 'warn');
    const problems = enabled.filter(h => risk(h).length || h.status !== 'active' || h.checks.some(c => c.level === 'unknown'));
    const status = {off:'Сбор выключен',offline:'Нет связи',pending:'Ожидание данных',stale:'Данные устарели',active:'Сбор активен'};
    const card = h => {
      const id = Number(h.id);
      const draft = windowsDraft.get(id) || h;
      const dis = isBusy('windows-'+id) ? 'disabled' : '';
      const settings = isReadOnly() || summary || !h.supported ? '' : disclosure(container,'win-'+id,'Настроить мониторинг',`
        <label class="block">Порог неудачных входов за 15 минут
          <input class="${INPUT_CLS}" type="number" min="1" max="1000" data-win-id="${id}" data-win-field="threshold" value="${esc(String(draft.threshold))}">
        </label>
        <label class="flex items-center gap-2"><input type="checkbox" data-win-id="${id}" data-win-field="expectedRdp" ${draft.expectedRdp ? 'checked' : ''}>RDP используется штатно</label>
        <div class="flex flex-wrap gap-2">
          <button type="button" class="${BTN_PRIMARY}" data-win-save="${id}" ${dis}>${h.enabled ? 'Сохранить' : 'Включить мониторинг'}</button>
          ${h.enabled ? `<button type="button" class="${BTN}" data-win-off="${id}" ${dis}>Отключить</button>` : ''}
        </div>`);
      return `<article class="space-y-2 bg-card border border-line rounded-xl p-4 text-sm">
        <div class="flex flex-wrap items-center justify-between gap-2"><strong class="text-ink break-all">${esc(h.name)}</strong>
          <span class="${h.status === 'active' ? 'text-ok' : h.enabled ? 'text-warn' : 'text-muted'}">${status[h.status]}</span></div>
        <p class="text-xs text-muted break-all">${esc(h.hostname || '')} · ${h.sampledAt ? 'Замер '+fmtAgo(h.sampledAt) : h.lastSeen ? 'Связь '+fmtAgo(h.lastSeen) : 'Нет данных'}</p>
        ${!h.supported ? '<p class="text-warn">Обновите агент Windows командой из карточки сервера и дождитесь передачи метрик.</p>' : ''}
        ${(summary ? h.checks.filter(c => c.level !== 'ok') : h.checks).map(c => `
          <div class="flex justify-between gap-3"><span>${esc(c.title)}</span>
            <strong class="${c.level === 'high' ? 'text-bad' : c.level === 'ok' ? 'text-ok' : 'text-warn'}">${c.value === null ? 'Нет данных' : typeof c.value === 'boolean' ? c.value ? 'Вкл.' : 'Выкл.' : typeof c.value === 'string' ? esc(c.value) : c.value === 1000 && !c.key.endsWith('Days') ? '1000+' : fmtNum(c.value)}</strong>
          </div>${c.level === 'high' || c.level === 'warn' ? `<p class="text-xs text-muted">${esc(c.fix)}</p>` : ''}`).join('')}
        ${h.checks.some(c => c.level === 'unknown') ? '<p class="text-xs text-warn">Проверьте доступ службы агента к журналам и компонентам защиты.</p>' : ''}
        ${summary ? '' : renderWindowsResponse(h)}
        ${settings}
      </article>`;
    };
    return `<section class="space-y-3">
      <div class="flex items-center gap-3 flex-wrap">
        <h3 class="text-lg font-semibold text-ink">Windows · ${active.length} из ${hosts.length} передают данные</h3>
        ${problems.length ? `<span class="text-warn">Требуют внимания · ${problems.length}</span>` : ''}
        ${summary ? `<button class="${BTN}" type="button" data-nav="nodes">Управление серверами</button>` : ''}
      </div>
      <p class="text-xs text-muted">Счётчики событий за последние 15 минут. Агент передаёт счётчики и состояние защиты без содержимого журналов.</p>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">${(summary ? problems.slice(0,4) : hosts).map(card).join('')}</div>
    </section>`;
  }

  function renderOverview({ overview, loadError, loading, analyticsState, renderAnalytics }) {
    if (!overview) {
      return loadError
        ? `<div class="bg-bad-soft text-bad rounded-xl p-4 text-sm">${esc(loadError)}</div>`
        : `<div class="text-sm text-muted p-4">Загрузка обзора…</div>`;
    }
    const s = overview.summary || {};
    const running = num(s.running_nodes);
    const installed = num(s.installed_nodes);
    const total = num(s.total_nodes);

    const pulse = overview.sirena || {};
    if (installed === 0 && !overview.windows?.length && !s.events_24h && !list(pulse.priority).length && !list(pulse.signals).length
      && !s.open_alerts && !pulse.storage_paused && !pulse.gaps && !pulse.lagging && !pulse.undelivered) {
      if (!isAdmin()) return `<section class="sv-panel sv-start">
        <h3 class="sv-title">Для сводки пока нет данных</h3>
        <p>Здесь появятся приоритетные инциденты и события за сутки. Ранее открытые дела можно найти в инцидентах.</p>
        <button type="button" data-nav="alerts" class="${BTN}">Открыть инциденты</button>
      </section>`;
      return `<section class="sv-panel sv-start">
        <h3 class="text-lg font-semibold text-ink">Подключите первый сервер</h3>
        <p>Выберите сервер Linux для сбора событий или хост Windows для проверки состояния защиты.</p>
        <button type="button" data-nav="nodes" class="${BTN_PRIMARY}">${icon('server', 'h-4 w-4')}Выбрать сервер</button>
        <div class="sv-wrap">
          ${svBtn('sources','Импортировать журнал','import','sv-link')}
          ${svBtn('sources','Открыть дело .sirena','package','sv-link')}
        </div>
      </section>`;
    }

    const kpis = `<div class="grid grid-cols-2 lg:grid-cols-4 rounded-xl overflow-hidden border border-line" style="background:var(--color-line);gap:1px">
      ${statCard('Открытые инциденты', fmtNum(s.open_alerts), `Критических ${num(s.critical_alerts)}, высоких ${num(s.high_alerts)}`, 'alert', num(s.critical_alerts) ? 'text-bad' : num(s.open_alerts) ? 'text-warn' : 'text-ok', 'alerts')}
      ${statCard('Агенты Linux', `${running} / ${installed}`, `Всего серверов в панели ${total}`, 'server', running === installed ? 'text-ok' : 'text-warn', isAdmin() ? 'nodes' : '')}
      ${statCard('События за 24 ч', fmtNum(s.events_24h), 'По времени события', 'activity', 'text-info', 'events')}
      ${statCard('Заблокировано IP', fmtNum(s.active_blocks), 'Активные блокировки', 'ban', 'text-muted', isAdmin() ? 'response' : '')}
    </div>`;

    const timeline = Array.isArray(overview.timeline_24h) ? overview.timeline_24h : [];
    const maxTotal = Math.max(1, ...timeline.map((h) => num(h.total)));
    const bars = timeline.map((h) => {
      const t = num(h.total);
      const hp = num(h.high_plus);
      const hPct = Math.max(2, Math.round((t / maxTotal) * 100));
      const hpPct = t > 0 ? Math.min(100, Math.round((hp / Math.max(1, t)) * 100)) : 0;
      const hourLabel = h.hour ?? '';
      return `<div title="${esc(String(hourLabel))}: всего ${t}, высокая важность ${hp}" style="flex:1;display:flex;flex-direction:column;justify-content:flex-end;min-width:4px;height:100%;">
        <div style="height:${hPct}%;background:var(--color-info);border-radius:2px 2px 0 0;position:relative;overflow:hidden;">
          ${hp > 0 ? `<div style="position:absolute;bottom:0;left:0;right:0;height:${hpPct}%;background:var(--color-bad);"></div>` : ''}
        </div>
      </div>`;
    }).join('');
    const chart = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="text-sm font-semibold text-ink">Активность за 24 часа</div>
        <div class="flex items-center gap-3 text-xs text-faint">
          <span class="inline-flex items-center gap-1"><span style="width:8px;height:8px;border-radius:2px;background:var(--color-info);display:inline-block;"></span>События</span>
          <span class="inline-flex items-center gap-1"><span style="width:8px;height:8px;border-radius:2px;background:var(--color-bad);display:inline-block;"></span>Высокая важность</span>
        </div>
      </div>
      <div style="display:flex;align-items:flex-end;gap:2px;height:120px;margin-top:12px;">${bars || '<div class="text-xs text-faint">Нет данных</div>'}</div>
      ${timeline.length ? `<div class="sv-between sv-note sv-data mt-2">
        <span>${esc(timeline[0].hour)} UTC</span>
        <span>Пик · ${fmtNum(Math.max(...timeline.map(item=>num(item.total))))}</span>
        <span>${esc(timeline.at(-1).hour)} UTC</span>
      </div>` : ''}
    </div>`;

    const topIps = Array.isArray(overview.top_ips) ? overview.top_ips : [];
    const topIpsHtml = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="text-sm font-semibold text-ink">IP источников за 24 часа</div>
      <div class="mt-3 space-y-2">
        ${topIps.length === 0 ? '<div class="text-xs text-faint">Нет источников с важными событиями</div>' : topIps.slice(0, 8).map((row) => {
          const blocked = num(row.blocked) > 0 || row.blocked === true;
          return `<div class="flex items-center justify-between gap-2 flex-wrap">
            <div class="flex items-center gap-2 min-w-0">
              <button type="button" data-filter-ip="${esc(row.ip)}" class="font-mono text-sm text-ink btn-press truncate">${esc(row.ip)}</button>
              ${row.nodes ? `<span class="text-xs text-faint">${esc(String(row.nodes))} нод</span>` : ''}
            </div>
            <div class="flex items-center gap-2">
              <span class="font-mono text-xs text-muted tabular-nums">${fmtNum(row.count)}</span>
              ${blocked
                ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-bad-soft text-bad">Заблокирован</span>'
                : (!isAdmin() ? '' : `<button type="button" data-block-ip="${esc(row.ip)}" class="inline-flex items-center rounded-lg border border-line bg-soft px-2 py-1 text-xs text-bad btn-press">Заблокировать</button>`)}
            </div>
          </div>`;
        }).join('')}
      </div>
    </div>`;

    const cats = Array.isArray(overview.by_category) ? overview.by_category : [];
    const maxCat = Math.max(1, ...cats.map((c) => num(c.count)));
    const catsHtml = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="text-sm font-semibold text-ink">Категории событий (24ч)</div>
      <div class="mt-3 space-y-2">
        ${cats.length === 0 ? '<div class="text-xs text-faint">Событий пока нет</div>' : cats.map((c) => {
          const pct = Math.round((num(c.count) / maxCat) * 100);
          return `<button type="button" data-filter-category="${esc(c.category)}" class="w-full btn-press" style="text-align:left;">
            <div class="flex items-center justify-between text-xs">
              <span class="text-ink">${esc(catLabel(c.category))}</span>
              <span class="font-mono text-muted tabular-nums">${fmtNum(c.count)}</span>
            </div>
            <div style="height:6px;border-radius:3px;background:var(--color-soft);margin-top:4px;overflow:hidden;">
              <div style="height:100%;width:${pct}%;background:var(--color-info);border-radius:3px;"></div>
            </div>
          </button>`;
        }).join('')}
      </div>
    </div>`;

    const priority = Array.isArray(pulse.priority) ? pulse.priority : list(overview.recent_alerts);
    const queue = `<section class="sv-panel sv-stack">
      <div class="sv-between">
        <h3 class="sv-title">Приоритетные инциденты</h3>
        <button type="button" data-nav="alerts" class="sv-link">Все инциденты →</button>
      </div>
      <div class="sv-list">${priority.length ? priority.slice(0,6).map(a => `<button type="button" class="sv-priority btn-press" data-open-case="${num(a.id)}">
          ${a.risk != null ? svSignal(a) : sevBadge(a.severity)}
          <span>
            <strong>${esc(a.title || 'Инцидент')}</strong>
            <span class="sv-caption">${esc([a.server_name || nodeName(a.server_id),a.src_ip,a.status && ALERT_STATUS_LABEL[a.status],a.last_seen_at && fmtAgo(a.last_seen_at)].filter(Boolean).join(' · '))}</span>
            ${a.reason && a.reason !== a.title ? `<span class="sv-caption">${esc(a.reason)}</span>` : ''}
          </span>
          ${a.risk != null ? sevBadge(a.severity) : '→'}
        </button>`).join('') : empty('Открытых инцидентов нет.')}</div>
    </section>`;
    const issues = [
      ['Разрывов в данных',pulse.gaps,'quality'],['Отстающих источников',pulse.lagging,'quality'],
      ['Неотправленных уведомлений',pulse.undelivered,'quality'],
      ['Неработающих агентов',Math.max(0,installed-running),'quality'],
    ].filter(([,n])=>num(n)>0);
    const warnings = issues.length ? `<div class="sv-warning sv-between" role="status">
      <span>${issues.map(([label,n])=>esc(label)+' · '+fmtNum(n)).join('  /  ')}</span>
      ${isAdmin()?svBtn('sources','Проверить источники','quality'):''}</div>` : '';
    const signals = list(pulse.signals);
    const related = signals.length ? `<section class="sv-panel sv-stack sv-tight">
      <div class="sv-between"><h3 class="sv-title">Изменения поведения</h3>
        <button type="button" data-nav="entities" class="sv-link">Все объекты →</button></div>
      <div class="sv-list">${signals.slice(0,5).map((signal,index)=>`<button type="button" data-sv="signal" data-value="${index}" class="sv-line btn-press">
        ${svSignal(signal)}
        <span class="sv-grow"><strong>${esc(signal.value || ENTITY_LABELS[signal.kind] || signal.kind)}</strong>
          <span class="sv-caption">${esc(signal.reason)}</span>
          <span class="sv-caption">${esc([signal.server_id && nodeName(signal.server_id), fmtAgo(signal.ts)].filter(Boolean).join(' · '))}</span>
        </span>
        <span aria-hidden="true">→</span>
      </button>`).join('')}</div>
    </section>` : '';
    return `<div class="sv-stack">
      ${kpis}${warnings}
      ${pulse.storage_paused ? `<div role="alert" class="sv-warning sv-between">
        <span>Приём событий приостановлен из-за размера базы. При ротации буфера на нодах возможны потери.</span>
        ${isAdmin()?svBtn('sources','Проверить хранение','storage'):''}</div>` : ''}
      <div class="sv-aside">
        <div class="sv-stack">${queue}${priority.length>2 ? related : ''}</div>
        <div class="sv-stack">${chart}${priority.length<=2 ? related : ''}${isAdmin()?renderWindows(overview.windows,true):''}</div>
      </div>
      ${disclosure(container, 'sources', 'Источники и категории за сутки',
        `<div class="grid grid-cols-1 sm:grid-cols-2 gap-3">${topIpsHtml}${catsHtml}</div>`)}
      ${isAdmin()?`<section class="sv-stack sv-panel">
        <div class="sv-between">
          <h3 class="sv-title">Карта и аналитика</h3>
          <div class="sv-wrap">${svBtn('overview-analysis',analyticsState.fetching?'Загрузка…':analyticsState.inline?'Обновить анализ':'Показать', '', BTN, analyticsState.fetching)}
            ${analyticsState.inline ? svBtn('overview-collapse','Свернуть','','sv-link') : ''}
          </div>
        </div>
        ${analyticsState.inline ? renderAnalytics(loading) : help('Карта, динамика и техники MITRE ATT&CK загружаются по запросу.')}
      </section>`:''}
    </div>`;
  }

  // ---------- Fail2ban (флот) ----------

  const F2B_STATE_LABEL = {
    active: 'Активен', not_installed: 'Не установлен', stopped: 'Остановлен',
    no_ssh_jail: 'Нет SSH jail', not_checked: 'Не проверен',
  };
  const F2B_STATE_CLASS = {
    active: 'bg-ok-soft text-ok', not_installed: 'bg-soft text-faint', stopped: 'bg-warn-soft text-warn',
    no_ssh_jail: 'bg-warn-soft text-warn', not_checked: 'bg-soft text-muted',
  };

  function renderFail2banSection(fail2banNodes, fail2banTotals, loadError) {
    const t = fail2banTotals || {};
    const cards = `<div class="grid grid-cols-2 lg:grid-cols-3 rounded-xl overflow-hidden border border-line" style="background:var(--color-line);gap:1px">
      ${statCard('Активен', fmtNum(t.active ?? 0), 'нод с рабочим SSH jail', 'shield', 'text-ok')}
      ${statCard('Не установлен', fmtNum(t.not_installed ?? 0), '', 'x', 'text-faint')}
      ${statCard('Остановлен', fmtNum(t.stopped ?? 0), '', 'activity', 'text-warn')}
      ${statCard('Нет SSH jail', fmtNum(t.no_ssh_jail ?? 0), '', 'shield', 'text-warn')}
      ${statCard('Забанено сейчас', fmtNum(t.banned_now ?? 0), 'по всем нодам', 'ban', 'text-bad')}
      ${statCard('Предотвращено инцидентов', fmtNum(t.prevented ?? 0), 'Fail2ban заблокировал адрес раньше порога', 'shield', 'text-info')}
    </div>
    ${num(t.not_checked) || num(t.errors) ? `<div class="text-xs text-muted mt-1">Не проверено нод: <span class="font-mono tabular-nums">${fmtNum(t.not_checked ?? 0)}</span>${num(t.errors) ? ` · ошибок проверки: <span class="font-mono tabular-nums text-warn">${fmtNum(t.errors)}</span>` : ''}</div>` : ''}`;

    const row = (n) => {
      const sid = Number(n.server_id);
      const stateCls = F2B_STATE_CLASS[n.state] || 'bg-soft text-muted';
      const busyKey = `f2b-${sid}`;
      const cfg = [];
      if (n.managed) {
        if (n.maxretry != null) cfg.push(`maxretry ${esc(String(n.maxretry))}`);
        if (n.findtime != null) cfg.push(`findtime ${esc(String(n.findtime))}с`);
        if (n.bantime != null) cfg.push(`bantime ${esc(String(n.bantime))}с`);
      }
      const check = n.last_checked_at
        ? `${fmtTimeShort(n.last_checked_at)}${n.age_sec != null && n.age_sec > 600 ? ' · устарело' : ''}`
        : 'никогда';
      return `<div class="bg-card border border-line rounded-2xl p-4" style="border-left:3px solid ${n.state === 'active' ? 'var(--color-ok)' : n.state === 'stopped' || n.state === 'no_ssh_jail' ? 'var(--color-warn)' : 'var(--color-faint)'};">
        <div class="flex items-center gap-2 flex-wrap">
          <span class="text-sm font-semibold text-ink">${esc(n.name || `#${sid}`)}</span>
          <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${stateCls}">${esc(F2B_STATE_LABEL[n.state] || n.state || 'Неизвестно')}</span>
          ${n.managed ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-info-soft text-info">Управляется Сиреной</span>' : ''}
          ${n.partial ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-warn-soft text-warn">Список банов неполный</span>' : ''}
          ${n.version ? `<span class="text-xs text-faint font-mono">${esc(n.version)}</span>` : ''}
        </div>
        ${n.reason ? `<div class="mt-1 text-xs text-warn">${esc(n.reason)}</div>` : ''}
        <div class="mt-2 flex items-center gap-3 flex-wrap text-xs text-faint">
          ${cfg.length ? `<span>${cfg.join(' · ')}</span>` : ''}
          <span>Забанено: <span class="font-mono tabular-nums text-muted">${fmtNum(n.banned_now)}</span> сейчас · <span class="font-mono tabular-nums text-muted">${fmtNum(n.banned_total)}</span> всего</span>
          <span>Проверка: <span class="text-muted">${esc(check)}</span></span>
        </div>
        ${n.last_error ? `<div class="mt-1 text-xs text-bad break-words">${esc(n.last_error)}</div>` : ''}
        ${isReadOnly() ? '' : `<div class="mt-3 flex items-center gap-2 flex-wrap">
          <button type="button" data-f2b-refresh="${sid}" class="${BTN}" ${isBusy(busyKey) ? 'disabled' : ''}>${isBusy(busyKey) ? 'Проверка…' : 'Проверить'}</button>
          <button type="button" data-node-fail2ban="${sid}" class="${BTN_PRIMARY}">${n.installed ? 'Настроить' : 'Установить'}</button>
        </div>`}
      </div>`;
    };

    const term = String(fail2banView.q || '').trim().toLowerCase();
    const allBans = fail2banNodes.flatMap((n) => (Array.isArray(n.bans) ? n.bans : []));
    const bans = term
      ? allBans.filter((b) => String(b.ip).includes(term) || String(b.jail).toLowerCase().includes(term) || String(b.server_name || '').toLowerCase().includes(term))
      : allBans;
    const anyPartial = fail2banNodes.some((n) => n.partial);
    const bansHtml = `<div class="bg-card border border-line rounded-2xl p-4 space-y-3">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div class="text-sm font-semibold text-ink">Заблокированные адреса <span class="font-mono tabular-nums text-muted">(${fmtNum(allBans.length)})</span></div>
        <input type="search" data-f2b-search value="${esc(fail2banView.q)}" placeholder="Поиск по IP, jail или ноде" class="${INPUT_CLS}" style="max-width:16rem" aria-label="Поиск заблокированных адресов" />
      </div>
      ${anyPartial ? '<div class="text-xs text-warn">Список банов получен не полностью: на части нод забанено больше адресов, чем передаёт Fail2ban (не более 200 на jail).</div>' : ''}
      <div class="space-y-2" style="max-height:20rem;overflow:auto">
        ${bans.length === 0 ? `<div class="text-xs text-faint">${term ? 'Ничего не найдено' : 'Забаненных адресов нет'}</div>` : bans.map((b) => `<div class="flex items-center justify-between gap-2 flex-wrap border border-line rounded-xl px-3 py-2">
          <div class="min-w-0 flex items-center gap-2 flex-wrap">
            <span class="font-mono text-xs text-ink">${esc(b.ip)}</span>
            <span class="text-xs text-faint">jail <span class="font-mono">${esc(b.jail)}</span> · ${esc(b.server_name || nodeName(b.server_id))}</span>
          </div>
          ${isReadOnly() ? '' : `<button type="button" data-f2b-unban="${esc(b.ip)}" data-f2b-jail="${esc(b.jail)}" data-f2b-server="${Number(b.server_id)}" class="${BTN}">Разблокировать</button>`}
        </div>`).join('')}
      </div>
    </div>`;

    const checkAll = fail2banView.checkAll;
    const checkBar = checkAll
      ? `<div class="bg-info-soft text-info rounded-xl p-3 text-sm">Проверка нод: ${fmtNum(checkAll.done)} из ${fmtNum(checkAll.total)}${checkAll.errors ? `, ошибок: ${fmtNum(checkAll.errors)}` : ''}…</div>`
      : '';

    return `<div class="space-y-4">
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${cards}
      ${isReadOnly() ? '' : `<div class="flex items-center gap-2 flex-wrap">
        <button type="button" data-f2b-check-all class="${BTN}" ${checkAll || !fail2banNodes.length ? 'disabled' : ''}>${checkAll ? 'Проверка…' : 'Проверить все'}</button>
        <span class="text-xs text-faint">Проверки выполняются по очереди, ошибка одной ноды не останавливает остальные</span>
      </div>`}
      ${checkBar}
      <div class="space-y-3">
        ${fail2banNodes.length === 0 ? '<div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">Ноды не найдены</div>' : fail2banNodes.map(row).join('')}
      </div>
      ${bansHtml}
    </div>`;
  }

  function renderPorts(nodes, loadError) {
    const f = portsState.filter;
    const s = portsState.summary;
    const nodeOptions = ['<option value="">Все ноды</option>']
      .concat(nodes.map((n) => `<option value="${Number(n.server_id)}" ${String(f.server_id) === String(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
    const stats = `<div class="grid grid-cols-2 lg:grid-cols-4 rounded-xl overflow-hidden border border-line" style="background:var(--color-line);gap:1px">
      ${statCard('Всего портов', fmtNum(s.total), 'Снимок слушающих сокетов', 'server')}
      ${statCard('Внешние', fmtNum(s.external), 'Доступны извне (0.0.0.0 / ::)', 'activity')}
      ${statCard('Неожиданные', fmtNum(s.unexpected), 'Неизвестны панели и baseline', 'alert', num(s.unexpected) > 0 ? 'text-bad' : 'text-ok')}
      ${statCard('Ожидаемые', fmtNum(num(s.panel) + num(s.baseline)), `Панель: ${fmtNum(s.panel)} · Baseline: ${fmtNum(s.baseline)}`, 'shield', 'text-ok')}
    </div>`;

    const filters = `<div class="bg-card border border-line rounded-2xl p-3 flex items-center gap-2 flex-wrap">
      <select data-pf="server_id" class="${INPUT_CLS}" style="width:auto;max-width:100%">${nodeOptions}</select>
      <select data-pf="protocol" class="${INPUT_CLS}" style="width:auto;">
        <option value="">Все протоколы</option>
        <option value="tcp" ${f.protocol === 'tcp' ? 'selected' : ''}>TCP</option>
        <option value="udp" ${f.protocol === 'udp' ? 'selected' : ''}>UDP</option>
      </select>
      <select data-pf="classification" class="${INPUT_CLS}" style="width:auto;">
        <option value="">Все классы</option>
        <option value="unexpected" ${f.classification === 'unexpected' ? 'selected' : ''}>Неожиданные</option>
        <option value="panel" ${f.classification === 'panel' ? 'selected' : ''}>Панель</option>
        <option value="baseline" ${f.classification === 'baseline' ? 'selected' : ''}>Одобренные (baseline)</option>
        <option value="local" ${f.classification === 'local' ? 'selected' : ''}>Локальные</option>
      </select>
      <input data-pf="q" type="text" value="${esc(f.q)}" placeholder="Порт, процесс, контейнер…" class="${INPUT_CLS} flex-1 min-w-40" />
      <button type="button" data-ports-apply class="${BTN}">Применить</button>
    </div>`;

    const list = portsState.ports.length === 0
      ? `<div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">${portsState.loaded ? 'Нет данных по портам. Нажмите «Сканировать все ноды», чтобы получить живой снимок.' : 'Загрузка портов…'}</div>`
      : `<div class="space-y-2">${portsState.ports.map((p) => `<div class="bg-card border border-line rounded-2xl p-4 flex items-start justify-between gap-3 flex-wrap" ${p.classification === 'unexpected' ? 'style="border-left:3px solid var(--color-bad);"' : ''}>
          <div class="min-w-0 flex-1 space-y-1">
            <div class="flex items-center gap-2 flex-wrap">
              <span class="font-mono text-sm font-bold text-ink tabular-nums">${esc(String(p.protocol || 'tcp').toUpperCase())}/${Number(p.port)}</span>
              <span class="font-mono text-xs text-muted">${esc(p.bind_addr)}</span>
              <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${PORT_CLASS_STYLE[p.classification] || 'bg-soft text-muted'}">${esc(PORT_CLASS_LABEL[p.classification] || p.classification)}</span>
              <span class="text-xs text-muted">${esc(p.server_name || nodeName(p.server_id))}</span>
              ${p.docker_container ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-mono bg-info-soft text-info">docker: ${esc(p.docker_container)}</span>` : ''}
            </div>
            <div class="text-xs text-faint flex items-center gap-3 flex-wrap">
              ${p.process_name ? `<span>Процесс: <span class="font-mono text-muted">${esc(p.process_name)}</span>${num(p.pid) > 1 ? ` (PID ${num(p.pid)})` : ''}</span>` : '<span>Процесс: —</span>'}
              ${p.baseline_comment ? `<span>Комментарий: <span class="text-muted">${esc(p.baseline_comment)}</span></span>` : ''}
              <span>Снимок: ${fmtAgo(p.last_seen_at)}</span>
            </div>
            ${p.cmdline ? `<div class="font-mono text-xs text-faint truncate">${esc(p.cmdline)}</div>` : ''}
          </div>
          ${isReadOnly() ? '' : `<div class="flex items-center gap-2 flex-wrap shrink-0">
            ${p.baseline_id
              ? `<button type="button" data-port-unbaseline="${Number(p.baseline_id)}" class="${BTN}">Снять baseline</button>`
              : `<button type="button" data-port-baseline-open="${Number(p.server_id)}" data-port-proto="${esc(p.protocol)}" data-port-num="${Number(p.port)}" data-port-proc="${esc(p.process_name || '')}" class="${BTN}">Одобрить</button>`}
            <button type="button" data-port-to-case="${Number(p.server_id)}" data-port-proto="${esc(p.protocol)}" data-port-num="${Number(p.port)}" data-port-proc="${esc(p.process_name || '')}" data-port-pid="${num(p.pid)}" class="${BTN}">В расследование</button>
            ${num(p.pid) > 1 ? `<button type="button" data-kill-pid="${num(p.pid)}" data-kill-server="${Number(p.server_id)}" class="${BTN_BAD}">Убить PID</button>` : ''}
          </div>`}
        </div>`).join('')}</div>`;

    return `<div class="space-y-4">
      ${stats}
      ${filters}
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${list}
    </div>`;
  }

  // ---------- Ноды ----------

  function renderNodes({ nodes, windows, fail2banNodes, hygieneNodes, loading, loadError }) {
    const rows = nodes;
    const f2bByServer = new Map(fail2banNodes.map((r) => [Number(r.server_id), r]));
    const hygByServer = new Map(hygieneNodes.map((r) => [Number(r.server_id), r]));
    const card = (n) => {
      const st = n.installed ? (n.status || 'stopped') : 'not_installed';
      const err = n.last_error ? `<div class="mt-2 bg-bad-soft text-bad rounded-xl p-3 text-xs break-all">${esc(n.last_error)}</div>` : '';
      const modules = Array.isArray(n.modules)
        ? n.modules
        : (n.modules && typeof n.modules === 'object' ? Object.entries(n.modules).filter(([, v]) => Boolean(v)).map(([k]) => k) : []);
      const busyKey = `node-${n.server_id}`;
      const dis = isBusy(busyKey) ? 'disabled' : '';
      const f2b = f2bByServer.get(Number(n.server_id));
      const hyg = hygByServer.get(Number(n.server_id));
      const hygTone = hyg?.score == null ? 'bg-soft text-muted' : (hyg.score >= 80 ? 'bg-ok-soft text-ok' : hyg.score >= 55 ? 'bg-warn-soft text-warn' : 'bg-bad-soft text-bad');
      const btns = isReadOnly() ? '' : `<div class="mt-3 flex items-center gap-2 flex-wrap">
        ${!n.installed ? `<button type="button" data-node-install="${Number(n.server_id)}" class="${BTN_PRIMARY}" ${dis}>Установить</button>` : ''}
        ${n.installed ? `<button type="button" data-node-sync="${Number(n.server_id)}" class="${BTN}" ${dis}>${icon('refresh', 'h-4 w-4')}Синхронизировать</button>` : ''}
        ${disclosure(container, 'tools-' + Number(n.server_id), 'Проверки и обслуживание', `
          <div class="flex flex-wrap gap-2">
            ${n.installed ? `<button type="button" data-node-protect="${Number(n.server_id)}" class="${BTN}" ${dis}>Ограничить права файлов</button>` : ''}
            <button type="button" data-node-fail2ban="${Number(n.server_id)}" class="${BTN}" ${dis}>Fail2ban</button>
            <button type="button" data-node-hygiene="${Number(n.server_id)}" class="${BTN}" ${dis}>Аудит гигиены</button>
            <button type="button" data-node-ports="${Number(n.server_id)}" class="${BTN}" ${dis}>Порты</button>
            ${n.installed ? `<button type="button" data-node-logs="${Number(n.server_id)}" class="${BTN}" ${dis}>${icon('logs', 'h-4 w-4')}Журнал</button>` : ''}
            ${n.installed ? `<button type="button" data-node-install="${Number(n.server_id)}" class="${BTN}" ${dis}>Переустановить</button>` : ''}
            ${n.installed ? `<button type="button" data-node-remove="${Number(n.server_id)}" class="${BTN_BAD}" ${dis}>${icon('trash', 'h-4 w-4')}Удалить</button>` : ''}
          </div>
        `)}
      </div>`;
      const readOnlyBtns = '';
      return `<div class="bg-card border border-line rounded-2xl p-4">
        <div class="flex items-center justify-between gap-2 flex-wrap">
          <div class="min-w-0">
            <div class="text-sm font-semibold text-ink truncate">${esc(n.name || n.host || `Нода #${n.server_id}`)}</div>
            <div class="text-xs text-faint font-mono truncate">${esc(n.host || '')}</div>
          </div>
          <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${NODE_STATUS_CLASS[st] || NODE_STATUS_CLASS.not_installed}">${esc(NODE_STATUS_LABEL[st] || st)}</span>
        </div>
        <div class="mt-2 flex items-center gap-2 flex-wrap text-xs">
          ${n.installed && n.auditd_mode ? pill(({active:'auditd активен',fallback:'Выборка /proc',disabled:'Сбор процессов отключён'})[n.auditd_mode] || 'auditd · нет данных',n.auditd_mode==='active'?'ok':'muted') : ''}
          ${n.installed && n.firewall_backend ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 font-medium bg-info-soft text-info">${esc(n.firewall_backend)}</span>` : ''}
          ${n.installed && n.agent_version ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 font-medium bg-soft text-muted font-mono">v${esc(n.agent_version)}</span>` : ''}
          ${f2b ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 font-medium ${f2b.running ? 'bg-ok-soft text-ok' : f2b.installed ? 'bg-warn-soft text-warn' : 'bg-soft text-faint'}">Fail2ban: ${f2b.running ? `активен (${fmtNum(f2b.banned_now ?? f2b.banned_total ?? 0)})` : f2b.installed ? 'остановлен' : 'нет'}</span>` : ''}
          ${hyg?.score != null ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 font-medium font-mono tabular-nums ${hygTone}">Гигиена: ${num(hyg.score)}/${num(hyg.max_score, 100)}</span>` : ''}
          ${modules.length ? disclosure(container, 'modules-' + Number(n.server_id), 'Модули', `
            <div class="flex flex-wrap gap-2">
              ${modules.map((m) => `<span class="inline-flex items-center rounded-lg px-2 py-0.5 font-medium bg-accent-soft text-accent">${esc(MODULES.find(mod=>mod.key===m)?.label || catLabel(m))}</span>`).join('')}
            </div>
          `) : ''}
        </div>
        ${n.installed ? `<div class="mt-2 flex items-center gap-3 flex-wrap text-xs text-faint">
          <span>Событий: <span class="font-mono tabular-nums text-muted">${fmtNum(n.events_total)}</span></span>
          <span>Инциденты: <span class="font-mono tabular-nums ${num(n.open_alerts) > 0 ? 'text-warn' : 'text-muted'}">${fmtNum(n.open_alerts)}</span></span>
          <span>Блокировки: <span class="font-mono tabular-nums text-muted">${fmtNum(n.active_blocks)}</span></span>
          <span>Синхронизация: <span class="text-muted">${fmtAgo(n.last_sync_at)}</span></span>
        </div>` : ''}
        ${err}
        ${n.sync_stale ? '<p class="text-xs text-warn mt-2">Данные Linux устарели. Запустите синхронизацию и проверьте связь с коллектором.</p>' : ''}
        ${recentHealth('linux-'+Number(n.server_id),n.history)}
        ${btns}${readOnlyBtns}
      </div>`;
    };

    return `<div class="space-y-4">
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${renderWindows(windows)}
      ${windows.length && rows.length ? '<h3 class="text-lg font-semibold text-ink">Linux</h3>' : ''}
      ${!rows.length && windows.length ? '' : rows.length === 0
        ? `<div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">${loading ? 'Загрузка нод…' : 'Ноды не найдены. Добавьте серверы в панель, чтобы установить агенты.'}</div>`
        : `<div class="grid grid-cols-1 sm:grid-cols-2 gap-3">${rows.map(card).join('')}</div>`}
    </div>`;
  }

  return {
    windowsDraft, portsState, fail2banView,
    renderOverview, renderNodes, renderPorts, renderFail2banSection,
  };
}
