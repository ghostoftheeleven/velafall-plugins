/**
 * AdGuard Home — самодостаточный клиентский ESM-модуль плагина для Velafall Panel Runtime v2.
 * Все запросы выполняются только в API плагина /api/p/adguard-home.
 */

const DEFAULT_WEB_PORT = 8084;

const STATUS_LABEL = {
  running: 'Работает',
  stopped: 'Остановлен',
  not_installed: 'Не установлен',
};

const STATUS_CLASS = {
  running: 'bg-ok-soft text-ok',
  stopped: 'bg-warn-soft text-warn',
  not_installed: 'bg-soft text-muted',
};

const ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>',
  shieldOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m2 2 20 20"/><path d="M5 5a1 1 0 0 0-1 1v7c0 5 3.5 7.5 7.67 8.94a1 1 0 0 0 .67.01c2.35-.82 4.48-1.97 5.9-3.71"/><path d="M9.309 3.652A12.252 12.252 0 0 0 11.24 2.28a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1v7a9.784 9.784 0 0 1-.08 1.264"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/></svg>',
  external: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>',
};

// Один автономный ESM-бандл. При перерисовке переносим только состояние раскрытия.
function disclosure(root, key, label, content, initiallyOpen = false) {
  if (!content.trim()) return '';
  const open = root.querySelector?.(`details[data-panel="${key}"]`)?.open ?? initiallyOpen;
  return `<details data-panel="${key}" ${open ? 'open' : ''} class="min-w-0 rounded-lg bg-paper px-3 text-sm">
    <summary class="cursor-pointer min-h-10 py-2.5 text-sm font-medium text-brand">${esc(label)}</summary>
    <div class="space-y-2 pb-3">${content}</div>
  </details>`;
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function icon(name, className) {
  return ICONS[name].replace('<svg ', `<svg class="${className}" `);
}

function pluginBase(ctx) {
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'adguard-home')}`;
}

function apiFetch(ctx, path, init = {}) {
  return ctx.apiFetch(`${pluginBase(ctx)}${path}`, init);
}

function allServers(ctx) {
  const list = typeof ctx.getServers === 'function' ? ctx.getServers() : ctx.servers;
  return Array.isArray(list) ? list : [];
}

function isRemote(server) {
  return Boolean(server?.remote_panel_id);
}

function formatHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

function webUrlFor(host, port) {
  return `http://${formatHost(host)}:${port}`;
}

function formatNumber(n) {
  if (typeof n !== 'number' || !Number.isFinite(n)) return '—';
  return n.toLocaleString('ru-RU');
}

function parsePortInput(raw) {
  const num = Number(String(raw ?? '').trim());
  if (!Number.isInteger(num) || num < 1024 || num > 65535 || num === 3000) return null;
  return num;
}

const DEFAULT_ALLOWED_CLIENTS = [
  '127.0.0.0/8',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '::1',
  'fc00::/7',
];

function stringList(value) {
  return Array.isArray(value) ? value.filter((item) => typeof item === 'string') : [];
}

function effectiveAllowedClients(customEntries) {
  const result = [];
  const seen = new Set();
  for (const value of [...DEFAULT_ALLOWED_CLIENTS, ...stringList(customEntries)]) {
    const key = value.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(value);
    }
  }
  return result;
}

function renderAccessSection({ serverId, state, saved, draft, readOnly, busy, wide = false }) {
  const custom = stringList(state?.custom_allowed_clients ?? saved?.custom_allowed_clients);
  const effective = effectiveAllowedClients(custom);
  const actual = Array.isArray(state?.allowed_clients) ? stringList(state.allowed_clients) : null;
  const openResolver = state?.access_restricted === false || (actual !== null && actual.length === 0);
  const unknown = actual === null;
  const shown = actual !== null && actual.length > 0 ? actual : effective;
  const draftValue = draft ?? custom.join('\n');
  const broad = custom.some((value) => value === '0.0.0.0/0' || value === '::/0');
  const tone = openResolver ? 'border-line bg-bad-soft' : unknown ? 'border-line bg-warn-soft' : 'border-line bg-paper';
  const badge = openResolver
    ? '<span class="rounded-full bg-bad-soft px-2.5 py-1 text-xs font-semibold text-bad">Open resolver</span>'
    : unknown
      ? '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Доступ не проверен</span>'
      : '<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Доступ ограничен</span>';
  const message = openResolver
    ? 'Критично: список allowed_clients пуст, поэтому DNS отвечает любому адресу в интернете и может использоваться для amplification-атак. Нажмите кнопку ниже, чтобы закрыть резолвер.'
    : unknown
      ? 'Не удалось прочитать фактический список доступа AdGuard Home. Проверьте статус ноды; не используйте сервер как публичный открытый резолвер.'
      : 'Порт 53 опубликован на сетевых интерфейсах ноды, но AdGuard Home отвечает только клиентам из allowed_clients. Базово разрешены loopback и частные/VPN-подсети.';
  const broadWarning = broad
    ? '<p class="mt-2 text-xs font-semibold text-bad">В списке есть 0.0.0.0/0 или ::/0 — это снова делает резолвер публичным. Оставляйте такие записи только осознанно.</p>'
    : '';
  const editor = readOnly ? '' : `<label class="mt-2 block text-xs text-muted">
      <span>Дополнительные IP/CIDR клиентов (по одному в строке или через запятую):</span>
      <textarea rows="3" data-access-input="${Number(serverId)}" ${busy ? 'disabled' : ''} class="mt-1 w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" placeholder="203.0.113.10&#10;198.51.100.0/24">${esc(draftValue)}</textarea>
    </label>
    <div class="mt-2 flex flex-wrap items-center gap-2">
      <button type="button" data-access-save="${Number(serverId)}" ${busy ? 'disabled' : ''} class="min-h-10 inline-flex items-center rounded-lg border border-line bg-soft px-3 text-xs font-semibold text-ink btn-press disabled:opacity-50">
        ${openResolver ? 'Закрыть open resolver' : 'Сохранить доступ'}
      </button>
      <span class="text-xs text-faint">Базовые подсети добавляются автоматически и не требуют ввода.</span>
    </div>`;

  return `<div class="rounded-lg border ${tone} px-3 py-2${wide ? ' sm:col-span-2' : ''}">
    <div class="flex flex-wrap items-center gap-2">
      <div class="min-w-0 flex-1 text-xs font-semibold text-ink">Доступ к DNS (allowed_clients)</div>
      ${badge}
    </div>
    <p class="mt-1 text-xs ${openResolver ? 'font-semibold text-bad' : 'text-muted'}">${esc(message)}</p>
    ${broadWarning}
    <div class="mt-2 rounded-lg border border-line bg-soft px-2.5 py-2">
      <div class="text-xs text-faint">Эффективный список</div>
      <code class="mt-1 block break-all font-mono text-xs text-ink">${esc(shown.join(', '))}</code>
    </div>
    ${editor}
  </div>`;
}

function renderWebBindControl({ serverId = null, checked = false, readOnly = false, busy = false }) {
  const attribute = serverId === null || serverId === undefined
    ? 'data-bind-local-input'
    : `data-bind-local-input="${Number(serverId)}"`;
  const stateText = checked
    ? 'Веб-админка доступна только на 127.0.0.1 ноды. Для удалённого входа настройте HTTPS через Caddy Manager или используйте SSH-туннель.'
    : 'Внимание: веб-админка доступна по открытому HTTP на всех интерфейсах (0.0.0.0). Basic Auth отправляет логин и пароль без шифрования; используйте VPN или SSH-туннель либо включите локальную привязку.';
  return `<div class="rounded-lg border ${checked ? 'border-line bg-paper' : 'border-line bg-warn-soft'} px-3 py-2">
    <label class="flex items-start gap-2 text-xs font-semibold text-ink">
      <input type="checkbox" ${attribute} ${checked ? 'checked' : ''} ${readOnly || busy ? 'disabled' : ''} class="mt-0.5 h-4 w-4 rounded border-line text-brand disabled:opacity-50" />
      <span>${esc('Веб-админка только на localhost ноды (127.0.0.1)')}</span>
    </label>
    <p class="mt-1 text-xs ${checked ? 'text-muted' : 'font-semibold text-warn'}">${esc(stateText)}</p>
    <p class="mt-1 text-xs text-faint">${esc('Настройка применяется при установке или пересоздании контейнера.')}</p>
  </div>`;
}

function actionLabel(state) {
  if (state?.status === 'running') return 'Перезапустить';
  if (state?.status === 'stopped') return 'Восстановить';
  return 'Установить AdGuard Home';
}

async function copyValue(ctx, label, value) {
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    ctx.toast?.(`${label}: скопировано`, 'success');
  } catch {
    ctx.toast?.('Не удалось скопировать в буфер обмена', 'error');
  }
}

function renderStatsBar(stats) {
  if (!stats) return '';
  return `<div class="grid grid-cols-1 sm:grid-cols-3 gap-2 border-y border-line py-2">
    <div class="flex flex-wrap items-center justify-between gap-2 sm:block px-2 py-1">
      <div class="text-xs text-faint">Запросы за сутки</div>
      <div class="mt-0.5 font-mono text-lg font-semibold tabular-nums text-ink">${esc(formatNumber(stats.queries))}</div>
    </div>
    <div class="flex flex-wrap items-center justify-between gap-2 sm:block px-2 py-1">
      <div class="text-xs text-faint">Заблокировано</div>
      <div class="mt-0.5 font-mono text-lg font-semibold tabular-nums text-ok">${esc(formatNumber(stats.blocked))} <span class="text-xs font-normal text-muted">(${esc(stats.blocked_percent)}%)</span></div>
    </div>
    <div class="flex flex-wrap items-center justify-between gap-2 sm:block px-2 py-1">
      <div class="text-xs text-faint">Отклик DNS</div>
      <div class="mt-0.5 font-mono text-lg font-semibold tabular-nums text-ink">${stats.avg_ms !== null && stats.avg_ms !== undefined ? `${esc(stats.avg_ms)} мс` : '—'}</div>
    </div>
  </div>`;
}

function renderProtectionBadge(state) {
  if (!state || state.status !== 'running' || typeof state.protection_enabled !== 'boolean') return '';
  return state.protection_enabled
    ? '<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Защита вкл</span>'
    : '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Защита на паузе</span>';
}

const FILTER_PRESET_OPTIONS = [
  { id: 'oisd_big', label: 'OISD Big' },
  { id: 'ruadlist', label: 'RU AdList' },
  { id: 'adguard_dns', label: 'AdGuard DNS' },
  { id: 'hagezi_pro', label: 'HaGeZi Pro' },
];

function busyText(action) {
  const labels = {
    refresh: 'Проверка AdGuard Home…',
    install: 'Установка и автонастройка AdGuard Home…',
    protection: 'Переключение защиты AdGuard Home…',
    access: 'Обновление списка доступа DNS…',
    restart: 'Быстрый перезапуск контейнера AdGuard Home…',
    update: 'Загрузка образа и обновление AdGuard Home…',
    logs: 'Чтение последних строк журнала контейнера…',
    'use-vpn': 'Проверка AdGuard Home и установка DNS для VPN-подписок…',
    rewrites: 'Обращение к API DNS-перезаписей AdGuard Home…',
    preset: 'Подключение списка фильтрации AdGuard Home…',
    tls: 'Выпуск сертификата и перенастройка DoH/DoT…',
    remove: 'Удаление AdGuard Home…',
  };
  return labels[action] || 'Операция AdGuard Home выполняется…';
}

function tlsOf(state, saved) {
  return state?.tls || saved?.tls || null;
}

function usedAsVpnDns(state, saved) {
  if (typeof state?.used_as_vpn_dns === 'boolean') return state.used_as_vpn_dns;
  return Boolean(saved?.used_as_vpn_dns);
}

function formatTlsExpiry(value) {
  const num = Number(value);
  if (!Number.isFinite(num) || num <= 0) return 'неизвестен';
  return new Date(num).toLocaleString('ru-RU');
}

function renderVpnDnsControl({ serverId, active, busy, readOnly, wide = false }) {
  return `<div class="rounded-lg border border-line ${active ? 'bg-ok-soft' : 'bg-paper'} px-3 py-2${wide ? ' sm:col-span-2' : ''}">
    <div class="flex flex-wrap items-center gap-2">
      <div class="min-w-0 flex-1 text-xs font-semibold text-ink">DNS для VPN-подписок</div>
      ${active ? '<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Активен как DNS для VPN</span>' : ''}
    </div>
    <p class="mt-1 text-xs text-muted">${esc(active ? 'Клиентские подписки уже используют адрес этой ноды как DNS.' : 'В один клик подставить адрес этой ноды в настройку subscription_dns панели. Перед этим плагин проверит, что AdGuard Home запущен.')}</p>
    ${readOnly ? '' : `<button type="button" data-use-vpn="${Number(serverId)}" ${busy ? 'disabled' : ''} class="mt-2 min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
      ${icon('shield', 'h-3.5 w-3.5')}
      Использовать как DNS для VPN
    </button>`}
  </div>`;
}

function renderMaintenanceControl({ serverId, busy, readOnly, wide = false }) {
  if (readOnly) return '';
  return `<div class="rounded-lg border border-line bg-paper px-3 py-2${wide ? ' sm:col-span-2' : ''}">
    <div class="text-xs font-semibold text-ink">Обслуживание контейнера</div>
    <div class="mt-2 flex flex-wrap items-center gap-2">
      <button type="button" data-restart="${Number(serverId)}" ${busy ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
        ${icon('refresh', `h-3.5 w-3.5 ${busy === 'restart' ? 'animate-spin' : ''}`)}
        Быстрый перезапуск
      </button>
      <button type="button" data-update="${Number(serverId)}" ${busy ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
        ${icon('refresh', `h-3.5 w-3.5 ${busy === 'update' ? 'animate-spin' : ''}`)}
        Обновить образ
      </button>
      <button type="button" data-logs="${Number(serverId)}" ${busy ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
        ${icon('eye', 'h-3.5 w-3.5')}
        Журнал
      </button>
    </div>
  </div>`;
}

function renderLogsSection({ serverId, entry, busy, wide = false }) {
  if (!entry?.open) return '';
  return `<div class="rounded-lg border border-line bg-paper px-3 py-2${wide ? ' sm:col-span-2' : ''}">
    <div class="flex flex-wrap items-center gap-2">
      <div class="min-w-0 flex-1 text-xs font-semibold text-ink">Последние 100 строк журнала</div>
      <button type="button" data-logs-refresh="${Number(serverId)}" ${busy ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
        ${icon('refresh', `h-3.5 w-3.5 ${busy === 'logs' ? 'animate-spin' : ''}`)}
        Обновить
      </button>
    </div>
    <textarea rows="8" readonly class="mt-2 w-full rounded-lg border border-line bg-soft px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand">${esc(entry.text || 'Журнал пуст')}</textarea>
  </div>`;
}

function renderRewritesSection({ serverId, items, domainDraft, answerDraft, busy, readOnly, wide = false }) {
  const list = Array.isArray(items) ? items : null;
  const rows = list === null
    ? '<p class="mt-2 text-xs text-faint">Список ещё не загружен. Нажмите «Обновить», чтобы прочитать его через локальный API AdGuard Home.</p>'
    : list.length === 0
      ? '<p class="mt-2 text-xs text-muted">DNS-перезаписей пока нет.</p>'
      : list.map((item) => `<div class="mt-2 flex min-w-0 items-center gap-2 rounded-lg border border-line bg-soft px-2.5 py-2">
          <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(item.domain)} → ${esc(item.answer)}</code>
          ${item.enabled === false ? '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">выкл</span>' : ''}
          ${readOnly ? '' : `<button type="button" data-rewrite-delete="${Number(serverId)}" data-domain="${esc(item.domain)}" data-answer="${esc(item.answer)}" ${busy ? 'disabled' : ''} class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-bad disabled:opacity-50" aria-label="Удалить DNS-перезапись">${icon('trash', 'h-4 w-4')}</button>`}
        </div>`).join('');
  return `<div class="rounded-lg border border-line bg-paper px-3 py-2${wide ? ' sm:col-span-2' : ''}">
    <div class="flex flex-wrap items-center gap-2">
      <div class="min-w-0 flex-1 text-xs font-semibold text-ink">DNS-перезаписи</div>
      <button type="button" data-rewrites-load="${Number(serverId)}" ${busy ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
        ${icon('refresh', `h-3.5 w-3.5 ${busy === 'rewrites' ? 'animate-spin' : ''}`)}
        Обновить
      </button>
    </div>
    ${readOnly ? '' : `<div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
      <input type="text" data-rewrite-domain="${Number(serverId)}" value="${esc(domainDraft || '')}" ${busy ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" placeholder="example.com или *.example.com" />
      <input type="text" data-rewrite-answer="${Number(serverId)}" value="${esc(answerDraft || '')}" ${busy ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" placeholder="192.0.2.10 или target.example.com" />
    </div>
    <button type="button" data-rewrite-add="${Number(serverId)}" ${busy ? 'disabled' : ''} class="mt-2 min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
      ${icon('shield', 'h-3.5 w-3.5')}
      Добавить перезапись
    </button>`}
    ${rows}
  </div>`;
}

function renderFilterPresetsSection({ serverId, busy, readOnly, wide = false }) {
  if (readOnly) return '';
  return `<div class="rounded-lg border border-line bg-paper px-3 py-2${wide ? ' sm:col-span-2' : ''}">
    <div class="text-xs font-semibold text-ink">Пресеты блоклистов</div>
    <p class="mt-1 text-xs text-muted">Быстрое подключение популярных списков фильтрации через API AdGuard Home. Повторное нажатие не создаёт дубликаты.</p>
    <div class="mt-2 flex flex-wrap items-center gap-2">
      ${FILTER_PRESET_OPTIONS.map((preset) => `<button type="button" data-filter-preset="${esc(preset.id)}" data-preset-server="${Number(serverId)}" ${busy ? 'disabled' : ''} class="min-h-10 inline-flex items-center rounded-lg border border-line bg-soft px-3 text-xs font-semibold text-ink btn-press disabled:opacity-50">${esc(preset.label)}</button>`).join('')}
    </div>
  </div>`;
}

function renderTlsSection({ serverId, state, saved, draft, busy, readOnly, wide = false, renderField }) {
  const tls = tlsOf(state, saved) || {};
  const enabled = Boolean(tls.enabled);
  const domain = draft?.domain ?? tls.domain ?? '';
  const dohPort = draft?.dohPort ?? String(tls.doh_port || 443);
  const dotPort = draft?.dotPort ?? String(tls.dot_port || 853);
  if (enabled) {
    return `<div class="rounded-lg border border-line bg-paper px-3 py-2${wide ? ' sm:col-span-2' : ''}">
      <div class="flex flex-wrap items-center gap-2">
        <div class="min-w-0 flex-1 text-xs font-semibold text-ink">HTTPS + DoH/DoT</div>
        <span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Включено</span>
      </div>
      <div class="mt-2 grid grid-cols-1 gap-2">
        ${renderField('DoH-ссылка', tls.doh_url)}
        ${renderField('DoT-ссылка', tls.dot_url)}
      </div>
      <p class="mt-2 text-xs text-muted">Домен: <code class="font-mono text-ink">${esc(tls.domain || '—')}</code>; сертификат действителен до: <span class="font-mono tabular-nums text-ink">${esc(formatTlsExpiry(tls.cert_expires_at))}</span>. Автопродление выполняется панелью каждые 12 часов при приближении срока.</p>
      ${readOnly ? '' : `<button type="button" data-tls-disable="${Number(serverId)}" ${busy ? 'disabled' : ''} class="mt-2 min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50">
        ${icon('trash', 'h-3.5 w-3.5')}
        Отключить TLS
      </button>`}
    </div>`;
  }
  if (readOnly) return '';
  return `<div class="rounded-lg border border-line bg-paper px-3 py-2${wide ? ' sm:col-span-2' : ''}">
    <div class="text-xs font-semibold text-ink">HTTPS + DoH/DoT</div>
    <p class="mt-1 text-xs text-muted">Выпуск Let's Encrypt через общий ACME DNS-01 панели, публикация DoH и DoT на выбранных портах. Если панель старая, сервер вернёт понятную ошибку 501.</p>
    <div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
      <input type="text" data-tls-domain="${Number(serverId)}" value="${esc(domain)}" ${busy ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" placeholder="dns.example.com" />
      <input type="password" data-tls-token="${Number(serverId)}" value="${esc(draft?.cfToken || '')}" ${busy ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" placeholder="Cloudflare API Token (необязательно)" autocomplete="off" />
    </div>
    <div class="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted">
      <label class="flex items-center gap-2"><span>DoH/HTTPS:</span><input type="number" min="1" max="65535" data-tls-doh="${Number(serverId)}" value="${esc(dohPort)}" ${busy ? 'disabled' : ''} class="w-20 rounded-lg border border-line bg-paper px-2.5 py-1.5 font-mono text-xs text-ink focus:outline-none focus:border-brand" /></label>
      <label class="flex items-center gap-2"><span>DoT:</span><input type="number" min="1" max="65535" data-tls-dot="${Number(serverId)}" value="${esc(dotPort)}" ${busy ? 'disabled' : ''} class="w-20 rounded-lg border border-line bg-paper px-2.5 py-1.5 font-mono text-xs text-ink focus:outline-none focus:border-brand" /></label>
    </div>
    <button type="button" data-tls-enable="${Number(serverId)}" ${busy ? 'disabled' : ''} class="mt-2 min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
      ${icon('shield', 'h-3.5 w-3.5')}
      Включить HTTPS + DoH/DoT
    </button>
  </div>`;
}

export function mount(container, ctx) {
  let destroyed = false;
  const statuses = new Map();
  const overview = new Map();
  const busy = new Map();
  const errors = new Map();
  const passwords = new Map();
  const portDrafts = new Map();
  const bindLocalDrafts = new Map();
  const accessDrafts = new Map();
  const rewrites = new Map();
  const rewriteDomainDrafts = new Map();
  const rewriteAnswerDrafts = new Map();
  const logsState = new Map();
  const tlsDrafts = new Map();
  const copyItems = new Map();
  let overviewError = '';
  let lastFingerprint = null;

  const localServers = () => allServers(ctx).filter((server) => !isRemote(server));

  function fingerprint() {
    return localServers().map((server) => [
      server.id,
      server.name,
      server.host,
      server.status,
    ]).map((parts) => JSON.stringify(parts)).join('|');
  }

  function savedEntry(server) {
    return overview.get(server.id) || null;
  }

  function isInstalled(server) {
    const state = statuses.get(server.id);
    if (state) return state.status !== 'not_installed';
    return Boolean(savedEntry(server)?.installed);
  }

  function effectivePort(server) {
    const state = statuses.get(server.id);
    if (state?.web_port) return state.web_port;
    const saved = savedEntry(server);
    if (saved?.installed && saved.web_port) return saved.web_port;
    return portDrafts.get(server.id) ?? DEFAULT_WEB_PORT;
  }

  function effectiveBindLocal(server) {
    if (bindLocalDrafts.has(server.id)) return Boolean(bindLocalDrafts.get(server.id));
    const state = statuses.get(server.id);
    if (state?.status !== 'not_installed' && typeof state?.web_bind_local === 'boolean') return state.web_bind_local;
    const saved = savedEntry(server);
    if (saved?.installed && typeof saved?.web_bind_local === 'boolean') return saved.web_bind_local;
    return true;
  }

  function tlsDraft(serverId) {
    if (!tlsDrafts.has(serverId)) tlsDrafts.set(serverId, {});
    return tlsDrafts.get(serverId);
  }

  function applyStatus(server, value) {
    statuses.set(server.id, value);
    overview.set(server.id, {
      installed: value.status !== 'not_installed',
      web_port: value.web_port,
      admin_user: value.admin_user,
      has_password: value.has_password,
      custom_allowed_clients: value.custom_allowed_clients,
      web_bind_local: Boolean(value.web_bind_local),
      used_as_vpn_dns: Boolean(value.used_as_vpn_dns),
      tls: value.tls || null,
      image: value.image || null,
    });
  }

  function statusPresentation(server) {
    const state = statuses.get(server.id);
    if (state) {
      return {
        label: STATUS_LABEL[state.status] || state.status,
        className: STATUS_CLASS[state.status] || 'bg-soft text-muted',
      };
    }
    return savedEntry(server)?.installed
      ? { label: 'Статус не проверен', className: 'bg-warn-soft text-warn' }
      : { label: 'Не установлен', className: 'bg-soft text-muted' };
  }

  function copyButton(label, value) {
    if (!value) {
      return `<button type="button" disabled class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted disabled:opacity-40" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
    }
    const token = String(copyItems.size);
    copyItems.set(token, { label, value });
    return `<button type="button" data-copy="${token}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
  }

  function renderField(label, value, extraHtml = '') {
    return `<div class="min-w-0 border-b border-line pb-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="mt-1 flex min-w-0 items-center gap-2">
        <code class="min-w-0 flex-1 wrap-anywhere font-mono text-xs text-ink">${esc(value || '—')}</code>
        ${extraHtml}
        ${copyButton(label, value)}
      </div>
    </div>`;
  }

  async function checkStatus(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'refresh');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      applyStatus(server, value);
    } catch (err) {
      if (!destroyed) errors.set(server.id, err instanceof Error ? err.message : 'Ошибка проверки AdGuard Home');
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function install(server) {
    if (busy.has(server.id)) return;
    const state = statuses.get(server.id);
    const installed = isInstalled(server);
    let chosenPort = effectivePort(server);
    if (!installed) {
      const parsedPort = parsePortInput(portDrafts.get(server.id) ?? DEFAULT_WEB_PORT);
      if (!parsedPort) {
        const msg = 'Порт веб-интерфейса должен быть от 1024 до 65535 (кроме 3000)';
        errors.set(server.id, msg);
        ctx.toast?.(msg, 'error');
        render();
        return;
      }
      chosenPort = parsedPort;
    }

    if (state?.status === 'running') {
      const confirmed = await ctx.confirm?.({
        title: 'Перезапустить AdGuard Home?',
        message: 'Контейнер AdGuard Home будет пересоздан с актуальным образом. Разрешение DNS кратковременно прервётся; фильтры, логин и пароль сохранятся.',
        confirmLabel: 'Перезапустить',
      });
      if (!confirmed) return;
    }

    const bindLocal = effectiveBindLocal(server);
    busy.set(server.id, 'install');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}`, {
        method: 'POST',
        body: JSON.stringify({ web_port: chosenPort, web_bind_local: bindLocal }),
      });
      if (destroyed) return;
      applyStatus(server, value);
      bindLocalDrafts.set(server.id, Boolean(value.web_bind_local));
      if (value.created_password) {
        passwords.set(server.id, value.created_password);
      }
      ctx.toast?.(`AdGuard Home готов к работе на «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка установки AdGuard Home';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function toggleProtection(server) {
    if (busy.has(server.id)) return;
    const state = statuses.get(server.id);
    if (!state || typeof state.protection_enabled !== 'boolean') return;
    const target = !state.protection_enabled;
    busy.set(server.id, 'protection');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/protection`, {
        method: 'POST',
        body: JSON.stringify({ enabled: target }),
      });
      if (destroyed) return;
      applyStatus(server, value);
      ctx.toast?.(target ? 'Защита AdGuard Home включена' : 'Защита AdGuard Home приостановлена', 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось переключить защиту';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function saveAccess(server) {
    if (busy.has(server.id)) return;
    const state = statuses.get(server.id);
    const saved = savedEntry(server);
    const draft = accessDrafts.get(server.id) ?? stringList(state?.custom_allowed_clients ?? saved?.custom_allowed_clients).join('\n');
    busy.set(server.id, 'access');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/access`, {
        method: 'POST',
        body: JSON.stringify({ custom_clients: draft }),
      });
      if (destroyed) return;
      applyStatus(server, value);
      accessDrafts.set(server.id, stringList(value.custom_allowed_clients).join('\n'));
      ctx.toast?.(`Доступ к DNS на «${server.name}» ограничен`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось обновить доступ к DNS';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function restartServer(server) {
    if (busy.has(server.id)) return;
    const confirmed = await ctx.confirm?.({
      title: 'Быстро перезапустить AdGuard Home?',
      message: 'Docker-контейнер будет перезапущен без пересоздания. Разрешение DNS кратковременно прервётся.',
      confirmLabel: 'Перезапустить',
    });
    if (!confirmed || destroyed) return;
    busy.set(server.id, 'restart');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/restart`, { method: 'POST' });
      if (destroyed) return;
      applyStatus(server, value);
      ctx.toast?.(`AdGuard Home перезапущен на «${server.name}»`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось перезапустить AdGuard Home';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function updateServer(server) {
    if (busy.has(server.id)) return;
    const confirmed = await ctx.confirm?.({
      title: 'Обновить AdGuard Home?',
      message: 'Панель загрузит закреплённый образ и пересоздаст контейнер. Каталоги conf и work, фильтры, логин и пароль сохранятся; DNS кратковременно прервётся.',
      confirmLabel: 'Обновить',
    });
    if (!confirmed || destroyed) return;
    busy.set(server.id, 'update');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/update`, { method: 'POST' });
      if (destroyed) return;
      applyStatus(server, value);
      ctx.toast?.(`AdGuard Home обновлён на «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось обновить AdGuard Home';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function loadLogs(server, force = false) {
    if (busy.has(server.id)) return;
    const current = logsState.get(server.id);
    if (current?.open && !force) {
      logsState.set(server.id, { ...current, open: false });
      render();
      return;
    }
    busy.set(server.id, 'logs');
    errors.delete(server.id);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/logs`);
      if (destroyed) return;
      logsState.set(server.id, { open: true, text: String(data.logs || '') });
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось получить журнал AdGuard Home';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function useForVpn(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'use-vpn');
    errors.delete(server.id);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/use-for-vpn`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      if (destroyed) return;
      const active = Boolean(data.used_as_vpn_dns);
      const previous = overview.get(server.id) || {};
      overview.set(server.id, { ...previous, used_as_vpn_dns: active });
      const state = statuses.get(server.id);
      if (state) statuses.set(server.id, { ...state, used_as_vpn_dns: active });
      ctx.toast?.(`DNS для VPN-подписок установлен: ${data.subscription_dns}`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось использовать AdGuard Home как DNS для VPN';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function loadRewrites(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'rewrites');
    errors.delete(server.id);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/rewrites`);
      if (destroyed) return;
      rewrites.set(server.id, Array.isArray(data.rewrites) ? data.rewrites : []);
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось загрузить DNS-перезаписи';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function addRewrite(server) {
    if (busy.has(server.id)) return;
    const domain = String(rewriteDomainDrafts.get(server.id) || '').trim();
    const answer = String(rewriteAnswerDrafts.get(server.id) || '').trim();
    if (!domain || !answer) {
      const message = 'Заполните домен и ответ DNS-перезаписи';
      errors.set(server.id, message);
      ctx.toast?.(message, 'error');
      render();
      return;
    }
    busy.set(server.id, 'rewrites');
    errors.delete(server.id);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/rewrites`, {
        method: 'POST',
        body: JSON.stringify({ domain, answer }),
      });
      if (destroyed) return;
      rewrites.set(server.id, Array.isArray(data.rewrites) ? data.rewrites : []);
      rewriteDomainDrafts.set(server.id, '');
      rewriteAnswerDrafts.set(server.id, '');
      ctx.toast?.('DNS-перезапись добавлена', 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось добавить DNS-перезапись';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function deleteRewrite(server, domain, answer) {
    if (busy.has(server.id)) return;
    const confirmed = await ctx.confirm?.({
      title: 'Удалить DNS-перезапись?',
      message: `${domain} → ${answer}`,
      danger: true,
      confirmLabel: 'Удалить',
    });
    if (!confirmed || destroyed) return;
    busy.set(server.id, 'rewrites');
    errors.delete(server.id);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/rewrites`, {
        method: 'DELETE',
        body: JSON.stringify({ domain, answer }),
      });
      if (destroyed) return;
      rewrites.set(server.id, Array.isArray(data.rewrites) ? data.rewrites : []);
      ctx.toast?.('DNS-перезапись удалена', 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось удалить DNS-перезапись';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function applyFilterPreset(server, preset) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'preset');
    errors.delete(server.id);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/filters/preset`, {
        method: 'POST',
        body: JSON.stringify({ preset }),
      });
      if (destroyed) return;
      const added = Array.isArray(data.added) ? data.added.length : 0;
      ctx.toast?.(added > 0 ? 'Список фильтрации подключён' : 'Этот список фильтрации уже был подключён', 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось подключить список фильтрации';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function enableTls(server) {
    if (busy.has(server.id)) return;
    const draft = tlsDraft(server.id);
    const domain = String(draft.domain || tlsOf(statuses.get(server.id), savedEntry(server))?.domain || '').trim().toLowerCase();
    const dohPort = Number(String(draft.dohPort || 443).trim());
    const dotPort = Number(String(draft.dotPort || 853).trim());
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain)) {
      const message = 'Укажите корректный домен для DoH/DoT (например, dns.example.com)';
      errors.set(server.id, message);
      ctx.toast?.(message, 'error');
      render();
      return;
    }
    if (!Number.isInteger(dohPort) || !Number.isInteger(dotPort) || dohPort < 1 || dohPort > 65535 || dotPort < 1 || dotPort > 65535 || dohPort === dotPort) {
      const message = 'Порты DoH и DoT должны быть разными числами от 1 до 65535';
      errors.set(server.id, message);
      ctx.toast?.(message, 'error');
      render();
      return;
    }
    const confirmed = await ctx.confirm?.({
      title: 'Включить HTTPS + DoH/DoT?',
      message: 'Панель выпустит сертификат DNS-01, пересоздаст контейнер с новыми портами и откроет их в фаерволе. DNS кратковременно прервётся.',
      confirmLabel: 'Включить TLS',
    });
    if (!confirmed || destroyed) return;
    busy.set(server.id, 'tls');
    errors.delete(server.id);
    render();
    try {
      const body = { domain, doh_port: dohPort, dot_port: dotPort };
      if (draft.cfToken) body.cf_token = draft.cfToken;
      const value = await apiFetch(ctx, `/servers/${server.id}/tls`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      if (destroyed) return;
      applyStatus(server, value);
      tlsDrafts.set(server.id, {
        domain,
        cfToken: '',
        dohPort: String(dohPort),
        dotPort: String(dotPort),
      });
      ctx.toast?.('HTTPS + DoH/DoT включены', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось включить HTTPS + DoH/DoT';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function disableTls(server) {
    if (busy.has(server.id)) return;
    const confirmed = await ctx.confirm?.({
      title: 'Отключить HTTPS + DoH/DoT?',
      message: 'TLS будет выключен в AdGuard Home, порты закрыты в фаерволе, а контейнер пересоздан без их публикации.',
      danger: true,
      confirmLabel: 'Отключить TLS',
    });
    if (!confirmed || destroyed) return;
    busy.set(server.id, 'tls');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/tls`, { method: 'DELETE' });
      if (destroyed) return;
      applyStatus(server, value);
      ctx.toast?.('HTTPS + DoH/DoT отключены', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось отключить HTTPS + DoH/DoT';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function revealPassword(server) {
    if (passwords.has(server.id)) {
      passwords.delete(server.id);
      render();
      return;
    }
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/credentials/reveal`, { method: 'POST' });
      if (destroyed) return;
      if (!data.password) {
        ctx.toast?.('Пароль не сохранён в панели (возможно, он был изменён вручную)', 'error');
        return;
      }
      passwords.set(server.id, data.password);
      render();
    } catch (err) {
      if (!destroyed) {
        ctx.toast?.(err instanceof Error ? err.message : 'Не удалось получить пароль', 'error');
      }
    }
  }

  async function remove(server) {
    if (busy.has(server.id)) return;
    const confirmed = await ctx.confirm?.({
      title: `Удалить AdGuard Home с «${server.name}»?`,
      message: 'Контейнер, настройки фильтров и правила фаервола будут удалены с ноды. Если панель отключала DNSStubListener в systemd-resolved, исходная конфигурация будет восстановлена.',
      danger: true,
      confirmLabel: 'Удалить',
    });
    if (!confirmed || destroyed) return;
    busy.set(server.id, 'remove');
    errors.delete(server.id);
    render();
    try {
      await apiFetch(ctx, `/servers/${server.id}`, { method: 'DELETE' });
      if (destroyed) return;
      statuses.set(server.id, {
        status: 'not_installed',
        container: 'missing',
        web_port: DEFAULT_WEB_PORT,
        dns_port: 53,
        web_url: webUrlFor(server.host, DEFAULT_WEB_PORT),
        dns_address: server.host,
        admin_user: 'admin',
        has_password: false,
        version: null,
        protection_enabled: null,
        stats: null,
        web_bind_local: false,
      });
      pages.delete(Number(server.id));
      overview.delete(server.id);
      passwords.delete(server.id);
      accessDrafts.delete(server.id);
      bindLocalDrafts.delete(server.id);
      rewrites.delete(server.id);
      rewriteDomainDrafts.delete(server.id);
      rewriteAnswerDrafts.delete(server.id);
      logsState.delete(server.id);
      tlsDrafts.delete(server.id);
      ctx.toast?.(`AdGuard Home удалён с «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка удаления AdGuard Home';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  let selectedServer = ctx.focusServerId ?? null;
  const pages = new Map();

  function renderCard(server) {
    const sid = Number(server.id);
    const page = pages.get(sid) || 'overview';
    const section = (key, label) => `<button type="button" data-guest-ok data-section="${key}" aria-pressed="${page === key}" class="min-h-10 rounded-lg px-3 text-sm font-medium btn-press ${page === key ? 'bg-brand-soft text-brand' : 'text-muted hover:bg-soft hover:text-ink'}">${label}</button>`;
    const state = statuses.get(server.id) || null;
    const saved = savedEntry(server);
    const installed = isInstalled(server);
    const port = effectivePort(server);
    const accessDraft = accessDrafts.get(server.id);
    const bindLocal = effectiveBindLocal(server);
    const url = state?.web_url || webUrlFor(server.host, port);
    const dnsAddress = state?.dns_address || server.host;
    const adminUser = state?.admin_user || saved?.admin_user || 'admin';
    const hasPassword = state ? Boolean(state.has_password) : Boolean(saved?.has_password);
    const shownPass = passwords.get(server.id) || null;
    const presentation = statusPresentation(server);
    const vpnActive = usedAsVpnDns(state, saved);
    const action = busy.get(server.id) || null;
    const error = errors.get(server.id) || '';

    const openLink = installed
      ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-интерфейс">${icon('external', 'h-4 w-4')}</a>`
      : '';

    const passSection = installed && !ctx.readOnly
      ? `<div class="min-w-0 border-b border-line pb-2">
          <div class="text-xs text-faint">Вход в веб-интерфейс</div>
          <div class="mt-1 flex min-w-0 items-center gap-2">
            <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(adminUser)} / ${shownPass ? esc(shownPass) : (hasPassword ? '••••••••••••••••' : 'не сохранён')}</code>
            ${hasPassword ? `<button type="button" data-reveal="${Number(server.id)}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="${shownPass ? 'Скрыть пароль' : 'Показать пароль'}">${icon('eye', 'h-4 w-4')}</button>` : ''}
            ${shownPass ? copyButton('Пароль AdGuard Home', shownPass) : ''}
          </div>
        </div>`
      : '';

    const portPicker = !installed && !ctx.readOnly
      ? `<label class="flex items-center gap-2 text-xs text-muted">
          <span>Веб-порт:</span>
          <input type="number" min="1024" max="65535" data-port-input="${Number(server.id)}" value="${esc(portDrafts.get(server.id) ?? DEFAULT_WEB_PORT)}" ${action ? 'disabled' : ''} class="w-20 rounded-lg border border-line bg-paper px-2.5 py-1.5 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        </label>`
      : '';
    const bindControl = renderWebBindControl({ serverId: server.id, checked: bindLocal, readOnly: ctx.readOnly, busy: action });

    return `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="AdGuard Home на ноде ${esc(server.name)}">
      <div class="flex flex-wrap items-start gap-2">
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" data-open-server="${Number(server.id)}" class="min-w-0 break-all text-base font-semibold text-ink hover:text-brand">${esc(server.name)}</button>
            <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${presentation.className}">${esc(presentation.label)}</span>
            ${renderProtectionBadge(state)}
            ${vpnActive ? '<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Активен как DNS для VPN</span>' : ''}
            ${state?.version ? `<span class="font-mono text-xs text-faint">${esc(state.version)}</span>` : ''}
          </div>
          <div class="mt-1 truncate font-mono text-xs text-faint">${esc(server.host)}</div>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex flex-wrap gap-2">
          <button type="button" data-check="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon('refresh', `h-3.5 w-3.5 ${action === 'refresh' ? 'animate-spin' : ''}`)}
            Проверить
          </button>
          ${state?.status === 'running' && typeof state.protection_enabled === 'boolean' ? `<button type="button" data-protection="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon(state.protection_enabled ? 'shieldOff' : 'shield', 'h-3.5 w-3.5')}
            ${state.protection_enabled ? 'Пауза' : 'Включить'}
          </button>` : ''}
          ${installed ? '' : `<button type="button" data-install="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
            ${icon('shield', 'h-3.5 w-3.5')}
            ${installed && !state ? 'Переустановить' : esc(actionLabel(state))}
          </button>`}
        </div>`}
      </div>
      ${!installed ? `<p class="text-xs text-muted">Сетевой DNS-блокировщик рекламы и трекеров (порт 53). Порт публикуется на интерфейсах ноды, но по умолчанию AdGuard Home отвечает только loopback и частным/VPN-подсетям из allowed_clients.</p>` : ''}
      ${portPicker}
      ${!installed ? bindControl : `
        ${!bindLocal ? '<p class="text-xs text-warn">Веб-панель настроена на открытый HTTP. Проверьте привязку в разделе «Обслуживание и журнал».</p>' : ''}
        ${state?.access_restricted === false || state?.allowed_clients?.length === 0 ? '<p role="alert" class="text-sm text-bad">DNS отвечает всем клиентам. Ограничьте доступ в разделе «Доступ и VPN».</p>' : ''}
        ${renderStatsBar(state?.stats)}
        <nav class="flex flex-wrap gap-1 border-b border-line pb-2" aria-label="Разделы AdGuard Home">
          ${section('overview', 'Подключение')}${section('access', 'Доступ и VPN')}${!ctx.readOnly || tlsOf(state, saved)?.enabled ? section('tls', 'HTTPS и DNS') : ''}${section('rules', 'Правила и фильтры')}
        </nav>
        ${page === 'overview' ? `<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
          ${renderField('DNS-сервер (UDP/TCP 53)', dnsAddress)}
          ${renderField('Веб-интерфейс', url, openLink)}
          ${passSection}
          ${!state && !ctx.readOnly ? '<p class="text-xs text-muted">Нажмите «Проверить», чтобы увидеть статистику за сутки и состояние защиты.</p>' : ''}
        </div>` : ''}
        ${page === 'access' ? `<div class="space-y-3">
          ${renderVpnDnsControl({ serverId: sid, active: vpnActive, busy: action, readOnly: ctx.readOnly })}
          ${renderAccessSection({ serverId: sid, state, saved, draft: accessDraft, readOnly: ctx.readOnly, busy: action })}
        </div>` : ''}
        ${page === 'tls' ? renderTlsSection({ serverId: sid, state, saved, draft: tlsDraft(sid), busy: action, readOnly: ctx.readOnly, renderField }) : ''}
        ${page === 'rules' ? `<div class="space-y-3">
          ${renderRewritesSection({ serverId: sid, items: rewrites.get(sid), domainDraft: rewriteDomainDrafts.get(sid), answerDraft: rewriteAnswerDrafts.get(sid), busy: action, readOnly: ctx.readOnly })}
          ${renderFilterPresetsSection({ serverId: sid, busy: action, readOnly: ctx.readOnly })}
        </div>` : ''}
        ${disclosure(container, 'service-' + Number(server.id), 'Обслуживание и журнал', `
          ${bindControl}
          ${ctx.readOnly ? '' : `<button type="button" data-install="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs font-semibold text-ink btn-press disabled:opacity-50">
            ${icon('shield', 'h-3.5 w-3.5')}
            ${installed && !state ? 'Переустановить' : esc(actionLabel(state))}
          </button>`}
          ${renderMaintenanceControl({ serverId: server.id, busy: action, readOnly: ctx.readOnly })}
          ${renderLogsSection({ serverId: server.id, entry: logsState.get(server.id), busy: action })}
          ${ctx.readOnly ? '' : `<button type="button" data-remove="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50">
            ${icon('trash', 'h-3.5 w-3.5')}
            Удалить
          </button>`}
        `)}
      `}
      ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
      ${action ? `<p role="status" class="text-xs text-muted">${esc(busyText(action))}</p>` : ''}
    </section>`;
  }

  function render() {
    if (destroyed) return;
    copyItems.clear();
    const servers = localServers();
    lastFingerprint = fingerprint();
    if (servers.length === 0) {
      container.innerHTML = `<div class="bg-card border border-line rounded-2xl p-8 text-center text-xs text-muted">
        Нет подключённых локальных серверов. Добавьте сервер в разделе «Серверы», чтобы установить AdGuard Home.
      </div>`;
      return;
    }
    const selected = servers.find(item => Number(item.id) === selectedServer) || servers.find(isInstalled) || servers[0];
    const sid = Number(selected.id);
    const picker = servers.length < 2 ? '' : `<label class="mb-3 flex flex-wrap items-center gap-2 text-sm text-muted">
      DNS-сервер<select data-guest-ok data-host-picker class="min-h-10 min-w-0 max-w-full rounded-lg border border-line bg-card px-3 text-sm text-ink">
        ${servers.map(item => `<option value="${Number(item.id)}" ${Number(item.id) === sid ? 'selected' : ''}>${esc(item.name)} · ${esc(item.host)}${isInstalled(item) ? '' : ' — установить'}</option>`).join('')}
      </select>
    </label>`;
    container.innerHTML = `${overviewError ? `<p role="alert" class="mb-3 rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(overviewError)}</p>` : ''}
      ${picker}${renderCard(selected)}`;

    container.querySelector?.('[data-host-picker]')?.addEventListener('change', event => {
      passwords.clear();
      selectedServer = Number(event.currentTarget.value);
      render();
      container.querySelector?.('[data-host-picker]')?.focus();
    });
    container.querySelectorAll('[data-section]').forEach(button => button.addEventListener('click', () => {
      const key = button.getAttribute('data-section');
      selectedServer = sid;
      if (key !== 'overview') passwords.delete(sid);
      pages.set(sid, key);
      if (key === 'rules' && !ctx.readOnly && !rewrites.has(sid) && !busy.has(sid)) void loadRewrites(selected);
      else render();
      container.querySelector?.(`[data-section="${key}"]`)?.focus();
    }));

    container.querySelectorAll('[data-open-server]').forEach((button) => {
      button.addEventListener('click', () => ctx.onOpenServer?.(Number(button.getAttribute('data-open-server'))));
    });
    container.querySelectorAll('[data-port-input]').forEach((input) => {
      input.addEventListener('input', () => {
        portDrafts.set(Number(input.getAttribute('data-port-input')), input.value);
      });
    });
    container.querySelectorAll('[data-bind-local-input]').forEach((input) => {
      input.addEventListener('change', () => {
        bindLocalDrafts.set(Number(input.getAttribute('data-bind-local-input')), input.checked);
        render();
      });
    });
    container.querySelectorAll('[data-access-input]').forEach((input) => {
      input.addEventListener('input', () => {
        accessDrafts.set(Number(input.getAttribute('data-access-input')), input.value);
      });
    });
    const serverById = (id) => localServers().find((item) => item.id === Number(id));
    container.querySelectorAll('[data-rewrite-domain]').forEach((input) => {
      input.addEventListener('input', () => rewriteDomainDrafts.set(Number(input.getAttribute('data-rewrite-domain')), input.value));
    });
    container.querySelectorAll('[data-rewrite-answer]').forEach((input) => {
      input.addEventListener('input', () => rewriteAnswerDrafts.set(Number(input.getAttribute('data-rewrite-answer')), input.value));
    });
    container.querySelectorAll('[data-tls-domain]').forEach((input) => {
      input.addEventListener('input', () => {
        tlsDraft(Number(input.getAttribute('data-tls-domain'))).domain = input.value;
      });
    });
    container.querySelectorAll('[data-tls-token]').forEach((input) => {
      input.addEventListener('input', () => {
        tlsDraft(Number(input.getAttribute('data-tls-token'))).cfToken = input.value;
      });
    });
    container.querySelectorAll('[data-tls-doh]').forEach((input) => {
      input.addEventListener('input', () => {
        tlsDraft(Number(input.getAttribute('data-tls-doh'))).dohPort = input.value;
      });
    });
    container.querySelectorAll('[data-tls-dot]').forEach((input) => {
      input.addEventListener('input', () => {
        tlsDraft(Number(input.getAttribute('data-tls-dot'))).dotPort = input.value;
      });
    });
    container.querySelectorAll('[data-restart]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-restart'));
        if (server) void restartServer(server);
      });
    });
    container.querySelectorAll('[data-update]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-update'));
        if (server) void updateServer(server);
      });
    });
    container.querySelectorAll('[data-logs]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-logs'));
        if (server) void loadLogs(server);
      });
    });
    container.querySelectorAll('[data-logs-refresh]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-logs-refresh'));
        if (server) void loadLogs(server, true);
      });
    });
    container.querySelectorAll('[data-use-vpn]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-use-vpn'));
        if (server) void useForVpn(server);
      });
    });
    container.querySelectorAll('[data-rewrites-load]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-rewrites-load'));
        if (server) void loadRewrites(server);
      });
    });
    container.querySelectorAll('[data-rewrite-add]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-rewrite-add'));
        if (server) void addRewrite(server);
      });
    });
    container.querySelectorAll('[data-rewrite-delete]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-rewrite-delete'));
        if (server) void deleteRewrite(server, button.getAttribute('data-domain'), button.getAttribute('data-answer'));
      });
    });
    container.querySelectorAll('[data-filter-preset]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-preset-server'));
        if (server) void applyFilterPreset(server, button.getAttribute('data-filter-preset'));
      });
    });
    container.querySelectorAll('[data-tls-enable]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-tls-enable'));
        if (server) void enableTls(server);
      });
    });
    container.querySelectorAll('[data-tls-disable]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverById(button.getAttribute('data-tls-disable'));
        if (server) void disableTls(server);
      });
    });
    container.querySelectorAll('[data-check]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-check')));
        if (server) void checkStatus(server);
      });
    });
    container.querySelectorAll('[data-install]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-install')));
        if (server) void install(server);
      });
    });
    container.querySelectorAll('[data-access-save]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-access-save')));
        if (server) void saveAccess(server);
      });
    });
    container.querySelectorAll('[data-protection]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-protection')));
        if (server) void toggleProtection(server);
      });
    });
    container.querySelectorAll('[data-reveal]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-reveal')));
        if (server) void revealPassword(server);
      });
    });
    container.querySelectorAll('[data-remove]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-remove')));
        if (server) void remove(server);
      });
    });
    container.querySelectorAll('[data-copy]').forEach((button) => {
      button.addEventListener('click', () => {
        const item = copyItems.get(button.getAttribute('data-copy'));
        if (item) void copyValue(ctx, item.label, item.value);
      });
    });
  }

  async function loadOverview() {
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      overview.clear();
      for (const row of data.servers || []) {
        overview.set(row.id, {
          installed: Boolean(row.installed),
          web_port: row.web_port ?? DEFAULT_WEB_PORT,
          admin_user: row.admin_user || 'admin',
          has_password: Boolean(row.has_password),
          custom_allowed_clients: row.custom_allowed_clients,
          web_bind_local: Boolean(row.web_bind_local),
          used_as_vpn_dns: Boolean(row.used_as_vpn_dns),
          tls: row.tls || null,
          image: row.image || null,
        });
      }
      overviewError = '';
    } catch (err) {
      if (!destroyed) overviewError = err instanceof Error ? err.message : 'Не удалось загрузить состояние AdGuard Home';
    } finally {
      if (!destroyed) render();
    }
  }

  render();
  void loadOverview();
  const timer = setInterval(() => {
    if (!destroyed && fingerprint() !== lastFingerprint) render();
  }, 2000);

  return () => {
    destroyed = true;
    clearInterval(timer);
  };
}

export function mountServerSlot(container, ctx) {
  let destroyed = false;
  let state = null;
  let saved = null;
  let shownPassword = null;
  let portDraft = String(DEFAULT_WEB_PORT);
  let bindLocalDraft = null;
  let accessDraft = null;
  let rewritesList = null;
  let rewriteDomainDraft = '';
  let rewriteAnswerDraft = '';
  let logsEntry = null;
  let tlsDraft = {};
  let error = '';
  let lastServerFingerprint = null;
  const copyItems = new Map();

  function currentServer() {
    const base = ctx.server || {};
    if (typeof ctx.getServer === 'function') return ctx.getServer() || base;
    const fresh = allServers(ctx).find((item) => item.id === base.id);
    return fresh || base;
  }

  function serverFingerprint() {
    const server = currentServer();
    return JSON.stringify([server.id, server.name, server.host, server.status, server.remote_panel_id ?? '']);
  }

  const initialServer = currentServer();
  const remote = isRemote(initialServer);
  const canManage = !ctx.readOnly && !remote;
  let busy = canManage ? 'refresh' : null;

  function isInstalled() {
    if (state) return state.status !== 'not_installed';
    return Boolean(saved?.installed);
  }

  function effectiveBindLocal() {
    if (bindLocalDraft !== null) return Boolean(bindLocalDraft);
    if (state?.status !== 'not_installed' && typeof state?.web_bind_local === 'boolean') return state.web_bind_local;
    if (saved?.installed && typeof saved?.web_bind_local === 'boolean') return saved.web_bind_local;
    return true;
  }

  function applySlotStatus(value) {
    state = value;
    saved = {
      installed: value.status !== 'not_installed',
      web_port: value.web_port,
      admin_user: value.admin_user,
      has_password: value.has_password,
      custom_allowed_clients: value.custom_allowed_clients,
      web_bind_local: Boolean(value.web_bind_local),
      used_as_vpn_dns: Boolean(value.used_as_vpn_dns),
      tls: value.tls || null,
      image: value.image || null,
    };
  }

  function copyButton(label, value) {
    if (!value) {
      return `<button type="button" disabled class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted disabled:opacity-40" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
    }
    const token = String(copyItems.size);
    copyItems.set(token, { label, value });
    return `<button type="button" data-copy="${token}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
  }

  function renderField(label, value, extraHtml = '') {
    return `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="mt-1 flex min-w-0 items-center gap-2">
        <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(value || '—')}</code>
        ${extraHtml}
        ${copyButton(label, value)}
      </div>
    </div>`;
  }

  async function loadSaved() {
    const server = currentServer();
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      saved = (data.servers || []).find((row) => row.id === server.id) || null;
      if (saved?.web_port) portDraft = String(saved.web_port);
      if (bindLocalDraft === null && typeof saved?.web_bind_local === 'boolean') bindLocalDraft = Boolean(saved.web_bind_local);
      if (accessDraft === null) accessDraft = stringList(saved?.custom_allowed_clients).join('\n');
    } catch (err) {
      if (!destroyed && !canManage) error = err instanceof Error ? err.message : 'Не удалось загрузить состояние AdGuard Home';
    } finally {
      if (!destroyed) render();
    }
  }

  async function refresh(initial = false) {
    if (!canManage || (!initial && busy)) return;
    const server = currentServer();
    busy = 'refresh';
    error = '';
    if (!initial) render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      applySlotStatus(value);
      if (value.web_port) portDraft = String(value.web_port);
      bindLocalDraft = Boolean(value.web_bind_local);
      accessDraft = stringList(value.custom_allowed_clients).join('\n');
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Ошибка проверки AdGuard Home';
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function install() {
    if (!canManage || busy) return;
    const server = currentServer();
    const installed = isInstalled();
    let chosenPort = state?.web_port || saved?.web_port || DEFAULT_WEB_PORT;
    if (!installed) {
      const parsedPort = parsePortInput(portDraft);
      if (!parsedPort) {
        error = 'Порт веб-интерфейса должен быть от 1024 до 65535 (кроме 3000)';
        ctx.toast?.(error, 'error');
        render();
        return;
      }
      chosenPort = parsedPort;
    }
    if (state?.status === 'running') {
      const confirmed = await ctx.confirm?.({
        title: 'Перезапустить AdGuard Home?',
        message: 'Контейнер AdGuard Home будет пересоздан с актуальным образом. Фильтры, логин и пароль сохранятся.',
        confirmLabel: 'Перезапустить',
      });
      if (!confirmed) return;
    }
    const bindLocal = effectiveBindLocal();
    busy = 'install';
    error = '';
    render();
    try {
      state = await apiFetch(ctx, `/servers/${server.id}`, {
        method: 'POST',
        body: JSON.stringify({ web_port: chosenPort, web_bind_local: bindLocal }),
      });
      if (destroyed) return;
      applySlotStatus(state);
      accessDraft = stringList(state.custom_allowed_clients).join('\n');
      if (state.created_password) shownPassword = state.created_password;
      ctx.toast?.('AdGuard Home готов к работе', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка установки AdGuard Home';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function toggleProtection() {
    if (!canManage || busy || !state || typeof state.protection_enabled !== 'boolean') return;
    const server = currentServer();
    const target = !state.protection_enabled;
    busy = 'protection';
    error = '';
    render();
    try {
      state = await apiFetch(ctx, `/servers/${server.id}/protection`, {
        method: 'POST',
        body: JSON.stringify({ enabled: target }),
      });
      if (destroyed) return;
      applySlotStatus(state);
      ctx.toast?.(target ? 'Защита AdGuard Home включена' : 'Защита AdGuard Home приостановлена', 'success');
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось переключить защиту';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function saveAccess() {
    if (!canManage || busy) return;
    const server = currentServer();
    const draft = accessDraft ?? stringList(state?.custom_allowed_clients ?? saved?.custom_allowed_clients).join('\n');
    busy = 'access';
    error = '';
    render();
    try {
      state = await apiFetch(ctx, `/servers/${server.id}/access`, {
        method: 'POST',
        body: JSON.stringify({ custom_clients: draft }),
      });
      if (destroyed) return;
      applySlotStatus(state);
      accessDraft = stringList(state.custom_allowed_clients).join('\n');
      ctx.toast?.('Доступ к DNS ограничен', 'success');
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось обновить доступ к DNS';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function restartServer() {
    if (!canManage || busy) return;
    const server = currentServer();
    const confirmed = await ctx.confirm?.({
      title: 'Быстро перезапустить AdGuard Home?',
      message: 'Docker-контейнер будет перезапущен без пересоздания. Разрешение DNS кратковременно прервётся.',
      confirmLabel: 'Перезапустить',
    });
    if (!confirmed || destroyed) return;
    busy = 'restart';
    error = '';
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/restart`, { method: 'POST' });
      if (destroyed) return;
      applySlotStatus(value);
      ctx.toast?.('AdGuard Home перезапущен', 'success');
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось перезапустить AdGuard Home';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function updateServer() {
    if (!canManage || busy) return;
    const server = currentServer();
    const confirmed = await ctx.confirm?.({
      title: 'Обновить AdGuard Home?',
      message: 'Панель загрузит закреплённый образ и пересоздаст контейнер. Каталоги conf и work, фильтры, логин и пароль сохранятся; DNS кратковременно прервётся.',
      confirmLabel: 'Обновить',
    });
    if (!confirmed || destroyed) return;
    busy = 'update';
    error = '';
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/update`, { method: 'POST' });
      if (destroyed) return;
      applySlotStatus(value);
      ctx.toast?.('AdGuard Home обновлён', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось обновить AdGuard Home';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function loadLogs(force = false) {
    if (!canManage || busy) return;
    if (logsEntry?.open && !force) {
      logsEntry = { ...logsEntry, open: false };
      render();
      return;
    }
    const server = currentServer();
    busy = 'logs';
    error = '';
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/logs`);
      if (destroyed) return;
      logsEntry = { open: true, text: String(data.logs || '') };
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось получить журнал AdGuard Home';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function useForVpn() {
    if (!canManage || busy) return;
    const server = currentServer();
    busy = 'use-vpn';
    error = '';
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/use-for-vpn`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      if (destroyed) return;
      const active = Boolean(data.used_as_vpn_dns);
      if (state) state = { ...state, used_as_vpn_dns: active };
      saved = { ...(saved || {}), used_as_vpn_dns: active };
      ctx.toast?.(`DNS для VPN-подписок установлен: ${data.subscription_dns}`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось использовать AdGuard Home как DNS для VPN';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function loadRewrites() {
    if (!canManage || busy) return;
    const server = currentServer();
    busy = 'rewrites';
    error = '';
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/rewrites`);
      if (destroyed) return;
      rewritesList = Array.isArray(data.rewrites) ? data.rewrites : [];
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось загрузить DNS-перезаписи';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function addRewrite() {
    if (!canManage || busy) return;
    const server = currentServer();
    const domain = rewriteDomainDraft.trim();
    const answer = rewriteAnswerDraft.trim();
    if (!domain || !answer) {
      error = 'Заполните домен и ответ DNS-перезаписи';
      ctx.toast?.(error, 'error');
      render();
      return;
    }
    busy = 'rewrites';
    error = '';
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/rewrites`, {
        method: 'POST',
        body: JSON.stringify({ domain, answer }),
      });
      if (destroyed) return;
      rewritesList = Array.isArray(data.rewrites) ? data.rewrites : [];
      rewriteDomainDraft = '';
      rewriteAnswerDraft = '';
      ctx.toast?.('DNS-перезапись добавлена', 'success');
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось добавить DNS-перезапись';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function deleteRewrite(domain, answer) {
    if (!canManage || busy) return;
    const server = currentServer();
    const confirmed = await ctx.confirm?.({
      title: 'Удалить DNS-перезапись?',
      message: `${domain} → ${answer}`,
      danger: true,
      confirmLabel: 'Удалить',
    });
    if (!confirmed || destroyed) return;
    busy = 'rewrites';
    error = '';
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/rewrites`, {
        method: 'DELETE',
        body: JSON.stringify({ domain, answer }),
      });
      if (destroyed) return;
      rewritesList = Array.isArray(data.rewrites) ? data.rewrites : [];
      ctx.toast?.('DNS-перезапись удалена', 'success');
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось удалить DNS-перезапись';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function applyFilterPreset(preset) {
    if (!canManage || busy) return;
    const server = currentServer();
    busy = 'preset';
    error = '';
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/filters/preset`, {
        method: 'POST',
        body: JSON.stringify({ preset }),
      });
      if (destroyed) return;
      const added = Array.isArray(data.added) ? data.added.length : 0;
      ctx.toast?.(added > 0 ? 'Список фильтрации подключён' : 'Этот список фильтрации уже был подключён', 'success');
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось подключить список фильтрации';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function enableTls() {
    if (!canManage || busy) return;
    const server = currentServer();
    const domain = String(tlsDraft.domain || tlsOf(state, saved)?.domain || '').trim().toLowerCase();
    const dohPort = Number(String(tlsDraft.dohPort || 443).trim());
    const dotPort = Number(String(tlsDraft.dotPort || 853).trim());
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain)) {
      error = 'Укажите корректный домен для DoH/DoT (например, dns.example.com)';
      ctx.toast?.(error, 'error');
      render();
      return;
    }
    if (!Number.isInteger(dohPort) || !Number.isInteger(dotPort) || dohPort < 1 || dohPort > 65535 || dotPort < 1 || dotPort > 65535 || dohPort === dotPort) {
      error = 'Порты DoH и DoT должны быть разными числами от 1 до 65535';
      ctx.toast?.(error, 'error');
      render();
      return;
    }
    const confirmed = await ctx.confirm?.({
      title: 'Включить HTTPS + DoH/DoT?',
      message: 'Панель выпустит сертификат DNS-01, пересоздаст контейнер с новыми портами и откроет их в фаерволе. DNS кратковременно прервётся.',
      confirmLabel: 'Включить TLS',
    });
    if (!confirmed || destroyed) return;
    busy = 'tls';
    error = '';
    render();
    try {
      const body = { domain, doh_port: dohPort, dot_port: dotPort };
      if (tlsDraft.cfToken) body.cf_token = tlsDraft.cfToken;
      const value = await apiFetch(ctx, `/servers/${server.id}/tls`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      if (destroyed) return;
      applySlotStatus(value);
      tlsDraft = { domain, cfToken: '', dohPort: String(dohPort), dotPort: String(dotPort) };
      ctx.toast?.('HTTPS + DoH/DoT включены', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось включить HTTPS + DoH/DoT';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function disableTls() {
    if (!canManage || busy) return;
    const server = currentServer();
    const confirmed = await ctx.confirm?.({
      title: 'Отключить HTTPS + DoH/DoT?',
      message: 'TLS будет выключен в AdGuard Home, порты закрыты в фаерволе, а контейнер пересоздан без их публикации.',
      danger: true,
      confirmLabel: 'Отключить TLS',
    });
    if (!confirmed || destroyed) return;
    busy = 'tls';
    error = '';
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/tls`, { method: 'DELETE' });
      if (destroyed) return;
      applySlotStatus(value);
      ctx.toast?.('HTTPS + DoH/DoT отключены', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось отключить HTTPS + DoH/DoT';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function revealPassword() {
    if (shownPassword) {
      shownPassword = null;
      render();
      return;
    }
    const server = currentServer();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/credentials/reveal`, { method: 'POST' });
      if (destroyed) return;
      if (!data.password) {
        ctx.toast?.('Пароль не сохранён в панели', 'error');
        return;
      }
      shownPassword = data.password;
      render();
    } catch (err) {
      if (!destroyed) ctx.toast?.(err instanceof Error ? err.message : 'Не удалось получить пароль', 'error');
    }
  }

  async function remove() {
    if (!canManage || busy) return;
    const server = currentServer();
    const confirmed = await ctx.confirm?.({
      title: 'Удалить AdGuard Home?',
      message: 'Контейнер, фильтры и правила фаервола будут удалены с ноды. Настройки systemd-resolved (если менялись) будут восстановлены.',
      danger: true,
      confirmLabel: 'Удалить',
    });
    if (!confirmed || destroyed) return;
    busy = 'remove';
    error = '';
    render();
    try {
      await apiFetch(ctx, `/servers/${server.id}`, { method: 'DELETE' });
      if (destroyed) return;
      state = {
        status: 'not_installed',
        container: 'missing',
        web_port: DEFAULT_WEB_PORT,
        dns_port: 53,
        web_url: webUrlFor(server.host, DEFAULT_WEB_PORT),
        dns_address: server.host,
        admin_user: 'admin',
        has_password: false,
        version: null,
        protection_enabled: null,
        stats: null,
        web_bind_local: false,
      };
      saved = null;
      shownPassword = null;
      accessDraft = null;
      bindLocalDraft = null;
      rewritesList = null;
      rewriteDomainDraft = '';
      rewriteAnswerDraft = '';
      logsEntry = null;
      tlsDraft = {};
      ctx.toast?.('AdGuard Home удалён', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка удаления AdGuard Home';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  function render() {
    if (destroyed) return;
    copyItems.clear();
    const server = currentServer();
    lastServerFingerprint = serverFingerprint();
    const installed = isInstalled();
    const port = state?.web_port || saved?.web_port || DEFAULT_WEB_PORT;
    const bindLocal = effectiveBindLocal();
    const bindControl = renderWebBindControl({ serverId: null, checked: bindLocal, readOnly: ctx.readOnly, busy });
    const url = state?.web_url || webUrlFor(server.host, port);
    const adminUser = state?.admin_user || saved?.admin_user || 'admin';
    const hasPassword = state ? Boolean(state.has_password) : Boolean(saved?.has_password);
    const vpnActive = usedAsVpnDns(state, saved);
    const statusLabel = state ? STATUS_LABEL[state.status] : saved?.installed ? 'Статус не проверен' : 'Не установлен';
    const statusClass = state ? STATUS_CLASS[state.status] : saved?.installed ? 'bg-warn-soft text-warn' : 'bg-soft text-muted';

    const openLink = installed
      ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-интерфейс">${icon('external', 'h-4 w-4')}</a>`
      : '';

    container.innerHTML = `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="AdGuard Home">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex items-center gap-2 min-w-0">
          ${icon('shield', 'w-4 h-4 text-brand flex-shrink-0')}
          <h3 class="font-semibold text-sm text-ink">AdGuard Home</h3>
        </div>
        <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${statusClass}">${esc(statusLabel)}</span>
        ${renderProtectionBadge(state)}
        ${vpnActive ? '<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Активен как DNS для VPN</span>' : ''}
        ${state?.version ? `<span class="font-mono text-xs text-faint">${esc(state.version)}</span>` : ''}
        ${ctx.readOnly || remote ? '' : `<div class="flex flex-wrap gap-2 ml-auto">
          <button type="button" data-action="refresh" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50" ${busy ? 'disabled' : ''} aria-label="Проверить статус AdGuard Home">
            ${icon('refresh', `h-3.5 w-3.5 ${busy === 'refresh' ? 'animate-spin' : ''}`)}
            Проверить
          </button>
          ${state?.status === 'running' && typeof state.protection_enabled === 'boolean' ? `<button type="button" data-action="protection" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon(state.protection_enabled ? 'shieldOff' : 'shield', 'h-3.5 w-3.5')}
            ${state.protection_enabled ? 'Пауза' : 'Включить'}
          </button>` : ''}
          <button type="button" data-action="install" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon('shield', 'h-3.5 w-3.5')}
            ${installed && !state ? 'Переустановить' : esc(actionLabel(state))}
          </button>
        </div>`}
      </div>

      ${remote ? `<p class="text-xs text-muted">Установить AdGuard Home на ноду партнёра может только её владелец.</p>` : `
        ${!installed ? `<p class="text-xs text-muted">Сетевой DNS-блокировщик рекламы и трекеров (порт 53). Автоматически настраивает логин, пароль и allowed_clients: по умолчанию DNS доступен только loopback и частным/VPN-подсетям, а не всему интернету.</p>` : ''}
        ${!installed && !ctx.readOnly ? `<label class="flex items-center gap-2 text-xs text-muted">
          <span>Веб-порт:</span>
          <input type="number" min="1024" max="65535" data-port-input value="${esc(portDraft)}" ${busy ? 'disabled' : ''} class="w-20 rounded-lg border border-line bg-paper px-2.5 py-1.5 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        </label>` : ''}
        ${bindControl}
        ${renderStatsBar(state?.stats)}
        ${installed ? `<div class="grid grid-cols-1 gap-2">
          ${renderField('DNS-сервер (UDP/TCP 53)', state?.dns_address || server.host)}
          ${renderField('Веб-интерфейс', url, openLink)}
          ${disclosure(container, 'access-' + Number(server.id), 'Доступ и DNS для VPN', `
            ${renderAccessSection({ serverId: server.id, state, saved, draft: accessDraft, readOnly: ctx.readOnly, busy, wide: true })}
            ${!ctx.readOnly ? `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2 sm:col-span-2">
              <div class="text-xs text-faint">Вход в веб-интерфейс</div>
              <div class="mt-1 flex min-w-0 items-center gap-2">
                <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(adminUser)} / ${shownPassword ? esc(shownPassword) : (hasPassword ? '••••••••••••••••' : 'не сохранён')}</code>
                ${hasPassword ? `<button type="button" data-action="reveal" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="${shownPassword ? 'Скрыть пароль' : 'Показать пароль'}">${icon('eye', 'h-4 w-4')}</button>` : ''}
                ${shownPassword ? copyButton('Пароль AdGuard Home', shownPassword) : ''}
              </div>
            </div>` : ''}
            ${renderVpnDnsControl({ serverId: server.id, active: vpnActive, busy, readOnly: ctx.readOnly, wide: true })}
          `)}
          ${disclosure(container, 'tls-' + Number(server.id), tlsOf(state, saved)?.enabled ? 'HTTPS и DNS · TLS включён' : 'HTTPS и защищённый DNS', renderTlsSection({ serverId: server.id, state, saved, draft: tlsDraft, busy, readOnly: ctx.readOnly, wide: true, renderField }))}
          ${disclosure(container, 'rules-' + Number(server.id), 'Правила DNS и фильтры', `
            ${renderRewritesSection({ serverId: server.id, items: rewritesList, domainDraft: rewriteDomainDraft, answerDraft: rewriteAnswerDraft, busy, readOnly: ctx.readOnly, wide: true })}
            ${renderFilterPresetsSection({ serverId: server.id, busy, readOnly: ctx.readOnly, wide: true })}
          `)}
          ${disclosure(container, 'service-' + Number(server.id), 'Обслуживание и журнал', `
            ${renderMaintenanceControl({ serverId: server.id, busy, readOnly: ctx.readOnly, wide: true })}
            ${renderLogsSection({ serverId: server.id, entry: logsEntry, busy, wide: true })}
            ${ctx.readOnly ? '' : `<button type="button" data-action="remove" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
              ${icon('trash', 'h-3.5 w-3.5')}
              Удалить
            </button>`}
          `)}
        </div>` : ''}
        ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
        ${busy ? `<p role="status" class="text-xs text-muted">${esc(busyText(busy))}</p>` : ''}
      `}
    </section>`;

    container.querySelector('[data-port-input]')?.addEventListener('input', (e) => {
      portDraft = e.target.value;
    });
    container.querySelector('[data-bind-local-input]')?.addEventListener('change', (e) => {
      bindLocalDraft = e.target.checked;
      render();
    });
    container.querySelector('[data-access-input]')?.addEventListener('input', (e) => {
      accessDraft = e.target.value;
    });
    container.querySelector('[data-access-save]')?.addEventListener('click', () => void saveAccess());
    container.querySelector('[data-action="refresh"]')?.addEventListener('click', () => void refresh(false));
    container.querySelector('[data-action="install"]')?.addEventListener('click', () => void install());
    container.querySelector('[data-action="protection"]')?.addEventListener('click', () => void toggleProtection());
    container.querySelector('[data-action="reveal"]')?.addEventListener('click', () => void revealPassword());
    container.querySelector('[data-action="remove"]')?.addEventListener('click', () => void remove());
    container.querySelector('[data-rewrite-domain]')?.addEventListener('input', (e) => {
      rewriteDomainDraft = e.target.value;
    });
    container.querySelector('[data-rewrite-answer]')?.addEventListener('input', (e) => {
      rewriteAnswerDraft = e.target.value;
    });
    container.querySelector('[data-tls-domain]')?.addEventListener('input', (e) => {
      tlsDraft.domain = e.target.value;
    });
    container.querySelector('[data-tls-token]')?.addEventListener('input', (e) => {
      tlsDraft.cfToken = e.target.value;
    });
    container.querySelector('[data-tls-doh]')?.addEventListener('input', (e) => {
      tlsDraft.dohPort = e.target.value;
    });
    container.querySelector('[data-tls-dot]')?.addEventListener('input', (e) => {
      tlsDraft.dotPort = e.target.value;
    });
    container.querySelector('[data-restart]')?.addEventListener('click', () => void restartServer());
    container.querySelector('[data-update]')?.addEventListener('click', () => void updateServer());
    container.querySelector('[data-logs]')?.addEventListener('click', () => void loadLogs(false));
    container.querySelector('[data-logs-refresh]')?.addEventListener('click', () => void loadLogs(true));
    container.querySelector('[data-use-vpn]')?.addEventListener('click', () => void useForVpn());
    container.querySelector('[data-rewrites-load]')?.addEventListener('click', () => void loadRewrites());
    container.querySelector('[data-rewrite-add]')?.addEventListener('click', () => void addRewrite());
    container.querySelectorAll('[data-rewrite-delete]').forEach((button) => {
      button.addEventListener('click', () => void deleteRewrite(button.getAttribute('data-domain'), button.getAttribute('data-answer')));
    });
    container.querySelectorAll('[data-filter-preset]').forEach((button) => {
      button.addEventListener('click', () => void applyFilterPreset(button.getAttribute('data-filter-preset')));
    });
    container.querySelector('[data-tls-enable]')?.addEventListener('click', () => void enableTls());
    container.querySelector('[data-tls-disable]')?.addEventListener('click', () => void disableTls());
    container.querySelectorAll('[data-copy]').forEach((button) => {
      button.addEventListener('click', () => {
        const item = copyItems.get(button.getAttribute('data-copy'));
        if (item) void copyValue(ctx, item.label, item.value);
      });
    });
  }

  render();
  void loadSaved();
  if (canManage) void refresh(true);
  const timer = setInterval(() => {
    if (!destroyed && serverFingerprint() !== lastServerFingerprint) render();
  }, 2000);

  return () => {
    destroyed = true;
    clearInterval(timer);
  };
}
