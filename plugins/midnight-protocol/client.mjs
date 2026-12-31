/**
 * Midnight Protocol — клиентский ESM-модуль плагина для Velafall Panel Runtime v2.
 * Управление установкой контейнера и переходом на HTTPS (Let's Encrypt через Caddy).
 */

const DEFAULT_WEB_PORT = 8091;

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
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/></svg>',
  eyeOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/><path d="m2 2 20 20"/></svg>',
  external: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>',
  download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/></svg>',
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
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'midnight-protocol')}`;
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

export function sshTunnelCommandFor(server, port) {
  const host = String(server?.host ?? '').trim();
  if (!host) return '';
  const user = String(server?.ssh_user || server?.username || 'root').trim() || 'root';
  return `ssh -L ${port}:127.0.0.1:${port} ${user}@${host}`;
}

export function httpUrlFor(server, port, bindLocal = false) {
  return bindLocal ? `http://127.0.0.1:${port}` : `http://${formatHost(server?.host)}:${port}`;
}

function parsePortInput(raw) {
  const num = Number(String(raw ?? '').trim());
  if (!Number.isInteger(num) || num < 1024 || num > 65535 || num === 3000) return null;
  return num;
}

function parseDomain(raw) {
  const value = String(raw ?? '').trim().toLowerCase();
  return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(value) ? value : null;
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

/**
 * Карточка управления Midnight Protocol на одной ноде.
 * Возвращает функцию уничтожения.
 */
function createNodeCard(host, ctx, server) {
  let destroyed = false;
  let state = null;
  let saved = null;
  let busy = null;
  let error = '';
  let credentials = null;
  let tokenVisible = false;
  let portDraft = String(DEFAULT_WEB_PORT);
  let requireTokenDraft = true;
  let domainDraft = '';
  let httpsPortDraft = '';
  let cfTokenDraft = '';
  let httpsModeTab = null;
  let caddyTlsDraft = 'alpn';
  let dnsReport = null;
  let dnsBusy = false;
  const copyItems = new Map();

  const remote = isRemote(server);
  const canUseSsh = !remote;

  function isInstalled() {
    if (state) return state.status !== 'not_installed';
    return Boolean(saved?.installed);
  }

  function httpsEnabled() {
    if (state) return Boolean(state.https_enabled);
    return Boolean(saved?.https_enabled);
  }

  function currentDomain() {
    if (state) return state.https_domain || '';
    return saved?.https_domain || '';
  }

  function currentHttpsPort() {
    if (state?.https_port) return Number(state.https_port) || 443;
    if (saved?.https_port) return Number(saved.https_port) || 443;
    return 443;
  }

  function currentHttpsMode() {
    if (state?.https_mode) return state.https_mode;
    return saved?.https_mode || 'alpn';
  }

  function cfTokenSaved() {
    if (state && typeof state.cf_token_saved === 'boolean') return state.cf_token_saved;
    return Boolean(saved?.cf_token_saved);
  }

  function tokenRequired() {
    if (state && typeof state.require_token === 'boolean') return state.require_token;
    if (saved && typeof saved.require_token === 'boolean') return saved.require_token;
    return true;
  }

  function caddyManagerInstalled() {
    if (state && typeof state.caddy_manager_installed === 'boolean') return state.caddy_manager_installed;
    return Boolean(saved?.caddy_manager_installed);
  }

  function caddyManagerHttpsPort() {
    if (state?.caddy_manager_https_port) return Number(state.caddy_manager_https_port) || 443;
    if (saved?.caddy_manager_https_port) return Number(saved.caddy_manager_https_port) || 443;
    return 443;
  }

  function caddyRouteId() {
    if (state && state.caddy_route_id !== undefined) return state.caddy_route_id;
    return saved?.caddy_route_id ?? null;
  }

  function caddyTlsMode() {
    if (state?.caddy_tls_mode) return state.caddy_tls_mode;
    return saved?.caddy_tls_mode || 'alpn';
  }

  function activeModeTab() {
    if (httpsModeTab) {
      if (httpsModeTab === 'caddy' && !caddyManagerInstalled()) {
        return cfTokenSaved() ? 'dns' : 'alpn';
      }
      return httpsModeTab;
    }
    if (caddyManagerInstalled()) return 'caddy';
    return cfTokenSaved() ? 'dns' : 'alpn';
  }

  function effectivePort() {
    if (state?.web_port) return state.web_port;
    if (saved?.installed && saved.web_port) return saved.web_port;
    return parsePortInput(portDraft) ?? DEFAULT_WEB_PORT;
  }

  function webBindLocal() {
    if (state && typeof state.web_bind_local === 'boolean') return state.web_bind_local;
    if (saved && typeof saved.web_bind_local === 'boolean') return saved.web_bind_local;
    return true;
  }

  function sshTunnelCommand() {
    if (httpsEnabled() || !webBindLocal()) return '';
    return state?.ssh_tunnel_command
      || saved?.ssh_tunnel_command
      || credentials?.ssh_tunnel_command
      || sshTunnelCommandFor(server, effectivePort());
  }

  function addressUrl() {
    if (httpsEnabled() && currentDomain()) {
      const port = currentHttpsPort();
      return port === 443 ? `https://${currentDomain()}` : `https://${currentDomain()}:${port}`;
    }
    return httpUrlFor(server, effectivePort(), webBindLocal());
  }

  function statusPresentation() {
    if (state) {
      return {
        label: STATUS_LABEL[state.status] || state.status,
        className: STATUS_CLASS[state.status] || 'bg-soft text-muted',
      };
    }
    return saved?.installed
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
    return `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="mt-1 flex min-w-0 items-center gap-2">
        <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(value || '—')}</code>
        ${extraHtml}
        ${copyButton(label, value)}
      </div>
    </div>`;
  }

  function busyLabel() {
    return {
      refresh: 'Проверка…',
      install: 'Установка…',
      restart: 'Перезапуск…',
      update: 'Обновление…',
      auth: 'Смена режима доступа…',
      remove: 'Удаление…',
      https_on: 'Переход на HTTPS…',
      https_off: 'Возврат на HTTP…',
    }[busy] || '';
  }

  function render() {
    if (destroyed) return;
    copyItems.clear();
    const installed = isInstalled();
    const https = httpsEnabled();
    const pres = statusPresentation();
    const readOnly = Boolean(ctx.readOnly);
    const isBusy = Boolean(busy);

    const httpsBadge = !installed ? '' : https
      ? '<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">HTTPS</span>'
      : '<span class="rounded-full bg-soft px-2.5 py-1 text-xs font-semibold text-muted">HTTP</span>';

    const caddyBadge = https && state
      ? (state.caddy_running
        ? '<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Caddy работает</span>'
        : '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Caddy не запущен</span>')
      : '';

    const healthyBadge = installed && state?.status === 'running'
      ? (state.healthy
        ? '<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Сервис отвечает</span>'
        : '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Нет ответа от сервиса</span>')
      : '';

    const accessBadge = installed && !tokenRequired()
      ? '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Открытый доступ</span>'
      : '';

    const portPicker = !installed && !readOnly && canUseSsh
      ? `<div class="space-y-3">
          <label class="block">
            <span class="block text-xs text-faint">Веб-порт</span>
            <input data-port-input type="number" min="1024" max="65535" value="${esc(portDraft)}"
              class="mt-1 h-10 w-full max-w-36 rounded-lg border border-line bg-paper px-3 font-mono text-sm tabular-nums text-ink outline-none focus:border-brand">
          </label>
          <label class="flex items-start gap-2.5 text-xs text-ink">
            <input data-require-token-input type="checkbox" ${requireTokenDraft ? 'checked' : ''} ${isBusy ? 'disabled' : ''}
              class="mt-0.5 h-4 w-4 rounded border-line text-brand disabled:opacity-50">
            <span>
              <span class="block font-medium text-ink">Требовать токен доступа</span>
              <span class="mt-0.5 block text-faint">Если выключить, сайт будет открываться по адресу или домену без токена — для всех.</span>
            </span>
          </label>
        </div>`
      : '';

    const actions = canUseSsh && !readOnly
      ? `<div class="flex flex-wrap gap-2">
          <button type="button" data-action="refresh" ${isBusy ? 'disabled' : ''}
            class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg border border-line bg-soft px-3.5 text-sm font-medium text-ink hover:bg-soft-2 disabled:opacity-50">
            ${icon('refresh', 'h-4 w-4')}Проверить
          </button>
          ${!installed || state?.status !== 'running' ? `<button type="button" data-action="install" ${isBusy ? 'disabled' : ''}
            class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg bg-brand px-3.5 text-sm font-semibold text-on-accent disabled:opacity-50">
            ${busy === 'install' ? esc(busyLabel()) : installed ? 'Восстановить' : 'Установить'}
          </button>` : ''}
        </div>`
      : canUseSsh
        ? `<button type="button" data-action="refresh" ${isBusy ? 'disabled' : ''} class="min-h-10 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press">Проверить</button>`
        : '';

    const service = installed && canUseSsh && !readOnly ? disclosure(host, 'service', 'Обслуживание', `
        <div class="flex flex-wrap gap-2">
          ${state?.status === 'running' ? `<button type="button" data-action="restart" ${isBusy ? 'disabled' : ''}
            class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg border border-line bg-soft px-3.5 text-sm font-medium text-ink hover:bg-soft-2 disabled:opacity-50">
            ${busy === 'restart' ? esc(busyLabel()) : 'Перезапустить'}
          </button>` : ''}
            <button type="button" data-action="update" ${isBusy ? 'disabled' : ''}
              class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg border border-line bg-soft px-3.5 text-sm font-medium text-ink hover:bg-soft-2 disabled:opacity-50">
              ${icon('download', 'h-4 w-4')}${busy === 'update' ? esc(busyLabel()) : 'Обновить образ'}
            </button>
            <button type="button" data-action="remove" ${isBusy ? 'disabled' : ''}
              class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg border border-line bg-soft px-3.5 text-sm font-medium text-bad hover:bg-soft-2 disabled:opacity-50">
              ${icon('trash', 'h-4 w-4')}${busy === 'remove' ? esc(busyLabel()) : 'Удалить'}
            </button>
        </div>
      `) : '';

    let accessSection = '';
    let authSection = '';
    if (installed) {
      const url = addressUrl();
      const tunnelCmd = sshTunnelCommand();
      const reqToken = tokenRequired();
      const openBtn = `<button type="button" data-action="open" class="btn-press inline-flex min-h-10 flex-shrink-0 items-center gap-2 rounded-lg bg-brand px-3.5 text-sm font-semibold text-on-accent">
          ${icon('external', 'h-4 w-4')}Открыть
        </button>`;
      accessSection += `<div class="min-w-0 border-t border-line pt-3">
        <div class="text-xs text-muted">${tunnelCmd ? 'Локальный адрес входа (через SSH-туннель)' : 'Адрес входа'}</div>
        <div class="mt-1 flex min-w-0 flex-wrap items-center gap-2">
          <code class="min-w-0 flex-1 break-all font-mono text-sm text-ink" style="flex-basis:12rem">${esc(url)}</code>
          ${copyButton('Адрес входа', url)}
          ${openBtn}
        </div>
      </div>`;
      if (tunnelCmd) {
        accessSection += `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
          <div class="text-xs text-faint">SSH-туннель к ноде</div>
          <div class="mt-1 flex min-w-0 flex-wrap items-center gap-2">
            <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(tunnelCmd)}</code>
            ${copyButton('Команда SSH-туннеля', tunnelCmd)}
          </div>
          <p class="mt-1.5 text-xs text-muted">HTTP-порт открыт только на loopback ноды (<code class="font-mono">127.0.0.1</code>). Поднимите туннель на своём компьютере или включите HTTPS ниже.</p>
        </div>`;
      }
      if (!readOnly && canUseSsh) {
        const authBtn = (requireValue, label) => {
          const active = reqToken === requireValue;
          return `<button type="button" data-action="auth-mode" data-require-token="${requireValue ? '1' : '0'}" ${isBusy ? 'disabled' : ''}
            class="btn-press min-h-10 flex-1 rounded-lg border px-3 text-xs font-semibold ${active ? 'border-brand bg-brand text-on-accent' : 'border-line bg-soft text-muted hover:text-ink'} disabled:opacity-50">${esc(label)}</button>`;
        };
        const authHint = reqToken
          ? 'Вход на сайт защищён токеном доступа.'
          : 'Сайт открывается напрямую по адресу или домену без токена — доступ есть у любого пользователя.';
        authSection += `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-3">
          <div class="text-xs text-faint">Режим доступа</div>
          <div class="mt-2 flex flex-wrap gap-2">
            ${authBtn(true, 'По токену')}
            ${authBtn(false, 'Без токена (открытый)')}
          </div>
          <p class="mt-2 text-xs text-muted">${esc(authHint)}</p>
        </div>`;
      }
      if (!readOnly && reqToken) {
        const tokenValue = tokenVisible && credentials?.token ? credentials.token : '••••••••••••••••••••••••••••••••';
        authSection += `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
          <div class="text-xs text-faint">Токен доступа</div>
          <div class="mt-1 flex min-w-0 items-center gap-2">
            <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(tokenValue)}</code>
            <button type="button" data-action="token-toggle" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="${tokenVisible ? 'Скрыть токен' : 'Показать токен'}">${icon(tokenVisible ? 'eyeOff' : 'eye', 'h-4 w-4')}</button>
            <button type="button" data-action="token-copy" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Скопировать токен">${icon('copy', 'h-4 w-4')}</button>
          </div>
        </div>`;
      }
    }

    let httpsSection = '';
    if (installed) {
      if (https) {
        const modeLabel = currentHttpsMode() === 'caddy'
          ? `Caddy Manager · ${caddyTlsMode() === 'dns01' ? 'DNS-01' : 'ALPN'}`
          : currentHttpsMode() === 'dns'
            ? 'DNS-01 · Cloudflare'
            : 'TLS-ALPN-01 · порт 443';
        const port = currentHttpsPort();
        const shownUrl = port === 443 ? `https://${currentDomain()}` : `https://${currentDomain()}:${port}`;
        const renewalHint = currentHttpsMode() === 'caddy'
          ? 'HTTPS, маршрутизацию и автопродление TLS-сертификата обслуживает Caddy Manager на этой ноде.'
          : currentHttpsMode() === 'dns'
            ? "Сертификат выпускается и продлевается панелью; нода не обращается к Cloudflare или Let's Encrypt."
            : "Сертификат Let's Encrypt выпускается и продлевается Caddy автоматически.";
        httpsSection = `<div class="rounded-lg border border-line bg-paper px-3 py-3">
          <div class="flex flex-wrap items-center gap-2">
            ${icon('lock', 'h-4 w-4 text-ok')}
            <span class="text-sm font-semibold text-ink">HTTPS (Let's Encrypt)</span>
            <span class="rounded-full bg-soft px-2.5 py-1 text-xs font-semibold text-muted">${esc(modeLabel)}</span>
          </div>
          <div class="mt-2 flex min-w-0 items-center gap-2">
            <code class="min-w-0 flex-1 break-all font-mono text-xs text-ok">${esc(shownUrl)}</code>
          </div>
          <p class="mt-2 text-xs text-muted">${esc(renewalHint)}</p>
          ${!readOnly && canUseSsh ? `<div class="mt-4">
            <button type="button" data-action="https-off" ${isBusy ? 'disabled' : ''}
              class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg border border-line bg-soft px-3.5 text-sm font-medium text-ink hover:bg-soft-2 disabled:opacity-50">
              ${busy === 'https_off' ? esc(busyLabel()) : 'Вернуться на HTTP'}
            </button>
          </div>` : ''}
        </div>`;
      } else if (!readOnly && canUseSsh) {
        let dnsStatus = '';
        if (dnsReport) {
          if (dnsReport.error) {
            dnsStatus = `<p class="mt-2 text-xs text-bad">${esc(dnsReport.error)}</p>`;
          } else if (dnsReport.match) {
            dnsStatus = `<p class="mt-2 text-xs text-ok">A-запись указывает на ${esc(server.host)} — домен готов.</p>`;
          } else {
            dnsStatus = `<p class="mt-2 text-xs text-bad">Домен резолвится в ${esc(dnsReport.resolved_ips.join(', ') || '—')}, а не в ${esc(dnsReport.expected_ip)}. Обновите A-запись.</p>`;
          }
        }
        const tab = activeModeTab();
        const tabBtn = (mode, label) => {
          const active = tab === mode;
          return `<button type="button" data-action="mode-tab" data-mode="${mode}" ${isBusy ? 'disabled' : ''}
            class="btn-press min-h-10 flex-1 rounded-lg border px-3 text-xs font-semibold ${active ? 'border-brand bg-brand text-on-accent' : 'border-line bg-soft text-muted hover:text-ink'} disabled:opacity-50">${esc(label)}</button>`;
        };
        let modeFields = '';
        if (tab === 'caddy') {
          const caddyPort = caddyManagerHttpsPort();
          const cfHint = cfTokenSaved()
            ? '<p class="mt-1 text-xs text-muted">Будет использован сохранённый токен Cloudflare из панели (оставьте пустым)</p>'
            : '';
          const cfPlaceholder = cfTokenSaved() ? 'Использовать сохранённый токен' : 'Вставьте токен Cloudflare';
          modeFields = `
          <p class="mt-2 text-xs text-muted">Caddy Manager добавит маршрут к локальному порту <code class="font-mono">127.0.0.1:${esc(effectivePort())}</code> и автоматически выпустит TLS-сертификат на общем HTTPS-порту <code class="font-mono">${esc(caddyPort)}</code> без запуска отдельного контейнера.</p>
          <div class="mt-4 flex flex-wrap items-end gap-2">
            <label class="min-w-0 flex-1">
              <span class="block text-xs text-faint">Домен</span>
              <input data-domain-input type="text" placeholder="midnight.example.com" value="${esc(domainDraft)}"
                class="mt-1 h-10 w-full rounded-lg border border-line bg-card px-3 font-mono text-sm text-ink outline-none focus:border-brand">
            </label>
            <label class="w-full sm:w-52">
              <span class="block text-xs text-faint">Выпуск сертификата</span>
              <select data-caddy-tls-select class="mt-1 h-10 w-full rounded-lg border border-line bg-card px-2.5 text-xs text-ink outline-none focus:border-brand">
                <option value="alpn" ${caddyTlsDraft === 'alpn' ? 'selected' : ''}>TLS-ALPN-01 (автоматически)</option>
                <option value="dns01" ${caddyTlsDraft === 'dns01' ? 'selected' : ''}>Cloudflare DNS-01</option>
              </select>
            </label>
          </div>
          ${caddyTlsDraft === 'dns01' ? `<label class="mt-2 block">
            <span class="block text-xs text-faint">API-токен Cloudflare (Zone:DNS:Edit, Zone:Read)</span>
            <input data-cf-token-input type="password" autocomplete="off" placeholder="${esc(cfPlaceholder)}" value="${esc(cfTokenDraft)}"
              class="mt-1 h-10 w-full rounded-lg border border-line bg-card px-3 font-mono text-sm text-ink outline-none focus:border-brand">
            ${cfHint}
          </label>` : ''}
          <div class="mt-4 flex flex-wrap items-center gap-2">
            <button type="button" data-action="dns-check" ${isBusy || dnsBusy ? 'disabled' : ''}
              class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg border border-line bg-soft px-3.5 text-sm font-medium text-ink hover:bg-soft-2 disabled:opacity-50">
              ${dnsBusy ? 'Проверка…' : 'Проверить DNS'}
            </button>
            <button type="button" data-action="https-on" ${isBusy ? 'disabled' : ''}
              class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg bg-brand px-3.5 text-sm font-semibold text-on-accent disabled:opacity-50">
              ${busy === 'https_on' ? esc(busyLabel()) : 'Перейти на HTTPS через Caddy'}
            </button>
          </div>
          ${dnsStatus}`;
        } else if (tab === 'dns') {
          const cfHint = cfTokenSaved()
            ? '<p class="mt-1 text-xs text-muted">Будет использован сохранённый токен Cloudflare из панели (оставьте пустым)</p>'
            : '';
          const cfPlaceholder = cfTokenSaved() ? 'Использовать сохранённый токен' : 'Вставьте токен Cloudflare';
          modeFields = `
          <p class="mt-2 text-xs text-muted">Панель сама выпускает сертификат по DNS-01 и загружает его на ноду; порты 80 и 443 не нужны, свободный HTTPS-порт подбирается автоматически.</p>
          <div class="mt-4 flex flex-wrap items-end gap-2">
            <label class="min-w-0 flex-1">
              <span class="block text-xs text-faint">Домен</span>
              <input data-domain-input type="text" placeholder="midnight.example.com" value="${esc(domainDraft)}"
                class="mt-1 h-10 w-full rounded-lg border border-line bg-card px-3 font-mono text-sm text-ink outline-none focus:border-brand">
            </label>
            <label class="w-full max-w-36">
              <span class="block text-xs text-faint">HTTPS-порт</span>
              <input data-https-port-input type="number" min="1" max="65535" placeholder="Авто" value="${esc(httpsPortDraft)}"
                class="mt-1 h-10 w-full rounded-lg border border-line bg-card px-3 font-mono text-sm tabular-nums text-ink outline-none focus:border-brand">
            </label>
          </div>
          <label class="mt-2 block">
            <span class="block text-xs text-faint">API-токен Cloudflare (Zone:DNS:Edit, Zone:Read)</span>
            <input data-cf-token-input type="password" autocomplete="off" placeholder="${esc(cfPlaceholder)}" value="${esc(cfTokenDraft)}"
              class="mt-1 h-10 w-full rounded-lg border border-line bg-card px-3 font-mono text-sm text-ink outline-none focus:border-brand">
            ${cfHint}
            <p class="mt-1 text-xs text-faint">Токен нужен только панели для записей _acme-challenge и не отправляется на ноду.</p>
          </label>
          <div class="mt-4 flex flex-wrap items-center gap-2">
            <button type="button" data-action="https-on" ${isBusy ? 'disabled' : ''}
              class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg bg-brand px-3.5 text-sm font-semibold text-on-accent disabled:opacity-50">
              ${busy === 'https_on' ? esc(busyLabel()) : 'Перейти на HTTPS'}
            </button>
          </div>`;
        } else {
          modeFields = `
          <p class="mt-2 text-xs text-muted">Порт 80 не нужен; требуется свободный порт 443 (TLS-ALPN-01). Укажите домен с A-записью на <code class="font-mono">${esc(server.host)}</code>.</p>
          <div class="mt-4 flex flex-wrap items-end gap-2">
            <label class="min-w-0 flex-1">
              <span class="block text-xs text-faint">Домен</span>
              <input data-domain-input type="text" placeholder="midnight.example.com" value="${esc(domainDraft)}"
                class="mt-1 h-10 w-full rounded-lg border border-line bg-card px-3 font-mono text-sm text-ink outline-none focus:border-brand">
            </label>
            <button type="button" data-action="dns-check" ${isBusy || dnsBusy ? 'disabled' : ''}
              class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg border border-line bg-soft px-3.5 text-sm font-medium text-ink hover:bg-soft-2 disabled:opacity-50">
              ${dnsBusy ? 'Проверка…' : 'Проверить DNS'}
            </button>
            <button type="button" data-action="https-on" ${isBusy ? 'disabled' : ''}
              class="btn-press inline-flex min-h-10 items-center gap-2 rounded-lg bg-brand px-3.5 text-sm font-semibold text-on-accent disabled:opacity-50">
              ${busy === 'https_on' ? esc(busyLabel()) : 'Перейти на HTTPS'}
            </button>
          </div>
          ${dnsStatus}`;
        }
        httpsSection = `<div class="rounded-lg border border-line bg-paper px-3 py-3">
          <div class="flex flex-wrap items-center gap-2">
            ${icon('lock', 'h-4 w-4 text-muted')}
            <span class="text-sm font-semibold text-ink">HTTPS (Let's Encrypt)</span>
          </div>
          <div class="mt-4 flex flex-wrap gap-2">
            ${caddyManagerInstalled() ? tabBtn('caddy', 'Через Caddy Manager') : ''}
            ${tabBtn('dns', 'По DNS (Cloudflare)')}
            ${tabBtn('alpn', 'Без DNS-токена (порт 443)')}
          </div>
          ${modeFields}
        </div>`;
      }
    }

    host.innerHTML = `<section class="min-w-0 rounded-xl border border-line bg-card p-4 space-y-4">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="min-w-0">
          <div class="flex flex-wrap items-center gap-2">
            <h3 class="text-lg font-semibold text-ink break-all">${esc(server.name || server.host)}</h3>
            <span class="rounded-lg px-2 py-1 text-xs font-medium ${pres.className}">${esc(pres.label)}</span>
          </div>
          <div class="mt-1 break-all font-mono text-xs text-muted">${esc(server.host)}</div>
        </div>
        ${installed ? actions : ''}
      </div>
      ${error ? `<div role="alert" class="rounded-lg bg-bad-soft px-3 py-2 text-xs text-bad break-all">${esc(error)}</div>` : ''}
      ${busy && busy !== 'refresh' ? `<p role="status" class="text-xs text-muted">${esc(busyLabel())} Это может занять несколько минут.</p>` : ''}
      ${installed ? `
        ${accessSection}
        <div class="flex flex-wrap items-center gap-2">
          ${httpsBadge}${healthyBadge}${caddyBadge}${accessBadge || '<span class="text-xs text-muted">Вход по токену</span>'}
        </div>
        <div class="space-y-2 border-t border-line pt-3">
          ${disclosure(host, 'access', 'Режим доступа и токен', authSection)}
          ${disclosure(host, 'https', https ? 'Настройки HTTPS' : 'Подключить HTTPS', httpsSection)}
          ${service}
        </div>
      ` : `<div class="space-y-3 border-t border-line pt-3">${portPicker}${actions}</div>`}
    </section>`;
  }

  async function run(operation, fn) {
    if (busy) return;
    busy = operation;
    error = '';
    render();
    try {
      await fn();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка операции Midnight Protocol';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function refresh(silent = false) {
    if (destroyed || (busy && busy !== 'refresh')) return;
    busy = 'refresh';
    if (!silent) error = '';
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      state = value;
      saved = {
        installed: value.status !== 'not_installed',
        web_port: value.web_port,
        https_enabled: value.https_enabled,
        https_domain: value.https_domain,
        https_port: value.https_port,
        https_mode: value.https_mode,
        require_token: value.require_token,
        web_bind_local: value.web_bind_local,
        ssh_tunnel_command: value.ssh_tunnel_command,
        cf_token_saved: value.cf_token_saved,
      };
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Ошибка проверки Midnight Protocol';
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function loadSaved() {
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      const row = (data.servers || []).find((item) => item.id === server.id) || null;
      saved = row;
      if (row?.web_port) portDraft = String(row.web_port);
      if (row?.https_domain) domainDraft = row.https_domain;
    } catch {
    } finally {
      if (!destroyed) render();
    }
  }

  async function loadCredentials() {
    if (credentials || ctx.readOnly) return credentials;
    try {
      credentials = await apiFetch(ctx, `/servers/${server.id}/credentials`);
    } catch {
      credentials = null;
    }
    return credentials;
  }

  async function install() {
    if (!isInstalled()) {
      const parsed = parsePortInput(portDraft);
      if (!parsed) {
        const msg = 'Порт веб-интерфейса должен быть от 1024 до 65535 (кроме 3000)';
        error = msg;
        ctx.toast?.(msg, 'error');
        render();
        return;
      }
    }
    await run('install', async () => {
      const value = await apiFetch(ctx, `/servers/${server.id}`, {
        method: 'POST',
        body: JSON.stringify({
          web_port: parsePortInput(portDraft) ?? DEFAULT_WEB_PORT,
          require_token: requireTokenDraft,
        }),
      });
      if (destroyed) return;
      state = value;
      saved = {
        installed: true,
        web_port: value.web_port,
        https_enabled: value.https_enabled,
        https_domain: value.https_domain,
        require_token: value.require_token,
        web_bind_local: value.web_bind_local,
        ssh_tunnel_command: value.ssh_tunnel_command,
      };
      ctx.toast?.(`Midnight Protocol готов к работе на «${server.name}»`, 'success');
    });
  }

  async function setAuthMode(nextRequireToken) {
    if (nextRequireToken === tokenRequired()) return;
    const confirmed = await ctx.confirm?.({
      title: nextRequireToken ? 'Включить вход по токену?' : 'Открыть доступ без токена?',
      message: nextRequireToken
        ? 'Для входа на сайт Midnight Protocol снова потребуется токен доступа. Контейнер будет пересоздан с сохранением настроек HTTPS.'
        : 'Любой пользователь, знающий адрес или домен, сможет открывать Midnight Protocol и пользоваться его инструментами без токена. Контейнер будет пересоздан с сохранением настроек HTTPS.',
      confirmLabel: nextRequireToken ? 'Включить по токену' : 'Открыть без токена',
    });
    if (!confirmed) return;
    await run('auth', async () => {
      const value = await apiFetch(ctx, `/servers/${server.id}/auth`, {
        method: 'POST',
        body: JSON.stringify({ require_token: nextRequireToken }),
      });
      if (destroyed) return;
      state = value;
      saved = {
        ...(saved || {}),
        installed: value.status !== 'not_installed',
        web_port: value.web_port,
        https_enabled: value.https_enabled,
        https_domain: value.https_domain,
        https_port: value.https_port,
        https_mode: value.https_mode,
        require_token: value.require_token,
        web_bind_local: value.web_bind_local,
        ssh_tunnel_command: value.ssh_tunnel_command,
      };
      credentials = null;
      tokenVisible = false;
      ctx.toast?.(
        nextRequireToken
          ? 'Вход на Midnight Protocol ограничен по токену'
          : 'Для Midnight Protocol включён открытый доступ без токена',
        'success',
      );
    });
  }

  async function restart() {
    const confirmed = await ctx.confirm?.({
      title: 'Перезапустить Midnight Protocol?',
      message: 'Контейнер будет перезапущен. Интерфейс будет недоступен несколько секунд, токен доступа сохранится.',
      confirmLabel: 'Перезапустить',
    });
    if (!confirmed) return;
    await run('restart', async () => {
      const value = await apiFetch(ctx, `/servers/${server.id}/restart`, { method: 'POST', body: '{}' });
      if (destroyed) return;
      state = value;
      ctx.toast?.('Midnight Protocol перезапущен', 'success');
    });
  }

  async function update() {
    const confirmed = await ctx.confirm?.({
      title: 'Обновить образ Midnight Protocol?',
      message: 'Будет загружен свежий образ ghcr.io/ghostoftheeleven/midnight-protocol и контейнер пересоздан. Токен доступа и режим HTTPS сохранятся.',
      confirmLabel: 'Обновить',
    });
    if (!confirmed) return;
    await run('update', async () => {
      const value = await apiFetch(ctx, `/servers/${server.id}/update`, { method: 'POST', body: '{}' });
      if (destroyed) return;
      state = value;
      ctx.toast?.('Образ Midnight Protocol обновлён', 'success');
    });
  }

  async function remove() {
    const confirmed = await ctx.confirm?.({
      title: 'Удалить Midnight Protocol?',
      message: `С ноды «${server.name}» будут удалены контейнеры, сеть, правила фаервола и каталог /opt/dementia-midnight-protocol. Действие необратимо.`,
      confirmLabel: 'Удалить',
    });
    if (!confirmed) return;
    await run('remove', async () => {
      await apiFetch(ctx, `/servers/${server.id}`, { method: 'DELETE' });
      if (destroyed) return;
      state = null;
      saved = { installed: false };
      credentials = null;
      tokenVisible = false;
      dnsReport = null;
      ctx.toast?.('Midnight Protocol удалён с ноды', 'success');
    });
  }

  async function enableHttps() {
    const domain = parseDomain(domainDraft);
    if (!domain) {
      const msg = 'Укажите корректный домен (например, midnight.example.com)';
      error = msg;
      ctx.toast?.(msg, 'error');
      render();
      return;
    }
    const mode = activeModeTab();
    let httpsPort = 'auto';
    if (mode === 'dns' && String(httpsPortDraft).trim() !== '') {
      const num = Number(String(httpsPortDraft).trim());
      if (!Number.isInteger(num) || num < 1 || num > 65535) {
        const msg = 'HTTPS-порт должен быть числом от 1 до 65535 (или оставьте пустым для автоподбора)';
        error = msg;
        ctx.toast?.(msg, 'error');
        render();
        return;
      }
      httpsPort = num;
    }
    if (mode === 'dns' && !cfTokenDraft.trim() && !cfTokenSaved()) {
      const msg = 'Укажите API-токен Cloudflare (Zone:DNS:Edit, Zone:Read) или сохраните его в настройках панели';
      error = msg;
      ctx.toast?.(msg, 'error');
      render();
      return;
    }
    const confirmMessage = mode === 'caddy'
      ? `Caddy Manager создаст маршрут https://${domain} → http://127.0.0.1:${effectivePort()} и выпустит TLS-сертификат (${caddyTlsDraft === 'dns01' ? 'Cloudflare DNS-01' : 'TLS-ALPN-01'}). Отдельный контейнер Caddy не запускается.`
      : mode === 'dns'
        ? `Панель выпустит сертификат Let's Encrypt по DNS-01 через Cloudflare и загрузит его на ноду. Порты 80 и 443 не нужны — свободный HTTPS-порт подберётся автоматически. Порт ${effectivePort()} закроется.`
        : `Midnight Protocol будет доступен по адресу https://${domain}. Порт ${effectivePort()} закроется, откроется порт 443. Убедитесь, что A-запись домена указывает на ${server.host}.`;
    const confirmed = await ctx.confirm?.({
      title: 'Перейти на HTTPS?',
      message: confirmMessage,
      confirmLabel: 'Перейти на HTTPS',
    });
    if (!confirmed) return;
    await run('https_on', async () => {
      if (mode === 'caddy') {
        const routeBody = {
          domain,
          route_type: 'proxy',
          upstream: `http://127.0.0.1:${effectivePort()}`,
          tls_mode: caddyTlsDraft,
          enabled: true,
        };
        if (caddyTlsDraft === 'dns01' && cfTokenDraft.trim()) {
          routeBody.cf_token = cfTokenDraft.trim();
        }
        try {
          await ctx.apiFetch(`/api/p/caddy-manager/servers/${server.id}/routes`, {
            method: 'POST',
            body: JSON.stringify(routeBody),
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message : '';
          if (!msg.includes('уже существует')) throw err;
        }
      }
      const body = { domain, mode };
      if (mode === 'dns') {
        body.https_port = httpsPort;
        if (cfTokenDraft.trim()) body.cf_token = cfTokenDraft.trim();
      }
      const value = await apiFetch(ctx, `/servers/${server.id}/https`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      if (destroyed) return;
      state = value;
      dnsReport = null;
      cfTokenDraft = '';
      ctx.toast?.(`HTTPS включён: ${value.web_url || `https://${domain}`}`, 'success');
    });
  }

  async function disableHttps() {
    const viaCaddy = currentHttpsMode() === 'caddy';
    const confirmed = await ctx.confirm?.({
      title: 'Вернуться на HTTP?',
      message: viaCaddy
        ? `Маршрут в Caddy Manager будет удалён, а Midnight Protocol снова станет доступен локально по ${httpUrlFor(server, effectivePort(), webBindLocal())}. Сам Caddy продолжит работать для остальных сервисов.`
        : `Caddy будет остановлен, порты 80 и 443 закроются. Midnight Protocol снова будет доступен по адресу ${httpUrlFor(server, effectivePort(), webBindLocal())}.`,
      confirmLabel: 'Вернуться на HTTP',
    });
    if (!confirmed) return;
    await run('https_off', async () => {
      if (viaCaddy && caddyRouteId()) {
        try {
          await ctx.apiFetch(`/api/p/caddy-manager/servers/${server.id}/routes/${caddyRouteId()}`, { method: 'DELETE' });
        } catch {
          // Маршрут мог быть уже удалён вручную в Caddy Manager
        }
      }
      const value = await apiFetch(ctx, `/servers/${server.id}/https`, { method: 'DELETE' });
      if (destroyed) return;
      state = value;
      ctx.toast?.('Midnight Protocol возвращён на HTTP', 'success');
    });
  }

  async function dnsCheck() {
    const domain = parseDomain(domainDraft);
    if (!domain) {
      const msg = 'Укажите корректный домен (например, midnight.example.com)';
      ctx.toast?.(msg, 'error');
      return;
    }
    if (dnsBusy) return;
    dnsBusy = true;
    dnsReport = null;
    render();
    try {
      dnsReport = await apiFetch(ctx, `/servers/${server.id}/dns-check`, {
        method: 'POST',
        body: JSON.stringify({ domain }),
      });
    } catch (err) {
      dnsReport = { error: err instanceof Error ? err.message : 'Ошибка проверки DNS' };
    } finally {
      if (!destroyed) {
        dnsBusy = false;
        render();
      }
    }
  }

  host.addEventListener('click', (event) => {
    const copyBtn = event.target.closest('[data-copy]');
    if (copyBtn) {
      const item = copyItems.get(copyBtn.dataset.copy);
      if (item) void copyValue(ctx, item.label, item.value);
      return;
    }
    const actionBtn = event.target.closest('[data-action]');
    if (!actionBtn) return;
    const action = actionBtn.dataset.action;
    if (action === 'refresh') void refresh();
    if (action === 'install') void install();
    if (action === 'restart') void restart();
    if (action === 'update') void update();
    if (action === 'remove') void remove();
    if (action === 'dns-check') void dnsCheck();
    if (action === 'mode-tab') {
      const next = actionBtn.dataset.mode;
      httpsModeTab = next === 'caddy' ? 'caddy' : next === 'dns' ? 'dns' : 'alpn';
      dnsReport = null;
      render();
    }
    if (action === 'https-on') void enableHttps();
    if (action === 'https-off') void disableHttps();
    if (action === 'auth-mode') {
      void setAuthMode(actionBtn.dataset.requireToken !== '0');
    }
    if (action === 'open') {
      void (async () => {
        if (ctx.readOnly || !tokenRequired()) {
          window.open(addressUrl(), '_blank', 'noopener');
          return;
        }
        const creds = await loadCredentials();
        if (creds?.open_url) {
          window.open(creds.open_url, '_blank', 'noopener');
        } else {
          ctx.toast?.('Не удалось получить токен доступа', 'error');
        }
      })();
    }
    if (action === 'token-toggle') {
      void (async () => {
        if (!tokenVisible) await loadCredentials();
        if (destroyed || host.hidden) return;
        tokenVisible = !tokenVisible;
        render();
      })();
    }
    if (action === 'token-copy') {
      void (async () => {
        const creds = await loadCredentials();
        if (creds?.token) {
          await copyValue(ctx, 'Токен доступа', creds.token);
        } else {
          ctx.toast?.('Не удалось получить токен доступа', 'error');
        }
      })();
    }
  });

  host.addEventListener('input', (event) => {
    if (event.target.matches('[data-port-input]')) {
      portDraft = event.target.value;
    }
    if (event.target.matches('[data-domain-input]')) {
      domainDraft = event.target.value;
      if (dnsReport) {
        dnsReport = null;
        render();
      }
    }
    if (event.target.matches('[data-https-port-input]')) {
      httpsPortDraft = event.target.value;
    }
    if (event.target.matches('[data-cf-token-input]')) {
      cfTokenDraft = event.target.value;
    }
  });

  host.addEventListener('change', (event) => {
    if (event.target.matches('[data-caddy-tls-select]')) {
      caddyTlsDraft = event.target.value === 'dns01' ? 'dns01' : 'alpn';
      render();
    }
  });

  host.addEventListener('change', (event) => {
    if (event.target.matches('[data-require-token-input]')) {
      requireTokenDraft = Boolean(event.target.checked);
    }
  });

  render();
  void loadSaved().then(() => {
    if (!destroyed && canUseSsh) void refresh(true);
  });

  const destroy = () => {
    destroyed = true;
    host.innerHTML = '';
  };
  destroy.hideToken = () => {
    if (!tokenVisible) return;
    tokenVisible = false;
    render();
  };
  return destroy;
}

/**
 * Глобальная карточка настройки API-ключа VirusTotal для OSINT-инструментов Midnight Protocol.
 */
function createVirusTotalCard(host, ctx) {
  let destroyed = false;
  let loaded = false;
  let hasKey = false;
  let keyDraft = '';
  let applyToNodes = true;
  let busy = false;
  let notice = '';
  let noticeKind = 'ok';

  function render() {
    if (destroyed) return;
    const badgeClass = hasKey ? 'bg-ok-soft text-ok' : 'bg-soft text-muted';
    const badgeText = !loaded ? 'Проверка…' : hasKey ? 'Ключ настроен' : 'Не задан';

    const noticeHtml = notice
      ? `<div class="rounded-lg border border-line px-3 py-2 text-xs ${
          noticeKind === 'error'
            ? 'bg-bad-soft text-bad'
            : noticeKind === 'warn'
              ? 'bg-warn-soft text-warn'
              : 'bg-ok-soft text-ok'
        }">${esc(notice)}</div>`
      : '';

    const controlsHtml = ctx.readOnly
      ? ''
      : `
        <form data-vt-form class="space-y-3">
          <div class="flex flex-col sm:flex-row gap-2">
            <input
              type="password"
              data-vt-key-input
              autocomplete="new-password"
              value="${esc(keyDraft)}"
              placeholder="${hasKey ? 'Ключ уже сохранён — введите новый, чтобы заменить' : 'Вставьте API-ключ VirusTotal (из профиля на virustotal.com)...'}"
              ${busy ? 'disabled' : ''}
              class="flex-1 min-w-0 bg-paper border border-line rounded-lg px-3 py-2 text-xs font-mono text-ink focus:outline-none focus:border-brand disabled:opacity-50"
            />
            <div class="flex flex-wrap items-center gap-2">
              <button
                type="submit"
                data-vt-save
                ${busy || !keyDraft.trim() ? 'disabled' : ''}
                class="bg-brand text-on-accent font-semibold text-xs px-4 py-2 rounded-lg btn-press transition disabled:opacity-50"
              >${busy ? 'Сохранение…' : 'Сохранить ключ'}</button>
              ${hasKey ? `
                <button
                  type="button"
                  data-vt-clear
                  ${busy ? 'disabled' : ''}
                  class="bg-soft hover:bg-soft-2 text-ink border border-line font-medium text-xs px-3.5 py-2 rounded-lg transition disabled:opacity-50"
                >Удалить ключ</button>
              ` : ''}
            </div>
          </div>
          <label class="flex items-center gap-2 text-xs text-muted cursor-pointer select-none">
            <input type="checkbox" data-vt-apply-input ${applyToNodes ? 'checked' : ''} ${busy ? 'disabled' : ''} class="rounded border-line text-brand focus:ring-0" />
            <span>Сразу применить на всех установленных нодах (перезапустит контейнер Midnight Protocol с новым файлом секрета)</span>
          </label>
        </form>
      `;

    host.innerHTML = `
      <div class="rounded-xl border border-line bg-card p-5 space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center gap-2.5 min-w-0">
            <div class="w-8 h-8 rounded-lg bg-soft border border-line flex items-center justify-center shrink-0">
              ${icon('shield', 'w-4 h-4 text-info')}
            </div>
            <div class="min-w-0">
              <div class="flex flex-wrap items-center gap-2">
                <h3 class="text-sm font-semibold text-ink">API-ключ VirusTotal</h3>
                <span class="px-2 py-0.5 rounded-md text-xs font-medium ${badgeClass}">${esc(badgeText)}</span>
              </div>
              <p class="text-xs text-muted mt-0.5">
                Общий ключ для OSINT-проверок на всех серверах. Панель хранит ключ в зашифрованном виде. Контейнеры получают его через файл только для чтения.
              </p>
            </div>
          </div>
        </div>
        ${noticeHtml}
        ${disclosure(host, 'key', 'Настроить ключ', controlsHtml)}
      </div>
    `;
  }

  async function loadStatus() {
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      hasKey = Boolean(data?.has_vt_api_key);
      loaded = true;
    } catch {
      loaded = true;
    } finally {
      if (!destroyed) render();
    }
  }

  async function submitKey(apiKey) {
    if (busy || destroyed) return;
    busy = true;
    notice = '';
    render();
    try {
      const res = await apiFetch(ctx, '/vt-api-key', {
        method: 'POST',
        body: JSON.stringify({ api_key: apiKey, apply: applyToNodes }),
      });
      if (destroyed) return;
      hasKey = Boolean(res?.has_vt_api_key);
      keyDraft = '';
      const baseMsg = hasKey ? 'Ключ VirusTotal сохранён' : 'Ключ VirusTotal удалён';
      const failed = Array.isArray(res?.failed) ? res.failed : [];
      if (applyToNodes && typeof res?.total === 'number' && res.total > 0) {
        if (failed.length > 0) {
          noticeKind = 'warn';
          notice = `${baseMsg}. Применено на нодах: ${res.applied}/${res.total}. Ошибки: ${failed.map((f) => `${f.name}: ${f.error}`).join('; ')}`;
          ctx.toast?.(notice, 'warning');
        } else {
          noticeKind = 'ok';
          notice = `${baseMsg} и применён на нодах: ${res.applied}/${res.total}.`;
          ctx.toast?.(notice, 'success');
        }
      } else {
        noticeKind = 'ok';
        notice = `${baseMsg}. Будет использован при следующей установке или обновлении нод.`;
        ctx.toast?.(notice, 'success');
      }
    } catch (err) {
      if (destroyed) return;
      noticeKind = 'error';
      notice = err instanceof Error ? err.message : 'Не удалось сохранить ключ VirusTotal';
      ctx.toast?.(notice, 'error');
    } finally {
      if (!destroyed) {
        busy = false;
        render();
      }
    }
  }

  host.addEventListener('input', (event) => {
    if (event.target.matches('[data-vt-key-input]')) {
      keyDraft = event.target.value;
      const btn = host.querySelector('[data-vt-save]');
      if (btn) btn.disabled = busy || !keyDraft.trim();
    }
  });

  host.addEventListener('change', (event) => {
    if (event.target.matches('[data-vt-apply-input]')) {
      applyToNodes = Boolean(event.target.checked);
    }
  });

  host.addEventListener('submit', (event) => {
    if (!event.target.matches('[data-vt-form]')) return;
    event.preventDefault();
    const trimmed = keyDraft.trim();
    if (!trimmed) return;
    void submitKey(trimmed);
  });

  host.addEventListener('click', (event) => {
    const clearBtn = event.target.closest('[data-vt-clear]');
    if (!clearBtn) return;
    void (async () => {
      if (typeof ctx.confirm === 'function') {
        const ok = await ctx.confirm({
          title: 'Удалить ключ VirusTotal?',
          message: applyToNodes
            ? 'Ключ будет удалён из панели и с установленных нод Midnight Protocol.'
            : 'Ключ будет удалён из панели. Новые установки будут работать без VirusTotal.',
          confirmLabel: 'Удалить',
        });
        if (!ok) return;
      }
      await submitKey('');
    })();
  });

  render();
  void loadStatus();

  return () => {
    destroyed = true;
    host.innerHTML = '';
  };
}

export function mount(container, ctx) {
  let destroyed = false;
  const cards = new Map();

  container.innerHTML = '';
  const root = document.createElement('div');
  root.className = 'space-y-4';
  const picker = document.createElement('select');
  picker.className = 'min-h-10 w-full min-w-0 rounded-lg border border-line bg-paper px-3 text-sm text-ink';
  picker.setAttribute('aria-label', 'Сервер Midnight Protocol');
  picker.setAttribute('data-guest-ok', '');
  const vtSlot = document.createElement('div');
  const nodesSlot = document.createElement('div');
  root.appendChild(picker);
  root.appendChild(nodesSlot);
  root.appendChild(vtSlot);
  container.appendChild(root);

  const destroyVt = createVirusTotalCard(vtSlot, ctx);
  let selected = String(ctx.focusServerId ?? '');
  let previousOptions = null;

  // Keep the draft and disclosure state of servers already visited. Avoid an SSH
  // status probe on every server when opening the workspace.
  function sync() {
    if (destroyed) return;
    const servers = allServers(ctx).filter(server => !isRemote(server));
    const byId = new Map(servers.map(server => [String(server.id),server]));
    for (const [id, card] of cards) {
      const current = byId.get(id);
      if (!current || current.host !== card.host || current.name !== card.name) {
        card.destroy();
        card.slot.remove();
        cards.delete(id);
      }
    }
    const options = servers.map(server =>
      `<option value="${esc(server.id)}">${esc(server.name)} (${esc(server.host)})</option>`).join('');
    if (previousOptions !== options) {
      picker.innerHTML = options;
      previousOptions = options;
    }
    picker.hidden = servers.length < 2;
    if (!servers.length) {
      selected = '';
      nodesSlot.innerHTML = '<div class="rounded-xl border border-line bg-card p-6 text-center text-sm text-muted">Добавьте локальный сервер в разделе «Серверы», чтобы установить Midnight Protocol.</div>';
      return;
    }
    if (!byId.has(selected)) selected = String(servers[0].id);
    picker.value = selected;
    if (!cards.has(selected)) {
      if (!cards.size) nodesSlot.innerHTML = '';
      const server = byId.get(selected);
      const slot = document.createElement('div');
      nodesSlot.appendChild(slot);
      cards.set(selected, { host: server.host, name: server.name, slot, destroy: createNodeCard(slot, ctx, server) });
    }
    for (const [id, card] of cards) {
      card.slot.hidden = id !== selected;
      if (card.slot.hidden) card.destroy.hideToken();
    }
  }

  picker.addEventListener('change', () => {
    selected = picker.value;
    sync();
  });
  sync();
  const timer = setInterval(sync, 3000);

  return () => {
    destroyed = true;
    clearInterval(timer);
    destroyVt();
    for (const card of cards.values()) card.destroy();
    cards.clear();
    container.innerHTML = '';
  };
}

export function mountServerSlot(container, ctx) {
  const server = ctx.server || allServers(ctx).find((item) => item.id === ctx.serverId) || {};
  const destroy = createNodeCard(container, ctx, server);
  return destroy;
}
