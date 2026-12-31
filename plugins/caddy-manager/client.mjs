/**
 * Caddy Manager — клиентский ESM-модуль плагина для Velafall Panel Runtime v2.
 * Все запросы выполняются только в API плагина /api/p/caddy-manager.
 */

const DEFAULT_HTTPS_PORT = 443;
const UPLOAD_CHUNK_BYTES = 450 * 1024;
const MAX_ZIP_BYTES = 50 * 1024 * 1024;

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
  globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  restart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>',
  logs: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h5"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>',
  external: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="M12 5v14"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>',
  network: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/></svg>',
  dns: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M8 12h8"/><path d="M12 8v8"/></svg>',
  upload: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg>',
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
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'caddy-manager')}`;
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

function parsePortInput(raw) {
  const port = Number(String(raw ?? '').trim());
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

function formatDate(value) {
  const time = Date.parse(value || '');
  if (!Number.isFinite(time)) return '—';
  return new Date(time).toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric' });
}

function formatBytes(bytes) {
  const value = Number(bytes || 0);
  if (!Number.isFinite(value) || value <= 0) return '0 Б';
  if (value < 1024) return `${value} Б`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} КБ`;
  return `${(value / (1024 * 1024)).toFixed(2)} МБ`;
}

function uint8ToBase64(bytes) {
  let binary = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

function expiryClass(value) {
  const time = Date.parse(value || '');
  if (!Number.isFinite(time)) return 'bg-soft text-muted';
  const days = (time - Date.now()) / 86400000;
  if (days < 7) return 'bg-bad-soft text-bad';
  if (days < 30) return 'bg-warn-soft text-warn';
  return 'bg-ok-soft text-ok';
}

function routeUrl(domain, httpsPort) {
  const host = String(domain || '').startsWith('*.') ? String(domain).slice(2) : String(domain || '');
  const port = Number(httpsPort) && Number(httpsPort) !== 443 ? `:${Number(httpsPort)}` : '';
  return `https://${host}${port}`;
}

function normalizeRow(server) {
  return {
    id: server.id,
    name: server.name,
    host: server.host,
    status: server.status,
    installed: Boolean(server.installed),
    https_port: server.https_port ?? DEFAULT_HTTPS_PORT,
    http_port: server.http_port ?? null,
    enable_http: Boolean(server.enable_http ?? server.http_port),
    email: server.email || '',
    installed_at: server.installed_at || null,
    routes: Array.isArray(server.routes) ? server.routes : [],
    detected_services: Array.isArray(server.detected_services) ? server.detected_services : [],
    stalwart: server.stalwart || null,
  };
}

function defaultRouteDraft() {
  return {
    route_type: 'proxy',
    domain: '',
    upstream: '',
    spa_mode: false,
    zip_file: null,
    tls_mode: 'alpn',
    cf_token: '',
    basic_auth_user: '',
    basic_auth_password: '',
    ip_allowlist: '',
    enabled: true,
  };
}

function defaultInstallDraft(row) {
  return {
    https_port: String(row?.https_port || DEFAULT_HTTPS_PORT),
    enable_http: Boolean(row?.enable_http),
    email: row?.email || '',
  };
}

async function confirmAction(ctx, options) {
  if (typeof ctx.confirm !== 'function') return true;
  return Boolean(await ctx.confirm(options));
}

function createCaddyView(container, ctx, { fixedServerId = null, compact = false } = {}) {
  let destroyed = false;
  let serverRows = [];
  let overviewError = '';
  let tlsInfo = { dns01_available: true };
  let selectedInstallId = null;
  let activeNode = ctx.focusServerId ?? null;
  const searches = new Map();
  let lastFingerprint = null;
  const statuses = new Map();
  const busy = new Map();
  const errors = new Map();
  const installDrafts = new Map();
  const routeDrafts = new Map();
  const dnsResults = new Map();
  const logsOpen = new Set();
  const logsData = new Map();
  const uploadProgress = new Map();

  function localServers() {
    const rows = serverRows.length > 0
      ? serverRows.map(normalizeRow)
      : allServers(ctx).filter((server) => !isRemote(server)).map((server) => normalizeRow({ ...server, installed: false }));
    const filtered = fixedServerId === null ? rows : rows.filter((row) => Number(row.id) === Number(fixedServerId));
    return filtered;
  }

  function fingerprint() {
    return JSON.stringify(localServers().map((server) => [server.id, server.name, server.host, server.status, server.installed]));
  }

  function rowById(id) {
    return localServers().find((row) => Number(row.id) === Number(id)) || null;
  }

  function updateRow(id, patch) {
    serverRows = serverRows.map((row) => Number(row.id) === Number(id) ? { ...row, ...patch } : row);
  }

  function updateRoute(id, routeId, patch) {
    const apply = (routes) => (Array.isArray(routes) ? routes.map((route) => Number(route.id) === Number(routeId) ? { ...route, ...patch } : route) : []);
    serverRows = serverRows.map((row) => Number(row.id) === Number(id) ? { ...row, routes: apply(row.routes) } : row);
    const state = statuses.get(Number(id));
    if (state) statuses.set(Number(id), { ...state, routes: apply(state.routes) });
  }

  function removeRouteFromState(id, routeId) {
    const apply = (routes) => (Array.isArray(routes) ? routes.filter((route) => Number(route.id) !== Number(routeId)) : []);
    serverRows = serverRows.map((row) => Number(row.id) === Number(id) ? { ...row, routes: apply(row.routes) } : row);
    const state = statuses.get(Number(id));
    if (state) statuses.set(Number(id), { ...state, routes: apply(state.routes) });
  }

  function addRouteToState(id, route) {
    const apply = (routes) => [...(Array.isArray(routes) ? routes.filter((item) => Number(item.id) !== Number(route.id)) : []), route]
      .sort((a, b) => String(a.domain).localeCompare(String(b.domain)));
    serverRows = serverRows.map((row) => Number(row.id) === Number(id) ? { ...row, routes: apply(row.routes) } : row);
    const state = statuses.get(Number(id));
    if (state) statuses.set(Number(id), { ...state, routes: apply(state.routes) });
  }

  function installDraft(row) {
    const key = Number(row.id);
    if (!installDrafts.has(key)) installDrafts.set(key, defaultInstallDraft(row));
    return installDrafts.get(key);
  }

  function routeDraft(row) {
    const key = Number(row.id);
    if (!routeDrafts.has(key)) routeDrafts.set(key, defaultRouteDraft());
    return routeDrafts.get(key);
  }

  function nodeBusy(id) {
    return busy.get(`node:${Number(id)}`) || null;
  }

  function routeBusy(id, routeId) {
    return busy.get(`route:${Number(id)}:${Number(routeId)}`) || null;
  }

  function formBusy(id) {
    return busy.get(`form:${Number(id)}`) || null;
  }

  function effectiveStatus(row) {
    const state = statuses.get(Number(row.id));
    if (state) return state;
    return {
      status: row.installed ? 'running' : 'not_installed',
      container: row.installed ? 'unknown' : 'missing',
      https_port: row.https_port,
      http_port: row.http_port,
      enable_http: row.enable_http,
      version: null,
      started_at: null,
      routes: row.routes,
    };
  }

  function statusPresentation(row) {
    const state = effectiveStatus(row);
    if (!row.installed) return { label: 'Не установлен', className: STATUS_CLASS.not_installed };
    if (state.container === 'unknown') return { label: 'Статус не проверен', className: 'bg-warn-soft text-warn' };
    return {
      label: STATUS_LABEL[state.status] || state.status,
      className: STATUS_CLASS[state.status] || 'bg-soft text-muted',
    };
  }

  function renderDetectedSelect(row, draft, disabled) {
    const services = Array.isArray(row.detected_services) ? row.detected_services : [];
    if (services.length === 0) {
      return '<span class="text-xs text-faint">Локальные сервисы не обнаружены — введите upstream вручную.</span>';
    }
    return `<select data-service-select="${Number(row.id)}" ${disabled ? 'disabled' : ''} class="min-h-10 w-full rounded-lg border border-line bg-paper px-2.5 py-2 text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50">
      <option value="">Быстрый выбор обнаруженного сервиса…</option>
      ${services.map((service) => `<option value="${esc(service.upstream)}">${esc(service.label || `${service.name} (${service.upstream})`)}</option>`).join('')}
    </select>`;
  }

  function renderDnsResult(row) {
    const result = dnsResults.get(Number(row.id));
    if (!result) return '';
    const cls = result.ok ? 'border-line bg-ok-soft text-ok' : 'border-line bg-warn-soft text-warn';
    const domainIps = Array.isArray(result.domain_ips) && result.domain_ips.length ? result.domain_ips.join(', ') : 'нет A/AAAA';
    const nodeIps = Array.isArray(result.node_ips) && result.node_ips.length ? result.node_ips.join(', ') : 'IP ноды не определён';
    return `<div class="rounded-lg border ${cls} px-3 py-2 text-xs">
      ${result.ok ? 'DNS указывает на эту ноду.' : 'DNS пока не указывает на эту ноду.'}
      <span class="block mt-1 font-mono">${esc(result.lookup_domain || result.domain)}: ${esc(domainIps)} · нода: ${esc(nodeIps)}</span>
      ${result.wildcard ? '<span class="block mt-1">Для wildcard проверялась базовая зона; убедитесь, что wildcard-запись тоже создана.</span>' : ''}
    </div>`;
  }

  function renderRouteForm(row, state, action) {
    if (ctx.readOnly) return '';
    const draft = routeDraft(row);
    const isStatic = draft.route_type === 'static';
    const disabled = Boolean(action) || Boolean(formBusy(row.id));
    const services = Array.isArray(row.detected_services) ? row.detected_services : [];
    const progressText = uploadProgress.get(`form:${Number(row.id)}`) || '';
    return `<div class="rounded-xl border border-line bg-soft px-3 py-3 space-y-3">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p class="mt-0.5 text-xs text-muted">${isStatic ? 'Раздача статического сайта из ZIP-архива с автоматическим HTTPS.' : 'Домен будет проксироваться на локальный сервис ноды с автоматическим HTTPS.'}</p>
        </div>
        ${!isStatic && services.length ? `<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Найдено сервисов: ${services.length}</span>` : ''}
      </div>
      <div class="inline-flex rounded-lg border border-line bg-paper p-0.5">
        <button type="button" data-route-type="proxy" data-server="${Number(row.id)}" ${disabled ? 'disabled' : ''} class="min-h-8 rounded-md px-3 text-xs font-semibold transition-colors ${!isStatic ? 'bg-brand text-on-accent' : 'text-muted hover:text-ink'} disabled:opacity-50">Reverse Proxy</button>
        <button type="button" data-route-type="static" data-server="${Number(row.id)}" ${disabled ? 'disabled' : ''} class="min-h-8 rounded-md px-3 text-xs font-semibold transition-colors ${isStatic ? 'bg-brand text-on-accent' : 'text-muted hover:text-ink'} disabled:opacity-50">Статический сайт (ZIP)</button>
      </div>
      ${isStatic ? '' : renderDetectedSelect(row, draft, disabled)}
      <div class="grid grid-cols-1 gap-2 ${isStatic ? '' : 'md:grid-cols-2'}">
        <label class="block text-xs text-muted">Домен
          <input type="text" data-route-field="domain" data-server="${Number(row.id)}" value="${esc(draft.domain)}" ${disabled ? 'disabled' : ''} placeholder="${isStatic ? 'site.example.com' : 'app.example.com'}" autocomplete="off" class="mt-1 min-h-10 w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" />
        </label>
        ${isStatic ? '' : `<label class="block text-xs text-muted">Upstream
          <input type="text" data-route-field="upstream" data-server="${Number(row.id)}" value="${esc(draft.upstream)}" ${disabled ? 'disabled' : ''} placeholder="127.0.0.1:8088" autocomplete="off" class="mt-1 min-h-10 w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" />
        </label>`}
      </div>
      ${isStatic ? `<div class="rounded-lg border border-line bg-paper px-3 py-2.5 space-y-2">
        <label class="block text-xs text-muted">ZIP-архив сайта (до 50 МБ; можно загрузить сразу или позже)
          <input type="file" accept=".zip,application/zip" data-route-zip="${Number(row.id)}" ${disabled ? 'disabled' : ''} class="mt-1 block w-full text-xs text-ink file:mr-3 file:rounded-lg file:border file:border-line file:bg-soft file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-ink disabled:opacity-50" />
        </label>
        ${draft.zip_file ? `<div class="text-xs font-mono text-ok">Выбран: ${esc(draft.zip_file.name)} (${esc(formatBytes(draft.zip_file.size))})</div>` : '<p class="text-xs text-faint">Единая корневая папка (например dist/) снимается автоматически; файл 404.html подхватывается сам.</p>'}
        <label class="inline-flex items-center gap-2 text-xs text-ink">
          <input type="checkbox" data-route-field="spa_mode" data-server="${Number(row.id)}" ${draft.spa_mode ? 'checked' : ''} ${disabled ? 'disabled' : ''} class="h-4 w-4 rounded border-line text-brand disabled:opacity-50" />
          SPA-режим (перенаправлять неизвестные пути на index.html)
        </label>
      </div>` : ''}
      <div class="grid grid-cols-1 gap-2 md:grid-cols-2">
        <label class="block text-xs text-muted">TLS-сертификат
          <select data-route-field="tls_mode" data-server="${Number(row.id)}" ${disabled ? 'disabled' : ''} class="mt-1 min-h-10 w-full rounded-lg border border-line bg-paper px-2.5 py-2 text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50">
            <option value="alpn" ${draft.tls_mode === 'alpn' ? 'selected' : ''}>TLS-ALPN-01 (автоматически)</option>
            <option value="dns01" ${draft.tls_mode === 'dns01' ? 'selected' : ''}>Cloudflare DNS-01</option>
          </select>
        </label>
        <div class="flex items-end gap-2">
          <button type="button" data-dns-check="${Number(row.id)}" ${disabled ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-paper px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon('dns', 'h-3.5 w-3.5')} Проверить DNS
          </button>
        </div>
      </div>
      ${draft.tls_mode === 'dns01' ? `<label class="block text-xs text-muted">Cloudflare API token (для выпуска/автопродления; открытым текстом не сохраняется)
        <input type="password" data-route-field="cf_token" data-server="${Number(row.id)}" value="${esc(draft.cf_token)}" ${disabled ? 'disabled' : ''} placeholder="cf_token…" autocomplete="off" class="mt-1 min-h-10 w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" />
      </label>
      ${tlsInfo?.dns01_available === false ? '<p class="rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">Runtime API ctx.tls недоступен: DNS-01 вернёт 501. Обновите панель или используйте TLS-ALPN-01.</p>' : ''}` : ''}
      ${renderDnsResult(row)}
      <details data-panel="limits-${Number(row.id)}" ${container.querySelector?.(`details[data-panel="limits-${Number(row.id)}"]`)?.open ? 'open' : ''} class="rounded-lg border border-line bg-paper px-3 py-2">
        <summary class="cursor-pointer text-xs font-semibold text-ink">Ограничения доступа (необязательно)</summary>
        <div class="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2">
          <label class="block text-xs text-muted">Basic Auth логин
            <input type="text" data-route-field="basic_auth_user" data-server="${Number(row.id)}" value="${esc(draft.basic_auth_user)}" ${disabled ? 'disabled' : ''} autocomplete="off" class="mt-1 min-h-10 w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" />
          </label>
          <label class="block text-xs text-muted">Basic Auth пароль
            <input type="password" data-route-field="basic_auth_password" data-server="${Number(row.id)}" value="${esc(draft.basic_auth_password)}" ${disabled ? 'disabled' : ''} autocomplete="new-password" class="mt-1 min-h-10 w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" />
          </label>
        </div>
        <label class="mt-2 block text-xs text-muted">IP/CIDR allowlist (через запятую или с новой строки)
          <textarea rows="2" data-route-field="ip_allowlist" data-server="${Number(row.id)}" ${disabled ? 'disabled' : ''} placeholder="203.0.113.10&#10;198.51.100.0/24" class="mt-1 w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50">${esc(draft.ip_allowlist)}</textarea>
        </label>
      </details>
      <div class="flex flex-wrap items-center gap-2">
        <button type="button" data-route-add="${Number(row.id)}" ${disabled ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
          ${icon('plus', 'h-3.5 w-3.5')} ${isStatic ? (draft.zip_file ? 'Добавить и загрузить сайт' : 'Добавить сайт') : 'Добавить маршрут'}
        </button>
        <span class="text-xs text-faint">Пароль хранится только в виде bcrypt-хэша; Caddyfile перечитывается без остановки контейнера.</span>
      </div>
      ${progressText ? `<p role="status" class="text-xs text-brand font-mono">${esc(progressText)}</p>` : ''}
    </div>`;
  }

  function renderRoute(row, route, state, action) {
    const busyRoute = routeBusy(row.id, route.id);
    const enabled = Boolean(route.enabled);
    const isStatic = route.route_type === 'static';
    const url = routeUrl(route.domain, state?.https_port ?? row.https_port);
    const allowlist = Array.isArray(route.ip_allowlist) ? route.ip_allowlist : [];
    const disabled = Boolean(action) || Boolean(busyRoute) || ctx.readOnly;
    const progressText = uploadProgress.get(`route:${Number(row.id)}:${Number(route.id)}`) || '';
    const hasSiteFiles = Number(route.site_files_count || 0) > 0;
    return `<div data-route-key="${esc([route.domain, route.upstream].join(' ').toLowerCase())}" class="min-w-0 border-t border-line py-3 space-y-2 ${enabled ? '' : 'opacity-70'}">
      <div class="flex flex-col gap-3 md:flex-row md:items-center">
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2">
            <a href="${esc(url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-w-0 items-center gap-1.5 text-sm font-semibold text-brand hover:underline">
              <span class="break-all">${esc(route.domain)}</span>${icon('external', 'h-3.5 w-3.5 flex-shrink-0')}
            </a>
            ${isStatic ? '<span class="rounded-full bg-soft px-2.5 py-1 text-xs font-semibold text-brand">Статика</span>' : ''}
            ${isStatic && route.spa_mode ? '<span class="rounded-full bg-soft px-2.5 py-1 text-xs font-semibold text-muted">SPA</span>' : ''}
            <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${route.tls_mode === 'dns01' ? 'bg-soft text-brand' : 'bg-ok-soft text-ok'}">${route.tls_mode === 'dns01' ? 'DNS-01' : 'ALPN'}</span>
            ${route.tls_mode === 'dns01' ? `<span class="rounded-full px-2.5 py-1 text-xs font-semibold ${expiryClass(route.cert_expires_at)}">до ${esc(formatDate(route.cert_expires_at))}</span>` : ''}
            ${route.has_basic_auth ? `<span class="inline-flex items-center gap-1 rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">${icon('lock', 'h-3 w-3')} Basic Auth</span>` : ''}
            ${allowlist.length ? `<span class="inline-flex items-center gap-1 rounded-full bg-soft px-2.5 py-1 text-xs font-semibold text-muted">${icon('network', 'h-3 w-3')} IP: ${allowlist.length}</span>` : ''}
          </div>
          <div class="mt-1 flex min-w-0 items-center gap-2 font-mono text-xs ${isStatic && !hasSiteFiles ? 'text-warn' : 'text-faint'}">
            ${isStatic
              ? (hasSiteFiles
                ? `<span class="break-all">Файлов: ${Number(route.site_files_count)} · ${esc(formatBytes(route.site_size_bytes))}${route.site_updated_at ? ` · обновлён ${esc(formatDate(route.site_updated_at))}` : ''}</span>`
                : '<span class="text-xs text-warn">Файлы сайта не загружены</span>')
              : `<span class="break-all">→ ${esc(route.upstream)}</span>`}
          </div>
        </div>
        <div class="flex flex-wrap items-center gap-3">
          ${isStatic && !ctx.readOnly ? `<button type="button" data-route-upload="${Number(route.id)}" data-server="${Number(row.id)}" ${disabled ? 'disabled' : ''} class="inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs font-semibold text-ink btn-press disabled:opacity-50">
            ${icon('upload', 'h-3.5 w-3.5')} ${hasSiteFiles ? 'Обновить ZIP' : 'Загрузить ZIP'}
          </button>
          <input type="file" accept=".zip,application/zip" data-route-upload-input="${Number(route.id)}" data-server="${Number(row.id)}" class="hidden" />` : ''}
          ${enabled && typeof ctx.onMonitorSite === 'function' && !ctx.readOnly && !route.domain.includes('*') ? `<button type="button" class="min-h-10 rounded-lg btn-press border border-line px-3 text-xs" data-monitor-site="${Number(route.id)}" data-server="${Number(row.id)}">Проверять доступность</button>` : ''}
          <label class="inline-flex min-h-10 items-center gap-1.5 text-xs text-muted" title="Включить или выключить маршрут">
            <input type="checkbox" data-route-toggle="${Number(route.id)}" data-server="${Number(row.id)}" ${enabled ? 'checked' : ''} ${disabled ? 'disabled' : ''} class="h-4 w-4 rounded border-line text-brand disabled:opacity-50" />
            ${enabled ? 'Включён' : 'Отключён'}
          </label>
          ${ctx.readOnly ? '' : `<button type="button" data-route-delete="${Number(route.id)}" data-server="${Number(row.id)}" ${disabled ? 'disabled' : ''} class="inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg border border-line bg-soft text-bad btn-press disabled:opacity-50" aria-label="Удалить маршрут ${esc(route.domain)}">${icon('trash', 'h-4 w-4')}</button>`}
        </div>
      </div>
      ${progressText ? `<p role="status" class="text-xs font-mono text-brand">${esc(progressText)}</p>` : (busyRoute ? '<p role="status" class="text-xs text-muted">Применение конфигурации Caddy…</p>' : '')}
    </div>`;
  }

  function renderInstallPanel(candidates) {
    if (ctx.readOnly || candidates.length === 0) return '';
    if (!candidates.some((row) => Number(row.id) === Number(selectedInstallId))) selectedInstallId = candidates[0]?.id ?? null;
    const selected = candidates.find((row) => Number(row.id) === Number(selectedInstallId)) || candidates[0];
    if (!selected) return '';
    const draft = installDraft(selected);
    const action = nodeBusy(selected.id);
    return `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="Установка Caddy">
      <div class="flex flex-wrap items-start gap-2">
        <div class="min-w-0 flex-1">
          <h3 class="text-sm font-semibold text-ink">Установить Caddy на ноду</h3>
          <p class="mt-1 text-xs text-muted">Caddy работает в host network и может проксировать локальные сервисы через 127.0.0.1.</p>
        </div>
        <span class="rounded-full bg-soft px-2.5 py-1 text-xs font-semibold text-brand">caddy:2.9.1-alpine</span>
      </div>
      <div class="grid grid-cols-1 gap-2 md:grid-cols-4">
        <label class="block text-xs text-muted md:col-span-2">Нода
          <select data-install-select ${compact && fixedServerId !== null ? 'disabled' : ''} class="mt-1 min-h-10 w-full rounded-lg border border-line bg-paper px-2.5 py-2 text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50">
            ${candidates.map((row) => `<option value="${Number(row.id)}" ${Number(row.id) === Number(selected.id) ? 'selected' : ''}>${esc(row.name)} · ${esc(row.host)}</option>`).join('')}
          </select>
        </label>
        <label class="block text-xs text-muted">HTTPS-порт
          <input type="number" min="1" max="65535" data-install-field="https_port" value="${esc(draft.https_port)}" class="mt-1 min-h-10 w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        </label>
        <label class="flex items-end gap-2 pb-2 text-xs font-semibold text-ink">
          <input type="checkbox" data-install-field="enable_http" ${draft.enable_http ? 'checked' : ''} class="h-4 w-4 rounded border-line text-brand" />
          HTTP→HTTPS (80)
        </label>
      </div>
      <label class="block text-xs text-muted">Email для Let's Encrypt (необязательно)
        <input type="email" data-install-field="email" value="${esc(draft.email)}" placeholder="admin@example.com" autocomplete="off" class="mt-1 min-h-10 w-full rounded-lg border border-line bg-paper px-2.5 py-2 text-xs text-ink focus:outline-none focus:border-brand" />
      </label>
      ${selected.stalwart ? `<div class="rounded-lg border border-line ${selected.stalwart.behind_caddy ? 'bg-info-soft text-info' : 'bg-warn-soft text-warn'} px-3 py-2 text-xs">
        ${selected.stalwart.behind_caddy
          ? `На ноде установлен Stalwart (<span class="font-mono">${esc(selected.stalwart.mail_host)}</span>). При установке Caddy автоматически добавит маршрут и выпустит TLS-сертификат для этого почтового домена.`
          : `На ноде установлен Stalwart (<span class="font-mono">${esc(selected.stalwart.mail_host)}</span>), который сейчас занимает порт 443. Сначала нажмите «Освободить порт 443 (под Caddy)» в плагине Stalwart Mail.`}
      </div>` : ''}
      <div class="flex flex-wrap items-center gap-2">
        <button type="button" data-install-submit="${Number(selected.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
          ${icon('shield', 'h-3.5 w-3.5')} Установить Caddy
        </button>
        <span class="text-xs text-faint">Панель проверит занятые порты, настроит ufw/firewalld и сможет чисто удалить сервис.</span>
      </div>
      ${errors.get(`install:${Number(selected.id)}`) ? `<p role="alert" class="text-xs text-bad">${esc(errors.get(`install:${Number(selected.id)}`))}</p>` : ''}
      ${action ? '<p role="status" class="text-xs text-muted">Установка Caddy…</p>' : ''}
    </section>`;
  }

  function renderCard(row) {
    const state = effectiveStatus(row);
    const presentation = statusPresentation(row);
    const action = nodeBusy(row.id);
    const error = errors.get(Number(row.id)) || '';
    const routes = Array.isArray(state.routes) ? state.routes : row.routes;
    const portText = `HTTPS ${state.https_port ?? row.https_port}${(state.http_port ?? row.http_port) ? ` · HTTP ${state.http_port ?? row.http_port}` : ' · без HTTP-редиректа'}`;
    return `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="Caddy на ноде ${esc(row.name)}">
      <div class="flex flex-wrap items-start gap-2">
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" data-open-server="${Number(row.id)}" class="min-w-0 break-all text-base font-semibold text-ink hover:text-brand">${esc(row.name)}</button>
            <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${presentation.className}">${esc(presentation.label)}</span>
            <span class="font-mono text-xs text-muted">${esc(portText)}</span>
            ${state.version ? `<span class="font-mono text-xs text-faint">${esc(state.version)}</span>` : ''}
          </div>
          <div class="mt-1 truncate font-mono text-xs text-faint">${esc(row.host)}</div>
        </div>
        <div class="flex flex-wrap gap-2">
          <button type="button" data-check="${Number(row.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon('refresh', `h-3.5 w-3.5 ${action === 'refresh' ? 'animate-spin' : ''}`)} Проверить
          </button>

        </div>
      </div>
      ${!ctx.readOnly && row.stalwart && !routes.some((r) => r.domain === row.stalwart.mail_host && r.enabled) ? `<div class="rounded-xl border border-line bg-info-soft px-3 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2">
        <div class="min-w-0 text-info">На ноде установлен Stalwart (<span class="font-mono">${esc(row.stalwart.mail_host)}</span>), но маршрут для него в Caddy ещё не добавлен.</div>
        <button type="button" data-ensure-stalwart="${Number(row.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
          Добавить маршрут и сертификат Stalwart
        </button>
      </div>` : ''}
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h4 class="text-base font-semibold text-ink">Домены и маршруты</h4>
          <p class="text-xs text-muted">${routes.length ? `Включено ${routes.filter(route => route.enabled).length} из ${routes.length}` : 'Пока нет маршрутов'}</p>
        </div>
        ${routes.length ? `<input type="search" data-guest-ok data-route-search aria-label="Поиск по домену или адресу сервиса" placeholder="Домен или адрес сервиса" value="${esc(searches.get(row.id))}" class="min-h-10 min-w-0 max-w-full rounded-lg border border-line bg-paper px-3 text-sm text-ink" />` : ''}
      </div>
      ${disclosure(container, 'route-' + Number(row.id), 'Добавить маршрут', renderRouteForm(row, state, action), !routes.length)}
      <div class="min-w-0">
        ${routes.map((route) => renderRoute(row, route, state, action)).join('')}
        <p data-route-empty hidden role="status" class="py-3 text-sm text-muted">По этому запросу нет маршрутов.</p>
      </div>
          ${disclosure(container, 'service-' + Number(row.id), 'Обслуживание Caddy и журнал', `
            <div class="flex flex-wrap gap-2">
              ${ctx.readOnly ? '' : `<button type="button" data-restart="${Number(row.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
                ${icon('restart', 'h-3.5 w-3.5')} Перезапустить
              </button>
              <button type="button" data-update="${Number(row.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
                ${icon('refresh', 'h-3.5 w-3.5')} Обновить Caddy
              </button>`}
              <button type="button" data-logs="${Number(row.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
                ${icon('logs', 'h-3.5 w-3.5')} Логи
              </button>
              ${ctx.readOnly ? '' : `<button type="button" data-remove="${Number(row.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50">
                ${icon('trash', 'h-3.5 w-3.5')} Удалить
              </button>`}
            </div>
          `)}
      ${logsOpen.has(Number(row.id)) ? `<div class="rounded-xl border border-line bg-paper px-3 py-2">
        <div class="mb-2 flex items-center justify-between gap-2"><span class="text-xs font-semibold text-ink">Последние логи Caddy</span><span class="text-xs text-faint">tail 200</span></div>
        <pre class="max-h-72 overflow-auto whitespace-pre-wrap break-all font-mono text-xs text-muted">${esc(logsData.get(Number(row.id)) || 'Логи пусты или ещё загружаются…')}</pre>
      </div>` : ''}
      ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
      ${action ? `<p role="status" class="text-xs text-muted">${action === 'refresh' ? 'Проверка Caddy…' : action === 'update' ? 'Обновление Caddy…' : action === 'restart' ? 'Перезапуск контейнера…' : action === 'logs' ? 'Чтение логов…' : 'Удаление Caddy и откат фаервола…'}</p>` : ''}
    </section>`;
  }

  function render() {
    if (destroyed) return;
    const rows = localServers();
    lastFingerprint = fingerprint();
    if (rows.length === 0) {
      container.innerHTML = `<div class="bg-card border border-line rounded-2xl p-8 text-center text-xs text-muted">
        Нет подключённых локальных серверов. Добавьте сервер в разделе «Серверы», чтобы установить Caddy Manager.
      </div>`;
      return;
    }
    const installed = rows.filter((row) => row.installed);
    const candidates = rows.filter((row) => !row.installed);
    const current = installed.find(row => row.id === activeNode) || installed[0];
    const picker = installed.length < 2 ? '' : `<label class="flex flex-wrap items-center gap-2 text-sm text-muted">
      Сервер Caddy
      <select data-guest-ok data-caddy-node class="min-h-10 min-w-0 max-w-full rounded-lg border border-line bg-card px-3 text-sm text-ink">
        ${installed.map(row => `<option value="${Number(row.id)}" ${row.id === current.id ? 'selected' : ''}>${esc(row.name)} · ${esc(row.host)} (${row.routes.length})</option>`).join('')}
      </select>
    </label>`;
    container.innerHTML = `${overviewError ? `<p role="alert" class="mb-3 rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(overviewError)}</p>` : ''}
      <div class="space-y-4">
        ${picker}
        ${current ? renderCard(current) : ''}
        ${current ? disclosure(container, 'install', 'Установить на другой сервер', renderInstallPanel(candidates)) : renderInstallPanel(candidates)}
        ${!current && ctx.readOnly ? '<p class="text-sm text-muted">Нет серверов с установленным Caddy.</p>' : ''}
      </div>`;

    container.querySelector?.('[data-caddy-node]')?.addEventListener('change', event => {
      activeNode = Number(event.currentTarget.value);
      render();
      container.querySelector('[data-caddy-node]')?.focus();
    });
    const search = container.querySelector?.('[data-route-search]');
    if (search && current) {
      const filter = () => {
        searches.set(current.id, search.value);
        const query = search.value.trim().toLowerCase();
        let count = 0;
        container.querySelectorAll('[data-route-key]').forEach(route => {
          route.hidden = !route.getAttribute('data-route-key').includes(query);
          if (!route.hidden) count++;
        });
        container.querySelector('[data-route-empty]').hidden = count > 0;
      };
      search.addEventListener('input', filter);
      filter();
    }

    container.querySelectorAll('[data-open-server]').forEach((button) => {
      button.addEventListener('click', () => ctx.onOpenServer?.(Number(button.getAttribute('data-open-server'))));
    });
    container.querySelectorAll('[data-install-select]').forEach((select) => {
      select.addEventListener('change', () => {
        selectedInstallId = Number(select.value);
        render();
      });
    });
    container.querySelectorAll('[data-install-field]').forEach((input) => {
      input.addEventListener(input.type === 'checkbox' ? 'change' : 'input', () => {
        const row = rowById(selectedInstallId);
        if (!row) return;
        const draft = installDraft(row);
        const field = input.getAttribute('data-install-field');
        draft[field] = input.type === 'checkbox' ? input.checked : input.value;
      });
    });
    container.querySelectorAll('[data-install-submit]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-install-submit')));
        if (row) void install(row);
      });
    });
    container.querySelectorAll('[data-check]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-check')));
        if (row) void refreshStatus(row);
      });
    });
    container.querySelectorAll('[data-update]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-update')));
        if (row) void restart(row, true);
      });
    });
    container.querySelectorAll('[data-restart]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-restart')));
        if (row) void restart(row);
      });
    });
    container.querySelectorAll('[data-logs]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-logs')));
        if (row) void toggleLogs(row);
      });
    });
    container.querySelectorAll('[data-remove]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-remove')));
        if (row) void removeCaddy(row);
      });
    });
    container.querySelectorAll('[data-ensure-stalwart]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-ensure-stalwart')));
        if (row) void ensureStalwartRoute(row);
      });
    });
    container.querySelectorAll('[data-route-type]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-server')));
        if (!row) return;
        const draft = routeDraft(row);
        const nextType = button.getAttribute('data-route-type') === 'static' ? 'static' : 'proxy';
        if (draft.route_type !== nextType) {
          draft.route_type = nextType;
          render();
        }
      });
    });
    container.querySelectorAll('[data-route-zip]').forEach((input) => {
      input.addEventListener('change', () => {
        const row = rowById(Number(input.getAttribute('data-route-zip')));
        if (!row) return;
        const draft = routeDraft(row);
        draft.zip_file = input.files?.[0] || null;
        render();
      });
    });
    container.querySelectorAll('[data-route-upload]').forEach((button) => {
      button.addEventListener('click', () => {
        const serverId = Number(button.getAttribute('data-server'));
        const routeId = Number(button.getAttribute('data-route-upload'));
        const fileInput = container.querySelector(`[data-route-upload-input="${routeId}"][data-server="${serverId}"]`);
        if (fileInput) {
          fileInput.value = '';
          fileInput.click();
        }
      });
    });
    container.querySelectorAll('[data-route-upload-input]').forEach((input) => {
      input.addEventListener('change', () => {
        const file = input.files?.[0];
        if (!file) return;
        const row = rowById(Number(input.getAttribute('data-server')));
        const route = row && (row.routes || []).find((item) => Number(item.id) === Number(input.getAttribute('data-route-upload-input')));
        if (row && route) void uploadRouteZip(row, route, file);
      });
    });
    container.querySelectorAll('[data-route-field]').forEach((input) => {
      input.addEventListener(input.tagName === 'SELECT' || input.type === 'checkbox' ? 'change' : 'input', () => {
        const row = rowById(Number(input.getAttribute('data-server')));
        if (!row) return;
        const draft = routeDraft(row);
        draft[input.getAttribute('data-route-field')] = input.type === 'checkbox' ? input.checked : input.value;
        if (input.getAttribute('data-route-field') === 'tls_mode') render();
      });
    });
    container.querySelectorAll('[data-service-select]').forEach((select) => {
      select.addEventListener('change', () => {
        const row = rowById(Number(select.getAttribute('data-service-select')));
        if (!row || !select.value) return;
        const draft = routeDraft(row);
        draft.upstream = select.value.replace(/^https?:\/\//, '');
        const upstreamInput = container.querySelector(`[data-route-field="upstream"][data-server="${Number(row.id)}"]`);
        if (upstreamInput) upstreamInput.value = draft.upstream;
        select.value = '';
      });
    });
    container.querySelectorAll('[data-dns-check]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-dns-check')));
        if (row) void checkDns(row);
      });
    });
    container.querySelectorAll('[data-route-add]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-route-add')));
        if (row) void addRoute(row);
      });
    });
    container.querySelectorAll('[data-monitor-site]').forEach(button => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-server')));
        const route = row?.routes?.find(item => Number(item.id) === Number(button.getAttribute('data-monitor-site')));
        if (route?.enabled && !ctx.readOnly) ctx.onMonitorSite?.(row.id, route.domain, row.https_port);
      });
    });
    container.querySelectorAll('[data-route-toggle]').forEach((input) => {
      input.addEventListener('change', () => {
        const row = rowById(Number(input.getAttribute('data-server')));
        const route = row && (row.routes || []).find((item) => Number(item.id) === Number(input.getAttribute('data-route-toggle')));
        if (row && route) void toggleRoute(row, route, input.checked);
      });
    });
    container.querySelectorAll('[data-route-delete]').forEach((button) => {
      button.addEventListener('click', () => {
        const row = rowById(Number(button.getAttribute('data-server')));
        const route = row && (row.routes || []).find((item) => Number(item.id) === Number(button.getAttribute('data-route-delete')));
        if (row && route) void deleteRoute(row, route);
      });
    });
  }

  function setBusy(key, value) {
    if (value) busy.set(key, value);
    else busy.delete(key);
  }

  function actionError(err, fallback) {
    return err instanceof Error ? err.message : fallback;
  }

  async function refreshStatus(row) {
    const key = `node:${Number(row.id)}`;
    if (busy.has(key)) return;
    setBusy(key, 'refresh');
    errors.delete(Number(row.id));
    render();
    try {
      const status = await apiFetch(ctx, `/servers/${row.id}/status`);
      if (destroyed) return;
      statuses.set(Number(row.id), status);
      updateRow(row.id, {
        installed: status.status !== 'not_installed',
        https_port: status.https_port,
        http_port: status.http_port,
        enable_http: Boolean(status.enable_http),
        routes: status.routes,
      });
    } catch (err) {
      if (!destroyed) errors.set(Number(row.id), actionError(err, 'Ошибка проверки Caddy'));
    } finally {
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function install(row) {
    const key = `node:${Number(row.id)}`;
    if (busy.has(key)) return;
    const draft = installDraft(row);
    const httpsPort = parsePortInput(draft.https_port);
    if (!httpsPort) {
      const message = 'HTTPS-порт должен быть числом от 1 до 65535';
      errors.set(`install:${Number(row.id)}`, message);
      ctx.toast?.(message, 'error');
      render();
      return;
    }
    setBusy(key, 'install');
    errors.delete(`install:${Number(row.id)}`);
    render();
    try {
      const status = await apiFetch(ctx, `/servers/${row.id}`, {
        method: 'POST',
        body: JSON.stringify({ https_port: httpsPort, enable_http: Boolean(draft.enable_http), email: draft.email || null }),
      });
      if (destroyed) return;
      statuses.set(Number(row.id), status);
      updateRow(row.id, {
        installed: true,
        https_port: status.https_port,
        http_port: status.http_port,
        enable_http: Boolean(status.enable_http),
        email: draft.email || '',
        routes: status.routes || [],
      });
      activeNode = row.id;
      ctx.toast?.(`Caddy установлен на «${row.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = actionError(err, 'Ошибка установки Caddy');
        errors.set(`install:${Number(row.id)}`, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function ensureStalwartRoute(row) {
    const key = `node:${Number(row.id)}`;
    if (busy.has(key)) return;
    setBusy(key, 'refresh');
    errors.delete(Number(row.id));
    render();
    try {
      const res = await apiFetch(ctx, `/servers/${row.id}/ensure-stalwart`, { method: 'POST', body: '{}' });
      if (destroyed) return;
      if (res?.route) {
        const current = rowById(row.id);
        const existingRoutes = Array.isArray(current?.routes) ? current.routes : [];
        const nextRoutes = existingRoutes.some((r) => r.id === res.route.id)
          ? existingRoutes
          : [...existingRoutes, res.route];
        updateRow(row.id, { routes: nextRoutes });
        const st = statuses.get(Number(row.id));
        if (st) statuses.set(Number(row.id), { ...st, routes: nextRoutes });
      }
      ctx.toast?.(`Маршрут и выпуск сертификата для ${row.stalwart?.mail_host || 'Stalwart'} добавлены в Caddy`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = actionError(err, 'Не удалось добавить маршрут Stalwart в Caddy');
        errors.set(Number(row.id), message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function restart(row, update = false) {
    const key = `node:${Number(row.id)}`;
    if (busy.has(key)) return;
    const confirmed = await confirmAction(ctx, {
      title: update ? 'Обновить Caddy?' : 'Перезапустить Caddy?',
      message: update ? 'Контейнер будет пересоздан с версией Caddy из плагина. Маршруты сохранятся. Возможен краткий перерыв в работе.' : 'Reverse proxy будет кратковременно недоступен во время перезапуска контейнера.',
      confirmLabel: update ? 'Обновить' : 'Перезапустить',
    });
    if (!confirmed) return;
    setBusy(key, update ? 'update' : 'restart');
    errors.delete(Number(row.id));
    render();
    try {
      const status = await apiFetch(ctx, `/servers/${row.id}${update ? '' : '/restart'}`, { method: 'POST' });
      if (destroyed) return;
      statuses.set(Number(row.id), status);
      updateRow(row.id, { routes: status.routes || [] });
      ctx.toast?.(`Caddy ${update ? 'обновлён' : 'перезапущен'} на «${row.name}»`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = actionError(err, update ? 'Не удалось обновить Caddy' : 'Не удалось перезапустить Caddy');
        errors.set(Number(row.id), message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function toggleLogs(row) {
    const id = Number(row.id);
    if (logsOpen.has(id)) {
      logsOpen.delete(id);
      render();
      return;
    }
    const key = `node:${id}`;
    if (busy.has(key)) return;
    setBusy(key, 'logs');
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${row.id}/logs`);
      if (destroyed) return;
      logsData.set(id, data.logs || '');
      logsOpen.add(id);
    } catch (err) {
      if (!destroyed) {
        const message = actionError(err, 'Не удалось получить логи Caddy');
        errors.set(id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function removeCaddy(row) {
    const key = `node:${Number(row.id)}`;
    if (busy.has(key)) return;
    const confirmed = await confirmAction(ctx, {
      title: 'Удалить Caddy с ноды?',
      message: `Контейнер, /opt/dementia-caddy и все маршруты на «${row.name}» будут удалены. Правила фаервола, созданные плагином, будут откачены.`,
      confirmLabel: 'Удалить',
      danger: true,
    });
    if (!confirmed) return;
    setBusy(key, 'remove');
    errors.delete(Number(row.id));
    render();
    try {
      await apiFetch(ctx, `/servers/${row.id}`, { method: 'DELETE' });
      if (destroyed) return;
      statuses.delete(Number(row.id));
      logsOpen.delete(Number(row.id));
      logsData.delete(Number(row.id));
      routeDrafts.delete(Number(row.id));
      updateRow(row.id, { installed: false, routes: [], http_port: null, enable_http: false });
      ctx.toast?.(`Caddy удалён с «${row.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = actionError(err, 'Ошибка удаления Caddy');
        errors.set(Number(row.id), message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function checkDns(row) {
    const draft = routeDraft(row);
    if (!draft.domain.trim()) {
      ctx.toast?.('Сначала укажите домен маршрута', 'error');
      return;
    }
    const key = `form:${Number(row.id)}`;
    if (busy.has(key)) return;
    setBusy(key, 'dns');
    render();
    try {
      const result = await apiFetch(ctx, `/servers/${row.id}/dns-check`, {
        method: 'POST',
        body: JSON.stringify({ domain: draft.domain }),
      });
      if (destroyed) return;
      dnsResults.set(Number(row.id), result);
    } catch (err) {
      if (!destroyed) {
        dnsResults.delete(Number(row.id));
        ctx.toast?.(actionError(err, 'Не удалось проверить DNS'), 'error');
      }
    } finally {
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function uploadSiteZip(row, route, file, progressKey) {
    if (!file || file.size <= 0) throw new Error('Выберите непустой ZIP-архив');
    if (file.size > MAX_ZIP_BYTES) {
      throw new Error(`Размер ZIP-архива превышает ${Math.round(MAX_ZIP_BYTES / (1024 * 1024))} МБ`);
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    const totalChunks = Math.max(1, Math.ceil(bytes.length / UPLOAD_CHUNK_BYTES));
    let uploadId = null;
    let finalRoute = route;
    for (let i = 0; i < totalChunks; i += 1) {
      const start = i * UPLOAD_CHUNK_BYTES;
      const slice = bytes.subarray(start, Math.min(bytes.length, start + UPLOAD_CHUNK_BYTES));
      const pct = Math.round(((i + 1) / totalChunks) * 100);
      uploadProgress.set(
        progressKey,
        i === totalChunks - 1
          ? `Распаковка и развёртывание на ноде (${formatBytes(bytes.length)})…`
          : `Загрузка ZIP: ${i + 1} / ${totalChunks} (${pct}%)…`,
      );
      render();
      const resp = await apiFetch(ctx, `/servers/${row.id}/routes/${route.id}/site/upload`, {
        method: 'POST',
        body: JSON.stringify({
          upload_id: uploadId || undefined,
          chunk_index: i,
          total_chunks: totalChunks,
          data_b64: uint8ToBase64(slice),
        }),
      });
      if (destroyed) return finalRoute;
      if (resp?.upload_id) uploadId = resp.upload_id;
      if (resp?.completed && resp.route) {
        finalRoute = resp.route;
        updateRoute(row.id, route.id, finalRoute);
      }
    }
    return finalRoute;
  }

  async function uploadRouteZip(row, route, file) {
    const key = `route:${Number(row.id)}:${Number(route.id)}`;
    if (busy.has(key)) return;
    setBusy(key, 'upload');
    errors.delete(Number(row.id));
    render();
    try {
      const updated = await uploadSiteZip(row, route, file, key);
      if (destroyed) return;
      ctx.toast?.(`Сайт ${route.domain} обновлён (${updated.site_files_count || 0} файлов)`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = actionError(err, 'Не удалось загрузить ZIP-архив сайта');
        errors.set(Number(row.id), message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      uploadProgress.delete(key);
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function addRoute(row) {
    const key = `form:${Number(row.id)}`;
    if (busy.has(key)) return;
    const draft = routeDraft(row);
    const isStatic = draft.route_type === 'static';
    if (!draft.domain.trim() || (!isStatic && !draft.upstream.trim())) {
      ctx.toast?.(isStatic ? 'Укажите домен сайта' : 'Укажите домен и upstream маршрута', 'error');
      return;
    }
    if (isStatic && draft.zip_file && draft.zip_file.size > MAX_ZIP_BYTES) {
      ctx.toast?.(`Размер ZIP-архива превышает ${Math.round(MAX_ZIP_BYTES / (1024 * 1024))} МБ`, 'error');
      return;
    }
    setBusy(key, 'add');
    errors.delete(Number(row.id));
    render();
    try {
      const route = await apiFetch(ctx, `/servers/${row.id}/routes`, {
        method: 'POST',
        body: JSON.stringify({
          route_type: isStatic ? 'static' : 'proxy',
          domain: draft.domain,
          upstream: isStatic ? '' : draft.upstream,
          spa_mode: isStatic ? Boolean(draft.spa_mode) : false,
          tls_mode: draft.tls_mode,
          cf_token: draft.cf_token || undefined,
          basic_auth_user: draft.basic_auth_user || '',
          basic_auth_password: draft.basic_auth_password || '',
          ip_allowlist: draft.ip_allowlist || '',
          enabled: true,
        }),
      });
      if (destroyed) return;
      searches.delete(row.id);
      addRouteToState(row.id, route);
      if (isStatic && draft.zip_file) {
        try {
          const uploaded = await uploadSiteZip(row, route, draft.zip_file, key);
          if (!destroyed) {
            ctx.toast?.(`Сайт ${route.domain} добавлен и развёрнут (${uploaded.site_files_count || 0} файлов)`, 'success');
          }
        } catch (uploadErr) {
          if (!destroyed) {
            const msg = actionError(uploadErr, 'Маршрут создан, но не удалось загрузить ZIP');
            errors.set(Number(row.id), msg);
            ctx.toast?.(msg, 'error');
          }
        }
      } else {
        ctx.toast?.(`Маршрут ${route.domain} добавлен`, 'success');
      }
      const next = defaultRouteDraft();
      next.route_type = draft.route_type;
      next.tls_mode = draft.tls_mode;
      routeDrafts.set(Number(row.id), next);
      const form = container.querySelector?.(`details[data-panel="route-${Number(row.id)}"]`);
      if (form) form.open = false;
      dnsResults.delete(Number(row.id));
    } catch (err) {
      if (!destroyed) {
        const message = actionError(err, 'Не удалось добавить маршрут');
        errors.set(Number(row.id), message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      uploadProgress.delete(key);
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function toggleRoute(row, route, enabled) {
    const key = `route:${Number(row.id)}:${Number(route.id)}`;
    if (busy.has(key)) return;
    setBusy(key, 'toggle');
    render();
    try {
      const updated = await apiFetch(ctx, `/servers/${row.id}/routes/${route.id}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled }),
      });
      if (destroyed) return;
      updateRoute(row.id, route.id, updated);
      ctx.toast?.(`Маршрут ${route.domain} ${enabled ? 'включён' : 'выключен'}`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = actionError(err, 'Не удалось переключить маршрут');
        errors.set(Number(row.id), message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function deleteRoute(row, route) {
    const key = `route:${Number(row.id)}:${Number(route.id)}`;
    if (busy.has(key)) return;
    const confirmed = await confirmAction(ctx, {
      title: 'Удалить маршрут?',
      message: `Домен ${route.domain} перестанет проксироваться на ${route.upstream}. Сам upstream-сервис не будет затронут.`,
      confirmLabel: 'Удалить маршрут',
      danger: true,
    });
    if (!confirmed) {
      render();
      return;
    }
    setBusy(key, 'delete');
    render();
    try {
      await apiFetch(ctx, `/servers/${row.id}/routes/${route.id}`, { method: 'DELETE' });
      if (destroyed) return;
      removeRouteFromState(row.id, route.id);
      ctx.toast?.(`Маршрут ${route.domain} удалён`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = actionError(err, 'Не удалось удалить маршрут');
        errors.set(Number(row.id), message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        setBusy(key, null);
        render();
      }
    }
  }

  async function loadOverview() {
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      serverRows = Array.isArray(data.servers) ? data.servers : [];
      tlsInfo = data.tls || tlsInfo;
      overviewError = '';
    } catch (err) {
      if (!destroyed) overviewError = actionError(err, 'Не удалось загрузить состояние Caddy Manager');
    } finally {
      if (!destroyed) {
        render();
        for (const row of localServers().filter((item) => item.installed)) {
          if (!statuses.has(Number(row.id))) void refreshStatus(row);
        }
      }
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

export function mount(container, ctx) {
  return createCaddyView(container, ctx);
}

export function mountServerSlot(container, ctx) {
  const base = typeof ctx.getServer === 'function' ? ctx.getServer() : ctx.server;
  return createCaddyView(container, ctx, {
    fixedServerId: base?.id ?? null,
    compact: true,
  });
}
