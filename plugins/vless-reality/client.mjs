/**
 * VLESS Reality — клиентский ESM-модуль плагина для Velafall Panel Runtime v3.
 * Полное управление VLESS Reality-нодами (установка, переустановка, синхронизация, параметры Reality,
 * применение параметров, диагностика SNI и справочник клиентов).
 */

const ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>',
  play: '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><polygon points="6 3 20 12 6 21 6 3"/></svg>',
  sliders: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="21" x2="14" y1="4" y2="4"/><line x1="10" x2="3" y1="4" y2="4"/><line x1="21" x2="12" y1="12" y2="12"/><line x1="8" x2="3" y1="12" y2="12"/><line x1="21" x2="16" y1="20" y2="20"/><line x1="12" x2="3" y1="20" y2="20"/><line x1="14" x2="14" y1="2" y2="6"/><line x1="8" x2="8" y1="10" y2="14"/><line x1="16" x2="16" y1="18" y2="22"/></svg>',
  zap: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/></svg>',
  arrow: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>',
};

const STATUS_LABEL = {
  online: 'VLESS активен',
  installing: 'Идёт установка',
  offline: 'Недоступна',
  error: 'Ошибка',
  uninstalled: 'Не установлена',
};

const STATUS_CLASS = {
  online: 'bg-ok-soft text-ok',
  installing: 'bg-warn-soft text-warn',
  offline: 'bg-bad-soft text-bad',
  error: 'bg-bad-soft text-bad',
  uninstalled: 'bg-soft text-muted',
};

const PLATFORM_LABEL = {
  ios: 'iOS',
  android: 'Android',
  windows: 'Windows',
  macos: 'macOS',
  linux: 'Linux',
  androidtv: 'Android TV',
  appletv: 'Apple TV',
};

// Один автономный ESM-бандл. При перерисовке переносим только состояние раскрытия.
function disclosure(root, key, label, content, initiallyOpen = false) {
  if (!content.trim()) return '';
  const open = root.querySelector?.(`details[data-panel="${key}"]`)?.open ?? initiallyOpen;
  return `<details data-panel="${key}" ${open ? 'open' : ''} class="min-w-0 rounded-lg bg-paper px-3 text-sm">
    <summary class="cursor-pointer text-xs font-medium text-brand">${esc(label)}</summary>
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
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'vless-reality')}`;
}

function apiFetch(ctx, path, init = {}) {
  return ctx.apiFetch(`${pluginBase(ctx)}${path}`, init);
}

function allServers(ctx) {
  const list = typeof ctx.getServers === 'function' ? ctx.getServers() : ctx.servers;
  return Array.isArray(list) ? list : [];
}

function endpointHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

function boolish(value) {
  return value === true || value === 1 || value === '1';
}

function transportLabel(value, mode) {
  return String(value ?? 'tcp').toLowerCase() === 'xhttp' ? `XHTTP ${mode || 'auto'}` : 'TCP';
}

function statusMeta(status) {
  return {
    label: STATUS_LABEL[status] || String(status || 'неизвестно'),
    className: STATUS_CLASS[status] || 'bg-soft text-muted',
  };
}

function testResultText(result) {
  if (!result) return '';
  if (result.suitable) {
    const details = [
      'подходит',
      result.latency_ms ? `${result.latency_ms} мс` : null,
      result.tls_version || 'TLS 1.3',
      result.alpn ? `ALPN ${result.alpn}` : null,
    ].filter(Boolean).join(' · ');
    return { ok: true, text: details };
  }
  return { ok: false, text: result.error || 'SNI не подходит для Reality' };
}

function renderTestResult(result) {
  if (!result) return '';
  const presentation = testResultText(result);
  return `<p role="status" class="text-xs ${presentation.ok ? 'text-ok' : 'text-warn'}">${esc(presentation.text)}</p>`;
}

function renderClientGuide(clients) {
  if (!clients.length) return '';
  return `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="Поддерживаемые клиенты">
    <div class="flex items-center gap-2">
      ${icon('shield', 'w-4 h-4 text-brand flex-shrink-0')}
      <h3 class="text-sm font-semibold text-ink">Поддерживаемые клиенты</h3>
    </div>
    <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2">
      ${clients.map((client) => `<div class="border-t border-line py-3 min-w-0 break-words">
        <div class="flex flex-wrap items-center gap-2">
          <span class="text-xs font-semibold text-ink">${esc(client.name)}</span>
          <span class="text-xs text-faint">${esc((client.platforms || []).map((p) => PLATFORM_LABEL[p] || p).join(' · '))}</span>
        </div>
        ${client.note ? `<p class="mt-1 text-xs text-muted">${esc(client.note)}</p>` : ''}
        ${client.link ? `<p class="mt-1 text-xs text-faint">${esc(client.link)}</p>` : ''}
      </div>`).join('')}
    </div>
  </section>`;
}

export function mount(container, ctx) {
  let destroyed = false;
  let section = 'nodes';
  let apiNodes = new Map();
  let clients = [];
  let loadError = '';
  let guideError = '';
  let lastFingerprint = null;
  const busy = new Map();
  const results = new Map();
  const errors = new Map();
  let sniHealth = null;
  let sniHealthError = '';
  let checkingAllSni = false;

  function mergedNodes() {
    const byId = new Map();
    for (const row of apiNodes.values()) byId.set(Number(row.id), { ...row });
    for (const server of allServers(ctx)) {
      if (server?.protocol !== 'vless') continue;
      const id = Number(server.id);
      const previous = byId.get(id) || {};
      byId.set(id, {
        ...previous,
        ...server,
        port: server.awg_port ?? previous.port,
        reality_sni: server.reality_sni ?? previous.reality_sni,
        reality_dest: server.reality_dest ?? previous.reality_dest,
        xray_transport: server.xray_transport ?? previous.xray_transport,
        xhttp_mode: server.xhttp_mode ?? previous.xhttp_mode,
        cdn_enabled: server.cdn_enabled ?? previous.cdn_enabled,
        cdn_domain: server.cdn_domain ?? previous.cdn_domain,
        cdn_port: server.cdn_port ?? previous.cdn_port,
        last_error: server.last_error ?? previous.last_error,
        remote_panel_id: server.remote_panel_id ?? previous.remote_panel_id,
      });
    }
    return [...byId.values()].sort((a, b) => Number(b.id === ctx.focusServerId) - Number(a.id === ctx.focusServerId) || Number(a.id) - Number(b.id));
  }

  function rawServerById(id) {
    return allServers(ctx).find((s) => Number(s.id) === id) || null;
  }

  function healthForNode(id) {
    return (sniHealth?.nodes || []).find((item) => Number(item.server_id ?? item.id) === Number(id)) || null;
  }

  function healthTime(value) {
    const time = Date.parse(value || '');
    return Number.isFinite(time) ? new Date(time).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' }) : '';
  }

  function renderSniHealthLine(node) {
    const health = healthForNode(node.id);
    if (node.remote_panel_id) return '<div class="mt-1 text-xs text-faint">SNI проверяется только на локальных нодах</div>';
    if (checkingAllSni) return '<div class="mt-1 text-xs text-faint">Проверка SNI…</div>';
    if (!health) return '<div class="mt-1 text-xs text-faint">SNI ещё не проверялся</div>';
    if (health.suitable) {
      return `<div class="mt-1 text-xs text-ok">SNI OK${health.latency_ms ? ` · ${esc(health.latency_ms)} мс` : ''}</div>`;
    }
    return '<div class="mt-1 text-xs text-warn">Проблема с SNI</div>';
  }

  function healthSummaryText() {
    if (checkingAllSni) return 'Проверяем SNI всех активных локальных нод…';
    if (!sniHealth?.checked_at) return 'Автопроверка SNI каждые 6 часов.';
    const time = healthTime(sniHealth.checked_at);
    const base = `SNI в порядке у ${sniHealth.healthy_count} из ${sniHealth.total} нод`;
    return `${base}${time ? ` · проверено в ${time}` : ''}`;
  }

  function fingerprint() {
    return JSON.stringify(allServers(ctx).filter((s) => s?.protocol === 'vless').map((s) => [
      s.id,
      s.name,
      s.host,
      s.awg_port,
      s.status,
      s.reality_sni,
      s.reality_dest,
      s.xray_transport,
      s.xhttp_mode,
      s.cdn_enabled,
      s.cdn_domain,
      s.cdn_port,
      s.needs_apply,
      s.needs_sync,
      s.last_error,
      s.remote_panel_id,
    ]));
  }

  async function runServerAction(id, kind, task) {
    if (busy.has(id)) return;
    busy.set(id, kind);
    render();
    try {
      await task();
      if (!destroyed) ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) ctx.toast?.(err instanceof Error ? err.message : 'Ошибка операции', 'error');
    } finally {
      if (!destroyed) {
        busy.delete(id);
        render();
      }
    }
  }

  async function handleSync(node) {
    await runServerAction(Number(node.id), 'sync', async () => {
      const res = await ctx.apiFetch(`/api/servers/${node.id}/sync`, { method: 'POST' });
      if (res?.success === false) throw new Error(res.error || 'Ошибка синхронизации');
      ctx.toast?.('Клиенты успешно синхронизированы на сервере', 'success');
    });
  }

  async function handleApply(node) {
    await runServerAction(Number(node.id), 'apply', async () => {
      const res = await ctx.apiFetch(`/api/servers/${node.id}/apply`, { method: 'POST' });
      if (res?.success === false) throw new Error(res.error || 'Ошибка применения параметров');
      ctx.toast?.('Параметры Reality применены', 'success');
    });
  }

  async function checkSni(node) {
    const id = Number(node.id);
    const domain = String(node.reality_sni || '').trim().toLowerCase();
    if (!domain || busy.has(id)) return;
    busy.set(id, 'sni');
    errors.delete(id);
    results.delete(id);
    render();
    try {
      const result = await apiFetch(ctx, '/reality-targets/test', {
        method: 'POST',
        body: JSON.stringify({ domain, port: 443 }),
      });
      if (destroyed) return;
      results.set(id, result);
      if (result.suitable) ctx.toast?.(`SNI ${domain} подходит для Reality`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось проверить SNI';
        errors.set(id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(id);
        render();
      }
    }
  }

  async function loadSniHealth({ silent = false } = {}) {
    try {
      const data = await apiFetch(ctx, '/sni-health');
      if (destroyed) return;
      sniHealth = data;
      sniHealthError = '';
    } catch (err) {
      if (!destroyed && !silent) {
        sniHealthError = err instanceof Error ? err.message : 'Не удалось загрузить состояние SNI';
      }
    } finally {
      if (!destroyed) render();
    }
  }

  async function checkAllSni() {
    if (checkingAllSni || ctx.readOnly) return;
    checkingAllSni = true;
    sniHealthError = '';
    render();
    try {
      const data = await apiFetch(ctx, '/sni-health/check', { method: 'POST' });
      if (destroyed) return;
      sniHealth = data;
      const message = data.degraded_count === 0
        ? `SNI в порядке у всех нод (${data.healthy_count}/${data.total})`
        : `Проверка завершена: проблемы с SNI на ${data.degraded_count} из ${data.total} нод`;
      ctx.toast?.(message, data.degraded_count === 0 ? 'success' : 'error');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось проверить SNI всех нод';
        sniHealthError = message;
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        checkingAllSni = false;
        render();
      }
    }
  }

  function renderSniHealthPanel() {
    return `<div class="mb-3 text-xs">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span class="text-muted">${esc(healthSummaryText())}</span>
        ${!ctx.readOnly ? `<button type="button" data-check-all-sni ${checkingAllSni ? 'disabled' : ''} class="min-h-10 inline-flex items-center justify-center gap-1 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
          ${icon('refresh', `h-3.5 w-3.5 ${checkingAllSni ? 'animate-spin' : ''}`)}
          ${checkingAllSni ? 'Проверка…' : 'Проверить SNI всех нод'}
        </button>` : ''}
      </div>
      ${sniHealthError ? `<p role="alert" class="mt-1 text-xs text-bad">${esc(sniHealthError)}</p>` : ''}
      ${sniHealth?.degraded_count ? `<p role="status" class="mt-1 text-xs text-warn">Проблема с SNI на ${esc(sniHealth.degraded_count)} из ${esc(sniHealth.total)} нод. Проверьте домены маскировки.</p>` : ''}
    </div>`;
  }

  function renderNode(node) {
    const id = Number(node.id);
    const meta = statusMeta(node.status);
    const sni = node.reality_sni || '';
    const action = busy.get(id) || null;
    const result = results.get(id);
    const error = errors.get(id);
    const cdn = boolish(node.cdn_enabled) && node.cdn_domain;
    const remote = Boolean(node.remote_panel_id);
    const installed = node.status !== 'uninstalled';

    return `<article class="min-w-0 border-t border-line py-4 space-y-3 text-xs" aria-label="VLESS-нода ${esc(node.name)}">
      <div class="flex flex-wrap items-start justify-between gap-2">
        <div class="min-w-0">
          <button type="button" data-guest-ok data-open-server="${id}" class="block max-w-full text-left break-all text-base font-semibold text-ink hover:text-brand">${esc(node.name)}</button>
          <div class="mt-0.5 break-all font-mono text-xs text-faint">${esc(endpointHost(node.host))}:${esc(node.port ?? node.awg_port ?? '—')}/tcp</div>
        </div>
        <div class="flex flex-wrap items-center gap-1.5">
          <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${meta.className}">${esc(meta.label)}</span>
          ${cdn ? '<span class="rounded-full bg-brand px-2.5 py-1 text-xs font-semibold text-on-accent">CDN</span>' : ''}
          ${remote ? '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Партнёр</span>' : ''}
        </div>
      </div>

      <div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div class="min-w-0">
          <div class="text-xs text-faint">SNI Reality</div>
          <div class="mt-1 break-all font-mono text-xs text-ink">${esc(sni || '—')}</div>
          ${renderSniHealthLine(node)}
        </div>
        <div class="min-w-0">
          <div class="text-xs text-faint">Транспорт</div>
          <div class="mt-1 font-mono text-xs text-ink">${esc(transportLabel(node.xray_transport, node.xhttp_mode))}</div>
        </div>
        <div class="min-w-0">
          <div class="text-xs text-faint">Вход через CDN</div>
          <div class="mt-1 break-all font-mono text-xs text-ink">${cdn ? esc(node.cdn_domain) + (node.cdn_port ? ':' + esc(node.cdn_port) : '') : 'Выключен'}</div>
        </div>
      </div>

      ${(node.needs_apply || node.needs_sync) && installed ? `<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">
        <span>${node.needs_apply ? 'Параметры Reality изменены, но ещё не применены.' : 'Изменения клиентов ожидают синхронизации.'}</span>
        ${node.needs_apply && !ctx.readOnly && !remote ? `<button type="button" data-apply="${id}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1 rounded-lg border border-line px-2.5 py-1 font-semibold text-warn disabled:opacity-50">
          ${icon('zap', 'h-3.5 w-3.5')}
          ${action === 'apply' ? 'Применение…' : 'Применить сейчас'}
        </button>` : ''}
      </div>` : ''}

      ${node.last_error ? `<p role="alert" class="rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad break-all">${esc(node.last_error)}</p>` : ''}
      ${renderTestResult(result)}
      ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}

      <div class="min-w-0">
        ${ctx.readOnly ? '' : `<div class="grid grid-cols-2 sm:flex flex-wrap items-center gap-2">
          ${!remote && !installed ? `<button type="button" data-install="${id}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center justify-center gap-1 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
            ${icon('play', 'h-3 w-3')}
            Установить
          </button>` : ''}
          ${installed && node.status !== 'installing' ? `<button type="button" data-sync="${id}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center justify-center gap-1 rounded-lg ${node.needs_sync && !node.needs_apply ? 'bg-brand font-bold text-on-accent' : 'border border-line bg-soft text-ink'} px-2 text-xs btn-press disabled:opacity-50">
            ${icon('refresh', `h-3.5 w-3.5 ${action === 'sync' ? 'animate-spin' : ''}`)}
            ${action === 'sync' ? 'Синхронизация…' : 'Синхронизация'}
          </button>` : ''}
          ${!remote ? `<button type="button" data-params="${id}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center justify-center gap-1 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon('sliders', 'h-3.5 w-3.5')}
            Настроить
          </button>` : ''}
          <div class="col-span-2 min-w-0">
          ${disclosure(container, 'actions-' + id, 'SNI и обслуживание', `
            <div class="flex flex-wrap gap-2">
              <button type="button" data-check-sni="${id}" ${!sni || action ? 'disabled' : ''} class="min-h-10 inline-flex items-center justify-center gap-1 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
                ${icon('refresh', `h-3.5 w-3.5 ${action === 'sni' ? 'animate-spin' : ''}`)}
                ${action === 'sni' ? 'Проверка…' : 'Проверить SNI'}
              </button>
              ${!remote && installed ? `<button type="button" data-install="${id}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center justify-center gap-1 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
                Переустановить
              </button>` : ''}
            </div>
          `)}
          </div>
        </div>`}
      </div>
    </article>`;
  }

  function renderDomain(node) {
    const id = Number(node.id);
    const action = busy.get(id);
    return `<article class="border-t border-line py-4 space-y-2">
      <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 items-center">
        <div class="min-w-0">
          <p class="break-all font-mono text-sm text-ink">${esc(node.reality_sni || 'Домен не задан')}</p>
          <button type="button" data-guest-ok data-open-server="${id}" class="text-left text-xs text-muted hover:text-brand break-all">${esc(node.name)}</button>
        </div>
        ${renderSniHealthLine(node)}
        ${ctx.readOnly ? '' : `<div class="flex flex-wrap items-center gap-2">
          <button type="button" data-check-sni="${id}" ${!node.reality_sni || action ? 'disabled' : ''} class="min-h-10 rounded-lg bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">${action === 'sni' ? 'Проверка…' : 'Проверить SNI'}</button>
          ${node.remote_panel_id ? '' : `<button type="button" data-params="${id}" ${action ? 'disabled' : ''} class="min-h-10 text-xs text-brand disabled:opacity-50">Изменить</button>`}
        </div>`}
      </div>
      ${renderTestResult(results.get(id))}
      ${errors.has(id) ? `<p role="alert" class="text-xs text-bad break-all">${esc(errors.get(id))}</p>` : ''}
    </article>`;
  }

  function render() {
    if (destroyed) return;
    const nodes = mergedNodes();
    lastFingerprint = fingerprint();
    if (nodes.length === 0) {
      container.innerHTML = `${loadError ? `<p role="alert" class="mb-3 rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(loadError)}</p>` : ''}
        <div class="bg-card border border-line rounded-2xl p-8 text-center space-y-3">
          <div class="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-line bg-soft text-muted">${icon('server', 'h-5 w-5')}</div>
          <h3 class="text-sm font-semibold text-ink">VLESS-нод пока нет</h3>
          <p class="mx-auto max-w-md text-xs text-muted">Подключите Linux-сервер в разделе «Серверы», затем вернитесь сюда для настройки VLESS Reality.</p>
        </div>
        ${disclosure(container, 'clients', 'Совместимые приложения', renderClientGuide(clients))}`;
      return;
    }

    const cdn = nodes.filter(node => boolish(node.cdn_enabled) && node.cdn_domain);
    const sections = [
      ['nodes', 'Подключения', nodes.length],
      ['sni', 'Проверка SNI', sniHealth?.degraded_count || undefined],
      ['cdn', 'Входы CDN', cdn.length],
      ['apps', 'Приложения'],
    ];
    const summary = section === 'sni' ? 'Домены маскировки' : section === 'cdn' ? 'Входы через CDN' : 'Подключения Reality';
    const subtitle = section === 'cdn' ? 'Ноды с дополнительным входом через домен CDN.'
      : section === 'sni' ? '' : `В сети ${nodes.filter(node => node.status === 'online').length} из ${nodes.length}`;
    const list = section === 'cdn' ? cdn : section === 'sni'
      ? [...nodes].sort((a,b) => Number(healthForNode(b.id)?.suitable === false) - Number(healthForNode(a.id)?.suitable === false))
      : nodes;
    const content = list.length ? `<div role="list" aria-label="${summary}">${list.map(node => `<div role="listitem">${section === 'sni' ? renderDomain(node) : renderNode(node)}</div>`).join('')}</div>`
      : '<p class="py-4 text-sm text-muted">Входы CDN пока не настроены. Откройте параметры Reality нужной ноды в разделе «Подключения».</p>';
    const navigation = sections.map(([key, title, count]) => `<button type="button" data-guest-ok data-vpn-view="${key}" aria-pressed="${section === key}"
      class="min-h-10 inline-flex items-center justify-center gap-2 px-3 rounded-lg text-xs font-semibold btn-press ${section === key ? 'bg-brand-soft text-brand' : 'text-muted hover:text-ink'}">
      ${title}${count == null ? '' : `<span class="font-mono">${esc(count)}</span>`}
    </button>`).join('');
    container.innerHTML = `
      ${loadError ? `<p role="alert" class="mb-3 text-xs text-bad">${esc(loadError)}</p>` : ''}
      <nav class="grid grid-cols-2 sm:flex flex-wrap gap-1 mb-3" aria-label="Разделы VLESS Reality">${navigation}</nav>
      ${section === 'apps' ? (renderClientGuide(clients) || (guideError ? '' : '<p class="text-sm text-muted">Список приложений пока недоступен.</p>')) :
      `<section class="min-w-0 rounded-2xl border border-line bg-card px-4">
        <header class="flex flex-wrap items-center justify-between gap-2 py-4">
          <h3 class="font-semibold text-base text-ink">${summary}</h3>
          ${subtitle ? `<span class="text-xs text-muted">${subtitle}</span>` : ''}
        </header>
        ${section !== 'cdn' ? renderSniHealthPanel() : ''}
        ${content}
      </section>`}
      ${guideError && section === 'apps' ? `<p role="alert" class="mt-4 text-xs text-warn">${esc(guideError)}</p>` : ''}`;

    container.querySelectorAll('[data-vpn-view]').forEach((btn) => {
      btn.addEventListener('click', () => {
        section = btn.getAttribute('data-vpn-view');
        render();
        container.querySelector?.(`[data-vpn-view="${section}"]`)?.focus();
      });
    });
    container.querySelectorAll('[data-open-server]').forEach((btn) => {
      btn.addEventListener('click', () => ctx.onOpenServer?.(Number(btn.getAttribute('data-open-server'))));
    });
    container.querySelectorAll('[data-install]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = rawServerById(Number(btn.getAttribute('data-install')));
        if (s) ctx.onInstallServer?.(s);
      });
    });
    container.querySelectorAll('[data-params]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = rawServerById(Number(btn.getAttribute('data-params')));
        if (s) ctx.onEditParams?.(s);
      });
    });
    container.querySelectorAll('[data-sync]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const n = mergedNodes().find((i) => Number(i.id) === Number(btn.getAttribute('data-sync')));
        if (n) void handleSync(n);
      });
    });
    container.querySelectorAll('[data-apply]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const n = mergedNodes().find((i) => Number(i.id) === Number(btn.getAttribute('data-apply')));
        if (n) void handleApply(n);
      });
    });
    container.querySelectorAll('[data-check-sni]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const n = mergedNodes().find((i) => Number(i.id) === Number(btn.getAttribute('data-check-sni')));
        if (n) void checkSni(n);
      });
    });
    container.querySelectorAll('[data-check-all-sni]').forEach((btn) => {
      btn.addEventListener('click', () => void checkAllSni());
    });
  }

  async function loadNodes() {
    try {
      const data = await apiFetch(ctx, '/nodes');
      if (destroyed) return;
      apiNodes = new Map((data.nodes || []).map((row) => [Number(row.id), row]));
      loadError = '';
    } catch (err) {
      if (!destroyed) loadError = err instanceof Error ? err.message : 'Не удалось загрузить список VLESS-нод';
    } finally {
      if (!destroyed) render();
    }
  }

  async function loadGuide() {
    try {
      const data = await apiFetch(ctx, '/clients-guide');
      if (destroyed) return;
      clients = Array.isArray(data.clients) ? data.clients : [];
      guideError = '';
    } catch (err) {
      if (!destroyed) guideError = err instanceof Error ? err.message : 'Не удалось загрузить справочник клиентов';
    } finally {
      if (!destroyed) render();
    }
  }

  render();
  void loadNodes();
  void loadGuide();
  void loadSniHealth({ silent: true });
  const timer = setInterval(() => {
    if (!destroyed && fingerprint() !== lastFingerprint) render();
  }, 2000);
  const healthTimer = setInterval(() => {
    if (!destroyed && !checkingAllSni) void loadSniHealth({ silent: true });
  }, 60000);

  return () => {
    destroyed = true;
    clearInterval(timer);
    clearInterval(healthTimer);
  };
}
