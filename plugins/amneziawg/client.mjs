/**
 * AmneziaWG — клиентский ESM-модуль плагина для Velafall Panel Runtime v3.
 * Полное управление AmneziaWG-нодами (установка, переустановка, синхронизация, параметры обфускации,
 * применение параметров, сканирование, переход на 3.x, запасные UDP-порты и справочник клиентов).
 */

const ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>',
  server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>',
  play: '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><polygon points="6 3 20 12 6 21 6 3"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  sliders: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="21" x2="14" y1="4" y2="4"/><line x1="10" x2="3" y1="4" y2="4"/><line x1="21" x2="12" y1="12" y2="12"/><line x1="8" x2="3" y1="12" y2="12"/><line x1="21" x2="16" y1="20" y2="20"/><line x1="12" x2="3" y1="20" y2="20"/><line x1="14" x2="14" y1="2" y2="6"/><line x1="8" x2="8" y1="10" y2="14"/><line x1="16" x2="16" y1="18" y2="22"/></svg>',
  zap: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/></svg>',
  scan: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/><circle cx="12" cy="12" r="3"/><path d="m16 16-1.9-1.9"/></svg>',
  arrow: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>',
};

const STATUS_LABEL = {
  online: 'AmneziaWG активен',
  installing: 'Идёт установка',
  offline: 'Недоступна',
  error: 'Ошибка',
  pending: 'Ожидает установки',
  uninstalled: 'Не установлена',
};

const STATUS_CLASS = {
  online: 'bg-ok-soft text-ok',
  installing: 'bg-warn-soft text-warn',
  offline: 'bg-bad-soft text-bad',
  error: 'bg-bad-soft text-bad',
  pending: 'bg-soft text-muted',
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
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'amneziawg')}`;
}

function apiFetch(ctx, path, init = {}) {
  return ctx.apiFetch(`${pluginBase(ctx)}${path}`, init);
}

async function upgradeNodeToAwg3(ctx, id) {
  return ctx.apiFetch(`/api/servers/${id}/upgrade-protocol`, { method: 'POST' });
}

function allServers(ctx) {
  const list = typeof ctx.getServers === 'function' ? ctx.getServers() : ctx.servers;
  return Array.isArray(list) ? list : [];
}

function isAwgServer(server) {
  return server?.protocol !== null && (server?.protocol || 'awg') === 'awg';
}

function endpointHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

function statusMeta(status) {
  return {
    label: STATUS_LABEL[status] || String(status || 'неизвестно'),
    className: STATUS_CLASS[status] || 'bg-soft text-muted',
  };
}

function versionMeta(value) {
  const version = String(value ?? '').trim();
  if (version.startsWith('3')) return { label: `AWG ${version}`, className: 'bg-brand text-on-accent' };
  if (version) return { label: `AWG ${version}`, className: 'bg-soft text-muted' };
  return null;
}

function junkRange(node) {
  const jmin = node.jmin ?? '—';
  const jmax = node.jmax ?? '—';
  return `${jmin}–${jmax}`;
}

function sValues(node) {
  return [node.s1, node.s2, node.s3, node.s4].filter((v) => v !== null && v !== undefined).join(' / ') || '—';
}

function hValues(node) {
  return [node.h1, node.h2, node.h3, node.h4].filter((v) => v !== null && v !== undefined).join(' / ') || '—';
}

function safeHttpUrl(value) {
  try {
    const parsed = new URL(String(value ?? ''));
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : '';
  } catch {
    return '';
  }
}

function renderClientCard(client) {
  const href = safeHttpUrl(client.url);
  const title = href
    ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer" class="text-xs font-semibold text-ink hover:text-brand hover:underline">${esc(client.name)}</a>`
    : `<span class="text-xs font-semibold text-ink">${esc(client.name)}</span>`;
  return `<div class="border-t border-line py-3 min-w-0 break-words">
    <div class="flex flex-wrap items-center gap-2">
      ${title}
      <span class="text-xs text-faint">${esc((client.platforms || []).map((p) => PLATFORM_LABEL[p] || p).join(' · '))}</span>
    </div>
    ${client.awg3 ? `<p class="mt-1 text-xs text-muted">AWG 3.x: ${esc(client.awg3)}</p>` : ''}
    ${client.note ? `<p class="mt-1 text-xs text-muted">${esc(client.note)}</p>` : ''}
    ${client.link ? `<p class="mt-1 text-xs text-faint">${esc(client.link)}</p>` : ''}
  </div>`;
}

function renderClientGuide(clients, unsupported, updatedAt) {
  if (!clients.length && !unsupported.length) return '';
  const subClients = clients.filter((c) => c.mode !== 'manual');
  const manualClients = clients.filter((c) => c.mode === 'manual');
  return `<section class="bg-card border border-line rounded-2xl p-4 space-y-4" aria-label="Поддерживаемые клиенты">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="flex items-center gap-2">
        ${icon('shield', 'w-4 h-4 text-brand flex-shrink-0')}
        <h3 class="text-sm font-semibold text-ink">Поддерживаемые клиенты</h3>
      </div>
      ${updatedAt ? `<span class="text-xs text-faint">Обновлено: ${esc(updatedAt)}</span>` : ''}
    </div>
    ${subClients.length ? `<div class="space-y-2">
      <div class="text-xs font-semibold text-muted">По ссылке подписки (автообновление)</div>
      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2">
        ${subClients.map(renderClientCard).join('')}
      </div>
    </div>` : ''}
    ${manualClients.length ? `<div class="space-y-2">
      <div class="text-xs font-semibold text-muted">Вручную (.conf или QR-код клиента)</div>
      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2">
        ${manualClients.map(renderClientCard).join('')}
      </div>
    </div>` : ''}
    ${unsupported.length ? `<div class="space-y-1.5 border-t border-line pt-3">
      <div class="text-xs font-semibold text-muted">Не подходят для AmneziaWG</div>
      <div class="flex flex-wrap gap-1.5">
        ${unsupported.map((item) => `<span class="rounded-lg border border-line bg-paper px-2.5 py-1 text-xs text-muted"><span class="font-semibold text-ink">${esc(item.name)}</span> — ${esc(item.reason)}</span>`).join('')}
      </div>
    </div>` : ''}
  </section>`;
}

function renderObfuscationGrid(node) {
  const item = (label, value) => `<div class="min-w-0 py-2">
    <div class="text-xs text-faint">${esc(label)}</div>
    <div class="mt-1 break-all font-mono text-xs text-ink">${esc(value ?? '—')}</div>
  </div>`;
  return `<div class="grid grid-cols-2 gap-2 md:grid-cols-4">
    ${item('Jc', node.jc)}
    ${item('Jmin–Jmax', junkRange(node))}
    ${item('S1–S4', sValues(node))}
    ${item('H1–H4', hValues(node))}
  </div>`;
}

export function mount(container, ctx) {
  let destroyed = false;
  let section = 'nodes';
  let apiNodes = new Map();
  let clients = [];
  let unsupportedClients = [];
  let guideUpdatedAt = '';
  let loadError = '';
  let guideError = '';
  let lastFingerprint = null;
  const busy = new Map();
  const extraDrafts = new Map();
  const diagnostics = new Map();
  const diagnosticErrors = new Map();
  const massExcluded = new Set();
  let massUpgrade = null;

  function mergedNodes() {
    const hasLiveServers = typeof ctx.getServers === 'function' || Array.isArray(ctx.servers);
    const liveAwg = allServers(ctx).filter(isAwgServer);
    const byId = new Map();
    if (!hasLiveServers) {
      for (const row of apiNodes.values()) byId.set(Number(row.id), { ...row });
    } else {
      for (const server of liveAwg) {
        const id = Number(server.id);
        const previous = apiNodes.get(id) || {};
        byId.set(id, {
          ...previous,
          ...server,
          port: server.awg_port ?? previous.port,
          last_error: server.last_error ?? previous.last_error,
          remote_panel_id: server.remote_panel_id ?? previous.remote_panel_id,
        });
      }
    }
    return [...byId.values()].sort((a, b) => Number(b.id === ctx.focusServerId) - Number(a.id === ctx.focusServerId) || Number(a.id) - Number(b.id));
  }

  function rawServerById(id) {
    return allServers(ctx).find((s) => Number(s.id) === id) || null;
  }

  function legacyUpgradeNodes(nodes = mergedNodes()) {
    return nodes.filter((node) => !node.remote_panel_id && node.status === 'online' && Number(node.awg_version) === 1);
  }

  function selectedLegacyUpgradeNodes(nodes = mergedNodes()) {
    const targets = legacyUpgradeNodes(nodes);
    const targetIds = new Set(targets.map((node) => Number(node.id)));
    for (const id of [...massExcluded]) {
      if (!targetIds.has(id)) massExcluded.delete(id);
    }
    return targets.filter((node) => !massExcluded.has(Number(node.id)));
  }

  function handshakeAgeText(seconds) {
    if (!Number.isFinite(seconds)) return '—';
    if (seconds < 60) return `${seconds} с назад`;
    return `${Math.floor(seconds / 60)} мин назад`;
  }

  function handshakeStatusMeta(status) {
    return {
      ok: { label: 'Рукопожатия в норме', className: 'text-ok' },
      partial: { label: 'Часть пиров без свежего handshake', className: 'text-warn' },
      no_handshakes: { label: 'Нет свежих рукопожатий', className: 'text-warn' },
      no_peers: { label: 'Пиры не настроены', className: 'text-muted' },
    }[status] || { label: 'Статус handshake неизвестен', className: 'text-muted' };
  }

  function fingerprint() {
    return JSON.stringify(allServers(ctx).filter(isAwgServer).map((s) => [
      s.id,
      s.name,
      s.host,
      s.awg_port,
      s.subnet,
      s.status,
      s.awg_version,
      s.latest_awg_version,
      s.jc,
      s.jmin,
      s.jmax,
      s.s1,
      s.s2,
      s.s3,
      s.s4,
      s.h1,
      s.h2,
      s.h3,
      s.h4,
      s.needs_apply,
      s.needs_sync,
      s.last_error,
      s.remote_panel_id,
      s.extra_ports,
      s.extra_ports_active,
      s.extra_ports_error,
      s.node_awg_go,
      s.node_awg_tools,
      s.node_info_at,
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
      ctx.toast?.('Пиры успешно синхронизированы на сервере', 'success');
    });
  }

  async function handleApply(node) {
    await runServerAction(Number(node.id), 'apply', async () => {
      const res = await ctx.apiFetch(`/api/servers/${node.id}/apply`, { method: 'POST' });
      if (res?.success === false) throw new Error(res.error || 'Ошибка применения параметров');
      ctx.toast?.('Параметры применены, AmneziaWG перезапущен', 'success');
    });
  }

  async function handleScan(node) {
    await runServerAction(Number(node.id), 'scan', async () => {
      const res = await ctx.apiFetch(`/api/servers/${node.id}/scan`, { method: 'POST' });
      await ctx.alert?.(res?.message || 'Сканирование завершено', 'Результат сканирования');
    });
  }

  async function handleDiagnostics(node) {
    const id = Number(node.id);
    if (busy.has(id)) return;
    busy.set(id, 'diagnostics');
    diagnosticErrors.delete(id);
    render();
    try {
      const data = await apiFetch(ctx, `/nodes/${id}/diagnostics`);
      if (destroyed) return;
      diagnostics.set(id, data);
      ctx.toast?.('Диагностика AmneziaWG обновлена', 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось выполнить диагностику';
        diagnosticErrors.set(id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(id);
        render();
      }
    }
  }

  async function handleMassUpgrade() {
    const targets = selectedLegacyUpgradeNodes();
    if (ctx.readOnly || massUpgrade?.status === 'running') return;
    if (targets.length === 0) {
      ctx.toast?.('Выберите хотя бы одну ноду AmneziaWG 1.x', 'error');
      return;
    }
    const names = targets.map((node) => `«${node.name}»`).join(', ');
    const ok = await ctx.confirm?.({
      title: 'Перевести ноды AmneziaWG 1.x на 3.x?',
      message: `Будут последовательно обновлены ноды: ${names}. После перехода старые конфиги AmneziaWG 1.x перестанут подключаться: все пользователи должны обновить подписку или конфигурацию в клиенте.`,
      confirmLabel: 'Перевести все',
    });
    if (!ok) return;

    const results = [];
    massUpgrade = {
      status: 'running',
      total: targets.length,
      done: 0,
      current: '',
      results,
      summary: '',
    };
    render();

    for (let index = 0; index < targets.length; index += 1) {
      const node = targets[index];
      massUpgrade = { ...massUpgrade, current: node.name };
      render();
      try {
        const res = await upgradeNodeToAwg3(ctx, node.id);
        if (res?.success === false) throw new Error(res.error || 'Ошибка перехода на AmneziaWG 3.x');
        results.push({ id: node.id, name: node.name, ok: true });
      } catch (err) {
        results.push({
          id: node.id,
          name: node.name,
          ok: false,
          error: err instanceof Error ? err.message : 'Ошибка перехода на AmneziaWG 3.x',
        });
      }
      massUpgrade = { ...massUpgrade, done: index + 1, results: [...results] };
      render();
    }

    const failed = results.filter((item) => !item.ok).length;
    const success = results.length - failed;
    const summary = failed === 0
      ? `Все ноды переведены на AmneziaWG 3.x (${success}/${results.length}). Пользователям нужно обновить конфиги или подписки.`
      : `Переход завершён: успешно ${success}, с ошибкой ${failed}. Проверьте затронутые ноды и обновите конфиги пользователей.`;
    massUpgrade = { ...massUpgrade, status: 'done', current: '', summary };
    ctx.onChanged?.();
    ctx.toast?.(summary, failed === 0 ? 'success' : 'error');
    render();
  }

  async function handleUpgrade(node) {
    const targetVer = node.latest_awg_version || 3;
    const ok = await ctx.confirm?.({
      title: `Перейти на AmneziaWG ${targetVer}.x?`,
      message: `Нода «${node.name}»: будут сгенерированы параметры актуальной версии, AmneziaWG переустановлен с последним образом (клиенты сохраняются). Все пользователи должны обновить подписку или конфигурацию.`,
      confirmLabel: 'Обновить',
    });
    if (!ok) return;
    await runServerAction(Number(node.id), 'upgrade', async () => {
      const res = await ctx.apiFetch(`/api/servers/${node.id}/upgrade-protocol`, { method: 'POST' });
      if (res?.success === false) throw new Error(res.error || 'Ошибка переустановки');
      ctx.toast?.('Сервер переведён на актуальную версию AmneziaWG', 'success');
    });
  }

  async function saveExtraPorts(node) {
    const id = Number(node.id);
    const raw = extraDrafts.get(id) ?? '';
    const list = raw.split(/[\s,;]+/).filter(Boolean);
    if (list.some((item) => !/^\d{1,5}$/.test(item))) {
      ctx.toast?.('Порты — числа через запятую, например: 443, 53', 'error');
      return;
    }
    await runServerAction(id, 'extra-ports', async () => {
      await ctx.apiFetch(`/api/servers/${id}/extra-ports`, {
        method: 'PUT',
        body: JSON.stringify({ ports: list.map(Number) }),
      });
      extraDrafts.delete(id);
      ctx.toast?.('Запасные порты сохранены', 'success');
    });
  }

  function renderExtraPorts(node) {
    const id = Number(node.id);
    if (node.remote_panel_id) return '';
    const ports = Array.isArray(node.extra_ports) ? node.extra_ports : [];
    const active = Array.isArray(node.extra_ports_active) ? node.extra_ports_active : [];
    const editing = extraDrafts.has(id);
    const action = busy.get(id);

    if (!editing || ctx.readOnly) {
      return `<div class="flex flex-wrap items-center gap-2 text-xs">
        <span class="text-muted">Запасные порты:</span>
        ${ports.length === 0 ? '<span class="text-ink">нет</span>' : ports.map((p) => `<span class="font-mono px-2 py-0.5 rounded-lg border border-line ${active.includes(p) ? 'bg-ok-soft text-ok' : 'bg-warn-soft text-warn'}">${esc(p)}/udp</span>`).join('')}
        ${node.extra_ports_error ? `<span class="text-bad">${esc(node.extra_ports_error)}</span>` : ''}
        ${!ctx.readOnly ? `<button type="button" data-edit-extra="${id}" class="min-h-10 text-brand hover:underline">Изменить</button>` : ''}
      </div>`;
    }

    return `<div class="space-y-2 rounded-lg border border-line bg-paper p-2.5 text-xs">
      <div class="text-muted">Запасные UDP-порты (до 4, через запятую)</div>
      <div class="flex flex-wrap items-center gap-2">
        <input type="text" data-extra-input="${id}" value="${esc(extraDrafts.get(id) ?? '')}" placeholder="443, 53" ${action ? 'disabled' : ''} aria-label="Запасные UDP-порты для ${esc(node.name)}" class="min-h-10 min-w-0 max-w-full w-44 rounded-lg border border-line bg-card px-2.5 py-1.5 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        <button type="button" data-save-extra="${id}" ${action ? 'disabled' : ''} class="min-h-10 rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-on-accent btn-press disabled:opacity-50">${action === 'extra-ports' ? 'Применение…' : 'Сохранить'}</button>
        <button type="button" data-cancel-extra="${id}" class="min-h-10 text-xs text-muted hover:text-ink">Отмена</button>
      </div>
    </div>`;
  }

  function diagnosticsTime(value) {
    const time = Date.parse(value || '');
    return Number.isFinite(time) ? new Date(time).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' }) : '';
  }

  function renderDiagnostics(node) {
    const id = Number(node.id);
    const data = diagnostics.get(id);
    const error = diagnosticErrors.get(id);
    if (!data && !error) return '';
    if (!data) return `<p role="alert" class="rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad break-all">${esc(error)}</p>`;

    const peers = data.peers;
    const mtu = data.mtu || {};
    const handshake = handshakeStatusMeta(data.handshake_status);
    const item = (label, value) => `<div class="min-w-0 py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="mt-1 break-all font-mono text-xs text-ink">${esc(value ?? '—')}</div>
    </div>`;
    const warnings = Array.isArray(data.warnings) ? data.warnings : [];
    const checkedAt = diagnosticsTime(data.checked_at);

    return `<div class="space-y-2 rounded-lg border border-line bg-paper p-2.5 text-xs">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="font-semibold text-ink">Диагностика AmneziaWG</div>
        ${checkedAt ? `<div class="text-faint">обновлено в ${esc(checkedAt)}</div>` : ''}
      </div>
      <div class="grid grid-cols-2 gap-2 md:grid-cols-4">
        ${item('Активные пиры', peers ? `${peers.active}/${peers.total}` : '—')}
        ${item('Последний handshake', peers ? handshakeAgeText(peers.latest_handshake_age_sec) : '—')}
        ${item('Текущий MTU', mtu.current ?? '—')}
        ${item('Рекомендованный MTU', mtu.recommended ?? '—')}
      </div>
      <div class="${handshake.className}">${esc(handshake.label)}${peers && peers.total > 0 ? ` · свежие (<3 мин): ${esc(peers.active)} из ${esc(peers.total)}` : ''}</div>
      <div class="text-muted">${esc(mtu.recommendation || '')}</div>
      <div class="text-faint">Контейнер <span class="font-mono text-muted">${esc(data.container?.name || '—')}</span> · интерфейс <span class="font-mono text-muted">${esc(data.container?.iface || '—')}</span> · утилита <span class="font-mono text-muted">${esc(data.container?.awg_tool || '—')}</span></div>
      ${warnings.map((warning) => `<div class="text-warn break-all">${esc(warning)}</div>`).join('')}
      ${error ? `<div class="text-bad break-all">${esc(error)}</div>` : ''}
    </div>`;
  }

  function renderMassUpgrade(nodes) {
    const targets = legacyUpgradeNodes(nodes);
    const selectedTargets = selectedLegacyUpgradeNodes(nodes);
    if (targets.length === 0 && !massUpgrade) return '';
    const running = massUpgrade?.status === 'running';
    const failedResults = (massUpgrade?.results || []).filter((item) => !item.ok);
    const warn = massUpgrade?.status === 'done' && failedResults.length > 0;
    const total = massUpgrade?.total || selectedTargets.length;
    const done = massUpgrade?.done || 0;
    const stateText = running
      ? `Выполняется ${done + 1} из ${total}${massUpgrade?.current ? `: «${massUpgrade.current}»` : ''}`
      : massUpgrade?.summary || `Найдены локальные онлайн-ноды AmneziaWG 1.x: ${targets.length}. Выбрано для перехода: ${selectedTargets.length}. После перехода клиенты должны обновить конфиги или подписки.`;
    const targetButtons = targets.map((node) => {
      const id = Number(node.id);
      const selected = !massExcluded.has(id);
      return `<button type="button" data-mass-toggle="${id}" aria-pressed="${selected}" ${running ? 'disabled' : ''} class="min-h-10 rounded-lg px-2.5 py-1 text-xs font-semibold ${selected ? 'bg-brand text-on-accent' : 'bg-soft text-muted'} disabled:opacity-50">${esc(node.name)}</button>`;
    }).join('');

    return `<div class="mb-3 rounded-lg border border-line ${warn ? 'bg-warn-soft text-warn' : 'bg-info-soft text-info'} px-3 py-2 text-xs">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span>${esc(stateText)}</span>
        ${targets.length > 0 && !ctx.readOnly ? `<button type="button" data-mass-upgrade ${running || selectedTargets.length === 0 ? 'disabled' : ''} class="min-h-10 rounded-lg border border-line px-2.5 py-1 font-semibold ${warn ? 'text-warn' : 'text-info'} disabled:opacity-50">${running ? 'Переход…' : `Перевести ноды 1.x на 3.x (${selectedTargets.length})`}</button>` : ''}
        ${massUpgrade?.status === 'done' && targets.length === 0 ? `<button type="button" data-dismiss-mass class="text-xs text-muted hover:text-ink">Скрыть</button>` : ''}
      </div>
      ${targets.length > 0 && !ctx.readOnly ? `<div class="mt-1 flex flex-wrap items-center gap-1.5">${targetButtons}</div>` : ''}
      ${failedResults.length > 0 ? `<div class="mt-1">${failedResults.map((item) => `<div class="break-all">«${esc(item.name)}»: ${esc(item.error)}</div>`).join('')}</div>` : ''}
    </div>`;
  }

  function renderNode(node) {
    const id = Number(node.id);
    const meta = statusMeta(node.status);
    const version = versionMeta(node.awg_version);
    const remote = Boolean(node.remote_panel_id);
    const installed = node.status !== 'uninstalled';
    const action = busy.get(id) || null;
    const needsUpgrade = !remote && node.latest_awg_version && Number(node.awg_version) < Number(node.latest_awg_version);

    return `<article class="min-w-0 border-t border-line py-4 space-y-3 text-xs" aria-label="AmneziaWG-нода ${esc(node.name)}">
      <div class="flex flex-wrap items-start justify-between gap-2">
        <div class="min-w-0">
          <button type="button" data-guest-ok data-open-server="${id}" class="block max-w-full text-left break-all text-base font-semibold text-ink hover:text-brand">${esc(node.name)}</button>
          <div class="mt-0.5 break-all font-mono text-xs text-faint">${esc(endpointHost(node.host))}:${esc(node.port ?? node.awg_port ?? '—')}/udp${node.subnet ? ` · ${esc(node.subnet)}` : ''}</div>
        </div>
        <div class="flex flex-wrap items-center gap-1.5">
          <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${meta.className}">${esc(meta.label)}</span>
          ${version ? `<span class="rounded-full px-2.5 py-1 text-xs font-semibold ${version.className}">${esc(version.label)}</span>` : ''}
          ${remote ? '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Партнёр</span>' : ''}
        </div>
      </div>


      ${(node.needs_apply || node.needs_sync) && installed ? `<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">
        <span>${node.needs_apply ? 'Параметры обфускации изменены, но ещё не применены.' : 'Изменения пиров ожидают синхронизации.'}</span>
        ${node.needs_apply && !ctx.readOnly && !remote ? `<button type="button" data-apply="${id}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1 rounded-lg border border-line px-2.5 py-1 font-semibold text-warn disabled:opacity-50">
          ${icon('zap', 'h-3.5 w-3.5')}
          ${action === 'apply' ? 'Применение…' : 'Применить сейчас'}
        </button>` : ''}
      </div>` : ''}

      ${needsUpgrade && !ctx.readOnly ? `<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-info-soft px-3 py-2 text-xs text-info">
        <span>Доступен переход на AmneziaWG ${esc(node.latest_awg_version)}.x</span>
        <button type="button" data-upgrade="${id}" ${action ? 'disabled' : ''} class="min-h-10 rounded-lg border border-line px-2.5 py-1 font-semibold text-info disabled:opacity-50">${action === 'upgrade' ? 'Обновление…' : `Перейти на ${esc(node.latest_awg_version)}.x`}</button>
      </div>` : ''}

      ${renderDiagnostics(node)}
      ${node.extra_ports_error ? `<p class="text-bad break-all">Запасные порты · ${esc(node.extra_ports_error)}</p>` : ''}
      ${!remote && installed && node.node_info_at ? `<div class="text-xs text-faint">
        ПО ноды: <span class="font-mono text-muted">amneziawg-go ${esc(node.node_awg_go || '—')}</span>${node.node_awg_tools ? ` · <span class="font-mono text-muted">${esc(node.node_awg_tools)}</span>` : ''}
      </div>` : ''}

      ${node.last_error ? `<p role="alert" class="rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad break-all">${esc(node.last_error)}</p>` : ''}

      <div class="min-w-0">
        ${ctx.readOnly ? disclosure(container, 'params-' + id, 'Обфускация', renderObfuscationGrid(node)) : `<div class="grid grid-cols-2 sm:flex flex-wrap items-center gap-2">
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
          ${disclosure(container, 'params-' + id, 'Обфускация', renderObfuscationGrid(node))}
          ${!remote ? disclosure(container, 'actions-' + id, 'Обслуживание', `
            <div class="flex flex-wrap gap-2">
              ${!remote && installed ? `<button type="button" data-diagnostics="${id}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center justify-center gap-1 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
                ${icon('scan', 'h-3.5 w-3.5')}
                ${action === 'diagnostics' ? 'Диагностика…' : 'Диагностика'}
              </button>` : ''}
              ${!remote && (node.status === 'uninstalled' || node.status === 'error') ? `<button type="button" data-scan="${id}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center justify-center gap-1 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
                ${icon('scan', 'h-3.5 w-3.5')}
                ${action === 'scan' ? 'Сканирование…' : 'Сканировать'}
              </button>` : ''}
              ${!remote && installed ? `<button type="button" data-install="${id}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center justify-center gap-1 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
                Переустановить
              </button>` : ''}
            </div>
          `) : ''}
        </div>`}
      </div>
    </article>`;
  }

  function renderPorts(node) {
    return `<article class="grid grid-cols-1 sm:grid-cols-2 items-center gap-2 py-4 border-t border-line">
      <div class="min-w-0">
        <button type="button" class="text-left text-sm font-semibold text-ink break-all hover:text-brand" data-guest-ok data-open-server="${Number(node.id)}">${esc(node.name)}</button>
        <p class="mt-1 text-xs text-muted">Основной порт <span class="font-mono text-ink">${esc(node.port ?? node.awg_port ?? '—')}/udp</span></p>
      </div>
      ${renderExtraPorts(node)}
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
          <h3 class="text-sm font-semibold text-ink">AmneziaWG-нод пока нет</h3>
          <p class="mx-auto max-w-md text-xs text-muted">Подключите Linux-сервер в разделе «Серверы», затем вернитесь сюда для установки AmneziaWG.</p>
        </div>
        <div class="mt-4">${disclosure(container, 'clients', 'Совместимые приложения', renderClientGuide(clients, unsupportedClients, guideUpdatedAt))}</div>
        ${guideError ? `<p role="alert" class="mt-4 text-xs text-warn">${esc(guideError)}</p>` : ''}`;
      return;
    }

    const local = nodes.filter(node => !node.remote_panel_id);
    const legacy = legacyUpgradeNodes(nodes);
    const updates = !ctx.readOnly && (legacy.length || massUpgrade);
    if (section === 'upgrade' && !updates) section = 'nodes';
    const sections = [
      ['nodes', 'Туннели', nodes.length],
      ['ports', 'UDP-порты', local.length],
      ...(updates ? [['upgrade', 'Переход на 3.x', legacy.length]] : []),
      ['apps', 'Приложения'],
    ];
    const summary = section === 'ports' ? 'Запасные порты' : section === 'upgrade' ? 'Обновление AmneziaWG' : 'Туннели AmneziaWG';
    const subtitle = section === 'ports' ? 'До четырёх дополнительных портов на локальную ноду.'
      : section === 'upgrade' ? 'Выберите ноды для обновления.'
      : `В сети ${nodes.filter(node => node.status === 'online').length} из ${nodes.length}`;
    const list = section === 'ports' ? local : nodes;
    const content = section === 'upgrade' ? renderMassUpgrade(nodes)
      : list.length ? `<div role="list" aria-label="${summary}">${list.map(node => `<div role="listitem">${section === 'ports' ? renderPorts(node) : renderNode(node)}</div>`).join('')}</div>`
      : '<p class="py-4 text-sm text-muted">У партнёрских нод порты настраиваются на исходной панели.</p>';
    const navigation = sections.map(([key, title, count]) => `<button type="button" data-guest-ok data-vpn-view="${key}" aria-pressed="${section === key}"
      class="min-h-10 inline-flex items-center justify-center gap-2 px-3 rounded-lg text-xs font-semibold btn-press ${section === key ? 'bg-brand-soft text-brand' : 'text-muted hover:text-ink'}">
      ${title}${count == null ? '' : `<span class="font-mono">${esc(count)}</span>`}
    </button>`).join('');
    container.innerHTML = `
      ${loadError ? `<p role="alert" class="mb-3 text-xs text-bad">${esc(loadError)}</p>` : ''}
      <nav class="grid grid-cols-2 sm:flex flex-wrap gap-1 mb-3" aria-label="Разделы AmneziaWG">${navigation}</nav>
      ${section === 'apps' ? (renderClientGuide(clients, unsupportedClients, guideUpdatedAt) || (guideError ? '' : '<p class="text-sm text-muted">Список приложений пока недоступен.</p>')) :
      `<section class="min-w-0 rounded-2xl border border-line bg-card px-4">
        <header class="flex flex-wrap items-center justify-between gap-2 py-4">
          <h3 class="font-semibold text-base text-ink">${summary}</h3>
          ${subtitle ? `<span class="text-xs text-muted">${subtitle}</span>` : ''}
        </header>

        ${content}
      </section>`}
      ${guideError && section === 'apps' ? `<p role="alert" class="mt-4 text-xs text-warn">${esc(guideError)}</p>` : ''}`;

    container.querySelectorAll('details[data-panel]').forEach((panel) => {
      const resize = () => panel.classList.toggle('col-span-2', panel.open);
      resize();
      panel.addEventListener('toggle', resize);
    });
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
    container.querySelectorAll('[data-scan]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const n = mergedNodes().find((i) => Number(i.id) === Number(btn.getAttribute('data-scan')));
        if (n) void handleScan(n);
      });
    });
    container.querySelectorAll('[data-diagnostics]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const n = mergedNodes().find((i) => Number(i.id) === Number(btn.getAttribute('data-diagnostics')));
        if (n) void handleDiagnostics(n);
      });
    });
    container.querySelectorAll('[data-mass-upgrade]').forEach((btn) => {
      btn.addEventListener('click', () => void handleMassUpgrade());
    });
    container.querySelectorAll('[data-mass-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (massUpgrade?.status === 'running') return;
        const id = Number(btn.getAttribute('data-mass-toggle'));
        if (massExcluded.has(id)) massExcluded.delete(id);
        else massExcluded.add(id);
        render();
      });
    });
    container.querySelectorAll('[data-dismiss-mass]').forEach((btn) => {
      btn.addEventListener('click', () => {
        massUpgrade = null;
        render();
      });
    });
    container.querySelectorAll('[data-upgrade]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const n = mergedNodes().find((i) => Number(i.id) === Number(btn.getAttribute('data-upgrade')));
        if (n) void handleUpgrade(n);
      });
    });
    container.querySelectorAll('[data-edit-extra]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = Number(btn.getAttribute('data-edit-extra'));
        const n = mergedNodes().find((i) => Number(i.id) === id);
        extraDrafts.set(id, (n?.extra_ports || []).join(', '));
        render();
      });
    });
    container.querySelectorAll('[data-extra-input]').forEach((input) => {
      input.addEventListener('input', () => {
        extraDrafts.set(Number(input.getAttribute('data-extra-input')), input.value);
      });
    });
    container.querySelectorAll('[data-save-extra]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const n = mergedNodes().find((i) => Number(i.id) === Number(btn.getAttribute('data-save-extra')));
        if (n) void saveExtraPorts(n);
      });
    });
    container.querySelectorAll('[data-cancel-extra]').forEach((btn) => {
      btn.addEventListener('click', () => {
        extraDrafts.delete(Number(btn.getAttribute('data-cancel-extra')));
        render();
      });
    });
  }

  async function loadNodes() {
    try {
      const data = await apiFetch(ctx, '/nodes');
      if (destroyed) return;
      apiNodes = new Map((data.nodes || []).map((row) => [Number(row.id), row]));
      loadError = '';
    } catch (err) {
      if (!destroyed) loadError = err instanceof Error ? err.message : 'Не удалось загрузить список AmneziaWG-нод';
    } finally {
      if (!destroyed) render();
    }
  }

  async function loadGuide() {
    try {
      const data = await apiFetch(ctx, '/clients-guide');
      if (destroyed) return;
      clients = Array.isArray(data.clients) ? data.clients : [];
      unsupportedClients = Array.isArray(data.unsupported) ? data.unsupported : [];
      guideUpdatedAt = typeof data.updated_at === 'string' ? data.updated_at : '';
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
  const timer = setInterval(() => {
    if (!destroyed && fingerprint() !== lastFingerprint) render();
  }, 2000);

  return () => {
    destroyed = true;
    clearInterval(timer);
  };
}
