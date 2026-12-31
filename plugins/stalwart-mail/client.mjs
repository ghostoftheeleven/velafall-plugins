/**
 * Stalwart Mail — самодостаточный клиентский ESM-модуль плагина для Velafall Panel Runtime v2.
 * Все запросы выполняются только в API плагина /api/p/stalwart-mail.
 */

const DEFAULT_ADMIN_PORT = 8085;
const DEFAULT_WEBMAIL_PORT = 8086;

const STATUS_LABEL = {
  running: 'Работает',
  stopped: 'Остановлен',
  partial: 'Запущен не полностью',
  not_installed: 'Не установлен',
};

const STATUS_CLASS = {
  running: 'bg-ok-soft text-ok',
  stopped: 'bg-warn-soft text-warn',
  partial: 'bg-warn-soft text-warn',
  not_installed: 'bg-soft text-muted',
};

const S3_PRESETS = {
  custom: { label: 'Другой S3', endpoint: '', region: 'us-east-1' },
  r2: { label: 'Cloudflare R2', endpoint: 'https://ACCOUNT_ID.r2.cloudflarestorage.com', region: 'auto' },
  b2: { label: 'Backblaze B2', endpoint: 'https://s3.us-west-004.backblazeb2.com', region: 'us-west-004' },
  minio: { label: 'MinIO', endpoint: 'http://minio.local:9000', region: 'us-east-1' },
  yandex: { label: 'Yandex S3', endpoint: 'https://storage.yandexcloud.net', region: 'ru-central1' },
};

const ICONS = {
  mail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  rotate: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/></svg>',
  pencil: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/></svg>',
  external: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
  globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>',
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
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'stalwart-mail')}`;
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

async function copyValue(ctx, label, value) {
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    ctx.toast?.(`${label}: скопировано`, 'success');
  } catch {
    ctx.toast?.('Не удалось скопировать в буфер обмена', 'error');
  }
}

function renderPort25Banner(report) {
  if (!report) return '';
  if (report.outbound_25_open) {
    return `<div class="rounded-lg border border-line bg-ok-soft px-3 py-2 text-xs text-ok">
      Исходящий порт 25 открыт (подключение к <span class="font-mono">${esc(report.tested_host || 'MX')}</span> успешно). Нода готова к отправке почты.
    </div>`;
  }
  return `<div class="rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">
    Исходящий порт 25 заблокирован у VPS-провайдера. Входящие письма и клиентская отправка (465/587) будут работать, но для доставки наружу попросите поддержку хостера открыть порт 25 (или настройте SMTP Relay в Stalwart).
  </div>`;
}

function renderDnsReport(report) {
  if (!report) return '';
  const items = [
    ['A / AAAA', report.a],
    ['MX', report.mx],
    ['SPF', report.spf],
    ['DMARC', report.dmarc],
    ['DKIM', report.dkim],
    ['PTR (rDNS)', report.ptr],
  ];
  return `<div class="min-w-0 space-y-3">
    <div class="text-xs font-semibold text-ink">Проверка DNS для <span class="font-mono">${esc(report.domain)}</span></div>
    <div class="flex flex-wrap gap-1.5">
      ${items.map(([label, item]) => `<span class="rounded-full px-2.5 py-1 text-xs font-semibold ${item?.ok ? 'bg-ok-soft text-ok' : 'bg-warn-soft text-warn'}">${esc(label)}: ${item?.ok ? 'OK' : 'не найдено'}</span>`).join('')}
    </div>
    ${report.dkim?.error ? `<div class="text-xs text-muted">DKIM из Stalwart: ${esc(report.dkim.error)}</div>` : ''}
  </div>`;
}

function renderDnsTable(records, makeCopyBtn, dkimRecords = []) {
  const baseRecords = Array.isArray(records) ? records : [];
  const dkim = Array.isArray(dkimRecords) ? dkimRecords : [];
  if (baseRecords.length === 0 && dkim.length === 0) return '';
  const renderRecord = (rec, extraNote = '') => `<div class="rounded-lg border border-line bg-card px-2.5 py-2 space-y-1">
    <div class="flex items-center justify-between gap-2">
      <div class="flex items-center gap-2 min-w-0">
        <span class="rounded bg-soft px-1.5 py-0.5 font-mono text-xs font-semibold text-ink">${esc(rec.type)}</span>
        <code class="truncate font-mono text-xs text-muted">${esc(rec.name)}</code>
      </div>
      ${makeCopyBtn(`${rec.type} ${rec.name}`, rec.value)}
    </div>
    <code class="block break-all font-mono text-xs text-ink">${esc(rec.value)}</code>
    <div class="text-xs text-faint">${esc(extraNote || rec.note)}</div>
  </div>`;
  return `<details class="rounded-lg border border-line bg-paper px-3 py-2">
    <summary class="cursor-pointer select-none text-xs font-semibold text-ink">DNS-записи для домена (${baseRecords.length + dkim.length})</summary>
    <div class="mt-2 space-y-2">
      ${baseRecords.map((rec) => renderRecord(rec)).join('')}
      ${dkim.map((rec) => renderRecord(rec, `DKIM-подпись, полученная из Stalwart${rec.public_ok === true ? ' — уже опубликована в DNS' : rec.public_ok === false ? ' — в публичном DNS не найдена' : ''}`)).join('')}
      <p class="text-xs text-muted">
        DKIM-запись подтягивается из Stalwart при нажатии кнопки «DNS». Для автоматического сжатия вложений выберите <span class="font-mono">zstd</span> в <span class="font-mono">Settings → Email → Storage</span>; S3-бакет можно подключить мастером «S3-хранилище» ниже.
      </p>
    </div>
  </details>`;
}

export function mount(container, ctx) {
  let destroyed = false;
  const statuses = new Map();
  const overview = new Map();
  const busy = new Map();
  const errors = new Map();
  const passwords = new Map();
  const credDrafts = new Map();
  const port25Reports = new Map();
  const dnsReports = new Map();
  const drafts = new Map();
  const copyItems = new Map();
  let overviewError = '';
  let lastFingerprint = null;

  const localServers = () => allServers(ctx).filter((server) => !isRemote(server));

  function getDraft(serverId) {
    if (!drafts.has(serverId)) {
      const saved = overview.get(serverId);
      drafts.set(serverId, {
        mail_domain: '',
        mail_host: '',
        admin_port: String(DEFAULT_ADMIN_PORT),
        webmail_enabled: true,
        webmail_port: String(DEFAULT_WEBMAIL_PORT),
        web_expose: false,
        behind_caddy: Boolean(saved?.caddy_installed),
      });
    }
    return drafts.get(serverId);
  }

  function fingerprint() {
    return localServers().map((server) => [server.id, server.name, server.host, server.status])
      .map((parts) => JSON.stringify(parts)).join('|');
  }

  function savedEntry(server) {
    return overview.get(server.id) || null;
  }

  function isInstalled(server) {
    const state = statuses.get(server.id);
    if (state) return state.status !== 'not_installed';
    return Boolean(savedEntry(server)?.installed);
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
      statuses.set(server.id, value);
      overview.set(server.id, { ...value, installed: value.status !== 'not_installed' });
    } catch (err) {
      if (!destroyed) errors.set(server.id, err instanceof Error ? err.message : 'Ошибка проверки Stalwart Mail');
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function restartContainer(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'restart');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/restart`, { method: 'POST' });
      if (destroyed) return;
      statuses.set(server.id, value);
      overview.set(server.id, { ...value, installed: value.status !== 'not_installed' });
      ctx.toast?.(`Stalwart Mail перезапущен на «${server.name}»`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка перезапуска Stalwart Mail';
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

  async function checkPort25(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'port25');
    errors.delete(server.id);
    render();
    try {
      const report = await apiFetch(ctx, `/servers/${server.id}/check-port25`, { method: 'POST' });
      if (destroyed) return;
      port25Reports.set(server.id, report);
      ctx.toast?.(report.outbound_25_open ? 'Исходящий порт 25 открыт' : 'Исходящий порт 25 заблокирован хостером', report.outbound_25_open ? 'success' : 'error');
    } catch (err) {
      if (!destroyed) errors.set(server.id, err instanceof Error ? err.message : 'Ошибка проверки порта 25');
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function checkDns(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'dns');
    errors.delete(server.id);
    render();
    try {
      const report = await apiFetch(ctx, `/servers/${server.id}/dns-check`);
      if (destroyed) return;
      dnsReports.set(server.id, report);
    } catch (err) {
      if (!destroyed) errors.set(server.id, err instanceof Error ? err.message : 'Ошибка проверки DNS');
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function install(server, { behindCaddyOverride = undefined } = {}) {
    if (busy.has(server.id)) return;
    const state = statuses.get(server.id);
    const saved = savedEntry(server);
    const installed = isInstalled(server);
    const draft = getDraft(server.id);

    const nextBehindCaddy = behindCaddyOverride !== undefined
      ? Boolean(behindCaddyOverride)
      : installed
        ? (state ? Boolean(state.behind_caddy) : Boolean(saved?.behind_caddy))
        : Boolean(draft.behind_caddy);

    const payload = installed
      ? {
          mail_domain: state?.mail_domain || saved?.mail_domain,
          mail_host: state?.mail_host || saved?.mail_host,
          admin_port: state?.admin_port || saved?.admin_port || DEFAULT_ADMIN_PORT,
          webmail_enabled: state ? state.webmail_enabled : Boolean(saved?.webmail_enabled),
          webmail_port: state?.webmail_port || saved?.webmail_port || DEFAULT_WEBMAIL_PORT,
          web_bind_local: state ? Boolean(state.web_bind_local) : Boolean(saved?.web_bind_local),
          behind_caddy: nextBehindCaddy,
        }
      : {
          mail_domain: draft.mail_domain.trim(),
          mail_host: draft.mail_host.trim() || (draft.mail_domain.trim() ? `mail.${draft.mail_domain.trim()}` : ''),
          admin_port: Number(draft.admin_port),
          webmail_enabled: Boolean(draft.webmail_enabled),
          webmail_port: Number(draft.webmail_port),
          web_bind_local: !Boolean(draft.web_expose),
          behind_caddy: nextBehindCaddy,
        };

    if (!payload.mail_domain) {
      const msg = 'Укажите почтовый домен (например, company.com)';
      errors.set(server.id, msg);
      ctx.toast?.(msg, 'error');
      render();
      return;
    }

    if (installed) {
      const switchingMode = behindCaddyOverride !== undefined;
      const confirmed = await ctx.confirm?.(
        switchingMode
          ? {
              title: nextBehindCaddy ? 'Освободить порт 443 для Caddy?' : 'Вернуть порт 443 контейнеру Stalwart?',
              message: nextBehindCaddy
                ? 'Контейнер Stalwart будет пересоздан без привязки к порту 443. Почта, домены и ящики сохранятся. После этого можно установить Caddy — он автоматически выпустит сертификат для почтового домена, а Stalwart подтянет его для SMTP/IMAP.'
                : 'Контейнер Stalwart будет пересоздан с привязкой к порту 443 (порт 443 на ноде должен быть свободен).',
              confirmLabel: nextBehindCaddy ? 'Освободить 443' : 'Вернуть 443',
            }
          : {
              title: 'Обновить образ Stalwart Mail?',
              message: 'Будет скачан свежий образ Stalwart Mail и пересоздан контейнер. Почта, домены, ящики и настройки сохранятся.',
              confirmLabel: 'Обновить образ',
            },
      );
      if (!confirmed) return;
    }

    busy.set(server.id, 'install');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (destroyed) return;
      statuses.set(server.id, value);
      overview.set(server.id, { ...value, installed: true });
      if (value.created_password) passwords.set(server.id, value.created_password);
      ctx.toast?.(
        behindCaddyOverride !== undefined
          ? (nextBehindCaddy
              ? `Порт 443 освобождён на «${server.name}» — Stalwart переведён в режим «За Caddy»`
              : `Порт 443 возвращён Stalwart на «${server.name}»`)
          : `Stalwart Mail готов к настройке на «${server.name}»`,
        'success',
      );
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка установки Stalwart Mail';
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

  async function syncCertFromCaddy(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'sync-cert');
    errors.delete(server.id);
    render();
    try {
      const res = await apiFetch(ctx, `/servers/${server.id}/sync-cert`, {
        method: 'POST',
        body: JSON.stringify({ force: true }),
      });
      if (destroyed) return;
      const prev = statuses.get(server.id) || overview.get(server.id);
      if (prev) {
        const updated = { ...prev, cert_synced_at: res.cert_synced_at || new Date().toISOString() };
        statuses.set(server.id, updated);
        overview.set(server.id, { ...updated, installed: true });
      }
      ctx.toast?.(`TLS-сертификат ${res.mail_host || ''} синхронизирован из Caddy в Stalwart`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось синхронизировать сертификат из Caddy';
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
        ctx.toast?.('Пароль не сохранён — нажмите «Изменить», чтобы записать актуальные данные входа', 'error');
        return;
      }
      passwords.set(server.id, data.password);
      render();
    } catch (err) {
      if (!destroyed) ctx.toast?.(err instanceof Error ? err.message : 'Не удалось получить пароль', 'error');
    }
  }

  async function saveCredentials(server) {
    const draft = credDrafts.get(server.id);
    if (!draft) return;
    const adminUser = draft.admin_user.trim();
    const password = draft.password;
    if (!adminUser || !password) {
      ctx.toast?.('Укажите логин и пароль администратора', 'error');
      return;
    }
    busy.set(server.id, 'creds');
    render();
    try {
      const res = await apiFetch(ctx, `/servers/${server.id}/credentials`, {
        method: 'PUT',
        body: JSON.stringify({ admin_user: adminUser, password }),
      });
      if (destroyed) return;
      const curState = statuses.get(server.id);
      if (curState) statuses.set(server.id, { ...curState, admin_user: res.admin_user, has_password: true });
      const curOverview = overview.get(server.id);
      if (curOverview) overview.set(server.id, { ...curOverview, admin_user: res.admin_user, has_password: true });
      passwords.set(server.id, password);
      credDrafts.delete(server.id);
      ctx.toast?.('Учётные данные админки сохранены в панели (зашифрованы)', 'success');
    } catch (err) {
      if (!destroyed) ctx.toast?.(err instanceof Error ? err.message : 'Не удалось сохранить учётные данные', 'error');
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function remove(server) {
    if (busy.has(server.id)) return;
    const confirmed = await ctx.confirm?.({
      title: `Удалить Stalwart Mail с «${server.name}»?`,
      message: 'Контейнеры Stalwart Mail / SnappyMail, почтовые данные на ноде (/opt/dementia-stalwart) и созданные панелью правила фаервола будут удалены безвозвратно.',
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
      statuses.delete(server.id);
      pages.delete(Number(server.id));
      overview.delete(server.id);
      passwords.delete(server.id);
      credDrafts.delete(server.id);
      dnsReports.delete(server.id);
      mailboxes.delete(server.id);
      mboxErrors.delete(server.id);
      mboxDrafts.delete(server.id);
      domains.delete(server.id);
      domainErrors.delete(server.id);
      domainDrafts.delete(server.id);
      queueData.delete(server.id);
      queueErrors.delete(server.id);
      logsVisible.delete(server.id);
      logsData.delete(server.id);
      logsErrors.delete(server.id);
      s3Visible.delete(server.id);
      s3Errors.delete(server.id);
      s3Drafts.delete(server.id);
      ctx.toast?.(`Stalwart Mail удалён с «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка удаления Stalwart Mail';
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

  const mailboxes = new Map();
  const mboxBusy = new Set();
  const mboxErrors = new Map();
  const mboxDrafts = new Map();

  function mboxDraft(sid) {
    if (!mboxDrafts.has(sid)) mboxDrafts.set(sid, { name: '', password: '', quota_mb: '', description: '' });
    return mboxDrafts.get(sid);
  }

  function fmtSize(bytes) {
    if (!bytes) return '0 МБ';
    if (bytes >= 1073741824) return `${(bytes / 1073741824).toFixed(1)} ГБ`;
    return `${Math.max(1, Math.round(bytes / 1048576))} МБ`;
  }

  async function loadMailboxes(server) {
    const sid = Number(server.id);
    mboxBusy.add(sid + ':load');
    mboxErrors.delete(sid);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${sid}/mailboxes`);
      mailboxes.set(sid, data.mailboxes || []);
    } catch (err) {
      mboxErrors.set(sid, err instanceof Error ? err.message : 'Не удалось загрузить ящики');
    } finally {
      mboxBusy.delete(sid + ':load');
      if (!destroyed) render();
    }
  }

  async function createMailbox(server) {
    const sid = Number(server.id);
    const draft = mboxDraft(sid);
    if (!draft.name.trim()) { mboxErrors.set(sid, 'Укажите логин ящика'); render(); return; }
    if ((draft.password || '').length < 8) { mboxErrors.set(sid, 'Пароль — минимум 8 символов'); render(); return; }
    mboxBusy.add(sid + ':add');
    mboxErrors.delete(sid);
    render();
    try {
      const res = await apiFetch(ctx, `/servers/${sid}/mailboxes`, {
        method: 'POST',
        body: JSON.stringify({ name: draft.name.trim(), password: draft.password, quota_mb: draft.quota_mb ? Number(draft.quota_mb) : undefined, description: draft.description || undefined }),
      });
      ctx.toast?.(`Ящик ${res.email} создан`);
      mboxDrafts.set(sid, { name: '', password: '', quota_mb: '', description: '' });
      await loadMailboxes(server);
    } catch (err) {
      mboxErrors.set(sid, err instanceof Error ? err.message : 'Не удалось создать ящик');
    } finally {
      mboxBusy.delete(sid + ':add');
      if (!destroyed) render();
    }
  }

  async function deleteMailbox(server, box) {
    const sid = Number(server.id);
    const ok = await ctx.confirm?.({
      title: 'Удалить ящик?',
      message: `Ящик ${box.email} будет удалён вместе со всей почтой. Действие необратимо.`,
      confirmText: 'Удалить',
      danger: true,
    });
    if (!ok) return;
    mboxBusy.add(sid + ':del:' + box.id);
    mboxErrors.delete(sid);
    render();
    try {
      await apiFetch(ctx, `/servers/${sid}/mailboxes/${encodeURIComponent(box.id)}`, { method: 'DELETE' });
      ctx.toast?.(`Ящик ${box.email} удалён`);
      await loadMailboxes(server);
    } catch (err) {
      mboxErrors.set(sid, err instanceof Error ? err.message : 'Не удалось удалить ящик');
    } finally {
      mboxBusy.delete(sid + ':del:' + box.id);
      if (!destroyed) render();
    }
  }

  const boxEditors = new Map();

  function boxEditorKey(sid, boxId) {
    return `${sid}:${boxId}`;
  }

  function mailboxById(sid, boxId) {
    return (mailboxes.get(Number(sid)) || []).find((box) => String(box.id) === String(boxId)) || null;
  }

  function openBoxEditor(sid, box, type) {
    const key = boxEditorKey(sid, box.id);
    const current = boxEditors.get(key);
    if (current?.type === type) {
      boxEditors.delete(key);
    } else {
      boxEditors.set(key, {
        type,
        value: type === 'quota' && box.quota_bytes ? String(Math.round(box.quota_bytes / 1048576)) : '',
      });
    }
    render();
  }

  async function runMailboxAction(server, box, action, fn) {
    const sid = Number(server.id);
    const key = `${sid}:${action}:${box.id}`;
    if (mboxBusy.has(key)) return;
    mboxBusy.add(key);
    mboxErrors.delete(sid);
    render();
    try {
      await fn();
      await loadMailboxes(server);
    } catch (err) {
      mboxErrors.set(sid, err instanceof Error ? err.message : 'Не удалось изменить ящик');
    } finally {
      mboxBusy.delete(key);
      if (!destroyed) render();
    }
  }

  async function saveMailboxPassword(server, box) {
    const sid = Number(server.id);
    const editor = boxEditors.get(boxEditorKey(sid, box.id));
    const value = String(editor?.value || '');
    if (value.length < 8) {
      mboxErrors.set(sid, 'Новый пароль ящика — минимум 8 символов');
      render();
      return;
    }
    await runMailboxAction(server, box, 'password', async () => {
      await apiFetch(ctx, `/servers/${sid}/mailboxes/${encodeURIComponent(box.id)}/password`, {
        method: 'PUT',
        body: JSON.stringify({ password: value }),
      });
      boxEditors.delete(boxEditorKey(sid, box.id));
      ctx.toast?.(`Пароль ящика ${box.email} изменён`, 'success');
    });
  }

  async function saveMailboxQuota(server, box) {
    const sid = Number(server.id);
    const editor = boxEditors.get(boxEditorKey(sid, box.id));
    const raw = String(editor?.value ?? '').trim();
    const quotaMb = raw === '' ? null : Number(raw);
    if (quotaMb !== null && (!Number.isFinite(quotaMb) || quotaMb <= 0)) {
      mboxErrors.set(sid, 'Квота должна быть положительным числом МБ или пустым значением для безлимитного ящика');
      render();
      return;
    }
    await runMailboxAction(server, box, 'quota', async () => {
      await apiFetch(ctx, `/servers/${sid}/mailboxes/${encodeURIComponent(box.id)}/quota`, {
        method: 'PUT',
        body: JSON.stringify({ quota_mb: quotaMb }),
      });
      boxEditors.delete(boxEditorKey(sid, box.id));
      ctx.toast?.(quotaMb ? `Квота ящика ${box.email}: ${quotaMb} МБ` : `Квота ящика ${box.email} снята`, 'success');
    });
  }

  async function addMailboxAlias(server, box) {
    const sid = Number(server.id);
    const editor = boxEditors.get(boxEditorKey(sid, box.id));
    const alias = String(editor?.value || '').trim().toLowerCase();
    if (!alias) {
      mboxErrors.set(sid, 'Укажите алиас (например, sales или sales@example.com)');
      render();
      return;
    }
    await runMailboxAction(server, box, 'aliases', async () => {
      await apiFetch(ctx, `/servers/${sid}/mailboxes/${encodeURIComponent(box.id)}/aliases`, {
        method: 'PUT',
        body: JSON.stringify({ add: [alias] }),
      });
      if (editor) editor.value = '';
      ctx.toast?.(`Алиас ${alias} добавлен`, 'success');
    });
  }

  async function removeMailboxAlias(server, box, alias) {
    const sid = Number(server.id);
    await runMailboxAction(server, box, 'aliases', async () => {
      await apiFetch(ctx, `/servers/${sid}/mailboxes/${encodeURIComponent(box.id)}/aliases`, {
        method: 'PUT',
        body: JSON.stringify({ remove: [alias] }),
      });
      ctx.toast?.(`Алиас ${alias} удалён`, 'success');
    });
  }

  function renderBoxEditor(server, box) {
    const sid = Number(server.id);
    const editor = boxEditors.get(boxEditorKey(sid, box.id));
    if (!editor || ctx.readOnly) return '';
    const inputClass = 'min-w-0 flex-1 rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand';
    const closeBtn = `<button type="button" data-mbox-close-editor="${sid}" data-box-id="${esc(box.id)}" class="min-h-10 rounded-lg border border-line bg-soft px-3 text-xs text-muted btn-press">Отмена</button>`;
    if (editor.type === 'password') {
      const working = mboxBusy.has(`${sid}:password:${box.id}`);
      return `<div class="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-paper px-2.5 py-2">
        <input type="password" placeholder="Новый пароль (мин. 8)" data-box-editor-input="${sid}" data-box-id="${esc(box.id)}" value="${esc(editor.value)}" class="${inputClass}" />
        <button type="button" data-mbox-save-password="${sid}" data-box-id="${esc(box.id)}" data-box-email="${esc(box.email)}" ${working ? 'disabled' : ''} class="min-h-10 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">${working ? 'Сохранение…' : 'Сменить пароль'}</button>
        ${closeBtn}
      </div>`;
    }
    if (editor.type === 'quota') {
      const working = mboxBusy.has(`${sid}:quota:${box.id}`);
      return `<div class="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-paper px-2.5 py-2">
        <input type="number" min="0" placeholder="МБ, пусто — без лимита" data-box-editor-input="${sid}" data-box-id="${esc(box.id)}" value="${esc(editor.value)}" class="${inputClass}" />
        <button type="button" data-mbox-save-quota="${sid}" data-box-id="${esc(box.id)}" data-box-email="${esc(box.email)}" ${working ? 'disabled' : ''} class="min-h-10 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">${working ? 'Сохранение…' : 'Сохранить квоту'}</button>
        ${closeBtn}
      </div>`;
    }
    const working = mboxBusy.has(`${sid}:aliases:${box.id}`);
    const aliases = Array.isArray(box.aliases) ? box.aliases : [];
    return `<div class="rounded-lg border border-line bg-paper px-2.5 py-2 space-y-2">
      <div class="flex flex-wrap items-center gap-1.5">
        ${aliases.length ? aliases.map((alias) => `<span class="inline-flex items-center gap-1.5 rounded-full bg-soft px-2 py-0.5 font-mono text-xs text-ink">${esc(alias)}<button type="button" data-mbox-alias-remove="${sid}" data-box-id="${esc(box.id)}" data-box-email="${esc(box.email)}" data-alias="${esc(alias)}" ${working ? 'disabled' : ''} class="inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg text-bad btn-press disabled:opacity-50" aria-label="Удалить алиас ${esc(alias)}">×</button></span>`).join('') : '<span class="text-xs text-muted">Алиасов нет.</span>'}
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <input type="text" placeholder="sales или sales@example.com" data-box-editor-input="${sid}" data-box-id="${esc(box.id)}" value="${esc(editor.value)}" class="${inputClass}" />
        <button type="button" data-mbox-add-alias="${sid}" data-box-id="${esc(box.id)}" data-box-email="${esc(box.email)}" ${working ? 'disabled' : ''} class="min-h-10 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">${working ? 'Сохранение…' : 'Добавить алиас'}</button>
        ${closeBtn}
      </div>
    </div>`;
  }

  function renderMboxBlock(server, info) {
    const sid = Number(server.id);

    const boxes = mailboxes.get(sid) || null;
    const draft = mboxDraft(sid);
    const err = mboxErrors.get(sid) || '';
    const loading = mboxBusy.has(sid + ':load');
    const rows = boxes === null
      ? `<p class="text-xs text-muted">${loading ? 'Загрузка ящиков с ноды…' : 'Список не загружен.'}</p>`
      : boxes.length === 0
        ? '<p class="text-xs text-muted">Ящиков пока нет — создайте первый ниже.</p>'
        : boxes.map((box) => {
            const editorHtml = renderBoxEditor(server, box);
            const compactBtn = 'inline-flex min-h-10 items-center justify-center rounded-lg border border-line bg-soft px-2 text-xs text-ink btn-press disabled:opacity-50';
            return `<div class="rounded-lg border border-line bg-card px-2.5 py-1.5 space-y-1">
              <div class="flex flex-wrap items-center gap-2">
                <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(box.email)}</code>
                ${box.is_admin ? '<span class="rounded-full bg-info-soft px-2 py-0.5 text-xs text-info">админ</span>' : ''}
                <span class="font-mono text-xs text-faint">${esc(fmtSize(box.used_bytes))}${box.quota_bytes ? ' / ' + esc(fmtSize(box.quota_bytes)) : ' / без лимита'}</span>
                ${ctx.readOnly ? '' : `${box.is_admin ? '' : `<button type="button" data-mbox-edit="password" data-server="${sid}" data-box-id="${esc(box.id)}" class="${compactBtn}">Пароль</button>`}
                <button type="button" data-mbox-edit="quota" data-server="${sid}" data-box-id="${esc(box.id)}" class="${compactBtn}">Квота</button>
                <button type="button" data-mbox-edit="aliases" data-server="${sid}" data-box-id="${esc(box.id)}" class="${compactBtn}">Алиасы</button>`}
                ${box.is_admin || ctx.readOnly ? '' : `<button type="button" data-mbox-del="${sid}" data-box-id="${esc(box.id)}" data-box-email="${esc(box.email)}" ${mboxBusy.has(sid + ':del:' + box.id) ? 'disabled' : ''} class="inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg border border-line bg-soft text-bad btn-press disabled:opacity-50" aria-label="Удалить ящик ${esc(box.email)}">${icon('trash', 'h-3.5 w-3.5')}</button>`}
              </div>
              ${Array.isArray(box.aliases) && box.aliases.length ? `<div class="break-all font-mono text-xs text-muted">Алиасы: ${esc(box.aliases.join(', '))}</div>` : ''}
              ${editorHtml}
            </div>`;
          }).join('');
    const form = ctx.readOnly ? '' : `<div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <input type="text" placeholder="Логин (ivan)" data-mbox-field="name" data-server="${sid}" value="${esc(draft.name)}" class="min-w-0 min-h-10 rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        <input type="password" placeholder="Пароль (мин. 8)" data-mbox-field="password" data-server="${sid}" value="${esc(draft.password)}" class="min-w-0 min-h-10 rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        <input type="number" min="0" placeholder="Квота, МБ (пусто — без лимита)" data-mbox-field="quota_mb" data-server="${sid}" value="${esc(draft.quota_mb)}" class="min-w-0 min-h-10 rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        <button type="button" data-mbox-add="${sid}" ${mboxBusy.has(sid + ':add') ? 'disabled' : ''} class="min-h-10 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">${mboxBusy.has(sid + ':add') ? 'Создание…' : 'Создать ящик'}</button>
      </div>`;
    return `<div class="min-w-0 space-y-3">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs font-medium text-ink">Почтовые ящики${boxes ? ` (${boxes.length})` : ''}</span>
        <button type="button" data-mbox-refresh="${sid}" ${loading ? 'disabled' : ''} class="inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink disabled:opacity-50" aria-label="Обновить список ящиков">${icon('refresh', `h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`)}</button>
        <span class="text-xs text-faint">через API Stalwart с сохранённым логином администратора</span>
      </div>
      ${rows}
      ${form}
      ${err ? `<p role="alert" class="text-xs text-bad">${esc(err)}</p>` : ''}
    </div>`;
  }

  const domains = new Map();
  const domainBusy = new Set();
  const domainErrors = new Map();
  const domainDrafts = new Map();

  function domainDraft(sid) {
    if (!domainDrafts.has(sid)) domainDrafts.set(sid, { name: '', description: '' });
    return domainDrafts.get(sid);
  }

  async function loadDomains(server) {
    const sid = Number(server.id);
    domainBusy.add(sid + ':load');
    domainErrors.delete(sid);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${sid}/domains`);
      domains.set(sid, data.domains || []);
    } catch (err) {
      domainErrors.set(sid, err instanceof Error ? err.message : 'Не удалось загрузить домены');
    } finally {
      domainBusy.delete(sid + ':load');
      if (!destroyed) render();
    }
  }

  async function createDomain(server) {
    const sid = Number(server.id);
    const draft = domainDraft(sid);
    if (!draft.name.trim()) {
      domainErrors.set(sid, 'Укажите домен (например, example.com)');
      render();
      return;
    }
    domainBusy.add(sid + ':add');
    domainErrors.delete(sid);
    render();
    try {
      await apiFetch(ctx, `/servers/${sid}/domains`, {
        method: 'POST',
        body: JSON.stringify({ name: draft.name.trim(), description: draft.description || undefined }),
      });
      ctx.toast?.(`Домен ${draft.name.trim()} добавлен в Stalwart`, 'success');
      domainDrafts.set(sid, { name: '', description: '' });
      await loadDomains(server);
    } catch (err) {
      domainErrors.set(sid, err instanceof Error ? err.message : 'Не удалось добавить домен');
    } finally {
      domainBusy.delete(sid + ':add');
      if (!destroyed) render();
    }
  }

  function renderDomainsBlock(server) {
    const sid = Number(server.id);

    const rows = domains.get(sid) || null;
    const draft = domainDraft(sid);
    const err = domainErrors.get(sid) || '';
    const loading = domainBusy.has(sid + ':load');
    const list = rows === null
      ? `<p class="text-xs text-muted">${loading ? 'Загрузка доменов…' : 'Список не загружен.'}</p>`
      : rows.length === 0
        ? '<p class="text-xs text-muted">Доменов пока нет.</p>'
        : rows.map((domain) => `<div class="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-card px-2.5 py-1.5">
            <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(domain.name)}</code>
            ${domain.enabled ? '<span class="rounded-full bg-ok-soft px-2 py-0.5 text-xs text-ok">активен</span>' : '<span class="rounded-full bg-warn-soft px-2 py-0.5 text-xs text-warn">выключен</span>'}
            ${Array.isArray(domain.aliases) && domain.aliases.length ? `<span class="break-all font-mono text-xs text-muted">${esc(domain.aliases.join(', '))}</span>` : ''}
          </div>`).join('');
    const form = ctx.readOnly ? '' : `<div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <input type="text" placeholder="example.com" data-domain-field="name" data-server="${sid}" value="${esc(draft.name)}" class="min-w-0 min-h-10 rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        <input type="text" placeholder="Комментарий (необязательно)" data-domain-field="description" data-server="${sid}" value="${esc(draft.description)}" class="min-w-0 min-h-10 rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        <button type="button" data-domain-add="${sid}" ${domainBusy.has(sid + ':add') ? 'disabled' : ''} class="min-h-10 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">${domainBusy.has(sid + ':add') ? 'Добавление…' : 'Добавить домен'}</button>
      </div>`;
    return `<div class="min-w-0 space-y-3">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs font-medium text-ink">Домены${rows ? ` (${rows.length})` : ''}</span>
        <button type="button" data-domains-refresh="${sid}" ${loading ? 'disabled' : ''} class="inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink disabled:opacity-50" aria-label="Обновить список доменов">${icon('refresh', `h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`)}</button>
        <span class="text-xs text-faint">DKIM-ключи создаются автоматически</span>
      </div>
      ${list}
      ${form}
      ${err ? `<p role="alert" class="text-xs text-bad">${esc(err)}</p>` : ''}
    </div>`;
  }

  const queueData = new Map();
  const queueBusy = new Set();
  const queueErrors = new Map();
  const logsVisible = new Set();
  const logsData = new Map();
  const logsBusy = new Set();
  const logsErrors = new Map();
  const s3Visible = new Set();
  const s3Busy = new Set();
  const s3Errors = new Map();
  const s3Drafts = new Map();

  function fmtDate(value) {
    if (!value) return '—';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString('ru-RU');
  }

  function queueStatusLabel(status) {
    return {
      scheduled: 'ожидает',
      completed: 'доставлено',
      temp_fail: 'временная ошибка',
      perm_fail: 'постоянная ошибка',
      temporaryfailure: 'временная ошибка',
      permanentfailure: 'постоянная ошибка',
      unknown: 'неизвестно',
    }[String(status || '').toLowerCase()] || String(status || 'неизвестно');
  }

  async function loadQueue(server) {
    const sid = Number(server.id);
    queueBusy.add(sid);
    queueErrors.delete(sid);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${sid}/queue`);
      queueData.set(sid, data);
    } catch (err) {
      queueErrors.set(sid, err instanceof Error ? err.message : 'Не удалось загрузить очередь писем');
    } finally {
      queueBusy.delete(sid);
      if (!destroyed) render();
    }
  }

  async function loadLogs(server) {
    const sid = Number(server.id);
    logsBusy.add(sid);
    logsErrors.delete(sid);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${sid}/logs`);
      logsData.set(sid, data.lines || []);
    } catch (err) {
      logsErrors.set(sid, err instanceof Error ? err.message : 'Не удалось загрузить логи');
    } finally {
      logsBusy.delete(sid);
      if (!destroyed) render();
    }
  }

  function s3Draft(sid) {
    if (!s3Drafts.has(sid)) {
      s3Drafts.set(sid, { preset: 'custom', endpoint: '', bucket: '', region: 'us-east-1', access_key: '', secret_key: '', key_prefix: '' });
    }
    return s3Drafts.get(sid);
  }

  async function saveS3(server) {
    const sid = Number(server.id);
    const draft = s3Draft(sid);
    if (!draft.endpoint.trim() || !draft.bucket.trim() || !draft.access_key.trim() || !draft.secret_key) {
      s3Errors.set(sid, 'Заполните endpoint, bucket, access key и secret key');
      render();
      return;
    }
    s3Busy.add(sid);
    s3Errors.delete(sid);
    render();
    try {
      await apiFetch(ctx, `/servers/${sid}/s3`, {
        method: 'POST',
        body: JSON.stringify({
          endpoint: draft.endpoint.trim(),
          bucket: draft.bucket.trim(),
          region: draft.region.trim() || 'us-east-1',
          access_key: draft.access_key.trim(),
          secret_key: draft.secret_key,
          key_prefix: draft.key_prefix.trim(),
        }),
      });
      draft.access_key = '';
      draft.secret_key = '';
      ctx.toast?.('S3-хранилище применено, Stalwart перезапущен', 'success');
    } catch (err) {
      s3Errors.set(sid, err instanceof Error ? err.message : 'Не удалось применить S3-хранилище');
    } finally {
      s3Busy.delete(sid);
      if (!destroyed) render();
    }
  }

  function renderQueueSection(server) {
    const sid = Number(server.id);
    const data = queueData.get(sid) || null;
    const err = queueErrors.get(sid) || '';
    const loading = queueBusy.has(sid);
    const statuses = data?.statuses && Object.keys(data.statuses).length
      ? Object.entries(data.statuses).map(([status, count]) => `<span class="rounded-full px-2.5 py-1 text-xs font-semibold ${status === 'completed' ? 'bg-ok-soft text-ok' : status.includes('fail') ? 'bg-warn-soft text-warn' : 'bg-soft text-muted'}">${esc(queueStatusLabel(status))}: ${esc(count)}</span>`).join('')
      : '<span class="text-xs text-muted">Статусы получателей отсутствуют.</span>';
    const rows = !data
      ? `<p class="text-xs text-muted">${loading ? 'Загрузка очереди…' : 'Очередь не загружена.'}</p>`
      : data.messages.length === 0
        ? '<p class="text-xs text-ok">Очередь исходящих писем пуста.</p>'
        : data.messages.map((message) => `<div class="rounded-lg border border-line bg-card px-2.5 py-2 space-y-1">
            <div class="flex flex-wrap items-center gap-2">
              <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(message.from || '(пустой отправитель)')}</code>
              <span class="font-mono text-xs text-faint">${esc(fmtSize(message.size))} · ${esc(fmtDate(message.created_at))}</span>
            </div>
            ${message.recipients.map((recipient) => `<div class="break-all font-mono text-xs text-muted">${esc(recipient.address)} — ${esc(queueStatusLabel(recipient.status))}, попыток: ${esc(recipient.retry_count)}, следующая: ${esc(fmtDate(recipient.next_retry))}${recipient.status_detail ? ` · ${esc(recipient.status_detail)}` : ''}</div>`).join('')}
          </div>`).join('');
    return `<div class="min-w-0 space-y-3">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs font-medium text-ink">Очередь писем${data ? ` (${data.total})` : ''}</span>
        <button type="button" data-queue-refresh="${sid}" ${loading ? 'disabled' : ''} class="inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink disabled:opacity-50" aria-label="Обновить очередь">${icon('refresh', `h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`)}</button>
      </div>
      <div class="flex flex-wrap gap-1.5">${statuses}</div>
      ${rows}
      ${err ? `<p role="alert" class="text-xs text-bad">${esc(err)}</p>` : ''}
    </div>`;
  }

  function renderLogsSection(server) {
    const sid = Number(server.id);
    const lines = logsData.get(sid) || null;
    const err = logsErrors.get(sid) || '';
    const loading = logsBusy.has(sid);
    return `<div class="min-w-0 space-y-3">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs font-medium text-ink">Логи контейнера Stalwart</span>
        <button type="button" data-logs-refresh="${sid}" ${loading ? 'disabled' : ''} class="inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink disabled:opacity-50" aria-label="Обновить логи">${icon('refresh', `h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`)}</button>
        <span class="text-xs text-faint">последние 100 строк docker logs</span>
      </div>
      ${lines === null ? `<p class="text-xs text-muted">${loading ? 'Загрузка логов…' : 'Логи не загружены.'}</p>` : lines.length === 0 ? '<p class="text-xs text-muted">Логи пусты.</p>' : `<details class="rounded-lg border border-line bg-card px-2.5 py-2">
        <summary class="cursor-pointer select-none text-xs font-semibold text-ink">Показать строки (${lines.length})</summary>
        <div class="mt-2 space-y-1">${lines.map((line) => `<div class="break-all font-mono text-xs text-muted">${esc(line) || '&nbsp;'}</div>`).join('')}</div>
      </details>`}
      ${err ? `<p role="alert" class="text-xs text-bad">${esc(err)}</p>` : ''}
    </div>`;
  }

  function renderS3Section(server) {
    const sid = Number(server.id);
    const draft = s3Draft(sid);
    const err = s3Errors.get(sid) || '';
    const working = s3Busy.has(sid);
    const inputClass = 'w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand';
    const field = (label, name, type, placeholder) => `<label class="space-y-1 text-xs text-muted">
      <span>${esc(label)}</span>
      <input type="${type}" placeholder="${esc(placeholder)}" data-s3-field="${name}" data-server="${sid}" value="${esc(draft[name])}" ${working ? 'disabled' : ''} class="${inputClass}" />
    </label>`;
    return `<div class="min-w-0 space-y-3">
      <div class="space-y-1">
        <div class="text-xs font-medium text-ink">Мастер S3-хранилища писем</div>
        <p class="text-xs text-muted">Настройка заменяет blob-store Stalwart на выбранный S3-бакет и перезапускает сервис. Bucket должен уже существовать. Secret key применяется на сервере и не сохраняется в панели.</p>
        <p class="rounded-lg border border-line bg-warn-soft px-2.5 py-2 text-xs text-warn">Важно: Stalwart не переносит уже сохранённые письма в новое хранилище — сообщения, записанные до смены blob-store, могут стать недоступны. Используйте мастер до начала работы почтового сервера или после резервного копирования.</p>
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
        <label class="space-y-1 text-xs text-muted">
          <span>Пресет</span>
          <select data-s3-field="preset" data-server="${sid}" ${working ? 'disabled' : ''} class="${inputClass}">
            ${Object.entries(S3_PRESETS).map(([key, preset]) => `<option value="${esc(key)}" ${draft.preset === key ? 'selected' : ''}>${esc(preset.label)}</option>`).join('')}
          </select>
        </label>
        ${field('Bucket', 'bucket', 'text', 'stalwart-mail')}
        ${field('Endpoint', 'endpoint', 'text', 'https://s3.example.com')}
        ${field('Region', 'region', 'text', 'us-east-1')}
        ${field('Access key', 'access_key', 'text', 'AKIA…')}
        ${field('Secret key', 'secret_key', 'password', '••••••••')}
        ${field('Префикс ключей (необязательно)', 'key_prefix', 'text', 'mail/')}
      </div>
      <div class="flex flex-wrap items-center gap-2">
        ${ctx.readOnly ? '' : `<button type="button" data-s3-save="${sid}" ${working ? 'disabled' : ''} class="min-h-10 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">${working ? 'Применение…' : 'Применить S3'}</button>`}
        <span class="text-xs text-faint">Пресеты: Cloudflare R2, Backblaze B2, MinIO, Yandex S3</span>
      </div>
      ${err ? `<p role="alert" class="text-xs text-bad">${esc(err)}</p>` : ''}
    </div>`;
  }

  function renderOpsBlock(server) {
    const sid = Number(server.id);
    const btnClass = 'min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press';
    return `<div class="space-y-2">
      <div class="flex flex-wrap gap-2">
        <button type="button" data-logs-toggle="${sid}" class="${btnClass}">Логи</button>
        <button type="button" data-s3-toggle="${sid}" class="${btnClass}">S3-хранилище</button>
      </div>
      ${logsVisible.has(sid) ? renderLogsSection(server) : ''}
      ${s3Visible.has(sid) ? renderS3Section(server) : ''}
    </div>`;
  }

  let selectedServer = ctx.focusServerId ?? null;
  const pages = new Map();

  function renderCard(server) {
    const sid = Number(server.id);
    const page = pages.get(sid) || 'overview';
    const section = (key, label) => `<button type="button" data-guest-ok data-section="${key}" aria-pressed="${page === key}" class="min-h-10 rounded-lg px-3 text-sm font-medium btn-press ${page === key ? 'bg-brand-soft text-brand' : 'text-muted hover:bg-soft hover:text-ink'}">${label}</button>`;
    const state = statuses.get(server.id) || null;
    const saved = savedEntry(server);
    const info = state || saved;
    const installed = isInstalled(server);
    const draft = getDraft(server.id);
    const credDraft = credDrafts.get(server.id) || null;
    const presentation = statusPresentation(server);
    const action = busy.get(server.id) || null;
    const error = errors.get(server.id) || '';
    const shownPass = passwords.get(server.id) || null;
    const adminUser = info?.admin_user || 'admin';
    const dnsReport = dnsReports.get(server.id) || null;

    const adminOpen = info?.admin_url
      ? `<a href="${esc(info.admin_url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-админку">${icon('external', 'h-4 w-4')}</a>`
      : '';
    const setupOpen = info?.setup_url
      ? `<a href="${esc(info.setup_url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть мастер настройки">${icon('external', 'h-4 w-4')}</a>`
      : '';

    const setupBanner = installed && info && !info.configured
      ? `<div class="rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">
          Первичная настройка не завершена. Откройте <span class="font-mono">мастер настройки</span> по адресу ниже и пройдите все шаги: в поле «Server Hostname» уже должен быть заполнен <span class="font-mono">${esc(info.mail_host || '')}</span> — не меняйте его, иначе вход в админку не заработает. После «Finish setup» нажмите «Перезапустить» в этой карточке — сервер выйдет из режима настройки и поднимет почту и HTTPS.
        </div>`
      : '';
    const readyBanner = installed && info?.configured
      ? `<div class="rounded-lg border border-line bg-ok-soft px-3 py-2 text-xs text-ok">
          ${info.behind_caddy
            ? `Настройка завершена. Режим «За Caddy»: порт 443 свободен для Caddy, HTTPS-доступ к <span class="font-mono">${esc(info.mail_host || '')}</span> и выпуск сертификата обслуживает Caddy Manager, а Stalwart подтягивает этот сертификат для SMTP/IMAP автоматически каждые 6 часов или по кнопке ниже.`
            : `Настройка завершена. Вход в админку — только по HTTPS-адресу <span class="font-mono">${esc(info.mail_host || '')}</span> (это ограничение Stalwart: по голому IP с портом вход невозможен, ошибка «Unknown client id»). Пока Let’s Encrypt не выпустил сертификат, браузер может показывать предупреждение о самоподписанном сертификате — подождите пару минут, не принимая его. Для выпуска сертификата нужны DNS-записи из подсказки ниже и открытый снаружи порт 443.`}
        </div>`
      : '';
    const caddyTlsBlock = installed && info && !ctx.readOnly
      ? (info.behind_caddy
          ? `<div class="rounded-lg border border-line bg-paper px-3 py-2.5 text-xs space-y-2">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="min-w-0">
                  <div class="font-medium text-ink">TLS-сертификат из Caddy (режим без порта 443)</div>
                  <div class="text-faint mt-0.5">${info.cert_synced_at
                    ? `Синхронизирован для <span class="font-mono text-muted">${esc(info.mail_host || '')}</span>: <span class="font-mono">${esc(String(info.cert_synced_at).slice(0, 16).replace('T', ' '))}</span>`
                    : `Сертификат <span class="font-mono text-muted">${esc(info.mail_host || '')}</span> ещё не загружен из Caddy. Установите Caddy на эту ноду (маршрут создастся автоматически) и нажмите «Синхронизировать TLS».`}</div>
                </div>
                <div class="flex flex-wrap gap-2">
                  <button type="button" data-sync-cert="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
                    ${action === 'sync-cert' ? 'Синхронизация…' : 'Синхронизировать TLS'}
                  </button>
                  <button type="button" data-toggle-caddy="${Number(server.id)}" data-target-caddy="0" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-muted hover:text-ink btn-press disabled:opacity-50">
                    Вернуть порт 443
                  </button>
                </div>
              </div>
            </div>`
          : `<div class="rounded-lg border border-line bg-paper px-3 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2">
              <div class="min-w-0 text-muted">Stalwart занимает порт <span class="font-mono text-ink">443</span>. Чтобы установить Caddy на эту ноду, переведите Stalwart в режим «За Caddy» — порт 443 освободится, а сертификат будет браться из Caddy.</div>
              <button type="button" data-toggle-caddy="${Number(server.id)}" data-target-caddy="1" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
                Освободить порт 443 (под Caddy)
              </button>
            </div>`)
      : '';
    const webmailOpen = info?.webmail_url
      ? `<a href="${esc(info.webmail_url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-почту">${icon('external', 'h-4 w-4')}</a>`
      : '';

    const setupForm = !installed && !ctx.readOnly
      ? `<div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5 rounded-xl border border-line bg-paper p-3">
          <label class="space-y-1 text-xs text-muted">
            <span>Почтовый домен</span>
            <input type="text" placeholder="company.com" data-field="mail_domain" data-server="${Number(server.id)}" value="${esc(draft.mail_domain)}" ${action ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
          </label>
          <label class="space-y-1 text-xs text-muted">
            <span>Hostname почтового сервера</span>
            <input type="text" placeholder="mail.company.com" data-field="mail_host" data-server="${Number(server.id)}" value="${esc(draft.mail_host)}" ${action ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
          </label>
          <label class="space-y-1 text-xs text-muted">
            <span>Порт веб-админки Stalwart</span>
            <input type="number" min="1024" max="65535" data-field="admin_port" data-server="${Number(server.id)}" value="${esc(draft.admin_port)}" ${action ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
          </label>
          <div class="space-y-1 text-xs text-muted">
            <label class="inline-flex items-center gap-2 cursor-pointer text-ink">
              <input type="checkbox" data-field="webmail_enabled" data-server="${Number(server.id)}" ${draft.webmail_enabled ? 'checked' : ''} ${action ? 'disabled' : ''} class="rounded border-line" />
              <span>Веб-почта SnappyMail</span>
            </label>
            <input type="number" min="1024" max="65535" placeholder="8086" data-field="webmail_port" data-server="${Number(server.id)}" value="${esc(draft.webmail_port)}" ${action || !draft.webmail_enabled ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-40" />
          </div>
          <div class="sm:col-span-2 space-y-1 text-xs text-muted">
            <label class="inline-flex items-center gap-2 cursor-pointer text-ink">
              <input type="checkbox" data-field="behind_caddy" data-server="${Number(server.id)}" ${draft.behind_caddy ? 'checked' : ''} ${action ? 'disabled' : ''} class="rounded border-line" />
              <span>За Caddy (не занимать порт 443, брать TLS-сертификат из Caddy)</span>
            </label>
            <p class="text-faint">Рекомендуется, если на ноде установлен или планируется Caddy Manager. Порт 443 останется свободным для Caddy, а Caddy автоматически выпустит сертификат для почтового hostname.</p>
          </div>
          <div class="sm:col-span-2 space-y-1 text-xs text-muted">
            <label class="inline-flex items-center gap-2 cursor-pointer text-ink">
              <input type="checkbox" data-field="web_expose" data-server="${Number(server.id)}" ${draft.web_expose ? 'checked' : ''} ${action ? 'disabled' : ''} class="rounded border-line" />
              <span>Опубликовать веб-интерфейсы наружу по HTTP (небезопасно)</span>
            </label>
            <p class="text-faint">По умолчанию веб-админка и SnappyMail слушают только 127.0.0.1. Для доступа используйте HTTPS через Caddy Manager или SSH-туннель; включайте внешний HTTP только если понимаете риск перехвата сессии.</p>
          </div>
          <div class="sm:col-span-2 rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">
            ${esc('Внимание: при внешней публикации до выпуска сертификата Let’s Encrypt веб-админка Stalwart и SnappyMail доступны по открытому HTTP. Шифрование почтовых протоколов это не отменяет, но веб-сессии лучше открывать через HTTPS/VPN/SSH-туннель и как можно скорее завершить DNS-настройку для HTTPS.')}
          </div>
        </div>`
      : '';

    const credsBlock = installed && info && !ctx.readOnly
      ? (credDraft
          ? `<div class="rounded-lg border border-line bg-paper p-3 space-y-2 text-xs">
              <div class="font-medium text-ink">Сохранить логин и пароль админки Stalwart</div>
              <p class="text-faint">После мастера настройки Stalwart хранит пароль только в виде хэша и не выводит его в логи. Сохраните новые данные здесь (в БД панели они шифруются).</p>
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <input type="text" placeholder="Логин (например, admin)" data-cred-field="admin_user" data-server="${Number(server.id)}" value="${esc(credDraft.admin_user)}" ${action ? 'disabled' : ''} class="min-w-0 min-h-10 rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
                <input type="password" placeholder="Новый пароль" data-cred-field="password" data-server="${Number(server.id)}" value="${esc(credDraft.password)}" ${action ? 'disabled' : ''} class="min-w-0 min-h-10 rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
              </div>
              <div class="flex items-center gap-2">
                <button type="button" data-save-creds="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">${action === 'creds' ? 'Сохранение…' : 'Сохранить'}</button>
                <button type="button" data-cancel-creds="${Number(server.id)}" class="text-xs text-muted hover:text-ink">Отмена</button>
              </div>
            </div>`
          : `<div class="min-w-0 border-b border-line pb-2">
              <div class="text-xs text-faint">Вход в веб-админку</div>
              <div class="mt-1 flex min-w-0 items-center gap-2">
                <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(adminUser)} / ${shownPass ? esc(shownPass) : (info.has_password ? '••••••••••••••••' : 'не сохранён')}</code>
                ${info.has_password ? `<button type="button" data-reveal="${Number(server.id)}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="${shownPass ? 'Скрыть пароль' : 'Показать пароль'}">${icon('eye', 'h-4 w-4')}</button>` : ''}
                ${shownPass ? copyButton('Пароль Stalwart', shownPass) : ''}
                <button type="button" data-edit-creds="${Number(server.id)}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" title="Сохранить новый логин/пароль после настройки" aria-label="Изменить сохранённые логин и пароль">${icon('pencil', 'h-4 w-4')}</button>
              </div>
            </div>`)
      : '';

    return `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="Stalwart Mail на ноде ${esc(server.name)}">
      <div class="flex flex-wrap items-start gap-2">
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" data-open-server="${Number(server.id)}" class="min-w-0 break-all text-base font-semibold text-ink hover:text-brand">${esc(server.name)}</button>
            <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${presentation.className}">${esc(presentation.label)}</span>
            ${installed && info?.behind_caddy ? '<span class="rounded-full bg-info-soft px-2.5 py-1 text-xs font-semibold text-info">За Caddy</span>' : ''}
            ${installed && info?.mail_domain ? `<span class="font-mono text-xs text-muted">${esc(info.mail_domain)}</span>` : ''}
          </div>
          <div class="mt-1 truncate font-mono text-xs text-faint">${esc(server.host)}</div>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex flex-wrap gap-2">
          <button type="button" data-check="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon('refresh', `h-3.5 w-3.5 ${action === 'refresh' ? 'animate-spin' : ''}`)}
            Проверить
          </button>
          ${!installed ? `<button type="button" data-install="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
            ${icon('mail', 'h-3.5 w-3.5')}
            Установить Stalwart
          </button>` : ''}
        </div>`}
      </div>
      ${!info?.configured ? `<p class="text-xs text-muted">Корпоративный почтовый сервер Stalwart (SMTP/IMAP/JMAP, zstd-сжатие и дедупликация вложений, подключение S3). На ноде должны быть свободны порты 25, 143, 443, 465, 587, 993 и 4190. Порядок запуска: настройте DNS-записи домена, пройдите мастер настройки по адресу из карточки, затем откройте «Обслуживание и журнал» и нажмите «Перезапустить» — после этого вход в админку работает только по HTTPS-адресу почтового hostname.</p>` : ''}
      ${setupForm}
      ${setupBanner}
      ${installed && info?.configured ? `<nav class="flex flex-wrap gap-1 border-b border-line pb-2" aria-label="Разделы Stalwart Mail">
          ${section('overview','Подключение')}${section('mail','Ящики')}${section('domains','Домены')}${section('queue','Очередь писем')}${section('dns','DNS и порт 25')}
        </nav>` : ''}
      ${!ctx.readOnly && (!info?.configured || page === 'dns') ? `<div class="flex flex-wrap gap-2">
          <button type="button" data-port25="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon('globe', 'h-3.5 w-3.5')}
            Проверить порт 25
          </button>
          ${installed && info?.mail_domain ? `<button type="button" data-dns="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            Проверить DNS
          </button>` : ''}
      </div>` : ''}
      ${renderPort25Banner(port25Reports.get(server.id))}
      ${renderDnsReport(dnsReport)}
      ${installed && info ? `
        ${info.configured && page === 'mail' ? renderMboxBlock(server, info) : ''}
        ${info.configured && page === 'domains' ? renderDomainsBlock(server) : ''}
        ${info.configured && page === 'queue' ? renderQueueSection(server) : ''}
        ${!info.configured || page === 'dns' ? renderDnsTable(info.dns_records, copyButton, dnsReport?.dkim?.records || []) || '<p class="text-sm text-muted">Нет записей DNS.</p>' : ''}
        ${!info.configured || page === 'overview' ? `
          <div class="grid grid-cols-1 gap-3 md:grid-cols-2">
            ${renderField('Панель Stalwart', info.admin_url, adminOpen)}
            ${info.webmail_enabled ? renderField('Веб-почта SnappyMail (админка: /?admin)', info.webmail_url || info.webmail_access_hint, webmailOpen) : ''}
            ${renderField('IMAP / SMTP для клиентов', `${info.mail_host || server.host} — IMAP 993 (SSL), SMTP 465 (SSL) / 587 (STARTTLS)`)}
          </div>
          ${disclosure(container, 'access-' + sid, 'Мастер настройки и доступ', `
            ${renderField('Мастер настройки и восстановление доступа', info.setup_url || info.setup_access_hint, setupOpen)}
            ${credsBlock}
          `, !info.configured)}
          ${disclosure(container, 'cert-' + sid, 'HTTPS и Caddy', readyBanner + caddyTlsBlock, Boolean(info.behind_caddy && !info.cert_synced_at))}
        ` : ''}
        ${disclosure(container, 'ops-' + Number(server.id), 'Обслуживание и журнал', `
          ${renderOpsBlock(server)}
          ${ctx.readOnly ? '' : `<div class="flex flex-wrap gap-2">
            <button type="button" data-restart="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
              ${icon('rotate', `h-3.5 w-3.5 ${action === 'restart' ? 'animate-spin' : ''}`)}
              Перезапустить
            </button>
            <button type="button" data-install="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
              Обновить образ
            </button>
            <button type="button" data-remove="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50">
              ${icon('trash', 'h-3.5 w-3.5')}
              Удалить
            </button>
          </div>`}
        `)}
      ` : ''}
      ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
      ${action ? `<p role="status" class="text-xs text-muted">${action === 'refresh' ? 'Проверка Stalwart Mail…' : action === 'restart' ? 'Перезапуск контейнера Stalwart Mail…' : action === 'install' ? 'Установка / обновление Stalwart Mail…' : action === 'sync-cert' ? 'Синхронизация TLS-сертификата из Caddy…' : action === 'port25' ? 'Проверка исходящего порта 25…' : action === 'dns' ? 'Проверка DNS-записей…' : action === 'creds' ? 'Сохранение учётных данных…' : 'Удаление Stalwart Mail…'}</p>` : ''}
    </section>`;
  }

  function render() {
    if (destroyed) return;
    copyItems.clear();
    const servers = localServers();
    lastFingerprint = fingerprint();
    if (servers.length === 0) {
      container.innerHTML = `<div class="bg-card border border-line rounded-2xl p-8 text-center text-xs text-muted">
        Нет подключённых локальных серверов. Добавьте сервер в разделе «Серверы», чтобы установить Stalwart Mail.
      </div>`;
      return;
    }
    const selected = servers.find(item => Number(item.id) === selectedServer) || servers.find(isInstalled) || servers[0];
    const sid = Number(selected.id);
    const picker = servers.length < 2 ? '' : `<label class="mb-3 flex flex-wrap items-center gap-2 text-sm text-muted">
      Почтовый сервер<select data-guest-ok data-host-picker class="min-h-10 min-w-0 max-w-full rounded-lg border border-line bg-card px-3 text-sm text-ink">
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
      if (key === 'mail' && !mailboxes.has(sid) && !mboxBusy.has(sid + ':load')) void loadMailboxes(selected);
      else if (key === 'domains' && !domains.has(sid) && !domainBusy.has(sid + ':load')) void loadDomains(selected);
      else if (key === 'queue' && !queueBusy.has(sid)) void loadQueue(selected);
      else render();
      container.querySelector?.(`[data-section="${key}"]`)?.focus();
    }));

    container.querySelectorAll('[data-open-server]').forEach((btn) => {
      btn.addEventListener('click', () => ctx.onOpenServer?.(Number(btn.getAttribute('data-open-server'))));
    });
    container.querySelectorAll('[data-field]').forEach((input) => {
      const handler = () => {
        const sid = Number(input.getAttribute('data-server'));
        const field = input.getAttribute('data-field');
        const draft = getDraft(sid);
        if (input.type === 'checkbox') {
          draft[field] = input.checked;
          render();
        } else {
          draft[field] = input.value;
        }
      };
      input.addEventListener(input.type === 'checkbox' ? 'change' : 'input', handler);
    });
    container.querySelectorAll('[data-cred-field]').forEach((input) => {
      input.addEventListener('input', () => {
        const sid = Number(input.getAttribute('data-server'));
        const field = input.getAttribute('data-cred-field');
        const draft = credDrafts.get(sid);
        if (draft) draft[field] = input.value;
      });
    });
    container.querySelectorAll('[data-edit-creds]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sid = Number(btn.getAttribute('data-edit-creds'));
        const info = statuses.get(sid) || overview.get(sid);
        credDrafts.set(sid, { admin_user: info?.admin_user || 'admin', password: '' });
        render();
      });
    });
    container.querySelectorAll('[data-save-creds]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-save-creds')));
        if (s) void saveCredentials(s);
      });
    });
    container.querySelectorAll('[data-cancel-creds]').forEach((btn) => {
      btn.addEventListener('click', () => {
        credDrafts.delete(Number(btn.getAttribute('data-cancel-creds')));
        render();
      });
    });
    container.querySelectorAll('[data-check]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-check')));
        if (s) void checkStatus(s);
      });
    });
    container.querySelectorAll('[data-restart]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-restart')));
        if (s) void restartContainer(s);
      });
    });
    container.querySelectorAll('[data-port25]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-port25')));
        if (s) void checkPort25(s);
      });
    });
    container.querySelectorAll('[data-dns]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-dns')));
        if (s) void checkDns(s);
      });
    });
    container.querySelectorAll('[data-install]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-install')));
        if (s) void install(s);
      });
    });
    container.querySelectorAll('[data-toggle-caddy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-toggle-caddy')));
        const target = btn.getAttribute('data-target-caddy') === '1';
        if (s) void install(s, { behindCaddyOverride: target });
      });
    });
    container.querySelectorAll('[data-sync-cert]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-sync-cert')));
        if (s) void syncCertFromCaddy(s);
      });
    });
    container.querySelectorAll('[data-reveal]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-reveal')));
        if (s) void revealPassword(s);
      });
    });
    container.querySelectorAll('[data-remove]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-remove')));
        if (s) void remove(s);
      });
    });
    container.querySelectorAll('[data-mbox-refresh]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-mbox-refresh')));
        if (s) void loadMailboxes(s);
      });
    });
    container.querySelectorAll('[data-mbox-add]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-mbox-add')));
        if (s) void createMailbox(s);
      });
    });
    container.querySelectorAll('[data-mbox-del]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-mbox-del')));
        if (s) void deleteMailbox(s, { id: btn.getAttribute('data-box-id'), email: btn.getAttribute('data-box-email') });
      });
    });
    container.querySelectorAll('[data-mbox-field]').forEach((input) => {
      input.addEventListener('input', () => {
        const draft = mboxDraft(Number(input.getAttribute('data-server')));
        draft[input.getAttribute('data-mbox-field')] = input.value;
      });
    });
    container.querySelectorAll('[data-mbox-edit]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sid = Number(btn.getAttribute('data-server'));
        const box = mailboxById(sid, btn.getAttribute('data-box-id'));
        if (box) openBoxEditor(sid, box, btn.getAttribute('data-mbox-edit'));
      });
    });
    container.querySelectorAll('[data-mbox-close-editor]').forEach((btn) => {
      btn.addEventListener('click', () => {
        boxEditors.delete(boxEditorKey(Number(btn.getAttribute('data-mbox-close-editor')), btn.getAttribute('data-box-id')));
        render();
      });
    });
    container.querySelectorAll('[data-box-editor-input]').forEach((input) => {
      input.addEventListener('input', () => {
        const sid = Number(input.getAttribute('data-box-editor-input'));
        const editor = boxEditors.get(boxEditorKey(sid, input.getAttribute('data-box-id')));
        if (editor) editor.value = input.value;
      });
    });
    container.querySelectorAll('[data-mbox-save-password]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sid = Number(btn.getAttribute('data-mbox-save-password'));
        const s = localServers().find((i) => i.id === sid);
        const box = mailboxById(sid, btn.getAttribute('data-box-id'));
        if (s && box) void saveMailboxPassword(s, box);
      });
    });
    container.querySelectorAll('[data-mbox-save-quota]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sid = Number(btn.getAttribute('data-mbox-save-quota'));
        const s = localServers().find((i) => i.id === sid);
        const box = mailboxById(sid, btn.getAttribute('data-box-id'));
        if (s && box) void saveMailboxQuota(s, box);
      });
    });
    container.querySelectorAll('[data-mbox-add-alias]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sid = Number(btn.getAttribute('data-mbox-add-alias'));
        const s = localServers().find((i) => i.id === sid);
        const box = mailboxById(sid, btn.getAttribute('data-box-id'));
        if (s && box) void addMailboxAlias(s, box);
      });
    });
    container.querySelectorAll('[data-mbox-alias-remove]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sid = Number(btn.getAttribute('data-mbox-alias-remove'));
        const s = localServers().find((i) => i.id === sid);
        const box = mailboxById(sid, btn.getAttribute('data-box-id'));
        if (s && box) void removeMailboxAlias(s, box, btn.getAttribute('data-alias'));
      });
    });
    container.querySelectorAll('[data-domains-refresh]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-domains-refresh')));
        if (s) void loadDomains(s);
      });
    });
    container.querySelectorAll('[data-domain-add]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-domain-add')));
        if (s) void createDomain(s);
      });
    });
    container.querySelectorAll('[data-domain-field]').forEach((input) => {
      input.addEventListener('input', () => {
        const draft = domainDraft(Number(input.getAttribute('data-server')));
        draft[input.getAttribute('data-domain-field')] = input.value;
      });
    });
    container.querySelectorAll('[data-queue-refresh]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-queue-refresh')));
        if (s) void loadQueue(s);
      });
    });
    container.querySelectorAll('[data-logs-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sid = Number(btn.getAttribute('data-logs-toggle'));
        if (logsVisible.has(sid)) {
          logsVisible.delete(sid);
          render();
          return;
        }
        logsVisible.add(sid);
        const s = localServers().find((i) => i.id === sid);
        render();
        if (s) void loadLogs(s);
      });
    });
    container.querySelectorAll('[data-logs-refresh]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-logs-refresh')));
        if (s) void loadLogs(s);
      });
    });
    container.querySelectorAll('[data-s3-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sid = Number(btn.getAttribute('data-s3-toggle'));
        if (s3Visible.has(sid)) s3Visible.delete(sid); else s3Visible.add(sid);
        render();
      });
    });
    container.querySelectorAll('[data-s3-save]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-s3-save')));
        if (s) void saveS3(s);
      });
    });
    container.querySelectorAll('[data-s3-field]').forEach((input) => {
      const handler = () => {
        const draft = s3Draft(Number(input.getAttribute('data-server')));
        const field = input.getAttribute('data-s3-field');
        draft[field] = input.value;
        if (field === 'preset' && input.value !== 'custom' && S3_PRESETS[input.value]) {
          draft.endpoint = S3_PRESETS[input.value].endpoint;
          draft.region = S3_PRESETS[input.value].region;
          render();
        }
      };
      input.addEventListener(input.tagName === 'SELECT' ? 'change' : 'input', handler);
    });
    container.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const item = copyItems.get(btn.getAttribute('data-copy'));
        if (item) void copyValue(ctx, item.label, item.value);
      });
    });
  }

  async function loadOverview() {
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      overview.clear();
      for (const row of data.servers || []) overview.set(row.id, row);
      overviewError = '';
    } catch (err) {
      if (!destroyed) overviewError = err instanceof Error ? err.message : 'Не удалось загрузить состояние Stalwart Mail';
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
