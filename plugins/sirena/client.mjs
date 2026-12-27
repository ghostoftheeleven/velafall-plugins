/**
 * Сирена — клиентский ESM-модуль плагина для Velafall Panel Runtime v2.
 * Локальная SIEM с переносимыми расследованиями.
 * Все запросы выполняются только в API плагина /api/p/sirena.
 */

const POLL_MS = 15000;
const PAGE_SIZE = 50;

const SEV_LABEL = {
  critical: 'Критическая',
  high: 'Высокая',
  medium: 'Средняя',
  low: 'Низкая',
  info: 'Инфо',
};

const SEV_CLASS = {
  critical: 'bg-bad-soft text-bad',
  high: 'bg-warn-soft text-warn',
  medium: 'bg-info-soft text-info',
  low: 'bg-soft text-muted',
  info: 'bg-soft text-faint',
};

const CAT_LABEL = {
  ssh: 'SSH',
  auth: 'Auth',
  exec: 'Exec',
  network: 'Сеть',
  fim: 'FIM',
  docker: 'Docker',
  systemd: 'Systemd',
  firewall: 'Firewall',
  anomaly: 'Аномалии',
  web: 'Веб / HTTP',
  wordpress: 'WordPress',
  waf: 'WAF',
  database: 'БД',
  mail: 'Почта',
  ftp: 'FTP',
  vpn: 'VPN / Прокси',
  dns: 'DNS',
  malware: 'Антивирус',
  kernel: 'Ядро / OOM',
  syslog: 'Syslog',
  panel: 'Панель',
  windows: 'Windows',
};

const NODE_STATUS_LABEL = {
  running: 'Работает',
  stopped: 'Остановлен',
  error: 'Ошибка',
  not_installed: 'Не установлен',
};

const NODE_STATUS_CLASS = {
  running: 'bg-ok-soft text-ok',
  stopped: 'bg-warn-soft text-warn',
  error: 'bg-bad-soft text-bad',
  not_installed: 'bg-soft text-muted',
};

const ALERT_STATUS_LABEL = {
  open: 'Открыт',
  ack: 'В работе',
  investigating: 'Расследование',
  contained: 'Локализован',
  resolved: 'Решён',
  false_positive: 'Ложный',
};

const ALERT_STATUS_CLASS = {
  open: 'bg-bad-soft text-bad',
  ack: 'bg-info-soft text-info',
  investigating: 'bg-warn-soft text-warn',
  contained: 'bg-accent-soft text-accent',
  resolved: 'bg-ok-soft text-ok',
  false_positive: 'bg-soft text-muted',
};

const PORT_CLASS_LABEL = {
  panel: 'Панель',
  baseline: 'Одобрен',
  local: 'Локальный',
  unexpected: 'Неожиданный',
};

const PORT_CLASS_STYLE = {
  panel: 'bg-info-soft text-info',
  baseline: 'bg-ok-soft text-ok',
  local: 'bg-soft text-muted',
  unexpected: 'bg-bad-soft text-bad',
};

const TG_LEVEL_LABEL = {
  off: 'Выкл',
  critical: 'Только критические',
  high: 'Высокие и выше',
  medium: 'Средние и выше',
};

const MODULES = [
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

const STARTER = ['ssh','fim','systemd'];
const COLLECTOR_PROFILES = [
  ['basic','Базовый',STARTER],
  ['vpn','Сеть и VPN',[...STARTER,'network','vpn']],
  ['containers','Контейнеры',[...STARTER,'network','docker','docker_logs']],
  ['full','Все модули',MODULES.map(m=>m.key)],
];
const moduleChecks = keys => Object.fromEntries(MODULES.map(m=>[m.key,keys.includes(m.key)]));

const ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  activity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>',
  alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>',
  ban: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/></svg>',
  server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>',
  x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>',
  download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>',
  zap: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>',
  logs: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h5"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>',
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>',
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
  return (ICONS[name] || ICONS.shield).replace('<svg ', `<svg class="${className}" `);
}

function pluginBase(ctx) {
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'sirena')}`;
}

function apiFetch(ctx, path, init = {}) {
  return ctx.apiFetch(`${pluginBase(ctx)}${path}`, init);
}

function apiPost(ctx, path, body) {
  return apiFetch(ctx, path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
}

function apiPatch(ctx, path, body) {
  return apiFetch(ctx, path, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
}

function num(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function fmtNum(value) {
  return num(value).toLocaleString('ru-RU');
}

function fmtTime(value) {
  const time = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(time)) return '—';
  return new Date(time).toLocaleString('ru-RU', {
    day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

function fmtTimeShort(value) {
  const time = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(time)) return '—';
  return new Date(time).toLocaleString('ru-RU', {
    day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit',
  });
}

function fmtAgo(value) {
  const time = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(time)) return '—';
  const diff = Date.now() - time;
  if (diff < 60000) return 'только что';
  if (diff < 3600000) return `${Math.floor(diff / 60000)} мин назад`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)} ч назад`;
  return fmtTimeShort(value);
}

function evTs(ev) {
  return ev?.ts ?? ev?.created_at ?? ev?.timestamp ?? ev?.time ?? null;
}

function catLabel(cat) {
  return CAT_LABEL[cat] || cat || '—';
}

function sevBadge(sev) {
  const key = String(sev || 'info').toLowerCase();
  return `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${SEV_CLASS[key] || SEV_CLASS.info}">${esc(SEV_LABEL[key] || sev || '—')}</span>`;
}

function catBadge(cat) {
  return `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-accent-soft text-accent">${esc(catLabel(cat))}</span>`;
}

function errText(err, fallback) {
  const msg = err?.message || err?.error || '';
  return msg ? `${fallback}: ${msg}` : fallback;
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
    a.remove();
  }, 500);
}

function toCsv(rows) {
  const cols = ['ts', 'severity', 'category', 'server', 'title', 'src_ip', 'username', 'process_name', 'pid', 'cmdline'];
  const cell = (v) => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  };
  const lines = [cols.map(cell).join(',')];
  for (const ev of rows) {
    lines.push([
      fmtTime(evTs(ev)),
      ev.severity || '',
      catLabel(ev.category),
      ev.server_name || ev.node_name || ev.server_id || '',
      ev.title || ev.summary || '',
      ev.src_ip || '',
      ev.username || '',
      ev.process_name || '',
      ev.pid ?? '',
      ev.cmdline || '',
    ].map(cell).join(','));
  }
  return `﻿${lines.join('\n')}`;
}

function modalShell(innerHtml, { maxWidth = '42rem' } = {}) {
  return `<div data-modal-backdrop style="position:fixed;inset:0;z-index:60;background:rgb(0 0 0 / 0.65);display:flex;align-items:center;justify-content:center;padding:1rem;">
    <div role="dialog" aria-modal="true" aria-labelledby="sirena-dialog-heading" class="bg-card border border-line rounded-2xl w-full" style="max-width:${maxWidth};max-height:88vh;display:flex;flex-direction:column;box-shadow:var(--shadow-pop);">
      ${innerHtml}
    </div>
  </div>`;
}

function modalHeader(title, subtitle = '') {
  return `<div class="flex items-center justify-between gap-2 px-5 py-4 border-b border-line shrink-0">
    <div class="min-w-0">
      <div id="sirena-dialog-heading" class="text-base font-semibold text-ink">${esc(title)}</div>
      ${subtitle ? `<div class="text-xs text-muted mt-0.5 truncate">${esc(subtitle)}</div>` : ''}
    </div>
    <button type="button" data-modal-close class="inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg border border-line bg-soft text-muted btn-press" aria-label="Закрыть">${icon('x', 'h-4 w-4')}</button>
  </div>`;
}

const ALERT_CLOSED = new Set(['resolved', 'false_positive', 'dismissed']);
const BUILTIN_RULE_LABEL = {
  ssh_bruteforce: 'Перебор паролей SSH',
  ssh_compromise_suspected: 'Подозрение на компрометацию SSH',
  ssh_overflow: 'Аномальный поток SSH-событий',
  port_scan: 'Сканирование портов',
  new_listen_port: 'Новый сетевой порт',
  docker_exec_alert: 'Подозрительный exec в контейнере',
  docker_access_changed: 'Изменение доступа Docker',
  docker_restart_burst: 'Шквал перезапусков контейнеров',
  cron_suspicious_exec: 'Подозрительная задача cron',
  suspicious_exec: 'Подозрительный процесс',
  kernel_critical: 'Критическая ошибка ядра',
  fim_critical: 'Изменение критичного файла',
  malware_detected: 'Обнаружена вредоносная программа',
  user_privilege_change: 'Изменение привилегий пользователя',
  behavior: 'Аномалия поведения',
  firewall_flood: 'Шквал сетевых отброшенных пакетов',
  dns_security: 'Угроза DNS',
  waf_attack: 'Атака на веб-приложение',
  wp_bruteforce: 'Перебор WordPress',
  wp_webshell_upload: 'Загрузка веб-шелла WordPress',
  mail_bruteforce: 'Перебор почтовых учётных данных',
  ftp_bruteforce: 'Перебор FTP',
  db_bruteforce: 'Перебор базы данных',
  pam_bruteforce: 'Перебор PAM',
  vpn_probe_or_bruteforce: 'Разведка или перебор VPN',
};

const INPUT_CLS = 'w-full rounded-lg border border-line bg-paper px-3 py-2 text-sm text-ink';
const BTN = 'min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50';
const BTN_PRIMARY = 'min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50';
const BTN_BAD = 'min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50';

// Стили автономного бандла. Новые классы Tailwind нельзя добавить в уже собранную панель.
// Контейнерные запросы учитывают ширину рабочей области при открытом боковом меню.
const STUDIO_CSS = `
.sirena-v2 {color:var(--color-ink); min-width:0; overflow-wrap:anywhere; font-size:.875rem; line-height:1.5}
.sirena-v2 :where(button,select,input,textarea) {min-width:0; max-width:100%}
.sirena-v2 :where(button,summary,select,input,textarea):focus-visible {outline-offset:2px; outline:2px solid var(--color-brand)}
.sirena-v2 :where(button:enabled) {cursor:pointer}
.sirena-v2 :where(button:disabled) {opacity:.55}
.sirena-v2 :where([role="dialog"]) {min-width:0; max-height:90dvh}
.sirena-v2 #sirena-dialog-heading {display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden}
.sirena-v2 [data-modal-close] {min-width:2.5rem; flex-shrink:0}
.sirena-v2 [data-case-ev-search] {flex:1 1 16rem; min-width:min(100%,14rem)}
.sirena-v2 :where(pre) {white-space:pre-wrap; overflow-wrap:anywhere; max-height:22rem; font-size:.8125rem; min-width:0}
.sirena-v2 :where([data-modal-backdrop]) {overscroll-behavior:contain}
.sv-area {container-type:inline-size}
.sv-area [data-sv-field=entity-kind] {flex:0 1 11rem}
.sv-tool {display:grid; grid-template-columns:2.5rem minmax(0,1fr) 1rem; align-items:center; text-align:left; gap:.875rem; width:100%; min-height:5.25rem; padding:.875rem; background:transparent; color:var(--color-ink)}
.sv-tool + .sv-tool {border-top:1px solid var(--color-line)}
.sv-tool:hover,.sv-tool:focus-visible {background:var(--color-soft)}
.sv-tool-icon {display:grid; place-items:center; height:2.5rem; border-radius:.625rem; background:var(--color-soft); color:var(--color-brand)}
.sv-tool-icon svg {width:1.125rem; height:1.125rem}
.sv-tool strong {font-weight:550}
.sv-tool::after {content:""; width:.5rem; height:.5rem; transform:rotate(45deg); border:solid var(--color-faint); border-width:1.5px 1.5px 0 0}
.sv-tool:hover::after {border-color:var(--color-brand)}
.sv-tools {padding:0; border-radius:.875rem; background:var(--color-card); border:1px solid var(--color-line)}
.sv-tools > :first-child {border-radius:.875rem .875rem 0 0}
.sv-tools > :last-child {border-radius:0 0 .875rem .875rem}
.sv-refresh {display:inline-flex; justify-content:center; align-items:center; min-height:2.5rem; min-width:2.5rem; gap:.45rem; color:var(--color-muted); font-size:.8125rem; border-radius:.5rem; padding:0 .5rem}
.sv-refresh:hover {background:var(--color-soft); color:var(--color-ink)}
.sv-refresh[aria-pressed]::before {content:""; width:.4rem; height:.4rem; border-radius:50%; background:var(--color-faint)}
.sv-refresh[aria-pressed=true]::before {background:var(--color-ok)}
.sv-panel.sv-start {display:flex; flex-direction:column; align-items:center; gap:1rem; text-align:center; padding:clamp(1rem,5cqi,3rem)}
.sv-start .sv-wrap {justify-content:center}
.sv-start .sv-link {margin:0}
.sv-start p {max-width:31rem; color:var(--color-muted); line-height:1.6}
.sv-stack {display:flex; min-width:0; flex-direction:column; gap:1rem}
.sv-stack.sv-tight {gap:.6rem}
.sv-wrap,.sv-between {display:flex; flex-wrap:wrap; align-items:center; gap:.5rem; min-width:0}
.sv-between {justify-content:space-between}
.sv-grow {flex:1 1 11rem; min-width:0}
.sv-panel {background:var(--color-card); border:1px solid var(--color-line); border-radius:var(--radius-xl, .75rem); min-width:0; padding:1rem}
.sv-title {font-size:.925rem; font-weight:650; color:var(--color-ink); line-height:1.4; margin:0}
.sv-note,.sv-caption {font-weight:400; font-size:.75rem; color:var(--color-muted); line-height:1.6}
.sv-caption {display:block; margin-top:.125rem}
.sv-mono,.sv-data {font-family:var(--font-mono, 'JetBrains Mono', monospace); font-size:.8125rem; font-variant-numeric:tabular-nums}
.sv-data {font-size:.75rem}
.sv-error,.sv-tip,.sv-warning {background:var(--color-bad-soft); color:var(--color-bad); padding:.75rem; border-radius:.625rem; font-size:.8125rem}
.sv-tip {color:var(--color-info); background:var(--color-info-soft)}
.sv-warning {color:var(--color-warn); background:var(--color-warn-soft)}
.sv-actions {display:flex; gap:.375rem; flex-wrap:wrap; align-items:center}
.sv-actions > :is(button,input,select) {max-width:100%}
.sv-link {color:var(--color-info); font-size:.8125rem; font-weight:500; text-align:left; padding:.25rem 0; min-height:2.5rem; background:transparent; border:0}
.sirena-v2 [data-query-hints]:empty {display:none}
.sv-link + .sv-link {margin-inline-start:.5rem}
.sv-link:hover {text-decoration:underline; text-underline-offset:.2rem}
.sv-area .sv-blank {color:var(--color-muted); font-size:.875rem; padding:1.125rem .25rem; text-align:left}
.sv-facts {margin:0; display:grid; grid-template-columns:minmax(5rem,max-content) minmax(0,1fr); gap:.4rem 1rem; font-size:.8125rem}
.sv-facts dt {color:var(--color-muted); font-size:.75rem}
.sv-facts dd {margin:0; overflow-wrap:anywhere}
.sv-line,.sv-headline {padding:.8rem 0; display:flex; flex-wrap:wrap; align-items:center; gap:.5rem 1rem; border-top:1px solid var(--color-line)}
.sv-line:last-child {padding-bottom:0}
.sv-headline {font-size:.75rem; color:var(--color-muted); border:0; padding-bottom:.25rem}
.sv-list {display:flex; flex-direction:column; min-width:0}
.sv-list > :first-child {border-top:0; padding-top:0}
.sv-list > button {width:100%; min-height:2.5rem; text-align:left; padding:.75rem .4rem; border-top:1px solid var(--color-line); border-radius:.375rem}
.sv-list > button:hover {background:var(--color-soft)}
.sv-list > button:first-child {padding:.625rem .4rem; border-top:0}
.sv-list > button:last-child {padding-bottom:.625rem}
.sv-group {display:flex; align-items:stretch; flex-wrap:wrap; gap:.1875rem; background:var(--color-paper); padding:.1875rem; border-radius:.625rem; width:fit-content; max-width:100%; border:1px solid var(--color-line)}
.sv-group button {min-height:2.25rem; border-radius:.4375rem; font-size:.8125rem; color:var(--color-muted); padding:.25rem .675rem; flex:1 0 auto; font-weight:500}
.sv-group button:hover {color:var(--color-ink)}
.sv-group button[aria-pressed=true] {color:var(--color-brand); background:var(--color-soft); font-weight:600}
.sv-quick {display:inline-flex; align-items:center; min-height:2.25rem; background:var(--color-soft); border:1px solid var(--color-line); font-size:.75rem; border-radius:.5rem; text-align:left; padding:.35rem .625rem; font-weight:500}
.sv-quick:hover {color:var(--color-brand)}
.sv-label {display:flex; flex-direction:column; gap:.375rem; min-width:0; font-size:.75rem; font-weight:500; color:var(--color-muted)}
.sv-label > :is(select,input,textarea) {width:100%; min-height:2.5rem; font-weight:400; line-height:1.4}
.sv-label textarea {resize:vertical; max-height:25rem; tab-size:2}
.sv-check {min-height:2.5rem; display:inline-flex; gap:.5rem; align-items:center; padding:.3rem .1rem; font-size:.8125rem; font-weight:500; color:var(--color-ink)}
.sv-columns {display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,13rem),1fr)); gap:.75rem; min-width:0; align-items:end}
.sv-columns.sv-small {grid-template-columns:repeat(auto-fit,minmax(min(100%,9rem),1fr))}
.sv-pair,.sv-aside {display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:1rem; align-items:start}
.sv-aside {grid-template-columns:minmax(0,1.55fr) minmax(17rem,1fr)}
.sv-stat {display:block; margin:.125rem 0; font:600 1.15rem/1.35 var(--font-mono, monospace); font-variant-numeric:tabular-nums}
.sv-meter {height:.375rem; border-radius:.25rem; background:var(--color-soft-2); overflow:hidden; width:100%}
.sv-meter > span {display:block; height:100%; background:currentColor; border-radius:.25rem}
.sv-lookup {display:grid; grid-template-columns:minmax(0,1fr) minmax(0,.82fr) minmax(0,1.3fr) auto; align-items:end; gap:.5rem}
.sv-snippet {color:var(--color-muted); background:var(--color-paper); border:1px solid var(--color-line); padding:.75rem; border-radius:.5rem; font-size:.75rem; line-height:1.65; white-space:pre-wrap; overflow-wrap:anywhere; font-family:var(--font-mono, monospace)}
.sv-scroll {overflow:auto; overscroll-behavior:contain; max-height:23rem; min-width:0; padding:.125rem .25rem}
.sv-file {display:flex; flex-direction:column; gap:.625rem; padding:.9rem; border-radius:.625rem; background:var(--color-paper); border:1px dashed var(--color-field-edge); min-width:0; font-size:.8125rem}
.sv-code {font-family:var(--font-mono, monospace); font-size:.8125rem; line-height:1.6}
.sv-counter {display:inline-flex; align-items:center; justify-content:center; font:600 .8125rem/1.5 var(--font-mono, monospace); font-variant-numeric:tabular-nums; min-width:2.375rem; border-radius:.5rem; padding:.25rem .5rem; background:var(--color-soft)}
.sv-priority {display:grid; grid-template-columns:auto minmax(0,1fr) auto; gap:.7rem; align-items:center}
.sv-mark {width:.5rem; height:.5rem; border-radius:50%; display:inline-block; flex:none; background:currentColor}
.sv-help {color:var(--color-muted); font-size:.75rem}
.sv-help summary {min-height:2.5rem; padding:.625rem 0; color:var(--color-brand); cursor:pointer; font-size:.8125rem; font-weight:500}
.sv-divider {border:0; border-top:1px solid var(--color-line); margin:.125rem 0}
.sv-trace {list-style:none; padding:0; margin:0; --space:.625rem}
.sv-trace button {border:0; background:transparent; display:grid; grid-template-columns:4.5rem 1rem minmax(0,1fr) minmax(5rem,9rem) 1rem; align-items:center; gap:.675rem; width:100%; text-align:left; padding:var(--space) .5rem; border-radius:.5rem; --tone:var(--color-muted); line-height:1.35}
.sv-trace button[data-type=rule] {--tone:var(--color-info)}
.sv-trace button[data-type=panel] {--tone:var(--color-brand)}
.sv-trace button[data-type=verify] {--tone:var(--color-warn)}
.sv-trace button:hover {background:var(--color-soft)}
.sv-trace button[aria-pressed=true] {background:color-mix(in srgb,var(--tone) 9%,var(--color-card))}
.sv-trace time {color:var(--color-muted); font-size:.75rem; font-family:var(--font-mono, monospace); font-variant-numeric:tabular-nums}
.sv-trace .sv-track {align-self:stretch; position:relative; display:grid; place-items:center; color:var(--tone)}
.sv-trace .sv-track::before {content:''; position:absolute; inset:calc(0px - var(--space)) auto; width:1px; background:var(--color-line)}
.sv-trace li:first-child .sv-track::before {top:50%}
.sv-trace li:last-child .sv-track::before {bottom:50%}
.sv-trace .sv-mark {position:relative}
.sv-trace [data-type=panel] .sv-mark {border-radius:.125rem}
.sv-trace [data-type=verify] .sv-mark {border-radius:.075rem; transform:rotate(45deg)}
.sv-trace .sv-tag {color:var(--tone); text-align:right; font-size:.75rem; font-weight:550}
.sv-trace .sv-arrow {justify-self:center; width:7px; height:7px; border-right:1.5px solid var(--color-muted); border-bottom:1.5px solid var(--color-muted); transform:rotate(-45deg)}
.sv-trace [aria-pressed=true] .sv-arrow {transform:rotate(45deg); border-color:var(--tone)}
.sv-trace-detail {background:var(--color-paper); padding:.85rem; border-radius:.75rem}
.sv-alerts .sv-alert-bar {gap:.375rem}
.sv-alerts .sv-query {display:grid; grid-template-columns:minmax(0,11rem) minmax(0,1fr); gap:.5rem; min-width:0; flex:1 1 24rem}
.sv-alerts .sv-query > * {min-height:2.5rem}
.sv-alerts .sv-alert-bar > details {border:1px solid var(--color-line); border-radius:.5rem; background:var(--color-soft); padding:0 .65rem}
.sv-alerts .sv-alert-bar > details[open] {flex-basis:100%; background:var(--color-card)}
.sv-alerts .sv-alert-bar > details > summary {font-size:.8125rem; color:var(--color-muted); font-weight:500; line-height:1.25rem}
.sv-alerts .sv-alert-bar > details:is([open],:hover) > summary,
.sv-alerts .sv-filtered > details[data-panel="alert-filters"] > summary {color:var(--color-brand)}
.sv-alerts [data-alerts-clear-rule] {min-height:2.5rem; max-width:100%; text-align:left}
@container(max-width:46rem) {
  .sv-alerts .sv-query {flex-basis:100%; grid-template-columns:minmax(0,min(54%,12rem)) minmax(0,1fr)}
  .sv-alerts .sv-alert-bar > details:not([open]) {flex:1 1 auto; padding-inline:.375rem}
  .sv-alerts .sv-alert-bar > details > summary {font-size:.75rem; text-align:center}
  .sv-pair,.sv-aside {grid-template-columns:minmax(0,1fr)}
  .sv-lookup {grid-template-columns:repeat(2,minmax(0,1fr))}
  .sv-lookup > :nth-child(3) {grid-column:1/-1}
  .sv-lookup > :last-child {grid-column:1/-1; justify-self:start}
}
@container(max-width:35rem) {
  .sv-area:is([data-sv-section=overview],[data-sv-section=alerts]) > header h2 {display:none}
  .sv-area:is([data-sv-section=overview],[data-sv-section=alerts]) > header .sv-actions {width:100%}
  .sv-area > header :is([data-nav=security],[data-open-new-case]) {margin-inline-start:auto}
  .sv-area[data-sv-section=entities] > header .sv-group {width:auto; flex:1}
  .sv-area[data-sv-section=entities] > header .sv-group button {padding-inline:.35rem}
  .sv-area > header .sv-actions:not(:has(button)) {display:none}
  .sv-area[data-sv-section=entities] [data-sv-field=entity-kind] {flex-basis:100%}
  .sv-panel {padding:.8rem}
  .sv-group {width:100%}
  .sv-group button,.sv-quick {min-height:2.5rem}
  .sv-trace button {grid-template-columns:3.85rem .75rem minmax(0,1fr) .6rem; gap:.25rem .5rem; padding-inline:.25rem}
  .sv-trace time {grid-row:1/3; grid-column:1}
  .sv-trace .sv-track {grid-row:1/3; grid-column:2}
  .sv-trace .sv-tag {grid-row:2; grid-column:3; text-align:left}
  .sv-trace .sv-arrow {grid-row:1/3; grid-column:4}
  .sv-priority {grid-template-columns:auto minmax(0,1fr)}
  .sv-priority > :nth-child(3) {grid-column:2; justify-self:start}
}
@container(max-width:25rem) {
  .sv-group:has(button:nth-child(4)) button {flex-basis:40%}
}
@container(max-width:21rem) {
  .sv-facts {grid-template-columns:minmax(0,1fr); gap:.2rem}
  .sv-facts dt:not(:first-child) {margin-top:.4rem}
  .sv-lookup {grid-template-columns:minmax(0,1fr)}
}
@media (max-width:40rem) {
  .sirena-v2 [data-modal-backdrop] {padding:.4rem!important}
  .sirena-v2 [role=dialog] > div {padding: .8rem}
  .sirena-v2 .sv-label > :is(select,input,textarea) {font-size:1rem}
}
`;

const ORIGINS = { live:'Linux', panel:'Панель', windows:'Windows', import:'Импорт', archive:'Архив' };
const HUNT_ORIGINS = {live:'Рабочие данные', import:'Импорт', archive:'Архив', all:'Все источники'};
const ENTITY_LABELS = {ip:'IP-адрес', user:'Пользователь', process:'Процесс', file:'Файл', host:'Сервер', container:'Контейнер'};
const ENTITY_FIELDS = {ip:'source.ip', user:'user', process:'process', file:'file', host:'host', container:'entity_id'};
const FIELD_LABELS = {
  event_type:'Тип события', src_ip:'IP источника', username:'Пользователь', server_id:'Сервер', category:'Категория',
  severity:'Критичность', country:'Страна', asn:'ASN', src_port:'Порт источника', dst_ip:'IP назначения', dst_port:'Порт назначения',
  process_name:'Процесс', pid:'PID', file_path:'Файл', mitre_tactic:'Тактика MITRE', mitre_technique:'Техника MITRE',
  actor_key:'Идентификатор субъекта', entity_id:'Идентификатор объекта', origin:'Источник', source_origin:'Исходный источник', title:'Заголовок', summary:'Описание',
  cmdline:'Командная строка', raw_log:'Исходная запись', match_text:'В тексте',
};
const ALL_KEYS = Object.keys(FIELD_LABELS);
const GROUP_KEYS = ALL_KEYS.filter(key => !['title','summary','cmdline','raw_log','match_text'].includes(key));
const HUNT_LABELS = {...FIELD_LABELS,id:'Номер события',count:'Число повторов',server_label:'Имя сервера',details_json:'Подробности JSON'};
const NUMERIC_KEYS = ['id','count','server_id','pid','asn','src_port','dst_port'];
const HUNT_FIELDS = {src_port:'source.port',asn:'source.asn',dst_ip:'destination.ip',dst_port:'destination.port',event_type:'event.type', username:'user', src_ip:'source.ip', country:'source.country', server_id:'host', process_name:'process', file_path:'file'};
const QUERY_OPS = {'=':'равно','!=':'не равно','~':'содержит','^=':'начинается с','$=':'заканчивается на'};
const RULE_OPS = {'=':'','!=':'neq','~':'contains','^=':'startswith','$=':'endswith'};
const list = value => Array.isArray(value) ? value : [];
const rowsOf = dict => Object.entries(dict);
const empty = text => `<p class="sv-blank">${esc(text)}</p>`;
const errorNotice = text => text ? `<div class="sv-error" role="alert">${esc(text)}</div>` : '';
const help = text => `<div class="sv-note">${esc(text)}</div>`;
const pill = (value,tone='muted') => `<span class="sv-counter text-${tone}">${esc(value)}</span>`;
const isEvidence = item => !item?.origin || ['live','panel','windows'].includes(item.origin);
const isLinux = item => (!item?.origin || item.origin === 'live') && Number(item?.server_id) > 0;
const riskTone = risk => num(risk)>=80 ? 'bad' : num(risk)>=50 ? 'warn' : 'muted';

function utcStamp(value, part = 'full') {
  const ms = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(ms)) return '—';
  const iso = new Date(ms).toISOString();
  if (part === 'clock') return iso.slice(11,19);
  if (part === 'date') return iso.slice(0,10);
  if (part === 'field') return iso.slice(0,16);
  return iso.slice(0,19).replace('T',' ') + ' UTC';
}

function utcInput(value) {
  if (!value) return '';
  const stamp = Date.parse(value + 'Z');
  if (!Number.isFinite(stamp)) throw new Error('Проверьте время в UTC.');
  return new Date(stamp).toISOString();
}

function checkPeriod(from,to) {
  if (from && to && Date.parse(from) > Date.parse(to)) throw new Error('Начало периода должно быть раньше окончания.');
}

function fmtBytes(value) {
  if (value == null || !Number.isFinite(Number(value))) return '—';
  const units = ['Б','КиБ','МиБ','ГиБ','ТиБ'];
  let amount = Number(value), i = 0;
  while (Math.abs(amount) >= 1024 && i < units.length - 1) { amount /= 1024; i++; }
  return amount.toLocaleString('ru-RU',{maximumFractionDigits:2}) + ' ' + units[i];
}

function svOptions(options,selected) {
  return options.map(([key,label]) => `<option value="${esc(key)}"${String(key) === String(selected) ? ' selected' : ''}>${esc(label)}</option>`).join('');
}

function svField(key,label,value,options=null,attrs='') {
  const common = `data-sv-field="${esc(key)}" class="${INPUT_CLS}" ${attrs}`;
  const control = options ? `<select ${common}>${svOptions(options,value)}</select>`
    : `<input ${common} value="${esc(value)}" />`;
  return `<label class="sv-label"><span>${esc(label)}</span>${control}</label>`;
}

function svText(key,label,value,attrs='') {
  return `<label class="sv-label"><span>${esc(label)}</span><textarea data-sv-field="${esc(key)}" class="${INPUT_CLS} sv-code" spellcheck="false" ${attrs}>${esc(value)}</textarea></label>`;
}

function svCheck(key,label,checked,attrs='') {
  return `<label class="sv-check"><input type="checkbox" data-sv-field="${esc(key)}" ${checked ? 'checked' : ''} ${attrs}/>${esc(label)}</label>`;
}

function svBtn(action,label,value='',cls=BTN,disabled=false,extra='') {
  return `<button type="button" class="${cls}" data-sv="${esc(action)}" data-value="${esc(value)}"${disabled ? ' disabled' : ''} ${extra}>${esc(label)}</button>`;
}

function svTabs(action,label,items,current) {
  return `<div class="sv-group" role="group" aria-label="${esc(label)}">${items.map(([id,text])=>svBtn(action,text,id,'btn-press',false,`aria-pressed="${id===current}"`)).join('')}</div>`;
}

function svFacts(data) {
  const content = data.filter(([,v])=>v!==null && v!==undefined && v!=='')
    .map(([k,v,mono]) => `<dt>${esc(k)}</dt><dd${mono?' class="sv-mono"':''}>${esc(v)}</dd>`).join('');
  return content ? `<dl class="sv-facts">${content}</dl>` : '';
}

function svPager(action,offset,total,size=PAGE_SIZE) {
  const start = num(offset);
  return `<div class="sv-between"><span class="sv-note">${fmtNum(total ? start+1 : 0)}–${fmtNum(Math.min(start+size,total))} из ${fmtNum(total)}</span>
    <div class="sv-actions">${svBtn(action,'Назад',Math.max(0,start-size),BTN,!start)}${svBtn(action,'Вперёд',start+size,BTN,start+size>=total)}</div></div>`;
}

function svSignal(data) {
  return `<span class="sv-counter text-${riskTone(data.risk)}" title="Оценка риска">${data.risk == null ? '—' : fmtNum(data.risk)}</span>`;
}

function svOrigin(item) {
  const origin = item.origin || 'live';
  return `<span class="text-xs ${isEvidence(item)?'text-muted':'text-warn'}">${esc(ORIGINS[origin] || origin)}</span>`;
}

function svGroup(group) {
  return Object.entries(group || {}).map(([key,v]) => `${FIELD_LABELS[key] || key} · ${v}`).join(' / ');
}

function downloadBinary(data,filename,mime='application/octet-stream') {
  if (!data || typeof data !== 'string') throw new Error('Пустой файл.');
  const raw = atob(data);
  const bytes = new Uint8Array(raw.length);
  for (let i=0;i<raw.length;i++) bytes[i] = raw.charCodeAt(i);
  downloadBlob(filename,bytes,mime);
}

function bytesAsBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let raw = '';
  for (let i=0;i<bytes.length;i+=0x4000) raw += String.fromCharCode(...bytes.subarray(i,i+0x4000));
  return btoa(raw);
}

const SECTIONS = [
  { id: 'overview', label: 'Обзор' },
  { id: 'alerts', label: 'Инциденты' },
  { id: 'events', label: 'События' },
  { id: 'entities', label: 'Объекты' },
  { id: 'rules', label: 'Правила' },
  { id: 'analytics', label: 'Аналитика' },
  { id: 'security', label: 'Центр безопасности' },
  { id: 'sources', label: 'Источники' },
  { id: 'nodes', label: 'Ноды' },
  { id: 'ports', label: 'Порты' },
  { id: 'fail2ban', label: 'Fail2ban' },
  { id: 'response', label: 'Реагирование' },
  { id: 'manage', label: 'Управление' },
];

const OPERATOR_SECTIONS = new Set(['overview','alerts','events','entities']);
const MANAGEMENT = [
  ['Серверы и данные', [
    ['nodes', 'server', 'Серверы и агенты', 'Подключение, сбор событий и аудит защиты'],
    ['ports', 'activity', 'Открытые порты', 'Сетевые службы и изменения на серверах'],
    ['sources', 'logs', 'Источники и хранение', 'Состояние сбора, импорт журналов и архивы'],
  ]],
  ['Защита', [
    ['rules', 'search', 'Правила обнаружения', 'Условия срабатывания, шаблоны и проверка на истории'],
    ['response', 'ban', 'Блокировки и исключения', 'IP-адреса, автоматизация SSH и уведомления'],
    ['fail2ban', 'shield', 'Fail2ban', 'Состояние службы и заблокированные адреса'],
  ]],
];

const EMPTY_EVENTS_FILTER = {
  server_id: '',
  category: '',
  severity: '',
  src_ip: '',
  username: '',
  q: '',
  alert_id: '',
  alert_label: '',
  from: '',
  to: '',
  linked: '',
  offset: 0,
};

// Панель перемонтирует клиентский модуль при смене ctx.section (PluginWorkspaceView),
// поэтому фильтр перехода в «События» и список нод передаём через состояние уровня модуля.
let pendingEventsFilter = null;
// При реальном переходе панель пересоздаёт представление. Передаём только параметры, без выгрузок и результатов.
let pendingStudio = null;
let nextMountId = 0;

export function mount(container, ctx) {
  const mountId = ++nextMountId;
  let disposed = false;
  let section = SECTIONS.some((s) => s.id === ctx.section) ? ctx.section : 'overview';
  let autoRefresh = true;
  let loading = false;
  let loadError = '';
  let modalOpener = null;

  let sessionRole = ctx.readOnly ? 'guest' : ctx.role || null;
  let sectionRequest = 0;
  let nodesRequest;
  const isAdmin = () => sessionRole === 'admin';
  const canRead = () => isAdmin() || (sessionRole === 'operator' && OPERATOR_SECTIONS.has(section));
  const shouldPoll = () => canRead() && !['rules','sources','entities','manage'].includes(section)
    && !(section === 'events' && eventView === 'hunt');

  const security = { priority: '', data: null, request: 0, page: 0, kind: 'daily', report: 'daily', node: '', hours: {} };
  let overview = null;
  let windows = [];
  const windowsDraft = new Map();
  let nodes = [];
  let blockData = { blocks: [], active: 0, page: 0, total: 0, countries: [] };
  const blockFilters = { node: '', country: '', term: '', group: '1' };
  const blockSelection = new Map();
  let blockPage = 0;
  let blockSearch = '';
  let blockRequest = 0;
  let blockTimer;
  let blockPending = false;
  let exclusions = [];
  let settings = null;

  const hasPendingFilter = section === 'events' && pendingEventsFilter && pendingEventsFilter.role===ctx.role &&
    (Date.now() - pendingEventsFilter.ts) < 10000;
  const initialEventsFilter = hasPendingFilter
    ? { ...EMPTY_EVENTS_FILTER, ...pendingEventsFilter.filter, offset: 0 }
    : { ...EMPTY_EVENTS_FILTER };
  if (section !== 'events') pendingEventsFilter = null;

  const eventsState = {
    events: [], total: 0, loaded: false,
    filter: initialEventsFilter, request: 0,
  };

  let eventView = 'feed';
  const hunt = {
    q:'', origin:'live', from:'', to:'', import_id:null, result:null, offset:0,
    saved:null, name:'', error:'', request:0, pending:false, committed:null,
    condition:{field:'event_type',op:'=',value:'',join:'AND'}, savedError:'',
  };
  const entity = {kind:'ip',q:'',days:7,offset:0,data:null,detail:null,selected:'',request:0,history:[]};
  const detection = {data:null, editor:null, versions:null, view:'rules', sigma:'', behavior:null, query:'', error:''};
  const sources = {
    view:'quality', data:null, archives:null, policy:null, inspection:null, error:'', result:null,
    archivePage:0, archiveOffset:0, archiveTotal:0, archiveRequest:0,
    importer:{name:'',format:'jsonl',text:'',mapping:''}, fileName:'',
  };

  const transition = pendingStudio?.section === section && pendingStudio.role===ctx.role && Date.now() - pendingStudio.ts < 10000
    ? pendingStudio.options : null;
  pendingStudio = null;

  function applyStudioTransition(options) {
    if (!options) return;
    if (options.hunt) {
      eventView = 'hunt';
      Object.assign(hunt, {from:'',to:'',origin:'live',import_id:null,offset:0,result:null,committed:null,error:''},options.hunt);
    }
    if (options.entity) Object.assign(entity,{offset:0,history:[],detail:null,q:''},options.entity);
    if (options.rule) startRuleEditor(options.rule,null,options.replay);
    if (options.sources) sources.view = options.sources;
    if (options.caseId) hunt.caseId = options.caseId;
  }
  applyStudioTransition(transition);

  const alertsState = {
    alerts: [], total: 0, counts: { open: 0, ack: 0, investigating: 0, contained: 0, resolved: 0, false_positive: 0 }, loaded: false,
    sshSummary: null, request: 0, groups: [], maxId: 0, f2bSummary: null,
    filter: { status: 'open', severity: '', server_id: '', rule_id: '', q: '', idle_hours: '', offset: 0 },
  };
  const portsState = {
    ports: [],
    summary: { total: 0, external: 0, unexpected: 0, panel: 0, baseline: 0 },
    loaded: false,
    filter: { server_id: '', protocol: '', classification: '', q: '' },
  };
  let fail2banNodes = [];
  let fail2banTotals = null;
  const fail2banView = { q: '', checkAll: null };
  let hygieneNodes = [];
  let customRules = [];
  let automationRequest = 0;
  let automation = { rules: [], decisions: [] };
  let mitreMatrix = [];
  const analyticsState = {
    inline: false,
    fetching: false,
    country: '',
    hour: '',
    days: 7,
    data: null,
    loaded: false,
    error: '',
    requestId: 0,
  };
  const selectedAlerts = new Set();

  const busy = new Set();
  const modals = {
    automation: null, blocks: null, event: null, blockIp: null, logs: null, install: null, exclusion: null, mass: null,
    caseDetail: null, newCase: null, linkToCase: null, fail2ban: null, hygiene: null, pivot: null, rule: null, baseline: null,
    closeAlerts: null,
  };
  let logsData = { loading: false, text: '', nodeId: null };

  function closeAllModals() {
    if (modals.blocks?.running || (modals.automation && isBusy('automation'))) return;
    modals.automation = null;
    modals.blocks = null;
    modals.event = null; modals.blockIp = null; modals.logs = null; modals.install = null; modals.exclusion = null; modals.mass = null;
    modals.caseDetail = null; modals.newCase = null; modals.linkToCase = null; modals.fail2ban = null; modals.hygiene = null; modals.pivot = null; modals.rule = null; modals.baseline = null;
    modals.closeAlerts = null;
  }

  function hasOpenModal() {
    return Boolean(
      modals.automation || modals.blocks || modals.event || modals.blockIp || modals.logs || modals.install || modals.exclusion || modals.mass
      || modals.caseDetail || modals.newCase || modals.linkToCase || modals.fail2ban || modals.hygiene || modals.pivot || modals.rule || modals.baseline
      || modals.closeAlerts
    );
  }

  function isBusy(key) {
    return busy.has(key);
  }

  function setBusy(key, on) {
    if (on) busy.add(key); else busy.delete(key);
  }

  function nodeName(serverId) {
    const node = nodes.find((n) => Number(n.server_id) === Number(serverId));
    const servers = ctx.getServers?.() ?? ctx.servers;
    const fallback = list(servers).find(row=>!row.remote_panel_id && Number(row.id)===Number(serverId));
    return node?.name || fallback?.name || `#${serverId}`;
  }

  function toast(msg, type) {
    ctx.toast?.(msg, type);
  }

  function switchStudio(next, options) {
    closeAllModals();
    applyStudioTransition(options);
    if (section !== next && ctx.onNavigateSection) pendingStudio = {section:next,ts:Date.now(),role:ctx.role,options};
    navigate(next);
  }

  function navigate(next) {
    if (!SECTIONS.some((s) => s.id === next)) return;
    if (next !== 'events') pendingEventsFilter = null;
    if (next !== section) { loadError = ''; clearTimeout(onInputDebounced.timer); }
    if (next !== 'response') { blockSelection.clear(); clearTimeout(blockTimer); }
    const remount = next !== section && ctx.version && ctx.onNavigateSection;
    section = next;
    try { ctx.onNavigateSection?.(next); } catch { /* локальная навигация */ }
    // Панель меняет раздел перемонтированием. Не запускаем с прежнего экрана
    // второй поиск или чтение архива. При автономном встраивании грузим здесь.
    if (remount) {
      setTimeout(()=>{ if (!disposed && section===next) void loadSection(); },0);
    } else void loadSection();
  }

  function openEventsWithFilter(patch,fromAnalytics=false) {
    const nextFilter = { ...EMPTY_EVENTS_FILTER, ...patch, offset: 0 };
    if ((section === 'analytics' || fromAnalytics) && !patch.alert_id) {
      const now = new Date();
      nextFilter.from = new Date(Date.UTC(now.getUTCFullYear(),now.getUTCMonth(),now.getUTCDate()-analyticsState.days+1)).toISOString();
      nextFilter.to = now.toISOString();
    } else if (section === 'overview' && !patch.alert_id) {
      nextFilter.from = new Date(Date.now()-86400000).toISOString();
      nextFilter.to = new Date().toISOString();
    }
    if (!isAdmin() && !nextFilter.alert_id) {
      openHunt(nextFilter.src_ip ? 'source.ip = ' + JSON.stringify(nextFilter.src_ip) :
        nextFilter.category ? 'category = ' + JSON.stringify(nextFilter.category) : '', {from:nextFilter.from,to:nextFilter.to});
      return;
    }
    eventView = 'feed';
    eventsState.filter = nextFilter;
    eventsState.events = [];
    eventsState.total = 0;
    eventsState.loaded = false;
    if (section !== 'events') {
      if (ctx.onNavigateSection) pendingEventsFilter = { filter: { ...nextFilter }, ts: Date.now(), role:ctx.role, fromMountId: mountId };
      navigate('events');
    } else {
      pendingEventsFilter = null;
      render();
      void loadSection();
    }
  }

  // ---------- Загрузка данных ----------

  async function loadSection(silent = false) {
    if (disposed) return;
    const request = ++sectionRequest;
    const stale = () => disposed || request !== sectionRequest;
    if (!silent) { loading = true; render(); }
    try {
      if (!sessionRole) {
        const session = await apiFetch(ctx,'/session');
        if (stale()) return;
        // Старые автономные встраивания без version знали только readOnly.
        sessionRole = session?.role || (ctx.version ? 'guest' : 'admin');
      }
      if (!canRead()) return;
      if (sessionRole === 'operator' && section === 'events' && !eventsState.filter.alert_id) eventView = 'hunt';
      if (section === 'overview') {
        const data = await apiFetch(ctx, '/overview');
        if (stale()) return;
        overview = data;
        if (Array.isArray(data?.nodes)) nodes = mergeNodes(data.nodes);
      } else if (section === 'security') {
        const params = new URLSearchParams({ kind: security.kind, node: security.node });
        const data = await apiFetch(ctx, '/security?' + params);
        if (stale()) return;
        security.data = data;
        nodes = mergeNodes(data.nodes);
        if (security.node && !data.nodes.some(n => String(n.server_id) === security.node)) {
          security.node = '';
          return loadSection(true);
        }
      } else if (section === 'events') {
        if (eventView === 'hunt') {
          if (!hunt.saved) void loadSavedSearches();
          await runHunt(hunt.offset);
        } else await loadEvents();
      } else if (section === 'analytics') {
        await loadAnalytics(silent);
      } else if (section === 'alerts') {
        await loadAlerts();
      } else if (section === 'entities') {
        await loadEntities();
      } else if (section === 'rules') {
        const data = await apiFetch(ctx,'/detection');
        if (stale()) return;
        detection.data = data;
        if (!detection.behavior) detection.behavior = {...data.behavior};
      } else if (section === 'sources') {
        const data = await apiFetch(ctx,'/sources');
        if (stale()) return;
        sources.data = data;
        if (!sources.policy && data.storage?.policy) sources.policy = structuredClone(data.storage.policy);
        if (sources.view === 'archives') await loadArchives();
      } else if (section === 'ports') {
        await loadPorts();
      } else if (section === 'fail2ban') {
        const f2b = await apiFetch(ctx, '/fail2ban');
        if (stale()) return;
        fail2banNodes = Array.isArray(f2b?.nodes) ? f2b.nodes : [];
        fail2banTotals = f2b?.totals || null;
      } else if (section === 'nodes') {
        const [data, f2b, hyg] = await Promise.all([
          apiFetch(ctx, '/nodes'),
          apiFetch(ctx, '/fail2ban').catch(() => ({ nodes: [] })),
          apiFetch(ctx, '/hygiene').catch(() => ({ nodes: [] })),
        ]);
        if (stale()) return;
        nodes = Array.isArray(data?.nodes) ? data.nodes : [];
        windows = data?.windows || [];
        fail2banNodes = Array.isArray(f2b?.nodes) ? f2b.nodes : [];
        fail2banTotals = f2b?.totals || null;
        hygieneNodes = Array.isArray(hyg?.nodes) ? hyg.nodes : [];
      } else if (section === 'response') {
        await Promise.all([loadBlocks(), loadExclusions(), loadSettings(), loadRules(), loadAutomation()]);
      }
      if (stale()) return;
      if (!nodes.length && ['response','ports','alerts','events','rules'].includes(section)) void loadNodesQuiet();
      loadError = '';
    } catch (err) {
      if (!stale()) loadError = errText(err, 'Не удалось загрузить данные');
    } finally {
      if (!stale()) {
        loading = false;
        render();
      }
    }
  }

  function mergeNodes(list) {
    const byId = new Map(nodes.map((n) => [Number(n.server_id), n]));
    for (const n of list) byId.set(Number(n.server_id), { ...byId.get(Number(n.server_id)), ...n });
    return [...byId.values()];
  }

  async function loadEvents() {
    const request = ++eventsState.request;
    checkPeriod(eventsState.filter.from,eventsState.filter.to);
    const data = await apiFetch(ctx, `/events?${eventsQueryString()}`);
    if (disposed || request !== eventsState.request) return;
    if (pendingEventsFilter && pendingEventsFilter.fromMountId !== mountId) {
      pendingEventsFilter = null;
    }
    eventsState.events = Array.isArray(data?.events) ? data.events : [];
    eventsState.total = num(data?.total, eventsState.events.length);
    if (eventsState.filter.alert_id && data?.alert?.title && !eventsState.filter.alert_label) {
      eventsState.filter.alert_label = String(data.alert.title);
    }
    eventsState.loaded = true;
  }

  async function loadNodesQuiet() {
    if (nodesRequest || sessionRole === 'guest') return;
    nodesRequest = apiFetch(ctx, isAdmin() ? '/nodes' : '/overview');
    try {
      const data = await nodesRequest;
      if (disposed) return;
      nodes = mergeNodes(list(data?.nodes));
      if (nodes.length && !hasOpenModal()) render();
    } catch { nodesRequest = null; }
  }

  async function loadAnalytics(silent = false) {
    const days = analyticsState.days;
    const requestId = ++analyticsState.requestId;
    if (!silent) analyticsState.error = '';
    try {
      const data = await apiFetch(ctx, `/analytics?days=${days}`);
      if (disposed || requestId !== analyticsState.requestId || days !== analyticsState.days) return;
      analyticsState.data = data && typeof data === 'object' ? data : {};
      if (!data?.threats?.countries?.some(c => c.code === analyticsState.country)) analyticsState.country = '';
      analyticsState.loaded = true;
      analyticsState.error = '';
      void apiFetch(ctx, `/analytics/mitre?days=${days}`).then((m) => {
        if (disposed || requestId !== analyticsState.requestId) return;
        mitreMatrix = Array.isArray(m?.matrix) ? m.matrix : [];
        render();
      }).catch(() => {});
    } catch (err) {
      if (disposed || requestId !== analyticsState.requestId || days !== analyticsState.days) return;
      analyticsState.loaded = true;
      analyticsState.error = errText(err, 'Не удалось загрузить аналитику');
    }
  }

  async function overviewAnalysis() {
    if (!isAdmin() || analyticsState.fetching || section!=='overview') return;
    analyticsState.inline = analyticsState.fetching = true;
    render();
    try { await loadAnalytics(); }
    finally {
      analyticsState.fetching = false;
      if (!disposed && section==='overview') render();
    }
  }

  async function loadAlerts() {
    const request = ++alertsState.request;
    const f = alertsState.filter;
    const params = new URLSearchParams();
    if (f.status && f.status !== 'all') params.set('status', f.status);
    if (f.severity) params.set('severity', f.severity);
    if (f.server_id) params.set('server_id', f.server_id);
    if (f.rule_id) params.set('rule_id', f.rule_id);
    if (f.q) params.set('q', f.q);
    if (f.idle_hours) params.set('idle_hours', f.idle_hours);
    params.set('groups', '1');
    params.set('limit', String(PAGE_SIZE));
    params.set('offset', String(f.offset));
    const data = await apiFetch(ctx, `/alerts?${params.toString()}`);
    if (disposed || request !== alertsState.request) return;
    alertsState.alerts = Array.isArray(data?.alerts) ? data.alerts : [];
    alertsState.total = num(data?.total, alertsState.alerts.length);
    if (data?.counts) {
      alertsState.counts = {
        open: num(data.counts.open),
        ack: num(data.counts.ack),
        investigating: num(data.counts.investigating),
        contained: num(data.counts.contained),
        resolved: num(data.counts.resolved),
        false_positive: num(data.counts.false_positive),
      };
    }
    alertsState.sshSummary = data?.ssh_summary && num(data.ssh_summary.alerts) > 0 ? data.ssh_summary : null;
    alertsState.groups = Array.isArray(data?.groups) ? data.groups : [];
    alertsState.maxId = num(data?.max_id);
    alertsState.closable = num(data?.closable);
    // Запоминаем фильтр загруженной выборки: массовое закрытие не должно
    // захватывать инциденты, попавшие под позднее изменённые поля фильтра.
    alertsState.loadedFilter = { max_id: num(data?.max_id) || 1 };
    if (f.status && f.status !== 'all') alertsState.loadedFilter.status = f.status;
    if (f.severity) alertsState.loadedFilter.severity = f.severity;
    if (f.server_id) alertsState.loadedFilter.server_id = Number(f.server_id);
    if (f.rule_id) alertsState.loadedFilter.rule_id = f.rule_id;
    if (f.q) alertsState.loadedFilter.q = f.q;
    if (f.idle_hours) alertsState.loadedFilter.idle_hours = Number(f.idle_hours);
    alertsState.f2bSummary = data?.fail2ban_summary || null;
    alertsState.loaded = true;
  }

  async function loadBlocks() {
    const id = ++blockRequest;
    const params = new URLSearchParams({ ...blockFilters, page: String(blockPage), search: blockSearch });
    let data;
    try {
      data = await apiFetch(ctx, '/blocks/page?' + params);
    } catch (e) {
      if (disposed || id !== blockRequest) return false;
      throw e;
    }
    if (disposed || id !== blockRequest) return false;
    blockPending = false;
    blockData = data;
    blockPage = data.page;
    return true;
  }

  async function loadExclusions() {
    try {
      const data = await apiFetch(ctx, '/exclusions');
      if (disposed) return;
      exclusions = Array.isArray(data?.exclusions) ? data.exclusions : [];
    } catch { /* noop */ }
  }

  async function loadSettings() {
    if (settings) return;
    try {
      const data = await apiFetch(ctx, '/settings');
      if (disposed) return;
      settings = data?.settings && typeof data.settings === 'object' ? data.settings : (data || {});
    } catch { settings = settings || {}; }
  }

  async function loadPorts() {
    const p = new URLSearchParams();
    const f = portsState.filter;
    if (f.server_id) p.set('server_id', f.server_id);
    if (f.protocol) p.set('protocol', f.protocol);
    if (f.classification) p.set('classification', f.classification);
    if (f.q) p.set('q', f.q);
    const data = await apiFetch(ctx, `/ports?${p.toString()}`);
    if (disposed) return;
    portsState.ports = Array.isArray(data?.ports) ? data.ports : [];
    portsState.summary = data?.summary || { total: 0, external: 0, unexpected: 0, panel: 0, baseline: 0 };
    portsState.loaded = true;
  }

  async function loadRules() {
    try {
      const data = await apiFetch(ctx, '/rules');
      if (disposed) return;
      customRules = Array.isArray(data?.rules) ? data.rules : [];
    } catch { /* noop */ }
  }

  async function openCaseDetail(alertId) {
    closeAllModals();
    modals.caseDetail = {
      id: alertId,
      loading: true,
      data: null,
      tab: 'timeline', order:'fact', traceId:null, tracePage:null, draft:{},
      searchQ: '',
      searchCategory: '',
      searchDone: false,
      searchResults: [],
      selectedEventIds: new Set(),
    };
    const pending = modals.caseDetail;
    render();
    try {
      const data = await apiFetch(ctx, `/alerts/${alertId}`);
      if (disposed || modals.caseDetail!==pending) return;
      modals.caseDetail.data = data;
      modals.caseDetail.loading = false;
      render();
    } catch (err) {
      if (disposed || modals.caseDetail!==pending) return;
      toast(errText(err, 'Не удалось загрузить карточку инцидента'), 'error');
      modals.caseDetail = null;
      render();
    }
  }

  async function openIpPivot(ip) {
    if (!ip) return;
    closeAllModals();
    modals.pivot = { ip, loading: true, data: null };
    render();
    try {
      const data = await apiFetch(ctx, `/pivot/ip/${encodeURIComponent(ip)}`);
      if (disposed || modals.pivot?.ip !== ip) return;
      modals.pivot.data = data;
      modals.pivot.loading = false;
      render();
    } catch (err) {
      if (disposed) return;
      toast(errText(err, 'Не удалось загрузить сводку по IP'), 'error');
      modals.pivot = null;
      render();
    }
  }

  // ---------- Шапка и навигация ----------

  function renderManagement() {
    return `<nav aria-label="Управление Сиреной" class="sv-pair">${MANAGEMENT.map(([title,items])=>`
      <section class="sv-stack sv-tight">
        <h3 class="sv-title">${title}</h3>
        <div class="sv-tools">${items.map(([id,glyph,label,description])=>`
          <button type="button" class="sv-tool btn-press" data-nav="${id}">
            <span class="sv-tool-icon">${icon(glyph,'')}</span>
            <span><strong>${label}</strong><span class="sv-caption">${description}</span></span>
          </button>`).join('')}</div>
      </section>`).join('')}</nav>`;
  }

  function renderTopbar() {
    if (section === 'manage') return '';
    const titles = {
      overview: 'Состояние защиты', security: 'Отчёты и аудит', analytics: 'Аналитика',
      alerts: 'Инциденты безопасности', ports: 'Порты нод',
      nodes: 'Серверы и агенты', response: 'Блокировки и исключения',
      rules:'Правила обнаружения', sources:'Источники и хранение', fail2ban:'Fail2ban на нодах',
    };
    let primary = '';
    if (section === 'overview' && isAdmin()) primary = `<button type="button" data-nav="security" class="${BTN}">${icon('logs', 'h-4 w-4')}Отчёты и аудит</button>`;
    if (!ctx.readOnly) {
      if (section === 'alerts') primary = `<button type="button" data-open-new-case class="${BTN_PRIMARY}">Новое дело</button>`;
      if (section === 'rules' && !detection.editor) primary = svBtn('rule-new','Создать правило','',BTN_PRIMARY);
      if (section === 'ports') primary = `<button type="button" data-ports-scan-all class="${BTN_PRIMARY}" ${isBusy('ports-scan') ? 'disabled' : ''}>${isBusy('ports-scan') ? 'Сканирование…' : 'Сканировать все ноды'}</button>`;
      if (section === 'nodes' && nodes.length) primary = `<button type="button" data-hygiene-scan-all class="${BTN_PRIMARY}" ${isBusy('hygiene-all') ? 'disabled' : ''}>${isBusy('hygiene-all') ? 'Проверка…' : 'Аудит Linux'}</button>`;
    }
    const infrastructure = [['sources','Источники'],['nodes','Ноды'],['ports','Порты'],['fail2ban','Fail2ban']];
    const subnav = ctx.sectionParent === 'manage'
      ? '<div><button class="sv-link" type="button" data-nav="manage">← Управление</button></div>'
      : infrastructure.some(([id])=>id===section)
      ? `<nav class="sv-wrap" aria-label="Инфраструктура">${infrastructure.map(([id,name])=>
        `<button class="${section===id?BTN_PRIMARY:BTN}" type="button" data-nav="${id}" ${section===id?'aria-current="page"':''}>${name}</button>`).join('')}</nav>`
      : ['analytics','security'].includes(section)?`<div><button class="sv-link" type="button" data-nav="overview">← К сводке</button></div>`:'';
    return `${subnav}<header class="flex flex-wrap items-center justify-between gap-3">
      ${section === 'events' || section === 'entities' ? renderSearchModes() :
        `<h2 class="text-xl font-semibold text-ink">${titles[section]}</h2>`}
      <div class="sv-actions">
        ${shouldPoll() ? `
        <button type="button" data-toggle-autorefresh class="sv-refresh btn-press" aria-pressed="${autoRefresh}" aria-label="Автообновление каждые 15 секунд" title="Автообновление каждые 15 секунд">
          Авто ${autoRefresh ? '15 с' : 'выкл'}
        </button>` : ''}
        ${section === 'events' && eventView === 'hunt' || section === 'entities' && !entity.selected || section === 'rules' && detection.editor ? '' :
          `<button type="button" data-refresh class="sv-refresh btn-press" aria-label="Обновить" title="Обновить" ${loading ? 'disabled' : ''}>${icon('refresh', 'h-4 w-4')}</button>`}
        ${primary}
      </div>
    </header>`;
  }

  function statCard(label, value, sub = '', iconName = 'activity', tone = '', target = '') {
    const open = target ? `button type="button" data-nav="${target}"` : 'div';
    return `<${open} class="min-w-0 p-3 text-left bg-card ${target ? 'btn-press hover:bg-soft' : ''}">
      <span class="flex items-center justify-between gap-2 text-xs text-muted">
        ${esc(label)}<span class="shrink-0 ${tone || 'text-faint'}">${icon(iconName, 'h-4 w-4')}</span>
      </span>
      <span class="block mt-1 text-xl font-semibold font-mono tabular-nums text-ink break-all">${esc(value)}</span>
      ${sub ? `<span class="block mt-1 text-xs text-muted">${sub}</span>` : ''}
    </${target ? 'button' : 'div'}>`;
  }

  // ---------- Центр безопасности ----------

  const priorities = ['', 'Высокий', 'Средний', 'Низкий'];
  const scoreDelta = value => value == null ? '—' : value > 0 ? '+' + value : String(value);

  function auditPanels(s) {
    const tasks = s.recommendations || [];
    const changes = s.changes || [];
    const visible = tasks.filter(t => !security.priority || t.priority === Number(security.priority));
    const filters = priorities.map((label, index) => {
      const key = String(index || '');
      return `<button type="button" class="${security.priority === key ? BTN_PRIMARY : BTN}" aria-pressed="${security.priority === key}" data-priority="${index}">${label || 'Все'} · ${index ? tasks.filter(t => t.priority === index).length : tasks.length}</button>`;
    }).join('');
    return disclosure(container, 'priorities', 'Рекомендации · ' + tasks.length, `
      <div class="flex flex-wrap gap-2">${filters}</div>
      <div style="max-height:22rem;overflow:auto" class="space-y-2">${visible.map(t => `
        <div class="bg-card rounded-xl p-3 flex flex-wrap items-center justify-between gap-2">
          <div class="min-w-0 flex-1">
            <div class="text-xs ${t.priority === 1 ? 'text-bad' : t.priority === 2 ? 'text-warn' : 'text-muted'}">${priorities[t.priority]} · ${esc(nodeName(t.server_id))}</div>
            <div class="text-sm text-ink break-words">${esc(t.title)}</div>
            <div class="text-xs text-muted break-words">${esc(t.fix)}</div>
          </div>
          <button type="button" data-node-hygiene="${t.server_id}" class="${BTN}">Аудит</button>
        </div>`).join('') || '<p class="text-xs text-muted">Рекомендаций нет</p>'}</div>`) +
      disclosure(container, 'audit-changes', 'Изменения конфигурации и доступа · ' + changes.length, `
        <p class="text-xs text-muted">Фильтры хронологии · ${security.node ? esc(nodeName(security.node)) : 'все ноды'} · ${security.kind === 'daily' ? '24 часа' : '7 дней'}. До 50 последних записей.</p>
        <div class="space-y-2" style="max-height:20rem;overflow:auto">${changes.map(c => `
          <div class="rounded-xl bg-card p-3 break-words">
            <div class="text-xs text-muted">${esc(fmtTime(c.ts))} · ${esc(nodeName(c.server_id))}</div>
            <div class="text-sm text-ink">${esc(c.title || c.changes.join(' · '))}</div>
            ${c.title && c.changes.length ? `<div class="text-xs text-muted">${c.changes.map(esc).join(' · ')}</div>` : ''}
          </div>`).join('') || '<p class="text-xs text-muted">Изменений за период не зарегистрировано</p>'}</div>`);
  }

  function renderAuditHistory(m) {
    if (section !== 'security') return '';
    const n = security.data?.nodes.find(item => item.server_id === m.server_id);
    if (!n) return '';
    const history = n.history || [];
    const p = n.audit_policy || {};
    const select = (field, title, values, units) => `<label class="block text-xs text-muted">${title}
      <select class="${INPUT_CLS}" data-audit-option="${field}">${values.map(v =>
        `<option value="${v}" ${v === (m[field] ?? p[field] ?? 0) ? 'selected' : ''}>${v ? v + units : 'Выключено'}</option>`).join('')}</select></label>`;
    return `
      ${n.installed && !ctx.readOnly ? disclosure(container, 'audit-options', 'Аудит и Telegram · ' + (p.hours ? 'каждые ' + p.hours + ' ч' : 'вручную'), `
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          ${select('hours','Интервал аудита',[0,6,12,24,168],' ч')}
          ${select('drop_points','Падение оценки для Telegram',[0,1,5,10,20],' б.')}
        </div>
        <p class="text-xs text-muted">Сравнение с предыдущей успешной проверкой, в том числе ручной. В чат поступят название ноды и обе оценки.</p>
        ${p.next_at ? `<p class="text-xs text-muted">Следующая проверка · ${esc(fmtTime(p.next_at))}</p>` : ''}
        <button type="button" data-audit-save="${n.server_id}" class="${BTN}" ${isBusy('audit-save') ? 'disabled' : ''}>Сохранить</button>`) : ''}
      ${p.error ? '<p class="text-xs text-bad">Проверка по расписанию не удалась. Повтор через час.</p>' : ''}
      ${history.length ? `<div class="rounded-xl bg-paper p-3 space-y-2">
        <div class="text-sm font-semibold text-ink">История оценок · ${history.length}</div>
        <div class="flex gap-1 items-end" style="height:54px">${[...history].reverse().map(h =>
          `<span class="rounded-lg" title="${esc(fmtTime(h.checked_at))} · ${h.score}/100" style="flex:1;max-width:28px;min-height:2px;height:${h.score}%;background:var(--color-${h.delta < 0 ? 'warn' : 'info'})"></span>`).join('')}</div>
        <div style="max-height:10rem;overflow:auto">${history.map(h => `
          <div class="text-xs text-muted border-t border-line py-2">
            <b class="text-ink">${h.score}/100 · ${scoreDelta(h.delta)}</b> · ${esc(fmtTime(h.checked_at))} · ${h.source === 'scheduled' ? 'по расписанию' : h.source === 'import' ? 'до обновления' : 'вручную'}
            ${h.changes.length ? '<div>' + h.changes.map(esc).join(' · ') + '</div>' : ''}
            ${h.delivery ? `<div>Telegram · ${h.delivery === 'sent' ? 'отправлено' : 'нет подтверждения'}</div>` : ''}
          </div>`).join('')}</div>
      </div>` : ''}`;
  }

  async function saveAuditPolicy(id) {
    const m = modals.hygiene;
    if (!m || m.server_id !== id || ctx.readOnly || isBusy('audit-save')) return;
    const p = security.data.nodes.find(n => n.server_id === id)?.audit_policy || {};
    const hours = m.hours ?? p.hours ?? 0;
    const drop_points = m.drop_points ?? p.drop_points ?? 0;
    if ((hours || drop_points) && !await ctx.confirm?.({
      title: 'Сохранить настройки аудита?',
      message: `${m.name} · ${hours ? 'проверка каждые ' + hours + ' ч' : 'ручной аудит'} · ${drop_points ? 'Telegram при падении оценки от ' + drop_points + ' б.' : 'уведомления выключены'}`,
      confirmLabel: 'Сохранить',
    })) return;
    await withBusy('audit-save', async () => {
      await apiFetch(ctx, '/security/audit', { method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ server_id: id, hours, drop_points }) });
      await loadSection(true);
      toast('Настройки аудита сохранены', 'success');
    });
  }

  function printSecurityReport() {
    const s = security.data;
    const report = s.reports[security.report];
    const page = window.open('', '_blank');
    if (!page) { toast('Разрешите открытие окна для сохранения PDF', 'error'); return; }
    page.opener = null;
    const tasks = s.recommendations || [];
    page.document.title = 'Sirena · ' + report.period;
    const css = page.document.createElement('style');
    css.textContent = `
      @page {size:A4; margin:17mm}
      body{color:#182634;font:11pt/1.45 Arial,sans-serif;max-width:180mm;margin:0 auto;overflow-wrap:anywhere}
      header{color:#05665e;font-weight:bold;letter-spacing:2px;border-bottom:3px solid #08786d;padding-bottom:8px}
      h1{font-size:23pt;margin:14px 0 0}h2{font-size:15pt;margin:22px 0 8px;break-after:avoid}
      small{font-size:9pt;color:#536579}table{width:100%;border-collapse:collapse;font-size:10pt;table-layout:fixed}
      th,td{text-align:left;padding:7px 4px;border-bottom:1px solid #cdd9df}th{color:#05665e}
      tr,article{break-inside:avoid}article{padding:9px 0;border-top:1px solid #d6e1e7}
      .kpi{display:flex;gap:12px;margin:18px 0}.kpi div{flex:1;border-left:3px solid #08786d;padding-left:9px}
      .kpi b{display:block;font-size:19pt} .priority{font-weight:bold;color:#066a64}
      @media screen{body{padding:24px}}
    `;
    page.document.head.append(css);
    const metric = (label,value) => `<div><small>${label}</small><b>${esc(value)}</b></div>`;
    page.document.body.innerHTML = `<header>SIRENA &nbsp; / &nbsp; БЕЗОПАСНОСТЬ</header>
      <h1>${security.report === 'weekly' ? 'Недельный отчёт' : 'Сводка за сутки'}</h1>
      <small>${esc(report.period)} UTC · сформировано ${esc(fmtTime(new Date().toISOString()))}</small>
      <div class="kpi">${metric('События',fmtNum(report.events))}${metric('Новые инциденты',fmtNum(report.incidents))}${metric('Блокировки',fmtNum(report.blocks))}</div>
      <small>По сохранённым данным. Срок хранения · ${num(s.retention_days)} дн.</small>
      <h2>Текущее состояние нод</h2>
      <p>Агенты на связи · ${s.healthy} из ${s.nodes.length} &nbsp; Незакрытые инциденты · ${s.incidents} &nbsp; Критические · ${s.critical}</p>
      <table><thead><tr><th>Нода</th><th>Оценка</th><th>Изменение</th><th>Проверка</th><th>Инциденты</th></tr></thead><tbody>
      ${s.nodes.map(n => `<tr><td>${esc(n.name || '#' + n.server_id)}</td><td>${n.score ?? '—'}</td>
      <td>${scoreDelta(n.history?.[0]?.delta)}</td><td>${n.audit_stale ? 'Устарела' : n.checked_at ? esc(fmtTimeShort(n.checked_at)) : 'Нет данных'}</td><td>${n.incidents}</td></tr>`).join('')}</tbody></table>
      <h2>Рекомендации · ${tasks.length}</h2>
      ${tasks.map(t => `<article><small class="priority">${priorities[t.priority]} · ${esc(nodeName(t.server_id))}</small><br>
      <b>${esc(t.title)}</b><br>${esc(t.fix)}</article>`).join('') || 'Нет рекомендаций'}`;
    page.focus();
    page.print();
  }

  function renderSecurity() {
    const s = security.data;
    if (loadError || !s) return `<div class="text-sm text-muted">${esc(loadError || 'Загрузка…')}</div>`;
    const status = { running: 'На связи', error: 'Ошибка', stopped: 'Остановлен', stale: 'Нет синхронизации', missing: 'Нет агента' };
    const total = s.nodes.length;
    const last = Math.max(0, Math.ceil(total / 5) - 1);
    security.page = Math.min(last, Math.max(0, security.page));
    const offset = security.page * 5;
    const nodeRows = s.nodes.slice(offset, offset + 5).map(n => {
      const color = n.score == null || n.audit_stale ? 'muted' : n.score >= 80 ? 'ok' : n.score >= 50 ? 'warn' : 'bad';
      const agentTone = n.agent === 'running' ? 'text-ok' : n.agent === 'missing' ? 'text-muted' : 'text-warn';
      return `<div class="border-t border-line py-3 space-y-2">
        <div class="flex flex-wrap justify-between items-center gap-2">
          <div class="min-w-0">
            <div class="flex flex-wrap gap-2 items-center">
              <strong class="text-sm text-ink break-all">${esc(n.name || '#' + n.server_id)}</strong>
              <span class="text-xs ${agentTone}">${status[n.agent]}</span>
              ${n.critical ? `<span class="text-xs text-bad">Критических · ${n.critical}</span>` : ''}
            </div>
            <div class="text-xs text-muted mt-1">Синхронизация · ${n.last_sync_at ? esc(fmtTime(n.last_sync_at)) : 'нет данных'} · Незакрытых · ${n.incidents}</div>
          </div>
          <div style="width:10rem">
            <div class="flex justify-between gap-2 text-xs">
              <span class="text-muted">${n.audit_stale ? 'Аудит устарел' : 'Аудит'}</span>
              <b style="color:var(--color-${color})">${n.score === null ? 'Нет проверки' : n.score + '/100'}</b>
            </div>
            <div class="bg-soft rounded-lg mt-1"><div class="rounded-lg" style="height:5px;width:${n.score ?? 0}%;background:var(--color-${color})"></div></div>
          </div>
        </div>
        ${n.last_error ? `<div class="text-xs text-bad break-all">${esc(n.last_error)}</div>` : ''}
        ${n.findings.length ? `<div class="text-xs text-muted">Проверить · ${n.findings.map(esc).join(' · ')}</div>` : ''}
        <div class="flex gap-2 flex-wrap items-center">
          <button type="button" class="${BTN}" data-node-hygiene="${n.server_id}">Аудит</button>
          <button type="button" class="${BTN}" data-security-node="${n.server_id}">Хронология</button>
          ${n.installed && !ctx.readOnly ? `<button type="button" class="${BTN}" data-node-sync="${n.server_id}" ${isBusy('node-' + n.server_id) ? 'disabled' : ''}>Синхронизировать</button>` : ''}
          ${n.checked_at ? `<span class="text-xs text-faint">Проверка · ${esc(fmtTime(n.checked_at))}</span>` : ''}
        </div>
      </div>`;
    }).join('');
    const action = { created: 'Создан', status_change: 'Изменён статус', note_added: 'Заметка', auto_block: 'Автоматизация',
      events_linked: 'Привязаны события', event_unlinked: 'Отвязано событие', triage_collected: 'Диагностика' };
    const timeline = s.timeline.map(row => `<li class="flex gap-3 py-2 border-t border-line">
      <div class="shrink-0 text-xs text-muted">${esc(fmtTimeShort(row.ts))}<div class="mt-1">${sevBadge(row.severity)}</div></div>
      <div class="min-w-0">
        <button type="button" data-open-case="${row.id}" class="text-sm text-info text-left break-words">#${row.id} ${esc(row.title)}</button>
        <div class="text-xs text-muted mt-1">${esc(nodeName(row.server_id))} · ${esc(action[row.action] || 'Изменение')} · Сейчас · ${esc(ALERT_STATUS_LABEL[row.status] || row.status)}</div>
        ${row.detail ? `<div class="mt-1 text-xs text-faint break-all">${esc(row.detail)}</div>` : ''}
      </div>
    </li>`).join('');
    const schedules = s.schedules.map(r => {
      const hour = security.hours[r.kind] ?? r.hour;
      const label = r.kind === 'daily' ? 'Каждый день' : 'По понедельникам';
      return `<div class="border-t border-line pt-3 space-y-2">
        <div class="flex flex-wrap gap-2 items-center">
          <b class="text-sm text-ink">${label}</b>
          <span class="text-xs ${r.enabled ? 'text-ok' : 'text-muted'}">${r.enabled ? 'Включено · ' + r.hour + ':00 UTC' : 'Выключено'}</span>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex flex-wrap items-center gap-2">
          <select class="${INPUT_CLS}" style="width:auto" aria-label="${label}, час UTC" data-report-hour="${r.kind}">
            ${Array.from({ length: 24 }, (_, i) => `<option value="${i}" ${hour === i ? 'selected' : ''}>${String(i).padStart(2,'0')}:00 UTC</option>`).join('')}
          </select>
          <button type="button" class="${BTN}" data-report-save="${r.kind}" ${isBusy('report') ? 'disabled' : ''}>${r.enabled ? 'Сохранить время' : 'Включить'}</button>
          ${r.enabled ? `<button type="button" class="${BTN}" data-report-stop="${r.kind}" ${isBusy('report') ? 'disabled' : ''}>Отключить</button>` : ''}
        </div>`}
        ${r.tried_at ? `<div class="text-xs ${r.sent_at ? 'text-muted' : 'text-warn'}">${r.sent_at ? 'Отправлено · ' + esc(fmtTime(r.sent_at)) : 'Нет подтверждения · ' + esc(fmtTime(r.tried_at)) + ' · попыток ' + r.attempts + ' из 3'}</div>` : ''}
      </div>`;
    }).join('');
    const tabs = (target, labels, selected) => labels.map(([key,label]) =>
      `<button type="button" class="${key === selected ? BTN_PRIMARY : BTN}" aria-pressed="${key === selected}" data-security-${target}="${key}">${label}</button>`).join('');
    return `<div class="space-y-4">
      <div class="grid grid-cols-2 lg:grid-cols-4 rounded-xl overflow-hidden border border-line" style="background:var(--color-line);gap:1px">
        ${statCard('Агенты на связи', s.healthy + ' / ' + total, 'Работают и передают данные', 'server', s.healthy < total ? 'text-warn' : 'text-ok')}
        ${statCard('Свежие проверки', s.fresh + ' / ' + total, 'За последние 7 дней', 'shield')}
        ${statCard('Незакрытые инциденты', fmtNum(s.incidents), 'На локальных нодах', 'activity')}
        ${statCard('Критические', fmtNum(s.critical), 'Среди незакрытых', 'alert', s.critical ? 'text-bad' : 'text-ok')}
      </div>
      ${auditPanels(s)}
      <section class="bg-card rounded-2xl border border-line p-4 space-y-2">
        <div class="flex items-center justify-between flex-wrap gap-2">
          <h3 class="font-semibold text-sm text-ink">Состояние нод</h3>
          ${last ? `<div class="flex items-center gap-2 text-xs text-muted"><button type="button" class="${BTN}" data-security-page="-1" ${!security.page ? 'disabled' : ''}>Назад</button>
          ${security.page + 1} / ${last + 1}<button type="button" class="${BTN}" data-security-page="1" ${security.page === last ? 'disabled' : ''}>Далее</button></div>` : ''}
        </div>
        <p class="text-xs text-muted">Сначала критические инциденты и проблемы агентов. Порог задержки · ${s.staleSeconds} с. Оценка отражает настройки на момент аудита.</p>
        ${nodeRows || '<p class="text-sm text-muted">Нет локальных нод</p>'}
      </section>
      <section class="bg-card rounded-2xl border border-line p-4 space-y-3" data-timeline>
        <div class="flex items-center justify-between flex-wrap gap-2">
          <h3 class="font-semibold text-sm text-ink">Хронология инцидентов</h3>
          <div class="flex gap-2">${tabs('kind', [['daily','24 часа'],['weekly','7 дней']], security.kind)}</div>
        </div>
        <select data-timeline-filter class="${INPUT_CLS}" aria-label="Нода для хронологии">
          <option value="">Все ноды</option>${s.nodes.map(n => `<option value="${n.server_id}" ${String(n.server_id) === security.node ? 'selected' : ''}>${esc(n.name || '#' + n.server_id)}</option>`).join('')}
        </select>
        <ol data-range="${security.kind}-${security.node}" style="max-height:23rem;overflow:auto">${timeline || '<li class="text-xs text-muted">Нет изменений за период</li>'}</ol>
      </section>
      ${disclosure(container, 'reports', 'Отчёты и PDF · рассылки Telegram · включено ' + s.schedules.filter(r => r.enabled).length + ' из 2', `
        <div class="space-y-3 p-3 rounded-xl bg-card">
          <p class="text-xs text-muted">Предпросмотр по всем нодам за завершённые периоды UTC. Отправка в чат администратора панели по отдельному расписанию.</p>
          <div class="flex flex-wrap gap-2">${tabs('report', [['daily','За вчера'],['weekly','Прошлая неделя']], security.report)}</div>
          <button type="button" data-report-print class="${BTN}">Печать / Сохранить PDF</button>
          <pre class="text-xs text-ink bg-soft rounded-xl p-3" style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(s.reports[security.report].text)}</pre>
          ${schedules}
        </div>`)}
    </div>`;
  }

  async function changeReport(kind, enabled) {
    if (ctx.readOnly || isBusy('report')) return;
    const r = security.data.schedules.find(item => item.kind === kind);
    if (!r) return;
    const hour = enabled ? security.hours[kind] ?? r.hour : r.hour;
    if (enabled && !await ctx.confirm?.({
      title: 'Включить отправку в Telegram?',
      message: `${kind === 'daily' ? 'Каждый день' : 'По понедельникам'} в ${hour}:00 UTC в чат администратора будут поступать сводки с названиями нод. Если время уже прошло, первая отправка возможна при ближайшем опросе.`,
      confirmLabel: 'Подтвердить',
    })) return;
    await withBusy('report', async () => {
      await apiFetch(ctx, '/security/reports', { method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kind, enabled, hour }) });
      delete security.hours[kind];
      await loadSection(true);
      toast(enabled ? 'Расписание сохранено' : 'Рассылка отключена', 'success');
    });
  }

  // ---------- Обзор ----------

  const winActions = {audit:'Обновить аудит',signatures:'Обновить сигнатуры',quick:'Быстрая проверка',full:'Полная проверка'};
  const jobState = {queued:'В очереди',running:'Выполняется',succeeded:'Выполнено',failed:'Ошибка',
    unknown:'Результат неизвестен',denied:'Отклонено',expired:'Истёк срок',cancelled:'Отменено'};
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
    const actions = !h.enabled || ctx.readOnly ? '' : h.auditAvailable ? `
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
      const settings = ctx.readOnly || summary || !h.supported ? '' : disclosure(container,'win-'+id,'Настроить мониторинг',`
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

  function renderOverview() {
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
        ${analyticsState.inline ? renderAnalytics() : help('Карта, динамика и техники MITRE ATT&CK загружаются по запросу.')}
      </section>`:''}
    </div>`;
  }

  function renderThreats(t) {
    if (!t) return '';
    const subtitle = 'События с IP источника и уровнем от среднего. География отражает адрес сети, а не местоположение человека.';
    if (!t.total) return `<section class="bg-card rounded-2xl border border-line p-4">
      <div class="text-sm font-semibold text-ink">Источники угроз</div>
      <p class="mt-1 text-xs text-muted">За период нет событий с IP источника и уровнем от среднего.</p></section>`;
    const region = new Intl.DisplayNames(['ru'], { type: 'region' });
    const name = code => code ? region.of(code) || code : 'Страна неизвестна';
    const chosen = t.countries.find(c => c.code === analyticsState.country);
    const peak = t.countries[0]?.hits || 1;
    const ordered = t.countries.filter(c => c !== chosen);
    if (chosen) ordered.push(chosen);
    const dots = ordered.map(c => {
      const point = COUNTRY_POINTS[c.code];
      if (!point) return '';
      const radius = 4 + 12 * Math.sqrt(c.hits / peak);
      const color = chosen === c ? 'var(--color-warn)' : 'var(--color-info)';
      return `<g data-threat-country="${c.code}" style="cursor:pointer" transform="translate(${point.join(' ')})">
        <title>${esc(name(c.code))} · ${fmtNum(c.hits)} событий</title>
        <circle r="${radius + 4}" fill="${color}" opacity=".19"/>
        <circle r="${radius}" fill="${color}" stroke="var(--color-card)" stroke-width="1.5"/>
      </g>`;
    }).join('');
    const countryList = t.countries.slice(0, 5).map(c => `
      <button type="button" class="block w-full text-left text-xs py-1.5" data-threat-country="${c.code}" aria-pressed="${chosen === c}">
        <span class="flex justify-between gap-2"><span class="${chosen === c ? 'text-brand font-semibold' : 'text-ink'}">${esc(name(c.code))}</span>
        <span class="font-mono text-muted">${fmtNum(c.hits)}</span></span>
        <span class="block rounded-lg bg-soft mt-1"><span class="block rounded-lg" style="background:var(--color-${chosen === c ? 'warn' : 'info'});height:4px;width:${100 * c.hits / peak}%"></span></span>
      </button>`).join('');
    const sourceCards = (chosen ? chosen.top : t.sources).map(r => {
      const color = r.score >= 70 ? 'text-bad' : r.score >= 40 ? 'text-warn' : 'text-info';
      return `<div class="py-2 border-t border-line flex flex-wrap items-center justify-between gap-2">
        <div class="min-w-0">
          <div class="flex items-center flex-wrap gap-2">
            <span class="font-mono text-sm text-ink break-all">${esc(r.ip)}</span>
            <span class="font-mono font-semibold text-xs ${color}">${r.score}/100</span>
          </div>
          <div class="text-xs text-muted mt-1 break-words">${esc(name(r.country))} · ${r.asn ? 'AS' + r.asn + ' ' + esc(r.provider) : 'ASN неизвестен'}</div>
          <div class="text-xs text-muted mt-1">Событий · ${fmtNum(r.hits)} · Нод · ${r.nodes}</div>
          <div class="text-xs text-faint">Баллы за уровень +${r.severity} · частоту +${r.volume} · охват +${r.spread}</div>
        </div>
        <button type="button" data-analytics-source="${esc(r.ip)}" class="${BTN}">События</button>
      </div>`;
    }).join('');
    const map = `<section class="bg-card border border-line rounded-2xl p-4 space-y-3 min-w-0">
      <div class="flex items-center justify-between flex-wrap gap-2">
        <h3 class="font-semibold text-sm text-ink">География источников</h3>
        <span class="text-xs text-muted">${fmtNum(t.unique)} IP · ${fmtNum(t.total)} событий</span>
      </div>
      <p class="text-xs text-muted">${subtitle}</p>
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div class="lg:col-span-2 rounded-xl bg-paper border border-line flex items-center min-w-0">
          <svg viewBox="0 0 800 400" class="w-full" style="display:block;height:auto" role="img" aria-label="География источников по числу событий">
            <path d="${WORLD_LAND}" fill="var(--color-muted)" opacity=".32"/>${dots}
          </svg>
        </div>
        <div class="space-y-2 min-w-0">
          <div class="text-xs text-muted">Страна определена · ${fmtNum(t.located)} из ${fmtNum(t.total)} событий</div>
          ${t.countries.length ? `<select data-threat-region aria-label="Страна источника" class="${INPUT_CLS}">
            <option value="">Все страны</option>${t.countries.map(c => `<option value="${c.code}" ${chosen === c ? 'selected' : ''}>${esc(name(c.code))} · ${fmtNum(c.hits)}</option>`).join('')}
          </select>${countryList}` : '<p class="text-sm text-ink">Нет данных о странах</p>'}
          <div class="text-xs text-muted">${chosen ? `${esc(name(chosen.code))} · ${fmtNum(chosen.sources)} IP · ${fmtNum(chosen.hits)} событий` : 'Размер точки показывает число событий.'}</div>
        </div>
      </div>
      ${!t.located || !t.identified ? '<p class="text-xs text-muted">Для определения страны и ASN нужны Python geoip2 и базы GeoLite2 Country и ASN в /usr/share/GeoIP на нодах. Данные пополняются при синхронизации.</p>' : ''}
      ${disclosure(container, 'risk', 'Репутация IP · ' + (chosen ? name(chosen.code) + ' · топ-3' : 'все страны · топ-10'), `
        <p class="text-xs text-muted">Локальная оценка риска за период. Максимальный уровень даёт 15, 35 или 50 баллов. Каждое удвоение числа событий добавляет 5 баллов до 30, каждая дополнительная нода — 10 до 20. Оценка не запускает блокировку.</p>
        ${sourceCards}`, !!chosen)}
    </section>`;

    const max = Math.max(1, ...t.heat.flat());
    const dayNames = ['Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс'];
    const hourLabel = h => String(h).padStart(2, '0');
    const heatLabel = (day, h) => `${dayNames[day]} · ${hourLabel(h)}:00 UTC · событий ${fmtNum(t.heat[day][h])}`;
    const heat = `<section class="bg-card border border-line rounded-2xl p-4 space-y-3 min-w-0">
      <h3 class="text-sm font-semibold text-ink">Активность по часам · UTC</h3>
      <div class="text-xs text-muted">Сумма по дням недели за период. Чем насыщеннее цвет, тем больше событий.</div>
      <div style="overflow-x:auto">
        <div class="text-xs text-muted font-mono" style="display:grid;grid-template-columns:2rem repeat(24,minmax(18px,1fr));gap:3px;min-width:560px">
          <span></span>${t.heat[0].map((_, h) => `<span class="text-center">${h % 3 === 0 ? hourLabel(h) : ''}</span>`).join('')}
          ${t.heat.map((row, day) => `<span>${dayNames[day]}</span>${row.map((count, h) => {
            const label = heatLabel(day, h);
            const cell = `${day}-${h}`;
            return `<button type="button" data-heat-cell="${cell}" tabindex="${cell === (analyticsState.hour || '0-0') ? 0 : -1}" title="${label}" aria-label="${label}" style="height:20px;border-radius:4px;background:${count ? 'var(--color-info)' : 'var(--color-soft)'};opacity:${count ? .16 + .84 * count / max : 1}"></button>`;
          }).join('')}`).join('')}
        </div>
      </div>
      <div data-heat-label aria-live="polite" class="text-xs text-muted">${analyticsState.hour ? heatLabel(...analyticsState.hour.split('-').map(Number)) : `Максимум за часовой интервал · ${fmtNum(max)}. Выберите ячейку мышью или стрелками.`}</div>
    </section>`;
    const ranking = (label, items, title) => `<div class="min-w-0 p-3 rounded-xl bg-card">
      <div class="text-sm text-ink font-semibold mb-2">${label}</div>
      ${items.map(r => `<div class="flex justify-between gap-2 border-t border-line py-2 text-xs">
        <span class="text-ink break-words min-w-0">${esc(title(r))}</span>
        <span class="text-muted shrink-0">${fmtNum(r.hits)} событий · ${fmtNum(r.sources)} IP</span>
      </div>`).join('') || '<span class="text-xs text-muted">Нет данных</span>'}</div>`;
    return `<div data-threat-dashboard class="space-y-4">
      ${map}${heat}
      ${disclosure(container, 'networks', 'Ноды и сети · топ-10', `<div class="text-xs text-muted">Все страны · ASN определён для ${fmtNum(t.identified)} из ${fmtNum(t.total)} событий</div>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          ${ranking('Ноды по числу событий', t.nodes, r => r.name || '#' + r.server_id)}
          ${ranking('ASN и владельцы сетей', t.networks, r => 'AS' + r.asn + ' ' + r.provider)}
        </div>`)}
    </div>`;
  }

  function selectThreatCountry(code) {
    analyticsState.country = code;
    render();
    const risk = container.querySelector('details[data-panel="risk"]');
    if (risk) risk.open = true;
    container.querySelector('[data-threat-region]')?.focus({ preventScroll: true });
  }

  function renderAnalytics() {
    const state = analyticsState;
    const periodBtn = (days, label) => {
      const active = state.days === days;
      const cls = active ? 'bg-brand text-on-accent font-bold' : 'text-muted';
      return `<button type="button" data-analytics-days="${days}" aria-pressed="${active}" class="min-h-9 inline-flex items-center rounded-lg px-3 text-xs btn-press ${cls}">${label}</button>`;
    };
    const header = `<div class="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
      <div class="min-w-0">
        <div class="text-xs text-muted mt-1" style="max-width:46rem;">Динамика событий, распределение категорий и корреляция источников атак между нодами. Корреляция носит аналитический характер и не запускает автоматическое реагирование.</div>
      </div>
      <div class="flex items-center gap-2 flex-wrap shrink-0">
        <div class="inline-flex items-center rounded-xl border border-line bg-soft p-1" role="group" aria-label="Период аналитики">
          ${periodBtn(1, 'Сегодня UTC')}${periodBtn(7, '7 дней')}${periodBtn(30, '30 дней')}
        </div>
      </div>
    </div>`;

    if ((!state.loaded || loading) && !state.data) {
      return `<div class="space-y-4">${header}
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">${[1, 2, 3, 4].map(() => '<div class="bg-card border border-line rounded-2xl p-4"><div style="height:12px;width:55%;border-radius:6px;background:var(--color-soft);"></div><div class="mt-3" style="height:26px;width:42%;border-radius:7px;background:var(--color-soft);"></div><div class="mt-2" style="height:10px;width:70%;border-radius:5px;background:var(--color-soft);"></div></div>').join('')}</div>
        <div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">Загрузка аналитики…</div>
      </div>`;
    }

    if (state.error && !state.data) {
      return `<div class="space-y-4">${header}
        <div class="bg-card border border-line rounded-2xl p-6 text-center space-y-3">
          <div class="flex justify-center text-bad">${icon('alert', 'h-8 w-8')}</div>
          <div class="text-base font-semibold text-ink">Аналитика временно недоступна</div>
          <div class="text-sm text-bad" style="max-width:38rem;margin:0 auto;">${esc(state.error)}</div>
          <div class="flex justify-center"><button type="button" data-refresh class="${BTN_PRIMARY}">${icon('refresh', 'h-4 w-4')}Повторить</button></div>
        </div>
      </div>`;
    }

    const data = state.data || {};
    const totalEvents = num(data.total_events);
    const totalAlerts = num(data.total_alerts);
    const openAlerts = num(data.open_alerts);
    const affectedNodes = Array.isArray(data.affected_nodes) ? data.affected_nodes.length : num(data.affected_nodes);
    const daily = (Array.isArray(data.daily) ? data.daily : [])
      .map((row) => ({ date: String(row?.date || ''), events: num(row?.events), alerts: num(row?.alerts) }))
      .filter((row) => row.date || row.events || row.alerts)
      .sort((a, b) => String(a.date).localeCompare(String(b.date)));
    const categories = (Array.isArray(data.categories) ? data.categories : [])
      .map((row) => ({ category: String(row?.category || ''), count: num(row?.count) }))
      .filter((row) => row.category && row.count > 0)
      .sort((a, b) => b.count - a.count);
    const groups = (Array.isArray(data.groups) ? data.groups : [])
      .map((row) => ({
        source: String(row?.source || row?.src_ip || ''),
        nodes: (Array.isArray(row?.nodes) ? row.nodes : [])
          .map((node) => String(typeof node === 'object' && node ? (node.name || node.host || node.server_id || '') : node || ''))
          .filter(Boolean),
        count: num(row?.count),
        severity: String(row?.severity || 'info'),
        last_at: row?.last_at || row?.last_seen_at || '',
      }))
      .filter((row) => row.source && row.nodes.length >= 2);
    const actions = (Array.isArray(data.actions) ? data.actions : [])
      .map((row) => ({ ts: row?.ts || row?.created_at || '', action: String(row?.action || ''), actor: String(row?.actor || ''), detail: String(row?.detail || '') }))
      .filter((row) => row.ts || row.action || row.actor || row.detail);
    const hasDailyActivity = daily.some((row) => row.events > 0 || row.alerts > 0);
    const hasData = totalEvents > 0 || totalAlerts > 0 || openAlerts > 0 || affectedNodes > 0
      || hasDailyActivity || categories.length > 0 || groups.length > 0 || actions.length > 0;

    if (!hasData) {
      return `<div class="space-y-4">${header}
        <div class="bg-card border border-line rounded-2xl p-8 text-center space-y-3">
          <div class="flex justify-center text-info">${icon('activity', 'h-9 w-9')}</div>
          <div class="text-lg font-semibold text-ink">За выбранный период событий не обнаружено</div>
          <div class="text-sm text-muted" style="max-width:34rem;margin:0 auto;">Попробуйте увеличить период анализа или вернуться позже — аналитика обновляется по мере поступления событий с нод.</div>
        </div>
      </div>`;
    }

    const fmtDay = (value) => {
      const time = Date.parse(value || '');
      if (!Number.isFinite(time)) return esc(value || '—');
      return esc(new Date(time).toLocaleDateString('ru-RU', { day: '2-digit', month: 'short' }));
    };
    const actionLabel = (action) => {
      const labels = {
        status_change: 'Изменение статуса инцидента',
        ssh_response_resolve: 'Реагирование на перебор SSH',
        exclusion_resolve: 'Закрытие по правилу исключения',
        case_created: 'Создание расследования',
        case_update: 'Обновление карточки расследования',
        events_linked: 'Привязка событий к инциденту',
        event_unlinked: 'Отвязка события от инцидента',
        note_added: 'Добавление заметки в инцидент',
        triage_collected: 'Сбор диагностики (Triage)',
        port_baseline_add: 'Одобрение порта (baseline)',
        port_baseline_remove: 'Снятие одобрения порта',
        fail2ban_configure: 'Настройка Fail2ban',
        fail2ban_unban: 'Разбан IP в Fail2ban',
        fail2ban_remove: 'Удаление конфига Fail2ban',
        global_block_ip: 'Глобальная блокировка IP',
        block_ip: 'Блокировка IP',
        unblock_ip: 'Разблокировка IP',
        kill_pid: 'Завершение процесса',
        kill_ssh: 'Завершение SSH-сессий',
        custom_rule_created: 'Создание правила корреляции',
      };
      if (labels[action]) return labels[action];
      if (/^[a-z0-9_.:-]+$/i.test(action || '')) return 'Действие оператора';
      return action || 'Действие оператора';
    };
    const actionDetail = (detail) => String(detail || '').replace(
      /статус (open|ack|investigating|contained|resolved|false_positive) → (open|ack|investigating|contained|resolved|false_positive)/,
      (_match, from, to) => `статус ${ALERT_STATUS_LABEL[from] || from} → ${ALERT_STATUS_LABEL[to] || to}`,
    );
    const plural = (count, forms) => {
      const abs = Math.abs(num(count)) % 100;
      const digit = abs % 10;
      if (abs > 10 && abs < 20) return forms[2];
      if (digit > 1 && digit < 5) return forms[1];
      if (digit === 1) return forms[0];
      return forms[2];
    };

    const kpis = `<div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 rounded-xl overflow-hidden border border-line" style="background:var(--color-line);gap:1px">
      ${statCard('События', fmtNum(totalEvents), `за ${state.days === 1 ? 'сегодня (UTC)' : `${state.days} ${plural(state.days, ['день', 'дня', 'дней'])}`}`, 'activity', 'text-info')}
      ${statCard('Инциденты', fmtNum(totalAlerts), 'создано за период', 'alert', totalAlerts > 0 ? 'text-warn' : 'text-ok')}
      ${statCard('Открытые инциденты', fmtNum(openAlerts), 'требуют внимания оператора', 'shield', openAlerts > 0 ? 'text-bad' : 'text-ok')}
      ${statCard('Затронуто нод', fmtNum(affectedNodes), 'с событиями за период', 'server', 'text-info')}
    </div>`;

    const trendBody = (() => {
      if (!daily.length) return '<div class="text-xs text-faint py-8 text-center">Нет данных по дням за выбранный период</div>';
      const width = 720;
      const height = 190;
      const padL = 38;
      const padR = 14;
      const padT = 16;
      const padB = 34;
      const chartW = width - padL - padR;
      const chartH = height - padT - padB;
      const max = Math.max(1, ...daily.map((row) => Math.max(row.events, row.alerts)));
      const step = chartW / Math.max(1, daily.length);
      const barW = Math.max(3, Math.min(16, step * 0.28));
      const y = (value) => padT + chartH - (value / max) * chartH;
      const grid = [0, 0.5, 1].map((part) => {
        const yy = padT + chartH - chartH * part;
        const value = Math.round(max * part);
        return `<line x1="${padL}" y1="${yy}" x2="${width - padR}" y2="${yy}" stroke="var(--color-line)" stroke-width="1" stroke-dasharray="${part === 0 ? 'none' : '3 4'}"/><text x="${padL - 7}" y="${yy + 3}" text-anchor="end" font-size="10" fill="currentColor">${fmtNum(value)}</text>`;
      }).join('');
      const bars = daily.map((row, index) => {
        const center = padL + step * index + step / 2;
        const eventsH = Math.max(row.events > 0 ? 2 : 0, padT + chartH - y(row.events));
        const alertsH = Math.max(row.alerts > 0 ? 2 : 0, padT + chartH - y(row.alerts));
        return `<g>
          <title>${fmtDay(row.date)} — события: ${fmtNum(row.events)}, инциденты: ${fmtNum(row.alerts)}</title>
          <rect x="${(center - barW - 1).toFixed(2)}" y="${y(row.events).toFixed(2)}" width="${barW.toFixed(2)}" height="${eventsH.toFixed(2)}" rx="2" fill="var(--color-info)"/>
          <rect x="${(center + 1).toFixed(2)}" y="${y(row.alerts).toFixed(2)}" width="${barW.toFixed(2)}" height="${alertsH.toFixed(2)}" rx="2" fill="var(--color-bad)"/>
        </g>`;
      }).join('');
      const labelIndexes = daily.length <= 8
        ? daily.map((_, index) => index)
        : [...new Set([0, Math.floor((daily.length - 1) / 2), daily.length - 1])];
      const labels = labelIndexes.map((index) => {
        const row = daily[index];
        const center = padL + step * index + step / 2;
        const anchor = index === 0 ? 'start' : index === daily.length - 1 ? 'end' : 'middle';
        const x = index === 0 ? padL : index === daily.length - 1 ? width - padR : center;
        return `<text x="${x.toFixed(2)}" y="${height - 10}" text-anchor="${anchor}" font-size="10" fill="currentColor">${fmtDay(row.date)}</text>`;
      }).join('');
      return `<div style="overflow-x:auto;"><div style="min-width:34rem;">
        <svg viewBox="0 0 ${width} ${height}" class="w-full text-faint" role="img" aria-label="Динамика событий и инцидентов по дням" style="display:block;height:auto;">
          ${grid}${bars}${labels}
        </svg>
      </div></div>`;
    })();

    const trend = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <div class="text-sm font-semibold text-ink">Дневная динамика</div>
          <div class="text-xs text-faint mt-0.5">События и созданные инциденты по датам</div>
        </div>
        <div class="flex items-center gap-3 text-xs text-faint">
          <span class="inline-flex items-center gap-1"><span style="width:8px;height:8px;border-radius:2px;background:var(--color-info);display:inline-block;"></span>События</span>
          <span class="inline-flex items-center gap-1"><span style="width:8px;height:8px;border-radius:2px;background:var(--color-bad);display:inline-block;"></span>Инциденты</span>
        </div>
      </div>
      <div class="mt-3">${trendBody}</div>
    </section>`;

    const maxCategory = Math.max(1, ...categories.map((row) => row.count));
    const categoryTotal = Math.max(1, categories.reduce((sum, row) => sum + row.count, 0));
    const categoriesHtml = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2">
        <div>
          <div class="text-sm font-semibold text-ink">Категории событий</div>
          <div class="text-xs text-faint mt-0.5">Нажмите на категорию, чтобы открыть ленту событий</div>
        </div>
        <span class="text-info">${icon('activity', 'h-4 w-4')}</span>
      </div>
      <div class="mt-3 space-y-2.5">
        ${categories.length === 0 ? '<div class="text-xs text-faint py-6 text-center">Категорий за период нет</div>' : categories.slice(0, 10).map((row) => {
          const pct = Math.max(2, Math.round((row.count / maxCategory) * 100));
          const share = Math.round((row.count / categoryTotal) * 100);
          return `<button type="button" data-filter-category="${esc(row.category)}" class="w-full btn-press" style="text-align:left;">
            <div class="flex items-center justify-between gap-2 text-xs">
              <span class="text-ink truncate">${esc(catLabel(row.category))}</span>
              <span class="font-mono text-muted tabular-nums shrink-0">${fmtNum(row.count)} · ${share}%</span>
            </div>
            <div style="height:7px;border-radius:4px;background:var(--color-soft);margin-top:5px;overflow:hidden;">
              <div style="height:100%;width:${pct}%;background:var(--color-info);border-radius:4px;"></div>
            </div>
          </button>`;
        }).join('')}
      </div>
    </section>`;

    const groupsHtml = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-start justify-between gap-2">
        <div>
          <div class="text-sm font-semibold text-ink">Скоррелированные источники</div>
          <div class="text-xs text-faint mt-0.5">Один источник затронул минимум две ноды. Автоматическое реагирование не выполняется.</div>
        </div>
        <span class="text-warn">${icon('zap', 'h-4 w-4')}</span>
      </div>
      <div class="mt-3 space-y-2.5">
        ${groups.length === 0 ? '<div class="text-xs text-faint py-6 text-center">Пересечений источников между нодами не обнаружено</div>' : groups.slice(0, 8).map((row) => {
          const shownNodes = row.nodes.slice(0, 4);
          const restNodes = row.nodes.length - shownNodes.length;
          return `<article class="border border-line rounded-xl p-3 bg-paper">
            <div class="flex items-start justify-between gap-2 flex-wrap">
              <div class="min-w-0">
                <div class="font-mono text-sm text-ink break-all">${esc(row.source)}</div>
                <div class="mt-1 text-xs text-faint">${fmtNum(row.count)} ${plural(row.count, ['событие', 'события', 'событий'])} · последняя активность ${fmtAgo(row.last_at)}</div>
              </div>
              <div class="flex items-center gap-2 shrink-0">${sevBadge(row.severity)}</div>
            </div>
            <div class="mt-2.5 flex items-center gap-1.5 flex-wrap">
              ${shownNodes.map((node) => `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs bg-soft text-muted">${esc(node)}</span>`).join('')}
              ${restNodes > 0 ? `<span class="text-xs text-faint">+${fmtNum(restNodes)}</span>` : ''}
            </div>
            <div class="mt-3 flex items-center justify-between gap-2 flex-wrap">
              <span class="text-xs text-faint">Затронуто: <span class="font-mono tabular-nums text-muted">${fmtNum(row.nodes.length)} ${plural(row.nodes.length, ['нода', 'ноды', 'нод'])}</span></span>
              <button type="button" data-analytics-source="${esc(row.source)}" class="${BTN}">${icon('eye', 'h-4 w-4')}События источника</button>
            </div>
          </article>`;
        }).join('')}
      </div>
    </section>`;

    const actionsHtml = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2">
        <div>
          <div class="text-sm font-semibold text-ink">Лента действий операторов</div>
          <div class="text-xs text-faint mt-0.5">Ручные решения и изменения статусов за выбранный период</div>
        </div>
        <span class="text-info">${icon('logs', 'h-4 w-4')}</span>
      </div>
      <div class="mt-4">
        ${actions.length === 0 ? '<div class="text-xs text-faint py-6 text-center">Действий операторов за период не зафиксировано</div>' : `<ol class="space-y-0" style="list-style:none;margin:0;padding:0;">${actions.slice(0, 12).map((row, index) => `
          <li class="flex gap-3">
            <div class="flex flex-col items-center shrink-0" style="width:14px;">
              <span style="width:9px;height:9px;border-radius:9999px;background:${index === 0 ? 'var(--color-info)' : 'var(--color-line)'};margin-top:5px;box-shadow:0 0 0 3px var(--color-card);"></span>
              ${index < Math.min(actions.length, 12) - 1 ? '<span style="width:1px;flex:1;background:var(--color-line);min-height:28px;"></span>' : ''}
            </div>
            <div class="min-w-0 flex-1 pb-4">
              <div class="flex items-center gap-2 flex-wrap text-xs">
                <span class="font-mono text-faint tabular-nums">${fmtTime(row.ts)}</span>
                ${row.actor ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 bg-soft text-muted">${esc(row.actor)}</span>` : ''}
              </div>
              <div class="mt-1 text-sm text-ink">${esc(actionLabel(row.action))}</div>
              ${row.detail ? `<div class="mt-0.5 text-xs text-muted break-words">${esc(actionDetail(row.detail))}</div>` : ''}
            </div>
          </li>`).join('')}</ol>`}
      </div>
    </section>`;

    const staleError = state.error ? `<div class="rounded-xl border border-line bg-bad-soft px-3.5 py-2.5 text-sm text-bad flex items-center justify-between gap-2 flex-wrap">
      <span>${esc(state.error)}. Показаны последние загруженные данные.</span>
      <button type="button" data-refresh class="${BTN}">Повторить</button>
    </div>` : '';

    const mitreHtml = mitreMatrix.length > 0 ? `<section class="bg-card border border-line rounded-2xl p-4 sm:p-5">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <div class="text-sm font-semibold text-ink">Матрица MITRE ATT&amp;CK</div>
          <div class="text-xs text-faint mt-0.5">Зафиксированные тактики и техники за ${state.days} дн.</div>
        </div>
        <span class="font-mono text-xs text-faint tabular-nums">${fmtNum(mitreMatrix.length)} техник</span>
      </div>
      <div class="mt-3 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2">
        ${mitreMatrix.slice(0, 24).map((m) => `<button type="button" data-mitre-jump="${esc(m.technique)}" class="text-left rounded-xl border border-line bg-paper p-2.5 btn-press">
          <div class="flex items-center justify-between gap-1">
            <span class="font-mono text-xs font-semibold text-ink">${esc(m.technique)}</span>
            ${sevBadge(m.max_severity)}
          </div>
          <div class="text-xs text-muted truncate mt-1">${esc(m.tactic)}</div>
          <div class="text-xs text-faint font-mono tabular-nums mt-1">событий: ${fmtNum(m.events)} · инц.: ${fmtNum(m.alerts)}</div>
        </button>`).join('')}
      </div>
    </section>` : '';

    return `<div class="space-y-4">
      ${header}
      ${staleError}
      ${kpis}
      ${trend}
      ${renderThreats(data.threats)}
      <div class="grid grid-cols-1 xl:grid-cols-5 gap-4">
        <div class="xl:col-span-2">${categoriesHtml}</div>
        <div class="xl:col-span-3">${groupsHtml}</div>
      </div>
      ${disclosure(container, 'mitre', 'Тактики и техники MITRE', mitreHtml)}
      ${disclosure(container, 'actions', 'Действия операторов', actionsHtml)}
    </div>`;
  }

  // ---------- События ----------

  // ---------- Поиск по событиям ----------
  function openHunt(q, options={}, caseId=null) {
    switchStudio('events', {hunt:{q, ...options, caseId}});
  }

  function renderSearchModes() {
    const modes = [['hunt','Запрос'],['entities','Объекты']];
    if (isAdmin() || (section === 'events' && eventsState.filter.alert_id)) modes.unshift(['feed','Лента событий']);
    return svTabs('event-view','Режим поиска',modes,section === 'entities' ? 'entities' : eventView);
  }

  function renderEventWorkspace() {
    const back = eventView === 'hunt' && hunt.caseId
      ? `<button type="button" class="${BTN}" data-open-case="${num(hunt.caseId)}">← Вернуться к делу #${num(hunt.caseId)}</button>` : '';
    return `<div class="sv-stack">
      ${back || sessionRole === 'operator' ? `<div class="sv-between">${back}
        ${sessionRole === 'operator' ? help('Чувствительные поля скрыты для оператора.') : ''}
      </div>` : ''}
      ${eventView === 'feed' ? renderEvents() : renderHunt()}
    </div>`;
  }

  async function loadSavedSearches() {
    if (hunt.loadingSaved) return;
    hunt.loadingSaved = true;
    try {
      const data = await apiFetch(ctx,'/hunt/saved');
      hunt.saved = list(data?.items);
      hunt.savedError = '';
    } catch (error) {
      hunt.savedError = errText(error,'Не удалось получить сохранённые запросы');
    } finally {
      hunt.loadingSaved = false;
      if (!disposed && section==='events' && eventView==='hunt') render();
    }
  }

  // Новая правка не отправляет запрос и не может стать правилом на основе старой выдачи.
  function invalidateHunt() {
    hunt.result = null;
    hunt.committed = null;
    hunt.error = '';
    hunt.offset = 0;
    hunt.request++;
    hunt.pending = false;
    const target = container.querySelector('[data-hunt-result]');
    if (target) target.innerHTML = help('Запрос изменён. Нажмите «Найти» для обновления результатов.');
    const submit = container.querySelector('[data-sv="hunt-run"]');
    if (submit) { submit.disabled = false; submit.textContent = 'Найти'; }
  }

  async function runHunt(offset=0) {
    const request = ++hunt.request;
    hunt.pending = true;
    hunt.error = '';
    if (!offset) hunt.result = null;
    const current = {q:hunt.q.trim(),origin:hunt.origin,limit:PAGE_SIZE,offset};
    try {
      checkPeriod(hunt.from,hunt.to);
      if ((hunt.from || hunt.to) && /\bLAST\s+\d+[mhd]\s*$/i.test(current.q)) {
        throw new Error('Для точного периода уберите LAST или очистите поля времени.');
      }
      if (hunt.from) current.from = hunt.from;
      if (hunt.to) current.to = hunt.to;
      if (hunt.import_id && hunt.origin === 'import') current.import_id = num(hunt.import_id);
      // Фиксируем границы первого ответа при переходе между страницами.
      if (offset && hunt.committed && hunt.result?.from && hunt.result?.to) {
        current.q = current.q.replace(/\bLAST\s+\d+[mhd]\s*$/i,'').trim();
        current.from = hunt.result.from;
        current.to = hunt.result.to;
      }
      render();
      const data = await apiPost(ctx,'/hunt',current);
      if (disposed || request !== hunt.request) return;
      // Для архива и импорта область поиска главнее полей исходной записи.
      if (['import','archive'].includes(current.origin) && Array.isArray(data?.events)) {
        data.events = data.events.map(ev=>({...ev,origin:current.origin}));
      }
      hunt.result = data || {};
      hunt.offset = offset;
      hunt.committed = current;
    } catch (error) {
      if (disposed || request !== hunt.request) return;
      hunt.error = errText(error,'Поиск не выполнен');
      hunt.result = null;
    } finally {
      if (!disposed && request === hunt.request) { hunt.pending = false; render(); }
    }
  }

  function entityButton(kind,value,label,caseId=null) {
    if (!Object.hasOwn(ENTITY_LABELS,kind) || value == null || value==='') return '';
    return svBtn('entity-open',label || String(value),value,'sv-quick',false,
      `data-kind="${kind}"${caseId?' data-case="'+num(caseId)+'"':''} title="${esc(ENTITY_LABELS[kind])}"`);
  }

  function eventButtons(ev,caseId=null) {
    if (!isEvidence(ev)) return '';
    return [
      entityButton('ip',ev.src_ip,'',caseId),
      ev.dst_ip!==ev.src_ip ? entityButton('ip',ev.dst_ip,ev.dst_ip && '→ '+ev.dst_ip,caseId) : '',
      entityButton('user',ev.username,'',caseId),
      entityButton('process',ev.process_name,'',caseId), entityButton('file',ev.file_path,'',caseId),
      ev.server_id ? entityButton('host',ev.server_id,ev.server_name || nodeName(ev.server_id),caseId) : '',
      ev.entity_id && ev.category==='docker' ? entityButton('container',ev.entity_id,'',caseId) : '',
    ].join('');
  }

  function studioEventRows(rows,action) {
    return `<div class="sv-list">${rows.map((event,index)=>`<button type="button" class="sv-line btn-press" data-sv="${action}" data-value="${index}">
      <span class="sv-grow">
        <span class="sv-wrap">${sevBadge(event.severity)} ${svOrigin(event)}
          <span class="sv-note sv-data">${esc(utcStamp(evTs(event)))}</span>
          ${num(event.count)>1 ? pill('×'+fmtNum(event.count)) : ''}
        </span>
        <span class="block mt-1 text-sm font-medium">${esc(event.title || event.event_type || 'Событие')}</span>
        <span class="sv-caption">${esc([event.server_name || (event.server_id ? nodeName(event.server_id) : ''),event.event_type,event.src_ip,event.username,event.process_name].filter(Boolean).join(' · '))}</span>
        ${event.context_note ? `<span class="sv-caption">${esc(event.context_note)}</span>` : ''}
      </span>
      <span class="text-muted" aria-hidden="true">→</span>
    </button>`).join('')}</div>`;
  }

  function renderHuntResult() {
    if (hunt.pending) return help('Ищем события…');
    if (hunt.error) return errorNotice(hunt.error);
    const result = hunt.result;
    if (!result) return help('Нажмите «Найти» для просмотра событий.');
    const count = num(result.total);
    return `<section class="sv-panel sv-stack">
      <div class="sv-between">
        <div><h3 class="sv-title">События · ${fmtNum(count)}${result.truncated ? '+' : ''}</h3>
          ${help([result.from && utcStamp(result.from),result.to && utcStamp(result.to),result.elapsed_ms!=null && fmtNum(result.elapsed_ms)+' мс'].filter(Boolean).join(' · '))}</div>
        ${isAdmin() && result.rule ? svBtn('hunt-rule','Создать правило') : ''}
      </div>
      ${result.truncated ? '<div class="sv-warning">Достигнут лимит просмотра. Сократите период для точного результата.</div>' : ''}
      ${isAdmin() && !result.rule && hunt.q.trim() ? help('В правило можно перенести запрос с одним набором совместимых условий.') : ''}
      ${list(result.events).length ? studioEventRows(result.events,'hunt-event') : empty('Совпадений нет. Измените период или условия поиска.')}
      ${count>PAGE_SIZE || hunt.offset ? svPager('hunt-page',hunt.offset,count) : ''}
    </section>`;
  }

  function huntFields() {
    const allowed = ALL_KEYS.filter(key=>key!=='match_text' && (isAdmin() || !['cmdline','raw_log','summary'].includes(key)));
    return allowed.concat(['id','count','server_label'],isAdmin()?['details_json']:[]);
  }

  // Дополняем последний токен локально. Полная проверка синтаксиса остаётся на сервере.
  function queryHints() {
    if (!hunt.q || hunt.result || hunt.pending) return [];
    const q = hunt.q;
    const fields = huntFields();
    const prefix = q.match(/[\w.]*$/)[0].toLowerCase();
    const before = q.slice(0,q.length-prefix.length);
    const candidates = (values,base=before,part=prefix) => values
      .filter(token=>token.toLowerCase().startsWith(part)).slice(0,5)
      .map(token=>({token,q:base+token+' '}));
    if (/(?:^|\s)LAST\s+$/i.test(before)) return candidates(['15m','24h','7d','30d']);
    const cohorts = ['live','import'].includes(hunt.origin) ? ['FIRST process','ACROSS 2 HOSTS'] : [];
    if (cohorts.length && /(?:^|\s)FIRST\s+$/i.test(before)) return candidates(['process']);
    if (cohorts.length && /(?:^|\s)ACROSS\s+$/i.test(before)) return candidates(['2 HOSTS','3 HOSTS']);
    if (cohorts.length && /(?:^|\s)ACROSS\s+\d+\s+$/i.test(before)) return candidates(['HOSTS']);
    if (cohorts.length && /(?:^|\s)(FIRST\s+process|ACROSS\s+\d+\s+HOSTS)\s+$/i.test(before)) return candidates(hunt.from || hunt.to ? [] : ['LAST']);
    if (/^\s*$|(?:\bAND\s+|\bOR\s+|\(\s*)$/i.test(before)) {
      return candidates(fields.map(key=>HUNT_FIELDS[key] || key).concat(before.trim()?[]:cohorts));
    }
    const value = before.match(/(?:^|\s|\()([\w.]+)\s*(?:!=|\^=|\$=|=|~)\s*$/);
    if (value) {
      const field = fields.find(k=>(HUNT_FIELDS[k] || k)===value[1] || value[1]===k);
      const values = {origin:Object.keys(ORIGINS),source_origin:['live','windows','panel'],event_type:['ssh_login','ssh_failed','drift_ssh_key'],category:Object.keys(CAT_LABEL),severity:Object.keys(SEV_LABEL)};
      return candidates(values[field] || []);
    }
    if (!prefix) {
      const name = before.match(/(?:^|\s|\()([\w.]+)\s+$/)?.[1];
      const field = fields.find(k=>(HUNT_FIELDS[k] || k)===name || k===name);
      if (field) return candidates(NUMERIC_KEYS.includes(field)?['=','!=']:Object.keys(QUERY_OPS));
    }
    if (/\s$/.test(before) && !/\bLAST\s+\d+[mhd]\s*$/i.test(before)) {
      return candidates((hunt.from || hunt.to ? ['AND','OR'] : ['AND','OR','LAST']).concat(cohorts));
    }
    return [];
  }

  function renderQueryHints() {
    return queryHints().map(({token},i)=>svBtn('hunt-hint',token,i,'sv-quick sv-code')).join('');
  }

  function renderHunt() {
    const b = hunt.condition;
    const fields = huntFields();
    const op = rowsOf(QUERY_OPS).filter(([id])=> !NUMERIC_KEYS.includes(b.field) || ['=','!='].includes(id));
    const builder = `<div class="sv-stack sv-tight">
      <div class="sv-lookup">
        ${svField('hunt-field','Поле',b.field,fields.map(key=>[key,HUNT_LABELS[key]]))}
        ${svField('hunt-op','Оператор',b.op,op)}
        ${svField('hunt-value','Значение',b.value,null,NUMERIC_KEYS.includes(b.field)?'type="number" step="1"':'maxlength="300" placeholder="Например, ssh_login"')}
        ${svBtn('hunt-add','Добавить условие')}
      </div>
      <div class="sv-wrap">
        ${svTabs('hunt-join','Как соединять условия',[['AND','И'],['OR','Или']],b.join)}
        ${help('Условия вставляются перед FIRST, ACROSS и LAST. Для группировки используйте скобки.')}
      </div>
      <div class="sv-actions">
        ${svBtn('hunt-example','Изменения в /etc','files','sv-quick')}
        ${svBtn('hunt-example','Новые процессы','first','sv-quick')}
        ${svBtn('hunt-example','Один IP на нескольких нодах','across','sv-quick')}
      </div>
      ${help('FIRST process ищет первый запуск на ноде в доступной истории. ACROSS 2 HOSTS требует один IP на двух и более нодах с известным номером. Оба режима работают в основном журнале и импорте.')}
      <div class="sv-note">${fields.map(key=>esc(HUNT_FIELDS[key] || key)).join(' · ')}</div>
    </div>`;
    const saved = `<div class="sv-stack sv-tight">
      <div class="sv-columns">
        ${svField('hunt-name','Название поиска',hunt.name,null,'maxlength="80" placeholder="Входы администраторов"')}
        <div>${svBtn('hunt-save','Сохранить запрос','',BTN,isBusy('hunt-save'))}</div>
      </div>
      ${help('Сохраняются условия, LAST и источник. Точные даты и номер загруженного файла действуют только сейчас.')}
      ${errorNotice(hunt.savedError)}
      ${hunt.savedError ? svBtn('hunt-saved-reload','Повторить') : ''}
      <div class="sv-list">${list(hunt.saved).map((item,i)=>`<div class="sv-line"><div class="sv-grow">
          <strong>${esc(item.name)}</strong> ${help(HUNT_ORIGINS[item.origin] || item.origin)}
          <span class="sv-data">${esc(item.q || 'Все события')}</span></div>
          ${svBtn('hunt-saved-open','Открыть',i)}${svBtn('hunt-saved-delete','Удалить',i,BTN_BAD,isBusy('hunt-delete'))}
        </div>`).join('')}</div>
    </div>`;
    const period = `<div class="sv-columns">
      ${svField('hunt-from','Начало, UTC',hunt.from ? utcStamp(hunt.from,'field') : '',null,'type="datetime-local"')}
      ${svField('hunt-to','Конец, UTC',hunt.to ? utcStamp(hunt.to,'field') : '',null,'type="datetime-local"')}
      <div>${svBtn('hunt-reset-time','Очистить период')}</div>
    </div>`;
    return `<div class="sv-stack">
      <section class="sv-panel sv-stack sv-tight">
        ${svText('query','Запрос',hunt.q,'rows="3" maxlength="2048" placeholder="event.type = ssh_login AND user = root LAST 7d"')}
        <div class="sv-actions" role="group" aria-label="Подсказки к запросу" data-query-hints>${renderQueryHints()}</div>
        <div class="sv-between"><div class="sv-actions">
          ${[['15m','15 минут'],['24h','24 часа'],['7d','7 дней'],['30d','30 дней']].map(([duration,label])=>svBtn('hunt-period',label,duration,'sv-quick')).join('')}
          ${svBtn('hunt-example','Пример','0','sv-link')}
        </div>${help('Ctrl + Enter · по умолчанию 24 часа')}</div>
        <div class="sv-between">
          <select aria-label="Источник данных" data-sv-field="hunt-origin" class="${INPUT_CLS}" style="width:auto">${svOptions(rowsOf(HUNT_ORIGINS),hunt.origin)}</select>
          ${hunt.import_id ? svBtn('hunt-clear-import','Загрузка #'+hunt.import_id+' ×','','sv-quick') : ''}
          ${hunt.from||hunt.to ? help([hunt.from&&utcStamp(hunt.from),hunt.to&&utcStamp(hunt.to)].filter(Boolean).join(' — ')) : ''}
          <div class="sv-actions">${svBtn('hunt-clear','Сбросить')}${svBtn('hunt-run',hunt.pending?'Поиск…':'Найти','',BTN_PRIMARY,hunt.pending)}</div>
        </div>
        ${hunt.origin !== 'live' ? help('Импортированные и архивные события открываются только для чтения.') : ''}
        ${disclosure(container,'hunt-builder','Конструктор и поля',builder)}
        ${disclosure(container,'hunt-period','Точный период',period,!!(hunt.from||hunt.to))}
        ${disclosure(container,'hunt-saved','Сохранённые запросы · '+list(hunt.saved).length,saved)}
      </section>
      <div data-hunt-result aria-live="polite">${renderHuntResult()}</div>
    </div>`;
  }

  function editQuery(q) {
    if (q.length>2048) return toast('В запросе может быть не более 2 048 символов.','error');
    invalidateHunt();
    hunt.q = q;
    render();
    const editor = container.querySelector('[data-sv-field="query"]');
    editor?.focus?.({preventScroll:true});
    editor?.setSelectionRange?.(q.length,q.length);
  }

  async function huntAction(action,value) {
    if (action === 'hunt-run' || action === 'hunt-page') { await runHunt(num(value)); return; }
    if (action === 'hunt-hint') {
      const hint = queryHints()[num(value)];
      if (hint) editQuery(hint.q);
      return;
    }
    if (action === 'hunt-event') {
      const item = hunt.result?.events?.[num(value)];
      if (item) {
        const fallback = ['archive','import'].includes(hunt.origin) ? hunt.origin : hunt.origin === 'all' ? 'unknown' : 'live';
        modals.event = {...item,origin:item.origin || fallback};
        render();
      }
      return;
    }
    if (action === 'hunt-clear' || action === 'hunt-example') {
      const samples = new Map([
        ['files','category = fim AND file ^= "/etc/" LAST 7d'],
        ['first','FIRST process LAST 24h'],
        ['across','event.type = ssh_failed ACROSS 2 HOSTS LAST 7d'],
      ]);
      const keepImport = action === 'hunt-example' && hunt.origin === 'import';
      Object.assign(hunt,{from:'',to:'',...(!keepImport ? {origin:'live',import_id:null} : {})});
      editQuery(action === 'hunt-example' ? samples.get(value) || 'event.type = ssh_login AND user = root AND source.country != RU LAST 7d' : '');
      return;
    }
    if (action === 'hunt-period' || action === 'hunt-reset-time') {
      hunt.from = ''; hunt.to = '';
      editQuery((hunt.q.replace(/\bLAST\s+\d+[mhd]\s*$/i,'').trim() + (value ? ' LAST '+value : '')).trim());
      return;
    }
    if (action === 'hunt-clear-import') {
      hunt.import_id = null; invalidateHunt(); render(); return;
    }
    if (action === 'hunt-join') { hunt.condition.join = value; render(); return; }
    if (action === 'hunt-add') {
      const {field,op,join,value:input} = hunt.condition;
      const val = input.trim();
      if (!val || NUMERIC_KEYS.includes(field) && !/^-?\d+$/.test(val)) return toast('Проверьте значение условия.','error');
      const condition = [HUNT_FIELDS[field] || field,op,NUMERIC_KEYS.includes(field)?val:JSON.stringify(val)].join(' ');
      const last = hunt.q.match(/(?:^|\s)(?:(?:FIRST\s+process|ACROSS\s+\d+\s+HOSTS)(?:\s+LAST\s+\d+[mhd])?|LAST\s+\d+[mhd])\s*$/i)?.[0] || '';
      const q = hunt.q.slice(0,hunt.q.length-last.length).trim();
      hunt.condition.value = '';
      editQuery([q,q && join,condition,last.trim()].filter(Boolean).join(' '));
      return;
    }
    if (action === 'hunt-save') {
      const name = hunt.name.trim();
      if (!name) return toast('Укажите название запроса.','error');
      const payload = {name,q:hunt.q.trim(),origin:hunt.origin};
      await withBusy('hunt-save',async()=>{
        await apiPost(ctx,'/hunt/saved',payload);
        hunt.name = '';
        await loadSavedSearches();
        toast('Запрос сохранён','success');
      });
      return;
    }
    if (action === 'hunt-saved-reload') { await loadSavedSearches(); return; }
    if (action === 'hunt-saved-open' || action === 'hunt-saved-delete') {
      const item = list(hunt.saved)[num(value)];
      if (!item) return;
      if (action === 'hunt-saved-open') {
        Object.assign(hunt,{from:'',to:'',origin:item.origin,import_id:null});
        editQuery(item.q || '');
      } else if (await ctx.confirm?.({title:'Удалить запрос?',message:item.name,confirmLabel:'Удалить',danger:true})) {
        await withBusy('hunt-delete',async()=>{
          await apiFetch(ctx,'/hunt/saved/'+num(item.id),{method:'DELETE'});
          await loadSavedSearches();
        });
      }
      return;
    }
    if (action === 'hunt-rule' && isAdmin() && hunt.result?.rule) {
      switchStudio('rules',{rule:{...hunt.result.rule,enabled:false,notify_tg:false},replay:{
        import_id:hunt.origin==='import' ? hunt.import_id : null,
        origin:hunt.origin==='all'?'live':hunt.origin,from:hunt.result.from,to:hunt.result.to,
      }});
    }
  }

  // ---------- Объекты и контекст ----------
  async function loadEntities() {
    const request = ++entity.request;
    const {kind,days,selected,q,offset} = entity;
    const params = new URLSearchParams({kind,days:String(days)});
    if (selected) params.set('value',selected);
    else {
      params.set('q',q.trim());
      params.set('offset',String(offset));
      params.set('limit',String(PAGE_SIZE));
    }
    const data = await apiFetch(ctx,(selected ? '/entities/detail?' : '/entities?')+params);
    if (disposed || request !== entity.request) return;
    if (selected) entity.detail = data;
    else entity.data = data;
  }

  function openEntity(kind,value,caseId=null) {
    if (!value || !Object.hasOwn(ENTITY_LABELS,kind)) return;
    closeAllModals();
    if (section !== 'entities') {
      switchStudio('entities',{entity:{kind,selected:String(value),caseId}});
      return;
    }
    entity.history.push({kind:entity.kind,selected:entity.selected,offset:entity.offset,q:entity.q,days:entity.days,caseId:entity.caseId});
    if (entity.history.length>20) entity.history.shift();
    Object.assign(entity,{kind,selected:String(value),offset:0,detail:null,caseId:caseId || entity.caseId});
    void loadSection();
  }

  function objectTitle(kind,value) {
    return kind === 'host' ? nodeName(value) : String(value || '—');
  }

  function svCaseRows(alerts,unlink=false) {
    return `<div class="sv-list">${list(alerts).map(a=>`<div class="sv-line">
      <div class="sv-grow"><div class="sv-wrap">${sevBadge(a.severity)} ${help(ALERT_STATUS_LABEL[a.status] || a.status || '')}</div>
        <button type="button" class="sv-link" data-open-case="${num(a.id)}">#${num(a.id)} · ${esc(a.title)}</button>
        ${help([a.server_name,a.last_seen_at && fmtTime(a.last_seen_at)].filter(Boolean).join(' · '))}</div>
      ${unlink ? svBtn('case-unlink-related','Отвязать',a.id,BTN,isBusy('case-related')) : ''}
    </div>`).join('')}</div>`;
  }

  function renderEntities() {
    const {kind,q,days,selected,detail,data} = entity;
    const span = svTabs('entity-days','Период для объектов',[[1,'Сутки'],[7,'7 дней'],[30,'30 дней']],days);
    const back = entity.caseId ? `<button type="button" data-open-case="${num(entity.caseId)}" class="${BTN}">← К делу #${num(entity.caseId)}</button>` : '';
    if (selected) {
      const row = detail;
      const stats = row ? [
        ['Событий',fmtNum(row.hits)],['Серверов',fmtNum(row.nodes)],['Сигналов',fmtNum(row.signals)],
        ['Первое событие',utcStamp(row.first_seen),true],['Последнее событие',utcStamp(row.last_seen),true],
      ] : [];
      return `<div class="sv-stack">
        <div class="sv-between">
          <div class="sv-actions">${svBtn('entity-back',entity.history.at(-1)?.selected?'← Назад':'← К списку')}${back}</div>
          ${span}
        </div>
        <div class="sv-panel sv-stack">
          <div class="sv-between">
            <div class="sv-grow">
              ${help(ENTITY_LABELS[kind])}
              <h3 class="sv-title sv-mono">${esc(objectTitle(kind,selected))}</h3>
            </div>
            ${row ? `<div class="sv-wrap">${help('Риск')}${svSignal(row)}</div>${svBtn('entity-hunt','Найти события','',BTN_PRIMARY)}` : ''}
          </div>
          ${row ? `<hr class="sv-divider"><div class="sv-pair">
            ${svFacts(stats)}
            <div class="sv-stack sv-tight">
              <strong>Что повлияло на оценку</strong>
              ${list(row.reasons).length ? list(row.reasons).map(msg=>help(msg)).join('') : help('Причины не указаны.')}
            </div>
          </div>` : help(loading ? 'Загрузка объекта…' : 'Данных пока нет.')}
        </div>
        ${row ? `
          ${row.truncated ? '<div class="sv-warning">Показана часть истории. Для уточнения выберите меньший период.</div>' : ''}
          <div class="sv-aside">
            <section class="sv-panel sv-stack">
              <h3 class="sv-title">Последние события</h3>
              ${list(row.events).length ? studioEventRows(row.events,'entity-event') : empty('За этот период событий нет.')}
            </section>
            <div class="sv-stack">
              <section class="sv-panel sv-stack">
                <h3 class="sv-title">Связанные объекты</h3>
                <div class="sv-list">${list(row.related).map(item=>`<div class="sv-line">
                  <div class="sv-grow">${help(ENTITY_LABELS[item.kind] || item.kind)}
                    ${entityButton(item.kind,item.value,objectTitle(item.kind,item.value))}</div>
                  <span class="sv-data">${fmtNum(item.hits)}</span></div>`).join('') || empty('Связи не найдены.')}</div>
              </section>
              <section class="sv-panel sv-stack">
                <h3 class="sv-title">Инциденты</h3>
                ${list(row.alerts).length ? svCaseRows(row.alerts) : empty('Связанных инцидентов нет.')}
              </section>
            </div>
          </div>` : ''}
      </div>`;
    }
    return `<div class="sv-stack">
      <section class="sv-panel sv-stack">
        <div class="sv-wrap">
          <select class="${INPUT_CLS}" aria-label="Тип объекта" data-sv-field="entity-kind">${svOptions(rowsOf(ENTITY_LABELS),kind)}</select>
          <input class="${INPUT_CLS} sv-grow" data-sv-field="entity-q" value="${esc(q)}" maxlength="128" type="search" aria-label="Поиск объектов" placeholder="Поиск по значению" />
          ${svBtn('entity-search','Найти','',BTN_PRIMARY,loading)}
          ${span}
          ${back}
        </div>
        <div class="sv-between"><h3 class="sv-title">Объекты · ${fmtNum(data?.total)}</h3>
          ${help('Нажмите на объект для просмотра истории и оценки риска.')}</div>
        <div class="sv-list">${list(data?.items).map((item,i)=>`<button type="button" class="sv-priority btn-press" data-sv="entity-row" data-value="${i}">
          ${svSignal(item)}
          <span>
            <span class="sv-mono">${esc(objectTitle(kind,item.value))}</span>
            <span class="sv-caption">${fmtNum(item.hits)} событий · серверов ${fmtNum(item.nodes)} · сигналов ${fmtNum(item.signals)}</span>
          </span>
          <span class="sv-note sv-data">${esc(fmtTimeShort(item.last_seen))} →</span>
        </button>`).join('') || empty(loading ? 'Загрузка…' : 'Объекты за этот период не найдены.')}</div>
        ${num(data?.total)>PAGE_SIZE || entity.offset ? svPager('entity-page',entity.offset,num(data?.total)) : ''}
      </section>
    </div>`;
  }

  async function entityAction(action,value,d) {
    if (action === 'entity-open') { openEntity(d.kind,value,num(d.case) || null); return; }
    if (action === 'entity-row') {
      const row = entity.data?.items?.[num(value)];
      if (row) openEntity(entity.kind,row.value);
      return;
    }
    if (action === 'entity-hunt') {
      const field = ENTITY_FIELDS[entity.kind];
      const value = field==='host' ? String(num(entity.selected)) : JSON.stringify(entity.selected);
      // Карточка IP учитывает оба направления. Идентификаторы контейнеров
      // ограничены событиями Docker, как при подсчёте статистики объекта.
      const q = entity.kind==='ip' ? `(source.ip = ${value} OR destination.ip = ${value})`
        : field+' = '+value+(entity.kind==='container'?' AND category = docker':'');
      openHunt(q, {from:new Date(Date.now()-entity.days*86400000).toISOString(),to:new Date().toISOString()},entity.caseId);
      return;
    }
    if (action === 'entity-event') {
      const row = entity.detail?.events?.[num(value)];
      if (row) { modals.event = row; render(); }
      return;
    }
    if (action === 'entity-back') {
      const previous = entity.history.pop();
      Object.assign(entity,previous || {selected:'',offset:0,q:''});
    } else {
      entity.offset = action==='entity-page' ? num(value) : 0;
      if (action==='entity-kind') Object.assign(entity,{q:'',kind:value,selected:'',history:[]});
      if (action==='entity-days') entity.days = num(value);
    }
    entity.detail = null;
    entity.data = null;
    await loadSection();
  }

  // ---------- Правила и проверка на истории ----------
  function startRuleEditor(source={},current=null,frame={}) {
    const defaultStep = {event_type:''};
    const steps = list(source.steps).length ? source.steps : [defaultStep];
    const conditions = steps.map(step=>Object.entries(step).map(([fieldOp,raw])=>{
      const [field,op=''] = fieldOp.split('|');
      return {field,op:Object.keys(RULE_OPS).find(key=>RULE_OPS[key]===op) || '=',
        value:Array.isArray(raw)?raw.join('\n'):String(raw ?? '')};
    }));
    detection.editor = {
      id:current?.id, version:current?.version, revision:0, test:null, dirty:false,
      form:{
        name:source.name || '', severity:source.severity || 'medium',
        enabled:Boolean(current && source.enabled),notify_tg:Boolean(current && source.notify_tg),
        server_id:source.server_id ?? '', threshold:source.threshold ?? 1,window_sec:source.window_sec ?? 300,
        distinct:source.distinct || '', mitre_tactic:source.mitre_tactic || '',mitre_technique:source.mitre_technique || '',
        group_by:list(source.group_by).length ? [...source.group_by] : ['server_id'],
      },
      conditions,
      replay:{
        origin:frame.origin || 'live',
        ...(frame.import_id ? {import_id:num(frame.import_id)} : {}),
        from:frame.from || new Date(Date.now()-86400000).toISOString(),
        to:frame.to || new Date().toISOString(),
      },
    };
    detection.error = '';
    detection.versions = null;
  }

  function buildRule(editor) {
    const {form,conditions} = editor;
    const steps = conditions.map((step,i)=>{
      const fields = {};
      for (const {field,op,value} of step) {
        const key = field==='match_text' || op==='=' ? field : field+'|'+RULE_OPS[op];
        if (!ALL_KEYS.includes(field) || !Object.hasOwn(RULE_OPS,op)) throw new Error('Проверьте поле и условие шага '+(i+1)+'.');
        if (Object.hasOwn(fields,key)) throw new Error('В шаге '+(i+1)+' условие «'+FIELD_LABELS[field]+'» повторяется. Укажите значения на отдельных строках.');
        const entries = value.split(/\r?\n/).filter(v=>v.trim().length);
        if (!entries.length || entries.length>16) throw new Error('В шаге '+(i+1)+' задайте от 1 до 16 значений для «'+FIELD_LABELS[field]+'».');
        if (NUMERIC_KEYS.includes(field) && !entries.every(v=>/^-?\d+$/.test(v.trim()))) throw new Error('Значение поля «'+FIELD_LABELS[field]+'» должно быть целым числом.');
        const normalized = NUMERIC_KEYS.includes(field) ? entries.map(Number) : entries;
        fields[key] = normalized.length===1 ? normalized[0] : normalized;
      }
      return fields;
    });
    const name = form.name.trim();
    if (!name) throw new Error('Введите название правила.');
    if (new Set(form.group_by).size!==form.group_by.length || form.group_by.includes(form.distinct)) {
      throw new Error('Поля группировки и поле подсчёта разных значений должны отличаться.');
    }
    const threshold = Number(form.threshold), window_sec = Number(form.window_sec);
    if (!Number.isInteger(threshold) || threshold<1 || threshold>1000) throw new Error('Укажите порог от 1 до 1000.');
    if (!Number.isInteger(window_sec) || window_sec<10 || window_sec>86400) throw new Error('Укажите окно от 10 до 86 400 секунд.');
    return {
      ...form, name, threshold, window_sec, steps, group_by:[...form.group_by],
      server_id:form.server_id===''?null:Number(form.server_id), distinct:form.distinct || null,
      mitre_tactic:form.mitre_tactic.trim() || null, mitre_technique:form.mitre_technique.trim() || null,
    };
  }

  function invalidateReplay(editor,dirty=true) {
    editor.revision++;
    if (dirty) editor.dirty = true;
    editor.test = null;
    detection.error = '';
    const target = container.querySelector('[data-replay-result]');
    if (target) target.innerHTML = '';
  }

  function updateRuleField(el,changed) {
    const key = el.dataset.svField.slice(5);
    const value = el.type==='checkbox' ? el.checked : el.value;
    if (key === 'sigma') { detection.sigma = value; return; }
    if (key === 'query') {
      detection.query = value;
      const listElement = container.querySelector('[data-rule-list]');
      if (listElement) listElement.innerHTML = renderRuleList();
      return;
    }
    if (key.startsWith('behavior-')) {
      detection.behavior[key.slice(9)] = value;
      return;
    }
    const editor = detection.editor;
    if (!editor) return;
    if (key.startsWith('replay-')) {
      editor.replay[key.slice(7)] = key==='replay-origin'?value:utcInput(value);
      if (key==='replay-origin' && value!=='import' && editor.replay.import_id) {
        delete editor.replay.import_id;
        const button = container.querySelector('[data-sv="rule-all-imports"]');
        button?.remove?.();
      }
      invalidateReplay(editor,false);
      return;
    }
    invalidateReplay(editor);
    const [type,i,j,part] = key.split('-');
    if (type==='step') {
      const row = editor.conditions[i][j];
      row[part] = value;
      if (part==='field' && (value==='match_text' || (NUMERIC_KEYS.includes(value) && !['=','!='].includes(row.op)))) row.op = '=';
      if (part==='field' && changed) render();
    } else if (type==='group') {
      editor.form.group_by[i] = value;
      if (changed) render();
    } else if (Object.hasOwn(editor.form,key)) {
      editor.form[key] = value;
    }
  }

  function renderRuleSteps(editor) {
    const steps = editor.conditions;
    return `<section class="sv-panel sv-stack">
      <div>
        <h3 class="sv-title">Последовательность событий</h3>
        ${help('Все условия шага должны совпасть. В одном поле можно перечислить до 16 значений на отдельных строках.')}
      </div>
      ${steps.map((step,i)=>`<div class="sv-stack sv-tight">
        <div class="sv-between"><strong>${i ? 'Затем · шаг '+(i+1) : 'Первый шаг'}</strong>
          ${steps.length>1 ? svBtn('rule-step-delete','Удалить шаг',i,'sv-link') : ''}</div>
        ${step.map(({field,op,value},j)=>{
          const prefix = 'rule-step-'+i+'-'+j+'-';
          const ops = field==='match_text' ? [['=','содержит']] : rowsOf(QUERY_OPS).filter(([id])=>!NUMERIC_KEYS.includes(field) || ['=','!='].includes(id));
          return `<div class="sv-lookup">
            ${svField(prefix+'field','Поле',field,rowsOf(FIELD_LABELS))}
            ${svField(prefix+'op','Условие',op,ops)}
            ${svText(prefix+'value','Значения',value,'rows="'+Math.min(4,value.split('\n').length)+'" maxlength="5000" placeholder="'+esc(field==='event_type'?'ssh_login':field==='severity'?'high':field==='origin'?'live':'Значение')+'"')}
            ${step.length>1 ? svBtn('rule-cond-delete','Удалить',i+'/'+j,BTN) : ''}
          </div>`;
        }).join('')}
        <div class="sv-wrap">${step.length<12?svBtn('rule-cond-add','+ Условие',i,'sv-link'):''}</div>
      </div>`).join('')}
      ${steps.length<5 ? `<div>${svBtn('rule-step-add','+ Следующий шаг')}</div>` : ''}
    </section>`;
  }

  function renderReplayResult(test) {
    if (!test) return '';
    const matches = list(test.matches);
    const warnings = list(test.warnings);
    return `<div class="sv-stack sv-tight" aria-live="polite">
      <div class="sv-wrap"><strong>Совпадений · ${fmtNum(matches.length)}</strong> ${help('Проверено записей · '+fmtNum(test.scanned))}</div>
      ${test.truncated ? `<div class="sv-warning">Частичный результат. ${esc(warnings.join('. ') || 'Сократите период поиска.')}</div>` : ''}
      <div class="sv-list sv-scroll">${matches.map(row=>`<div class="sv-line">
        <div class="sv-grow">
          <div class="sv-wrap">${sevBadge(row.severity)}<strong>${esc(row.title)}</strong></div>
          <div class="sv-caption">${esc(row.reason || row.description)}</div>
          ${svFacts([['Период',[row.first_ts,row.last_ts].filter(Boolean).map(t=>utcStamp(t)).join(' — '),true],
            ['Группа',svGroup(row.group)],['События',list(row.event_ids).map(id=>'#'+num(id)).join(', '),true]])}
        </div>
      </div>`).join('') || empty('Совпадений за этот период нет.')}</div>
    </div>`;
  }

  function renderRuleEditor(editor) {
    const {form,replay} = editor;
    const nodesForRule = [['','Все серверы'],...nodes.map(n=>[n.server_id,n.name || '#'+n.server_id])];
    if (form.server_id!=='' && !nodesForRule.some(([id])=>String(id)===String(form.server_id))) {
      nodesForRule.push([form.server_id,'#'+form.server_id]);
    }
    const groupKeys = GROUP_KEYS.map(key=>[key,FIELD_LABELS[key]]);
    const busy = isBusy('rule-save') || isBusy('rule-replay');
    const groups = form.group_by;
    return `<fieldset class="sv-stack" ${isBusy('rule-save')?'disabled':''}>
      <div class="sv-between">
        <div><h3 class="sv-title">${editor.id ? 'Изменение правила #'+num(editor.id)+' · версия '+num(editor.version) : 'Новое правило'}</h3>
          ${editor.restored ? help('Загружена версия '+editor.restored+'. Сохранение создаст новую версию.') : ''}</div>
        ${svBtn('rule-close','← К списку','',BTN,busy)}
      </div>
      <section class="sv-panel sv-stack">
        <div class="sv-columns">
          ${svField('rule-name','Название',form.name,null,'maxlength="120" placeholder="Например, вход после серии отказов"')}
          ${svField('rule-severity','Критичность',form.severity,rowsOf(SEV_LABEL))}
          ${svField('rule-server_id','Область действия',form.server_id,nodesForRule)}
        </div>
        <div class="sv-columns">
          ${svField('rule-threshold','Порог первого шага',form.threshold,null,'type="number" min="1" max="1000"')}
          ${svField('rule-window_sec','Окно в секундах',form.window_sec,null,'type="number" min="10" max="86400"')}
          ${svField('rule-distinct','Считать разные значения',form.distinct,[['','Считать все события'],...groupKeys])}
        </div>
        <div>
          <div class="sv-wrap">
            ${groups.map((key,i)=>svField('rule-group-'+i,'Группа '+(i+1),key,groupKeys)).join('')}
            <div class="sv-actions" style="align-self:end">
              ${groups.length<4 ? svBtn('rule-group-add','+ Поле') : ''}
              ${groups.length>1 ? svBtn('rule-group-remove','Убрать последнее') : ''}
            </div>
          </div>
          ${help('Порог и все шаги считаются внутри одной группы. Сгруппируйте только по IP, чтобы искать один адрес на разных серверах.')}
        </div>
        ${disclosure(container,'rule-mitre','MITRE ATT&CK',`<div class="sv-pair">
          ${svField('rule-mitre_tactic','Тактика',form.mitre_tactic,null,'maxlength="64"')}
          ${svField('rule-mitre_technique','Техника',form.mitre_technique,null,'maxlength="32" placeholder="T1078"')}
        </div>`)}
      </section>
      ${renderRuleSteps(editor)}
      <section class="sv-panel sv-stack">
        <div><h3 class="sv-title">Проверить на истории</h3>
          ${help('До 5 000 записей за один запуск. Проверка не создаёт инцидентов и не отправляет уведомлений.')}</div>
        <div class="sv-columns">
          ${svField('rule-replay-origin','Источник',replay.origin,rowsOf(HUNT_ORIGINS).filter(([v])=>v!=='all'))}
          ${svField('rule-replay-from','Начало, UTC',replay.from ? utcStamp(replay.from,'field') : '',null,'type="datetime-local"')}
          ${svField('rule-replay-to','Конец, UTC',replay.to ? utcStamp(replay.to,'field') : '',null,'type="datetime-local"')}
        </div>
        <div class="sv-wrap">
          ${replay.import_id ? svBtn('rule-all-imports','Загрузка #'+replay.import_id+' ×','','sv-quick',busy) : ''}
          ${svBtn('rule-replay',isBusy('rule-replay')?'Проверка…':'Запустить проверку','',BTN,busy)}
          ${svBtn('rule-day','За сутки','1','sv-link',busy)}${svBtn('rule-day','За неделю','7','sv-link',busy)}</div>
        <div data-replay-result>${renderReplayResult(editor.test)}</div>
      </section>
      <section class="sv-panel sv-stack sv-tight">
        <div class="sv-wrap">${svCheck('rule-enabled','Включить обнаружение',form.enabled)}${svCheck('rule-notify_tg','Уведомлять в Telegram',form.notify_tg)}</div>
        ${help('При включении используется рабочий поток событий. Уведомления учитывают общий порог критичности.')}
        ${errorNotice(detection.error)}
        <div class="sv-actions">
          ${svBtn('rule-save',editor.id ? 'Сохранить новую версию' : 'Сохранить правило','',BTN_PRIMARY,busy)}
          ${svBtn('rule-export','Скачать правило JSON','',BTN,busy)}
          ${svBtn('rule-close','Отмена','',BTN,busy)}
        </div>
      </section>
    </fieldset>`;
  }

  function ruleSummary(rule) {
    const group = list(rule.group_by).map(field=>FIELD_LABELS[field] || field).join(' + ');
    return [
      'Шагов '+(list(rule.steps).length || 1),'порог '+num(rule.threshold,1)+' за '+num(rule.window_sec,300)+' с',
      group && 'группа '+group,rule.distinct && 'различать по полю «'+(FIELD_LABELS[rule.distinct]||rule.distinct)+'»',
    ].filter(Boolean).join(' · ');
  }

  function renderRuleList() {
    const templates = detection.view==='templates';
    const items = list(templates ? detection.data?.templates : detection.data?.rules);
    return `<div class="sv-list">${items.map((rule,index)=>{
      if (detection.query && ![rule.name,rule.mitre_technique,JSON.stringify(rule.steps)].join(' ').toLowerCase().includes(detection.query.trim().toLowerCase())) return '';
      return `<div class="sv-line">
        <div class="sv-grow">
          <div class="sv-wrap">${sevBadge(rule.severity)} <strong>${esc(rule.name)}</strong>
            ${templates ? '' : `<span class="text-xs ${rule.enabled?'text-ok':'text-muted'}">${rule.enabled?'Включено':'Выключено'} · v${num(rule.version,1)}</span>`}
          </div>
          ${help(ruleSummary(rule))}
          ${templates ? '' : help('Срабатываний · '+fmtNum(rule.hit_count)+(rule.last_hit_at?' · последнее '+fmtTime(rule.last_hit_at):''))}
        </div>
        <div class="sv-actions">
          ${templates ? svBtn('rule-template','Использовать',index) : `
            ${svBtn('rule-edit','Открыть',rule.id)}
            ${svBtn('rule-versions','Версии',rule.id)}
            ${svBtn('rule-toggle',rule.enabled?'Выключить':'Включить',rule.id,BTN,isBusy('rule-change'))}
            ${svBtn('rule-delete','Удалить',rule.id,BTN_BAD,isBusy('rule-change'))}`}
        </div>
      </div>`;
    }).join('') || empty(items.length?'Ничего не найдено.':'Своих правил пока нет. Создайте правило или выберите шаблон.')}</div>`;
  }

  function renderDetection() {
    if (!detection.data && !detection.editor) return loading ? help('Загрузка правил…') : '';
    if (detection.editor) return renderRuleEditor(detection.editor);
    const {versions,view,behavior} = detection;
    if (versions) return `<section class="sv-panel sv-stack">
      <div class="sv-between">
        <h3 class="sv-title">История · ${esc(versions.rule.name)}</h3>
        ${svBtn('rule-versions-close','К списку')}
      </div>
      ${help('Для возврата загрузите условия прежней версии в редактор и сохраните их после проверки.')}
      <div class="sv-list">${versions.items.map((row,index)=>`<div class="sv-line">
        <div class="sv-grow"><strong>Версия ${num(row.version)}</strong> ${esc(row.actor)} · ${esc(fmtTime(row.created_at))}
          ${help(ruleSummary(row.rule || {}))}
          ${disclosure(container,'rule-version-'+num(row.version),'Состав',`<pre class="sv-snippet">${esc(JSON.stringify(row.rule,null,2))}</pre>`)}
        </div>
        ${svBtn('rule-restore','Загрузить в редактор',index)}
      </div>`).join('') || empty('Версий пока нет.')}</div>
    </section>`;
    const tabs = svTabs('rule-view','Разделы правил',[['rules','Мои правила'],['templates','Шаблоны'],['sigma','Sigma'],['behavior','Поведение']],view);
    let content;
    if (view === 'behavior') {
      content = `<div class="sv-stack">
        <div><h3 class="sv-title">Изменения привычного поведения</h3>
          ${help('Сравнение с предыдущими наблюдениями помогает выделить отклонения. Сигналы и их причины появятся в обзоре.')}</div>
        <div class="sv-columns">
          ${svField('rule-behavior-days','Глубина истории',behavior?.days || 7,[[7,'7 дней'],[14,'14 дней'],[30,'30 дней']])}
          ${svField('rule-behavior-threshold','Порог риска',behavior?.threshold ?? 60,null,'type="number" min="10" max="100"')}
          ${svCheck('rule-behavior-enabled','Отмечать отклонения',behavior?.enabled)}
        </div>
        <div class="sv-actions">${svBtn('rule-behavior-save','Сохранить','',BTN_PRIMARY,isBusy('behavior'))}
          <button type="button" class="sv-link" data-nav="entities">Посмотреть объекты →</button></div>
      </div>`;
    } else if (view === 'sigma') {
      content = `<div class="sv-stack">
        <div><h3 class="sv-title">Импорт правила Sigma</h3>
          ${help('Поддерживается ограниченный набор YAML и JSON для Linux. Одна именованная выборка без масок. После преобразования проверьте условия и историю.')}</div>
        ${svText('rule-sigma','Текст правила',detection.sigma,'rows="12" maxlength="32768"')}
        <div class="sv-wrap">${svBtn('rule-sigma-open','Открыть в редакторе','',BTN_PRIMARY,isBusy('rule-sigma'))}
          ${svBtn('rule-sigma-example','Пример YAML','','sv-link')}</div>
      </div>`;
    } else {
      content = `<div class="sv-stack">
        <label class="sv-label"><span>Поиск по названию, технике или условию</span>
          <input type="search" data-sv-field="rule-query" class="${INPUT_CLS}" value="${esc(detection.query)}" placeholder="Например, ssh_login" /></label>
        <div data-rule-list>${renderRuleList()}</div>
      </div>`;
    }
    return `<div class="sv-stack">${tabs}<section class="sv-panel sv-stack">${errorNotice(detection.error)}${content}</section></div>`;
  }

  async function studioWrite(key,area,task) {
    if (isBusy(key)) return;
    area.error = '';
    setBusy(key,true);
    render();
    try { await task(); }
    catch (error) {
      if (!disposed) area.error = errText(error,'Операция не выполнена');
    } finally {
      setBusy(key,false);
      if (!disposed) render();
    }
  }

  async function ruleAction(action,value) {
    const editor = detection.editor;
    const rule = list(detection.data?.rules).find(item=>num(item.id)===num(value));
    detection.error = '';
    if (action==='rule-new') startRuleEditor();
    else if (action==='rule-close') {
      if (editor?.dirty && !await ctx.confirm?.({title:'Закрыть редактор?',message:'Несохранённые изменения пропадут.',confirmLabel:'Закрыть',danger:true})) return;
      detection.editor = null;
    } else if (action==='rule-view') {
      detection.view = value; detection.query = ''; detection.versions = null;
    } else if (action==='rule-template') {
      const item = detection.data.templates[num(value)];
      if (item) startRuleEditor(item);
    } else if (action==='rule-edit' && rule) {
      startRuleEditor(rule,rule);
    } else if (action==='rule-versions' && rule) {
      await studioWrite('rule-versions',detection,async()=>{
        const data = await apiFetch(ctx,`/detection/${num(rule.id)}/versions`);
        if (!detection.editor && detection.view==='rules') detection.versions = {rule,items:list(data?.versions)};
      });
    } else if (action==='rule-versions-close') {
      detection.versions = null;
    } else if (action==='rule-restore') {
      const old = detection.versions?.items?.[num(value)];
      if (old) {
        startRuleEditor(old.rule,detection.versions.rule);
        detection.editor.restored = old.version;
        detection.editor.dirty = true;
      }
    } else if (action==='rule-delete' && rule) {
      if (!await ctx.confirm?.({title:'Удалить правило?',message:rule.name,confirmLabel:'Удалить',danger:true})) return;
      await studioWrite('rule-change',detection,async()=>{
        await apiFetch(ctx,`/rules/${num(rule.id)}`,{method:'DELETE'});
        toast('Правило удалено','success');
        await loadSection(true);
      });
    } else if (action==='rule-toggle' && rule) {
      const toggle = rule.enabled ? 'Выключить' : 'Включить';
      if (!await ctx.confirm?.({title:toggle+' обнаружение?',message:rule.name+' · версия '+num(rule.version),confirmLabel:toggle})) return;
      await studioWrite('rule-change',detection,async()=>{
        await apiPost(ctx,'/detection',{rule:{...rule,enabled:!rule.enabled},id:rule.id,version:rule.version});
        toast(rule.enabled?'Правило выключено':'Правило включено','success');
        await loadSection(true);
      });
    } else if (action==='rule-sigma-example') {
      detection.sigma = 'title: Вход по SSH\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  selection:\n    event_type: ssh_login\n    User: demo\n  condition: selection\nlevel: medium';
    } else if (action==='rule-sigma-open') {
      if (!detection.sigma.trim()) throw new Error('Вставьте правило Sigma.');
      await studioWrite('rule-sigma',detection,async()=>{
        const data = await apiPost(ctx,'/detection/sigma',{text:detection.sigma});
        if (!data.rule) throw new Error('Преобразование не вернуло правило.');
        if (detection.view==='sigma' && !detection.editor) startRuleEditor(data.rule);
      });
    } else if (action==='rule-behavior-save') {
      const {enabled,days,threshold} = detection.behavior;
      if (!Number.isInteger(Number(threshold)) || Number(threshold)<10 || Number(threshold)>100) throw new Error('Порог риска должен быть от 10 до 100.');
      await studioWrite('behavior',detection,async()=>{
        const data = await apiFetch(ctx,'/behavior',{method:'PUT',body:JSON.stringify({enabled:!!enabled,days:num(days),threshold:num(threshold)})});
        detection.behavior = {...data};
        toast('Настройки поведения сохранены','success');
      });
    } else if (editor) {
      const steps = editor.conditions;
      const [i,j] = value.split('/').map(Number);
      if (action==='rule-export') {
        const rule = buildRule(editor);
        downloadBlob('rule.json',JSON.stringify(rule,null,2)+'\n','application/json;charset=utf-8');
      } else if (action==='rule-all-imports') {
        delete editor.replay.import_id;
        invalidateReplay(editor,false);
      } else if (action==='rule-save') {
        const payload = {rule:buildRule(editor)};
        if (editor.id) { payload.id = num(editor.id); payload.version = num(editor.version); }
        if (payload.rule.enabled && !await ctx.confirm?.({
          title:'Применить правило к рабочим событиям?',
          message:payload.rule.name + (payload.rule.notify_tg?' · с уведомлениями Telegram':' · без уведомлений Telegram'),
          confirmLabel:'Применить',
        })) return;
        await studioWrite('rule-save',detection,async()=>{
          const res = await apiPost(ctx,'/detection',payload);
          if (!res?.rule) throw new Error('Сохранение не подтверждено.');
          toast('Правило сохранено · версия '+num(res.rule.version,1),'success');
          detection.editor = null; detection.view = 'rules'; detection.query = '';
          await loadSection(true);
        });
      } else if (action==='rule-replay') {
        checkPeriod(editor.replay.from,editor.replay.to);
        const payload = {rule:buildRule(editor),...editor.replay,limit:5000};
        const revision = editor.revision;
        editor.test = null;
        await studioWrite('rule-replay',detection,async()=>{
          const data = await apiPost(ctx,'/detection/replay',payload);
          if (editor===detection.editor && revision===editor.revision) editor.test = data;
        });
      } else {
        if (action==='rule-step-add' && steps.length<5) steps.push([{field:'event_type',op:'=',value:''}]);
        else if (action==='rule-step-delete' && steps.length>1) steps.splice(i,1);
        else if (action==='rule-cond-add' && steps[i]?.length<12) {
          const field = ALL_KEYS.find(key=>!steps[i].some(row=>row.field===key)) || 'event_type';
          steps[i].push({field,op:'=',value:''});
        } else if (action==='rule-cond-delete' && steps[i]?.length>1) steps[i].splice(j,1);
        else if (action==='rule-group-add' && editor.form.group_by.length<4) {
          editor.form.group_by.push(GROUP_KEYS.find(key=>!editor.form.group_by.includes(key) && editor.form.distinct!==key));
        } else if (action==='rule-group-remove' && editor.form.group_by.length>1) editor.form.group_by.pop();
        else if (action==='rule-day') {
          editor.replay.from = new Date(Date.now()-num(value)*86400000).toISOString();
          editor.replay.to = new Date().toISOString();
        }
        invalidateReplay(editor,action!=='rule-day');
      }
    }
    render();
  }

  // ---------- Источники и хранение ----------
  const ARCHIVE_BATCH = 500;
  async function loadArchives(page=sources.archivePage,refresh=true) {
    const request = ++sources.archiveRequest;
    const offset = Math.floor(page/ARCHIVE_BATCH)*ARCHIVE_BATCH;
    if (refresh || !sources.archives || sources.archiveOffset!==offset) {
      const data = await apiFetch(ctx,'/sources/archives?offset='+offset);
      if (disposed || request!==sources.archiveRequest) return;
      const rows = list(data?.items);
      const total = num(data?.total,rows.length);
      if (page && page>=total) return loadArchives(Math.max(0,Math.floor((total-1)/PAGE_SIZE)*PAGE_SIZE));
      Object.assign(sources,{archives:rows,archiveOffset:offset,archiveTotal:total});
    }
    sources.archivePage = page;
  }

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
          ${collectorHelp()}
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

  function importSize(text) {
    const lines = text ? text.split(/\r?\n/).filter(line=>line.trim()).length : 0;
    return fmtBytes(new TextEncoder().encode(text).length)+' · строк '+fmtNum(lines);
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

  function renderSources() {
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

  async function readStudioFile(input) {
    if (!isAdmin() || disposed || section!=='sources') return;
    const file = input.files?.[0];
    if (!file) return;
    const ticket = (sources.readTicket || 0)+1;
    sources.readTicket = ticket;
    sources.error = '';
    try {
      if (input.dataset.svFile==='package') {
        sources.packageFile = null;
        sources.inspection = null;
        if (!/\.sirena$/i.test(file.name)) throw new Error('Выберите файл .sirena.');
        if (file.size>1024*1024) throw new Error('Архив больше 1 МиБ. Откройте его локально командой node standalone.mjs open case.sirena.');
        if (!file.size) throw new Error('Архив пуст.');
        sources.packageFile = file;
      } else {
        if (file.size>256*1024) throw new Error('Журнал больше 256 КиБ. Разделите его на несколько частей.');
        const bytes = await file.arrayBuffer();
        if (ticket!==sources.readTicket || disposed) return;
        const text = new TextDecoder('utf-8',{fatal:true}).decode(bytes);
        if (!text.trim()) throw new Error('Файл журнала пуст.');
        sources.importer.text = text;
        sources.importer.name ||= file.name.slice(0,100);
        sources.fileName = file.name;
        sources.result = null;
      }
    } catch (error) {
      if (ticket===sources.readTicket) sources.error = errText(error,'Не удалось прочитать файл');
    }
    render();
  }

  function archivePeriod(row) {
    const first = Date.parse(row?.first_ts);
    const last = Date.parse(row?.last_ts);
    return Number.isFinite(first) && Number.isFinite(last)
      ? {from:new Date(Math.floor(first/60000)*60000).toISOString(),to:new Date(Math.ceil(last/60000)*60000).toISOString()} : {};
  }

  function storagePolicy() {
    const {max_gb,archive_gb,archive_days,category_days} = sources.policy;
    const valid = (value,min,max,integer=false) => value!=='' && Number.isFinite(Number(value)) && Number(value)>=min && Number(value)<=max
      && (!integer || Number.isInteger(Number(value)));
    if (!valid(max_gb,.05,64)) throw new Error('Объём рабочей истории должен быть от 0,05 до 64 ГиБ.');
    if (!valid(archive_gb,0,64)) throw new Error('Объём архива должен быть от 0 до 64 ГиБ.');
    if (!valid(archive_days,1,365,true)) throw new Error('Срок хранения архива должен быть от 1 до 365 дней.');
    if (Object.values(category_days || {}).some(value=>!valid(value,1,90,true))) throw new Error('Срок хранения категории должен быть от 1 до 90 дней.');
    return {max_gb:num(max_gb),archive_gb:num(archive_gb),archive_days:num(archive_days),category_days:{...category_days}};
  }

  async function importJournal() {
    const {format,name,text,mapping} = sources.importer;
    if (!name.trim() || !text.trim()) throw new Error('Укажите название и содержимое журнала.');
    if (new TextEncoder().encode(text).length>256*1024 || text.trimEnd().split(/\r?\n/).length>1000) throw new Error('Одна загрузка ограничена 256 КиБ и 1 000 строками.');
    const payload = {format,name:name.trim(),text};
    if (['jsonl','vpn'].includes(format) && mapping.trim()) {
      try { payload.mapping = JSON.parse(mapping); } catch { throw new Error('Проверьте синтаксис JSON для сопоставления полей.'); }
      const map = payload.mapping;
      if (!map || Array.isArray(map) || typeof map!=='object' || Object.values(map).some(v=>typeof v!=='string')) {
        throw new Error('Сопоставление полей должно быть объектом JSON со строковыми значениями.');
      }
    }
    if (!await ctx.confirm?.({title:'Импортировать журнал?',message:payload.name+' · '+importSize(text)+'. Журнал будет доступен для анализа в панели.',confirmLabel:'Импортировать'})) return;
    await studioWrite('source-import',sources,async()=>{
      const data = await apiPost(ctx,'/sources/import',payload);
      sources.result = data;
      if (num(data.inserted)>0) {
        sources.importer.text = ''; sources.importer.name = ''; sources.fileName = '';
      }
      await loadSection(true);
    });
  }

  async function sourceAction(action,value) {
    sources.error = '';
    if (action==='source-view') {
      sources.view = value;
      render();
      if (value==='archives' && !sources.archives) await loadArchives();
    } else if (action==='source-events') {
      openHunt('host = '+num(value)+' LAST 24h');
      return;
    } else if (action==='source-reset') {
      sources.policy = structuredClone(sources.data.storage.policy);
    } else if (action==='source-save') {
      const policy = storagePolicy();
      if (!await ctx.confirm?.({title:'Изменить политику хранения?',message:'Сокращение сроков и лимитов может привести к удалению старых записей при очистке.',confirmLabel:'Применить',danger:true})) return;
      await studioWrite('source-save',sources,async()=>{
        const res = await apiFetch(ctx,'/sources/policy',{method:'PUT',body:JSON.stringify(policy)});
        sources.policy = structuredClone(res.policy);
        toast('Политика хранения сохранена','success');
        await loadSection(true);
      });
    } else if (action==='source-retry') {
      if (!await ctx.confirm?.({title:'Повторить отправку?',message:'Панель повторно поставит в очередь уведомления с ошибками. Если подтверждение потеряно, возможны дубли.',confirmLabel:'Повторить'})) return;
      await studioWrite('source-retry',sources,async()=>{
        const res = await apiPost(ctx,'/sources/retry',{});
        toast('В очереди на повторную отправку · '+fmtNum(res.queued),'success');
        await loadSection(true);
      });
    } else if (action==='source-map') {
      sources.importer.mapping = JSON.stringify({event_type:'type',src_ip:'client.ip',ts:'time'},null,2);
    } else if (action==='source-clear') {
      sources.importer = {name:'',format:'jsonl',text:'',mapping:''};
      sources.result = null;
      sources.fileName = '';
      sources.readTicket = (sources.readTicket || 0)+1;
    } else if (action==='source-import') {
      await importJournal();
    } else if (action==='source-import-remove') {
      const item = list(sources.data.imports).find(row=>num(row.id)===num(value));
      if (!item || !await ctx.confirm?.({title:'Удалить загрузку?',message:item.name+' · событий '+fmtNum(item.count)+'. Записи этой загрузки больше не будут доступны в поиске.',confirmLabel:'Удалить',danger:true})) return;
      await studioWrite('source-import-remove',sources,async()=>{
        await apiFetch(ctx,'/sources/import/'+num(value),{method:'DELETE'});
        if (num(sources.result?.id)===num(value)) sources.result = null;
        await loadSection(true);
      });
    } else if (action==='source-import-open') {
      const item = list(sources.data.imports).find(row=>num(row.id)===num(value));
      openHunt('',{origin:'import',import_id:num(value),...archivePeriod(item)});
      return;
    } else if (action==='source-archive-page') {
      await loadArchives(num(value),false);
    } else if (action==='source-archive-hunt') {
      const item = list(sources.archives).find(row=>num(row.id)===num(value));
      const range = item ? archivePeriod(item) : archivePeriod({
        first_ts:list(sources.archives).map(row=>row.first_ts).filter(Boolean).sort()[0],
        last_ts:list(sources.archives).map(row=>row.last_ts).filter(Boolean).sort().at(-1),
      });
      openHunt('',{origin:'archive',...range}); return;
    } else if (action==='source-archive-get') {
      await studioWrite('source-download',sources,async()=>{
        const data = await apiPost(ctx,'/sources/archives/'+num(value),{});
        if (!disposed) downloadBinary(data.data,`sirena-events-${num(value)}.jsonl.gz`,'application/gzip');
      });
    } else if (action==='source-inspect') {
      const file = sources.packageFile;
      if (!file || file.size>1024*1024) return;
      await studioWrite('source-inspect',sources,async()=>{
        const encoded = bytesAsBase64(await file.arrayBuffer());
        if (disposed || file!==sources.packageFile) return;
        const data = await apiPost(ctx,'/packages/inspect',{data:encoded});
        if (file===sources.packageFile) sources.inspection = data;
      });
    } else if (action==='source-tool') {
      await studioWrite('source-tool',sources,async()=>{
        const data = await apiFetch(ctx,'/packages/tool');
        if (!disposed) downloadBinary(data.data,'standalone.mjs','text/javascript;charset=utf-8');
      });
    } else if (action==='source-package-close') {
      sources.packageFile = null;
      sources.inspection = null;
    }
    render();
  }

  // Все действия новой рабочей области проходят через один делегированный обработчик.
  function updateStudioField(el,changed) {
    const key = el.dataset.svField;
    const value = el.type==='checkbox' ? Boolean(el.checked) : el.value;
    if (key === 'entity-q') { entity.q = value; return; }
    if (key === 'entity-kind' && changed && Object.hasOwn(ENTITY_LABELS,value)) {
      void onStudioAction({sv:'entity-kind',value},el);
      return;
    }
    if (key === 'query' || key.startsWith('hunt-')) {
      if (key === 'hunt-name') { hunt.name = value; return; }
      if (key === 'hunt-field') {
        hunt.condition.field = value;
        if (NUMERIC_KEYS.includes(value) && !['=','!='].includes(hunt.condition.op)) hunt.condition.op = '=';
        if (changed) render();
        return;
      }
      if (key === 'hunt-op') { hunt.condition.op = value; return; }
      if (key === 'hunt-value') { hunt.condition.value = value; return; }
      if (key === 'query') {
        if (value === hunt.q) return;
        hunt.q = value;
      }
      else if (key === 'hunt-origin') { hunt.origin = value; hunt.import_id = null; }
      else if (key === 'hunt-from' || key === 'hunt-to') {
        hunt[key.slice(5)] = utcInput(value);
        if (value) hunt.q = hunt.q.replace(/\bLAST\s+\d+[mhd]\s*$/i,'').trim();
      }
      invalidateHunt();
      if (key === 'query') {
        const panel = container.querySelector('[data-query-hints]');
        if (panel) panel.innerHTML = el.selectionStart==null || el.selectionStart===value.length ? renderQueryHints() : '';
      } else if (changed) render();
      return;
    }
    if (key.startsWith('case-')) {
      if (modals.caseDetail) modals.caseDetail[key.slice(5)] = value;
      return;
    }
    if (key.startsWith('rule-') && isAdmin()) { updateRuleField(el,changed); return; }
    if (key.startsWith('source-') && isAdmin()) { updateSourceField(el,changed); return; }
  }

  async function onStudioAction(d,el) {
    const action = d.sv;
    const value = d.value || '';
    if (disposed || !canRead() || el?.disabled) return;
    try {
      if (action === 'event-view') {
        if (value === 'entities') {
          if (section !== 'entities') navigate('entities');
          return;
        }
        if (value !== 'hunt' && (value !== 'feed' || (!isAdmin() && !eventsState.filter.alert_id))) return;
        if (section === 'entities') {
          if (value === 'hunt') openHunt('');
          else openEventsWithFilter({});
          return;
        }
        if (eventView === value) return;
        eventView = value;
        if (value==='hunt' && !hunt.committed && !hunt.q) {
          const f = eventsState.filter;
          const q = [['server_id','host'],['category','category'],['severity','severity'],['src_ip','source.ip'],['username','user']]
            .filter(([key])=>f[key]).map(([key,name])=>name+' = '+(name==='host'?num(f[key]):JSON.stringify(f[key]))).join(' AND ');
          Object.assign(hunt,{q,from:f.from,to:f.to,caseId:f.alert_id || null});
        }
        await loadSection();
        return;
      }
      if (action === 'signal') {
        const signal = overview?.sirena?.signals?.[num(value)];
        if (!signal) return;
        if (signal.alert_id) await openCaseDetail(num(signal.alert_id));
        else if (Object.hasOwn(ENTITY_LABELS,signal.kind) && signal.value) openEntity(signal.kind,signal.value);
        else if (signal.server_id) openEntity('host',String(signal.server_id));
        else openHunt('');
        return;
      }
      if (action==='overview-analysis') return await overviewAnalysis();
      if (action==='overview-collapse') { analyticsState.inline=false; render(); return; }
      if (action.startsWith('hunt-')) await huntAction(action,value);
      else if (action.startsWith('entity-')) await entityAction(action,value,d);
      else if (action.startsWith('case-')) await caseAction(action,value,d);
      else if (action.startsWith('rule-') && isAdmin()) await ruleAction(action,value,d);
      else if (action === 'sources' && isAdmin()) switchStudio('sources',{sources:value || 'quality'});
      else if (action.startsWith('source-') && isAdmin()) await sourceAction(action,value,d);
    } catch (error) {
      if (disposed) return;
      if (action.startsWith('rule-')) { detection.error = errText(error,'Проверьте правило'); render(); }
      else if (action.startsWith('source-')) { sources.error = errText(error,'Операция не выполнена'); render(); }
      else toast(errText(error,'Операция не выполнена'),'error');
    }
  }

  function eventsQueryString(extraLimit) {
    const f = eventsState.filter;
    const params = new URLSearchParams();
    if (f.alert_id) {
      params.set('alert_id', f.alert_id);
      if (f.linked) params.set('linked','1');
    }
    if (f.from) params.set('from',f.from);
    if (f.to) params.set('to',f.to);
    if (f.server_id) params.set('server_id', f.server_id);
    if (f.category) params.set('category', f.category);
    if (f.severity) params.set('severity', f.severity);
    if (f.src_ip) params.set('src_ip', f.src_ip);
    if (f.username) params.set('username', f.username);
    if (f.q) params.set('q', f.q);
    params.set('limit', String(extraLimit || PAGE_SIZE));
    params.set('offset', String(extraLimit ? 0 : f.offset));
    return params.toString();
  }

  function renderEvents() {
    const f = eventsState.filter;
    const nodeOptions = ['<option value="">Все ноды</option>']
      .concat(nodes.map((n) => `<option value="${Number(n.server_id)}" ${String(f.server_id) === String(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
    const catOptions = ['<option value="">Все категории</option>']
      .concat(Object.keys(CAT_LABEL).map((c) => `<option value="${c}" ${f.category === c ? 'selected' : ''}>${esc(CAT_LABEL[c])}</option>`)).join('');
    const sevOptions = ['<option value="">Любая критичность</option>']
      .concat(Object.keys(SEV_LABEL).map((s) => `<option value="${s}" ${f.severity === s ? 'selected' : ''}>${esc(SEV_LABEL[s])}</option>`)).join('');

    const advanced = [f.category, f.src_ip, f.username, f.from, f.to].filter(Boolean).length;
    const filterBar = `<div class="space-y-2">
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <input data-f="q" value="${esc(f.q)}" placeholder="Текст, процесс, IP, #инцидент" aria-label="Поиск событий" class="lg:col-span-2 ${INPUT_CLS}" />
        <select data-f="server_id" aria-label="Сервер" class="${INPUT_CLS}">${nodeOptions}</select>
        <select data-f="severity" aria-label="Критичность" class="${INPUT_CLS}">${sevOptions}</select>
      </div>
      ${disclosure(container, 'filters', advanced ? `Фильтры и экспорт · выбрано ${advanced}` : 'Фильтры и экспорт', `
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
          <select data-f="category" aria-label="Категория" class="${INPUT_CLS}">${catOptions}</select>
          <input data-f="src_ip" value="${esc(f.src_ip)}" placeholder="IP-адрес" aria-label="IP-адрес" class="${INPUT_CLS} font-mono" />
          <input data-f="username" value="${esc(f.username)}" placeholder="Пользователь" aria-label="Пользователь" class="${INPUT_CLS}" />
        </div>
        <div class="flex items-center gap-2 flex-wrap">
          <label class="sv-label">С, UTC <input data-f="from" type="datetime-local" value="${f.from ? utcStamp(f.from,'field') : ''}" class="${INPUT_CLS}" /></label>
          <label class="sv-label">По, UTC <input data-f="to" type="datetime-local" value="${f.to ? utcStamp(f.to,'field') : ''}" class="${INPUT_CLS}" /></label>
          <button type="button" data-events-reset class="${BTN}">Сбросить</button>
          <button type="button" data-export="json" class="${BTN}">${icon('download', 'h-4 w-4')}Экспорт JSON</button>
          <button type="button" data-export="csv" class="${BTN}">${icon('download', 'h-4 w-4')}Экспорт CSV</button>
        </div>
      `, advanced > 0)}
    </div>`;

    const rows = eventsState.events;
    const page = Math.floor(f.offset / PAGE_SIZE) + 1;
    const pages = Math.max(1, Math.ceil(eventsState.total / PAGE_SIZE));

    const rowHtml = (ev) => {
      const count = num(ev.count, 1);
      const mitre = ev.mitre || ev.mitre_technique || ev.technique || '';
      const cmd = ev.cmdline || '';
      return `<div role="button" tabindex="0" data-event-open="${Number(ev.id)}" class="w-full btn-press border border-line rounded-xl p-3 bg-card cursor-pointer" style="text-align:left;">
        <div class="flex items-center gap-2 flex-wrap">
          <span class="font-mono text-xs text-faint tabular-nums">${fmtTime(evTs(ev))}</span>
          ${sevBadge(ev.severity)}
          ${catBadge(ev.category)}
          ${svOrigin(ev)}
          <span class="text-xs text-muted">${esc(ev.server_name || nodeName(ev.server_id))}</span>
          ${count > 1 ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-brand-soft text-ink">×${count}</span>` : ''}
          ${mitre ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-warn-soft text-warn font-mono">${esc(mitre)}</span>` : ''}
          ${Array.isArray(ev.alert_ids) ? ev.alert_ids.map((aid) => `<button type="button" data-alert-events="${Number(aid)}" class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-info-soft text-info font-mono btn-press" title="Показать события инцидента #${Number(aid)}">#${Number(aid)}</button>`).join('') : ''}
        </div>
        <div class="mt-1.5 text-sm text-ink">${esc(ev.title || ev.summary || 'Событие')}</div>
        ${ev.summary && ev.title ? `<div class="mt-0.5 text-xs text-muted truncate">${esc(ev.summary)}</div>` : ''}
        <div class="mt-1.5 flex items-center gap-3 flex-wrap text-xs text-faint">
          ${ev.src_ip ? `<button type="button" data-filter-ip="${esc(ev.src_ip)}" class="font-mono text-info btn-press">${esc(ev.src_ip)}</button>` : ''}
          ${ev.username ? `<span>Пользователь: <span class="text-muted">${esc(ev.username)}</span></span>` : ''}
          ${ev.process_name ? `<span class="font-mono text-muted truncate" style="max-width:16rem;">${esc(ev.process_name)}</span>` : ''}
          ${cmd ? `<span class="font-mono truncate" style="max-width:20rem;">${esc(cmd)}</span>` : ''}
        </div>
      </div>`;
    };

    const list = rows.length === 0
      ? `<div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">${eventsState.loaded ? (f.alert_id && ![f.server_id, f.category, f.severity, f.src_ip, f.username, f.q, f.from, f.to, f.offset].some(Boolean) ? 'Связанные события больше не доступны' : 'События не найдены — измените фильтры') : 'Загрузка событий…'}</div>`
      : `<div class="space-y-2">${rows.map(rowHtml).join('')}</div>`;

    const pager = `<div class="flex items-center justify-between flex-wrap gap-2">
      <div class="text-xs text-muted">Всего: <span class="font-mono tabular-nums">${fmtNum(eventsState.total)}</span> · страница ${page} из ${pages}</div>
      <div class="flex items-center gap-2">
        <button type="button" data-events-prev class="${BTN}" ${f.offset <= 0 ? 'disabled' : ''}>Назад</button>
        <button type="button" data-events-next class="${BTN}" ${f.offset + PAGE_SIZE >= eventsState.total ? 'disabled' : ''}>Вперёд</button>
      </div>
    </div>`;

    const alertBanner = f.alert_id ? `<div class="flex items-center justify-between gap-2 flex-wrap rounded-xl border border-line bg-info-soft px-3.5 py-2.5 text-xs text-info">
      <div class="flex items-center gap-2 min-w-0">
        ${icon('alert', 'h-4 w-4 shrink-0')}
        <span class="truncate">События инцидента <span class="font-mono">#${esc(f.alert_id)}</span>${f.alert_label ? `: <strong class="text-ink font-medium">${esc(f.alert_label)}</strong>` : ''}</span>
      </div>
      <div class="flex items-center gap-3 shrink-0">
        <button type="button" data-open-case="${num(f.alert_id)}" class="text-ink underline btn-press">Вернуться к делу</button>
        <button type="button" data-nav="alerts" class="text-ink underline btn-press">К инцидентам</button>
        <button type="button" data-events-clear-alert class="text-ink underline btn-press">Показать все события</button>
      </div>
    </div>` : '';

    return `<div class="space-y-3">
      ${alertBanner}
      ${filterBar}
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${list}
      ${pager}
    </div>`;
  }

  // ---------- Инциденты ----------

  function renderAlerts() {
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
            ${ctx.readOnly || !num(g.closable ?? g.count) ? '' : `<button type="button" data-group-close="${esc(g.rule_id)}" class="${BTN}">Закрыть группу</button>`}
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
    const selBar = !ctx.readOnly && selCount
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
    const bulk = ctx.readOnly || ALERT_CLOSED.has(f.status) ? '' : `<div class="sv-wrap">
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
      if (!ctx.readOnly) {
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
          ${!ctx.readOnly && !closed ? `<input type="checkbox" data-alert-select="${Number(a.id)}" ${selectedAlerts.has(Number(a.id)) ? 'checked' : ''} class="w-4 h-4 shrink-0" aria-label="Выбрать инцидент" />` : ''}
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
          ${a.username ? `<span>Пользователь: <span class="text-muted">${esc(evOr(a, 'username'))}</span></span>` : ''}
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

  function evOr(obj, key) {
    return obj?.[key] ?? '';
  }

  // ---------- Порты нод ----------

  // ---------- Fail2ban (флот) ----------

  const F2B_STATE_LABEL = {
    active: 'Активен', not_installed: 'Не установлен', stopped: 'Остановлен',
    no_ssh_jail: 'Нет SSH jail', not_checked: 'Не проверен',
  };
  const F2B_STATE_CLASS = {
    active: 'bg-ok-soft text-ok', not_installed: 'bg-soft text-faint', stopped: 'bg-warn-soft text-warn',
    no_ssh_jail: 'bg-warn-soft text-warn', not_checked: 'bg-soft text-muted',
  };

  function renderFail2banSection() {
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
        ${ctx.readOnly ? '' : `<div class="mt-3 flex items-center gap-2 flex-wrap">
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
          ${ctx.readOnly ? '' : `<button type="button" data-f2b-unban="${esc(b.ip)}" data-f2b-jail="${esc(b.jail)}" data-f2b-server="${Number(b.server_id)}" class="${BTN}">Разблокировать</button>`}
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
      ${ctx.readOnly ? '' : `<div class="flex items-center gap-2 flex-wrap">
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

  function renderPorts() {
    const f = portsState.filter;
    const s = portsState.summary || {};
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
          ${ctx.readOnly ? '' : `<div class="flex items-center gap-2 flex-wrap shrink-0">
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

  function renderNodes() {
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
      const btns = ctx.readOnly ? '' : `<div class="mt-3 flex items-center gap-2 flex-wrap">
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

  // ---------- Реагирование и настройки ----------

  function blockOptions(key, label, options) {
    return `<select data-block-filter="${key}" aria-label="${label}" class="${INPUT_CLS}">
      ${options.map(([value, name]) => `<option value="${esc(value)}" ${String(value) === blockFilters[key] ? 'selected' : ''}>${esc(name)}</option>`).join('')}
    </select>`;
  }

  const blockNode = b => b.server_name || nodeName(b.server_id);
  const blockTerm = b => b.expires_at ? fmtTime(b.expires_at) : 'Бессрочно';
  const blockButton = (key, text, disabled = false) =>
    `<button type="button" class="${BTN}" data-block-tool="${esc(key)}" ${disabled ? 'disabled' : ''}>${esc(text)}</button>`;

  function renderBlockResults() {
    if (blockPending) return '<div role="status" class="text-xs text-muted">Загрузка…</div>';
    const { total, page, blocks } = blockData;
    const groups = new Map();
    for (const b of blocks) {
      const key = blockFilters.group === '1' ? b.ip : b.id;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(b);
    }
    const start = page * 5;
    const row = b => `<div class="flex items-center justify-between flex-wrap gap-2 py-2 border-t border-line">
      <div class="min-w-0 text-xs text-muted">
        <label class="text-sm text-ink">${ctx.readOnly ? '' : `<input type="checkbox" data-block-select="${b.id}"
          aria-label="Выбрать ${esc(b.ip)} · ${esc(blockNode(b))}" ${blockSelection.has(b.id) ? 'checked' : ''} />`}
          ${esc(blockNode(b))}</label> · ${esc(b.backend)} · ${esc(b.country || 'Страна неизвестна')}
        <div class="mt-1 break-all">${esc(b.reason)} · С ${esc(fmtTimeShort(b.created_at))} · ${b.expires_at ? 'До ' : ''}${esc(blockTerm(b))}</div>
      </div>
      ${ctx.readOnly ? '' : `<div class="flex flex-wrap gap-2">${blockButton('term:' + b.id, 'Срок')}${blockButton('release:' + b.id, 'Разблокировать')}</div>`}
    </div>`;
    return `
      <div class="flex items-center flex-wrap gap-2">
        ${blockButton('history', 'История IP')}
        ${ctx.readOnly ? '' : blockButton('check', 'Сверить с firewall', !blockFilters.node)}
        ${ctx.readOnly || blockFilters.node ? '' : '<span class="text-xs text-muted">Для сверки выберите ноду</span>'}
      </div>
      ${ctx.readOnly ? '' : `<div class="flex items-center flex-wrap gap-2">
        ${blockButton('select', 'Выбрать страницу', !blocks.length)}
        ${blockButton('release', 'Снять выбранные · ' + blockSelection.size, !blockSelection.size)}
        ${blockSelection.size ? blockButton('clear', 'Сбросить выбор') : ''}
      </div>`}
      <div class="flex items-center gap-2 flex-wrap">
        <span role="status" class="text-xs text-muted tabular-nums">${total ? `${start + 1}–${start + groups.size} из ${total}` : (blockData.active ? 'Ничего не найдено' : 'Активных блокировок нет')}</span>
        ${total > 5 ? blockButton('prev', 'Назад', !page) + blockButton('next', 'Далее', start + 5 >= total) : ''}
      </div>
      ${[...groups.values()].map(items => {
        const ip = items[0].ip;
        const body = items.map(row).join('');
        return `<div class="rounded-xl border border-line p-3 space-y-2">
          <div class="flex items-center justify-between flex-wrap gap-2">
            <span class="font-mono text-sm text-ink break-all">${esc(ip)}</span>
            ${blockButton('history:' + ip, 'История')}
          </div>
          ${items.length > 1 ? disclosure(container, 'ip-' + items[0].id, 'Ноды · ' + items.length, body) : body}
        </div>`;
      }).join('')}`;
  }

  function updateBlockResults() {
    const results = container.querySelector('[data-block-results]');
    if (results) results.innerHTML = renderBlockResults();
  }

  async function refreshBlockPage(page = 0, focus = '') {
    clearTimeout(blockTimer);
    blockPage = page;
    blockPending = true;
    updateBlockResults();
    try {
      if (!await loadBlocks()) return;
      updateBlockResults();
      if (focus) container.querySelector(`[data-block-tool="${focus}"]:not(:disabled)`)?.focus({ preventScroll: true });
    } catch (e) {
      const results = container.querySelector('[data-block-results]');
      if (results) results.innerHTML = `<span class="text-bad">Ошибка загрузки</span> ${blockButton('retry', 'Повторить')}`;
      toast(errText(e, 'Ошибка загрузки блокировок'), 'error');
    }
  }

  function renderBlockDialog() {
    const m = modals.blocks;
    if (!m) return '';
    const wrap = (title, body) => modalShell(`${modalHeader(title)}
      <div class="p-5 space-y-3 text-sm text-ink" style="overflow-y:auto">${body}</div>`);
    if (m.kind === 'history') {
      return wrap('История блокировок IP', `
        <div class="flex gap-2"><input data-history-ip class="${INPUT_CLS}" placeholder="IPv4 или IPv6" aria-label="IP для истории" value="${esc(m.ip)}" />
        ${blockButton('lookup', 'Найти')}</div>
        <div class="text-xs text-muted">Последние 100 записей в пределах срока хранения. До 1.5 сохранена только последняя блокировка на ноде.</div>
        ${m.error ? esc(m.error) : m.loading ? 'Загрузка…' : m.rows?.map(b =>
          `<div class="border-t border-line py-2">${esc(b.action)} · ${esc(blockNode(b))} · ${esc(fmtTime(b.ts))}
           <div class="text-xs text-muted">${esc(b.actor)} · ${esc(b.reason)} · ${esc(blockTerm(b))}</div></div>`).join('') || (m.ip ? 'Нет записей' : '')}`);
    }
    if (m.kind === 'check') {
      const d = m.report;
      return wrap('Сверка · ' + nodeName(m.node), m.error ? esc(m.error) : !d ? 'Читаем правила Сирены…' : `
        <div>Проверены цепочки Сирены · ${esc(d.available.join(', '))}. Совпадений · ${d.matched}</div>
        <div class="text-xs text-muted">Правила не изменены. ${d.geo ? 'Страны обновлены по локальной базе.' : 'Локальная GeoIP недоступна.'} До 100 примеров в каждой группе.</div>
        ${[['missing', 'Нет в цепочке'], ['extra', 'Нет в панели'], ['unknown', 'Цепочка недоступна']].map(([key, title]) =>
          `<div>${title} · ${d[key].count}<pre class="text-xs overflow-auto">${esc(d[key].items.join('\n'))}</pre></div>`).join('')}`);
    }
    if (m.done) return wrap('Результаты', `<div role="status">Успешно · ${m.ok} из ${m.rows.length}</div>
      ${m.errors.map(e => `<div class="text-bad">${esc(e)}</div>`).join('')}${blockButton('close', 'Готово')}`);
    if (m.running) return wrap('Выполняется операция', `Обработано · ${m.ok + m.errors.length} из ${m.rows.length}. Не закрывайте вкладку.`);
    const term = m.kind === 'term';
    return wrap(term ? 'Изменить срок блокировки' : 'Снять блокировки · ' + m.rows.length, `
      <div class="text-xs text-muted">${term ? 'Проверьте адрес и выберите новый срок.' : 'Проверьте все адреса и ноды перед снятием правил.'}</div>
      ${m.rows.map(b => `<div class="border-t border-line py-2 break-all">${esc(b.ip)} · ${esc(blockNode(b))} · ${esc(blockTerm(b))}<div class="text-xs text-muted">${esc(b.reason)}</div></div>`).join('')}
      ${term ? `<select data-term-action class="${INPUT_CLS}" aria-label="Новый срок">
        ${m.rows[0].expires_at ? '<option value="extend:1440">Продлить на сутки</option><option value="extend:10080">Продлить на неделю</option>' : ''}
        <option value="set:60">1 час с текущего момента</option><option value="set:1440">Сутки с текущего момента</option>
        <option value="set:10080">7 дней с текущего момента</option><option value="set:0">Бессрочно</option>
      </select>` : ''}
      <div class="flex flex-wrap gap-2">${blockButton('close', 'Отмена')}
        <button type="button" data-block-tool="apply" class="${BTN_BAD}">${term ? 'Изменить срок' : 'Подтвердить снятие'}</button>
      </div>`);
  }

  async function blockTool(tool) {
    const [key, ...rest] = tool.split(':');
    const value = rest.join(':');
    const m = modals.blocks;
    if (m?.running) return;
    if (key === 'retry') return refreshBlockPage(blockPage);
    if (key === 'prev' || key === 'next') return refreshBlockPage(Math.max(0, blockData.page + (key === 'prev' ? -1 : 1)), key);
    if (key === 'close') { closeAllModals(); render(); return; }
    if (key === 'history' || key === 'lookup') {
      const ip = key === 'lookup' ? container.querySelector('[data-history-ip]').value.trim() : value;
      const dialog = modals.blocks = { kind: 'history', ip, loading: !!ip };
      render();
      if (!ip) return;
      try { dialog.rows = (await apiFetch(ctx, '/blocks/history?ip=' + encodeURIComponent(ip))).history; }
      catch (e) { dialog.error = errText(e, 'Ошибка загрузки истории'); }
      dialog.loading = false;
      if (modals.blocks === dialog) render();
      return;
    }
    if (ctx.readOnly) return;
    if (key === 'check' && blockFilters.node) {
      const dialog = modals.blocks = { kind: 'check', node: Number(blockFilters.node) };
      render();
      try {
        dialog.report = await apiPost(ctx, '/blocks/check', { server_id: dialog.node });
        await loadBlocks();
      } catch (e) { dialog.error = errText(e, 'Ошибка сверки'); }
      if (modals.blocks === dialog) render();
      return;
    }
    if (key === 'select' || key === 'clear') {
      if (key === 'clear') blockSelection.clear();
      else for (const b of blockData.blocks) blockSelection.set(b.id, b);
      updateBlockResults();
      return;
    }
    if (key === 'release' || key === 'term') {
      const rows = value ? blockData.blocks.filter(b => b.id === Number(value)) : [...blockSelection.values()];
      if (rows.length) { modals.blocks = { kind: key, rows, ok: 0, errors: [] }; render(); }
      return;
    }
    if (key !== 'apply' || !m || m.done || !['release', 'term'].includes(m.kind)) return;
    const [action, duration] = (m.kind === 'term' ? container.querySelector('[data-term-action]')?.value || '' : 'release').split(':');
    if (m.kind === 'term' && !['extend', 'set'].includes(action)) return;
    m.running = true;
    render();
    for (const b of m.rows) {
      if (disposed) return;
      try {
        const { id, server_id, ip, created_at, expires_at } = b;
        const result = await apiPost(ctx, '/blocks/change', { action, minutes: duration ? Number(duration) : undefined, id, server_id, ip, created_at, expires_at });
        if (!result?.ok) throw new Error('Нет подтверждения');
        blockSelection.delete(id);
        m.ok++;
      } catch (e) { m.errors.push(`${b.ip} · ${blockNode(b)} · ${errText(e, 'Ошибка')}`); }
      render();
    }
    try { await Promise.all([loadBlocks(), loadAutomation()]); } catch { m.errors.push('Обновите список блокировок'); }
    m.running = false;
    m.done = true;
    render();
  }

  const autoModes = { simulate: 'Симуляция', live: 'Блокировки включены', off: 'Отключено' };
  const autoResults = { simulated: 'Симуляция', blocked: 'Заблокирован', skipped: 'Пропуск', failed: 'Ошибка', pending: 'Нет подтверждения' };
  const autoTerm = min => min % 1440 === 0 ? min / 1440 + ' дн.' : min % 60 === 0 ? min / 60 + ' ч' : min + ' мин';
  const autoBtn = (key, text, cls = BTN) => `<button type="button" class="${cls}" data-auto-tool="${key}" ${isBusy('automation') ? 'disabled' : ''}>${text}</button>`;
  const autoSummary = r => `${nodeName(r.server_id)} · от ${r.threshold} ошибок за ${r.window_min} мин · минимум нод ${r.min_nodes} · ${autoTerm(r.duration_min)}, повторно ${autoTerm(r.repeat_min)} · лимит ${r.limit_hour}/ч`;

  async function loadAutomation() {
    const request = ++automationRequest;
    const data = await apiFetch(ctx, '/automation');
    if (!disposed && request === automationRequest) {
      automation = { rules: Array.isArray(data?.rules) ? data.rules : [], decisions: Array.isArray(data?.decisions) ? data.decisions : [] };
    }
  }

  function renderAutomation() {
    const { rules, decisions } = automation;
    const history = decisions.map(d => `<div class="border-t border-line py-2 space-y-1">
      <div class="flex flex-wrap gap-2 items-center text-xs">
        <span class="font-semibold ${d.outcome === 'failed' ? 'text-bad' : 'text-ink'}">${esc(autoResults[d.outcome] || d.outcome)}</span>
        <span class="font-mono break-all">${esc(d.ip)}</span><span>${esc(nodeName(d.server_id))}</span>
        <span class="text-faint">${esc(fmtTime(d.ts))}</span>
      </div>
      <div class="text-xs text-muted">${esc(d.name)} · инцидент #${d.alert_id} · ошибок ${d.hits} · срок ${autoTerm(d.minutes)} ${esc(d.detail)}</div>
      ${d.block_id && !ctx.readOnly ? autoBtn('undo:' + d.id, 'Снять блокировку') : ''}
    </div>`).join('');
    return disclosure(container, 'automation', `Автоматизация SSH · включено ${rules.filter(r => r.mode === 'live').length} из ${rules.length}`, `
      <div class="bg-card rounded-xl border border-line p-4 space-y-3">
        <p class="text-xs text-muted">По одному правилу на ноду. Новые правила только записывают решения. Блокировки включаются отдельно.</p>
        ${ctx.readOnly ? '' : autoBtn('new', '+ Новое правило', BTN_PRIMARY)}
        ${rules.map(r => `<div class="border-t border-line pt-3 space-y-2">
          <div class="flex items-center gap-2 flex-wrap"><b class="text-ink break-all">${esc(r.name)}</b>
          <span class="text-xs ${r.mode === 'live' ? 'text-warn' : 'text-muted'}">${autoModes[r.mode]}</span></div>
          <div class="text-xs text-muted">${esc(autoSummary(r))}</div>
          ${ctx.readOnly ? '' : `<div class="flex flex-wrap gap-2">
            ${r.mode === 'simulate' ? autoBtn('live:' + r.id, 'Включить блокировки', BTN_BAD) : autoBtn('simulate:' + r.id, 'Симуляция')}
            ${r.mode !== 'off' ? autoBtn('off:' + r.id, 'Отключить') : ''}
            ${autoBtn('edit:' + r.id, 'Изменить')}
            ${autoBtn('delete:' + r.id, 'Удалить')}
          </div>`}
        </div>`).join('')}
        ${disclosure(container, 'auto-log', 'Последние решения · ' + decisions.length,
          history ? `<div style="max-height:22rem;overflow:auto">${history}</div>` : '<p class="text-xs text-muted">Решений пока нет</p>')}
      </div>`);
  }

  function renderAutomationModal() {
    const m = modals.automation;
    if (!m) return '';
    const r = m.rule;
    const field = (key, label, options, constraints = '') => `<label class="block space-y-1"><span class="text-xs text-muted">${label}</span>
      ${options ? `<select class="${INPUT_CLS}" data-auto-field="${key}">${options.map(([id, title]) =>
        `<option value="${id}" ${id === r[key] ? 'selected' : ''}>${esc(title)}</option>`).join('')}</select>`
      : `<input class="${INPUT_CLS}" data-auto-field="${key}" value="${esc(r[key])}" ${constraints} />`}</label>`;
    const times = [15, 60, 360, 1440, 4320, 10080].map(n => [n, autoTerm(n)]);
    const preview = m.preview;
    return modalShell(`${modalHeader('Автоматизация SSH', 'Только открытые инциденты перебора SSH')}
      <div class="p-5 space-y-3 text-sm text-ink" style="overflow-y:auto">
        ${field('name', 'Название', null, 'maxlength="80"')}
        ${field('server_id', 'Блокировать только на этой ноде', nodes.filter(n => n.installed &&
          (m.edit ? n.server_id === r.server_id : !automation.rules.some(a => a.server_id === n.server_id))).map(n => [n.server_id, nodeName(n.server_id)]))}
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          ${field('threshold', 'Минимум ошибок на ноду', null, 'type="number" min="5" max="1000"')}
          ${field('window_min', 'Окно наблюдения', [[1, '1 мин'], [5, '5 мин'], [10, '10 мин']])}
          ${field('min_nodes', 'Минимум нод с тем же IP', [[1, '1'], [2, '2'], [3, '3']])}
          ${field('limit_hour', 'Лимит попыток за час', null, 'type="number" min="1" max="5"')}
          ${field('duration_min', 'Первый срок', times.slice(0, 4))}
          ${field('repeat_min', 'Повтор за 7 дней', times)}
        </div>
        <p class="text-xs text-muted">Нужен открытый инцидент перебора SSH. Учитываются новые ошибки после включения. Успешный SSH-вход или ручное снятие за сутки защищают адрес. При применении проверяются адрес панели, белый список и активные блокировки. Инцидент остаётся открытым.</p>
        ${preview ? `<div data-auto-preview class="bg-soft p-3 rounded-xl space-y-1 text-xs" style="max-height:12rem;overflow:auto">
          <b>По текущим инцидентам · ${preview.decisions.length}</b>
          <p>Оценка без подключения к ноде. Адрес панели и сетевые настройки проверяются перед применением. ${preview.truncated ? 'Проверены 100 последних инцидентов.' : ''}</p>
          ${preview.decisions.map(d => `<div class="break-all">${esc(d.ip)} · ${d.hits} ошибок · ${esc(d.detail || autoTerm(d.minutes))}</div>`).join('')}
        </div>` : ''}
        <div class="flex flex-wrap gap-2">${autoBtn('preview', 'Проверить условия')}${autoBtn('save', 'Сохранить в симуляции', BTN_PRIMARY)}</div>
      </div>`);
  }

  async function automationTool(tool) {
    if (ctx.readOnly || isBusy('automation')) return;
    const [action, raw] = tool.split(':');
    const id = Number(raw);
    const rule = automation.rules.find(r => r.id === id);
    if (action === 'edit' && rule) {
      modals.automation = { rule, edit: { id, revision: rule.revision } };
      render();
      return;
    }
    if (action === 'new') {
      const available = nodes.find(n => n.installed && !automation.rules.some(r => r.server_id === n.server_id));
      if (!available) { toast('Нет свободных нод с установленной Сиреной', 'error'); return; }
      modals.automation = { rule: { name: 'Перебор SSH', threshold: 10, window_min: 5, min_nodes: 1,
        duration_min: 60, repeat_min: 1440, limit_hour: 3, server_id: available.server_id } };
      render();
      return;
    }
    if (action === 'undo') {
      const d = automation.decisions.find(row => row.id === id && row.block_id);
      if (!d) return;
      modals.blocks = { kind: 'release', rows: [{ ...d, id: d.block_id, reason: d.name }], ok: 0, errors: [] };
      render();
      return;
    }
    if (action === 'save' || action === 'preview') {
      const m = modals.automation;
      if (!m) return;
      const payload = {};
      for (const input of container.querySelectorAll('[data-auto-field]')) {
        const key = input.dataset.autoField;
        payload[key] = key === 'name' ? input.value.trim() : Number(input.value);
      }
      m.rule = payload;
      await withBusy('automation', async () => {
        if (action === 'preview') {
          m.preview = await apiPost(ctx, '/automation/preview', payload);
          return;
        }
        await apiPost(ctx, '/automation', { ...payload, ...m.edit });
        modals.automation = null;
        await loadAutomation();
        toast('Правило сохранено в режиме симуляции', 'success');
      });
      return;
    }
    if (!rule) return;
    if (action === 'live' || action === 'delete') {
      const ok = await ctx.confirm?.({
        title: action === 'live' ? 'Разрешить автоматическую блокировку IP?' : 'Удалить правило?',
        message: `${rule.name} · ${autoSummary(rule)}. Отключение правила не снимает уже установленные блокировки.`,
        confirmLabel: action === 'live' ? 'Включить блокировки' : 'Удалить', danger: true,
      });
      if (!ok) return;
    }
    await withBusy('automation', async () => {
      await apiPost(ctx, '/automation/mode', { id, revision: rule.revision, mode: action, confirm: action === 'live' });
      await loadAutomation();
    });
  }

  function renderResponse() {
    const nodeOptions = ['<option value="">Все ноды с Сиреной</option>']
      .concat(nodes.filter((n) => n.installed).map((n) => `<option value="${Number(n.server_id)}">${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');

    const quickBlock = `<div class="bg-card border border-line rounded-2xl p-4 space-y-3">
      <div class="text-sm font-semibold text-ink">Быстрая блокировка IP</div>
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <input data-qb="ip" placeholder="IP-адрес" class="${INPUT_CLS} font-mono" />
        <select data-qb="server_id" class="${INPUT_CLS}">${nodeOptions}</select>
        <select data-qb="duration" class="${INPUT_CLS}">
          <option value="60">1 час</option>
          <option value="1440" selected>24 часа</option>
          <option value="10080">7 дней</option>
          <option value="0">Навсегда</option>
        </select>
        <input data-qb="reason" placeholder="Причина (необязательно)" class="${INPUT_CLS}" />
      </div>
      ${ctx.readOnly ? '' : `<button type="button" data-quick-block class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Заблокировать IP</button>`}
    </div>`;

    const blocksHtml = disclosure(container, 'blocks', `Активные блокировки IP · ${blockData.active}`, `
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        ${blockOptions('group', 'Группировка', [['1', 'По IP'], ['0', 'По блокировкам']])}
        ${blockOptions('node', 'Нода', [['', 'Все ноды'], ...nodes.map(n => [n.server_id, nodeName(n.server_id)])])}
        ${blockOptions('term', 'Срок', [['', 'Все сроки'], ['soon', 'Истекают за сутки'], ['temporary', 'Временные'], ['permanent', 'Бессрочные']])}
        ${blockOptions('country', 'Страна IP', [['', 'Все страны'], ['?', 'Неизвестна'], ...blockData.countries.map(c => [c,c])])}
      </div>
      <input type="search" maxlength="200" data-block-search value="${esc(blockSearch)}" class="${INPUT_CLS}"
        aria-label="Поиск по IP, ноде или причине" placeholder="Поиск по IP, ноде или причине" />
      <div data-block-results class="space-y-2">${renderBlockResults()}</div>
    `);

    const exRow = (ex) => {
      const conds = [
        ex.server_id ? `нода: ${ex.server_name || nodeName(ex.server_id)}` : 'все ноды',
        ex.rule_id ? `правило: ${ex.rule_id}` : '',
        ex.category ? `категория: ${catLabel(ex.category)}` : '',
        ex.event_type ? `тип: ${ex.event_type}` : '',
        ex.src_ip ? `IP: ${ex.src_ip}` : '',
        ex.username ? `пользователь: ${ex.username}` : '',
        ex.process_name ? `процесс: ${ex.process_name}` : '',
        ex.cmdline_contains ? `команда содержит: «${ex.cmdline_contains}»` : '',
        ex.file_path_contains ? `путь содержит: «${ex.file_path_contains}»` : '',
        ex.title_contains ? `заголовок содержит: «${ex.title_contains}»` : '',
      ].filter(Boolean);
      const actLabel = ex.action === 'drop_event' ? 'Отбрасывать событие' : 'Подавлять инциденты';
      return `<div class="flex items-center justify-between gap-2 flex-wrap border border-line rounded-xl p-3">
        <div class="min-w-0">
          <div class="flex items-center gap-2 flex-wrap">
            <span class="text-sm font-medium text-ink">${esc(ex.name)}</span>
            <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${ex.enabled ? 'bg-ok-soft text-ok' : 'bg-soft text-faint'}">${ex.enabled ? 'Активно' : 'Выкл'}</span>
            <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-info-soft text-info">${esc(actLabel)}</span>
            ${ex.expires_at ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${Date.parse(ex.expires_at) <= Date.now() ? 'bg-bad-soft text-bad' : 'bg-soft text-muted'}">${Date.parse(ex.expires_at) <= Date.now() ? 'Истекло' : 'до ' + fmtTimeShort(ex.expires_at)}</span>` : ''}
            <span class="text-xs text-faint font-mono tabular-nums">срабатываний: ${fmtNum(ex.hit_count)}</span>
          </div>
          <div class="mt-1 text-xs text-muted break-all">${esc(conds.join(' · '))}</div>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex items-center gap-2">
          <button type="button" data-ex-edit="${Number(ex.id)}" class="${BTN}">Изменить</button>
          <button type="button" data-ex-toggle="${Number(ex.id)}" data-ex-enabled="${ex.enabled ? 1 : 0}" class="${BTN}">${ex.enabled ? 'Выкл' : 'Вкл'}</button>
          <button type="button" data-ex-delete="${Number(ex.id)}" class="${BTN_BAD}">${icon('trash', 'h-4 w-4')}</button>
        </div>`}
      </div>`;
    };

    const exclusionsHtml = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <div class="text-sm font-semibold text-ink">Исключения (ложные срабатывания) <span class="font-mono tabular-nums text-muted">(${exclusions.length})</span></div>
          <div class="text-xs text-faint mt-0.5">Подавляют легитимные действия — можно добавлять прямо из карточки инцидента или события</div>
        </div>
        ${ctx.readOnly ? '' : `<button type="button" data-ex-new class="${BTN}">+ Новое правило</button>`}
      </div>
      <div class="mt-3 space-y-2">
        ${exclusions.length === 0 ? '<div class="text-xs text-faint">Правил исключений пока нет</div>' : exclusions.map(exRow).join('')}
      </div>
    </div>`;

    const st = settings || {};
    const wlArr = Array.isArray(st.allowlist_ips) ? st.allowlist_ips : (Array.isArray(st.ip_whitelist) ? st.ip_whitelist : []);
    const wl = wlArr.join('\n');
    const tg = st.telegram_min_severity || st.telegram_notify || 'high';
    const settingsForm = `<div class="bg-card border border-line rounded-2xl p-4 space-y-3">
      <div class="text-sm font-semibold text-ink">Настройки SIEM и правила детекции</div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Интервал опроса нод (сек, 10–300)</span>
          <input data-st="poll_interval_sec" type="number" min="10" max="300" value="${num(st.poll_interval_sec, 30)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Хранение событий (дней, 1–90)</span>
          <input data-st="retention_days" type="number" min="1" max="90" value="${num(st.retention_days, 14)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Лимит записей событий</span>
          <input data-st="max_events" type="number" min="5000" step="5000" value="${num(st.max_events ?? st.retention_max_events, 100000)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Уведомления в Telegram</span>
          <select data-st="telegram_min_severity" class="${INPUT_CLS}">
            ${Object.entries(TG_LEVEL_LABEL).map(([k, v]) => `<option value="${k}" ${tg === k ? 'selected' : ''}>${esc(v)}</option>`).join('')}
          </select>
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Порог SSH brute-force (попыток за 10 мин)</span>
          <input data-st="ssh_bruteforce_threshold" type="number" min="3" max="200" value="${num(st.ssh_bruteforce_threshold, 6)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Порог сканирования портов (портов/дропов)</span>
          <input data-st="port_scan_threshold" type="number" min="5" max="500" value="${num(st.port_scan_threshold ?? st.portscan_threshold, 15)}" class="${INPUT_CLS}" />
        </label>
      </div>
      <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
        <input data-st="ignore_panel_ssh" type="checkbox" ${st.ignore_panel_ssh !== false && st.ignore_panel_ssh !== 0 ? 'checked' : ''} class="w-4 h-4" />
        Игнорировать служебный SSH-трафик самой панели
      </label>
      <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
        <input data-st="fail2ban_autoclose" type="checkbox" ${st.fail2ban_autoclose !== false && st.fail2ban_autoclose !== 0 ? 'checked' : ''} class="w-4 h-4" />
        Автоматически закрывать инциденты перебора SSH после блокировки Fail2ban
      </label>
      <label class="space-y-1 block">
        <span class="text-xs text-muted">Белый список IP (по одному на строку)</span>
        <textarea data-st="allowlist_ips" rows="4" class="${INPUT_CLS} font-mono" placeholder="203.0.113.10&#10;198.51.100.20">${esc(wl)}</textarea>
      </label>
      ${ctx.readOnly ? '' : `<button type="button" data-settings-save class="${BTN_PRIMARY}" ${isBusy('settings-save') ? 'disabled' : ''}>Сохранить настройки</button>`}
    </div>`;

    const rulesHtml = `<div class="bg-card border border-line rounded-2xl p-4 space-y-3">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <div class="text-sm font-semibold text-ink">Пользовательские правила корреляции (${fmtNum(customRules.length)})</div>
          <button type="button" class="sv-link" data-nav="rules">Последовательности, версии и проверка на истории →</button>
        </div>
        ${ctx.readOnly ? '' : `<button type="button" data-open-rule-modal class="${BTN}">+ Добавить правило</button>`}
      </div>
      ${customRules.length === 0 ? '<div class="text-sm text-muted">Пользовательских правил пока нет</div>' : `<div class="space-y-2">${customRules.map((r) => `<div class="bg-paper border border-line rounded-xl p-3 flex items-center justify-between gap-3 flex-wrap">
        <div class="min-w-0 flex-1">
          <div class="flex items-center gap-2 flex-wrap">
            ${sevBadge(r.severity)}
            <span class="text-sm font-medium text-ink">${esc(r.name)}</span>
            <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs ${r.enabled ? 'bg-ok-soft text-ok' : 'bg-soft text-faint'}">${r.enabled ? 'Активно' : 'Выкл'}</span>
            ${r.notify_tg ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs bg-info-soft text-info">Telegram</span>' : ''}
          </div>
          <div class="text-xs text-faint mt-1 flex items-center gap-3 flex-wrap">
            ${r.category ? `<span>Категория: ${esc(catLabel(r.category))}</span>` : ''}
            ${r.event_type ? `<span>Тип: <span class="font-mono">${esc(r.event_type)}</span></span>` : ''}
            ${r.match_text ? `<span>Текст: <span class="font-mono">${esc(r.match_text)}</span></span>` : ''}
            <span>Порог: ≥${num(r.threshold, 1)} за ${num(r.window_sec, 300)}с</span>
            <span>Срабатываний: ${fmtNum(r.hit_count)}</span>
          </div>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex items-center gap-2 shrink-0">
          <button type="button" data-rule-toggle="${Number(r.id)}" data-rule-enabled="${r.enabled ? '1' : '0'}" class="${BTN}">${r.enabled ? 'Выключить' : 'Включить'}</button>
          <button type="button" data-rule-delete="${Number(r.id)}" class="${BTN_BAD}">Удалить</button>
        </div>`}
      </div>`).join('')}</div>`}
    </div>`;

    return `<div class="space-y-4">
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${quickBlock}
      ${blocksHtml}
      ${renderAutomation()}
      ${disclosure(container, 'rules', `Правила корреляции · ${customRules.length}`, rulesHtml)}
      ${disclosure(container, 'exclusions', 'Исключения', exclusionsHtml)}
      ${disclosure(container, 'settings', 'Настройки SIEM и уведомления', settingsForm)}
    </div>`;
  }

  // ---------- Модальные окна ----------

  function renderEventModal() {
    const ev = modals.event;
    if (!ev) return '';
    const details = (() => {
      try {
        const raw = ev.details_json;
        const obj = typeof raw === 'string' ? JSON.parse(raw) : raw;
        return obj && typeof obj === 'object' ? obj : null;
      } catch { return null; }
    })();
    const field = (label, value, mono = true) => value == null || value === '' ? '' : `<div>
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="${mono ? 'font-mono ' : ''}text-sm text-ink break-all">${esc(String(value))}</div>
    </div>`;
    const conn = ev.src_ip && (ev.dst_ip || ev.dst_port)
      ? `${ev.src_ip}${ev.src_port ? `:${ev.src_port}` : ''} → ${ev.dst_ip || ''}${ev.dst_port ? `:${ev.dst_port}` : ''}`
      : '';
    const mitre = [ev.mitre_tactic, ev.mitre_technique || ev.mitre].filter(Boolean).join(' · ');
    const resp = [];
    if (isAdmin() && isLinux(ev)) {
      if (ev.src_ip) {
        resp.push(`<button type="button" data-ev-block-node="${esc(ev.src_ip)}" data-ev-server="${Number(ev.server_id)}" class="${BTN_BAD}">Заблокировать IP на ноде</button>`);
        resp.push(`<button type="button" data-ev-block-all="${esc(ev.src_ip)}" class="${BTN_BAD}">Заблокировать на всех нодах</button>`);
        resp.push(`<button type="button" data-ev-kill-ssh="${esc(ev.src_ip)}" data-ev-server="${Number(ev.server_id)}" class="${BTN}">Завершить SSH-сессии IP</button>`);
      }
      if (num(ev.pid) > 1) {
        resp.push(`<button type="button" data-ev-kill-pid="${num(ev.pid)}" data-ev-server="${Number(ev.server_id)}" class="${BTN_BAD}">Завершить процесс (PID ${num(ev.pid)})</button>`);
      }
      resp.push(`<button type="button" data-ev-exclude="${Number(ev.id)}" class="${BTN}">В исключения</button>`);
    }
    if (isAdmin() && isLinux(ev) && ev.src_ip) {
      resp.push(`<button type="button" data-pivot-ip="${esc(ev.src_ip)}" class="${BTN}">Сводка IP</button>`);
      resp.push(`<button type="button" data-ev-filter-ip="${esc(ev.src_ip)}" class="${BTN}">Фильтровать по IP</button>`);
    }

    return modalShell(`
      ${modalHeader(ev.title || 'Событие', [catLabel(ev.category),ev.server_name || (ev.server_id ? nodeName(ev.server_id) : ''),fmtTime(evTs(ev))].filter(Boolean).join(' · '))}
      <div class="p-5 space-y-4 overflow-x-auto" style="overflow-y:auto;">
        <div class="flex items-center gap-2 flex-wrap">
          ${sevBadge(ev.severity)}
          ${catBadge(ev.category)} ${svOrigin(ev)}
          ${num(ev.count, 1) > 1 ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-brand-soft text-ink">×${num(ev.count)} повторов</span>` : ''}
        </div>
        ${isAdmin() && ev.summary ? `<div class="text-sm text-muted">${esc(ev.summary)}</div>` : ''}
        ${!isEvidence(ev) ? '<div class="sv-warning">Только просмотр. Эта запись не участвует в реагировании и расследованиях.</div>' : ''}
        ${svFacts([['Тип',ev.event_type,true],['Время события',utcStamp(evTs(ev)),true],
          ['Исходный источник',ev.source_origin && ev.source_origin!==ev.origin ? ORIGINS[ev.source_origin] || ev.source_origin : ''],
          ['Конец серии',ev.end_ts && ev.end_ts!==ev.ts && num(ev.count)>1 ? utcStamp(ev.end_ts) : '',true],
          ['Принято',ev.ingested_at ? utcStamp(ev.ingested_at) : '',true],
          ['IP источника',ev.src_ip,true],['Страна',ev.country],['ASN',ev.asn,true],['Субъект',ev.actor_key,true],['Объект',ev.entity_id,true],['Контекст',ev.context_note]])}
        ${renderEventCaseLinks(ev)}
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          ${field('Пользователь', ev.username)}
          ${field('Процесс', ev.process_name)}
          ${field('PID', ev.pid)}
          ${field('Файл', ev.file_path)}
          ${field('Соединение', conn)}
          ${field('MITRE ATT&CK', mitre)}
        </div>
        ${isAdmin() && ev.cmdline ? `<div>
          <div class="text-xs text-faint">Командная строка</div>
          <pre class="mt-1 font-mono text-xs text-ink bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;">${esc(ev.cmdline)}</pre>
        </div>` : ''}
        ${isAdmin() && details ? `<div>
          <div class="text-xs text-faint">Детали</div>
          <pre class="mt-1 font-mono text-xs text-ink bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;">${esc(JSON.stringify(details, null, 2))}</pre>
        </div>` : ''}
        ${isAdmin() && (ev.raw_log || ev.raw) ? `<div>
          <div class="text-xs text-faint">Сырой журнал</div>
          <pre class="mt-1 font-mono text-xs text-muted bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;max-height:12rem;overflow:auto;">${esc(ev.raw_log || ev.raw)}</pre>
        </div>` : ''}
        ${resp.length ? disclosure(container, 'event-response', 'Реагирование и исключения', `<div class="sv-wrap">${resp.join('')}</div>`) : ''}
      </div>
    `, { maxWidth: '46rem' });
  }

  function renderBlockIpModal() {
    const m = modals.blockIp;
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

  function renderLogsModal() {
    const m = modals.logs;
    if (!m) return '';
    const body = logsData.loading
      ? '<div class="text-sm text-muted p-3">Загрузка журнала…</div>'
      : `<pre class="font-mono text-xs text-muted bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;max-height:55vh;overflow:auto;">${esc(logsData.text || 'Журнал пуст')}</pre>`;
    return modalShell(`
      ${modalHeader(`Журнал агента — ${m.name}`, 'Последние строки журнала агента Сирены на ноде')}
      <div class="p-5" style="overflow-y:auto;">${body}</div>
    `, { maxWidth: '46rem' });
  }

  function collectorHelp() {
    return disclosure(container,'collector-limits','Модули и нагрузка на сервер',`<div class="sv-stack sv-tight sv-note">
      <p>Отключите «Процессы» (auditd), чтобы остановить проверку /proc. Коллектор использует уже работающий auditd. Отключение модуля «Сеть» (network) останавливает опрос ss.</p>
      <p>Проверки WordPress входят в модуль web. Контроль изменений ключей, учётных записей, cron и служб работает, пока включён FIM или SSH.</p>
      <p>За события Docker отвечает модуль docker. Чтобы отключить чтение журналов контейнеров, снимите обе отметки «Журналы Docker» (docker_logs) и «VPN» (vpn).</p>
      <p>Для службы systemd задана квота 10% одного ядра (CPUQuota=10%). После 64 МиБ начинается ограничение памяти (MemoryHigh=64M), предел — 96 МиБ (MemoryMax=96M).</p>
      <p>Синхронизация pull работает вне службы с пониженным приоритетом. Она увеличивает nice до 10, если текущее значение ниже.</p>
    </div>`);
  }

  function renderInstallModal() {
    const m = modals.install;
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
        ${collectorHelp()}
        <div class="flex items-center gap-2 pt-1 flex-wrap">
          <button type="button" data-im-submit="${Number(m.serverId)}" class="${BTN_PRIMARY}" ${isBusy('install') ? 'disabled' : ''}>${m.reinstall ? 'Переустановить' : 'Установить'}</button>
          <button type="button" data-modal-close class="${BTN}">Отмена</button>
        </div>
      </div>
    `, { maxWidth: '28rem' });
  }

  function exclusionSubnet(ip) {
    if (!ip) return '';
    if (ip.includes('/')) return ip;
    // Сервер нормализует адрес к границе сети.
    return ip + (ip.includes(':') ? '/64' : '/24');
  }

  function readExclusionForm() {
    const read = (k) => String(container.querySelector(`[data-exm="${k}"]`)?.value || '').trim();
    return {
      name: read('name'), action: read('action') || 'suppress_alerts',
      server_id: read('server_id'), rule_id: read('rule_id'), category: read('category'),
      event_type: read('event_type'), src_ip: read('src_ip'), username: read('username'),
      process_name: read('process_name'), cmdline_contains: read('cmdline_contains'),
      file_path_contains: read('file_path_contains'), title_contains: read('title_contains'),
      expires_days: read('expires_days'),
    };
  }

  function renderExclusionModal() {
    const m = modals.exclusion;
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

  function renderCloseAlertsModal() {
    const m = modals.closeAlerts;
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

  function renderMassModal() {
    const m = modals.mass;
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

  // ---------- Хронология расследования ----------
  function ruleEventIds(data) {
    if (data.alert?.is_manual) return [];
    const manual = new Set(list(data.events).filter(ev=>ev.link_source==='manual').map(ev=>num(ev.id)));
    return list(data.evidence?.event_ids).map(Number).filter(id=>!manual.has(id));
  }

  function traceRows(m) {
    const {events=[],evidence={},timeline=[]} = m.data;
    const byId = new Map(events.map(ev=>[Number(ev.id),ev]));
    const contributing = new Set(ruleEventIds(m.data));
    const entries = timeline.length ? timeline : events.map(ev=>({...ev,kind:'event'}));
    const rows = entries.map((row,index) => {
      const ev = row.kind==='event' ? byId.get(Number(row.id)) || row : null;
      const isReason = ev && contributing.has(Number(row.id));
      const planned = ev?.origin==='panel';
      const reason = ev?.context_note;
      const tag = isReason ? 'Основание' : planned ? 'Панель' : reason ? 'Контекст' :
        ({note:'Заметка',response:'Мера',audit:'Аудит',triage:'Диагностика'}[row.kind] || (ev?.link_source==='manual' ? 'Добавлено вручную' : 'Проверить'));
      const time = m.order==='ingest' ? ev?.ingested_at || row.ingested_at || row.ts : ev?.ts || row.ts;
      const type = isReason ? 'rule' : planned ? 'panel' : ev ? 'verify' : 'note';
      return {row,ev,type,tag,time,id:row.kind+'-'+(row.id ?? index),isReason};
    });
    return rows.sort((a,b)=>(Date.parse(a.time)||0)-(Date.parse(b.time)||0) || num(a.row.id)-num(b.row.id));
  }

  function renderTrace(m) {
    const a = m.data.alert;
    const evidence = m.data.evidence;
    const rows = traceRows(m);
    const total = num(m.data.total_events,m.data.events?.length || 0);
    const selected = rows.find(row=>row.id === m.traceId) || rows.find(row=>row.isReason) || rows[0];
    const pageSize = 25;
    const lastPage = Math.max(0,Math.floor((rows.length-1)/pageSize)*pageSize);
    const page = Math.min(lastPage,m.tracePage ?? Math.max(0,Math.floor(rows.indexOf(selected)/pageSize)*pageSize));
    const visible = rows.slice(page,page+pageSize);
    const current = visible.includes(selected) ? selected : visible[0];
    const group = svGroup(evidence?.group);
    const why = evidence?.reason || a.description || (a.is_manual ? 'Дело создал аналитик.' : '');
    const evidenceIds = ruleEventIds(m.data);
    const facts = svFacts([
      ['Правило',a.rule_id && [a.rule_id,evidence?.rule_version && 'v'+evidence.rule_version].filter(Boolean).join(' · '),true],
      ['Группа',group],['Основания',evidenceIds.length ? evidenceIds.map(id=>'#'+num(id)).join(', ') : '',true],
      ['Начало',evidence?.first_ts && utcStamp(evidence.first_ts),true],['Окончание',evidence?.last_ts && utcStamp(evidence.last_ts),true],
    ]);
    const explanation = `<div class="sv-stack sv-tight">
      <div class="sv-wrap">${sevBadge(a.severity)} ${svOrigin(a)}
        ${a.risk != null ? help('Риск · '+fmtNum(a.risk)) : ''}
        ${a.mitre_technique ? pill(a.mitre_technique,'info') : ''}
      </div>
      ${why ? `<div><h3 class="sv-title">${a.is_manual?'Основание для расследования':'Почему сработало правило'}</h3>
        <p class="mt-1 text-sm text-muted">${esc(why)}</p></div>` : ''}
      ${facts ? disclosure(container,'evidence-'+num(a.id),'Условия и данные правила',facts) : ''}
      ${evidence?.complete === false ? '<div class="sv-warning">Не все события правила доступны. Проверьте полноту источников.</div>' : ''}
      ${total>list(m.data.events).length ? `<div class="sv-warning">В карточке ${fmtNum(m.data.events.length)} из ${fmtNum(total)} событий.
        <button type="button" class="sv-link" data-alert-events="${num(a.id)}" data-linked="1">Открыть все события</button></div>` : ''}
    </div>`;
    const details = current ? traceDetail(current,m) : '';
    const note = `<div class="sv-stack sv-tight">
      <input data-cn="title" type="text" value="${esc(m.noteTitle || '')}" maxlength="140" placeholder="Заголовок заметки (необязательно)" class="${INPUT_CLS}" />
      <textarea data-cn="content" rows="3" maxlength="8000" aria-label="Текст заметки" placeholder="Наблюдения, гипотеза, результаты проверки…" class="${INPUT_CLS}">${esc(m.noteContent || '')}</textarea>
      <div class="sv-actions">
        <button type="button" data-case-add-note="${num(a.id)}" class="${BTN_PRIMARY}" ${isBusy('case-note') ? 'disabled' : ''}>Добавить заметку</button>
        ${isLinux(a) && isAdmin() ? `<button type="button" data-case-triage="${num(a.id)}" class="${BTN}" ${isBusy('case-triage') ? 'disabled' : ''}>${isBusy('case-triage') ? 'Сбор диагностики…' : 'Снять диагностику (Triage) с ноды'}</button>` : ''}
      </div>
    </div>`;
    return `<div class="sv-stack">${explanation}
      <div class="sv-between">
        <h3 class="sv-title">Хронология <span class="sv-note sv-data">UTC</span></h3>
        ${svTabs('case-order','Порядок событий',[['fact','По времени события'],['ingest','По времени приёма']],m.order)}
      </div>
      ${rows.length ? `<div>
        <ol class="sv-trace sv-scroll" data-sv-scroll="trace" aria-label="Хронология дела">
          ${visible.map(({row,ev,id,time,type,tag})=>`<li>
            <button type="button" data-sv="case-trace" data-value="${esc(id)}" data-type="${type}" aria-pressed="${id===current?.id}">
              <time title="${esc(utcStamp(time))}">${esc(utcStamp(time,'clock'))}</time>
              <span class="sv-track" aria-hidden="true"><span class="sv-mark"></span></span>
              <span><strong>${esc(row.title || ev?.event_type || 'Запись')}</strong>
                <span class="sv-caption">${esc([utcStamp(time,'date'),row.server_name,ev?.username || row.actor,ev?.event_type].filter(Boolean).join(' · '))}</span>
              </span>
              <span class="sv-tag">${esc(tag)}</span><span class="sv-arrow" aria-hidden="true"></span>
            </button></li>`).join('')}
        </ol>
        ${rows.length>pageSize ? svPager('case-trace-page',page,rows.length,pageSize) : ''}
      </div>${details}` : empty('Хронология пуста.')}
      ${disclosure(container,'case-note-'+num(a.id),isAdmin() && isLinux(a)?'Заметка и диагностика':'Добавить заметку аналитика',note)}
    </div>`;
  }

  function traceDetail(entry,m) {
    const {row,ev,isReason} = entry;
    const note = ev?.context_note || '';
    const start = ev?.ts || row.ts;
    const end = ev?.end_ts;
    const facts = svFacts([
      ['Время события',utcStamp(start),true],['Последний повтор',end && end!==start && num(ev.count)>1 ? utcStamp(end) : null,true],
      ['Время приёма',ev ? ev.ingested_at ? utcStamp(ev.ingested_at) : 'Нет данных' : '',true],
      ['Количество',num(ev?.count)>1 ? fmtNum(ev.count) : null,true],
      ['Событие',ev?.id ? '#'+ev.id : null,true],['Автор',row.actor],
      ['Основание',isReason ? m.data.evidence?.reason : null],
      ['Контекст',note],['Техника MITRE',ev?.mitre_technique,true],
      ['Код страны',ev?.country],['ASN',ev?.asn,true],['Субъект',ev?.actor_key,true],['Объект',ev?.entity_id,true],
    ]);
    const summary = ev?.summary || row.summary;
    const links = ev ? eventButtons(ev,m.id) : '';
    return `<div class="sv-trace-detail sv-stack sv-tight" aria-live="polite">
      <h3 class="sv-title">${esc(row.title || 'Сведения о событии')}</h3>
      ${summary ? `<div class="sv-note" style="white-space:pre-wrap">${esc(summary)}</div>` : ''}
      ${facts}
      ${ev && !ev.ingested_at ? help('Коллектор не передал отдельную метку времени. При сортировке используется имеющаяся дата.') : ''}
      ${links ? `<div class="sv-actions">${links}</div>` : ''}
      ${ev ? svBtn('case-hunt','Найти события за ±1 час',ev.id,'sv-link') : ''}
    </div>`;
  }

  function renderCaseRelations(m) {
    const related = list(m.data.related_alerts);
    return `<div class="sv-stack">
      <div><h3 class="sv-title">Связанные инциденты</h3>
        ${help('Связь объединяет контекст. Статусы, события и меры каждого инцидента сохраняются отдельно.')}</div>
      ${related.length ? svCaseRows(related,true) : empty('Инциденты пока не связаны.')}
      <div class="sv-wrap">
        ${svField('case-relatedId','Номер инцидента',m.relatedId || '',null,'type="number" min="1" step="1"')}
        <div style="align-self:end">${svBtn('case-link-related','Связать','',BTN_PRIMARY,isBusy('case-related'))}</div>
      </div>
      ${svBtn('case-related-load','Выбрать из недавних','','sv-link',isBusy('case-recent'))}
      ${m.recent ? `<div class="sv-list sv-scroll">${m.recent.filter(a=>a.id!==m.id && !related.some(other=>other.id===a.id)).map(a=>
        svBtn('case-link-related','#'+a.id+' · '+a.title,a.id,'sv-link',isBusy('case-related'))).join('') || empty('Нет других недавних инцидентов.')}</div>` : ''}
    </div>`;
  }

  function caseMarkdown(data) {
    // Заголовки и журналы могут содержать разметку. В отчёте это обычный текст.
    const plain = value => String(value ?? '')
      .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
      .replace(/[\\`*_[\]~|#]/g,'\\$&').replace(/\r?\n/g,'\n  ');
    const a = data.alert;
    const evidence = data.evidence || {};
    const events = list(data.events);
    const total = num(data.total_events,events.length);
    const ids = new Set(ruleEventIds(data));
    const title = `# Дело #${num(a.id)} · ${plain(a.title)}`;
    const status = ALERT_STATUS_LABEL[a.status] || a.status;
    const severity = SEV_LABEL[a.severity] || a.severity;
    const lines = [
      title,'',`${plain(status)} · ${plain(severity)} · ${plain(a.server_name || nodeName(a.server_id))}`,
      '',`Карточка на ${utcStamp(Date.now())}. Загружено событий ${events.length} из ${total}.`,
    ];
    if (total>events.length || evidence.complete===false) {
      lines.push('','**История в отчёте неполная.** Сверьте события с исходными журналами.');
    }
    const add = (heading,body) => {
      if (body) lines.push('','## '+heading,'',body);
    };
    add('Основание',[
      !a.is_manual && a.rule_id ? plain(a.rule_id)+(evidence.rule_version?' · v'+num(evidence.rule_version):'') : '',
      plain(evidence.reason || a.description),plain(svGroup(evidence.group)),
      ids.size ? 'События правила · '+[...ids].map(id=>'#'+id).join(', ') : '',
    ].filter(Boolean).join('\n\n'));
    add('Гипотеза',plain(a.hypothesis));
    add('Выводы',plain(a.resolution_note));
    add('Связанные дела',list(data.related_alerts).map(row=>`- #${num(row.id)} · ${plain(row.title)}`).join('\n'));
    add('Связанные события',events.toSorted((x,y)=>Date.parse(x.ts)-Date.parse(y.ts)).map(ev=>{
      const source = ids.has(num(ev.id)) ? 'основание' : ev.link_source==='manual' ? 'добавлено вручную' : 'контекст';
      const meta = [ev.server_name,ev.src_ip,ev.username,ev.process_name,ev.file_path].filter(Boolean).map(plain);
      return [
        `- #${num(ev.id)} · ${utcStamp(ev.ts)} · ${source} · ${plain(ev.title || ev.event_type)}`,
        ev.ingested_at ? 'Принято '+utcStamp(ev.ingested_at) : '',
        meta.join(' · '),plain(ev.summary),plain(ev.context_note),
      ].filter(Boolean).join('  \n  ');
    }).join('\n'));
    add('Заметки и диагностика',list(data.notes).map(n=>
      `### ${plain(n.title || 'Заметка')} · ${plain(n.actor)} · ${utcStamp(n.created_at)}\n\n${plain(n.content)}`).join('\n\n'));
    add('Принятые меры',list(data.responses).map(row=>
      `- ${utcStamp(row.created_at)} · ${plain(row.actor)} · ${plain(row.action)}`).join('\n'));
    return lines.join('\n')+'\n';
  }

  function renderCaseExport(m) {
    const id = m.id;
    return `<div class="sv-stack">
      <div><h3 class="sv-title">Переносимое дело .sirena</h3>
        ${help('Полная выгрузка связанных событий из базы, заметок, хронологии и сведений о срабатывании. Чувствительные поля скрываются.')}</div>
      <div class="sv-wrap">
        ${svBtn('case-package',isBusy('package')?'Подготовка…':'Скачать .sirena',id,BTN_PRIMARY,isBusy('package'))}
        ${isAdmin() ? svBtn('sources','Открыть архив','package') : ''}
      </div>
      ${help('Для просмотра без подключения к панели откройте файл из папки с автономным инструментом командой')}
      <code class="sv-snippet">node standalone.mjs open case.sirena</code>
      <hr class="sv-divider">
      <div><h3 class="sv-title">Отчёт по карточке</h3>
        ${help('В отчёт входят только загруженные в карточку данные. Событий '+fmtNum(list(m.data.events).length)+' из '+fmtNum(m.data.total_events ?? list(m.data.events).length)+'.')}</div>
      <div class="sv-wrap">
        <button type="button" data-case-export="${id}" data-case-export-fmt="md" class="${BTN}">${icon('download','h-4 w-4')}Отчёт MD</button>
        <button type="button" data-case-export="${id}" data-case-export-fmt="json" class="${BTN}">JSON</button>
      </div>
    </div>`;
  }

  async function caseAction(action,value) {
    if (action === 'case-choose') {
      const ev = modals.event;
      if (!ev || !isEvidence(ev) || !ev.id) return;
      modals.linkToCase = {loading:true,items:[]};
      render();
      try {
        const res = await apiFetch(ctx,'/alerts?limit=50');
        if (modals.event===ev && modals.linkToCase) modals.linkToCase.items = list(res.alerts);
      } finally {
        if (modals.event===ev && modals.linkToCase) {modals.linkToCase.loading = false; render();}
      }
      return;
    }
    if (action === 'case-attach') {
      const ev = modals.event;
      if (!ev || !isEvidence(ev) || !ev.id || !modals.linkToCase) return;
      const id = num(value || container.querySelector('[data-case-number]')?.value);
      if (!Number.isInteger(id) || id<1) return toast('Укажите номер дела.','error');
      await withBusy('case-attach',async()=>{
        const res = await apiPost(ctx,'/alerts/'+id+'/events',{event_ids:[ev.id]});
        toast(res.linked ? 'Событие привязано' : 'Связь уже существует',res.linked?'success':'info');
        if (!disposed && modals.event===ev) await openCaseDetail(id);
      });
      return;
    }
    const m = modals.caseDetail;
    if (!m?.data) return;
    if (action === 'case-order' || action === 'case-trace' || action === 'case-trace-page') {
      if (action==='case-order') {
        m.traceId ||= traceRows(m).find(row=>row.isReason)?.id || traceRows(m)[0]?.id;
        m.order = value;
        m.tracePage = null;
      } else if (action==='case-trace') m.traceId = value;
      else {
        m.tracePage = num(value);
        m.traceId = traceRows(m)[m.tracePage]?.id;
      }
      render();
      const trace = container.querySelector('[data-sv-scroll="trace"]');
      const current = trace?.querySelector('[aria-pressed=true]');
      if (current && action !== 'case-trace') {
        trace.scrollTop = current.offsetTop - trace.offsetTop - trace.clientHeight/2;
      }
      return;
    }
    if (action === 'case-hunt') {
      const ev = list(m.data.events).find(row=>num(row.id)===num(value));
      const time = Date.parse(ev?.ts || m.data.alert.last_seen_at);
      if (!ev || !Number.isFinite(time)) return toast('Время события недоступно.','error');
      openHunt(ev.server_id ? 'host = '+num(ev.server_id) : '',
        {from:new Date(time-3600000).toISOString(),to:new Date(time+3600000).toISOString()},m.id);
      return;
    }
    if (action === 'case-related-load') {
      await withBusy('case-recent',async()=>{
        const res = await apiFetch(ctx,'/alerts?limit=50');
        if (modals.caseDetail === m) m.recent = list(res.alerts);
      });
      return;
    }
    if (action === 'case-link-related' || action === 'case-unlink-related') {
      const id = num(value || m.relatedId);
      const unlink = action === 'case-unlink-related';
      if (!Number.isInteger(id) || id < 1 || id===m.id) return toast('Укажите номер другого инцидента.','error');
      if (unlink && !await ctx.confirm?.({title:'Отвязать инцидент?',message:'Дела #'+m.id+' и #'+id+' останутся в списке.',confirmLabel:'Отвязать'})) return;
      await withBusy('case-related',async()=>{
        const data = await apiPost(ctx,`/alerts/${m.id}/related`,{alert_id:id,...(unlink?{unlink:true}:{})});
        if (modals.caseDetail===m) { m.data=data; m.relatedId=''; }
        toast(unlink?'Связь снята':'Инциденты связаны','success');
      });
      return;
    }
    if (action === 'case-package') {
      await withBusy('package',async()=>{
        const data = await apiPost(ctx,`/alerts/${m.id}/package`,{redact:true});
        if (disposed) return;
        downloadBinary(data.data,`sirena-case-${m.id}.sirena`);
        toast('Выгружено событий · '+fmtNum(data.events),'success');
      });
    }
  }

  function renderEventCaseLinks(ev) {
    if (!isEvidence(ev) || !ev.id) return '';
    const choice = modals.linkToCase;
    const caseId = hunt.caseId || eventsState.filter.alert_id || entity.caseId;
    const links = list(ev.alert_ids).map(id => `<button class="sv-quick" type="button" data-open-case="${num(id)}">Дело #${num(id)}</button>`).join('');
    return `<div class="sv-stack sv-tight">
      <div class="sv-actions">${eventButtons(ev,caseId)}${links}</div>
      <div class="sv-wrap">
        ${svBtn('case-choose','Добавить в дело',ev.id,BTN_PRIMARY,choice?.loading)}
        ${isLinux(ev)?`<button type="button" data-ev-to-case="${num(ev.id)}" class="${BTN}">Новое расследование</button>`:''}
      </div>
      ${choice ? `<div class="sv-panel sv-stack sv-tight">
        <div class="sv-wrap">
          <label class="sv-label">Номер дела<input type="number" min="1" data-case-number class="${INPUT_CLS}" value="${caseId?num(caseId):''}"/></label>
          <div style="align-self:end">${svBtn('case-attach','Привязать','',BTN_PRIMARY,isBusy('case-attach'))}</div>
        </div>
        <div class="sv-list sv-scroll">${choice.loading ? help('Загрузка…') : choice.items.filter(a=>!list(ev.alert_ids).includes(a.id)).map(a=>
          svBtn('case-attach','#'+a.id+' · '+a.title,a.id,'sv-link',isBusy('case-attach'))).join('') || help('Нет доступных дел в последней выборке.')}</div>
      </div>` : ''}
    </div>`;
  }

  function renderCaseDetailModal() {
    const m = modals.caseDetail;
    if (!m) return '';
    if (m.loading || !m.data) {
      return modalShell(`${modalHeader(`Расследование #${m.id}`, 'Загрузка карточки…')}<div class="p-6 text-sm text-muted">Загрузка данных инцидента…</div>`, { maxWidth: '58rem' });
    }
    const a = {...m.data.alert,...m.draft};
    const iocs = { ips: [], nodes: [], users: [], processes: [], files: [], ...m.data.iocs };
    const linked = Array.isArray(m.data.events) ? m.data.events : [];
    const timeline = list(m.data.timeline);
    const suggested = list(m.data.suggested_events).filter(isEvidence);

    const tabBtn = (id, label) => {
      const act = m.tab === id;
      return `<button type="button" data-case-tab="${id}" aria-pressed="${act}" class="min-h-10 rounded-lg px-3 text-xs btn-press ${act ? 'bg-brand text-on-accent font-bold' : 'border border-line bg-soft text-muted'}">${esc(label)}</button>`;
    };

    const statusOptions = Object.keys(ALERT_STATUS_LABEL).map((s) => `<option value="${s}" ${a.status === s ? 'selected' : ''}>${esc(ALERT_STATUS_LABEL[s])}</option>`).join('');
    const sevOptions = Object.keys(SEV_LABEL).map((s) => `<option value="${s}" ${a.severity === s ? 'selected' : ''}>${esc(SEV_LABEL[s])}</option>`).join('');

    let tabBody = '';
    if (m.tab === 'timeline') {
      tabBody = renderTrace(m);
    } else if (m.tab === 'related') {
      tabBody = renderCaseRelations(m);
    } else if (m.tab === 'export') {
      tabBody = renderCaseExport(m);
    } else if (m.tab === 'events') {
      const renderEventPickRow = (ev, checked) => `<label class="flex items-start gap-2 bg-paper border border-line rounded-xl p-2.5 cursor-pointer">
        <input type="checkbox" data-case-pick-ev="${Number(ev.id)}" ${checked ? 'checked' : ''} class="mt-1 w-4 h-4 shrink-0" />
        <div class="min-w-0 flex-1">
          <div class="flex items-center gap-2 flex-wrap">
            ${sevBadge(ev.severity)}
            ${catBadge(ev.category)}
            <span class="text-xs font-medium text-ink">${esc(ev.title || ev.event_type)}</span>
            <span class="font-mono text-xs text-faint">${fmtTimeShort(ev.ts)}</span>
          </div>
          <div class="text-xs text-faint mt-0.5 truncate">${esc(ev.server_name || nodeName(ev.server_id))}${ev.src_ip ? ` · ${esc(ev.src_ip)}` : ''}${ev.summary ? ` · ${esc(ev.summary)}` : ''}</div>
        </div>
      </label>`;

      const candidateList = m.searchDone ? m.searchResults : suggested;
      const caseCatOptions = ['<option value="">Все категории</option>']
        .concat(Object.keys(CAT_LABEL).map((c) => `<option value="${c}" ${m.searchCategory === c ? 'selected' : ''}>${esc(CAT_LABEL[c])}</option>`)).join('');
      tabBody = `<div class="space-y-4">
        <div class="space-y-2">
          <div class="flex items-center justify-between gap-2 flex-wrap">
            <div class="text-xs font-semibold text-ink">Привязанные события (${fmtNum(linked.length)}) · тег <span class="font-mono text-info">#${Number(a.id)}</span></div>
            <button type="button" data-alert-events="${Number(a.id)}" data-linked="1" class="${BTN}">${icon('eye', 'h-4 w-4')}Открыть в ленте</button>
          </div>
          ${linked.length === 0 ? '<div class="text-xs text-faint">Событий пока нет</div>' : `<div class="space-y-1.5 sv-scroll" data-sv-scroll="case-events">${linked.map((ev) => `<div class="bg-paper border border-line rounded-xl p-2.5 flex items-center justify-between gap-2 flex-wrap">
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-2 flex-wrap">
                ${sevBadge(ev.severity)}
                ${catBadge(ev.category)}
                <span class="text-xs font-medium text-ink">${esc(ev.title || ev.event_type)}</span>
                <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs bg-soft text-faint">${ev.link_source === 'manual' ? 'вручную' : 'авто'}</span>
                <span class="font-mono text-xs text-faint">${fmtTimeShort(ev.ts)}</span>
              </div>
              <div class="text-xs text-faint mt-0.5 truncate">${esc(ev.server_name || nodeName(ev.server_id))}${ev.src_ip ? ` · ${esc(ev.src_ip)}` : ''}${ev.summary ? ` · ${esc(ev.summary)}` : ''}</div>
            </div>
            ${ctx.readOnly ? '' : `<button type="button" data-case-unlink-ev="${Number(ev.id)}" data-case-id="${Number(a.id)}" class="${BTN}">Отвязать</button>`}
          </div>`).join('')}</div>`}
        </div>
        ${ctx.readOnly ? '' : `<div class="border-t border-line pt-3 space-y-2">
          <div class="text-xs font-semibold text-ink">Добавить связанные события в карточку</div>
          ${isAdmin() ? '' : help('Поиск оператора ограничен часом до и после события.')}
          ${m.searchDone && m.searchTruncated ? help('Проверены 50 последних совпадений. Уточните фильтр или откройте «Поиск → Запрос».') : ''}
          <div class="flex items-center gap-2 flex-wrap">
            <input data-case-ev-search type="text" value="${esc(m.searchQ)}" placeholder="Текст, IP, процесс, пользователь, #инцидент…" class="${INPUT_CLS} flex-1 min-w-44" />
            <select data-case-ev-cat class="${INPUT_CLS}" style="width:auto;min-width:10rem;">${caseCatOptions}</select>
            <button type="button" data-case-ev-find="${Number(a.id)}" class="${BTN}">Найти</button>
            ${a.src_ip ? `<button type="button" data-case-ev-preset="ip" data-case-id="${Number(a.id)}" class="${BTN}">Тот же IP</button>` : ''}
            <button type="button" data-case-ev-preset="node" data-case-id="${Number(a.id)}" class="${BTN}">Та же нода</button>
            <button type="button" data-case-ev-preset="window" data-case-id="${Number(a.id)}" class="${BTN}">±1 час</button>
            ${m.searchDone ? `<button type="button" data-case-ev-reset="1" class="${BTN}">Сбросить</button>` : ''}
          </div>
          <div class="text-xs text-faint">${m.searchDone ? `Найдено непривязанных: ${fmtNum(m.searchResults.length)}` : `Умные подсказки рядом по времени/IP (${fmtNum(suggested.length)})`}</div>
          ${candidateList.length === 0 ? `<div class="text-xs text-faint">${m.searchDone ? 'По заданным фильтрам непривязанных событий не найдено' : 'Подходящих непривязанных событий не найдено'}</div>` : `<div class="space-y-1.5" style="max-height:14rem;overflow:auto;">${candidateList.map((ev) => renderEventPickRow(ev, m.selectedEventIds.has(Number(ev.id)))).join('')}</div>`}
          <button type="button" data-case-link-selected="${Number(a.id)}" class="${BTN_PRIMARY}" ${m.selectedEventIds.size === 0 || isBusy('case-link') ? 'disabled' : ''}>Привязать выбранные (${fmtNum(m.selectedEventIds.size)})</button>
        </div>`}
      </div>`;
    } else {
      tabBody = `<div class="space-y-3">
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div class="bg-paper border border-line rounded-xl p-3 space-y-2">
            <div class="text-xs font-semibold text-ink">IP-адреса (${fmtNum(iocs.ips.length)})</div>
            ${iocs.ips.length === 0 ? '<div class="text-xs text-faint">—</div>' : iocs.ips.map((x) => `<div class="flex items-center justify-between gap-2 flex-wrap">
              <button type="button" data-pivot-ip="${esc(x.ip)}" class="font-mono text-xs text-info btn-press">${esc(x.ip)}</button>
              ${!isAdmin() || !isLinux(a) ? '' : `<div class="flex items-center gap-1">
                ${x.blocked_on_node ? '<span class="text-xs text-bad">заблокирован</span>' : `<button type="button" data-block-ip="${esc(x.ip)}" data-block-server="${Number(a.server_id)}" class="${BTN_BAD}">Бан</button>`}
                <button type="button" data-global-ban-ip="${esc(x.ip)}" class="${BTN_BAD}">Глобально</button>
              </div>`}
            </div>`).join('')}
          </div>
          <div class="bg-paper border border-line rounded-xl p-3 space-y-1.5 text-xs">
            <div class="font-semibold text-ink">Ноды, пользователи и процессы</div>
            <div class="sv-wrap">
              ${iocs.nodes.map(n => entityButton('host',n.server_id,n.name,a.id)).join('')}
              ${iocs.users.map(user=>entityButton('user',user,'',a.id)).join('')}
              ${iocs.processes.map(process=>entityButton('process',process,'',a.id)).join('')}
              ${iocs.files.map(file=>entityButton('file',file,'',a.id)).join('')}
            </div>
          </div>
        </div>
        ${ctx.readOnly ? '' : `<fieldset class="bg-paper border border-line rounded-xl p-3 space-y-2" ${isBusy('case-save')?'disabled':''}>
          <div class="text-xs font-semibold text-ink">Редактирование карточки расследования</div>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <label class="space-y-1 block"><span class="text-xs text-faint">Заголовок</span><input data-ce="title" type="text" maxlength="200" value="${esc(a.title || '')}" class="${INPUT_CLS}" /></label>
            <label class="space-y-1 block"><span class="text-xs text-faint">Теги (через запятую)</span><input data-ce="tags" type="text" value="${esc(m.draft.tagsText ?? (a.tags || []).join(', '))}" placeholder="ssh, lateral, verified" class="${INPUT_CLS}" /></label>
            <label class="space-y-1 block"><span class="text-xs text-faint">Статус</span><select data-ce="status" class="${INPUT_CLS}">${statusOptions}</select></label>
            <label class="space-y-1 block"><span class="text-xs text-faint">Критичность</span><select data-ce="severity" class="${INPUT_CLS}">${sevOptions}</select></label>
          </div>
          <label class="space-y-1 block"><span class="text-xs text-faint">Гипотеза расследования</span><textarea data-ce="hypothesis" rows="2" maxlength="2000" class="${INPUT_CLS}">${esc(a.hypothesis || '')}</textarea></label>
          <label class="space-y-1 block"><span class="text-xs text-faint">Итог / выводы</span><textarea data-ce="resolution_note" rows="2" maxlength="2000" class="${INPUT_CLS}">${esc(a.resolution_note || '')}</textarea></label>
          <button type="button" data-case-save="${Number(a.id)}" class="${BTN_PRIMARY}" ${isBusy('case-save') ? 'disabled' : ''}>Сохранить карточку</button>
        </fieldset>`}
      </div>`;
    }

    return modalShell(`
      ${modalHeader(`Дело #${a.id} · ${m.data.alert.title}`, `${a.server_name || nodeName(a.server_id)} · ${ALERT_STATUS_LABEL[m.data.alert.status] || m.data.alert.status} · ${fmtTimeShort(a.first_seen_at)}`)}
      <div class="p-5 space-y-4 sv-area" style="overflow-y:auto;">
        <div class="sv-wrap">
          ${tabBtn('timeline', `Хронология (${fmtNum(timeline.length)})`)}
          ${tabBtn('events', `События (${fmtNum(m.data.total_events ?? linked.length)})`)}
          ${tabBtn('related', `Связи (${fmtNum(list(m.data.related_alerts).length)})`)}
          ${tabBtn('iocs', 'Карточка и IOC')}
          ${tabBtn('export', 'Выгрузить')}
        </div>
        ${tabBody}
      </div>
    `, { maxWidth: '58rem' });
  }

  function renderNewCaseModal() {
    const m = modals.newCase;
    if (!m) return '';
    const nodeOptions = nodes.map((n) => `<option value="${Number(n.server_id)}" ${Number(m.server_id) === Number(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`).join('');
    const sevOptions = Object.keys(SEV_LABEL).map((s) => `<option value="${s}" ${(m.severity || 'medium') === s ? 'selected' : ''}>${esc(SEV_LABEL[s])}</option>`).join('');
    return modalShell(`
      ${modalHeader('Новое расследование', 'Ручное создание карточки инцидента в Сирене')}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        <label class="space-y-1 block"><span class="text-xs text-muted">Заголовок *</span><input data-nc="title" type="text" maxlength="200" value="${esc(m.title || '')}" placeholder="Например: Подозрительный порт 4444 на ноде" class="${INPUT_CLS}" /></label>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label class="space-y-1 block"><span class="text-xs text-muted">Нода *</span><select data-nc="server_id" class="${INPUT_CLS}">${nodeOptions}</select></label>
          <label class="space-y-1 block"><span class="text-xs text-muted">Критичность</span><select data-nc="severity" class="${INPUT_CLS}">${sevOptions}</select></label>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label class="space-y-1 block"><span class="text-xs text-muted">IP-адрес (необязательно)</span><input data-nc="src_ip" type="text" value="${esc(m.src_ip || '')}" placeholder="203.0.113.10" class="${INPUT_CLS} font-mono" /></label>
          <label class="space-y-1 block"><span class="text-xs text-muted">Теги (через запятую)</span><input data-nc="tags" type="text" value="${esc(m.tags || '')}" placeholder="ports, triage" class="${INPUT_CLS}" /></label>
        </div>
        <label class="space-y-1 block"><span class="text-xs text-muted">Описание</span><textarea data-nc="description" rows="2" maxlength="2000" class="${INPUT_CLS}">${esc(m.description || '')}</textarea></label>
        <label class="space-y-1 block"><span class="text-xs text-muted">Начальная гипотеза</span><textarea data-nc="hypothesis" rows="2" maxlength="2000" class="${INPUT_CLS}">${esc(m.hypothesis || '')}</textarea></label>
        <div class="flex items-center justify-end gap-2 pt-2 border-t border-line">
          <button type="button" data-close-modal class="${BTN}">Отмена</button>
          <button type="button" data-create-case-submit class="${BTN_PRIMARY}" ${isBusy('create-case') ? 'disabled' : ''}>Создать расследование</button>
        </div>
      </div>
    `, { maxWidth: '40rem' });
  }

  function renderFail2banModal() {
    const m = modals.fail2ban;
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

  function renderHygieneModal() {
    const m = modals.hygiene;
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

  function renderPivotModal() {
    const m = modals.pivot;
    if (!m) return '';
    if (m.loading || !m.data) {
      return modalShell(`${modalHeader(`Сводка по IP: ${m.ip}`, 'Кросс-нодовый поиск…')}<div class="p-6 text-sm text-muted">Загрузка…</div>`, { maxWidth: '48rem' });
    }
    const d = m.data;
    return modalShell(`
      ${modalHeader(`Кросс-нодовый Pivot: ${d.ip}`, `Нод: ${fmtNum((d.nodes || []).length)} · Инцидентов: ${fmtNum((d.alerts || []).length)} · Активных банов: ${fmtNum((d.active_blocks || []).length)}`)}
      <div class="p-5 space-y-4" style="overflow-y:auto;">
        <div class="flex items-center gap-2 flex-wrap">
          ${!ctx.readOnly && !d.is_protected ? `<button type="button" data-global-ban-ip="${esc(d.ip)}" class="${BTN_BAD}" ${isBusy('global-ban') ? 'disabled' : ''}>${icon('ban', 'h-4 w-4')}Заблокировать на всех нодах</button>` : ''}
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

  function renderRuleModal() {
    if (!modals.rule) return '';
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

  function renderBaselineModal() {
    const m = modals.baseline;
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

  function renderModals() {
    return renderAutomationModal() + renderBlockDialog() + renderEventModal() + renderBlockIpModal() + renderLogsModal() + renderInstallModal() + renderExclusionModal() + renderMassModal()
      + renderCaseDetailModal() + renderNewCaseModal() + renderFail2banModal() + renderHygieneModal() + renderPivotModal() + renderRuleModal() + renderBaselineModal() + renderCloseAlertsModal();
  }

  // ---------- Рендер ----------

  function captureFocusedFilterInput() {
    const active = document.activeElement;
    if (!active || !container.contains(active)) return null;
    const key = active.dataset?.f;
    if (active.dataset?.svField && /^[a-z0-9_-]+$/i.test(active.dataset.svField)) {
      return {selector:`[data-sv-field="${active.dataset.svField}"]`, selectionStart:active.selectionStart ?? null, selectionEnd:active.selectionEnd ?? null};
    }
    const blockFilter = active.dataset?.blockSearch !== undefined;
    const alertSearch = active.dataset?.afq !== undefined;
    if (!blockFilter && !alertSearch && !['server_id', 'category', 'severity', 'src_ip', 'username', 'q', 'from', 'to'].includes(key)) return null;
    return {
      selector: blockFilter ? '[data-block-search]' : alertSearch ? '[data-afq]' : `[data-f="${key}"]`,
      value: active.value,
      selectionStart: typeof active.selectionStart === 'number' ? active.selectionStart : null,
      selectionEnd: typeof active.selectionEnd === 'number' ? active.selectionEnd : null,
    };
  }

  function restoreFocusedFilterInput(snapshot) {
    if (!snapshot) return;
    const input = container.querySelector(snapshot.selector);
    if (!input) return;
    if (snapshot.value !== undefined) input.value = snapshot.value;
    input.focus?.({ preventScroll: true });
    if (snapshot.selectionStart !== null && typeof input.setSelectionRange === 'function') {
      try {
        input.setSelectionRange(snapshot.selectionStart, snapshot.selectionEnd ?? snapshot.selectionStart);
      } catch { /* noop */ }
    }
  }

  function render() {
    if (disposed) return;
    const focusedFilter = captureFocusedFilterInput();
    const timeline = section === 'security' ? container.querySelector('[data-timeline] ol') : null;
    const timelineOffset = timeline?.scrollTop || 0;
    const body = !canRead() ? '' : section === 'overview' ? renderOverview()
      : section === 'manage' ? renderManagement()
      : section === 'security' ? renderSecurity()
      : section === 'events' ? renderEventWorkspace()
      : section === 'entities' ? renderEntities()
      : section === 'rules' ? renderDetection()
      : section === 'sources' ? renderSources()
      : section === 'alerts' ? renderAlerts()
      : section === 'ports' ? renderPorts()
      : section === 'fail2ban' ? renderFail2banSection()
      : section === 'analytics' ? renderAnalytics()
      : section === 'nodes' ? renderNodes()
      : renderResponse();
    const previousDialog = container.querySelector('[role="dialog"]');
    const scroll = [...(container.querySelectorAll?.('[data-sv-scroll]') || [])].map(el=>[el.dataset.svScroll,el.scrollTop]);
    const dialogTop = previousDialog?.lastElementChild?.scrollTop || 0;
    const active = document.activeElement;
    const focused = container.contains(active) && active?.matches?.('button,[role=button]')
      ? Object.entries(active.dataset) : null;
    const sidebar = !sessionRole ? (loadError ? errorNotice(loadError) + `<button type="button" class="${BTN}" data-refresh>Повторить</button>` : help('Загрузка…'))
      : `<div class="sv-panel sv-stack"><h2 class="sv-title">Раздел доступен администратору</h2>
          ${sessionRole === 'operator' ? '<div><button type="button" class="'+BTN_PRIMARY+'" data-nav="alerts">К инцидентам</button></div>' : ''}</div>`;
    container.innerHTML = `<div class="sirena-v2"><style>${STUDIO_CSS}</style>
      <div class="sv-area sv-stack" data-sv-section="${section}"${hasOpenModal()?' inert':''}>${canRead() ? `
        ${renderTopbar()}
        ${['entities','rules','sources'].includes(section) || (section==='events' && eventView==='hunt') || (overview && section==='overview') ? errorNotice(loadError) : ''}
        ${body}` : sidebar}
      </div>${canRead() ? renderModals() : ''}
    </div>`;
    const dialog = container.querySelector('[role="dialog"]');
    if (dialog && previousDialog && dialogTop && dialog.lastElementChild) dialog.lastElementChild.scrollTop = dialogTop;
    for (const [key,top] of scroll) {
      const current = container.querySelector(`[data-sv-scroll="${key}"]`);
      if (current && top) current.scrollTop = top;
    }
    const control = (scope,keys) => keys?.length && [...(scope.querySelectorAll?.('button,[role=button]') || [])]
      .find(el=>!el.disabled && keys.every(([key,value])=>el.dataset[key]===value));
    const close = dialog?.querySelector('[data-modal-close]');
    if (dialog && !previousDialog) {
      modalOpener = focused;
      close?.focus?.({preventScroll:true});
    } else if (previousDialog && !dialog) {
      control(container,modalOpener)?.focus?.({preventScroll:true});
      modalOpener = null;
    } else if (focused && !focusedFilter) {
      (control(dialog || container,focused) || close)?.focus?.({preventScroll:true});
    }
    if (timelineOffset) {
      const current = container.querySelector('[data-timeline] ol');
      if (current && current.dataset.range === timeline.dataset.range) current.scrollTop = timelineOffset;
    }
    if (!!dialog===!!previousDialog) restoreFocusedFilterInput(focusedFilter);
  }

  // ---------- Действия ----------

  function readFilterInputs() {
    const f = eventsState.filter;
    for (const key of ['server_id', 'category', 'severity', 'src_ip', 'username', 'q', 'from', 'to']) {
      const el = container.querySelector(`[data-f="${key}"]`);
      if (!el) continue;
      if (key === 'from' || key === 'to') {
        if (el.value || el.type==='datetime-local') {
          if (!f[key] || utcStamp(f[key],'field')!==el.value) f[key] = utcInput(el.value);
        }
      } else f[key] = String(el.value || '').trim();
    }
  }

  async function withBusy(key, fn) {
    if (isBusy(key)) return;
    setBusy(key, true);
    render();
    try {
      await fn();
    } catch (err) {
      if (!disposed) toast(errText(err, 'Операция не удалась'), 'error');
    } finally {
      if (!disposed) {
        setBusy(key, false);
        render();
      }
    }
  }

  async function doBlockIp(ip, serverId, allNodes, reason, durationMin) {
    const body = { ip, reason: reason || undefined, duration_min: durationMin || null };
    if (allNodes) body.all_nodes = true;
    else if (serverId) body.server_id = Number(serverId);
    const res = await apiPost(ctx, '/response/block-ip', body);
    toast(res?.message || `IP ${ip} заблокирован`, 'success');
  }

  // ---------- Массовое реагирование ----------

  async function openMassRespond(scope) {
    const prevForm = modals.mass?.form;
    modals.mass = {
      phase: 'loading', scope,
      form: prevForm || { allNodes: false, duration: 1440, resolve: true, resolveExisting: true },
      preview: null, progress: null, result: null, error: '',
    };
    render();
    try {
      const preview = await apiPost(ctx, '/response/ssh-preview', scope);
      if (!modals.mass) return;
      modals.mass.preview = preview;
      modals.mass.phase = 'form';
    } catch (err) {
      if (modals.mass) {
        modals.mass.phase = 'error';
        modals.mass.error = errText(err, 'Не удалось подготовить реагирование');
      } else {
        toast(errText(err, 'Не удалось подготовить реагирование'), 'error');
      }
    }
    if (!disposed) render();
  }

  async function runMassSteps(retry = false) {
    const m = modals.mass;
    if (!m?.preview || m.running) return;
    m.running = true;
    m.phase = 'running';
    try {
      let first = !retry;
      for (;;) {
        const body = { token: m.preview.token };
        if (first) {
          body.duration_min = m.form.duration;
          body.resolve = m.form.resolve;
          body.resolve_existing = m.form.resolveExisting;
        }
        if (retry) body.retry = true;
        first = false; retry = false;
        const step = await apiPost(ctx, '/response/ssh-step', body);
        if (!modals.mass || modals.mass !== m) return;
        m.progress = step;
        render();
        if (!step.remaining) {
          m.result = { ...step, blocked: num(step.blocked), existing: num(step.existing), resolved: num(step.resolved) };
          m.phase = 'done';
          selectedAlerts.clear();
          void loadAlerts().then(() => { if (!disposed && !hasOpenModal()) render(); });
          break;
        }
      }
    } catch (err) {
      if (modals.mass === m) {
        m.phase = 'error';
        m.error = errText(err, 'Операция прервана');
      }
    } finally {
      if (modals.mass === m) m.running = false;
      if (!disposed) render();
    }
  }

  async function doUnblockIp(ip, serverId) {
    await apiPost(ctx, '/response/unblock-ip', { ip, server_id: Number(serverId) });
    toast(`IP ${ip} разблокирован`, 'success');
  }

  async function exportEvents(format) {
    await withBusy('export', async () => {
      const data = await apiFetch(ctx, `/events?${eventsQueryString(2000)}`);
      const rows = Array.isArray(data?.events) ? data.events : [];
      if (rows.length === 0) {
        toast('Нет событий для экспорта', 'info');
        return;
      }
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
      if (format === 'csv') {
        downloadBlob(`sirena-events-${stamp}.csv`, toCsv(rows), 'text/csv;charset=utf-8');
      } else {
        downloadBlob(`sirena-events-${stamp}.json`, JSON.stringify(rows, null, 2), 'application/json');
      }
      const limited = num(data.total)>rows.length;
      toast(`Экспортировано событий: ${rows.length}${limited?' из '+fmtNum(data.total)+'. Уточните период для полной выборки.':''}`, limited?'warning':'success');
    });
  }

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

  // ---------- Обработчики событий ----------

  const SECURITY_SELECTOR = [
    '[data-priority]', '[data-report-print]', '[data-audit-save]', '[data-security-page]', '[data-security-kind]', '[data-security-report]', '[data-security-node]', '[data-report-save]', '[data-report-stop]',
  ].join(",");
  const CLICKABLE_SELECTOR = [
    '[data-nav]', '[data-refresh]', '[data-toggle-autorefresh]', '[data-sv]',
    '[data-events-prev]', '[data-events-next]', '[data-events-reset]', '[data-events-clear-alert]',
    '[data-export]', '[data-event-open]', '[data-filter-ip]', '[data-filter-category]',
    '[data-alert-ack]', '[data-alert-resolve]', '[data-alert-reopen]', '[data-alert-exclude]',
    '[data-alerts-close-found]', '[data-alerts-clear-rule]', '[data-alerts-select-page]', '[data-ca-submit]',
    '[data-group-show]', '[data-group-close]', '[data-group-exclude]',
    '[data-alerts-prev]', '[data-alerts-next]', '[data-alert-events]',
    '[data-block-ip]', '[data-unblock-ip]', '[data-kill-ssh]', '[data-kill-pid]', '[data-quick-block]', '[data-block-tool]',
    '[data-win-action]', '[data-node-protect]', '[data-win-save]', '[data-win-off]', '[data-node-install]', '[data-node-sync]', '[data-node-logs]', '[data-node-remove]',
    '[data-node-fail2ban]', '[data-node-hygiene]', '[data-node-ports]',
    '[data-im-submit]', '[data-bm-submit]', '[data-modal-close]', '[data-close-modal]',
    '[data-ev-block-node]', '[data-ev-block-all]', '[data-ev-kill-ssh]', '[data-ev-kill-pid]',
    '[data-ev-filter-ip]', '[data-ev-exclude]', '[data-ev-to-case]',
    '[data-ex-new]', '[data-ex-toggle]', '[data-ex-delete]', '[data-ex-edit]', '[data-exm-submit]', '[data-exm-preview]', '[data-exm-preset]',
    '[data-settings-save]', '[data-alert-respond]', '[data-respond-selected]', '[data-respond-all-ssh]',
    '[data-bulk-resolve-selected]', '[data-alerts-clear-selection]',
    '[data-mr-submit]', '[data-mr-retry]', '[data-mr-show-review]', '[data-mr-duration]',
    '[data-threat-country]', '[data-heat-cell]', '[data-analytics-days]', '[data-analytics-source]',
    '[data-open-case]', '[data-open-new-case]', '[data-create-case-submit]',
    '[data-case-tab]', '[data-case-save]', '[data-case-add-note]',
    '[data-case-ev-find]', '[data-case-ev-preset]', '[data-case-ev-reset]', '[data-case-link-selected]', '[data-case-unlink-ev]',
    '[data-case-triage]', '[data-case-export]',
    '[data-ports-scan-all]', '[data-ports-apply]', '[data-port-baseline-open]', '[data-port-baseline-submit]',
    '[data-port-unbaseline]', '[data-port-to-case]',
    '[data-f2b-refresh]', '[data-f2b-apply]', '[data-f2b-unban]', '[data-f2b-remove]', '[data-f2b-check-all]',
    '[data-hygiene-scan-all]', '[data-hygiene-scan-one]',
    '[data-pivot-ip]', '[data-global-ban-ip]',
    '[data-auto-tool]', '[data-open-rule-modal]', '[data-rule-create-submit]', '[data-rule-toggle]', '[data-rule-delete]',
    '[data-mitre-jump]',
  ].join(',');

  async function onClick(event) {
    if (disposed) return;
    const el = event.target.closest(SECURITY_SELECTOR) || event.target.closest(CLICKABLE_SELECTOR);
    if (!el || !container.contains(el)) return;
    const d = el.dataset;
    if (d.sv) {
      event.stopPropagation?.();
      await onStudioAction(d,el);
      return;
    }

    if (d.winAction || d.nodeProtect) {
      if (ctx.readOnly) return;
      const id = Number(d.nodeProtect || d.hostId);
      const target = d.nodeProtect ? nodes.find(n => n.server_id === id) : windows.find(h => h.id === id);
      const action = d.nodeProtect ? 'protect' : d.winAction;
      if (!target || (!d.nodeProtect && !Object.hasOwn(winActions,action))) return;
      const text = {
        protect:'Права каталога и скрипта Сирены станут 700, файла настроек, метаданных и журнала событий — 600. Доступ останется только у root.',
        audit:'Агент повторно проверит параметры защиты.',
        signatures:'Defender загрузит обновления сигнатур.',
        quick:'Defender проверит основные области системы. Обработка угроз зависит от политик Windows.',
        full:'Полное сканирование может занять несколько часов и увеличить нагрузку на диски и процессор. Обработка угроз зависит от политик Windows.',
      };
      if (!await ctx.confirm?.({title:d.nodeProtect ? 'Ограничить доступ к файлам Сирены?' : winActions[action]+'?',
        message:target.name+' · '+text[action],confirmLabel:'Подтвердить',danger:action==='full'})) return;
      await withBusy((d.nodeProtect ? 'node-' : 'windows-')+id,async()=>{
        await apiPost(ctx,d.nodeProtect ? '/nodes/'+id+'/protect' : '/windows/'+id+'/response',{action,confirm:true});
        toast(d.nodeProtect ? 'Права проверены. Повторите аудит для обновления оценки.' : 'Задание передано в очередь агента','success');
        await loadSection(true);
      });
      return;
    }
    if (d.winSave || d.winOff) {
      const id = Number(d.winSave || d.winOff);
      const host = windows.find(h => h.id === id);
      if (!host || ctx.readOnly) return;
      const draft = d.winOff ? host : windowsDraft.get(id) || host;
      const threshold = Number(draft.threshold);
      if (!Number.isInteger(threshold) || threshold < 1 || threshold > 1000) return toast('Порог от 1 до 1000','error');
      await withBusy('windows-'+id,async () => {
        await apiFetch(ctx,'/windows/'+id,{method:'PUT',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({enabled:!!d.winSave,threshold,expectedRdp:draft.expectedRdp})});
        windowsDraft.delete(id);
        toast('Настройки Windows сохранены','success');
        await loadSection(true);
      });
      return;
    }
    if (d.priority) { security.priority = d.priority === '0' ? '' : d.priority; render(); return; }
    if (d.reportPrint !== undefined) { printSecurityReport(); return; }
    if (d.auditSave) { await saveAuditPolicy(Number(d.auditSave)); return; }
    if (d.securityPage) { security.page += Number(d.securityPage); render(); return; }
    if (d.securityReport) { security.report = d.securityReport; render(); return; }
    if (d.securityKind || d.securityNode) {
      if (d.securityKind) security.kind = d.securityKind;
      if (d.securityNode) security.node = d.securityNode;
      await loadSection(true);
      if (d.securityNode) container.querySelector('[data-timeline]')?.scrollIntoView?.({ block: 'nearest' });
      return;
    }
    if (d.reportSave || d.reportStop) { await changeReport(d.reportSave || d.reportStop, !!d.reportSave); return; }
    if (d.autoTool) {
      await automationTool(d.autoTool);
      return;
    }
    if (d.blockTool) {
      await blockTool(d.blockTool);
      return;
    }
    if (d.modalClose !== undefined || el.hasAttribute('data-modal-close') || el.hasAttribute('data-close-modal')) {
      closeAllModals();
      render();
      return;
    }

    if (d.nav === 'events' && section === 'overview') { openEventsWithFilter({}); return; }
    if (d.nav) { navigate(d.nav); return; }
    if (el.hasAttribute('data-refresh')) { void loadSection(); return; }
    if (el.hasAttribute('data-toggle-autorefresh')) {
      autoRefresh = !autoRefresh;
      render();
      return;
    }

    if (d.threatCountry) {
      selectThreatCountry(d.threatCountry === analyticsState.country ? '' : d.threatCountry);
      return;
    }
    if (d.heatCell) {
      analyticsState.hour = d.heatCell;
      const previous = container.querySelector('[data-heat-cell][tabindex="0"]');
      if (previous) previous.tabIndex = -1;
      el.tabIndex = 0;
      const label = container.querySelector('[data-heat-label]');
      if (label) label.textContent = el.title;
      return;
    }
    if (d.analyticsDays) {
      if (analyticsState.fetching) return;
      const nextDays = num(d.analyticsDays);
      if (![1, 7, 30].includes(nextDays)) return;
      if (nextDays !== analyticsState.days) {
        analyticsState.days = nextDays;
        analyticsState.country = '';
        analyticsState.hour = '';
        mitreMatrix = [];
        analyticsState.data = null;
        analyticsState.loaded = false;
        analyticsState.error = '';
        if (section==='overview') void overviewAnalysis();
        else void loadSection();
      }
      return;
    }
    if (d.analyticsSource) {
      event.stopPropagation();
      openEventsWithFilter({ src_ip: d.analyticsSource }, true);
      return;
    }

    // События: фильтры и постраничность
    if (el.hasAttribute('data-events-prev')) {
      readFilterInputs();
      eventsState.filter.offset = Math.max(0, eventsState.filter.offset - PAGE_SIZE);
      void loadSection();
      return;
    }
    if (el.hasAttribute('data-events-next')) {
      readFilterInputs();
      eventsState.filter.offset += PAGE_SIZE;
      void loadSection();
      return;
    }
    if (el.hasAttribute('data-events-reset') || el.hasAttribute('data-events-clear-alert')) {
      pendingEventsFilter = null;
      eventsState.filter = { ...EMPTY_EVENTS_FILTER };
      render();
      void loadSection();
      return;
    }
    if (d.export) { void exportEvents(d.export); return; }
    if (d.eventOpen) {
      const ev = eventsState.events.find((item) => Number(item.id) === Number(d.eventOpen));
      if (ev) {
        modals.event = ev;
        render();
      }
      return;
    }
    if (d.filterIp) {
      event.stopPropagation();
      openEventsWithFilter({ src_ip: d.filterIp });
      return;
    }
    if (d.filterCategory) {
      openEventsWithFilter({ category: d.filterCategory });
      return;
    }

    // Инциденты
    if (d.alertsPrev !== undefined || el.hasAttribute('data-alerts-prev')) {
      alertsState.filter.offset = Math.max(0, alertsState.filter.offset - PAGE_SIZE);
      selectedAlerts.clear();
      void loadSection();
      return;
    }
    if (el.hasAttribute('data-alerts-next')) {
      alertsState.filter.offset += PAGE_SIZE;
      selectedAlerts.clear();
      void loadSection();
      return;
    }
    if (d.alertAck) {
      await withBusy(`alert-${d.alertAck}`, async () => {
        await apiPatch(ctx, `/alerts/${d.alertAck}`, { status: 'ack' });
        toast('Инцидент переведён в работу', 'success');
        await loadAlerts();
      });
      return;
    }
    if (d.alertResolve) {
      await withBusy(`alert-${d.alertResolve}`, async () => {
        await apiPatch(ctx, `/alerts/${d.alertResolve}`, { status: 'resolved' });
        toast('Инцидент отмечен как решённый', 'success');
        await loadAlerts();
      });
      return;
    }
    if (d.alertReopen) {
      await withBusy(`alert-${d.alertReopen}`, async () => {
        await apiPatch(ctx, `/alerts/${d.alertReopen}`, { status: 'open' });
        toast('Инцидент переоткрыт', 'success');
        await loadAlerts();
      });
      return;
    }
    if (el.hasAttribute('data-alerts-close-found')) {
      const filter = alertFilterPayload();
      const stats = closeWarningStats(filter.rule_id ? { rule_id: filter.rule_id } : null);
      openCloseAlerts({
        title: 'Закрыть найденные инциденты',
        count: alertsState.closable,
        critical: stats.critical,
        compromise: stats.compromise,
        filter,
      });
      return;
    }
    if (el.hasAttribute('data-alerts-clear-rule')) {
      alertsState.filter.rule_id = '';
      alertsState.filter.offset = 0;
      selectedAlerts.clear();
      void loadSection();
      return;
    }
    if (d.groupShow) {
      alertsState.filter.rule_id = d.groupShow;
      alertsState.filter.offset = 0;
      selectedAlerts.clear();
      void loadSection();
      return;
    }
    if (d.groupClose) {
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
      return;
    }
    if (d.groupExclude) {
      const group = alertsState.groups.find((g) => g.rule_id === d.groupExclude);
      modals.exclusion = {
        name: `Исключить: ${String(group?.label || d.groupExclude).slice(0, 80)}`,
        action: 'suppress_alerts',
        server_id: alertsState.filter.server_id || '', rule_id: d.groupExclude, category: '', event_type: '',
        src_ip: '', username: '', process_name: '', cmdline_contains: '', file_path_contains: '', title_contains: '',
      };
      render();
      return;
    }
    if (d.alertsSelectPage !== undefined && el.hasAttribute('data-alerts-select-page')) {
      const select = d.alertsSelectPage === '1';
      for (const a of alertsState.alerts) {
        if (ALERT_CLOSED.has(String(a.status))) continue;
        if (select) selectedAlerts.add(Number(a.id)); else selectedAlerts.delete(Number(a.id));
      }
      render();
      return;
    }
    if (el.hasAttribute('data-ca-submit') && modals.closeAlerts) {
      const m = modals.closeAlerts;
      const status = String(container.querySelector('[data-ca="status"]')?.value || 'resolved');
      const note = String(container.querySelector('[data-ca="note"]')?.value || '').trim();
      await withBusy('close-alerts', async () => {
        const body = { status };
        if (note) body.note = note;
        if (m.ids) body.ids = m.ids; else body.filter = m.filter;
        const res = await apiPost(ctx, '/alerts/bulk-status', body);
        modals.closeAlerts = null;
        selectedAlerts.clear();
        toast(`Закрыто инцидентов: ${fmtNum(res?.updated)}`, 'success');
        await loadAlerts();
      });
      return;
    }

    // Массовое реагирование на переборы SSH
    if (d.alertRespond) {
      void openMassRespond({ ids: [Number(d.alertRespond)] });
      return;
    }
    if (el.hasAttribute('data-respond-selected')) {
      if (!selectedAlerts.size) return;
      const eligible = alertsState.alerts
        .filter((a) => selectedAlerts.has(Number(a.id)) && a.rule_id === 'ssh_bruteforce' && a.src_ip && isLinux(a) && !ALERT_CLOSED.has(String(a.status)))
        .map((a) => Number(a.id));
      if (!eligible.length) {
        toast('Среди выбранных нет открытых инцидентов перебора SSH с адресом', 'info');
        return;
      }
      void openMassRespond({ ids: eligible });
      return;
    }
    if (el.hasAttribute('data-respond-all-ssh')) {
      void openMassRespond({ all_open: true });
      return;
    }
    if (el.hasAttribute('data-bulk-resolve-selected')) {
      if (!selectedAlerts.size) return;
      const chosen = alertsState.alerts.filter((a) => selectedAlerts.has(Number(a.id)));
      openCloseAlerts({
        title: 'Закрыть выбранные инциденты',
        count: selectedAlerts.size,
        critical: chosen.filter((a) => a.severity === 'critical').length,
        compromise: chosen.filter((a) => a.rule_id === 'ssh_compromise_suspected').length,
        ids: [...selectedAlerts],
      });
      return;
    }
    if (el.hasAttribute('data-alerts-clear-selection')) {
      selectedAlerts.clear();
      render();
      return;
    }
    if (d.mrDuration !== undefined) {
      if (modals.mass) {
        modals.mass.form.duration = num(d.mrDuration, 1440);
        render();
      }
      return;
    }
    if (el.hasAttribute('data-mr-submit')) {
      if (!modals.mass) return;
      void runMassSteps();
      return;
    }
    if (el.hasAttribute('data-mr-retry')) {
      if (!modals.mass) return;
      void runMassSteps(true);
      return;
    }
    if (el.hasAttribute('data-mr-show-review')) {
      closeAllModals();
      alertsState.filter.status = 'open';
      alertsState.filter.offset = 0;
      navigate('alerts');
      void loadSection();
      return;
    }
    if (d.alertEvents) {
      event.stopPropagation();
      const aid = Number(d.alertEvents);
      const alert = alertsState.alerts.find((x) => Number(x.id) === aid)
        || (modals.caseDetail?.data?.alert && Number(modals.caseDetail.data.alert.id) === aid ? modals.caseDetail.data.alert : null)
        || (Array.isArray(overview?.recent_alerts) ? overview.recent_alerts.find((x) => Number(x.id) === aid) : null);
      const label = alert ? String(alert.title || '') : '';
      closeAllModals();
      openEventsWithFilter({
        alert_id: String(aid),
        alert_label: label,
        linked: d.linked || '',
      });
      return;
    }

    // Блокировки
    if (d.blockIp) {
      event.stopPropagation();
      modals.blockIp = {
        ip: d.blockIp,
        serverId: d.blockServer ? Number(d.blockServer) : null,
        allNodes: !d.blockServer,
        reason: '',
      };
      render();
      return;
    }
    if (el.hasAttribute('data-bm-submit')) {
      const target = container.querySelector('[data-bm="target"]');
      const duration = container.querySelector('[data-bm="duration"]');
      const reason = container.querySelector('[data-bm="reason"]');
      const targetVal = target ? String(target.value) : '';
      const durationMin = duration ? num(duration.value, 1440) : 1440;
      const m = modals.blockIp;
      if (!m) return;
      await withBusy('block-ip', async () => {
        await doBlockIp(m.ip, targetVal ? Number(targetVal) : null, !targetVal, reason?.value || '', durationMin);
        modals.blockIp = null;
        if (['response', 'alerts', 'overview'].includes(section)) await loadSection(true);
      });
      return;
    }
    if (d.unblockIp) {
      await withBusy(`unblock-${d.unblockIp}-${d.unblockServer}`, async () => {
        await doUnblockIp(d.unblockIp, d.unblockServer);
        if (section === 'response' || section === 'alerts') await loadSection(true);
      });
      return;
    }
    if (d.killSsh) {
      const ok = await ctx.confirm?.({
        title: 'Сбросить SSH-сессии',
        message: `На ноде ${nodeName(d.killServer)} будут принудительно завершены SSH-сессии с IP ${d.killSsh}. Продолжить?`,
        confirmLabel: 'Сбросить сессии',
        danger: true,
      });
      if (!ok) return;
      await withBusy('kill-ssh', async () => {
        await apiPost(ctx, '/response/kill-ssh', { server_id: Number(d.killServer), src_ip: d.killSsh });
        toast(`SSH-сессии ${d.killSsh} завершены`, 'success');
      });
      return;
    }
    if (d.killPid) {
      const ok = await ctx.confirm?.({
        title: 'Завершить процесс',
        message: `Процесс PID ${d.killPid} на ноде ${nodeName(d.killServer)} будет принудительно завершён (SIGKILL). Продолжить?`,
        confirmLabel: 'Убить процесс',
        danger: true,
      });
      if (!ok) return;
      await withBusy('kill-pid', async () => {
        await apiPost(ctx, '/response/kill-pid', { server_id: Number(d.killServer), pid: Number(d.killPid) });
        toast(`Процесс ${d.killPid} завершён`, 'success');
      });
      return;
    }
    if (el.hasAttribute('data-quick-block')) {
      const ip = String(container.querySelector('[data-qb="ip"]')?.value || '').trim();
      const serverVal = String(container.querySelector('[data-qb="server_id"]')?.value || '');
      const duration = num(container.querySelector('[data-qb="duration"]')?.value, 1440);
      const reason = String(container.querySelector('[data-qb="reason"]')?.value || '').trim();
      if (!ip) {
        toast('Укажите IP-адрес для блокировки', 'error');
        return;
      }
      await withBusy('quick-block', async () => {
        await doBlockIp(ip, serverVal ? Number(serverVal) : null, !serverVal, reason, duration);
        await loadSection(true);
      });
      return;
    }

    // Ноды
    if (d.nodeInstall) {
      const node = nodes.find((n) => Number(n.server_id) === Number(d.nodeInstall));
      modals.install = {
        serverId: Number(d.nodeInstall),
        name: node?.name || node?.host || `#${d.nodeInstall}`,
        reinstall: Boolean(node?.installed),
        modules: node?.modules && typeof node.modules === 'object' ? {...node.modules} : moduleChecks(STARTER),
      };
      render();
      return;
    }
    if (d.imPreset && modals.install) {
      const chosen=COLLECTOR_PROFILES.find(([id])=>id===d.imPreset);
      if(chosen) {modals.install.modules=moduleChecks(chosen[2]);render();}
      return;
    }
    if (d.imSubmit) {
      const modObj = {};
      let selectedCount = 0;
      for (const input of container.querySelectorAll('[data-im-module]')) {
        const key = input.dataset.imModule;
        modObj[key] = Boolean(input.checked);
        if (input.checked) selectedCount++;
      }
      if (selectedCount === 0) {
        toast('Выберите хотя бы один модуль сбора', 'error');
        return;
      }
      await withBusy('install', async () => {
        await apiPost(ctx, `/nodes/${d.imSubmit}/install`, { modules: modObj });
        modals.install = null;
        toast('Агент установлен', 'success');
        ctx.onChanged?.();
        await loadSection(true);
      });
      return;
    }
    if (d.nodeSync) {
      await withBusy(`node-${d.nodeSync}`, async () => {
        const res = await apiPost(ctx, `/nodes/${d.nodeSync}/sync`);
        const pulled = num(res?.events_pulled ?? res?.pulled ?? res?.events);
        const newAlerts = num(res?.alerts_created ?? res?.new_alerts ?? res?.alerts);
        toast(`Синхронизация завершена: событий ${pulled}, новых инцидентов ${newAlerts}`, 'success');
        await loadSection(true);
      });
      return;
    }
    if (d.nodeLogs) {
      const node = nodes.find((n) => Number(n.server_id) === Number(d.nodeLogs));
      modals.logs = { nodeId: Number(d.nodeLogs), name: node?.name || node?.host || `#${d.nodeLogs}` };
      logsData = { loading: true, text: '', nodeId: Number(d.nodeLogs) };
      render();
      try {
        const data = await apiFetch(ctx, `/nodes/${d.nodeLogs}/logs?lines=120`);
        if (disposed) return;
        logsData = { loading: false, text: typeof data?.logs === 'string' ? data.logs : (Array.isArray(data?.logs) ? data.logs.join('\n') : ''), nodeId: Number(d.nodeLogs) };
      } catch (err) {
        if (!disposed) logsData = { loading: false, text: errText(err, 'Не удалось загрузить журнал'), nodeId: Number(d.nodeLogs) };
      }
      if (!disposed) render();
      return;
    }
    if (d.nodeRemove) {
      const node = nodes.find((n) => Number(n.server_id) === Number(d.nodeRemove));
      const ok = await ctx.confirm?.({
        title: 'Удалить агента',
        message: `Агент Сирены будет удалён с ноды «${node?.name || d.nodeRemove}»: сбор событий и активные блокировки агента прекратятся. Продолжить?`,
        confirmLabel: 'Удалить агента',
        danger: true,
      });
      if (!ok) return;
      await withBusy(`node-${d.nodeRemove}`, async () => {
        await apiPost(ctx, `/nodes/${d.nodeRemove}/remove`);
        toast('Агент удалён с ноды', 'success');
        ctx.onChanged?.();
        await loadSection(true);
      });
      return;
    }

    // Реагирование из инспектора событий
    if (d.evBlockNode) {
      modals.event = null;
      modals.blockIp = { ip: d.evBlockNode, serverId: Number(d.evServer), allNodes: false, reason: '' };
      render();
      return;
    }
    if (d.evBlockAll) {
      modals.event = null;
      modals.blockIp = { ip: d.evBlockAll, serverId: null, allNodes: true, reason: '' };
      render();
      return;
    }
    if (d.evKillSsh) {
      const ok = await ctx.confirm?.({
        title: 'Завершить SSH-сессии',
        message: `На ноде ${nodeName(d.evServer)} будут завершены все SSH-сессии с IP ${d.evKillSsh}. Продолжить?`,
        confirmLabel: 'Завершить сессии',
        danger: true,
      });
      if (!ok) return;
      await withBusy('ev-kill-ssh', async () => {
        await apiPost(ctx, '/response/kill-ssh', { server_id: Number(d.evServer), src_ip: d.evKillSsh });
        toast(`SSH-сессии ${d.evKillSsh} завершены`, 'success');
      });
      return;
    }
    if (d.evKillPid) {
      const ok = await ctx.confirm?.({
        title: 'Завершить процесс',
        message: `Процесс PID ${d.evKillPid} на ноде ${nodeName(d.evServer)} будет принудительно завершён (SIGKILL). Продолжить?`,
        confirmLabel: 'Завершить процесс',
        danger: true,
      });
      if (!ok) return;
      await withBusy('ev-kill-pid', async () => {
        await apiPost(ctx, '/response/kill-pid', { server_id: Number(d.evServer), pid: Number(d.evKillPid) });
        toast(`Процесс ${d.evKillPid} завершён`, 'success');
      });
      return;
    }
    if (d.evFilterIp) {
      modals.event = null;
      openEventsWithFilter({ src_ip: d.evFilterIp });
      return;
    }

    // Исключения
    if (d.alertExclude) {
      const a = alertsState.alerts.find((x) => Number(x.id) === Number(d.alertExclude));
      if (a) {
        modals.exclusion = {
          name: `Исключить: ${String(a.title || 'инцидент').slice(0, 80)}`,
          action: 'suppress_alerts',
          server_id: a.server_id || '',
          rule_id: a.rule_id || '',
          category: '',
          event_type: '',
          src_ip: a.src_ip || '',
          username: '',
          process_name: '',
          cmdline_contains: '',
          file_path_contains: '',
          title_contains: '',
          expires_days: '',
          preset: {
            ip: a.src_ip || '', rule_id: a.rule_id || '', server_id: a.server_id || '',
            username: a.username || '', process_name: a.process_name || '', title: a.title || '',
          },
        };
        if (!customRules.length) void loadRules().then(() => { if (!disposed && modals.exclusion) render(); });
        render();
      }
      return;
    }
    if (d.evExclude) {
      const ev = modals.event || eventsState.events.find((x) => Number(x.id) === Number(d.evExclude));
      if (ev) {
        modals.event = null;
        modals.exclusion = {
          name: `Исключить: ${String(ev.title || 'событие').slice(0, 80)}`,
          action: 'suppress_alerts',
          server_id: ev.server_id || '',
          rule_id: '',
          category: ev.category || '',
          event_type: ev.event_type || '',
          src_ip: ev.src_ip || '',
          username: ev.username || '',
          process_name: ev.process_name || '',
          cmdline_contains: ev.cmdline ? String(ev.cmdline).slice(0, 120) : '',
          file_path_contains: ev.file_path || '',
          title_contains: '',
        };
        render();
      }
      return;
    }
    if (el.hasAttribute('data-ex-new')) {
      modals.exclusion = { name: '', action: 'suppress_alerts', server_id: '', rule_id: '', category: '', event_type: '', src_ip: '', username: '', process_name: '', cmdline_contains: '', file_path_contains: '', title_contains: '', expires_days: '' };
      if (!customRules.length) void loadRules().then(() => { if (!disposed && modals.exclusion) render(); });
      render();
      return;
    }
    if (d.exEdit) {
      const ex = exclusions.find((x) => Number(x.id) === Number(d.exEdit));
      if (!ex) return;
      let expiresDays = '';
      if (ex.expires_at) {
        const left = Math.ceil((Date.parse(ex.expires_at) - Date.now()) / 86400000);
        expiresDays = left > 0 ? String(Math.min(365, left)) : '';
      }
      modals.exclusion = {
        id: Number(ex.id), name: ex.name || '', action: ex.action || 'suppress_alerts',
        server_id: ex.server_id || '', rule_id: ex.rule_id || '', category: ex.category || '',
        event_type: ex.event_type || '', src_ip: ex.src_ip || '', username: ex.username || '',
        process_name: ex.process_name || '', cmdline_contains: ex.cmdline_contains || '',
        file_path_contains: ex.file_path_contains || '', title_contains: ex.title_contains || '',
        expires_days: expiresDays, resolve_matching: false,
      };
      if (!customRules.length) void loadRules().then(() => { if (!disposed && modals.exclusion) render(); });
      render();
      return;
    }
    if (el.hasAttribute('data-exm-preview') && modals.exclusion) {
      Object.assign(modals.exclusion, readExclusionForm());
      await withBusy('ex-save', async () => {
        const form = readExclusionForm();
        const res = await apiPost(ctx, '/exclusions/preview', {
          action: form.action, server_id: form.server_id ? Number(form.server_id) : null,
          rule_id: form.rule_id || null, category: form.category || null, event_type: form.event_type || null,
          src_ip: form.src_ip || null, username: form.username || null, process_name: form.process_name || null,
          cmdline_contains: form.cmdline_contains || null, file_path_contains: form.file_path_contains || null,
          title_contains: form.title_contains || null,
        });
        if (modals.exclusion) modals.exclusion.preview = res;
      });
      return;
    }
    if (d.exmPreset && modals.exclusion) {
      Object.assign(modals.exclusion, readExclusionForm());
      const pre = modals.exclusion.preset || {};
      const m = modals.exclusion;
      if (d.exmPreset === 'ip') {
        Object.assign(m, { src_ip: pre.ip || '', server_id: '', rule_id: '', category: '', event_type: '', username: '', process_name: '', cmdline_contains: '', file_path_contains: '', title_contains: '' });
      } else if (d.exmPreset === 'subnet') {
        Object.assign(m, { src_ip: exclusionSubnet(pre.ip), server_id: '', rule_id: '', category: '', event_type: '', username: '', process_name: '', cmdline_contains: '', file_path_contains: '', title_contains: '' });
      } else if (d.exmPreset === 'rule_server') {
        Object.assign(m, { rule_id: pre.rule_id || '', server_id: pre.server_id || '', src_ip: '', category: '', event_type: '', username: '', process_name: '', cmdline_contains: '', file_path_contains: '', title_contains: '' });
      } else if (d.exmPreset === 'exact') {
        Object.assign(m, {
          rule_id: pre.rule_id || '', server_id: pre.server_id || '', src_ip: pre.ip || '',
          username: pre.username || '', process_name: pre.process_name || '', title_contains: pre.title || '',
        });
      }
      m.preview = null;
      render();
      return;
    }
    if (el.hasAttribute('data-exm-submit')) {
      const editing = modals.exclusion?.id ? Number(modals.exclusion.id) : null;
      const form = readExclusionForm();
      const expiry = String(form.expires_days || '');
      const body = {
        name: form.name || 'Правило исключения',
        action: form.action || 'suppress_alerts',
        server_id: form.server_id ? Number(form.server_id) : null,
        rule_id: form.rule_id || null,
        category: form.category || null,
        event_type: form.event_type || null,
        src_ip: form.src_ip || null,
        username: form.username || null,
        process_name: form.process_name || null,
        cmdline_contains: form.cmdline_contains || null,
        file_path_contains: form.file_path_contains || null,
        title_contains: form.title_contains || null,
        expires_days: expiry === '' ? null : Number(expiry),
      };
      const resolveMatching = Boolean(container.querySelector('[data-exm="resolve_matching"]')?.checked);
      body.resolve_matching = resolveMatching;
      await withBusy('ex-save', async () => {
        if (resolveMatching) {
          const preview = await apiPost(ctx, '/exclusions/preview', { ...body, name: body.name });
          const matches = num(preview?.matches);
          if (matches > 0) {
            const ok = await ctx.confirm?.({
              title: editing ? 'Сохранить исключение' : 'Добавить исключение',
              message: `Правило закроет открытых инцидентов: ${matches}${num(preview?.critical) ? `, среди них критических: ${num(preview.critical)}` : ''}. Продолжить?`,
              confirmLabel: 'Сохранить и закрыть',
              danger: false,
            });
            if (!ok) return;
          }
        }
        const res = editing
          ? await apiPatch(ctx, `/exclusions/${editing}`, body)
          : await apiPost(ctx, '/exclusions', body);
        modals.exclusion = null;
        const closed = num(res?.resolved_alerts);
        toast(closed > 0
          ? `Исключение сохранено, закрыто инцидентов: ${closed}`
          : editing ? 'Правило исключения обновлено' : 'Правило исключения добавлено', 'success');
        await loadExclusions();
        await loadSection(true);
      });
      return;
    }
    if (d.exToggle) {
      const nextEnabled = d.exEnabled === '1' ? false : true;
      await withBusy(`ex-${d.exToggle}`, async () => {
        await apiPatch(ctx, `/exclusions/${d.exToggle}`, { enabled: nextEnabled });
        toast(nextEnabled ? 'Правило включено' : 'Правило выключено', 'info');
        await loadExclusions();
      });
      return;
    }
    if (d.exDelete) {
      const ok = await ctx.confirm?.({ title: 'Удалить исключение', message: 'Удалить это правило исключения?', confirmLabel: 'Удалить', danger: true });
      if (!ok) return;
      await withBusy(`ex-${d.exDelete}`, async () => {
        await apiFetch(ctx, `/exclusions/${d.exDelete}`, { method: 'DELETE' });
        toast('Исключение удалено', 'info');
        await loadExclusions();
      });
      return;
    }

    // Настройки
    if (el.hasAttribute('data-settings-save')) {
      const read = (key) => container.querySelector(`[data-st="${key}"]`);
      const clampNum = (v, min, max) => Math.max(min, Math.min(max, num(v, min)));
      const whitelistRaw = String(read('allowlist_ips')?.value || '');
      const body = {
        poll_interval_sec: clampNum(read('poll_interval_sec')?.value, 10, 300),
        retention_days: clampNum(read('retention_days')?.value, 1, 90),
        max_events: Math.max(5000, num(read('max_events')?.value, 100000)),
        telegram_min_severity: String(read('telegram_min_severity')?.value || 'high'),
        ssh_bruteforce_threshold: clampNum(read('ssh_bruteforce_threshold')?.value, 3, 200),
        port_scan_threshold: clampNum(read('port_scan_threshold')?.value, 5, 500),
        ignore_panel_ssh: Boolean(read('ignore_panel_ssh')?.checked),
        fail2ban_autoclose: Boolean(read('fail2ban_autoclose')?.checked),
        allowlist_ips: whitelistRaw.split('\n').map((line) => line.trim()).filter(Boolean),
      };
      await withBusy('settings-save', async () => {
        const saved = await apiFetch(ctx, '/settings', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        settings = saved && typeof saved === 'object' ? saved : { ...(settings || {}), ...body };
        if (saved?.failed_nodes?.length) {
          toast(`Настройки сохранены в панели, но не применены на нодах: ${saved.failed_nodes.join(', ')}. Повторите сохранение.`, 'error');
        } else {
          toast('Настройки сохранены', 'success');
        }
      });
      return;
    }
    // ---- Расследования, Порты, Fail2ban, Гигиена, IP Pivot, Правила (v1.4.0) ----

    if (d.mitreJump) {
      openEventsWithFilter({ q: d.mitreJump }, true);
      return;
    }
    if (d.pivotIp) {
      event.stopPropagation();
      if (isAdmin() && (!modals.caseDetail || isLinux(modals.caseDetail.data?.alert))) void openIpPivot(d.pivotIp);
      else openEntity('ip',d.pivotIp,modals.caseDetail?.id);
      return;
    }
    if (d.globalBanIp) {
      const ip = d.globalBanIp;
      const ok = await ctx.confirm?.({
        title: `Заблокировать ${ip} на всех нодах?`,
        message: 'IP будет добавлен в фаервол на всех нодах с установленным агентом Сирены (кроме защищённых и адреса панели).',
        confirmLabel: 'Заблокировать везде',
        danger: true,
      });
      if (!ok) return;
      await withBusy('global-ban', async () => {
        const res = await apiPost(ctx, '/response/block-ip-global', { ip, ttl_minutes: 1440 });
        toast(`Глобальный бан ${ip}: нод заблокировано ${num(res?.blocked?.length)}, ошибок ${num(res?.failed?.length)}`, res?.failed?.length ? 'warning' : 'success');
        if (modals.pivot?.ip === ip) await openIpPivot(ip);
        if (modals.caseDetail?.id) await openCaseDetail(modals.caseDetail.id);
      });
      return;
    }

    // Карточка расследования
    if (d.openCase) {
      void openCaseDetail(num(d.openCase));
      return;
    }
    if (d.caseTab && modals.caseDetail) {
      modals.caseDetail.tab = d.caseTab;
      render();
      return;
    }
    if (el.hasAttribute('data-open-new-case')) {
      closeAllModals();
      modals.newCase = { server_id: nodes[0]?.server_id || '', title: '', severity: 'medium', src_ip: '', description: '', hypothesis: '', tags: '', event_ids: [] };
      render();
      return;
    }
    if (d.evToCase) {
      const ev = modals.event;
      if (!isLinux(ev)) return;
      const evId = num(d.evToCase);
      closeAllModals();
      modals.newCase = {
        server_id: ev?.server_id || nodes[0]?.server_id || '',
        title: ev?.title ? `Расследование: ${ev.title}` : `Расследование события #${evId}`,
        severity: ev?.severity || 'medium',
        src_ip: ev?.src_ip || '',
        description: ev?.summary || '',
        hypothesis: '',
        tags: ev?.category || '',
        event_ids: [evId],
      };
      render();
      return;
    }
    if (d.portToCase) {
      const sid = num(d.portToCase);
      const proto = String(d.portProto || 'tcp').toUpperCase();
      const port = num(d.portNum);
      const proc = d.portProc || '';
      const pid = num(d.portPid);
      closeAllModals();
      modals.newCase = {
        server_id: sid,
        title: `Проверка порта ${proto}/${port}${proc ? ` (${proc})` : ''}`,
        severity: 'high',
        src_ip: '',
        description: `Обнаружен слушающий порт ${proto}/${port} на ноде ${nodeName(sid)}${proc ? `, процесс ${proc}` : ''}${pid > 1 ? ` (PID ${pid})` : ''}.`,
        hypothesis: '',
        tags: 'ports',
        process_name: proc,
        pid: pid > 1 ? pid : undefined,
        event_ids: [],
      };
      render();
      return;
    }
    if (el.hasAttribute('data-create-case-submit') && modals.newCase) {
      const q = (k) => container.querySelector(`[data-nc="${k}"]`)?.value ?? '';
      const title = String(q('title')).trim();
      const server_id = num(q('server_id'));
      if (!title || !server_id) { toast('Укажите заголовок и ноду', 'error'); return; }
      const tags = String(q('tags')).split(',').map((t) => t.trim()).filter(Boolean);
      const payload = {
        server_id,
        title,
        severity: String(q('severity') || 'medium'),
        src_ip: String(q('src_ip')).trim() || undefined,
        description: String(q('description')).trim(),
        hypothesis: String(q('hypothesis')).trim(),
        tags,
        process_name: modals.newCase.process_name,
        pid: modals.newCase.pid,
        event_ids: modals.newCase.event_ids || [],
      };
      Object.assign(modals.newCase,{...payload,tags:tags.join(', ')});
      const draft = modals.newCase;
      await withBusy('create-case', async () => {
        const res = await apiPost(ctx, '/alerts', payload);
        toast('Расследование создано', 'success');
        if (section === 'alerts') await loadAlerts();
        if (disposed || modals.newCase!==draft) return;
        if (res?.alert?.id) await openCaseDetail(res.alert.id);
        else { closeAllModals(); render(); }
      });
      return;
    }
    if (d.caseSave && modals.caseDetail) {
      const id = num(d.caseSave);
      const q = (k) => container.querySelector(`[data-ce="${k}"]`)?.value ?? '';
      const tags = String(q('tags')).split(',').map((t) => t.trim()).filter(Boolean);
      const card = modals.caseDetail;
      const patch = {
        title: String(q('title')).trim(),
        status: String(q('status')),
        severity: String(q('severity')),
        hypothesis: String(q('hypothesis')),
        resolution_note: String(q('resolution_note')),
        tags,
      };
      await withBusy('case-save', async () => {
        const updated = await apiPatch(ctx, `/alerts/${id}`,patch);
        if (disposed || modals.caseDetail!==card) return;
        toast('Карточка расследования сохранена', 'success');
        // Заметка и результаты подбора событий принадлежат открытому делу.
        // Сохраняем их при обновлении хронологии после правки карточки.
        const original = card.data;
        original.alert = {...original.alert,...patch,...updated?.alert};
        card.draft = {};
        card.tab = 'timeline';
        const fresh = await apiFetch(ctx,`/alerts/${id}`).catch(()=>null);
        if (disposed || modals.caseDetail!==card) return;
        if (fresh?.alert && card.data===original) card.data = fresh;
        if (section==='alerts') await loadAlerts();
      });
      return;
    }
    if (d.caseAddNote && modals.caseDetail) {
      const id = num(d.caseAddNote);
      const title = String(container.querySelector('[data-cn="title"]')?.value || '').trim();
      const content = String(container.querySelector('[data-cn="content"]')?.value || '').trim();
      if (!content) { toast('Введите текст заметки', 'error'); return; }
      await withBusy('case-note', async () => {
        const res = await apiPost(ctx, `/alerts/${id}/notes`, { title, content });
        if (modals.caseDetail?.id === id) {
          modals.caseDetail.data = res;
          modals.caseDetail.noteContent = ''; modals.caseDetail.noteTitle = '';
          modals.caseDetail.traceId = null; modals.caseDetail.tracePage = null;
          render();
        }
        toast('Заметка добавлена', 'success');
      });
      return;
    }
    if (d.caseTriage && modals.caseDetail && isAdmin() && isLinux(modals.caseDetail.data?.alert)) {
      const id = num(d.caseTriage);
      await withBusy('case-triage', async () => {
        const res = await apiPost(ctx, `/alerts/${id}/triage`, {});
        if (modals.caseDetail?.id === id) {
          modals.caseDetail.data = res;
          render();
        }
        toast('Снапшот Triage собран и прикреплён к хронологии', 'success');
      });
      return;
    }
    if ((d.caseEvFind || d.caseEvPreset) && modals.caseDetail?.data?.alert) {
      const current = modals.caseDetail;
      const a = current.data.alert;
      current.searchQ = String(container.querySelector('[data-case-ev-search]')?.value || '').trim();
      current.searchCategory = String(container.querySelector('[data-case-ev-cat]')?.value || '').trim();
      await withBusy('case-ev-search', async () => {
        const p = new URLSearchParams({limit:'50'});
        if (!isAdmin()) p.set('case_id',String(a.id));
        if (current.searchCategory) p.set('category',current.searchCategory);
        if (current.searchQ && !d.caseEvPreset) p.set('q',current.searchQ);
        if (d.caseEvPreset === 'ip' && a.src_ip) p.set('src_ip',a.src_ip);
        if (d.caseEvPreset === 'window' || d.caseEvPreset === 'node') p.set('server_id',String(a.server_id));
        if (d.caseEvPreset === 'window') {
          const baseMs = Date.parse(current.data.evidence?.last_ts || a.last_seen_at || a.first_seen_at || '') || Date.now();
          p.set('from', new Date(baseMs - 3600 * 1000).toISOString());
          p.set('to', new Date(baseMs + 3600 * 1000).toISOString());
        }
        const res = await apiFetch(ctx, `/events?${p.toString()}`);
        if (modals.caseDetail!==current) return;
        const linkedSet = new Set(list(current.data.events).map(e=>Number(e.id)));
        current.searchDone = true;
        current.searchResults = list(res?.events).filter(e=>isEvidence(e) && !linkedSet.has(Number(e.id)) && !list(e.alert_ids).includes(a.id));
        current.searchTruncated = num(res?.total)>50;
      });
      return;
    }
    if (d.caseEvReset && modals.caseDetail) {
      modals.caseDetail.selectedEventIds.clear();
      modals.caseDetail.searchQ = '';
      modals.caseDetail.searchCategory = '';
      modals.caseDetail.searchDone = false;
      modals.caseDetail.searchResults = [];
      render();
      return;
    }
    if (d.caseLinkSelected && modals.caseDetail) {
      const id = num(d.caseLinkSelected);
      const ids = [...modals.caseDetail.selectedEventIds];
      if (!ids.length) return;
      await withBusy('case-link', async () => {
        const res = await apiPost(ctx, `/alerts/${id}/events`, { event_ids: ids });
        if (modals.caseDetail?.id === id) {
          modals.caseDetail.data = res;
          modals.caseDetail.selectedEventIds = new Set();
          modals.caseDetail.searchResults = [];
          render();
        }
        toast(`Привязано событий: ${num(res?.linked, ids.length)}`, 'success');
      });
      return;
    }
    if (d.caseUnlinkEv && modals.caseDetail) {
      const evId = num(d.caseUnlinkEv);
      const caseId = num(d.caseId);
      await withBusy(`case-unlink-${evId}`, async () => {
        const res = await apiFetch(ctx, `/alerts/${caseId}/events/${evId}`, { method: 'DELETE' });
        if (modals.caseDetail?.id === caseId) {
          modals.caseDetail.data = res;
        }
        toast('Событие отвязано', 'success');
      });
      return;
    }
    if (d.caseExport) {
      const id = num(d.caseExport);
      const fmt = d.caseExportFmt === 'json' ? 'json' : 'md';
      try {
        const data = modals.caseDetail?.data || await apiFetch(ctx, `/alerts/${id}`);
        if (fmt === 'json') {
          downloadBlob(`sirena-case-${id}.json`, JSON.stringify(data, null, 2), 'application/json;charset=utf-8');
        } else {
          const md = caseMarkdown(data);
          downloadBlob(`sirena-case-${id}.md`, md, 'text/markdown;charset=utf-8');
        }
      } catch (err) {
        toast(errText(err, 'Не удалось выгрузить отчёт'), 'error');
      }
      return;
    }

    // Порты нод
    if (el.hasAttribute('data-ports-apply')) {
      portsState.filter.server_id = String(container.querySelector('[data-pf="server_id"]')?.value || '');
      portsState.filter.protocol = String(container.querySelector('[data-pf="protocol"]')?.value || '');
      portsState.filter.classification = String(container.querySelector('[data-pf="classification"]')?.value || '');
      portsState.filter.q = String(container.querySelector('[data-pf="q"]')?.value || '').trim();
      void loadSection();
      return;
    }
    if (el.hasAttribute('data-ports-scan-all')) {
      await withBusy('ports-scan', async () => {
        const res = await apiPost(ctx, '/ports/scan', {});
        toast(`Просканировано нод: ${num(res?.scanned)}${res?.errors?.length ? `, ошибок: ${res.errors.length}` : ''}`, res?.errors?.length ? 'warning' : 'success');
        await loadPorts();
        render();
      });
      return;
    }
    if (d.nodePorts) {
      const sid = num(d.nodePorts);
      await withBusy(`node-${sid}`, async () => {
        await apiPost(ctx, `/nodes/${sid}/ports/scan`, {});
        portsState.filter = { server_id: String(sid), protocol: '', classification: '', q: '' };
        navigate('ports');
      });
      return;
    }
    if (d.portBaselineOpen) {
      closeAllModals();
      modals.baseline = {
        server_id: num(d.portBaselineOpen),
        protocol: d.portProto || 'tcp',
        port: num(d.portNum),
        process_name: d.portProc || '',
      };
      render();
      return;
    }
    if (el.hasAttribute('data-port-baseline-submit') && modals.baseline) {
      const comment = String(container.querySelector('[data-bl-comment]')?.value || '').trim();
      const payload = { ...modals.baseline, comment };
      await withBusy('port-baseline', async () => {
        await apiPost(ctx, '/ports/baseline', payload);
        closeAllModals();
        toast('Порт добавлен в baseline', 'success');
        await loadPorts();
      });
      return;
    }
    if (d.portUnbaseline) {
      await withBusy(`port-unbaseline-${d.portUnbaseline}`, async () => {
        await apiFetch(ctx, `/ports/baseline/${num(d.portUnbaseline)}`, { method: 'DELETE' });
        toast('Одобрение порта снято', 'success');
        await loadPorts();
      });
      return;
    }

    // Fail2ban
    if (d.nodeFail2ban) {
      const sid = num(d.nodeFail2ban);
      const n = nodes.find((x) => Number(x.server_id) === sid);
      const f = fail2banNodes.find((x) => Number(x.server_id) === sid) || null;
      closeAllModals();
      modals.fail2ban = { server_id: sid, name: n?.name || nodeName(sid), node: f };
      render();
      return;
    }
    if (d.f2bRefresh) {
      const sid = num(d.f2bRefresh);
      await withBusy(`f2b-${sid}`, async () => {
        const res = await apiPost(ctx, `/nodes/${sid}/fail2ban/refresh`, {});
        if (modals.fail2ban?.server_id === sid) modals.fail2ban.node = res.fail2ban;
        const list = await apiFetch(ctx, '/fail2ban').catch(() => null);
        if (list?.nodes) fail2banNodes = list.nodes;
        if (list?.totals) fail2banTotals = list.totals;
        toast('Статус Fail2ban обновлён', 'success');
        render();
      });
      return;
    }
    if (d.f2bApply) {
      const sid = num(d.f2bApply);
      const q = (k) => container.querySelector(`[data-f2b="${k}"]`);
      const payload = {
        bantime: num(q('bantime')?.value, 3600),
        findtime: num(q('findtime')?.value, 600),
        maxretry: num(q('maxretry')?.value, 5),
        sshd_enabled: Boolean(q('sshd_enabled')?.checked),
        bantime_increment: Boolean(q('bantime_increment')?.checked),
        recidive_enabled: Boolean(q('recidive_enabled')?.checked),
        nginx_enabled: Boolean(q('nginx_enabled')?.checked),
      };
      await withBusy(`f2b-${sid}`, async () => {
        const res = await apiPost(ctx, `/nodes/${sid}/fail2ban/configure`, payload);
        if (modals.fail2ban?.server_id === sid) modals.fail2ban.node = res.fail2ban;
        const list = await apiFetch(ctx, '/fail2ban').catch(() => null);
        if (list?.nodes) fail2banNodes = list.nodes;
        if (list?.totals) fail2banTotals = list.totals;
        toast('Fail2ban настроен и перезапущен', 'success');
        render();
      });
      return;
    }
    if (el.hasAttribute('data-f2b-check-all')) {
      if (fail2banView.checkAll || !fail2banNodes.length) return;
      const list = fail2banNodes.map((n) => Number(n.server_id));
      fail2banView.checkAll = { done: 0, total: list.length, errors: 0 };
      render();
      for (const sid of list) {
        try {
          await apiPost(ctx, `/nodes/${sid}/fail2ban/refresh`, {});
        } catch {
          fail2banView.checkAll.errors++;
        }
        if (disposed) return;
        fail2banView.checkAll.done++;
        render();
      }
      const failed = num(fail2banView.checkAll?.errors);
      fail2banView.checkAll = null;
      try {
        const data = await apiFetch(ctx, '/fail2ban');
        fail2banNodes = Array.isArray(data?.nodes) ? data.nodes : [];
        fail2banTotals = data?.totals || null;
      } catch { /* список обновится при следующей загрузке */ }
      if (!disposed) {
        toast(failed ? `Проверка Fail2ban завершена, ошибок: ${fmtNum(failed)}` : 'Проверка Fail2ban завершена', failed ? 'warning' : 'success');
        render();
      }
      return;
    }
    if (d.f2bUnban) {
      const sid = num(d.f2bServer);
      const ok = await ctx.confirm?.({
        title: 'Разблокировать адрес?',
        message: `${d.f2bUnban} будет разбанен в jail ${d.f2bJail} на ноде ${nodeName(sid)}.`,
        confirmLabel: 'Разблокировать',
        danger: false,
      });
      if (!ok) return;
      await withBusy(`f2b-${sid}`, async () => {
        const res = await apiPost(ctx, `/nodes/${sid}/fail2ban/unban`, { jail: d.f2bJail, ip: d.f2bUnban });
        if (modals.fail2ban?.server_id === sid) modals.fail2ban.node = res.fail2ban;
        toast(`IP ${d.f2bUnban} разбанен в ${d.f2bJail}`, 'success');
        render();
      });
      return;
    }
    if (d.f2bRemove) {
      const sid = num(d.f2bRemove);
      const ok = await ctx.confirm?.({
        title: 'Удалить конфиг Fail2ban Сирены?',
        message: 'Файл /etc/fail2ban/jail.d/dementia-sirena.local будет удалён, а служба fail2ban перезагружена.',
        confirmLabel: 'Удалить конфиг',
        danger: true,
      });
      if (!ok) return;
      await withBusy(`f2b-${sid}`, async () => {
        const res = await apiPost(ctx, `/nodes/${sid}/fail2ban/remove`, { stop_service: false });
        if (modals.fail2ban?.server_id === sid) modals.fail2ban.node = res.fail2ban;
        toast('Конфиг Fail2ban Сирены удалён', 'success');
        render();
      });
      return;
    }

    // Аудит гигиены
    if (d.nodeHygiene) {
      const sid = num(d.nodeHygiene);
      if (section === 'security') {
        try {
          const list = await apiFetch(ctx, '/hygiene');
          if (disposed || hasOpenModal()) return;
          hygieneNodes = list.nodes || [];
        } catch (err) {
          toast(errText(err, 'Не удалось загрузить аудит'), 'error');
          return;
        }
      }
      const n = nodes.find((x) => Number(x.server_id) === sid);
      const h = hygieneNodes.find((x) => Number(x.server_id) === sid) || null;
      closeAllModals();
      modals.hygiene = { server_id: sid, name: n?.name || nodeName(sid), data: h };
      render();
      return;
    }
    if (d.hygieneScanOne) {
      const sid = num(d.hygieneScanOne);
      await withBusy(`hyg-${sid}`, async () => {
        const res = await apiPost(ctx, `/nodes/${sid}/hygiene/scan`, {});
        if (modals.hygiene?.server_id === sid) modals.hygiene.data = res;
        const list = await apiFetch(ctx, '/hygiene').catch(() => null);
        if (list?.nodes) hygieneNodes = list.nodes;
        if (section === 'security') await loadSection(true);
        toast(`Оценка гигиены: ${num(res?.score)}/${num(res?.max_score, 100)}`, 'success');
        render();
      });
      return;
    }
    if (el.hasAttribute('data-hygiene-scan-all')) {
      await withBusy('hygiene-all', async () => {
        const res = await apiPost(ctx, '/hygiene/scan', {});
        const list = await apiFetch(ctx, '/hygiene').catch(() => null);
        if (list?.nodes) hygieneNodes = list.nodes;
        toast(`Проверено нод: ${num(res?.results?.length)}${res?.errors?.length ? `, ошибок: ${res.errors.length}` : ''}`, res?.errors?.length ? 'warning' : 'success');
        render();
      });
      return;
    }

    // Пользовательские правила корреляции
    if (el.hasAttribute('data-open-rule-modal')) {
      closeAllModals();
      modals.rule = {};
      render();
      return;
    }
    if (el.hasAttribute('data-rule-create-submit')) {
      const q = (k) => container.querySelector(`[data-rl="${k}"]`);
      const payload = {
        name: String(q('name')?.value || '').trim(),
        server_id: q('server_id')?.value ? num(q('server_id').value) : null,
        category: String(q('category')?.value || '') || null,
        event_type: String(q('event_type')?.value || '').trim() || null,
        match_text: String(q('match_text')?.value || '').trim(),
        severity: String(q('severity')?.value || 'medium'),
        threshold: num(q('threshold')?.value, 1),
        window_sec: num(q('window_sec')?.value, 300),
        notify_tg: Boolean(q('notify_tg')?.checked),
      };
      await withBusy('rule-create', async () => {
        await apiPost(ctx, '/rules', payload);
        closeAllModals();
        await loadRules();
        toast('Правило корреляции создано', 'success');
        render();
      });
      return;
    }
    if (d.ruleToggle) {
      const id = num(d.ruleToggle);
      const next = d.ruleEnabled !== '1';
      await withBusy(`rule-${id}`, async () => {
        await apiPatch(ctx, `/rules/${id}`, { enabled: next });
        await loadRules();
      });
      return;
    }
    if (d.ruleDelete) {
      const id = num(d.ruleDelete);
      const ok = await ctx.confirm?.({
        title: 'Удалить правило корреляции?',
        message: 'Пользовательское правило будет удалено и больше не будет создавать инциденты.',
        confirmLabel: 'Удалить',
        danger: true,
      });
      if (!ok) return;
      await withBusy(`rule-${id}`, async () => {
        await apiFetch(ctx, `/rules/${id}`, { method: 'DELETE' });
        await loadRules();
        toast('Правило удалено', 'success');
      });
      return;
    }
  }

  function onChange(event) {
    if (disposed) return;
    const el = event.target;
    if (!(el instanceof HTMLElement)) return;
    if (modals.install && MODULES.some(m=>m.key===el.dataset.imModule)) {
      modals.install.modules[el.dataset.imModule]=!!el.checked;
      for(const button of container.querySelectorAll('[data-im-preset]')) {
        const preset=COLLECTOR_PROFILES.find(([id])=>id===button.dataset.imPreset);
        const active=!!preset && MODULES.every(m=>(modals.install.modules[m.key]!==false)===preset[2].includes(m.key));
        button.setAttribute('aria-pressed',String(active));
        button.className=active ? BTN_PRIMARY:BTN;
      }
      return;
    }
    if (el.dataset.ce && modals.caseDetail) {
      modals.caseDetail.draft[el.dataset.ce==='tags'?'tagsText':el.dataset.ce] = el.value;
      return;
    }
    if (el.dataset.svFile) { void readStudioFile(el); return; }
    if (el.dataset.svField) { updateStudioField(el,true); return; }
    if (modals.hygiene && ['hours','drop_points'].includes(el.dataset.auditOption)) {
      modals.hygiene[el.dataset.auditOption] = Number(el.value);
      return;
    }
    if (el.dataset.timelineFilter !== undefined) { security.node = el.value; void loadSection(true); return; }
    if (el.dataset.reportHour) { security.hours[el.dataset.reportHour] = Number(el.value); return; }
    if (el.dataset.threatRegion !== undefined) {
      selectThreatCountry(el.value);
      return;
    }
    if (el.dataset.blockFilter && Object.hasOwn(blockFilters, el.dataset.blockFilter)) {
      blockFilters[el.dataset.blockFilter] = el.value;
      blockSelection.clear();
      void refreshBlockPage();
      return;
    }
    if (el.dataset.blockSelect && !ctx.readOnly) {
      const row = blockData.blocks.find(b => b.id === Number(el.dataset.blockSelect));
      if (!row) return;
      if (el.checked) blockSelection.set(row.id, row);
      else blockSelection.delete(row.id);
      updateBlockResults();
      container.querySelector(`[data-block-select="${row.id}"]`)?.focus({ preventScroll: true });
      return;
    }
    if (el.dataset?.f !== undefined && el.hasAttribute('data-f')) {
      const prevServerId = eventsState.filter.server_id;
      readFilterInputs();
      if (el.dataset.f === 'server_id' && eventsState.filter.alert_id && eventsState.filter.server_id !== prevServerId) {
        eventsState.filter.alert_id = '';
        eventsState.filter.alert_label = '';
        pendingEventsFilter = null;
        render();
      }
      eventsState.filter.offset = 0;
      void loadSection(true);
      return;
    }
    if (el.hasAttribute?.('data-af')) {
      const key = el.dataset.af;
      alertsState.filter[key] = String(el.value || '');
      alertsState.filter.offset = 0;
      selectedAlerts.clear();
      void loadSection(true);
      return;
    }
    if (el.hasAttribute?.('data-alert-select')) {
      const id = Number(el.dataset.alertSelect);
      if (el.checked) selectedAlerts.add(id); else selectedAlerts.delete(id);
      render();
      return;
    }
    if (el.hasAttribute?.('data-mr-scope')) {
      if (modals.mass && modals.mass.phase === 'form') {
        const allNodes = el.dataset.mrScope === 'all';
        if (modals.mass.form.allNodes !== allNodes) {
          modals.mass.form.allNodes = allNodes;
          void openMassRespond({ ...modals.mass.scope, all_nodes: allNodes });
        }
      }
      return;
    }
    if (el.hasAttribute?.('data-mr-resolve')) {
      if (modals.mass) modals.mass.form.resolve = Boolean(el.checked);
      return;
    }
    if (el.hasAttribute?.('data-case-pick-ev') && modals.caseDetail) {
      const eid = Number(el.dataset.casePickEv);
      if (el.checked && modals.caseDetail.selectedEventIds.size>=100) {el.checked=false; return toast('За один раз можно привязать до 100 событий.','error');}
      if (el.checked) modals.caseDetail.selectedEventIds.add(eid);
      else modals.caseDetail.selectedEventIds.delete(eid);
      render();
      return;
    }
    if (el.hasAttribute?.('data-pf') && el.tagName === 'SELECT') {
      portsState.filter[el.dataset.pf] = String(el.value || '');
      void loadSection(true);
      return;
    }
    if (el.hasAttribute?.('data-mr-resolve-existing')) {
      if (modals.mass) modals.mass.form.resolveExisting = Boolean(el.checked);
    }
  }

  function onInputDebounced(event) {
    if (disposed) return;
    const el = event.target;
    if (el.dataset?.ce && modals.caseDetail) {
      modals.caseDetail.draft[el.dataset.ce==='tags'?'tagsText':el.dataset.ce] = el.value;
      return;
    }
    if (el.dataset?.cn && modals.caseDetail) {
      modals.caseDetail[el.dataset.cn==='title'?'noteTitle':'noteContent'] = el.value;
      return;
    }
    if (el.dataset?.svField) { updateStudioField(el,false); return; }
    if (el.dataset?.winField) {
      const id = Number(el.dataset.winId);
      const draft = windowsDraft.get(id) || windows.find(h => h.id === id);
      windowsDraft.set(id,{...draft,[el.dataset.winField]:el.type === 'checkbox' ? el.checked : el.value});
      return;
    }
    if (el.dataset?.autoField && modals.automation) {
      modals.automation.preview = null;
      container.querySelector('[data-auto-preview]')?.remove();
      return;
    }
    if (el.hasAttribute?.('data-block-search')) {
      blockSearch = el.value;
      blockSelection.clear();
      blockPage = 0;
      blockRequest++;
      blockPending = true;
      updateBlockResults();
      clearTimeout(blockTimer);
      blockTimer = setTimeout(() => { void refreshBlockPage(); }, 250);
      return;
    }
    if (el.hasAttribute?.('data-afq')) {
      clearTimeout(onInputDebounced.timer);
      onInputDebounced.timer = setTimeout(() => {
        if (disposed) return;
        alertsState.filter.q = String(el.value || '').trim();
        alertsState.filter.offset = 0;
        selectedAlerts.clear();
        void loadSection(true);
      }, 500);
      return;
    }
    if (el.hasAttribute?.('data-f2b-search')) {
      fail2banView.q = String(el.value || '');
      clearTimeout(onInputDebounced.f2bTimer);
      onInputDebounced.f2bTimer = setTimeout(() => { if (!disposed) render(); }, 250);
      return;
    }
    if (!(el instanceof HTMLElement) || !el.hasAttribute?.('data-f')) return;
    if (el.tagName !== 'INPUT' || el.type === 'datetime-local') return;
    clearTimeout(onInputDebounced.timer);
    onInputDebounced.timer = setTimeout(() => {
      if (disposed) return;
      readFilterInputs();
      eventsState.filter.offset = 0;
      void loadSection(true);
    }, 500);
  }

  function onKeydown(event) {
    if (event.target?.dataset?.eventOpen && (event.key==='Enter'||event.key===' ') && container.contains(event.target)) {
      event.preventDefault();
      event.target.click();
      return;
    }
    if (event.target?.dataset?.svField && container.contains(event.target) && event.key === 'Enter') {
      const key = event.target.dataset.svField;
      const action = key === 'entity-q' ? 'entity-search' : key === 'query' && (event.ctrlKey || event.metaKey) ? 'hunt-run'
        : key === 'hunt-value' ? 'hunt-add' : key === 'hunt-name' ? 'hunt-save' : null;
      if (action) { event.preventDefault(); void onStudioAction({sv:action}); return; }
    }
    if (event.key === 'Tab' && hasOpenModal() && container.contains(event.target)) {
      const dialog = container.querySelector('[role="dialog"]');
      const controls = [...(dialog?.querySelectorAll('button:not(:disabled),input:not(:disabled),textarea:not(:disabled),select:not(:disabled),summary,[tabindex="0"]') || [])]
        .filter(el => el.getClientRects().length);
      if (controls.length && event.target === (event.shiftKey ? controls[0] : controls.at(-1))) {
        event.preventDefault();
        (event.shiftKey ? controls.at(-1) : controls[0]).focus();
      }
    }
    if (event.target?.dataset?.heatCell && container.contains(event.target) && event.key.startsWith('Arrow')) {
      const [day, h] = event.target.dataset.heatCell.split('-').map(Number);
      const nextDay = day + Number(event.key === 'ArrowDown') - Number(event.key === 'ArrowUp');
      const nextHour = h + Number(event.key === 'ArrowRight') - Number(event.key === 'ArrowLeft');
      const cell = container.querySelector(`[data-heat-cell="${(nextDay + 7) % 7}-${(nextHour + 24) % 24}"]`);
      event.preventDefault();
      cell?.focus();
      cell?.click();
      return;
    }
    if (event.key !== 'Escape') return;
    if (hasOpenModal()) {
      closeAllModals();
      render();
    }
  }

  function onBackdropClick(event) {
    if (disposed) return;
    const backdrop = event.target.closest?.('[data-modal-backdrop]');
    if (backdrop && event.target === backdrop) {
      closeAllModals();
      render();
    }
  }

  // ---------- Инициализация ----------

  const clickHandler = (e) => { void onClick(e); };
  container.addEventListener('click', clickHandler);
  container.addEventListener('click', onBackdropClick);
  container.addEventListener('change', onChange);
  container.addEventListener('input', onInputDebounced);
  document.addEventListener('keydown', onKeydown);

  render();
  void loadSection();

  const timer = setInterval(() => {
    const hasModal = hasOpenModal();
    if (!disposed && !document.hidden && autoRefresh && shouldPoll() && !loading && !hasModal && !busy.size && !blockSelection.size
        && !(section === 'response' && (blockPending || container.querySelector('[data-st]:focus')))) void loadSection(true);
  }, POLL_MS);

  return () => {
    disposed = true;
    clearInterval(timer);
    clearTimeout(onInputDebounced.timer);
    clearTimeout(blockTimer);
    container.removeEventListener('click', clickHandler);
    container.removeEventListener('click', onBackdropClick);
    container.removeEventListener('change', onChange);
    container.removeEventListener('input', onInputDebounced);
    document.removeEventListener('keydown', onKeydown);
    container.innerHTML = '';
  };
}

// BEGIN GENERATED MAP
/* Natural Earth via world-atlas, generated with scripts/build-sirena-map.mjs
Copyright 2013-2019 Michael Bostock

Permission to use, copy, modify, and/or distribute this software for any purpose
with or without fee is hereby granted, provided that the above copyright notice
and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND
FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS
OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF
THIS SOFTWARE.
*/
const WORLD_LAND = 'M318.3,378.7L318.4,379.5L318.5,380.2L315.5,380L312.6,380.1L310.4,379.6L310.4,379.5L309.3,379L312.4,379.1L315.5,379.2L316,378.6L316.4,378ZM180,377.8L177.7,378L174.9,377.4L173.1,376.8L172.9,376.7L171.2,376.2L171.1,375.6L174.1,375.8L176.4,376.4L178.4,377ZM336.5,375.3L338.5,376L339.6,377.1L340.1,377.8L340.5,378.6L338.7,379.2L336.7,379.6L334.3,380L331.6,380.3L328.4,380.2L326.3,379.6L326.1,379L328.8,378.5L329.6,378L330.1,377.2L330.4,376.6L331,376L331.6,375.3L332.3,375.3L334.2,374.9ZM220.9,366.9L223.1,367.2L224.6,366.9L224.3,367.6L223.4,368.1L221.2,367.9L219.1,367.2L218.8,366.6ZM214.5,366.9L217.4,367.6L216.5,367.6L214.4,367.4L211.9,366.9L212.5,366.5ZM251.5,363.9L253.3,364.2L254.8,364L256.5,365.1L255.2,364.9L253.4,365L251.5,364.9L249.6,365L247.8,364.6L246.4,363.9L247.1,363.5L249.2,363.8ZM296.3,362L296.9,362.9L297.1,363.7L297,364.4L295.4,364.7L293.9,365L292,365L292.3,364.2L290.7,364.5L289.1,364.8L287.7,364.2L287.2,363.4L288.4,362.6L289.3,362.4L291.1,362.5L291,361.5L290.7,360.8L289.9,359.2L290.3,358.2L291.5,357.9L292.7,358.7L293.4,359.4L294.5,360.3L295.5,361.1ZM170.2,385.6L170.2,385.6L170.2,385.6L170.3,385.6L169,384.8L172.6,385.2L172.6,385.2L172.6,385.1L172.6,385L172.7,384.8L172.7,384.8L172.9,384.8L173.1,384.8L176.6,385.4L176.6,384.8L176.6,384.7L179.8,384.5L181.9,384.8L183,385L186.2,385.4L190.8,385.7L194.9,386.1L200.7,386.4L203.3,386.1L209.4,386.3L213.6,386.7L215.9,386.3L218.4,386L217.1,385.4L211.9,385.3L206.9,385L204.5,384.5L200.3,384.2L199,383.6L198.2,383L197.5,382.5L196,381.8L193,381.4L190.9,380.9L187.9,380.4L191.3,380.5L194,380.2L196.9,380.8L198.5,380.3L199.7,379.7L199.9,379.2L198.3,378.5L195.8,378L193,377.5L190,377.4L187.2,377.2L184.2,377L182.3,376.4L179.7,375.8L177.7,375.2L174.3,373.2L175.2,373.4L177.3,373.9L179.4,373.8L181.3,373.5L183.5,374.3L185.5,374.1L186.9,373.7L188,373.2L188.9,372.6L190.8,372.5L189.9,371.8L188.5,371.1L188.2,370.5L189.6,370.1L191.2,370.7L193,370.4L194.1,369.9L196.2,369.9L197.9,369.7L199.4,369.3L200.5,368.9L201.9,368.5L203.1,368.6L204.3,368.7L206.2,368.5L208.5,368.8L210.5,368.7L212.1,368.5L214.3,368.7L216.6,368.9L218.6,368.8L220.8,368.8L223,368.9L224.9,368.8L225.9,368.2L227.4,367.9L229.6,368.3L231,368L232,367.3L233.5,367.9L234.6,368.6L236.1,369.2L237.2,368.7L239.5,369.4L241.7,369.6L243.8,370.1L245.8,370L247.3,369.7L249.6,369.7L251.8,370L254,370.3L254.2,369.5L252.7,368.9L251.4,368.2L249.4,368.1L248,367.4L247.1,366.7L245.5,365.2L246.8,365.5L248.9,365.6L250.7,365.5L252.7,365.8L254.6,366.4L255.8,367L257.8,367.2L259.6,366.9L261.3,366.5L263,366.3L264.8,366.7L266.7,366.6L266.9,365.1L268.7,366L270.7,366.3L272.4,366.2L274.1,366.9L276.1,367L278,367.2L280.1,367.6L280.8,366.9L280.9,366.2L282.9,367L284.8,366.8L286.5,367.2L287.9,367.8L289.8,367.6L291.1,367.2L292.3,366.7L293.9,366.5L295.9,366.3L297.7,366L298.9,365.6L299.5,365L299.4,364.2L298.8,363.4L298,362.6L297,361.8L296.2,361.1L295.4,360.4L295,359.6L294.7,358.8L295.1,358.1L295.3,357.2L295.2,356.5L294.5,355.6L294,354.8L294.3,353.9L294.9,353.3L295.6,352.5L296.4,351.9L297.4,351.3L297.6,350.4L298.3,349.8L299.1,349.3L300.6,349.2L301.3,348.5L302.3,348.1L303.5,347.9L304.5,347.4L305.2,346.7L306.3,346.5L307.5,347L307.1,347.7L305.7,348.3L305.2,348.7L303.9,348.4L302.6,348.6L301.7,349.1L300.8,349.6L300.2,350.2L300.3,351L300.8,351.8L301.8,352.5L300.9,353L299.5,353.1L298.9,353.8L298.3,354.4L297.7,355.3L297.8,356.1L298.7,356.9L299.8,357.5L301.3,358L302.7,358.6L303.7,359.4L304.4,360.1L305.2,360.9L306.2,361.6L307,362.3L308,364.1L308.7,364.8L309.2,365.6L310,366.3L310.3,367.3L309.9,368.1L309.3,368.7L307.5,369L307.2,369.6L306.6,370.2L304.8,370.9L303.1,371.2L301.5,371.6L299.8,372L299.1,372.8L296.8,372.8L294.3,372.8L292.1,372.9L289.7,372.9L290.6,373.6L293,373.9L294.9,374.4L296.2,375L295.1,375.6L292.5,375.4L290.8,375.8L291.3,376.6L291.8,377.2L293.8,377.8L294.6,378.4L296.9,379L300,379.3L302.8,379.7L305.2,380.2L308,380.7L311.6,381L315.2,381.4L317.9,381.8L320.7,382.3L322.6,383L323.7,383.6L324.9,383.1L326.7,382.6L328.7,382.2L331.2,381.8L333.3,381.4L336.6,381.3L340,381.5L342.9,381.9L343.4,381.2L345,380.8L348.4,380.8L351,380.4L353.4,380.1L356.1,379.9L359,379.6L361,379.2L359.8,378.6L359.1,378L358.9,377.4L356.2,377.4L353.4,377.7L350.7,377.7L350.1,377.1L349.9,375.8L350.4,375.4L352.2,375L354.5,374.6L356.1,374.1L357.6,373.5L358.7,372.8L360.6,372.5L362.5,372.3L363.4,372.1L365.7,372L367.7,371.8L369.4,371.4L371.1,371L372.6,370.6L374.5,370L375.7,369.4L377,368.8L377.4,368.1L375.8,367.6L376.2,366.9L377.1,366.3L378.6,365.9L380.2,365.4L381.6,364.8L382.7,364.1L383.4,363.2L384.5,362.6L386.3,362.7L387,363.4L388.8,363.5L388.9,362.7L389.6,362L391.2,362.2L391.7,362.9L393.5,363L395.4,362.7L397.3,362.4L399,362.6L399.7,363.4L401.3,362.7L402.9,362.4L404.6,362.1L406.3,361.8L407.8,361.4L409.5,361.1L410.9,360.6L411.8,359.9L413,360.4L414.6,360.2L415.6,361.1L416.4,361.8L418.2,361.4L418.9,360.6L420.5,360.1L422.5,360.2L423,360.9L424.4,360.2L426,360L427.8,359.9L429.5,359.9L431.1,360.2L432.8,360.3L433.4,360.9L434.3,361.5L436,361.2L437.8,361.1L439.5,361.1L441.2,361.1L442.8,360.8L444.5,360.6L445.9,360L447.4,359.7L449,359.5L450.3,358.9L451.4,357.8L452.5,357.2L454,357.5L454.4,358.2L455.6,358.7L457.3,358.5L458.2,359.2L459.2,359.7L460.9,359.2L461.7,358.4L463.1,358L464.9,357.4L466.5,357.1L468.5,356.7L469.8,356.3L471.3,355.8L472.6,355.4L474,355.6L475.7,354.9L476.9,354.3L478.3,354.4L479.8,353.9L480.3,353.2L481.8,352.6L483.3,352.2L485,351.9L486.5,351.7L487.8,351.9L489.3,352.1L490.3,352.6L490.1,353.5L491.3,354.2L492,354.7L493.8,355L494.6,355.5L495.6,356.1L497.1,356.2L498.5,355.8L500.2,355L501.5,355.4L502.9,355.6L504.3,355.9L505.7,356L507.3,356L507.5,358.1L507.2,358.6L506.6,359.5L504.9,360L503.3,360.8L503.2,361.5L504.9,361.5L504.3,362.3L503.1,363L502,363.8L502.9,364.4L504.5,364.6L506.4,364.2L507.6,363.5L508.5,362.7L509.7,362.1L510.9,361.6L511.7,360.9L513,359.9L514.1,359.7L515.9,359.6L517.5,359.4L519.2,359.1L520.4,358.3L521.3,357.6L522.8,356.8L524.6,356.3L526.1,355.9L527.3,355.2L528.4,354.9L529.7,354.6L531.2,354.8L532.7,354.6L534.4,354.3L536,354.4L537.5,353.9L539.1,352.5L539.3,353.1L539.5,354.1L540.6,354.4L542,354.6L543.7,354.4L545.2,354.5L546.6,354.6L547.7,354.4L549,354.5L549.9,354.9L551.5,354.6L553.2,354.6L554.8,354.4L556.2,354.6L557.7,354L559,353.3L560.4,352.7L563.5,351.2L564.3,351.5L565.1,352.1L565.7,352.8L566.8,354L568.3,354.1L569.8,354.1L571.6,353.8L573.5,353.5L575.2,353L576.8,352.4L578.6,352.3L580.1,351.9L581,352.3L581.4,352.9L582,353.5L583.8,353.5L584.4,354L585.9,354.5L587.7,354.7L589.5,354.5L591.2,353.9L592.8,353.3L594.3,353.1L595.5,353.4L597,353.6L598.7,353.3L600.2,353.3L601.4,353.5L602.6,353.7L604.4,353.3L606.4,353L608,352.9L609.8,352.9L611.5,352.7L613,352.5L614.4,351.5L615.2,350.7L615.7,351.2L615.1,352.2L614.9,353L614.9,353.7L615.9,354.1L617.8,353.9L619.9,353.9L621.4,353.8L623.5,353.8L625,353.7L627,353.8L628.6,354L629.1,354.6L628,355.4L628.4,356L629.6,356.4L630.8,356.9L632.5,357.3L634.2,357.6L635.5,357.9L637.2,358L638.9,357.3L639.7,357.8L640.2,358.5L641,358.9L642.6,359.1L644.2,359.4L644,360.1L645.2,360.6L645.6,361.3L646.9,361.6L648.7,361.6L650.2,361.7L652.1,361.6L653.7,361.8L655.1,362.1L656.1,362.5L657.1,362.9L657.5,363.5L656.3,364.2L654.7,364.9L652.9,365.8L651.5,366.5L649.7,367.2L647.4,367.5L645.6,368.2L643.2,368.6L641.6,369.3L639.6,370L637.8,370.6L636.1,371.4L634.8,372L633.5,372.9L632.6,373.5L632.3,374.2L631.6,374.9L631.3,375.5L633.6,375.7L632.9,376.5L629.9,376.8L627.2,377.1L624.5,377.2L621.7,378.2L620.1,378.9L618.4,379.5L616.6,380.1L617.4,380.7L616.8,381.3L616.8,381.9L617.3,382.4L618.1,382.8L619,383.3L620.9,383.7L619.7,384.4L622.6,384.7L622.6,384.8L622.4,385.2L627,384.9L628.6,385.3L629.8,385.6L617.2,388.4L601.1,390L400,390L198.9,390L182.8,388.4ZM282.4,326.1L285.1,327.4L287.7,328L287.3,329.1L285.7,329.2L284.5,328.4L284.3,329.3L283.1,330L281.1,329.7L279.6,329.1L277.7,328.8L275.1,327.5L272.8,326.3L269.5,323.8L271.1,324.3L274.1,325.8L276.7,326.6L277.2,325.6L277.3,324L278.6,323.1L279.9,323.4L280.9,324.4ZM296.5,319.9L298.2,320.9L297.9,321.7L295.8,322.4L294.7,321.6L293.5,322.6L292.4,321.6L294.1,320.2L295.7,320.8ZM525.2,316.8L522.4,316.9L522.8,315.7L523.3,314.7L523.6,314.3L524.5,315L526.1,315.3L526,315.7ZM671.3,296.1L672.7,296.9L673.9,296.6L675.6,296.2L676.6,296.3L675.2,299.1L674.1,299.9L672.9,301.8L672.6,301.1L670.4,302.8L670.1,302.6L669,302.6L669,300.6L669.6,299L669.6,297L670.2,295.9ZM722.7,296.4L722.5,297.4L724.4,296.4L724.3,297.4L723.7,298.4L722.3,299.5L720,301.2L718.4,302.2L718.3,303.3L716.9,303.3L714.7,304.2L713.2,305.7L710.5,308L708.3,309.1L707,309.7L705.3,309.7L704.7,308.9L702.8,308.8L703.1,307.9L705.3,306.2L709.1,303.9L710.6,303.5L712.5,302.6L714.9,301.4L716.8,300.2L718.7,298.4L719.8,297.8L720.9,296.5L722.9,295.4ZM732.2,285.2L732.2,287.7L733.1,286.1L733.6,286.7L732.9,288.5L734,289.3L735.1,289.5L736.7,288.6L737.5,288.9L735.9,290.9L734.5,292.3L733.1,292.3L732.1,293L731.7,294L731.1,294.4L729.6,295.7L727.7,297.3L725.7,298.2L725.7,297.6L725.2,297.3L727.5,295.3L727.6,294.1L726.2,293.1L726.7,292.3L728.6,291.4L730,289.6L730.7,288.1L730.9,286.5L731.1,286.1L730.8,285.1L730.4,283.1L730.4,281.4L731.2,281.2L731.6,282.5L732.8,283.1ZM731.4,252.1L730.5,252.7L729.6,252.1L728.5,251L727.6,249.8L726.7,248.1L726.7,247.3L727.5,247.3L728.4,248.1L729.1,248.9L729.5,249.6L730.7,251.1ZM757,240.8L757.5,241.5L756.9,242.7L755.6,243L754.5,242.7L754.6,241.7L755.6,240.9L756.4,241.2ZM760.7,238.9L759.3,239.5L757.9,240L757.9,239.1L759,238.6L759.6,238.5L761,237.8L760.7,238.9ZM39,237.8L39,237.8L39.4,237.7L39.4,238.8L39.3,238.9L39.3,238.9L39.3,238.9L39,237.8ZM736.4,238.7L735.7,239L735.2,238L735.4,237.4ZM735.7,235.1L735.6,237L735.2,236.7L734.7,236.8L734.6,236.2L734.9,234.4ZM500.7,231.9L500.9,234.7L501.4,235.8L501.1,236.9L500.7,237.6L500.1,236.2L499.7,236.9L499.9,238.7L499.7,239.7L499.1,240.2L498.8,242.2L497.9,245L496.6,248.2L495,252.7L494,256L492.8,258.7L491.1,259.3L489.3,260.3L488.3,259.7L486.8,258.8L486.3,257.6L486.4,255.5L485.8,253.6L485.8,251.9L486.3,250.2L487.2,249.8L487.3,249L488.4,247.2L488.7,245.7L488.3,244.6L488,243.1L488,240.9L488.8,239.6L489.1,238.1L490.1,238L491.3,237.6L492,237.1L492.9,237.1L494.1,235.8L495.9,234.3L496.5,233.1L496.3,232.1L497.2,232.4L498.4,230.8L498.5,229.3L499.2,228.3L499.8,229.3L500.3,230.3ZM688.9,232.3L689.3,234.2L690.7,233.3L691.2,234.3L692,235.2L691.6,236.3L691.7,238.3L691.8,239.5L692.2,239.8L692.3,241.8L691.9,243L692.2,244.6L694,245.8L695.2,246.9L696.3,248L695.9,248.5L696.6,250L696.7,252.6L697.7,252.1L698.2,253.1L698.8,252.7L698.4,255.2L699.4,256.7L700,257.6L701,259.5L700.9,261.4L700.5,262.7L699.9,264.2L700.1,266.2L699.2,268.3L698.5,269.4L697.1,271.5L696.6,272.9L695.6,274.6L693.8,276.7L691.9,277.9L690.4,279.7L689.3,280.9L687.8,282.9L686.5,284.1L685.2,285.9L684.2,287.5L683.9,288.2L682.5,289L680.3,289.1L678.1,290.1L676.8,291L675.1,292L674.1,291L673.1,290.6L674,289.3L672.8,289.8L670.3,291.5L669,290.8L668.1,290.5L667.1,290.3L665.6,289.6L665,288.2L665.5,286.4L665.5,285.2L665,284.2L663.3,283.9L664.4,282.8L664.7,281L663.1,282.7L661.2,283.1L662.7,281.8L663.6,280.4L664.8,279.3L665.3,277.5L662.9,279.6L661.4,280.4L659.9,282.2L658.8,281.3L659.4,280L658.8,278.3L658.2,277.4L658.7,276.9L656.8,275.4L655.4,275.4L654,274.2L650.4,274.4L647.7,275.3L645.2,276.1L643.4,275.9L640.9,277.1L639.1,277.7L638.3,278.9L637.2,279.9L635.6,279.9L634.3,280.1L632.8,279.7L631.3,280L629.9,280.1L628.4,281.3L627.8,281.2L626.6,281.9L625.5,282.7L624.1,282.6L622.8,282.6L621.3,281.1L620.4,280.6L620.9,279.3L622,278.9L622.5,278.4L622.7,277.5L623.4,275.9L623.7,274.5L623.4,272.1L623.4,270.8L623.9,269.4L623.6,267.9L623.7,267.2L623.1,266.2L623.3,264.4L622.7,262.5L622.7,261.5L623.3,262.5L623.2,260.3L624,261L624.3,261.9L624.6,260.7L624,258.9L624,258.1L623.7,257.4L624.3,256L624.8,255.5L625.3,254.3L625.4,252.9L626.6,251.2L626.4,253L627.5,251.4L629.3,250.6L630.5,249.6L632.2,248.7L633.1,248.5L633.6,248.8L635.3,247.9L636.6,247.7L637,247.2L637.6,246.9L638.7,247L640.9,246.3L642.2,245.3L642.9,244L644.3,242.8L644.6,241.9L644.8,240.6L646.6,238.6L647.1,240.6L648,240.1L647.5,239L648.3,237.9L649.1,238.4L649.6,236.6L650.9,235.4L651.5,234.5L652.6,234.1L652.7,233.4L653.6,233.7L653.7,233.1L654.6,232.8L655.6,232.5L657,233.6L657.9,234.9L659.1,235L660.4,235.2L660.2,233.9L661.4,232L662.4,231.4L662.2,230.8L663.2,229.5L664.5,228.6L665.5,228.9L667.3,228.5L667.4,227.3L666,226.5L667.1,226.1L668.4,226.7L669.4,227.7L671,228.3L671.6,228.1L672.7,228.8L674,228.1L674.7,228.3L675.3,227.9L676,229L675.3,230.3L674.4,231.2L673.7,231.3L673.8,232.3L673,233.4L672.1,234.6L672.2,235.3L673.6,236.6L675,237.3L675.9,238.1L677.1,239.5L677.6,239.5L678.5,240.1L678.7,240.8L680.5,241.6L681.9,240.8L682.6,239.6L683.2,238.5L683.7,237.2L684.6,235.4L684.5,234.2L684.8,233.5L684.8,232.2L685.3,230.4L685.8,229.9L685.6,229.2L686.2,227.9L686.8,226.6L686.9,225.9L687.8,225.1L688.2,226.2L688.1,227.7L688.6,228L688.6,229L689.1,230.2L689.1,231.5ZM727.4,224.6L727.9,225.4L726.5,225.4L725.9,224L727,224.5ZM643.9,224.1L643,224.1L640.5,222.5L642.4,222L643.4,222.7L644,223.4ZM725,223.2L724.3,223.2L723,223L722.7,222.6L722.9,221.7L724.2,222.1L724.8,222.6ZM726.8,222.6L726.4,223L725.2,220.9L724.9,219.5L725.6,219.5L726.1,221.4ZM651.4,223.8L649.6,224.3L649.4,224.1L649.7,223.3L650.7,221.8L652.8,220.9L653,220.3L654.8,219.8L656.2,219.7L656.9,219.4L657.6,219.7L656.8,220.4L654.6,221.4L652.9,222.1ZM638.6,219L639.3,219.6L640.5,219.5L641,220.5L638.6,220.9L637.2,221.2L636.1,221.2L636.9,219.9L638,219.8ZM648.7,219L648.3,220.3L645.2,221L642.6,220.7L642.6,219.8L644.3,219.3L645.5,220.1L646.8,219.9ZM723.5,219.6L723.5,220.1L722,219.1L721,218.2L720.3,217.4L720.7,217.2L721.5,217.8L723.1,218.8ZM719,217.3L718.6,217.4L717.7,216.9L717,215.9L717.1,215.5L718.3,216.5ZM620,215.9L623.9,216.2L624.4,215.2L628.1,216.3L628.7,217.8L631.7,218.3L634.1,219.7L631.7,220.6L629.6,219.6L627.7,219.7L625.7,219.5L623.8,219.1L621.5,218.2L620,217.9L619.2,218.2L615.6,217.3L615.3,216.3L613.4,216.1L614.9,213.8L617.4,214L619,214.9L619.8,215.1ZM673,214.6L671.8,216.2L671.8,214.4L672.2,213.6L672.6,212.8L673.1,213.5ZM715.7,216L715.2,216.3L714.4,215.4L713.6,213.9L713.3,212.1L713.6,211.8L713.7,212.5L714.3,213.1L715.2,214.6L716.1,215.4ZM708.1,212.9L707,213.1L706.6,213.7L705.5,214.3L704.4,214.8L703.3,214.8L701.7,214.2L700.6,213.5L700.8,212.8L702.6,213.1L703.8,212.9L704.1,211.8L704.4,211.7L704.5,213L705.7,212.8L706.3,212L707.5,211.2L707.4,209.8L708.6,209.7L709,210.1L708.9,211.4ZM658.2,208.1L657.4,208.9L656,208.5L655.6,207.5L657.7,207.3ZM664.7,207.3L665.4,209.1L663.7,208.1L662,207.9L660.9,208.1L659.5,208L660,206.7L662.5,206.6ZM710.6,210.6L709.9,211.2L709.6,209.8L709.2,208.9L708.3,208.1L707.2,207.1L705.7,206.4L706.3,205.9L707.4,206.5L708.1,207L708.9,207.6L709.7,208.6L710.4,209.3ZM672.3,202.7L672.8,206.5L674.8,207.9L676.6,205.4L679,204L680.8,204L682.5,204.8L684,205.7L686.1,206.1L689.6,207.7L693.3,209.1L694.6,210.3L695.7,211.5L695.9,212.8L699.2,214.3L699.6,215.5L697.7,215.8L698,217.4L699.7,218.9L700.8,221.4L701.9,221.3L701.7,222.4L703.2,222.8L702.6,223.2L704.6,224.2L704.3,224.9L702.9,225L702.5,224.4L700.8,224.2L698.8,223.8L697.4,222.3L696.4,221L695.6,219L693,217.9L691.3,218.6L689.9,219.4L690,221.1L688.4,221.9L687.3,221.5L685.2,221.4L683.6,219.5L681.6,219L681,219.7L678.4,219.8L679.5,217.8L680.8,217.2L680.5,214.6L679.6,212.7L675.8,210.7L674.1,210.5L671.2,208.3L670.5,209.5L669.7,209.7L669.3,208.8L669.3,207.8L667.8,206.6L670,205.8L671.5,205.8L671.3,205.2L668.4,205.2L667.6,203.8L665.8,203.4L664.9,202.2L667.7,201.6L668.7,200.9L672,201.8ZM654.2,196.7L652.6,199L651.1,199.4L649.1,199L645.7,199.1L644,199.4L643.7,201.2L645.5,203.3L646.6,202.2L650.4,201.4L650.2,202.5L649.3,202.2L648.4,203.6L646.6,204.5L648.5,207.5L648.1,208.3L649.8,211L649.7,212.5L648.6,213.2L647.8,212.4L648.9,210.5L646.8,211.4L646.4,210.7L646.7,209.8L645.3,208.5L645.5,206.2L644.1,206.9L644.2,209.6L644.1,213L642.8,213.3L642,212.6L642.7,210.5L642.4,208.2L641.6,208.2L641,206.6L641.9,205L642.2,203.2L643.2,199.6L643.7,198.7L645.4,196.9L647,197.6L649.5,197.9L651.9,197.8L653.8,196.1ZM661.2,197.3L661.1,199.4L660.1,199.2L659.8,200.6L660.6,201.8L660,202.1L659.2,200.6L658.6,197.6L659,195.7L659.6,194.9L659.8,196.2L661,196.4ZM614.5,213.7L612.2,213.8L610.6,211.8L608.1,209.9L607.2,208.5L605.8,206.6L604.8,204.8L603.3,201.5L601.5,199.6L600.9,197.6L600.1,195.7L598.3,194.2L597.2,192.2L595.6,190.9L593.4,188.3L593.2,187.1L594.5,187.2L597.6,187.7L599.5,190L601.1,191.6L602.3,192.5L604.3,195.1L606.3,195.1L608,196.7L609.2,198.7L610.8,199.8L610,201.7L611.1,202.5L611.9,202.5L612.2,204.2L612.9,205.5L614.3,205.7L615.3,207.2L614.7,210.1ZM639.2,195.7L641.5,197.9L639.1,198.2L638.5,199.8L638.6,201.9L636.6,203.5L636.5,205.8L635.6,209.4L635.3,208.6L633,209.6L632.2,208.2L630.8,208.1L629.8,207.3L627.4,208.2L626.7,207L625.3,207.2L623.7,206.9L623.4,203.7L622.4,203.1L621.4,201.1L621.2,199L621.4,196.8L622.6,195.3L624.1,196.1L625.6,195.7L626,193.7L626.9,193.2L629.3,192.7L630.7,190.9L631.6,189.4L632.4,188.5L634,187.2L635.5,185.6L636.4,183.7L637.2,183.7L638.4,184.9L638.5,185.9L639.9,186.6L641.6,187.3L641.5,188.2L640.1,188.3L640.6,189.5L639.1,190.3L638,192.4L639.6,194.6ZM655.7,180.2L656,181.8L656.2,183.1L655.7,185.3L654.8,182.9L653.9,184.1L654.7,185.8L654.2,186.9L651.7,185.5L651,183.8L651.6,182.7L650.2,181.6L649.6,182.6L648.7,182.5L647.3,183.8L646.9,183.1L647.5,181.1L648.8,180.5L649.8,179.6L650.6,180.6L652.1,180L652.3,178.9L653.7,178.9L653.5,177.1L655.2,178.2L655.5,179.4ZM564.6,185.4L562.8,186L561.8,184.1L561.3,180.7L562,176.9L563.4,178.2L564.5,179.9L565.6,182.3L565.4,184.8ZM276.9,176.2L275.2,176.5L274.8,176.3L275.5,175.6L275.5,174.7L276.6,174.4L277.1,174.5ZM650.4,175.8L649.8,176.6L649.3,178.1L648.7,178.8L647.3,177.2L647.7,176.6L648.1,175.9L648.2,174.4L649.3,174.3L649.1,175.9L650.4,173.6ZM639.6,178.1L637.1,180.3L637.9,178.7L639.3,177.3L640.3,175.6L641.1,173.3L641.7,175.2L640.5,176.5ZM645.8,172.1L647.1,172.8L648.4,172.8L648.4,173.8L647.6,174.8L646.4,175.5L646.2,174.4L646.2,173.2ZM653,171.4L653.9,174L652.3,173.4L652.4,174.2L653,175.7L652.1,176.2L651.9,174.5L651.3,174.4L650.8,173L652,173.2L651.9,172.3L650.4,170.5L652.3,170.5ZM644.7,169.3L644.5,171.3L643.4,170.1L642.2,168.4L643.9,168.4ZM642.3,156.5L643.7,157.2L644.2,156.5L644.5,157.1L644.3,158.1L645.3,159.8L645.1,161.8L644,162.5L644,164.4L644.7,166.3L645.8,166.6L646.7,166.3L649.4,167.6L649.4,168.9L650.1,169.5L650,170.5L648.3,169.4L647.4,168.1L647,169L645.5,167.6L643.8,167.9L642.7,167.4L642.7,166.5L643.2,165.9L642.5,165.3L642.4,166.2L641.2,164.8L640.7,163.8L640.3,161.5L641.3,162.3L640.9,158.6L641.1,156.5ZM268.9,157.1L268.4,157.7L266.8,157.7L265.7,157.8L265.7,156.8L266,156.4L267.6,156.5L268.6,156.7ZM246.2,158L245.6,158.4L244.5,158L243.4,157.1L243.8,156.6L244.6,156.4L245.1,156.5L246.4,156.7L247.4,157.3L247.6,157.9ZM255.4,153.3L257.1,153.6L257.4,153.2L258.9,153.2L260,153.8L260.6,153.8L260.8,154.6L261.9,154.6L261.8,155.3L262.7,155.4L263.6,156.2L262.7,157.2L261.8,156.7L260.9,156.8L260.2,156.7L259.8,157.1L259.1,157.2L258.8,156.7L258.1,157L257.2,158.6L256.7,158.2L256.7,157.6L255.4,157.2L254.4,157.3L253.2,157.2L252.2,157.6L251.2,156.9L251.5,156.1L253.3,156.4L254.8,156.6L255.6,156.1L254.8,155.1L254.9,154.2L253.7,153.8L254.2,153.2ZM620.3,156.1L618.8,157.2L617,156.5L616.6,154.4L617.4,153.4L619.5,152.7L620.6,152.8L621.3,153.7L620.6,154.7ZM89.6,155.1L89.2,155.5L88.8,155.2L89,154.5L88.9,153.7L89.1,153.4L89.5,153L89.5,152.5L89.7,152.3L89.8,152.4L90.5,152.8L90.8,153L91,153.3L91.3,154.1L91.3,154.2L90.4,154.7ZM89.5,151.4L88.8,151.6L88.6,151.1L88.4,150.9L88.4,150.8L88.7,150.6L89.3,150.8L89.7,151.1ZM88.5,150.2L88.3,150.4L87.3,150.4L87.5,150.1ZM86.8,149.8L86.6,150L86.5,149.9L85.8,149.9L85.7,149.3L85.7,149.2L86.3,148.9L86.4,149.1ZM83.9,148.3L83.6,148.5L83,148.1L83.2,147.9L83.5,147.7L84,147.7ZM242.2,146.4L242.9,147.3L244.7,147L245.4,147.6L246.8,149L247.9,150.1L248.6,150.1L249.7,150.6L249.5,151.2L250.9,151.3L252.3,152.3L252,152.8L250.7,153.1L249.3,153.2L248,153.1L245.1,153.3L246.6,152L245.8,151.4L244.6,151.2L244,150.5L243.7,149.2L242.6,149.3L240.8,148.6L240.3,148.1L237.7,147.8L237.1,147.3L238,146.7L236,146.6L234.4,147.8L233.6,147.9L233.2,148.4L232.2,148.7L231.4,148.5L232.5,147.7L233.1,146.9L234.1,146.4L235.2,145.9L236.7,145.7L237.2,145.4L238.9,145.6L240.5,145.6ZM246.8,144.1L246.3,144.2L246,142.8L245.4,142.1L246,140.6L246.6,140.7L247,142.7ZM640,146.4L639.6,148.3L638.1,146.3L637.5,144.6L638.1,142.2L639.2,140.4L640.3,141.1L640.3,142.6ZM247.3,137.4L245.1,137.8L245.1,136.9L246.1,136.7L247.3,136.8ZM248.9,137.4L248.3,139.1L248,138.8L248.2,137.5L247.5,136.6L247.5,136.3ZM658.1,119.5L658.6,120.3L658.1,121.7L657,121L656.2,121.5L656.2,122.9L654.7,122.3L654.3,121.1L654.8,119.7L656,120L656.4,119ZM465.9,115.9L464.7,116.9L464.9,117.4L465,117.6L463.1,118.5L462.1,118.2L461.6,117.3L462.5,117.2L462.6,117.2L462.9,116.6L464.2,116.6ZM445.2,115.8L446.3,116.6L447.7,116.5L449.2,116.7L449.2,117.1L450.2,116.8L450,117.5L447.3,117.7L447.2,117.3L444.9,116.8ZM429.3,109.9L428.7,111.7L429,112.5L428.7,113.7L427.2,112.8L426.2,112.5L423.5,111.3L423.7,110.1L425.9,110.3L427.9,110.1ZM417.2,102.9L418.3,104.6L418.2,107.7L417.3,107.5L416.6,108.3L415.8,107.7L415.7,104.8L415.2,103.5L416.2,103.6ZM667.2,112.4L667.3,114.3L668.1,115.5L667.8,117.2L665.9,118.3L662.6,118.4L660.9,121.1L659.3,120.2L658.5,118.5L655.4,119L653.5,120.1L651.3,120.1L653.9,121.9L654,125.9L653.1,126.9L651.9,126L651.6,123.8L650.1,123.1L648.8,121.5L650.3,120.8L650.8,119.3L652.2,118.1L653,116.5L656.5,115.8L658.7,116.3L658.9,112.1L660.7,113.2L662.4,110.8L663.1,109.9L662.9,107L661.3,104.4L661.3,102.9L663.1,102.5L665.7,105.7L666.6,107.6L666,110ZM417.7,100.7L417.2,102.5L416.3,102L415.8,100.4L416.2,99.6L417.3,98.7ZM664.2,96L665.8,96.5L666.6,95.5L668.5,98.1L666.1,98.7L665.7,101.1L661.9,99.5L662.3,102L660.2,102.1L658.8,99.7L658.7,97.9L660.6,97.8L659.4,94.6L658.9,92.8L662.4,95.2ZM284.5,90.5L285.8,90.8L287.5,90.7L286.3,91.7L285.6,91.8L283.6,90.8L283.3,90.1L284.2,89.4ZM289.5,84.6L288.6,84.7L286.5,83.9L285.2,82.9L285.8,82.7L288,83.3L289.6,84.2ZM178.4,86L177.3,86.3L175,85.3L174.9,84.5L173.8,83.7L173.8,83L172.2,82.6L172.3,81.4L172.8,80.8L174.3,81.3L175.2,81.7L176.7,81.9L176.9,82.7L177.1,83.8L178.4,84.7ZM300.6,81L298.9,83L300.2,82.2L301.3,82.7L300.5,83.5L301.9,84.1L302.9,83.6L304.5,84.3L303.5,86L304.9,85.6L304.8,86.8L305,88.2L303.8,90.2L303,90.3L301.9,89.9L302.7,88L302.3,87.7L299.7,89.7L298.6,89.6L300.2,88.6L298.6,88L296.6,88.1L293.1,88.1L293,87.4L294.4,86.6L293.7,86L295.6,84.6L298.4,81L299.9,79.7L301.6,78.9L302.4,79L301.9,79.6ZM169.9,73.5L171.6,73.3L169.4,75.8L169.8,77.7L169.1,77.7L168.7,76.6L168.7,75.6L168.3,74.9L168.7,73.9L169.2,73.2ZM654.4,80.9L658.8,84.9L655.7,84.2L656.7,87.5L659.9,89.8L660.8,91.4L658.6,90L658.5,91.8L657,89.9L655.8,87.7L654.1,85.2L653.4,83.5L651.4,80.4L648.9,78.2L646.9,75.1L647.8,74.1L646.3,73.1L646.8,72.8L648.4,74.2L650.5,76.4L652.1,78.6ZM388.1,77.5L384.9,78.8L382.4,78.5L384,76.1L383.2,73.8L385.6,72.1L387,71.1L388.4,71L390.2,72.3L389.2,73.9L389.5,75.5ZM421.8,70L420.9,71.8L419,70.6L418.7,69.6L421.2,68.9ZM140.2,66.7L137.8,67.5L137.4,67L138,66L140.2,65.2L141.4,64.9L142.4,65L142.5,65.7ZM395,63.4L393.1,65.8L394.8,65.5L396.7,65.5L396.2,67.2L394.7,69.2L396.4,69.4L398.1,72.2L399.3,72.6L400.3,75.1L400.8,76L402.9,76.4L402.7,77.8L401.8,78.5L402.6,79.7L401,80.8L398.6,80.8L395.6,81.4L394.8,81L393.6,82.1L391.9,81.8L390.7,82.7L389.7,82.2L392.4,79.8L394,79.4L391.2,79L390.7,78.1L392.6,77.4L391.7,76.2L392,74.7L394.6,74.9L394.9,73.6L393.7,72.2L391.6,71.8L391.2,71.2L391.9,70.2L391.3,69.6L390.4,70.7L390.4,68.6L389.5,67.4L390.2,65.2L391.6,63.4L392.9,63.6ZM124.6,60.7L123.2,61L122.5,60.6L122.1,60L124.1,59.6L125.2,59.8ZM270.4,55.9L269.2,57L268.6,56.8L268.5,56.2L268.6,56L269.6,55.4L270.2,55.4ZM266.7,54.7L264.2,55.9L263.1,55.8L263,55.3L264.7,54.3L267,54.3ZM122.9,52.5L123.5,52.9L124.7,52.7L125.4,53.2L126.8,53.5L126.4,53.7L124.7,54.2L123.9,53.7L123.7,53.3L122.2,53.4L122,53.3ZM264.7,48.6L264.5,49.5L265.5,49.2L266.1,49.7L267.5,50.4L269,51.1L268.6,52.1L269.9,51.9L270.7,52.6L268.9,53.3L266.7,52.8L266.3,51.8L264.1,52.9L261.2,54L261.3,52.8L259,53L261,52L262.1,50.3L263.7,48.4ZM377.1,47L376.6,48.3L378.3,49.7L376.1,51.3L371.3,52.7L369.8,53.1L367.7,52.8L363.3,52.1L365,51.2L361.7,50.2L364.6,49.8L364.6,49.2L361.3,48.7L362.6,47.4L365.1,47.1L367.3,48.4L369.9,47.3L371.8,47.9L374.5,46.8ZM281,45.6L279.2,45.7L279.4,44.7L280.6,43.5L282.2,43.3L283.1,43.8L282.7,44.7L282.4,45ZM491.4,102.7L492.7,104.4L493.6,104.5L494.3,105.1L492.8,105.3L492.7,107.1L492.6,108L492,108.5L492.2,109.7L493.1,111.4L494.9,111.9L496.5,113.1L499.2,113.5L502.1,112.9L502.2,112.3L501.5,110.7L501.3,108.2L499.7,107.4L499.9,105.8L498.7,105.7L498.7,103.7L500.6,104.3L502.1,103.5L500.4,102.1L499.6,100.8L498.3,101.4L498.4,103.1L497.5,101.6L497.3,101L497.6,100L497.1,99.2L494.8,98.4L493.5,96.3L492.4,95.7L492.2,95L494,95.2L493.7,93.5L495.2,93.1L496.9,93.5L496.7,91.2L496,89.8L494.3,89.9L492.6,89.3L490.7,90.3L489.1,90.8L488.6,92.2L486.9,92.6L485.5,95L487.6,97.2L487.7,98.7L490.2,101.5ZM687.5,50L687.5,50L686.5,50.9L684.3,50.8L687,51.9L689.9,53.6L691.3,54.1L692.4,55L692.6,55.6L689.1,55.1L686.2,56.7L685,57L684.1,58.4L683,59.7L683.4,60.7L679.5,59.2L676.9,60.9L675.3,60.1L674.6,61L672.1,60.8L672.9,62.2L672.9,64.3L673.7,65.1L676.1,65.6L678.7,68.8L677.2,68.9L678.1,70.7L679.6,71.7L677.5,72.8L679,75.4L676.9,75.9L678.1,78.2L677.2,80.3L675.4,78.7L672.1,75.5L667.1,70.5L665.4,67.5L665.7,66.2L664.9,65.1L667.1,64.7L667.6,61.9L668.4,59.7L669.7,58L668,55.1L666.2,55.2L667,57L665.1,59.3L661.2,56.7L657.7,57.4L656.8,61L659.4,62.3L656.2,62.9L653.8,63.1L652.5,61.5L649.6,61.2L648.5,62.3L643.1,61.9L638.1,62.5L636,66.8L633.3,72L636.2,72.2L638,73.6L640,74.1L640.4,73L642.4,73.2L646.6,75.6L648,77.5L648.2,79.8L649.9,82.5L651.4,86.1L650.7,89.4L651,91L650.1,93.7L649.1,96.4L648.6,97.8L646.8,99.2L645.7,99.2L644,98.1L642.3,99.8L642.4,100.5L641.7,100.4L641.2,101.2L641.1,102L641.9,103.7L641.2,104.2L641.1,104.6L640.7,105.3L639.6,105.7L639.1,106.3L639.5,107.3L639.3,107.6L640.3,108L641.8,109L644.6,111.8L645.7,113.3L646.8,116L646.6,117.3L645,117.8L643.9,118.7L642.2,118.9L641.5,117.7L641.2,115.9L639.4,113.4L640.6,113L638.5,111L637.4,110.6L637.4,111L636.9,111.2L636.7,110.8L636.1,110.5L635.4,110.2L635.5,109.1L635.8,108.9L635.5,108.4L635.4,107.2L635.1,106.8L633.9,106.5L632.8,105.9L630.4,106.6L629.5,107.7L627.8,108.3L628.3,107.2L627.5,106.3L628.3,104.7L626.8,103.5L625.5,104.3L624.1,106L623.6,107.5L621.8,107.6L621.3,108.7L622.9,110.3L624.6,110.7L625.1,111.7L626.8,112.4L628.3,110.7L630.3,111.7L631.6,111.7L632.4,112.9L629.9,113.6L629.5,114.9L628.1,116.1L627.7,117.7L630.3,119L631.8,121.3L633.7,123.5L635.6,125.3L636.2,127.1L635.1,127.7L636,129L637.4,129.7L637.6,131.6L637.7,133.5L636.7,133.7L635.9,136.3L635.2,139.4L634,142.2L631.8,144.4L629.5,146.4L627.3,146.7L626.4,147.7L625.5,146.9L624.6,148.1L622.1,149.3L620.1,149.7L619.9,152.1L618.8,152.3L617.9,150.6L618.2,149.7L615.4,148.9L614.6,149.3L612.3,151.3L611,153.5L610.8,155.2L612.8,157.7L615.1,160.7L617.1,162.2L618.6,164.1L620.1,168.4L620.3,172.6L618.7,174.1L616.6,175.7L615.1,177.6L612.7,179.8L611.9,178.3L612.3,176.7L610.7,175.4L609,175L608.1,173.8L606.8,171.4L604.9,170.3L603.2,170.3L603.3,168.5L601.5,168.5L601.6,171.1L600.8,174.5L600.4,176.6L600.6,178.3L601.9,178.4L602.9,180.5L603.4,182.6L604.6,183.9L605.9,184.2L607,185.4L607.4,185.6L608.7,187L609.6,188.6L609.8,190.2L609.6,191.3L609.8,192.1L610,193.4L610.8,194.1L611.6,196.2L611.6,197L610.1,197.1L608.2,195.4L605.7,193.5L605.5,192.3L604.3,190.7L603.9,188.8L603.1,187.5L603.3,185.8L602.8,184.8L601.9,183.9L601.5,182.8L600.4,181.4L599.3,180.3L599.1,181.7L598.6,180.4L598.7,178.9L599.1,176.7L598.8,174.9L599.3,173.1L598.5,171.7L598.4,169.2L597.4,167.9L596.5,165.1L595.7,162.1L594.6,160.2L593.4,161.4L591.4,163.1L590.2,162.8L588.9,162.3L589.2,159.4L588.5,157.2L586.6,154.4L586.7,153.6L585.5,153.3L583.8,151.4L583,150.1L582.7,148.9L582.1,147.8L581.1,146.4L579.2,146.3L579.6,147.3L579.2,148.6L578.2,148.1L578,148.6L577.4,148.3L576.6,148.1L576.5,149L575.1,148.9L572.7,149.4L573.1,151.2L572.3,152.6L569.6,154.2L567.7,157L566.4,158.4L564.6,160L564.7,161.1L563.8,161.7L562.1,162.5L561.1,162.6L560.7,164.4L561.4,167.5L561.7,169.4L561,171.7L561.3,175.7L560.3,175.8L559.5,177.6L560.1,178.3L558.3,179L557.7,180.6L556.9,181.3L554.9,179.1L553.8,175.8L552.8,173.4L552.1,172.3L550.8,170.1L550.1,167.1L549.6,165.6L547.5,162.4L546.2,157.8L545.3,154.8L544.9,152L544.3,149.8L541.6,151.2L540.1,150.9L537.2,148L538,147.2L537.3,146.2L534.7,144.2L533.2,143.6L532.4,141.9L530.6,140.1L527.1,140.6L523.9,140.6L521.1,141L517.3,140.2L515.1,139.7L512.9,139.4L511.7,136.5L510.7,136.1L509.2,136.5L507.4,137.6L504.9,136.9L502.7,135L500.7,134.4L499.2,132.1L497.3,129L496.3,129.4L495,128.6L494.4,129.5L493.2,129.4L493.8,130.4L493.7,131L494.5,132.7L495.5,134.8L496.5,135.3L496.9,136.2L498.4,137.1L498.6,138.1L498.5,138.9L498.8,139.7L499.5,140.4L499.8,141.1L500.2,141.7L499.9,140L500.3,138.8L500.8,138.5L501.4,139.3L501.6,140.6L501.3,142L501.8,142.9L502.1,142.8L502.3,143.5L503.8,143.1L505.4,143.1L506.6,143.2L507.8,141.6L509.1,140.1L510.2,138.6L510.6,137.8L510.9,138L510.9,139L510.6,139.5L511.1,141.3L512.2,142.9L513.4,143.8L514.9,144.1L516.1,144.5L517.1,145.9L517.8,146.7L518.5,147L518.6,147.5L518,148.9L517.8,149.6L517,150.3L516.4,151.9L515.5,151.8L515.1,152.4L514.9,153.6L515.3,155.2L515.2,155.4L514.2,155.4L513.1,156.3L513,157.5L512.6,158L511.3,157.9L510.6,158.5L510.6,159.5L509.7,160.1L508.6,159.9L507.3,160.7L506.4,160.8L505,161.5L504.7,162.5L504.7,163.3L502.8,164.3L499.6,165.4L497.9,167.1L497,167.2L496.4,167.1L495.3,168.1L494,168.5L492.4,168.6L491.9,168.8L491.4,169.4L490.9,169.6L490.6,170.2L489.6,170.1L489,170.4L487.6,170.3L487,168.9L487,167.6L486.7,166.9L486.2,165.2L485.6,164.2L486,164.1L485.7,163L485.9,162.6L485.8,161.6L485.4,160.6L484.8,159.9L484.6,158.9L483.5,158.1L482.3,156.1L481.6,154.2L480.1,152.5L479.2,152.2L477.8,149.9L477.4,148.3L477.4,146.9L476.1,144.2L475.1,143.3L474,142.8L473.2,141.5L473.3,140.9L472.7,139.7L472,139.2L471.1,137.4L469.8,135.5L468.7,133.9L467.7,133.9L467.9,132.6L467.9,131.8L468.1,130.8L468,130.5L467.5,131.4L467.2,133.2L466.8,134.5L466.4,134.9L465.7,134.1L464.7,133.1L463,129.7L462.8,129.9L463.9,132.4L465.2,134.8L467,138.4L467.8,139.7L468.5,141.1L470.5,143.7L470.1,144.1L470.3,145.6L472.8,147.7L473.1,148.2L473.9,150.5L473.5,151L474,153.4L474.9,156.2L475.6,156.8L476.8,157.7L478.1,160.4L478.8,162.6L479.9,163.7L482.8,165.9L484,167.3L485.1,168.6L485.8,169.4L486.8,170.2L487.3,170.9L487.3,171.9L486.2,172.4L487,173.1L487.7,173.5L488.2,174.5L489.1,175.5L490.1,175.5L492,174.9L494.2,174.6L495.9,173.9L496.9,173.7L497.6,173.3L498.8,173.2L499.4,173.1L500.3,172.8L501.4,172.6L502.3,171.8L503.1,171.7L503.1,172.4L503,173.8L503.1,175L502.7,175.8L502.2,178.4L501.3,181L500.2,184L498.5,187.5L496.8,190.1L494.5,193.3L492.5,195.2L489.5,197.5L487.6,199.3L485.3,202.2L484.9,203.4L484.4,204L483,204.9L482.5,205.9L481.7,206L481.4,207.7L480.7,208.6L480.3,210.2L479.5,211L478.5,213.9L478.6,215.2L479.9,216.1L479.9,216.7L479.3,218.1L479.4,218.8L479.3,219.9L479.9,221.4L480.7,223.7L481.4,224.2L481.7,225.3L481.6,227.6L481.7,229.7L481.6,233.4L481.9,234.5L481.3,236.2L480.4,237.9L479,239.3L477.2,240.2L474.8,241.4L472.5,243.9L471.7,244.3L470.2,246L469.3,246.5L469.1,248.2L469.9,250L470.2,251.4L470.2,252.1L470.5,252L470.3,254.3L469.9,255.4L470.4,255.8L470,256.8L469.1,257.6L467.4,258.4L465,259.7L464.1,260.6L464.2,261.6L464.7,261.7L464.4,263L463.8,264.7L463.4,266.7L462.8,267.7L461.4,268.9L461,269.3L460.1,270.5L459.4,271.7L458.2,273.4L455.8,275.8L454.3,277.2L452.8,278.3L450.7,279.2L449.7,279.4L449.4,280L448.3,279.7L447.3,280.1L445.3,279.7L444.1,279.9L443.3,279.8L441.3,280.7L439.6,281.1L438.4,282L437.5,282.1L436.7,281.2L436.1,281.2L435.3,280.1L435.2,280.5L435,279.8L435.1,278.4L434.5,276.9L435.2,276.4L435.2,274.6L434.1,272.4L433.2,270.4L433.2,270.4L431.9,267.3L430.5,265.5L429.8,263.8L429.4,261.5L429,259.8L428.5,256.1L428.5,253.3L428.3,252L427.5,251.1L426.5,249.1L425.6,246.3L425.2,244.8L423.6,242.5L423.5,240.7L423.3,239.2L423.6,237.1L424.4,235L424.5,234L425.2,231.8L425.7,230.9L426.8,229.3L427.5,228.3L427.7,226.5L427.6,225.2L427,224.4L426.5,222.9L426,221.5L426.1,221L426.8,220.1L426.2,217.8L425.8,216.3L424.8,214.8L425,214.3L424.7,213.6L424.2,211.8L422.5,209.3L420.4,207L419.1,205L417.9,202.6L417.9,201.8L418.4,201.1L418.9,199.4L419.3,197.6L418.9,197.3L419.6,194.6L419.9,192.8L419.1,191.2L418.2,190.8L417.7,189.8L417.2,189.4L417.2,188.8L415.1,189.6L414.4,189.5L413.6,190L412,190L410.9,188.5L410.2,186.8L408.8,185.3L407.2,185.3L405.5,185.3L403.8,185.6L402.1,186.1L399,187.4L397.8,188.3L396,188.9L394.2,188.3L393.3,188.3L391.9,187.8L390.6,187.9L388.2,188.3L386.8,188.9L384.8,189.8L384.4,189.8L383.8,189.8L381.7,188.7L379.9,186.9L378.2,185.6L376.8,184.1L376.3,183.9L374.8,182.9L373.8,181.7L373.4,180.8L373.2,179.1L372.3,177.7L371.6,176.8L371,176.5L370.6,176L370.3,175L370,174.4L369.5,174.1L368.4,173.1L367.5,172.9L367.1,172.3L367.1,171.9L366.5,171.4L366.4,170.9L366.1,169.1L366.4,168L365.6,166.2L364.6,165.4L365.5,164.9L366.5,163.3L367,162.1L366.8,160.8L367.4,159.6L367.7,157.4L367.6,155.1L367.3,153.9L367.6,152.7L367.1,151.6L366.1,150.6L366.2,149.6L366.3,148.5L367.1,147.9L367.8,146.6L367.7,145.8L368.4,144.2L369.6,142.7L370.2,142.3L370.8,140.9L370.9,139.6L371.6,138.2L373,137.3L374.3,134.9L375.3,134L377.2,133.7L378.7,132.1L379.7,131.4L381.4,129.5L381,126.5L381.8,124.5L382.1,123.3L383.4,121.7L385.3,120.6L386.7,119.6L388.1,117.2L388.7,115.7L390.1,115.7L391.2,116.7L393.1,116.6L395,117.1L395.9,117.1L397.7,115.8L399.8,115.4L401,114.4L402.8,113.7L406,113.3L409.1,113.1L410.1,113.4L411.9,112.5L413.9,112.5L414.7,113L416,112.9L418,112L419.3,112.2L419.3,113.4L420.9,112.6L421.1,113L420.1,114.2L420.2,115.3L420.8,115.9L420.7,117.9L419.4,119.1L419.8,120.4L420.8,120.4L421.4,121.5L422.1,121.9L424.4,122.7L425.2,122.5L426.8,122.9L429.4,124L430.4,126.1L432.2,126.5L434.9,127.5L437.1,128.7L438,128.1L438.8,127L438.3,125.2L438.8,124L440.2,122.9L441.5,122.6L444.1,123.1L444.8,124.1L445.6,124.1L446.2,124.5L448.1,124.8L448.7,125.6L451.2,125.6L453.1,126.2L455.1,126.9L456,127.3L457.5,126.5L458.2,125.8L459.9,125.6L461.3,125.9L461.9,127.1L462.3,126.3L463.9,126.9L465.4,127L466.3,126.4L466.8,125.7L466.7,125.5L467.1,124.4L467.3,122.6L467.5,122L467.6,122L468.1,120.1L468.8,118.4L468.9,118.3L468.5,116.5L468.9,115.6L468,114.5L468.7,113.6L467.5,113.8L465.9,113.3L464.7,114.6L461.9,114.9L460.2,113.6L458.1,113.5L457.8,114.5L456.5,114.8L454.6,113.5L452.5,113.6L451.2,111.2L449.7,109.9L450.4,108.1L449.1,107L451,104.7L453.9,104.7L454.5,102.9L458,103.2L460.1,101.7L462.2,101L465.2,101L468.7,102.6L471.5,103.5L473.6,103.1L475.3,103.4L477.3,102.1L477.4,101.1L476.7,99.5L475.5,98.7L474.4,98.4L473.6,97.7L471,95.7L468.8,94.9L467,93.5L468.2,93.1L469.5,91.2L468.3,90.3L470.8,89.3L470.7,88.8L469.1,89.2L467.7,89.4L466.6,90.1L464.9,90.3L463.5,91.1L463.8,92.6L464.8,93.1L466.6,93L466.4,93.8L464.5,94.2L462.2,95.5L461.1,95.1L461.3,94L459.2,93.3L459.5,92.9L461.1,92.1L460.5,91.6L457.6,91L457.4,90.1L455.8,90.4L455.2,91.7L454.1,93.4L454.2,94L453.3,94.5L452.8,94.3L452.6,97.1L451.7,98L451.2,99.7L451.9,101L452.3,101.9L454,102.7L453.7,103.3L451.5,103.4L450.8,104.1L449.3,105.4L448.6,104.3L448.6,103.8L447.5,103.7L446.5,103.5L444.3,104.1L445.7,105.4L444.8,105.8L443.7,105.8L442.6,104.6L442.3,105.1L442.9,106.5L443.9,107.6L443.2,108.1L444.3,109.2L445.3,109.9L445.5,111.2L443.7,110.6L444.3,111.8L443.1,112.1L444,114.1L442.7,114.2L441.1,113.1L440.3,111.3L439.8,109.7L439,108.6L438,107.3L437.8,106.6L437.5,106.4L437.4,105.9L436.3,105.1L436.1,104L436.1,102.4L436.3,101.7L436,101.3L435.6,101.2L435,100.4L434.2,99.9L432.4,99.1L431.2,98.2L429.5,97.5L427.9,95.8L428.2,95.6L427.3,94.7L427.2,93.9L426,93.5L425.5,94.5L425,93.7L424.9,92.9L425,92.9L425.4,92.7L423.9,92.4L422.5,93.2L422.7,94.3L422.5,95L423.1,96.2L424.9,97.3L425.9,99.3L428.1,101.2L429.6,101.1L430,101.7L429.5,102.1L431.3,103L432.7,103.7L434.4,104.9L434.6,105.3L434.3,106.2L433.2,105.1L431.5,104.7L430.8,106.2L432.2,107.1L432.1,108.3L431.3,108.4L430.4,110.5L429.6,110.6L429.6,109.9L429.9,108.7L430.3,108.2L429.5,106.8L428.9,105.6L428.1,105.3L427.5,104.3L426.2,103.9L425.4,102.9L424,102.8L422.5,101.7L420.7,100.2L419.4,98.9L418.8,96.6L417.8,96.3L416.3,95.5L415.5,95.9L414.4,96.9L413.7,97.1L412,98.4L408.4,97.8L405.7,98.5L405.5,99.9L405.6,101.3L403.9,102.9L401.5,103.4L401.3,104.1L400.2,105.4L399.5,107.3L400.2,108.7L399.1,109.7L398.7,111.3L397.3,111.7L395.9,113.6L393.5,113.6L391.7,113.5L390.5,114.4L389.8,115.3L388.8,115.1L388.1,114.3L387.6,112.9L385.9,112.6L385.1,113.2L384.1,112.8L383.1,113.1L383.5,111.2L383.3,109.8L382.5,109.6L382.1,108.7L382.3,107.2L383,106.3L383.2,105.4L383.6,103.9L383.6,103L383.3,102.1L383.2,101.3L383.4,99.7L382.7,98.7L385.3,97L387.6,97.4L390,97.4L392,97.8L393.5,97.7L396.5,97.7L397.5,96.3L397.8,91.7L396,89.3L394.7,88.1L391.9,87.3L391.8,85.6L394.1,85.1L397.1,85.7L396.6,83.1L398.2,84.1L402.4,82.3L402.9,80.4L404.4,80L405.8,79.5L406.7,78.9L408.2,75.6L410.6,74.7L412,74.7L412.3,74.3L413.8,74.1L414.1,74.6L415.3,73.5L414.8,72.7L414.7,71.4L413.9,70.2L413.8,68L414,67.4L414.5,66.7L416,66.6L416.6,66L417.9,65.4L417.9,66.5L417.4,67.2L417.7,67.8L418.6,68.1L418.2,69L417.7,68.7L416.6,70.3L417.1,71.4L417.2,72.3L418.9,72.8L419,73.6L420.7,73.1L421.6,72.5L423.7,73.4L424.5,74.1L425.7,73.5L428.3,72.4L430.4,71.7L432.2,72.1L432.3,72.6L434,72.6L434.3,71.7L436.6,70.9L436,69.1L435.9,67.4L436.6,66.1L438.1,65.3L439.6,66.9L441,66.9L441.1,65.2L441.1,64L440.5,64.2L439.3,63.5L439,62.2L441.1,61.6L443.1,61.3L445,61.7L446.7,61.6L448.4,60.4L446.5,59.4L443.5,59.6L440.7,60.3L438.1,60.8L436.9,59.6L435.2,58.9L435.3,56.8L434.3,54.9L434.9,53.7L436.2,52.4L439.5,50.2L440.5,49.7L440.2,48.9L437.9,47.9L435.2,48.5L433.9,49.9L434.3,51.2L432,52.8L429,54.6L428.2,57.6L429.5,59.1L431.2,60.3L429.9,62.7L428.2,63.2L427.9,66.9L427.2,68.9L425.1,68.7L424.2,70.5L422.2,70.6L421.6,68.5L420,66L418.5,62.9L417.3,61.6L414.1,64.1L411.9,64.6L409.5,63.5L408.8,61.2L408.2,56.3L409.6,54.9L413.8,53.2L416.9,51L419.6,48.1L423,44.2L425.4,42.7L429.4,40.2L432.6,39.3L435.1,39.5L437.2,37.8L439.9,37.9L442.6,37.5L447.6,39L445.8,39.5L447.7,40.7L449.1,40L451.9,41.2L456.3,41.7L462.7,44L464.2,44.9L464.7,46.3L463.2,47.4L460.8,47.9L453.4,46.3L452.3,46.6L455.2,48.1L456.1,51.2L458.3,51.8L459.7,52.3L459.7,51.3L458.4,50.4L459.3,49.7L463.5,50.9L464.7,50.4L463.2,48.9L466.4,46.9L467.9,47L469.6,47.8L470.1,46.4L468.4,45.1L468.8,43.9L467.3,42.7L471.8,43.3L473.1,44.5L471.2,44.7L471.5,45.8L473,46.5L475.3,46.1L475.2,44.8L478.2,43.8L483,42.1L484.2,42.2L483.1,43.4L485.1,43.6L485.9,43L488.8,42.9L490.8,42.1L493.1,43.3L494.2,42L492.1,40.8L492.7,40.1L497.5,40.7L499.9,41.4L506.5,43.7L507.1,42.6L505,41.5L504.7,41.1L502.8,40.9L502.9,40L501.3,38.5L500.9,37.8L502.8,36.1L502.9,34.3L503.8,33.9L508,34.4L508.9,35.5L508.3,37.1L509.6,37.7L510.8,39.1L511.9,41.8L514.2,43L514.2,44.4L512.6,47.2L514.5,47.5L514.8,46.8L516.3,46.3L516.2,45.3L517,44.3L515.5,43.2L515.6,41.9L513.8,41.7L512.9,40.6L513,38.6L510.2,37L512.2,35.7L511,34.3L511.8,34.3L513.2,35.4L513.6,37.2L515.4,37.6L514,36.2L516,35.4L519.1,35.3L522.5,36.4L520.2,34.8L518.8,32.8L521.1,32.4L524.7,32.5L527.7,32.2L525.8,31.3L526.7,30L528.3,30L530.4,29.1L534,28.8L534.1,28.3L537.8,28.1L539.3,28.6L541.7,27.6L544.3,27.6L544.1,26.8L544.7,26.1L547.4,25.3L550.3,25.9L548.8,26.4L552.3,26.6L553.5,27.5L554.4,27.1L558.6,27.1L562.7,28L564.6,28.7L565.1,29.6L564,30.2L561.1,31.2L560.5,31.8L562.6,32L565.2,32.5L566.2,32.2L568,33.4L568.2,32.9L570.3,32.6L575.3,32.9L576.5,33.8L583,34.1L581.7,32.6L585.1,32.9L587.5,32.9L590.9,33.9L592.8,35.2L592.7,36L596,37.5L599.2,38.3L598.6,36.3L601.9,37.1L604,36.6L607.5,37.2L608,36.7L610.8,36.9L607.8,35.1L608.9,34.3L623.7,35.6L626.3,36.7L631.9,38.2L637.6,37.8L641,38.1L643.2,39L644.7,40.4L647.2,41L648.8,40.6L651.5,40.5L654.8,40.9L657.5,40.7L662.3,42.4L663.4,41.8L660.6,40.5L660.2,39.7L665.8,40.2L668.8,40.1L674.4,41L677.7,41.9L687.5,50ZM122.3,41.9L122.3,41.9L122.3,41.9L124.2,43.4L125.9,45.4L124.2,46.7L124.7,47.2L126.1,45.7L130,46L130.9,47.9L128.3,48.8L125.5,49L123.2,51.1L122,51.5L120.6,51.4L120.2,50.7L118.7,50.1L119.4,49.2L118.2,48.9L116.1,49.1L116.1,48.4L117.3,47.7L114.8,48.2L114.4,49.1L112.5,50L112.5,50L122.3,41.9ZM252.6,41.6L251.2,42.3L249.5,41.7L248.1,41.9L246.6,41L248.4,40.4L250.1,39.6L251.3,40.1L252,40.5L252.2,40.9ZM672,37.5L672.9,38.2L671.4,38.3L670.3,37.7L671.2,36.9L672,37.5ZM128.8,36.9L128.8,36.9L128.8,36.9L128,37.5L128.8,36.9ZM128.8,36.9L129.1,36.8L130.4,36.8L131.8,37.4L131.4,37.6L129.2,38.1L127.1,38.2ZM261,40.8L259.7,42.9L262.7,41.3L263.8,42.6L262.4,44.1L263.1,45.5L265.6,44L267.8,42.3L269.2,40.1L271.2,40.2L273.3,40.5L274.8,41.5L274.4,42.5L272.6,43.6L273.1,44.6L272.3,45.6L268.5,47.1L266.1,47.4L264.8,46.8L263.8,47.8L261.2,49.5L260.3,50.4L257.6,51.8L255.2,52L253.5,52.8L252.6,54.2L250.5,54.5L247.6,56.2L244.4,58.5L242.8,60.2L241.4,62.7L243.6,63.1L243.3,65.1L243.3,66.8L245.8,66.3L248.5,67.3L249.8,68.1L250.6,69.2L252.4,69.8L253.8,70.7L256.6,70.8L258.4,71L257.3,73L256.9,75.2L257.1,77.7L258.9,79.8L260.5,79.1L262.4,76.8L262.9,73.3L262.1,72.1L265.3,71.1L267.9,69.5L269.5,68L270,66.5L269.6,64.7L268.3,63L271.3,60.8L271.5,58.8L272.5,55.5L273.9,55.1L276.4,55.6L278,55.8L279.6,55.3L280.8,56L282.2,57.2L282.4,58L285.3,58.2L284.5,60L283.9,62.7L285.3,63L286,64.3L288.9,63.1L291.4,60.7L292.9,59.8L293.5,61.7L294.7,64.4L295.6,67L294.5,68.4L296.4,69.6L297.5,70.9L300.1,71.5L301,72.2L301.1,74.1L302.4,74.4L302.8,75.2L302.3,77.7L300.7,78.6L299.3,79.4L296.1,80.2L293.4,82L290.3,82.4L286.6,81.9L283.9,81.9L282.1,82.1L280.1,83.7L277.5,84.7L274,87.7L271.2,89.9L272.9,89.5L276.7,86.5L281,84.6L283.8,84.3L285,85.4L282.9,87L282.8,89.5L282.9,91.2L284.9,92.4L288,92L290.5,89.4L290.2,91.1L291.2,91.9L288.5,93.5L284.1,94.8L282.1,95.8L279.6,97.4L278.2,97.3L278.7,95.3L282.4,93.4L279.4,93.5L277.3,93.7L277.4,94.5L275.2,95.6L273.1,96.4L270.9,97.1L269.5,98.6L269.1,99L268.8,100.3L269.1,101.5L269.8,101.6L269.9,100.7L270.3,101.2L270,101.9L268.6,102.3L267.7,102.2L266.2,102.6L265.4,102.8L264.3,102.9L262.5,103.5L265.4,103.1L265.8,103.5L263,104.3L261.9,104.3L262,104L261.2,104.6L261.8,104.7L260.9,106.4L259.1,108.2L259.1,107.6L258.7,107.5L258.3,106.9L258.3,108.2L258.7,108.6L258.5,109.5L257.7,110.4L256.1,112.3L256,112.2L257,110.6L256.2,109.7L256.5,107.7L255.9,108.7L255.9,110.2L254.8,109.9L255.9,110.6L255.4,112.9L255.9,113L255.9,113.8L255.6,116.2L254,118L251.8,118.7L250.3,120L249.3,120.2L248.1,121.1L247.7,121.9L245.2,123.4L243.9,124.5L242.7,125.9L242,127.6L242,129.2L242.3,131.3L242.8,132.9L242.6,134L243,136.7L242.7,138.3L242.5,139.2L241.7,140.7L241.1,141L240.2,140.7L240,139.6L239.4,139.1L238.7,137.1L238.1,135.2L238,134.3L238.7,132.7L238.4,131.4L237.3,129.5L236.6,129.1L234.4,130.2L234.1,130.1L233.4,129L232.3,128.4L230.1,128.7L228.4,128.4L226.9,128.6L226,128.9L226.2,129.6L226,130.5L226.3,131L225.8,131.3L225.2,131L224.4,131.4L222.9,131.3L221.8,130.1L220,130.4L218.7,129.8L217.5,130L215.7,130.5L213.5,132.3L211.4,133.3L210,134.5L209.4,135.5L209,137.1L208.8,138.3L209,139.1L209,139.1L209,139.1L207.9,141.2L207.2,142.9L206.4,146L206,147.2L206.1,148.5L206.6,149.6L206.6,151.5L207.7,153.2L207.9,154.6L208.6,155.7L210.6,156.3L211.3,157.3L213.1,156.7L214.7,156.4L216.2,156L217.5,155.6L218.9,154.6L219.6,153.3L220.1,151.3L220.5,150.6L222,150L224.2,149.4L225.9,149.5L227.1,149.3L227.5,149.8L227.3,150.9L226,152.4L225.3,153.8L225.7,154.2L225.2,155.2L224.5,157.1L224,156.5L223.6,156.5L223.6,156.8L224,156.9L223.8,157.5L223.4,158.5L223.5,158.9L223.2,159.7L223.3,159.9L222.9,161.1L222.5,161.8L222.1,161.8L221.6,162.7L222.2,163.1L222.4,162.7L223,163L223.2,163.1L223.7,162.7L224.2,162.7L224.4,162.9L224.7,162.7L225.6,163L226.6,162.9L227.2,162.6L227.5,162.4L228.1,162.5L228.6,162.7L229.1,162.6L229.5,162.4L230.4,162.7L230.7,162.8L231.3,163.2L231.8,163.7L232.5,164.1L233,164.7L232.8,165L232.6,165.5L232.8,166.4L232.2,167.2L231.9,168.1L231.8,169.2L231.8,169.8L231.8,170.8L231.4,171L231.2,172.1L231.3,172.7L230.8,173.3L230.8,173.9L231.1,174.3L231.5,175.6L232.3,176.5L233.1,177.5L233.8,178.4L233.7,178.9L234.5,179L234.8,178.8L235.3,179.4L236.3,179.2L237.2,178.6L238.4,178.1L239.2,177.4L240.3,177.6L240.2,177.8L241.3,177.9L242.2,178.3L242.8,179L243.5,179.6L244.6,179.7L246.2,178.1L247,177.8L247.1,177L247.6,175L248.8,174L250.1,173.9L250.3,173.4L251.8,173.6L253.5,172.4L254.3,171.9L255.4,170.8L256.1,170.9L256.6,171.5L256.1,172.3L256,172.9L254.8,173.2L255.4,174.2L255.3,175.5L254.4,176.8L255,178.7L255.9,178.5L256.4,176.8L255.9,176L255.9,174.2L258.4,173.3L258.2,172.2L259,171.4L259.6,173.1L261,173.1L262.3,174.4L262.3,175.2L264.1,175.2L266.3,175L267.4,176L268.9,176.3L270.1,175.6L270.1,175L272.6,174.9L275.1,174.8L273.3,175.5L273.9,176.6L275.5,176.8L277,178L277.3,179.8L278.3,179.8L279.1,180.3L280.4,181.2L281.6,182.7L281.6,184L282.4,184L283.4,185.2L284.2,186L286.6,186.4L286.8,186L288.5,185.8L290.6,186.5L291.3,186.7L292.8,187.3L294.9,189.3L295.2,190.2L295.9,190.1L296.4,191.4L297.5,195.5L298.6,195.9L298.6,197.5L297.1,199.5L297.7,200.2L301.3,200.6L301.4,202.9L302.9,201.4L305.5,202.2L308.9,203.6L309.9,205L309.5,206.3L311.9,205.6L315.8,206.8L318.9,206.7L321.9,208.7L324.5,211.3L326.1,212L327.8,212.1L328.6,212.8L329.3,215.8L329.7,217.2L329,221.1L328,222.7L325.2,225.9L324,228.6L322.6,230.6L322.1,230.7L321.6,232.4L322,236.8L321.6,240.5L321.5,242L320.9,242.9L320.7,246.1L318.9,249.2L318.8,251.6L317.2,252.6L316.9,254.1L314.7,254.1L311.7,255L310.4,256L308.2,256.7L306.1,258.6L304.7,260.9L304.6,262.7L305,264L304.9,266.4L304.6,267.5L303.4,268.8L301.8,273L300.3,274.9L299.2,276L298.6,278.2L297.6,279.6L297,281.1L295,282.4L293.5,281.9L292.5,282.2L290.6,281.2L289.3,281.2L287.9,279.9L288,281.2L290.8,283.2L290.8,284.8L292.2,285.8L292.3,287L291,290L288.5,291.3L284.8,291.8L282.7,291.5L283.4,292.9L283.4,294.7L284,295.9L283,296.7L281.2,297L279.2,296.2L278.6,296.8L279.5,299.1L280.9,299.8L281.7,299.1L282.6,300.3L281,301L279.9,302.4L280.2,304.8L280.1,306L278.4,306L277.3,307.2L277.3,308.9L279.5,310.6L281.4,311.1L281.4,313.2L279.6,314.4L279.3,317.1L277.9,318L277.6,319.1L278.9,321.4L280.5,322.7L279.7,322.6L278.2,322.6L277.5,323.1L276.2,324L276.7,326L276,326.1L273.8,325.4L271.2,323.8L268.5,322.5L267.5,321.1L267.5,319.8L266.1,318.3L264.5,314.4L264.5,312.2L265.8,310.4L262.9,309.7L264,307.7L263.4,303.9L265.7,304.7L265.3,299.8L263.9,299.2L264.1,302.1L262.9,301.8L262.5,298.5L262,294.1L262.5,292.5L261.4,290.2L260.6,287.6L261.3,287.5L261.6,283.7L262.2,279.9L262.3,276.4L261.1,272.9L261.4,270.9L260.6,268L261.3,265.1L260.9,260.5L260.8,255.6L260.8,250.3L260.2,246.5L259.4,243.2L257.2,241.8L257,240.8L252.8,238.5L248.9,235.9L247.2,234.4L246.2,232.5L246.5,231.8L244.6,228.7L242.3,224.4L240.1,219.7L239.2,218.6L238.5,216.9L236.8,215.4L235.4,214.4L236,213.4L234.9,211.1L235.5,209.5L237.1,208L238.1,206.2L237.7,205.2L236.9,206.3L235.7,205.3L236.1,204.6L235.7,202.5L236.4,202.1L236.8,200.7L237.6,199.2L237.4,198.2L238.5,197.7L239.9,196.8L239.7,196L240.4,195.9L240.4,194.7L240.8,193.8L241.9,193.7L242.7,192.2L243.5,191L242.8,190.4L243.2,189L242.8,186.9L243.3,186.3L243.1,184.3L242.3,183L241.6,182.4L241.3,181.1L241.8,180.5L241.3,180.3L241,179.5L240,178.9L239.1,179L238.6,179.8L237.8,180.4L237.3,180.5L237.1,181L238,182.3L237.5,182.6L237.2,182.9L236.2,183L235.9,181.6L235.6,182L235,181.9L234.6,181L233.8,180.8L233.3,180.5L232.4,180.5L232.3,181L232.1,180.7L231,180.2L230.7,179.7L230.9,179.3L230.9,178.7L230.3,178.2L229.6,177.7L228.9,177.4L228.8,176.7L228.3,176.3L228.4,177L228,177.5L227.5,176.9L226.9,176.7L226.7,176.2L226.7,175.5L227,174.7L226.5,174.4L227,173.9L226.4,173.2L225.5,172.3L225.1,171.5L224.3,170.7L223.4,169.7L223.7,169.3L224,169.7L224.1,169.5L223.9,168.7L223.3,168.5L223,169.1L221.8,169.1L221.1,168.8L220.3,168.4L219.2,168.2L218.7,167.7L217.7,167.3L216.5,167.3L215.6,166.8L214.6,165.8L212.6,163.3L211.7,162.5L210.1,161.9L209,162.1L207.3,163L206.2,163.2L204.9,162.6L203.4,162.1L201.7,161.1L200.3,160.7L198.1,159.6L196.6,158.5L196.2,157.9L195.1,157.7L193.2,157L192.5,155.9L190.6,154.6L189.8,153.1L189.6,151.9L190.3,151.7L190.2,151L190.8,150.4L190.9,149.6L190.4,148.5L190.4,147.6L190,146.4L188.7,144.1L187.2,142.2L186.5,140.7L185.1,139.8L184.8,139.2L185.5,137.7L184.6,137.2L183.7,136L183.7,134.4L182.7,134.2L181.8,132.9L181.2,131.8L181.4,131.1L180.8,129.3L180.6,127.5L180.9,126.5L179.8,125.6L179.1,125.7L178.2,125.1L177.6,126L177.6,127.2L177.3,128.9L177.7,129.9L178.7,131.5L178.8,132.1L179.1,132.3L179.1,133.1L179.5,133L179.5,134.6L179.9,135.2L180.1,136L181,137.2L181.1,139.4L181.5,140.4L181.8,141.6L181.6,142.8L182.5,142.9L183.1,144L183.6,145L183.5,145.4L182.5,146.3L182.1,146.3L181.9,144.9L180.9,143.5L179.7,142.4L178.8,141.8L179.3,140L179.3,138.8L178.6,138L177.5,137L177.1,137.3L176.8,136.6L175.7,136.1L174.9,134.7L175.1,134.5L175.9,134.7L176.9,133.8L177.2,132.7L176.2,131L175.2,130.4L174.9,128.9L174.7,127.3L174.4,125.4L174.2,123.3L174.3,122.1L173.5,120.8L172.7,120.5L172.7,119.8L171.7,119.7L171.2,119L169.5,118.8L169.2,118.4L169.4,117.1L168.5,114.8L168.1,111.5L168.4,110.9L167.9,110.2L167.3,108.2L167.8,106.3L167.4,105L168.7,103.1L169.5,101L169.7,99.3L171.5,97.1L174.1,92.9L175.3,89.8L175.8,87.8L175.9,86.7L176.3,86.3L178.5,87.1L178.3,89.2L179.1,88.6L179.8,86.7L180.2,84.9L180,84.9L177.8,82.6L177.1,81.6L174.5,80.7L174.7,78.7L175.8,77.3L174.2,76.4L175.1,74.6L174,72.9L174.8,71.8L174.4,71L173.4,70.3L174.3,68.3L173.4,66.6L174,64.5L172.5,64.4L169.8,64.3L168.4,63.7L166.7,61.5L165.4,61.1L163.1,60.3L160.7,60.5L158.3,59.5L157.1,58.6L154.9,59L153.9,60.5L152.9,60.7L150.5,61.1L148.4,61.8L146.2,62.3L147.1,61L149.7,58.9L152.1,58.3L152.1,57.7L148.9,58.9L146.5,60.3L142.7,61.9L143,62.9L140.1,64.5L137.5,65.4L135.2,66L133.9,67L130.3,68.1L128.9,69.2L126.1,70.1L125,69.9L122.9,70.6L120.5,71.3L118.4,72L114.9,72.7L115,72.3L117.8,71.3L120,70.6L122.9,69.4L125.2,69.1L126.9,68.2L130.4,66.9L131.1,66.5L133.1,65.7L134.8,64.1L136.8,62.8L134.3,63.4L134.1,63.1L132.5,63.9L132.4,62.8L131.2,63.5L131.6,62.5L129.1,63.3L128.1,63.3L129.1,62L130.2,61.3L129.8,60.5L127.3,60.9L126.8,59.9L126.2,59.4L127.4,58.2L127,57.3L128.9,56.1L131.4,54.9L133.1,53.8L134.6,53.7L135.4,54L137.7,53L138.7,53.2L140.6,52.5L141.3,51.6L140.7,51.2L142.8,50.4L141.7,50.4L139.6,50.9L138.6,51.3L137.8,50.9L135.3,51.1L133.5,50.6L133.7,49.8L133,48.6L136.2,47.7L140.8,46.7L142.1,46.7L140.8,47.7L144.2,47.7L144.3,46.4L143.2,45.6L143.2,44.6L142.7,43.8L141.3,43.1L143.4,42.1L146.2,42L149.2,41.1L150.7,40.1L153.3,39.2L155.1,39L159,38.1L160.2,38.2L163.7,37.2L165.6,37.6L165.7,38.5L166.8,38.1L169.2,38.2L168.6,38.7L170.6,39L172.3,38.8L174.9,39.4L177.6,39.6L178.5,39.9L180.9,39.6L182.6,40.1L184,40.4L186.4,40.9L187.8,41.9L189.3,42L191.4,41.2L193.9,40.6L195.9,40.8L199,40L202,39.5L202.3,40.3L203.9,39.8L205.1,38.9L205.9,39.1L206.9,40.9L210.1,39.5L209,41L211.2,40.7L212.3,40.1L214,40.2L215.6,41.1L218.6,41.8L220.5,42.2L222.1,42L223.4,43L220.4,44L222.9,44.5L227.3,44.2L228.9,43.9L229.6,45.1L232.1,44.1L231.1,43.2L232.6,42.5L234.6,42.4L236,42.2L236.9,42.7L237.7,43.8L239.5,43.6L241.6,44.5L244.3,44.2L246.5,44.3L247.2,43L248.8,42.7L250.7,43.4L249.5,45.3L251.5,43.7L252.7,43.7L254.8,41.7L253.9,40.5L252.7,39.7L254.3,37.5L257.1,36.1L258.9,36.4L259.8,37.3L260.4,39.5L258.4,40.4ZM230.7,33.8L229.1,34.7L233,34.1L234.2,35.1L236.7,34.1L237.6,34.7L237.2,36.6L238.6,35.8L239.2,33.8L240.7,33.6L241.9,33.9L243,34.6L242.4,36.5L241.8,37.9L243.6,38.9L245.7,39.8L244.9,40.7L242.3,40.8L242.7,41.6L241.7,42.3L239.1,42L236.8,41.5L235,41.6L231.6,42.3L226.7,42.6L224.5,42.8L224.4,41.8L222.7,41.3L221.2,41.5L220.6,39.9L221.8,39.7L224.4,39.4L226.5,39.5L228.8,39.1L226.2,38.7L222.8,38.8L220.7,38.8L220.5,38.1L224.7,37.3L222.4,37.3L220.2,36.8L222.7,35.3L224.5,34.6L229.5,33.4ZM245.5,33.2L243.2,34.5L241.9,33.1L242.7,32.9L244.7,32.8ZM286.8,33.8L286.6,34.3L285,34.3L283.5,34.3L281.7,34.5L281.3,34.4L280.3,33.4L280.8,32.7L281.6,32.6L284.8,32.8ZM271.7,33.7L272.1,34.9L274.4,33.4L278.7,32.6L280,34.6L279,35.8L282.3,35.3L284.2,34.5L286.9,35.5L288.4,36.4L288.2,37.2L291.2,36.8L292.1,38L295.4,38.8L296.3,39.6L296.9,41.5L293.6,42.4L296.6,43.7L298.9,44.1L300.4,46L302.8,46.1L301.7,47.6L297.9,50L296.3,49.1L294.7,47.1L292.5,47.4L291.8,48.5L292.9,49.7L294.7,50.7L295.1,51.2L295.3,53.3L294.2,54.8L292.3,54.2L289,52.6L290.5,54.4L291.7,55.6L291.6,56.4L287.6,55.5L284.6,54.3L283.1,53.3L283.9,52.7L282,51.6L280.2,50.6L279.9,51.2L275.1,51.5L274.1,50.8L275.9,49.3L278.9,49.3L282.3,49L282.2,48.3L283.2,47.3L286.2,45.3L286.2,44.4L286,43.7L284.1,42.7L281.3,42L282.6,41.5L281.6,40.3L280.4,40.2L279.5,39.5L278.4,40.1L275.5,40.4L270.1,39.9L267.3,39.3L265,39L264.2,38.4L266.3,37.5L264.2,37.5L265,35.5L267.4,33.8L269.4,33L273.6,32.5ZM252.2,32.4L253.7,32.8L256.5,32.6L256.5,33.1L254.4,34L256,34.9L254.5,36.6L251.5,37.4L250.1,37.2L249.6,36.4L247.1,35L247.6,34.3L250.4,34.6L249.8,33.3ZM612.8,33.6L610.5,33.6L607.3,33.4L606.9,33.3L607.5,32.6L609.1,32.4L612,33.1ZM261.3,34.5L258.7,35.9L257,35.8L257.3,34.1L258,33.2L259.4,32.4L261.3,31.9L264.3,31.9L266.8,32.4L263.3,34.1ZM218.3,37.1L213.5,38.1L213.5,37.2L210.9,36.2L212,35.6L214.7,34L217.2,32.7L216.9,31.6L222.2,31.3L223.9,31.7L227.5,31.8L228.4,32.3L229.3,33.1L227,33.6L222.1,34.9L219.1,36.3ZM619.1,30.1L618.3,30.8L615.8,30.7L612.2,29.9L611.8,29.3L614.9,29.6ZM263.8,30.3L262.4,31L260.4,30.9L259,30.4L260.5,29.5L263,29L263.7,29.7ZM609.8,29.2L610.3,30.6L604.9,30.5L603,31L598.7,29.8L598,28.5L599.5,28.2L603.4,28.2ZM259.3,27.1L259.7,27.9L259,28.9L257.2,30.2L254.6,30.4L253.3,30.1L254.3,29.1L251.8,29.2L252.9,27.8L254.4,27.8L257.1,27.2L259,27.3ZM244.6,28L244.5,28.7L246.1,28.4L247.5,28.5L247,29.4L245.3,30.2L240.2,30.5L235.7,31.3L233.5,31.4L233.9,30.8L237.6,29.9L230.9,30.2L229.2,29.8L232.9,28L234.8,27.5L238.2,28.1L239.7,29.2L242.1,29.4L241.7,27.6L243.6,27L244.9,27.2ZM487.3,38.4L486.5,38.6L481.4,38.3L480.7,37.5L477.8,37L477.1,35.9L478.5,35.5L478,34.4L480.3,32.8L478.9,32.6L481.6,30.9L480.9,30.1L483.6,29.1L487.8,27.9L492.4,27.6L494.5,26.9L497.1,26.7L498.5,27.4L497.9,28L493.3,28.9L489.3,29.8L485.7,31.5L484.3,33.4L482.8,35.2L483.8,36.8ZM265.4,26.4L266.5,27L269.3,27L270,27.6L269.2,28.3L270.5,28.7L271.1,29.1L273,29.2L275,29.4L277.6,29L280.6,28.8L282.9,28.9L283.9,29.6L283.8,30.4L282.5,30.9L280.1,31.3L278.4,31.1L274,31.3L270.9,31.4L268.7,31.1L265.3,30.5L265.6,29.5L266.1,28.6L265.3,27.8L262.5,27.6L261.4,27L262.5,26.3ZM235.8,25.4L234.2,26.8L232.4,27.4L231,27.5L227.5,28.3L224.9,28.6L223.4,28.2L227.3,26.8L231.4,25.7L233.6,25.7ZM267.2,25.7L266.5,25.7L264,25.6L264,25.1L266.8,25.1L267.5,25.5ZM244.4,25.3L241.2,25.9L239.7,25.3L241.5,24.7L243.7,24.5L245.4,24.8ZM434.9,25.1L431.9,25.8L429.3,25.4L430.2,24.9L429.2,24.4L432,24L432.7,24.7ZM246.8,23.8L244.7,24.1L242.4,24.1L242.7,23.9L244.7,23.3L245.3,23.4ZM265.2,24.7L262.8,25.1L262.1,24.7L262.1,24L262.6,23.3L264.4,23.4L265.1,23.5L266.2,24.1ZM259.7,24.2L259.6,25L257.5,24.8L255.7,24.2L252.7,24.2L254.5,23.6L253.3,23.2L253.9,22.6L256.4,22.8L259.5,23.4ZM547.3,24.3L540.1,25L540.4,22.7L541.3,22.5L542.5,22.6L547,23.6ZM425.2,21.9L430,23.2L426.6,23.8L426,25.1L424.9,25.5L424.4,26.9L422.7,27L419.5,25.9L420.7,25.3L418.5,24.8L415.6,23.3L414.4,22L418.1,21.4L418.9,22L420.9,21.9L421.3,21.4L423.3,21.3ZM434.7,20.7L437.6,21.3L435.8,22.2L431.9,22.4L427.7,22.1L427.4,21.7L425.4,21.6L423.7,20.9L427.9,20.4L429.9,20.8L431.2,20.3ZM469.7,20.5L468,20.7L466.8,20.8L466.8,21.1L465.3,21.4L463.6,21L464.1,20.5L461.1,20.4L463.6,20.1L465.6,20.1L466.2,20.6L466.7,20.2L467.9,19.9L470.1,20.3ZM539.2,23.3L536.3,23.5L532,23L529,22.4L526.8,21.2L524.6,20.8L527,19.7L529.5,19.4L533.1,20.2L537.9,21.8ZM280,22L281.2,22.5L278.8,23L275.1,24.3L272.5,24.4L269.8,24.2L269,23.5L269.6,22.9L271.1,22.4L268.6,22.4L267.6,21.9L267.5,21.1L269.2,20.4L270.7,19.9L272.2,19.8L272,19.4L275.3,19.4L276.1,20.2L278,20.6L280,20.9ZM310.1,16.6L313.5,16.7L316.1,16.9L318.2,17.3L317.8,17.7L314,18.3L310.5,18.6L309,19L311.9,19L308,19.9L305.4,20.4L302,21.7L299,22L297.8,22.4L293.5,22.5L295.2,22.7L294,23.1L294.6,23.9L292.8,24.5L290.3,25L289.1,25.7L286.7,26.2L286.6,26.6L289.1,26.5L288.8,27L284.3,28.1L280.9,27.6L276.5,27.9L274.5,27.6L271.9,27.5L272.4,26.7L275.3,26.3L275.7,25L276.6,24.9L279.8,25.6L278.8,24.5L276.8,24.2L278.5,23.5L281.3,23.1L282.2,22.5L280.8,21.8L281,21L284.7,21.1L285.6,21.2L288.3,20.6L285.4,20.5L280.6,20.6L278.7,20L278.3,19.4L277.2,18.9L277.5,18.4L279.8,18.1L281.4,18L284.3,17.8L287,17.2L288.5,17.3L289.5,17.7L291.4,16.9L293.4,16.7L295.9,16.6L300,16.5L300.5,16.6L304.6,16.4L307.3,16.5ZM364.7,16L372.5,17.1L369.9,17.7L364.7,17.8L357.5,17.9L358.1,18.2L362.9,18L366.7,18.5L369.5,18.1L370.4,18.6L368.7,19.5L372.3,19L378.9,18.4L382.9,18.6L383.5,19.3L377.8,20.5L377,20.8L372.5,21.1L375.7,21.2L373.9,22.4L372.5,23.5L372.2,25.5L373.7,26.6L371.5,26.7L369,27.3L371.5,28.2L371.6,29.8L370,30L371.6,31.6L368.3,31.7L369.9,32.5L369.3,33.1L367.2,33.4L365.1,33.4L366.7,34.7L366.6,35.6L363.8,34.8L362.9,35.3L364.9,35.8L366.6,37L367,38.5L364.2,38.9L363.2,38.2L361.5,37L361.8,38.4L359.8,39.4L363.8,39.5L365.9,39.6L361.5,41.3L357,42.9L352.3,43.6L350.6,43.6L348.8,44.4L346.2,46.5L342.4,47.9L341.3,48L339.1,48.5L336.7,49L335,50.3L334.6,51.7L333.4,53.1L330.3,54.8L330.5,56.4L329.3,58.2L327.9,60.3L325.6,60.4L323.6,58.6L320.3,58.6L319,57.5L318.6,55.4L316.6,52.8L316.2,51.4L316.6,49.6L315.1,47.7L316.2,46.2L315.4,45.5L317.8,43.1L320.4,42.4L321.3,41.5L322.2,40L320.2,40.7L319.3,41L317.8,41.3L316.1,40.6L316.6,39.3L317.6,38.2L319,38.2L321.9,38.7L319.8,37.5L318.7,36.8L317.1,37.1L316,36.6L318.4,34.8L317.8,34.1L317.2,32.8L316.3,30.8L314.8,30.1L315.2,29.3L311.9,28.2L308.9,28.1L305,28.2L301.5,28.3L300.1,27.7L298.4,26.6L302.5,26L305.4,25.9L299.6,25.5L296.9,24.7L297.6,24.1L303.4,23.2L309.1,22.4L310,21.8L306.8,21.2L308.4,20.6L314,19.4L316.1,19.3L316.1,18.6L319.5,18.2L323.8,17.9L327.9,17.9L329.1,18.4L333.2,17.6L336,18.1L337.8,18.2L340.3,18.7L337.6,17.9L338.1,17.3L343.1,16.4L347.7,16.5L349.7,16L354.3,15.8Z';
const COUNTRY_POINTS = {"AD":[402.9,99.8],"AE":[507.3,143.7],"AF":[526.5,120.3],"AG":[276.3,159.8],"AI":[274,157.1],"AL":[437.4,103.1],"AM":[484,105.1],"AO":[435.4,228.9],"AQ":[506.1,385.5],"AR":[276.1,281.4],"AS":[56.8,233.6],"AT":[425.4,88.1],"AU":[649.1,229.2],"AW":[259,170.6],"AX":[433.1,60],"AZ":[489.1,104.9],"BA":[432.6,96],"BB":[280.1,169],"BD":[578.3,143.8],"BE":[408.2,81.1],"BF":[396.5,171.2],"BG":[446.6,99.2],"BH":[499.3,138.7],"BI":[460.6,207.9],"BJ":[404.7,177.4],"BL":[274.3,157.9],"BM":[275.1,123.8],"BN":[632.4,189.5],"BO":[270.4,239.2],"BR":[292.5,225.1],"BS":[246.1,141.8],"BT":[577,135.4],"BW":[447.2,252.2],"BY":[448.8,74.7],"BZ":[222.4,159.6],"CA":[233.7,63.5],"CD":[448,206.7],"CF":[441.5,184.6],"CG":[430.9,202],"CH":[414.9,89.9],"CI":[388.7,182.1],"CK":[82.5,249.9],"CL":[264.1,281],"CM":[425.8,186.7],"CN":[596.1,113.4],"CO":[251.8,190.8],"CR":[229.9,176.6],"CU":[243.3,149.1],"CV":[352.5,164.5],"CW":[261,171.3],"CY":[463.1,117.7],"CZ":[427.3,83.2],"DE":[418.3,80.2],"DJ":[485.8,172.4],"DK":[416,68.6],"DM":[276.8,163.7],"DO":[259.3,155.6],"DZ":[405.1,133.9],"EC":[240.9,203.4],"EE":[443.4,63.3],"EG":[458.6,137.7],"EH":[375.8,143],"ER":[478,163.9],"ES":[393.3,104.9],"ET":[480.1,179.8],"FI":[442.1,51.5],"FJ":[755.9,241.9],"FK":[296.6,321.4],"FM":[720.5,183.8],"FO":[388.7,55.9],"FR":[404.5,90.4],"GA":[423.9,201.4],"GB":[395.8,74],"GD":[275.6,171.5],"GE":[480.7,100.6],"GG":[395.4,83.8],"GH":[397.5,181.3],"GL":[338,33.9],"GM":[369,168.4],"GN":[377.9,175.5],"GQ":[421.3,196.3],"GR":[442.4,107],"GS":[336.5,327.2],"GT":[218.7,163.1],"GU":[691.4,168.4],"GW":[369.9,171.6],"GY":[280.4,188.8],"HK":[626.2,147.2],"HM":[528.3,324.4],"HN":[226,165.2],"HR":[430,93.7],"HT":[254.9,155.5],"HU":[435,89.1],"ID":[631.4,200.4],"IE":[385.8,75.5],"IL":[467.7,125.9],"IM":[392.1,73.1],"IN":[557.5,146.3],"IO":[546.7,217.2],"IQ":[484.2,122.2],"IR":[504.9,123.3],"IS":[370.3,50],"IT":[422.7,97.6],"JE":[396.2,84.4],"JM":[245.5,157.3],"JO":[471.1,126.4],"JP":[661.8,113.6],"KE":[476.7,198.6],"KG":[538.6,102.3],"KH":[611.4,170.1],"KI":[80.6,195.6],"KM":[487.4,227.4],"KN":[274.4,159.3],"KP":[638,105.4],"KR":[643,114.1],"KW":[492.6,130.9],"KY":[237.9,154.6],"KZ":[520.8,86.3],"LA":[607.3,156.5],"LB":[468.8,120],"LC":[277.3,167.3],"LI":[417.2,89.1],"LK":[563.4,182.1],"LR":[381.1,184.8],"LS":[454.9,269.7],"LT":[441.1,70.6],"LU":[410.8,83.1],"LV":[442.4,67.3],"LY":[435.4,136.4],"MA":[383,129.9],"MC":[413.6,97],"MD":[451.5,89],"ME":[435.6,99.2],"MF":[273.9,157.5],"MG":[493.2,245.4],"MH":[746.7,183.3],"MK":[440.3,102],"ML":[392.8,159.3],"MM":[591.8,150.2],"MN":[586.6,89.5],"MO":[625.1,147.7],"MP":[692.7,164.3],"MR":[379.4,152.4],"MS":[275.4,160.6],"MT":[427.5,115.4],"MU":[514.6,247.7],"MV":[549.1,190.1],"MW":[469,231],"MX":[198.2,143.7],"MY":[632.7,191.5],"MZ":[471.3,240.4],"NA":[434.1,251.9],"NC":[728.8,250.2],"NE":[418.7,159.1],"NF":[727.3,268.4],"NG":[416.3,177.5],"NI":[228.7,169.8],"NL":[409.9,77.4],"NO":[419.6,52.5],"NP":[564,133.4],"NR":[738.9,201.2],"NU":[61,244.8],"NZ":[713.6,303.5],"OM":[511.5,151.6],"PA":[237.9,180],"PE":[249.5,221.4],"PF":[101.1,241.5],"PG":[692.2,215.5],"PH":[643.6,162.5],"PK":[534.5,129.6],"PL":[434.1,77.8],"PM":[298.1,89.6],"PN":[146.8,257.4],"PR":[267.1,157.1],"PS":[468.1,124.7],"PT":[385,106.5],"PW":[672.5,182.4],"PY":[284.4,254.6],"QA":[500.8,140.4],"RO":[445.5,92.1],"RS":[438.2,95.9],"RU":[551.4,48.1],"RW":[460.7,204.7],"SA":[488.2,143.3],"SB":[723.7,222.6],"SC":[512.5,210.9],"SD":[460,162.5],"SE":[426.5,55.3],"SG":[610.7,196.8],"SH":[388.5,237.5],"SI":[426.9,91.5],"SK":[434.9,85.5],"SL":[376.2,179.9],"SM":[422.9,96.5],"SN":[370.9,166.2],"SO":[492.6,188.9],"SR":[286.6,190.3],"SS":[461.3,182.8],"ST":[413.4,199.4],"SV":[221.2,167.7],"SX":[273.9,157.6],"SY":[473.5,117.5],"SZ":[461.8,262.5],"TC":[257.6,148.7],"TD":[437.4,164.1],"TF":[524.1,315.8],"TG":[402,180],"TH":[602.9,164.5],"TJ":[533.8,109.2],"TL":[654.7,220.7],"TM":[511.7,107.8],"TN":[418.3,119.7],"TO":[51.8,249.8],"TR":[466.6,107.9],"TT":[276.2,175.5],"TW":[639,144.1],"TZ":[470.5,214.7],"UA":[456,84.4],"UG":[465.7,197],"US":[214.9,106],"UY":[292.1,277.3],"UZ":[517.6,101.6],"VA":[423.1,101.3],"VC":[276.8,168.9],"VE":[266,183.3],"VG":[270.9,156.7],"VI":[270.4,158.3],"VN":[613.1,161.1],"VU":[735,235.8],"WF":[41.8,233.6],"WS":[53,232],"YE":[495.3,162.5],"ZA":[449.1,268.2],"ZM":[456,231.6],"ZW":[459.6,244.7],"BV":[405.9,327.3],"CX":[613.3,224.7],"CC":[595.1,228.7],"GF":[292.3,190.6],"GI":[389.8,114.8],"GP":[276.6,161.9],"MQ":[277.4,165.6],"YT":[491,230.1],"RE":[510.4,249.7],"SJ":[425.2,23.9],"TK":[52.2,221.1],"TV":[762.5,220],"UM":[71.6,185],"BQ":[262.4,171.3],"XK":[438.7,99.6]};
// END GENERATED MAP
