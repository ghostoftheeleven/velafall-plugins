// Shared labels, formatters and HTML controls. No SDK or mutable per-mount state.
export const PAGE_SIZE = 50;

export const SEV_LABEL = {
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

export const CAT_LABEL = {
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

export const NODE_STATUS_LABEL = {
  running: 'Работает',
  stopped: 'Остановлен',
  error: 'Ошибка',
  not_installed: 'Не установлен',
};

export const NODE_STATUS_CLASS = {
  running: 'bg-ok-soft text-ok',
  stopped: 'bg-warn-soft text-warn',
  error: 'bg-bad-soft text-bad',
  not_installed: 'bg-soft text-muted',
};

export const ALERT_STATUS_LABEL = {
  open: 'Открыт',
  ack: 'В работе',
  investigating: 'Расследование',
  contained: 'Локализован',
  resolved: 'Решён',
  false_positive: 'Ложный',
};

export const ALERT_STATUS_CLASS = {
  open: 'bg-bad-soft text-bad',
  ack: 'bg-info-soft text-info',
  investigating: 'bg-warn-soft text-warn',
  contained: 'bg-accent-soft text-accent',
  resolved: 'bg-ok-soft text-ok',
  false_positive: 'bg-soft text-muted',
};

export const PORT_CLASS_LABEL = {
  panel: 'Панель',
  baseline: 'Одобрен',
  local: 'Локальный',
  unexpected: 'Неожиданный',
};

export const PORT_CLASS_STYLE = {
  panel: 'bg-info-soft text-info',
  baseline: 'bg-ok-soft text-ok',
  local: 'bg-soft text-muted',
  unexpected: 'bg-bad-soft text-bad',
};

export const TG_LEVEL_LABEL = {
  off: 'Выкл',
  critical: 'Только критические',
  high: 'Высокие и выше',
  medium: 'Средние и выше',
};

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

// Keep only the disclosure state on rerender.
export function disclosure(root, key, label, content, initiallyOpen = false) {
  if (!content.trim()) return '';
  const open = root.querySelector?.(`details[data-panel="${key}"]`)?.open ?? initiallyOpen;
  return `<details data-panel="${key}" ${open ? 'open' : ''} class="min-w-0 rounded-lg bg-paper px-3 text-sm">
    <summary class="cursor-pointer min-h-10 py-2.5 text-sm font-medium text-brand">${esc(label)}</summary>
    <div class="space-y-2 pb-3">${content}</div>
  </details>`;
}

export function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

export function icon(name, className) {
  return (ICONS[name] || ICONS.shield).replace('<svg ', `<svg class="${className}" `);
}

export function num(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

export function fmtNum(value) {
  return num(value).toLocaleString('ru-RU');
}

export function fmtTime(value) {
  const time = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(time)) return '—';
  return new Date(time).toLocaleString('ru-RU', {
    day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

export function fmtTimeShort(value) {
  const time = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(time)) return '—';
  return new Date(time).toLocaleString('ru-RU', {
    day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit',
  });
}

export function fmtAgo(value) {
  const time = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(time)) return '—';
  const diff = Date.now() - time;
  if (diff < 60000) return 'только что';
  if (diff < 3600000) return `${Math.floor(diff / 60000)} мин назад`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)} ч назад`;
  return fmtTimeShort(value);
}

export function evTs(ev) {
  return ev?.ts ?? ev?.created_at ?? ev?.timestamp ?? ev?.time ?? null;
}

export function catLabel(cat) {
  return CAT_LABEL[cat] || cat || '—';
}

export function sevBadge(sev) {
  const key = String(sev || 'info').toLowerCase();
  return `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${SEV_CLASS[key] || SEV_CLASS.info}">${esc(SEV_LABEL[key] || sev || '—')}</span>`;
}

export function catBadge(cat) {
  return `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-accent-soft text-accent">${esc(catLabel(cat))}</span>`;
}

export function modalShell(innerHtml, { maxWidth = '42rem' } = {}) {
  return `<div data-modal-backdrop style="position:fixed;inset:0;z-index:60;background:rgb(0 0 0 / 0.65);display:flex;align-items:center;justify-content:center;padding:1rem;">
    <div role="dialog" aria-modal="true" aria-labelledby="sirena-dialog-heading" class="bg-card border border-line rounded-2xl w-full" style="max-width:${maxWidth};max-height:88vh;display:flex;flex-direction:column;box-shadow:var(--shadow-pop);">
      ${innerHtml}
    </div>
  </div>`;
}

export function modalHeader(title, subtitle = '') {
  return `<div class="flex items-center justify-between gap-2 px-5 py-4 border-b border-line shrink-0">
    <div class="min-w-0">
      <div id="sirena-dialog-heading" class="text-base font-semibold text-ink">${esc(title)}</div>
      ${subtitle ? `<div class="text-xs text-muted mt-0.5 truncate">${esc(subtitle)}</div>` : ''}
    </div>
    <button type="button" data-modal-close class="inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg border border-line bg-soft text-muted btn-press" aria-label="Закрыть">${icon('x', 'h-4 w-4')}</button>
  </div>`;
}

export const ALERT_CLOSED = new Set(['resolved', 'false_positive', 'dismissed']);
export const BUILTIN_RULE_LABEL = {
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

export const INPUT_CLS = 'w-full rounded-lg border border-line bg-paper px-3 py-2 text-sm text-ink';
export const BTN = 'min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50';
export const BTN_PRIMARY = 'min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50';
export const BTN_BAD = 'min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50';

export const ORIGINS = { live:'Linux', panel:'Панель', windows:'Windows', import:'Импорт', archive:'Архив' };
export const HUNT_ORIGINS = {live:'Рабочие данные', import:'Импорт', archive:'Архив', all:'Все источники'};
export const ENTITY_LABELS = {ip:'IP-адрес', user:'Пользователь', process:'Процесс', file:'Файл', host:'Сервер', container:'Контейнер'};
export const ENTITY_FIELDS = {ip:'source.ip', user:'user', process:'process', file:'file', host:'host', container:'entity_id'};
export const FIELD_LABELS = {
  event_type:'Тип события', src_ip:'IP источника', username:'Пользователь', server_id:'Сервер', category:'Категория',
  severity:'Критичность', country:'Страна', asn:'ASN', src_port:'Порт источника', dst_ip:'IP назначения', dst_port:'Порт назначения',
  process_name:'Процесс', pid:'PID', file_path:'Файл', mitre_tactic:'Тактика MITRE', mitre_technique:'Техника MITRE',
  actor_key:'Идентификатор субъекта', entity_id:'Идентификатор объекта', origin:'Источник', source_origin:'Исходный источник', title:'Заголовок', summary:'Описание',
  cmdline:'Командная строка', raw_log:'Исходная запись', match_text:'В тексте',
};
export const ALL_KEYS = Object.keys(FIELD_LABELS);
export const GROUP_KEYS = ALL_KEYS.filter(key => !['title','summary','cmdline','raw_log','match_text'].includes(key));
export const HUNT_LABELS = {...FIELD_LABELS,id:'Номер события',count:'Число повторов',server_label:'Имя сервера',details_json:'Подробности JSON'};
export const NUMERIC_KEYS = ['id','count','server_id','pid','asn','src_port','dst_port'];
export const HUNT_FIELDS = {src_port:'source.port',asn:'source.asn',dst_ip:'destination.ip',dst_port:'destination.port',event_type:'event.type', username:'user', src_ip:'source.ip', country:'source.country', server_id:'host', process_name:'process', file_path:'file'};
export const QUERY_OPS = {'=':'равно','!=':'не равно','~':'содержит','^=':'начинается с','$=':'заканчивается на'};
export const list = value => Array.isArray(value) ? value : [];
export const rowsOf = dict => Object.entries(dict);
export const empty = text => `<p class="sv-blank">${esc(text)}</p>`;
export const errorNotice = text => text ? `<div class="sv-error" role="alert">${esc(text)}</div>` : '';
export const help = text => `<div class="sv-note">${esc(text)}</div>`;
export const pill = (value,tone='muted') => `<span class="sv-counter text-${tone}">${esc(value)}</span>`;
export const isEvidence = item => !item?.origin || ['live','panel','windows'].includes(item.origin);
export const isLinux = item => (!item?.origin || item.origin === 'live') && Number(item?.server_id) > 0;
const riskTone = risk => num(risk)>=80 ? 'bad' : num(risk)>=50 ? 'warn' : 'muted';

export function utcStamp(value, part = 'full') {
  const ms = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(ms)) return '—';
  const iso = new Date(ms).toISOString();
  if (part === 'clock') return iso.slice(11,19);
  if (part === 'date') return iso.slice(0,10);
  if (part === 'field') return iso.slice(0,16);
  return iso.slice(0,19).replace('T',' ') + ' UTC';
}

export function utcInput(value) {
  if (!value) return '';
  const stamp = Date.parse(value + 'Z');
  if (!Number.isFinite(stamp)) throw new Error('Проверьте время в UTC.');
  return new Date(stamp).toISOString();
}

export function checkPeriod(from,to) {
  if (from && to && Date.parse(from) > Date.parse(to)) throw new Error('Начало периода должно быть раньше окончания.');
}

export function fmtBytes(value) {
  if (value == null || !Number.isFinite(Number(value))) return '—';
  const units = ['Б','КиБ','МиБ','ГиБ','ТиБ'];
  let amount = Number(value), i = 0;
  while (Math.abs(amount) >= 1024 && i < units.length - 1) { amount /= 1024; i++; }
  return amount.toLocaleString('ru-RU',{maximumFractionDigits:2}) + ' ' + units[i];
}

export function svOptions(options,selected) {
  return options.map(([key,label]) => `<option value="${esc(key)}"${String(key) === String(selected) ? ' selected' : ''}>${esc(label)}</option>`).join('');
}

export function svField(key,label,value,options=null,attrs='') {
  const common = `data-sv-field="${esc(key)}" class="${INPUT_CLS}" ${attrs}`;
  const control = options ? `<select ${common}>${svOptions(options,value)}</select>`
    : `<input ${common} value="${esc(value)}" />`;
  return `<label class="sv-label"><span>${esc(label)}</span>${control}</label>`;
}

export function svText(key,label,value,attrs='') {
  return `<label class="sv-label"><span>${esc(label)}</span><textarea data-sv-field="${esc(key)}" class="${INPUT_CLS} sv-code" spellcheck="false" ${attrs}>${esc(value)}</textarea></label>`;
}

export function svCheck(key,label,checked,attrs='') {
  return `<label class="sv-check"><input type="checkbox" data-sv-field="${esc(key)}" ${checked ? 'checked' : ''} ${attrs}/>${esc(label)}</label>`;
}

/** @param {string|number} [value] A text value, item ID or page offset. */
export function svBtn(action,label,value='',cls=BTN,disabled=false,extra='') {
  return `<button type="button" class="${cls}" data-sv="${esc(action)}" data-value="${esc(value)}"${disabled ? ' disabled' : ''} ${extra}>${esc(label)}</button>`;
}

export function svTabs(action,label,items,current) {
  return `<div class="sv-group" role="group" aria-label="${esc(label)}">${items.map(([id,text])=>svBtn(action,text,id,'btn-press',false,`aria-pressed="${id===current}"`)).join('')}</div>`;
}

export function svFacts(data) {
  const content = data.filter(([,v])=>v!==null && v!==undefined && v!=='')
    .map(([k,v,mono]) => `<dt>${esc(k)}</dt><dd${mono?' class="sv-mono"':''}>${esc(v)}</dd>`).join('');
  return content ? `<dl class="sv-facts">${content}</dl>` : '';
}

export function svPager(action,offset,total,size=PAGE_SIZE) {
  const start = num(offset);
  return `<div class="sv-between"><span class="sv-note">${fmtNum(total ? start+1 : 0)}–${fmtNum(Math.min(start+size,total))} из ${fmtNum(total)}</span>
    <div class="sv-actions">${svBtn(action,'Назад',Math.max(0,start-size),BTN,!start)}${svBtn(action,'Вперёд',start+size,BTN,start+size>=total)}</div></div>`;
}

export function svSignal(data) {
  return `<span class="sv-counter text-${riskTone(data.risk)}" title="Оценка риска">${data.risk == null ? '—' : fmtNum(data.risk)}</span>`;
}

export function svOrigin(item) {
  const origin = item.origin || 'live';
  return `<span class="text-xs ${isEvidence(item)?'text-muted':'text-warn'}">${esc(ORIGINS[origin] || origin)}</span>`;
}

export function svGroup(group) {
  return Object.entries(group || {}).map(([key,v]) => `${FIELD_LABELS[key] || key} · ${v}`).join(' / ');
}

export function statCard(label, value, sub = '', iconName = 'activity', tone = '', target = '') {
  const open = target ? `button type="button" data-nav="${target}"` : 'div';
  return `<${open} class="min-w-0 p-3 text-left bg-card ${target ? 'btn-press hover:bg-soft' : ''}">
      <span class="flex items-center justify-between gap-2 text-xs text-muted">
        ${esc(label)}<span class="shrink-0 ${tone || 'text-faint'}">${icon(iconName, 'h-4 w-4')}</span>
      </span>
      <span class="block mt-1 text-xl font-semibold font-mono tabular-nums text-ink break-all">${esc(value)}</span>
      ${sub ? `<span class="block mt-1 text-xs text-muted">${sub}</span>` : ''}
    </${target ? 'button' : 'div'}>`;
}

export function collectorHelp(container) {
  return disclosure(container,'collector-limits','Модули и нагрузка на сервер',`<div class="sv-stack sv-tight sv-note">
      <p>Отключите «Процессы» (auditd), чтобы остановить проверку /proc. Коллектор использует уже работающий auditd. Отключение модуля «Сеть» (network) останавливает опрос ss.</p>
      <p>Проверки WordPress входят в модуль web. Контроль изменений ключей, учётных записей, cron и служб работает, пока включён FIM или SSH.</p>
      <p>За события Docker отвечает модуль docker. Чтобы отключить чтение журналов контейнеров, снимите обе отметки «Журналы Docker» (docker_logs) и «VPN» (vpn).</p>
      <p>Для службы systemd задана квота 10% одного ядра (CPUQuota=10%). После 64 МиБ начинается ограничение памяти (MemoryHigh=64M), предел — 96 МиБ (MemoryMax=96M).</p>
      <p>Синхронизация pull работает вне службы с пониженным приоритетом. Она увеличивает nice до 10, если текущее значение ниже.</p>
    </div>`);
}
