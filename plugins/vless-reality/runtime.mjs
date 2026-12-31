import { nodeScript } from '../../scripts/lib/deployments.mjs';
import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';

/**
 * VLESS Reality — самодостаточный серверный ESM-модуль плагина для Velafall Panel Runtime v3.
 * Монтируется на /api/p/vless-reality, поставляет deploy-скрипт Xray, проверку сайтов маскировки
 * Reality и вспомогательные генераторы параметров/ключей через ctx.registerProtocolProvider.
 */

const DEPLOY_SCRIPT = nodeScript(import.meta.url, 'deploy.sh');

const XRAY_FIREWALL_CLEANUP_SCRIPT = nodeScript(import.meta.url, 'xray-firewall-cleanup.sh');

const XRAY_API_PORT = 10085;
const XRAY_INBOUND_TAG = 'vless-in';
const XRAY_CDN_INBOUND_TAG = 'vless-cdn';
const XRAY_IMAGE = 'ghcr.io/xtls/xray-core:26.11.9@sha256:9812e382e229e9ed63fd179bf1a4e3fe244c12ff3ae4fd8128745d79c87575ab';
const XRAY_CONTAINER = 'dementia-xray';
const XRAY_CONF_DIR = '/opt/dementia-xray';
const XRAY_CONF_PATH = `${XRAY_CONF_DIR}/config.json`;
const DEFAULT_VLESS_PORT = 443;
const CDN_ALPN = ['h2', 'http/1.1'];
const VLESS_FLOWS = ['xtls-rprx-vision', ''];
const VLESS_TRANSPORTS = ['tcp', 'xhttp'];
const SNI_HEALTH_INTERVAL_MS = 6 * 60 * 60 * 1000;
const SNI_HEALTH_CONCURRENCY = 4;
const XHTTP_MODES = ['auto', 'packet-up', 'stream-up', 'stream-one'];
const VLESS_FINGERPRINTS = ['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', 'random', 'randomized'];

// TLS 1.3 + HTTP/2, не за Cloudflare. www.microsoft.com и www.apple.com намеренно не используются:
// Xray 26 предупреждает, что с ними сервер блокируют чаще.
const DEFAULT_REALITY_TARGETS = [
  'dl.google.com',
  'www.samsung.com',
  'www.nvidia.com',
];

const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i;
const SHORT_ID_RE = /^([0-9a-f]{2}){0,8}$/;
const XHTTP_PATH_RE = /^\/[A-Za-z0-9._~\/-]{0,63}$/;

const VLESS_CLIENTS = [
  {
    name: 'Hiddify',
    url: 'https://hiddify.com',
    platforms: ['android', 'ios', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка подписки (формат Hiddify / sing-box определяется автоматически) или ?format=singbox',
    reality: 'да',
    xhttp: 'да',
    cdn: 'да',
    note: 'Универсальный клиент на sing-box: VLESS Reality TCP/XHTTP, вход через CDN, автообновляемые подписки.',
  },
  {
    name: 'Incy',
    url: 'https://incy.cc',
    platforms: ['ios', 'android', 'windows', 'macos', 'linux', 'androidtv', 'appletv'],
    mode: 'subscription',
    link: 'Основная ссылка подписки',
    reality: 'да',
    xhttp: 'да',
    cdn: 'да',
    note: 'Понимает смешанные подписки AmneziaWG + VLESS Reality и оформление подписки панели.',
  },
  {
    name: 'FlClash / FlClashX',
    url: 'https://github.com/chen08209/FlClash',
    platforms: ['android', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (mihomo определяется автоматически) или ?format=clash',
    reality: 'да',
    xhttp: 'да, в свежем ядре mihomo',
    cdn: 'да',
    note: 'Клиент семейства Clash/mihomo для десктопа и Android.',
  },
  {
    name: 'v2rayNG',
    url: 'https://github.com/2dust/v2rayNG',
    platforms: ['android'],
    mode: 'single-link',
    link: 'Отдельная ссылка vless:// или QR-код',
    reality: 'да',
    xhttp: 'да, в свежих версиях',
    cdn: 'да',
    note: 'Android-клиент на Xray-core; подписки лучше открывать через Hiddify/Incy, а одиночные ключи можно импортировать напрямую.',
  },
  {
    name: 'v2rayN',
    url: 'https://github.com/2dust/v2rayN',
    platforms: ['windows', 'linux', 'macos'],
    mode: 'single-link',
    link: 'Отдельная ссылка vless:// или QR-код',
    reality: 'да',
    xhttp: 'да, в свежих версиях',
    cdn: 'да',
    note: 'Десктопный клиент на Xray-core.',
  },
  {
    name: 'Happ',
    url: 'https://happ.su',
    platforms: ['ios', 'android', 'windows', 'macos'],
    mode: 'subscription',
    link: 'Основная ссылка подписки или отдельная ссылка vless://',
    reality: 'да',
    xhttp: 'да',
    cdn: 'да',
    note: 'Мультиплатформенный клиент с поддержкой современных транспортов Xray.',
  },
  {
    name: 'Streisand',
    url: 'https://apps.apple.com/app/streisand/id6450534064',
    platforms: ['ios'],
    mode: 'single-link',
    link: 'Отдельная ссылка vless:// или QR-код',
    reality: 'да',
    xhttp: 'ограниченно, зависит от версии',
    cdn: 'да',
    note: 'Простой iOS-клиент; для полной поддержки XHTTP и подписок предпочтительнее Hiddify или Incy.',
  },
];

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function formatEndpointHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

/** Строгая валидация доменного имени: не URL, не IP, без порта, схемы, путей и спецсимволов. */
function isValidDnsDomain(value) {
  if (typeof value !== 'string') return false;
  const s = value.trim().toLowerCase();
  if (!s || s.length > 253) return false;
  if (net.isIP(s)) return false;
  if (s.includes('/') || s.includes(':') || s.includes('?') || s.includes('#') || s.includes('@')) return false;
  return HOSTNAME_RE.test(s);
}

function normalizeDnsDomain(value) {
  const domain = String(value ?? '').trim().toLowerCase();
  return isValidDnsDomain(domain) ? domain : null;
}

/** Публичный IP: исключает loopback, RFC1918, link-local, CGNAT, multicast и локальные IPv6. */
function isPublicIp(ip) {
  if (!ip || typeof ip !== 'string') return false;
  const trimmed = ip.trim().replace(/%.*$/, '');
  if (net.isIPv4(trimmed)) {
    const parts = trimmed.split('.').map(Number);
    if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return false;
    const [a, b] = parts;
    if (a === 0) return false;
    if (a === 127) return false;
    if (a === 10) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 169 && b === 254) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a >= 224) return false;
    return true;
  }
  if (net.isIPv6(trimmed)) {
    const lower = trimmed.toLowerCase();
    if (lower === '::1' || lower === '::') return false;
    const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(lower);
    if (mapped) return isPublicIp(mapped[1]);
    const firstHextet = Number.parseInt(lower.split(':')[0] || '0', 16);
    if ((firstHextet & 0xffc0) === 0xfe80) return false;
    if ((firstHextet & 0xfe00) === 0xfc00) return false;
    return true;
  }
  return false;
}

/** Разбор недоверенного вывода SSH-проверки кандидатов: только ожидаемые домены, строго один раз. */
function parseCandidatesStdout(stdout, expectedDomains) {
  const byDomain = new Map();
  const expectedSet = new Set(expectedDomains.map((d) => d.toLowerCase()));
  const lines = String(stdout ?? '').split('\n').map((line) => line.trim()).filter(Boolean);

  for (const line of lines) {
    const parts = line.split('\t');
    if (parts.length < 5) continue;
    const [domain, httpVersion, timeSecStr, exitCodeStr, remoteIp] = parts;
    const dLower = domain.toLowerCase();
    if (!expectedSet.has(dLower) || byDomain.has(dLower)) continue;

    const exitCode = Number.parseInt(exitCodeStr, 10);
    const timeSec = Number.parseFloat(timeSecStr);
    const isExitOk = Number.isInteger(exitCode) && exitCode === 0;
    const isHttp2 = httpVersion === '2' || httpVersion === '2.0';
    const isPublic = isPublicIp(remoteIp);
    const isValidTime = Number.isFinite(timeSec) && timeSec >= 0 && timeSec <= 60;
    const suitable = isExitOk && isHttp2 && isPublic && isValidTime;
    byDomain.set(dLower, {
      domain: dLower,
      latency_ms: suitable ? Math.max(1, Math.round(timeSec * 1000)) : null,
      suitable,
    });
  }

  return expectedDomains.map((domain) => {
    const found = byDomain.get(domain.toLowerCase());
    return found ?? { domain: domain.toLowerCase(), latency_ms: null, suitable: false };
  });
}

/** Один shell-скрипт проверки кандидатов с ноды: TLS 1.3 + HTTP/2 + публичный IP назначения. */
function buildCandidatesScript(domains) {
  return [
    'if ! command -v curl >/dev/null 2>&1; then echo ERR_NO_CURL; exit 0; fi',
    'if ! curl -V 2>/dev/null | grep -i -q HTTP2; then echo ERR_NO_HTTP2; exit 0; fi',
    `for d in ${domains.map((d) => shellQuote(d)).join(' ')}; do`,
    '  res=$(curl -sS --tlsv1.3 --tls-max 1.3 --http2 --proto =https --connect-timeout 3 --max-time 6 --output /dev/null --write-out "%{http_version}\t%{time_total}\t0\t%{remote_ip}" "https://$d:443" 2>/dev/null)',
    '  ec=$?',
    '  if [ $ec -eq 0 ]; then',
    '    printf "%s\t%s\n" "$d" "$res"',
    '  else',
    '    printf "%s\t0\t0\t%s\t-\n" "$d" "$ec"',
    '  fi',
    'done',
  ].join('\n');
}

function normalizeDomains(input, extraDomain) {
  let raw = DEFAULT_REALITY_TARGETS.slice();
  if (Array.isArray(input) && input.length > 0) raw = input.map((item) => String(item ?? '').trim().toLowerCase());
  const domains = [];
  for (const item of raw) {
    const domain = normalizeDnsDomain(item);
    if (!domain) throw new Error(`Некорректный домен кандидата Reality: ${String(item)}`);
    if (!domains.includes(domain)) domains.push(domain);
  }
  const hasExtra = extraDomain !== undefined && extraDomain !== null && String(extraDomain).trim() !== '';
  const extra = normalizeDnsDomain(extraDomain);
  if (hasExtra && !extra) throw new Error('Укажите корректное доменное имя (без http://, IP и порта)');
  if (extra && !domains.includes(extra)) domains.push(extra);
  return domains.slice(0, 32);
}

function validPort(value, fallback = 443) {
  if (value === undefined || value === null || value === '') return fallback;
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Порт должен быть числом от 1 до 65535');
  return port;
}

/** Прямая проверка TLS 1.3/HTTP2 кандидата с панели средствами node:tls. */
function testRealityTarget(domainInput, portInput = 443, timeoutMs = 6000) {
  const domain = normalizeDnsDomain(domainInput);
  if (!domain) return Promise.reject(new Error('Укажите корректное доменное имя (без http://, IP и порта)'));
  const port = validPort(portInput);

  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    let socket;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      try { socket?.destroy(); } catch {}
      resolve({
        domain,
        port,
        suitable: false,
        latency_ms: null,
        tls_version: null,
        alpn: null,
        remote_ip: null,
        public_ip: false,
        authorized: false,
        error: null,
        ...result,
      });
    };

    socket = tls.connect({
      host: domain,
      port,
      servername: domain,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      ALPNProtocols: ['h2'],
      rejectUnauthorized: true,
    });
    socket.setTimeout(timeoutMs);
    socket.once('secureConnect', () => {
      const latency = Math.max(1, Date.now() - started);
      const remoteIp = socket.remoteAddress ? String(socket.remoteAddress).replace(/%.*$/, '') : null;
      const protocol = socket.getProtocol() || null;
      const alpn = socket.alpnProtocol || null;
      const publicIp = isPublicIp(remoteIp);
      const suitable = protocol === 'TLSv1.3' && alpn === 'h2' && publicIp && socket.authorized === true;
      finish({
        suitable,
        latency_ms: suitable ? latency : null,
        tls_version: protocol,
        alpn,
        remote_ip: remoteIp,
        public_ip: publicIp,
        authorized: socket.authorized === true,
        error: suitable ? null : 'Домен не прошёл проверку TLS 1.3 + HTTP/2 на публичном адресе',
      });
    });
    socket.once('timeout', () => finish({ error: 'Тайм-аут TLS-подключения' }));
    socket.once('error', (err) => finish({ error: err instanceof Error ? err.message : String(err) }));
  });
}

function chooseBestCandidate(candidates) {
  return candidates
    .filter((item) => item && item.suitable)
    .sort((a, b) => (a.latency_ms ?? Number.MAX_SAFE_INTEGER) - (b.latency_ms ?? Number.MAX_SAFE_INTEGER))[0] ?? null;
}

async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let cursor = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor;
      cursor += 1;
      results[index] = await worker(items[index], index);
    }
  });
  await Promise.all(workers);
  return results;
}

function parseRealityDest(destInput, fallbackDomain) {
  const raw = String(destInput ?? '').trim().toLowerCase();
  if (!raw) return { domain: fallbackDomain, port: 443, error: null };
  const match = /^([^:\s]+):(\d{1,5})$/.exec(raw);
  if (!match) return { domain: null, port: null, error: 'Адрес маскировки Reality должен быть в формате домен:порт' };
  const domain = normalizeDnsDomain(match[1]);
  let port = null;
  try {
    port = validPort(match[2], 443);
  } catch {
    port = null;
  }
  if (!domain || !port) return { domain: null, port: null, error: 'Адрес маскировки Reality должен быть в формате домен:порт' };
  return { domain, port, error: null };
}

function parseShortIds(value) {
  if (Array.isArray(value)) return value.map(String);
  if (typeof value === 'string' && value) {
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  }
  return [];
}

function generateXhttpPath() {
  return `/${crypto.randomBytes(8).toString('hex')}`;
}

function generateShortId(bytes = 8) {
  return crypto.randomBytes(bytes).toString('hex');
}

function generateVlessParams() {
  const sni = DEFAULT_REALITY_TARGETS[crypto.randomInt(DEFAULT_REALITY_TARGETS.length)];
  return {
    reality_sni: sni,
    reality_dest: `${sni}:443`,
    reality_short_ids: [generateShortId()],
    xray_flow: 'xtls-rprx-vision',
    xray_fingerprint: 'chrome',
    xray_transport: 'tcp',
    xhttp_path: generateXhttpPath(),
    xhttp_mode: 'auto',
  };
}

function vlessParamsFromRow(row) {
  const sni = typeof row?.reality_sni === 'string' && row.reality_sni ? row.reality_sni : DEFAULT_REALITY_TARGETS[0];
  return {
    reality_sni: sni,
    reality_dest: typeof row?.reality_dest === 'string' && row.reality_dest ? row.reality_dest : `${sni}:443`,
    reality_short_ids: parseShortIds(row?.reality_short_ids),
    xray_flow: row?.xray_flow === '' ? '' : 'xtls-rprx-vision',
    xray_fingerprint: typeof row?.xray_fingerprint === 'string' && row.xray_fingerprint ? row.xray_fingerprint : 'chrome',
    xray_transport: row?.xray_transport === 'xhttp' ? 'xhttp' : 'tcp',
    xhttp_path: typeof row?.xhttp_path === 'string' && XHTTP_PATH_RE.test(row.xhttp_path) ? row.xhttp_path : '/',
    xhttp_mode: XHTTP_MODES.includes(row?.xhttp_mode) ? row.xhttp_mode : 'auto',
  };
}

function vlessParamsToColumns(params) {
  return {
    reality_sni: params.reality_sni,
    reality_dest: params.reality_dest,
    reality_short_ids: JSON.stringify(params.reality_short_ids),
    xray_flow: params.xray_flow,
    xray_fingerprint: params.xray_fingerprint,
    xray_transport: params.xray_transport,
    xhttp_path: params.xhttp_path,
    xhttp_mode: params.xhttp_mode,
  };
}

function validateVlessParams(params) {
  if (typeof params.reality_sni !== 'string' || !HOSTNAME_RE.test(params.reality_sni)) {
    return 'SNI Reality должен быть доменным именем (например, dl.google.com)';
  }
  const dest = typeof params.reality_dest === 'string' ? params.reality_dest.match(/^([^:\s]+):(\d{1,5})$/) : null;
  if (!dest || !HOSTNAME_RE.test(dest[1]) || Number(dest[2]) < 1 || Number(dest[2]) > 65535) {
    return 'Адрес маскировки Reality укажите как домен:порт (например, dl.google.com:443)';
  }
  if (!Array.isArray(params.reality_short_ids) || params.reality_short_ids.length < 1 || params.reality_short_ids.length > 8) {
    return 'Нужен от 1 до 8 shortId';
  }
  if (params.reality_short_ids.some((id) => typeof id !== 'string' || !SHORT_ID_RE.test(id))) {
    return 'shortId — hex-строка чётной длины до 16 символов';
  }
  if (!VLESS_FLOWS.includes(params.xray_flow)) return 'Неизвестный flow';
  if (!VLESS_FINGERPRINTS.includes(params.xray_fingerprint)) return 'Неизвестный отпечаток TLS (fingerprint)';
  if (!VLESS_TRANSPORTS.includes(params.xray_transport)) return 'Транспорт — tcp или xhttp';
  if (typeof params.xhttp_path !== 'string' || !XHTTP_PATH_RE.test(params.xhttp_path)) {
    return 'Путь XHTTP начинается с / и содержит до 64 символов: латиница, цифры, . _ ~ - /';
  }
  if (!XHTTP_MODES.includes(params.xhttp_mode)) return 'Режим XHTTP: auto, packet-up, stream-up или stream-one';
  return null;
}

function effectiveFlow(params) {
  return params.xray_transport === 'xhttp' ? '' : params.xray_flow;
}

/** Ключ x25519 из base64 (формат БД) в base64url без = (формат Xray). */
function toXrayKey(base64) {
  return Buffer.from(String(base64 ?? ''), 'base64').toString('base64url');
}

function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const privDer = privateKey.export({ type: 'pkcs8', format: 'der' });
  const pubDer = publicKey.export({ type: 'spki', format: 'der' });
  return {
    privateKey: privDer.subarray(16).toString('base64'),
    publicKey: pubDer.subarray(12).toString('base64'),
  };
}

function generateUuid() {
  return crypto.randomUUID();
}

export function register(ctx) {
  const nodeTable = ctx.helpers?.nodeTable === 'vpn_nodes' ? 'vpn_nodes' : 'servers';
  const { router, db, asyncHandler, HttpError } = ctx;

  function httpError(status, message) {
    return typeof HttpError === 'function' ? new HttpError(status, message) : Object.assign(new Error(message), { status });
  }

  function loadLocalServer(serverId) {
    const id = Number(serverId);
    if (!Number.isInteger(id) || id <= 0) throw httpError(400, 'Некорректный id сервера');
    const server = db.prepare(`SELECT * FROM ${nodeTable} WHERE id = ?`).get(id);
    if (!server || server.remote_panel_id !== null) throw httpError(404, 'Сервер не найден');
    return server;
  }

  let lastSniHealth = null;
  let sniHealthPromise = null;
  const sniDegradedNotifications = new Map();

  function activeLocalVlessNodes() {
    return db.prepare(`
      SELECT id, name, host, status, reality_sni, reality_dest
      FROM ${nodeTable}
      WHERE protocol = 'vless'
        AND remote_panel_id IS NULL
        AND status NOT IN ('uninstalled', 'installing')
      ORDER BY id ASC
    `).all();
  }

  function sniTargetSpecs(node) {
    const specs = [];
    const errors = [];
    const sni = normalizeDnsDomain(node.reality_sni);
    const dest = parseRealityDest(node.reality_dest, sni);
    const destValid = Boolean(!dest.error && dest.domain && dest.port);
    const destIsSni = Boolean(sni && destValid && dest.domain === sni);

    if (!sni) {
      errors.push('SNI Reality не задан или некорректен');
    } else {
      specs.push({
        domain: sni,
        port: destIsSni ? dest.port : 443,
        sources: destIsSni ? ['sni', 'dest'] : ['sni'],
      });
    }

    if (dest.error) errors.push(dest.error);
    else if (destValid && !destIsSni) specs.push({ domain: dest.domain, port: dest.port, sources: ['dest'] });
    return { specs, errors };
  }

  async function checkNodeSniHealth(node) {
    const { specs, errors } = sniTargetSpecs(node);
    const targets = [];
    for (const spec of specs) {
      let result;
      try {
        result = await testRealityTarget(spec.domain, spec.port);
      } catch (error) {
        result = {
          domain: spec.domain,
          port: spec.port,
          suitable: false,
          latency_ms: null,
          error: error instanceof Error ? error.message : String(error),
        };
      }
      targets.push({
        source: spec.sources.join('+'),
        domain: spec.domain,
        port: spec.port,
        suitable: result.suitable === true,
        latency_ms: result.latency_ms ?? null,
        tls_version: result.tls_version ?? null,
        alpn: result.alpn ?? null,
        error: result.suitable ? null : (result.error || 'Домен не прошёл проверку Reality'),
      });
    }

    const failedTargets = targets.filter((item) => !item.suitable);
    const failureMessages = [
      ...errors,
      ...failedTargets.map((item) => `${item.domain}:${item.port} — ${item.error}`),
    ].filter(Boolean);
    const suitable = specs.length > 0 && errors.length === 0 && failedTargets.length === 0;
    const primary = targets.find((item) => item.source.includes('sni')) || targets[0] || null;

    return {
      id: node.id,
      server_id: node.id,
      name: node.name,
      host: node.host,
      status: node.status,
      reality_sni: node.reality_sni || '',
      reality_dest: node.reality_dest || '',
      vless_sni: node.reality_sni || '',
      vless_dest: node.reality_dest || '',
      suitable,
      latency_ms: primary?.latency_ms ?? null,
      error: suitable ? null : (failureMessages.join('; ') || 'SNI не прошёл проверку Reality'),
      targets,
    };
  }

  function forgetOtherSniNotifications(serverId, currentKey) {
    const prefix = `${serverId}:`;
    for (const key of [...sniDegradedNotifications.keys()]) {
      if (key.startsWith(prefix) && key !== currentKey) sniDegradedNotifications.delete(key);
    }
  }

  function notifySniDegraded(nodes) {
    for (const node of nodes) {
      const key = `${node.server_id}:${node.reality_sni}:${node.reality_dest}`;
      forgetOtherSniNotifications(node.server_id, key);
      if (node.suitable) {
        sniDegradedNotifications.delete(key);
        continue;
      }
      if (node.status !== 'online' || sniDegradedNotifications.has(key)) continue;
      sniDegradedNotifications.set(key, Date.now());
      const detail = node.error || 'домен перестал отвечать TLS 1.3 или не прошёл проверку Reality';
      const message = `SNI Reality на ноде «${node.name}» деградировал (${node.reality_sni || 'без SNI'}): ${detail}`;
      try {
        ctx.events?.log?.('warning', 'vless.sni_degraded', message, { kind: 'server', id: node.server_id });
      } catch {
      }
      try {
        const notification = ctx.telegram?.notify?.(message);
        if (notification && typeof notification.catch === 'function') notification.catch(() => {});
      } catch {
      }
    }
  }

  async function runSniHealthCheck({ notify = false } = {}) {
    if (sniHealthPromise) {
      const current = await sniHealthPromise;
      if (notify) notifySniDegraded(current.nodes || []);
      return current;
    }
    sniHealthPromise = (async () => {
      const nodes = activeLocalVlessNodes();
      const checkedNodes = await mapLimit(nodes, SNI_HEALTH_CONCURRENCY, (node) => checkNodeSniHealth(node));
      const healthyCount = checkedNodes.filter((node) => node.suitable).length;
      const result = {
        checked_at: new Date().toISOString(),
        total: checkedNodes.length,
        healthy_count: healthyCount,
        degraded_count: checkedNodes.length - healthyCount,
        nodes: checkedNodes,
      };
      lastSniHealth = result;
      if (notify) notifySniDegraded(checkedNodes);
      return result;
    })();
    try {
      return await sniHealthPromise;
    } finally {
      sniHealthPromise = null;
    }
  }

  function presentSniHealth() {
    return {
      checked_at: null,
      total: 0,
      healthy_count: 0,
      degraded_count: 0,
      nodes: [],
      ...(lastSniHealth || {}),
      running: Boolean(sniHealthPromise),
    };
  }

  async function checkCandidatesOnServer(serverId, domains) {
    const server = loadLocalServer(serverId);
    const checkScript = buildCandidatesScript(domains);
    const run = async () => {
      const credentials = ctx.ssh.getCredentials(server);
      const result = await ctx.ssh.executeCommand(credentials, `sh -c ${shellQuote(checkScript)}`, {
        timeoutMs: 30000,
        maxOutputBytes: 64 * 1024,
      });
      if (result.code !== 0 && !result.stdout.includes('ERR_NO_')) {
        throw httpError(500, 'Не удалось выполнить проверку кандидатов на сервере');
      }
      if (result.stdout.includes('ERR_NO_CURL')) throw httpError(400, 'На сервере не установлен curl');
      if (result.stdout.includes('ERR_NO_HTTP2')) throw httpError(400, 'Установленный на сервере curl не поддерживает HTTP/2');
      return parseCandidatesStdout(result.stdout, domains);
    };
    return typeof ctx.ssh.runExclusive === 'function' ? ctx.ssh.runExclusive(server.id, run) : run();
  }

  async function pickRealityTargets(opts = {}) {
    const input = typeof opts === 'number' ? { serverId: opts } : (opts || {});
    const extraDomain = input.extraDomain ?? input.domain;
    let domains;
    try {
      domains = normalizeDomains(input.domains, extraDomain);
    } catch (err) {
      throw httpError(400, err instanceof Error ? err.message : String(err));
    }

    const serverId = input.serverId ?? input.server_id ?? input.server?.id ?? null;
    const candidates = serverId
      ? await checkCandidatesOnServer(serverId, domains)
      : await Promise.all(domains.map((domain) => testRealityTarget(domain, 443)));
    const best = chooseBestCandidate(candidates);
    return {
      source: serverId ? 'server' : 'panel',
      server_id: serverId ? Number(serverId) : null,
      candidates,
      selected: best ? best.domain : null,
      best,
      reality_sni: best ? best.domain : null,
      reality_dest: best ? `${best.domain}:443` : null,
    };
  }

  const provider = {
    // Контракт Plugin SDK v3
    getDeployScript: () => DEPLOY_SCRIPT,
    getDefaultRealityTargets: () => DEFAULT_REALITY_TARGETS.slice(),
    testRealityTarget: (domain, port) => testRealityTarget(domain, port),
    pickRealityTargets,

    // Расширение провайдера: параметры и ключи VLESS; config.json и клиентские форматы собирает ядро.
    constants: {
      XRAY_API_PORT,
      XRAY_INBOUND_TAG,
      XRAY_CDN_INBOUND_TAG,
      XRAY_IMAGE,
      XRAY_CONTAINER,
      XRAY_CONF_DIR,
      XRAY_CONF_PATH,
      DEFAULT_VLESS_PORT,
      VLESS_FLOWS: VLESS_FLOWS.slice(),
      VLESS_TRANSPORTS: VLESS_TRANSPORTS.slice(),
      XHTTP_MODES: XHTTP_MODES.slice(),
      VLESS_FINGERPRINTS: VLESS_FINGERPRINTS.slice(),
    },
    generateUuid,
    generateKeyPair,
    generateShortId,
    generateXhttpPath,
    generateVlessParams,
    paramsFromRow: vlessParamsFromRow,
    vlessParamsFromRow,
    vlessParamsToColumns,
    validateVlessParams,
    effectiveFlow,
    toXrayKey,
  };

  if (typeof ctx.registerProtocolProvider === 'function') {
    ctx.registerProtocolProvider('vless', provider);
  }

  if (typeof ctx.registerNodeTeardown === 'function') {
    ctx.registerNodeTeardown(async (server) => {
      if (server?.protocol !== 'vless' || server?.remote_panel_id) return;
      const serverId = Number(server?.id);
      if (!Number.isInteger(serverId) || serverId <= 0) return;
      const run = async () => {
        const fresh = loadLocalServer(serverId);
        const credentials = ctx.ssh.getCredentials(fresh);
        const command = `${ctx.ssh.sudo(credentials)}sh -c ${shellQuote(XRAY_FIREWALL_CLEANUP_SCRIPT)}`;
        let result;
        try {
          result = await ctx.ssh.executeCommand(credentials, command, {
            timeoutMs: 120000,
            maxOutputBytes: 64 * 1024,
          });
        } catch {
          throw httpError(502, 'Не удалось подключиться по SSH для очистки правил фаервола VLESS');
        }
        if (result.code !== 0) {
          throw httpError(502, `Не удалось очистить правила фаервола VLESS на ноде${result.stderr.trim() ? `: ${result.stderr.trim().slice(0, 200)}` : ` (код ${result.code})`}`);
        }
      };
      if (typeof ctx.ssh.runExclusive === 'function') await ctx.ssh.runExclusive(serverId, run);
      else await run();
    });
  }

  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT id AS serverId, name
      FROM ${nodeTable}
      WHERE protocol = 'vless' AND remote_panel_id IS NULL AND status != 'uninstalled'
      ORDER BY id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  ctx.registerAgentServices?.((serverId) => {
    const row = db.prepare(`SELECT protocol, container_name, deployed_port FROM ${nodeTable} WHERE id = ? AND remote_panel_id IS NULL`).get(serverId);
    return row && row.protocol === 'vless' && row.deployed_port != null && row.container_name ? [row.container_name] : [];
  });

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => server?.protocol === 'vless' && server?.status && server.status !== 'uninstalled' ? ['VLESS Reality'] : []);
  }

  if (typeof ctx.scheduleInterval === 'function') {
    ctx.scheduleInterval(() => {
      if (ctx.migration?.isBackgroundPaused?.()) return Promise.resolve();
      return runSniHealthCheck({ notify: true }).catch(() => {});
    }, SNI_HEALTH_INTERVAL_MS);
  }

  router.get('/sni-health', (_req, res) => {
    res.json(presentSniHealth());
  });

  router.post('/sni-health/check', asyncHandler(async (_req, res) => {
    res.json(await runSniHealthCheck({ notify: false }));
  }));

  router.get('/nodes', asyncHandler(async (_req, res) => {
    const nodes = db.prepare(`
      SELECT id, name, host, awg_port AS port, status, reality_sni, reality_dest, xray_transport,
             cdn_enabled, cdn_domain, last_error, remote_panel_id
      FROM ${nodeTable}
      WHERE protocol = 'vless'
      ORDER BY id ASC
    `).all();
    res.json({
      plugin: ctx.pluginId,
      version: ctx.version,
      nodes,
    });
  }));

  router.get('/clients-guide', (_req, res) => {
    res.json({
      updated_at: '2026-12-03',
      version: ctx.version,
      clients: VLESS_CLIENTS,
    });
  });

  router.get('/reality-targets', (_req, res) => {
    res.json({
      updated_at: '2026-12-03',
      targets: DEFAULT_REALITY_TARGETS.slice(),
    });
  });

  router.post('/reality-targets/test', asyncHandler(async (req, res) => {
    const domain = normalizeDnsDomain(req.body?.domain);
    if (!domain) throw httpError(400, 'Укажите корректное доменное имя (без http://, IP и порта)');
    let port;
    try {
      port = validPort(req.body?.port, 443);
    } catch (err) {
      throw httpError(400, err instanceof Error ? err.message : String(err));
    }
    res.json(await testRealityTarget(domain, port));
  }));

  router.post('/reality-targets/pick', asyncHandler(async (req, res) => {
    const body = req.body || {};
    const result = await pickRealityTargets({
      serverId: body.serverId ?? body.server_id,
      domain: body.domain,
      domains: body.domains,
    });
    res.json(result);
  }));

  if (typeof ctx.registerDashboardWidget === 'function') {
    ctx.registerDashboardWidget({
      id: 'vless-nodes',
      title: 'VLESS Reality',
      load: async () => {
        const rows = db.prepare(`
          SELECT status FROM ${nodeTable}
          WHERE protocol = 'vless'
            AND status IS NOT NULL AND status != 'uninstalled'
        `).all();
        const total = rows.length;
        if (total === 0) return { value: '0', detail: 'нод не развёрнуто', tone: 'info' };
        const online = rows.filter((r) => r.status === 'online').length;
        const degraded = Number(lastSniHealth?.degraded_count || 0);
        if (degraded > 0) {
          return { value: `${online}/${total}`, detail: `онлайн · проблем с SNI: ${degraded}`, tone: 'warn' };
        }
        if (online < total) {
          return {
            value: `${online}/${total}`,
            detail: `онлайн · вне сети: ${total - online}`,
            tone: online === 0 ? 'bad' : 'warn',
          };
        }
        return {
          value: `${online}/${total}`,
          detail: lastSniHealth?.checked_at ? 'онлайн · SNI в норме' : 'все ноды онлайн',
          tone: 'ok',
        };
      },
    });
  }
}

export const workerScripts = { DEPLOY_SCRIPT, XRAY_IMAGE };
