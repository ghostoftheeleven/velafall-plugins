import { nodeScript } from '../../scripts/lib/deployments.mjs';
/**
 * AmneziaWG — самодостаточный серверный ESM-модуль плагина для Velafall Panel Runtime v3.
 * Монтируется на /api/p/amneziawg, поставляет deploy-скрипт AmneziaWG через
 * ctx.registerProtocolProvider('awg'), генераторы подписок singbox (Hiddify), бейджи нод,
 * блокировку удаления при наличии развёрнутых AWG-нод и справочник клиентов.
 */

const DEPLOY_AWG_SCRIPT = nodeScript(import.meta.url, 'deploy.sh');

const HEALTH_URL = 'https://www.gstatic.com/generate_204';
const HEALTH_TOLERANCE = 50;
const SUMMARY_SERVER_COLUMNS = ['id', 'name', 'host', 'awg_port', 'status', 'awg_version', 'last_error', 'protocol'];
const NODE_SERVER_COLUMNS = [
  'id', 'name', 'host', 'awg_port', 'status', 'awg_version',
  'jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4', 'h1', 'h2', 'h3', 'h4',
  'last_error', 'remote_panel_id', 'protocol',
];

const SINGBOX_EXTRA_KEYS = {
  ContentPaddingAddition: 'content_padding_addition',
  RekeyAfterTime: 'rekey_after_time',
  RekeyTimeout: 'rekey_timeout',
  RejectAfterTime: 'reject_after_time',
  KeepaliveTimeout: 'keepalive_timeout',
  MaxHandshakeAttempts: 'max_handshake_attempts',
  RandomTrailers: 'random_trailers',
  DisableCookies: 'disable_cookies',
};

const MIHOMO_AWG3 = 'с ядром mihomo 1.19.30 и новее';

const AWG_CLIENTS = [
  {
    name: 'Incy',
    url: 'https://incy.cc',
    platforms: ['ios', 'android', 'windows', 'macos', 'linux', 'appletv', 'androidtv'],
    mode: 'subscription',
    link: 'Основная ссылка (или JSON)',
    awg3: 'да (3.0 и 3.1)',
    note: 'Универсальный клиент для всех платформ (включая Apple TV / Android TV): понимает смешанные подписки AmneziaWG + VLESS и оформление.',
  },
  {
    name: 'Hiddify',
    url: 'https://hiddify.com',
    platforms: ['android', 'ios', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат Hiddify / sing-box определяется сам) или ?format=singbox',
    awg3: 'да (в свежем Hiddify / hiddify-sing-box v5)',
    note: 'Получает от плагина AmneziaWG профиль sing-box JSON (endpoints type: awg + VLESS Reality).',
  },
  {
    name: 'Clash Mi',
    url: 'https://github.com/KaringX/clashmi',
    platforms: ['ios', 'macos', 'android', 'windows'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ?format=clash',
    awg3: MIHOMO_AWG3,
    note: 'Клиент на ядре mihomo с поддержкой AmneziaWG на iOS/macOS, Android и Windows (включая схему clashmi://).',
  },
  {
    name: 'FlClash',
    url: 'https://github.com/chen08209/FlClash',
    platforms: ['android', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: MIHOMO_AWG3,
    note: 'Кроссплатформенный клиент на ядре mihomo с поддержкой маршрутизации «Напрямую, мимо VPN» и автопереключения.',
  },
  {
    name: 'FlClashX',
    url: 'https://github.com/flclashx/FlClashX',
    platforms: ['android', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: 'да (встроен mihomo 1.19.35)',
    note: 'Форк FlClash со свежим ядром mihomo и поддержкой заголовков оформления подписок.',
  },
  {
    name: 'Clash Verge Rev',
    url: 'https://github.com/clash-verge-rev/clash-verge-rev',
    platforms: ['windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: MIHOMO_AWG3,
    note: 'Десктопный клиент на ядре mihomo с TUN-режимом; версию ядра можно обновить прямо в настройках.',
  },
  {
    name: 'Clash Party (Mihomo Party)',
    url: 'https://github.com/mihomo-party-org/clash-party',
    platforms: ['windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: MIHOMO_AWG3,
  },
  {
    name: 'Sparkle',
    url: 'https://github.com/xishang0128/sparkle',
    platforms: ['windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: MIHOMO_AWG3,
    note: 'Современный десктопный GUI на ядре mihomo.',
  },
  {
    name: 'Koala Clash',
    url: 'https://github.com/coolcoala/koala-clash',
    platforms: ['windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: 'да (встроен mihomo 1.19.35)',
    note: 'Десктопный клиент с TUN из коробки и встроенным ядром mihomo 1.19.35.',
  },
  {
    name: 'Clash Nyanpasu',
    url: 'https://github.com/libnyanpasu/clash-nyanpasu',
    platforms: ['windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка или ?format=clash',
    awg3: MIHOMO_AWG3,
  },
  {
    name: 'Clash Meta for Android',
    url: 'https://github.com/MetaCubeX/ClashMetaForAndroid',
    platforms: ['android'],
    mode: 'subscription',
    link: 'Основная ссылка или ?format=clash',
    awg3: MIHOMO_AWG3,
  },
  {
    name: 'Throne (ex-NekoRay)',
    url: 'https://github.com/throneproj/Throne',
    platforms: ['windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Ссылка ?format=singbox или импорт .conf / vpn://',
    awg3: 'да (2.0–3.1)',
    note: 'Десктопный клиент на форке sing-box с нативной поддержкой AmneziaWG 3.x и встроенным генератором I1.',
  },
  {
    name: 'Karing',
    url: 'https://github.com/KaringX/karing',
    platforms: ['ios', 'android', 'windows', 'macos', 'linux', 'appletv'],
    mode: 'subscription',
    link: 'Ссылка ?format=clash или ?format=singbox',
    awg3: 'да на Windows / Android / iOS (на macOS открыт баг AWG 3.1)',
    note: 'Универсальный клиент на ядре sing-box; на AWG 2.0 работает везде, на AWG 3.1 под macOS возможен таймаут рукопожатия.',
  },
  {
    name: 'AmneziaVPN',
    url: 'https://amnezia.org',
    platforms: ['windows', 'macos', 'linux', 'ios', 'android'],
    mode: 'manual',
    awg3: 'да, с версии 5.0.1.5',
    note: 'Ссылки подписки не принимает: импорт .conf-файла или QR-кода клиента.',
  },
  {
    name: 'AmneziaWG',
    url: 'https://docs.amnezia.org/documentation/alternative-clients/',
    platforms: ['windows', 'macos', 'ios', 'android'],
    mode: 'manual',
    awg3: 'да (3.1)',
    note: 'Официальное лёгкое приложение: «Import tunnel(s) from file» или QR-код.',
  },
  {
    name: 'amneziawg-tools (awg-quick)',
    url: 'https://github.com/amnezia-vpn/amneziawg-tools',
    platforms: ['linux'],
    mode: 'manual',
    awg3: 'да (3.1)',
    note: 'Консольный клиент: awg-quick up ./клиент.conf.',
  },
  {
    name: 'WireSock Secure Connect',
    url: 'https://www.wiresock.net/wiresock-secure-connect',
    platforms: ['windows'],
    mode: 'manual',
    awg3: 'да (с v3.9.4.1+)',
    note: 'Клиент для Windows с гибким раздельным туннелированием по приложениям; импорт .conf.',
  },
  {
    name: 'WG Tunnel',
    url: 'https://wgtunnel.com',
    platforms: ['android'],
    mode: 'manual',
    awg3: 'да (2.0–3.1)',
    note: 'Свободный клиент WireGuard и AmneziaWG с автоподключением и STUN-мимикрией; импорт .conf или QR.',
  },
  {
    name: 'DefaultVPN',
    url: 'https://docs.amnezia.org/documentation/alternative-clients/',
    platforms: ['ios'],
    mode: 'manual',
    awg3: 'не указано',
    note: 'Бесплатный клиент для iOS 16+ с поддержкой AmneziaWG; импорт .conf.',
  },
];

const AWG_UNSUPPORTED = [
  {
    name: 'Happ, v2rayN, v2rayNG, Streisand',
    reason: 'получают от панели только VLESS-ноды (формат v2ray), AmneziaWG в этих приложениях не поддерживается',
  },
];

function cleanSingboxTag(name) {
  const probeSegmentRe = /^(?:[\u{1F1E6}-\u{1F1FF}]{2}\s*[✅❌⏳]\s*)+$/u;
  const parts = String(name || '')
    .split(' · ')
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && !probeSegmentRe.test(part));
  return parts.join(' · ') || String(name || '').trim();
}

function buildHiddifySingbox(ctx, { entries, mtu, auto }) {
  const { paramsFromRow, buildSingboxOutbound } = ctx.helpers;
  const used = new Set(['proxy', 'auto', 'direct']);
  const endpoints = [];
  const vlessOutbounds = [];
  const tags = [];

  for (const { name, server, client } of entries) {
    const cleanName = cleanSingboxTag(name);
    let tag = cleanName;
    for (let i = 2; used.has(tag); i++) tag = `${cleanName} ${i}`;
    used.add(tag);
    tags.push(tag);

    if (server.protocol === 'vless') {
      vlessOutbounds.push(buildSingboxOutbound(server, client, tag));
      continue;
    }

    const p = paramsFromRow(server);
    const psk = client.preshared_key || server.preshared_key;
    const peer = {
      address: server.host,
      port: server.awg_port,
      public_key: server.server_public_key,
      ...(psk ? { preshared_key: psk } : {}),
      allowed_ips: ['0.0.0.0/0', '::/0'],
      persistent_keepalive_interval: 25,
    };
    const awg = {
      jc: p.jc,
      jmin: p.jmin,
      jmax: p.jmax,
      s1: p.s1,
      s2: p.s2,
      ...(p.s3 !== null ? { s3: p.s3 } : {}),
      ...(p.s4 !== null ? { s4: p.s4 } : {}),
      h1: String(p.h1),
      h2: String(p.h2),
      h3: String(p.h3),
      h4: String(p.h4),
    };
    for (const key of ['i1', 'i2', 'i3', 'i4', 'i5']) if (p[key]) awg[key] = p[key];
    if (p.header_protection_key) {
      const hpk = String(p.header_protection_key).trim();
      if (/^[0-9a-f]{64}$/i.test(hpk)) {
        awg.header_protection_key = hpk.toLowerCase();
      } else {
        const hex = Buffer.from(hpk, 'base64').toString('hex');
        if (hex.length === 64) awg.header_protection_key = hex;
      }
    }
    for (const [key, value] of Object.entries(p.extra_params || {})) {
      const sbKey = SINGBOX_EXTRA_KEYS[key];
      if (!sbKey) continue;
      if (sbKey === 'random_trailers' || sbKey === 'disable_cookies') {
        awg[sbKey] = /^(on|true)$/i.test(value);
      } else {
        awg[sbKey] = /^\d+$/.test(value) ? Number(value) : value;
      }
    }
    endpoints.push({
      type: 'awg',
      tag,
      mtu,
      mtu_discovery: false,
      address: [`${client.client_ip}/32`],
      private_key: client.client_private_key,
      awg,
      peers: [peer],
    });
  }

  const selector = auto && tags.length > 1
    ? { type: 'selector', tag: 'proxy', outbounds: ['auto', ...tags] }
    : { type: 'selector', tag: 'proxy', outbounds: tags.length ? tags : ['direct'] };
  const autoGroup = auto && tags.length > 1
    ? [{ type: 'urltest', tag: 'auto', outbounds: tags, url: HEALTH_URL, interval: '3m', idle_timeout: '30m', tolerance: HEALTH_TOLERANCE }]
    : [];

  return {
    contentType: 'application/json; charset=utf-8',
    ext: 'json',
    // Если в профиле только AmneziaWG-ноды (без IPv6), подсказываем Hiddify не тратить время на VerifyIPv6
    ...(endpoints.length > 0 && vlessOutbounds.length === 0 ? { headers: { 'ipv6-mode': 'ipv4_only' } } : {}),
    body: JSON.stringify(
      {
        ...(endpoints.length > 0 ? { endpoints } : {}),
        outbounds: [selector, ...autoGroup, ...vlessOutbounds, { type: 'direct', tag: 'direct' }],
      },
      null,
      2,
    ),
  };
}

function extractMarkedSection(stdout, begin, end) {
  const text = String(stdout ?? '');
  const start = text.indexOf(begin);
  if (start < 0) return '';
  const from = start + begin.length;
  const finish = text.indexOf(end, from);
  if (finish < 0) return '';
  return text.slice(from, finish).trim();
}

function parseKeyValueSection(section) {
  const values = new Map();
  for (const line of String(section ?? '').split('\n')) {
    const index = line.indexOf('=');
    if (index <= 0) continue;
    values.set(line.slice(0, index).trim(), line.slice(index + 1).trim());
  }
  return values;
}

function parseMtu(section) {
  const text = String(section ?? '');
  const fromLink = /(?:^|\s)mtu\s+(\d{3,5})(?:\s|$)/m.exec(text);
  if (fromLink) return Number(fromLink[1]);
  const numeric = /^\s*(\d{3,5})\s*$/m.exec(text);
  return numeric ? Number(numeric[1]) : null;
}

function parseAwgDump(dump, nowSec) {
  let total = 0;
  let active = 0;
  let latestHandshake = 0;
  let transferRx = 0;
  let transferTx = 0;

  // Первая непустая строка вывода `awg show <iface> dump` — параметры интерфейса
  // (в amneziawg-tools она содержит 29 колонок: priv, pub, port, jc..disable_cookies, fwmark),
  // а строки пиров идут следом и имеют ровно 8 таб-разделённых колонок.
  const lines = String(dump ?? '')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);

  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    const parts = line.includes('\t') ? line.split('\t') : line.split(/\s+/).filter(Boolean);
    if (parts.length !== 8) continue;
    total += 1;
    const handshake = Number(parts[4]);
    const rx = Number(parts[5]);
    const tx = Number(parts[6]);
    if (Number.isFinite(handshake) && handshake > 0) {
      latestHandshake = Math.max(latestHandshake, handshake);
      if (nowSec - handshake < 180) active += 1;
    }
    if (Number.isFinite(rx) && rx > 0) transferRx += rx;
    if (Number.isFinite(tx) && tx > 0) transferTx += tx;
  }

  return {
    total,
    active,
    inactive: Math.max(0, total - active),
    latest_handshake: latestHandshake || null,
    latest_handshake_age_sec: latestHandshake ? Math.max(0, Math.floor(nowSec - latestHandshake)) : null,
    transfer_rx_bytes: transferRx,
    transfer_tx_bytes: transferTx,
  };
}

function computeMtuRecommendation(awgVersion, currentMtu, hostMtu) {
  const upstream = Number.isInteger(hostMtu) && hostMtu >= 576 && hostMtu <= 9000 ? hostMtu : 1500;
  const maxByPath = Math.max(576, upstream - 80);
  const rangeMax = Math.min(1420, maxByPath);
  const rangeMin = Math.min(1280, rangeMax);
  const isAwg3 = Number(awgVersion) >= 3;
  const recommended = isAwg3
    ? Math.max(rangeMin, Math.min(rangeMax, upstream - 100, 1380))
    : rangeMax;

  let status = 'unknown';
  if (Number.isInteger(currentMtu)) {
    if (currentMtu === recommended) status = 'optimal';
    else if (currentMtu > rangeMax || currentMtu < rangeMin) status = 'problem';
    else status = 'acceptable';
  }

  return {
    current: currentMtu ?? null,
    host: Number.isInteger(hostMtu) ? hostMtu : null,
    recommended,
    range_min: rangeMin,
    range_max: rangeMax,
    status,
    recommendation: isAwg3
      ? `Для AWG 3.x держите MTU в диапазоне ${rangeMin}–${rangeMax}; ${recommended} — безопасное значение с запасом на обфускацию и заголовки UDP/WireGuard.`
      : `Для AWG 1.x обычно подходит ${recommended}; при PPPoE, вложенных туннелях или потере пакетов снижайте значение в диапазоне ${rangeMin}–${rangeMax}.`,
  };
}

function buildAwgDiagnosticsScript() {
  return [
    'set +e',
    'CONTAINER_NAME="$1"',
    'IFACE="$2"',
    'AWG_TOOL="$3"',
    'ERROR_KIND=""',
    'if ! command -v docker >/dev/null 2>&1; then',
    '  ERROR_KIND=no_docker',
    'elif ! docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then',
    '  ERROR_KIND=container_not_found',
    'fi',
    'RUNNING=unknown',
    'IMAGE=',
    'if [ -z "$ERROR_KIND" ]; then',
    '  RUNNING=$(docker inspect -f "{{.State.Running}}" "$CONTAINER_NAME" 2>/dev/null || printf unknown)',
    '  IMAGE=$(docker inspect -f "{{.Config.Image}}" "$CONTAINER_NAME" 2>/dev/null || true)',
    'fi',
    "echo '---DEMENTIA_AWG_INFO_BEGIN---'",
    "printf 'container=%s\\niface=%s\\ntool=%s\\nrunning=%s\\nimage=%s\\nerror=%s\\nnow=%s\\n' \"$CONTAINER_NAME\" \"$IFACE\" \"$AWG_TOOL\" \"$RUNNING\" \"$IMAGE\" \"$ERROR_KIND\" \"$(date +%s 2>/dev/null)\"",
    "echo '---DEMENTIA_AWG_INFO_END---'",
    "echo '---DEMENTIA_AWG_DUMP_BEGIN---'",
    'if [ -z "$ERROR_KIND" ]; then',
    '  docker exec "$CONTAINER_NAME" "$AWG_TOOL" show "$IFACE" dump 2>/dev/null',
    '  DUMP_RC=$?',
    'else',
    '  DUMP_RC=1',
    'fi',
    "echo '---DEMENTIA_AWG_DUMP_END---'",
    'printf \'dump_rc=%s\\n\' "$DUMP_RC"',
    "echo '---DEMENTIA_AWG_LINK_BEGIN---'",
    'if [ -z "$ERROR_KIND" ]; then',
    '  docker exec "$CONTAINER_NAME" ip -o link show dev "$IFACE" 2>/dev/null || true',
    '  docker exec "$CONTAINER_NAME" cat "/sys/class/net/$IFACE/mtu" 2>/dev/null || true',
    'fi',
    "echo '---DEMENTIA_AWG_LINK_END---'",
    "echo '---DEMENTIA_AWG_HOST_LINK_BEGIN---'",
    'if command -v ip >/dev/null 2>&1; then',
    '  set -- $(ip route show default 2>/dev/null | head -n 1)',
    '  PREV=""',
    '  HOST_DEV=""',
    '  for PART do',
    '    if [ "$PREV" = dev ]; then HOST_DEV="$PART"; break; fi',
    '    PREV="$PART"',
    '  done',
    '  if [ -n "$HOST_DEV" ]; then',
    '    ip -o link show dev "$HOST_DEV" 2>/dev/null || true',
    '  fi',
    'fi',
    "echo '---DEMENTIA_AWG_HOST_LINK_END---'",
  ].join('\n') + '\n';
}

export function register(ctx) {
  const nodeTable = ctx.helpers?.nodeTable === 'vpn_nodes' ? 'vpn_nodes' : 'servers';
  const { router, db, asyncHandler, HttpError, ssh } = ctx;

  function tableColumns(table) {
    try {
      return new Set(db.prepare(`PRAGMA table_info(${table === 'servers' ? nodeTable : table})`).all().map((row) => row.name));
    } catch {
      return new Set();
    }
  }

  function missingCoreColumns(requirements) {
    const missing = [];
    for (const [table, expectedColumns] of Object.entries(requirements)) {
      const actual = tableColumns(table);
      for (const column of expectedColumns) {
        if (!actual.has(column)) missing.push(`${table}.${column}`);
      }
    }
    return missing;
  }

  function schemaDegradation(missing, error = null) {
    return {
      schema_compatible: false,
      missing_core_columns: missing,
      warning: `Схема БД ядра отличается от ожидаемой${missing.length ? `: отсутствуют ${missing.join(', ')}` : ''}. Раздел AmneziaWG временно работает в безопасном degraded-режиме.`,
      ...(error ? { schema_error: String(error?.message || error) } : {}),
    };
  }

  function httpError(status, message) {
    return typeof HttpError === 'function' ? new HttpError(status, message) : Object.assign(new Error(message), { status });
  }

  function loadLocalAwgServer(serverId) {
    const id = Number(serverId);
    if (!Number.isInteger(id) || id <= 0) throw httpError(400, 'Некорректный id сервера');
    const server = db.prepare(`SELECT * FROM ${nodeTable} WHERE id = ?`).get(id);
    if (!server || (server.protocol || 'awg') !== 'awg') throw httpError(404, 'AmneziaWG-нода не найдена');
    if (server.remote_panel_id !== null && server.remote_panel_id !== undefined) {
      throw httpError(400, 'Диагностика доступна только для локальной ноды');
    }
    return server;
  }

  function validContainerName(value) {
    return /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(String(value ?? ''));
  }

  function validIfaceName(value) {
    return /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}$/.test(String(value ?? ''));
  }

  async function collectNodeDiagnostics(server) {
    if (!ssh?.executeCommand || !ssh?.getCredentials || !ssh?.shellQuote) {
      throw httpError(500, 'SSH-сервис панели недоступен плагину');
    }
    const containerName = String(server.container_name || 'amnezia-awg');
    const iface = String(server.iface || 'awg0');
    const awgTool = server.awg_tool === 'wg' ? 'wg' : 'awg';
    if (!validContainerName(containerName)) throw httpError(500, 'В записи ноды указано некорректное имя контейнера AmneziaWG');
    if (!validIfaceName(iface)) throw httpError(500, 'В записи ноды указан некорректный интерфейс AmneziaWG');

    const credentials = ssh.getCredentials(server);
    const launcher = 'script=$(cat); exec sh -c "$script" diagnostics "$@"';
    const command = `${ssh.sudo(credentials)}sh -c ${ssh.shellQuote(launcher)} diagnostics ${ssh.shellQuote(containerName)} ${ssh.shellQuote(iface)} ${ssh.shellQuote(awgTool)}`;
    let result;
    try {
      result = await ssh.executeCommand(credentials, command, {
        input: buildAwgDiagnosticsScript(),
        timeoutMs: 30000,
        maxOutputBytes: 1024 * 1024,
      });
    } catch {
      throw httpError(502, 'Не удалось подключиться к ноде по SSH для диагностики AmneziaWG');
    }
    if (result.code !== 0) {
      const detail = String(result.stderr || '').trim().slice(0, 240);
      throw httpError(502, `Не удалось выполнить диагностику AmneziaWG на ноде${detail ? `: ${detail}` : ` (код ${result.code})`}`);
    }

    const info = parseKeyValueSection(extractMarkedSection(result.stdout, '---DEMENTIA_AWG_INFO_BEGIN---', '---DEMENTIA_AWG_INFO_END---'));
    const errorKind = info.get('error') || '';
    if (errorKind === 'no_docker') throw httpError(502, 'На ноде не найден Docker');
    if (errorKind === 'container_not_found') throw httpError(502, `Контейнер AmneziaWG «${containerName}» не найден на ноде`);

    const dump = extractMarkedSection(result.stdout, '---DEMENTIA_AWG_DUMP_BEGIN---', '---DEMENTIA_AWG_DUMP_END---');
    const dumpRcMatch = /^dump_rc=(\d+)$/m.exec(result.stdout);
    const dumpRc = dumpRcMatch ? Number(dumpRcMatch[1]) : 1;
    const remoteNow = Number(info.get('now'));
    const nowSec = Number.isFinite(remoteNow) && remoteNow > 0 ? remoteNow : Math.floor(Date.now() / 1000);
    const peers = dumpRc === 0 ? parseAwgDump(dump, nowSec) : null;
    const currentMtu = parseMtu(extractMarkedSection(result.stdout, '---DEMENTIA_AWG_LINK_BEGIN---', '---DEMENTIA_AWG_LINK_END---'));
    const hostMtu = parseMtu(extractMarkedSection(result.stdout, '---DEMENTIA_AWG_HOST_LINK_BEGIN---', '---DEMENTIA_AWG_HOST_LINK_END---'));
    const mtu = computeMtuRecommendation(server.awg_version, currentMtu, hostMtu);
    const running = info.get('running') === 'true';
    const warnings = [];

    if (!running) warnings.push('Контейнер AmneziaWG не запущен: данные о пирах и MTU могут отсутствовать.');
    if (dumpRc !== 0 || !peers) warnings.push(`Не удалось получить дамп ${awgTool} для интерфейса ${iface}.`);
    if (!currentMtu) warnings.push('Не удалось определить текущий MTU интерфейса внутри контейнера.');

    let handshakeStatus = 'unknown';
    if (peers) {
      if (peers.total === 0) handshakeStatus = 'no_peers';
      else if (peers.active === peers.total) handshakeStatus = 'ok';
      else if (peers.active === 0) handshakeStatus = 'no_handshakes';
      else handshakeStatus = 'partial';
    }

    return {
      plugin: ctx.pluginId,
      version: ctx.version,
      checked_at: new Date().toISOString(),
      ok: running && dumpRc === 0 && Boolean(peers),
      node: {
        id: server.id,
        name: server.name,
        host: server.host,
        status: server.status,
        awg_version: server.awg_version,
      },
      container: {
        name: containerName,
        iface,
        awg_tool: awgTool,
        running,
        image: info.get('image') || null,
      },
      peers,
      handshake_status: handshakeStatus,
      mtu,
      warnings,
    };
  }

  // Регистрируем внешний генератор sing-box JSON (Hiddify) — теперь обновляется только через плагин!
  if (typeof ctx.registerSubscriptionFormatter === 'function') {
    ctx.registerSubscriptionFormatter('singbox', (input) => buildHiddifySingbox(ctx, input));
  }

  // Провайдер протокола awg: поставляет панели deploy-скрипт AmneziaWG (вынесен из ядра)
  if (typeof ctx.registerProtocolProvider === 'function') {
    ctx.registerProtocolProvider('awg', { getDeployScript: () => DEPLOY_AWG_SCRIPT });
  }

  // Нельзя удалить плагин, пока в панели есть развёрнутые AmneziaWG-ноды
  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT id AS serverId, name
      FROM ${nodeTable}
      WHERE (protocol IS NULL OR protocol = 'awg')
        AND remote_panel_id IS NULL
        AND status != 'uninstalled'
      ORDER BY id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  ctx.registerAgentServices?.((serverId) => {
    const row = db.prepare(`SELECT protocol, container_name, deployed_port FROM ${nodeTable} WHERE id = ? AND remote_panel_id IS NULL`).get(serverId);
    return row && (row.protocol || 'awg') === 'awg' && row.deployed_port != null && row.container_name ? [row.container_name] : [];
  });

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => (server?.protocol || 'awg') === 'awg' && server?.status && server.status !== 'uninstalled' ? ['AmneziaWG'] : []);
  }

  // Сводка по AmneziaWG-нодам, подписчикам и мостам
  router.get('/summary', asyncHandler(async (_req, res) => {
    const missing = missingCoreColumns({
      servers: SUMMARY_SERVER_COLUMNS,
      subscribers: ['id'],
      bridges: ['id'],
    });
    if (missing.length > 0) {
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes: [],
        subscribers_count: null,
        bridges_count: null,
        ...schemaDegradation(missing),
      });
      return;
    }
    try {
      const nodes = db.prepare(`
        SELECT id, name, host, awg_port, status, awg_version, last_error
        FROM ${nodeTable}
        WHERE protocol IS NULL OR protocol = 'awg'
        ORDER BY id ASC
      `).all();
      const subscribersCount = db.prepare('SELECT COUNT(*) AS cnt FROM subscribers').get()?.cnt ?? 0;
      const bridgesCount = db.prepare('SELECT COUNT(*) AS cnt FROM bridges').get()?.cnt ?? 0;
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes,
        subscribers_count: subscribersCount,
        bridges_count: bridgesCount,
        schema_compatible: true,
      });
    } catch (error) {
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes: [],
        subscribers_count: null,
        bridges_count: null,
        ...schemaDegradation([], error),
      });
    }
  }));

  router.get('/nodes/:id/diagnostics', asyncHandler(async (req, res) => {
    const server = loadLocalAwgServer(req.params.id);
    if (typeof ssh?.runExclusive !== 'function') throw httpError(500, 'Очередь операций ноды недоступна плагину');
    const diagnostics = await ssh.runExclusive(server.id, () => collectNodeDiagnostics(server));
    res.json(diagnostics);
  }));

  // Список AmneziaWG-нод с параметрами обфускации для клиентского экрана
  router.get('/nodes', asyncHandler(async (_req, res) => {
    const missing = missingCoreColumns({ servers: NODE_SERVER_COLUMNS });
    if (missing.length > 0) {
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes: [],
        ...schemaDegradation(missing),
      });
      return;
    }
    try {
      const nodes = db.prepare(`
        SELECT id, name, host, awg_port AS port, status, awg_version,
               jc, jmin, jmax, s1, s2, s3, s4, h1, h2, h3, h4,
               last_error, remote_panel_id
        FROM ${nodeTable}
        WHERE protocol IS NULL OR protocol = 'awg'
        ORDER BY id ASC
      `).all();
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes,
        schema_compatible: true,
      });
    } catch (error) {
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes: [],
        ...schemaDegradation([], error),
      });
    }
  }));

  // Актуальный справочник клиентов подписок AmneziaWG (обновляется прямо из velafall-plugins)
  router.get('/clients-guide', (_req, res) => {
    res.json({
      updated_at: '2026-12-12',
      version: ctx.version,
      clients: AWG_CLIENTS,
      unsupported: AWG_UNSUPPORTED,
    });
  });

  if (typeof ctx.registerDashboardWidget === 'function') {
    ctx.registerDashboardWidget({
      id: 'awg-nodes',
      title: 'AmneziaWG',
      load: async () => {
        const missing = missingCoreColumns({ servers: ['protocol', 'status'] });
        if (missing.length > 0) return { value: '—', detail: 'несовместимая схема БД', tone: 'warn' };
        const rows = db.prepare(`
          SELECT status FROM ${nodeTable}
          WHERE (protocol IS NULL OR protocol = 'awg')
            AND status IS NOT NULL AND status != 'uninstalled'
        `).all();
        const total = rows.length;
        if (total === 0) return { value: '0', detail: 'нод не развёрнуто', tone: 'info' };
        const online = rows.filter((r) => r.status === 'online').length;
        if (online < total) {
          return {
            value: `${online}/${total}`,
            detail: `онлайн · вне сети: ${total - online}`,
            tone: online === 0 ? 'bad' : 'warn',
          };
        }
        return { value: `${online}/${total}`, detail: 'все ноды онлайн', tone: 'ok' };
      },
    });
  }
}

export const workerScripts = { DEPLOY_SCRIPT: DEPLOY_AWG_SCRIPT };
