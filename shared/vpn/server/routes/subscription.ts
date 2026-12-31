import { isIP } from 'node:net';
import { Router, type Request } from 'express';
import { db, getSetting } from '../../../db/index.js';
import type { ClientRow, ServerRow, SubscriberRow } from '../../../db/types.js';
import { AwgService } from '../../../services/awg.service.js';
import { cdnReady, XrayService } from '../../../services/xray.service.js';
import { SubscriptionService } from '../../../services/subscription.service.js';
import { buildSubscriptionHeaders, readSubscriptionSettings, subscriberReminder } from '../../../services/subscription-settings.service.js';
import { asyncHandler, contentDisposition } from '../../../utils/http.js';
import { countryFlag, ProbeService } from '../../../services/probe.service.js';
import { BridgeService } from '../../../services/bridge.service.js';
import { FailoverService } from '../../../services/failover.service.js';
import { ExtraPortsService } from '../../../services/extra-ports.service.js';
import { buildClashDirectRules } from '../../../services/direct-routing.service.js';
import { subscriptionIpLimiter } from '../../../middleware/rate-limit.js';
import { PluginRuntime } from '../../../services/plugin-runtime.service.js';
import QRCode from 'qrcode';
import { renderSubscriptionPage, SUBSCRIPTION_PAGE_SCRIPT } from '../../../routes/subscription-page.js';

import { awgMihomoProxy, awgSingboxEndpoint } from '../../amneziawg/routes/subscription-profiles.js';
export { mihomoAmneziaOption } from '../../amneziawg/routes/subscription-profiles.js';

export const subscriptionRouter = Router();

type Format = 'awg' | 'json' | 'clash' | 'v2ray' | 'singbox' | string;

function isBrowserNavigation(req: Request): boolean {
  return req.query.format === undefined
    && req.get('sec-fetch-mode') === 'navigate'
    && req.get('sec-fetch-dest') === 'document'
    && /(?:^|,)\s*text\/html\s*(?:;|,|$)/i.test(req.get('accept') ?? '')
    && Boolean(req.accepts('html'));
}

/**
 * Формат по ?format= или по User-Agent: клиенты на ядре mihomo (Clash Verge Rev, FlClash, Mihomo Party,
 * Clash Meta for Android) понимают AmneziaWG только в собственном YAML-формате с amnezia-wg-option.
 */
export function detectFormat(query: unknown, userAgent: string | undefined): Format {
  if (query === 'json') return 'json';
  if (query === 'clash' || query === 'mihomo') return 'clash';
  if (query === 'singbox' || query === 'hiddify') return 'singbox';
  if (query === 'awg' || query === 'incy') return 'awg';
  if (query === 'v2ray') return 'v2ray';
  if (typeof query === 'string' && PluginRuntime.getSubscriptionFormatter(query)) return query.toLowerCase();
  if (userAgent && /mihomo|clash[\s.-]?meta|clash[\s-]?verge|flclash|clashmi|clash[\s.-]?party|koala[\s-]?clash|clash[\s-]?nyanpasu/i.test(userAgent)) return 'clash';
  if (userAgent && /hiddify/i.test(userAgent)) return 'singbox';
  if (userAgent && /v2rayn|v2rayng|streisand|(?:^|[\s/])happ(?:[\s/;.()-]|$)|nekobox/i.test(userAgent)) return 'v2ray';
  return 'awg';
}

/** Группа автопереключения в профиле mihomo и адрес, по которому приложение проверяет ноды (через саму ноду) */
export const CLASH_AUTO_GROUP = 'Авто';
const CLASH_GROUP = 'Dementia';
const CLASH_HEALTH_URL = 'https://www.gstatic.com/generate_204';
const CLASH_HEALTH_INTERVAL = 30;
const CLASH_HEALTH_TIMEOUT = 3000;
const CLASH_HEALTH_TOLERANCE = 50;
const CLASH_MAX_FAILED_TIMES = 1;

/** Запись подписки: нода — проекция строки servers (у моста подменены host/awg_port), клиент — проекция строки clients */
export interface ClashEntry {
  name: string;
  server: Pick<ServerRow, 'host' | 'awg_port' | 'server_public_key'> & Partial<ServerRow> & { via_cdn?: boolean };
  client: Pick<ClientRow, 'client_ip' | 'client_private_key'> & Partial<ClientRow>;
}

/**
 * Строка выборки подписки: клиент (`c.*`) и колонки его ноды. Сертификат и ключ CDN не выбираются (инвариант:
 * `cdn_key` не покидает БД) — вместо них флаг `cdn_has_cert`; ключ сервера — `server_psk`, чтобы не перекрыть ключ клиента.
 */
type SubscriptionPeer = ClientRow & Pick<ServerRow,
  | 'sub_name' | 'host' | 'awg_port' | 'server_public_key' | 'protocol'
  | 'reality_sni' | 'reality_dest' | 'reality_short_ids' | 'xray_flow' | 'xray_fingerprint'
  | 'xray_transport' | 'xhttp_path' | 'xhttp_mode' | 'cdn_enabled' | 'cdn_domain' | 'cdn_port' | 'cdn_address'
  | 'awg_version' | 'jc' | 'jmin' | 'jmax' | 's1' | 's2' | 's3' | 's4' | 'h1' | 'h2' | 'h3' | 'h4'
  | 'i1' | 'i2' | 'i3' | 'i4' | 'i5' | 'header_protection_key' | 'extra_params'
  | 'extra_ports' | 'extra_ports_hash' | 'container_name' | 'deployed_port' | 'remote_panel_id'
> & {
  server_name: string;
  server_psk: string | null;
  cdn_has_cert: number;
};

/**
 * Конфигурация mihomo в виде JSON (валидный YAML 1.2): прокси, группа выбора и правило по умолчанию.
 *
 * `auto` добавляет группу «Авто» типа url-test и ставит её первой в группе выбора: приложение параллельно проверяет
 * все ноды через саму ноду и идёт через самую быструю работающую (с запасом `tolerance`, чтобы не прыгать между
 * близкими по скорости нодами). Проверки частые (`interval` 30 с, `lazy` выключен — не ждём смены узла), а после
 * первого же сбоя соединения (`max-failed-times` 1) нода сразу проверяется заново и при отказе заменяется. Сервер
 * видит доступность только из дата-центров, а приложение — из сети пользователя.
 * Выбранная пользователем вручную нода остаётся выбранной. С одной нодой переключаться не на что — группа не нужна.
 */
export function buildClashConfig(entries: ClashEntry[], dns: string[], mtu: number, auto = false): string {
  // Имена групп заняты заранее: прокси с таким же именем сломал бы профиль
  const used = new Set<string>([CLASH_GROUP, CLASH_AUTO_GROUP]);
  const proxies = entries.map(({ name, server, client }) => {
    let unique = name;
    for (let i = 2; used.has(unique); i++) unique = `${name} ${i}`;
    used.add(unique);
    if (server.protocol === 'vless') return XrayService.buildMihomoProxy(server, client, unique);
    return awgMihomoProxy(server, client, unique, dns, mtu);
  });

  const group = CLASH_GROUP;
  const names = proxies.map((p) => p.name);
  const groups: Record<string, unknown>[] = auto && names.length > 1
    ? [
      { name: group, type: 'select', proxies: [CLASH_AUTO_GROUP, ...names] },
      { name: CLASH_AUTO_GROUP, type: 'url-test', proxies: names, url: CLASH_HEALTH_URL, interval: CLASH_HEALTH_INTERVAL, timeout: CLASH_HEALTH_TIMEOUT, tolerance: CLASH_HEALTH_TOLERANCE, 'max-failed-times': CLASH_MAX_FAILED_TIMES, lazy: false },
    ]
    : [{ name: group, type: 'select', proxies: names.length ? names : ['DIRECT'] }];
  // FlClash #2966: гонка protect при запуске TUN может зациклить пакеты AWG.
  const endpointRules = new Set<string>();
  for (const proxy of proxies) {
    if (proxy.type !== 'wireguard' || typeof proxy.server !== 'string') continue;
    const family = isIP(proxy.server);
    if (family) endpointRules.add(`${family === 4 ? 'IP-CIDR' : 'IP-CIDR6'},${proxy.server}/${family === 4 ? 32 : 128},DIRECT,no-resolve`);
  }
  return JSON.stringify(
    {
      'mixed-port': 7890,
      'allow-lan': false,
      mode: 'rule',
      'log-level': 'warning',
      proxies,
      'proxy-groups': groups,
      // «Напрямую» (страны, домены, сети) идёт до итогового правила (docs/direct-routing.md)
      rules: [...endpointRules, ...buildClashDirectRules(), `MATCH,${group}`],
    },
    null,
    2
  );
}

/**
 * Очищает тег ноды для Hiddify / sing-box от шумных сегментов пробинга (например, «🇷🇺✅ 🇰🇿❌»),
 * чтобы в списке прокси Hiddify не дублировались лишние символы и флаги.
 */
export function cleanSingboxTag(name: string): string {
  const probeSegmentRe = /^(?:[\u{1F1E6}-\u{1F1FF}]{2}\s*[✅❌⏳]\s*)+$/u;
  const parts = name
    .split(' · ')
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && !probeSegmentRe.test(part));
  return parts.join(' · ') || name.trim();
}

/**
 * Конфигурация sing-box JSON для Hiddify (`hiddify-sing-box` v5, `option/awg.go`):
 * - AmneziaWG-ноды отдаются в корневом массиве `endpoints` (`type: "awg"`, `address`, `peers`, вложенный объект `awg` со строками `h1`–`h4` и параметрами 3.x);
 * - `persistent_keepalive_interval: 25` удерживает UDP-сессию за NAT/CGNAT без отвалов;
 * - `mtu_discovery: false` отключает ICMP-пробы до 1.1.1.1 при старте/переподключении и принудительный сброс TCP в `hiddify-sing-box`;
 * - VLESS Reality / CDN — в `outbounds` (`type: "vless"`).
 * Группы `selector` / `urltest` ссылаются на теги и из `endpoints`, и из `outbounds`.
 */
export function buildSingboxConfig(entries: ClashEntry[], mtu: number, auto = false): string {
  const used = new Set<string>(['proxy', 'auto', 'direct']);
  const endpoints: Record<string, unknown>[] = [];
  const vlessOutbounds: Record<string, unknown>[] = [];
  const tags: string[] = [];

  for (const { name, server, client } of entries) {
    const cleanName = cleanSingboxTag(name);
    let tag = cleanName;
    for (let i = 2; used.has(tag); i++) tag = `${cleanName} ${i}`;
    used.add(tag);
    tags.push(tag);

    if (server.protocol === 'vless') {
      vlessOutbounds.push(XrayService.buildSingboxOutbound(server, client, tag));
      continue;
    }

    endpoints.push(awgSingboxEndpoint(server, client, tag, mtu));
  }

  const selector: Record<string, unknown> = auto && tags.length > 1
    ? { type: 'selector', tag: 'proxy', outbounds: ['auto', ...tags] }
    : { type: 'selector', tag: 'proxy', outbounds: tags.length ? tags : ['direct'] };
  const autoGroup: Record<string, unknown>[] = auto && tags.length > 1
    ? [{ type: 'urltest', tag: 'auto', outbounds: tags, url: CLASH_HEALTH_URL, interval: '3m', idle_timeout: '30m', tolerance: CLASH_HEALTH_TOLERANCE }]
    : [];

  return JSON.stringify(
    {
      ...(endpoints.length > 0 ? { endpoints } : {}),
      outbounds: [selector, ...autoGroup, ...vlessOutbounds, { type: 'direct', tag: 'direct' }],
    },
    null,
    2,
  );
}

/**
 * GET /sub/:token — публичная подписка.
 *
 * - по умолчанию: формат Incy — смешанный base64-список ссылок `awg://` и `vless://`;
 * - `?format=json`: JSON-контейнер Incy с AWG-конфигами и VLESS-ссылками;
 * - `?format=clash` или User-Agent клиента mihomo: YAML-конфигурация mihomo;
 * - `?format=v2ray` или User-Agent VLESS-клиента: base64-список только ссылок `vless://`.
 */
/** Скрипт страницы подписки (копирование ссылки, определение платформы): встроенные скрипты запрещены CSP */
subscriptionRouter.get('/page.js', (_req, res) => {
  res.type('application/javascript; charset=utf-8').send(SUBSCRIPTION_PAGE_SCRIPT);
});

subscriptionRouter.get('/:token', asyncHandler(async (req, res) => {
  const blockedMs = subscriptionIpLimiter.consume(req.ip || 'unknown');
  if (blockedMs > 0) {
    res.setHeader('Retry-After', Math.ceil(blockedMs / 1000));
    return res.status(429).type('text/plain').send('Too many requests');
  }
  const token = String(req.params.token);
  const format = detectFormat(req.query.format, req.get('user-agent'));
  const showPage = format === 'awg' && isBrowserNavigation(req);

  res.setHeader('Cache-Control', 'no-store');
  res.vary('Accept').vary('Sec-Fetch-Mode').vary('Sec-Fetch-Dest').vary('User-Agent');

  const subscriber = db.prepare('SELECT * FROM subscribers WHERE token = ?').get(token) as unknown as SubscriberRow | undefined;
  if (!subscriber) {
    return res.status(404).type('text/plain').send('Subscription not found');
  }

  if (!subscriber.enabled) {
    return res.status(403).type('text/plain').send('Subscription is disabled');
  }

  const usage = SubscriptionService.getUsage(subscriber.id);
  const expired = SubscriptionService.isExpired(subscriber);
  const overLimit = SubscriptionService.isOverLimit(subscriber, usage);
  const active = !expired && !overLimit;
  const expire = subscriber.expire_at ? Math.floor(new Date(subscriber.expire_at).getTime() / 1000) : 0;

  res.setHeader(
    'Subscription-Userinfo',
    `upload=${usage.upload}; download=${usage.download}; total=${subscriber.traffic_limit || 0}; expire=${expire}`
  );
  const subscriptionSettings = readSubscriptionSettings();
  const reminder = subscriberReminder(subscriptionSettings, subscriber.expire_at, usage.used, subscriber.traffic_limit);
  for (const [name, value] of Object.entries(buildSubscriptionHeaders(subscriptionSettings, subscriber.name, ProbeService.getLegend(), reminder))) {
    res.setHeader(name, value);
  }

  // Все установленные ноды пользователя: временно недоступная нода не должна пропадать из приложения
  const peers = active
    ? (db.prepare(`
        SELECT c.*, s.name AS server_name, s.sub_name, s.host, s.awg_port, s.server_public_key, s.preshared_key AS server_psk,
          s.protocol, s.reality_sni, s.reality_dest, s.reality_short_ids, s.xray_flow, s.xray_fingerprint,
          s.xray_transport, s.xhttp_path, s.xhttp_mode, s.cdn_enabled, s.cdn_domain, s.cdn_port, s.cdn_address,
          s.cdn_cert IS NOT NULL AND s.cdn_key IS NOT NULL AS cdn_has_cert,
          s.awg_version, s.jc, s.jmin, s.jmax, s.s1, s.s2, s.s3, s.s4, s.h1, s.h2, s.h3, s.h4,
          s.i1, s.i2, s.i3, s.i4, s.i5, s.header_protection_key, s.extra_params,
          s.extra_ports, s.extra_ports_hash, s.container_name, s.deployed_port, s.remote_panel_id
        FROM clients c
        JOIN vpn_nodes s ON c.server_id = s.id
        WHERE c.subscriber_id = ? AND c.enabled = 1 AND c.external = 0 AND c.owner_blocked = 0 AND s.status != 'uninstalled'
          AND c.client_ip NOT LIKE 'pending:%' AND COALESCE(c.remote_state, '') != 'blocked' AND s.server_public_key IS NOT NULL
        ORDER BY s.sub_order, s.id
      `).all(subscriber.id) as unknown as SubscriptionPeer[])
    : [];

  const settings = AwgService.getClientNetworkSettings();
  // Доступность нод из выбранных стран дописывается к названию (если включено)
  const marks = ProbeService.getNameMarks();
  // Ноды, недоступные из страны пользователя, выдаются через мост этой страны: меняется только Endpoint (docs/bridges.md)
  const routes = BridgeService.routesFor(subscriber.country);
  const entries: ClashEntry[] = peers.filter((p) => p.protocol !== 'vless' || p.client_uuid).flatMap((p) => {
    const route = routes.get(p.server_id);
    const base = p.sub_name || p.server_name;
    const direct = {
      // Маршрут через мост есть только при заданной стране подписчика (routesFor иначе пуст) — country здесь не null
      name: [base, marks.get(p.server_id), route ? `🌉 ${countryFlag(subscriber.country!)}` : null].filter(Boolean).join(' · '),
      server: { ...p, preshared_key: p.server_psk, ...(route ? { host: route.host, awg_port: route.port } : {}) },
      client: p,
    };
    // Режим «основной» (main): мост первым, прямой адрес — запасной записью следом (docs/bridges.md)
    const fallback = route?.keepDirect
      ? [{ name: [base, marks.get(p.server_id), 'напрямую'].filter(Boolean).join(' · '), server: { ...p, preshared_key: p.server_psk }, client: p }]
      : [];
    // Нода VLESS с готовым входом через CDN — вторая запись: адрес Cloudflare вместо IP ноды (docs/vless.md#cdn).
    // Мост её не трогает: у неё свой адрес и порт. cdn_has_cert (0/1) подставляется как «сертификат есть/нет»:
    // cdnReady проверяет только заполненность, сам сертификат в выборку не входит
    const viaCdn = p.protocol === 'vless' && cdnReady({ ...p, cdn_cert: p.cdn_has_cert ? 'set' : null, cdn_key: p.cdn_has_cert ? 'set' : null })
      ? [{ name: [p.sub_name || p.server_name, 'CDN'].join(' · '), server: { ...p, via_cdn: true }, client: p }]
      : [];
    // Запасные порты ноды (docs/node-management.md#extra-ports) — записи с тем же конфигом и другим портом Endpoint.
    // Только для прямого адреса: у моста свой порт; в режимах auto/always прямой адрес не выдаётся вовсе
    const spare = !route || route.keepDirect
      ? ExtraPortsService.activePorts(p).map((port) => ({
        name: [base, marks.get(p.server_id), `порт ${port}`].filter(Boolean).join(' · '),
        server: { ...p, preshared_key: p.server_psk, awg_port: port },
        client: p,
      }))
      : [];
    return [direct, ...fallback, ...spare, ...viaCdn];
  });

  if (showPage) {
    // Адрес в поле копирования и кнопках приложений — тот же, что выдаёт панель: резервный домен, иначе публичный адрес,
    // иначе адрес самого запроса (иначе пользователь получал ссылку на IP панели вместо резервного домена)
    const base = FailoverService.subscriptionBaseUrl()
      || (getSetting('public_url') || `${req.protocol}://${req.get('host')}`).replace(/\/+$/, '');
    const pageUrl = `${base}/sub/${encodeURIComponent(token)}`;
    const qrSvg = await QRCode.toString(pageUrl, {
      type: 'svg',
      margin: 1,
      width: 168,
      color: { dark: '#09090b', light: '#fafafa' },
    }).catch(() => undefined);
    return res.type('html').send(renderSubscriptionPage({
      title: subscriber.name,
      reminder,
      status: expired ? 'Срок истёк' : overLimit ? 'Лимит исчерпан' : 'Активна',
      active,
      expire,
      used: usage.used,
      limit: subscriber.traffic_limit,
      nodes: entries.map((entry) => entry.name),
      url: pageUrl,
      protocols: [...new Set(entries.map((entry) => (entry.server.protocol === 'vless' ? 'vless' : 'awg') as 'vless' | 'awg'))],
      qrSvg,
    }));
  }

  // Если загруженный плагин (например, amneziawg из dementia-plugins) зарегистрировал свой генератор формата — используем его
  const pluginFormatter = PluginRuntime.getSubscriptionFormatter(format);
  if (pluginFormatter) {
    const dns = settings.dns.split(',').map((s) => s.trim()).filter(Boolean);
    const out = pluginFormatter({
      format,
      entries,
      dns,
      mtu: settings.mtu,
      auto: subscriptionSettings.clash_auto,
      subscriberName: subscriber.name,
    });
    if (out.headers) {
      for (const [key, val] of Object.entries(out.headers)) {
        if (/^[\x21-\x7e]+$/.test(key) && /^[\x20-\x7e]*$/.test(val)) res.setHeader(key, val);
      }
    }
    res.setHeader('Content-Disposition', contentDisposition('inline', `${subscriber.name}.${out.ext || 'txt'}`));
    return res.type(out.contentType || 'text/plain; charset=utf-8').send(out.body);
  }

  res.setHeader('Content-Disposition', contentDisposition('inline', `${subscriber.name}.${format === 'clash' ? 'yaml' : format === 'singbox' ? 'json' : 'txt'}`));

  if (format === 'clash') {
    const dns = settings.dns.split(',').map((s) => s.trim()).filter(Boolean);
    return res.type('text/yaml; charset=utf-8').send(buildClashConfig(entries, dns, settings.mtu, subscriptionSettings.clash_auto));
  }

  if (format === 'singbox') {
    const hasAwg = entries.some((e) => e.server.protocol !== 'vless');
    const hasVless = entries.some((e) => e.server.protocol === 'vless');
    if (hasAwg && !hasVless) res.setHeader('ipv6-mode', 'ipv4_only');
    return res.type('application/json; charset=utf-8').send(buildSingboxConfig(entries, settings.mtu, subscriptionSettings.clash_auto));
  }

  if (format === 'json') {
    const servers = entries.map((e) => e.server.protocol === 'vless'
      ? { name: e.name, protocol: 'vless', link: XrayService.buildVlessLink(e.server, e.client, e.name) }
      : { name: e.name, config: Buffer.from(AwgService.generateClientConfig(e.server, e.client, settings)).toString('base64url') });
    return res.json({ type: 'amneziawg', version: 1, servers });
  }

  const links = entries.filter((e) => format !== 'v2ray' || e.server.protocol === 'vless').map((e) => {
    if (e.server.protocol === 'vless') return XrayService.buildVlessLink(e.server, e.client, e.name);
    const config = Buffer.from(AwgService.generateClientConfig(e.server, e.client, settings)).toString('base64url');
    return `awg://${config}#${encodeURIComponent(e.name)}`;
  });
  res.type('text/plain; charset=utf-8').send(Buffer.from(links.join('\n')).toString('base64'));
}));
