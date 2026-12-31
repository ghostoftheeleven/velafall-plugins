import { nodeScript } from '../../scripts/lib/deployments.mjs';
import { isIP } from 'node:net';
import { X509Certificate } from 'node:crypto';

/**
 * AdGuard Home — самодостаточный серверный ESM-модуль плагина для Velafall Panel Runtime v2.
 * Монтируется на /api/p/adguard-home и целиком управляет установкой, статистикой и защитой
 * AdGuard Home на локальных нодах через агент или SSH.
 */

const DNS_PORT = 53;
const DEFAULT_ALLOWED_CLIENTS = Object.freeze([
  '127.0.0.0/8',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '::1',
  'fc00::/7',
]);
const DEFAULT_WEB_PORT = 8084;
const MIN_WEB_PORT = 1024;
const MAX_WEB_PORT = 65535;
const STATUS_START = '---DEMENTIA_ADGUARD_STATUS---';
const STATUS_END = '---END_DEMENTIA_ADGUARD_STATUS---';
const INSTALL_START = '---DEMENTIA_ADGUARD_OK---';
const INSTALL_END = '---END_DEMENTIA_ADGUARD_OK---';

const DEPLOY_SCRIPT = nodeScript(import.meta.url, 'deploy.sh');

const ADGUARD_IMAGE = 'adguard/adguardhome:v0.107.70@sha256:33e2240c466b2bb1d4fe9d65fd86178160bf6ee8835cf7b50ab3a7c5e39571fe';
const AGH_CONTAINER = 'dementia-adguard-home';
const AGH_HOST_DIR = '/opt/dementia-adguard-home';
const CERT_HOST_DIR = `${AGH_HOST_DIR}/conf/certs`;
const CERT_CONTAINER_DIR = '/opt/adguardhome/conf/certs';
const CERT_CHAIN_PATH = `${CERT_CONTAINER_DIR}/fullchain.pem`;
const CERT_KEY_PATH = `${CERT_CONTAINER_DIR}/privkey.pem`;
const DEFAULT_DOH_PORT = 443;
const DEFAULT_DOT_PORT = 853;
const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const TLS_RENEW_INTERVAL_MS = 12 * 60 * 60 * 1000;
const TLS_RENEW_BEFORE_MS = 30 * 24 * 60 * 60 * 1000;
const API_START = '---DEMENTIA_ADGUARD_API---';
const API_END = '---END_DEMENTIA_ADGUARD_API---';

const FILTER_PRESETS = Object.freeze({
  oisd_big: Object.freeze({
    name: 'OISD Big',
    url: 'https://big.oisd.nl/',
  }),
  ruadlist: Object.freeze({
    name: 'RU AdList',
    url: 'https://easylist-downloads.adblockplus.org/ruadlist.txt',
  }),
  adguard_dns: Object.freeze({
    name: 'AdGuard DNS filter',
    url: 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
  }),
  hagezi_pro: Object.freeze({
    name: 'HaGeZi Pro',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt',
  }),
});

const FIREWALL_SCRIPT = nodeScript(import.meta.url, 'firewall.sh');

const RESTART_SCRIPT = nodeScript(import.meta.url, 'restart.sh');

const LOGS_SCRIPT = nodeScript(import.meta.url, 'logs.sh');

const CERT_CLEANUP_SCRIPT = nodeScript(import.meta.url, 'cert-cleanup.sh');

const ADGUARD_API_SCRIPT = nodeScript(import.meta.url, 'adguard-api.sh');

function formatEndpointHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

function parseWebPort(raw, fallback = DEFAULT_WEB_PORT) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const num = Number(raw);
  if (!Number.isInteger(num) || num < MIN_WEB_PORT || num > MAX_WEB_PORT || num === 3000) {
    return null;
  }
  return num;
}


function isValidAllowedClientEntry(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 64) return false;
  const parts = value.split('/');
  if (parts.length > 2) return false;
  const ipVersion = isIP(parts[0]);
  if (ipVersion === 0) return false;
  if (parts.length === 1) return true;
  if (!/^\d{1,3}$/.test(parts[1])) return false;
  const prefix = Number(parts[1]);
  return prefix <= (ipVersion === 4 ? 32 : 128);
}

function normalizeAllowedClientEntries(raw) {
  if (!Array.isArray(raw) && String(raw ?? '').length > 10000) return null;
  if (Array.isArray(raw) && raw.length > 100) return null;
  const items = Array.isArray(raw) ? raw : String(raw ?? '').split(/[\s,]+/);
  const result = [];
  const seen = new Set();
  for (const item of items) {
    const value = String(item ?? '').trim();
    if (!value) continue;
    if (!isValidAllowedClientEntry(value) || result.length >= 100) return null;
    const key = value.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(value);
    }
  }
  return result;
}

function savedAllowedClients(raw) {
  if (!raw) return [];
  const parsed = safeJsonParse(raw);
  if (!Array.isArray(parsed)) return [];
  return normalizeAllowedClientEntries(parsed) ?? [];
}

function effectiveAllowedClients(customEntries) {
  const result = [];
  const seen = new Set();
  for (const value of [...DEFAULT_ALLOWED_CLIENTS, ...(customEntries ?? [])]) {
    const key = value.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(value);
    }
  }
  return result;
}

function stringArrayOrNull(value) {
  if (!Array.isArray(value)) return null;
  return value.every((item) => typeof item === 'string') ? [...value] : null;
}

function accessStringArray(value) {
  if (value === null) return [];
  return stringArrayOrNull(value);
}

function buildAccessPayload(customEntries, currentAccess) {
  const allowedClients = effectiveAllowedClients(customEntries);
  const allowedKeys = new Set(allowedClients.map((value) => value.toLowerCase()));
  const disallowedClients = (Array.isArray(currentAccess?.disallowed_clients) ? currentAccess.disallowed_clients : [])
    .filter((value) => typeof value === 'string' && !allowedKeys.has(value.toLowerCase()));
  const blockedHosts = (Array.isArray(currentAccess?.blocked_hosts) ? currentAccess.blocked_hosts : [])
    .filter((value) => typeof value === 'string');
  return JSON.stringify({
    allowed_clients: allowedClients,
    disallowed_clients: disallowedClients,
    blocked_hosts: blockedHosts,
  });
}

function safeJsonParse(raw) {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function webUrl(host, port, bindLocal = false) {
  return bindLocal ? `http://127.0.0.1:${port}` : `http://${formatEndpointHost(host)}:${port}`;
}

// Local build inputs for scripts/build-services.mjs. Only typed data crosses WSS.
export const workerScripts = { DEPLOY_SCRIPT, FIREWALL_SCRIPT, RESTART_SCRIPT, LOGS_SCRIPT, CERT_CLEANUP_SCRIPT, ADGUARD_API_SCRIPT, FILTER_PRESETS };

export function register(ctx) {
  const { router, db, transaction, asyncHandler, HttpError, parseId, ssh, events, live, encryptSecret, decryptSecret } = ctx;
  const deletingNodes = new Set();
  const renewingTlsNodes = new Set();

  db.exec(`
    CREATE TABLE IF NOT EXISTS plugin_adguard_instances (
      server_id INTEGER PRIMARY KEY,
      web_port INTEGER NOT NULL DEFAULT 8084,
      web_bind_local INTEGER NOT NULL DEFAULT 1,
      admin_user TEXT NOT NULL DEFAULT 'admin',
      admin_password_enc TEXT,
      custom_allowed_clients TEXT NOT NULL DEFAULT '[]',
      updated_at TEXT
    )
  `);

  const instanceColumns = db.prepare('PRAGMA table_info(plugin_adguard_instances)').all();
  if (!instanceColumns.some((column) => column.name === 'custom_allowed_clients')) {
    db.exec("ALTER TABLE plugin_adguard_instances ADD COLUMN custom_allowed_clients TEXT NOT NULL DEFAULT '[]'");
  }
  if (!instanceColumns.some((column) => column.name === 'web_bind_local')) {
    db.exec('ALTER TABLE plugin_adguard_instances ADD COLUMN web_bind_local INTEGER NOT NULL DEFAULT 0');
  }
  if (!instanceColumns.some((column) => column.name === 'tls_enabled')) {
    db.exec('ALTER TABLE plugin_adguard_instances ADD COLUMN tls_enabled INTEGER NOT NULL DEFAULT 0');
  }
  if (!instanceColumns.some((column) => column.name === 'tls_domain')) {
    db.exec("ALTER TABLE plugin_adguard_instances ADD COLUMN tls_domain TEXT NOT NULL DEFAULT ''");
  }
  if (!instanceColumns.some((column) => column.name === 'tls_doh_port')) {
    db.exec('ALTER TABLE plugin_adguard_instances ADD COLUMN tls_doh_port INTEGER NOT NULL DEFAULT 443');
  }
  if (!instanceColumns.some((column) => column.name === 'tls_dot_port')) {
    db.exec('ALTER TABLE plugin_adguard_instances ADD COLUMN tls_dot_port INTEGER NOT NULL DEFAULT 853');
  }
  if (!instanceColumns.some((column) => column.name === 'tls_cert_expires_at')) {
    db.exec('ALTER TABLE plugin_adguard_instances ADD COLUMN tls_cert_expires_at INTEGER');
  }
  if (!instanceColumns.some((column) => column.name === 'tls_cf_token_enc')) {
    db.exec('ALTER TABLE plugin_adguard_instances ADD COLUMN tls_cf_token_enc TEXT');
  }

  const inTransaction = (fn) => (typeof transaction === 'function' ? transaction(fn) : fn());

  function readInstance(serverId) {
    return db.prepare(
      'SELECT * FROM plugin_adguard_instances WHERE server_id = ?'
    ).get(serverId);
  }

  function instanceCustomClients(row) {
    return savedAllowedClients(row?.custom_allowed_clients);
  }

  function writeInstance(serverId, { installed, webPort, webBindLocal, adminUser, password, customClients }) {
    let changed = false;
    inTransaction(() => {
      const previous = readInstance(serverId);
      if (!installed) {
        if (previous) {
          db.prepare('DELETE FROM plugin_adguard_instances WHERE server_id = ?').run(serverId);
          changed = true;
        }
        return;
      }
      const nextPort = webPort ?? previous?.web_port ?? DEFAULT_WEB_PORT;
      const nextBindLocal = webBindLocal !== undefined ? (webBindLocal ? 1 : 0) : (previous ? (previous.web_bind_local ? 1 : 0) : 1);
      const nextUser = adminUser || previous?.admin_user || 'admin';
      const nextPassEnc = password ? encryptSecret(password) : (previous?.admin_password_enc ?? null);
      const nextCustom = customClients !== undefined
        ? JSON.stringify(customClients)
        : (previous?.custom_allowed_clients ?? '[]');

      if (!previous) {
        db.prepare(`
          INSERT INTO plugin_adguard_instances (server_id, web_port, web_bind_local, admin_user, admin_password_enc, custom_allowed_clients, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
        `).run(serverId, nextPort, nextBindLocal, nextUser, nextPassEnc, nextCustom);
        changed = true;
      } else if (
        previous.web_port !== nextPort ||
        Number(previous.web_bind_local) !== nextBindLocal ||
        previous.admin_user !== nextUser ||
        previous.admin_password_enc !== nextPassEnc ||
        previous.custom_allowed_clients !== nextCustom
      ) {
        db.prepare(`
          UPDATE plugin_adguard_instances
          SET web_port = ?, web_bind_local = ?, admin_user = ?, admin_password_enc = ?, custom_allowed_clients = ?, updated_at = datetime('now')
          WHERE server_id = ?
        `).run(nextPort, nextBindLocal, nextUser, nextPassEnc, nextCustom, serverId);
        changed = true;
      }
    });
    return changed;
  }

  function loadServer(serverId) {
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    if (!server) throw new HttpError(404, `Сервер #${serverId} не найден`);
    if (server.remote_panel_id) throw new HttpError(400, 'Нодой партнёра управляет её владелец');
    return server;
  }

  function ensureNotMigrating() {
    if (ctx.migration?.isBackgroundPaused?.()) {
      throw new HttpError(423, 'Операции с нодами приостановлены на время переноса панели');
    }
  }

  function ensureNodeNotDeleting(serverId) {
    if (deletingNodes.has(serverId)) throw new HttpError(409, 'Нода удаляется из панели');
  }

  function assertPortsFree(server, webPort, extraPorts = []) {
    if (typeof ctx.getUsedPorts !== 'function') return;
    const used = ctx.getUsedPorts(server);
    const conflicts = [DNS_PORT, webPort, ...extraPorts].filter((port) => used?.has?.(port));
    if (conflicts.length > 0) {
      throw new HttpError(409, `Порты AdGuard Home на ноде уже заняты другими сервисами: ${conflicts.join(', ')}`);
    }
  }

  function normalizeDnsTarget(value) {
    let target = String(value ?? '').trim().toLowerCase();
    if (target.startsWith('[') && target.endsWith(']')) target = target.slice(1, -1);
    target = target.replace(/\.+$/g, '');
    if (!target || target.length > 253) return null;
    if (isIP(target) !== 0) return target;
    return DOMAIN_RE.test(target) ? target : null;
  }

  function subscriptionDnsValue() {
    if (typeof ctx.getSetting !== 'function') return '';
    return String(ctx.getSetting('subscription_dns') ?? '').trim();
  }

  function subscriptionDnsMatches(host, rawValue = subscriptionDnsValue()) {
    const expected = String(host ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/g, '');
    if (!expected || !rawValue) return false;
    const parsed = safeJsonParse(rawValue);
    const tokens = Array.isArray(parsed)
      ? parsed.map((item) => String(item ?? ''))
      : String(rawValue).split(/[\s,;]+/);
    return tokens.some((item) => {
      const token = String(item ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/g, '');
      return token === expected;
    });
  }

  function tlsPortsOf(row) {
    return [Number(row?.tls_doh_port) || 0, Number(row?.tls_dot_port) || 0].filter((port) => port > 0);
  }

  function tlsEndpointUrl(domain, port, protocol, path = '') {
    const host = String(domain ?? '').trim();
    if (!host) return null;
    const defaultPort = protocol === 'https' ? DEFAULT_DOH_PORT : DEFAULT_DOT_PORT;
    const suffix = port && port !== defaultPort ? `:${port}` : '';
    return `${protocol}://${host}${suffix}${path}`;
  }

  function tlsInfo(row) {
    const enabled = Boolean(row?.tls_enabled);
    const domain = typeof row?.tls_domain === 'string' ? row.tls_domain : '';
    const dohPort = Number(row?.tls_doh_port) || DEFAULT_DOH_PORT;
    const dotPort = Number(row?.tls_dot_port) || DEFAULT_DOT_PORT;
    return {
      enabled,
      domain: domain || null,
      doh_port: dohPort,
      dot_port: dotPort,
      doh_url: enabled && domain ? tlsEndpointUrl(domain, dohPort, 'https', '/dns-query') : null,
      dot_url: enabled && domain ? tlsEndpointUrl(domain, dotPort, 'tls') : null,
      cert_expires_at: Number.isFinite(Number(row?.tls_cert_expires_at)) && Number(row?.tls_cert_expires_at) > 0
        ? Number(row.tls_cert_expires_at)
        : null,
    };
  }

  function writeTlsState(serverId, { enabled, domain, dohPort, dotPort, expiresAt, cfToken }) {
    const previous = readInstance(serverId);
    if (!previous) return false;
    const nextToken = cfToken === undefined
      ? previous.tls_cf_token_enc ?? null
      : cfToken
        ? encryptSecret(cfToken)
        : null;
    db.prepare(`
      UPDATE plugin_adguard_instances
      SET tls_enabled = ?, tls_domain = ?, tls_doh_port = ?, tls_dot_port = ?, tls_cert_expires_at = ?, tls_cf_token_enc = ?, updated_at = datetime('now')
      WHERE server_id = ?
    `).run(
      enabled ? 1 : 0,
      domain ?? previous.tls_domain ?? '',
      dohPort ?? (Number(previous.tls_doh_port) || DEFAULT_DOH_PORT),
      dotPort ?? (Number(previous.tls_dot_port) || DEFAULT_DOT_PORT),
      expiresAt ?? null,
      nextToken,
      serverId,
    );
    return true;
  }

  function decryptTlsToken(row) {
    if (!row?.tls_cf_token_enc) return undefined;
    try {
      return decryptSecret(row.tls_cf_token_enc) || undefined;
    } catch {
      return undefined;
    }
  }

  function requireSharedTls() {
    if (!ctx.tls || typeof ctx.tls.issueDns01Cert !== 'function' || typeof ctx.tls.deployCertToNode !== 'function') {
      throw new HttpError(501, 'Требуется обновить панель до версии с поддержкой общего ACME DNS-01');
    }
    return ctx.tls;
  }

  function pemValue(bundle, names) {
    for (const name of names) {
      const value = bundle?.[name];
      if (typeof value === 'string' && value.includes('-----BEGIN')) return value;
    }
    return null;
  }

  function certificateExpiryMs(bundle) {
    for (const key of ['expiresAt', 'expires_at', 'notAfter', 'not_after', 'validTo', 'valid_to']) {
      const value = bundle?.[key];
      if (typeof value === 'number' && Number.isFinite(value) && value > 0) return value < 10_000_000_000 ? value * 1000 : value;
      if (typeof value === 'string' && value.trim()) {
        const numeric = Number(value);
        if (Number.isFinite(numeric) && numeric > 0) return numeric < 10_000_000_000 ? numeric * 1000 : numeric;
        const parsed = Date.parse(value);
        if (Number.isFinite(parsed)) return parsed;
      }
    }
    const certPem = pemValue(bundle, ['certPem', 'certificatePem', 'fullchainPem', 'certificate', 'cert']);
    if (certPem) {
      try {
        const parsed = Date.parse(new X509Certificate(certPem).validTo);
        if (Number.isFinite(parsed)) return parsed;
      } catch {
      }
    }
    return null;
  }

  async function issueSharedDnsCertificate(server, serverId, { domain, cfToken, email }) {
    const tls = requireSharedTls();
    let bundle;
    try {
      bundle = await tls.issueDns01Cert({
        domain,
        cfToken: cfToken || undefined,
        email: email || undefined,
      });
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(error?.statusCode || 502, error?.message || `Не удалось выпустить DNS-01 сертификат для ${domain}`);
    }
    if (!bundle || typeof bundle !== 'object') {
      throw new HttpError(502, 'Общий ACME DNS-01 не вернул сертификат');
    }
    return { bundle, expiresAt: certificateExpiryMs(bundle) };
  }

  async function deploySharedCertificate(server, serverId, domain, bundle) {
    const tls = requireSharedTls();
    const certPem = pemValue(bundle, ['certPem', 'cert_pem', 'certificatePem', 'fullchainPem', 'fullchain', 'certificate', 'cert']);
    const keyPem = pemValue(bundle, ['keyPem', 'key_pem', 'privateKeyPem', 'privateKey', 'privkeyPem', 'privkey', 'key']);
    if (!certPem || !certPem.includes('-----BEGIN CERTIFICATE-----')) {
      throw new HttpError(502, 'Общий ACME DNS-01 не вернул PEM-сертификат');
    }
    if (!keyPem || !keyPem.includes('PRIVATE KEY-----')) {
      throw new HttpError(502, 'Общий ACME DNS-01 не вернул PEM-ключ сертификата');
    }
    try {
      const result = ctx.agent ? await ctx.agent.run(server, 'apply', { mode: 'certificate', certPem, keyPem }) : null;
      if (result !== null) {
        if (result.code !== 0) throw new HttpError(502, 'Агент не смог установить сертификат AdGuard Home');
        return;
      }
      return await tls.deployCertToNode(server, CERT_HOST_DIR, certPem, keyPem);
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(error?.statusCode || 502, error?.message || `Не удалось развернуть сертификат ${domain} на ноде`);
    }
  }

  function parseTlsPort(raw, fallback) {
    if (raw === undefined || raw === null || raw === '') return fallback;
    const num = Number(raw);
    if (!Number.isInteger(num) || num < 1 || num > 65535) return null;
    return num;
  }

  function normalizeTlsDomain(raw) {
    const domain = String(raw ?? '').trim().toLowerCase().replace(/\.+$/g, '');
    if (!domain || domain.length > 253 || !DOMAIN_RE.test(domain)) return null;
    return domain;
  }

  function buildTlsConfigPayload(domain, dohPort, dotPort, enabled) {
    return {
      enabled,
      server_name: domain,
      force_https: false,
      port_https: enabled ? dohPort : 0,
      port_dns_over_tls: enabled ? dotPort : 0,
      port_dns_over_quic: 0,
      port_dnscrypt: 0,
      certificate_chain: '',
      private_key: '',
      certificate_path: CERT_CHAIN_PATH,
      private_key_path: CERT_KEY_PATH,
    };
  }

  function normalizeRewriteDomain(raw) {
    const domain = String(raw ?? '').trim().toLowerCase().replace(/\.+$/g, '');
    if (!domain || domain.length > 253) return null;
    const re = /^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
    return re.test(domain) ? domain : null;
  }

  function normalizeRewriteAnswer(raw) {
    let answer = String(raw ?? '').trim().toLowerCase();
    if (answer.startsWith('[') && answer.endsWith(']')) answer = answer.slice(1, -1);
    if (!answer || answer.length > 253 || /[\s]/.test(answer)) return null;
    if (isIP(answer) !== 0) return answer;
    const withoutDot = answer.replace(/\.+$/g, '');
    const re = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
    return re.test(withoutDot) ? answer : null;
  }

  function normalizeRewriteList(value) {
    if (!Array.isArray(value)) return [];
    return value.slice(0, 500).map((item) => ({
      domain: typeof item?.domain === 'string' ? item.domain : '',
      answer: typeof item?.answer === 'string' ? item.answer : '',
      enabled: typeof item?.enabled === 'boolean' ? item.enabled : true,
    })).filter((item) => item.domain && item.answer);
  }

  function requestedPresetKeys(body) {
    const raw = [];
    if (typeof body?.preset === 'string') raw.push(body.preset);
    if (Array.isArray(body?.presets)) raw.push(...body.presets.filter((item) => typeof item === 'string'));
    const keys = [...new Set(raw.map((item) => item.trim().toLowerCase()).filter(Boolean))];
    if (keys.length === 0) return null;
    return keys.every((key) => FILTER_PRESETS[key]) ? keys : null;
  }

  async function runNodeScript(server, script, { env = {}, timeoutMs = 2 * 60 * 1000, action = 'выполнить операцию' } = {}) {
    const [operation, data] = script === FIREWALL_SCRIPT
      ? ['apply', { mode: 'firewall', action: env.ADGUARD_FW_ACTION, ports: env.ADGUARD_FW_PORTS.split(',').map(Number) }]
      : script === ADGUARD_API_SCRIPT
        ? [env.ADGUARD_API_METHOD === 'GET' ? 'inspect' : 'apply', {
          mode: 'api', method: env.ADGUARD_API_METHOD, path: env.ADGUARD_API_PATH,
          body: env.ADGUARD_API_BODY_B64 ? JSON.parse(Buffer.from(env.ADGUARD_API_BODY_B64, 'base64').toString('utf8')) : null,
        }]
        : script === RESTART_SCRIPT ? ['apply', { mode: 'restart' }]
        : script === LOGS_SCRIPT ? ['inspect', { mode: 'logs' }]
        : script === CERT_CLEANUP_SCRIPT ? ['apply', { mode: 'clearCert' }] : [];
    if (!operation) throw new HttpError(500, 'Неизвестная операция AdGuard Home');
    let result = ctx.agent ? await ctx.agent.run(server, operation, data) : null;
    if (result === null) {
      const credentials = ssh.getCredentials(server);
      const envParts = Object.entries(env).map(([key, value]) => `${key}=${ssh.shellQuote(String(value))}`);
      const command = `${ssh.sudo(credentials)}env ${envParts.join(' ')} bash -s`;
      try {
        result = await ssh.executeCommand(credentials, command, {
          input: script,
          timeoutMs,
        });
      } catch {
        throw new HttpError(502, `Не удалось подключиться по SSH, чтобы ${action}`);
      }
    }
    if (result.code !== 0) {
      const detail = result.stderr.trim().slice(0, 350);
      throw new HttpError(502, `Не удалось ${action}${detail ? `: ${detail}` : ` (код ${result.code})`}`);
    }
    return result;
  }

  async function configureTlsFirewall(server, ports, action) {
    const validPorts = [...new Set((ports ?? []).map((port) => Number(port)).filter((port) => Number.isInteger(port) && port > 0 && port <= 65535))];
    if (validPorts.length === 0) return;
    const result = await runNodeScript(server, FIREWALL_SCRIPT, {
      env: {
        ADGUARD_FW_ACTION: action,
        ADGUARD_FW_PORTS: validPorts.join(','),
      },
      action: action === 'open' ? 'открыть TLS-порты AdGuard Home в фаерволе' : 'закрыть TLS-порты AdGuard Home в фаерволе',
    });
    if (!result.stdout.includes('---DEMENTIA_ADGUARD_FIREWALL_OK---')) {
      throw new HttpError(502, 'Скрипт не подтвердил изменение TLS-портов в фаерволе');
    }
  }

  async function callAdguardApi(server, method, path, payload, action) {
    if (!/^\/control\/[a-z0-9_\/]+$/.test(path)) throw new HttpError(500, 'Некорректный внутренний путь API AdGuard Home');
    const result = await runNodeScript(server, ADGUARD_API_SCRIPT, {
      env: {
        ADGUARD_API_METHOD: method,
        ADGUARD_API_PATH: path,
        ADGUARD_API_BODY_B64: payload === undefined || payload === null ? '' : Buffer.from(JSON.stringify(payload), 'utf8').toString('base64'),
      },
      action,
    });
    const values = parseBlock(result.stdout, API_START, API_END);
    if (!values) throw new HttpError(502, 'Скрипт не вернул ответ API AdGuard Home');
    const raw = values.get('response_json') ?? '';
    return { raw, json: safeJsonParse(raw) };
  }

  async function runScript(server, mode, { webPort = DEFAULT_WEB_PORT, webBindLocal = false, protection = '', accessPayload = '', update = false, dohPort = 0, dotPort = 0 } = {}) {
    const operation = update ? 'update' : { status: 'inspect', access: 'apply', protection: 'apply' }[mode] ?? mode;
    let result = ctx.agent ? await ctx.agent.run(server, operation, {
      mode, webPort, webBindLocal, protection, access: accessPayload ? JSON.parse(accessPayload) : null, dohPort, dotPort,
    }) : null;
    if (result === null) {
      const credentials = ssh.getCredentials(server);
      const envParts = [
        `ADGUARD_MODE=${ssh.shellQuote(mode)}`,
        `ADGUARD_WEB_PORT=${ssh.shellQuote(String(webPort))}`,
        `ADGUARD_WEB_BIND_LOCAL=${ssh.shellQuote(webBindLocal ? '1' : '0')}`,
        `ADGUARD_DOH_PORT=${ssh.shellQuote(String(dohPort || 0))}`,
        `ADGUARD_DOT_PORT=${ssh.shellQuote(String(dotPort || 0))}`,
      ];
      if (protection) {
        envParts.push(`ADGUARD_PROTECTION=${ssh.shellQuote(protection)}`);
      }
      if (accessPayload) {
        envParts.push(`ADGUARD_ACCESS_JSON_B64=${ssh.shellQuote(Buffer.from(accessPayload, 'utf8').toString('base64'))}`);
      }
      const command = `${ssh.sudo(credentials)}env ${envParts.join(' ')} bash -s`;
      try {
        result = await ssh.executeCommand(credentials, command, {
          input: DEPLOY_SCRIPT,
          timeoutMs: mode === 'install' ? 20 * 60 * 1000 : 2 * 60 * 1000,
        });
      } catch {
        throw new HttpError(502, `Не удалось подключиться по SSH для операции AdGuard Home (${mode})`);
      }
    }
    if (result.code !== 0) {
      const detail = result.stderr.trim().slice(0, 350);
      const verb = mode === 'install'
        ? 'установить'
        : mode === 'remove'
          ? 'удалить'
          : mode === 'protection'
            ? 'изменить состояние защиты'
            : mode === 'access'
              ? 'обновить список доступа'
              : 'проверить';
      throw new HttpError(502, `Не удалось ${verb} AdGuard Home${detail ? `: ${detail}` : ` (код ${result.code})`}`);
    }
    return result;
  }

  function parseBlock(output, startMarker, endMarker) {
    const start = output.indexOf(startMarker);
    const end = output.indexOf(endMarker, start + startMarker.length);
    if (start < 0 || end < 0) return null;
    const values = new Map();
    for (const line of output.slice(start + startMarker.length, end).trim().split(/\r?\n/)) {
      const sep = line.indexOf('=');
      if (sep > 0) values.set(line.slice(0, sep), line.slice(sep + 1));
    }
    return values;
  }

  function parseAccessConfig(output) {
    const values = parseBlock(output, STATUS_START, STATUS_END);
    const access = safeJsonParse(values?.get('access_json'));
    if (!access || typeof access !== 'object' || Array.isArray(access)) return null;
    const allowedClients = accessStringArray(access.allowed_clients);
    const disallowedClients = accessStringArray(access.disallowed_clients);
    const blockedHosts = accessStringArray(access.blocked_hosts);
    if (!allowedClients || !disallowedClients || !blockedHosts) return null;
    return {
      allowed_clients: allowedClients,
      disallowed_clients: disallowedClients,
      blocked_hosts: blockedHosts,
    };
  }

  function parseStatus(output, server, saved) {
    const values = parseBlock(output, STATUS_START, STATUS_END);
    if (!values) throw new HttpError(502, 'Скрипт не вернул состояние AdGuard Home');
    const container = values.get('container');
    if (!['running', 'stopped', 'missing'].includes(container ?? '')) {
      throw new HttpError(502, 'Скрипт вернул некорректное состояние контейнера AdGuard Home');
    }
    const webPort = parseWebPort(values.get('web_port'), saved?.web_port ?? DEFAULT_WEB_PORT) ?? DEFAULT_WEB_PORT;
    const webBindLocal = values.has('web_bind_local') ? values.get('web_bind_local') === '1' : Boolean(saved?.web_bind_local);
    const statusJson = safeJsonParse(values.get('status_json'));
    const statsJson = safeJsonParse(values.get('stats_json'));
    const accessJson = safeJsonParse(values.get('access_json'));
    const allowedClients = accessStringArray(accessJson?.allowed_clients);
    const customClients = instanceCustomClients(saved);

    const status = container === 'missing' ? 'not_installed' : container;
    const queries = typeof statsJson?.num_dns_queries === 'number' ? statsJson.num_dns_queries : null;
    const blocked = typeof statsJson?.num_blocked_filtering === 'number' ? statsJson.num_blocked_filtering : null;
    const avgMs = typeof statsJson?.avg_processing_time === 'number'
      ? Math.round(statsJson.avg_processing_time * 1000 * 10) / 10
      : null;

    return {
      status,
      container,
      web_port: webPort,
      dns_port: DNS_PORT,
      web_url: webUrl(server.host, webPort, webBindLocal),
      web_bind_local: webBindLocal,
      dns_address: isIP(server.host) !== 0 ? server.host : server.host,
      admin_user: saved?.admin_user || 'admin',
      has_password: Boolean(saved?.admin_password_enc),
      version: typeof statusJson?.version === 'string' ? statusJson.version : null,
      protection_enabled: typeof statusJson?.protection_enabled === 'boolean' ? statusJson.protection_enabled : null,
      allowed_clients: allowedClients,
      custom_allowed_clients: customClients,
      effective_allowed_clients: effectiveAllowedClients(customClients),
      access_restricted: allowedClients === null ? null : allowedClients.length > 0,
      used_as_vpn_dns: subscriptionDnsMatches(server.host),
      tls: tlsInfo(saved),
      image: ADGUARD_IMAGE,
      stats: queries !== null || blocked !== null
        ? {
            queries: queries ?? 0,
            blocked: blocked ?? 0,
            blocked_percent: queries && queries > 0 ? Math.round(((blocked ?? 0) / queries) * 1000) / 10 : 0,
            avg_ms: avgMs,
          }
        : null,
    };
  }

  function runForServer(serverId, fn) {
    ensureNodeNotDeleting(serverId);
    return ssh.runExclusive(serverId, async () => {
      ensureNodeNotDeleting(serverId);
      ensureNotMigrating();
      const server = loadServer(serverId);
      return fn(server);
    });
  }

  function requireInstalled(serverId) {
    const saved = readInstance(serverId);
    if (!saved) throw new HttpError(404, 'AdGuard Home не установлен на этой ноде');
    return saved;
  }

  async function readRuntimeStatus(server, serverId) {
    const saved = readInstance(serverId);
    const result = await runScript(server, 'status', {
      webPort: saved?.web_port ?? DEFAULT_WEB_PORT,
      webBindLocal: Boolean(saved?.web_bind_local),
    });
    return parseStatus(result.stdout, server, saved);
  }

  async function removeAdguard(serverId, server) {
    const saved = readInstance(serverId);
    if (saved?.tls_enabled) {
      try {
        await configureTlsFirewall(server, tlsPortsOf(saved), 'close');
      } catch (error) {
        events.log('warning', 'adguard.tls_firewall_close_failed', `Не удалось закрыть TLS-порты AdGuard Home на ноде «${server.name}»: ${error instanceof Error ? error.message : 'неизвестная ошибка'}`, { kind: 'server', id: serverId });
      }
    }
    const result = await runScript(server, 'remove', { webPort: saved?.web_port ?? DEFAULT_WEB_PORT, webBindLocal: Boolean(saved?.web_bind_local) });
    if (!result.stdout.includes('---DEMENTIA_ADGUARD_REMOVED---')) {
      throw new HttpError(502, 'Скрипт не подтвердил удаление AdGuard Home');
    }
    const changed = writeInstance(serverId, { installed: false });
    events.log('info', 'adguard.removed', `AdGuard Home удалён с ноды «${server.name}»`, { kind: 'server', id: serverId });
    return changed;
  }

  async function renewTlsCertificates() {
    if (!ctx.tls || typeof ctx.tls.issueDns01Cert !== 'function' || typeof ctx.tls.deployCertToNode !== 'function') return;
    const rows = db.prepare(`
      SELECT i.server_id, i.tls_cert_expires_at
      FROM plugin_adguard_instances i
      JOIN servers s ON s.id = i.server_id
      WHERE i.tls_enabled = 1 AND s.remote_panel_id IS NULL
      ORDER BY i.server_id ASC
    `).all();
    const now = Date.now();
    for (const row of rows) {
      const serverId = Number(row.server_id);
      const expiresAt = Number(row.tls_cert_expires_at) || 0;
      if (!Number.isInteger(serverId) || serverId <= 0 || renewingTlsNodes.has(serverId)) continue;
      if (!expiresAt || expiresAt - now > TLS_RENEW_BEFORE_MS) continue;
      renewingTlsNodes.add(serverId);
      try {
        await runForServer(serverId, async (server) => {
          const saved = requireInstalled(serverId);
          if (!saved.tls_enabled || !saved.tls_domain) return;
          const dohPort = Number(saved.tls_doh_port) || DEFAULT_DOH_PORT;
          const dotPort = Number(saved.tls_dot_port) || DEFAULT_DOT_PORT;
          const issued = await issueSharedDnsCertificate(server, serverId, {
            domain: saved.tls_domain,
            cfToken: decryptTlsToken(saved),
          });
          await deploySharedCertificate(server, serverId, saved.tls_domain, issued.bundle);
          const configured = await callAdguardApi(
            server,
            'POST',
            '/control/tls/configure',
            buildTlsConfigPayload(saved.tls_domain, dohPort, dotPort, true),
            'обновить TLS-конфигурацию AdGuard Home',
          );
          const nextExpiry = certificateExpiryMs(configured.json) || issued.expiresAt;
          writeTlsState(serverId, {
            enabled: true,
            domain: saved.tls_domain,
            dohPort,
            dotPort,
            expiresAt: nextExpiry,
          });
          events.log('info', 'adguard.tls_renewed', `Сертификат DoH/DoT для ${saved.tls_domain} на ноде «${server.name}» обновлён`, { kind: 'server', id: serverId });
        });
      } catch (error) {
        events.log('error', 'adguard.tls_renew_failed', `Не удалось продлить сертификат AdGuard Home на ноде #${serverId}: ${error instanceof Error ? error.message : 'неизвестная ошибка'}`, { kind: 'server', id: serverId });
      } finally {
        renewingTlsNodes.delete(serverId);
      }
    }
  }

  router.get('/servers', asyncHandler(async (_req, res) => {
    const rows = db.prepare(`
      SELECT
        s.id,
        s.name,
        s.host,
        s.status,
        i.server_id AS agh_server_id,
        i.web_port,
        i.web_bind_local,
        i.admin_user,
        i.admin_password_enc,
        i.custom_allowed_clients,
        i.tls_enabled,
        i.tls_domain,
        i.tls_doh_port,
        i.tls_dot_port,
        i.tls_cert_expires_at,
        i.updated_at AS agh_updated_at
      FROM servers s
      LEFT JOIN plugin_adguard_instances i ON i.server_id = s.id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();
    const vpnDns = subscriptionDnsValue();
    res.json({
      servers: rows.map((row) => {
        const installed = row.agh_server_id !== null && row.agh_server_id !== undefined;
        const port = row.web_port ?? DEFAULT_WEB_PORT;
        return {
          id: row.id,
          name: row.name,
          host: row.host,
          status: row.status,
          installed,
          web_port: port,
          dns_port: DNS_PORT,
          web_url: webUrl(row.host, port, Boolean(row.web_bind_local)),
          web_bind_local: Boolean(row.web_bind_local),
          dns_address: row.host,
          admin_user: row.admin_user || 'admin',
          has_password: Boolean(row.admin_password_enc),
          custom_allowed_clients: savedAllowedClients(row.custom_allowed_clients),
          used_as_vpn_dns: subscriptionDnsMatches(row.host, vpnDns),
          tls: tlsInfo(row),
          image: ADGUARD_IMAGE,
          updated_at: row.agh_updated_at ?? null,
        };
      }),
    });
  }));

  router.get('/servers/:id/status', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      const result = await runScript(server, 'status', { webPort: saved?.web_port ?? DEFAULT_WEB_PORT });
      const parsed = parseStatus(result.stdout, server, saved);
      const changed = writeInstance(id, {
        installed: parsed.status !== 'not_installed',
        webPort: parsed.web_port,
        webBindLocal: parsed.web_bind_local,
        adminUser: saved?.admin_user || 'admin',
      });
      return { parsed, changed };
    });
    if (outcome.changed) live.notify(['servers']);
    res.json(outcome.parsed);
  }));

  router.get('/servers/:id/credentials', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = loadServer(id);
    const saved = readInstance(id);
    if (!saved) throw new HttpError(404, 'AdGuard Home не установлен на этой ноде');
    res.json({
      web_url: webUrl(server.host, saved.web_port, Boolean(saved.web_bind_local)),
      web_port: saved.web_port,
      web_bind_local: Boolean(saved.web_bind_local),
      dns_address: server.host,
      dns_port: DNS_PORT,
      admin_user: saved.admin_user || 'admin',
      has_password: Boolean(saved.admin_password_enc),
      password: null,
    });
  }));

  router.post('/servers/:id/credentials/reveal', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = loadServer(id);
    const saved = readInstance(id);
    if (!saved) throw new HttpError(404, 'AdGuard Home не установлен на этой ноде');
    if (!saved.admin_password_enc) {
      throw new HttpError(404, 'Пароль администратора AdGuard Home не сохранён в панели');
    }
    let password = null;
    try {
      password = decryptSecret(saved.admin_password_enc);
    } catch {
      password = null;
    }
    if (!password) throw new HttpError(500, 'Не удалось расшифровать сохранённый пароль администратора AdGuard Home');
    events?.log?.('warning', 'adguard.credentials_revealed', `Администратор запросил раскрытие сохранённого пароля AdGuard Home для ноды «${server.name}»`, { kind: 'server', id });
    res.json({ password });
  }));

  router.post('/servers/:id/restart', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      requireInstalled(id);
      const result = await runNodeScript(server, RESTART_SCRIPT, {
        env: { ADGUARD_CONTAINER: AGH_CONTAINER },
        timeoutMs: 60_000,
        action: 'перезапустить контейнер AdGuard Home',
      });
      if (!result.stdout.includes('---DEMENTIA_ADGUARD_RESTARTED---')) {
        throw new HttpError(502, 'Скрипт не подтвердил перезапуск AdGuard Home');
      }
      events.log('info', 'adguard.restarted', `AdGuard Home перезапущен на ноде «${server.name}»`, { kind: 'server', id });
      return readRuntimeStatus(server, id);
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/update', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = requireInstalled(id);
      const targetPort = saved.web_port ?? DEFAULT_WEB_PORT;
      const targetBindLocal = Boolean(saved.web_bind_local);
      const customClients = instanceCustomClients(saved);
      const tlsPorts = saved.tls_enabled ? tlsPortsOf(saved) : [];
      assertPortsFree(server, targetPort, tlsPorts);

      let currentAccess = null;
      try {
        const beforeInstall = await runScript(server, 'status', { webPort: targetPort, webBindLocal: targetBindLocal });
        currentAccess = parseAccessConfig(beforeInstall.stdout);
      } catch {
      }
      const accessPayload = buildAccessPayload(customClients, currentAccess);
      const result = await runScript(server, 'install', {
        update: true,
        webPort: targetPort,
        webBindLocal: targetBindLocal,
        accessPayload,
        dohPort: saved.tls_enabled ? Number(saved.tls_doh_port) || DEFAULT_DOH_PORT : 0,
        dotPort: saved.tls_enabled ? Number(saved.tls_dot_port) || DEFAULT_DOT_PORT : 0,
      });
      const values = parseBlock(result.stdout, INSTALL_START, INSTALL_END);
      if (!values) throw new HttpError(502, 'Скрипт не подтвердил обновление AdGuard Home');
      const rawPassword = values.get('password');
      writeInstance(id, {
        installed: true,
        webPort: parseWebPort(values.get('web_port'), targetPort) ?? targetPort,
        webBindLocal: targetBindLocal,
        adminUser: values.get('username') || saved.admin_user || 'admin',
        password: rawPassword && rawPassword !== '-' ? rawPassword : undefined,
        customClients,
      });
      events.log('info', 'adguard.updated', `AdGuard Home обновлён на ноде «${server.name}» до образа ${ADGUARD_IMAGE}`, { kind: 'server', id });
      return readRuntimeStatus(server, id);
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.get('/servers/:id/logs', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      requireInstalled(id);
      const result = await runNodeScript(server, LOGS_SCRIPT, {
        env: { ADGUARD_CONTAINER: AGH_CONTAINER },
        timeoutMs: 45_000,
        action: 'получить журнал контейнера AdGuard Home',
      });
      return {
        logs: result.stdout,
        lines: result.stdout.trim() ? result.stdout.trim().split(/\r?\n/).length : 0,
      };
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/use-for-vpn', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    let dnsTarget = null;
    if (req.body?.dns !== undefined && req.body?.dns !== null && String(req.body.dns).trim() !== '') {
      dnsTarget = normalizeDnsTarget(req.body.dns);
      if (!dnsTarget) {
        throw new HttpError(400, 'DNS для VPN должен быть корректным IPv4/IPv6-адресом или доменным именем');
      }
    }
    if (typeof ctx.setSetting !== 'function') {
      throw new HttpError(501, 'Требуется обновить панель до версии с поддержкой настроек подписок');
    }
    const outcome = await runForServer(id, async (server) => {
      requireInstalled(id);
      const status = await readRuntimeStatus(server, id);
      if (status.status !== 'running') {
        throw new HttpError(409, 'AdGuard Home не запущен на этой ноде');
      }
      const target = dnsTarget || server.host;
      ctx.setSetting('subscription_dns', target);
      events.log('info', 'adguard.vpn_dns', `AdGuard Home на ноде «${server.name}» выбран DNS для VPN-подписок (${target})`, { kind: 'server', id });
      return {
        success: true,
        subscription_dns: target,
        used_as_vpn_dns: subscriptionDnsMatches(server.host, target),
      };
    });
    res.json(outcome);
  }));

  router.post('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const requestedPort = parseWebPort(req.body?.web_port, DEFAULT_WEB_PORT);
    if (!requestedPort) {
      throw new HttpError(400, 'Порт веб-интерфейса должен быть числом от 1024 до 65535 (кроме 3000)');
    }
    const requestedBindLocal = req.body?.web_bind_local;
    if (requestedBindLocal !== undefined && typeof requestedBindLocal !== 'boolean') {
      throw new HttpError(400, 'Поле web_bind_local должно быть логическим (true/false)');
    }
    const outcome = await runForServer(id, async (server) => {
      const existing = readInstance(id);
      const targetPort = existing?.web_port ?? requestedPort;
      const targetBindLocal = typeof requestedBindLocal === 'boolean' ? requestedBindLocal : (existing ? Boolean(existing.web_bind_local) : true);
      const customClients = instanceCustomClients(existing);
      const existingTlsPorts = existing?.tls_enabled ? tlsPortsOf(existing) : [];
      assertPortsFree(server, targetPort, existingTlsPorts);

      let currentAccess = null;
      try {
        const beforeInstall = await runScript(server, 'status', { webPort: targetPort, webBindLocal: targetBindLocal });
        currentAccess = parseAccessConfig(beforeInstall.stdout);
      } catch {
      }
      const accessPayload = buildAccessPayload(customClients, currentAccess);

      let result;
      try {
        result = await runScript(server, 'install', {
          webPort: targetPort,
          webBindLocal: targetBindLocal,
          accessPayload,
          dohPort: existing?.tls_enabled ? Number(existing.tls_doh_port) || DEFAULT_DOH_PORT : 0,
          dotPort: existing?.tls_enabled ? Number(existing.tls_dot_port) || DEFAULT_DOT_PORT : 0,
        });
      } catch (error) {
        try {
          const check = await runScript(server, 'status', { webPort: targetPort, webBindLocal: targetBindLocal });
          const parsed = parseStatus(check.stdout, server, existing);
          if (writeInstance(id, { installed: parsed.status !== 'not_installed', webPort: parsed.web_port, webBindLocal: parsed.web_bind_local })) {
            live.notify(['servers']);
          }
        } catch {
        }
        throw error;
      }

      const values = parseBlock(result.stdout, INSTALL_START, INSTALL_END);
      if (!values) throw new HttpError(502, 'Скрипт не подтвердил успешную установку AdGuard Home');

      const finalPort = parseWebPort(values.get('web_port'), targetPort) ?? targetPort;
      const adminUser = values.get('username') || 'admin';
      const rawPassword = values.get('password');
      const createdPassword = rawPassword && rawPassword !== '-' ? rawPassword : null;

      writeInstance(id, {
        installed: true,
        webPort: finalPort,
        webBindLocal: targetBindLocal,
        adminUser,
        password: createdPassword,
        customClients,
      });

      const saved = readInstance(id);
      let statusPayload;
      try {
        const statusResult = await runScript(server, 'status', { webPort: finalPort, webBindLocal: targetBindLocal });
        statusPayload = parseStatus(statusResult.stdout, server, saved);
      } catch {
        statusPayload = {
          status: 'running',
          container: 'running',
          web_port: finalPort,
          dns_port: DNS_PORT,
          web_url: webUrl(server.host, finalPort, targetBindLocal),
          web_bind_local: targetBindLocal,
          dns_address: server.host,
          admin_user: adminUser,
          has_password: Boolean(saved?.admin_password_enc),
          version: null,
          protection_enabled: true,
          allowed_clients: effectiveAllowedClients(customClients),
          custom_allowed_clients: customClients,
          effective_allowed_clients: effectiveAllowedClients(customClients),
          access_restricted: true,
          stats: null,
        };
      }

      events.log('info', 'adguard.installed', `AdGuard Home установлен на ноде «${server.name}» (веб-порт ${finalPort})`, {
        kind: 'server',
        id,
      });

      return {
        ...statusPayload,
        ...(createdPassword ? { created_password: createdPassword } : {}),
      };
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.post('/servers/:id/access', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const customClients = normalizeAllowedClientEntries(req.body?.custom_clients ?? []);
    if (customClients === null) {
      throw new HttpError(400, 'Дополнительные клиенты должны быть IP или CIDR, разделёнными запятыми/пробелами/строками (не более 100)');
    }
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'AdGuard Home не установлен на этой ноде');

      const before = await runScript(server, 'status', { webPort: saved.web_port });
      const currentAccess = parseAccessConfig(before.stdout);
      if (!currentAccess) {
        throw new HttpError(502, 'Не удалось прочитать текущие access-настройки AdGuard Home; изменения не применены');
      }

      const accessPayload = buildAccessPayload(customClients, currentAccess);
      const result = await runScript(server, 'access', { webPort: saved.web_port, accessPayload });
      if (!result.stdout.includes('---DEMENTIA_ADGUARD_ACCESS_OK---')) {
        throw new HttpError(502, 'Скрипт не подтвердил обновление доступа AdGuard Home');
      }

      writeInstance(id, {
        installed: true,
        webPort: saved.web_port,
        adminUser: saved.admin_user,
        customClients,
      });
      const updated = readInstance(id);
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port });
      const parsed = parseStatus(statusResult.stdout, server, updated);
      events.log('info', 'adguard.access_updated', `Обновлён список доступа AdGuard Home на ноде «${server.name}»`, {
        kind: 'server',
        id,
      });
      return parsed;
    });
    res.json(outcome);
  }));

  router.get('/servers/:id/rewrites', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      requireInstalled(id);
      const response = await callAdguardApi(server, 'GET', '/control/rewrite/list', null, 'получить DNS-перезаписи AdGuard Home');
      if (!Array.isArray(response.json)) {
        throw new HttpError(502, 'AdGuard Home вернул некорректный список DNS-перезаписей');
      }
      return { rewrites: normalizeRewriteList(response.json) };
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/rewrites', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const domain = normalizeRewriteDomain(req.body?.domain);
    if (!domain) throw new HttpError(400, 'Укажите корректный домен для DNS-перезаписи (например, example.com или *.example.com)');
    const answer = normalizeRewriteAnswer(req.body?.answer);
    if (!answer) throw new HttpError(400, 'Ответ DNS-перезаписи должен быть IPv4/IPv6-адресом или доменным именем без пробелов');
    const outcome = await runForServer(id, async (server) => {
      requireInstalled(id);
      await callAdguardApi(server, 'POST', '/control/rewrite/add', { domain, answer, enabled: true }, 'добавить DNS-перезапись AdGuard Home');
      const list = await callAdguardApi(server, 'GET', '/control/rewrite/list', null, 'получить DNS-перезаписи AdGuard Home');
      events.log('info', 'adguard.rewrite_added', `На ноде «${server.name}» добавлена DNS-перезапись ${domain} → ${answer}`, { kind: 'server', id });
      return { success: true, rewrites: normalizeRewriteList(list.json) };
    });
    res.json(outcome);
  }));

  router.delete('/servers/:id/rewrites', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const domain = normalizeRewriteDomain(req.body?.domain);
    if (!domain) throw new HttpError(400, 'Укажите корректный домен удаляемой DNS-перезаписи');
    const answer = normalizeRewriteAnswer(req.body?.answer);
    if (!answer) throw new HttpError(400, 'Укажите корректный ответ удаляемой DNS-перезаписи');
    const outcome = await runForServer(id, async (server) => {
      requireInstalled(id);
      await callAdguardApi(server, 'POST', '/control/rewrite/delete', { domain, answer }, 'удалить DNS-перезапись AdGuard Home');
      const list = await callAdguardApi(server, 'GET', '/control/rewrite/list', null, 'получить DNS-перезаписи AdGuard Home');
      events.log('info', 'adguard.rewrite_removed', `На ноде «${server.name}» удалена DNS-перезапись ${domain} → ${answer}`, { kind: 'server', id });
      return { success: true, rewrites: normalizeRewriteList(list.json) };
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/filters/preset', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const keys = requestedPresetKeys(req.body);
    if (!keys) {
      throw new HttpError(400, `Укажите пресет фильтрации: ${Object.keys(FILTER_PRESETS).join(', ')}`);
    }
    const outcome = await runForServer(id, async (server) => {
      requireInstalled(id);
      const statusResponse = await callAdguardApi(server, 'GET', '/control/filtering/status', null, 'получить список фильтров AdGuard Home');
      const existing = new Set((Array.isArray(statusResponse.json?.filters) ? statusResponse.json.filters : [])
        .map((item) => String(item?.url ?? '').trim().toLowerCase())
        .filter(Boolean));
      const added = [];
      const alreadyPresent = [];
      for (const key of keys) {
        const preset = FILTER_PRESETS[key];
        if (existing.has(preset.url.toLowerCase())) {
          alreadyPresent.push(key);
          continue;
        }
        await callAdguardApi(server, 'POST', '/control/filtering/add_url', {
          name: preset.name,
          url: preset.url,
          whitelist: false,
        }, `подключить список фильтрации ${preset.name}`);
        added.push(key);
      }
      if (added.length > 0) {
        events.log('info', 'adguard.filters_preset', `На ноде «${server.name}» подключены списки фильтрации: ${added.map((key) => FILTER_PRESETS[key].name).join(', ')}`, { kind: 'server', id });
      }
      return {
        success: true,
        added,
        already_present: alreadyPresent,
        presets: Object.fromEntries(Object.entries(FILTER_PRESETS).map(([key, value]) => [key, { name: value.name, url: value.url }])),
      };
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/protection', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    if (typeof req.body?.enabled !== 'boolean') {
      throw new HttpError(400, 'Укажите логическое поле enabled (true/false)');
    }
    const enabled = req.body.enabled;
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'AdGuard Home не установлен на этой ноде');
      const result = await runScript(server, 'protection', {
        webPort: saved.web_port,
        protection: enabled ? 'true' : 'false',
      });
      if (!result.stdout.includes('---DEMENTIA_ADGUARD_PROTECTION_OK---')) {
        throw new HttpError(502, 'Скрипт не подтвердил переключение защиты AdGuard Home');
      }
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port });
      const parsed = parseStatus(statusResult.stdout, server, saved);
      events.log(
        'info',
        enabled ? 'adguard.protection_on' : 'adguard.protection_off',
        `Защита AdGuard Home ${enabled ? 'включена' : 'приостановлена'} на ноде «${server.name}»`,
        { kind: 'server', id },
      );
      return parsed;
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/tls', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const domain = normalizeTlsDomain(req.body?.domain);
    if (!domain) throw new HttpError(400, 'Укажите корректный домен для DoH/DoT (например, dns.example.com)');
    const dohPort = parseTlsPort(req.body?.doh_port, DEFAULT_DOH_PORT);
    const dotPort = parseTlsPort(req.body?.dot_port, DEFAULT_DOT_PORT);
    if (!dohPort || !dotPort) throw new HttpError(400, 'Порты DoH и DoT должны быть числами от 1 до 65535');
    if (dohPort === dotPort || dohPort === DNS_PORT || dotPort === DNS_PORT) {
      throw new HttpError(400, 'Порты DoH/DoT не должны совпадать друг с другом или с DNS-портом 53');
    }
    const cfTokenRaw = String(req.body?.cf_token ?? '').trim();
    const tokenLooksValid = typeof ctx.tls?.validateCloudflareToken === 'function'
      ? ctx.tls.validateCloudflareToken(cfTokenRaw)
      : /^[A-Za-z0-9_-]{20,128}$/.test(cfTokenRaw) && !/^[a-f0-9]{37}$/i.test(cfTokenRaw) && !/^[a-f0-9]{64}$/i.test(cfTokenRaw);
    if (cfTokenRaw && !tokenLooksValid) {
      throw new HttpError(400, 'Токен Cloudflare имеет некорректный формат (нужен API Token с правами Zone:Read и Zone:DNS:Edit)');
    }
    const cfToken = cfTokenRaw || undefined;
    const outcome = await runForServer(id, async (server) => {
      const saved = requireInstalled(id);
      if (dohPort === saved.web_port || dotPort === saved.web_port) {
        throw new HttpError(400, 'Порты DoH/DoT не должны совпадать с веб-портом AdGuard Home');
      }
      assertPortsFree(server, saved.web_port, [dohPort, dotPort]);
      const runtime = await readRuntimeStatus(server, id);
      if (runtime.status !== 'running') throw new HttpError(409, 'AdGuard Home не запущен на этой ноде');

      const issued = await issueSharedDnsCertificate(server, id, { domain, cfToken });
      await deploySharedCertificate(server, id, domain, issued.bundle);

      const oldDohPort = saved.tls_enabled ? Number(saved.tls_doh_port) || DEFAULT_DOH_PORT : 0;
      const oldDotPort = saved.tls_enabled ? Number(saved.tls_dot_port) || DEFAULT_DOT_PORT : 0;
      let installStarted = false;
      try {
        const installResult = await runScript(server, 'install', {
          webPort: saved.web_port,
          webBindLocal: Boolean(saved.web_bind_local),
          dohPort,
          dotPort,
        });
        installStarted = true;
        if (!parseBlock(installResult.stdout, INSTALL_START, INSTALL_END)) {
          throw new HttpError(502, 'Скрипт не подтвердил пересоздание контейнера с TLS-портами');
        }
        await configureTlsFirewall(server, [dohPort, dotPort], 'open');
        const configured = await callAdguardApi(
          server,
          'POST',
          '/control/tls/configure',
          buildTlsConfigPayload(domain, dohPort, dotPort, true),
          'включить TLS в AdGuard Home',
        );
        const expiresAt = certificateExpiryMs(configured.json) || issued.expiresAt;
        const obsoletePorts = [oldDohPort, oldDotPort].filter((port) => port > 0 && port !== dohPort && port !== dotPort);
        try {
          await configureTlsFirewall(server, obsoletePorts, 'close');
        } catch (error) {
          events.log('warning', 'adguard.tls_firewall_close_failed', `Не удалось закрыть прежние TLS-порты AdGuard Home на ноде «${server.name}»: ${error instanceof Error ? error.message : 'неизвестная ошибка'}`, { kind: 'server', id });
        }
        writeTlsState(id, {
          enabled: true,
          domain,
          dohPort,
          dotPort,
          expiresAt,
          cfToken,
        });
        events.log('info', 'adguard.tls_on', `Для AdGuard Home на ноде «${server.name}» включены DoH/DoT (${domain})`, { kind: 'server', id });
        return readRuntimeStatus(server, id);
      } catch (error) {
        if (installStarted) {
          try {
            await callAdguardApi(
              server,
              'POST',
              '/control/tls/configure',
              buildTlsConfigPayload(domain, dohPort, dotPort, false),
              'откатить TLS-конфигурацию AdGuard Home',
            );
          } catch {
          }
          try {
            await configureTlsFirewall(server, [dohPort, dotPort], 'close');
          } catch {
          }
          try {
            await runScript(server, 'install', {
              webPort: saved.web_port,
              webBindLocal: Boolean(saved.web_bind_local),
              dohPort: oldDohPort,
              dotPort: oldDotPort,
            });
          } catch {
          }
        }
        throw error;
      }
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.delete('/servers/:id/tls', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = requireInstalled(id);
      if (!saved.tls_enabled) throw new HttpError(400, 'DoH/DoT не включены для этой ноды');
      const runtime = await readRuntimeStatus(server, id);
      if (runtime.status !== 'running') throw new HttpError(409, 'AdGuard Home не запущен на этой ноде');
      const result = await runScript(server, 'install', {
        webPort: saved.web_port,
        webBindLocal: Boolean(saved.web_bind_local),
        dohPort: 0,
        dotPort: 0,
      });
      if (!parseBlock(result.stdout, INSTALL_START, INSTALL_END)) {
        throw new HttpError(502, 'Скрипт не подтвердил пересоздание контейнера без TLS-портов');
      }
      await callAdguardApi(
        server,
        'POST',
        '/control/tls/configure',
        buildTlsConfigPayload(saved.tls_domain || 'localhost', Number(saved.tls_doh_port) || DEFAULT_DOH_PORT, Number(saved.tls_dot_port) || DEFAULT_DOT_PORT, false),
        'отключить TLS в AdGuard Home',
      );
      await configureTlsFirewall(server, tlsPortsOf(saved), 'close');
      try {
        await runNodeScript(server, CERT_CLEANUP_SCRIPT, {
          timeoutMs: 30_000,
          action: 'удалить TLS-сертификат AdGuard Home с ноды',
        });
      } catch {
      }
      writeTlsState(id, {
        enabled: false,
        domain: saved.tls_domain || '',
        dohPort: Number(saved.tls_doh_port) || DEFAULT_DOH_PORT,
        dotPort: Number(saved.tls_dot_port) || DEFAULT_DOT_PORT,
        expiresAt: null,
        cfToken: null,
      });
      events.log('info', 'adguard.tls_off', `DoH/DoT отключены для AdGuard Home на ноде «${server.name}»`, { kind: 'server', id });
      return readRuntimeStatus(server, id);
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.delete('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    await runForServer(id, async (server) => {
      await removeAdguard(id, server);
    });
    live.notify(['servers']);
    res.json({ success: true });
  }));

  if (typeof ctx.scheduleInterval === 'function') {
    ctx.scheduleInterval(() => renewTlsCertificates(), TLS_RENEW_INTERVAL_MS);
  }

  if (typeof ctx.registerNodeTeardown === 'function') {
    ctx.registerNodeTeardown(async (server) => {
      const serverId = Number(server?.id);
      if (!Number.isInteger(serverId) || serverId <= 0) return;
      if (deletingNodes.has(serverId)) throw new HttpError(409, 'Удаление ноды уже выполняется');
      deletingNodes.add(serverId);
      try {
        await ssh.runExclusive(serverId, async () => {
          ensureNotMigrating();
          const fresh = loadServer(serverId);
          if (!readInstance(serverId)) return;
          await removeAdguard(serverId, fresh);
        });
      } finally {
        deletingNodes.delete(serverId);
      }
    });
  }

  if (typeof ctx.registerReservedPorts === 'function') {
    ctx.registerReservedPorts((server) => {
      const serverId = Number(server?.id);
      if (!Number.isInteger(serverId) || serverId <= 0) return [];
      const row = readInstance(serverId);
      if (!row) return [];
      const ports = [DNS_PORT, row.web_port];
      if (row.tls_enabled) ports.push(...tlsPortsOf(row));
      return [...new Set(ports.map((port) => Number(port)).filter((port) => Number.isInteger(port) && port > 0))];
    });
  }

  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT s.id AS serverId, s.name AS name
      FROM plugin_adguard_instances i
      JOIN servers s ON s.id = i.server_id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  ctx.registerAgentServices?.((serverId) => {
    const row = readInstance(serverId);
    return row ? [AGH_CONTAINER] : [];
  });

  ctx.registerLocalEndpoints?.(serverId => {
    const row = readInstance(serverId);
    return row ? [{ id: 'adguard-home', name: 'AdGuard Home', port: row.web_port }] : [];
  });

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => {
      const serverId = Number(server?.id);
      return Number.isInteger(serverId) && serverId > 0 && readInstance(serverId) ? ['AdGuard Home'] : [];
    });
  }

  if (typeof ctx.registerDashboardWidget === 'function') {
    ctx.registerDashboardWidget({
      id: 'adguard-dns',
      title: 'AdGuard Home',
      load: async () => {
        const rows = db.prepare(`
          SELECT i.tls_enabled, i.tls_cert_expires_at
          FROM plugin_adguard_instances i
          JOIN servers s ON s.id = i.server_id
          WHERE s.remote_panel_id IS NULL
        `).all();
        const total = rows.length;
        if (total === 0) return { value: '0', detail: 'не развёрнут', tone: 'info' };
        const nowMs = Date.now();
        const soonMs = 14 * 86400 * 1000;
        let tlsCount = 0;
        let expiring = 0;
        for (const r of rows) {
          if (!r.tls_enabled) continue;
          tlsCount += 1;
          const exp = Number(r.tls_cert_expires_at || 0);
          if (exp > 0) {
            const expMs = exp > 1e12 ? exp : exp * 1000;
            if (expMs - nowMs <= soonMs) expiring += 1;
          }
        }
        if (expiring > 0) {
          return { value: String(total), detail: `истекает TLS-сертификат: ${expiring}`, tone: 'warn' };
        }
        return {
          value: String(total),
          detail: tlsCount > 0 ? `DNS-нод · TLS: ${tlsCount}` : 'DNS-нод активно',
          tone: 'ok',
        };
      },
    });
  }
}
