import { nodeScript } from '../../scripts/lib/deployments.mjs';
import dns from 'node:dns/promises';
import crypto from 'node:crypto';

/**
 * Midnight Protocol — серверный ESM-модуль плагина для Velafall Panel Runtime v2.
 * Монтируется на /api/p/midnight-protocol и управляет установкой контейнера
 * ghcr.io/ghostoftheeleven/midnight-protocol на локальных нодах по SSH или через агент,
 * включая переход на HTTPS по домену (Let's Encrypt через Caddy).
 */

const APP_PORT = 8091;
const DEFAULT_WEB_PORT = 8091;
const MIN_WEB_PORT = 1024;
const MAX_WEB_PORT = 65535;
const STATUS_START = '---DEMENTIA_MIDNIGHT_STATUS---';
const HTTPS_ON_START = '---DEMENTIA_MIDNIGHT_HTTPS_ON---';
const HTTPS_ON_END = '---END_DEMENTIA_MIDNIGHT_HTTPS_ON---';
const STATUS_END = '---END_DEMENTIA_MIDNIGHT_STATUS---';
const INSTALL_START = '---DEMENTIA_MIDNIGHT_OK---';
const INSTALL_END = '---END_DEMENTIA_MIDNIGHT_OK---';
const DOMAIN_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

const ACME_DIRECTORY_URL = 'https://acme-v02.api.letsencrypt.org/directory';
const ACME_TIMEOUT_MS = 20_000;
const ACME_POLL_INTERVAL_MS = 2_000;
const ACME_POLL_TIMEOUT_MS = 30_000;
const DNS_PROPAGATION_TIMEOUT_MS = 90_000;
const RENEW_BEFORE_MS = 30 * 24 * 60 * 60 * 1000;
const RENEW_INTERVAL_MS = 12 * 60 * 60 * 1000;
const MANUAL_ACME_COOLDOWN_MS = 60_000;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function networkReason(error) {
  if (error?.name === 'AbortError' || error?.name === 'TimeoutError') return 'истекло время ожидания';
  return error?.cause?.code || error?.code || error?.message || 'сетевая ошибка';
}

function taggedError(message, statusCode = 502) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

export function base64Url(input) {
  const buffer = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buffer.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function sha256Base64Url(input) {
  return base64Url(crypto.createHash('sha256').update(String(input), 'utf8').digest());
}

export function derLength(length) {
  if (!Number.isInteger(length) || length < 0) throw new Error('Некорректная длина DER');
  if (length < 128) return Buffer.from([length]);
  const bytes = [];
  for (let value = length; value > 0; value = Math.floor(value / 256)) bytes.unshift(value % 256);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function der(tag, ...parts) {
  const content = Buffer.concat(parts.filter(Boolean).map((part) => Buffer.isBuffer(part) ? part : Buffer.from(part)));
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derOid(oid) {
  const parts = String(oid).split('.').map((part) => Number(part));
  if (parts.length < 2 || parts.some((part) => !Number.isInteger(part) || part < 0)) throw new Error('Некорректный OID');
  const out = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    if (part === 0) {
      out.push(0);
      continue;
    }
    const encoded = [];
    for (let value = part; value > 0; value = Math.floor(value / 128)) encoded.unshift(value % 128);
    for (let index = 0; index < encoded.length - 1; index++) encoded[index] |= 0x80;
    out.push(...encoded);
  }
  return der(0x06, Buffer.from(out));
}

function derBitString(payload) {
  return der(0x03, Buffer.concat([Buffer.from([0]), payload]));
}

function pemBlock(type, derBytes) {
  const body = derBytes.toString('base64').match(/.{1,64}/g)?.join('\n') || '';
  return `-----BEGIN ${type}-----\n${body}\n-----END ${type}-----\n`;
}

export function createCsr(domain) {
  const keyPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const spki = keyPair.publicKey.export({ format: 'der', type: 'spki' });
  const cnValue = Buffer.from(domain, 'utf8');
  const subject = der(0x30, der(0x31, der(0x30, derOid('2.5.4.3'), der(0x0c, cnValue))));
  const sanNames = der(0x30, der(0x82, Buffer.from(domain, 'ascii')));
  const sanExtension = der(0x30, derOid('2.5.29.17'), der(0x04, sanNames));
  const extensions = der(0x30, sanExtension);
  const extensionRequest = der(0x30, derOid('1.2.840.113549.1.9.14'), der(0x31, extensions));
  const attributes = der(0xa0, extensionRequest);
  const requestInfo = der(0x30, der(0x02, Buffer.from([0])), subject, spki, attributes);
  const algorithm = der(0x30, derOid('1.2.840.113549.1.1.11'), der(0x05));
  const signature = crypto.sign('sha256', requestInfo, keyPair.privateKey);
  const csrDer = der(0x30, requestInfo, algorithm, derBitString(signature));
  return {
    csrDer,
    csrPem: pemBlock('CERTIFICATE REQUEST', csrDer),
    keyPem: keyPair.privateKey.export({ format: 'pem', type: 'pkcs8' }),
  };
}

function generateRsaPrivateKeyPem() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'pem', type: 'pkcs8' });
}

export function rsaJwkThumbprint(jwk) {
  const canonical = JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n });
  return sha256Base64Url(canonical);
}

function rsaJwkFromPrivateKey(privateKey) {
  const exported = crypto.createPublicKey(privateKey).export({ format: 'jwk' });
  return { e: exported.e, kty: exported.kty, n: exported.n };
}

function cloudflareFailure(status, data, action) {
  const detail = (Array.isArray(data?.errors) ? data.errors : [])
    .map((item) => item?.message)
    .filter(Boolean)
    .join('; ');
  let message;
  if (status === 401) {
    message = 'Токен Cloudflare недействителен. Проверьте API Token с правами Zone:Read и Zone:DNS:Edit';
  } else if (status === 403) {
    message = action === 'dns-write'
      ? 'Токен Cloudflare не имеет права Zone:DNS:Edit для этой зоны'
      : 'Токен Cloudflare не имеет доступа к зонам аккаунта (нужны Zone:Read и Zone:DNS:Edit)';
  } else {
    message = detail ? `Cloudflare API: ${detail}` : `Cloudflare API вернул ошибку HTTP ${status || 'без кода'}`;
  }
  return taggedError(message, status === 401 || status === 403 ? 400 : 502);
}

async function cloudflareApi(token, path, { method = 'GET', body, action = 'read' } = {}) {
  let response;
  try {
    response = await fetch(`https://api.cloudflare.com/client/v4${path}`, {
      method,
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(ACME_TIMEOUT_MS),
    });
  } catch (error) {
    throw taggedError(`Не удалось связаться с Cloudflare API: ${networkReason(error)}`, 502);
  }
  const text = await response.text().catch(() => '');
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok || data?.success === false) throw cloudflareFailure(response.status, data, action);
  return data?.result ?? null;
}

function listCloudflareZones(token) {
  return cloudflareApi(token, '/zones?per_page=50', { action: 'zone-read' }).then((result) => Array.isArray(result) ? result : []);
}

export function findCloudflareZone(zones, domain) {
  const cleanDomain = String(domain).toLowerCase();
  return (zones || [])
    .map((zone) => ({ id: zone.id, name: String(zone.name || '').toLowerCase() }))
    .filter((zone) => zone.id && zone.name && (cleanDomain === zone.name || cleanDomain.endsWith(`.${zone.name}`)))
    .sort((a, b) => b.name.length - a.name.length)[0] || null;
}

function createCloudflareTxt(token, zoneId, name, content) {
  return cloudflareApi(token, `/zones/${zoneId}/dns_records`, {
    method: 'POST',
    action: 'dns-write',
    body: { type: 'TXT', name, content, ttl: 120 },
  });
}

function listCloudflareTxt(token, zoneId, name) {
  return cloudflareApi(token, `/zones/${zoneId}/dns_records?type=TXT&name=${encodeURIComponent(name)}`, { action: 'zone-read' })
    .then((result) => Array.isArray(result) ? result : []);
}

function deleteCloudflareTxt(token, zoneId, recordId) {
  return cloudflareApi(token, `/zones/${zoneId}/dns_records/${recordId}`, { method: 'DELETE', action: 'dns-write' });
}

async function cleanupCloudflareTxt(token, record) {
  const ids = new Set(record.id ? [record.id] : []);
  if (!record.id) {
    try {
      for (const item of await listCloudflareTxt(token, record.zoneId, record.name)) {
        if (item?.id && item?.content === record.content) ids.add(item.id);
      }
    } catch {
    }
  }
  for (const id of ids) {
    try {
      await deleteCloudflareTxt(token, record.zoneId, id);
    } catch {
    }
  }
}

async function authoritativeDnsServers(zoneName) {
  const names = await dns.resolveNs(zoneName).catch(() => []);
  const servers = [];
  for (const name of names) {
    const v4 = await dns.resolve4(name).catch(() => []);
    servers.push(...v4.slice(0, 2));
  }
  if (servers.length === 0) {
    for (const name of names) {
      const v6 = await dns.resolve6(name).catch(() => []);
      servers.push(...v6.slice(0, 1));
    }
  }
  return [...new Set(servers)].slice(0, 6);
}

async function waitForTxtRecord(name, expected, zoneName, timeoutMs = DNS_PROPAGATION_TIMEOUT_MS) {
  const servers = await authoritativeDnsServers(zoneName);
  if (servers.length === 0) {
    throw taggedError(`Не удалось определить авторитетные DNS-сервера зоны ${zoneName}`, 502);
  }
  const resolver = new dns.Resolver();
  resolver.setServers(servers);
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const rows = await resolver.resolveTxt(name);
      const values = rows.map((chunks) => chunks.join(''));
      if (values.includes(expected)) return;
    } catch {
    }
    await sleep(2_000);
  }
  throw taggedError(`TXT-запись ${name} не появилась на авторитетных DNS-серверах зоны ${zoneName} за 90 секунд`, 502);
}

async function acmeDirectory() {
  let response;
  try {
    response = await fetch(ACME_DIRECTORY_URL, { signal: AbortSignal.timeout(ACME_TIMEOUT_MS) });
  } catch (error) {
    throw taggedError(`Не удалось связаться с Let's Encrypt: ${networkReason(error)}`, 502);
  }
  if (!response.ok) throw taggedError(`Let's Encrypt вернул ошибку каталога ACME (HTTP ${response.status})`, 502);
  const data = await response.json().catch(() => null);
  if (!data?.newNonce || !data?.newAccount || !data?.newOrder) {
    throw taggedError('Let\'s Encrypt вернул некорректный каталог ACME', 502);
  }
  return data;
}

async function acmeFetchNonce(session) {
  let response;
  try {
    response = await fetch(session.directory.newNonce, { method: 'HEAD', signal: AbortSignal.timeout(ACME_TIMEOUT_MS) });
  } catch (error) {
    throw taggedError(`Не удалось получить nonce Let's Encrypt: ${networkReason(error)}`, 502);
  }
  const nonce = response.headers.get('replay-nonce');
  if (!response.ok || !nonce) throw taggedError(`Let's Encrypt не вернул nonce (HTTP ${response.status})`, 502);
  return nonce;
}

function acmeProblemError(problem, status, prefix) {
  const detail = problem?.detail || problem?.title || '';
  const type = typeof problem?.type === 'string' ? problem.type.split(':').pop() : '';
  const suffix = detail ? `: ${detail}` : type ? `: ${type}` : ` (HTTP ${status})`;
  return taggedError(`${prefix}${suffix}`, 502);
}

function signJws(session, url, payload, useJwk) {
  const protectedHeader = {
    alg: 'RS256',
    nonce: session.nonce,
    url,
    ...(useJwk ? { jwk: session.jwk } : { kid: session.kid }),
  };
  const protectedB64 = base64Url(JSON.stringify(protectedHeader));
  const payloadB64 = payload === '' ? '' : base64Url(JSON.stringify(payload));
  const signature = crypto.sign('sha256', Buffer.from(`${protectedB64}.${payloadB64}`, 'utf8'), session.keyObject);
  return JSON.stringify({ protected: protectedB64, payload: payloadB64, signature: base64Url(signature) });
}

async function acmePost(session, url, payload, { useJwk = false } = {}) {
  for (let attempt = 0; attempt < 3; attempt++) {
    if (!session.nonce) session.nonce = await acmeFetchNonce(session);
    let response;
    let text = '';
    try {
      response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/jose+json' },
        body: signJws(session, url, payload, useJwk),
        signal: AbortSignal.timeout(ACME_TIMEOUT_MS),
      });
      text = await response.text();
    } catch (error) {
      throw taggedError(`Не удалось связаться с Let's Encrypt: ${networkReason(error)}`, 502);
    }
    const nextNonce = response.headers.get('replay-nonce');
    if (nextNonce) session.nonce = nextNonce;
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    if (response.ok) return { data, text, headers: response.headers, status: response.status };
    if (data?.type?.endsWith('badNonce') && attempt < 2) {
      session.nonce = null;
      continue;
    }
    throw acmeProblemError(data, response.status, 'Let\'s Encrypt отклонил запрос');
  }
  throw taggedError('Let\'s Encrypt несколько раз отклонил nonce ACME', 502);
}

async function createAcmeSession(accountKeyPem, email) {
  const directory = await acmeDirectory();
  const keyObject = crypto.createPrivateKey(accountKeyPem);
  const jwk = rsaJwkFromPrivateKey(keyObject);
  const session = {
    directory,
    keyObject,
    jwk,
    thumbprint: rsaJwkThumbprint(jwk),
    nonce: null,
    kid: null,
  };
  session.nonce = await acmeFetchNonce(session);
  const payload = { termsOfServiceAgreed: true };
  if (email) payload.contact = [`mailto:${email}`];
  const account = await acmePost(session, directory.newAccount, payload, { useJwk: true });
  session.kid = account.headers.get('location');
  if (!session.kid) throw taggedError('Let\'s Encrypt не вернул адрес ACME-аккаунта', 502);
  return session;
}

function authorizationFailure(authz) {
  const challenge = (authz?.challenges || []).find((item) => item?.type === 'dns-01' && item?.error)
    || (authz?.challenges || []).find((item) => item?.error)
    || (authz?.challenges || []).find((item) => item?.type === 'dns-01');
  const detail = challenge?.error?.detail || authz?.error?.detail || '';
  const domain = authz?.identifier?.value || 'домен';
  return taggedError(`Домен ${domain} не прошёл проверку Let's Encrypt по DNS-01${detail ? `: ${detail}` : ''}`, 400);
}

async function pollAuthorization(session, url) {
  const deadline = Date.now() + ACME_POLL_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const { data: authz } = await acmePost(session, url, '');
    if (authz?.status === 'valid') return authz;
    if (authz?.status === 'invalid' || authz?.status === 'expired' || authz?.status === 'deactivated') throw authorizationFailure(authz);
    await sleep(ACME_POLL_INTERVAL_MS);
  }
  throw taggedError('Let\'s Encrypt не завершил проверку DNS-01 за 30 секунд', 502);
}

async function completeDnsAuthorization(session, authzUrl, cfToken, zone, createdRecords) {
  const { data: initial } = await acmePost(session, authzUrl, '');
  if (initial?.status === 'valid') return;
  if (initial?.status !== 'pending') throw authorizationFailure(initial);
  const challenge = (initial.challenges || []).find((item) => item?.type === 'dns-01');
  if (!challenge?.url || !challenge?.token) throw taggedError('Let\'s Encrypt не предложил проверку DNS-01 для домена', 502);
  if (challenge.status === 'valid') {
    await pollAuthorization(session, authzUrl);
    return;
  }
  const keyAuthorization = `${challenge.token}.${session.thumbprint}`;
  const txtValue = sha256Base64Url(keyAuthorization);
  const recordName = `_acme-challenge.${initial.identifier.value}`;
  const record = { zoneId: zone.id, name: recordName, content: txtValue, id: null };
  createdRecords.push(record);
  const created = await createCloudflareTxt(cfToken, zone.id, recordName, txtValue);
  record.id = created?.id || null;
  await waitForTxtRecord(recordName, txtValue, zone.name);
  await acmePost(session, challenge.url, {});
  await pollAuthorization(session, authzUrl);
}

async function pollOrder(session, url) {
  const deadline = Date.now() + ACME_POLL_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const { data: order } = await acmePost(session, url, '');
    if (order?.status === 'valid') return order;
    if (order?.status === 'invalid') {
      throw taggedError(`Let's Encrypt отклонил заказ сертификата${order?.error?.detail ? `: ${order.error.detail}` : ''}`, 400);
    }
    await sleep(ACME_POLL_INTERVAL_MS);
  }
  throw taggedError('Let\'s Encrypt не выпустил сертификат за 30 секунд после финализации', 502);
}

function certificateExpiresAt(certPem) {
  try {
    const cert = new crypto.X509Certificate(certPem);
    const date = cert.validToDate instanceof Date ? cert.validToDate : new Date(cert.validTo);
    if (Number.isNaN(date.getTime())) throw new Error('bad date');
    return date.toISOString();
  } catch {
    throw taggedError('Let\'s Encrypt вернул некорректный сертификат', 502);
  }
}

async function obtainDns01Certificate({ domain, email, cfToken, zone, accountKeyPem }) {
  const session = await createAcmeSession(accountKeyPem, email);
  const orderResponse = await acmePost(session, session.directory.newOrder, {
    identifiers: [{ type: 'dns', value: domain }],
  });
  const order = orderResponse.data;
  const orderUrl = orderResponse.headers.get('location');
  if (!orderUrl || !order?.finalize || !Array.isArray(order.authorizations)) {
    throw taggedError('Let\'s Encrypt вернул некорректный заказ сертификата', 502);
  }
  const createdRecords = [];
  try {
    for (const authzUrl of order.authorizations) {
      await completeDnsAuthorization(session, authzUrl, cfToken, zone, createdRecords);
    }
    const csr = createCsr(domain);
    await acmePost(session, order.finalize, { csr: base64Url(csr.csrDer) });
    const finalOrder = await pollOrder(session, orderUrl);
    if (!finalOrder?.certificate) throw taggedError('Let\'s Encrypt не вернул ссылку на сертификат', 502);
    const certificate = await acmePost(session, finalOrder.certificate, '');
    if (!certificate.text.includes('-----BEGIN CERTIFICATE-----')) {
      throw taggedError('Let\'s Encrypt вернул некорректную цепочку сертификата', 502);
    }
    return {
      certPem: certificate.text,
      keyPem: csr.keyPem,
      expiresAt: certificateExpiresAt(certificate.text),
    };
  } finally {
    for (const record of [...createdRecords].reverse()) {
      await cleanupCloudflareTxt(cfToken, record);
    }
  }
}

const DEPLOY_SCRIPT = nodeScript(import.meta.url, 'deploy.sh');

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

export function sshTunnelCommand(server, webPort) {
  const host = String(server?.host ?? '').trim();
  if (!host) return null;
  const user = String(server?.ssh_user || server?.username || 'root').trim() || 'root';
  const port = Number(webPort) || DEFAULT_WEB_PORT;
  return `ssh -L ${port}:127.0.0.1:${port} ${user}@${host}`;
}

export function webAccess(server, row) {
  const https = Boolean(row?.https_enabled && row?.https_domain);
  const bindLocal = Boolean(row?.web_bind_local);
  let webUrl;
  if (https) {
    const port = Number(row.https_port) || 443;
    webUrl = port === 443 ? `https://${row.https_domain}` : `https://${row.https_domain}:${port}`;
  } else if (bindLocal) {
    webUrl = `http://127.0.0.1:${row?.web_port ?? DEFAULT_WEB_PORT}`;
  } else {
    webUrl = `http://${formatEndpointHost(server.host)}:${row?.web_port ?? DEFAULT_WEB_PORT}`;
  }
  return {
    web_url: webUrl,
    web_bind_local: bindLocal,
    ssh_tunnel_command: !https && bindLocal ? sshTunnelCommand(server, row?.web_port ?? DEFAULT_WEB_PORT) : null,
  };
}

export function baseUrl(server, row) {
  return webAccess(server, row).web_url;
}

function newToken() {
  return crypto.randomBytes(16).toString('hex');
}

export function register(ctx) {
  const { router, db, transaction, asyncHandler, HttpError, parseId, ssh, events, live, encryptSecret, decryptSecret } = ctx;
  const deletingNodes = new Set();
  const manualAcmeAttempts = new Map();

  function assertManualAcmeCooldown(serverId) {
    const now = Date.now();
    const retryAt = (manualAcmeAttempts.get(serverId) || 0) + MANUAL_ACME_COOLDOWN_MS;
    if (now < retryAt) {
      const seconds = Math.ceil((retryAt - now) / 1000);
      throw new HttpError(429, `Слишком частые попытки выпуска сертификата. Повторите через ${seconds} сек., чтобы не упереться в лимит Let's Encrypt.`);
    }
  }

  function beginManualAcmeAttempt(serverId) {
    assertManualAcmeCooldown(serverId);
    manualAcmeAttempts.set(serverId, Date.now());
  }

  db.exec(`
    CREATE TABLE IF NOT EXISTS plugin_midnight_instances (
      server_id INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
      web_port INTEGER NOT NULL DEFAULT 8091,
      access_token_enc TEXT,
      https_enabled INTEGER NOT NULL DEFAULT 0,
      https_domain TEXT NOT NULL DEFAULT '',
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    )
  `);

  db.exec(`
    CREATE TABLE IF NOT EXISTS plugin_midnight_state (
      key TEXT PRIMARY KEY,
      value_enc TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    )
  `);

  for (const ddl of [
    'ALTER TABLE plugin_midnight_instances ADD COLUMN https_port INTEGER NOT NULL DEFAULT 443',
    "ALTER TABLE plugin_midnight_instances ADD COLUMN https_mode TEXT NOT NULL DEFAULT 'alpn'",
    'ALTER TABLE plugin_midnight_instances ADD COLUMN cf_token_enc TEXT',
    'ALTER TABLE plugin_midnight_instances ADD COLUMN cert_enc TEXT',
    'ALTER TABLE plugin_midnight_instances ADD COLUMN cert_key_enc TEXT',
    'ALTER TABLE plugin_midnight_instances ADD COLUMN cert_expires_at TEXT',
    'ALTER TABLE plugin_midnight_instances ADD COLUMN require_token INTEGER NOT NULL DEFAULT 1',
    'ALTER TABLE plugin_midnight_instances ADD COLUMN web_bind_local INTEGER NOT NULL DEFAULT 1',
  ]) {
    try {
      db.exec(ddl);
    } catch {
    }
  }

  const inTransaction = (fn) => (typeof transaction === 'function' ? transaction(fn) : fn());
  const adminHandler = (handler) => asyncHandler(async (req, res) => {
    if (req.user?.role !== 'admin') throw new HttpError(403, 'Доступно только администратору');
    await handler(req, res);
  });

  function isTokenRequired(row) {
    if (!row || row.require_token === undefined || row.require_token === null) return true;
    return Boolean(row.require_token);
  }

  function readInstance(serverId) {
    return db.prepare(
      'SELECT server_id, web_port, access_token_enc, https_enabled, https_domain, https_port, https_mode, cf_token_enc, cert_enc, cert_key_enc, cert_expires_at, require_token, web_bind_local, updated_at FROM plugin_midnight_instances WHERE server_id = ?'
    ).get(serverId);
  }

  function writeInstance(serverId, patch) {
    inTransaction(() => {
      const previous = readInstance(serverId);
      const pick = (key, fallback) => (patch[key] !== undefined ? patch[key] : fallback);
      const next = {
        web_port: pick('web_port', previous?.web_port ?? DEFAULT_WEB_PORT),
        access_token_enc: pick('access_token_enc', previous?.access_token_enc ?? null),
        https_enabled: pick('https_enabled', previous ? Boolean(previous.https_enabled) : false) ? 1 : 0,
        https_domain: pick('https_domain', previous?.https_domain ?? ''),
        https_port: pick('https_port', Number(previous?.https_port) || 443),
        https_mode: pick('https_mode', previous?.https_mode || 'alpn'),
        cf_token_enc: pick('cf_token_enc', previous?.cf_token_enc ?? null),
        cert_enc: pick('cert_enc', previous?.cert_enc ?? null),
        cert_key_enc: pick('cert_key_enc', previous?.cert_key_enc ?? null),
        cert_expires_at: pick('cert_expires_at', previous?.cert_expires_at ?? null),
        require_token: pick('require_token', isTokenRequired(previous)) ? 1 : 0,
        web_bind_local: pick('web_bind_local', previous ? Boolean(previous.web_bind_local) : true) ? 1 : 0,
      };
      if (!previous) {
        db.prepare(`
          INSERT INTO plugin_midnight_instances (
            server_id, web_port, access_token_enc, https_enabled, https_domain, https_port, https_mode,
            cf_token_enc, cert_enc, cert_key_enc, cert_expires_at, require_token, web_bind_local, updated_at
          )
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
        `).run(
          serverId,
          next.web_port,
          next.access_token_enc,
          next.https_enabled,
          next.https_domain,
          next.https_port,
          next.https_mode,
          next.cf_token_enc,
          next.cert_enc,
          next.cert_key_enc,
          next.cert_expires_at,
          next.require_token,
          next.web_bind_local,
        );
        return;
      }
      db.prepare(`
        UPDATE plugin_midnight_instances
        SET web_port = ?, access_token_enc = ?, https_enabled = ?, https_domain = ?, https_port = ?, https_mode = ?,
          cf_token_enc = ?, cert_enc = ?, cert_key_enc = ?, cert_expires_at = ?, require_token = ?, web_bind_local = ?, updated_at = datetime('now')
        WHERE server_id = ?
      `).run(
        next.web_port,
        next.access_token_enc,
        next.https_enabled,
        next.https_domain,
        next.https_port,
        next.https_mode,
        next.cf_token_enc,
        next.cert_enc,
        next.cert_key_enc,
        next.cert_expires_at,
        next.require_token,
        next.web_bind_local,
        serverId,
      );
    });
  }

  function deleteInstance(serverId) {
    db.prepare('DELETE FROM plugin_midnight_instances WHERE server_id = ?').run(serverId);
  }

  function decryptToken(row) {
    if (!row?.access_token_enc) return null;
    try {
      return decryptSecret(row.access_token_enc);
    } catch {
      return null;
    }
  }

  function readLegacyToken(serverId) {
    try {
      const row = db.prepare(
        "SELECT config_json FROM server_plugin_instances WHERE server_id = ? AND plugin_id = 'midnight-protocol'"
      ).get(serverId);
      if (!row?.config_json) return null;
      const token = JSON.parse(row.config_json)?.env?.ACCESS_TOKEN;
      return typeof token === 'string' && token.length > 0 ? token : null;
    } catch {
      return null;
    }
  }

  function cleanupLegacyDbRow(serverId) {
    try {
      db.prepare(
        "DELETE FROM server_plugin_instances WHERE server_id = ? AND plugin_id = 'midnight-protocol'"
      ).run(serverId);
    } catch {
    }
  }

  function readPanelCfToken() {
    try {
      const row = db.prepare("SELECT value FROM settings WHERE key = 'cf_token'").get();
      if (!row?.value) return null;
      const value = decryptSecret(row.value);
      return typeof value === 'string' && value.length > 0 ? value : null;
    } catch {
      return null;
    }
  }

  function cfTokenSaved() {
    return Boolean(readPanelCfToken());
  }

  function readInstanceCfToken(row) {
    if (!row?.cf_token_enc) return null;
    try {
      const value = decryptSecret(row.cf_token_enc);
      return typeof value === 'string' && value.length > 0 ? value : null;
    } catch {
      return null;
    }
  }

  function readPluginState(key) {
    try {
      return db.prepare('SELECT value_enc FROM plugin_midnight_state WHERE key = ?').get(key)?.value_enc ?? null;
    } catch {
      return null;
    }
  }

  function writePluginState(key, valueEnc) {
    db.prepare(`
      INSERT INTO plugin_midnight_state (key, value_enc, updated_at)
      VALUES (?, ?, datetime('now'))
      ON CONFLICT(key) DO UPDATE SET value_enc = excluded.value_enc, updated_at = datetime('now')
    `).run(key, valueEnc);
  }

  function acmeAccountKey() {
    const existing = readPluginState('acme_account_key');
    if (existing) {
      try {
        const pem = decryptSecret(existing);
        crypto.createPrivateKey(pem);
        return pem;
      } catch {
      }
    }
    const pem = generateRsaPrivateKeyPem();
    writePluginState('acme_account_key', encryptSecret(pem));
    return pem;
  }

  function normalizeAcmeEmail(value) {
    const clean = String(value ?? '').trim();
    if (!clean) return null;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean)) {
      throw new HttpError(400, 'Укажите корректный email для Let\'s Encrypt');
    }
    return clean;
  }

  function readPanelAcmeEmail() {
    try {
      const clean = String(db.prepare("SELECT value FROM settings WHERE key = 'ssl_email'").get()?.value ?? '').trim();
      return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean) ? clean : null;
    } catch {
      return null;
    }
  }

  function asHttpError(error) {
    if (error instanceof HttpError) return error;
    const status = Number.isInteger(error?.statusCode) ? error.statusCode : 502;
    return new HttpError(status, error?.message || 'Не удалось выпустить сертификат Let\'s Encrypt');
  }

  async function issueDnsCertificate(domain, email, cfToken) {
    try {
      const zones = await listCloudflareZones(cfToken);
      const zone = findCloudflareZone(zones, domain);
      if (!zone) {
        throw taggedError(`Зона для домена ${domain} не найдена в аккаунте Cloudflare. Добавьте домен в Cloudflare или используйте токен с доступом к этой зоне`, 400);
      }
      return await obtainDns01Certificate({ domain, email, cfToken, zone, accountKeyPem: acmeAccountKey() });
    } catch (error) {
      throw asHttpError(error);
    }
  }

  function encryptedCertificateFields(bundle, cfToken) {
    return {
      cf_token_enc: cfToken ? encryptSecret(cfToken) : null,
      cert_enc: encryptSecret(bundle.certPem),
      cert_key_enc: encryptSecret(bundle.keyPem),
      cert_expires_at: bundle.expiresAt,
    };
  }

  function clearedCertificateFields() {
    return {
      cf_token_enc: null,
      cert_enc: null,
      cert_key_enc: null,
      cert_expires_at: null,
    };
  }

  function excludedPortsFor(server) {
    if (typeof ctx.getUsedPorts !== 'function') return '';
    const used = ctx.getUsedPorts(server);
    if (!used || typeof used[Symbol.iterator] !== 'function') return '';
    return [...used].filter((port) => Number.isInteger(port)).join(',');
  }

  function ensureToken(serverId) {
    const row = readInstance(serverId);
    const existing = decryptToken(row);
    if (existing) return existing;
    const token = readLegacyToken(serverId) || newToken();
    writeInstance(serverId, { access_token_enc: encryptSecret(token) });
    return token;
  }

  function effectiveToken(serverId, saved, requireToken = isTokenRequired(saved)) {
    return requireToken ? (decryptToken(saved) || ensureToken(serverId)) : '';
  }

  function loadServer(serverId) {
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    if (!server) throw new HttpError(404, `Сервер #${serverId} не найден`);
    if (server.remote_panel_id) throw new HttpError(400, 'Это нода партнёра: у неё нет SSH-доступа');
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

  function assertPortsFree(server, ports, label) {
    if (typeof ctx.getUsedPorts !== 'function') return;
    const used = ctx.getUsedPorts(server);
    const conflicts = ports.filter((port) => used?.has?.(port));
    if (conflicts.length > 0) {
      throw new HttpError(409, `Порты ${label} на ноде уже заняты другими сервисами: ${conflicts.join(', ')}`);
    }
  }

  function readVtApiKey() {
    const enc = readPluginState('vt_api_key');
    if (!enc) return '';
    try {
      return decryptSecret(enc) || '';
    } catch {
      return '';
    }
  }

  async function runScript(server, mode, { webPort = DEFAULT_WEB_PORT, token = '', requireToken = true, webBindLocal = true, domain = '', httpsMode = '', httpsPort = '', excludePorts = '', certPem = '', keyPem = '' } = {}) {
    const vtApiKey = readVtApiKey();
    if (ctx.agent) {
      const operation = mode === 'status' ? 'inspect' : ['install', 'update', 'remove'].includes(mode) ? mode : 'apply';
      const result = await ctx.agent.run(server, operation, {
        mode, webPort, token, requireToken, webBindLocal, domain, httpsMode, httpsPort, excludePorts,
        certPem, keyPem, vtApiKey: ['status', 'remove', 'renew_cert'].includes(mode) ? '' : vtApiKey,
      });
      if (result !== null) {
        if (result.code !== 0) throw new HttpError(502, 'Агент не выполнил операцию Midnight Protocol. Проверьте состояние контейнера.');
        return result;
      }
    }
    const credentials = ssh.getCredentials(server);
    const envParts = [
      `MP_MODE=${ssh.shellQuote(mode)}`,
      `MP_WEB_PORT=${ssh.shellQuote(String(webPort))}`,
      `MP_REQUIRE_TOKEN=${ssh.shellQuote(requireToken ? '1' : '0')}`,
      `MP_WEB_BIND_LOCAL=${ssh.shellQuote(webBindLocal ? '1' : '0')}`,
    ];
    const secretParts = [];
    if (token) secretParts.push(`MP_TOKEN=${ssh.shellQuote(token)}`);
    if (vtApiKey) secretParts.push(`MP_VT_API_KEY=${ssh.shellQuote(vtApiKey)}`);
    if (certPem) secretParts.push(`MP_CERT_B64=${ssh.shellQuote(Buffer.from(String(certPem).replace(/\r\n/g, '\n'), 'utf8').toString('base64'))}`);
    if (keyPem) secretParts.push(`MP_KEY_B64=${ssh.shellQuote(Buffer.from(String(keyPem).replace(/\r\n/g, '\n'), 'utf8').toString('base64'))}`);
    if (domain) envParts.push(`MP_HTTPS_DOMAIN=${ssh.shellQuote(domain)}`);
    if (httpsMode) envParts.push(`MP_HTTPS_MODE=${ssh.shellQuote(httpsMode)}`);
    if (httpsPort) envParts.push(`MP_HTTPS_PORT=${ssh.shellQuote(String(httpsPort))}`);
    if (excludePorts) envParts.push(`MP_EXCLUDE_PORTS=${ssh.shellQuote(excludePorts)}`);
    const command = `${ssh.sudo(credentials)}env ${envParts.join(' ')} bash -s`;
    const scriptInput = `${secretParts.length ? `${secretParts.join('\n')}\n` : ''}${DEPLOY_SCRIPT}`;
    let result;
    const timeoutMs = mode === 'enable_https'
      ? 180 * 1000
      : mode === 'install' || mode === 'update'
        ? 20 * 60 * 1000
        : 3 * 60 * 1000;
    try {
      result = await ssh.executeCommand(credentials, command, {
        stdin: scriptInput,
        input: scriptInput,
        timeoutMs,
      });
    } catch {
      throw new HttpError(502, `Не удалось подключиться по SSH для операции Midnight Protocol (${mode})`);
    }
    if (result.code !== 0) {
      const detail = result.stderr.trim().slice(0, 350);
      const verb = {
        install: 'установить',
        restart: 'перезапустить',
        update: 'обновить',
        set_auth: 'изменить режим доступа',
        enable_https: 'перевести на HTTPS',
        renew_cert: 'обновить сертификат',
        disable_https: 'вернуть на HTTP',
        remove: 'удалить',
        status: 'проверить',
      }[mode] || 'выполнить операцию с';
      throw new HttpError(502, `Не удалось ${verb} Midnight Protocol${detail ? `: ${detail}` : ` (код ${result.code})`}`);
    }
    return result;
  }

  function readCaddyInstance(serverId) {
    try {
      const tbl = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'plugin_caddy_instances'").get();
      if (!tbl) return null;
      return db.prepare('SELECT server_id, https_port, http_port, email FROM plugin_caddy_instances WHERE server_id = ?').get(serverId) || null;
    } catch {
      return null;
    }
  }

  function readCaddyRouteForMidnight(serverId, webPort, preferredDomain = '') {
    try {
      const tbl = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'plugin_caddy_routes'").get();
      if (!tbl) return null;
      const upstream = `http://127.0.0.1:${Number(webPort) || DEFAULT_WEB_PORT}`;
      if (preferredDomain) {
        const exact = db.prepare(
          'SELECT id, domain, upstream, tls_mode, enabled FROM plugin_caddy_routes WHERE server_id = ? AND domain = ? AND upstream = ? LIMIT 1',
        ).get(serverId, preferredDomain, upstream);
        if (exact) return exact;
      }
      return db.prepare(
        'SELECT id, domain, upstream, tls_mode, enabled FROM plugin_caddy_routes WHERE server_id = ? AND upstream = ? AND enabled = 1 ORDER BY id ASC LIMIT 1',
      ).get(serverId, upstream) || null;
    } catch {
      return null;
    }
  }

  function parseStatus(output, server, saved) {
    const values = parseBlock(output, STATUS_START, STATUS_END);
    if (!values) throw new HttpError(502, 'Скрипт не вернул состояние Midnight Protocol');
    const app = values.get('app');
    if (!['running', 'stopped', 'missing'].includes(app ?? '')) {
      throw new HttpError(502, 'Скрипт вернул некорректное состояние контейнера Midnight Protocol');
    }
    const caddy = values.get('caddy') || 'missing';
    const webPort = parseWebPort(values.get('web_port'), saved?.web_port ?? DEFAULT_WEB_PORT) ?? DEFAULT_WEB_PORT;
    const caddyInst = readCaddyInstance(server.id);
    const caddyRoute = readCaddyRouteForMidnight(server.id, webPort, saved?.https_domain || '');
    const usingCaddyManager = app !== 'missing' && saved?.https_mode === 'caddy' && Boolean(caddyInst) && Boolean(caddyRoute);
    const httpsEnabled = usingCaddyManager ? true : values.get('https_enabled') === '1';
    const httpsDomain = usingCaddyManager ? caddyRoute.domain : (values.get('https_domain') || '').trim();
    const httpsPort = usingCaddyManager ? (Number(caddyInst.https_port) || 443) : (Number(values.get('https_port')) || 443);
    const httpsMode = usingCaddyManager ? 'caddy' : (values.get('https_mode') === 'dns' ? 'dns' : 'alpn');
    const status = app === 'missing' ? 'not_installed' : app;
    const requireToken = status !== 'not_installed' && values.has('require_token')
      ? values.get('require_token') !== '0'
      : isTokenRequired(saved);
    const webBindLocal = values.has('web_bind_local')
      ? values.get('web_bind_local') !== '0'
      : (saved ? Boolean(saved.web_bind_local) : true);
    const row = {
      web_port: webPort,
      web_bind_local: webBindLocal,
      https_enabled: httpsEnabled,
      https_domain: httpsDomain,
      https_port: httpsPort,
      https_mode: httpsMode,
    };
    return {
      status,
      app_running: app === 'running',
      caddy_running: usingCaddyManager ? true : caddy === 'running',
      caddy_state: usingCaddyManager ? 'running' : caddy,
      caddy_manager_installed: Boolean(caddyInst),
      caddy_manager_https_port: caddyInst ? (Number(caddyInst.https_port) || 443) : null,
      caddy_route_id: caddyRoute?.id ?? null,
      caddy_tls_mode: caddyRoute?.tls_mode ?? null,
      healthy: values.get('healthy') === '1',
      web_port: webPort,
      https_enabled: httpsEnabled,
      https_domain: httpsDomain,
      https_port: httpsPort,
      https_mode: httpsMode,
      ...webAccess(server, row),
      require_token: requireToken,
      has_token: Boolean(saved?.access_token_enc),
      cf_token_saved: cfTokenSaved(),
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


  async function issueAndDeployDnsCertificate(server, serverId, saved, { domain, cfToken, email, httpsPort, excludePorts, scriptMode = 'enable_https', persistCfToken = false }) {
    const bundle = typeof ctx.tls?.issueDns01Cert === 'function'
      ? await ctx.tls.issueDns01Cert({ domain, cfToken, email })
      : await issueDnsCertificate(domain, email, cfToken);
    const requireToken = isTokenRequired(saved);
    const token = scriptMode === 'enable_https' ? effectiveToken(serverId, saved, requireToken) : '';
    const result = await runScript(server, scriptMode, {
      webPort: saved.web_port,
      token,
      requireToken,
      webBindLocal: Boolean(saved.web_bind_local),
      domain,
      httpsMode: 'dns',
      httpsPort,
      excludePorts,
      certPem: bundle.certPem,
      keyPem: bundle.keyPem,
    });
    const values = parseBlock(result.stdout, HTTPS_ON_START, HTTPS_ON_END);
    if (!values || values.get('https_mode') !== 'dns') {
      throw new HttpError(502, 'Скрипт не подтвердил переход Midnight Protocol на HTTPS');
    }
    const finalPort = Number(values.get('https_port')) || 443;
    writeInstance(serverId, {
      https_enabled: true,
      https_domain: domain,
      https_port: finalPort,
      https_mode: 'dns',
      ...encryptedCertificateFields(bundle, persistCfToken ? cfToken : null),
    });
    return { bundle, finalPort };
  }

  function dnsCertificateDue(row) {
    const expiresAt = Date.parse(row?.cert_expires_at || '');
    return !Number.isFinite(expiresAt) || expiresAt - Date.now() < RENEW_BEFORE_MS;
  }

  function logRenewalEvent(level, type, message, serverId) {
    try {
      events.log(level, type, message, { kind: 'server', id: serverId });
    } catch {
    }
  }

  let renewalRunning = false;

  async function renewDnsCertificate(row) {
    const serverId = Number(row.server_id);
    if (!Number.isInteger(serverId) || serverId <= 0 || deletingNodes.has(serverId)) return;
    await ssh.runExclusive(serverId, async () => {
      if (deletingNodes.has(serverId)) return;
      ensureNotMigrating();
      const server = loadServer(serverId);
      const current = readInstance(serverId);
      if (!current?.https_enabled || current.https_mode !== 'dns' || !dnsCertificateDue(current)) return;
      const domain = String(current.https_domain || '').trim().toLowerCase();
      if (!DOMAIN_RE.test(domain)) throw new Error(`Сохранён некорректный домен HTTPS (${domain || 'пусто'}) — включите HTTPS заново`);
      const instanceCfToken = readInstanceCfToken(current);
      const cfToken = instanceCfToken || readPanelCfToken();
      if (!cfToken) throw new Error('Нет сохранённого токена Cloudflare для продления сертификата — включите HTTPS заново');
      const deployed = await issueAndDeployDnsCertificate(server, serverId, current, {
        domain,
        cfToken,
        email: readPanelAcmeEmail(),
        httpsPort: 'auto',
        excludePorts: excludedPortsFor(server),
        scriptMode: 'renew_cert',
        persistCfToken: Boolean(instanceCfToken),
      });
      logRenewalEvent(
        'info',
        'midnight.https_renewed',
        `Сертификат Midnight Protocol для ${domain} на ноде «${server.name}» продлён до ${deployed.bundle.expiresAt.slice(0, 10)}`,
        serverId,
      );
    });
  }

  async function renewDnsCertificates() {
    if (renewalRunning) return;
    renewalRunning = true;
    try {
      let rows = [];
      try {
        rows = db.prepare(`
          SELECT i.*, s.name AS server_name
          FROM plugin_midnight_instances i
          JOIN servers s ON s.id = i.server_id
          WHERE i.https_enabled = 1 AND i.https_mode = 'dns' AND s.remote_panel_id IS NULL
        `).all();
      } catch {
        return;
      }
      for (const row of rows) {
        if (!dnsCertificateDue(row)) continue;
        try {
          await renewDnsCertificate(row);
        } catch (error) {
          logRenewalEvent(
            'warning',
            'midnight.https_renew_failed',
            `Не удалось продлить сертификат Midnight Protocol на ноде «${row.server_name || row.server_id}»: ${error?.message || 'неизвестная ошибка'}`,
            Number(row.server_id),
          );
        }
      }
    } finally {
      renewalRunning = false;
    }
  }

  async function removeMidnight(serverId, server) {
    const saved = readInstance(serverId);
    const result = await runScript(server, 'remove', { webPort: saved?.web_port ?? DEFAULT_WEB_PORT });
    if (!result.stdout.includes('---DEMENTIA_MIDNIGHT_REMOVED---')) {
      throw new HttpError(502, 'Скрипт не подтвердил удаление Midnight Protocol');
    }
    deleteInstance(serverId);
    cleanupLegacyDbRow(serverId);
    events.log('info', 'midnight.removed', `Midnight Protocol удалён с ноды «${server.name}»`, { kind: 'server', id: serverId });
  }

  function presentRow(row, host) {
    const installed = row.mp_server_id !== null && row.mp_server_id !== undefined;
    const webPort = row.web_port ?? DEFAULT_WEB_PORT;
    const caddyInst = readCaddyInstance(row.id);
    const caddyRoute = installed ? readCaddyRouteForMidnight(row.id, webPort, row.https_domain || '') : null;
    const usingCaddyManager = installed && row.https_mode === 'caddy' && Boolean(caddyInst) && Boolean(caddyRoute);
    const instance = {
      web_port: webPort,
      web_bind_local: row.web_bind_local === null || row.web_bind_local === undefined ? true : Boolean(row.web_bind_local),
      https_enabled: usingCaddyManager ? true : Boolean(row.https_enabled),
      https_domain: usingCaddyManager ? caddyRoute.domain : (row.https_domain || ''),
      https_port: usingCaddyManager ? (Number(caddyInst.https_port) || 443) : (row.https_port ?? 443),
      https_mode: usingCaddyManager ? 'caddy' : (row.https_mode || 'alpn'),
    };
    return {
      id: row.id,
      name: row.name,
      host: row.host,
      status: row.status,
      installed,
      web_port: instance.web_port,
      https_enabled: instance.https_enabled,
      https_domain: instance.https_domain,
      https_port: instance.https_port,
      https_mode: instance.https_mode,
      caddy_manager_installed: Boolean(caddyInst),
      caddy_manager_https_port: caddyInst ? (Number(caddyInst.https_port) || 443) : null,
      caddy_route_id: caddyRoute?.id ?? null,
      caddy_tls_mode: caddyRoute?.tls_mode ?? null,
      ...(installed ? webAccess({ host, username: row.username, ssh_user: row.ssh_user }, instance) : { web_url: null, web_bind_local: instance.web_bind_local, ssh_tunnel_command: null }),
      require_token: isTokenRequired(row),
      has_token: Boolean(row.access_token_enc),
      cf_token_saved: cfTokenSaved(),
      updated_at: row.mp_updated_at ?? null,
    };
  }

  router.get('/servers', adminHandler(async (_req, res) => {
    const rows = db.prepare(`
      SELECT
        s.*,
        i.server_id AS mp_server_id,
        i.web_port,
        i.access_token_enc,
        i.https_enabled,
        i.https_domain,
        i.https_port,
        i.https_mode,
        i.require_token,
        i.web_bind_local,
        i.updated_at AS mp_updated_at
      FROM servers s
      LEFT JOIN plugin_midnight_instances i ON i.server_id = s.id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();
    res.json({
      servers: rows.map((row) => presentRow(row, row.host)),
      has_vt_api_key: Boolean(readPluginState('vt_api_key')),
    });
  }));

  router.get('/servers/:id/status', adminHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      const result = await runScript(server, 'status', { webPort: saved?.web_port ?? DEFAULT_WEB_PORT, webBindLocal: saved ? Boolean(saved.web_bind_local) : true });
      const parsed = parseStatus(result.stdout, server, saved);
      if (parsed.status !== 'not_installed') {
        writeInstance(id, {
          web_port: parsed.web_port,
          https_enabled: parsed.https_enabled,
          https_domain: parsed.https_domain,
          https_port: parsed.https_port,
          https_mode: parsed.https_mode,
          require_token: parsed.require_token,
          web_bind_local: parsed.web_bind_local,
          ...(parsed.https_enabled && parsed.https_mode === 'dns' ? {} : clearedCertificateFields()),
        });
        parsed.has_token = Boolean(readInstance(id)?.access_token_enc);
      }
      return parsed;
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.get('/servers/:id/credentials', adminHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = loadServer(id);
    const saved = readInstance(id);
    if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
    const requireToken = isTokenRequired(saved);
    const token = requireToken ? decryptToken(saved) : '';
    if (requireToken && !token) throw new HttpError(500, 'Не удалось расшифровать токен доступа Midnight Protocol');
    const access = webAccess(server, saved);
    res.json({
      ...access,
      open_url: access.web_url,
      token: requireToken ? token : '',
      require_token: requireToken,
      web_port: saved.web_port,
      https_enabled: Boolean(saved.https_enabled),
      https_domain: saved.https_domain || '',
      https_port: Number(saved.https_port) || 443,
      https_mode: saved.https_mode || 'alpn',
    });
  }));

  router.post('/vt-api-key', adminHandler(async (req, res) => {
    const raw = typeof req.body?.api_key === 'string' ? req.body.api_key.trim() : '';
    const apply = Boolean(req.body?.apply);
    if (!raw) {
      db.prepare("DELETE FROM plugin_midnight_state WHERE key = 'vt_api_key'").run();
      events.log('info', 'midnight.vt_key_cleared', 'Ключ VirusTotal для Midnight Protocol удалён');
    } else {
      if (raw.length > 256 || /[\r\n]/.test(raw)) {
        throw new HttpError(400, 'Некорректный формат ключа VirusTotal');
      }
      db.prepare(`
        INSERT INTO plugin_midnight_state (key, value_enc, updated_at)
        VALUES ('vt_api_key', ?, datetime('now'))
        ON CONFLICT(key) DO UPDATE SET value_enc = excluded.value_enc, updated_at = datetime('now')
      `).run(encryptSecret(raw));
      events.log('info', 'midnight.vt_key_saved', 'Сохранён ключ VirusTotal для Midnight Protocol');
    }

    const hasKey = Boolean(raw);
    if (!apply) {
      return res.json({ ok: true, has_vt_api_key: hasKey });
    }

    const installedRows = db.prepare(`
      SELECT s.id, s.name
      FROM plugin_midnight_instances i
      JOIN servers s ON s.id = i.server_id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();

    let applied = 0;
    const failed = [];
    for (const row of installedRows) {
      try {
        await runForServer(row.id, async (server) => {
          const saved = readInstance(row.id);
          if (!saved) return;
          const requireToken = isTokenRequired(saved);
          const token = effectiveToken(row.id, saved, requireToken);
          const result = await runScript(server, 'set_auth', {
            webPort: saved.web_port,
            token,
            requireToken,
            webBindLocal: Boolean(saved.web_bind_local),
          });
          if (!result.stdout.includes('---DEMENTIA_MIDNIGHT_AUTH_UPDATED---')) {
            throw new HttpError(502, 'Скрипт не подтвердил применение ключа VirusTotal');
          }
        });
        applied += 1;
      } catch (err) {
        failed.push({
          server_id: row.id,
          name: row.name,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    if (installedRows.length > 0) live.notify(['servers']);
    res.json({ ok: true, has_vt_api_key: hasKey, applied, total: installedRows.length, failed });
  }));

  router.post('/servers/:id', adminHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const requestedPort = parseWebPort(req.body?.web_port, DEFAULT_WEB_PORT);
    if (!requestedPort) {
      throw new HttpError(400, 'Порт веб-интерфейса должен быть числом от 1024 до 65535 (кроме 3000)');
    }
    if (req.body?.require_token !== undefined && typeof req.body.require_token !== 'boolean') {
      throw new HttpError(400, 'Параметр require_token должен быть булевым значением');
    }
    const outcome = await runForServer(id, async (server) => {
      const existing = readInstance(id);
      const targetPort = existing?.web_port ?? requestedPort;
      if (!existing) {
        assertPortsFree(server, [targetPort], 'Midnight Protocol');
      }
      const requireToken = req.body?.require_token !== undefined
        ? req.body.require_token
        : (existing ? isTokenRequired(existing) : true);
      const webBindLocal = req.body?.web_bind_local !== undefined
        ? Boolean(req.body.web_bind_local)
        : (existing ? Boolean(existing.web_bind_local) : true);
      const token = ensureToken(id);
      const result = await runScript(server, 'install', {
        webPort: targetPort,
        token: requireToken ? token : '',
        requireToken,
        webBindLocal,
      });
      const values = parseBlock(result.stdout, INSTALL_START, INSTALL_END);
      if (!values) throw new HttpError(502, 'Скрипт не подтвердил успешную установку Midnight Protocol');
      const finalPort = parseWebPort(values.get('web_port'), targetPort) ?? targetPort;
      writeInstance(id, {
        web_port: finalPort,
        https_enabled: false,
        https_domain: '',
        require_token: requireToken,
        web_bind_local: webBindLocal,
        ...clearedCertificateFields(),
      });
      cleanupLegacyDbRow(id);
      events.log('info', 'midnight.installed', `Midnight Protocol установлен на ноде «${server.name}» (веб-порт ${finalPort}${requireToken ? '' : ', открытый доступ без токена'})`, {
        kind: 'server',
        id,
      });
      try {
        const statusResult = await runScript(server, 'status', { webPort: finalPort, webBindLocal });
        const parsed = parseStatus(statusResult.stdout, server, readInstance(id));
        parsed.has_token = true;
        return parsed;
      } catch (error) {
        if (ctx.agent?.enabled(server)) throw error;
        return {
          status: 'running',
          app_running: true,
          caddy_running: false,
          caddy_state: 'missing',
          healthy: true,
          web_port: finalPort,
          https_enabled: false,
          https_domain: '',
          ...webAccess(server, { web_port: finalPort, web_bind_local: webBindLocal, https_enabled: false }),
          require_token: requireToken,
          has_token: true,
        };
      }
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.post('/servers/:id/auth', adminHandler(async (req, res) => {
    const id = parseId(req.params.id);
    if (typeof req.body?.require_token !== 'boolean') {
      throw new HttpError(400, 'Укажите require_token (true — вход по токену, false — открытый доступ без токена)');
    }
    const requireToken = req.body.require_token;
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
      const token = effectiveToken(id, saved, requireToken);
      const result = await runScript(server, 'set_auth', {
        webPort: saved.web_port,
        token,
        requireToken,
        webBindLocal: Boolean(saved.web_bind_local),
      });
      if (!result.stdout.includes('---DEMENTIA_MIDNIGHT_AUTH_UPDATED---')) {
        throw new HttpError(502, 'Скрипт не подтвердил смену режима доступа Midnight Protocol');
      }
      writeInstance(id, { require_token: requireToken });
      events.log(
        'info',
        'midnight.auth_changed',
        requireToken
          ? `Доступ к Midnight Protocol на ноде «${server.name}» ограничен по токену`
          : `Для Midnight Protocol на ноде «${server.name}» включён открытый доступ без токена`,
        { kind: 'server', id },
      );
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port, webBindLocal: Boolean(saved.web_bind_local) });
      return parseStatus(statusResult.stdout, server, readInstance(id));
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.post('/servers/:id/restart', adminHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
      const requireToken = isTokenRequired(saved);
      const token = effectiveToken(id, saved, requireToken);
      const result = await runScript(server, 'restart', {
        webPort: saved.web_port,
        token,
        requireToken,
        webBindLocal: Boolean(saved.web_bind_local),
      });
      if (!result.stdout.includes('---DEMENTIA_MIDNIGHT_RESTARTED---')) {
        throw new HttpError(502, 'Скрипт не подтвердил перезапуск Midnight Protocol');
      }
      events.log('info', 'midnight.restarted', `Midnight Protocol перезапущен на ноде «${server.name}»`, { kind: 'server', id });
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port, webBindLocal: Boolean(saved.web_bind_local) });
      return parseStatus(statusResult.stdout, server, readInstance(id));
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/update', adminHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
      const requireToken = isTokenRequired(saved);
      const token = effectiveToken(id, saved, requireToken);
      const result = await runScript(server, 'update', {
        webPort: saved.web_port,
        token,
        requireToken,
        webBindLocal: Boolean(saved.web_bind_local),
        domain: saved.https_domain || '',
      });
      if (!result.stdout.includes('---DEMENTIA_MIDNIGHT_UPDATED---')) {
        throw new HttpError(502, 'Скрипт не подтвердил обновление Midnight Protocol');
      }
      events.log('info', 'midnight.updated', `Образ Midnight Protocol обновлён на ноде «${server.name}»`, { kind: 'server', id });
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port, webBindLocal: Boolean(saved.web_bind_local) });
      const parsed = parseStatus(statusResult.stdout, server, readInstance(id));
      writeInstance(id, {
        web_port: parsed.web_port,
        https_enabled: parsed.https_enabled,
        https_domain: parsed.https_domain,
        https_port: parsed.https_port,
        https_mode: parsed.https_mode,
        require_token: parsed.require_token,
        web_bind_local: parsed.web_bind_local,
        ...(parsed.https_enabled && parsed.https_mode === 'dns' ? {} : clearedCertificateFields()),
      });
      return parsed;
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.post('/servers/:id/dns-check', adminHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = loadServer(id);
    const domain = String(req.body?.domain ?? '').trim().toLowerCase();
    if (!DOMAIN_RE.test(domain)) {
      throw new HttpError(400, 'Укажите корректный домен (например, midnight.example.com)');
    }
    const report = { domain, expected_ip: server.host, resolved_ips: [], match: false, error: null };
    try {
      report.resolved_ips = await dns.resolve4(domain);
      report.match = report.resolved_ips.includes(server.host);
    } catch (error) {
      report.error = error?.code === 'ENOTFOUND' || error?.code === 'ENODATA'
        ? 'A-запись для домена не найдена'
        : `Ошибка DNS-запроса: ${error?.code || error?.message || 'неизвестная'}`;
    }
    res.json(report);
  }));

  router.post('/servers/:id/https', adminHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const domain = String(req.body?.domain ?? '').trim().toLowerCase();
    if (!DOMAIN_RE.test(domain)) {
      throw new HttpError(400, 'Укажите корректный домен (например, midnight.example.com)');
    }
    const rawMode = req.body?.mode;
    if (rawMode !== undefined && rawMode !== 'dns' && rawMode !== 'alpn' && rawMode !== 'caddy') {
      throw new HttpError(400, 'Режим HTTPS должен быть caddy, dns или alpn');
    }
    const panelCfToken = readPanelCfToken();
    const mode = rawMode || (panelCfToken ? 'dns' : 'alpn');
    if (mode === 'caddy') {
      const outcome = await runForServer(id, async (server) => {
        const saved = readInstance(id);
        if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
        const caddyInst = readCaddyInstance(id);
        if (!caddyInst) {
          throw new HttpError(400, 'Caddy Manager не установлен на этой ноде');
        }
        const caddyRoute = readCaddyRouteForMidnight(id, saved.web_port, domain);
        if (!caddyRoute) {
          throw new HttpError(400, `Маршрут ${domain} → http://127.0.0.1:${saved.web_port} не найден в Caddy Manager`);
        }
        if (saved.https_enabled && saved.https_mode !== 'caddy') {
          const requireToken = isTokenRequired(saved);
          const token = effectiveToken(id, saved, requireToken);
          await runScript(server, 'disable_https', {
            webPort: saved.web_port,
            token,
            requireToken,
            webBindLocal: true,
          });
        }
        const finalPort = Number(caddyInst.https_port) || 443;
        writeInstance(id, {
          https_enabled: true,
          https_domain: caddyRoute.domain,
          https_port: finalPort,
          https_mode: 'caddy',
          ...clearedCertificateFields(),
        });
        events.log('info', 'midnight.https_on', `Midnight Protocol на ноде «${server.name}» подключён к HTTPS через Caddy Manager (${caddyRoute.domain}:${finalPort})`, {
          kind: 'server',
          id,
        });
        const statusResult = await runScript(server, 'status', { webPort: saved.web_port, webBindLocal: Boolean(saved.web_bind_local) });
        return parseStatus(statusResult.stdout, server, readInstance(id));
      });
      live.notify(['servers']);
      res.json(outcome);
      return;
    }
    let cfToken = '';
    let acmeEmail = null;
    let usesPanelCfToken = false;
    if (mode === 'dns') {
      const bodyToken = String(req.body?.cf_token ?? '').trim();
      cfToken = bodyToken || panelCfToken || '';
      usesPanelCfToken = !bodyToken && Boolean(panelCfToken);
      if (!cfToken) {
        throw new HttpError(400, 'Укажите API-токен Cloudflare (Zone:DNS:Edit, Zone:Read) или сохраните его в настройках панели');
      }
      if (!/^[A-Za-z0-9_-]{20,100}$/.test(cfToken)) {
        throw new HttpError(400, 'Токен Cloudflare имеет некорректный формат. Убедитесь, что это API Token (Zone:DNS:Edit, Zone:Read), а не Global API Key или Secret Key Cloudflare R2');
      }
      acmeEmail = normalizeAcmeEmail(req.body?.email) || readPanelAcmeEmail();
    }
    let httpsPort = 'auto';
    if (mode === 'alpn') {
      httpsPort = '443';
    } else if (req.body?.https_port !== undefined && req.body?.https_port !== null && req.body?.https_port !== '' && req.body?.https_port !== 'auto') {
      const num = Number(req.body.https_port);
      if (!Number.isInteger(num) || num < 1 || num > 65535) {
        throw new HttpError(400, 'HTTPS-порт должен быть числом от 1 до 65535 или auto');
      }
      httpsPort = String(num);
    }
    assertManualAcmeCooldown(id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
      if (mode === 'alpn') {
        assertPortsFree(server, [443], 'для HTTPS (TLS-ALPN-01)');
      } else if (httpsPort !== 'auto') {
        assertPortsFree(server, [Number(httpsPort)], 'для HTTPS');
      }
      const excludePorts = excludedPortsFor(server);
      beginManualAcmeAttempt(id);
      let finalPort;
      if (mode === 'dns') {
        const deployed = await issueAndDeployDnsCertificate(server, id, saved, {
          domain,
          cfToken,
          email: acmeEmail,
          httpsPort,
          excludePorts,
          persistCfToken: !usesPanelCfToken,
        });
        finalPort = deployed.finalPort;
      } else {
        const requireToken = isTokenRequired(saved);
        const token = effectiveToken(id, saved, requireToken);
        const result = await runScript(server, 'enable_https', {
          webPort: saved.web_port,
          token,
          requireToken,
          webBindLocal: Boolean(saved.web_bind_local),
          domain,
          httpsMode: mode,
          httpsPort,
          excludePorts,
        });
        const values = parseBlock(result.stdout, HTTPS_ON_START, HTTPS_ON_END);
        if (!values) throw new HttpError(502, 'Скрипт не подтвердил переход Midnight Protocol на HTTPS');
        finalPort = Number(values.get('https_port')) || 443;
        writeInstance(id, {
          https_enabled: true,
          https_domain: domain,
          https_port: finalPort,
          https_mode: 'alpn',
          ...clearedCertificateFields(),
        });
      }
      events.log('info', 'midnight.https_on', `Midnight Protocol на ноде «${server.name}» переведён на HTTPS (${domain}:${finalPort}, режим ${mode})`, {
        kind: 'server',
        id,
      });
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port, webBindLocal: Boolean(saved.web_bind_local) });
      return parseStatus(statusResult.stdout, server, readInstance(id));
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.delete('/servers/:id/https', adminHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
      if (!saved.https_enabled) throw new HttpError(400, 'HTTPS не включён для этой ноды');
      if (saved.https_mode === 'caddy') {
        writeInstance(id, { https_enabled: false, https_domain: '', https_mode: 'alpn', https_port: 443, ...clearedCertificateFields() });
        events.log('info', 'midnight.https_off', `Midnight Protocol на ноде «${server.name}» отключён от HTTPS через Caddy Manager`, {
          kind: 'server',
          id,
        });
        const statusResult = await runScript(server, 'status', { webPort: saved.web_port, webBindLocal: Boolean(saved.web_bind_local) });
        return parseStatus(statusResult.stdout, server, readInstance(id));
      }
      assertPortsFree(server, [saved.web_port], 'Midnight Protocol');
      const requireToken = isTokenRequired(saved);
      const token = effectiveToken(id, saved, requireToken);
      const result = await runScript(server, 'disable_https', { webPort: saved.web_port, token, requireToken, webBindLocal: Boolean(saved.web_bind_local) });
      if (!result.stdout.includes('---DEMENTIA_MIDNIGHT_HTTPS_OFF---')) {
        throw new HttpError(502, 'Скрипт не подтвердил возврат Midnight Protocol на HTTP');
      }
      writeInstance(id, { https_enabled: false, https_domain: '', ...clearedCertificateFields() });
      events.log('info', 'midnight.https_off', `Midnight Protocol на ноде «${server.name}» возвращён на HTTP (порт ${saved.web_port})`, {
        kind: 'server',
        id,
      });
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port, webBindLocal: Boolean(saved.web_bind_local) });
      return parseStatus(statusResult.stdout, server, readInstance(id));
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.delete('/servers/:id', adminHandler(async (req, res) => {
    const id = parseId(req.params.id);
    await runForServer(id, async (server) => {
      await removeMidnight(id, server);
    });
    live.notify(['servers']);
    res.json({ success: true });
  }));

  if (typeof ctx.scheduleInterval === 'function') {
    ctx.scheduleInterval(() => renewDnsCertificates(), RENEW_INTERVAL_MS);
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
          await removeMidnight(serverId, fresh);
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
      if (row.https_mode === 'caddy') return [row.web_port];
      return row.https_enabled ? [Number(row.https_port) || 443] : [row.web_port];
    });
  }

  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT s.id AS serverId, s.name AS name
      FROM plugin_midnight_instances i
      JOIN servers s ON s.id = i.server_id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  ctx.registerAgentServices?.((serverId) => {
    const row = readInstance(serverId);
    return row ? ['dementia-midnight-protocol', ...(row.https_enabled && row.https_mode !== 'caddy' ? ['dementia-midnight-caddy'] : [])] : [];
  });

  ctx.registerLocalEndpoints?.(serverId => {
    const row = readInstance(serverId);
    return row ? [{ id: 'midnight-protocol', name: 'Midnight Protocol', port: row.web_port }] : [];
  });

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => {
      const serverId = Number(server?.id);
      return Number.isInteger(serverId) && serverId > 0 && readInstance(serverId) ? ['Midnight Protocol'] : [];
    });
  }

  if (typeof ctx.registerDashboardWidget === 'function') {
    ctx.registerDashboardWidget({
      id: 'midnight-instances',
      title: 'Midnight Protocol',
      load: async () => {
        const rows = db.prepare(`
          SELECT i.https_enabled, i.cert_expires_at
          FROM plugin_midnight_instances i
          JOIN servers s ON s.id = i.server_id
          WHERE s.remote_panel_id IS NULL
        `).all();
        const total = rows.length;
        if (total === 0) return { value: '0', detail: 'не развёрнут', tone: 'info' };
        const nowMs = Date.now();
        const soonMs = 14 * 86400 * 1000;
        let httpsCount = 0;
        let expiring = 0;
        for (const r of rows) {
          if (r.https_enabled) httpsCount += 1;
          if (r.cert_expires_at) {
            const expMs = Date.parse(String(r.cert_expires_at));
            if (Number.isFinite(expMs) && expMs - nowMs <= soonMs) expiring += 1;
          }
        }
        if (expiring > 0) {
          return { value: String(total), detail: `истекает сертификат: ${expiring}`, tone: 'warn' };
        }
        return {
          value: String(total),
          detail: httpsCount > 0 ? `инстансов · HTTPS: ${httpsCount}` : 'инстансов активно',
          tone: 'ok',
        };
      },
    });
  }
}

// Used by scripts/build-sirena-midnight.mjs at release time.
export { DEPLOY_SCRIPT };
