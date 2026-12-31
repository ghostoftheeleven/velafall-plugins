import { nodeScript } from '../../scripts/lib/deployments.mjs';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { isIP } from 'node:net';

/**
 * Stalwart Mail — самодостаточный серверный ESM-модуль плагина для Velafall Panel Runtime v2.
 * Монтируется на /api/p/stalwart-mail и управляет корпоративным почтовым сервером
 * Stalwart Mail Server (+ опционально веб-почтой SnappyMail) на локальных нодах через агент или SSH.
 */

const MAIL_PORTS = [25, 143, 465, 587, 993, 4190];
const HTTPS_PORT = 443;
const LOCAL_HTTPS_PORT = 8443;
const DEFAULT_ADMIN_PORT = 8085;
const DEFAULT_WEBMAIL_PORT = 8086;
const MIN_PORT = 1024;
const MAX_PORT = 65535;
const STATUS_START = '---DEMENTIA_STALWART_STATUS---';
const STATUS_END = '---END_DEMENTIA_STALWART_STATUS---';
const INSTALL_START = '---DEMENTIA_STALWART_OK---';
const INSTALL_END = '---END_DEMENTIA_STALWART_OK---';
const PORT25_START = '---DEMENTIA_STALWART_PORT25---';
const PORT25_END = '---END_DEMENTIA_STALWART_PORT25---';
const CADDY_CERT_START = '---DEMENTIA_STALWART_CADDY_CERT---';
const CADDY_CERT_END = '---END_DEMENTIA_STALWART_CADDY_CERT---';
const CERT_SYNC_INTERVAL_MS = 6 * 60 * 60 * 1000;

const DEPLOY_SCRIPT = nodeScript(import.meta.url, 'deploy.sh');

function formatEndpointHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

function parsePort(raw, fallback) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const num = Number(raw);
  if (!Number.isInteger(num) || num < MIN_PORT || num > MAX_PORT) return null;
  return num;
}

function normalizeDomain(raw) {
  const value = String(raw ?? '').trim().toLowerCase().replace(/\.+$/, '');
  if (!value || value.length > 253 || !value.includes('.')) return null;
  if (!value.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null;
  return value;
}

function buildDnsRecords(domain, mailHost, serverHost) {
  if (!domain) return [];
  const host = mailHost || `mail.${domain}`;
  const isV4 = isIP(serverHost) === 4;
  const isV6 = isIP(serverHost) === 6;
  const records = [];
  if (isV4 || isV6) {
    records.push({
      type: isV6 ? 'AAAA' : 'A',
      name: host,
      value: serverHost,
      note: 'Адрес почтового сервера',
    });
  }
  records.push(
    {
      type: 'MX',
      name: domain,
      value: `10 ${host}`,
      note: 'Приём входящей почты для домена',
    },
    ...['autoconfig', 'autodiscover', 'mta-sts', 'ua-auto-config'].map((sub) => ({
      type: 'CNAME',
      name: `${sub}.${domain}`,
      value: host,
      note: 'Служебное имя из сертификата: без него заказ сертификата Let’s Encrypt не пройдёт, а авто-настройка клиентов не заработает',
    })),
    {
      type: 'TXT',
      name: domain,
      value: `v=spf1 mx a:${host} ~all`,
      note: 'SPF: разрешает отправку писем с этого сервера',
    },
    {
      type: 'TXT',
      name: `_dmarc.${domain}`,
      value: `v=DMARC1; p=quarantine; rua=mailto:postmaster@${domain}`,
      note: 'DMARC: политика проверки подлинности писем',
    },
  );
  if (isV4 || isV6) {
    records.push({
      type: 'PTR',
      name: serverHost,
      value: host,
      note: 'Обратная DNS-запись (rDNS) — настраивается в панели VPS-провайдера',
    });
  }
  return records;
}

function normalizeDkimText(value) {
  return String(value || '').replace(/\s+/g, '').toLowerCase();
}

function dkimPublicKey(value) {
  const match = String(value || '').match(/(?:^|;)\s*p=([^;\s]+)/i);
  return match ? match[1] : '';
}

async function checkDomainDns(domain, mailHost, serverHost, dkimRecords = []) {
  const host = mailHost || `mail.${domain}`;
  const result = {
    domain,
    mail_host: host,
    a: { ok: false, values: [] },
    mx: { ok: false, values: [] },
    spf: { ok: false, values: [] },
    dmarc: { ok: false, values: [] },
    dkim: { ok: false, values: [], records: dkimRecords },
    ptr: { ok: false, values: [] },
  };

  try {
    const addrs = isIP(serverHost) === 6 ? await dns.resolve6(host) : await dns.resolve4(host);
    result.a.values = addrs;
    result.a.ok = isIP(serverHost) !== 0 ? addrs.includes(serverHost) : addrs.length > 0;
  } catch {
  }

  try {
    const mx = await dns.resolveMx(domain);
    result.mx.values = mx.map((item) => `${item.priority} ${item.exchange}`);
    result.mx.ok = mx.some((item) => item.exchange.toLowerCase().replace(/\.$/, '') === host);
  } catch {
  }

  try {
    const txts = (await dns.resolveTxt(domain)).map((parts) => parts.join(''));
    const spf = txts.filter((line) => line.toLowerCase().startsWith('v=spf1'));
    result.spf.values = spf;
    result.spf.ok = spf.length > 0;
  } catch {
  }

  try {
    const txts = (await dns.resolveTxt(`_dmarc.${domain}`)).map((parts) => parts.join(''));
    const dmarc = txts.filter((line) => line.toLowerCase().startsWith('v=dmarc1'));
    result.dmarc.values = dmarc;
    result.dmarc.ok = dmarc.length > 0;
  } catch {
  }

  for (const record of dkimRecords) {
    const name = String(record?.name || '').replace(/\.+$/, '');
    if (!name) continue;
    try {
      const txts = (await dns.resolveTxt(name)).map((parts) => parts.join(''));
      const expectedKey = dkimPublicKey(record.value);
      const matches = txts.filter((line) => {
        if (!line.toLowerCase().startsWith('v=dkim1')) return false;
        return expectedKey ? dkimPublicKey(line) === expectedKey : normalizeDkimText(line) === normalizeDkimText(record.value);
      });
      record.public_values = txts.filter((line) => line.toLowerCase().startsWith('v=dkim1'));
      record.public_ok = matches.length > 0;
      result.dkim.values.push(...record.public_values);
    } catch {
      record.public_values = [];
      record.public_ok = false;
    }
  }
  result.dkim.ok = dkimRecords.length > 0 && dkimRecords.every((record) => record.public_ok === true);

  if (isIP(serverHost) !== 0) {
    try {
      const ptrs = await dns.reverse(serverHost);
      result.ptr.values = ptrs;
      result.ptr.ok = ptrs.some((item) => item.toLowerCase().replace(/\.$/, '') === host);
    } catch {
    }
  }

  return result;
}

// Local build inputs for scripts/build-services.mjs. Only typed data crosses WSS.
export const workerScripts = { DEPLOY_SCRIPT };

export function register(ctx) {
  const { router, db, transaction, asyncHandler, HttpError, parseId, ssh, events, live, encryptSecret, decryptSecret } = ctx;
  const deletingNodes = new Set();

  db.exec(`
    CREATE TABLE IF NOT EXISTS plugin_stalwart_instances (
      server_id INTEGER PRIMARY KEY,
      mail_domain TEXT NOT NULL,
      mail_host TEXT NOT NULL,
      admin_port INTEGER NOT NULL DEFAULT 8085,
      webmail_enabled INTEGER NOT NULL DEFAULT 0,
      webmail_port INTEGER NOT NULL DEFAULT 8086,
      web_bind_local INTEGER NOT NULL DEFAULT 1,
      admin_user TEXT NOT NULL DEFAULT 'admin',
      admin_password_enc TEXT,
      configured INTEGER NOT NULL DEFAULT 0,
      behind_caddy INTEGER NOT NULL DEFAULT 0,
      caddy_cert_id TEXT,
      cert_fingerprint TEXT,
      cert_synced_at TEXT,
      updated_at TEXT
    )
  `);

  try {
    const cols = db.prepare('PRAGMA table_info(plugin_stalwart_instances)').all();
    if (!cols.some((c) => c.name === 'admin_user')) {
      db.exec("ALTER TABLE plugin_stalwart_instances ADD COLUMN admin_user TEXT NOT NULL DEFAULT 'admin'");
    }
    if (!cols.some((c) => c.name === 'configured')) {
      db.exec('ALTER TABLE plugin_stalwart_instances ADD COLUMN configured INTEGER NOT NULL DEFAULT 0');
    }
    if (!cols.some((c) => c.name === 'web_bind_local')) {
      db.exec('ALTER TABLE plugin_stalwart_instances ADD COLUMN web_bind_local INTEGER NOT NULL DEFAULT 0');
    }
    if (!cols.some((c) => c.name === 'behind_caddy')) {
      db.exec('ALTER TABLE plugin_stalwart_instances ADD COLUMN behind_caddy INTEGER NOT NULL DEFAULT 0');
    }
    if (!cols.some((c) => c.name === 'caddy_cert_id')) {
      db.exec('ALTER TABLE plugin_stalwart_instances ADD COLUMN caddy_cert_id TEXT');
    }
    if (!cols.some((c) => c.name === 'cert_fingerprint')) {
      db.exec('ALTER TABLE plugin_stalwart_instances ADD COLUMN cert_fingerprint TEXT');
    }
    if (!cols.some((c) => c.name === 'cert_synced_at')) {
      db.exec('ALTER TABLE plugin_stalwart_instances ADD COLUMN cert_synced_at TEXT');
    }
  } catch {
  }

  const inTransaction = (fn) => (typeof transaction === 'function' ? transaction(fn) : fn());

  function isCaddyInstalledOnServer(serverId) {
    try {
      const tbl = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'plugin_caddy_instances'").get();
      if (!tbl) return false;
      return Boolean(db.prepare('SELECT 1 FROM plugin_caddy_instances WHERE server_id = ?').get(serverId));
    } catch {
      return false;
    }
  }

  function readInstance(serverId) {
    return db.prepare(`
      SELECT server_id, mail_domain, mail_host, admin_port, webmail_enabled, webmail_port, web_bind_local, behind_caddy,
             admin_user, admin_password_enc, configured, caddy_cert_id, cert_fingerprint, cert_synced_at, updated_at
      FROM plugin_stalwart_instances
      WHERE server_id = ?
    `).get(serverId);
  }

  function writeInstance(serverId, { installed, mailDomain, mailHost, adminPort, webmailEnabled, webmailPort, webBindLocal, behindCaddy, adminUser, password, configured, caddyCertId, certFingerprint, certSyncedAt }) {
    let changed = false;
    inTransaction(() => {
      const previous = readInstance(serverId);
      if (!installed) {
        if (previous) {
          db.prepare('DELETE FROM plugin_stalwart_instances WHERE server_id = ?').run(serverId);
          changed = true;
        }
        return;
      }
      const nextDomain = mailDomain ?? previous?.mail_domain ?? '';
      const nextHost = mailHost ?? previous?.mail_host ?? (nextDomain ? `mail.${nextDomain}` : '');
      const nextAdminPort = adminPort ?? previous?.admin_port ?? DEFAULT_ADMIN_PORT;
      const nextWm = webmailEnabled !== undefined ? (webmailEnabled ? 1 : 0) : (previous?.webmail_enabled ?? 0);
      const nextWmPort = webmailPort ?? previous?.webmail_port ?? DEFAULT_WEBMAIL_PORT;
      const nextWebBindLocal = webBindLocal !== undefined ? (webBindLocal ? 1 : 0) : (previous?.web_bind_local ?? 1);
      const nextBehindCaddy = behindCaddy !== undefined ? (behindCaddy ? 1 : 0) : (previous?.behind_caddy ?? 0);
      const nextUser = adminUser || previous?.admin_user || 'admin';
      const nextPassEnc = password ? encryptSecret(password) : (previous?.admin_password_enc ?? null);
      const nextConfigured = configured !== undefined ? (configured ? 1 : 0) : (previous?.configured ?? 0);
      const nextCertId = caddyCertId !== undefined ? caddyCertId : (previous?.caddy_cert_id ?? null);
      const nextCertFp = certFingerprint !== undefined ? certFingerprint : (previous?.cert_fingerprint ?? null);
      const nextCertSyncedAt = certSyncedAt !== undefined ? certSyncedAt : (previous?.cert_synced_at ?? null);

      if (!previous) {
        db.prepare(`
          INSERT INTO plugin_stalwart_instances
            (server_id, mail_domain, mail_host, admin_port, webmail_enabled, webmail_port, web_bind_local, behind_caddy, admin_user, admin_password_enc, configured, caddy_cert_id, cert_fingerprint, cert_synced_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
        `).run(serverId, nextDomain, nextHost, nextAdminPort, nextWm, nextWmPort, nextWebBindLocal, nextBehindCaddy, nextUser, nextPassEnc, nextConfigured, nextCertId, nextCertFp, nextCertSyncedAt);
        changed = true;
      } else if (
        previous.mail_domain !== nextDomain ||
        previous.mail_host !== nextHost ||
        previous.admin_port !== nextAdminPort ||
        previous.webmail_enabled !== nextWm ||
        previous.webmail_port !== nextWmPort ||
        previous.web_bind_local !== nextWebBindLocal ||
        previous.behind_caddy !== nextBehindCaddy ||
        previous.admin_user !== nextUser ||
        previous.admin_password_enc !== nextPassEnc ||
        previous.configured !== nextConfigured ||
        previous.caddy_cert_id !== nextCertId ||
        previous.cert_fingerprint !== nextCertFp ||
        previous.cert_synced_at !== nextCertSyncedAt
      ) {
        db.prepare(`
          UPDATE plugin_stalwart_instances
          SET mail_domain = ?, mail_host = ?, admin_port = ?, webmail_enabled = ?, webmail_port = ?, web_bind_local = ?, behind_caddy = ?, admin_user = ?, admin_password_enc = ?, configured = ?, caddy_cert_id = ?, cert_fingerprint = ?, cert_synced_at = ?, updated_at = datetime('now')
          WHERE server_id = ?
        `).run(nextDomain, nextHost, nextAdminPort, nextWm, nextWmPort, nextWebBindLocal, nextBehindCaddy, nextUser, nextPassEnc, nextConfigured, nextCertId, nextCertFp, nextCertSyncedAt, serverId);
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

  function assertPortsFree(server, adminPort, webmailEnabled, webmailPort, behindCaddy = false) {
    if (typeof ctx.getUsedPorts !== 'function') return;
    const used = ctx.getUsedPorts(server);
    const needed = [...MAIL_PORTS, behindCaddy ? LOCAL_HTTPS_PORT : HTTPS_PORT, adminPort, ...(webmailEnabled ? [webmailPort] : [])];
    const conflicts = needed.filter((port) => used?.has?.(port));
    if (conflicts.length > 0) {
      throw new HttpError(409, `Порты Stalwart Mail на ноде уже заняты другими сервисами: ${conflicts.join(', ')}`);
    }
  }

  async function runScript(server, mode, { adminPort = DEFAULT_ADMIN_PORT, webmail = false, webmailPort = DEFAULT_WEBMAIL_PORT, webBindLocal = false, behindCaddy = false, mailHost = '', update = false } = {}) {
    const operation = update ? 'update' : { status: 'inspect', 'check-port25': 'inspect', restart: 'apply' }[mode] ?? mode;
    let result = ctx.agent ? await ctx.agent.run(server, operation, {
      mode, adminPort, webmail, webmailPort, webBindLocal, behindCaddy, mailHost,
    }) : null;
    if (result === null) {
      const credentials = ssh.getCredentials(server);
      const envParts = [
        `STALWART_MODE=${ssh.shellQuote(mode)}`,
        `STALWART_ADMIN_PORT=${ssh.shellQuote(String(adminPort))}`,
        `STALWART_WEBMAIL=${ssh.shellQuote(webmail ? '1' : '0')}`,
        `STALWART_WEBMAIL_PORT=${ssh.shellQuote(String(webmailPort))}`,
        `STALWART_WEB_BIND_LOCAL=${ssh.shellQuote(webBindLocal ? '1' : '0')}`,
        `STALWART_BEHIND_CADDY=${ssh.shellQuote(behindCaddy ? '1' : '0')}`,
        `STALWART_MAIL_HOST=${ssh.shellQuote(mailHost)}`,
      ];
      const command = `${ssh.sudo(credentials)}env ${envParts.join(' ')} bash -c 'script=$(cat); exec bash -c "$script" stalwart-mail'`;
      try {
        result = await ssh.executeCommand(credentials, command, {
          stdin: DEPLOY_SCRIPT,
          input: DEPLOY_SCRIPT,
          timeoutMs: mode === 'install' ? 20 * 60 * 1000 : 2 * 60 * 1000,
        });
      } catch {
        throw new HttpError(502, `Не удалось подключиться по SSH для операции Stalwart Mail (${mode})`);
      }
    }
    if (result.code !== 0) {
      const detail = result.stderr.trim().slice(0, 350);
      const verb = mode === 'install'
        ? 'установить'
        : mode === 'remove'
          ? 'удалить'
          : mode === 'restart'
            ? 'перезапустить'
            : mode === 'check-port25'
              ? 'проверить порт 25 для'
              : 'проверить';
      throw new HttpError(502, `Не удалось ${verb} Stalwart Mail${detail ? `: ${detail}` : ` (код ${result.code})`}`);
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

  function localHint(server, port) {
    if (ctx.agent?.enabled?.(server)) return `Для удалённого доступа настройте HTTPS через Caddy Manager на 127.0.0.1:${port}.`;
    const user = server.ssh_user || server.username || 'root';
    return `Доступ только локальный. Откройте HTTPS через Caddy Manager или SSH-туннель: ssh -L ${port}:127.0.0.1:${port} ${user}@${server.host}`;
  }

  function buildStatusPayload(server, saved, stalwartState, webmailState, adminPort, webmailEnabled, webmailPort, configured = false, behindCaddyOverride = undefined) {
    const installed = stalwartState !== 'missing';
    const status = !installed
      ? 'not_installed'
      : stalwartState === 'running' && (!webmailEnabled || webmailState === 'running')
        ? 'running'
        : stalwartState === 'stopped' && (!webmailEnabled || webmailState !== 'running')
          ? 'stopped'
          : 'partial';
    const mailDomain = saved?.mail_domain || '';
    const mailHost = saved?.mail_host || (mailDomain ? `mail.${mailDomain}` : server.host);
    const epHost = formatEndpointHost(server.host);
    const webBindLocal = Boolean(saved?.web_bind_local);
    const behindCaddy = behindCaddyOverride !== undefined ? Boolean(behindCaddyOverride) : Boolean(saved?.behind_caddy);
    const setupHint = webBindLocal
      ? localHint(server, adminPort)
      : null;
    const webmailHint = webBindLocal && webmailEnabled
      ? localHint(server, webmailPort)
      : null;
    return {
      status,
      stalwart: stalwartState,
      webmail: webmailState,
      configured: Boolean(configured),
      behind_caddy: behindCaddy,
      caddy_installed: isCaddyInstalledOnServer(server.id),
      cert_synced_at: saved?.cert_synced_at ?? null,
      mail_domain: mailDomain,
      mail_host: mailHost,
      admin_port: adminPort,
      admin_url: mailHost ? `https://${mailHost}/admin` : null,
      web_bind_local: webBindLocal,
      setup_url: webBindLocal ? null : `http://${epHost}:${adminPort}`,
      setup_access_hint: setupHint,
      webmail_enabled: Boolean(webmailEnabled),
      webmail_port: webmailPort,
      webmail_url: webmailEnabled && !webBindLocal ? `http://${epHost}:${webmailPort}` : null,
      webmail_access_hint: webmailHint,
      admin_user: saved?.admin_user || 'admin',
      has_password: Boolean(saved?.admin_password_enc),
      dns_records: buildDnsRecords(mailDomain, mailHost, server.host),
    };
  }

  function parseStatus(output, server, saved) {
    const values = parseBlock(output, STATUS_START, STATUS_END);
    if (!values) throw new HttpError(502, 'Скрипт не вернул состояние Stalwart Mail');
    const st = values.get('stalwart');
    const wm = values.get('webmail');
    if (!['running', 'stopped', 'missing'].includes(st ?? '') || !['running', 'stopped', 'missing'].includes(wm ?? '')) {
      throw new HttpError(502, 'Скрипт вернул некорректное состояние контейнеров Stalwart Mail');
    }
    const adminPort = parsePort(values.get('admin_port'), saved?.admin_port ?? DEFAULT_ADMIN_PORT) ?? DEFAULT_ADMIN_PORT;
    const webmailEnabled = values.get('webmail_enabled') === '1' || wm !== 'missing';
    const webmailPort = parsePort(values.get('webmail_port'), saved?.webmail_port ?? DEFAULT_WEBMAIL_PORT) ?? DEFAULT_WEBMAIL_PORT;
    const behindCaddy = values.has('behind_caddy') ? values.get('behind_caddy') === '1' : Boolean(saved?.behind_caddy);
    const configured = values.get('configured') === '1';
    return buildStatusPayload(server, saved, st, wm, adminPort, webmailEnabled, webmailPort, configured, behindCaddy);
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

  async function removeStalwart(serverId, server) {
    const saved = readInstance(serverId);
    const result = await runScript(server, 'remove', {
      adminPort: saved?.admin_port ?? DEFAULT_ADMIN_PORT,
      webmail: Boolean(saved?.webmail_enabled),
      webmailPort: saved?.webmail_port ?? DEFAULT_WEBMAIL_PORT,
      webBindLocal: Boolean(saved?.web_bind_local),
      behindCaddy: Boolean(saved?.behind_caddy),
    });
    if (!result.stdout.includes('---DEMENTIA_STALWART_REMOVED---')) {
      throw new HttpError(502, 'Скрипт не подтвердил удаление Stalwart Mail');
    }
    const changed = writeInstance(serverId, { installed: false });
    events.log('info', 'stalwart.removed', `Stalwart Mail удалён с ноды «${server.name}»`, { kind: 'server', id: serverId });
    return changed;
  }

  router.get('/servers', asyncHandler(async (_req, res) => {
    const rows = db.prepare(`
      SELECT
        s.id,
        s.name,
        s.host,
        s.status,
        i.server_id AS st_server_id,
        i.mail_domain,
        i.mail_host,
        i.admin_port,
        i.webmail_enabled,
        i.webmail_port,
        i.web_bind_local,
        i.behind_caddy,
        i.admin_user,
        i.admin_password_enc,
        i.configured,
        i.cert_synced_at,
        i.updated_at AS st_updated_at
      FROM servers s
      LEFT JOIN plugin_stalwart_instances i ON i.server_id = s.id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();
    res.json({
      servers: rows.map((row) => {
        const installed = row.st_server_id !== null && row.st_server_id !== undefined;
        const adminPort = row.admin_port ?? DEFAULT_ADMIN_PORT;
        const wmEnabled = Boolean(row.webmail_enabled);
        const wmPort = row.webmail_port ?? DEFAULT_WEBMAIL_PORT;
        const epHost = formatEndpointHost(row.host);
        const mailHost = row.mail_host || '';
        const webBindLocal = Boolean(row.web_bind_local);
        return {
          id: row.id,
          name: row.name,
          host: row.host,
          status: row.status,
          installed,
          configured: Boolean(row.configured),
          behind_caddy: Boolean(row.behind_caddy),
          caddy_installed: isCaddyInstalledOnServer(row.id),
          cert_synced_at: row.cert_synced_at ?? null,
          mail_domain: row.mail_domain || '',
          mail_host: mailHost,
          admin_port: adminPort,
          admin_url: mailHost ? `https://${mailHost}/admin` : null,
          web_bind_local: webBindLocal,
          setup_url: webBindLocal ? null : `http://${epHost}:${adminPort}`,
          setup_access_hint: webBindLocal ? localHint(row, adminPort) : null,
          webmail_enabled: wmEnabled,
          webmail_port: wmPort,
          webmail_url: wmEnabled && !webBindLocal ? `http://${epHost}:${wmPort}` : null,
          webmail_access_hint: wmEnabled && webBindLocal ? localHint(row, wmPort) : null,
          admin_user: row.admin_user || 'admin',
          has_password: Boolean(row.admin_password_enc),
          dns_records: installed ? buildDnsRecords(row.mail_domain, row.mail_host, row.host) : [],
          updated_at: row.st_updated_at ?? null,
        };
      }),
    });
  }));

  router.get('/servers/:id/status', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      const result = await runScript(server, 'status', {
        adminPort: saved?.admin_port ?? DEFAULT_ADMIN_PORT,
        webmail: Boolean(saved?.webmail_enabled),
        webmailPort: saved?.webmail_port ?? DEFAULT_WEBMAIL_PORT,
        webBindLocal: Boolean(saved?.web_bind_local),
        behindCaddy: Boolean(saved?.behind_caddy),
      });
      const parsed = parseStatus(result.stdout, server, saved);
      const changed = writeInstance(id, {
        installed: parsed.status !== 'not_installed',
        mailDomain: saved?.mail_domain || '',
        mailHost: saved?.mail_host || '',
        adminPort: parsed.admin_port,
        webmailEnabled: parsed.webmail_enabled,
        webmailPort: parsed.webmail_port,
        behindCaddy: parsed.behind_caddy,
        configured: parsed.configured,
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
    if (!saved) throw new HttpError(404, 'Stalwart Mail не установлен на этой ноде');
    const webBindLocal = Boolean(saved.web_bind_local);
    res.json({
      admin_url: saved.mail_host ? `https://${saved.mail_host}/admin` : null,
      setup_url: webBindLocal ? null : `http://${formatEndpointHost(server.host)}:${saved.admin_port}`,
      admin_user: saved.admin_user || 'admin',
      has_password: Boolean(saved.admin_password_enc),
      password: null,
    });
  }));

  router.post('/servers/:id/credentials/reveal', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = loadServer(id);
    const saved = readInstance(id);
    if (!saved) throw new HttpError(404, 'Stalwart Mail не установлен на этой ноде');
    if (!saved.admin_password_enc) {
      throw new HttpError(404, 'Пароль администратора Stalwart не сохранён в панели');
    }
    let password = null;
    try {
      password = decryptSecret(saved.admin_password_enc);
    } catch {
      password = null;
    }
    if (!password) throw new HttpError(500, 'Не удалось расшифровать сохранённый пароль администратора Stalwart');
    events?.log?.('warning', 'stalwart.credentials_revealed', `Администратор запросил раскрытие сохранённого пароля Stalwart Mail для ноды «${server.name}»`, { kind: 'server', id });
    res.json({ password });
  }));

  router.put('/servers/:id/credentials', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = loadServer(id);
    const saved = readInstance(id);
    if (!saved) throw new HttpError(404, 'Stalwart Mail не установлен на этой ноде');
    const adminUser = String(req.body?.admin_user ?? '').trim();
    const password = String(req.body?.password ?? '');
    if (!adminUser || adminUser.length > 128) {
      throw new HttpError(400, 'Укажите логин администратора (от 1 до 128 символов)');
    }
    if (!password || password.length > 256) {
      throw new HttpError(400, 'Укажите пароль администратора');
    }
    await runForServer(id, async (lockedServer) => {
      const probe = await stalwartJmap(lockedServer, adminUser, password, [['x:Domain/query', { limit: 1 }, '0']]);
      if (!probe?.methodResponses?.[0]) {
        throw new HttpError(502, 'Management API Stalwart вернул неожиданный ответ при проверке учётных данных');
      }
      const failure = jmapFailure(probe);
      if (failure) {
        throw new HttpError(400, `Учётные данные приняты, но доступа к management API Stalwart нет: ${failure}`);
      }
    });
    writeInstance(id, {
      installed: true,
      adminUser,
      password,
    });
    events.log('info', 'stalwart.credentials_updated', `Обновлены сохранённые учётные данные Stalwart Mail для ноды «${server.name}»`, { kind: 'server', id });
    res.json({
      admin_user: adminUser,
      has_password: true,
    });
  }));

  function authenticatedCurlCommand(curlCommand, { inContainer = false, sudoPrefix = '' } = {}) {
    const script = [
      'umask 077',
      'IFS= read -r AUTH_B64 || exit 98',
      'CFG=$(mktemp 2>/dev/null || echo "/tmp/st-jmap-$$.cfg")',
      'trap \'rm -f "$CFG"\' EXIT',
      'printf \'%s\\n\' "header = \\"Authorization: Basic $AUTH_B64\\"" > "$CFG"',
      curlCommand,
    ].join('\n');
    if (inContainer) {
      return `${sudoPrefix}docker exec -i dementia-stalwart sh -c ${ssh.shellQuote(script)}`;
    }
    return `${sudoPrefix}sh -c ${ssh.shellQuote(script)}`;
  }

  async function stalwartJmap(server, user, password, methodCalls) {
    const auth = Buffer.from(`${user}:${password}`, 'utf8').toString('base64');
    const operation = methodCalls.some(([method]) => method.endsWith('/set')) ? 'apply' : 'inspect';
    let result = ctx.agent ? await ctx.agent.run(server, operation, { mode: 'jmap', auth, methodCalls }) : null;
    if (result === null) {
      const credentials = ssh.getCredentials(server);
      const curlBody = `curl -sSk -m 25 -X POST -H 'Content-Type: application/json' -K "$CFG" --data-binary @- -w '\\n%{http_code}' https://127.0.0.1/jmap/`;
      const command = authenticatedCurlCommand(curlBody, { inContainer: true, sudoPrefix: ssh.sudo(credentials) });
      const requestBody = JSON.stringify({ using: ['urn:ietf:params:jmap:core', 'urn:stalwart:jmap'], methodCalls });
      try {
        result = await ssh.executeCommand(credentials, command, {
          input: `${auth}\n${requestBody}`,
          timeoutMs: 40000,
        });
      } catch {
        throw new HttpError(502, 'Не удалось обратиться к API Stalwart на ноде по SSH');
      }
    }
    if (result.code !== 0) {
      throw new HttpError(502, `Запрос к API Stalwart не выполнен: ${result.stderr.trim().slice(0, 200) || `код ${result.code}`}`);
    }
    const statusMatch = result.stdout.match(/\r?\n([0-9]{3})\s*$/);
    if (!statusMatch) {
      throw new HttpError(502, `API Stalwart вернул неожиданный ответ без HTTP-статуса: ${result.stdout.trim().slice(0, 160)}`);
    }
    const httpStatus = Number(statusMatch[1]);
    const payload = result.stdout.slice(0, statusMatch.index).trim();
    if (httpStatus === 401 || httpStatus === 403) {
      throw new HttpError(400, 'Stalwart отклонил логин или пароль администратора');
    }
    if (httpStatus < 200 || httpStatus >= 300) {
      throw new HttpError(502, `API Stalwart вернул ошибку HTTP ${httpStatus}`);
    }
    let body;
    try {
      body = JSON.parse(payload);
    } catch {
      throw new HttpError(502, `API Stalwart вернул неожиданный ответ: ${payload.slice(0, 160)}`);
    }
    if (body && body.status === 401) {
      throw new HttpError(400, 'Stalwart отклонил логин или пароль администратора');
    }
    return body;
  }

  function jmapFailure(body) {
    const resp = body?.methodResponses?.[0]?.[1];
    if (!resp) return 'пустой ответ API Stalwart';
    for (const key of ['notCreated', 'notUpdated', 'notDestroyed']) {
      const bad = resp[key];
      if (bad) {
        const first = Object.values(bad)[0];
        if (first?.description) return first.description;
      }
    }
    if (resp.type === 'unknownMethod') return 'метод не поддерживается сервером (обновите образ Stalwart)';
    if (resp.type && String(resp.type).includes('error')) return resp.description || String(resp.type);
    return null;
  }

  function apiCredentials(id) {
    const saved = readInstance(id);
    if (!saved) throw new HttpError(404, 'Stalwart Mail не установлен на этой ноде');
    if (!saved.admin_password_enc) {
      throw new HttpError(400, 'Сначала сохраните логин и пароль администратора Stalwart в карточке ноды (карандаш рядом с полем «Вход в веб-админку»)');
    }
    let password = null;
    try {
      password = decryptSecret(saved.admin_password_enc);
    } catch {
      password = null;
    }
    if (!password) throw new HttpError(400, 'Сохранённый пароль администратора не читается — сохраните учётные данные заново');
    return { saved, user: saved.admin_user || 'admin', password };
  }

  async function stalwartHttpApi(server, user, password, path, { method = 'GET', body, adminPort = DEFAULT_ADMIN_PORT, timeoutMs = 40000 } = {}) {
    const auth = Buffer.from(`${user}:${password}`, 'utf8').toString('base64');
    if (method !== 'GET' || body !== undefined) throw new HttpError(500, 'Неверный запрос к API Stalwart');
    let result = ctx.agent ? await ctx.agent.run(server, 'inspect', { mode: 'http', auth, path, adminPort }) : null;
    if (result === null) {
      const credentials = ssh.getCredentials(server);
      const safeMethod = String(method || 'GET').toUpperCase().replace(/[^A-Z]/g, '') || 'GET';
      const url = `http://127.0.0.1:${adminPort}${path}`;
      const curlCommand = [
        'curl -sS -m 30',
        `-X ${ssh.shellQuote(safeMethod)}`,
        `-H ${ssh.shellQuote('Content-Type: application/json')}`,
        '-K "$CFG"',
        body !== undefined ? '--data-binary @-' : '',
        `-w ${ssh.shellQuote('\\n%{http_code}')}`,
        ssh.shellQuote(url),
      ].filter(Boolean).join(' ');
      const command = authenticatedCurlCommand(curlCommand);
      try {
        result = await ssh.executeCommand(credentials, command, {
          input: `${auth}\n${body === undefined ? '' : JSON.stringify(body)}`,
          timeoutMs,
        });
      } catch {
        throw new HttpError(502, 'Не удалось обратиться к локальному management API Stalwart по SSH');
      }
    }
    if (result.code !== 0) {
      throw new HttpError(502, `Запрос к management API Stalwart не выполнен: ${result.stderr.trim().slice(0, 200) || `код ${result.code}`}`);
    }
    const statusMatch = result.stdout.match(/\r?\n([0-9]{3})\s*$/);
    if (!statusMatch) {
      throw new HttpError(502, `Management API Stalwart вернул ответ без HTTP-статуса: ${result.stdout.trim().slice(0, 160)}`);
    }
    const httpStatus = Number(statusMatch[1]);
    const payload = result.stdout.slice(0, statusMatch.index).trim();
    let parsed = null;
    if (payload) {
      try {
        parsed = JSON.parse(payload);
      } catch {
        parsed = null;
      }
    }
    if (httpStatus === 401 || httpStatus === 403) {
      throw new HttpError(400, 'Stalwart отклонил логин или пароль администратора для management API');
    }
    if (httpStatus < 200 || httpStatus >= 300) {
      const detail = parsed?.detail || parsed?.title || parsed?.error || payload.slice(0, 160);
      const error = new HttpError(
        httpStatus === 404 ? 404 : 502,
        `Management API Stalwart вернул ошибку HTTP ${httpStatus}${detail ? `: ${detail}` : ''}`,
      );
      error.httpStatus = httpStatus;
      throw error;
    }
    if (payload && parsed === null) {
      throw new HttpError(502, `Management API Stalwart вернул неожиданный ответ: ${payload.slice(0, 160)}`);
    }
    return parsed;
  }

  function positionalEntries(value) {
    if (Array.isArray(value)) {
      return value.map((item, index) => [String(index), item]).filter(([, item]) => item !== null && item !== undefined);
    }
    if (!value || typeof value !== 'object') return [];
    const weight = (key) => (/^\d+$/.test(key) ? Number(key) : Number.MAX_SAFE_INTEGER);
    return Object.entries(value)
      .filter(([key, item]) => key !== '@type' && item !== null && item !== undefined)
      .sort(([a], [b]) => weight(a) - weight(b) || a.localeCompare(b));
  }

  function nextListPosition(value) {
    const positions = positionalEntries(value)
      .map(([key]) => Number(key))
      .filter((num) => Number.isInteger(num) && num >= 0);
    return positions.length ? Math.max(...positions) + 1 : 0;
  }

  function setValues(value) {
    if (Array.isArray(value)) return value.map((item) => String(item));
    if (!value || typeof value !== 'object') return [];
    return Object.entries(value).filter(([, enabled]) => enabled === true).map(([key]) => key);
  }

  function accountIsAdmin(account) {
    const roles = account?.roles;
    if (roles?.['@type'] === 'Admin') return true;
    if (typeof roles === 'string') return roles.toLowerCase().includes('admin');
    if (Array.isArray(roles)) return roles.some((role) => String(role).toLowerCase().includes('admin'));
    if (roles && typeof roles === 'object') {
      return Object.keys(roles).some((role) => role.toLowerCase().includes('admin') && roles[role] === true);
    }
    return false;
  }

  async function stalwartDomains(server, user, password) {
    const dq = await stalwartJmap(server, user, password, [['x:Domain/query', { limit: 500 }, '0']]);
    const domIds = dq?.methodResponses?.[0]?.[1]?.ids || [];
    if (!domIds.length) return [];
    const dg = await stalwartJmap(server, user, password, [['x:Domain/get', { ids: domIds }, '0']]);
    return dg?.methodResponses?.[0]?.[1]?.list || [];
  }

  async function stalwartDomain(server, user, password, mailDomain) {
    const domains = await stalwartDomains(server, user, password);
    if (!domains.length) throw new HttpError(400, 'В Stalwart нет ни одного домена — сначала завершите мастер настройки');
    const want = String(mailDomain || '').toLowerCase();
    return domains.find((d) => String(d?.name || '').toLowerCase() === want) || domains[0] || null;
  }

  function normalizeDomainObject(domain) {
    return {
      id: domain.id,
      name: domain.name || '',
      aliases: setValues(domain.aliases),
      enabled: domain.enable !== false && domain.isEnabled !== false,
      catch_all: domain.catchAllAddress || null,
      description: domain.description || '',
    };
  }

  async function getMailboxAccount(server, user, password, accountId) {
    const g = await stalwartJmap(server, user, password, [['x:Account/get', { ids: [accountId] }, '0']]);
    const account = g?.methodResponses?.[0]?.[1]?.list?.[0];
    if (!account) throw new HttpError(404, 'Ящик не найден на сервере (возможно, уже удалён)');
    return account;
  }

  async function updateMailboxAccount(server, user, password, accountId, patch, actionName) {
    const u = await stalwartJmap(server, user, password, [['x:Account/set', { update: { [accountId]: patch } }, '0']]);
    const fail = jmapFailure(u);
    if (fail) throw new HttpError(400, `Stalwart не выполнил действие «${actionName}»: ${fail}`);
  }

  function parseAliasInput(raw) {
    if (raw === undefined || raw === null) return [];
    const items = Array.isArray(raw) ? raw : [raw];
    return items.map((item) => String(item ?? '').trim().toLowerCase()).filter(Boolean);
  }

  function splitAliasAddress(raw, fallbackDomain, domainByName) {
    const value = String(raw || '').trim().toLowerCase();
    const at = value.lastIndexOf('@');
    const local = at >= 0 ? value.slice(0, at) : value;
    const domainName = at >= 0 ? value.slice(at + 1) : fallbackDomain;
    if (!/^[a-z0-9][a-z0-9._-]{0,62}$/.test(local)) {
      throw new HttpError(400, `Некорректный алиас «${value}»: локальная часть должна содержать латиницу, цифры и символы . _ -`);
    }
    const domain = domainByName.get(String(domainName || '').toLowerCase());
    if (!domain?.id) {
      throw new HttpError(400, `Домен алиаса «${domainName}» не добавлен в Stalwart`);
    }
    return { local, domainId: domain.id, email: `${local}@${domain.name}` };
  }

  function mailboxAliases(account, domainById) {
    return positionalEntries(account?.aliases).map(([key, alias]) => {
      if (typeof alias === 'string') return { key, email: alias, raw: alias };
      const domain = domainById.get(String(alias?.domainId ?? ''));
      const local = String(alias?.name || '');
      return {
        key,
        email: local && domain?.name ? `${local}@${domain.name}` : local,
        raw: alias,
      };
    }).filter((alias) => alias.email);
  }

  function extractDkimRecords(apiPayload, domainName) {
    const rows = Array.isArray(apiPayload?.data) ? apiPayload.data : Array.isArray(apiPayload) ? apiPayload : [];
    return rows
      .filter((row) => String(row?.type || '').toUpperCase() === 'TXT' && String(row?.name || '').includes('._domainkey.') && String(row?.content || '').toLowerCase().startsWith('v=dkim1'))
      .map((row) => {
        const name = String(row.name || '').replace(/\.+$/, '');
        return {
          type: 'TXT',
          name,
          selector: name.split('._domainkey.')[0] || '',
          value: String(row.content || '').trim(),
          note: `DKIM-подпись домена ${domainName}`,
        };
      });
  }

  function extractDkimRecordsFromZone(zoneFile, domainName) {
    const records = [];
    const lines = String(zoneFile || '').replace(/\r/g, '').split('\n');
    let pending = '';
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith(';') || line.startsWith('$')) continue;
      pending = pending ? `${pending} ${line}` : line;
      const opens = (pending.match(/\(/g) || []).length;
      const closes = (pending.match(/\)/g) || []).length;
      if (opens > closes) continue;
      const logical = pending.replace(/[()]/g, ' ');
      pending = '';
      const match = logical.match(/^(\S*\._domainkey\.\S+)\s+(?:\d+\s+)?IN\s+TXT\s+(.+)$/i);
      if (!match) continue;
      const quoted = [...match[2].matchAll(/"((?:\\.|[^"\\])*)"/g)].map((item) => item[1].replace(/\\(.)/g, '$1')).join('');
      const value = quoted || match[2].trim();
      if (!value.toLowerCase().startsWith('v=dkim1')) continue;
      const name = match[1].replace(/\.+$/, '');
      records.push({
        type: 'TXT',
        name,
        selector: name.split('._domainkey.')[0] || '',
        value,
        note: `DKIM-подпись домена ${domainName}`,
      });
    }
    return records;
  }

  async function dkimRecordsViaJmap(server, user, password, domain) {
    if (!domain?.id) return [];
    let q;
    try {
      q = await stalwartJmap(server, user, password, [['x:DkimSignature/query', { filter: { domainId: domain.id }, limit: 50 }, '0']]);
    } catch {
      q = null;
    }
    let ids = q?.methodResponses?.[0]?.[1]?.ids || [];
    if (!ids.length) {
      try {
        const all = await stalwartJmap(server, user, password, [['x:DkimSignature/query', { limit: 100 }, '0']]);
        ids = all?.methodResponses?.[0]?.[1]?.ids || [];
      } catch {
        ids = [];
      }
    }
    if (!ids.length) return [];
    const g = await stalwartJmap(server, user, password, [['x:DkimSignature/get', { ids }, '0']]);
    const signatures = (g?.methodResponses?.[0]?.[1]?.list || [])
      .filter((sig) => String(sig?.domainId ?? '') === String(domain.id) && String(sig?.['@type'] || '').startsWith('Dkim1') && sig?.selector && sig?.publicKey);
    const active = signatures.filter((sig) => !sig.stage || sig.stage === 'active');
    return (active.length ? active : signatures).map((sig) => {
      const algorithm = String(sig['@type']).includes('Rsa') ? 'rsa' : 'ed25519';
      const name = `${sig.selector}._domainkey.${domain.name}`;
      return {
        type: 'TXT',
        name,
        selector: String(sig.selector),
        value: `v=DKIM1; k=${algorithm}; h=sha256; p=${String(sig.publicKey).trim()}`,
        note: `DKIM-подпись домена ${domain.name}`,
      };
    });
  }

  async function loadDkimRecords(server, saved, user, password) {
    const domainName = saved.mail_domain;
    let apiError = null;
    try {
      const payload = await stalwartHttpApi(
        server,
        user,
        password,
        `/api/dns/records/${encodeURIComponent(domainName)}`,
        { adminPort: saved.admin_port },
      );
      return { records: extractDkimRecords(payload, domainName), source: 'api', api_error: null };
    } catch (error) {
      apiError = error instanceof Error ? error.message : 'локальный management API недоступен';
    }

    const domain = await stalwartDomain(server, user, password, domainName);
    try {
      let zoneFile = domain?.dnsZoneFile || '';
      if (!zoneFile && domain?.id) {
        const dg = await stalwartJmap(server, user, password, [['x:Domain/get', { ids: [domain.id], properties: ['dnsZoneFile'] }, '0']]);
        zoneFile = dg?.methodResponses?.[0]?.[1]?.list?.[0]?.dnsZoneFile || '';
      }
      const zoneRecords = extractDkimRecordsFromZone(zoneFile, domainName);
      if (zoneRecords.length) return { records: zoneRecords, source: 'jmap-zone', api_error: apiError };
      const records = await dkimRecordsViaJmap(server, user, password, domain);
      return { records, source: 'jmap', api_error: apiError };
    } catch (error) {
      const detail = error instanceof Error ? error.message : 'ошибка JMAP API';
      throw new HttpError(502, `Не удалось получить DKIM-записи Stalwart: ${apiError}; резервный способ: ${detail}`);
    }
  }

  function recipientStatusInfo(status) {
    if (typeof status === 'string') return { code: status, detail: '' };
    if (!status || typeof status !== 'object') return { code: 'unknown', detail: '' };
    if (status['@type']) {
      const type = String(status['@type']);
      const code = type === 'Scheduled' ? 'scheduled'
        : type === 'Completed' ? 'completed'
          : type === 'TemporaryFailure' ? 'temp_fail'
            : type === 'PermanentFailure' ? 'perm_fail'
              : type;
      return {
        code,
        detail: status.errorMessage || status.responseMessage || status.errorType || '',
      };
    }
    const key = Object.keys(status)[0] || 'unknown';
    const nested = status[key];
    return {
      code: key,
      detail: typeof nested === 'string' ? nested : nested?.errorMessage || nested?.responseMessage || nested?.message || '',
    };
  }

  function normalizeQueueItems(payload) {
    const container = payload?.data && typeof payload.data === 'object' ? payload.data : payload;
    const rawItems = Array.isArray(container?.items) ? container.items : Array.isArray(container) ? container : [];
    const messages = rawItems.map((item) => {
      const rawRecipients = Array.isArray(item?.recipients)
        ? item.recipients.map((recipient) => [recipient?.address, recipient])
        : positionalEntries(item?.recipients);
      const recipients = rawRecipients.map(([address, recipient]) => {
        const status = recipientStatusInfo(recipient?.status);
        return {
          address: recipient?.address || address || '',
          queue: recipient?.queue || recipient?.queueName || '',
          status: status.code,
          status_detail: status.detail,
          retry_count: recipient?.retry_num ?? recipient?.retryCount ?? 0,
          next_retry: recipient?.next_retry || recipient?.retryDue || null,
          next_notify: recipient?.next_notify || recipient?.notifyDue || null,
        };
      }).filter((recipient) => recipient.address);
      return {
        id: String(item?.id ?? ''),
        from: item?.return_path || item?.returnPath || '',
        recipients,
        created_at: item?.created || item?.createdAt || null,
        size: item?.size ?? null,
      };
    }).filter((item) => item.id);
    const statuses = {};
    for (const message of messages) {
      for (const recipient of message.recipients) {
        statuses[recipient.status] = (statuses[recipient.status] || 0) + 1;
      }
    }
    return {
      total: container?.total ?? messages.length,
      count: messages.length,
      statuses,
      messages: messages.slice(0, 100),
    };
  }

  async function loadQueue(server, saved, user, password) {
    let apiError = null;
    try {
      const payload = await stalwartHttpApi(server, user, password, '/api/queue/messages?limit=100&page=1&values=1', { adminPort: saved.admin_port });
      return { ...normalizeQueueItems(payload), source: 'api' };
    } catch (error) {
      apiError = error instanceof Error ? error.message : 'локальный management API недоступен';
    }

    try {
      const q = await stalwartJmap(server, user, password, [['x:QueuedMessage/query', { limit: 100 }, '0']]);
      const ids = q?.methodResponses?.[0]?.[1]?.ids || [];
      if (!ids.length) return { total: 0, count: 0, statuses: {}, messages: [], source: 'jmap' };
      const g = await stalwartJmap(server, user, password, [['x:QueuedMessage/get', { ids }, '0']]);
      const items = g?.methodResponses?.[0]?.[1]?.list || [];
      return { ...normalizeQueueItems({ items, total: q?.methodResponses?.[0]?.[1]?.total ?? items.length }), source: 'jmap' };
    } catch (error) {
      const detail = error instanceof Error ? error.message : 'ошибка JMAP API';
      throw new HttpError(502, `Не удалось получить очередь писем Stalwart: ${apiError}; резервный способ: ${detail}`);
    }
  }

  function normalizeS3Endpoint(raw) {
    let value = String(raw ?? '').trim();
    if (!value) throw new HttpError(400, 'Укажите endpoint S3-хранилища');
    if (!/^https?:\/\//i.test(value)) value = `https://${value}`;
    let url;
    try {
      url = new URL(value);
    } catch {
      throw new HttpError(400, 'Некорректный endpoint S3-хранилища');
    }
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
      throw new HttpError(400, 'Endpoint S3 должен быть HTTP/HTTPS-адресом без логина, query и fragment');
    }
    return `${url.origin}${url.pathname}`.replace(/\/+$/, '');
  }


  router.get('/servers/:id/mailboxes', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const { user, password } = apiCredentials(id);
      const q = await stalwartJmap(server, user, password, [['x:Account/query', { limit: 500 }, '0']]);
      const ids = q?.methodResponses?.[0]?.[1]?.ids || [];
      if (!ids.length) return { mailboxes: [] };
      const g = await stalwartJmap(server, user, password, [['x:Account/get', { ids }, '0']]);
      const list = g?.methodResponses?.[0]?.[1]?.list || [];
      const domains = await stalwartDomains(server, user, password);
      const domainById = new Map(domains.map((domain) => [String(domain.id), domain]));
      return {
        mailboxes: list
          .filter((a) => a && a['@type'] === 'User')
          .map((a) => ({
            id: a.id,
            name: a.name || '',
            email: a.emailAddress || '',
            description: a.description || '',
            quota_bytes: a.quotas?.maxDiskQuota ?? null,
            used_bytes: a.usedDiskQuota ?? null,
            aliases: mailboxAliases(a, domainById).map((alias) => alias.email),
            is_admin: accountIsAdmin(a),
          })),
      };
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/mailboxes', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const rawName = String(req.body?.name ?? '').trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{0,62}$/.test(rawName)) {
      throw new HttpError(400, 'Логин ящика: латиница, цифры и символы . _ - (1–63 символа, начинается с буквы или цифры)');
    }
    const boxPassword = String(req.body?.password ?? '');
    if (boxPassword.length < 8 || boxPassword.length > 128) {
      throw new HttpError(400, 'Пароль ящика — от 8 до 128 символов');
    }
    const description = String(req.body?.description ?? '').trim().slice(0, 200);
    const quotaMb = Number(req.body?.quota_mb);
    const quotaBytes = Number.isFinite(quotaMb) && quotaMb > 0 ? Math.min(Math.round(quotaMb), 1048576) * 1048576 : null;
    const outcome = await runForServer(id, async (server) => {
      const { saved, user, password } = apiCredentials(id);
      const domain = await stalwartDomain(server, user, password, saved.mail_domain);
      if (!domain?.id) throw new HttpError(502, 'Не удалось определить почтовый домен на сервере');
      const createArgs = {
        '@type': 'User',
        name: rawName,
        domainId: domain.id,
        credentials: { 0: { '@type': 'Password', secret: boxPassword } },
      };
      if (description) createArgs.description = description;
      if (quotaBytes) createArgs.quotas = { maxDiskQuota: quotaBytes };
      const c = await stalwartJmap(server, user, password, [['x:Account/set', { create: { u1: createArgs } }, '0']]);
      const fail = jmapFailure(c);
      if (fail) throw new HttpError(400, `Stalwart не создал ящик: ${fail}`);
      const newId = c?.methodResponses?.[0]?.[1]?.created?.u1?.id;
      if (!newId) throw new HttpError(502, 'Stalwart не вернул идентификатор созданного ящика');
      events.log('info', 'stalwart.mailbox_created', `Создан почтовый ящик ${rawName}@${domain.name} на ноде «${server.name}»`, { kind: 'server', id });
      return { id: newId, email: `${rawName}@${domain.name}` };
    });
    res.json(outcome);
  }));

  router.put('/servers/:id/mailboxes/:acc/password', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const acc = String(req.params.acc || '').trim();
    if (!/^[a-z0-9_-]{1,64}$/i.test(acc)) throw new HttpError(400, 'Некорректный идентификатор ящика');
    const boxPassword = String(req.body?.password ?? '');
    if (boxPassword.length < 8 || boxPassword.length > 128) {
      throw new HttpError(400, 'Пароль ящика — от 8 до 128 символов');
    }
    const outcome = await runForServer(id, async (server) => {
      const { user, password } = apiCredentials(id);
      const accObj = await getMailboxAccount(server, user, password, acc);
      if (accountIsAdmin(accObj)) {
        throw new HttpError(400, 'Пароль административной учётной записи нельзя сбросить через панель — используйте веб-админку Stalwart');
      }
      const credentials = positionalEntries(accObj.credentials);
      const passwordEntry = credentials.find(([, credential]) => credential?.['@type'] === 'Password');
      const patch = passwordEntry
        ? { [`credentials/${passwordEntry[0]}/secret`]: boxPassword }
        : { [`credentials/${nextListPosition(accObj.credentials)}`]: { '@type': 'Password', secret: boxPassword } };
      await updateMailboxAccount(server, user, password, acc, patch, 'смена пароля');
      events.log('info', 'stalwart.mailbox_password_changed', `Изменён пароль почтового ящика ${accObj.emailAddress || accObj.name} на ноде «${server.name}»`, { kind: 'server', id });
      return { success: true };
    });
    res.json(outcome);
  }));

  router.put('/servers/:id/mailboxes/:acc/quota', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const acc = String(req.params.acc || '').trim();
    if (!/^[a-z0-9_-]{1,64}$/i.test(acc)) throw new HttpError(400, 'Некорректный идентификатор ящика');
    const rawQuota = req.body?.quota_mb;
    const unlimited = req.body?.unlimited === true || rawQuota === undefined || rawQuota === null || rawQuota === '' || Number(rawQuota) === 0;
    let quotaBytes = null;
    if (!unlimited) {
      const quotaMb = Number(rawQuota);
      if (!Number.isFinite(quotaMb) || quotaMb <= 0 || quotaMb > 1048576) {
        throw new HttpError(400, 'Квота должна быть числом от 1 до 1048576 МБ или пустым значением для безлимитного ящика');
      }
      quotaBytes = Math.round(quotaMb) * 1048576;
    }
    const outcome = await runForServer(id, async (server) => {
      const { user, password } = apiCredentials(id);
      const accObj = await getMailboxAccount(server, user, password, acc);
      await updateMailboxAccount(server, user, password, acc, { 'quotas/maxDiskQuota': quotaBytes }, 'изменение квоты');
      events.log(
        'info',
        'stalwart.mailbox_quota_changed',
        `Квота ящика ${accObj.emailAddress || accObj.name} на ноде «${server.name}»: ${quotaBytes ? `${Math.round(quotaBytes / 1048576)} МБ` : 'без лимита'}`,
        { kind: 'server', id },
      );
      return { success: true, quota_bytes: quotaBytes };
    });
    res.json(outcome);
  }));

  router.put('/servers/:id/mailboxes/:acc/aliases', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const acc = String(req.params.acc || '').trim();
    if (!/^[a-z0-9_-]{1,64}$/i.test(acc)) throw new HttpError(400, 'Некорректный идентификатор ящика');
    const replaceMode = Array.isArray(req.body?.aliases);
    const addInput = parseAliasInput(req.body?.add);
    const removeInput = parseAliasInput(req.body?.remove);
    if (!replaceMode && addInput.length === 0 && removeInput.length === 0) {
      throw new HttpError(400, 'Укажите алиасы для добавления или удаления');
    }
    const outcome = await runForServer(id, async (server) => {
      const { saved, user, password } = apiCredentials(id);
      const accObj = await getMailboxAccount(server, user, password, acc);
      const domains = await stalwartDomains(server, user, password);
      const domainByName = new Map(domains.map((domain) => [String(domain.name || '').toLowerCase(), domain]));
      const domainById = new Map(domains.map((domain) => [String(domain.id), domain]));
      const fallbackDomain = String(saved.mail_domain || domains[0]?.name || '').toLowerCase();
      const existing = mailboxAliases(accObj, domainById);
      const existingEmails = new Map(existing.map((alias) => [alias.email.toLowerCase(), alias]));
      const patch = {};
      let insertPos = nextListPosition(accObj.aliases);
      const addAlias = (raw) => {
        const parsed = splitAliasAddress(raw, fallbackDomain, domainByName);
        if (existingEmails.has(parsed.email)) return false;
        patch[`aliases/${insertPos}`] = { enable: true, name: parsed.local, domainId: parsed.domainId };
        existingEmails.set(parsed.email, { key: String(insertPos), email: parsed.email });
        insertPos += 1;
        return true;
      };
      const removeAlias = (raw) => {
        const parsed = splitAliasAddress(raw, fallbackDomain, domainByName);
        const found = existingEmails.get(parsed.email);
        if (!found) return false;
        patch[`aliases/${found.key}`] = null;
        existingEmails.delete(parsed.email);
        return true;
      };

      let added = 0;
      let removed = 0;
      if (replaceMode) {
        const wantedInput = parseAliasInput(req.body.aliases);
        const wanted = new Map(wantedInput.map((raw) => {
          const parsed = splitAliasAddress(raw, fallbackDomain, domainByName);
          return [parsed.email, parsed];
        }));
        for (const alias of existing) {
          if (!wanted.has(alias.email.toLowerCase())) {
            patch[`aliases/${alias.key}`] = null;
            removed += 1;
          }
        }
        const existingNow = new Set(existing.filter((alias) => wanted.has(alias.email.toLowerCase())).map((alias) => alias.email.toLowerCase()));
        for (const [email, parsed] of wanted) {
          if (existingNow.has(email)) continue;
          patch[`aliases/${insertPos}`] = { enable: true, name: parsed.local, domainId: parsed.domainId };
          insertPos += 1;
          added += 1;
        }
      } else {
        for (const raw of removeInput) if (removeAlias(raw)) removed += 1;
        for (const raw of addInput) if (addAlias(raw)) added += 1;
      }

      if (Object.keys(patch).length === 0) {
        return { success: true, added: 0, removed: 0, aliases: existing.map((alias) => alias.email) };
      }
      await updateMailboxAccount(server, user, password, acc, patch, 'изменение алиасов');
      const fresh = await getMailboxAccount(server, user, password, acc);
      const aliases = mailboxAliases(fresh, domainById).map((alias) => alias.email);
      events.log('info', 'stalwart.mailbox_aliases_changed', `Алиасы ящика ${accObj.emailAddress || accObj.name} на ноде «${server.name}»: добавлено ${added}, удалено ${removed}`, { kind: 'server', id });
      return { success: true, added, removed, aliases };
    });
    res.json(outcome);
  }));

  router.delete('/servers/:id/mailboxes/:acc', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const acc = String(req.params.acc || '').trim();
    if (!/^[a-z0-9_-]{1,64}$/i.test(acc)) throw new HttpError(400, 'Некорректный идентификатор ящика');
    const outcome = await runForServer(id, async (server) => {
      const { user, password } = apiCredentials(id);
      const g = await stalwartJmap(server, user, password, [['x:Account/get', { ids: [acc] }, '0']]);
      const accObj = g?.methodResponses?.[0]?.[1]?.list?.[0];
      if (!accObj) throw new HttpError(404, 'Ящик не найден на сервере (возможно, уже удалён)');
      if (accountIsAdmin(accObj)) {
        throw new HttpError(400, 'Административную учётную запись нельзя удалить через панель — сделайте это в веб-админке Stalwart');
      }
      const d = await stalwartJmap(server, user, password, [['x:Account/set', { destroy: [acc] }, '0']]);
      const fail = jmapFailure(d);
      if (fail) throw new HttpError(400, `Stalwart не удалил ящик: ${fail}`);
      events.log('info', 'stalwart.mailbox_deleted', `Удалён почтовый ящик ${accObj.emailAddress || accObj.name} на ноде «${server.name}»`, { kind: 'server', id });
      return { success: true };
    });
    res.json(outcome);
  }));

  router.get('/servers/:id/domains', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const { user, password } = apiCredentials(id);
      const domains = await stalwartDomains(server, user, password);
      return { domains: domains.map(normalizeDomainObject) };
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/domains', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const domainName = normalizeDomain(req.body?.name);
    if (!domainName) throw new HttpError(400, 'Укажите корректный почтовый домен (например, example.com)');
    const description = String(req.body?.description ?? '').trim().slice(0, 200);
    const outcome = await runForServer(id, async (server) => {
      const { user, password } = apiCredentials(id);
      const domains = await stalwartDomains(server, user, password);
      const duplicate = domains.find((domain) => String(domain?.name || '').toLowerCase() === domainName || setValues(domain?.aliases).map((item) => item.toLowerCase()).includes(domainName));
      if (duplicate) throw new HttpError(409, `Домен ${domainName} уже добавлен в Stalwart`);
      const createArgs = {
        name: domainName,
        aliases: {},
        enable: true,
        certificateManagement: { '@type': 'Manual' },
        dnsManagement: { '@type': 'Manual' },
        subAddressing: { '@type': 'Enabled' },
      };
      if (description) createArgs.description = description;
      const c = await stalwartJmap(server, user, password, [['x:Domain/set', { create: { d1: createArgs } }, '0']]);
      const fail = jmapFailure(c);
      if (fail) throw new HttpError(400, `Stalwart не добавил домен: ${fail}`);
      const newId = c?.methodResponses?.[0]?.[1]?.created?.d1?.id;
      if (!newId) throw new HttpError(502, 'Stalwart не вернул идентификатор созданного домена');
      events.log('info', 'stalwart.domain_created', `Добавлен почтовый домен ${domainName} на ноде «${server.name}»`, { kind: 'server', id });
      return { success: true, domain: { id: newId, name: domainName, aliases: [], enabled: true, description } };
    });
    res.json(outcome);
  }));

  router.get('/servers/:id/dkim', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const { saved, user, password } = apiCredentials(id);
      if (!saved.mail_domain) throw new HttpError(400, 'Для этой ноды не указан почтовый домен');
      const result = await loadDkimRecords(server, saved, user, password);
      return {
        domain: saved.mail_domain,
        records: result.records,
        source: result.source,
        api_error: result.api_error,
      };
    });
    res.json(outcome);
  }));

  router.get('/servers/:id/queue', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const { saved, user, password } = apiCredentials(id);
      return loadQueue(server, saved, user, password);
    });
    res.json(outcome);
  }));

  router.get('/servers/:id/logs', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Stalwart Mail не установлен на этой ноде');
      let result = ctx.agent ? await ctx.agent.run(server, 'inspect', { mode: 'logs' }) : null;
      if (result === null) {
        const credentials = ssh.getCredentials(server);
        const command = `${ssh.sudo(credentials)}docker logs --tail 100 ${ssh.shellQuote('dementia-stalwart')} 2>&1`;
        try {
          result = await ssh.executeCommand(credentials, command, { input: '', timeoutMs: 25000 });
        } catch {
          throw new HttpError(502, 'Не удалось получить логи контейнера Stalwart по SSH');
        }
      }
      if (result.code !== 0) {
        throw new HttpError(502, `Docker не вернул логи Stalwart: ${result.stderr.trim().slice(0, 240) || `код ${result.code}`}`);
      }
      const lines = result.stdout.replace(/\r/g, '').split('\n').filter((line, index, arr) => line || index < arr.length - 1).slice(-100);
      return { lines, count: lines.length };
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/s3', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const endpoint = normalizeS3Endpoint(req.body?.endpoint);
    const bucket = String(req.body?.bucket ?? '').trim();
    if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)) {
      throw new HttpError(400, 'Имя bucket должно содержать 3–63 символа: латиница в нижнем регистре, цифры, точки и дефисы');
    }
    const region = String(req.body?.region ?? '').trim() || 'us-east-1';
    if (!/^[a-z0-9][a-z0-9-]{0,62}$/i.test(region)) {
      throw new HttpError(400, 'Некорректное имя региона S3');
    }
    const accessKey = String(req.body?.access_key ?? '').trim();
    const secretKey = String(req.body?.secret_key ?? '');
    if (!accessKey || accessKey.length > 256) throw new HttpError(400, 'Укажите access key S3 (до 256 символов)');
    if (!secretKey || secretKey.length > 512) throw new HttpError(400, 'Укажите secret key S3 (до 512 символов)');
    const keyPrefix = String(req.body?.key_prefix ?? '').trim().replace(/^\/+/, '');
    if (keyPrefix.length > 200) throw new HttpError(400, 'Префикс ключей S3 должен быть короче 200 символов');

    const outcome = await runForServer(id, async (server) => {
      const { user, password } = apiCredentials(id);
      const blobStore = {
        '@type': 'S3',
        bucket,
        region: { '@type': 'Custom', url: endpoint, region },
        accessKeyId: { '@type': 'Value', value: accessKey },
        secretKey: { '@type': 'Value', secret: secretKey },
        sessionToken: { '@type': 'None' },
        timeout: 30000,
        maxRetries: 3,
        allowInvalidCerts: false,
        verifyAfterWrite: true,
      };
      if (keyPrefix) blobStore.keyPrefix = keyPrefix;
      const u = await stalwartJmap(server, user, password, [['x:BlobStore/set', { update: { singleton: blobStore } }, '0']]);
      const fail = jmapFailure(u);
      if (fail) throw new HttpError(400, `Stalwart не применил настройки S3-хранилища: ${fail}`);
      const saved = readInstance(id);
      try {
        await runScript(server, 'restart', {
          adminPort: saved?.admin_port,
          webmail: Boolean(saved?.webmail_enabled),
          webmailPort: saved?.webmail_port,
          webBindLocal: Boolean(saved?.web_bind_local),
        });
      } catch (error) {
        const detail = error instanceof Error ? error.message : 'неизвестная ошибка перезапуска';
        throw new HttpError(502, `Настройки S3-хранилища записаны в Stalwart, но перезапуск не выполнен: ${detail}. Перезапустите сервис вручную кнопкой «Перезапустить».`);
      }
      events.log(
        'info',
        'stalwart.s3_configured',
        `На ноде «${server.name}» настроено S3-хранилище писем: bucket ${bucket}, endpoint ${endpoint}; Stalwart перезапущен`,
        { kind: 'server', id },
      );
      return { success: true, restarted: true, endpoint, bucket, region, key_prefix: keyPrefix || null };
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/restart', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Stalwart Mail не установлен на этой ноде');
      const result = await runScript(server, 'restart', {
        adminPort: saved.admin_port,
        webmail: Boolean(saved.webmail_enabled),
        webmailPort: saved.webmail_port,
        webBindLocal: Boolean(saved.web_bind_local),
        behindCaddy: Boolean(saved.behind_caddy),
      });
      if (!result.stdout.includes('---DEMENTIA_STALWART_RESTARTED---')) {
        throw new HttpError(502, 'Скрипт не подтвердил перезапуск Stalwart Mail');
      }
      const statusRes = await runScript(server, 'status', {
        adminPort: saved.admin_port,
        webmail: Boolean(saved.webmail_enabled),
        webmailPort: saved.webmail_port,
        webBindLocal: Boolean(saved.web_bind_local),
        behindCaddy: Boolean(saved.behind_caddy),
      });
      const parsed = parseStatus(statusRes.stdout, server, saved);
      events.log('info', 'stalwart.restarted', `Stalwart Mail перезапущен на ноде «${server.name}»`, { kind: 'server', id });
      return parsed;
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/check-port25', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const result = await runScript(server, 'check-port25');
      const values = parseBlock(result.stdout, PORT25_START, PORT25_END);
      if (!values) throw new HttpError(502, 'Скрипт не вернул результат проверки порта 25');
      return {
        outbound_25_open: values.get('outbound_25') === '1',
        tested_host: values.get('tested_host') || null,
      };
    });
    res.json(outcome);
  }));

  router.get('/servers/:id/dns-check', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = loadServer(id);
    const saved = readInstance(id);
    if (!saved || !saved.mail_domain) {
      throw new HttpError(400, 'Для этой ноды не указан почтовый домен');
    }
    let dkimRecords = [];
    let dkimError = null;
    let dkimSource = null;
    try {
      const outcome = await runForServer(id, async (lockedServer) => {
        const { saved: freshSaved, user, password } = apiCredentials(id);
        return loadDkimRecords(lockedServer, freshSaved, user, password);
      });
      dkimRecords = outcome.records || [];
      dkimSource = outcome.source || null;
      dkimError = outcome.records?.length ? null : outcome.api_error || null;
    } catch (error) {
      dkimError = error instanceof Error ? error.message : 'Не удалось получить DKIM-записи из Stalwart';
    }
    const report = await checkDomainDns(saved.mail_domain, saved.mail_host, server.host, dkimRecords);
    report.dkim.source = dkimSource;
    report.dkim.error = dkimError;
    res.json(report);
  }));

  async function readCaddyCertificateOnNode(server, mailHost) {
    const safeHost = normalizeDomain(mailHost);
    if (!safeHost || safeHost.includes('/') || safeHost.includes('..')) {
      throw new HttpError(400, 'Некорректный hostname почтового сервера для поиска сертификата Caddy');
    }
    let result = ctx.agent ? await ctx.agent.run(server, 'apply', { mode: 'caddyCertificate', mailHost: safeHost }) : null;
    if (result === null) {
      const credentials = ssh.getCredentials(server);
      const script = [
        'set -euo pipefail',
        `DOMAIN=${ssh.shellQuote(safeHost)}`,
        'CERT_FILE=""',
        'KEY_FILE=""',
        'SOURCE=""',
        'try_pair() {',
        '  local c="$1" k="$2" src="$3"',
        '  if [ -s "$c" ] && [ -s "$k" ] && grep -q "BEGIN CERTIFICATE" "$c" && grep -q "PRIVATE KEY" "$k"; then',
        '    if [ -z "$CERT_FILE" ] || [ "$c" -nt "$CERT_FILE" ]; then',
        '      CERT_FILE="$c"',
        '      KEY_FILE="$k"',
        '      SOURCE="$src"',
        '    fi',
        '  fi',
        '}',
        'try_pair "/opt/dementia-caddy/certs/$DOMAIN/fullchain.pem" "/opt/dementia-caddy/certs/$DOMAIN/privkey.pem" "dns01"',
        'for dir in /opt/dementia-caddy/data/caddy/certificates/*/"$DOMAIN"; do',
        '  [ -d "$dir" ] || continue',
        '  try_pair "$dir/$DOMAIN.crt" "$dir/$DOMAIN.key" "acme"',
        'done',
        `printf '%s\\n' ${ssh.shellQuote(CADDY_CERT_START)}`,
        'if [ -n "$CERT_FILE" ] && [ -n "$KEY_FILE" ]; then',
        '  printf "status=ok\\n"',
        '  printf "source=%s\\n" "$SOURCE"',
        '  printf "cert_b64=%s\\n" "$(base64 < "$CERT_FILE" | tr -d "\\r\\n")"',
        '  printf "key_b64=%s\\n" "$(base64 < "$KEY_FILE" | tr -d "\\r\\n")"',
        'else',
        '  printf "status=missing\\n"',
        'fi',
        `printf '%s\\n' ${ssh.shellQuote(CADDY_CERT_END)}`,
      ].join('\n');
      try {
        result = await ssh.executeCommand(credentials, `${ssh.sudo(credentials)}bash -c ${ssh.shellQuote(script)}`, {
          timeoutMs: 25 * 1000,
        });
      } catch {
        throw new HttpError(502, 'Не удалось прочитать сертификат Caddy на ноде по SSH');
      }
    }
    if (result.code !== 0) {
      const detail = result.stderr.trim().slice(0, 220);
      throw new HttpError(502, `Ошибка чтения сертификата Caddy${detail ? `: ${detail}` : ` (код ${result.code})`}`);
    }
    const values = parseBlock(result.stdout, CADDY_CERT_START, CADDY_CERT_END);
    if (!values) throw new HttpError(502, 'Скрипт не вернул данные о сертификате Caddy');
    if (values.get('status') !== 'ok') return null;
    const certPem = Buffer.from(values.get('cert_b64') || '', 'base64').toString('utf8').trim();
    const keyPem = Buffer.from(values.get('key_b64') || '', 'base64').toString('utf8').trim();
    if (!certPem.includes('-----BEGIN CERTIFICATE-----') || !keyPem.includes('PRIVATE KEY-----')) {
      throw new HttpError(502, 'Найденный в Caddy сертификат или приватный ключ повреждён');
    }
    return { source: values.get('source') || 'acme', certPem, keyPem };
  }

  async function syncCaddyCertificateForServer(server, { force = false } = {}) {
    const id = Number(server.id);
    const { saved, user, password } = apiCredentials(id);
    if (!saved.behind_caddy) {
      throw new HttpError(400, 'Режим «За Caddy» отключён на этой ноде — Stalwart управляет сертификатами самостоятельно');
    }
    if (!saved.mail_host) {
      throw new HttpError(400, 'Не указан почтовый hostname (mail_host) для синхронизации сертификата');
    }
    const bundle = await readCaddyCertificateOnNode(server, saved.mail_host);
    if (!bundle) {
      throw new HttpError(404, `Сертификат для ${saved.mail_host} ещё не найден в Caddy. Убедитесь, что Caddy установлен, маршрут ${saved.mail_host} активен и DNS-запись указывает на ноду.`);
    }
    const fingerprint = crypto.createHash('sha256').update(bundle.certPem).update('\n').update(bundle.keyPem).digest('hex');
    if (!force && saved.cert_fingerprint === fingerprint && saved.caddy_cert_id) {
      return {
        synced: true,
        unchanged: true,
        source: bundle.source,
        cert_id: saved.caddy_cert_id,
        cert_synced_at: saved.cert_synced_at,
        mail_host: saved.mail_host,
      };
    }

    const certPayload = {
      certificate: { '@type': 'Text', value: bundle.certPem },
      privateKey: { '@type': 'Text', secret: bundle.keyPem },
    };

    let certId = saved.caddy_cert_id || null;
    if (certId) {
      const upd = await stalwartJmap(server, user, password, [
        ['x:Certificate/set', { update: { [certId]: certPayload } }, '0'],
      ]);
      const notUpdated = upd?.methodResponses?.[0]?.[1]?.notUpdated?.[certId];
      if (notUpdated) {
        certId = null;
      } else {
        const fail = jmapFailure(upd);
        if (fail) throw new HttpError(502, `Stalwart отклонил обновление сертификата: ${fail}`);
      }
    }

    if (!certId) {
      const crt = await stalwartJmap(server, user, password, [
        ['x:Certificate/set', { create: { c1: certPayload } }, '0'],
      ]);
      const fail = jmapFailure(crt);
      if (fail) throw new HttpError(502, `Stalwart не принял сертификат из Caddy: ${fail}`);
      certId = crt?.methodResponses?.[0]?.[1]?.created?.c1?.id || null;
      if (!certId) throw new HttpError(502, 'Stalwart не вернул идентификатор созданного сертификата');
    }

    try {
      const sysGet = await stalwartJmap(server, user, password, [['x:SystemSettings/get', {}, '0']]);
      const settingsObj = sysGet?.methodResponses?.[0]?.[1]?.list?.[0];
      if (settingsObj?.id && settingsObj.defaultCertificateId !== certId) {
        await stalwartJmap(server, user, password, [
          ['x:SystemSettings/set', { update: { [settingsObj.id]: { defaultCertificateId: certId } } }, '0'],
        ]);
      }
    } catch {
      // Non-fatal: Stalwart still matches certificates by SNI even if defaultCertificateId update is unsupported
    }

    // Разбаниваем локальный шлюз Docker bridge (172.17.0.1 / 127.0.0.1), если fail2ban Stalwart заблокировал Caddy
    try {
      const blocked = await stalwartJmap(server, user, password, [['x:BlockedIp/get', {}, '0']]);
      const list = blocked?.methodResponses?.[0]?.[1]?.list;
      if (Array.isArray(list)) {
        const toUnban = list
          .filter((item) => {
            const addr = String(item?.address || '');
            return addr.startsWith('172.17.') || addr.startsWith('127.0.0.1') || addr === '::1';
          })
          .map((item) => item.id)
          .filter(Boolean);
        if (toUnban.length > 0) {
          await stalwartJmap(server, user, password, [['x:BlockedIp/set', { destroy: toUnban }, '0']]);
        }
      }
      const allowed = await stalwartJmap(server, user, password, [['x:AllowedIp/get', {}, '0']]);
      const allowedList = allowed?.methodResponses?.[0]?.[1]?.list;
      const hasDockerBridge = Array.isArray(allowedList) && allowedList.some((item) => {
        const addr = String(item?.address || '');
        return addr === '172.17.0.1' || addr === '172.17.0.0/16' || addr === '172.16.0.0/12';
      });
      if (!hasDockerBridge) {
        await stalwartJmap(server, user, password, [
          ['x:AllowedIp/set', { create: { a1: { address: '172.17.0.1', description: 'Caddy reverse proxy (Docker bridge)' } } }, '0'],
        ]);
      }
    } catch {
      // Non-fatal: best-effort unban/whitelist for reverse proxy gateway
    }

    const syncedAt = new Date().toISOString();
    writeInstance(id, {
      installed: true,
      caddyCertId: certId,
      certFingerprint: fingerprint,
      certSyncedAt: syncedAt,
    });
    events.log(
      'info',
      'stalwart.cert_synced',
      `TLS-сертификат ${saved.mail_host} (${bundle.source === 'dns01' ? 'DNS-01' : 'ACME'}) синхронизирован из Caddy в Stalwart на ноде «${server.name}»`,
      { kind: 'server', id },
    );
    return {
      synced: true,
      unchanged: false,
      source: bundle.source,
      cert_id: certId,
      cert_synced_at: syncedAt,
      mail_host: saved.mail_host,
    };
  }

  router.post('/servers/:id/sync-cert', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const force = Boolean(req.body?.force);
    const outcome = await runForServer(id, async (server) => syncCaddyCertificateForServer(server, { force }));
    res.json(outcome);
  }));

  router.post('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const existing = readInstance(id);
    const rawDomain = req.body?.mail_domain ?? existing?.mail_domain;
    const mailDomain = normalizeDomain(rawDomain);
    if (!mailDomain) {
      throw new HttpError(400, 'Укажите корректный почтовый домен (например, company.com)');
    }
    const rawMailHost = req.body?.mail_host || existing?.mail_host || `mail.${mailDomain}`;
    const mailHost = normalizeDomain(rawMailHost);
    if (!mailHost) {
      throw new HttpError(400, 'Укажите корректный hostname почтового сервера (например, mail.company.com)');
    }
    const adminPort = parsePort(req.body?.admin_port, existing?.admin_port ?? DEFAULT_ADMIN_PORT);
    if (!adminPort) {
      throw new HttpError(400, 'Порт веб-админки должен быть числом от 1024 до 65535');
    }
    const webmailEnabled = req.body?.webmail_enabled !== undefined
      ? Boolean(req.body.webmail_enabled)
      : Boolean(existing?.webmail_enabled);
    const webmailPort = parsePort(req.body?.webmail_port, existing?.webmail_port ?? DEFAULT_WEBMAIL_PORT);
    if (!webmailPort) {
      throw new HttpError(400, 'Порт веб-почты должен быть числом от 1024 до 65535');
    }
    if (webmailEnabled && webmailPort === adminPort) {
      throw new HttpError(400, 'Порты веб-админки Stalwart и веб-почты SnappyMail не должны совпадать');
    }
    const webBindLocal = req.body?.web_bind_local !== undefined
      ? Boolean(req.body.web_bind_local)
      : existing
        ? Boolean(existing.web_bind_local)
        : true;
    const behindCaddy = req.body?.behind_caddy !== undefined
      ? Boolean(req.body.behind_caddy)
      : existing
        ? Boolean(existing.behind_caddy)
        : isCaddyInstalledOnServer(id);

    const outcome = await runForServer(id, async (server) => {
      assertPortsFree(server, adminPort, webmailEnabled, webmailPort, behindCaddy);
      let result;
      try {
        result = await runScript(server, 'install', { update: Boolean(existing), adminPort, webmail: webmailEnabled, webmailPort, webBindLocal, behindCaddy, mailHost });
      } catch (error) {
        try {
          const check = await runScript(server, 'status', { adminPort, webmail: webmailEnabled, webmailPort, webBindLocal, behindCaddy });
          const parsed = parseStatus(check.stdout, server, existing);
          if (writeInstance(id, {
            installed: parsed.status !== 'not_installed',
            mailDomain: existing?.mail_domain || mailDomain,
            mailHost: existing?.mail_host || mailHost,
            adminPort: parsed.admin_port,
            webmailEnabled: parsed.webmail_enabled,
            webmailPort: parsed.webmail_port,
            webBindLocal,
            behindCaddy: parsed.behind_caddy,
          })) {
            live.notify(['servers']);
          }
        } catch {
        }
        throw error;
      }

      const values = parseBlock(result.stdout, INSTALL_START, INSTALL_END);
      if (!values) throw new HttpError(502, 'Скрипт не подтвердил успешную установку Stalwart Mail');
      const rawPassword = values.get('password');
      const createdPassword = rawPassword && rawPassword !== '-' ? rawPassword : null;

      writeInstance(id, {
        installed: true,
        mailDomain,
        mailHost,
        adminPort,
        webmailEnabled,
        webmailPort,
        webBindLocal,
        behindCaddy,
        password: createdPassword,
        configured: values.get('configured') === '1',
      });

      const saved = readInstance(id);
      events.log(
        'info',
        'stalwart.installed',
        `Stalwart Mail установлен на ноде «${server.name}» для домена ${mailDomain}${webmailEnabled ? ' (+ SnappyMail)' : ''}${behindCaddy ? ' (за Caddy, без порта 443)' : ''}`,
        { kind: 'server', id },
      );

      return {
        ...buildStatusPayload(
          server,
          saved,
          'running',
          webmailEnabled ? 'running' : 'missing',
          adminPort,
          webmailEnabled,
          webmailPort,
          values.get('configured') === '1',
          behindCaddy,
        ),
        ...(createdPassword ? { created_password: createdPassword } : {}),
      };
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.delete('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    await runForServer(id, async (server) => {
      await removeStalwart(id, server);
    });
    live.notify(['servers']);
    res.json({ success: true });
  }));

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
          await removeStalwart(serverId, fresh);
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
      return [...MAIL_PORTS, row.behind_caddy ? LOCAL_HTTPS_PORT : HTTPS_PORT, row.admin_port, ...(row.webmail_enabled ? [row.webmail_port] : [])];
    });
  }

  let certSyncRunning = false;
  async function syncAllCaddyCertificates() {
    if (certSyncRunning || ctx.migration?.isBackgroundPaused?.()) return;
    certSyncRunning = true;
    try {
      let rows = [];
      try {
        rows = db.prepare(`
          SELECT i.server_id
          FROM plugin_stalwart_instances i
          JOIN servers s ON s.id = i.server_id
          WHERE i.behind_caddy = 1 AND i.admin_password_enc IS NOT NULL AND s.remote_panel_id IS NULL
        `).all();
      } catch {
        return;
      }
      for (const row of rows) {
        const serverId = Number(row.server_id);
        if (!Number.isInteger(serverId) || serverId <= 0 || deletingNodes.has(serverId)) continue;
        try {
          await runForServer(serverId, async (server) => syncCaddyCertificateForServer(server, { force: false }));
        } catch {
          // Caddy cert may not be issued yet or node temporarily unreachable; next cycle retries
        }
      }
    } finally {
      certSyncRunning = false;
    }
  }

  if (typeof ctx.scheduleInterval === 'function') {
    ctx.scheduleInterval(() => syncAllCaddyCertificates(), CERT_SYNC_INTERVAL_MS);
  }

  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT s.id AS serverId, s.name AS name
      FROM plugin_stalwart_instances i
      JOIN servers s ON s.id = i.server_id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  ctx.registerAgentServices?.((serverId) => {
    const row = readInstance(serverId);
    return row ? ['dementia-stalwart', ...(row.webmail_enabled ? ['dementia-stalwart-webmail'] : [])] : [];
  });

  ctx.registerLocalEndpoints?.(serverId => {
    const row = readInstance(serverId);
    if (!row) return [];
    const result = [{ id: 'stalwart-admin', name: row.mail_host ? 'Stalwart (' + row.mail_host + ')' : 'Stalwart Admin',
      port: row.behind_caddy ? 8443 : row.admin_port, scheme: row.behind_caddy ? 'https' : 'http' }];
    if (row.webmail_enabled) result.push({ id: 'stalwart-webmail', name: 'SnappyMail', port: row.webmail_port });
    return result;
  });

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => {
      const serverId = Number(server?.id);
      if (!Number.isInteger(serverId) || serverId <= 0) return [];
      const row = readInstance(serverId);
      if (!row) return [];
      return row.webmail_enabled ? ['Stalwart Mail', 'SnappyMail'] : ['Stalwart Mail'];
    });
  }

  if (typeof ctx.registerDashboardWidget === 'function') {
    ctx.registerDashboardWidget({
      id: 'stalwart-mail',
      title: 'Stalwart Mail',
      load: async () => {
        const rows = db.prepare(`
          SELECT i.webmail_enabled
          FROM plugin_stalwart_instances i
          JOIN servers s ON s.id = i.server_id
          WHERE s.remote_panel_id IS NULL
        `).all();
        const total = rows.length;
        if (total === 0) return { value: '0', detail: 'не развёрнут', tone: 'info' };
        const webmail = rows.filter((r) => Boolean(r.webmail_enabled)).length;
        return {
          value: String(total),
          detail: webmail > 0 ? `почтовых нод · веб-почта: ${webmail}` : 'почтовых нод активно',
          tone: 'ok',
        };
      },
    });
  }
}
