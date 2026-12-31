import { nodeScript } from '../../scripts/lib/deployments.mjs';
import { isIP } from 'node:net';

/**
 * RustDesk Server — самодостаточный серверный ESM-модуль плагина для Velafall Panel Runtime v2.
 * Монтируется на /api/p/rustdesk и целиком управляет установкой hbbs/hbbr на локальных нодах.
 */

const PORT = 21117;
const RESERVE_PORTS = [21115, 21116, 21117];
const WS_PORTS = [21118, 21119];
const LOGS_START = '---DEMENTIA_RUSTDESK_LOGS---';
const LOGS_END = '---END_DEMENTIA_RUSTDESK_LOGS---';
const STATUS_START = '---DEMENTIA_RUSTDESK_STATUS---';
const STATUS_END = '---END_DEMENTIA_RUSTDESK_STATUS---';

const DEPLOY_SCRIPT = nodeScript(import.meta.url, 'deploy.sh');

function formatEndpointHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

function isValidHost(value) {
  const host = String(value ?? '').trim();
  if (!host || host.length > 253 || /[\s/]/.test(host)) return false;
  if (isIP(host) !== 0) return true;
  return host.split('.').every((label) => /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label));
}

function parseConfiguredRelayHost(value) {
  if (!value || value === '-') return null;
  const raw = value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value;
  return isValidHost(raw) ? formatEndpointHost(raw) : null;
}

function validatePublicKey(value) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 32 && decoded.toString('base64') === value ? value : null;
}

// Local build inputs for scripts/build-services.mjs. Only typed data crosses WSS.
export const workerScripts = { DEPLOY_SCRIPT };

export function register(ctx) {
  const { router, db, transaction, asyncHandler, HttpError, parseId, ssh, events, live } = ctx;
  const deletingNodes = new Set();

  db.exec(`
    CREATE TABLE IF NOT EXISTS plugin_rustdesk_instances (
      server_id INTEGER PRIMARY KEY,
      public_key TEXT,
      relay_host TEXT,
      updated_at TEXT
    )
  `);

  function tableHasColumn(table, column) {
    try {
      return db.prepare(`PRAGMA table_info(${table})`).all().some((row) => row.name === column);
    } catch {
      return false;
    }
  }

  const instanceColumnMigrations = [
    ['encrypted_only', 'ALTER TABLE plugin_rustdesk_instances ADD COLUMN encrypted_only INTEGER NOT NULL DEFAULT 1'],
    ['always_use_relay', 'ALTER TABLE plugin_rustdesk_instances ADD COLUMN always_use_relay INTEGER NOT NULL DEFAULT 0'],
    ['enable_ws', 'ALTER TABLE plugin_rustdesk_instances ADD COLUMN enable_ws INTEGER NOT NULL DEFAULT 0'],
  ];
  for (const [column, migration] of instanceColumnMigrations) {
    if (!tableHasColumn('plugin_rustdesk_instances', column)) db.exec(migration);
  }

  const legacyKeyExists = tableHasColumn('servers', 'rustdesk_public_key');
  const inTransaction = (fn) => (typeof transaction === 'function' ? transaction(fn) : fn());

  inTransaction(() => {
    if (!legacyKeyExists) return;
    const rows = db.prepare('SELECT id, rustdesk_public_key FROM servers WHERE rustdesk_public_key IS NOT NULL').all();
    const insert = db.prepare(`
      INSERT OR IGNORE INTO plugin_rustdesk_instances (server_id, public_key, relay_host, updated_at)
      VALUES (?, ?, NULL, datetime('now'))
    `);
    for (const row of rows) insert.run(row.id, row.rustdesk_public_key);
  });

  // SDK v6 reads the last observation without initiating a command on the node.
  const observations = new Map();
  const maxAge = 300;
  function observe(serverId, status) {
    if (!ctx.services) return;
    if (status === null || status?.status === 'not_installed') {
      observations.delete(serverId);
      ctx.services.unregister?.('rustdesk', serverId);
      return;
    }
    const detail = !status ? 'Ожидает проверки' : status.status === 'partial'
      ? [status.hbbs !== 'running' && 'Сервер ID (hbbs)', status.hbbr !== 'running' && 'Ретранслятор (hbbr)']
          .filter(Boolean).join(' и ') + ' · нет подтверждения работы'
      : status.relay_mismatch ? 'Адрес ретранслятора изменился' : null;
    const state = !status ? 'unknown' : status.status === 'partial' || status.relay_mismatch ? 'degraded' : status.status;
    observations.set(serverId, { state, time: status ? Date.now() : 0 });
    ctx.services.register({ id: 'rustdesk', name: 'RustDesk Server', serverId, status: state, detail,
      ...(status ? { observedAt: new Date().toISOString(), staleAfterSeconds: maxAge } : {}) });
  }

  function summary() {
    const rows = db.prepare(`SELECT i.server_id FROM plugin_rustdesk_instances i JOIN servers s ON s.id=i.server_id
      WHERE s.remote_panel_id IS NULL`).all();
    const counts = { total: rows.length, running: 0, degraded: 0, stopped: 0, unknown: 0 };
    for (const { server_id } of rows) {
      const entry = observations.get(server_id);
      const state = entry && Date.now() - entry.time <= maxAge * 1000 ? entry.state : 'unknown';
      counts[state]++;
    }
    return counts;
  }
  if (ctx.services) {
    for (const row of db.prepare(`SELECT i.server_id FROM plugin_rustdesk_instances i JOIN servers s ON s.id=i.server_id
      WHERE s.remote_panel_id IS NULL`).all()) observe(row.server_id);
    ctx.health?.register(() => {
      const details = summary();
      return { status: details.stopped ? 'bad' : details.degraded || details.unknown ? 'warn' : 'ok',
        message: 'Работают ' + details.running + ' из ' + details.total, details };
    });
  }

  function readInstance(serverId) {
    return db.prepare(`
      SELECT server_id, public_key, relay_host, encrypted_only, always_use_relay, enable_ws, updated_at
      FROM plugin_rustdesk_instances
      WHERE server_id = ?
    `).get(serverId);
  }

  function settingsFromRow(row) {
    return {
      encrypted_only: row?.encrypted_only === undefined || row?.encrypted_only === null ? 1 : row.encrypted_only ? 1 : 0,
      always_use_relay: row?.always_use_relay ? 1 : 0,
      enable_ws: row?.enable_ws ? 1 : 0,
    };
  }

  function parseSettingsInput(body) {
    const result = {};
    for (const name of ['encrypted_only', 'always_use_relay', 'enable_ws']) {
      const value = body?.[name];
      if (value === undefined) continue;
      if (typeof value === 'boolean') result[name] = value ? 1 : 0;
      else if (value === 0 || value === 1) result[name] = value;
      else throw new HttpError(400, `Параметр ${name} должен быть булевым значением (true/false или 0/1)`);
    }
    return result;
  }

  function writeInstance(serverId, { installed, publicKey, relayHost, settings: requestedSettings = null, observation }) {
    let changed = false;
    inTransaction(() => {
      const previous = readInstance(serverId);
      if (!installed && !publicKey) {
        if (previous) {
          db.prepare('DELETE FROM plugin_rustdesk_instances WHERE server_id = ?').run(serverId);
          changed = true;
        }
      } else {
        const nextRelayHost = installed ? (relayHost ?? previous?.relay_host ?? null) : null;
        const nextSettings = { ...settingsFromRow(previous), ...(requestedSettings || {}) };
        if (!previous) {
          db.prepare(`
            INSERT INTO plugin_rustdesk_instances (server_id, public_key, relay_host, encrypted_only, always_use_relay, enable_ws, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
          `).run(serverId, publicKey, nextRelayHost, nextSettings.encrypted_only, nextSettings.always_use_relay, nextSettings.enable_ws);
          changed = true;
        } else {
          const settingsChanged = ['encrypted_only', 'always_use_relay', 'enable_ws']
            .some((key) => (previous[key] ? 1 : 0) !== nextSettings[key]);
          if (previous.public_key !== publicKey || previous.relay_host !== nextRelayHost || settingsChanged) {
            db.prepare(`
              UPDATE plugin_rustdesk_instances
              SET public_key = ?, relay_host = ?, encrypted_only = ?, always_use_relay = ?, enable_ws = ?, updated_at = datetime('now')
              WHERE server_id = ?
            `).run(publicKey, nextRelayHost, nextSettings.encrypted_only, nextSettings.always_use_relay, nextSettings.enable_ws, serverId);
            changed = true;
          }
        }
      }

      if (legacyKeyExists) {
        const legacy = db.prepare('SELECT rustdesk_public_key FROM servers WHERE id = ?').get(serverId);
        if (legacy && legacy.rustdesk_public_key !== publicKey) {
          db.prepare('UPDATE servers SET rustdesk_public_key = ? WHERE id = ?').run(publicKey, serverId);
          changed = true;
        }
      }
    });
    observe(serverId, installed ? observation ?? { status: 'running' } : null);
    return changed;
  }

  function notifyIfChanged(changed) {
    if (changed) live.notify(['servers']);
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

  function parseStatus(output, server) {
    const start = output.indexOf(STATUS_START);
    const end = output.indexOf(STATUS_END, start + STATUS_START.length);
    if (start < 0 || end < 0) throw new HttpError(502, 'Скрипт не вернул состояние RustDesk');
    const values = new Map(output.slice(start + STATUS_START.length, end).trim().split(/\r?\n/).map((line) => {
      const separator = line.indexOf('=');
      return separator < 0 ? ['', ''] : [line.slice(0, separator), line.slice(separator + 1)];
    }));
    const hbbs = values.get('hbbs');
    const hbbr = values.get('hbbr');
    if (!['running', 'stopped', 'missing'].includes(hbbs ?? '') || !['running', 'stopped', 'missing'].includes(hbbr ?? '')) {
      throw new HttpError(502, 'Скрипт вернул некорректное состояние RustDesk');
    }
    const keyValue = values.get('public_key') ?? '-';
    const publicKey = keyValue === '-' ? null : validatePublicKey(keyValue);
    if (keyValue !== '-' && !publicKey) throw new HttpError(502, 'Скрипт вернул некорректный публичный ключ RustDesk');
    const installed = hbbs !== 'missing' || hbbr !== 'missing';
    const status = !installed
      ? 'not_installed'
      : hbbs === 'running' && hbbr === 'running'
        ? 'running'
        : hbbs === 'stopped' && hbbr === 'stopped'
          ? 'stopped'
          : 'partial';
    const expectedRelayHost = formatEndpointHost(server.host);
    const configuredRelayHost = installed ? parseConfiguredRelayHost(values.get('relay_host')) : null;
    const relayMismatch = Boolean(configuredRelayHost && configuredRelayHost !== expectedRelayHost);
    return {
      status: {
        status,
        hbbs,
        hbbr,
        id_server: server.host,
        relay_server: `${expectedRelayHost}:${PORT}`,
        public_key: publicKey,
        ...(relayMismatch ? { relay_mismatch: true, configured_relay_server: `${configuredRelayHost}:${PORT}` } : {}),
      },
      configuredRelayHost,
    };
  }

  function persistStatus(serverId, parsed) {
    return writeInstance(serverId, {
      installed: parsed.status.status !== 'not_installed',
      observation: parsed.status,
      publicKey: parsed.status.public_key,
      relayHost: parsed.configuredRelayHost,
    });
  }

  async function runScript(server, mode, settings = null) {
    const relayHost = formatEndpointHost(server.host);
    const effectiveSettings = settingsFromRow(settings || readInstance(server.id));
    const task = { status: 'inspect', logs: 'inspect', restart: 'apply', 'rotate-key': 'apply' }[mode] ?? mode;
    let result = ctx.agent ? await ctx.agent.run(server, task, { mode, relayHost, ...effectiveSettings }) : null;
    if (result === null) {
      const credentials = ssh.getCredentials(server);
      const envParts = [
        `RUSTDESK_MODE=${ssh.shellQuote(mode)}`,
        `RUSTDESK_RELAY_HOST=${ssh.shellQuote(relayHost)}`,
        `RUSTDESK_ENCRYPTED_ONLY=${ssh.shellQuote(String(effectiveSettings.encrypted_only))}`,
        `RUSTDESK_ALWAYS_USE_RELAY=${ssh.shellQuote(String(effectiveSettings.always_use_relay))}`,
        `RUSTDESK_ENABLE_WS=${ssh.shellQuote(String(effectiveSettings.enable_ws))}`,
      ];
      const command = `${ssh.sudo(credentials)}env ${envParts.join(' ')} bash -c 'script=$(cat); exec bash -c "$script" rustdesk'`;
      const operation = {
        install: 'установить или перенастроить',
        update: 'обновить',
        remove: 'удалить',
        restart: 'перезапустить',
        logs: 'получить журналы',
        'rotate-key': 'выполнить ротацию ключа',
        status: 'проверить',
      }[mode] || 'проверить';
      try {
        result = await ssh.executeCommand(credentials, command, {
          input: DEPLOY_SCRIPT,
          timeoutMs: mode === 'install' || mode === 'update' ? 20 * 60 * 1000 : mode === 'rotate-key' ? 5 * 60 * 1000 : 2 * 60 * 1000,
        });
      } catch {
        throw new HttpError(502, `Не удалось подключиться по SSH, чтобы ${operation} RustDesk`);
      }
    }
    if (result.code !== 0) {
      const detail = result.stderr.trim().slice(0, 300);
      throw new HttpError(502, `Не удалось ${operation} RustDesk${detail ? `: ${detail}` : ` (код ${result.code})`}`);
    }
    return result;
  }

  function portsForSettings(settings) {
    return [...RESERVE_PORTS, ...(settings?.enable_ws ? WS_PORTS : [])];
  }

  function assertPortsFree(server, settings) {
    if (typeof ctx.getUsedPorts !== 'function') return;
    const used = ctx.getUsedPorts(server);
    const conflicts = portsForSettings(settings).filter((port) => used?.has?.(port));
    if (conflicts.length > 0) {
      throw new HttpError(409, `Порты RustDesk на ноде уже заняты другими сервисами: ${conflicts.join(', ')}`);
    }
  }

  function attachSettings(status, settings) {
    return { ...status, settings: settingsFromRow(settings) };
  }

  function parseLogs(output) {
    const start = output.indexOf(LOGS_START);
    const end = output.indexOf(LOGS_END, start + LOGS_START.length);
    if (start < 0 || end < 0) throw new HttpError(502, 'Скрипт не вернул журналы RustDesk');
    const values = new Map(output.slice(start + LOGS_START.length, end).trim().split(/\r?\n/).map((line) => {
      const separator = line.indexOf('=');
      return separator < 0 ? ['', ''] : [line.slice(0, separator), line.slice(separator + 1)];
    }));
    return {
      hbbs: Buffer.from(values.get('hbbs') || '', 'base64').toString('utf8'),
      hbbr: Buffer.from(values.get('hbbr') || '', 'base64').toString('utf8'),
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

  async function removeRustdesk(serverId, server) {
    const result = await runScript(server, 'remove');
    if (!result.stdout.includes('---DEMENTIA_RUSTDESK_REMOVED---')) throw new HttpError(502, 'Скрипт не подтвердил удаление RustDesk');
    const changed = writeInstance(serverId, { installed: false, publicKey: null, relayHost: null });
    events.log('info', 'rustdesk.removed', `RustDesk Server удалён с ноды «${server.name}»`, { kind: 'server', id: serverId });
    return changed;
  }

  async function installOrUpdate(serverId, server, settings, mode) {
    assertPortsFree(server, settings);
    let result;
    try {
      result = await runScript(server, mode, settings);
    } catch (error) {
      try {
        const current = parseStatus((await runScript(server, 'status', settings)).stdout, server);
        notifyIfChanged(persistStatus(serverId, current));
      } catch {
      }
      throw error;
    }
    const lines = result.stdout.split(/\r?\n/);
    const markerIndex = lines.indexOf('---DEMENTIA_RUSTDESK_OK---');
    const publicKey = markerIndex >= 0 ? validatePublicKey(lines[markerIndex + 1]?.trim() ?? '') : null;
    if (!publicKey) {
      throw new HttpError(502, mode === 'update'
        ? 'Скрипт не подтвердил успешное обновление RustDesk или вернул некорректный публичный ключ'
        : 'Скрипт не подтвердил успешную установку RustDesk или вернул некорректный публичный ключ');
    }
    const relayHost = formatEndpointHost(server.host);
    const changed = writeInstance(serverId, { installed: true, publicKey, relayHost, settings });
    if (mode === 'update') {
      events.log('info', 'rustdesk.updated', `Образ RustDesk Server обновлён на ноде «${server.name}»`, { kind: 'server', id: serverId });
    } else {
      events.log('info', 'rustdesk.installed', `RustDesk Server установлен на ноде «${server.name}»`, { kind: 'server', id: serverId });
    }
    return {
      changed,
      status: attachSettings({
        status: 'running',
        hbbs: 'running',
        hbbr: 'running',
        id_server: server.host,
        relay_server: `${relayHost}:${PORT}`,
        public_key: publicKey,
      }, settings),
    };
  }

  router.get('/servers', asyncHandler(async (_req, res) => {
    const rows = db.prepare(`
      SELECT
        s.id,
        s.name,
        s.host,
        s.status,
        i.server_id AS rustdesk_server_id,
        i.public_key,
        i.relay_host,
        i.encrypted_only,
        i.always_use_relay,
        i.enable_ws,
        i.updated_at AS rustdesk_updated_at
      FROM servers s
      LEFT JOIN plugin_rustdesk_instances i ON i.server_id = s.id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();
    res.json({
      servers: rows.map((row) => ({
        id: row.id,
        name: row.name,
        host: row.host,
        status: row.status,
        installed: row.rustdesk_server_id !== null && row.rustdesk_server_id !== undefined,
        public_key: row.public_key ?? null,
        rustdesk_public_key: row.public_key ?? null,
        relay_host: row.relay_host ?? null,
        settings: settingsFromRow(row),
        encrypted_only: settingsFromRow(row).encrypted_only,
        always_use_relay: settingsFromRow(row).always_use_relay,
        enable_ws: settingsFromRow(row).enable_ws,
        updated_at: row.rustdesk_updated_at ?? null,
      })),
    });
  }));

  router.get('/servers/:id/status', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const result = await runScript(server, 'status');
      const parsed = parseStatus(result.stdout, server);
      const changed = persistStatus(id, parsed);
      return { parsed, changed };
    });
    notifyIfChanged(outcome.changed);
    res.json(attachSettings(outcome.parsed.status, readInstance(id)));
  }));

  router.post('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const requestedSettings = parseSettingsInput(req.body);
    const outcome = await runForServer(id, async (server) => {
      const existing = readInstance(id);
      const settings = { ...settingsFromRow(existing), ...requestedSettings };
      return installOrUpdate(id, server, settings, 'install');
    });
    live.notify(['servers']);
    res.json(outcome.status);
  }));

  router.post('/servers/:id/update', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const existing = readInstance(id);
      if (!existing) throw new HttpError(404, 'RustDesk Server не установлен на этой ноде');
      return installOrUpdate(id, server, settingsFromRow(existing), 'update');
    });
    live.notify(['servers']);
    res.json(outcome.status);
  }));

  router.post('/servers/:id/restart', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const existing = readInstance(id);
      if (!existing) throw new HttpError(404, 'RustDesk Server не установлен на этой ноде');
      const settings = settingsFromRow(existing);
      const result = await runScript(server, 'restart', settings);
      if (!result.stdout.includes('---DEMENTIA_RUSTDESK_RESTARTED---')) throw new HttpError(502, 'Скрипт не подтвердил перезапуск RustDesk');
      const parsed = parseStatus((await runScript(server, 'status', settings)).stdout, server);
      const changed = persistStatus(id, parsed);
      events.log('info', 'rustdesk.restarted', `RustDesk Server перезапущен на ноде «${server.name}»`, { kind: 'server', id });
      return { parsed, changed, settings };
    });
    notifyIfChanged(outcome.changed);
    res.json(attachSettings(outcome.parsed.status, outcome.settings));
  }));

  router.get('/servers/:id/logs', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const logs = await runForServer(id, async (server) => {
      const existing = readInstance(id);
      if (!existing) throw new HttpError(404, 'RustDesk Server не установлен на этой ноде');
      const result = await runScript(server, 'logs', settingsFromRow(existing));
      return parseLogs(result.stdout);
    });
    res.json(logs);
  }));

  router.post('/servers/:id/rotate-key', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const existing = readInstance(id);
      if (!existing) throw new HttpError(404, 'RustDesk Server не установлен на этой ноде');
      const settings = settingsFromRow(existing);
      const result = await runScript(server, 'rotate-key', settings);
      const lines = result.stdout.split(/\r?\n/);
      const markerIndex = lines.indexOf('---DEMENTIA_RUSTDESK_KEY_ROTATED---');
      const publicKey = markerIndex >= 0 ? validatePublicKey(lines[markerIndex + 1]?.trim() ?? '') : null;
      if (!publicKey) throw new HttpError(502, 'Скрипт не подтвердил ротацию ключа RustDesk или вернул некорректный публичный ключ');
      const relayHost = formatEndpointHost(server.host);
      const changed = writeInstance(id, { installed: true, publicKey, relayHost, settings });
      events.log('info', 'rustdesk.key_rotated', `Выполнена ротация ключа RustDesk Server на ноде «${server.name}»`, { kind: 'server', id });
      return {
        changed,
        settings,
        status: attachSettings({
          status: 'running',
          hbbs: 'running',
          hbbr: 'running',
          id_server: server.host,
          relay_server: `${relayHost}:${PORT}`,
          public_key: publicKey,
          key_rotated: true,
        }, settings),
      };
    });
    live.notify(['servers']);
    res.json(outcome.status);
  }));

  router.delete('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    await runForServer(id, async (server) => {
      await removeRustdesk(id, server);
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
          if (!readInstance(serverId) && !fresh.rustdesk_public_key) return;
          await removeRustdesk(serverId, fresh);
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
      return row ? portsForSettings(settingsFromRow(row)) : [];
    });
  }

  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT s.id AS serverId, s.name AS name
      FROM plugin_rustdesk_instances i
      JOIN servers s ON s.id = i.server_id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  ctx.registerAgentServices?.((serverId) => {
    const row = readInstance(serverId);
    return row ? ['dementia-rustdesk-hbbs', 'dementia-rustdesk-hbbr'] : [];
  });

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => {
      const serverId = Number(server?.id);
      return Number.isInteger(serverId) && serverId > 0 && readInstance(serverId) ? ['RustDesk Server'] : [];
    });
  }

  if (typeof ctx.registerDashboardWidget === 'function') {
    ctx.registerDashboardWidget({
      id: 'rustdesk-servers',
      title: 'RustDesk Server',
      load: async () => {
        if (ctx.services) {
          const { total, running, degraded, stopped, unknown } = summary();
          return { value: running + ' / ' + total, tone: stopped ? 'bad' : degraded || unknown ? 'warn' : total ? 'ok' : 'info',
            detail: total ? 'Частичный сбой ' + degraded + ' · остановлено ' + stopped + ' · без проверки ' + unknown : 'не развёрнут' };
        }
        const row = db.prepare(`
          SELECT COUNT(*) AS cnt
          FROM plugin_rustdesk_instances i
          JOIN servers s ON s.id = i.server_id
          WHERE s.remote_panel_id IS NULL
        `).get();
        const total = Number(row?.cnt || 0);
        if (total === 0) return { value: '0', detail: 'не развёрнут', tone: 'info' };
        return {
          value: String(total),
          detail: total === 1 ? 'сервер развёрнут' : 'серверов развёрнуто',
          tone: 'ok',
        };
      },
    });
  }
}
