import { isIP } from 'node:net';
import {
  FAIL2BAN_END, FAIL2BAN_START, clampInt, extractMarked, nowIso, parseJsonSafe, sanitizeSingleLine,
} from './shared.mjs';

export function createFail2banSync({
  ctx, getSettings, fail2ban, linkedLogin, recordAuditAction, incidentAuditDetail, refreshNodeCounters,
  notifyLive, alertEngine, loadEnabledExclusions, runNodeScript, isStopped, store,
}) {
  const { db, transaction, migration, ssh, HttpError } = ctx;
  const fail2banResolved = db.prepare("SELECT 1 FROM plg_sirena_audit_actions WHERE alert_id = ? AND action = 'fail2ban_resolve' LIMIT 1");
  function autoCloseFail2ban(serverId = null) {
    if (!getSettings().fail2ban_autoclose) return 0;
    const rows = serverId == null
      ? db.prepare("SELECT * FROM plg_sirena_alerts WHERE rule_id='ssh_bruteforce' AND status='open' AND is_manual=0 AND src_ip IS NOT NULL").all()
      : db.prepare("SELECT * FROM plg_sirena_alerts WHERE rule_id='ssh_bruteforce' AND status='open' AND is_manual=0 AND src_ip IS NOT NULL AND server_id=?").all(serverId);
    if (!rows.length) return 0;
    const stamp = nowIso();
    const affected = new Set();
    let closed = 0;
    transaction(() => {
      for (const alert of rows) {
        if (fail2ban.ban(alert.server_id, alert.src_ip) !== 'banned') continue;
        const since = new Date(Date.parse(alert.first_seen_at) - 600000).toISOString();
        if (linkedLogin.get(alert.server_id, alert.src_ip, since, alert.server_id, alert.src_ip)) continue;
        if (fail2banResolved.get(alert.id)) continue;
        const note = 'Закрыт автоматически: Fail2ban заблокировал адрес.';
        const changed = db.prepare("UPDATE plg_sirena_alerts SET status='resolved', resolution_note=?, updated_at=? WHERE id=? AND status='open'")
          .run(note, stamp, alert.id).changes;
        if (!changed) continue;
        recordAuditAction(alert.id, 'sirena-auto', 'fail2ban_resolve',
          incidentAuditDetail(alert, alert.status, 'resolved', note), stamp);
        affected.add(alert.server_id);
        closed++;
      }
      refreshNodeCounters(affected);
    });
    if (closed) notifyLive();
    return closed;
  }

  function fail2banSentence(state, checkFailed = false, serverId = null) {
    return fail2ban.sentence(state, { checkFailed, cause: serverId != null ? fail2ban.absentCause(serverId) : 'absent' });
  }

  // Online and expired entries use the same transaction. Read policy after
  // the optional remote call, once per batch. Only confirmed bans suppress a case.
  function settleBatch(items, { server = null, throttled = false, checkFailed = false } = {}) {
    let created = 0, changed = false;
    if (!items.length) return { created, changed };
    const settings = getSettings();
    const excluded = loadEnabledExclusions();
    const affected = new Set();
    const targets = new Map();
    transaction(() => {
      for (const item of items) {
        const id = item.server_id;
        const state = fail2ban.ban(id, item.src_ip);
        if (state === 'banned') {
          fail2ban.remove(item);
          fail2ban.prevented(id, item.src_ip);
          changed = true;
          continue;
        }
        if (throttled) continue;

        // The deferred window may have grown. Recount attempts before publishing.
        const hit = { ...item.hit };
        const threshold = alertEngine.measureBrute(hit, settings);
        if (hit.count >= threshold) {
          const sentence = fail2banSentence(state, server ? checkFailed : state === 'unknown', id);
          if (sentence && !String(hit.description || '').includes(sentence)) {
            hit.description = `${hit.description || ''} ${sentence}`.trim();
          }
          if (!server && !targets.has(id)) {
            targets.set(id, db.prepare('SELECT id,name,host FROM servers WHERE id=?').get(id)
              || { id, name: '#' + id, host: '' });
          }
          if (alertEngine.emit(server || targets.get(id), hit, settings, excluded).created) {
            created++;
            if (id > 0) affected.add(id);
          }
        }
        fail2ban.remove(item);
        changed = true;
      }
      refreshNodeCounters(affected);
    });
    return { created, changed };
  }

  async function settleFail2banPending(server) {
    const items = fail2ban.pending(server.id);
    if (!items.length) return { created: 0, changed: false };
    const before = fail2ban.snapshot(server.id);
    const age = before?.last_checked_at ? Date.now() - Date.parse(before.last_checked_at) : Infinity;
    if (!(age > 60000)) return settleBatch(items, { server, throttled: true });

    let checkFailed = false;
    try {
      const stdout = await runNodeScript(server, { SIRENA_MODE: 'fail2ban-status' }, 30000);
      saveFail2banSnapshot(server.id, parseFail2banReply(stdout, server.name));
    } catch (err) {
      checkFailed = true;
      saveFail2banSnapshot(server.id, null, err instanceof Error ? err.message : String(err));
    }
    // A poll or an operator may have changed the queue while the request was in flight.
    return settleBatch(fail2ban.pending(server.id), { server, checkFailed });
  }

  function settleOfflineFail2ban() {
    const { created, changed } = settleBatch(fail2ban.expired(600000));
    if (changed) notifyLive();
    if (created) alertEngine.flush();
    return created;
  }

  async function refreshStaleFail2ban() {
    if (isStopped() || migration.isBackgroundPaused() || store.paused()) return null;
    const nodes = db.prepare(`SELECT s.* FROM servers s JOIN plg_sirena_nodes n ON n.server_id=s.id
      WHERE n.installed=1 AND s.remote_panel_id IS NULL ORDER BY s.id`).all();
    const nowMs = Date.now();
    const candidates = [];
    for (const server of nodes) {
      const snap = fail2ban.snapshot(server.id);
      const checked = Date.parse(snap?.last_checked_at || 0) || 0;
      const slow = !snap || !snap.installed || snap.last_error;
      const due = nowMs - checked >= (slow ? 30 * 60000 : 10 * 60000);
      if (due) candidates.push({ server, checked });
    }
    candidates.sort((a, b) => a.checked - b.checked || a.server.id - b.server.id);
    const item = candidates[0];
    if (!item) return null;
    const server = item.server;
    return ssh.runExclusive(server.id, async () => {
      try {
        const stdout = await runNodeScript(server, { SIRENA_MODE: 'fail2ban-status' }, 30000);
        const parsed = parseFail2banReply(stdout, server.name);
        saveFail2banSnapshot(server.id, parsed);
        return parsed;
      } catch (err) {
        saveFail2banSnapshot(server.id, null, err instanceof Error ? err.message : String(err));
        return null;
      }
    });
  }

  function saveFail2banSnapshot(serverId, data, error = null) {
    const now = nowIso();
    if (error) {
      db.prepare(`
        INSERT INTO plg_sirena_node_fail2ban (server_id, installed, running, version, config_json, jails_json, last_checked_at, last_error)
        VALUES (?, 0, 0, '', '{}', '[]', ?, ?)
        ON CONFLICT(server_id) DO UPDATE SET last_checked_at = excluded.last_checked_at, last_error = excluded.last_error
      `).run(serverId, now, sanitizeSingleLine(error, 300));
      return;
    }
    db.prepare(`
      INSERT INTO plg_sirena_node_fail2ban (server_id, installed, running, version, config_json, jails_json, last_checked_at, last_error)
      VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
      ON CONFLICT(server_id) DO UPDATE SET
        installed = excluded.installed,
        running = excluded.running,
        version = excluded.version,
        config_json = excluded.config_json,
        jails_json = excluded.jails_json,
        last_checked_at = excluded.last_checked_at,
        last_error = NULL
    `).run(
      serverId,
      data.installed ? 1 : 0,
      data.running ? 1 : 0,
      sanitizeSingleLine(data.version || '', 80),
      JSON.stringify(data.config || {}),
      JSON.stringify(Array.isArray(data.jails) ? data.jails : []),
      now,
    );
    autoCloseFail2ban(serverId);
  }

  function parseFail2banReply(stdout, serverName) {
    const raw = extractMarked(stdout, FAIL2BAN_START, FAIL2BAN_END);
    const data = parseJsonSafe(raw, null);
    if (!data || typeof data.installed !== 'boolean') {
      throw new HttpError(502, `Некорректный ответ Fail2ban от ноды «${serverName}»`);
    }
    return data;
  }

  function fail2banNodeView(server, st) {
    const row = st ? { ...st, jails: parseJsonSafe(st.jails_json || '[]', []), config: parseJsonSafe(st.config_json || '{}', {}) } : null;
    const jails = Array.isArray(row?.jails) ? row.jails : [];
    const sshJails = row ? fail2ban.sshJails(row) : [];
    let state = 'not_checked';
    if (row) {
      if (!row.installed) state = 'not_installed';
      else if (!row.running) state = 'stopped';
      else if (!sshJails.length) state = 'no_ssh_jail';
      else state = 'active';
    }
    const checkedMs = Date.parse(row?.last_checked_at || 0) || 0;
    const ageSec = checkedMs ? Math.max(0, Math.floor((Date.now() - checkedMs) / 1000)) : null;
    const fresh = fail2ban.fresh(row);
    const partialJails = jails.filter(j => Number(j?.currently_banned || 0) > (Array.isArray(j?.banned_ips) ? j.banned_ips.length : 0));
    const partial = partialJails.length > 0;
    let reason = '';
    if (row?.last_error) reason = 'Последняя проверка Fail2ban завершилась ошибкой';
    else if (state === 'not_checked') reason = 'Состояние Fail2ban ещё не проверялось';
    else if (state === 'not_installed') reason = 'Fail2ban не установлен';
    else if (state === 'stopped') reason = 'Служба Fail2ban остановлена';
    else if (state === 'no_ssh_jail') reason = 'Нет активного SSH jail';
    else if (!fresh) reason = 'Данные Fail2ban устарели';
    const config = row?.config || {};
    const bannedNow = jails.reduce((acc, j) => acc + Number(j?.currently_banned || 0), 0);
    const bannedTotal = jails.reduce((acc, j) => acc + Number(j?.total_banned || 0), 0);
    const bans = jails.flatMap(j => (Array.isArray(j?.banned_ips) ? j.banned_ips : []).map(ip => ({
      ip, jail: j?.name || '', server_id: server.id, server_name: server.name,
      partial: Number(j?.currently_banned || 0) > (Array.isArray(j?.banned_ips) ? j.banned_ips.length : 0),
    })));
    return {
      server_id: server.id,
      name: server.name,
      host: server.host,
      server_status: server.server_status,
      installed: Boolean(row?.installed),
      running: Boolean(row?.running),
      version: row?.version || '',
      config,
      jails: jails.map(j => ({ ...j, partial: Number(j?.currently_banned || 0) > (Array.isArray(j?.banned_ips) ? j.banned_ips.length : 0) })),
      state,
      reason,
      ssh_jail: sshJails.length > 0,
      blocking: state === 'active',
      managed: Boolean(config.managed),
      maxretry: config.maxretry ?? null,
      findtime: config.findtime ?? null,
      bantime: config.bantime ?? null,
      banned_now: bannedNow,
      banned_total: bannedTotal,
      banned_listed: bans.length,
      partial,
      partial_jails: partialJails.map(j => j?.name || ''),
      bans,
      fresh,
      stale: !fresh,
      age_sec: ageSec,
      last_checked_at: row?.last_checked_at || null,
      last_error: row?.last_error || null,
    };
  }

  function fail2banFleet() {
    const servers = db.prepare('SELECT id, name, host, status AS server_status FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const states = new Map(db.prepare('SELECT * FROM plg_sirena_node_fail2ban').all().map((r) => [r.server_id, r]));
    const items = servers.map(server => fail2banNodeView(server, states.get(server.id)));
    const totals = {
      active: 0, not_installed: 0, stopped: 0, no_ssh_jail: 0, not_checked: 0,
      banned_now: 0, prevented: fail2ban.stats().prevented, errors: 0, nodes: items.length,
    };
    for (const item of items) {
      if (item.last_error) {
        totals.not_checked++;
        totals.errors++;
      } else if (item.state in totals) totals[item.state]++;
      totals.banned_now += item.banned_now;
    }
    return { nodes: items, totals };
  }

  return {
    autoCloseFail2ban, settleFail2banPending, settleOfflineFail2ban, refreshStaleFail2ban, fail2banFleet,
    parseFail2banReply, saveFail2banSnapshot,
  };
}

export function registerFail2banRoutes({
  ctx, requireAdmin, fail2banFleet, loadLocalServer, runNodeScript, parseFail2banReply, saveFail2banSnapshot,
  notifyLive, getSettings, detectPanelClientIp, recordAuditAction, operatorActor, logEvent,
}) {
  const { router, asyncHandler, parseId, ssh, HttpError } = ctx;
  router.get('/fail2ban', asyncHandler(async (req, res) => {
    requireAdmin(req);
    res.json(fail2banFleet());
  }));

  router.post('/nodes/:id/fail2ban/refresh', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const data = await ssh.runExclusive(server.id, async () => {
      try {
        const stdout = await runNodeScript(server, { SIRENA_MODE: 'fail2ban-status' }, 30000);
        const parsed = parseFail2banReply(stdout, server.name);
        saveFail2banSnapshot(server.id, parsed);
        return parsed;
      } catch (err) {
        saveFail2banSnapshot(server.id, null, err instanceof Error ? err.message : String(err));
        throw err;
      }
    });
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  router.post('/nodes/:id/fail2ban/configure', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const b = req.body || {};
    const settings = getSettings();
    const panelIp = await detectPanelClientIp(server);
    const extraIgnore = Array.isArray(b.ignoreip) ? b.ignoreip.map((x) => String(x || '').trim()).filter((x) => isIP(x)) : [];
    const ignoreip = [...new Set([...settings.allowlist_ips, ...(panelIp ? [panelIp] : []), ...extraIgnore])];
    const banaction = ['nftables-multiport', 'iptables-multiport', 'ufw'].includes(String(b.banaction || ''))
      ? String(b.banaction)
      : '';
    const sshPort = Number.isInteger(Number(server.ssh_port)) && Number(server.ssh_port) > 0 ? Number(server.ssh_port) : 22;
    const payload = {
      bantime: clampInt(b.bantime, 60, 2592000, 3600),
      findtime: clampInt(b.findtime, 60, 86400, 600),
      maxretry: clampInt(b.maxretry, 2, 50, 5),
      bantime_increment: b.bantime_increment !== false,
      banaction,
      ignoreip,
      sshd_enabled: b.sshd_enabled !== false,
      sshd_port: clampInt(b.sshd_port, 1, 65535, sshPort),
      recidive_enabled: Boolean(b.recidive_enabled),
      nginx_enabled: Boolean(b.nginx_enabled),
    };
    const data = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, { SIRENA_MODE: 'fail2ban-install' }, 180000, payload);
      const parsed = parseFail2banReply(stdout, server.name);
      saveFail2banSnapshot(server.id, parsed);
      return parsed;
    });
    recordAuditAction(null, operatorActor(req), 'fail2ban_configure', `Настроен Fail2ban на ноде «${server.name}» (maxretry=${payload.maxretry}, bantime=${payload.bantime}s)`);
    logEvent('info', `Сирена: настроен Fail2ban на ноде «${server.name}»`, server.id);
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  router.post('/nodes/:id/fail2ban/unban', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const jail = String(req.body?.jail || '').trim();
    const ip = String(req.body?.ip || '').trim();
    if (!/^[a-z0-9_-]{1,40}$/i.test(jail)) throw new HttpError(400, 'Некорректное имя jail');
    if (!isIP(ip)) throw new HttpError(400, 'Некорректный IP-адрес');
    const data = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'fail2ban-unban',
        SIRENA_F2B_JAIL: jail,
        SIRENA_TARGET_IP: ip,
      }, 30000);
      const parsed = parseFail2banReply(stdout, server.name);
      saveFail2banSnapshot(server.id, parsed);
      return parsed;
    });
    recordAuditAction(null, operatorActor(req), 'fail2ban_unban', `Снят бан Fail2ban для ${ip} в jail ${jail} на ноде «${server.name}»`);
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  router.post('/nodes/:id/fail2ban/remove', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const stopService = req.body?.stop_service ? '1' : '0';
    const data = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'fail2ban-remove',
        SIRENA_F2B_STOP: stopService,
      }, 30000);
      const parsed = parseFail2banReply(stdout, server.name);
      saveFail2banSnapshot(server.id, parsed);
      return parsed;
    });
    recordAuditAction(null, operatorActor(req), 'fail2ban_remove', `Удалён конфиг Fail2ban Сирены на ноде «${server.name}»`);
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));
}
