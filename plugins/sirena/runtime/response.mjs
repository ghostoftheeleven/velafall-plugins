import { isIP } from 'node:net';
import { randomUUID } from 'node:crypto';
import { clampInt, isProtectedIp, nowIso, sanitizeSingleLine } from './shared.mjs';

export function registerResponseRoutes({
  ctx, requireAdmin, selectedIds, eligibleAlert, getSettings, reviewReason, currentBlock, recordAuditAction,
  refreshNodeCounters, notifyLive, loadLocalServer, blockTargets, logEvent, operatorActor, releaseBlock,
  runNodeScript,
}) {
  const { router, asyncHandler, HttpError, db, transaction, migration, ssh, parseId } = ctx;
  const plans = new Map();

  router.post('/response/ssh-preview', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const actor = req.user?.username || 'admin';
    if (plans.get(actor)?.busy) throw new HttpError(409, 'Дождитесь завершения текущей операции');
    const all = req.body?.all_nodes === true;
    const rows = req.body?.all_open === true
      ? db.prepare("SELECT * FROM plg_sirena_alerts WHERE rule_id = 'ssh_bruteforce' AND status = 'open'").all()
      : selectedIds(req.body?.ids).map(id => eligibleAlert.get(id)).filter(Boolean);
    if (!rows.length) throw new HttpError(409, 'Нет подходящих инцидентов перебора SSH');
    const nodes = db.prepare(`SELECT s.id, s.name FROM servers s JOIN plg_sirena_nodes n ON n.server_id = s.id
      WHERE s.remote_panel_id IS NULL AND n.installed = 1`).all();
    const names = new Map(nodes.map(n => [n.id, n.name]));
    const allowlist = getSettings().allowlist_ips;
    const pairs = new Map();
    const alerts = [];
    const now = nowIso();
    for (const row of rows) {
      const ids = all ? [...names.keys()] : [row.server_id];
      const skip = !names.has(row.server_id) ? 'Агент не установлен' : reviewReason(row, ids, allowlist);
      const targets = [];
      if (!skip) {
        for (const id of ids) {
          const key = `${id}:${row.src_ip}`;
          if (!pairs.has(key)) {
            pairs.set(key, { id, name: names.get(id), ip: row.src_ip, state: 'pending',
              existing: Boolean(currentBlock.get(id, row.src_ip, now)), sources: [] });
          }
          const target = pairs.get(key);
          target.sources.push(row);
          targets.push(target);
        }
      }
      alerts.push({ row, skip, targets });
    }
    const tasks = [...pairs.values()].sort((a, b) => a.id - b.id);
    const token = randomUUID();
    for (const [key, old] of plans) {
      if (old.expires < Date.now() && !old.busy) plans.delete(key);
    }
    plans.set(actor, { token, alerts, tasks, all, expires: Date.now() + 600000 });
    res.json({ token, alerts: alerts.length, ips: new Set(rows.map(a => a.src_ip)).size,
      nodes: new Set(tasks.map(t => t.id)).size, total: tasks.length, existing: tasks.filter(t => t.existing).length,
      skipped: alerts.filter(a => a.skip).map(a => ({ id: a.row.id, ip: a.row.src_ip, reason: a.skip })),
      ids: rows.map(row => row.id) });
  }));

  function finishResponse(plan, actor) {
    const review = [];
    if (!plan.resolve) return review;
    const affected = new Set();
    const allowlist = getSettings().allowlist_ips;
    const now = nowIso();
    transaction(() => {
      for (const item of plan.alerts) {
        const { row, targets } = item;
        if (item.closed) continue;
        const alert = eligibleAlert.get(row.id);
        let reason = item.skip || targets.find(t => t.error)?.error;
        if (!alert) reason = 'Инцидент уже закрыт или удалён';
        if (!reason) reason = reviewReason(row, targets.map(t => t.id), allowlist);
        if (!reason && !targets.every(t => currentBlock.get(t.id, t.ip, now))) reason = 'Блокировка уже снята';
        if (!reason && !plan.resolveExisting && targets.every(t => t.state === 'existing')) {
          reason = 'IP уже был заблокирован ранее — решение оставлено оператору';
        }
        if (reason) {
          review.push({ id: row.id, ip: row.src_ip, reason });
          continue;
        }
        db.prepare("UPDATE plg_sirena_alerts SET status = 'resolved', updated_at = ? WHERE id = ?").run(now, row.id);
        const action = `Блокировка ${row.src_ip} подтверждена на нодах: ${targets.map(t => t.name).join(', ')}. Инцидент закрыт.`;
        db.prepare('INSERT INTO plg_sirena_responses (alert_id, actor, action, created_at) VALUES (?, ?, ?, ?)').run(row.id, actor, action, now);
        recordAuditAction(row.id, actor, 'ssh_response_resolve', action, now);
        affected.add(row.server_id);
        item.closed = true;
      }
      refreshNodeCounters(affected);
    });
    notifyLive();
    return review;
  }

  // One short request per node batch: progress survives a lost HTTP reply, and
  // a retry never replays successful node/IP pairs.
  router.post('/response/ssh-step', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const actor = req.user?.username || 'admin';
    const plan = plans.get(actor);
    if (!plan || plan.token !== req.body?.token || plan.expires < Date.now()) {
      throw new HttpError(409, 'Предпросмотр устарел. Откройте его заново.');
    }
    if (plan.busy || migration.isBackgroundPaused()) throw new HttpError(409, 'Операция временно недоступна');
    if (plan.duration === undefined) {
      if (![0, 60, 1440, 10080].includes(req.body.duration_min)) throw new HttpError(400, 'Выберите срок блокировки');
      plan.duration = req.body.duration_min;
      plan.resolve = req.body.resolve !== false;
      plan.resolveExisting = req.body.resolve_existing !== false;
    }
    if (req.body.retry === true && plan.review) {
      for (const t of plan.tasks) {
        if (t.state === 'failed') { t.state = 'pending'; delete t.error; }
      }
      plan.review = null;
    }
    plan.busy = true;
    try {
      const pending = plan.tasks.filter(t => t.state === 'pending');
      if (pending.length) {
        const id = pending[0].id;
        const batch = pending.filter(t => t.id === id).slice(0, 32);
        try {
          await ssh.runExclusive(id, async () => {
            const server = loadLocalServer(id);
            if (!db.prepare('SELECT 1 FROM plg_sirena_nodes WHERE server_id = ? AND installed = 1').get(id)) {
              throw new HttpError(409, 'Агент не установлен');
            }
            const allowlist = getSettings().allowlist_ips;
            const ready = batch.filter(t => {
              for (const row of t.sources) {
                if (!eligibleAlert.get(row.id)) t.error = 'Инцидент уже закрыт';
                else t.error ||= reviewReason(row, [row.server_id, id], allowlist);
              }
              if (t.error) t.state = 'skipped';
              return !t.error;
            });
            if (!ready.length) return;
            const result = await blockTargets(server, ready.map(t => t.ip), plan.duration, 'Перебор SSH', actor);
            for (const t of ready) Object.assign(t, result.get(t.ip));
            logEvent('info', `Сирена: ${actor}, подтверждено блокировок: ${ready.filter(t => !t.error).length} из ${ready.length}`, id);
          });
        } catch (err) {
          for (const t of pending) {
            if (t.id === id && t.state === 'pending') {
              t.state = 'failed';
              t.error = sanitizeSingleLine(err.message || 'Нода недоступна');
            }
          }
        }
      }
      plan.expires = Date.now() + 600000;
      const count = state => plan.tasks.filter(t => t.state === state).length;
      const remaining = count('pending');
      if (!remaining && !plan.review) plan.review = finishResponse(plan, actor);
      res.json({ remaining, total: plan.tasks.length, blocked: count('blocked'), existing: count('existing'),
        failed: count('failed'), resolved: plan.alerts.filter(a => a.closed).length, review: plan.review,
        errors: remaining ? [] : plan.tasks.filter(t => t.error).map(t => ({ name: t.name, ip: t.ip, reason: t.error })) });
    } finally {
      plan.busy = false;
    }
  }));

  router.post('/response/block-ip', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.body?.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Укажите корректный IPv4 или IPv6 адрес');
    const settings = getSettings();
    if (isProtectedIp(ip, settings.allowlist_ips)) {
      throw new HttpError(400, 'Нельзя заблокировать непубличный/инфраструктурный IP или адрес из белого списка панели');
    }

    const reason = String(req.body?.reason || 'Ручная блокировка из Сирены').trim().slice(0, 240);
    const durationMin = req.body?.duration_min ? clampInt(req.body.duration_min, 1, 525600, 0) : 0;

    let targets = [];
    if (req.body?.all_nodes) {
      targets = db.prepare(`
        SELECT s.* FROM servers s
        JOIN plg_sirena_nodes n ON n.server_id = s.id
        WHERE n.installed = 1 AND s.remote_panel_id IS NULL
      `).all();
      if (targets.length === 0) throw new HttpError(400, 'Нет нод с установленным агентом Сирена');
    } else {
      const serverId = parseId(req.body?.server_id);
      targets = [loadLocalServer(serverId)];
    }

    const actor = operatorActor(req);
    let blockedNodes = 0;
    const errors = [];
    for (const srv of targets) {
      try {
        const result = await ssh.runExclusive(srv.id, () =>
          blockTargets(srv, [ip], durationMin, reason, actor));
        if (result.get(ip).error) throw new Error(result.get(ip).error);
        blockedNodes++;
        recordAuditAction(null, actor, 'block_ip', `Заблокирован IP ${ip} на ноде «${srv.name}» (${reason})`);
        logEvent('warn', `Сирена: заблокирован IP ${ip} на ноде «${srv.name}» (${reason})`, srv.id);
      } catch (err) {
        errors.push({ server_id: srv.id, name: srv.name, error: err instanceof Error ? err.message : String(err) });
      }
    }

    if (blockedNodes === 0 && errors.length > 0) {
      throw new HttpError(502, errors[0].error);
    }
    notifyLive();
    res.json({ ok: true, blocked_nodes: blockedNodes, errors });
  }));

  router.post('/response/unblock-ip', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.body?.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Укажите корректный IP-адрес');
    const serverId = parseId(req.body?.server_id);
    const server = loadLocalServer(serverId);

    await ssh.runExclusive(server.id, async () => {
      const row = db.prepare('SELECT * FROM plg_sirena_blocks WHERE server_id = ? AND ip = ? AND active = 1').get(server.id, ip);
      if (!row) throw new HttpError(409, 'Активная блокировка не найдена');
      await releaseBlock(server, row, operatorActor(req), 'Снята');
    });
    logEvent('info', `Сирена: разблокирован IP ${ip} на ноде «${server.name}»`, server.id);
    notifyLive();
    res.json({ ok: true });
  }));

  router.post('/response/kill-pid', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.body?.server_id);
    const pid = Number(req.body?.pid);
    if (!Number.isInteger(pid) || pid <= 1) {
      throw new HttpError(400, 'Некорректный PID процесса');
    }
    const server = loadLocalServer(serverId);
    const output = await ssh.runExclusive(server.id, async () =>
      runNodeScript(server, { SIRENA_MODE: 'kill-pid', SIRENA_TARGET_PID: String(pid) }, 20000)
    );
    const trimmedOut = output.trim();
    const procMatch = trimmedOut.match(/KILLED_PID:\d+:([^:\r\n]*):([^\r\n]*)/);
    const procMeta = procMatch ? ` (${procMatch[1]}, ${procMatch[2]})` : '';
    recordAuditAction(null, operatorActor(req), 'kill_pid', `Завершён процесс PID ${pid}${procMeta} на ноде «${server.name}»`);
    logEvent('warn', `Сирена: завершён процесс PID ${pid}${procMeta} на ноде «${server.name}»`, server.id);
    res.json({ ok: true, output: trimmedOut });
  }));

  router.post('/response/kill-ssh', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.body?.server_id);
    const srcIp = req.body?.src_ip ? String(req.body.src_ip).trim() : '';
    const username = req.body?.username ? String(req.body.username).trim() : '';
    if (srcIp && !isIP(srcIp)) throw new HttpError(400, 'Некорректный IP-адрес');
    if (username && !/^[a-zA-Z0-9._-]{1,64}$/.test(username)) {
      throw new HttpError(400, 'Некорректное имя пользователя');
    }
    if (!srcIp && !username) {
      throw new HttpError(400, 'Укажите IP или имя пользователя для завершения SSH-сессий');
    }
    const server = loadLocalServer(serverId);
    const output = await ssh.runExclusive(server.id, async () =>
      runNodeScript(server, { SIRENA_MODE: 'kill-ssh', SIRENA_TARGET_IP: srcIp, SIRENA_TARGET_USER: username }, 20000)
    );
    recordAuditAction(null, operatorActor(req), 'kill_ssh', `Завершены SSH-сессии (${srcIp || username}) на ноде «${server.name}»`);
    logEvent('warn', `Сирена: завершены SSH-сессии (${srcIp || username}) на ноде «${server.name}»`, server.id);
    res.json({ ok: true, output: output.trim() });
  }));
}

export function registerPivotRoutes({
  ctx, requireAdmin, getSettings, operatorActor, blockTargets, logEvent, recordAuditAction, notifyLive,
}) {
  const { router, asyncHandler, HttpError, db, ssh } = ctx;
  router.get('/pivot/ip/:ip', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.params.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Некорректный IP-адрес');
    const settings = getSettings();
    const eventsRows = db.prepare(`
      SELECT e.id, e.server_id, s.name AS server_name, e.ts, e.category, e.event_type, e.severity, e.title, e.summary, e.dst_port, e.username, e.count
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE e.src_ip = ?
      ORDER BY e.ts DESC, e.id DESC
      LIMIT 100
    `).all(ip);
    const alertsRows = db.prepare(`
      SELECT a.id, a.server_id, s.name AS server_name, a.severity, a.status, a.title, a.first_seen_at, a.last_seen_at, a.event_count
      FROM plg_sirena_alerts a
      LEFT JOIN servers s ON s.id = a.server_id
      WHERE a.src_ip = ?
      ORDER BY a.last_seen_at DESC
      LIMIT 50
    `).all(ip);
    const blocksRows = db.prepare(`
      SELECT b.*, s.name AS server_name
      FROM plg_sirena_blocks b
      LEFT JOIN servers s ON s.id = b.server_id
      WHERE b.ip = ? AND b.active = 1
    `).all(ip);
    const nodeSummary = db.prepare(`
      SELECT e.server_id, COALESCE(s.name, '#' || e.server_id) AS server_name,
        COALESCE(SUM(e.count), 0) AS events, MIN(e.ts) AS first_seen, MAX(e.ts) AS last_seen
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE e.src_ip = ?
      GROUP BY e.server_id
      ORDER BY events DESC
    `).all(ip);
    res.json({
      ip,
      is_protected: isProtectedIp(ip, settings.allowlist_ips),
      nodes: nodeSummary,
      events: eventsRows,
      alerts: alertsRows,
      active_blocks: blocksRows,
    });
  }));

  router.post('/response/block-ip-global', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.body?.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Некорректный IP-адрес');
    const settings = getSettings();
    if (isProtectedIp(ip, settings.allowlist_ips)) {
      throw new HttpError(400, 'Этот IP защищён (локальный, служебный или в белом списке)');
    }
    const ttlMinutes = req.body?.ttl_minutes ? clampInt(req.body.ttl_minutes, 1, 525600, 1440) : 0;
    const reason = sanitizeSingleLine(req.body?.reason || 'Глобальная блокировка Сирены', 240);
    const actor = operatorActor(req);
    const servers = db.prepare(`
      SELECT s.* FROM servers s
      JOIN plg_sirena_nodes n ON n.server_id = s.id
      WHERE n.installed = 1 AND s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();
    const blocked = [];
    const failed = [];
    for (const server of servers) {
      try {
        const outcome = await ssh.runExclusive(server.id, async () => {
          const result = await blockTargets(server, [ip], ttlMinutes, reason, actor);
          const item = result.get(ip);
          if (!item || item.error) {
            throw new HttpError(502, item?.error || 'Нода не подтвердила блокировку');
          }
          const saved = db.prepare('SELECT backend FROM plg_sirena_blocks WHERE server_id = ? AND ip = ? AND active = 1').get(server.id, ip);
          return saved?.backend || 'nftables';
        });
        blocked.push({ server_id: server.id, name: server.name, backend: outcome });
        logEvent('warn', `Сирена: глобально заблокирован IP ${ip} на ноде «${server.name}» (${reason})`, server.id);
      } catch (err) {
        failed.push({ server_id: server.id, name: server.name, error: err instanceof Error ? err.message : String(err) });
      }
    }
    recordAuditAction(null, actor, 'global_block_ip', `Глобальный бан ${ip}: заблокировано на ${blocked.length} нод(ах), ошибок: ${failed.length}`);
    notifyLive();
    res.json({ ok: true, ip, blocked, failed });
  }));
}
