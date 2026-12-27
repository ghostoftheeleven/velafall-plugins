// The security workspace and scheduled Telegram reports use the same
// inventory snapshot, UTC ranges and audit history.
export function registerSirenaSecurityReports({
  ctx, getSettings, getNodesList, requireAdmin, operatorActor, recordAuditAction,
  loadLocalServer, scanNodeHygiene, logEvent, nowIso, parseJsonSafe, clampInt,
  sanitizeSingleLine, closedStatuses,
}) {
  const { db, router, asyncHandler, HttpError, parseId, migration, telegram } = ctx;
  const dayMs = 86400000;
  const reportTypes = ['daily', 'weekly'];
  const readSchedules = db.prepare('SELECT * FROM plg_sirena_reports ORDER BY kind');
  function securitySnapshot(now, checksByServer) {
    const { poll_interval_sec, retention_days } = getSettings();
    const staleSeconds = Math.max(90, 3 * poll_interval_sec);
    const audits = new Map(db.prepare('SELECT * FROM plg_sirena_node_hygiene').all().map(row => [row.server_id, row]));
    const active = new Map(db.prepare(`SELECT server_id, COUNT(*) AS incidents,
      SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) AS critical
      FROM plg_sirena_alerts WHERE status NOT IN (?,?,?) GROUP BY server_id`)
      .all(...closedStatuses).map(row => [row.server_id, row]));
    const nodes = getNodesList().map(n => {
      const audit = audits.get(n.server_id);
      const sync = Date.parse(n.last_sync_at);
      const agent = !n.installed ? 'missing' : n.status === 'error' || n.last_error ? 'error'
        : n.status !== 'running' ? 'stopped' : !Number.isFinite(sync) || sync > now || now - sync > staleSeconds * 1000 ? 'stale' : 'running';
      const checked = Date.parse(audit?.checked_at);
      const checks = parseJsonSafe(audit?.checks_json, []);
      checksByServer?.set(n.server_id, checks);
      const known = Number.isFinite(checked) && checked <= now && audit.max_score > 0 &&
        Array.isArray(checks) && checks.length > 0 && checks.every(c => c && typeof c.title === 'string');
      const score = known ? clampInt(audit.score * 100 / audit.max_score, 0, 100, 0) : null;
      const risk = active.get(n.server_id);
      return {
        ...n, agent, incidents: risk?.incidents || 0, critical: risk?.critical || 0,
        score, audit_stale: known && now - checked > 7 * dayMs, checked_at: audit?.checked_at || null,
        findings: known ? checks.filter(c => c && c.status !== 'pass').sort((a,b) => b.weight - a.weight)
          .slice(0, 3).map(c => sanitizeSingleLine(c.detail || c.title, 120)) : [],
      };
    });
    nodes.sort((a,b) => b.critical - a.critical || Number(a.agent === 'running') - Number(b.agent === 'running')
      || b.incidents - a.incidents || (a.score ?? -1) - (b.score ?? -1) || a.server_id - b.server_id);
    return {
      nodes, staleSeconds, retention_days,
      healthy: nodes.filter(n => n.agent === 'running').length,
      fresh: nodes.filter(n => n.score !== null && !n.audit_stale).length,
      incidents: nodes.reduce((sum,n) => sum + n.incidents, 0),
      critical: nodes.reduce((sum,n) => sum + n.critical, 0),
    };
  }

  function securityReport(kind, now, snapshot) {
    const weekly = kind === 'weekly';
    const date = new Date(now);
    const midnight = Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate());
    const end = midnight - (weekly ? (date.getUTCDay() + 6) % 7 : 0) * dayMs;
    const start = end - (weekly ? 7 : 1) * dayMs;
    const iso = ms => new Date(ms).toISOString();
    const range = [iso(start), iso(end)];
    const events = db.prepare(`SELECT COALESCE(SUM(count),0) AS hits, COUNT(DISTINCT server_id) AS nodes
      FROM plg_sirena_events WHERE ts >= ? AND ts < ?`).get(...range);
    const incidents = db.prepare(`SELECT COUNT(*) AS total, COUNT(*) FILTER(WHERE severity='critical') AS critical
      FROM plg_sirena_alerts WHERE first_seen_at >= ? AND first_seen_at < ?`).get(...range);
    const blocks = db.prepare(`SELECT COUNT(*) AS total FROM plg_sirena_block_history
      WHERE ts >= ? AND ts < ? AND action = 'Заблокирован'`).get(...range).total;
    const period = iso(start).slice(0,10) + (weekly ? ' — ' + iso(end - 1).slice(0,10) : '');
    const lines = [
      'Сирена · ' + (weekly ? 'Отчёт за неделю' : 'Сводка за сутки'),
      period + ' UTC', '',
      `Событий — ${events.hits} · нод с событиями — ${events.nodes}`,
      `Новых инцидентов — ${incidents.total}, из них критических — ${incidents.critical}`,
      `Новых блокировок — ${blocks}`, '',
      'Состояние на момент формирования',
      `Агенты на связи — ${snapshot.healthy} из ${snapshot.nodes.length}`,
      `Свежие проверки — ${snapshot.fresh} из ${snapshot.nodes.length}`,
      `Незакрытые инциденты — ${snapshot.incidents}, критические — ${snapshot.critical}`,
    ];
    const issues = snapshot.nodes.filter(n => n.agent !== 'running' || n.incidents || n.score === null || n.score < 80 || n.audit_stale);
    if (issues.length) lines.push('', 'Требуют внимания · ' + issues.length);
    for (const n of issues.slice(0, 8)) {
      const status = { running: 'на связи', missing: 'нет агента', stale: 'нет синхронизации', stopped: 'остановлен', error: 'ошибка' };
      const audit = n.score == null ? 'нет проверки' : n.audit_stale ? 'проверка устарела' : n.score + '/100';
      lines.push(`• ${sanitizeSingleLine(n.name, 60) || '#' + n.server_id} · ${status[n.agent]} · ${audit} · инцидентов ${n.incidents}`);
    }
    if (issues.length > 8) lines.push(`Ещё нод — ${issues.length - 8}`);
    if (now - start > snapshot.retention_days * dayMs) lines.push('Срок хранения короче отчётного периода. Данные могут быть неполными.');
    return { period, text: lines.join('\n'), events: events.hits, incidents: incidents.total, blocks };
  }

  async function sendScheduledReports(now) {
    const date = new Date(now);
    for (const kind of reportTypes) {
      if (migration.isBackgroundPaused()) return;
      const r = readSchedules.all().find(item => item.kind === kind);
      if (!r.enabled || date.getUTCHours() < r.hour || (kind === 'weekly' && date.getUTCDay() !== 1)) continue;
      const slot = date.toISOString().slice(0,10);
      if (r.slot === slot && (r.sent_at || r.attempts >= 3 || now - Date.parse(r.tried_at) < 3600000)) continue;
      const text = securityReport(kind, now, securitySnapshot(now)).text;
      const stamp = new Date(now).toISOString();
      // Persist the attempt before awaiting Telegram so a restart cannot repeat it on the next poll.
      const claim = db.prepare(`UPDATE plg_sirena_reports SET attempts=CASE WHEN slot=? THEN attempts+1 ELSE 1 END,
        slot=?, tried_at=?, sent_at=NULL WHERE kind=? AND enabled=1 AND tried_at IS ? AND sent_at IS ?`)
        .run(slot, slot, stamp, kind, r.tried_at, r.sent_at);
      if (!claim.changes) continue;
      let sent = false;
      try { sent = await telegram.notify(text) === true; } catch { /* Retry later without storing credentials or transport errors. */ }
      if (sent) db.prepare('UPDATE plg_sirena_reports SET sent_at=? WHERE kind=? AND tried_at=?').run(nowIso(), kind, stamp);
      recordAuditAction(null, 'sirena', sent ? 'report_sent' : 'report_failed',
        `${kind === 'daily' ? 'Сводка за сутки' : 'Отчёт за неделю'} · Telegram · ${sent ? 'отправлено' : 'нет подтверждения'}`);
    }
  }

  function auditOverview(snapshot, since, until, node, checks) {
    const policies = new Map(db.prepare('SELECT * FROM plg_sirena_audit_policy').all().map(p => [p.server_id, p]));
    const history = db.prepare(`SELECT score, checked_at, delta, changes_json, source, delivery
      FROM plg_sirena_audit_history WHERE server_id=? ORDER BY id DESC LIMIT 20`);
    const recommendations = [];
    for (const n of snapshot.nodes) {
      n.audit_policy = policies.get(n.server_id) || { hours: 0, drop_points: 0 };
      n.history = history.all(n.server_id).map(({ changes_json, ...row }) =>
        ({ ...row, changes: parseJsonSafe(changes_json, []) }));
      const add = (priority, title, fix) => recommendations.push({ server_id: n.server_id, priority, title, fix });
      if (n.agent !== 'running') add(1, 'Нет актуальной телеметрии', n.installed ? 'Проверьте агент и синхронизацию' : 'Проверьте необходимость установки агента');
      if (n.audit_policy.error) add(1, 'Сбой аудита по расписанию', 'Проверьте подключение и повторите аудит вручную');
      if (n.score === null || n.audit_stale) add(2, n.score === null ? 'Нет проверки' : 'Проверка устарела', 'Запустите аудит конфигурации');
      else for (const c of checks.get(n.server_id) || []) {
        if (c.status === 'pass') continue;
        add(c.status === 'fail' ? 1 : c.weight >= 15 ? 2 : 3, sanitizeSingleLine(c.title, 120),
          sanitizeSingleLine(c.fix || c.detail || 'Проверьте настройки', 260));
      }
    }
    recommendations.sort((a,b) => a.priority - b.priority);
    const changes = db.prepare(`SELECT * FROM (
      SELECT server_id, checked_at AS ts, changes_json, NULL AS event_id, NULL AS title, NULL AS event_type
      FROM plg_sirena_audit_history WHERE changes_json <> '[]' AND checked_at BETWEEN ? AND ?
        AND (? IS NULL OR server_id=?)
      UNION ALL
      SELECT server_id, ts, details_json, id, title, event_type FROM plg_sirena_events
      WHERE event_type IN ('drift_ssh_key','drift_user_account') AND ts BETWEEN ? AND ?
        AND (? IS NULL OR server_id=?)
    ) ORDER BY ts DESC LIMIT 50`).all(since,until,node,node,since,until,node,node)
      .map(({ changes_json, ...row }) => {
        if (!row.event_id) return { ...row, changes: parseJsonSafe(changes_json, []) };
        const details = parseJsonSafe(changes_json, {});
        const changes = [];
        for (const [field,label] of [['added','Добавлено'],['removed','Удалено']]) {
          if (!Array.isArray(details[field])) continue;
          for (const value of details[field].slice(0, 20)) {
            const match = row.event_type === 'drift_ssh_key'
              ? String(value).match(/^(\/(?:root|home\/[^/\s]+)\/\.ssh\/authorized_keys:[a-f0-9]{16}) /)
              : String(value).match(/^([a-z0-9_.@$-]{1,64}) /i);
            if (match) changes.push(label + ' · ' + match[1]);
          }
        }
        return { ...row, changes };
      });
    return { recommendations, changes };
  }

  router.put('/security/audit', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const { server_id, hours, drop_points } = req.body || {};
    if (!Number.isSafeInteger(server_id) || ![0,6,12,24,168].includes(hours) || ![0,1,5,10,20].includes(drop_points)) {
      throw new HttpError(400, 'Проверьте ноду, период аудита и порог уведомления');
    }
    const server = loadLocalServer(server_id);
    if ((hours || drop_points) && !db.prepare('SELECT 1 FROM plg_sirena_nodes WHERE server_id=? AND installed=1').get(server_id)) {
      throw new HttpError(400, 'Сначала установите агента Сирены');
    }
    const next = hours ? new Date(Date.now() + hours * 3600000).toISOString() : null;
    db.prepare(`INSERT INTO plg_sirena_audit_policy(server_id,hours,drop_points,next_at) VALUES(?,?,?,?)
      ON CONFLICT(server_id) DO UPDATE SET hours=excluded.hours,drop_points=excluded.drop_points,
        next_at=CASE WHEN hours=excluded.hours THEN next_at ELSE excluded.next_at END,
        error=CASE WHEN excluded.hours=0 THEN 0 ELSE error END`).run(server_id,hours,drop_points,next);
    recordAuditAction(null, operatorActor(req), 'audit_schedule', `${server.name} · аудит через ${hours} ч · порог Telegram ${drop_points}`);
    res.json({ ok: true });
  }));

  async function runScheduledAudit() {
    if (migration.isBackgroundPaused()) return;
    // At most one node per poll so slow SSH cannot hold up the whole fleet.
    const due = db.prepare(`SELECT p.server_id, p.hours, p.next_at FROM plg_sirena_audit_policy p
      JOIN servers s ON s.id=p.server_id JOIN plg_sirena_nodes n ON n.server_id=p.server_id
      WHERE n.installed=1 AND s.remote_panel_id IS NULL AND p.hours>0 AND p.next_at<=?
      ORDER BY p.next_at, p.server_id LIMIT 1`).get(nowIso());
    if (!due) return;
    const server = loadLocalServer(due.server_id);
    const next = new Date(Date.now() + due.hours * 3600000).toISOString();
    try {
      await scanNodeHygiene(server, { due: due.next_at, next, hours: due.hours });
    } catch {
      const retry = new Date(Date.now() + 3600000).toISOString();
      db.prepare('UPDATE plg_sirena_audit_policy SET error=1,next_at=? WHERE server_id=? AND next_at=?')
        .run(retry,server.id,next);
      logEvent('warn', 'Сирена · сбой аудита по расписанию', server.id);
    }
  }

  router.get('/security', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const kind = req.query.kind ?? 'daily';
    if (!reportTypes.includes(kind)) throw new HttpError(400, 'Неизвестный период');
    const now = Date.now();
    const checks = new Map();
    const snapshot = securitySnapshot(now, checks);
    const node = req.query.node ? parseId(req.query.node) : null;
    const since = new Date(now - (kind === 'weekly' ? 7 : 1) * dayMs).toISOString();
    const until = new Date(now).toISOString();
    const timeline = db.prepare(`SELECT * FROM (
      SELECT a.id, a.server_id, a.title, a.severity, a.status, a.first_seen_at AS ts, 'created' AS action, '' AS detail
      FROM plg_sirena_alerts a WHERE a.first_seen_at BETWEEN ? AND ? AND (? IS NULL OR a.server_id = ?)
      UNION ALL
      SELECT a.id, a.server_id, a.title, a.severity, a.status, x.created_at, x.action, x.detail
      FROM plg_sirena_audit_actions x JOIN plg_sirena_alerts a ON a.id=x.alert_id
      WHERE x.created_at BETWEEN ? AND ? AND x.action <> 'case_created' AND (? IS NULL OR a.server_id = ?)
    ) ORDER BY ts DESC, id DESC LIMIT 50`).all(since, until, node, node, since, until, node, node);
    const reports = Object.fromEntries(reportTypes.map(type => [type, securityReport(type, now, snapshot)]));
    const audit = auditOverview(snapshot, since, until, node, checks);
    res.json({ ...snapshot, ...audit, timeline, reports, schedules: readSchedules.all() });
  }));

  router.put('/security/reports', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const { kind, enabled, hour } = req.body || {};
    if (!reportTypes.includes(kind) || typeof enabled !== 'boolean' || !Number.isInteger(hour) || hour < 0 || hour > 23) {
      throw new HttpError(400, 'Проверьте тип отчёта, режим и час UTC');
    }
    db.prepare('UPDATE plg_sirena_reports SET enabled=?, hour=? WHERE kind=?').run(Number(enabled), hour, kind);
    recordAuditAction(null, operatorActor(req), 'report_schedule',
      `${kind === 'daily' ? 'Сводка за сутки' : 'Отчёт за неделю'} · Telegram · ${enabled ? hour + ' ч UTC' : 'отключено'}`);
    res.json({ schedules: readSchedules.all() });
  }));

  return { sendScheduledReports, runScheduledAudit };
}
