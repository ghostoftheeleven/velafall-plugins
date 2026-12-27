import {
  CLOSED_ALERT_STATUSES, VALID_ALERT_STATUSES, VALID_SEVERITIES, clampInt, isProtectedIp, nowIso,
  parseJsonSafe, sanitizeSingleLine,
} from './shared.mjs';

export function registerIncidentRoutes({
  ctx, requireOperator, fail2ban, fail2banFleet, studio, operatorActor, recordAuditAction,
  incidentAuditDetail, refreshNodeCounters, notifyLive, selectedIds,
}) {
  const { HttpError, router, asyncHandler, db, parseId, transaction } = ctx;
  function likeContains(value) {
    return '%' + String(value).replace(/[\\%_]/g, ch => '\\' + ch) + '%';
  }

  function alertsFilterWhere(input, { strict = false } = {}) {
    const source = input || {};
    const keys = ['status', 'severity', 'server_id', 'rule_id', 'q', 'idle_hours', 'max_id'];
    if (strict) {
      if (!Object.keys(source).every(key => keys.includes(key))) throw new HttpError(400, 'Неизвестное поле фильтра инцидентов');
      if (!Number.isSafeInteger(source.max_id) || source.max_id < 1) throw new HttpError(400, 'Фильтр требует max_id');
    }
    const where = [];
    const params = [];
    if (source.status !== undefined && source.status !== '') {
      const status = String(source.status);
      if (!VALID_ALERT_STATUSES.has(status)) throw new HttpError(400, 'Недопустимый статус фильтра');
      where.push('a.status = ?');
      params.push(status);
    }
    if (source.severity !== undefined && source.severity !== '') {
      const severity = String(source.severity);
      if (!VALID_SEVERITIES.has(severity)) throw new HttpError(400, 'Недопустимая критичность фильтра');
      where.push('a.severity = ?');
      params.push(severity);
    }
    if (source.server_id !== undefined && source.server_id !== '') {
      const sid = Number(source.server_id);
      if (!Number.isSafeInteger(sid) || sid <= 0) throw new HttpError(400, 'Некорректная нода фильтра');
      where.push('a.server_id = ?');
      params.push(sid);
    }
    if (source.rule_id !== undefined && source.rule_id !== '') {
      const ruleId = String(source.rule_id);
      if (ruleId.length > 80) throw new HttpError(400, 'Слишком длинный идентификатор правила');
      where.push('a.rule_id = ?');
      params.push(ruleId);
    }
    if (source.q !== undefined && source.q !== '') {
      const q = String(source.q).trim();
      if (q.length > 200) throw new HttpError(400, 'Слишком длинный поисковый запрос');
      const needle = likeContains(q);
      where.push(`(a.title LIKE ? ESCAPE '\\' OR a.src_ip LIKE ? ESCAPE '\\' OR a.username LIKE ? ESCAPE '\\'
        OR COALESCE((SELECT name FROM servers WHERE id = a.server_id), a.server_label, '') LIKE ? ESCAPE '\\')`);
      params.push(needle, needle, needle, needle);
    }
    if (source.idle_hours !== undefined && source.idle_hours !== '') {
      const hours = Number(source.idle_hours);
      if (!Number.isFinite(hours) || hours < 1 || hours > 8760) throw new HttpError(400, 'Некорректный срок без новых событий');
      where.push('a.last_seen_at < ?');
      params.push(new Date(Date.now() - hours * 3600000).toISOString());
    }
    if (source.max_id !== undefined && source.max_id !== '') {
      const maxId = Number(source.max_id);
      if (!Number.isSafeInteger(maxId) || maxId <= 0) throw new HttpError(400, 'Некорректный max_id');
      where.push('a.id <= ?');
      params.push(maxId);
    }
    return { where, params, whereSql: where.length ? `WHERE ${where.join(' AND ')}` : '' };
  }

  router.get('/alerts', asyncHandler(async (req, res) => {
    requireOperator(req);
    const limit = clampInt(req.query.limit, 1, 500, 50);
    const offset = clampInt(req.query.offset, 0, 100000, 0);
    const { whereSql, params, where } = alertsFilterWhere(req.query || {});

    const totalRow = db.prepare(`SELECT COUNT(*) AS c FROM plg_sirena_alerts a ${whereSql}`).get(...params);

    const cntRows = db.prepare('SELECT status, COUNT(*) AS c FROM plg_sirena_alerts GROUP BY status').all();
    const counts = { open: 0, ack: 0, investigating: 0, contained: 0, resolved: 0, false_positive: 0 };
    for (const r of cntRows) {
      if (r.status in counts) counts[r.status] = Number(r.c || 0);
    }

    const activeBlock = db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE active = 1 AND server_id = ? AND ip = ?');

    const rows = db.prepare(`
      SELECT a.*, coalesce(s.name,a.server_label) AS server_name,
        (SELECT COUNT(*) FROM plg_sirena_alert_events ae WHERE ae.alert_id = a.id) AS linked_events_count,
        (SELECT COUNT(*) FROM plg_sirena_alert_notes an WHERE an.alert_id = a.id) AS notes_count
      FROM plg_sirena_alerts a
      LEFT JOIN servers s ON s.id = a.server_id
      ${whereSql}
      ORDER BY a.last_seen_at DESC, a.id DESC
      LIMIT ? OFFSET ?
    `).all(...params, limit, offset).map((a) => ({
      ...a,
      is_manual: Boolean(a.is_manual),
      tags: parseJsonSafe(a.tags_json || '[]', []),
      linked_events_count: Number(a.linked_events_count || 0),
      notes_count: Number(a.notes_count || 0),
      responses: db.prepare('SELECT actor, action, created_at FROM plg_sirena_responses WHERE alert_id = ? ORDER BY id DESC').all(a.id),
      is_blocked: Boolean(a.src_ip && activeBlock.get(a.server_id, a.src_ip)),
      fail2ban: a.rule_id === 'ssh_bruteforce' && a.src_ip ? fail2ban.ban(a.server_id, a.src_ip) : null,
    }));

    const sshSummary = db.prepare(`
      SELECT COUNT(*) AS alerts, COUNT(DISTINCT src_ip) AS ips, COUNT(DISTINCT server_id) AS nodes
      FROM plg_sirena_alerts WHERE status = 'open' AND rule_id = 'ssh_bruteforce'
    `).get();
    const maxId = Number(db.prepare('SELECT COALESCE(MAX(id),0) AS id FROM plg_sirena_alerts').get()?.id || 0);
    let groups;
    if (req.query.groups === '1' || req.query.groups === 'true') {
      const groupWhere = [...where];
      const groupParams = [...params];
      const ruleIndex = groupWhere.indexOf('a.rule_id = ?');
      if (ruleIndex >= 0) {
        groupWhere.splice(ruleIndex, 1);
        groupParams.splice(ruleIndex, 1);
      }
      const groupSql = groupWhere.length ? `WHERE ${groupWhere.join(' AND ')}` : '';
      const closedIn = CLOSED_ALERT_STATUSES.map(() => '?').join(',');
      groups = db.prepare(`
        SELECT a.rule_id, MAX(a.title) AS label, MAX(a.title) AS title, COUNT(*) AS count,
          SUM(CASE WHEN a.severity='critical' AND a.status NOT IN (${closedIn}) THEN 1 ELSE 0 END) AS critical,
          SUM(CASE WHEN a.status NOT IN (${closedIn}) THEN 1 ELSE 0 END) AS closable,
          COUNT(DISTINCT a.src_ip) AS ips, COUNT(DISTINCT a.server_id) AS servers,
          MAX(a.last_seen_at) AS last_seen_at
        FROM plg_sirena_alerts a ${groupSql}
        GROUP BY a.rule_id ORDER BY count DESC, a.rule_id LIMIT 50
      `).all(...CLOSED_ALERT_STATUSES, ...CLOSED_ALERT_STATUSES, ...groupParams).map(row => ({
        rule_id: row.rule_id, label: row.label, title: row.title,
        count: Number(row.count || 0), critical: Number(row.critical || 0), closable: Number(row.closable || 0),
        ips: Number(row.ips || 0), servers: Number(row.servers || 0), last_seen_at: row.last_seen_at,
      }));
    }
    const closedPh = CLOSED_ALERT_STATUSES.map(() => '?').join(',');
    const closableRow = db.prepare(`SELECT COUNT(*) AS c FROM plg_sirena_alerts a
      ${whereSql ? whereSql + ` AND a.status NOT IN (${closedPh})` : `WHERE a.status NOT IN (${closedPh})`}`)
      .get(...params, ...CLOSED_ALERT_STATUSES);
    const fleet = req.user?.role === 'admin' ? fail2banFleet().totals : null;
    res.json(studio.scoped(req,{ alerts: rows, total: Number(totalRow?.c || 0), counts, ssh_summary: sshSummary,
      max_id: maxId, closable: Number(closableRow?.c || 0), ...(groups ? { groups } : {}),
      ...(fleet ? { fail2ban_summary: { inactive: fleet.nodes - fleet.active, nodes: fleet.nodes, prevented: fleet.prevented } } : {}) }));
  }));

  router.patch('/alerts/:id', asyncHandler(async (req, res) => {
    requireOperator(req);
    const id = parseId(req.params.id);
    const b = req.body || {};
    const existing = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(id);
    if (!existing) throw new HttpError(404, 'Инцидент не найден');

    const status = b.status !== undefined ? String(b.status) : existing.status;
    if (!VALID_ALERT_STATUSES.has(status)) {
      throw new HttpError(400, 'Недопустимый статус инцидента');
    }
    const severity = b.severity !== undefined ? String(b.severity) : existing.severity;
    if (!VALID_SEVERITIES.has(severity)) {
      throw new HttpError(400, 'Недопустимая критичность инцидента');
    }
    const title = b.title !== undefined ? sanitizeSingleLine(b.title, 200) || existing.title : existing.title;
    const description = b.description !== undefined ? String(b.description || '').slice(0, 2000) : existing.description;
    const hypothesis = b.hypothesis !== undefined ? String(b.hypothesis || '').slice(0, 2000) : (existing.hypothesis || '');
    const resolutionNote = b.resolution_note !== undefined ? String(b.resolution_note || '').slice(0, 2000) : (existing.resolution_note || '');
    const tags = Array.isArray(b.tags)
      ? [...new Set(b.tags.map((t) => sanitizeSingleLine(t, 32)).filter(Boolean))].slice(0, 12)
      : parseJsonSafe(existing.tags_json || '[]', []);

    const now = nowIso();
    const actor = operatorActor(req);
    transaction(() => {
      db.prepare(`
        UPDATE plg_sirena_alerts
        SET status = ?, severity = ?, title = ?, description = ?, hypothesis = ?, resolution_note = ?, tags_json = ?, updated_at = ?
        WHERE id = ?
      `).run(status, severity, title, description, hypothesis, resolutionNote, JSON.stringify(tags), now, id);
      if (existing.status !== status) {
        recordAuditAction(id, actor, 'status_change', incidentAuditDetail(existing, existing.status, status), now);
      }
      if (b.title !== undefined || b.hypothesis !== undefined || b.resolution_note !== undefined || b.tags !== undefined) {
        recordAuditAction(id, actor, 'case_update', `Обновлена карточка инцидента #${id} «${title}»`, now);
      }
    });
    refreshNodeCounters([existing.server_id]);
    notifyLive();
    const updated = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(id);
    res.json(studio.scoped(req,{ alert: { ...updated, is_manual: Boolean(updated.is_manual), tags: parseJsonSafe(updated.tags_json || '[]', []) } }));
  }));

  router.post('/alerts/bulk-status', asyncHandler(async (req, res) => {
    requireOperator(req);
    const nextStatus = String(req.body?.status || '');
    if (!['ack', 'resolved', 'false_positive'].includes(nextStatus)) {
      throw new HttpError(400, 'Недопустимый целевой статус');
    }
    const noteRaw = req.body?.note;
    if (noteRaw !== undefined && typeof noteRaw !== 'string') throw new HttpError(400, 'Комментарий должен быть строкой');
    const note = String(noteRaw || '').trim().slice(0, 1000);
    if (noteRaw !== undefined && noteRaw.length > 1000) throw new HttpError(400, 'Комментарий не должен превышать 1000 символов');
    const now = nowIso();
    const actor = operatorActor(req);
    let updated = 0;
    transaction(() => {
      let rows;
      if (req.body?.filter !== undefined) {
        if (!req.body.filter || typeof req.body.filter !== 'object' || Array.isArray(req.body.filter)) {
          throw new HttpError(400, 'Некорректный фильтр инцидентов');
        }
        const built = alertsFilterWhere(req.body.filter, { strict: true });
        rows = db.prepare(`SELECT * FROM plg_sirena_alerts a ${built.whereSql}`).all(...built.params);
      } else if (req.body?.ids !== undefined) {
        const ids = selectedIds(req.body.ids);
        rows = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id IN (SELECT value FROM json_each(?))')
          .all(JSON.stringify(ids));
      } else {
        const current = String(req.body?.current_status || 'open');
        rows = db.prepare('SELECT * FROM plg_sirena_alerts WHERE status = ?')
          .all(VALID_ALERT_STATUSES.has(current) ? current : 'open');
      }
      const update = db.prepare(`UPDATE plg_sirena_alerts
        SET status=?, resolution_note=coalesce(?, resolution_note), updated_at=? WHERE id=? AND status=?`);
      const affected = new Set();
      for (const row of rows) {
        if (row.status === nextStatus || CLOSED_ALERT_STATUSES.includes(row.status)) continue;
        if (!update.run(nextStatus, note || null, now, row.id, row.status).changes) continue;
        updated++;
        affected.add(row.server_id);
        recordAuditAction(row.id, actor, 'status_change',
          incidentAuditDetail(row, row.status, nextStatus, note ? `Комментарий: ${note}` : ''), now);
      }
      refreshNodeCounters(affected);
    });
    notifyLive();
    res.json({ ok: true, updated });
  }));
}

export function createIncidentQueries({ ctx }) {
  const { db, HttpError } = ctx;
  const eligibleAlert = db.prepare(`
    SELECT * FROM plg_sirena_alerts WHERE id = ? AND rule_id = 'ssh_bruteforce' AND status IN ('open','ack')
  `);
  const linkedLogin = db.prepare(`
    SELECT 1 FROM plg_sirena_events WHERE server_id = ? AND src_ip = ?
      AND event_type = 'ssh_login' AND ts >= ?
    UNION ALL SELECT 1 FROM plg_sirena_alerts WHERE server_id = ? AND src_ip = ?
      AND rule_id = 'ssh_compromise_suspected' AND status NOT IN ('resolved', 'false_positive') LIMIT 1
  `);

  function reviewReason(alert, targetIds, allowlist) {
    if (isProtectedIp(alert.src_ip, allowlist)) return 'Защищённый адрес или белый список';
    const since = new Date(Date.parse(alert.first_seen_at) - 600000).toISOString();
    if (targetIds.some(id => linkedLogin.get(id, alert.src_ip, since, id, alert.src_ip))) {
      return 'Обнаружен успешный вход SSH — нужна ручная проверка';
    }
    return '';
  }

  // Both counts are indexed by server_id. A periodic sweep is limited to
  // installed nodes, while incident edits only touch their own nodes.
  const counters = `UPDATE plg_sirena_nodes AS n SET
    events_total = (SELECT COUNT(*) FROM plg_sirena_events WHERE server_id = n.server_id),
    open_alerts = (SELECT COUNT(*) FROM plg_sirena_alerts WHERE server_id = n.server_id AND status = 'open')`;
  const installed = db.prepare(counters + ' WHERE installed = 1');
  const selected = db.prepare(counters + ' WHERE server_id IN (SELECT value FROM json_each(?))');
  function refreshNodeCounters(ids) {
    if (ids === undefined) return installed.run();
    const targets = [...ids];
    if (targets.length) selected.run(JSON.stringify(targets));
  }

  function selectedIds(ids) {
    if (!Array.isArray(ids) || !ids.length || ids.some(id => !Number.isSafeInteger(id) || id <= 0)) {
      throw new HttpError(400, 'Выберите инциденты');
    }
    return [...new Set(ids)];
  }

  return { refreshNodeCounters, selectedIds, linkedLogin, eligibleAlert, reviewReason };
}
