import { CLOSED_ALERT_STATUSES, VALID_CATEGORIES, nowIso } from './shared.mjs';

export function createExclusionReader(db, exclusionMatches) {
  function loadEnabledExclusions() {
    return db.prepare('SELECT * FROM plg_sirena_exclusions WHERE enabled = 1 AND (expires_at IS NULL OR expires_at > ?) ORDER BY id ASC').all(nowIso());
  }

  function findMatchingExclusion(exclusions, actionFilter, serverId, item, ruleId = null) {
    for (const ex of exclusions) {
      if (actionFilter && ex.action !== actionFilter) continue;
      if (exclusionMatches(ex, serverId, item, ruleId)) {
        db.prepare('UPDATE plg_sirena_exclusions SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?').run(nowIso(), ex.id);
        return ex;
      }
    }
    return null;
  }

  return { loadEnabledExclusions, findMatchingExclusion };
}

export function registerExclusionRoutes({
  ctx, requireAdmin, exclusionMatches, recordAuditAction, incidentAuditDetail, refreshNodeCounters,
  operatorActor, logEvent, notifyLive, sirenaNormalizeIpOrCidr,
}) {
  const { router, asyncHandler, db, HttpError, parseId, transaction } = ctx;
  router.get('/exclusions', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const rows = db.prepare(`
      SELECT e.*, s.name AS server_name
      FROM plg_sirena_exclusions e
      LEFT JOIN servers s ON s.id = e.server_id
      ORDER BY e.id DESC
    `).all();
    res.json({ exclusions: rows });
  }));

  function validateExclusionInput(input, existing = null) {
    const b = input || {};
    const has = key => Object.hasOwn(b, key);
    const pick = (key, fallback) => has(key) ? b[key] : fallback;
    const text = (key, max) => {
      const value = pick(key, existing?.[key] ?? null);
      return value ? String(value).trim().slice(0, max) : null;
    };
    const nameValue = pick('name', existing?.name ?? 'Правило исключения');
    const name = String(nameValue || '').trim().slice(0, 120) || 'Правило исключения';
    const actionValue = pick('action', existing?.action ?? 'suppress_alerts');
    if (!['suppress_alerts', 'drop_event'].includes(actionValue)) throw new HttpError(400, 'Недопустимое действие исключения');
    const serverValue = pick('server_id', existing?.server_id ?? null);
    let serverId = null;
    if (serverValue !== null && serverValue !== undefined && serverValue !== '') {
      serverId = parseId(serverValue);
      if (!Number.isSafeInteger(serverId) || serverId <= 0) throw new HttpError(400, 'Некорректная нода исключения');
    }
    const categoryValue = text('category', 64);
    if (categoryValue && !VALID_CATEGORIES.has(categoryValue)) throw new HttpError(400, 'Некорректная категория исключения');
    const srcIpValue = text('src_ip', 80);
    const srcIp = srcIpValue ? sirenaNormalizeIpOrCidr(srcIpValue) : null;
    if (srcIpValue && !srcIp) throw new HttpError(400, 'Некорректный IP или подсеть в правиле исключения');
    const result = {
      name,
      action: actionValue,
      server_id: serverId,
      rule_id: text('rule_id', 64),
      category: categoryValue,
      event_type: text('event_type', 64),
      src_ip: srcIp,
      username: text('username', 64),
      process_name: text('process_name', 120),
      cmdline_contains: text('cmdline_contains', 240),
      file_path_contains: text('file_path_contains', 240),
      title_contains: text('title_contains', 240),
      enabled: has('enabled') ? (b.enabled ? 1 : 0) : (existing?.enabled ?? 1),
    };
    if (has('expires_days')) {
      if (b.expires_days === null) result.expires_at = null;
      else {
        const days = Number(b.expires_days);
        if (!Number.isInteger(days) || days < 1 || days > 365) throw new HttpError(400, 'Срок исключения — от 1 до 365 дней');
        result.expires_at = new Date(Date.now() + days * 86400000).toISOString();
      }
    } else result.expires_at = existing?.expires_at ?? null;
    if (!result.rule_id && !result.category && !result.event_type && !result.src_ip && !result.username && !result.process_name
      && !result.cmdline_contains && !result.file_path_contains && !result.title_contains) {
      throw new HttpError(400, 'Укажите хотя бы один критерий исключения (правило, IP, процесс, путь, команда или текст)');
    }
    return result;
  }

  const incidentEvents = db.prepare(`SELECT e.* FROM plg_sirena_alert_events ae
    JOIN plg_sirena_events e ON e.id = ae.event_id WHERE ae.alert_id = ? ORDER BY e.id`);
  function exclusionMatchesIncident(ex, alert) {
    if (exclusionMatches(ex, alert.server_id, alert, alert.rule_id)) return true;
    const rows = incidentEvents.all(alert.id);
    return rows.length > 0 && rows.every(ev => exclusionMatches(ex, ev.server_id, ev, alert.rule_id));
  }

  function openIncidents() {
    const closed = CLOSED_ALERT_STATUSES.map(() => '?').join(',');
    return db.prepare(`SELECT * FROM plg_sirena_alerts WHERE status NOT IN (${closed})`).all(...CLOSED_ALERT_STATUSES);
  }

  function closeIncidentsByExclusion(ex, actor, stamp) {
    let resolvedAlerts = 0;
    const affectedServers = new Set();
    for (const alert of openIncidents()) {
      if (!exclusionMatchesIncident(ex, alert)) continue;
      const note = `Закрыт правилом исключения «${ex.name}».`;
      const changed = db.prepare("UPDATE plg_sirena_alerts SET status='resolved', resolution_note=?, updated_at=? WHERE id=?")
        .run(note, stamp, alert.id).changes;
      if (!changed) continue;
      recordAuditAction(alert.id, actor, 'exclusion_resolve',
        incidentAuditDetail(alert, alert.status, 'resolved', `Применено правило исключения «${ex.name}»`), stamp);
      affectedServers.add(alert.server_id);
      resolvedAlerts++;
    }
    refreshNodeCounters(affectedServers);
    return resolvedAlerts;
  }

  router.post('/exclusions/preview', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const candidate = validateExclusionInput({ ...(req.body || {}), name: req.body?.name || 'Предварительная проверка' });
    const rows = openIncidents().filter(alert => exclusionMatchesIncident(candidate, alert));
    res.json({
      matches: rows.length,
      critical: rows.filter(alert => alert.severity === 'critical').length,
      samples: rows.slice(0, 5).map(alert => ({
        id: alert.id, title: alert.title, severity: alert.severity, status: alert.status,
        server_id: alert.server_id, src_ip: alert.src_ip, rule_id: alert.rule_id,
      })),
    });
  }));

  router.post('/exclusions', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const data = validateExclusionInput(req.body || {});
    const now = nowIso();
    const actor = operatorActor(req);
    let created, resolvedAlerts = 0;
    transaction(() => {
      const ins = db.prepare(`
        INSERT INTO plg_sirena_exclusions
          (name, action, server_id, rule_id, category, event_type, src_ip, username, process_name, cmdline_contains, file_path_contains, title_contains, enabled, hit_count, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
      `).run(data.name, data.action, data.server_id, data.rule_id, data.category, data.event_type, data.src_ip,
        data.username, data.process_name, data.cmdline_contains, data.file_path_contains, data.title_contains,
        data.enabled, data.expires_at, now);
      created = db.prepare('SELECT * FROM plg_sirena_exclusions WHERE id = ?').get(ins.lastInsertRowid);
      if (req.body?.resolve_matching !== false) resolvedAlerts = closeIncidentsByExclusion(created, actor, now);
    });

    logEvent('info', `Сирена: добавлено исключение «${data.name}» (закрыто инцидентов: ${resolvedAlerts})`, data.server_id || undefined);
    notifyLive();
    res.json({ ok: true, exclusion: created, resolved_alerts: resolvedAlerts });
  }));

  router.patch('/exclusions/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const ex = db.prepare('SELECT * FROM plg_sirena_exclusions WHERE id = ?').get(id);
    if (!ex) throw new HttpError(404, 'Правило исключения не найдено');
    const data = validateExclusionInput(req.body || {}, ex);
    const now = nowIso();
    let updated, resolvedAlerts = 0;
    transaction(() => {
      db.prepare(`UPDATE plg_sirena_exclusions SET name=?, action=?, server_id=?, rule_id=?, category=?, event_type=?, src_ip=?,
        username=?, process_name=?, cmdline_contains=?, file_path_contains=?, title_contains=?, enabled=?, expires_at=? WHERE id=?`)
        .run(data.name, data.action, data.server_id, data.rule_id, data.category, data.event_type, data.src_ip,
          data.username, data.process_name, data.cmdline_contains, data.file_path_contains, data.title_contains,
          data.enabled, data.expires_at, id);
      updated = db.prepare('SELECT * FROM plg_sirena_exclusions WHERE id = ?').get(id);
      if (req.body?.resolve_matching === true) resolvedAlerts = closeIncidentsByExclusion(updated, operatorActor(req), now);
    });
    notifyLive();
    res.json({ ok: true, exclusion: updated, resolved_alerts: resolvedAlerts });
  }));

  router.delete('/exclusions/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const info = db.prepare('DELETE FROM plg_sirena_exclusions WHERE id = ?').run(id);
    if (!info.changes) throw new HttpError(404, 'Правило исключения не найдено');
    notifyLive();
    res.json({ ok: true });
  }));
}
