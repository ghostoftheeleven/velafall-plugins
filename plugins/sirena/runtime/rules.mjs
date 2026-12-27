import { VALID_CATEGORIES, VALID_SEVERITIES, clampInt, nowIso, sanitizeSingleLine } from './shared.mjs';

export function registerRuleRoutes({
  ctx, requireAdmin, alertEngine, operatorActor, recordAuditAction, notifyLive,
}) {
  const { router, asyncHandler, db, HttpError, parseId } = ctx;
  router.get('/rules', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const rows = db.prepare(`
      SELECT r.*, s.name AS server_name
      FROM plg_sirena_custom_rules r
      LEFT JOIN servers s ON s.id = r.server_id
      ORDER BY r.id DESC
    `).all();
    res.json({ rules: rows });
  }));

  router.post('/rules', asyncHandler(async (req, res) => {
    requireAdmin(req);
    if (db.prepare('SELECT count(*) n FROM plg_sirena_custom_rules').get().n>=125) throw new HttpError(409,'Достигнут лимит в 125 правил');
    const b = req.body || {};
    const name = sanitizeSingleLine(b.name || '', 120);
    if (!name) throw new HttpError(400, 'Укажите название правила');
    const serverId = b.server_id ? parseId(b.server_id) : null;
    const category = b.category && VALID_CATEGORIES.has(String(b.category)) ? String(b.category) : null;
    const eventType = b.event_type ? sanitizeSingleLine(b.event_type, 64) : null;
    const matchText = sanitizeSingleLine(b.match_text || '', 240);
    if (!category && !eventType && !matchText) {
      throw new HttpError(400, 'Укажите хотя бы одно условие (категория, тип события или текст)');
    }
    const threshold = clampInt(b.threshold, 1, 1000, 1);
    const windowSec = clampInt(b.window_sec, 10, 86400, 300);
    const severity = VALID_SEVERITIES.has(String(b.severity || '')) ? String(b.severity) : 'medium';
    const mitreTactic = b.mitre_tactic ? sanitizeSingleLine(b.mitre_tactic, 64) : null;
    const mitreTechnique = b.mitre_technique ? sanitizeSingleLine(b.mitre_technique, 32) : null;
    const notifyTg = b.notify_tg === false ? 0 : 1;
    const now = nowIso();
    const ins = db.prepare(`
      INSERT INTO plg_sirena_custom_rules
        (name, enabled, server_id, category, event_type, match_text, threshold, window_sec, severity, mitre_tactic, mitre_technique, notify_tg, hit_count, created_at)
      VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
    `).run(name, serverId, category, eventType, matchText, threshold, windowSec, severity, mitreTactic, mitreTechnique, notifyTg, now);
    const rule = db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id = ?').get(ins.lastInsertRowid);
    alertEngine.remember(rule,operatorActor(req),now);
    recordAuditAction(null, operatorActor(req), 'custom_rule_created', `Создано правило корреляции «${name}»`, now);
    notifyLive();
    res.json({ ok: true, rule });
  }));

  router.patch('/rules/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const existing = db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id = ?').get(id);
    if (!existing) throw new HttpError(404, 'Правило не найдено');
    if(existing.v2_json)throw new HttpError(409,'Откройте редактор версий правил');
    alertEngine.remember(existing,'migration',existing.created_at);
    const b = req.body || {};
    const name = b.name !== undefined ? (sanitizeSingleLine(b.name, 120) || existing.name) : existing.name;
    const enabled = b.enabled !== undefined ? (b.enabled ? 1 : 0) : existing.enabled;
    const severity = b.severity && VALID_SEVERITIES.has(String(b.severity)) ? String(b.severity) : existing.severity;
    const threshold = b.threshold !== undefined ? clampInt(b.threshold, 1, 1000, existing.threshold) : existing.threshold;
    const windowSec = b.window_sec !== undefined ? clampInt(b.window_sec, 10, 86400, existing.window_sec) : existing.window_sec;
    const notifyTg = b.notify_tg !== undefined ? (b.notify_tg ? 1 : 0) : existing.notify_tg;
    db.prepare(`
      UPDATE plg_sirena_custom_rules
      SET version = version+1, name = ?, enabled = ?, severity = ?, threshold = ?, window_sec = ?, notify_tg = ?
      WHERE id = ?
    `).run(name, enabled, severity, threshold, windowSec, notifyTg, id);
    notifyLive();
    const next=db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id = ?').get(id);
    alertEngine.remember(next,operatorActor(req));
    recordAuditAction(null,operatorActor(req),'custom_rule_updated','Правило №'+id+' · v'+next.version);
    res.json({ok:true,rule:next});
  }));

  router.delete('/rules/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const prior=db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id=?').get(id);
    if(prior)alertEngine.remember(prior,'migration',prior.created_at);
    const info = db.prepare('DELETE FROM plg_sirena_custom_rules WHERE id = ?').run(id);
    if(info.changes)recordAuditAction(null,operatorActor(req),'custom_rule_deleted','Удалено правило №'+id);
    if (!info.changes) throw new HttpError(404, 'Правило не найдено');
    notifyLive();
    res.json({ ok: true });
  }));
}
