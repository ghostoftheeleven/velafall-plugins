import { isIP } from 'node:net';
import { randomUUID } from 'node:crypto';
import { isProtectedIp, nowIso, sanitizeSingleLine } from './shared.mjs';

export function createAutomation({
  ctx, loadLocalServer, loadEnabledExclusions, exclusionMatches, getSettings, isIpBannedByFail2ban,
  linkedLogin, blockTargets, recordAuditAction, requireAdmin, operatorActor,
}) {
  const { db, HttpError, migration, router, asyncHandler } = ctx;
  // Only an open SSH incident with a new agent sample can trigger a live decision.
  const automationById = db.prepare('SELECT * FROM plg_sirena_automation WHERE id = ?');
  const automationNode = db.prepare('SELECT 1 FROM plg_sirena_nodes WHERE server_id = ? AND installed = 1');
  const automationAlert = db.prepare(`SELECT a.* FROM plg_sirena_alerts a
    WHERE a.server_id = ? AND a.rule_id = 'ssh_bruteforce' AND a.status = 'open'
      AND a.is_manual = 0 AND a.sample_event_id = ? AND a.src_ip = ?`);
  const automationCounts = db.prepare(`SELECT server_id, SUM(count) AS hits
    FROM plg_sirena_events WHERE src_ip = ? AND event_type = 'ssh_failed' AND category = 'ssh'
      AND server_id IN (SELECT server_id FROM plg_sirena_nodes WHERE installed = 1)
      AND ts >= ? AND ts <= ? AND (auto_since >= ? OR ? = 1)
    GROUP BY server_id HAVING SUM(count) >= ?`);
  const recentAutomation = db.prepare(`SELECT COUNT(*) AS n FROM plg_sirena_decisions
    WHERE server_id = ? AND ip = ? AND outcome = 'blocked' AND ts >= ?`);
  const automationLimit = db.prepare(`SELECT COUNT(*) AS n FROM plg_sirena_decisions
    WHERE server_id = ? AND outcome IN ('pending','blocked','failed') AND ts >= ?`);
  const automationLog = db.prepare(`INSERT INTO plg_sirena_decisions
    (rule_id, name, server_id, ip, alert_id, hits, minutes, outcome, detail, ts)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  const ago = minutes => new Date(Date.now() - minutes * 60000).toISOString();

  function automationRule(input) {
    const { server_id, threshold, window_min, min_nodes, duration_min, repeat_min, limit_hour } = input || {};
    const name = typeof input?.name === 'string' ? sanitizeSingleLine(input.name, 80) : '';
    if (!name || !Number.isSafeInteger(server_id) || server_id < 1 ||
        !Number.isInteger(threshold) || threshold < 5 || threshold > 1000 ||
        ![1, 5, 10].includes(window_min) || ![1, 2, 3].includes(min_nodes) ||
        ![15, 60, 360, 1440].includes(duration_min) ||
        ![15, 60, 360, 1440, 4320, 10080].includes(repeat_min) || repeat_min < duration_min ||
        !Number.isInteger(limit_hour) || limit_hour < 1 || limit_hour > 5) {
      throw new HttpError(400, 'Проверьте ноду, порог, окно, сроки и лимит правила');
    }
    loadLocalServer(server_id);
    if (!automationNode.get(server_id)) throw new HttpError(400, 'Выберите ноду с установленной Сиреной');
    return { name, server_id, threshold, window_min, min_nodes, duration_min, repeat_min, limit_hour };
  }

  function excludedFromAutomation(sid, alert) {
    const sample = db.prepare('SELECT * FROM plg_sirena_events WHERE id = ?').get(alert.sample_event_id);
    return !sample || loadEnabledExclusions().some(ex => exclusionMatches(ex, sid, sample, alert.rule_id) ||
      exclusionMatches(ex, sid, alert, alert.rule_id));
  }

  function automationDecision(rule, alert, preview = false) {
    const ip = alert.src_ip;
    const sid = rule.server_id;
    const windowStart = ago(rule.window_min);
    const since = !preview && rule.started_at > windowStart ? rule.started_at : windowStart;
    const counts = automationCounts.all(ip, since, nowIso(), since, Number(preview), rule.threshold);
    const hits = counts.find(c => c.server_id === sid)?.hits;
    if (!hits || counts.length < rule.min_nodes) return null;
    const minutes = recentAutomation.get(sid, ip, ago(7 * 1440)).n ? rule.repeat_min : rule.duration_min;
    const decision = { ip, alert_id: alert.id, hits, minutes };
    const skip = detail => ({ ...decision, detail });
    if (isProtectedIp(ip, getSettings().allowlist_ips) || ip.includes('%') ||
        (isIP(ip) === 6 && (!/^[23]/i.test(ip) || ip !== new URL(`http://[${ip}]/`).hostname.slice(1, -1)))) {
      return skip('Защищённый адрес или нестандартная запись IP');
    }
    if (db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE server_id = ? AND ip = ? AND active = 1').get(sid, ip)) {
      return skip('Действующая блокировка');
    }
    if (isIpBannedByFail2ban(sid, ip)) return skip('Уже заблокирован Fail2ban');
    if (linkedLogin.get(sid, ip, ago(1440), sid, ip)) return skip('Успешный вход SSH или подозрение на компрометацию');
    if (excludedFromAutomation(sid, alert)) return skip('Исключение или нет исходного события');
    if (db.prepare(`SELECT 1 FROM plg_sirena_block_history WHERE server_id = ? AND ip = ?
        AND action = 'Снята' AND ts >= ?`).get(sid, ip, ago(1440))) return skip('Ручное снятие за последние сутки');
    if (automationLimit.get(sid, ago(60)).n >= rule.limit_hour) return skip('Достигнут часовой лимит ноды');
    return decision;
  }

  function logDecision(rule, d, outcome, detail) {
    return automationLog.run(rule.id, rule.name, rule.server_id, d.ip, d.alert_id, d.hits, d.minutes,
      outcome, detail || '', nowIso()).lastInsertRowid;
  }

  // pullNodeEvents owns the node lock. Run after committing the complete batch, including successful logins.
  async function runAutomation(server, samples, logins) {
    if (!samples.size || migration.isBackgroundPaused()) return;
    const rule = db.prepare("SELECT * FROM plg_sirena_automation WHERE server_id = ? AND mode IN ('simulate','live')").get(server.id);
    if (!rule) return;
    automationRule(rule);
    const first = rule.revision;
    let simulated = db.prepare(`SELECT COUNT(*) AS n FROM plg_sirena_decisions
      WHERE rule_id = ? AND outcome = 'simulated' AND ts >= ? AND ts >= ?`).get(rule.id, rule.started_at, ago(60)).n;
    for (const [ip, sampleId] of samples) {
      if (automationById.get(rule.id)?.revision !== first || migration.isBackgroundPaused()) return;
      const alert = automationAlert.get(server.id, sampleId, ip);
      if (!alert) continue;
      const d = automationDecision(rule, alert);
      if (!d) continue;
      if (logins.has(ip)) d.detail = 'Успешный вход SSH в текущем пакете';
      if (!d.detail && rule.mode === 'simulate' && simulated + automationLimit.get(server.id, ago(60)).n >= rule.limit_hour) {
        d.detail = 'Достигнут часовой лимит ноды';
      }
      if (d.detail || rule.mode === 'simulate') {
        const outcome = d.detail ? 'skipped' : 'simulated';
        if (!db.prepare(`SELECT 1 FROM plg_sirena_decisions WHERE rule_id = ? AND ip = ?
            AND outcome = ? AND detail = ? AND ts >= ?`).get(rule.id, ip, outcome, d.detail || '', ago(rule.window_min))) {
          logDecision(rule, d, outcome, d.detail);
          if (outcome === 'simulated') simulated++;
        }
        continue;
      }
      const decisionId = logDecision(rule, d, 'pending', 'Проверка ноды');
      let outcome = 'failed', detail = '';
      try {
        const result = await blockTargets(server, [ip], d.minutes, `Авто · ${rule.name}`, `sirena-auto:${decisionId}`, () => {
          if (migration.isBackgroundPaused() || automationById.get(rule.id)?.revision !== first ||
              !automationAlert.get(server.id, sampleId, ip) || !automationNode.get(server.id)) return false;
          return !excludedFromAutomation(server.id, alert) && !linkedLogin.get(server.id, ip, ago(1440), server.id, ip);
        });
        const r = result.get(ip);
        outcome = r.state;
        detail = r.error || '';
      } catch (err) {
        detail = sanitizeSingleLine(err?.message || 'Нет подтверждения ноды', 240);
      }
      db.prepare('UPDATE plg_sirena_decisions SET outcome = ?, detail = ? WHERE id = ?').run(outcome, detail, decisionId);
      recordAuditAction(alert.id, 'sirena-auto', 'auto_block', `${rule.name} · ${ip} · ${outcome} · ${d.minutes} мин. ${detail}`);
      if (outcome === 'failed') break;
    }
  }

  function registerRoutes() {
    router.get('/automation', asyncHandler(async (req, res) => {
      requireAdmin(req);
      const rules = db.prepare('SELECT * FROM plg_sirena_automation ORDER BY id DESC').all();
      const decisions = db.prepare(`SELECT d.*, b.id AS block_id, b.created_at, b.expires_at
      FROM plg_sirena_decisions d LEFT JOIN plg_sirena_blocks b
        ON b.server_id = d.server_id AND b.ip = d.ip AND b.active = 1 AND b.created_by = 'sirena-auto:' || d.id
      ORDER BY d.id DESC LIMIT 50`).all();
      res.json({ rules, decisions });
    }));

    router.post('/automation/preview', asyncHandler(async (req, res) => {
      requireAdmin(req);
      const rule = automationRule(req.body);
      const rows = db.prepare(`SELECT * FROM plg_sirena_alerts WHERE server_id = ? AND rule_id = 'ssh_bruteforce'
      AND status = 'open' AND is_manual = 0 AND src_ip IS NOT NULL AND last_seen_at >= ?
      ORDER BY last_seen_at DESC, id DESC LIMIT 101`).all(rule.server_id, ago(rule.window_min));
      const decisions = rows.slice(0, 100).map(row => automationDecision(rule, row, true)).filter(Boolean);
      let remaining = rule.limit_hour - automationLimit.get(rule.server_id, ago(60)).n;
      for (const d of decisions) {
        if (!d.detail && remaining-- <= 0) d.detail = 'Достигнут часовой лимит ноды';
      }
      res.json({ decisions, truncated: rows.length > 100 });
    }));

    router.post('/automation', asyncHandler(async (req, res) => {
      requireAdmin(req);
      const r = automationRule(req.body);
      if (req.body.id !== undefined) {
        const { id, revision } = req.body;
        const old = Number.isSafeInteger(id) && automationById.get(id);
        if (!old || old.revision !== revision || old.server_id !== r.server_id) {
          throw new HttpError(409, 'Правило изменилось. Обновите список');
        }
        db.prepare(`UPDATE plg_sirena_automation SET name=?, threshold=?, window_min=?, min_nodes=?,
        duration_min=?, repeat_min=?, limit_hour=?, mode='simulate', started_at=?, revision=? WHERE id=?`)
          .run(r.name, r.threshold, r.window_min, r.min_nodes, r.duration_min, r.repeat_min, r.limit_hour, nowIso(), randomUUID(), id);
        recordAuditAction(null, operatorActor(req), 'automation_edit', `${r.name} · нода #${r.server_id} · симуляция`);
        return res.json({ ok: true, id });
      }
      if (db.prepare('SELECT 1 FROM plg_sirena_automation WHERE server_id = ?').get(r.server_id)) {
        throw new HttpError(409, 'Для этой ноды уже есть правило. Удалите его перед заменой');
      }
      const result = db.prepare(`INSERT INTO plg_sirena_automation
      (name, server_id, threshold, window_min, min_nodes, duration_min, repeat_min, limit_hour, mode, started_at, revision)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'simulate', ?, ?)`).run(r.name, r.server_id, r.threshold, r.window_min,
          r.min_nodes, r.duration_min, r.repeat_min, r.limit_hour, nowIso(), randomUUID());
      recordAuditAction(null, operatorActor(req), 'automation_create', `${r.name} · нода #${r.server_id} · симуляция`);
      res.json({ ok: true, id: result.lastInsertRowid });
    }));

    router.post('/automation/mode', asyncHandler(async (req, res) => {
      requireAdmin(req);
      const { id, revision, mode, confirm } = req.body || {};
      if (!Number.isSafeInteger(id) || !['off', 'simulate', 'live', 'delete'].includes(mode)) throw new HttpError(400, 'Неверный режим');
      const r = automationById.get(id);
      if (!r || r.revision !== revision) throw new HttpError(409, 'Правило изменилось. Обновите список');
      if (mode === 'live') {
        if (r.mode !== 'simulate' || confirm !== true) throw new HttpError(400, 'Требуется подтверждение после симуляции');
        automationRule(r);
      }
      if (mode === 'delete') db.prepare('DELETE FROM plg_sirena_automation WHERE id = ?').run(id);
      else db.prepare('UPDATE plg_sirena_automation SET mode = ?, started_at = ?, revision = ? WHERE id = ?')
        .run(mode, nowIso(), randomUUID(), id);
      recordAuditAction(null, operatorActor(req), 'automation_mode', `${r.name} · нода #${r.server_id} · ${mode}`);
      res.json({ ok: true });
    }));
  }

  return { runAutomation, registerRoutes };
}
