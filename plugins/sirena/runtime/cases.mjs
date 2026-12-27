import { isIP } from 'node:net';
import { randomUUID } from 'node:crypto';
import {
  TRIAGE_END, TRIAGE_START, VALID_ALERT_STATUSES, VALID_SEVERITIES, extractMarked, nowIso, parseJsonSafe,
  sanitizeSingleLine,
} from './shared.mjs';

export function registerCaseRoutes({
  ctx, requireOperator, loadLocalServer, operatorActor, alertEngine, recordAuditAction, refreshNodeCounters,
  notifyLive, studio, runNodeScript,
}) {
  const { router, asyncHandler, parseId, HttpError, transaction, db, ssh } = ctx;
  function manualEventIds(ids) {
    if (!Array.isArray(ids)) return [];
    return [...new Set(ids.map(Number).filter(id => Number.isInteger(id) && id > 0))].slice(0, 100);
  }

  router.post('/alerts', asyncHandler(async (req, res) => {
    requireOperator(req);
    const b = req.body || {};
    const serverId = parseId(b.server_id);
    const server = loadLocalServer(serverId);
    const title = sanitizeSingleLine(b.title || '', 200);
    if (!title) throw new HttpError(400, 'Укажите заголовок инцидента');
    const severity = VALID_SEVERITIES.has(String(b.severity || '')) ? String(b.severity) : 'medium';
    const status = VALID_ALERT_STATUSES.has(String(b.status || '')) ? String(b.status) : 'investigating';
    const srcIp = b.src_ip ? String(b.src_ip).trim() : null;
    if (srcIp && !isIP(srcIp)) throw new HttpError(400, 'Некорректный IP-адрес');
    const description = String(b.description || '').slice(0, 2000);
    const hypothesis = String(b.hypothesis || '').slice(0, 2000);
    const username = b.username ? sanitizeSingleLine(b.username, 64) : null;
    const processName = b.process_name ? sanitizeSingleLine(b.process_name, 120) : null;
    const pid = Number.isInteger(Number(b.pid)) && Number(b.pid) > 0 ? Number(b.pid) : null;
    const tags = Array.isArray(b.tags)
      ? [...new Set(b.tags.map((t) => sanitizeSingleLine(t, 32)).filter(Boolean))].slice(0, 12)
      : [];
    const eventIds = manualEventIds(b.event_ids);

    const now = nowIso();
    const actor = operatorActor(req);
    let alertId;
    transaction(() => {
      const ins = db.prepare(`
        INSERT INTO plg_sirena_alerts
          (server_id, rule_id, fingerprint, severity, status, title, description, src_ip, username, pid, process_name, event_count, sample_event_id, first_seen_at, last_seen_at, updated_at, is_manual, hypothesis, resolution_note, tags_json)
        VALUES (?, 'manual_case', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, '', ?)
      `).run(
        server.id,
        `manual:${randomUUID()}`,
        severity,
        status,
        title,
        description,
        srcIp,
        username,
        pid,
        processName,
        Math.max(1, eventIds.length),
        eventIds[0] || null,
        now,
        now,
        now,
        hypothesis,
        JSON.stringify(tags),
      );
      alertId = Number(ins.lastInsertRowid);
      alertEngine.linkManual(alertId, eventIds, now);
      recordAuditAction(alertId, actor, 'case_created', `Создано расследование #${alertId} «${title}» на ноде «${server.name}»`, now);
    });
    refreshNodeCounters([server.id]);
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, ...studio.buildCasePayload(alertId) }));
  }));

  router.get('/alerts/:id', asyncHandler(async (req, res) => {
    requireOperator(req);
    const id = parseId(req.params.id);
    res.json(studio.scoped(req,studio.buildCasePayload(id)));
  }));

  router.post('/alerts/:id/events', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');
    const ids = manualEventIds(req.body?.event_ids);
    if (!ids.length) throw new HttpError(400, 'Укажите хотя бы одно событие для привязки');
    const note = sanitizeSingleLine(req.body?.note || '', 240);
    const now = nowIso();
    let linked = 0;
    transaction(() => {
      linked = alertEngine.linkManual(alertId, ids, now, note);
      const totalLinked = Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_alert_events WHERE alert_id = ?').get(alertId)?.c || 0);
      db.prepare('UPDATE plg_sirena_alerts SET event_count = MAX(event_count, ?), updated_at = ? WHERE id = ?').run(totalLinked, now, alertId);
      if (linked > 0) {
        recordAuditAction(alertId, operatorActor(req), 'events_linked', `Привязано событий к инциденту #${alertId}: ${linked}`, now);
      }
    });
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, linked, ...studio.buildCasePayload(alertId) }));
  }));

  router.delete('/alerts/:id/events/:eventId', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const eventId = parseId(req.params.eventId);
    transaction(() => {
      if (!alertEngine.unlink(alertId, eventId)) throw new HttpError(404, 'Связь события с инцидентом не найдена');
      recordAuditAction(alertId, operatorActor(req), 'event_unlinked', `Отвязано событие #${eventId} от инцидента #${alertId}`);
    });
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, ...studio.buildCasePayload(alertId) }));
  }));

  router.post('/alerts/:id/notes', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');
    const content = String(req.body?.content || '').trim().slice(0, 8000);
    if (!content) throw new HttpError(400, 'Текст заметки не может быть пустым');
    const title = sanitizeSingleLine(req.body?.title || '', 140);
    const now = nowIso();
    const actor = operatorActor(req);
    transaction(() => {
      db.prepare(`
        INSERT INTO plg_sirena_alert_notes (alert_id, actor, kind, title, content, created_at)
        VALUES (?, ?, 'note', ?, ?, ?)
      `).run(alertId, actor, title, content, now);
      db.prepare('UPDATE plg_sirena_alerts SET updated_at = ? WHERE id = ?').run(now, alertId);
      recordAuditAction(alertId, actor, 'note_added', `Добавлена заметка в инцидент #${alertId}`, now);
    });
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, ...studio.buildCasePayload(alertId) }));
  }));

  router.delete('/alerts/:id/notes/:noteId', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const noteId = parseId(req.params.noteId);
    const info = db.prepare('DELETE FROM plg_sirena_alert_notes WHERE id = ? AND alert_id = ?').run(noteId, alertId);
    if (!info.changes) throw new HttpError(404, 'Заметка не найдена');
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, ...studio.buildCasePayload(alertId) }));
  }));

  router.post('/alerts/:id/triage', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');
    const server = loadLocalServer(alert.server_id);
    const snapshot = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'triage',
        SIRENA_TARGET_PID: alert.pid ? String(alert.pid) : '',
        SIRENA_TARGET_IP: alert.src_ip || '',
        SIRENA_TARGET_USER: alert.username || '',
      }, 35000);
      const raw = extractMarked(stdout, TRIAGE_START, TRIAGE_END);
      const parsed = parseJsonSafe(raw, null);
      if (!parsed || typeof parsed !== 'object') {
        throw new HttpError(502, `Некорректный ответ Triage от ноды «${server.name}»`);
      }
      return parsed;
    });
    const now = nowIso();
    const actor = operatorActor(req);
    const summaryLines = [
      `Хост: ${snapshot.hostname || server.name} | ${snapshot.uptime || ''}`,
      snapshot.target_process ? `\n--- Целевой процесс ---\n${snapshot.target_process}` : '',
      snapshot.target_ip_sockets ? `\n--- Сокеты с ${alert.src_ip} ---\n${snapshot.target_ip_sockets}` : '',
      snapshot.who ? `\n--- Активные сессии (who) ---\n${snapshot.who}` : '',
      snapshot.top_processes ? `\n--- Топ процессов ---\n${snapshot.top_processes}` : '',
      snapshot.sockets ? `\n--- Сокеты (ss -tunapH) ---\n${snapshot.sockets}` : '',
      snapshot.last ? `\n--- Последние входы (last) ---\n${snapshot.last}` : '',
      snapshot.timers ? `\n--- Таймеры systemd ---\n${snapshot.timers}` : '',
    ].filter(Boolean).join('\n').slice(0, 16000);

    transaction(() => {
      db.prepare(`
        INSERT INTO plg_sirena_alert_notes (alert_id, actor, kind, title, content, created_at)
        VALUES (?, ?, 'triage', ?, ?, ?)
      `).run(alertId, actor, `On-Demand Triage: ${server.name}`, summaryLines, now);
      db.prepare('UPDATE plg_sirena_alerts SET updated_at = ? WHERE id = ?').run(now, alertId);
      recordAuditAction(alertId, actor, 'triage_collected', `Снят live-снапшот диагностики с ноды «${server.name}»`, now);
    });
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, triage: snapshot, ...studio.buildCasePayload(alertId) }));
  }));

  router.get('/alerts/:id/export', asyncHandler(async (req, res) => {
    requireOperator(req);
    const id = parseId(req.params.id);
    const format = String(req.query.format || 'md').toLowerCase();
    const data = studio.scoped(req,studio.buildCasePayload(id));
    if (format === 'json') {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="sirena-case-${id}.json"`);
      res.send(JSON.stringify(data, null, 2));
      return;
    }
    const a = data.alert;
    const md = [
      `# Отчёт по инциденту #${a.id}: ${a.title}`,
      '',
      `- **Статус:** ${a.status}`,
      `- **Критичность:** ${a.severity}`,
      `- **Нода:** ${a.server_name || `#${a.server_id}`}`,
      `- **Первое обнаружение:** ${a.first_seen_at}`,
      `- **Последняя активность:** ${a.last_seen_at}`,
      a.mitre_technique ? `- **MITRE ATT&CK:** ${a.mitre_tactic || ''} / ${a.mitre_technique}` : null,
      a.tags?.length ? `- **Теги:** ${a.tags.join(', ')}` : null,
      '',
      a.description ? `## Описание\n\n${a.description}\n` : null,
      a.hypothesis ? `## Гипотеза расследования\n\n${a.hypothesis}\n` : null,
      a.resolution_note ? `## Итог и выводы\n\n${a.resolution_note}\n` : null,
      '## Индикаторы (IOC)',
      `- **IP-адреса:** ${data.iocs.ips.map((x) => x.ip).join(', ') || '—'}`,
      `- **Ноды:** ${data.iocs.nodes.map((x) => x.name).join(', ') || '—'}`,
      `- **Пользователи:** ${data.iocs.users.join(', ') || '—'}`,
      `- **Процессы:** ${data.iocs.processes.join(', ') || '—'}`,
      `- **Файлы:** ${data.iocs.files.join(', ') || '—'}`,
      '',
      `## Связанные события (${data.events.length})`,
      ...data.events.slice(0, 100).map((e) => `- \`${e.ts}\` [${e.severity}] (${e.server_name || `#${e.server_id}`}) **${e.title}** — ${e.summary || ''}`),
      '',
      `## Заметки и артефакты (${data.notes.length})`,
      ...data.notes.map((n) => `### ${n.title || 'Заметка'} (${n.actor}, ${n.created_at})\n\n${n.kind === 'triage' ? `\`\`\`\n${n.content}\n\`\`\`` : n.content}\n`),
      `## Принятые меры (${data.responses.length})`,
      ...data.responses.map((r) => `- \`${r.created_at}\` (${r.actor}): ${r.action}`),
    ].filter((x) => x !== null).join('\n');
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="sirena-case-${id}.md"`);
    res.send(md);
  }));
}
