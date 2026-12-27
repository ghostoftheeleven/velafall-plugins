import { nowIso, sanitizeSingleLine } from './shared.mjs';

export function createPanelAccess({ db, HttpError, events, live }) {
  function requireAdmin(req) {
    if (req.user?.role !== 'admin') {
      throw new HttpError(403, 'Недостаточно прав (требуется администратор)');
    }
  }

  function requireOperator(req) {
    if (req.user?.role !== 'admin' && req.user?.role !== 'operator') {
      throw new HttpError(403, 'Недостаточно прав (гостевой режим)');
    }
  }

  function operatorActor(req) {
    return sanitizeSingleLine(req?.user?.username || 'admin', 80) || 'admin';
  }

  const audit = db.prepare(`
    INSERT INTO plg_sirena_audit_actions (alert_id, actor, action, detail, created_at)
    VALUES (?, ?, ?, ?, ?)
  `);
  function recordAuditAction(alertId, actor, action, detail, createdAt = nowIso()) {
    const normalizedAlertId = Number.isInteger(Number(alertId)) && Number(alertId) > 0 ? Number(alertId) : null;
    audit.run(
      normalizedAlertId,
      sanitizeSingleLine(actor || 'system', 80) || 'system',
      sanitizeSingleLine(action || 'action', 64) || 'action',
      sanitizeSingleLine(detail || '', 600),
      createdAt,
    );
  }

  function incidentAuditDetail(alert, fromStatus, toStatus, extra = '') {
    const ip = alert.src_ip ? `, IP ${alert.src_ip}` : '';
    const base = `Инцидент #${alert.id} «${alert.title}» (нода #${alert.server_id}${ip}): статус ${fromStatus} → ${toStatus}`;
    return sanitizeSingleLine(`${base}${extra ? `. ${extra}` : ''}`, 600);
  }

  function loadLocalServer(serverId) {
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    if (!server) throw new HttpError(404, 'Сервер не найден');
    if (server.remote_panel_id) {
      throw new HttpError(400, 'Партнёрские ноды не поддерживают установку Сирены');
    }
    return server;
  }

  function logEvent(level, message, serverId) {
    try {
      events.log(level, 'sirena', String(message || ''), serverId ? { kind: 'server', id: serverId } : undefined);
    } catch {
      // не ломаем операцию из-за журнала событий
    }
  }

  function notifyLive() {
    try {
      live.notify(['servers']);
    } catch {
      // noop
    }
  }

  return {
    requireAdmin, requireOperator, operatorActor, recordAuditAction, incidentAuditDetail,
    loadLocalServer, logEvent, notifyLive,
  };
}
