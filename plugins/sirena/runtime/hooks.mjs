import { SEVERITY_ORDER, sanitizeSingleLine } from './shared.mjs';

export function shouldNotifyTg(severity, settings) {
  if (settings.telegram_min_severity === 'off') return false;
  return (SEVERITY_ORDER[severity] ?? 0) >= (SEVERITY_ORDER[settings.telegram_min_severity] ?? 3);
}

export function formatTelegram(server, alert) {
  const lines = [
    `🚨 Сирена SIEM [${sanitizeSingleLine(alert.severity, 16).toUpperCase()}]`,
    `Нода: ${sanitizeSingleLine(server.name, 80)} (${sanitizeSingleLine(server.host, 80)})`,
    `Инцидент: ${sanitizeSingleLine(alert.title, 180)}`,
  ];
  if (alert.src_ip) lines.push(`IP: ${sanitizeSingleLine(alert.src_ip, 64)}`);
  if (alert.username) lines.push(`Пользователь: ${sanitizeSingleLine(alert.username, 64)}`);
  if (alert.process_name) lines.push(`Процесс: ${sanitizeSingleLine(alert.process_name, 80)}${alert.pid ? ` (PID ${Number(alert.pid)})` : ''}`);
  if (alert.mitre_technique) lines.push(`MITRE: ${sanitizeSingleLine(alert.mitre_technique, 32)}`);
  if (alert.description) lines.push(sanitizeSingleLine(alert.description, 260));
  return lines.join('\n');
}

export function registerHooks({ ctx, runNodeScript, store, forgetNode, retention }) {
  const { db, ssh, transaction } = ctx;
  function openIncidentsWidgetData() {
    const row = db.prepare(`
      SELECT COUNT(*) AS total,
        SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical_count,
        SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) AS high_count,
        SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END) AS medium_count
      FROM plg_sirena_alerts
      WHERE status = 'open'
    `).get();
    const total = Number(row?.total || 0);
    const critical = Number(row?.critical_count || 0);
    const high = Number(row?.high_count || 0);
    const medium = Number(row?.medium_count || 0);
    const tone = total === 0 ? 'ok' : critical > 0 ? 'bad' : (high > 0 || medium > 0) ? 'warn' : 'info';
    return {
      value: String(total),
      detail: total === 0
        ? 'Открытых инцидентов нет'
        : `Критичных: ${critical}, высоких: ${high}, средних: ${medium}`,
      tone,
    };
  }

  // ---- Menu & Lifecycle Hooks ----
  if (typeof ctx.registerMenu === 'function') {
    ctx.registerMenu([
      { id: 'overview', label: 'Сводка', icon: 'activity', guestAllowed: false },
      { id: 'alerts', label: 'Инциденты', icon: 'shield', guestAllowed: false },
      { id: 'events', label: 'Поиск', icon: 'scan-search', guestAllowed: false },
      { id: 'entities', label: 'Объекты', icon: 'waypoints', parent: 'events', guestAllowed: false },
      { id: 'rules', label: 'Правила обнаружения', icon: 'settings', parent: 'manage', guestAllowed: false },
      { id: 'response', label: 'Блокировки и исключения', icon: 'zap', parent: 'manage', guestAllowed: false },
      { id: 'sources', label: 'Инфраструктура и источники', icon: 'database', parent: 'manage', guestAllowed: false },
      { id: 'security', label: 'Отчёты и аудит', icon: 'shield', parent: 'overview', guestAllowed: false },
      // Keep URLs of the nested pages for existing links and bookmarks.
      { id: 'analytics', label: 'Аналитика', icon: 'activity', parent: 'overview', guestAllowed: false },
      { id: 'nodes', label: 'Серверы и агенты', icon: 'server', parent: 'manage', guestAllowed: false },
      { id: 'ports', label: 'Порты', icon: 'globe', parent: 'manage', guestAllowed: false },
      { id: 'fail2ban', label: 'Fail2ban', icon: 'shield', parent: 'manage', guestAllowed: false },
      // Панели до 0.3.63 читают только первые 12 маршрутов и игнорируют parent.
      { id: 'manage', label: 'Управление', icon: 'settings', guestAllowed: false },
    ]);
  }

  if (typeof ctx.registerDashboardWidget === 'function') {
    ctx.registerDashboardWidget({
      id: 'sirena-open-incidents',
      title: 'Сирена: открытые инциденты',
      load: async () => openIncidentsWidgetData(),
    });
  }

  const installation = db.prepare('SELECT installed FROM plg_sirena_nodes WHERE server_id = ?');
  ctx.registerAgentServices?.(serverId => installation.get(serverId)?.installed ? ['velafall-sirena.service'] : []);
  ctx.registerNodeBadges(server => installation.get(server.id)?.installed ? ['Сирена SIEM'] : []);

  ctx.registerUninstallBlocker(() => {
    return db.prepare(`
      SELECT n.server_id AS serverId, s.name AS name
      FROM plg_sirena_nodes n
      JOIN servers s ON s.id = n.server_id
      WHERE n.installed = 1
    `).all();
  });

  ctx.registerNodeTeardown(async (server) => {
    const row = installation.get(server.id);
    if (row?.installed) await ssh.runExclusive(server.id, async () => {
      await runNodeScript(server, { SIRENA_MODE: 'remove' }, 45000);
    });
    transaction(() => {
      db.prepare('DELETE FROM plg_sirena_alert_events WHERE alert_id IN (SELECT id FROM plg_sirena_alerts WHERE server_id = ?)').run(server.id);
      db.prepare('DELETE FROM plg_sirena_responses WHERE alert_id IN (SELECT id FROM plg_sirena_alerts WHERE server_id = ?)').run(server.id);
      db.prepare('DELETE FROM plg_sirena_nodes WHERE server_id = ?').run(server.id);
      for(const table of ['diagnostics','profiles','daily','signals']) {
        db.prepare('DELETE FROM plg_sirena_'+table+' WHERE server_id=?').run(server.id);
      }
      db.prepare(`UPDATE plg_sirena_alerts SET evidence_lost=evidence_lost+1 WHERE id IN
        (SELECT alert_id FROM plg_sirena_alert_events WHERE event_id IN
          (SELECT id FROM plg_sirena_events WHERE server_id=?))`).run(server.id);
      db.prepare('DELETE FROM plg_sirena_alert_events WHERE event_id IN (SELECT id FROM plg_sirena_events WHERE server_id=?)').run(server.id);
      db.prepare('DELETE FROM plg_sirena_alert_notes WHERE alert_id IN (SELECT id FROM plg_sirena_alerts WHERE server_id = ?)').run(server.id);
      if(db.prepare('DELETE FROM plg_sirena_events WHERE server_id = ?').run(server.id).changes)store.noteRemoval();
      db.prepare('DELETE FROM plg_sirena_alerts WHERE server_id = ?').run(server.id);
      for (const table of [
        'automation', 'decisions', 'sources', 'block_history', 'blocks', 'node_ports', 'port_baselines',
        'node_fail2ban', 'audit_policy', 'audit_history', 'audit_baseline', 'collector_baseline', 'node_hygiene',
      ]) {
        db.prepare('DELETE FROM plg_sirena_' + table + ' WHERE server_id=?').run(server.id);
      }
      forgetNode(server.id);
      db.prepare('DELETE FROM plg_sirena_transitions WHERE target=?').run('linux/' + server.id);
      retention.orphanCleanup();
    });
  });
}
