// Case details and timeline are built from one synchronous view of the event store.
// Only the UI view is capped. The export path uses the full evidence set.
export function createSirenaCases({ db, HttpError, parseJsonSafe, decorate, now }) {
  function evidence(alert) {
    const row=db.prepare('SELECT * FROM plg_sirena_evidence WHERE alert_id=?').get(alert.id);
    const links=db.prepare(`SELECT count(*) n,min(ts) first_ts,max(coalesce(end_ts,ts)) last_ts FROM plg_sirena_events
      WHERE id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id=? UNION SELECT ?)`).get(alert.id,alert.sample_event_id);
    const related_alerts=db.prepare(`SELECT a.id,a.title,a.severity,a.status,a.server_id,coalesce(s.name,a.server_label) server_name,a.last_seen_at
      FROM plg_sirena_alerts a LEFT JOIN servers s ON s.id=a.server_id WHERE a.id IN
       (SELECT a FROM plg_sirena_relations WHERE b=? UNION SELECT b FROM plg_sirena_relations WHERE a=?) ORDER BY last_seen_at DESC`).all(alert.id,alert.id);
    return {total_events:links.n,related_alerts,evidence:{rule_id:alert.rule_id,rule_version:row?.rule_version||1,reason:row?.reason||alert.description,
      group:JSON.parse(row?.group_json||'{}'),first_ts:links.first_ts||row?.first_ts||alert.first_seen_at,
      last_ts:links.last_ts||row?.last_ts||alert.last_seen_at,complete:row?.complete!==0&&!alert.evidence_lost,
      lost:alert.evidence_lost}};
  }

  function eventsFor(alert) {
    const linkedEvents = decorate(db.prepare(`
      SELECT e.*, s.name AS server_name, ae.link_source, ae.linked_at, ae.note AS link_note
      FROM plg_sirena_alert_events ae
      JOIN plg_sirena_events e ON e.id = ae.event_id
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE ae.alert_id = ?
      ORDER BY e.ts DESC, e.id DESC
      LIMIT 300
    `).all(alert.id)).map((e) => ({
      ...e,
      details: parseJsonSafe(e.details_json || '{}', {}),
    }));

    // Если sample_event_id есть, но не попал в alert_events (старые данные) — подтянем
    if (alert.sample_event_id && !linkedEvents.some((e) => e.id === alert.sample_event_id)) {
      const sample = db.prepare(`
        SELECT e.*, s.name AS server_name
        FROM plg_sirena_events e
        LEFT JOIN servers s ON s.id = e.server_id
        WHERE e.id = ?
      `).get(alert.sample_event_id);
      if (sample) {
        linkedEvents.push({
          ...sample,
          details: parseJsonSafe(sample.details_json || '{}', {}),
          link_source: 'auto',
          linked_at: alert.first_seen_at,
          link_note: '',
        });
      }
    }
    return linkedEvents;
  }

  function indicators(alert, linkedEvents) {
    // Агрегация IOC из карточки и всех привязанных событий
    const ips = new Set();
    const users = new Set();
    const processes = new Set();
    const files = new Set();
    const nodeMap = new Map();
    if (alert.server_id) nodeMap.set(alert.server_id, alert.server_name || `#${alert.server_id}`);
    if (alert.src_ip) ips.add(alert.src_ip);
    if (alert.username) users.add(alert.username);
    if (alert.process_name) processes.add(alert.process_name);
    for (const ev of linkedEvents) {
      if (ev.server_id) nodeMap.set(ev.server_id, ev.server_name || `#${ev.server_id}`);
      if (ev.src_ip) ips.add(ev.src_ip);
      if (ev.username) users.add(ev.username);
      if (ev.process_name) processes.add(ev.process_name);
      if (ev.file_path) files.add(ev.file_path);
    }

    const blocked = new Set();
    if (ips.size) {
      const rows = db.prepare(`SELECT ip FROM plg_sirena_blocks WHERE server_id=? AND active=1
        AND ip IN (SELECT value FROM json_each(?))`).all(alert.server_id, JSON.stringify([...ips]));
      for (const { ip } of rows) blocked.add(ip);
    }
    return {
      ips: [...ips].map((ip) => ({ ip, blocked_on_node: blocked.has(ip) })),
      nodes: [...nodeMap.entries()].map(([server_id, name]) => ({ server_id, name })),
      users: [...users],
      processes: [...processes],
      files: [...files].slice(0, 30),
    };
  }

  function timeline(linkedEvents, notes, responses, audit) {
    // Единая хронология (события + заметки/triage + реагирование + аудит)
    return [
      ...linkedEvents.map((e) => ({
        ts: e.ts, end_ts:e.end_ts, ingested_at:e.ingested_at, context_note:e.context_note, origin:e.origin,
        kind: 'event',
        id: e.id,
        title: e.title,
        summary: e.summary,
        severity: e.severity,
        category: e.category,
        server_name: e.server_name,
        src_ip: e.src_ip,
        link_source: e.link_source,
      })),
      ...notes.map((n) => ({
        ts: n.created_at,
        kind: n.kind === 'triage' ? 'triage' : 'note',
        id: n.id,
        actor: n.actor,
        title: n.title || (n.kind === 'triage' ? 'Снапшот Triage' : 'Заметка аналитика'),
        summary: n.content,
      })),
      ...responses.map((r) => ({
        ts: r.created_at,
        kind: 'response',
        id: r.id,
        actor: r.actor,
        title: r.action,
        summary: '',
      })),
      ...audit.map((a) => ({
        ts: a.created_at,
        kind: 'audit',
        id: a.id,
        actor: a.actor,
        title: a.action,
        summary: a.detail,
      })),
    ].sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || '')));
  }

  function suggestions(alert, linkedIds) {
    const sugConds = [];
    const sugParams = [];
    if (alert.src_ip) {
      sugConds.push('e.src_ip = ?');
      sugParams.push(alert.src_ip);
    }
    if (alert.username) {
      sugConds.push('(e.server_id = ? AND e.username = ?)');
      sugParams.push(alert.server_id, alert.username);
    }
    const baseTime = Date.parse(alert.last_seen_at || alert.first_seen_at || now()) || Date.now();
    const fromIso = new Date(baseTime - 3600 * 1000).toISOString();
    const toIso = new Date(baseTime + 3600 * 1000).toISOString();
    sugConds.push('(e.server_id = ? AND e.ts >= ? AND e.ts <= ?)');
    sugParams.push(alert.server_id, fromIso, toIso);

    return db.prepare(`
      SELECT e.id, e.server_id, s.name AS server_name, e.ts, e.category, e.event_type, e.severity, e.title, e.summary, e.src_ip, e.username, e.process_name
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE (${sugConds.join(' OR ')}) AND e.ts BETWEEN ? AND ?
        AND NOT EXISTS(SELECT 1 FROM plg_sirena_alert_events ae WHERE ae.alert_id=? AND ae.event_id=e.id)
      ORDER BY e.ts DESC, e.id DESC
      LIMIT 40
    `).all(...sugParams,fromIso,toIso,alert.id).filter((e) => !linkedIds.has(e.id)).slice(0, 20);
  }

  return function buildCasePayload(alertId) {
    const alert = db.prepare(`
      SELECT a.*, coalesce(s.name,a.server_label) AS server_name, s.host AS server_host
      FROM plg_sirena_alerts a
      LEFT JOIN servers s ON s.id = a.server_id
      WHERE a.id = ?
    `).get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');

    const linkedEvents = eventsFor(alert);
    const linkedIds = new Set(linkedEvents.map(e => e.id));
    const iocs = indicators(alert, linkedEvents);
    const notes = db.prepare('SELECT * FROM plg_sirena_alert_notes WHERE alert_id = ? ORDER BY created_at DESC, id DESC').all(alertId);
    const responses = db.prepare('SELECT * FROM plg_sirena_responses WHERE alert_id = ? ORDER BY created_at DESC, id DESC').all(alertId);
    const audit = db.prepare('SELECT * FROM plg_sirena_audit_actions WHERE alert_id = ? ORDER BY created_at DESC, id DESC LIMIT 100').all(alertId);

    const metadata=evidence(alert);
    metadata.evidence.event_ids=alert.is_manual?[]:linkedEvents.filter(e=>e.link_source!=='manual').map(e=>e.id);
    metadata.evidence.complete &&= metadata.total_events===linkedEvents.length && (!alert.sample_event_id||linkedIds.has(alert.sample_event_id));
    return {
      ...metadata,
      alert: {
        ...alert,
        is_manual: Boolean(alert.is_manual),
        tags: parseJsonSafe(alert.tags_json || '[]', []),
        is_blocked: iocs.ips.some(item => item.ip === alert.src_ip && item.blocked_on_node),
      },
      iocs,
      events: linkedEvents,
      notes,
      responses,
      audit,
      timeline: timeline(linkedEvents, notes, responses, audit),
      suggested_events: suggestions(alert, linkedIds),
    };
  };
}
