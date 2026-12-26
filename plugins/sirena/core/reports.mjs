// Aggregates run in the background reader without an attached inventory.
// The caller supplies only display labels, never server credentials.
export function createSirenaReports(db, labels=[]) {
  const names=new Map(labels);
  const ANALYTICS_GROUP_LIMIT = 20;
  const ANALYTICS_ACTION_LIMIT = 50;
  const ANALYTICS_CATEGORY_LIMIT = 20;
  const ANALYTICS_SEVERITY_BY_RANK = ['info', 'low', 'medium', 'high', 'critical'];
  function analyticsStartDate(days) {
    const now = new Date();
    const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    start.setUTCDate(start.getUTCDate() - days + 1);
    return start;
  }

  function threatAnalytics(start, end) {
    // All charts use the same population. Counts include repetitions compressed by the agent.
    const scope = "e.ts >= ? AND e.ts < ? AND e.severity IN ('medium','high','critical') AND e.src_ip IS NOT NULL AND e.src_ip <> ''";
    const heat = Array.from({ length: 7 }, () => Array(24).fill(0));
    const slots = db.prepare(`SELECT (CAST(strftime('%w', e.ts) AS INTEGER) + 6) % 7 AS weekday,
      CAST(substr(e.ts, 12, 2) AS INTEGER) AS hour, SUM(e.count) AS hits
      FROM plg_sirena_events e WHERE ${scope} GROUP BY weekday, hour`).all(start, end);
    for (const slot of slots) {
      if (heat[slot.weekday] && slot.hour >= 0 && slot.hour < 24) heat[slot.weekday][slot.hour] = slot.hits;
    }
    const nodes = db.prepare(`SELECT e.server_id, max(e.server_label) name, SUM(e.count) AS hits, COUNT(DISTINCT e.src_ip) AS sources
      FROM plg_sirena_events e
      WHERE ${scope} GROUP BY e.server_id ORDER BY hits DESC, e.server_id LIMIT 10`).all(start, end);

    for(const node of nodes)node.name=names.get(node.server_id)||node.name;
    const countries = new Map(), networks = new Map(), sources = [];
    let total = 0, located = 0, identified = 0, unique = 0;
    const rank = (a, b) => b.score - a.score || b.hits - a.hits || a.ip.localeCompare(b.ip);
    function addTop(list, row, limit) {
      if (list.length >= limit && rank(row, list.at(-1)) >= 0) return;
      list.push(row);
      list.sort(rank);
      if (list.length > limit) list.pop();
    }
    const rows = db.prepare(`
      WITH per_node AS (
        SELECT e.src_ip AS ip, e.server_id, SUM(e.count) AS hits,
          MAX(CASE e.severity WHEN 'critical' THEN 50 WHEN 'high' THEN 35 ELSE 15 END) AS severity,
          MAX(e.ts) AS last_seen
        FROM plg_sirena_events e WHERE ${scope} GROUP BY e.src_ip, e.server_id
      )
      SELECT n.*, COALESCE(p.country,b.country) AS country, p.asn, p.provider
      FROM per_node n
      LEFT JOIN plg_sirena_sources p ON p.server_id = n.server_id AND p.ip = n.ip
      LEFT JOIN plg_sirena_blocks b ON b.server_id = n.server_id AND b.ip = n.ip
      ORDER BY n.ip, n.last_seen DESC, n.server_id
    `).iterate(start, end);
    function finish(r) {
      if (!r) return;
      unique++;
      total += r.hits;
      r.volume = Math.min(30, Math.floor(Math.log2(Math.max(1, r.hits))) * 5);
      r.spread = Math.min(20, (r.nodes - 1) * 10);
      r.score = r.severity + r.volume + r.spread;
      addTop(sources, r, 10);
      if (r.country) {
        located += r.hits;
        if (!countries.has(r.country)) countries.set(r.country, { code: r.country, hits: 0, sources: 0, top: [] });
        const c = countries.get(r.country);
        c.hits += r.hits;
        c.sources++;
        addTop(c.top, r, 3);
      }
      if (r.asn) {
        identified += r.hits;
        if (!networks.has(r.asn)) networks.set(r.asn, { asn: r.asn, provider: r.provider, hits: 0, sources: 0 });
        const n = networks.get(r.asn);
        n.hits += r.hits;
        n.sources++;
      }
    }
    let current;
    for (const row of rows) {
      if (current?.ip !== row.ip) {
        finish(current);
        current = { ip: row.ip, hits: 0, nodes: 0, severity: 0, country: null, asn: null, provider: '' };
      }
      current.hits += row.hits;
      current.nodes++;
      current.severity = Math.max(row.severity, current.severity);
      if (!current.country && /^[A-Z]{2}$/.test(row.country)) current.country = row.country;
      if (!current.asn && row.asn) {
        current.asn = row.asn;
        current.provider = row.provider;
      }
    }
    finish(current);
    return {
      total, unique, located, identified, heat, sources, nodes,
      countries: [...countries.values()].sort((a, b) => b.hits - a.hits || a.code.localeCompare(b.code)),
      networks: [...networks.values()].sort((a, b) => b.hits - a.hits || a.asn - b.asn).slice(0, 10),
    };
  }

  function buildAnalytics(days) {
    const start = analyticsStartDate(days);
    const end = new Date(start);
    end.setUTCDate(end.getUTCDate() + days);
    const startIso = start.toISOString();
    const endIso = end.toISOString();

    const eventTotals = db.prepare(`
      SELECT COALESCE(SUM(count), 0) AS total_events
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
    `).get(startIso, endIso);
    const alertTotals = db.prepare(`
      SELECT COUNT(*) AS total_alerts
      FROM plg_sirena_alerts
      WHERE first_seen_at >= ? AND first_seen_at < ?
    `).get(startIso, endIso);
    const openAlertTotals = db.prepare(`
      SELECT COUNT(*) AS open_alerts
      FROM plg_sirena_alerts
      WHERE status = 'open'
    `).get();
    const affectedNodes = db.prepare(`
      SELECT COUNT(DISTINCT server_id) AS c
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
    `).get(startIso, endIso);

    const eventDailyRows = db.prepare(`
      SELECT substr(ts, 1, 10) AS date, COALESCE(SUM(count), 0) AS events
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
      GROUP BY substr(ts, 1, 10)
      ORDER BY date ASC
      LIMIT 31
    `).all(startIso, endIso);
    const alertDailyRows = db.prepare(`
      SELECT substr(first_seen_at, 1, 10) AS date, COUNT(*) AS alerts
      FROM plg_sirena_alerts
      WHERE first_seen_at >= ? AND first_seen_at < ?
      GROUP BY substr(first_seen_at, 1, 10)
      ORDER BY date ASC
      LIMIT 31
    `).all(startIso, endIso);
    const eventDaily = new Map(eventDailyRows.map((row) => [row.date, Number(row.events || 0)]));
    const alertDaily = new Map(alertDailyRows.map((row) => [row.date, Number(row.alerts || 0)]));
    const daily = [];
    for (let i = 0; i < days; i++) {
      const day = new Date(start);
      day.setUTCDate(day.getUTCDate() + i);
      const key = day.toISOString().slice(0, 10);
      daily.push({ date: key, events: eventDaily.get(key) || 0, alerts: alertDaily.get(key) || 0 });
    }

    const groupRows = db.prepare(`
      SELECT src_ip AS source,
        COUNT(DISTINCT server_id) AS node_count,
        COALESCE(SUM(count), 0) AS total_count,
        MAX(ts) AS last_at,
        MAX(CASE severity
          WHEN 'critical' THEN 4
          WHEN 'high' THEN 3
          WHEN 'medium' THEN 2
          WHEN 'low' THEN 1
          ELSE 0
        END) AS severity_rank
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ? AND src_ip IS NOT NULL AND src_ip != ''
      GROUP BY src_ip
      HAVING COUNT(DISTINCT server_id) >= 2
      ORDER BY total_count DESC, last_at DESC, source ASC
      LIMIT ?
    `).all(startIso, endIso, ANALYTICS_GROUP_LIMIT);

    const nodeNamesBySource = new Map();
    if (groupRows.length) {
      const sources = groupRows.map((row) => row.source);
      const placeholders = sources.map(() => '?').join(',');
      const nodeRows = db.prepare(`
        SELECT e.src_ip AS source, e.server_id, coalesce(max(nullif(e.server_label,'')), '#' || e.server_id) AS node_name
        FROM plg_sirena_events e

        WHERE e.ts >= ? AND e.ts < ? AND e.src_ip IN (${placeholders})
        GROUP BY e.src_ip, e.server_id
        ORDER BY e.src_ip ASC, node_name ASC
      `).all(startIso, endIso, ...sources);
      for (const row of nodeRows) {
        if (!nodeNamesBySource.has(row.source)) nodeNamesBySource.set(row.source, []);
        nodeNamesBySource.get(row.source).push(String(names.get(row.server_id)||row.node_name));
      }
    }
    const groups = groupRows.map((row) => ({
      source: String(row.source),
      nodes: (nodeNamesBySource.get(row.source) || []).sort(),
      count: Number(row.total_count || 0),
      severity: ANALYTICS_SEVERITY_BY_RANK[Number(row.severity_rank || 0)] || 'info',
      last_at: String(row.last_at),
    }));

    const categories = db.prepare(`
      SELECT category, COALESCE(SUM(count), 0) AS total_count
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
      GROUP BY category
      ORDER BY total_count DESC, category ASC
      LIMIT ?
    `).all(startIso, endIso, ANALYTICS_CATEGORY_LIMIT).map((row) => ({
      category: String(row.category),
      count: Number(row.total_count || 0),
    }));

    const actions = db.prepare(`
      SELECT created_at AS ts, action, actor, detail
      FROM plg_sirena_audit_actions
      WHERE created_at >= ? AND created_at < ?
      ORDER BY created_at DESC, id DESC
      LIMIT ?
    `).all(startIso, endIso, ANALYTICS_ACTION_LIMIT).map((row) => ({
      ts: String(row.ts),
      action: String(row.action),
      actor: String(row.actor),
      detail: String(row.detail || ''),
    }));

    return {
      days,
      total_events: Number(eventTotals?.total_events || 0),
      total_alerts: Number(alertTotals?.total_alerts || 0),
      open_alerts: Number(openAlertTotals?.open_alerts || 0),
      affected_nodes: Number(affectedNodes?.c || 0),
      daily,
      groups,
      categories,
      actions,
      threats: threatAnalytics(startIso, endIso),
    };
  }

  function buildMitreMatrix(days) {
    const start = analyticsStartDate(days);
    const end = new Date(start);
    end.setUTCDate(end.getUTCDate() + days);
    const startIso = start.toISOString();
    const endIso = end.toISOString();
    const mitreRows = db.prepare(`
      SELECT
        COALESCE(NULLIF(mitre_tactic, ''), 'Other') AS tactic,
        mitre_technique AS technique,
        COALESCE(SUM(count), 0) AS events,
        MAX(CASE severity
          WHEN 'critical' THEN 4
          WHEN 'high' THEN 3
          WHEN 'medium' THEN 2
          WHEN 'low' THEN 1
          ELSE 0
        END) AS sev_rank
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ? AND mitre_technique IS NOT NULL AND mitre_technique != ''
      GROUP BY tactic, mitre_technique
      ORDER BY events DESC, mitre_technique ASC
      LIMIT 40
    `).all(startIso, endIso);
    const mitreAlertsMap = new Map(
      db.prepare(`
        SELECT mitre_technique AS technique, COUNT(*) AS c
        FROM plg_sirena_alerts
        WHERE first_seen_at >= ? AND first_seen_at < ? AND mitre_technique IS NOT NULL AND mitre_technique != ''
        GROUP BY mitre_technique
      `).all(startIso, endIso).map((r) => [String(r.technique), Number(r.c || 0)])
    );
    return mitreRows.map((r) => ({
      tactic: String(r.tactic),
      technique: String(r.technique),
      events: Number(r.events || 0),
      alerts: mitreAlertsMap.get(String(r.technique)) || 0,
      max_severity: ANALYTICS_SEVERITY_BY_RANK[Number(r.sev_rank || 0)] || 'info',
    }));
  }

  function overview() {
    const since24h = new Date(Date.now() - 24 * 3600 * 1000).toISOString();

    const ev24Row = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_events WHERE ts >= ?').get(since24h);
    const alertCounts = db.prepare(`
      SELECT
        SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_alerts,
        SUM(CASE WHEN status = 'open' AND severity = 'critical' THEN 1 ELSE 0 END) AS critical_alerts,
        SUM(CASE WHEN status = 'open' AND severity = 'high' THEN 1 ELSE 0 END) AS high_alerts
      FROM plg_sirena_alerts
    `).get();
    const activeBlocksRow = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_blocks WHERE active = 1').get();

    const sevRows = db.prepare('SELECT severity, COUNT(*) AS c FROM plg_sirena_events WHERE ts >= ? GROUP BY severity').all(since24h);
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const r of sevRows) {
      if (r.severity in bySeverity) bySeverity[r.severity] = Number(r.c || 0);
    }

    const byCategory = db.prepare(
      'SELECT category, COUNT(*) AS count FROM plg_sirena_events WHERE ts >= ? GROUP BY category ORDER BY count DESC'
    ).all(since24h).map((r) => ({ category: r.category, count: Number(r.count || 0) }));

    const hourRows = db.prepare(`
      SELECT substr(ts, 1, 13) AS h,
        COUNT(*) AS total,
        SUM(CASE WHEN severity IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_plus
      FROM plg_sirena_events
      WHERE ts >= ?
      GROUP BY h
      ORDER BY h ASC
    `).all(since24h);
    const hourMap = new Map(hourRows.map((r) => [r.h, { total: Number(r.total || 0), high_plus: Number(r.high_plus || 0) }]));
    const timeline24h = [];
    const nowMs = Date.now();
    for (let i = 23; i >= 0; i--) {
      const d = new Date(nowMs - i * 3600 * 1000);
      const key = d.toISOString().slice(0, 13);
      const entry = hourMap.get(key) || { total: 0, high_plus: 0 };
      timeline24h.push({ hour: `${key.slice(11, 13)}:00`, total: entry.total, high_plus: entry.high_plus });
    }

    const blockedIp = db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE active = 1 AND ip = ? LIMIT 1');
    const topIps = db.prepare(`
      SELECT src_ip AS ip, SUM(count) AS count, COUNT(DISTINCT server_id) AS nodes
      FROM plg_sirena_events
      WHERE ts >= ? AND src_ip IS NOT NULL AND src_ip != '' AND severity IN ('medium', 'high', 'critical')
      GROUP BY src_ip
      ORDER BY count DESC
      LIMIT 10
    `).all(since24h).map((r) => ({
      ip: r.ip,
      count: Number(r.count || 0),
      nodes: Number(r.nodes || 0),
      blocked: Boolean(blockedIp.get(r.ip)),
    }));

    const recentAlerts = db.prepare(`
      SELECT a.*, a.server_label AS server_name
      FROM plg_sirena_alerts a
      WHERE a.status NOT IN ('resolved', 'false_positive')
      ORDER BY a.last_seen_at DESC
      LIMIT 8
    `).all().map((a) => ({ ...a, server_name:names.get(a.server_id)||a.server_name,is_blocked: Boolean(a.src_ip && blockedIp.get(a.src_ip)) }));

    return {
      summary: {
        events_24h: Number(ev24Row?.c || 0),
        open_alerts: Number(alertCounts?.open_alerts || 0),
        critical_alerts: Number(alertCounts?.critical_alerts || 0),
        high_alerts: Number(alertCounts?.high_alerts || 0),
        active_blocks: Number(activeBlocksRow?.c || 0),
      },
      by_severity: bySeverity,
      by_category: byCategory,
      timeline_24h: timeline24h,
      top_ips: topIps,
      recent_alerts: recentAlerts,
    };
  }
  return {analytics:buildAnalytics,mitre:days=>({days,matrix:buildMitreMatrix(days)}),overview};
}
