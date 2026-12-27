// Compile the original events, incident and export filters. This runs on
// the panel connection. The reader receives only SQL and bound parameters.
export function createSirenaEventFilters({ db, parseId, HttpError, categories, severities }) {
  const searchFields = ['title', 'summary', 'cmdline', 'file_path', 'raw_log', 'src_ip', 'dst_ip',
    'username', 'process_name', 'event_type', 'category', 'mitre_technique', 'mitre_tactic',
    'incident_tags', 'details_json'].map(field => 'e.' + field);

  function literalFilter(fields, text, params) {
    const needle = text.toLowerCase();
    params.push(...fields.map(() => needle));
    return '(' + fields.map(field => `plg_sirena_contains(${field}, ?)`).join(' OR ') + ')';
  }

  const findAlert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?');
  const linkSql = 'e.id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id = ?)';
  const tagSql = "(',' || COALESCE(e.incident_tags, '') || ',') LIKE ?";
  const tag = id => `%,inc:${id},%`;

  // A legacy incident search includes the linked records, sample and matching
  // window. The restricted alert_id path below uses links and sample only.
  function buildAlertEventsClause(alert) {
    const id = Number(alert.id);
    const orParts = [linkSql, tagSql];
    const params = [id, tag(id)];
    if (alert.sample_event_id) {
      orParts.push('e.id = ?');
      params.push(Number(alert.sample_event_id));
    }
    const rule = matchingWindow(alert);
    if (rule) {
      orParts.push(rule.sql);
      params.push(...rule.params);
    }
    return { sql: `(${orParts.join(' OR ')})`, params };
  }

  function matchingWindow(alert) {
    const conditions = ['e.server_id = ?'];
    const params = [Number(alert.server_id)];
    const add = (sql, ...values) => { conditions.push(sql); params.push(...values); };
    const ip = () => { if (alert.src_ip) add('e.src_ip = ?', alert.src_ip); };
    const processName = () => { if (alert.process_name) add('e.process_name = ?', alert.process_name); };
    const fingerprint = String(alert.fingerprint || '');
    function suffix(kind) {
      const prefix = `${kind}:${alert.server_id}:`;
      return fingerprint.startsWith(prefix) ? fingerprint.slice(prefix.length) : '';
    }
    const first = Date.parse(alert.first_seen_at || '');
    const last = Date.parse(alert.last_seen_at || '');
    if (Number.isFinite(first)) add('e.ts >= ?', new Date(first - 45 * 60 * 1000).toISOString());
    if (Number.isFinite(last)) add('e.ts <= ?', new Date(last + 10 * 60 * 1000).toISOString());

    switch (alert.rule_id) {
      case 'ssh_bruteforce':
        add("e.event_type = 'ssh_failed'");
        ip();
        break;
      case 'ssh_compromise_suspected':
        add("e.event_type IN ('ssh_failed', 'ssh_login')");
        ip();
        break;
      case 'suspicious_exec':
        add("e.event_type = 'suspicious_exec'");
        processName();
        if (alert.description) add('(e.cmdline = ? OR e.summary = ? OR e.title = ?)',
          alert.description, alert.description, alert.title || '');
        break;
      case 'fim_critical':
      case 'wp_webshell_upload': {
        const fim = alert.rule_id === 'fim_critical';
        add(fim ? "e.event_type IN ('fim_modified', 'fim_created', 'fim_deleted')" : "e.event_type = 'wp_php_in_uploads'");
        const path = suffix(fim ? 'fim' : 'wp_sh');
        if (path) add('(e.file_path = ? OR e.title = ?)', path, alert.title || path);
        else if (fim && alert.title) add('e.title = ?', alert.title);
        break;
      }
      case 'new_listen_port': {
        add("e.event_type = 'listen_added'");
        const port = Number(suffix('listen').split(':')[0]);
        const known = Number.isInteger(port) && port > 0;
        if (known) add('e.dst_port = ?', port);
        if (alert.process_name) processName();
        else if (!known && alert.title) add('e.title = ?', alert.title);
        break;
      }
      case 'port_scan':
        add("e.event_type = 'port_scan'");
        ip();
        break;
      case 'user_privilege_change':
        add("e.event_type = 'user_change'");
        if (alert.description) add('(e.summary = ? OR e.title = ?)', alert.description, alert.title || '');
        break;
      case 'docker_exec_alert':
        add("e.event_type = 'docker_event' AND e.summary LIKE '%exec%'");
        if (alert.title) add('e.title = ?', alert.title);
        break;
      case 'wp_bruteforce':
      case 'web_attack': {
        const wp = alert.rule_id === 'wp_bruteforce';
        const eventType = suffix(wp ? 'wp_bf' : 'web').split(':')[0];
        const allowed = wp ? ['wp_login_bruteforce', 'wp_xmlrpc_abuse']
          : ['web_rce', 'web_sqli', 'web_traversal', 'web_sensitive_probe', 'web_scanner', 'web_auth_failed', 'web_rate_limited'];
        if (allowed.includes(eventType)) add('e.event_type = ?', eventType);
        else add(`e.event_type IN ('${allowed.join("', '")}')`);
        ip();
        break;
      }
      case 'db_bruteforce':
      case 'mail_bruteforce':
        add(alert.rule_id === 'db_bruteforce' ? "e.event_type = 'db_auth_failed'" : "e.event_type = 'mail_auth_failed'");
        ip();
        processName();
        break;
      default:
        if (alert.src_ip) ip();
        else if (alert.process_name) processName();
        else return null;
    }
    return { sql: `(${conditions.join(' AND ')})`, params };
  }

  function buildEventFilters(query, restricted=false) {
    const where = [];
    const params = [];
    let alertMeta = null;

    if(query.case_id && !query.alert_id){
      const base = db.prepare('SELECT server_id,src_ip,last_seen_at FROM plg_sirena_alerts WHERE id=?').get(parseId(query.case_id));
      if(!base)throw new HttpError(404,'Инцидент не найден');
      const ms=Date.parse(base.last_seen_at);
      where.push('e.ts BETWEEN ? AND ? AND (e.server_id=? OR e.src_ip=?)');
      params.push(new Date(ms-3600000).toISOString(),new Date(ms+3600000).toISOString(),base.server_id,base.src_ip);
    }
    if (query.alert_id !== undefined && String(query.alert_id).trim() !== '') {
      const aid = Number(query.alert_id);
      const alert = Number.isInteger(aid) && aid > 0 ? findAlert.get(aid) : null;
      if (!alert) {
        where.push('1 = 0');
      } else {
        alertMeta = {
          id: Number(alert.id), server_id: Number(alert.server_id), rule_id: alert.rule_id,
          severity: alert.severity, status: alert.status, title: alert.title,
          src_ip: alert.src_ip || null, event_count: Number(alert.event_count || 0),
        };
        const clause = restricted || String(query.linked) === '1'
          ? { sql: '(e.id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id=?) OR e.id=?)',
            params: [aid, alert.sample_event_id] }
          : buildAlertEventsClause(alert);
        where.push(clause.sql);
        params.push(...clause.params);
      }
    }
    if (query.server_id) {
      const sid = Number(query.server_id);
      if (Number.isInteger(sid) && sid > 0) {
        where.push('e.server_id = ?');
        params.push(sid);
      }
    }
    if (query.category && categories.has(String(query.category))) {
      where.push('e.category = ?');
      params.push(String(query.category));
    }
    if (query.severity && severities.has(String(query.severity))) {
      where.push('e.severity = ?');
      params.push(String(query.severity));
    }
    if (query.src_ip && String(query.src_ip).trim()) {
      where.push('e.src_ip = ?');
      params.push(String(query.src_ip).trim());
    }
    if (query.username && String(query.username).trim()) {
      where.push(literalFilter(['e.username'], String(query.username).trim(), params));
    }
    if (query.q && String(query.q).trim()) {
      const qRaw = String(query.q).trim();
      const tagMatch = qRaw.match(/^(?:#|inc:|incident:|alert:)(\d+)$/i);
      if (tagMatch) {
        const tagAid = Number(tagMatch[1]);
        const tagAlert = findAlert.get(tagAid);
        if (tagAlert) {
          const clause = buildAlertEventsClause(tagAlert);
          where.push(clause.sql);
          params.push(...clause.params);
        } else {
          where.push(`(${linkSql} OR ${tagSql})`);
          params.push(tagAid, tag(tagAid));
        }
      } else {
        if(qRaw.length>512||qRaw.includes('\u001e'))throw new HttpError(400,'Проверьте текст поиска');
        if(restricted)where.push(literalFilter(['e.username','e.process_name','e.src_ip','e.dst_ip','e.event_type','e.category','e.file_path'],qRaw,params));
        else {
          const term=qRaw.toLowerCase();
          params.push(term);
          const old=literalFilter(searchFields, qRaw, params);
          params.push(term);
          where.push(`(coalesce((SELECT instr(d.doc,?) FROM plg_sirena_search d WHERE d.id=e.id),${old})>0
            OR instr(e.incident_tags,?)>0)`);
        }
      }
    }
    if (query.from && String(query.from).trim()) {
      where.push('e.ts >= ?');
      params.push(String(query.from).trim());
    }
    if (query.to && String(query.to).trim()) {
      where.push('e.ts <= ?');
      params.push(String(query.to).trim());
    }
    return { sql: where.length ? `WHERE ${where.join(' AND ')}` : '', params, alert: alertMeta };
  }

  return buildEventFilters;
}
