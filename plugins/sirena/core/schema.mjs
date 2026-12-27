// Only local schema definitions reach these statements. Read the existing
// columns once per table, including when upgrading a partial legacy schema.
function addSirenaColumns(db, table, definitions) {
  const columns = new Set(db.prepare(`PRAGMA table_info(${table})`).all().map(row => row.name));
  for (const [name, type] of Object.entries(definitions)) {
    if (!columns.has(name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${type}`);
  }
}

// The legacy tables, history import and incident links must exist before
// constructing the event pipeline. Keep this order for existing databases.
export function initializeSirenaSchema({ db, transaction }) {
  const importLastAudit = !db.prepare("PRAGMA table_info(plg_sirena_audit_history)").all().length;
  db.exec(`
    CREATE TABLE IF NOT EXISTS plg_sirena_windows_policy (
      host_id INTEGER PRIMARY KEY,threshold INTEGER NOT NULL,expected_rdp INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_transitions (
      id INTEGER PRIMARY KEY, target TEXT NOT NULL, ts TEXT NOT NULL, warning INTEGER NOT NULL, title TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_transitions_target ON plg_sirena_transitions(target,id);
    CREATE TABLE IF NOT EXISTS plg_sirena_health (issue TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS plg_sirena_nodes (
      server_id INTEGER PRIMARY KEY,
      installed INTEGER NOT NULL DEFAULT 0,
      agent_version TEXT NOT NULL DEFAULT '',
      auditd_mode TEXT NOT NULL DEFAULT 'unknown',
      firewall_backend TEXT NOT NULL DEFAULT 'none',
      modules_json TEXT NOT NULL DEFAULT '{}',
      last_cursor INTEGER NOT NULL DEFAULT 0,
      last_sync_at TEXT,
      last_error TEXT,
      status TEXT NOT NULL DEFAULT 'not_installed',
      installed_at TEXT,
      events_total INTEGER NOT NULL DEFAULT 0,
      open_alerts INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      node_event_id INTEGER NOT NULL DEFAULT 0,
      ts TEXT NOT NULL,
      category TEXT NOT NULL,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      src_ip TEXT,
      dst_ip TEXT,
      src_port INTEGER,
      dst_port INTEGER,
      username TEXT,
      pid INTEGER,
      process_name TEXT,
      cmdline TEXT,
      file_path TEXT,
      mitre_tactic TEXT,
      mitre_technique TEXT,
      count INTEGER NOT NULL DEFAULT 1,
      details_json TEXT NOT NULL DEFAULT '{}',
      raw_log TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_ts ON plg_sirena_events(ts,id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_srv_ts ON plg_sirena_events(server_id, ts DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_sev_ts ON plg_sirena_events(severity, ts DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_cat_ts ON plg_sirena_events(category, ts DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_ip_ts ON plg_sirena_events(src_ip, ts DESC);

    CREATE TABLE IF NOT EXISTS plg_sirena_alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      rule_id TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      src_ip TEXT,
      username TEXT,
      pid INTEGER,
      process_name TEXT,
      mitre_tactic TEXT,
      mitre_technique TEXT,
      event_count INTEGER NOT NULL DEFAULT 1,
      sample_event_id INTEGER,
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      notified_tg INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_status ON plg_sirena_alerts(status, last_seen_at DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_srv ON plg_sirena_alerts(server_id, status);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_fp ON plg_sirena_alerts(fingerprint, status);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_source ON plg_sirena_alerts(server_id,src_ip,rule_id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_first_seen ON plg_sirena_alerts(first_seen_at);

    CREATE TABLE IF NOT EXISTS plg_sirena_responses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER NOT NULL REFERENCES plg_sirena_alerts(id) ON DELETE CASCADE,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_responses_alert ON plg_sirena_responses(alert_id, id);

    CREATE TABLE IF NOT EXISTS plg_sirena_audit_actions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_audit_actions_ts ON plg_sirena_audit_actions(created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_audit_actions_alert ON plg_sirena_audit_actions(alert_id, id);

    CREATE TABLE IF NOT EXISTS plg_sirena_alert_events (
      alert_id INTEGER NOT NULL,
      event_id INTEGER NOT NULL,
      PRIMARY KEY (alert_id, event_id)
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alert_events_ev ON plg_sirena_alert_events(event_id);

    CREATE INDEX IF NOT EXISTS idx_plg_sirena_node_source ON plg_sirena_events(server_id,src_ip,severity);
    CREATE TABLE IF NOT EXISTS plg_sirena_sources (
      server_id INTEGER NOT NULL, ip TEXT NOT NULL, country TEXT, asn INTEGER, provider TEXT,
      PRIMARY KEY(server_id, ip)
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_automation (
      id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL UNIQUE,
      name TEXT NOT NULL, threshold INTEGER NOT NULL, window_min INTEGER NOT NULL,
      min_nodes INTEGER NOT NULL, duration_min INTEGER NOT NULL, repeat_min INTEGER NOT NULL,
      limit_hour INTEGER NOT NULL, mode TEXT NOT NULL DEFAULT 'off', started_at TEXT NOT NULL, revision TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_decisions (
      id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id INTEGER NOT NULL, name TEXT NOT NULL,
      server_id INTEGER NOT NULL, ip TEXT NOT NULL, alert_id INTEGER NOT NULL, hits INTEGER NOT NULL,
      minutes INTEGER NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL, ts TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_ts ON plg_sirena_decisions(ts);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_rule ON plg_sirena_decisions(rule_id,ip,ts);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_node ON plg_sirena_decisions(server_id,ts);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_ip ON plg_sirena_decisions(server_id,ip,ts);
    CREATE TABLE IF NOT EXISTS plg_sirena_blocks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      ip TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '',
      backend TEXT NOT NULL DEFAULT 'iptables',
      expires_at TEXT,
      created_at TEXT NOT NULL,
      created_by TEXT NOT NULL DEFAULT 'manual',
      active INTEGER NOT NULL DEFAULT 1,
      UNIQUE(server_id, ip)
    );

    CREATE INDEX IF NOT EXISTS idx_plg_sirena_active_ip ON plg_sirena_blocks(active, ip, created_at);
    CREATE TABLE IF NOT EXISTS plg_sirena_block_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL, ip TEXT NOT NULL,
      action TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, expires_at TEXT, ts TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_ip ON plg_sirena_block_history(ip, id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_ts ON plg_sirena_block_history(ts);

    CREATE TABLE IF NOT EXISTS plg_sirena_exclusions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      action TEXT NOT NULL DEFAULT 'suppress_alerts',
      server_id INTEGER,
      rule_id TEXT,
      category TEXT,
      event_type TEXT,
      src_ip TEXT,
      username TEXT,
      process_name TEXT,
      cmdline_contains TEXT,
      file_path_contains TEXT,
      title_contains TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      hit_count INTEGER NOT NULL DEFAULT 0,
      last_hit_at TEXT,
      expires_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_alert_notes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER NOT NULL REFERENCES plg_sirena_alerts(id) ON DELETE CASCADE,
      actor TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'note',
      title TEXT NOT NULL DEFAULT '',
      content TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sirena_alert_notes_alert ON plg_sirena_alert_notes(alert_id, created_at);

    CREATE TABLE IF NOT EXISTS plg_sirena_node_ports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      bind_addr TEXT NOT NULL,
      port INTEGER NOT NULL,
      pid INTEGER,
      process_name TEXT NOT NULL DEFAULT '',
      cmdline TEXT NOT NULL DEFAULT '',
      docker_container TEXT NOT NULL DEFAULT '',
      external INTEGER NOT NULL DEFAULT 0,
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      UNIQUE(server_id, protocol, bind_addr, port)
    );
    CREATE INDEX IF NOT EXISTS idx_sirena_node_ports_srv ON plg_sirena_node_ports(server_id, port);

    CREATE TABLE IF NOT EXISTS plg_sirena_port_baselines (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      port INTEGER NOT NULL,
      process_name TEXT NOT NULL DEFAULT '',
      comment TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL DEFAULT 'admin',
      created_at TEXT NOT NULL,
      UNIQUE(server_id, protocol, port)
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_node_fail2ban (
      server_id INTEGER PRIMARY KEY,
      installed INTEGER NOT NULL DEFAULT 0,
      running INTEGER NOT NULL DEFAULT 0,
      version TEXT NOT NULL DEFAULT '',
      config_json TEXT NOT NULL DEFAULT '{}',
      jails_json TEXT NOT NULL DEFAULT '[]',
      last_checked_at TEXT,
      last_error TEXT
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_reports (
      kind TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0, hour INTEGER NOT NULL DEFAULT 9,
      slot TEXT, attempts INTEGER NOT NULL DEFAULT 0, tried_at TEXT, sent_at TEXT
    );
    INSERT OR IGNORE INTO plg_sirena_reports(kind) VALUES ('daily'), ('weekly');

    CREATE TABLE IF NOT EXISTS plg_sirena_audit_policy (
      server_id INTEGER PRIMARY KEY, hours INTEGER NOT NULL, drop_points INTEGER NOT NULL,
      next_at TEXT, error INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_collector_baseline (
      server_id INTEGER PRIMARY KEY, collector TEXT, unit TEXT
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_audit_baseline (
      server_id INTEGER PRIMARY KEY, ssh TEXT, firewall TEXT, users_json TEXT
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_audit_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,server_id INTEGER NOT NULL,score INTEGER NOT NULL,
      checked_at TEXT NOT NULL,delta INTEGER,changes_json TEXT NOT NULL,source TEXT NOT NULL,delivery TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_node ON plg_sirena_audit_history(server_id,id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_checked ON plg_sirena_audit_history(checked_at);
    CREATE TABLE IF NOT EXISTS plg_sirena_node_hygiene (
      server_id INTEGER PRIMARY KEY,
      score INTEGER NOT NULL DEFAULT 0,
      max_score INTEGER NOT NULL DEFAULT 100,
      checks_json TEXT NOT NULL DEFAULT '[]',
      checked_at TEXT
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_custom_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      server_id INTEGER,
      category TEXT,
      event_type TEXT,
      match_text TEXT NOT NULL DEFAULT '',
      threshold INTEGER NOT NULL DEFAULT 1,
      window_sec INTEGER NOT NULL DEFAULT 300,
      severity TEXT NOT NULL DEFAULT 'medium',
      mitre_tactic TEXT,
      mitre_technique TEXT,
      notify_tg INTEGER NOT NULL DEFAULT 1,
      hit_count INTEGER NOT NULL DEFAULT 0,
      last_hit_at TEXT,
      created_at TEXT NOT NULL
    );
  `);

  if (!db.prepare('PRAGMA table_info(plg_sirena_blocks)').all().some(c => c.name === 'country')) {
    transaction(() => {
      db.exec(`ALTER TABLE plg_sirena_blocks ADD COLUMN country TEXT;
        INSERT INTO plg_sirena_block_history(server_id, ip, action, actor, reason, expires_at, ts)
        SELECT server_id, ip, 'Блокировка до 1.5', created_by, reason, expires_at, created_at FROM plg_sirena_blocks;`);
    });
  }
  addSirenaColumns(db, 'plg_sirena_alerts', {
    is_manual: 'INTEGER NOT NULL DEFAULT 0', hypothesis: "TEXT NOT NULL DEFAULT ''",
    resolution_note: "TEXT NOT NULL DEFAULT ''", tags_json: "TEXT NOT NULL DEFAULT '[]'",
  });
  addSirenaColumns(db, 'plg_sirena_alert_events', {
    link_source: "TEXT NOT NULL DEFAULT 'auto'", linked_at: "TEXT NOT NULL DEFAULT ''", note: "TEXT NOT NULL DEFAULT ''",
  });
  if (importLastAudit) db.exec(`INSERT INTO plg_sirena_audit_history(server_id, score, checked_at, delta, changes_json, source)
    SELECT h.server_id, CAST(ROUND(h.score*100.0/h.max_score) AS INTEGER), h.checked_at, NULL, '[]', 'import'
    FROM plg_sirena_node_hygiene h WHERE h.max_score>0 AND h.checked_at IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM plg_sirena_audit_history a WHERE a.server_id=h.server_id)
    AND NOT EXISTS (SELECT 1 FROM plg_sirena_audit_baseline b WHERE b.server_id=h.server_id)
    AND h.checked_at >= strftime('%Y-%m-%dT%H:%M:%fZ','now','-90 days')`);
  addSirenaColumns(db, 'plg_sirena_exclusions', { expires_at: 'TEXT' });
  addSirenaColumns(db, 'plg_sirena_events', { auto_since: 'TEXT', incident_tags: "TEXT NOT NULL DEFAULT ''" });

  // Backfill incident_tags для уже связанных событий
  try {
    db.exec(`
      UPDATE plg_sirena_events
      SET incident_tags = COALESCE((
        SELECT GROUP_CONCAT('inc:' || alert_id, ',')
        FROM (SELECT DISTINCT alert_id FROM plg_sirena_alert_events ae WHERE ae.event_id = plg_sirena_events.id ORDER BY alert_id ASC)
      ), '')
      WHERE incident_tags = '' AND id IN (SELECT DISTINCT event_id FROM plg_sirena_alert_events)
    `);
  } catch { /* ignore on older sqlite builds */ }
}

// createSirenaStore also runs independently against an existing Sirena DB.
function initializeSirenaStorage({ db, transaction, codec }) {
  transaction(() => {
    addSirenaColumns(db, 'plg_sirena_events',{...codec.definition, origin:"TEXT NOT NULL DEFAULT 'live'", generation:"TEXT NOT NULL DEFAULT ''",
      suppressed:"INTEGER NOT NULL DEFAULT 0", context_note:"TEXT NOT NULL DEFAULT ''",server_label:"TEXT NOT NULL DEFAULT ''"});
    addSirenaColumns(db, 'plg_sirena_custom_rules',{v2_json:'TEXT',version:'INTEGER NOT NULL DEFAULT 1'});
    addSirenaColumns(db, 'plg_sirena_alerts',{server_label:'TEXT',evidence_lost:'INTEGER NOT NULL DEFAULT 0'});
    // SQLite can reverse a (ts,id) range for both retention and newest-first
    // pages. Old DESC-only indexes sort every tie in a burst separately.
    if(/ts DESC/i.test(db.prepare("SELECT sql FROM sqlite_master WHERE name='idx_plg_sirena_events_ts'").get()?.sql||'')){
      db.exec('DROP INDEX idx_plg_sirena_events_ts; CREATE INDEX idx_plg_sirena_events_ts ON plg_sirena_events(ts,id)');
    }
    if(!/severity/i.test(db.prepare("SELECT sql FROM sqlite_master WHERE name='idx_plg_sirena_node_source'").get()?.sql||'')){
      db.exec('DROP INDEX IF EXISTS idx_plg_sirena_node_source; CREATE INDEX idx_plg_sirena_node_source ON plg_sirena_events(server_id,src_ip,severity)');
    }
    db.exec(`
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_ban_state ON plg_sirena_events(server_id,src_ip,id DESC)
        WHERE event_type IN ('fail2ban_ban','fail2ban_unban');
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_ip_time ON plg_sirena_events(server_id,src_ip,ts)
        WHERE event_type='ssh_failed' AND suppressed=0;
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_type_time ON plg_sirena_events(event_type COLLATE NOCASE, ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_exec_first ON plg_sirena_events(server_id,process_name,ts,id)
        WHERE event_type IN ('execve','suspicious_exec') AND process_name<>'';
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_origin_ts ON plg_sirena_events(origin,ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_admin_time ON plg_sirena_events(server_id,ts) WHERE origin='panel';
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_active_fp ON plg_sirena_alerts(fingerprint,id)
        WHERE status NOT IN ('resolved','false_positive','dismissed');
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_sample ON plg_sirena_alerts(sample_event_id) WHERE sample_event_id IS NOT NULL;
      CREATE UNIQUE INDEX IF NOT EXISTS idx_plg_sirena_dedup ON plg_sirena_events(server_id,generation,node_event_id)
        WHERE generation <> '' AND node_event_id > 0;
      CREATE TABLE IF NOT EXISTS plg_sirena_state (key TEXT PRIMARY KEY, body TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_search (id INTEGER PRIMARY KEY, doc TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_diagnostics (
        server_id INTEGER PRIMARY KEY, generation TEXT NOT NULL, oldest_id INTEGER, latest_id INTEGER,
        gap_count INTEGER NOT NULL, body TEXT NOT NULL, last_data_at TEXT, partial INTEGER NOT NULL, last_cursor INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_rule_versions (
        rule_id INTEGER NOT NULL, version INTEGER NOT NULL, created_at TEXT NOT NULL, actor TEXT NOT NULL,
        rule_json TEXT NOT NULL, PRIMARY KEY(rule_id,version));
      CREATE TABLE IF NOT EXISTS plg_sirena_evidence (
        alert_id INTEGER PRIMARY KEY, rule_version INTEGER NOT NULL, reason TEXT NOT NULL, group_json TEXT NOT NULL,
        first_ts TEXT NOT NULL,last_ts TEXT NOT NULL, complete INTEGER NOT NULL, sample_id INTEGER);
      CREATE TABLE IF NOT EXISTS plg_sirena_relations (
        a INTEGER NOT NULL, b INTEGER NOT NULL, actor TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(a,b),CHECK(a<b));
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_related_b ON plg_sirena_relations(b);
      CREATE TABLE IF NOT EXISTS plg_sirena_outbox (
        alert_id INTEGER PRIMARY KEY, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
        due TEXT NOT NULL, body TEXT NOT NULL, sent_at TEXT);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_outbox_due ON plg_sirena_outbox(status,due);
      CREATE TABLE IF NOT EXISTS plg_sirena_saved (
        id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, name TEXT NOT NULL,
        q TEXT NOT NULL, origin TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_imports (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, format TEXT NOT NULL,
        count INTEGER NOT NULL, created_at TEXT NOT NULL, first_ts TEXT, last_ts TEXT);
      CREATE TABLE IF NOT EXISTS plg_sirena_import_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, batch_id INTEGER NOT NULL, ${codec.fields});
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_import_ts ON plg_sirena_import_events(ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_import_origin_ts ON plg_sirena_import_events(origin,ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_import_batch ON plg_sirena_import_events(batch_id,ts);
      CREATE TABLE IF NOT EXISTS plg_sirena_archives (
        id INTEGER PRIMARY KEY AUTOINCREMENT, first_ts TEXT NOT NULL, last_ts TEXT NOT NULL, count INTEGER NOT NULL,
        bytes INTEGER NOT NULL, body BLOB NOT NULL, created_at TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_archive_ts ON plg_sirena_archives(last_ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_archive_size ON plg_sirena_archives(bytes,count);
      CREATE TABLE IF NOT EXISTS plg_sirena_profiles (
        server_id INTEGER NOT NULL, dimension TEXT NOT NULL, scope TEXT NOT NULL, value TEXT NOT NULL,
        day TEXT NOT NULL, hits INTEGER NOT NULL, first_ts TEXT NOT NULL, last_ts TEXT NOT NULL,
        PRIMARY KEY(server_id,dimension,scope,value,day)) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_prof_day ON plg_sirena_profiles(day);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_prof_quota ON plg_sirena_profiles(server_id,dimension,day) WHERE value<>'';
      CREATE TABLE IF NOT EXISTS plg_sirena_signals (
        id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL, event_id INTEGER NOT NULL, alert_id INTEGER,
        kind TEXT NOT NULL,value TEXT NOT NULL, signal TEXT NOT NULL,reason TEXT NOT NULL,risk INTEGER NOT NULL,ts TEXT NOT NULL,
        UNIQUE(event_id,signal));
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_signals_ts ON plg_sirena_signals(ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_signals_object ON plg_sirena_signals(kind,value,server_id,ts);
      CREATE TABLE IF NOT EXISTS plg_sirena_daily (
        server_id INTEGER NOT NULL, day TEXT NOT NULL, category TEXT NOT NULL, events INTEGER NOT NULL, high INTEGER NOT NULL,
        PRIMARY KEY(day,server_id,category)) WITHOUT ROWID;
    `);
  });
}
