import {
  HYGIENE_END, HYGIENE_START, extractMarked, nowIso, parseJsonSafe, sanitizeSingleLine,
} from './shared.mjs';

export function createNodeAudit({ ctx, runNodeScript, recordAuditAction }) {
  const { ssh, migration, db, HttpError, transaction, telegram } = ctx;
  async function scanNodeHygiene(server, schedule = null) {
    const result = await ssh.runExclusive(server.id, async () => {
      // До выхода из очереди перенос может приостановить опрос, а оператор — изменить расписание.
      if (schedule && (migration.isBackgroundPaused() ||
          !db.prepare('UPDATE plg_sirena_audit_policy SET next_at=? WHERE server_id=? AND next_at=? AND hours=?')
            .run(schedule.next, server.id, schedule.due, schedule.hours).changes)) return null;
      const stdout = await runNodeScript(server, { SIRENA_MODE: 'hygiene' }, 45000);
      const data = parseJsonSafe(extractMarked(stdout, HYGIENE_START, HYGIENE_END), null);
      if (!Number.isInteger(data?.score) || !Number.isInteger(data.max_score) || data.score < 0 ||
          data.score > data.max_score || data.max_score < 1 || data.max_score > 1000 ||
          !Array.isArray(data.checks) || !data.checks.length || data.checks.length > 100 ||
          !data.checks.every(c => c && typeof c.title === 'string' && ['pass','warn','fail'].includes(c.status))) {
        throw new HttpError(502, `Некорректный ответ аудита безопасности от ноды «${server.name}»`);
      }
      const now = nowIso();
      const { score, max_score, checks } = data;
      const normalized = Math.round(score * 100 / max_score);
      const previous = db.prepare('SELECT * FROM plg_sirena_node_hygiene WHERE server_id=?').get(server.id);
      const baseline = {
        ...db.prepare('SELECT * FROM plg_sirena_audit_baseline WHERE server_id=?').get(server.id),
        ...db.prepare('SELECT * FROM plg_sirena_collector_baseline WHERE server_id=?').get(server.id),
      };
      const policy = db.prepare('SELECT * FROM plg_sirena_audit_policy WHERE server_id=?').get(server.id);
      const delta = previous?.max_score > 0 ? normalized - Math.round(previous.score * 100 / previous.max_score) : null;
      const changes = [];
      const hashes = {};
      for (const [key,label] of [['ssh','SSH'],['firewall','Firewall'],['collector','Настройки Сирены'],['unit','Служба Сирены']]) {
        const value = data.snapshots?.[key];
        hashes[key] = typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) ? value : null;
        if (baseline?.[key] && hashes[key] && baseline[key] !== hashes[key]) changes.push(label + ' · изменена конфигурация');
      }
      const users = data.snapshots?.users;
      const validUsers = Array.isArray(users) && users.length > 0 && users.length <= 8192 &&
        users.every(u => typeof u === 'string' && u.length > 0 && u.length <= 128);
      if (validUsers && baseline?.users_json) {
        const old = new Set(parseJsonSafe(baseline.users_json, []));
        const added = users.filter(u => !old.has(u));
        if (added.length) changes.push('Новые локальные учётные записи · ' + added.slice(0, 10).join(', ') +
          (added.length > 10 ? ' и ещё ' + (added.length - 10) : ''));
      }
      const priorChecks = parseJsonSafe(previous?.checks_json,[]);
      for (const item of checks.filter(c => ['sirena_permissions','sirena_service','sirena_integrity','auditd_service','privileged_accounts','protected_hardlinks','protected_symlinks'].includes(c.id))) {
        const last = Array.isArray(priorChecks) && priorChecks.find(c => c?.id === item.id);
        if (last?.status !== item.status && (last || item.status !== 'pass')) {
          changes.push(sanitizeSingleLine(item.title,80) + ' · ' + (item.status === 'pass' ? 'восстановлено' : 'требуется проверка'));
        }
      }
      const source = schedule ? 'scheduled' : 'manual';
      const shouldNotify = policy?.drop_points > 0 && delta !== null && -delta >= policy.drop_points;
      let id;
      transaction(() => {
        db.prepare(`INSERT INTO plg_sirena_node_hygiene(server_id,score,max_score,checks_json,checked_at)
          VALUES(?,?,?,?,?) ON CONFLICT(server_id) DO UPDATE SET score=excluded.score,max_score=excluded.max_score,
          checks_json=excluded.checks_json,checked_at=excluded.checked_at`).run(server.id,score,max_score,JSON.stringify(checks),now);
        db.prepare(`INSERT INTO plg_sirena_audit_baseline(server_id,ssh,firewall,users_json) VALUES(?,?,?,?)
          ON CONFLICT(server_id) DO UPDATE SET ssh=COALESCE(excluded.ssh,ssh),firewall=COALESCE(excluded.firewall,firewall),
            users_json=COALESCE(excluded.users_json,users_json)`)
          .run(server.id,hashes.ssh,hashes.firewall,validUsers ? JSON.stringify(users) : null);
        db.prepare(`INSERT INTO plg_sirena_collector_baseline(server_id,collector,unit) VALUES(?,?,?)
          ON CONFLICT(server_id) DO UPDATE SET collector=COALESCE(excluded.collector,collector),unit=COALESCE(excluded.unit,unit)`)
          .run(server.id,hashes.collector,hashes.unit);
        id = db.prepare(`INSERT INTO plg_sirena_audit_history
          (server_id,score,checked_at,delta,changes_json,source,delivery) VALUES(?,?,?,?,?,?,?)`)
          .run(server.id,normalized,now,delta,JSON.stringify(changes),source,shouldNotify ? 'pending' : null).lastInsertRowid;
        db.prepare('UPDATE plg_sirena_audit_policy SET error=0 WHERE server_id=?').run(server.id);
        if (delta < 0 || changes.length) recordAuditAction(null, 'sirena', 'audit_change',
          `${server.name} · ${normalized}/100 · ${changes.join(', ')}`);
      });
      return { id, shouldNotify, server_id: server.id, score, max_score, checks, checked_at: now, changes, delta, normalized };
    });
    if (result?.shouldNotify) {
      let sent = false;
      try {
        sent = !migration.isBackgroundPaused() && await telegram.notify(
          `Сирена · снижение оценки\n${sanitizeSingleLine(server.name,80)} · ${result.normalized - result.delta} → ${result.normalized} из 100`) === true;
      } catch { /* Delivery status is recorded below. */ }
      db.prepare('UPDATE plg_sirena_audit_history SET delivery=? WHERE id=?').run(sent ? 'sent' : 'failed',result.id);
    }
    return result;
  }

  return { scanNodeHygiene };
}

export function registerAuditRoutes({ ctx, requireAdmin, loadLocalServer, scanNodeHygiene, notifyLive }) {
  const { router, asyncHandler, db, parseId } = ctx;
  router.get('/hygiene', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const servers = db.prepare('SELECT id, name, host, status AS server_status FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const rows = new Map(db.prepare('SELECT * FROM plg_sirena_node_hygiene').all().map((r) => [r.server_id, r]));
    res.json({
      nodes: servers.map((s) => {
        const h = rows.get(s.id);
        return {
          server_id: s.id,
          name: s.name,
          host: s.host,
          server_status: s.server_status,
          score: h ? Number(h.score) : null,
          max_score: h ? Number(h.max_score) : 100,
          checks: h ? parseJsonSafe(h.checks_json, []) : [],
          checked_at: h?.checked_at || null,
        };
      }),
    });
  }));

  router.post('/nodes/:id/hygiene/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const result = await scanNodeHygiene(server);
    notifyLive();
    res.json({ ok: true, ...result });
  }));

  router.post('/hygiene/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const servers = db.prepare('SELECT * FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const results = [];
    const errors = [];
    for (const s of servers) {
      try {
        results.push(await scanNodeHygiene(s));
      } catch (err) {
        errors.push({ server_id: s.id, name: s.name, error: err instanceof Error ? err.message : String(err) });
      }
    }
    notifyLive();
    res.json({ ok: true, results, errors });
  }));
}
