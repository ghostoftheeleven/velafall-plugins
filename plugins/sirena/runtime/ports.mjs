import { PORTS_END, PORTS_START, extractMarked, nowIso, parseJsonSafe, sanitizeSingleLine } from './shared.mjs';

export function createKnownPortReader({ ctx }) {
  const { db } = ctx;
  function getPanelKnownPorts(serverId) {
    const known = new Set();
    const srv = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    try {
      if (typeof ctx.getUsedPorts === 'function') {
        const used = ctx.getUsedPorts(srv || { id: serverId });
        if (used instanceof Set) {
          for (const p of used) {
            const numPort = Number(p);
            if (Number.isInteger(numPort) && numPort > 0) {
              known.add(`tcp:${numPort}`);
              known.add(`udp:${numPort}`);
            }
          }
        } else if (Array.isArray(used)) {
          for (const item of used) {
            if (typeof item === 'number') {
              known.add(`tcp:${item}`);
              known.add(`udp:${item}`);
            } else if (item && typeof item === 'object' && item.port) {
              const p = Number(item.port);
              const proto = String(item.protocol || '').toLowerCase();
              if (proto === 'tcp' || proto === 'udp') known.add(`${proto}:${p}`);
              else { known.add(`tcp:${p}`); known.add(`udp:${p}`); }
            }
          }
        } else if (used && typeof used === 'object') {
          for (const proto of ['tcp', 'udp']) {
            if (Array.isArray(used[proto])) {
              for (const p of used[proto]) known.add(`${proto}:${Number(p)}`);
            }
          }
        }
      }
    } catch {
      // не ломаем список портов, если lifecycle API недоступен
    }
    if (srv?.ssh_port) known.add(`tcp:${Number(srv.ssh_port)}`);
    else known.add('tcp:22');
    return known;
  }

  return { getPanelKnownPorts };
}

export function registerPortRoutes({
  ctx, runNodeScript, requireAdmin, getPanelKnownPorts, notifyLive, loadLocalServer, operatorActor,
  recordAuditAction,
}) {
  const { ssh, HttpError, transaction, db, router, asyncHandler, parseId } = ctx;
  async function scanNodePorts(server) {
    return ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, { SIRENA_MODE: 'ports' }, 30000);
      const raw = extractMarked(stdout, PORTS_START, PORTS_END);
      const data = parseJsonSafe(raw, null);
      if (!data || !Array.isArray(data.ports)) {
        throw new HttpError(502, `Некорректный ответ сканирования портов от ноды «${server.name}»`);
      }
      const now = nowIso();
      transaction(() => {
        const existing = new Map(
          db.prepare('SELECT protocol, bind_addr, port, first_seen_at FROM plg_sirena_node_ports WHERE server_id = ?')
            .all(server.id)
            .map((r) => [`${r.protocol}:${r.bind_addr}:${r.port}`, r.first_seen_at])
        );
        db.prepare('DELETE FROM plg_sirena_node_ports WHERE server_id = ?').run(server.id);
        const ins = db.prepare(`
          INSERT INTO plg_sirena_node_ports
            (server_id, protocol, bind_addr, port, pid, process_name, cmdline, docker_container, external, first_seen_at, last_seen_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        const seen = new Set();
        for (const p of data.ports) {
          const proto = p?.protocol === 'udp' ? 'udp' : 'tcp';
          const port = Number(p?.port);
          if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
          const bindAddr = sanitizeSingleLine(p?.bind_addr || '*', 80) || '*';
          const key = `${proto}:${bindAddr}:${port}`;
          if (seen.has(key)) continue;
          seen.add(key);
          const pid = Number.isInteger(Number(p?.pid)) && Number(p.pid) > 0 ? Number(p.pid) : null;
          ins.run(
            server.id,
            proto,
            bindAddr,
            port,
            pid,
            sanitizeSingleLine(p?.process_name || '', 120),
            sanitizeSingleLine(p?.cmdline || '', 260),
            sanitizeSingleLine(p?.docker_container || '', 120),
            p?.external ? 1 : 0,
            existing.get(key) || now,
            now,
          );
        }
      });
      return { server_id: server.id, count: data.ports.length, scanned_at: now };
    });
  }

  router.get('/ports', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = req.query.server_id ? Number(req.query.server_id) : null;
    const protocol = ['tcp', 'udp'].includes(String(req.query.protocol || '')) ? String(req.query.protocol) : null;
    const classificationFilter = String(req.query.classification || '');
    const q = String(req.query.q || '').trim().toLowerCase();

    const where = [];
    const params = [];
    if (serverId && Number.isInteger(serverId) && serverId > 0) {
      where.push('p.server_id = ?');
      params.push(serverId);
    }
    if (protocol) {
      where.push('p.protocol = ?');
      params.push(protocol);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const rows = db.prepare(`
      SELECT p.*, s.name AS server_name, s.host AS server_host
      FROM plg_sirena_node_ports p
      LEFT JOIN servers s ON s.id = p.server_id
      ${whereSql}
      ORDER BY p.external DESC, p.port ASC, p.server_id ASC
    `).all(...params);

    const baselines = db.prepare('SELECT * FROM plg_sirena_port_baselines').all();
    const baselineMap = new Map(baselines.map((b) => [`${b.server_id}:${b.protocol}:${b.port}`, b]));
    const knownByServer = new Map();

    const enriched = rows.map((r) => {
      if (!knownByServer.has(r.server_id)) knownByServer.set(r.server_id, getPanelKnownPorts(r.server_id));
      const known = knownByServer.get(r.server_id);
      const bKey = `${r.server_id}:${r.protocol}:${r.port}`;
      const baseline = baselineMap.get(bKey) || null;
      let classification = 'local';
      if (baseline) classification = 'baseline';
      else if (known.has(`${r.protocol}:${r.port}`)) classification = 'panel';
      else if (r.external) classification = 'unexpected';
      return {
        ...r,
        external: Boolean(r.external),
        classification,
        baseline_id: baseline?.id || null,
        baseline_comment: baseline?.comment || '',
      };
    });

    const summary = {
      total: enriched.length,
      external: enriched.filter((r) => r.external).length,
      unexpected: enriched.filter((r) => r.classification === 'unexpected').length,
      panel: enriched.filter((r) => r.classification === 'panel').length,
      baseline: enriched.filter((r) => r.classification === 'baseline').length,
    };

    const filtered = enriched.filter((r) => {
      if (classificationFilter && r.classification !== classificationFilter) return false;
      if (q) {
        const hay = `${r.port} ${r.protocol} ${r.bind_addr} ${r.process_name} ${r.cmdline} ${r.docker_container} ${r.server_name || ''} ${r.baseline_comment}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    res.json({ ports: filtered, summary, baselines });
  }));

  router.post('/ports/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const servers = db.prepare('SELECT * FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const results = [];
    const errors = [];
    for (const s of servers) {
      try {
        results.push(await scanNodePorts(s));
      } catch (err) {
        errors.push({ server_id: s.id, name: s.name, error: err instanceof Error ? err.message : String(err) });
      }
    }
    notifyLive();
    res.json({ ok: true, scanned: results.length, results, errors });
  }));

  router.post('/nodes/:id/ports/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const result = await scanNodePorts(server);
    notifyLive();
    res.json({ ok: true, ...result });
  }));

  router.post('/ports/baseline', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const b = req.body || {};
    const serverId = parseId(b.server_id);
    loadLocalServer(serverId);
    const protocol = b.protocol === 'udp' ? 'udp' : 'tcp';
    const port = Number(b.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new HttpError(400, 'Некорректный номер порта');
    }
    const processName = sanitizeSingleLine(b.process_name || '', 120);
    const comment = sanitizeSingleLine(b.comment || '', 240);
    const now = nowIso();
    const actor = operatorActor(req);
    db.prepare(`
      INSERT INTO plg_sirena_port_baselines (server_id, protocol, port, process_name, comment, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(server_id, protocol, port) DO UPDATE SET
        process_name = excluded.process_name,
        comment = excluded.comment,
        created_by = excluded.created_by
    `).run(serverId, protocol, port, processName, comment, actor, now);
    const row = db.prepare('SELECT * FROM plg_sirena_port_baselines WHERE server_id = ? AND protocol = ? AND port = ?').get(serverId, protocol, port);
    recordAuditAction(null, actor, 'port_baseline_add', `Одобрен порт ${protocol.toUpperCase()}/${port} на ноде #${serverId}${comment ? `: ${comment}` : ''}`, now);
    notifyLive();
    res.json({ ok: true, baseline: row });
  }));

  router.delete('/ports/baseline/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const existing = db.prepare('SELECT * FROM plg_sirena_port_baselines WHERE id = ?').get(id);
    if (!existing) throw new HttpError(404, 'Запись baseline не найдена');
    db.prepare('DELETE FROM plg_sirena_port_baselines WHERE id = ?').run(id);
    recordAuditAction(null, operatorActor(req), 'port_baseline_remove', `Снято одобрение порта ${existing.protocol.toUpperCase()}/${existing.port} на ноде #${existing.server_id}`);
    notifyLive();
    res.json({ ok: true });
  }));
}
