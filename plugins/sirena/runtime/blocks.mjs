import { isIP } from 'node:net';
import { clampInt, isProtectedIp, nowIso } from './shared.mjs';

export function createBlockService({
  ctx, runNodeScript, recordAuditAction, requireAdmin, loadLocalServer, operatorActor, detectPanelClientIp,
  getSettings, notifyLive,
}) {
  const { db, HttpError, transaction, router, asyncHandler, parseId, ssh } = ctx;
  function blockEvent(row, action, actor) {
    db.prepare(`INSERT INTO plg_sirena_block_history
      (server_id, ip, action, actor, reason, expires_at, ts) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(row.server_id, row.ip, action, actor, row.reason, row.expires_at, nowIso());
  }

  async function releaseBlock(server, row, actor, action) {
    const out = await runNodeScript(server, {
      SIRENA_MODE: 'unblock', SIRENA_TARGET_IP: row.ip, SIRENA_BACKEND: row.backend,
    }, 30000);
    if (!out.split(/\r?\n/).includes(`UNBLOCKED:${row.ip}`)) {
      throw new HttpError(502, 'Нет подтверждения снятия блокировки');
    }
    transaction(() => {
      db.prepare('UPDATE plg_sirena_blocks SET active = 0 WHERE id = ?').run(row.id);
      blockEvent(row, action, actor);
      recordAuditAction(null, actor, 'unblock_ip', `${row.ip} · ${server.name} · ${action}`);
    });
  }

  const currentBlock = db.prepare(`SELECT * FROM plg_sirena_blocks
    WHERE server_id = ? AND ip = ? AND active = 1 AND (expires_at IS NULL OR expires_at > ?)`);

  // Called under the node lock. Only exact, individually verified receipts count.
  async function blockTargets(server, ips, duration, reason, actor, stillAllowed = null) {
    const panelIp = await detectPanelClientIp(server);
    if (!panelIp) throw new HttpError(502, 'Не удалось проверить адрес панели');
    const allowlist = [...getSettings().allowlist_ips, panelIp];
    if (stillAllowed && !stillAllowed()) throw new HttpError(409, 'Условия изменились до применения');
    const allowed = ips.filter(ip => !isProtectedIp(ip, allowlist));
    const out = allowed.length ? await runNodeScript(server, {
      SIRENA_MODE: 'block', SIRENA_TARGET_IP: allowed.join(' '), SIRENA_AUTOMATIC: stillAllowed ? '1' : undefined,
    }, 30000) : '';
    const receipts = new Set(out.split(/\r?\n/));
    const now = nowIso();
    const requested = duration ? new Date(Date.now() + duration * 60000).toISOString() : null;
    const save = db.prepare(`
      INSERT INTO plg_sirena_blocks (server_id, ip, reason, backend, expires_at, created_at, created_by, active)
      VALUES (?, ?, ?, ?, ?, ?, ?, 1)
      ON CONFLICT(server_id, ip) DO UPDATE SET reason = excluded.reason, backend = excluded.backend,
        expires_at = excluded.expires_at, created_at = excluded.created_at, created_by = excluded.created_by, active = 1
    `);
    const outcomes = new Map();
    for (const ip of ips) {
      if (!allowed.includes(ip)) {
        outcomes.set(ip, { state: 'skipped', error: 'Защищённый адрес или адрес панели' });
        continue;
      }
      const backend = ['nftables', 'iptables'].find(fw => receipts.has(`BLOCKED:${fw}:${ip}`));
      if (!backend) {
        outcomes.set(ip, { state: 'failed', error: 'Нода не подтвердила блокировку' });
        continue;
      }
      const old = currentBlock.get(server.id, ip, now);
      const expires = old && (!old.expires_at || (requested && old.expires_at >= requested)) ? old.expires_at : requested;
      if (!old || old.expires_at !== expires || old.backend !== backend) {
        transaction(() => {
          save.run(server.id, ip, reason, backend, expires, now, actor);
          blockEvent({ server_id: server.id, ip, reason, expires_at: expires }, old ? 'Обновлена' : 'Заблокирован', actor);
        });
      }
      outcomes.set(ip, { state: old ? 'existing' : 'blocked' });
    }
    return outcomes;
  }

  function registerRoutes() {
    router.get('/blocks/page', asyncHandler(async (req, res) => {
      requireAdmin(req);
      const q = req.query;
      const where = ['b.active = 1'];
      const args = [];
      if (q.node) {
        where.push('b.server_id = ?');
        args.push(parseId(q.node));
      }
      if (q.country) {
        where.push("COALESCE(b.country, '') = ?");
        args.push(q.country === '?' ? '' : String(q.country));
      }
      if (q.term === 'permanent') where.push('b.expires_at IS NULL');
      if (q.term === 'temporary') where.push('b.expires_at IS NOT NULL');
      if (q.term === 'soon') {
        where.push('b.expires_at <= ?');
        args.push(new Date(Date.now() + 86400000).toISOString());
      }
      // SQLite NOCASE handles ASCII only. Escape GLOB syntax and match both cases.
      const search = String(q.search || '').trim().slice(0, 200);
      if (search) {
        const pattern = '*' + Array.from(search, c => {
          if (c === ']') return '[]]';
          if ('[*?'.includes(c)) return '[' + c + ']';
          const lower = c.toLowerCase(), upper = c.toUpperCase();
          return lower === upper ? c : '[' + lower + upper + ']';
        }).join('') + '*';
        where.push('(b.ip GLOB ? OR s.name GLOB ? OR b.reason GLOB ?)');
        args.push(pattern, pattern, pattern);
      }
      const from = `FROM plg_sirena_blocks b LEFT JOIN servers s ON s.id = b.server_id WHERE ${where.join(' AND ')}`;
      const grouped = q.group !== '0';
      const pageSize = 5;
      const page = clampInt(q.page, 0, 10000000, 0);
      const key = grouped ? 'b.ip' : 'b.id';
      const total = db.prepare(`SELECT COUNT(DISTINCT ${key}) AS n ${from}`).get(...args).n;
      const current = Math.min(page, Math.max(0, Math.ceil(total / pageSize) - 1));
      const keys = db.prepare(`SELECT ${key} AS k ${from} GROUP BY ${key}
      ORDER BY MAX(b.created_at) DESC, ${key} DESC LIMIT ? OFFSET ?`).all(...args, pageSize, current * pageSize);
      const rows = keys.length ? db.prepare(`SELECT b.*, s.name AS server_name ${from}
      AND ${key} IN (${keys.map(() => '?').join(',')}) ORDER BY b.created_at DESC, ${key} DESC, b.id DESC`)
        .all(...args, ...keys.map(r => r.k)) : [];
      const countries = db.prepare('SELECT DISTINCT country FROM plg_sirena_blocks WHERE active = 1 AND country IS NOT NULL ORDER BY country').all();
      const active = db.prepare('SELECT COUNT(*) AS n FROM plg_sirena_blocks WHERE active = 1').get().n;
      res.json({ blocks: rows, total, page: current, active, countries: countries.map(r => r.country) });
    }));

    router.get('/blocks/history', asyncHandler(async (req, res) => {
      requireAdmin(req);
      const ip = String(req.query.ip || '');
      if (!isIP(ip)) throw new HttpError(400, 'Укажите IP');
      const history = db.prepare(`SELECT h.*, s.name AS server_name FROM plg_sirena_block_history h
      LEFT JOIN servers s ON s.id = h.server_id WHERE h.ip = ? ORDER BY h.id DESC LIMIT 100`).all(ip);
      res.json({ history });
    }));

    router.post('/blocks/check', asyncHandler(async (req, res) => {
      requireAdmin(req);
      const server = loadLocalServer(parseId(req.body?.server_id));
      const data = await ssh.runExclusive(server.id, async () => {
        const out = await runNodeScript(server, { SIRENA_MODE: 'inventory' }, 45000);
        let report;
        try { report = JSON.parse(out); } catch { /* fail closed below */ }
        const chains = report?.chains;
        const backends = ['nftables', 'iptables', 'ip6tables'];
        const available = backends.filter(k => chains?.[k] && typeof chains[k] === 'object' && !Array.isArray(chains[k]));
        if (!available.length) throw new HttpError(502, 'Не удалось прочитать цепочки Сирены');
        const rules = new Map();
        for (const fw of available) {
          for (const [ip, country] of Object.entries(chains[fw])) {
            if (!isIP(ip)) throw new HttpError(502, 'Некорректный ответ ноды');
            rules.set(`${fw} ${ip}`, /^[A-Z]{2}$/.test(country) ? country : null);
          }
        }
        const missing = [], unknown = [];
        let matched = 0;
        const update = db.prepare('UPDATE plg_sirena_blocks SET country = ? WHERE id = ?');
        transaction(() => {
          for (const b of db.prepare('SELECT * FROM plg_sirena_blocks WHERE server_id = ? AND active = 1').all(server.id)) {
            const fw = b.backend === 'iptables' && isIP(b.ip) === 6 ? 'ip6tables' : b.backend;
            const address = isIP(b.ip) === 6 && !b.ip.includes('%') ? new URL(`http://[${b.ip}]/`).hostname.slice(1, -1) : b.ip;
            const key = `${fw} ${address}`;
            if (!available.includes(fw)) unknown.push(key);
            else if (!rules.has(key)) missing.push(key);
            else {
              matched++;
              if (report.geo) update.run(rules.get(key), b.id);
              rules.delete(key);
            }
          }
        });
        const summary = list => ({ count: list.length, items: list.slice(0, 100) });
        return { matched, geo: !!report.geo, available, missing: summary(missing), unknown: summary(unknown), extra: summary([...rules.keys()]) };
      });
      res.json(data);
    }));

    // Each confirmed item is independent so a slow node cannot roll back other successes.
    router.post('/blocks/change', asyncHandler(async (req, res) => {
      requireAdmin(req);
      const { id, action, minutes, ip, server_id, created_at, expires_at } = req.body || {};
      if (!Number.isSafeInteger(id) || !['release', 'set', 'extend'].includes(action) ||
          (action !== 'release' && (!Number.isInteger(minutes) || minutes < (action === 'extend' ? 1 : 0) || minutes > 525600))) {
        throw new HttpError(400, 'Некорректная операция или срок');
      }
      const server = loadLocalServer(parseId(server_id));
      const actor = operatorActor(req);
      await ssh.runExclusive(server.id, async () => {
        const b = db.prepare('SELECT * FROM plg_sirena_blocks WHERE id = ? AND active = 1').get(id);
        if (!b || b.server_id !== server.id || b.ip !== ip || b.created_at !== created_at || b.expires_at !== expires_at) {
          throw new HttpError(409, 'Блокировка изменилась. Обновите список');
        }
        if (action === 'release') return releaseBlock(server, b, actor, 'Снята');
        if (action === 'extend' && !b.expires_at) throw new HttpError(400, 'Блокировка уже бессрочная');
        const base = action === 'extend' ? Math.max(Date.now(), Date.parse(b.expires_at)) : Date.now();
        const until = minutes ? new Date(base + minutes * 60000).toISOString() : null;
        if (b.expires_at && (!until || until > b.expires_at)) {
          const panelIp = await detectPanelClientIp(server);
          if (!panelIp) throw new HttpError(502, 'Не удалось проверить адрес панели');
          if (isProtectedIp(ip, [...getSettings().allowlist_ips, panelIp])) throw new HttpError(400, 'Защищённый адрес');
        }
        transaction(() => {
          db.prepare('UPDATE plg_sirena_blocks SET expires_at = ? WHERE id = ?').run(until, id);
          blockEvent({ ...b, expires_at: until }, 'Изменён срок', actor);
          recordAuditAction(null, actor, 'block_expiry', `${ip} · ${server.name} · ${until || 'навсегда'}`);
        });
      });
      notifyLive();
      res.json({ ok: true });
    }));

    router.get('/blocks', asyncHandler(async (req, res) => {
      requireAdmin(req);
      const where = [];
      const params = [];
      if (req.query.active_only === '1' || req.query.active_only === 'true') {
        where.push('b.active = 1');
      }
      if (req.query.server_id) {
        const sid = Number(req.query.server_id);
        if (Number.isInteger(sid) && sid > 0) {
          where.push('b.server_id = ?');
          params.push(sid);
        }
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const rows = db.prepare(`
      SELECT b.*, s.name AS server_name
      FROM plg_sirena_blocks b
      LEFT JOIN servers s ON s.id = b.server_id
      ${whereSql}
      ORDER BY b.created_at DESC
    `).all(...params);
      res.json({ blocks: rows });
    }));
  }

  return { releaseBlock, blockTargets, currentBlock, registerRoutes };
}
