import { randomUUID } from 'node:crypto';
import {
  ANALYTICS_ALLOWED_DAYS, DEFAULT_MODULES, INITIAL_MODULES, LOGS_END, LOGS_START, clampInt, extractMarked,
  normalizeModules, nowIso, parseJsonSafe,
} from './shared.mjs';

export function registerWindowsRoutes({
  ctx, requireAdmin, windowsFleet, logEvent, operatorActor, loadLocalServer, runNodeScript, notifyLive,
}) {
  const { HttpError, migration, router, asyncHandler, parseId, ssh, db } = ctx;
  function responseApproval(req) {
    requireAdmin(req);
    if (!req.secure || req.apiKey) throw new HttpError(403,'Требуется сеанс администратора по HTTPS');
    if (migration.isBackgroundPaused()) throw new HttpError(409,'Панель переносится');
    if (req.body?.confirm !== true || !['action','confirm'].every(k => Object.hasOwn(req.body,k)) ||
        Object.keys(req.body).length !== 2) throw new HttpError(400,'Подтвердите выбранное действие');
  }

  router.post('/windows/:id/response', asyncHandler(async (req,res) => {
    responseApproval(req);
    const id = parseId(req.params.id);
    const action = req.body.action;
    if (!['audit','signatures','quick','full'].includes(action)) throw new HttpError(400,'Неизвестная операция');
    const host = windowsFleet().find(h => h.id === id);
    if (!host || !(action === 'audit' ? host.auditAvailable : host.response) || host.status !== 'active' || !ctx.agent?.enqueueWindows) {
      throw new HttpError(409,'Проверьте разрешение на реагирование и свежесть данных Windows');
    }
    const job = await ctx.agent.enqueueWindows(id,action);
    logEvent('info','Сирена · Windows №'+id+' · '+action+' · '+operatorActor(req));
    res.json({ok:true,job});
  }));

  router.post('/nodes/:id/protect', asyncHandler(async (req,res) => {
    responseApproval(req);
    if (req.body.action !== 'protect') throw new HttpError(400,'Неизвестная операция');
    const server = loadLocalServer(parseId(req.params.id));
    try {
      await ssh.runExclusive(server.id, async () => {
        if (!db.prepare('SELECT installed FROM plg_sirena_nodes WHERE server_id=?').get(server.id)?.installed) {
          throw new HttpError(409,'Коллектор не установлен');
        }
        const reply = await runNodeScript(server,{SIRENA_MODE:'protect'},30000);
        if (reply.trim() !== 'protected') throw new HttpError(502,'Проверьте версию исполнителя и владельца файлов');
      });
    } catch (err) {
      logEvent('warn','Сирена · не удалось ограничить права файлов · '+operatorActor(req),server.id);
      throw err;
    }
    logEvent('info','Сирена · доступ к данным ограничен владельцем · '+operatorActor(req),server.id);
    res.json({ok:true});
  }));

  router.put('/windows/:id', asyncHandler(async (req,res) => {
    requireAdmin(req);
    if (!req.secure || req.apiKey) throw new HttpError(403,'Требуется сеанс администратора по HTTPS');
    if (!ctx.agent?.setWindowsEnabled || !ctx.agent.windowsHosts) throw new HttpError(409,'Обновите панель для управления Windows');
    const id = parseId(req.params.id);
    const {enabled,threshold,expectedRdp} = req.body || {};
    if (typeof enabled !== 'boolean' || typeof expectedRdp !== 'boolean' || !Number.isInteger(threshold) ||
        threshold < 1 || threshold > 1000) throw new HttpError(400,'Укажите порог от 1 до 1000 и параметры защиты');
    if (!ctx.agent.windowsHosts().some(h => h.id === id)) throw new HttpError(404,'Хост Windows не найден');
    ctx.agent.setWindowsEnabled(id,enabled);
    db.prepare(`INSERT INTO plg_sirena_windows_policy(host_id,threshold,expected_rdp) VALUES(?,?,?)
      ON CONFLICT(host_id) DO UPDATE SET threshold=excluded.threshold,expected_rdp=excluded.expected_rdp`)
      .run(id,threshold,Number(expectedRdp));
    logEvent('info', 'Сирена · Windows №'+id+' · '+(enabled ? 'мониторинг включён' : 'мониторинг отключён')+' · '+operatorActor(req));
    notifyLive();
    res.json({ok:true});
  }));
}

export function registerNodeRoutes({
  ctx, requireAdmin, jobs, requireOperator, getNodesList, studio, windowsFleet, fleetDetails, loadLocalServer,
  installNodeAgent, ingestionPaused, sources, pullNodeEvents, runNodeScript, operatorActor, logEvent,
  notifyLive,
}) {
  const { HttpError, router, asyncHandler, db, parseId, ssh, transaction } = ctx;
  function parseAnalyticsDays(raw) {
    const days = raw === undefined ? 7 : Number(raw);
    if (!ANALYTICS_ALLOWED_DAYS.has(days)) {
      throw new HttpError(400, 'Параметр days должен быть одним из: 1, 7, 30');
    }
    return days;
  }

  router.get('/analytics', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const names=db.prepare('SELECT id,name FROM servers').all().map(row=>[row.id,row.name]);
    res.json(await jobs.run('analytics',{days:parseAnalyticsDays(req.query?.days),names}));
  }));

  router.get('/analytics/mitre', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const days = parseAnalyticsDays(req.query?.days);
    res.json(await jobs.run('mitre',{days}));
  }));

  router.get('/overview', asyncHandler(async (req, res) => {
    requireOperator(req);
    const nodes = getNodesList();
    const info = await jobs.run('overview', { names: nodes.map(({server_id,name})=>[server_id,name]) });
    res.json(studio.scoped(req,{
      ...info, sirena:studio.overview(),
      summary:{...info.summary,total_nodes:nodes.length,installed_nodes:nodes.filter(n=>n.installed).length,
        running_nodes:nodes.filter(n=>n.installed&&n.status==='running').length},
      windows:req.user.role==='admin'?windowsFleet():[],
      nodes:req.user.role==='admin'?nodes:nodes.map(({server_id,name,status,installed})=>({server_id,name,status,installed})),
    }));
  }));

  router.get('/nodes', asyncHandler(async (req, res) => {
    requireAdmin(req);
    res.json(fleetDetails());
  }));

  router.post('/nodes/:id/install', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);
    const previous=db.prepare('SELECT modules_json FROM plg_sirena_nodes WHERE server_id=? AND installed=1').get(serverId);
    const baseline=previous?normalizeModules(parseJsonSafe(previous.modules_json||'{}',DEFAULT_MODULES)):INITIAL_MODULES;
    const requested=req.body?.modules??{};
    if (typeof requested!=='object' || Array.isArray(requested) ||
      Object.entries(requested).some(([k,v])=>!Object.hasOwn(DEFAULT_MODULES,k)||typeof v!=='boolean')) {
      throw new HttpError(400,'Проверьте выбранные модули сбора');
    }
    const modules = normalizeModules({...baseline,...requested});
    if(!Object.values(modules).some(Boolean))throw new HttpError(400,'Выберите хотя бы один модуль сбора');
    await installNodeAgent(server, modules, { isUpgrade: false });
    const node = getNodesList().find((n) => n.server_id === server.id);
    res.json({ ok: true, node });
  }));

  router.post('/nodes/:id/sync', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);
    if(ingestionPaused())throw new HttpError(507,'Приём событий приостановлен. Проверьте объём базы Сирены и защищённые дела.');
    sources.readJournal();
    const pullRes = await pullNodeEvents(server);
    const node = getNodesList().find((n) => n.server_id === server.id);
    res.json({ ok: true, ...pullRes, node });
  }));

  router.post('/nodes/:id/remove', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);

    await ssh.runExclusive(server.id, async () => {
      await runNodeScript(server, { SIRENA_MODE: 'remove' }, 60000);
    });

    transaction(() => {
      db.prepare('DELETE FROM plg_sirena_audit_policy WHERE server_id=?').run(server.id);
      db.prepare("UPDATE plg_sirena_automation SET mode = 'off', revision = ? WHERE server_id = ?").run(randomUUID(), server.id);
      db.prepare("UPDATE plg_sirena_nodes SET installed = 0, last_cursor = 0, status = 'not_installed', last_error = NULL WHERE server_id = ?").run(server.id);
      db.prepare(`INSERT INTO plg_sirena_block_history(server_id, ip, action, actor, reason, expires_at, ts)
        SELECT server_id, ip, 'Агент удалён', ?, reason, expires_at, ? FROM plg_sirena_blocks
        WHERE server_id = ? AND active = 1`).run(operatorActor(req), nowIso(), server.id);
      db.prepare('UPDATE plg_sirena_blocks SET active = 0 WHERE server_id = ?').run(server.id);
    });

    logEvent('info', `Агент Сирена SIEM удалён с ноды «${server.name}»`, server.id);
    notifyLive();
    res.json({ ok: true });
  }));

  router.get('/nodes/:id/logs', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);
    const lines = clampInt(req.query.lines, 10, 1000, 120);
    const stdout = await ssh.runExclusive(server.id, async () =>
      runNodeScript(server, { SIRENA_MODE: 'logs', SIRENA_LOG_LINES: String(lines) }, 25000)
    );
    const logs = extractMarked(stdout, LOGS_START, LOGS_END) ?? stdout;
    res.json({ logs });
  }));
}
