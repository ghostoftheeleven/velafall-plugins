// Compiled in the Plugins repository. No application source is imported by the host build.
import { Router } from 'express';
import { apiPaths, gauges, settings, traffic } from './settings.js';
import type { PanelFeatures } from '../../features/index.js';
import { assertExtensionRemovable, compatibilityHelpers, extensionPorts } from './compatibility.js';
import { vpnServerRoutes, syncSelectedServers } from './routes/servers.js';
import { assertEndpointFree, insertServer, serializeServer, selectServerWithCounts } from './routes/server-store.js';
import { awgServerRoutes, initializeAwg } from '../amneziawg/routes/servers.js';
import { vlessServerRoutes, initializeVless } from '../vless-reality/routes/servers.js';
import { scheduleExtensionTasks } from './scheduler.js';
import { DEFAULT_VLESS_PORT, NODE_PROTOCOLS } from '../../utils/vless-params.js';
import { AwgService } from '../../services/awg.service.js';
import { db, getSetting } from '../../db/index.js';
import { HttpError } from '../../utils/http.js';
import { ProbeService } from '../../services/probe.service.js';
import { ProvisionService } from '../../services/provision.service.js';
import { interruptSyncJobs } from '../../services/sync-jobs.js';
import { FailoverService } from '../../services/failover.service.js';
import { BridgeService } from '../../services/bridge.service.js';
import { CdnService } from '../../services/cdn.service.js';
import { subscriptionFreeze } from '../../middleware/migration-guard.js';
import { clientsRouter } from '../../routes/clients.js';
import { subscribersRouter } from '../../routes/subscribers.js';
import { subscriptionRouter } from '../../routes/subscription.js';
import { subscriptionSettingsRouter } from '../../routes/subscription-settings.js';
import { cleanupFederationLimits, federationRouter } from '../../routes/federation.js';
import { partnersRouter } from '../../routes/partners.js';
import { remotePanelsRouter } from '../../routes/remote-panels.js';
import { probesRouter } from '../../routes/probes.js';
import { bridgesRouter } from '../../routes/bridges.js';
import { nodeUpdatesRouter } from '../../routes/node-updates.js';

const requestsProfile = (input: Record<string, unknown>) =>
  ['protocol', 'subnet', 'awg_port', 'agent_plugin_id', 'agent_host_id'].some(key => Object.hasOwn(input, key));

export function create(enabled: (id: string) => boolean = () => true): Partial<PanelFeatures> {
  const available = (protocol: unknown) => protocol === 'vless' ? enabled('vless-reality') :
    (protocol === undefined || protocol === 'awg') && enabled('amneziawg');
  const requireProtocol = (protocol: unknown) => {
    if (!available(protocol)) throw new HttpError(409, 'Сначала установите плагин выбранного протокола');
  };
  const servers = Router();
  servers.use((req, _res, next) => {
    if (req.path === '/' && req.method === 'POST') requireProtocol(req.body?.protocol);
    if (req.method === 'PUT' && req.body?.protocol !== undefined) requireProtocol(req.body.protocol);
    const id = /^\/(\d+)(?:\/|$)/.exec(req.path)?.[1];
    if (id) {
      // Common host routes must continue to work for machines without an active provider.
      const node = db.prepare('SELECT protocol FROM vpn_nodes WHERE id=?').get(Number(id));
      if (!node || !available(node.protocol)) return next('router');
    }
    next();
  });
  servers.use((req,res,next) => enabled('amneziawg') ? awgServerRoutes(req,res,next) : next());
  servers.use((req,res,next) => enabled('vless-reality') ? vlessServerRoutes(req,res,next) : next());
  servers.use(vpnServerRoutes);

  return {
  apiPaths, gauges, settings, traffic,
  supports: available,
  handlesCreation: requestsProfile,
  handlesUpdate: requestsProfile,
  publicRoutes(app) { app.use('/sub', subscriptionFreeze, subscriptionRouter); },
  partnerRoutes(app) { app.use('/api/federation/v1', federationRouter); },
  routes(protectedApi) {
    protectedApi.use('/subscribers', subscribersRouter);
    protectedApi.use('/subscription-settings', subscriptionSettingsRouter);
    protectedApi.use('/partners', partnersRouter);
    protectedApi.use('/remote-panels', remotePanelsRouter);
    protectedApi.use('/probes', probesRouter);
    protectedApi.use('/bridges', bridgesRouter);
    protectedApi.use('/node-updates', nodeUpdatesRouter);
    protectedApi.use('/servers/:serverId/clients', (req,_res,next) => {
      const row = db.prepare('SELECT protocol FROM vpn_nodes WHERE id=?').get(Number(req.params.serverId));
      if (row && !available(row.protocol)) throw new HttpError(409, 'Сначала установите плагин выбранного протокола');
      next();
    });
    protectedApi.use('/', clientsRouter);
  },
  serverRoutes: servers,
  initialize() {
    interruptSyncJobs();
    ProvisionService.resetInterruptedInstalls();
  },
  maintenance() {
    db.exec("DELETE FROM node_month_usage WHERE month < strftime('%Y-%m','now')");
    cleanupFederationLimits();
  },
  background: scheduler => scheduleExtensionTasks(scheduler.after, () => scheduler.stopped),
  renew: async () => { await CdnService.renewAll(); },
  subscriptionBase: () => FailoverService.subscriptionBaseUrl(),
  async onAddress(ip, steps) {
    // Вне SslService.exclusive: сверка резервного домена сама берёт эту очередь
    const bridges = db.prepare('SELECT id, name, status FROM bridges WHERE panel_forward = 1').all() as any[];
    if (bridges.length) {
      for (const b of bridges) {
        if (b.status === 'uninstalled') continue;
        const result = await BridgeService.requestApply(b.id);
        steps.push({ ok: result.success, title: `Мост «${b.name}»`, detail: result.success ? `пересылает панель на ${ip}` : `правила не применены: ${result.error}` });
      }
    }
    if (getSetting('failover_domain')) {
      await FailoverService.reconcile();
      // Пустой набор не публикуется намеренно; иначе опубликованные записи должны совпасть с нужными (ошибка могла остаться от прошлого раза)
      const desired = FailoverService.desiredIps();
      const published = FailoverService.status().published;
      const synced = desired.length === 0 || (desired.length === published.length && desired.every((a) => published.includes(a)));
      const error = getSetting('failover_error');
      steps.push({
        ok: synced,
        title: `Резервный домен ${getSetting('failover_domain')}`,
        detail: synced ? 'адреса обновлены' : (error ?? 'опубликованные записи не совпадают с нужными — проверьте резервный домен'),
      });
    }
  },
  helpers: compatibilityHelpers,
  // Previous pinned bundles used a fixed name in SELECT and PRAGMA. Scope the
  // compatibility adapter to their own context. Other plugins always see hosts.
  legacyDatabase(source) {
    return new Proxy(source, {
      get(target, key) {
        if (key === 'prepare') return (sql: string) => target.prepare(sql
          .replace(/\b(FROM|JOIN)\s+servers\b/gi, '$1 vpn_nodes')
          .replace(/PRAGMA\s+table_info\(servers\)/gi, 'PRAGMA table_info(vpn_nodes)'));
        const value = Reflect.get(target, key);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
  },
  ports: extensionPorts,
  beforeUninstall(id, namesOf) {
    assertExtensionRemovable(id, namesOf);
    if (id !== 'amneziawg' && id !== 'vless-reality') return;
    const peer = id === 'amneziawg' ? 'vless-reality' : 'amneziawg';
    if (!enabled(peer) && db.prepare(`SELECT 1 WHERE EXISTS (SELECT 1 FROM subscribers)
      OR EXISTS (SELECT 1 FROM partners) OR EXISTS (SELECT 1 FROM remote_panels) OR EXISTS (SELECT 1 FROM bridges)`).get()) {
      throw new HttpError(409, 'Используются подписки, мосты или связи с партнёрами. Оставьте хотя бы один плагин.');
    }
  },
  describe: server => serializeServer(selectServerWithCounts(server.id)),
  protocolService: server => server.status === 'uninstalled' || !server.protocol ? undefined :
    server.protocol === 'vless' ? 'vless-reality' : 'amneziawg',
  installing: id => ProvisionService.isInstalling(id),
  syncSelected: syncSelectedServers,
  runProbes: () => ProbeService.startManualRun(),
  install(id, log) {
    const node = db.prepare('SELECT protocol FROM server_records WHERE id=?').get(id);
    if (!node) throw new HttpError(404, 'Сервер #' + id + ' не найден');
    if (!node.protocol) throw new HttpError(409, 'Сначала выберите протокол в рабочей области плагина');
    requireProtocol(node.protocol);
    return ProvisionService.installServer(id, log);
  },
  beforeDelete: server => BridgeService.requireNoCascade('server_id', server.id),
  newProtocolNode(protocol, name, host) {
    requireProtocol(protocol);
    if (protocol !== 'awg' && protocol !== 'vless') throw new HttpError(409, 'Провайдер протокола недоступен');
    const port = protocol === 'vless' ? DEFAULT_VLESS_PORT : 51820;
    assertEndpointFree(host, port, protocol);
    return insertServer({ name, host, sshPort: 22, sshUser: 'root', sshPassword: null, sshKey: null,
      awgPort: port, subnet: protocol === 'vless' ? '' : '10.8.0.1/24', protocol });
  },
  prepareProtocol(server, protocol) {
    requireProtocol(protocol);
    if (server.protocol !== '' || !NODE_PROTOCOLS.some(p => p === protocol) ||
        server.status !== 'uninstalled' || server.deployed_port != null || server.remote_panel_id ||
        db.prepare('SELECT 1 FROM clients WHERE server_id=?').get(server.id)) {
      throw new HttpError(409, 'Проверьте состояние сервера перед выбором протокола');
    }
    const keys = AwgService.generateKeyPair();
    const columns: Record<string, unknown> = {
      protocol, server_public_key: keys.publicKey, server_private_key: keys.privateKey,
    };
    if (protocol === 'vless') initializeVless({}, columns);
    else initializeAwg({}, columns);
    assertEndpointFree(server.host, Number(columns.awg_port), protocol as 'awg' | 'vless', server.id);
    // Only the explicit choice of a provider allocates keys and reserves its endpoint.
    db.prepare('INSERT INTO vpn_profiles (server_id,' + Object.keys(columns).join(',') + ') VALUES (?,' +
      Object.keys(columns).map(() => '?').join(',') + ')')
      .run(server.id, ...Object.values(columns) as (string | number | null)[]);
  },
  };
}
