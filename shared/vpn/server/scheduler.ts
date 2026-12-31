import { db } from '../../db/index.js';
import { ProbeService } from '../../services/probe.service.js';
import { NodeUpdateService } from '../../services/node-update.service.js';
import { LiveService } from '../../services/live.service.js';
import { BridgeService } from '../../services/bridge.service.js';
import { ExtraPortsService } from '../../services/extra-ports.service.js';
import { MigrationService } from '../../services/migration.service.js';
import { PartnerService } from '../../services/partner.service.js';
import { FederationClient } from '../../services/federation-client.service.js';
import { ProvisionService } from '../../services/provision.service.js';
import { SubscriptionService } from '../../services/subscription.service.js';

// В расширении сохраняем сигнатуру ABI 1 для панелей со своим планировщиком.
export function scheduleExtensionTasks(
  scheduleTimeout: (fn: () => Promise<void>, delayMs: number) => void,
  isShuttingDown: () => boolean,
) {
  const paused = () => isShuttingDown() || MigrationService.isBackgroundPaused();
  function loop(first: number, delay: number, label: string, work: () => Promise<void>) {
    const tick = async () => {
      try {
        if (!paused()) await work();
      } catch (err) {
        console.error(label, err);
      } finally {
        if (!isShuttingDown()) scheduleTimeout(tick, delay);
      }
    };
    scheduleTimeout(tick, first);
  }

  loop(5_000, 30_000, '[STATS] Ошибка фонового опроса:', async () => {
    const servers = db.prepare(`
      SELECT id FROM vpn_nodes
      WHERE status IN ('online', 'offline', 'error', 'uninstalled') AND remote_panel_id IS NULL
    `).all() as { id: number }[];
    // Каждый воркер берёт следующий id до первого await. Больше пяти опросов не запускается.
    let index = 0;
    const poll = async () => {
      while (index < servers.length && !paused()) {
        const { id } = servers[index++];
        try {
          await ProvisionService.fetchServerStats(id);
          LiveService.notify('servers');
        } catch {
          // Недоступная нода не должна задерживать опрос остальных.
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(5, servers.length) }, poll));
    if (paused()) return;
    await BridgeService.checkAll();
    if (paused()) return;
    await ExtraPortsService.checkAll();
    LiveService.notify(['servers', 'bridges', 'subscribers']);
  });

  // Лимиты пересчитываются независимо от скорости SSH.
  loop(5_000, 30_000, '[BACKGROUND]', async () => {
    const subscribers = SubscriptionService.refreshSuspension();
    const partners = PartnerService.refreshSuspension();
    if (subscribers || partners) LiveService.notify(['subscribers', 'servers']);
  });

  loop(10_000, 60_000, '[FEDERATION] Ошибка синхронизации:', async () => {
    await FederationClient.syncAll();
    LiveService.notify(['servers', 'clients']);
  });

  ProbeService.afterRun = () => BridgeService.afterProbeRun();
  loop(20_000, 60_000, '[PROBE] Ошибка проверки:', async () => {
    if (ProbeService.isDue()) await ProbeService.runAll();
    BridgeService.evaluate(false);
    LiveService.notify(['servers', 'bridges']);
  });

  loop(45_000, 60_000, '[NODE UPDATE] Ошибка обслуживания образов:', async () => {
    await NodeUpdateService.tick();
  });
}
