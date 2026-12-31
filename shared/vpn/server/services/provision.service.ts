import { hasPluginTask } from '../../../services/agent-tasks.js';
import { db } from '../../../db/index.js';
import type { ServerRow } from '../../../db/types.js';
import { SshService, SshCredentials, HostKeyMismatchError } from '../../../services/ssh.service.js';
import { ServerMetricsService } from '../../../services/server-metrics.service.js';
import { isExclusiveBusy, runExclusive, waitForActiveOperations } from '../../../services/provision-queue.js';
import { shellQuote } from '../../../utils/net.js';
import { FederationClient } from '../../../services/federation-client.service.js';
import { EventService } from '../../../services/event.service.js';
import { HttpError } from '../../../utils/http.js';
import {
  type OperationResult,
  type DetectedContainer,
  type ScanResult,
  type NodeInfo,
  type XrayStatItem,
  parseScanOutput,
  parseNodeInfo,
  parseXrayStats,
} from './provision-parsers.js';

export {
  isExclusiveBusy,
  runExclusive,
  waitForActiveOperations,
  parseScanOutput,
  parseNodeInfo,
  parseXrayStats,
  type OperationResult,
  type DetectedContainer,
  type ScanResult,
  type NodeInfo,
  type XrayStatItem,
};
import { nodeProtocol } from '../utils/node-protocol.js';
import { ProvisionContext, type SqlValue, REMOTE_NODE_ERROR, saveBaseline, errorMessage, installing, loadLocalServer } from './provision-context.js';
import { AmneziaProvision } from '../../amneziawg/services/provision.js';
import { VlessProvision } from '../../vless-reality/services/provision.js';
export { AWG_IMAGE, PANEL_CONTAINER, PANEL_CONF } from '../../amneziawg/services/provision.js';

function provider(server: ServerRow) {
  return nodeProtocol(server) === 'vless' ? VlessProvision : AmneziaProvision;
}

/** Сколько неудачных опросов подряд переводят сервер в offline */
const OFFLINE_THRESHOLD = 3;
/** Как часто перечитываются версии ПО на ноде (после установки и подключения — сразу) */
const NODE_INFO_TTL_MS = 12 * 60 * 60 * 1000;

interface RemotePanelIdProjection {
  remote_panel_id: number | null;
}

interface RemotePanelStateProjection {
  status: string;
  last_error: string | null;
}

interface ServerNeedsFlagsProjection {
  needs_sync: number;
  needs_apply: number;
}

// Запрошенная, но ещё не начатая синхронизация (повторные запросы объединяются)
const pendingSync = new Map<number, Promise<OperationResult>>();
// То же для применения параметров: каждое применение перезапускает контейнер и рвёт туннели всех клиентов
const pendingApply = new Map<number, Promise<OperationResult>>();

function remotePanelOf(serverId: number): number | null {
  const row = db.prepare('SELECT remote_panel_id FROM vpn_nodes WHERE id = ?').get(serverId) as RemotePanelIdProjection | undefined;
  return row?.remote_panel_id ?? null;
}

export class ProvisionService extends ProvisionContext {
  static isInstalling(serverId: number): boolean {
    return installing.has(serverId);
  }

  /**
   * После перезапуска панели незавершённая установка не продолжается (очередь и installing живут в памяти),
   * но строка в БД осталась бы «installing» навсегда: опрос и повторная установка отказывали бы до ручного сброса.
   */
  static resetInterruptedInstalls(): number {
    const result = db.prepare(`
      UPDATE vpn_profiles SET status = 'error', last_error = 'Установка была прервана перезапуском панели. Запустите установку заново.'
      WHERE status = 'installing'
    `).run();
    return Number(result.changes);
  }

  /** Image maintenance shares the node queue and pauses polling during container replacement. */
  static maintainContainer<T>(serverId: number, task: () => Promise<T>): Promise<T> {
    return runExclusive(serverId, async () => {
      if (installing.has(serverId)) throw new Error('Установка уже выполняется');
      installing.add(serverId);
      try { return await task(); } finally { installing.delete(serverId); }
    });
  }

  // Совместимость с прежними потребителями API. Обработчики принадлежат плагинам.
  static detectContainers(server: ServerRow) { return AmneziaProvision.detectContainers(server); }
  static scanAndAdopt(serverId: number) { return AmneziaProvision.scanAndAdopt(serverId); }
  static ensureProbeStub(serverId: number) { return AmneziaProvision.ensureProbeStub(serverId); }
  static readProbeHits(serverId: number) { return AmneziaProvision.readProbeHits(serverId); }
  static reapplyExtraPorts(serverId: number, log?: (text: string) => void) {
    return AmneziaProvision.reapplyExtraPorts(serverId, log);
  }
  static applyDump(serverId: number, dump: string) { AmneziaProvision.applyDump(serverId, dump); }
  static applyXrayStats(serverId: number, output: string) { VlessProvision.applyXrayStats(serverId, output); }
  static writeConfigCommand(credentials: SshCredentials, server: ServerRow) {
    return provider(server).writeConfigCommand(credentials, server);
  }

  static async installServer(serverId: number, onLog?: (chunk: string) => void): Promise<OperationResult> {
    const server = loadLocalServer(serverId);
    if (installing.has(serverId)) {
      throw new HttpError(409, 'Установка этого сервера уже выполняется');
    }
    installing.add(serverId);
    pendingSync.delete(serverId);

    try {
      return await runExclusive(serverId, () => this.doInstall(server.id, onLog));
    } finally {
      installing.delete(serverId);
    }
  }

  private static async doInstall(serverId: number, onLog?: (chunk: string) => void): Promise<OperationResult> {
    const server = loadLocalServer(serverId);
    return provider(server).install(serverId, server, onLog);
  }

  // ==============================================================================
  // Синхронизация пиров и применение параметров
  // ==============================================================================

  /**
   * Запросить синхронизацию пиров. Повторные запросы до начала выполнения объединяются.
   * При недоступности ноды флаг needs_sync остаётся, и фоновая задача повторит попытку.
   */
  static requestSync(serverId: number): Promise<OperationResult> {
    // Клиенты на нодах партнёра создаются и меняются через API панели владельца
    const remotePanelId = remotePanelOf(serverId);
    if (remotePanelId) {
      return FederationClient.requestSync(remotePanelId).then(() => {
        const panel = db.prepare('SELECT status, last_error FROM remote_panels WHERE id = ?').get(remotePanelId) as RemotePanelStateProjection | undefined;
        return panel?.status === 'online' && !panel.last_error
          ? { success: true }
          : { success: false, error: panel?.last_error || 'Панель партнёра недоступна' };
      });
    }
    db.prepare('UPDATE vpn_nodes SET needs_sync = 1 WHERE id = ?').run(serverId);
    const existing = pendingSync.get(serverId);
    if (existing) return existing;

    const promise = runExclusive(serverId, async () => {
      pendingSync.delete(serverId);
      return this.doSync(serverId);
    });
    pendingSync.set(serverId, promise);
    return promise;
  }

  /**
   * Синхронно дождаться синхронизации (для ручной кнопки в UI)
   */
  static async syncPeers(serverId: number): Promise<OperationResult> {
    return this.requestSync(serverId);
  }

  private static async doSync(serverId: number): Promise<OperationResult> {
    const server = db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(serverId) as ServerRow | undefined;
    if (!server) return { success: false, error: 'Сервер удалён' };
    if (installing.has(serverId) || server.status === 'uninstalled' || server.status === 'installing') {
      return { success: false, error: 'Сервер не установлен' };
    }
    if (server.needs_apply) {
      return this.doApply(serverId);
    }
    return provider(server).sync(serverId, server);
  }

  /**
   * Применить параметры интерфейса (обфускация) — требует перезапуска интерфейса.
   * Смена порта или подсети требует пересоздания контейнера (переустановка контейнером панели).
   */
  static requestApply(serverId: number): Promise<OperationResult> {
    if (remotePanelOf(serverId)) return Promise.resolve({ success: false, error: REMOTE_NODE_ERROR });
    db.prepare('UPDATE vpn_nodes SET needs_apply = 1 WHERE id = ?').run(serverId);
    // Повторные запросы до начала применения объединяются: doApply читает актуальные параметры из БД
    const existing = pendingApply.get(serverId);
    if (existing) return existing;

    const promise = runExclusive(serverId, async () => {
      pendingApply.delete(serverId);
      return this.doApply(serverId);
    });
    pendingApply.set(serverId, promise);
    return promise;
  }

  /**
   * Переустановка с актуальным образом (обновление AmneziaWG или переход на новую версию протокола)
   */
  static requestReinstall(serverId: number): Promise<OperationResult> {
    if (remotePanelOf(serverId)) return Promise.resolve({ success: false, error: REMOTE_NODE_ERROR });
    if (installing.has(serverId)) return Promise.resolve({ success: false, error: 'Установка уже выполняется' });
    installing.add(serverId);
    return runExclusive(serverId, () => this.doInstall(serverId)).finally(() => installing.delete(serverId));
  }

  private static async doApply(serverId: number): Promise<OperationResult> {
    const server = db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(serverId) as ServerRow | undefined;
    if (!server) return { success: false, error: 'Сервер удалён' };
    if (installing.has(serverId) || server.status === 'uninstalled' || server.status === 'installing') {
      return { success: false, error: 'Сервер не установлен' };
    }

    // Порт проброшен при создании контейнера; NAT контейнера Amnezia настроен на исходную подсеть
    if (server.deployed_port !== server.awg_port) {
      return this.doInstall(serverId);
    }
    return provider(server).apply(serverId, server);
  }

  /** Запоминает работающие на ноде параметры перед первой правкой (если неприменённых изменений нет) */
  static noteAppliedBaseline(server: ServerRow): void {
    if (!server.applied_baseline && !server.needs_apply) saveBaseline(server);
  }

  /** Значения, к которым откатывать неудачное применение; undefined — неизвестно (тогда откат к значению запроса) */
  static appliedBaselineOf(serverId: number): Record<string, SqlValue> | undefined {
    const row = db.prepare('SELECT applied_baseline FROM vpn_nodes WHERE id = ?').get(serverId) as { applied_baseline: string | null } | undefined;
    if (!row?.applied_baseline) return undefined;
    try {
      return JSON.parse(row.applied_baseline) as Record<string, SqlValue>;
    } catch {
      return undefined;
    }
  }

  static async teardown(serverId: number): Promise<OperationResult> {
    return runExclusive(serverId, async () => {
      const server = loadLocalServer(serverId);
      try {
        const credentials = this.getCredentials(server);
        return await provider(server).teardown(server, credentials);
      } catch (err) {
        return { success: false, error: errorMessage(err) };
      }
    });
  }

  /**
   * Отправляет на локальную ноду отложенную команду перезагрузки ОС по SSH.
   * Задержка в 1 секунду и закрытие дескрипторов позволяют SSH-сессии завершиться
   * с кодом 0 до разрыва соединения.
   */
  static async reboot(serverId: number): Promise<OperationResult> {
    return runExclusive(serverId, async () => {
      const server = loadLocalServer(serverId);
      if (installing.has(serverId)) {
        return { success: false, error: 'Дождитесь окончания установки' };
      }
      try {
        const credentials = this.getCredentials(server);
        const script = [
          'if command -v systemctl >/dev/null 2>&1; then',
          "  nohup sh -c 'sleep 1; systemctl reboot' >/dev/null 2>&1 </dev/null &",
          'elif command -v reboot >/dev/null 2>&1; then',
          "  nohup sh -c 'sleep 1; reboot' >/dev/null 2>&1 </dev/null &",
          'elif command -v shutdown >/dev/null 2>&1; then',
          "  nohup sh -c 'sleep 1; shutdown -r now' >/dev/null 2>&1 </dev/null &",
          'else',
          '  echo "Не найдена команда перезагрузки (systemctl/reboot/shutdown)" >&2',
          '  exit 1',
          'fi',
          'echo "---DEMENTIA_REBOOT_QUEUED---"',
        ].join('\n');
        const result = await SshService.executeCommand(
          credentials,
          `${SshService.sudo(credentials)}sh -c ${shellQuote(script)}`,
          { timeoutMs: 30000 }
        );
        if (result.code !== 0 || !result.stdout.includes('---DEMENTIA_REBOOT_QUEUED---')) {
          throw new Error(result.stderr.trim() || `код ${result.code}`);
        }
        EventService.log('info', 'server.rebooted', `Отправлена команда перезагрузки ноды «${server.name}»`, { kind: 'server', id: serverId });
        return { success: true };
      } catch (err) {
        return { success: false, error: errorMessage(err) };
      }
    });
  }

  // ==============================================================================
  // Мониторинг
  // ==============================================================================

  /** Успешный базовый опрос хоста: SSH работает, системные метрики прочитаны и сохранены */
  private static noteMonitorSuccess(server: ServerRow): void {
    db.prepare(`
      UPDATE vpn_nodes
      SET monitor_status = 'online', monitor_fail_count = 0, monitor_error = NULL, last_seen = datetime('now'),
        last_error = CASE WHEN status = 'uninstalled' THEN NULL ELSE last_error END
      WHERE id = ?
    `).run(server.id);
  }

  /** Неудача базового опроса хоста (безотносительно к тому, какие сервисы на нём установлены) */
  private static noteMonitorFailure(server: ServerRow, message: string, cause?: unknown): void {
    if (cause instanceof HostKeyMismatchError) {
      db.prepare("UPDATE vpn_nodes SET monitor_status = 'error', monitor_fail_count = 0, monitor_error = ? WHERE id = ?").run(message, server.id);
      return;
    }
    db.prepare(`
      UPDATE vpn_nodes
      SET monitor_fail_count = monitor_fail_count + 1, monitor_error = ?,
        monitor_status = CASE WHEN monitor_fail_count + 1 >= ? THEN 'offline' ELSE monitor_status END
      WHERE id = ?
    `).run(message, OFFLINE_THRESHOLD, server.id);
  }

  /** Совместимое состояние VPN-ноды (`status`): потеря связи по-прежнему переводит её в offline после трёх опросов */
  private static notePollFailure(server: ServerRow, err: unknown): void {
    const message = errorMessage(err);
    if (err instanceof HostKeyMismatchError) {
      db.prepare("UPDATE vpn_nodes SET status = 'error', last_error = ? WHERE id = ?").run(message, server.id);
      return;
    }
    db.prepare(`
      UPDATE vpn_nodes SET fail_count = fail_count + 1, last_error = ?,
        status = CASE WHEN fail_count + 1 >= ? THEN 'offline' ELSE status END
      WHERE id = ?
    `).run(message, OFFLINE_THRESHOLD, server.id);
    if (server.status !== 'offline' && server.fail_count + 1 >= OFFLINE_THRESHOLD) {
      EventService.log('error', 'server.offline', `Нода «${server.name}» недоступна: ${message}`, { kind: 'server', id: server.id });
    }
  }

  /**
   * Опрос ноды: сначала базовые системные метрики по SSH (они определяют связность любого сервера, даже без VPN),
   * затем — если VPN развёрнут — статистика его интерфейса с накоплением трафика.
   */
  static async fetchServerStats(serverId: number): Promise<void> {
    const server = db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(serverId) as ServerRow | undefined;
    if (!server || server.remote_panel_id || server.status === 'installing' || installing.has(serverId)) return;

    const credentials = this.getCredentials(server);
    const vpnDeployed = server.deployed_port !== null;
    const agent = hasPluginTask(server, nodeProtocol(server) === 'vless' ? 'vless-reality' : 'amneziawg');
    // Keep detailed system metrics on upgraded SSH hosts. An agent-only host
    // reports its own heartbeat and needs no SSH credentials for traffic stats.
    // A service-only node can share a host with several independent plugin workers.
    const useSshMetrics = (!agent && (vpnDeployed || !server.host_id)) || Boolean(server.ssh_key || server.ssh_password);
    const metrics = useSshMetrics
      ? await ServerMetricsService.collectDetailed(serverId, server.name, credentials)
      : this.agentHeartbeat(server);
    if (!metrics.ok) {
      const message = metrics.error || 'Нода не отвечает на запрос системных метрик';
      this.noteMonitorFailure(server, message, metrics.cause);
      // Для чистого сервера без VPN lifecycle-статус специально остаётся `uninstalled`: `status !== 'uninstalled'`
      // используется другими частями панели как признак установленного сервиса. Красный индикатор даёт monitor_status.
      if (!agent) {
        if (vpnDeployed) this.notePollFailure(server, metrics.cause ?? new Error(message));
        return;
      }
    } else {
      this.noteMonitorSuccess(server);
    }

    // У чистого сервера VPN ещё не развёрнут (`deployed_port` пуст): успешные метрики — это весь его опрос.
    if (!vpnDeployed) return;

    try {
      if (!await provider(server).poll(server, credentials)) return;

      const wasOnline = server.status === 'online';
      db.prepare(`
        UPDATE vpn_nodes SET status = 'online', fail_count = 0, last_seen = datetime('now'),
          last_error = CASE WHEN needs_sync = 0 AND needs_apply = 0 THEN NULL ELSE last_error END
        WHERE id = ?
      `).run(serverId);
      if (!wasOnline) EventService.log('info', 'server.online', `Нода «${server.name}» снова доступна`, { kind: 'server', id: serverId });

      const infoAge = server.node_info_at ? Date.now() - Date.parse(server.node_info_at) : Infinity;
      if (useSshMetrics && metrics.ok && !(infoAge < NODE_INFO_TTL_MS)) await this.fetchNodeInfo(server);

      const fresh = db.prepare('SELECT needs_sync, needs_apply FROM vpn_nodes WHERE id = ?').get(serverId) as ServerNeedsFlagsProjection | undefined;
      if (fresh?.needs_apply) {
        this.requestApply(serverId).catch(() => {});
      } else if (fresh?.needs_sync || !wasOnline) {
        this.requestSync(serverId).catch(() => {});
      }
    } catch (err) {
      this.notePollFailure(server, err);
    }
  }

  private static agentHeartbeat(server: ServerRow): { ok: boolean; error?: string; cause?: unknown } {
    const row = db.prepare(`SELECT last_seen,interval_seconds,desired_revision,applied_revision
      FROM hosts WHERE id=? AND kind='agent' AND revoked_at IS NULL AND metrics_json IS NOT NULL`).get(server.host_id ?? null);
    const interval = row && row.desired_revision === row.applied_revision ? Number(row.interval_seconds) : 60;
    if (row && Date.now() - Date.parse(String(row.last_seen)) < 1000 * (10 + 3 * interval)) return { ok: true };
    return { ok: false, error: 'Агент не передал свежие метрики' };
  }

  static async fetchNodeInfo(server: ServerRow): Promise<void> {
    const script = provider(server).infoScript(server);
    try {
      const credentials = this.getCredentials(server);
      const result = await SshService.executeCommand(credentials, `${SshService.sudo(credentials)}sh -c ${shellQuote(script)}`, {
        timeoutMs: 30000,
      });
      if (result.code !== 0) return;
      const info = parseNodeInfo(result.stdout);
      db.prepare(`
        UPDATE vpn_nodes SET node_awg_go = ?, node_awg_tools = ?, node_image = ?, node_image_created = ?, node_info_at = ?
        WHERE id = ?
      `).run(info.awg_go, info.awg_tools, info.image, info.image_created, new Date().toISOString(), server.id);
    } catch {
      // нода могла стать недоступной между запросами — версии перечитаются позже
    }
  }

}
