import { pluginTask } from '../../../services/agent-tasks.js';
import { db, transaction } from '../../../db/index.js';
import type { ServerRow } from '../../../db/types.js';
import { SshService, type SshCredentials } from '../../../services/ssh.service.js';
import { EventService } from '../../../services/event.service.js';
import { shellQuote } from '../../../utils/net.js';
import { nodeProtocol } from '../../vpn/utils/node-protocol.js';
import type { OperationResult } from '../../vpn/services/provision-parsers.js';
import { ProvisionContext, errorMessage, installing, loadLocalServer, saveBaseline } from '../../vpn/services/provision-context.js';
import { runExclusive } from '../../../services/provision-queue.js';
import { parseSubnet } from '../../../utils/net.js';
import { type DetectedContainer, type ScanResult, parseScanOutput } from './scan.js';
import path from 'node:path';
import { AwgService } from './awg.service.js';
import { parseServerConfig, paramsToColumns, ParsedServerConfig } from '../utils/awg-params.js';
import { MigrationService } from '../../../services/migration.service.js';
import { HttpError } from '../../../utils/http.js';
import { extraPortsRemoveScript } from '../utils/extra-ports.js';
import { awgDeployScript } from './awg-protocol.service.js';
import {
  newStubToken,
  parseStubHits,
  parseStubPort,
  stubInstallScript,
  stubPortCandidates,
  stubReadScript,
  stubRemoveScript,
  StubHit,
} from './stub.service.js';

function normalizedHostKey(host: string | null | undefined): string {
  return String(host ?? '').trim().toLowerCase().replace(/\.$/, '');
}

/** Контейнер, разворачиваемый панелью */
export const PANEL_CONTAINER = 'amnezia-awg';
/** На ноды всегда ставится актуальный образ AmneziaWG (docker pull при каждой установке/переустановке) */
export const AWG_IMAGE = 'amneziavpn/amneziawg-go:latest';
const AWG_DIR = '/opt/amnezia/awg';
export const PANEL_CONF = `${AWG_DIR}/awg0.conf`;

interface ClientEndpointProjection {
  client_public_key: string;
  client_ip: string;
}

interface DetectedContainerWithConfig extends DetectedContainer {
  confPath: string;
  config: string;
}

export class AmneziaProvision extends ProvisionContext {
  private static container(server: ServerRow) {
    const tool = server.awg_tool === 'wg' ? 'wg' : 'awg';
    return {
      name: String(server.container_name || PANEL_CONTAINER),
      iface: String(server.iface || 'awg0'),
      confPath: String(server.conf_path || PANEL_CONF),
      tool,
      quick: `${tool}-quick`,
    };
  }

  /**
   * Команда, атомарно записывающая stdin в конфиг внутри контейнера.
   * Для контейнера панели /opt/amnezia/awg смонтирован с хоста, для контейнера Amnezia — живёт внутри.
   */
  static writeConfigCommand(credentials: SshCredentials, server: ServerRow): string {
    const c = this.container(server);
    const inner = `umask 077 && cat > ${c.confPath}.new && mv -f ${c.confPath}.new ${c.confPath}`;
    return `${SshService.sudo(credentials)}docker exec -i ${shellQuote(c.name)} sh -c ${shellQuote(inner)}`;
  }

  private static writeHostFileCommand(credentials: SshCredentials, remotePath: string): string {
    const tmp = `${remotePath}.new`;
    return `${SshService.sudo(credentials)}sh -c ${shellQuote(`umask 077 && mkdir -p ${AWG_DIR} && cat > ${tmp} && mv -f ${tmp} ${remotePath}`)}`;
  }

  private static envFileContent(server: ServerRow): string {
    return `AWG_NETWORK=${AwgService.getTunnelNetwork(server.subnet)}\nAWG_PORT=${server.awg_port}\n`;
  }

  // ==============================================================================
  // Сканирование ноды и подключение уже установленного AmneziaWG
  // ==============================================================================

  /**
   * Ищет на ноде контейнеры AmneziaWG (панели или приложения Amnezia) и читает их конфигурацию
   */
  static async detectContainers(server: ServerRow): Promise<DetectedContainer[]> {
    const script = [
      'command -v docker >/dev/null 2>&1 || exit 0',
      'for entry in $(docker ps -a --format "{{.Names}}|{{.ID}}" --no-trunc); do',
      '  name=${entry%%|*}; c=${entry#*|}',
      '  img=$(docker inspect -f "{{.Config.Image}}" "$c" 2>/dev/null)',
      '  case "$name|$img" in *amnezia-awg*|*amneziawg*) ;; *) continue ;; esac',
      '  running=$(docker inspect -f "{{.State.Running}}" "$c" 2>/dev/null)',
      '  echo "---CONTAINER $name|$img|$running|$c"',
      '  [ "$running" = "true" ] || continue',
      `  for f in ${AWG_DIR}/awg0.conf ${AWG_DIR}/wg0.conf; do`,
      '    if docker exec "$c" test -f "$f"; then echo "---CONF $f"; docker exec "$c" cat "$f"; echo; echo "---ENDCONF"; break; fi',
      '  done',
      '  if docker exec "$c" sh -c "command -v awg" >/dev/null 2>&1; then echo "---TOOL awg"; else echo "---TOOL wg"; fi',
      `  if docker exec "$c" test -f ${AWG_DIR}/clientsTable; then echo "---CLIENTS"; docker exec "$c" cat ${AWG_DIR}/clientsTable; echo; echo "---ENDCLIENTS"; fi`,
      // Свой контейнер — только если каталог хоста смонтирован ровно в ${AWG_DIR} (источник и назначение совпадают), как в
      // update-awg.sh: подстрока пути (/opt/amnezia/awg-extra) чужой контейнер своим не делает (инвариант 26)
      `  mnt=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "${AWG_DIR}"}}{{.Source}}{{end}}{{end}}' "$c" 2>/dev/null)`,
      `  if [ "$name" = "${PANEL_CONTAINER}" ] && [ -f ${AWG_DIR}/demension.env ] && [ "$mnt" = "${AWG_DIR}" ]; then echo "---DEMENTIA"; fi`,
      'done',
    ].join('\n');

    let result = await pluginTask(server, 'amneziawg', 'inspect', {});
    if (!result) {
      const credentials = this.getCredentials(server);
      result = await SshService.executeCommand(credentials, `${SshService.sudo(credentials)}sh -c ${shellQuote(script)}`, {
        timeoutMs: 60000,
      });
    }
    if (result.code !== 0) {
      const hint = /sudo: a (terminal|password) is required/.test(result.stderr) ? ' (нужен sudo без пароля)' : '';
      throw new Error(`Не удалось просканировать сервер${hint}: ${result.stderr.trim() || `код ${result.code}`}`);
    }
    return parseScanOutput(result.stdout);
  }

  /**
   * Сканирует ноду и, если AmneziaWG уже установлен, подключает его к панели без переустановки
   */
  static async scanAndAdopt(serverId: number): Promise<ScanResult> {
    return runExclusive(serverId, async () => {
      const server = loadLocalServer(serverId);
      if (nodeProtocol(server) === 'vless') {
        return {
          found: false,
          containers: [],
          message: 'Подключение без установки поддерживается только для нод AmneziaWG',
        };
      }
      const detected = await this.detectContainers(server);
      const containers = detected.map((d) => ({ name: d.name, image: d.image, running: d.running, managedBy: d.managedBy }));

      // Предпочтение — контейнеру панели, затем любому работающему с конфигурацией
      const candidates = detected.filter((d): d is DetectedContainerWithConfig => d.running && d.config !== null && d.confPath !== null);
      const target = candidates.find((d) => d.managedBy === 'demension') || candidates[0];
      if (!target) {
        const stopped = detected.filter((d) => !d.running).map((d) => d.name);
        return {
          found: false,
          containers,
          message: stopped.length
            ? `Найдены остановленные контейнеры AmneziaWG (${stopped.join(', ')}) — требуется установка`
            : 'AmneziaWG на сервере не найден — требуется установка',
        };
      }

      let parsed: ParsedServerConfig;
      try {
        parsed = parseServerConfig(target.config);
      } catch (err) {
        return { found: false, containers, message: `Контейнер ${target.name} найден, но его конфигурацию не удалось разобрать: ${errorMessage(err)}` };
      }

      const adopted = this.adoptConfig(server, target, parsed);
      const others = candidates.filter((c) => c !== target).map((c) => c.name);
      const owner = target.managedBy === 'amnezia' ? 'приложения Amnezia' : 'панели';
      return {
        found: true,
        containers,
        adopted,
        message:
          `Найден работающий AmneziaWG ${owner} (контейнер ${target.name}). Сервер подключён без переустановки, ` +
          `импортировано клиентов: ${adopted.importedPeers}.` +
          (others.length ? ` Другие контейнеры AmneziaWG на сервере: ${others.join(', ')}.` : ''),
      };
    });
  }

  /**
   * Один физический контейнер/UDP-порт не может быть подключён к двум записям панели: иначе синхронизация одной ноды
   * молча перезаписывала бы клиентов другой. Адрес сравнивается в нормализованном виде (регистр и завершающая точка домена).
   */
  private static assertAdoptionTargetFree(server: ServerRow, target: DetectedContainerWithConfig, parsed: ParsedServerConfig): void {
    type LocalServerConflictRow = Pick<ServerRow, 'id' | 'name' | 'host' | 'awg_port' | 'container_name' | 'conf_path' | 'protocol'>;
    const host = normalizedHostKey(server.host);
    const rows = db.prepare(`
      SELECT id, name, host, awg_port, container_name, conf_path, protocol
      FROM vpn_nodes WHERE id != ? AND remote_panel_id IS NULL
    `).all(server.id) as unknown as LocalServerConflictRow[];
    const conflict = rows.find((row) => {
      if (normalizedHostKey(row.host) !== host) return false;
      const samePort = nodeProtocol(row) === 'awg' && Number(row.awg_port) === parsed.listenPort;
      const sameContainer = row.container_name === target.name && row.conf_path === target.confPath;
      return samePort || sameContainer;
    });
    if (conflict) {
      throw new HttpError(409, `Этот контейнер/порт уже подключён к другой ноде панели: ${conflict.name} (#${conflict.id})`);
    }
  }

  private static adoptConfig(server: ServerRow, target: DetectedContainerWithConfig, parsed: ParsedServerConfig): NonNullable<ScanResult['adopted']> {
    // Подсеть Amnezia задаётся адресом сети (10.8.1.0/24) — проверяем мягко
    parseSubnet(parsed.address, false);
    const iface = path.basename(target.confPath, '.conf');
    const publicKey = AwgService.derivePublicKey(parsed.privateKey);
    const serverPsk = parsed.peers.find((p) => p.presharedKey)?.presharedKey || server.preshared_key;
    // Сканирование долго ждёт SSH: за это время могли выдать архив переноса. Запись после снимка потерялась бы (инвариант 30)
    if (MigrationService.isBackgroundPaused()) {
      throw new HttpError(423, 'Идёт перенос панели на другой сервер: результат сканирования не сохранён. Завершите или отмените перенос.');
    }
    this.assertAdoptionTargetFree(server, target, parsed);
    const columns = paramsToColumns(parsed.params);

    let imported = 0;
    let skipped = 0;
    transaction(() => {
      const assignments = Object.keys(columns).map((k) => `${k} = ?`).join(', ');
      db.prepare(`
        UPDATE vpn_nodes SET ${assignments},
          awg_port = ?, deployed_port = ?, subnet = ?, server_private_key = ?, server_public_key = ?, preshared_key = ?,
          container_name = ?, iface = ?, conf_path = ?, awg_tool = ?, managed_by = ?,
          status = 'online', needs_sync = 0, needs_apply = 0, fail_count = 0, last_error = NULL, last_seen = datetime('now'), node_info_at = NULL
        WHERE id = ?
      `).run(
        ...Object.values(columns),
        parsed.listenPort, parsed.listenPort, parsed.address, parsed.privateKey, publicKey, serverPsk,
        target.name, iface, target.confPath, target.tool, target.managedBy,
        server.id
      );

      // Параметры взяты с ноды и уже записаны в БД: именно они — заведомо рабочая база для отката будущих правок
      saveBaseline(db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(server.id) as unknown as ServerRow);

      const existing = db.prepare('SELECT client_public_key, client_ip FROM clients WHERE server_id = ?').all(server.id) as unknown as ClientEndpointProjection[];
      const knownKeys = new Set(existing.map((c) => c.client_public_key));
      const usedIps = new Set(existing.map((c) => c.client_ip));
      const insert = db.prepare(`
        INSERT INTO clients (server_id, name, client_ip, client_public_key, client_private_key, preshared_key, enabled, external)
        VALUES (?, ?, ?, ?, '', ?, 1, 1)
      `);
      for (const peer of parsed.peers) {
        if (knownKeys.has(peer.publicKey)) continue;
        if (!peer.ip || usedIps.has(peer.ip)) {
          skipped++;
          continue;
        }
        const name = target.clientNames[peer.publicKey] || `Импорт ${peer.ip}`;
        insert.run(server.id, name.slice(0, 64), peer.ip, peer.publicKey, peer.presharedKey);
        knownKeys.add(peer.publicKey);
        usedIps.add(peer.ip);
        imported++;
      }
    });

    return {
      container: target.name,
      managedBy: target.managedBy,
      awgVersion: parsed.params.awg_version,
      port: parsed.listenPort,
      subnet: parsed.address,
      importedPeers: imported,
      skippedPeers: skipped,
    };
  }

  /**
   * Контейнер AmneziaWG приложения Amnezia, который установка панели уничтожила бы: скрипт развёртывания удаляет контейнер
   * с именем amnezia-awg (имя совпадает с контейнером приложения), а конфигурация и клиенты Amnezia лежат внутри контейнера.
   * Контейнер, уже подключённый к этому серверу (managed_by = amnezia), заменять можно — его клиенты хранятся в БД панели.
   * Занятый тем же UDP-портом контейнер тоже мешает: после удаления своего контейнера docker run упал бы на порту.
   */
  private static async inspectInstallContainers(server: ServerRow): Promise<{ foreign?: DetectedContainer; replace?: DetectedContainer }> {
    let replace: DetectedContainer | undefined;
    for (const container of await this.detectContainers(server)) {
      if (container.managedBy !== 'amnezia') continue;
      if (server.managed_by === 'amnezia' && container.name === server.container_name) {
        if (!container.id || !container.config || container.confPath !== server.conf_path || !server.server_private_key) {
          return { foreign: container };
        }
        try {
          if (parseServerConfig(container.config).privateKey !== server.server_private_key) return { foreign: container };
        } catch {
          return { foreign: container };
        }
        replace = container;
        continue;
      }
      const port = Number(/^\s*ListenPort\s*=\s*(\d+)/im.exec(container.config ?? '')?.[1]);
      if (container.name === PANEL_CONTAINER || port === Number(server.awg_port)) return { foreign: container };
    }
    return { replace };
  }

  static async install(serverId: number, server: ServerRow, onLog?: (chunk: string) => void): Promise<OperationResult> {
    const log = (text: string) => onLog?.(text);

    // Внешний runtime-плагин amneziawg поставляет скрипт установки (Protocol Provider SDK v3).
    // Проверка выполняется до SSH и до смены статуса ноды: без плагина установка запрещена с 409.
    const deployScript = awgDeployScript();

    // Проверка до любых изменений: чужой контейнер не трогаем, статус сервера не меняется
    let replaceContainer: DetectedContainer | undefined;
    try {
      const { foreign, replace } = await this.inspectInstallContainers(server);
      if (foreign) {
        const error =
          `На сервере уже работает AmneziaWG приложения Amnezia (контейнер ${foreign.name}). Установка удалила бы его вместе с клиентами. ` +
          'Нажмите «Сканировать», чтобы подключить его без переустановки, либо удалите контейнер вручную, если он не нужен.';
        log(`\r\n❌ Ошибка: ${error}\r\n`);
        return { success: false, error };
      }
      replaceContainer = replace;
    } catch (err) {
      const message = errorMessage(err);
      db.prepare("UPDATE vpn_nodes SET status = 'error', last_error = ? WHERE id = ?").run(message, serverId);
      log(`\r\n❌ Ошибка: ${message}\r\n`);
      return { success: false, error: message };
    }

    db.prepare("UPDATE vpn_nodes SET status = 'installing', last_error = NULL WHERE id = ?").run(serverId);
    log(`=== Запуск установки AmneziaWG на ${server.name} (${server.host}) ===\r\n`);

    try {
      let privKey = server.server_private_key;
      let psk = server.preshared_key;
      if (!privKey) {
        privKey = AwgService.generateKeyPair().privateKey;
      }
      if (!psk) {
        psk = AwgService.generatePresharedKey();
      }
      const pubKey = AwgService.derivePublicKey(privKey);
      const fullServer = { ...server, server_private_key: privKey, server_public_key: pubKey, preshared_key: psk };

      // Ранее подключённый чужой контейнер (например, приложения Amnezia) заменяется контейнером панели —
      // ключи, параметры и клиенты переносятся из БД, поэтому выданные конфигурации продолжают работать
      if (replaceContainer) log(`Контейнер ${replaceContainer.name} будет заменён контейнером панели ${PANEL_CONTAINER}\r\n`);

      const conf = AwgService.generateServerConfig(fullServer, this.getServerClients(serverId));
      let result = await pluginTask(server, 'amneziawg', 'install', { port: server.awg_port, network: AwgService.getTunnelNetwork(server.subnet), conf, replaceId: replaceContainer?.id ?? '' }, log);
      if (!result) {
        const script = [
          `export AWG_PORT=${shellQuote(server.awg_port)}`,
          `export AWG_NETWORK=${shellQuote(AwgService.getTunnelNetwork(server.subnet))}`,
          `export AWG_CONF_B64=${shellQuote(Buffer.from(conf).toString('base64'))}`,
          `export AWG_IMAGE=${shellQuote(AWG_IMAGE)}`,
          `export REPLACE_CONTAINER_ID=${shellQuote(replaceContainer?.id ?? '')}`,
          deployScript,
        ].join('\n');

        const credentials = this.getCredentials(server);
        log('Подключение по SSH и запуск скрипта развертывания...\r\n');

        // Скрипт передаётся через stdin и не сохраняется на диске ноды.
        // PANEL_IP (адрес, с которого подключилась панель) добавляется в ignoreip fail2ban,
        // чтобы панель не заблокировала сама себя.
        result = await SshService.executeCommand(
          credentials,
          `${SshService.sudo(credentials)}env PANEL_IP="\${SSH_CLIENT%% *}" bash -c 'script=$(cat); exec bash -c "$script" deploy-awg'`,
          { input: script, onData: log, timeoutMs: 20 * 60 * 1000 }
        );
      }

      if (result.code !== 0) {
        const hint = /sudo: a (terminal|password) is required/.test(result.stderr)
          ? ' Пользователю нужен sudo без пароля (NOPASSWD) или используйте root.'
          : '';
        throw new Error(`Скрипт завершился с кодом ошибки ${result.code}.${hint}`);
      }
      if (!result.stdout.includes('---DEMENTIA_OK---')) {
        throw new Error('Скрипт не подтвердил успешный запуск AmneziaWG');
      }

      db.prepare(`
        UPDATE vpn_nodes
        SET status = 'online',
            server_public_key = ?,
            server_private_key = ?,
            preshared_key = ?,
            deployed_port = awg_port,
            container_name = ?,
            iface = 'awg0',
            conf_path = ?,
            awg_tool = 'awg',
            managed_by = 'demension',
            needs_sync = 0,
            needs_apply = 0,
            fail_count = 0,
            last_error = NULL,
            last_seen = datetime('now'),
            node_info_at = NULL
        WHERE id = ?
      `).run(pubKey, privKey, psk, PANEL_CONTAINER, PANEL_CONF, serverId);

      // После установки на ноде ровно то, что в БД: это новая база для отката неудачных правок
      saveBaseline(db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(serverId) as unknown as ServerRow);
      await this.reapplyExtraPorts(serverId, log);
      log('\r\n=== AmneziaWG успешно установлен и готов к работе! ===\r\n');
      EventService.log('info', 'server.installed', `AmneziaWG установлен на ноде «${server.name}»`, { kind: 'server', id: serverId });
      return { success: true };
    } catch (err) {
      const message = errorMessage(err);
      db.prepare("UPDATE vpn_nodes SET status = 'error', last_error = ? WHERE id = ?").run(message, serverId);
      EventService.log('error', 'server.install_failed', `Не удалось установить ноду «${server.name}»: ${message}`, { kind: 'server', id: serverId });
      log(`\r\n❌ Ошибка: ${message}\r\n`);
      return { success: false, error: message };
    }
  }

  static async sync(serverId: number, server: ServerRow): Promise<OperationResult> {
    try {
      const conf = AwgService.generateServerConfig(server, this.getServerClients(serverId));
      let result = await pluginTask(server, 'amneziawg', 'sync', { conf, ...this.container(server) });
      if (!result) {
        const credentials = this.getCredentials(server);
        const c = this.container(server);
        const command = [
          this.writeConfigCommand(credentials, server),
          `${SshService.sudo(credentials)}docker exec ${shellQuote(c.name)} sh -c ${shellQuote(
            `umask 077; ${c.quick} strip ${c.confPath} > /tmp/awg.stripped && ${c.tool} syncconf ${c.iface} /tmp/awg.stripped; rc=$?; rm -f /tmp/awg.stripped; exit $rc`
          )}`,
        ].join(' && ');

        result = await SshService.executeCommand(credentials, command, { input: conf, timeoutMs: 60000 });
      }
      if (result.code !== 0) {
        throw new Error(`Ошибка синхронизации конфигурации: ${result.stderr.trim() || `код ${result.code}`}`);
      }
      db.prepare('UPDATE vpn_nodes SET needs_sync = 0, last_peer_sync = CURRENT_TIMESTAMP, last_error = NULL WHERE id = ?').run(serverId);
      return { success: true };
    } catch (err) {
      const message = errorMessage(err);
      db.prepare('UPDATE vpn_nodes SET last_error = ? WHERE id = ?').run(message, serverId);
      return { success: false, error: message };
    }
  }

  static async apply(serverId: number, server: ServerRow): Promise<OperationResult> {
    try {
      const conf = AwgService.generateServerConfig(server, this.getServerClients(serverId));
      let result = await pluginTask(server, 'amneziawg', 'apply', { conf, ...this.container(server), managed: server.managed_by === 'demension', port: server.awg_port, network: AwgService.getTunnelNetwork(server.subnet) });
      if (!result) {
        const credentials = this.getCredentials(server);
        const c = this.container(server);

        if (server.managed_by === 'demension') {
          const env = await SshService.executeCommand(credentials, this.writeHostFileCommand(credentials, `${AWG_DIR}/demension.env`), {
            input: this.envFileContent(server),
            timeoutMs: 60000,
          });
          if (env.code !== 0) throw new Error(env.stderr.trim() || `код ${env.code}`);
        }

        result = await SshService.executeCommand(
          credentials,
          `${this.writeConfigCommand(credentials, server)} && ${SshService.sudo(credentials)}docker restart ${shellQuote(c.name)}`,
          { input: conf, timeoutMs: 120000 }
        );
      }
      if (result.code !== 0) {
        throw new Error(`Ошибка применения параметров: ${result.stderr.trim() || `код ${result.code}`}`);
      }
      db.prepare('UPDATE vpn_nodes SET needs_apply = 0, needs_sync = 0, last_peer_sync = CURRENT_TIMESTAMP, last_error = NULL WHERE id = ?').run(serverId);
      // server прочитан из БД до применения — это и есть параметры, которые теперь заведомо работают на ноде
      saveBaseline(server);
      await this.reapplyExtraPorts(serverId);
      return { success: true };
    } catch (err) {
      const message = errorMessage(err);
      db.prepare('UPDATE vpn_nodes SET last_error = ? WHERE id = ?').run(message, serverId);
      return { success: false, error: message };
    }
  }

  /**
   * Запасные порты ведут на адрес контейнера в сети Docker, а после пересоздания или перезапуска контейнера адрес может
   * измениться — правила применяются заново сразу, из той же очереди. Сбой здесь не отменяет саму операцию: порты
   * перестают выдаваться в подписке, фоновая сверка повторит попытку (services/extra-ports.service.ts).
   */
  static async reapplyExtraPorts(serverId: number, log?: (text: string) => void): Promise<void> {
    try {
      const { ExtraPortsService } = await import('./extra-ports.service.js');
      await ExtraPortsService.reapplyLocked(serverId);
    } catch (err) {
      log?.(`Предупреждение: запасные порты не применены: ${errorMessage(err)}\r\n`);
    }
  }

  static async teardown(server: ServerRow, credentials: SshCredentials): Promise<OperationResult> {
    const c = this.container(server);
    const cleanup = server.managed_by === 'demension' ? `; rm -rf ${AWG_DIR}` : '';
    // Заглушка проверки доступности удаляется вместе с AmneziaWG
    const result = await SshService.executeCommand(
      credentials,
      `${SshService.sudo(credentials)}sh -c ${shellQuote(`docker rm -f ${shellQuote(c.name)} >/dev/null 2>&1${cleanup}; ${stubRemoveScript()}; ${extraPortsRemoveScript()}; echo done`)}`,
      { timeoutMs: 120000 }
    );
    if (result.code !== 0) throw new Error(result.stderr.trim() || `код ${result.code}`);
    return { success: true };
  }

  // ==============================================================================
  // Заглушка проверки доступности (docs/probes.md)
  // ==============================================================================

  /**
   * Ставит (или переставляет) заглушку dementia-probe на ноду и запоминает её порт. Порт меняется, только если прежний
   * занят. Контейнер AmneziaWG не затрагивается. Возвращает порт.
   */
  static ensureProbeStub(serverId: number): Promise<number> {
    return runExclusive(serverId, async () => {
      const server = loadLocalServer(serverId);
      if (nodeProtocol(server) === 'vless') {
        throw new Error('Проверки доступности не поддерживаются для VLESS-нод');
      }
      if (server.status === 'uninstalled' || server.status === 'installing' || installing.has(serverId)) {
        throw new Error('Сервер не установлен');
      }
      const token = server.stub_token || newStubToken();
      const exclude = [server.awg_port, server.ssh_port, server.deployed_port].map(Number).filter(Number.isInteger);
      const script = stubInstallScript(stubPortCandidates(exclude, server.stub_port ?? null), token);
      const credentials = this.getCredentials(server);
      const result = await SshService.executeCommand(credentials, `${SshService.sudo(credentials)}sh -c ${shellQuote(script)}`, {
        timeoutMs: 180000,
      });
      const port = result.code === 0 ? parseStubPort(result.stdout) : null;
      if (!port) {
        const detail = result.stderr.trim().split('\n').slice(-3).join(' ').slice(0, 300);
        throw new Error(`Не удалось запустить заглушку проверки: ${detail || `код ${result.code}`}`);
      }
      db.prepare('UPDATE vpn_nodes SET stub_port = ?, stub_token = ? WHERE id = ?').run(port, token, serverId);
      return port;
    });
  }

  /**
   * Журнал обращений к заглушке. Если её контейнер пропал (переустановка системы, ручное удаление), порт сбрасывается —
   * при следующей проверке заглушка поставится заново.
   */
  static readProbeHits(serverId: number): Promise<StubHit[]> {
    return runExclusive(serverId, async () => {
      const server = loadLocalServer(serverId);
      if (nodeProtocol(server) === 'vless') {
        throw new Error('Проверки доступности не поддерживаются для VLESS-нод');
      }
      const credentials = this.getCredentials(server);
      const result = await SshService.executeCommand(credentials, `${SshService.sudo(credentials)}sh -c ${shellQuote(stubReadScript())}`, {
        timeoutMs: 30000,
      });
      if (result.code !== 0) throw new Error(result.stderr.trim() || `код ${result.code}`);
      const parsed = parseStubHits(result.stdout);
      if (!parsed.running) {
        db.prepare('UPDATE vpn_nodes SET stub_port = NULL WHERE id = ?').run(serverId);
        throw new Error('заглушка проверки на ноде не запущена и будет установлена заново');
      }
      return parsed.hits;
    });
  }

  static async poll(server: ServerRow, credentials: SshCredentials): Promise<boolean> {
    const serverId = server.id;
    const c = this.container(server);
    const result = await pluginTask(server, 'amneziawg', 'poll', c) ??
      await SshService.executeCommand(
        credentials,
        `${SshService.sudo(credentials)}docker exec ${shellQuote(c.name)} ${c.tool} show ${c.iface} dump`,
        { timeoutMs: 30000 }
      );
    if (result.code !== 0) {
      throw new Error(`Интерфейс ${c.iface} недоступен: ${result.stderr.trim() || `код ${result.code}`}`);
    }

    this.applyDump(serverId, result.stdout);
    return true;
  }

  static infoScript(server: ServerRow) {
    const c = this.container(server);
    return [
      `c=${shellQuote(c.name)}`,
      'echo "IMAGE $(docker inspect -f "{{.Config.Image}}" "$c" 2>/dev/null)"',
      'echo "CREATED $(docker image inspect -f "{{.Created}}" "$(docker inspect -f "{{.Image}}" "$c" 2>/dev/null)" 2>/dev/null)"',
      `echo "GO $(docker exec "$c" sh -c 'amneziawg-go --version 2>/dev/null | head -n 1')"`,
      `echo "TOOLS $(docker exec "$c" sh -c 'awg --version 2>/dev/null || wg --version 2>/dev/null' | head -n 1)"`,
    ].join('\n');
  }

  /**
   * Разбор `awg show <iface> dump` с накоплением трафика: счётчики интерфейса сбрасываются
   * при перезапуске, поэтому к итогу прибавляется только прирост.
   * rx/tx — с точки зрения сервера: rx = отправлено клиентом (upload), tx = получено клиентом (download).
   */
  static applyDump(serverId: number, dump: string): void {
    const lines = dump.trim().split('\n');
    const select = db.prepare('SELECT id, rx_counter, tx_counter FROM clients WHERE server_id = ? AND client_public_key = ?');
    const update = db.prepare(`
      UPDATE clients SET total_rx = total_rx + ?, total_tx = total_tx + ?, rx_counter = ?, tx_counter = ?, last_handshake = COALESCE(?, last_handshake)
      WHERE id = ?
    `);

    // Одна транзакция на весь дамп: иначе каждый UPDATE — отдельный коммит с fsync, а ошибка посреди списка оставляет
    // часть клиентов обновлённой
    transaction(() => {
      // Line 0 is interface info; lines 1..N are peers:
      // peerPublicKey psk endpoint allowedIPs latestHandshake rxBytes txBytes persistentKeepalive
      for (let i = 1; i < lines.length; i++) {
        const parts = lines[i].split('\t');
        if (parts.length < 7) continue;
        const client = select.get(serverId, parts[0]) as { id: number; rx_counter: number; tx_counter: number } | undefined;
        if (!client) continue;

        const rx = parseInt(parts[5], 10) || 0;
        const tx = parseInt(parts[6], 10) || 0;
        const deltaRx = rx >= client.rx_counter ? rx - client.rx_counter : rx;
        const deltaTx = tx >= client.tx_counter ? tx - client.tx_counter : tx;
        const handshakeEpoch = parseInt(parts[4], 10);
        const handshake = handshakeEpoch > 0 ? new Date(handshakeEpoch * 1000).toISOString() : null;

        update.run(deltaRx, deltaTx, rx, tx, handshake, client.id);
      }
    });
  }
}
