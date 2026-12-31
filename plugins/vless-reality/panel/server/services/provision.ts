import { pluginTask } from '../../../services/agent-tasks.js';
import { db, transaction } from '../../../db/index.js';
import type { ServerRow } from '../../../db/types.js';
import { SshService, type SshCredentials } from '../../../services/ssh.service.js';
import { EventService } from '../../../services/event.service.js';
import { shellQuote } from '../../../utils/net.js';
import { nodeProtocol } from '../../vpn/utils/node-protocol.js';
import type { OperationResult } from '../../vpn/services/provision-parsers.js';
import { ProvisionContext, errorMessage, saveBaseline } from '../../vpn/services/provision-context.js';
import { isExclusiveBusy, runExclusive } from '../../../services/provision-queue.js';
import { VpnKeyPair } from '../../vpn/services/key-pair.js';
import { parseXrayStats } from './statistics.js';
import {
  XRAY_IMAGE,
  XRAY_CONTAINER,
  XRAY_CONF_DIR,
  XRAY_CONF_PATH,
  XRAY_API_PORT,
  DEFAULT_VLESS_PORT,
  vlessParamsFromRow,
} from '../utils/vless-params.js';
import { cdnReady, XrayService } from './xray.service.js';
import { generateVlessParamsWithProvider, vlessDeployScript } from './vless-protocol.service.js';

export class VlessProvision extends ProvisionContext {
  private static container(server: ServerRow) {
    return {
      name: String(server.container_name || XRAY_CONTAINER),
      iface: '',
      confPath: String(server.conf_path || XRAY_CONF_PATH),
      tool: 'xray',
      quick: '',
    };
  }

  static writeConfigCommand(credentials: SshCredentials, server: ServerRow): string {
    // Новый конфиг проверяется `xray run -test` образом работающего контейнера до замены: иначе непринятый конфиг
    // (например, после смены формата в новом Xray) уронил бы ноду после restart, а прежний был бы уже перезаписан.
    // Расширение .json обязательно: формат Xray определяет по нему (config.json.new отвергается)
    const tmp = `${XRAY_CONF_DIR}/config.new.json`;
    const script = [
      'set -e',
      `umask 077 && mkdir -p ${XRAY_CONF_DIR} && cat > ${tmp} && chmod 600 ${tmp}`,
      `img=$(docker inspect -f '{{.Image}}' ${shellQuote(this.container(server).name)}) || { rm -f ${tmp}; exit 1; }`,
      `if ! docker run --rm --user 0:0 --network none -v ${XRAY_CONF_DIR}:/etc/xray:ro "$img" run -test -c /etc/xray/config.new.json >&2; then`,
      `  rm -f ${tmp}; echo 'Xray отклонил конфигурацию, работающий контейнер не тронут' >&2; exit 1`,
      'fi',
      `mv -f ${tmp} ${XRAY_CONF_PATH}`,
    ].join('\n');
    return `${SshService.sudo(credentials)}sh -c ${shellQuote(script)}`;
  }

  static async install(serverId: number, server: ServerRow, onLog?: (chunk: string) => void): Promise<OperationResult> {
    const log = (text: string) => onLog?.(text);
    // Внешний runtime-плагин vless-reality поставляет скрипт установки Xray (Protocol Provider SDK v3).
    // Проверка выполняется до SSH и до смены статуса ноды: без плагина установка запрещена с 409.
    const deployScript = vlessDeployScript();
    const port = Number(server.awg_port || DEFAULT_VLESS_PORT);
    // Порт входа через CDN (VLESS + XHTTP + TLS) — второй TCP-порт того же контейнера
    const cdnPort = cdnReady(server) ? Number(server.cdn_port) : null;

    // Проверка до любых изменений: если на TCP-портах уже слушает кто-то, кроме нашего контейнера, — ошибка
    try {
      const checkScript = [
        `ports=${shellQuote([port, cdnPort].filter(Boolean).join(' '))}`,
        `c=${shellQuote(XRAY_CONTAINER)}`,
        `marker=${shellQuote(`${XRAY_CONF_DIR}/dementia.env`)}`,
        'if docker ps -a --format "{{.Names}}" 2>/dev/null | grep -Eq "^${c}$"; then',
        '  if [ ! -f "$marker" ]; then echo "FOREIGN_CONTAINER"; exit 0; fi',
        'fi',
        'listening=0',
        'for port in $ports; do',
        'if command -v ss >/dev/null 2>&1; then',
        '  if ss -tln 2>/dev/null | grep -Eq "[: ]${port}\\b"; then listening=1; fi',
        'elif command -v netstat >/dev/null 2>&1; then',
        '  if netstat -tln 2>/dev/null | grep -Eq "[: ]${port}\\b"; then listening=1; fi',
        'elif (echo > "/dev/tcp/127.0.0.1/${port}") >/dev/null 2>&1; then',
        '  listening=1',
        'fi',
        'done',
        'if [ "$listening" -eq 0 ]; then echo "OK"; exit 0; fi',
        'if [ -f "$marker" ] && [ "$(docker inspect -f \'{{.State.Running}}\' "$c" 2>/dev/null)" = "true" ]; then',
        '  echo "OK"; exit 0',
        'fi',
        'echo "PORT_IN_USE"',
      ].join('\n');

      let check = await pluginTask(server, 'vless-reality', 'inspect', { port, cdnPort });
      if (!check) {
        const credentials = this.getCredentials(server);
        check = await SshService.executeCommand(
          credentials,
          `${SshService.sudo(credentials)}sh -c ${shellQuote(checkScript)}`,
          { timeoutMs: 30000 }
        );
      }
      if (check.code !== 0) {
        const hint = /sudo: a (terminal|password) is required/.test(check.stderr) ? ' (нужен sudo без пароля)' : '';
        throw new Error(`Не удалось проверить сервер${hint}: ${check.stderr.trim() || `код ${check.code}`}`);
      }
      if (check.stdout.includes('FOREIGN_CONTAINER')) {
        const error = `На сервере уже существует контейнер ${XRAY_CONTAINER}, но он не принадлежит панели. Удалите его вручную перед установкой.`;
        log(`\r\n❌ Ошибка: ${error}\r\n`);
        return { success: false, error };
      }
      if (check.stdout.includes('PORT_IN_USE')) {
        const busy = cdnPort ? `TCP-порт ${port} или ${cdnPort} (вход через CDN)` : `TCP-порт ${port}`;
        const error = `${busy} уже занят другой службой или контейнером на сервере. Освободите порт перед установкой.`;
        log(`\r\n❌ Ошибка: ${error}\r\n`);
        return { success: false, error };
      }
    } catch (err) {
      const message = errorMessage(err);
      db.prepare("UPDATE vpn_nodes SET status = 'error', last_error = ? WHERE id = ?").run(message, serverId);
      log(`\r\n❌ Ошибка: ${message}\r\n`);
      return { success: false, error: message };
    }

    db.prepare("UPDATE vpn_nodes SET status = 'installing', last_error = NULL WHERE id = ?").run(serverId);
    log(`=== Запуск установки Xray (VLESS) на ${server.name} (${server.host}) ===\r\n`);

    try {
      let privKey = server.server_private_key;
      let pubKey = server.server_public_key;
      if (!privKey) {
        const pair = VpnKeyPair.generateKeyPair();
        privKey = pair.privateKey;
        pubKey = pair.publicKey;
      } else if (!pubKey) {
        pubKey = VpnKeyPair.derivePublicKey(privKey);
      }

      const params = (!server.reality_sni || !server.reality_dest || !server.reality_short_ids)
        ? generateVlessParamsWithProvider()
        : vlessParamsFromRow(server);

      const fullServer = {
        ...server,
        server_private_key: privKey,
        server_public_key: pubKey,
        awg_port: port,
        ...params,
      };

      const conf = XrayService.generateServerConfig(fullServer, this.getServerClients(serverId));
      let result = await pluginTask(server, 'vless-reality', 'install', { port, cdnPort, conf }, log);
      if (!result) {
        const script = [
          `export VLESS_PORT=${shellQuote(port)}`,
          `export XRAY_CONF_B64=${shellQuote(Buffer.from(conf).toString('base64'))}`,
          `export XRAY_IMAGE=${shellQuote(XRAY_IMAGE)}`,
          `export XRAY_CDN_PORT=${shellQuote(cdnPort ?? '')}`,
          `export XRAY_CONTAINER=${shellQuote(XRAY_CONTAINER)}`,
          `export XRAY_CONF_DIR=${shellQuote(XRAY_CONF_DIR)}`,
          deployScript,
        ].join('\n');

        const credentials = this.getCredentials(server);
        log('Подключение по SSH и запуск скрипта развертывания Xray...\r\n');
        result = await SshService.executeCommand(
          credentials,
          `${SshService.sudo(credentials)}env PANEL_IP="\${SSH_CLIENT%% *}" bash -c 'script=$(cat); exec bash -c "$script" deploy-xray'`,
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
        throw new Error('Скрипт не подтвердил успешный запуск Xray');
      }

      db.prepare(`
        UPDATE vpn_nodes
        SET status = 'online',
            server_public_key = ?,
            server_private_key = ?,
            awg_port = ?,
            deployed_port = ?,
            container_name = ?,
            conf_path = ?,
            managed_by = 'demension',
            reality_sni = ?,
            reality_dest = ?,
            reality_short_ids = ?,
            xray_flow = ?,
            xray_fingerprint = ?,
            xray_transport = ?,
            xhttp_path = ?,
            xhttp_mode = ?,
            needs_sync = 0,
            needs_apply = 0,
            fail_count = 0,
            last_error = NULL,
            last_seen = datetime('now'),
            node_info_at = NULL
        WHERE id = ?
      `).run(
        pubKey,
        privKey,
        port,
        port,
        XRAY_CONTAINER,
        XRAY_CONF_PATH,
        params.reality_sni,
        params.reality_dest,
        JSON.stringify(params.reality_short_ids),
        params.xray_flow,
        params.xray_fingerprint,
        params.xray_transport,
        params.xhttp_path,
        params.xhttp_mode,
        serverId
      );

      // На ноде ровно то, что в БД: новая база отката
      saveBaseline(db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(serverId) as unknown as ServerRow);
      log('\r\n=== Xray (VLESS) успешно установлен и готов к работе! ===\r\n');
      EventService.log('info', 'server.installed', `Xray (VLESS) установлен на ноде «${server.name}»`, { kind: 'server', id: serverId });
      return { success: true };
    } catch (err) {
      const message = errorMessage(err);
      db.prepare("UPDATE vpn_nodes SET status = 'error', last_error = ? WHERE id = ?").run(message, serverId);
      EventService.log('error', 'server.install_failed', `Не удалось установить Xray на ноду «${server.name}»: ${message}`, { kind: 'server', id: serverId });
      log(`\r\n❌ Ошибка: ${message}\r\n`);
      return { success: false, error: message };
    }
  }

  static async sync(serverId: number, server: ServerRow): Promise<OperationResult> {
    try {
      const conf = XrayService.generateServerConfig(server, this.getServerClients(serverId));
      let result = await pluginTask(server, 'vless-reality', 'sync', { conf });
      if (!result) {
        const credentials = this.getCredentials(server);
        const c = this.container(server);
        const writeCmd = this.writeConfigCommand(credentials, server);
        const restartCmd = `${SshService.sudo(credentials)}docker restart ${shellQuote(c.name)}`;
        const command = `${writeCmd} && ${restartCmd}`;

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
      const conf = XrayService.generateServerConfig(server, this.getServerClients(serverId));
      let result = await pluginTask(server, 'vless-reality', 'apply', { conf });
      if (!result) {
        const credentials = this.getCredentials(server);
        const c = this.container(server);
        const writeCmd = this.writeConfigCommand(credentials, server);
        const restartCmd = `${SshService.sudo(credentials)}docker restart ${shellQuote(c.name)}`;
        const command = `${writeCmd} && ${restartCmd}`;

        result = await SshService.executeCommand(credentials, command, { input: conf, timeoutMs: 120000 });
      }
      if (result.code !== 0) {
        throw new Error(`Ошибка применения параметров: ${result.stderr.trim() || `код ${result.code}`}`);
      }
      db.prepare('UPDATE vpn_nodes SET needs_apply = 0, needs_sync = 0, last_peer_sync = CURRENT_TIMESTAMP, last_error = NULL WHERE id = ?').run(serverId);
      saveBaseline(server);
      return { success: true };
    } catch (err) {
      const message = errorMessage(err);
      db.prepare('UPDATE vpn_nodes SET last_error = ? WHERE id = ?').run(message, serverId);
      return { success: false, error: message };
    }
  }

  static async teardown(server: ServerRow, credentials: SshCredentials): Promise<OperationResult> {
    const marker = `${XRAY_CONF_DIR}/dementia.env`;
    const cName = server.container_name || XRAY_CONTAINER;
    // Контейнер с нашим именем без метки панели — чужой (инвариант 47): не трогаем ни его, ни каталог
    const cmd = `if [ -f ${shellQuote(marker)} ]; then docker rm -f ${shellQuote(cName)} >/dev/null 2>&1; rm -rf ${shellQuote(XRAY_CONF_DIR)}; fi; echo done`;
    const result = await SshService.executeCommand(
      credentials,
      `${SshService.sudo(credentials)}sh -c ${shellQuote(cmd)}`,
      { timeoutMs: 120000 }
    );
    if (result.code !== 0) throw new Error(result.stderr.trim() || `код ${result.code}`);
    return { success: true };
  }

  static async poll(server: ServerRow): Promise<boolean> {
    const serverId = server.id;
    // `statsquery -reset` изменяет состояние Xray и не должен идти параллельно с установкой, синхронизацией
    // или перезапуском контейнера. Если операция уже заняла очередь ноды, этот цикл опроса просто пропускается —
    // штатный рестарт контейнера не считается ошибкой ноды. Иначе опрос встаёт в ту же очередь (инвариант 9).
    if (isExclusiveBusy(serverId)) return false;
    const statsOutput = await runExclusive(serverId, async () => {
      const current = db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(serverId) as ServerRow | undefined;
      if (!current || current.remote_panel_id || current.deployed_port === null || nodeProtocol(current) !== 'vless') return null;
      let result = await pluginTask(current, 'vless-reality', 'poll', {});
      if (!result) {
        const currentCredentials = this.getCredentials(current);
        const currentContainer = this.container(current);
        result = await SshService.executeCommand(
          currentCredentials,
          `${SshService.sudo(currentCredentials)}docker exec ${shellQuote(currentContainer.name)} /usr/local/bin/xray api statsquery -s 127.0.0.1:${XRAY_API_PORT} -reset`,
          { timeoutMs: 30000 }
        );
      }
      if (result.code !== 0) {
        throw new Error(`Xray statsquery недоступен: ${result.stderr.trim() || `код ${result.code}`}`);
      }
      return result.stdout;
    });
    if (statsOutput === null) return false;
    this.applyXrayStats(serverId, statsOutput);
    return true;
  }

  static infoScript(server: ServerRow) {
    const c = this.container(server);
    return [
      `c=${shellQuote(c.name)}`,
      'echo "IMAGE $(docker inspect -f "{{.Config.Image}}" "$c" 2>/dev/null)"',
      'echo "CREATED $(docker image inspect -f "{{.Created}}" "$(docker inspect -f "{{.Image}}" "$c" 2>/dev/null)" 2>/dev/null)"',
      // Образ Xray — distroless без оболочки: бинарник вызывается напрямую
      'echo "XRAY $(docker exec "$c" /usr/local/bin/xray version 2>/dev/null | head -n 1)"',
    ].join('\n');
  }

  /**
   * Разбор вывода `xray api statsquery` с накоплением трафика.
   * Вызов с флагом -reset сбрасывает счётчики в памяти Xray, поэтому полученные значения — дельта.
   * uplink = отправлено клиентом (total_rx), downlink = получено клиентом (total_tx).
   */
  static applyXrayStats(serverId: number, output: string): void {
    const stats = parseXrayStats(output);
    if (stats.length === 0) return;

    const selectById = db.prepare('SELECT id FROM clients WHERE id = ? AND server_id = ?');
    const selectByUuid = db.prepare('SELECT id FROM clients WHERE client_uuid = ? AND server_id = ?');
    const update = db.prepare(`
      UPDATE clients
      SET total_rx = total_rx + ?,
          total_tx = total_tx + ?,
          last_handshake = CASE WHEN (? > 0 OR ? > 0) THEN ? ELSE last_handshake END
      WHERE id = ?
    `);

    const now = new Date().toISOString();

    transaction(() => {
      for (const stat of stats) {
        if (stat.uplink <= 0 && stat.downlink <= 0) continue;
        let client: { id: number } | undefined;
        const matchId = /^c(\d+)$/.exec(stat.email);
        if (matchId) {
          const clientId = parseInt(matchId[1], 10);
          if (Number.isSafeInteger(clientId) && clientId > 0) {
            client = selectById.get(clientId, serverId) as { id: number } | undefined;
          }
        } else if (/^[0-9a-fA-F-]{36}$/.test(stat.email)) {
          client = selectByUuid.get(stat.email, serverId) as { id: number } | undefined;
        }

        if (!client) continue;

        update.run(stat.uplink, stat.downlink, stat.uplink, stat.downlink, now, client.id);
      }
    });
  }

}
