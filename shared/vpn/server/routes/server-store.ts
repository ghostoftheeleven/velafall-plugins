import { db, transaction, getSetting } from '../../../db/index.js';
import type { RemotePanelRow, ServerRow } from '../../../db/types.js';
import { AwgService } from '../../../services/awg.service.js';
import { ProvisionService } from '../../../services/provision.service.js';
import { ServerMetricsService } from '../../../services/server-metrics.service.js';
import { PluginRuntime } from '../../../services/plugin-runtime.service.js';
import { NodeUpdateService } from '../../../services/node-update.service.js';
import { encryptSecret } from '../../../services/secrets.service.js';
import { HttpError } from '../../../utils/http.js';
import { parseSubnet } from '../../../utils/net.js';
import { LATEST_AWG_VERSION, paramsFromRow, paramsToColumns } from '../../../utils/awg-params.js';
import { ProbeService } from '../../../services/probe.service.js';
import { ExtraPortsService, extraPortOwner, parseExtraPorts } from '../../../services/extra-ports.service.js';
import { generateVlessParamsWithProvider } from '../../../services/vless-protocol.service.js';
import { NodeProtocol, nodeProtocol, vlessParamsFromRow, vlessParamsToColumns, XRAY_API_PORT, XRAY_CONF_PATH, XRAY_CONTAINER } from '../../../utils/vless-params.js';
import { serverIndicator } from '../../../utils/server-health.js';
import { parseServerTags, validatePort } from '../../../routes/server-data.js';

export type SqlValue = string | number | null;

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function serializeServer(s: ServerRow & { client_count?: number; active_client_count?: number }) {
  if (!s) return s;
  // cdn_key — приватный ключ сертификата входа через CDN, cdn_cert не нужен интерфейсу (инвариант 1);
  // applied_baseline — служебная база отката, интерфейсу не нужна
  const {
    host_id: _hostId,
    ssh_password,
    ssh_key,
    server_private_key: _serverPrivateKey,
    preshared_key: _presharedKey,
    extra_params: _extraParams,
    cdn_key,
    cdn_cert,
    stub_token: _stubToken,
    applied_baseline: _appliedBaseline,
    ...rest
  } = s;
  const params = paramsFromRow(s);
  const remotePanel = s.remote_panel_id
    ? (db.prepare('SELECT name, status FROM remote_panels WHERE id = ?').get(s.remote_panel_id) as Pick<RemotePanelRow, 'name' | 'status'> | undefined)
    : null;
  const metrics = s.remote_panel_id ? null : ServerMetricsService.latest(s.id);
  const installing = ProvisionService.isInstalling(s.id);
  return {
    ...rest,
    ...params,
    protocol: nodeProtocol(s),
    ...(nodeProtocol(s) === 'vless' ? vlessParamsFromRow(s) : {}),
    latest_awg_version: LATEST_AWG_VERSION,
    remote_panel_name: remotePanel?.name ?? null,
    remote_panel_status: remotePanel?.status ?? null,
    has_ssh_password: Boolean(ssh_password),
    has_ssh_key: Boolean(ssh_key),
    cdn_enabled: Boolean(s.cdn_enabled),
    cdn_cert_ready: Boolean(cdn_cert && cdn_key),
    // Запасные порты: заданные и те, что сейчас действительно пересылаются на ноде (только они попадают в подписку)
    extra_ports: parseExtraPorts(s.extra_ports),
    extra_ports_active: ExtraPortsService.activePorts(s),
    needs_sync: Boolean(s.needs_sync),
    needs_apply: Boolean(s.needs_apply),
    installing,
    indicator: serverIndicator({ ...s, installing }, metrics),
    node_update: s.remote_panel_id ? null : NodeUpdateService.state(s.id),
    // Доступность из выбранных стран (пусто, пока проверка выключена)
    probes: ProbeService.resultsFor(s.id),
    // Последний снимок системных ресурсов ноды (ЦП, ОЗУ, диск); для партнёрских нод без SSH — null
    metrics,
    // Сервисы внешних runtime-плагинов, работающие на этой ноде
    plugin_badges: PluginRuntime.getNodeBadges(s),
    // Пользовательские теги сервера для группировки и массовых операций
    tags: parseServerTags(s.tags),
  };
}

export function validateNodePort(value: unknown, protocol: NodeProtocol): number {
  const port = validatePort(value, protocol === 'vless' ? 'Порт VLESS' : 'Порт AmneziaWG');
  if (protocol === 'vless' && port === XRAY_API_PORT) throw new HttpError(400, 'Этот порт зарезервирован для API Xray');
  return port;
}

export function validateSubnet(value: unknown): string {
  try {
    parseSubnet(String(value));
    return String(value).trim();
  } catch (err) {
    throw new HttpError(400, errorMessage(err));
  }
}

/**
 * Два сервера с одним адресом и портом AmneziaWG управляли бы одним и тем же контейнером на ноде
 */
export function assertEndpointFree(host: string, awgPort: number, protocol: NodeProtocol, exceptId = 0): void {
  const label = protocol === 'vless' ? 'VLESS' : 'AmneziaWG';
  if (getSetting('cf_panel_enabled') === '1' && host.toLowerCase().replace(/\.$/, '') === getSetting('cf_panel_domain')) {
    throw new HttpError(409, `Это проксируемый домен панели. Для ${label} укажите IP или отдельный домен без проксирования Cloudflare.`);
  }
  const duplicate = db.prepare(
    'SELECT id FROM vpn_nodes WHERE LOWER(host) = LOWER(?) AND awg_port = ? AND protocol = ? AND remote_panel_id IS NULL AND id != ?'
  ).get(host, awgPort, protocol, exceptId);
  if (duplicate) throw new HttpError(409, `Сервер ${host} с портом ${label} ${awgPort} уже добавлен в панель`);
  // Запасные порты соседней ноды (UDP) перехватывают трафик на этом порту: основной порт AmneziaWG не должен с ними совпадать
  const spare = protocol === 'awg' ? extraPortOwner(host, awgPort, exceptId) : undefined;
  if (spare) throw new HttpError(409, `Порт ${awgPort} на ${host} уже задан запасным у ноды «${spare.name}» — уберите его из запасных портов или выберите другой`);
}

export const sameValue = (a: unknown, b: unknown) => (a ?? null) === (b ?? null) || (a != null && b != null && String(a) === String(b));

/**
 * Применяет на ноде изменённые порт, подсеть или параметры обфускации. Если применить не удалось, в БД возвращаются прежние
 * значения: иначе подписки раздавали бы клиентам порт и параметры, которых на ноде нет, и VPN пропал бы у всех. Нода
 * могла успеть получить часть изменений, поэтому needs_apply остаётся: фоновый опрос приведёт её к прежним параметрам.
 * Возвращает текст ошибки или null.
 */
export async function applyOrRollback(id: number, previous: Record<string, SqlValue>, written: Record<string, SqlValue>): Promise<string | null> {
  const result = await ProvisionService.requestApply(id);
  if (result.success) return null;

  const keys = Object.keys(written);
  // Откат — к параметрам, которые работают на ноде; previous запроса — только если они неизвестны. Иначе при двух правках
  // A→B и B→C, применённых одним разом, вторая вернула бы B, которого на ноде нет (#58)
  const baseline = ProvisionService.appliedBaselineOf(id);
  const restore = (k: string): SqlValue => (baseline && k in baseline ? baseline[k] : previous[k]) ?? null;
  const rolledBack = transaction(() => {
    const row = db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(id) as ServerRow | undefined;
    if (!row) return false;
    const rowValues = row as unknown as Record<string, SqlValue>;
    // Значения успели изменить ещё раз — откатывать чужую правку нельзя
    if (keys.some((k) => !sameValue(rowValues[k], written[k]))) return false;
    db.prepare(`UPDATE vpn_nodes SET ${keys.map((k) => `${k} = ?`).join(', ')}, needs_apply = 1 WHERE id = ?`).run(
      ...keys.map(restore),
      id
    );
    return true;
  });
  return rolledBack
    ? `Не удалось применить изменения на ноде: ${result.error}. Порт и параметры возвращены к прежним — клиенты продолжают работать.`
    : `Не удалось применить изменения на ноде: ${result.error}`;
}

interface NewServer {
  name: string;
  host: string;
  sshPort: number;
  sshUser: string;
  sshPassword: string | null;
  sshKey: string | null;
  awgPort: number;
  subnet: string;
  protocol?: NodeProtocol;
}

/**
 * Запись нового (ещё не установленного) сервера с ключами и параметрами актуальной версии AmneziaWG.
 * При подключении уже установленного AmneziaWG сканер заменит их фактическими значениями с ноды.
 */
export function insertServer(s: NewServer): number {
  const protocol = s.protocol ?? 'awg';
  const keyPair = AwgService.generateKeyPair();
  const psk = protocol === 'vless' ? null : AwgService.generatePresharedKey();
  const columns = protocol === 'vless'
    ? { ...vlessParamsToColumns(generateVlessParamsWithProvider()), container_name: XRAY_CONTAINER, conf_path: XRAY_CONF_PATH }
    : paramsToColumns(AwgService.generateRandomParams());
  return transaction(() => {
    const { lastInsertRowid } = db.prepare(`INSERT INTO servers
      (name, host, ssh_port, ssh_user, ssh_password, ssh_key) VALUES (?,?,?,?,?,?)`)
      .run(s.name, s.host, s.sshPort, s.sshUser, encryptSecret(s.sshPassword), encryptSecret(s.sshKey));
    db.prepare(`INSERT INTO vpn_profiles (server_id, awg_port, subnet, server_public_key, server_private_key,
      preshared_key, protocol, ${Object.keys(columns).join(',')})
      VALUES (?, ?, ?, ?, ?, ?, ?, ${Object.keys(columns).map(() => '?').join(',')})`)
      .run(lastInsertRowid, s.awgPort, s.subnet, keyPair.publicKey, keyPair.privateKey, psk, protocol,
        ...Object.values(columns) as (string | number | null)[]);
    return Number(lastInsertRowid);
  });
}

export function selectServerWithCounts(id: number): ServerRow & { client_count: number; active_client_count: number } {
  return db.prepare(`
    SELECT s.*,
      (SELECT COUNT(*) FROM clients WHERE server_id = s.id) as client_count,
      (SELECT COUNT(*) FROM clients WHERE server_id = s.id AND enabled = 1) as active_client_count
    FROM vpn_nodes s WHERE s.id = ?
  `).get(id) as unknown as ServerRow & { client_count: number; active_client_count: number };
}

export function listServers() {
  const servers = db.prepare(`
    SELECT s.*,
      (SELECT COUNT(*) FROM clients WHERE server_id = s.id) as client_count,
      (SELECT COUNT(*) FROM clients WHERE server_id = s.id AND enabled = 1) as active_client_count
    FROM vpn_nodes s
    ORDER BY s.id DESC
  `).all() as unknown as Array<ServerRow & { client_count: number; active_client_count: number }>;
  return servers.map(serializeServer);
}
