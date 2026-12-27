import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { db, getSetting, transaction } from '../../../db/index.js';
import type { BridgeLinkRow, BridgeRow, BridgeStateRow, ServerRow } from '../../../db/types.js';
import { HttpError } from '../../../utils/http.js';
import { formatEndpointHost, isValidHost, isValidPort, shellQuote } from '../../../utils/net.js';
import { checkRealityCertificate } from '../../../utils/reality-check.js';
import { nodeProtocol, vlessParamsFromRow } from '../../../utils/vless-params.js';
import { HostKeyMismatchError, SshCredentials, SshService } from '../../../services/ssh.service.js';
import { decryptSecret, encryptSecret } from '../../../services/secrets.service.js';
import { OperationResult, ProvisionService, runExclusive } from '../../../services/provision.service.js';
import { ProbeService, ProbeResult } from '../../../services/probe.service.js';
import { parseExtraPorts } from '../../../services/extra-ports.service.js';
import { replaceBridgeLinks, restoreBridgeLinks } from './bridge-links.js';
import { clientsDisconnected, nextBridgeState, type Handshake } from './bridge-policy.js';
import {
  CASCADE_XRAY_IMAGE, applyCascadeContainer, cascadeConfigs, cascadeContainer, cascadePortCandidates, cascadePortReachable, cascadeRunning, cascadeSni,
  openCascadeFirewall, pickCascadePort,
  clearBridgeConntrack, generateCascadeSecret, parseCascadeSni, prepareCascadeImage, removeCascadeContainer, requireAwgLoopback, type CascadeLink,
} from '../../../services/bridge-cascade.service.js';
import {
  buildBridgeRules, expectedRuleCount, HEALTH_SCRIPT, panelPort, parseBridgeCheck, type BridgeRuleLink, type PanelForward,
} from '../../../services/bridge-rules.js';
export { DEFAULT_LINK_MODE, type LinkMode } from './bridge-links.js';
export { BRIDGE_HOLD_MS, FAIL_STREAK_TO_ACTIVATE, OK_STREAK_TO_RELEASE } from './bridge-policy.js';
export {
  buildBridgeRules, expectedRuleCount, HEALTH_SCRIPT, linkForwards, panelPort, parseBridgeCheck, parseHealth,
  type BridgeCheckResult, type BridgeRuleLink, type PanelForward,
} from '../../../services/bridge-rules.js';

/**
 * Мосты (docs/bridges.md): серверы в стране пользователей, пересылающие UDP-трафик AmneziaWG на зарубежные ноды правилами
 * iptables DNAT. Шифрование остаётся сквозным — ключей клиентов на мосту нет, а конфигурация клиента отличается только
 * адресом Endpoint. Если проверка доступности или сами клиенты показывают, что нода недоступна из страны пользователя,
 * подписка выдаёт ему адрес моста этой страны.
 *
 * Правила моста генерируются целиком из БД (как конфиг ноды): всё, чего нет в bridge_links, при применении исчезает.
 */

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** Как часто мост проверяется по SSH (правила на месте, первые в цепочке FORWARD) */
const HEALTH_INTERVAL_MS = 2 * 60 * 1000;
const OFFLINE_THRESHOLD = 3;

const COUNTRY = /^[a-z]{2}$/;

type BridgeFieldValue = string | number | null;
type CascadeLinkProjection = Pick<BridgeLinkRow, 'server_id' | 'listen_port' | 'cascade_pending'> &
  Pick<ServerRow, 'host' | 'protocol' | 'stub_port'> & {
    cascade_port: NonNullable<BridgeLinkRow['cascade_port']>;
    cascade_secret: NonNullable<BridgeLinkRow['cascade_secret']>;
    vpn_port: ServerRow['awg_port'];
  };
type BridgeLinkCheckProjection = Pick<BridgeLinkRow, 'bridge_id' | 'server_id' | 'listen_port' | 'cascade_port'> &
  Pick<ServerRow, 'stub_token' | 'reality_sni' | 'reality_dest' | 'awg_port'> & { bridge_host: BridgeRow['host'] };
type AutoPairProjection = Pick<BridgeLinkRow, 'server_id'> & Pick<BridgeRow, 'country'> & Pick<ServerRow, 'status'>;
type BridgeRouteProjection = Pick<BridgeLinkRow, 'server_id' | 'listen_port' | 'mode'> & Pick<BridgeRow, 'host'> & {
  bridge_id: BridgeRow['id'];
  bridge_name: BridgeRow['name'];
};

function objectRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? value as Record<string, unknown> : {};
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export interface BridgeRoute {
  bridge_id: number;
  bridge_name: string;
  host: string;
  port: number;
  /** Режим `main`: в подписке и запись через мост, и прямая (запасная) */
  keepDirect: boolean;
}

const pendingApply = new Map<number, Promise<OperationResult>>();
const installing = new Set<number>();
const lastHealth = new Map<number, number>();

const queueKey = (bridgeId: number) => `bridge:${bridgeId}`;

function readDeployScript(): string {
  const candidates = [
    path.resolve(__dirname, '../../../scripts/deploy-bridge.sh'),
    path.resolve(process.cwd(), 'src/scripts/deploy-bridge.sh'),
    path.resolve(process.cwd(), 'dist/scripts/deploy-bridge.sh'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return fs.readFileSync(candidate, 'utf-8');
  }
  throw new Error('Установочный скрипт deploy-bridge.sh не найден');
}

const TEARDOWN_SCRIPT = [
  'while iptables -t nat -D PREROUTING -m addrtype --dst-type LOCAL -j DEMENTIA-BRIDGE 2>/dev/null; do :; done',
  'while iptables -t nat -D POSTROUTING -j DEMENTIA-BRIDGE-POST 2>/dev/null; do :; done',
  'while iptables -D FORWARD -j DEMENTIA-BRIDGE-FWD 2>/dev/null; do :; done',
  'for c in DEMENTIA-BRIDGE DEMENTIA-BRIDGE-POST; do iptables -t nat -F "$c" 2>/dev/null; iptables -t nat -X "$c" 2>/dev/null; done',
  'iptables -F DEMENTIA-BRIDGE-FWD 2>/dev/null; iptables -X DEMENTIA-BRIDGE-FWD 2>/dev/null',
  'if command -v systemctl >/dev/null 2>&1; then systemctl disable velafall-bridge.service >/dev/null 2>&1; fi',
  'if command -v systemctl >/dev/null 2>&1; then systemctl disable dementia-bridge.service >/dev/null 2>&1; fi',
  'rm -f /etc/systemd/system/dementia-bridge.service /etc/systemd/system/velafall-bridge.service /etc/sysctl.d/99-dementia-bridge.conf',
  'rm -rf /etc/dementia-bridge',
  'if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload >/dev/null 2>&1; fi',
  'echo done',
].join('\n');

function loadBridge(id: number): BridgeRow {
  const bridge = db.prepare('SELECT * FROM bridges WHERE id = ?').get(id) as BridgeRow | undefined;
  if (!bridge) throw new HttpError(404, 'Мост не найден');
  return bridge;
}

function credentials(bridge: BridgeRow): SshCredentials {
  return {
    host: bridge.host,
    port: bridge.ssh_port,
    username: bridge.ssh_user,
    password: decryptSecret(bridge.ssh_password),
    privateKey: decryptSecret(bridge.ssh_key),
    hostKey: bridge.host_key,
    onNewHostKey: (fingerprint) => {
      db.prepare('UPDATE bridges SET host_key = ? WHERE id = ? AND host_key IS NULL').run(fingerprint, bridge.id);
    },
  };
}

function ruleLinks(bridgeId: number): BridgeRuleLink[] {
  return db.prepare(`
    SELECT l.listen_port, s.host, s.awg_port, s.stub_port, s.protocol
    FROM bridge_links l JOIN servers s ON s.id = l.server_id
    WHERE l.bridge_id = ? AND l.cascade_port IS NULL ORDER BY l.listen_port
  `).all(bridgeId) as unknown as BridgeRuleLink[];
}

function cascadeLinks(bridgeId: number): CascadeLink[] {
  const rows = db.prepare(`
    SELECT l.server_id, l.listen_port, l.cascade_port, l.cascade_secret, l.cascade_pending, s.host, s.protocol,
      COALESCE(s.deployed_port, s.awg_port) AS vpn_port, s.stub_port
    FROM bridge_links l JOIN servers s ON s.id = l.server_id
    WHERE l.bridge_id = ? AND l.cascade_port IS NOT NULL ORDER BY l.server_id
  `).all(bridgeId) as unknown as CascadeLinkProjection[];
  return rows.map((row) => ({
    bridgeId, serverId: row.server_id, host: row.host, port: row.cascade_port, listenPort: row.listen_port,
    vpnPort: row.vpn_port, stubPort: row.stub_port, protocol: nodeProtocol(row), secret: JSON.parse(decryptSecret(row.cascade_secret)!),
    pending: Boolean(row.cascade_pending),
  }));
}

/** Пересылка панели для моста: включена флагом `panel_forward` и известен IPv4 панели (`panel_origin_ip`) */
function panelForwardOf(bridge: BridgeRow): PanelForward | null {
  if (!bridge?.panel_forward) return null;
  const ip = getSetting('panel_origin_ip');
  return ip && net.isIPv4(ip) ? { ip, port: panelPort() } : null;
}

function rulesFor(bridge: BridgeRow): string {
  const rules = buildBridgeRules(ruleLinks(bridge.id), panelForwardOf(bridge));
  const links = cascadeLinks(bridge.id);
  if (!links.length) return rules;
  const cleanup = links.flatMap((link) => [
    `# XHTTP ${sha256(CASCADE_XRAY_IMAGE + JSON.stringify(cascadeConfigs(link)))}`,
    `clear_bridge_conntrack ${link.protocol === 'awg' ? 'udp' : 'tcp'} ${link.listenPort} --dst-nat`,
    ...(link.protocol === 'awg' && link.stubPort ? [`clear_bridge_conntrack tcp ${link.listenPort} --dst-nat`] : []),
  ]);
  return [rules, clearBridgeConntrack, ...cleanup, ''].join('\n');
}

const sha256 = (text: string) => crypto.createHash('sha256').update(text).digest('hex');

/**
 * Правила записаны на мосту. Привязки, у которых каскад применить не удалось (нода недоступна и т. п.), остаются
 * `cascade_pending` — в подписку они не попадают, а остальные привязки моста работают; повтор — в `checkAll`.
 */
function recordApplied(id: number, rules: string, failed: Map<number, string> = new Map()): void {
  const message = failed.size
    ? `Каскад XHTTP не применён: ${[...failed].map(([serverId, error]) => {
      const server = db.prepare('SELECT name FROM servers WHERE id = ?').get(serverId) as { name: string } | undefined;
      return `«${server?.name ?? `#${serverId}`}»: ${error}`;
    }).join('; ')}`.slice(0, 500)
    : null;
  transaction(() => {
    db.prepare(`
      UPDATE bridges SET status = 'online', rules_hash = ?, needs_apply = 0, fail_count = 0, last_error = ?, last_seen = datetime('now')
      WHERE id = ?
    `).run(sha256(rules), message, id);
    for (const link of db.prepare('SELECT server_id FROM bridge_links WHERE bridge_id = ? AND cascade_pending = 1').all(id) as { server_id: number }[]) {
      if (!failed.has(link.server_id)) db.prepare('UPDATE bridge_links SET cascade_pending = 0 WHERE bridge_id = ? AND server_id = ?').run(id, link.server_id);
    }
    for (const serverId of failed.keys()) {
      db.prepare('UPDATE bridge_links SET cascade_pending = 1 WHERE bridge_id = ? AND server_id = ?').run(id, serverId);
    }
  });
  lastHealth.set(id, Date.now());
}

export class BridgeService {
  // ---- Представление ----

  /** Мост для интерфейса — без SSH-пароля и ключа */
  static serialize(bridge: BridgeRow) {
    const { ssh_password, ssh_key, rules_hash: _rulesHash, ...rest } = bridge;
    const links = db.prepare(`
      SELECT l.server_id, s.name AS server_name, s.host AS server_host, s.awg_port, l.listen_port, l.mode, l.check_ok, l.checked_at,
        l.cascade_port, l.cascade_pending,
        COALESCE(st.active, 0) AS active, st.reason, st.changed_at
      FROM bridge_links l
      JOIN servers s ON s.id = l.server_id
      LEFT JOIN bridge_state st ON st.server_id = l.server_id AND st.country = ?
      WHERE l.bridge_id = ? ORDER BY s.sub_order, s.id
    `).all(bridge.country, bridge.id) as unknown as Array<
      Pick<BridgeLinkRow, 'server_id' | 'listen_port' | 'mode' | 'check_ok' | 'checked_at' | 'cascade_port' | 'cascade_pending'> &
      Pick<BridgeStateRow, 'active' | 'reason' | 'changed_at'> &
      { server_name: string; server_host: string; awg_port: number }
    >;
    return {
      ...rest,
      needs_apply: Boolean(bridge.needs_apply),
      installing: installing.has(bridge.id),
      has_ssh_password: Boolean(ssh_password),
      has_ssh_key: Boolean(ssh_key),
      links: links.map((l) => ({
        ...l,
        check_ok: l.check_ok === null ? null : Boolean(l.check_ok),
        cascade_pending: Boolean(l.cascade_pending || (l.cascade_port && bridge.needs_apply)),
        active: Boolean(l.active),
      })),
    };
  }

  static list() {
    return (db.prepare('SELECT * FROM bridges ORDER BY id').all() as unknown as BridgeRow[]).map((b) => this.serialize(b));
  }

  static get(id: number) {
    return this.serialize(loadBridge(id));
  }

  // ---- Создание и правка ----

  static validateCountry(value: unknown): string {
    const code = String(value ?? '').trim().toLowerCase();
    if (!COUNTRY.test(code)) throw new HttpError(400, 'Страна моста задаётся двухбуквенным кодом (например, ru)');
    return code;
  }

  /** Поля моста из тела запроса; SSH-секреты шифруются (инвариант 2) */
  static parseFields(input: unknown, existing: BridgeRow | null): Record<string, BridgeFieldValue> {
    const body = objectRecord(input);
    const fields: Record<string, BridgeFieldValue> = {};
    if (body.name !== undefined || !existing) {
      if (typeof body.name !== 'string' || !body.name.trim()) throw new HttpError(400, 'Имя моста обязательно');
      if (body.name.trim().length > 64) throw new HttpError(400, 'Имя моста не длиннее 64 символов');
      fields.name = body.name.trim();
    }
    if (body.host !== undefined || !existing) {
      if (!isValidHost(body.host)) throw new HttpError(400, 'Укажите корректный IP-адрес или домен моста');
      fields.host = String(body.host).trim();
      if (existing && fields.host !== existing.host) this.requireNoCascade('bridge_id', existing.id);
      if (existing && fields.host !== existing.host) fields.host_key = null;
    }
    if (body.ssh_port !== undefined || !existing) {
      const port = Number(body.ssh_port ?? 22);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new HttpError(400, 'SSH-порт должен быть числом от 1 до 65535');
      fields.ssh_port = port;
    }
    if (body.ssh_user !== undefined || !existing) {
      const user = body.ssh_user ?? 'root';
      if (typeof user !== 'string' || !/^[a-z_][a-z0-9_.-]{0,31}$/i.test(user)) throw new HttpError(400, 'Некорректное имя SSH-пользователя');
      fields.ssh_user = user;
    }
    if (body.country !== undefined || !existing) fields.country = this.validateCountry(body.country);

    const key = typeof body.ssh_key === 'string' && body.ssh_key.trim() ? body.ssh_key : null;
    const password = typeof body.ssh_password === 'string' && body.ssh_password ? body.ssh_password : null;
    if (key) {
      if (!key.includes('PRIVATE KEY')) throw new HttpError(400, 'SSH-ключ должен быть в формате PEM/OpenSSH (-----BEGIN ... PRIVATE KEY-----)');
      fields.ssh_key = encryptSecret(key.trim() + '\n');
      fields.ssh_password = null;
    } else if (password) {
      fields.ssh_password = encryptSecret(password);
      fields.ssh_key = null;
    } else if (!existing) {
      throw new HttpError(400, 'Укажите SSH-пароль или приватный ключ');
    }
    if (body.reset_host_key === true) fields.host_key = null;
    if (body.panel_forward !== undefined) {
      if (typeof body.panel_forward !== 'boolean') throw new HttpError(400, 'panel_forward — true или false');
      fields.panel_forward = body.panel_forward ? 1 : 0;
      if (body.panel_forward) {
        const port = panelPort();
        const sshPort = Number(fields.ssh_port ?? existing?.ssh_port ?? 22);
        if (sshPort === port) throw new HttpError(400, `Порт панели ${port} совпадает с SSH-портом моста`);
        const busy = existing && db.prepare('SELECT 1 FROM bridge_links WHERE bridge_id = ? AND listen_port = ?').get(existing.id, port);
        if (busy) throw new HttpError(409, `Порт ${port} на мосту уже занят пересылкой ноды — пересылку панели включить нельзя`);
      }
    }
    return fields;
  }

  static create(body: unknown): number {
    const fields = this.parseFields(body ?? {}, null);
    const duplicate = db.prepare('SELECT id FROM bridges WHERE LOWER(host) = LOWER(?)').get(fields.host as string);
    if (duplicate) throw new HttpError(409, `Мост ${fields.host} уже добавлен в панель`);
    const keys = Object.keys(fields);
    const result = db.prepare(`INSERT INTO bridges (${keys.join(', ')}) VALUES (${keys.map(() => '?').join(', ')})`).run(
      ...keys.map((k) => fields[k])
    );
    return Number(result.lastInsertRowid);
  }

  static update(id: number, body: unknown): void {
    const bridge = loadBridge(id);
    const fields = this.parseFields(body ?? {}, bridge);
    if (fields.host !== undefined && String(fields.host).toLowerCase() !== String(bridge.host).toLowerCase()) {
      const duplicate = db.prepare('SELECT id FROM bridges WHERE LOWER(host) = LOWER(?) AND id != ?').get(fields.host as string, id);
      if (duplicate) throw new HttpError(409, `Мост ${fields.host} уже добавлен в панель`);
    }
    const keys = Object.keys(fields);
    if (keys.length) {
      db.prepare(`UPDATE bridges SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE id = ?`).run(...keys.map((k) => fields[k]), id);
    }
  }

  // ---- Установка, применение правил, удаление ----

  static isInstalling(id: number): boolean {
    return installing.has(id);
  }

  static clearInstalling(id: number): void {
    installing.delete(id);
  }

  static requireNoCascade(by: 'bridge_id' | 'server_id', id: number): void {
    if (db.prepare(`SELECT 1 FROM bridge_links WHERE ${by} = ? AND cascade_port IS NOT NULL`).get(id)) {
      throw new HttpError(409, 'Сначала отключите каскад XHTTP у привязанных нод');
    }
  }

  private static async withNode(serverId: number, action: (creds: SshCredentials) => Promise<void>): Promise<void> {
    await runExclusive(serverId, async () => {
      const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId) as unknown as ServerRow | undefined;
      if (!server || server.remote_panel_id) throw new Error('Нужна локальная нода с доступом по SSH');
      await action(ProvisionService.getCredentials(server));
    });
  }

  private static withCascadeNode(link: CascadeLink, action: (creds: SshCredentials) => Promise<void>): Promise<void> {
    return this.withNode(link.serverId, action);
  }

  /**
   * TCP-порты, которые панель считает занятыми на хосте ноды: порты всех локальных нод с тем же адресом (VPN, заглушка, CDN, SSH,
   * запасные) и порты каскадов других мостов. Реально слушающие порты проверяются отдельно на самой ноде (`pickCascadePort`).
   */
  private static reservedNodePorts(server: ServerRow, bridgeId: number): Set<number> {
    const reserved = new Set<number>();
    const peers = db.prepare(
      'SELECT * FROM servers WHERE remote_panel_id IS NULL AND (id = ? OR lower(host) = lower(?))'
    ).all(server.id, server.host) as unknown as ServerRow[];
    for (const peer of peers) {
      for (const value of [peer.ssh_port, peer.awg_port, peer.deployed_port, peer.stub_port, peer.cdn_port, ...parseExtraPorts(peer.extra_ports)]) {
        if (typeof value === 'number' && Number.isInteger(value)) reserved.add(value);
      }
      const others = db.prepare('SELECT cascade_port FROM bridge_links WHERE server_id = ? AND bridge_id != ? AND cascade_port IS NOT NULL')
        .all(peer.id, bridgeId) as { cascade_port: number }[];
      for (const other of others) reserved.add(other.cascade_port);
    }
    return reserved;
  }

  private static changeCascadeNode(link: CascadeLink, apply: boolean): Promise<void> {
    return this.withCascadeNode(link, async (creds) => {
      const name = cascadeContainer(link, 'node');
      if (apply) {
        if (link.protocol === 'awg') await requireAwgLoopback(creds, link.vpnPort);
        // Порт каскада открывается в ufw/firewalld/iptables при каждом применении: идемпотентно и чинит порт, закрытый вручную
        await openCascadeFirewall(creds, link.port, name);
        await applyCascadeContainer(creds, name, cascadeConfigs(link).node);
      } else {
        await removeCascadeContainer(creds, name);
      }
    });
  }

  /**
   * Зависимости и образ на мосту — общие: сбой здесь отменяет применение. Остальное идёт по привязкам: недоступная нода
   * одной привязки не должна блокировать правила и другие привязки моста, её ошибка возвращается в `failed`.
   * Привязка `strictServerId` (её сейчас настраивает администратор) при сбое бросает исключение, как и раньше.
   */
  private static async applyCascades(bridge: BridgeRow, creds: SshCredentials, strictServerId?: number): Promise<Map<number, string>> {
    const failed = new Map<number, string>();
    const links = cascadeLinks(bridge.id);
    if (links.length) {
      const command = `${SshService.sudo(creds)}timeout -s TERM -k 30 600 bash -s -- --cascade-dependencies`;
      const message = 'Не удалось установить зависимости каскада на мосту (Docker, conntrack, iproute2). Проверьте доступ к репозиториям и запуск Docker.';
      const result = await SshService.executeCommand(creds, command, { input: readDeployScript(), timeoutMs: 12 * 60 * 1000 })
        .catch((err: unknown) => { throw new Error(message, { cause: err }); });
      if (result.code !== 0) {
        // Причина — в хвосте вывода скрипта (строки с меткой [каскад], затем последние строки apt/dnf): без неё не понять, что сломалось
        const lines = `${result.stderr}\n${result.stdout}`.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
        const marked = lines.filter((line) => line.startsWith('[каскад]'));
        const detail = (marked.length ? marked : lines).slice(-2).join(' ').slice(0, 300);
        throw new Error(detail ? `${message} Подробности: ${detail}` : message);
      }
      await prepareCascadeImage(creds);
    }
    const attempt = async (link: CascadeLink, step: () => Promise<void>) => {
      if (failed.has(link.serverId)) return;
      try {
        await step();
      } catch (err: unknown) {
        if (link.serverId === strictServerId) throw err;
        failed.set(link.serverId, errorMessage(err).slice(0, 200));
      }
    };
    for (const link of links) await attempt(link, () => this.withCascadeNode(link, prepareCascadeImage));
    for (const link of links) {
      await attempt(link, async () => {
        await this.changeCascadeNode(link, true);
        await applyCascadeContainer(creds, cascadeContainer(link, 'bridge'), cascadeConfigs(link).bridge);
        const result = await SshService.executeCommand(creds, cascadePortReachable(link.host, link.port), { timeoutMs: 10000 });
        if (result.code !== 0) throw new Error(`С моста недоступен TCP-порт каскада ${link.host}:${link.port}`);
      });
    }
    return failed;
  }

  /** Установка моста: пересылка пакетов, правила из БД, автозапуск правил. Возвращает журнал установки. */
  static async install(id: number): Promise<OperationResult & { log: string }> {
    loadBridge(id);
    if (installing.has(id)) throw new HttpError(409, 'Установка этого моста уже выполняется');
    installing.add(id);
    let log = '';
    try {
      return await runExclusive(queueKey(id), async () => {
        const bridge = loadBridge(id);
        db.prepare("UPDATE bridges SET status = 'installing', last_error = NULL WHERE id = ?").run(id);
        try {
          const rules = rulesFor(loadBridge(id));
          const script = [`export RULES_B64=${shellQuote(Buffer.from(rules).toString('base64'))}`, readDeployScript()].join('\n');
          const creds = credentials(bridge);
          const failed = await this.applyCascades(bridge, creds);
          const result = await SshService.executeCommand(
            creds,
            `${SshService.sudo(creds)}bash -c 'script=$(cat); exec bash -c "$script" deploy-bridge'`,
            { input: script, onData: (chunk) => (log += chunk), timeoutMs: 10 * 60 * 1000 }
          );
          // Без потокового вывода (onData не вызывался) журнал — итоговый stdout
          if (!log) log = result.stdout;
          if (result.code !== 0 || !result.stdout.includes('---DEMENTIA_BRIDGE_OK---')) {
            const hint = /sudo: a (terminal|password) is required/.test(result.stderr) ? ' Пользователю нужен sudo без пароля (NOPASSWD) или используйте root.' : '';
            const detail = result.stderr.trim().split('\n').slice(-2).join(' ').slice(0, 300);
            throw new Error(`Скрипт установки моста завершился с ошибкой (код ${result.code}).${hint}${detail ? ` ${detail}` : ''}`);
          }
          recordApplied(id, rules, failed);
          return { success: true, log };
        } catch (err: unknown) {
          const message = errorMessage(err);
          db.prepare("UPDATE bridges SET status = 'error', last_error = ? WHERE id = ?").run(message, id);
          return { success: false, error: message, log: log + `\n❌ ${message}\n` };
        }
      });
    } finally {
      installing.delete(id);
    }
  }

  /** Применить правила из БД на мосту; повторные запросы до начала применения объединяются */
  static requestApply(id: number): Promise<OperationResult> {
    db.prepare('UPDATE bridges SET needs_apply = 1 WHERE id = ?').run(id);
    const existing = pendingApply.get(id);
    if (existing) return existing;
    const promise = runExclusive(queueKey(id), async () => {
      pendingApply.delete(id);
      return this.doApply(id);
    });
    pendingApply.set(id, promise);
    return promise;
  }

  private static async doApply(id: number, removedCascade?: CascadeLink, strictServerId?: number): Promise<OperationResult> {
    const bridge = db.prepare('SELECT * FROM bridges WHERE id = ?').get(id) as BridgeRow | undefined;
    if (!bridge) return { success: false, error: 'Мост удалён' };
    if (bridge.status === 'uninstalled' || bridge.status === 'installing' || installing.has(id)) {
      return { success: false, error: 'Мост не установлен' };
    }
    try {
      const rules = rulesFor(bridge);
      const creds = credentials(bridge);
      const failed = await this.applyCascades(bridge, creds, strictServerId);
      const write = [
        'set -e',
        'umask 077',
        'mkdir -p /etc/dementia-bridge',
        'cat > /etc/dementia-bridge/rules.sh.new',
        'sh /etc/dementia-bridge/rules.sh.new',
        ...(removedCascade ? [
          clearBridgeConntrack,
          `clear_bridge_conntrack ${removedCascade.protocol === 'awg' ? 'udp' : 'tcp'} ${removedCascade.listenPort}`,
          ...(removedCascade.protocol === 'awg' && removedCascade.stubPort ? [`clear_bridge_conntrack tcp ${removedCascade.listenPort}`] : []),
        ] : []),
        'mv -f /etc/dementia-bridge/rules.sh.new /etc/dementia-bridge/rules.sh',
      ].join('\n');
      const result = await SshService.executeCommand(creds, `${SshService.sudo(creds)}sh -c ${shellQuote(write)}`, { input: rules, timeoutMs: 60000 });
      if (result.code !== 0) throw new Error(`Ошибка применения правил моста: ${result.stderr.trim() || `код ${result.code}`}`);
      recordApplied(id, rules, failed);
      return { success: true };
    } catch (err: unknown) {
      const message = errorMessage(err);
      db.prepare('UPDATE bridges SET last_error = ? WHERE id = ?').run(message, id);
      return { success: false, error: message };
    }
  }

  static async teardown(id: number): Promise<OperationResult> {
    return runExclusive(queueKey(id), async () => {
      const bridge = loadBridge(id);
      try {
        const creds = credentials(bridge);
        const result = await SshService.executeCommand(creds, `${SshService.sudo(creds)}sh -c ${shellQuote(TEARDOWN_SCRIPT)}`, { timeoutMs: 60000 });
        if (result.code !== 0) throw new Error(result.stderr.trim() || `код ${result.code}`);
        return { success: true };
      } catch (err: unknown) {
        return { success: false, error: errorMessage(err) };
      }
    });
  }

  static async testSsh(id: number) {
    return SshService.testConnection(credentials(loadBridge(id)));
  }

  // ---- Привязка к нодам ----

  /**
   * Задаёт список нод моста. Порт на мосту для новой ноды — её порт AmneziaWG, если он свободен на этом мосту, иначе
   * случайный; у уже привязанных нод порт не меняется (иначе выданные через мост конфиги перестанут работать).
   * Если применить правила на мосту не удалось, прежний список возвращается.
   */
  static async setLinks(id: number, links: unknown): Promise<OperationResult> {
    return runExclusive(queueKey(id), () => this.updateLinks(id, links));
  }

  private static async updateLinks(id: number, links: unknown): Promise<OperationResult> {
    const bridge = loadBridge(id);
    const previous = replaceBridgeLinks(bridge, links);

    if (bridge.status === 'uninstalled') return { success: true };
    db.prepare('UPDATE bridges SET needs_apply = 1 WHERE id = ?').run(id);
    const result = await this.doApply(id);
    if (result.success) return result;

    // Мост не принял правила: возвращаем прежние привязки (подписки не должны раздавать неработающий адрес)
    restoreBridgeLinks(id, previous);
    return { success: false, error: `${result.error}. Привязки моста возвращены к прежним.` };
  }

  static setCascade(id: number, serverId: number, port: unknown, requestedSni?: unknown): Promise<OperationResult> {
    const auto = port === 'auto';
    if (port !== null && !auto && (typeof port !== 'number' || !isValidPort(port))) throw new HttpError(400, 'Укажите TCP-порт каскада от 1 до 65535 или выберите автоматический подбор');
    const sni = port === null ? undefined : parseCascadeSni(requestedSni);
    return runExclusive(queueKey(id), async () => {
      const bridge = loadBridge(id);
      const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId) as unknown as ServerRow | undefined;
      const link = db.prepare('SELECT * FROM bridge_links WHERE bridge_id = ? AND server_id = ?').get(id, serverId) as unknown as BridgeLinkRow | undefined;
      if (!link || !server) throw new HttpError(404, 'Привязка к ноде не найдена');
      const previous = cascadeLinks(id).find((item) => item.serverId === serverId);
      if (port === null && !previous) return { success: true };
      if (bridge.status === 'uninstalled' || installing.has(id)) throw new HttpError(409, 'Сначала установите мост');
      if (auto && previous) port = previous.port; // повторное применение уже включённого каскада: порт не меняется
      if (port !== null) {
        if (server.remote_panel_id || server.status !== 'online' || !server.deployed_port || ProvisionService.isInstalling(serverId)) {
          throw new HttpError(400, 'Для каскада нужна работающая локальная нода с доступом по SSH');
        }
        if (bridge.host.toLowerCase() === server.host.toLowerCase()) throw new HttpError(400, 'Мост и нода должны быть на разных хостах');
        if (!isValidHost(server.host) || net.isIPv6(server.host)) throw new HttpError(400, 'Для каскада нужен IPv4-адрес или домен ноды');
        if (previous && port !== previous.port) throw new HttpError(409, 'Для смены порта сначала отключите каскад');
        if (previous && sni && sni !== cascadeSni(previous.secret)) throw new HttpError(409, 'Для смены сайта маскировки сначала отключите каскад');
        const reserved = this.reservedNodePorts(server, id);
        const busy = [server.ssh_port, server.stub_port, server.cdn_port,
          ...(nodeProtocol(server) === 'vless' ? [server.awg_port, server.deployed_port] : [])];
        if (auto && !previous) {
          // Свободный порт выбирает сама нода: из кандидатов без известных панели занятых, по списку реально слушающих (ss)
          const candidates = cascadePortCandidates(reserved);
          await this.withNode(serverId, async (creds) => { port = await pickCascadePort(creds, candidates); });
        } else if (!previous) {
          if (busy.includes(port as number) || (reserved.has(port as number) && !(nodeProtocol(server) === 'awg' && port === server.awg_port))) {
            throw new HttpError(409, 'TCP-порт каскада на ноде уже используется');
          }
          await this.withNode(serverId, async (creds) => { await pickCascadePort(creds, [port as number]); });
        }
      }

      const cascadePort = port as number | null;
      const update = db.prepare(`
        UPDATE bridge_links SET cascade_port = ?, cascade_secret = ?, check_ok = ?, checked_at = ?
        WHERE bridge_id = ? AND server_id = ?
      `);
      transaction(() => {
        db.prepare('UPDATE bridges SET needs_apply = 1 WHERE id = ?').run(id);
        db.prepare('UPDATE bridge_links SET cascade_pending = 1 WHERE bridge_id = ? AND server_id = ?').run(id, serverId);
      });
      if (cascadePort === null && previous) {
        // До удаления записи держим секрет и идентификаторы, чтобы повторить очистку при недоступности одной стороны.
        try {
          await this.changeCascadeNode(previous, false);
          await removeCascadeContainer(credentials(bridge), cascadeContainer(previous, 'bridge'));
        } catch (err: unknown) {
          const message = errorMessage(err);
          db.prepare('UPDATE bridges SET last_error = ? WHERE id = ?').run(message, id);
          return { success: false, error: message };
        }
      }
      const secret = cascadePort === null ? null : (link.cascade_secret || encryptSecret(JSON.stringify(generateCascadeSecret(sni))));
      update.run(cascadePort, secret, null, null, id, serverId);
      const result = await this.doApply(id, cascadePort === null ? previous : undefined, cascadePort === null ? undefined : serverId);
      if (result.success) return result;

      // Сначала снимаем новый каскад. Если очистка прервалась, запись остаётся доступной для повторного отключения.
      const created = !previous && cascadeLinks(id).find((item) => item.serverId === serverId);
      if (created) {
        try {
          await this.changeCascadeNode(created, false);
          await removeCascadeContainer(credentials(bridge), cascadeContainer(created, 'bridge'));
        } catch {
          return { success: false, error: `${result.error}. Каскад применён не полностью. Повторите настройку или отключите каскад.` };
        }
      }
      update.run(link.cascade_port, link.cascade_secret, link.check_ok, link.checked_at, id, serverId);
      const restored = await this.doApply(id);
      return { success: false, error: restored.success ? result.error : `${result.error}. Не удалось восстановить прежнюю пересылку: ${restored.error}` };
    });
  }

  // ---- Фоновая проверка ----

  /**
   * Опрос мостов (из цикла статистики): если правила в БД изменились (порт или адрес ноды, заглушка, удалённая нода) —
   * применить заново; раз в две минуты — проверить по SSH, что правила на месте.
   */
  static async checkAll(): Promise<void> {
    const bridges = db.prepare("SELECT * FROM bridges WHERE status IN ('online', 'offline')").all() as unknown as BridgeRow[];
    for (const bridge of bridges) {
      if (installing.has(bridge.id)) continue;
      let expected: string;
      try {
        expected = rulesFor(bridge);
      } catch (err: unknown) {
        db.prepare('UPDATE bridges SET last_error = ? WHERE id = ?').run(errorMessage(err), bridge.id);
        continue;
      }
      if (bridge.needs_apply || bridge.rules_hash !== sha256(expected)) {
        await this.requestApply(bridge.id).catch(() => {});
        continue;
      }
      if (Date.now() - (lastHealth.get(bridge.id) ?? 0) < HEALTH_INTERVAL_MS) continue;
      lastHealth.set(bridge.id, Date.now());
      // Каскад привязки не применился (нода была недоступна) — повторная попытка раз в интервал проверки, не чаще
      if (db.prepare('SELECT 1 FROM bridge_links WHERE bridge_id = ? AND cascade_port IS NOT NULL AND cascade_pending = 1').get(bridge.id)) {
        await this.requestApply(bridge.id).catch(() => {});
        continue;
      }
      await runExclusive(queueKey(bridge.id), () => this.checkHealth(bridge.id, expectedRuleCount(ruleLinks(bridge.id), panelForwardOf(bridge)))).catch(() => {});
    }
    await this.checkLinks('vless', HEALTH_INTERVAL_MS);
    // Мост ушёл в offline или вернулся — A-записи резервного домена подписок следуют за ним (без изменений Cloudflare не трогается)
    const { FailoverService } = await import('../../../services/failover.service.js');
    await FailoverService.reconcile().catch(() => {});
  }

  private static async checkHealth(id: number, expectedRules: number): Promise<void> {
    const bridge = db.prepare('SELECT * FROM bridges WHERE id = ?').get(id) as unknown as BridgeRow | undefined;
    if (!bridge) return;
    try {
      const creds = credentials(bridge);
      const cascades = cascadeLinks(id);
      const checks = cascades.map((link) => [
        `if ${cascadeRunning(cascadeContainer(link, 'bridge'))} && ${cascadePortReachable(link.host, link.port)};`,
        `then echo "CASCADE ${link.serverId}"; fi &`,
      ].join(' '));
      const script = [HEALTH_SCRIPT, ...checks, ...(checks.length ? ['wait'] : [])].join('\n');
      const result = await SshService.executeCommand(creds, `${SshService.sudo(creds)}sh -c ${shellQuote(script)}`, { timeoutMs: 30000 });
      if (result.code !== 0) throw new Error(result.stderr.trim() || `код ${result.code}`);
      const health = parseBridgeCheck(result.stdout);
      db.prepare("UPDATE bridges SET status = 'online', fail_count = 0, last_seen = datetime('now') WHERE id = ?").run(id);
      // Правила пропали (перезагрузка без systemd, чужой iptables-restore) или переход сдвинут ufw/Docker — применить заново
      const cascadeMissing = cascades.some((link) => !link.pending && !result.stdout.split(/\r?\n/).includes(`CASCADE ${link.serverId}`));
      if (cascadeMissing || health.rules !== expectedRules || (expectedRules > 0 && (!health.forwardFirst || !health.prerouting))) {
        db.prepare('UPDATE bridges SET needs_apply = 1 WHERE id = ?').run(id);
      } else if (bridge.last_error) {
        db.prepare('UPDATE bridges SET last_error = NULL WHERE id = ?').run(id);
      }
    } catch (err: unknown) {
      if (err instanceof HostKeyMismatchError) {
        db.prepare("UPDATE bridges SET status = 'error', last_error = ? WHERE id = ?").run(err.message, id);
        return;
      }
      db.prepare(`
        UPDATE bridges SET fail_count = fail_count + 1, last_error = ?,
          status = CASE WHEN fail_count + 1 >= ? THEN 'offline' ELSE status END
        WHERE id = ?
      `).run(errorMessage(err), OFFLINE_THRESHOLD, id);
    }
  }

  /** AWG подтверждается меткой заглушки, VLESS — доверенным сертификатом Reality. */
  static async checkLinks(protocol: 'awg' | 'vless' = 'awg', intervalMs = 0): Promise<void> {
    const cutoff = intervalMs ? new Date(Date.now() - intervalMs).toISOString() : null;
    const links = db.prepare(`
      SELECT l.bridge_id, l.server_id, l.listen_port, l.cascade_port, b.host AS bridge_host, s.stub_token,
        s.reality_sni, s.reality_dest, s.awg_port
      FROM bridge_links l JOIN bridges b ON b.id = l.bridge_id JOIN servers s ON s.id = l.server_id
      WHERE b.status = 'online' AND l.mode != 'off'
        AND l.cascade_pending = 0 AND (l.cascade_port IS NULL OR b.needs_apply = 0)
        AND COALESCE(s.protocol, 'awg') = ?
        AND CASE WHEN s.protocol = 'vless' THEN b.needs_apply = 0
                 ELSE s.stub_port IS NOT NULL AND s.stub_token IS NOT NULL END
        AND (? IS NULL OR l.checked_at IS NULL OR l.checked_at <= ?)
    `).all(protocol, cutoff, cutoff) as unknown as BridgeLinkCheckProjection[];
    const check = async (link: typeof links[number]) => {
      let ok = false;
      if (protocol === 'vless') {
        ok = await checkRealityCertificate(link.bridge_host, link.listen_port, vlessParamsFromRow(link).reality_sni);
      } else {
        try {
          const res = await fetch(`http://${formatEndpointHost(link.bridge_host)}:${link.listen_port}/${crypto.randomBytes(8).toString('hex')}`, {
            signal: AbortSignal.timeout(8000),
            redirect: 'manual',
          });
          ok = res.status === 200 && (await res.text()).slice(0, 4096).includes(link.stub_token!);
        } catch {
          ok = false;
        }
      }
      db.prepare(`
        UPDATE bridge_links SET check_ok = ?, checked_at = ?
        WHERE bridge_id = ? AND server_id = ? AND listen_port = ? AND cascade_port IS ? AND cascade_pending = 0 AND mode != 'off'
          AND EXISTS (SELECT 1 FROM bridges WHERE id = bridge_id AND host = ? AND status = 'online'
            AND (needs_apply = 0 OR (bridge_links.cascade_port IS NULL AND ? = 'awg')))
          AND EXISTS (SELECT 1 FROM servers WHERE id = server_id AND awg_port = ? AND COALESCE(protocol, 'awg') = ?
            AND reality_sni IS ? AND reality_dest IS ?)
      `).run(ok ? 1 : 0, new Date().toISOString(), link.bridge_id, link.server_id, link.listen_port, link.cascade_port,
        link.bridge_host, protocol, link.awg_port, protocol, link.reality_sni, link.reality_dest);
    };
    // Проверки VLESS идут из статистического цикла. Не открываем одновременно сокет для каждой привязки.
    const batchSize = protocol === 'vless' ? 8 : Math.max(links.length, 1);
    for (let i = 0; i < links.length; i += batchSize) {
      await Promise.all(links.slice(i, i + batchSize).map(check));
    }
  }

  // ---- Решение: кому нужен мост ----

  /**
   * Сигнал от клиентов: у клиентов страны рукопожатия с нодой одновременно прекратились, а у клиентов других стран идут.
   * Одновременность отличает сетевой сбой на маршруте от того, что пользователи по одному отключились (например, на ночь).
   */
  static passiveSuspect(serverId: number, country: string, now = Date.now()): boolean {
    // LEFT JOIN: клиенты без подписчика (импортированные с ноды, клиенты партнёров) — полноценные активные клиенты
    // (инвариант 13), их рукопожатия — такой же сигнал живости. Страны у них нет, поэтому «своими» они не считаются,
    // но доказывают, что нода жива для остального мира — иначе на партнёрской ноде сигнал не срабатывал бы никогда
    const rows = db.prepare(`
      SELECT c.last_handshake, sub.country FROM clients c LEFT JOIN subscribers sub ON sub.id = c.subscriber_id
      WHERE c.server_id = ? AND c.enabled = 1 AND c.last_handshake IS NOT NULL
    `).all(serverId) as unknown as Handshake[];
    return clientsDisconnected(rows, country, now);
  }

  /**
   * Пересчёт состояния «нужен мост» для каждой пары нода × страна, у которой есть мост в режиме auto.
   * fromProbe — вызов после проверки из стран: только тогда считаются серии проверок (каждая проверка — один шаг).
   */
  static evaluate(fromProbe: boolean, now = Date.now()): void {
    const pairs = db.prepare(`
      SELECT DISTINCT l.server_id, b.country, s.status
      FROM bridge_links l JOIN bridges b ON b.id = l.bridge_id JOIN servers s ON s.id = l.server_id
      WHERE l.mode = 'auto'
    `).all() as unknown as AutoPairProjection[];
    if (pairs.length === 0) return;

    const settings = ProbeService.readSettings();
    const results = new Map<string, ProbeResult>();
    for (const r of ProbeService.allResults()) results.set(`${r.server_id}:${r.country}`, r);

    const select = db.prepare('SELECT * FROM bridge_state WHERE server_id = ? AND country = ?');
    const upsert = db.prepare(`
      INSERT INTO bridge_state (server_id, country, active, fail_streak, ok_streak, reason, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(server_id, country) DO UPDATE SET active = excluded.active, fail_streak = excluded.fail_streak,
        ok_streak = excluded.ok_streak, reason = excluded.reason, changed_at = excluded.changed_at
    `);
    transaction(() => {
      for (const pair of pairs) {
        // Нода не отвечает панели — мост тут не поможет, состояние не меняется
        if (pair.status !== 'online') continue;
        const previous = select.get(pair.server_id, pair.country) as unknown as BridgeStateRow | undefined;
        const state = nextBridgeState(previous, {
          now,
          fromProbe,
          countryProbed: settings.enabled && settings.countries.includes(pair.country),
          probe: results.get(`${pair.server_id}:${pair.country}`),
          passive: this.passiveSuspect(pair.server_id, pair.country, now),
        });
        upsert.run(pair.server_id, pair.country, state.active, state.fail_streak, state.ok_streak, state.reason, state.changed_at);
      }
    });
  }

  /** После проверки из стран: сквозная проверка мостов и пересчёт состояния */
  static async afterProbeRun(): Promise<void> {
    await this.checkLinks();
    this.evaluate(true);
  }

  /**
   * Мосты для подписки пользователя из страны country: нода → адрес моста. Мост берётся, если он в стране пользователя,
   * работает, пересылка не провалила проверку и для ноды включён режим always или auto с активным состоянием.
   */
  static routesFor(country: string | null): Map<number, BridgeRoute> {
    const routes = new Map<number, BridgeRoute>();
    if (!country || !COUNTRY.test(country)) return routes;
    const rows = db.prepare(`
      SELECT l.server_id, l.listen_port, l.mode, b.id AS bridge_id, b.name AS bridge_name, b.host
      FROM bridge_links l
      JOIN bridges b ON b.id = l.bridge_id
      LEFT JOIN bridge_state st ON st.server_id = l.server_id AND st.country = b.country
      WHERE b.country = ? AND b.status = 'online' AND COALESCE(l.check_ok, 1) = 1
        AND l.cascade_pending = 0 AND (l.cascade_port IS NULL OR b.needs_apply = 0)
        AND (l.mode IN ('main', 'always') OR (l.mode = 'auto' AND st.active = 1))
      ORDER BY b.id
    `).all(country) as unknown as BridgeRouteProjection[];
    for (const r of rows) {
      if (!routes.has(r.server_id)) {
        routes.set(r.server_id, {
          bridge_id: r.bridge_id, bridge_name: r.bridge_name, host: r.host, port: r.listen_port, keepDirect: r.mode === 'main',
        });
      }
    }
    return routes;
  }
}
