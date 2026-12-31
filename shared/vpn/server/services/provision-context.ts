import { db } from '../../../db/index.js';
import type { ClientRow, ServerRow } from '../../../db/types.js';
import { getServerCredentials, type ServerCredentialsInput } from '../../../services/server-credentials.js';
import { HttpError } from '../../../utils/http.js';
import type { SshCredentials } from '../../../services/ssh.service.js';
import { baseline as awgColumns } from '../../amneziawg/services/baseline.js';
import { baseline as vlessColumns } from '../../vless-reality/services/baseline.js';

export const REMOTE_NODE_ERROR = 'Это нода партнёра: ею управляет панель владельца';

export type SqlValue = string | number | null;
type ServerClientRow = ClientRow & { subscriber_active: number };

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export const installing = new Set<number>();

/**
 * Колонки, которые меняет применение на ноде и которые откатывает applyOrRollback. Только они попадают в базу отката —
 * секреты (ssh_password, ключи сервера) в applied_baseline не нужны и не пишутся.
 */
const BASELINE_COLUMNS = [
  'awg_port', 'subnet',
  ...awgColumns, ...vlessColumns,
] as const;

/**
 * База отката — колонки порта/подсети/параметров, которые заведомо работают на ноде (последнее успешное применение
 * или состояние без needs_apply перед первой правкой). Хранится в БД (vpn_profiles.applied_baseline, JSON): в памяти она
 * терялась при перезапуске панели, и откат возвращал в БД значения, которых на ноде никогда не было (инвариант 28).
 */
export function saveBaseline(server: ServerRow): void {
  const snapshot: Record<string, SqlValue> = {};
  const row = server as unknown as Record<string, SqlValue>;
  for (const key of BASELINE_COLUMNS) snapshot[key] = row[key] ?? null;
  db.prepare('UPDATE vpn_nodes SET applied_baseline = ? WHERE id = ?').run(JSON.stringify(snapshot), server.id);
}

export function loadServer(serverId: number): ServerRow {
  const server = db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(serverId) as ServerRow | undefined;
  if (!server) throw new HttpError(404, `Сервер #${serverId} не найден`);
  return server;
}

/**
 * Сервер — нода партнёрской панели (без SSH-доступа)
 */
export function loadLocalServer(serverId: number): ServerRow {
  const server = loadServer(serverId);
  if (server.remote_panel_id) throw new HttpError(400, REMOTE_NODE_ERROR);
  return server;
}

export class ProvisionContext {
  static getCredentials(server: ServerCredentialsInput): SshCredentials {
    return getServerCredentials(server);
  }

  /**
   * Клиенты сервера с признаком активности подписчика (выключен/истёк/превышен лимит → 0)
   */
  static getServerClients(serverId: number): ServerClientRow[] {
    // Клиент партнёра активен, пока доступ включён, не приостановлен и нода не отозвана у партнёра
    return db.prepare(`
      SELECT c.*,
        CASE
          WHEN c.owner_blocked = 1 THEN 0
          WHEN c.partner_id IS NOT NULL THEN
            CASE WHEN p.enabled = 1 AND p.suspended = 0 AND pn.server_id IS NOT NULL THEN 1 ELSE 0 END
          WHEN c.subscriber_id IS NULL THEN 1
          WHEN sub.enabled = 1 AND sub.suspended = 0 THEN 1
          ELSE 0
        END AS subscriber_active
      FROM clients c
      LEFT JOIN subscribers sub ON sub.id = c.subscriber_id
      LEFT JOIN partners p ON p.id = c.partner_id
      LEFT JOIN partner_nodes pn ON pn.partner_id = c.partner_id AND pn.server_id = c.server_id
      WHERE c.server_id = ?
    `).all(serverId) as unknown as ServerClientRow[];
  }

}
