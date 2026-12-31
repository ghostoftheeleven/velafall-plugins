import net from 'node:net';
import { db, transaction } from '../../../db/index.js';
import type { BridgeLinkRow, BridgeRow, ServerRow } from '../../../db/types.js';
import { panelPort } from '../../../services/bridge-rules.js';
import { stubPortCandidates } from '../../../services/stub.service.js';
import { HttpError } from '../../../utils/http.js';

/** main сохраняет прямой адрес как запасной, always оставляет только мост, auto зависит от проверки, off отключает мост. */
export type LinkMode = BridgeLinkRow['mode'];
export const DEFAULT_LINK_MODE: LinkMode = 'main';
const LINK_MODES: readonly LinkMode[] = ['main', 'auto', 'always', 'off'];
type LinkServer = Pick<ServerRow, 'id' | 'host' | 'awg_port'>;

/** Повторная нода меняет режим, сохраняя исходное место в очереди на порт. */
function requestedLinks(links: unknown): Map<number, LinkMode> {
  if (!Array.isArray(links)) throw new HttpError(400, 'links должен быть массивом');
  const wanted = new Map<number, LinkMode>();
  for (const item of links as unknown[]) {
    const input = item && typeof item === 'object' ? item as Record<string, unknown> : {};
    const serverId = Number(input.server_id);
    const mode = (input.mode ?? DEFAULT_LINK_MODE) as LinkMode;
    if (!Number.isInteger(serverId) || serverId <= 0) throw new HttpError(400, 'Некорректный идентификатор ноды');
    if (!LINK_MODES.includes(mode)) throw new HttpError(400, 'Режим моста: main, auto, always или off');
    wanted.set(serverId, mode);
  }
  return wanted;
}

/** Сохраняет новые привязки и возвращает снимок для отката, если мост отклонит правила. */
export function replaceBridgeLinks(bridge: BridgeRow, links: unknown): BridgeLinkRow[] {
  const wanted = requestedLinks(links);
  const previous = db.prepare('SELECT * FROM bridge_links WHERE bridge_id = ?').all(bridge.id) as unknown as BridgeLinkRow[];
  // Сохраняем порты прежних привязок независимо от их места в запросе.
  const existing = new Set<number>();
  const used = new Set([bridge.ssh_port]);
  if (bridge.panel_forward) used.add(panelPort());
  for (const link of previous) {
    if (wanted.has(link.server_id)) {
      existing.add(link.server_id);
      used.add(link.listen_port);
    } else if (link.cascade_port !== null) {
      throw new HttpError(409, 'Перед отвязкой ноды отключите её каскад XHTTP');
    }
  }

  transaction(() => {
    if (!wanted.size) {
      db.prepare('DELETE FROM bridge_links WHERE bridge_id = ?').run(bridge.id);
      return;
    }

    const ids = [...wanted.keys()];
    const marks = ids.map(() => '?').join(',');
    const rows = db.prepare(`SELECT id, host, awg_port FROM vpn_nodes WHERE id IN (${marks})`).all(...ids) as unknown as LinkServer[];
    const byId = new Map(rows.map(row => [row.id, row]));
    // Проверяем весь запрос до первой записи и в исходном порядке, независимо от порядка строк SQLite.
    const nodes = Array.from(wanted, ([id, mode]) => {
      const node = byId.get(id);
      if (!node) throw new HttpError(404, `Нода #${id} не найдена`);
      if (net.isIPv6(node.host)) throw new HttpError(400, `Нода ${node.host}: мост поддерживает только IPv4-адреса и домены`);
      return { id, mode, preferred: node.awg_port };
    });

    db.prepare(`DELETE FROM bridge_links WHERE bridge_id = ? AND server_id NOT IN (${marks})`).run(bridge.id, ...ids);
    const update = db.prepare('UPDATE bridge_links SET mode = ? WHERE bridge_id = ? AND server_id = ?');
    const insert = db.prepare('INSERT INTO bridge_links (bridge_id, server_id, listen_port, mode) VALUES (?, ?, ?, ?)');
    for (const { id, mode, preferred } of nodes) {
      if (existing.has(id)) {
        update.run(mode, bridge.id, id);
      } else {
        const port = used.has(preferred) ? stubPortCandidates([...used], null, 1)[0] : preferred;
        insert.run(bridge.id, id, port, mode);
        used.add(port);
      }
    }
  });
  return previous;
}

/** За время применения правил ноду могли удалить. */
export function restoreBridgeLinks(id: number, previous: BridgeLinkRow[]): void {
  transaction(() => {
    db.prepare('DELETE FROM bridge_links WHERE bridge_id = ?').run(id);
    const insert = db.prepare(`
      INSERT INTO bridge_links (bridge_id, server_id, listen_port, mode, check_ok, checked_at, cascade_port, cascade_secret, cascade_pending)
      SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM vpn_nodes WHERE id = ?)
    `);
    for (const link of previous) {
      insert.run(id, link.server_id, link.listen_port, link.mode, link.check_ok, link.checked_at,
        link.cascade_port, link.cascade_secret, link.cascade_pending, link.server_id);
    }
  });
}
