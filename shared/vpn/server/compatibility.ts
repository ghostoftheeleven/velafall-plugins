import { paramsFromRow } from '../../utils/awg-params.js';
import { buildClashDirectRules } from '../../services/direct-routing.service.js';
import { XrayService } from '../../services/xray.service.js';
import { parseExtraPorts } from '../../utils/extra-ports.js';
import { nodeProtocol } from '../../utils/vless-params.js';
import { db } from '../../db/index.js';
import type { ServerRow } from '../../db/types.js';
import type { UsedServerPort } from '../../services/plugin-runtime.service.js';
import { HttpError } from '../../utils/http.js';

// Existing SDK versions expect these synchronous methods before runtime registration.
export function compatibilityHelpers() {
  return {
    nodeTable: 'vpn_nodes',
    paramsFromRow,
    buildClashDirectRules,
    buildSingboxOutbound: XrayService.buildSingboxOutbound.bind(XrayService),
    buildMihomoProxy: XrayService.buildMihomoProxy.bind(XrayService),
  };
}

export function extensionPorts(server: ServerRow): UsedServerPort[] {
  const ports: UsedServerPort[] = [];
  if (server.status !== 'uninstalled') {
    const isVless = nodeProtocol(server) === 'vless';
    ports.push({ port: server.awg_port, protocol: isVless ? 'tcp' : 'udp', owner: isVless ? 'VLESS' : 'AmneziaWG' });
  }
  for (const port of parseExtraPorts(server.extra_ports)) {
    ports.push({ port, protocol: 'udp', owner: 'запасной порт подписчиков' });
  }
  if (server.cdn_enabled && server.cdn_port) {
    ports.push({ port: server.cdn_port, protocol: 'tcp', owner: 'CDN' });
  }
  return ports;
}

// A pinned legacy provider may be missing or unable to register its runtime blocker.
export function assertExtensionRemovable(id: string, namesOf: (rows: {name: string}[]) => string) {
  if (id === 'amneziawg' || id === 'vless-reality') {
    const rows = id === 'amneziawg'
      ? db
        .prepare("SELECT name FROM vpn_nodes WHERE (protocol IS NULL OR protocol = 'awg') AND (status != 'uninstalled' OR EXISTS (SELECT 1 FROM clients WHERE server_id=vpn_nodes.id)) ORDER BY id LIMIT 5")
        .all() as unknown as { name: string }[]
      : db
        .prepare("SELECT name FROM vpn_nodes WHERE protocol = 'vless' AND (status != 'uninstalled' OR EXISTS (SELECT 1 FROM clients WHERE server_id=vpn_nodes.id)) ORDER BY id LIMIT 5")
        .all() as unknown as { name: string }[];
    if (rows.length > 0) {
      const label = id === 'amneziawg' ? 'Сначала удалите ноды AmneziaWG' : 'Сначала удалите ноды VLESS';
      throw new HttpError(409, `${label}: ${namesOf(rows)}`);
    }
  }
}
