import { Router } from 'express';
import QRCode from 'qrcode';
import { db, transaction } from '../../../db/index.js';
import type { ClientRow, ServerRow } from '../../../db/types.js';
import { AwgService } from '../../../services/awg.service.js';
import { XrayService } from '../../../services/xray.service.js';
import { nodeProtocol } from '../../../utils/vless-params.js';
import { ProvisionService } from '../../../services/provision.service.js';
import { PartnerService } from '../../../services/partner.service.js';
import { EventService } from '../../../services/event.service.js';
import { asyncHandler, contentDisposition, HttpError, parseId } from '../../../utils/http.js';
import { isPendingIp, pendingIp } from '../../../services/federation-client.service.js';

export const clientsRouter = Router();

// Record only the object ID. A client may carry a private key, UUID or
// subscription token. Do not copy the request, config or user-supplied name.
function recordAccess(serverId: number, clientId: number, action: 'created' | 'enabled' | 'disabled' | 'deleted') {
  const verbs = { created: 'Создан', enabled: 'Включён', disabled: 'Отключён', deleted: 'Удалён' };
  const context = { silent: true, service: 'client#' + clientId };
  EventService.log('info', 'vpn.client.' + action, `${verbs[action]} VPN-клиент №${clientId} на ноде №${serverId}`,
    { kind: 'server', id: serverId }, context);
}

/**
 * Клиент без приватного ключа — ключ нужен только в конфиге/QR
 */
export function serializeClient(c: any) {
  if (!c) return c;
  const { client_private_key: _client_private_key, client_uuid: _client_uuid, rx_counter: _rx_counter, tx_counter: _tx_counter, ...rest } = c;
  return {
    ...rest,
    external: Boolean(c.external),
    owner_blocked: Boolean(c.owner_blocked),
    pending: isPendingIp(c.client_ip),
    client_ip: isPendingIp(c.client_ip) ? '' : c.client_ip,
  };
}

function getClientOr404(id: number): ClientRow {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(id) as ClientRow | undefined;
  if (!client) throw new HttpError(404, 'Клиент не найден');
  return client;
}

function validateClientName(name: unknown): string {
  if (typeof name !== 'string' || !name.trim()) throw new HttpError(400, 'Имя клиента обязательно');
  if (name.trim().length > 64) throw new HttpError(400, 'Имя клиента не длиннее 64 символов');
  return name.trim();
}

function syncIfInstalled(serverId: number): void {
  // Нода партнёра: изменения передаются панели владельца (status у неё может быть любым)
  const server = db.prepare('SELECT status FROM vpn_nodes WHERE id = ?').get(serverId) as { status: string } | undefined;
  if (server && server.status !== 'uninstalled') {
    ProvisionService.requestSync(serverId).catch((err) => console.error(`Ошибка синхронизации сервера #${serverId}:`, err));
  }
}

// GET all clients for server
clientsRouter.get('/servers/:serverId/clients', (req, res) => {
  const clients = db.prepare(`
    SELECT c.*, p.name AS partner_name FROM clients c
    LEFT JOIN partners p ON p.id = c.partner_id
    WHERE c.server_id = ?
    ORDER BY c.id DESC
  `).all(parseId(req.params.serverId));
  res.json(clients.map(serializeClient));
});

// POST create client for server
clientsRouter.post('/servers/:serverId/clients', asyncHandler(async (req, res) => {
  const serverId = parseId(req.params.serverId);
  const server = db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(serverId) as ServerRow | undefined;
  if (!server) throw new HttpError(404, 'Сервер не найден');

  const rawName = req.body?.name;
  const name = rawName === undefined || rawName === '' ? `client-${Date.now().toString().slice(-4)}` : validateClientName(rawName);

  const vless = nodeProtocol(server) === 'vless';
  const keyPair = vless ? { publicKey: '', privateKey: '' } : AwgService.generateKeyPair();
  const psk = vless ? null : AwgService.generatePresharedKey();
  const uuid = vless ? XrayService.generateUuid() : null;

  if (server.remote_panel_id && server.status === 'uninstalled') throw new HttpError(409, 'Нода партнёра сейчас недоступна');
  const newClient = transaction(() => {
    const clientIp = vless ? '' : server.remote_panel_id ? pendingIp() : AwgService.getNextClientIp(serverId, server.subnet);
    const result = db.prepare(`
      INSERT INTO clients (
        server_id, name, client_ip, client_public_key, client_private_key, preshared_key, client_uuid, enabled
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
    `).run(serverId, name, clientIp, keyPair.publicKey, keyPair.privateKey, psk, uuid);
    return db.prepare('SELECT * FROM clients WHERE id = ?').get(result.lastInsertRowid) as unknown as ClientRow;
  });

  recordAccess(serverId, newClient.id, 'created');
  if (server.remote_panel_id) {
    // Ждём, пока панель владельца выдаст IP, чтобы сразу показать конфиг и QR
    await ProvisionService.requestSync(serverId);
  } else {
    syncIfInstalled(serverId);
  }
  res.status(201).json(serializeClient(db.prepare('SELECT * FROM clients WHERE id = ?').get(newClient.id)));
}));

// PUT update client (toggle enable, change name)
clientsRouter.put('/clients/:id', (req, res) => {
  const id = parseId(req.params.id);
  const client = getClientOr404(id);
  const { name, enabled } = req.body ?? {};

  const newName = name === undefined ? client.name : validateClientName(name);

  if (client.partner_id) {
    const blocked = enabled === undefined ? client.owner_blocked : enabled ? 0 : 1;
    db.prepare('UPDATE clients SET name = ?, owner_blocked = ? WHERE id = ?').run(newName, blocked, id);
    if (blocked !== client.owner_blocked) {
      recordAccess(client.server_id, id, blocked ? 'disabled' : 'enabled');
      PartnerService.audit(client.partner_id, blocked ? 'owner_blocked' : 'owner_unblocked', client.name, null);
      syncIfInstalled(client.server_id);
    }
    return res.json(serializeClient(db.prepare('SELECT * FROM clients WHERE id = ?').get(id)));
  }

  const newEnabled = enabled === undefined ? client.enabled : enabled ? 1 : 0;
  db.prepare('UPDATE clients SET name = ?, enabled = ? WHERE id = ?').run(newName, newEnabled, id);
  if (newEnabled !== client.enabled) recordAccess(client.server_id, id, newEnabled ? 'enabled' : 'disabled');
  // На ноде партнёра имя видит и владелец, поэтому переименование тоже передаётся ему
  const remote = Boolean((db.prepare('SELECT remote_panel_id FROM vpn_nodes WHERE id = ?').get(client.server_id) as Pick<ServerRow, 'remote_panel_id'> | undefined)?.remote_panel_id);
  if (newEnabled !== client.enabled || (remote && newName !== client.name)) syncIfInstalled(client.server_id);

  res.json(serializeClient(db.prepare('SELECT * FROM clients WHERE id = ?').get(id)));
});

// DELETE client
clientsRouter.delete('/clients/:id', (req, res) => {
  const id = parseId(req.params.id);
  const client = getClientOr404(id);
  if (client.partner_id) {
    throw new HttpError(409, 'Клиента партнёра нельзя удалить — партнёр создаст его снова. Заблокируйте клиента или отзовите доступ партнёра.');
  }

  db.prepare('DELETE FROM clients WHERE id = ?').run(id);
  recordAccess(client.server_id, id, 'deleted');
  syncIfInstalled(client.server_id);

  res.json({ success: true, message: 'Клиент удален' });
});

function loadClientWithServer(id: number) {
  const client = getClientOr404(id);
  if (client.partner_id) {
    throw new HttpError(409, 'Клиент создан панелью партнёра — его конфигурация есть только у партнёра.');
  }
  if (isPendingIp(client.client_ip)) {
    throw new HttpError(409, 'Клиент ещё не создан на ноде партнёра — повторите через минуту.');
  }
  if (client.external) {
    throw new HttpError(409, 'Клиент импортирован из существующей установки — его приватный ключ панели неизвестен. Создайте нового клиента, чтобы получить конфигурацию.');
  }
  const server = db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(client.server_id) as ServerRow | undefined;
  if (!server) throw new HttpError(404, 'Сервер не найден');
  return { client, server };
}

function clientConfigText(server: ServerRow, client: ClientRow): string {
  return nodeProtocol(server) === 'vless'
    ? XrayService.buildVlessLink(server, client, client.name)
    : AwgService.generateClientConfig(server, client);
}

// GET client configuration file
clientsRouter.get('/clients/:id/config', (req, res) => {
  const { client, server } = loadClientWithServer(parseId(req.params.id));
  const configText = clientConfigText(server, client);
  const extension = nodeProtocol(server) === 'vless' ? 'txt' : 'conf';

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', contentDisposition('attachment', `${client.name}.${extension}`));
  res.setHeader('Cache-Control', 'no-store');
  res.send(configText);
});

// GET QR code as base64 Data URL (PNG)
clientsRouter.get('/clients/:id/qrcode', asyncHandler(async (req, res) => {
  const { client, server } = loadClientWithServer(parseId(req.params.id));
  const configText = clientConfigText(server, client);

  // Длинные сигнатурные пакеты I1–I5 могут не поместиться в QR-код: библиотека бросает исключение
  const dataUrl = await QRCode.toDataURL(configText, {
    errorCorrectionLevel: 'M',
    margin: 2,
    width: 380,
    color: {
      dark: '#000000',
      light: '#ffffff',
    },
  }).catch(() => {
    throw new HttpError(422, 'Конфигурация не помещается в QR-код: сократите сигнатурные пакеты I1–I5 ноды или скачайте файл конфигурации');
  });

  res.setHeader('Cache-Control', 'no-store');
  res.json({
    qrcode: dataUrl,
    config: configText,
    clientName: client.name,
  });
}));
