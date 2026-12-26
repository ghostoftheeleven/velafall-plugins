import { AwgService } from '../../../services/awg.service.js';
import type { AuthenticatedRequest } from '../../../middleware/auth.middleware.js';
import { cancelQueuedSync, listSyncJobs, enqueueSync } from '../../../services/sync-jobs.js';
import { CdnService } from '../../../services/cdn.service.js';
import { Router } from 'express';
import { configureWorker } from '../../../services/agent-tasks.js';
import { db, transaction } from '../../../db/index.js';
import { ProvisionService } from '../../../services/provision.service.js';
import { PluginRuntime } from '../../../services/plugin-runtime.service.js';
import { encryptSecret } from '../../../services/secrets.service.js';
import { asyncHandler, HttpError, parseId } from '../../../utils/http.js';
import { isValidHost } from '../../../utils/net.js';
import { EventService } from '../../../services/event.service.js';
import { BridgeService } from '../../../services/bridge.service.js';
import { parseExtraPorts } from '../../../services/extra-ports.service.js';
import { DEFAULT_VLESS_PORT, NODE_PROTOCOLS, NodeProtocol, nodeProtocol } from '../../../utils/vless-params.js';
import { getServerOr404, getLocalServerOr404, validateName, validateSshUser, validateKey, validatePort } from '../../../routes/server-data.js';
import { selectServerWithCounts, serializeServer, insertServer, validateNodePort, validateSubnet, applyOrRollback, assertEndpointFree, type SqlValue } from './server-store.js';
import { awgServerRoutes, initializeAwg, updateAwgParameters, ensureNoAwgParams, randomizeAwg } from '../../amneziawg/routes/servers.js';
import { vlessServerRoutes, initializeVless, updateVlessParameters, randomizeVless } from '../../vless-reality/routes/servers.js';

export const vpnServerRoutes = Router();

vpnServerRoutes.use(awgServerRoutes);
vpnServerRoutes.use(vlessServerRoutes);

export async function syncSelectedServers(serverIds: number[]) {
  const results: { server_id: number; ok: boolean; error?: string }[] = [];
  for (const id of serverIds) {
    const row = db.prepare('SELECT id, status FROM servers WHERE id = ?').get(id) as { id: number; status: string } | undefined;
    if (!row) {
      results.push({ server_id: id, ok: false, error: 'Сервер не найден' });
      continue;
    }
    if (row.status === 'uninstalled') {
      results.push({ server_id: id, ok: false, error: 'VPN не установлен на сервере' });
      continue;
    }
    try {
      const result = await ProvisionService.requestSync(id);
      results.push({ server_id: id, ok: result.success, error: result.error });
    } catch (err) {
      results.push({ server_id: id, ok: false, error: err instanceof Error ? err.message : 'Ошибка синхронизации' });
    }
  }
  return { success: results.every((r) => r.ok), action: 'sync', results };
}

vpnServerRoutes.get('/operations', (_req, res) => res.json(listSyncJobs()));
vpnServerRoutes.post('/operations/:id/cancel', (req: AuthenticatedRequest, res) => {
  if (req.user?.role !== 'admin' || req.apiKey) throw new HttpError(403, 'Только для администратора');
  res.json(cancelQueuedSync(parseId(String(req.params.id))));
});
vpnServerRoutes.post('/operations', (req: AuthenticatedRequest, res) => {
  const ids: unknown = req.body?.server_ids;
  if (!Array.isArray(ids) || !ids.length || ids.length > 1000) {
    throw new HttpError(400, 'Выберите от 1 до 1000 нод');
  }
  const unique = [...new Set(ids.map(id => parseId(String(id))))];
  res.status(202).json({ id: enqueueSync(unique, req.user!.username) });
});

// POST create server
vpnServerRoutes.post('/', (req: AuthenticatedRequest, res) => {
  const body = req.body ?? {};
  const name = validateName(body.name);
  if (!isValidHost(body.host)) throw new HttpError(400, 'Укажите корректный IP-адрес или домен сервера');
  const host = String(body.host).trim();
  const sshPort = validatePort(body.ssh_port ?? 22, 'SSH-порт');
  const sshUser = validateSshUser(body.ssh_user ?? 'root');
  const protocol = body.protocol === undefined ? 'awg' : body.protocol;
  if (!NODE_PROTOCOLS.includes(protocol)) throw new HttpError(400, 'Неизвестный протокол ноды');
  const awgPort = validateNodePort(body.awg_port ?? (protocol === 'vless' ? DEFAULT_VLESS_PORT : 51820), protocol);
  const subnet = protocol === 'vless' ? '' : validateSubnet(body.subnet ?? '10.8.0.1/24');
  const sshKey = body.ssh_key ? validateKey(body.ssh_key) : null;
  const sshPassword = typeof body.ssh_password === 'string' && body.ssh_password ? body.ssh_password : null;
  const viaAgent = body.agent_host_id !== undefined;
  if (viaAgent) {
    if (!req.secure || req.apiKey || req.user?.role !== 'admin') throw new HttpError(403, 'Требуется сеанс администратора по HTTPS');
    if (!Number.isSafeInteger(body.agent_host_id) || typeof body.agent_plugin_id !== 'string' || sshKey || sshPassword) {
      throw new HttpError(400, 'Выберите агента и плагин без передачи данных SSH');
    }
  }
  if (!viaAgent && !sshKey && !sshPassword) throw new HttpError(400, 'Укажите SSH-пароль или приватный ключ');
  assertEndpointFree(host, awgPort, protocol);

  const id = transaction(() => {
    const created = insertServer({ name, host, sshPort, sshUser, sshPassword, sshKey, awgPort, subnet, protocol });
    if (viaAgent) {
      if (!db.prepare('SELECT 1 FROM hosts WHERE id=? AND revoked_at IS NULL').get(body.agent_host_id)) {
        throw new HttpError(404, 'Агент не найден');
      }
      db.prepare('UPDATE servers SET host_id=? WHERE id=?').run(body.agent_host_id, created);
      configureWorker(body.agent_host_id, created, body.agent_plugin_id, true);
    }
    return created;
  });
  EventService.log('info', 'server.created', `Добавлена нода «${name}»`, { kind: 'server', id });
  res.status(201).json(serializeServer(selectServerWithCounts(id)));
});

// PUT update server
vpnServerRoutes.put('/:id', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  // Пока идёт установка, строка сервера уже прочитана установщиком: смена порта дала бы deployed_port,
  // не совпадающий с реальным пробросом Docker, и VPN пропал бы у клиентов до переустановки
  if (ProvisionService.isInstalling(id)) throw new HttpError(409, 'Дождитесь окончания установки');
  const server = getLocalServerOr404(id);
  const body = req.body ?? {};
  const updates: Record<string, unknown> = {};
  let protocol = nodeProtocol(server);
  if (body.protocol !== undefined && body.protocol !== protocol) {
    if (server.agent_plugin_id) throw new HttpError(409, 'Сначала отключите текущий исполнитель плагина');
    const clientCount = (db.prepare('SELECT COUNT(*) as c FROM clients WHERE server_id = ?').get(id) as { c: number }).c;
    if (server.status !== 'uninstalled' || clientCount > 0 || !NODE_PROTOCOLS.includes(body.protocol)) {
      throw new HttpError(400, 'Нельзя изменить протокол ноды');
    }
    protocol = body.protocol as NodeProtocol;
    updates.protocol = protocol;
    // Старые схемы хранят эту пару для всех записей, включая VLESS.
    const kp = AwgService.generateKeyPair();
    updates.server_public_key = kp.publicKey;
    updates.server_private_key = kp.privateKey;
    if (protocol === 'vless') initializeVless(body, updates);
    else initializeAwg(body, updates);
  }
  if (protocol === 'vless') {
    // Подсеть у VLESS не используется: форма может прислать прежнее (пустое) значение — его просто не трогаем
    if (body.subnet !== undefined && body.subnet !== '' && body.subnet !== server.subnet) {
      throw new HttpError(400, 'Параметры AmneziaWG недоступны для VLESS');
    }
    delete body.subnet;
    ensureNoAwgParams(body);
  }

  if (body.name !== undefined) updates.name = validateName(body.name);
  if (body.host !== undefined) {
    if (!isValidHost(body.host)) throw new HttpError(400, 'Укажите корректный IP-адрес или домен сервера');
    updates.host = String(body.host).trim();
    if (updates.host !== server.host) {
      BridgeService.requireNoCascade('server_id', id);
      updates.host_key = null;
    }
  }
  if (body.ssh_port !== undefined) updates.ssh_port = validatePort(body.ssh_port, 'SSH-порт');
  if (body.ssh_user !== undefined) updates.ssh_user = validateSshUser(body.ssh_user);

  // Аутентификация: auth_type переключает способ, старый секрет очищается
  if (body.auth_type === 'password') {
    if (!body.ssh_password) throw new HttpError(400, 'Укажите SSH-пароль');
    updates.ssh_password = encryptSecret(String(body.ssh_password));
    updates.ssh_key = null;
  } else if (body.auth_type === 'key') {
    updates.ssh_key = encryptSecret(validateKey(body.ssh_key));
    updates.ssh_password = null;
  }
  if (body.reset_host_key === true) updates.host_key = null;

  let interfaceChanged = false;
  if (body.awg_port !== undefined) {
    updates.awg_port = validateNodePort(body.awg_port, protocol);
    if (parseExtraPorts(server.extra_ports).includes(updates.awg_port as number)) {
      throw new HttpError(400, `Порт ${updates.awg_port} задан как запасной — сначала уберите его из запасных портов`);
    }
    interfaceChanged ||= updates.awg_port !== server.awg_port;
  }
  // Форма редактирования присылает подсеть всегда; у импортированных нод она бывает адресом сети (10.8.1.0/24),
  // который строгая проверка не пропускает, — проверяется только изменённая подсеть
  if (body.subnet !== undefined && String(body.subnet).trim() !== server.subnet) {
    updates.subnet = validateSubnet(body.subnet);
    const count = (db.prepare('SELECT COUNT(*) as c FROM clients WHERE server_id = ?').get(id) as { c: number }).c;
    if (count > 0) throw new HttpError(400, 'Нельзя изменить подсеть, пока на сервере есть клиенты');
    interfaceChanged = true;
  }

  const changed = protocol === 'vless'
    ? updateVlessParameters(server, body, updates)
    : updateAwgParameters(server, body, updates);
  interfaceChanged ||= changed.interfaceChanged;
  const { paramColumns } = changed;

  // Уже существующие дубли не мешают правке других полей — проверяется только смена адреса или порта
  if (updates.host !== undefined || updates.awg_port !== undefined) {
    const host = String(updates.host ?? server.host);
    const awgPort = Number(updates.awg_port ?? server.awg_port);
    if (host.toLowerCase() !== String(server.host).toLowerCase() || awgPort !== server.awg_port) assertEndpointFree(host, awgPort, protocol, id);
  }

  const keys = Object.keys(updates);
  if (interfaceChanged) ProvisionService.noteAppliedBaseline(server);
  if (keys.length > 0) {
    db.prepare(`UPDATE servers SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE id = ?`).run(
      ...(keys.map((k) => updates[k]) as any[]),
      id
    );
  }

  if (interfaceChanged && server.status !== 'uninstalled') {
    const interfaceKeys = Object.keys(updates).filter((k) => k === 'awg_port' || k === 'subnet' || k in paramColumns);
    const written = Object.fromEntries(interfaceKeys.map((k) => [k, updates[k] as SqlValue]));
    const previous = Object.fromEntries(interfaceKeys.map((k) => [k, (server as unknown as Record<string, SqlValue>)[k]]));
    const error = await applyOrRollback(id, previous, written);
    if (error) {
      return res.status(502).json({ success: false, error, server: serializeServer(selectServerWithCounts(id)) });
    }
  }

  EventService.log('info', 'server.updated', `Изменены настройки ноды «${updates.name ?? server.name}»`, { kind: 'server', id });
  if (interfaceChanged || updates.protocol !== undefined) {
    const audit = { silent:true, service:protocol, port:Number(updates.awg_port ?? server.awg_port) || null };
    EventService.log('info','vpn.config.updated',`Изменены параметры VPN на ноде №${id}`,{kind:'server',id},audit);
  }
  res.json(serializeServer(selectServerWithCounts(id)));
}));

// DELETE server (?teardown=1 — остановить и удалить контейнер на ноде; ?force=1 — удалить из панели даже при ошибке)
vpnServerRoutes.delete('/:id', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  getLocalServerOr404(id);
  if (ProvisionService.isInstalling(id)) throw new HttpError(409, 'Дождитесь окончания установки');
  BridgeService.requireNoCascade('server_id', id);

  const server = getLocalServerOr404(id);
  if (ProvisionService.isInstalling(id)) throw new HttpError(409, 'Дождитесь окончания установки');

  if (req.query.teardown === '1') {
    try {
      await PluginRuntime.runNodeTeardowns(server);
    } catch (err) {
      if (req.query.force !== '1') throw err;
    }
    if (server.status !== 'uninstalled') {
      const result = await ProvisionService.teardown(id);
      if (!result.success && req.query.force !== '1') {
        throw new HttpError(
          502,
          `Не удалось остановить AmneziaWG на ноде: ${result.error}. VPN на сервере продолжит работать — удалите принудительно или остановите контейнер вручную.`
        );
      }
    }
  }

  BridgeService.requireNoCascade('server_id', id);
  db.prepare('DELETE FROM servers WHERE id = ?').run(id);
  await CdnService.forget(server);
  EventService.log('info', 'server.deleted', `Удалена нода «${server.name}»`, { kind: 'server', id });
  res.json({ success: true, message: 'Сервер удален из панели' });
}));

// POST randomize AWG parameters (and apply them on the node)
vpnServerRoutes.post('/:id/randomize-params', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  const server = getLocalServerOr404(id);

  const columns = nodeProtocol(server) === 'vless' ? randomizeVless(server) : randomizeAwg(server);
  ProvisionService.noteAppliedBaseline(server);
  db.prepare(`UPDATE servers SET ${Object.keys(columns).map((k) => `${k} = ?`).join(', ')} WHERE id = ?`).run(
    ...(Object.values(columns) as any[]),
    id
  );

  if (server.status !== 'uninstalled') {
    const previous = Object.fromEntries(Object.keys(columns).map((k) => [k, (server as unknown as Record<string, SqlValue>)[k]]));
    const error = await applyOrRollback(id, previous, columns);
    if (error) {
      return res.status(502).json({ success: false, error, server: serializeServer(selectServerWithCounts(id)) });
    }
  }

  res.json(serializeServer(selectServerWithCounts(id)));
}));

// POST sync peers to server
vpnServerRoutes.post('/:id/sync', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  getServerOr404(id);
  const result = await ProvisionService.syncPeers(id);
  res.status(result.success ? 200 : 502).json(result);
}));

// POST apply interface parameters (restart AmneziaWG on the node)
vpnServerRoutes.post('/:id/apply', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  getLocalServerOr404(id);
  const result = await ProvisionService.requestApply(id);
  res.status(result.success ? 200 : 502).json(result);
}));
