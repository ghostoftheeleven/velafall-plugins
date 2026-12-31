import { Router } from 'express';
import { db, transaction } from '../../../db/index.js';
import type { ServerRow } from '../../../db/types.js';
import { AwgService, AwgParams } from '../../../services/awg.service.js';
import { ProvisionService, PANEL_CONTAINER, PANEL_CONF } from '../../../services/provision.service.js';
import { asyncHandler, HttpError, parseId } from '../../../utils/http.js';
import { isValidHost, isValidPort } from '../../../utils/net.js';
import { LATEST_AWG_VERSION, paramsFromRow, paramsToColumns } from '../../../utils/awg-params.js';
import { generateSignature, normalizeSignatureDomain, SIGNATURE_PRESETS, SignaturePreset } from '../../../utils/awg-signatures.js';
import { AmneziaKeyError, decodeAmneziaKey, splitAmneziaKeys } from '../../../utils/amnezia-key.js';
import { EventService } from '../../../services/event.service.js';
import { ExtraPortsService, validateExtraPorts } from '../../../services/extra-ports.service.js';
import { nodeProtocol } from '../../../utils/vless-params.js';
import { getLocalServerOr404, validateName, validateSshUser } from '../../../routes/server-data.js';
import { selectServerWithCounts, serializeServer, insertServer, validateNodePort, validateSubnet, sameValue, type SqlValue } from '../../vpn/routes/server-store.js';

/** Параметры обфускации, редактируемые через PUT (версия протокола меняется отдельным действием) */
const INT_PARAM_KEYS = ['jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4'] as const;
const TEXT_PARAM_KEYS = ['h1', 'h2', 'h3', 'h4', 'i1', 'i2', 'i3', 'i4', 'i5', 'header_protection_key'] as const;
/** I1–I5 есть только в конфигурации клиента (renderAwgLines): их смена не требует перезапуска AmneziaWG на ноде */
const CLIENT_ONLY_PARAM_KEYS: ReadonlySet<string> = new Set(['i1', 'i2', 'i3', 'i4', 'i5']);

export function ensureNoAwgParams(body: Record<string, unknown>) {
  if ([...INT_PARAM_KEYS, ...TEXT_PARAM_KEYS, 'awg_version', 'extra_params'].some((key) => body[key] !== undefined)) {
    throw new HttpError(400, 'Параметры AmneziaWG недоступны для VLESS');
  }
}

export function updateAwgParameters(server: ServerRow, body: Record<string, unknown>, updates: Record<string, unknown>) {
  let interfaceChanged = false;
  const current = paramsFromRow(server);
  const params: AwgParams = { ...current };
  const before = paramsToColumns(current);
  let paramsTouched = false;
  for (const key of INT_PARAM_KEYS) {
    if (body[key] !== undefined) {
      const value = body[key] === null || body[key] === '' ? null : Number(body[key]);
      (params as any)[key] = key === 's3' || key === 's4' ? value : Number(value);
      paramsTouched = true;
    }
  }
  for (const key of TEXT_PARAM_KEYS) {
    if (body[key] !== undefined) {
      const value = body[key] === null ? '' : String(body[key]).trim();
      (params as any)[key] = key.startsWith('h') && key.length === 2 ? value : value || null;
      paramsTouched = true;
    }
  }
  if (paramsTouched) {
    const error = AwgService.validateParams(params);
    if (error) throw new HttpError(400, error);
    const after = paramsToColumns(params);
    for (const [key, value] of Object.entries(after)) {
      if (value !== before[key]) {
        updates[key] = value;
        if (!CLIENT_ONLY_PARAM_KEYS.has(key)) interfaceChanged = true;
      }
    }
  }
  return { interfaceChanged, paramColumns: before };
}

export function initializeAwg(body: Record<string, unknown>, updates: Record<string, unknown>) {
  const ap = AwgService.generateRandomParams();
  updates.preshared_key = AwgService.generatePresharedKey();
  updates.subnet = validateSubnet(body.subnet ?? '10.8.0.1/24');
  updates.awg_port = validateNodePort(body.awg_port ?? 51820, 'awg');
  updates.container_name = PANEL_CONTAINER;
  updates.conf_path = PANEL_CONF;
  updates.iface = 'awg0';
  updates.awg_tool = 'awg';
  updates.managed_by = 'demension';
  Object.assign(updates, paramsToColumns(ap));
}

export function randomizeAwg(server: ServerRow) {
  const current = paramsFromRow(server);
  return paramsToColumns({
    ...AwgService.generateRandomParams(current.awg_version),
    i1: current.i1, i2: current.i2, i3: current.i3, i4: current.i4, i5: current.i5,
    extra_params: current.extra_params,
  });
}

export const awgServerRoutes = Router();

// POST /awg-signature — готовый сигнатурный пакет I1 по пресету (docs/awg-protocol.md); ничего не сохраняет
awgServerRoutes.post('/awg-signature', (req, res) => {
  const preset = req.body?.preset as SignaturePreset;
  if (!SIGNATURE_PRESETS.includes(preset)) throw new HttpError(400, 'Неизвестный пресет сигнатурного пакета');
  const domain = normalizeSignatureDomain(req.body?.domain);
  if (preset !== 'stun' && !domain) throw new HttpError(400, 'Укажите домен, под обращение к которому маскируется пакет (например, example.com)');
  res.json({ preset, i1: generateSignature(preset, domain) });
});

const MAX_IMPORT_KEYS = 50;

/**
 * POST /import-amnezia { keys: "vpn://… vpn://…" } — перенос серверов из AmneziaVPN по ключам «полного доступа».
 * Для каждого ключа: SSH-доступ из ключа → новый сервер → сканирование → подключение работающего
 * AmneziaWG без переустановки (ключи, параметры, клиенты). Если AmneziaWG не найден, сервер остаётся
 * неустановленным, и его можно установить из панели.
 */
awgServerRoutes.post('/import-amnezia', asyncHandler(async (req, res) => {
  if (req.body?.protocol === 'vless') throw new HttpError(400, 'Недоступно для VLESS');
  const keys = splitAmneziaKeys(String(req.body?.keys ?? ''));
  if (keys.length === 0) throw new HttpError(400, 'Вставьте один или несколько ключей AmneziaVPN (vpn://…)');
  if (keys.length > MAX_IMPORT_KEYS) throw new HttpError(400, `Не больше ${MAX_IMPORT_KEYS} ключей за раз`);

  const results: any[] = [];
  for (const [index, key] of keys.entries()) {
    const label = `Ключ ${index + 1}`;
    let access;
    try {
      access = decodeAmneziaKey(key);
    } catch (err: any) {
      results.push({ key: label, status: 'invalid', message: err instanceof AmneziaKeyError ? err.message : 'Не удалось прочитать ключ' });
      continue;
    }

    // Имя сервера не длиннее 64 символов, а доменное имя в ключе может быть до 253
    const name = (access.description || access.host).slice(0, 64);
    if (!isValidHost(access.host) || !isValidPort(access.port)) {
      results.push({ key: label, name, status: 'invalid', message: 'В ключе некорректный адрес или SSH-порт сервера' });
      continue;
    }
    const existing = db.prepare('SELECT id FROM vpn_nodes WHERE host = ? AND remote_panel_id IS NULL').get(access.host) as any;
    if (existing) {
      results.push({ key: label, name, status: 'exists', serverId: existing.id, message: 'Сервер с этим адресом уже есть в панели' });
      continue;
    }

    let sshUser: string;
    try {
      sshUser = validateSshUser(access.username);
    } catch {
      results.push({ key: label, name, status: 'invalid', message: 'В ключе некорректное имя SSH-пользователя' });
      continue;
    }

    const id = insertServer({
      name: validateName(name),
      host: access.host,
      sshPort: access.port,
      sshUser,
      sshPassword: access.password,
      sshKey: access.privateKey,
      awgPort: 51820,
      subnet: '10.8.0.1/24',
    });

    try {
      const scan = await ProvisionService.scanAndAdopt(id);
      results.push({
        key: label,
        name,
        serverId: id,
        status: scan.found ? 'adopted' : 'needs_install',
        message: scan.found
          ? scan.message
          : `${scan.message}.${access.containers.length ? ` Протоколы в AmneziaVPN: ${access.containers.join(', ')}.` : ''}`,
        importedPeers: scan.adopted?.importedPeers ?? 0,
      });
    } catch (err: any) {
      db.prepare("UPDATE vpn_nodes SET last_error = ? WHERE id = ?").run(err.message, id);
      results.push({ key: label, name, serverId: id, status: 'ssh_error', message: `Сервер добавлен, но подключиться по SSH не удалось: ${err.message}` });
    }
  }

  res.json({ results });
}));

/**
 * PUT /:id/extra-ports { ports: [443, 53] } — запасные UDP-порты ноды AmneziaWG (docs/node-management.md#extra-ports).
 * На установленной ноде правила применяются сразу; при неудаче список возвращается к прежнему (502), как у порта и
 * параметров: подписка не должна раздавать то, чего нет на ноде.
 */
awgServerRoutes.put('/:id/extra-ports', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  const server = getLocalServerOr404(id);
  if (nodeProtocol(server) !== 'awg') throw new HttpError(400, 'Запасные порты доступны только для нод AmneziaWG');
  const ports = validateExtraPorts(req.body?.ports, server);
  const previous = server.extra_ports;

  db.prepare('UPDATE vpn_nodes SET extra_ports = ?, extra_ports_error = NULL WHERE id = ?').run(ports.length ? JSON.stringify(ports) : null, id);
  if (server.status !== 'uninstalled' && server.status !== 'installing') {
    const result = await ExtraPortsService.apply(id);
    if (!result.success) {
      db.prepare('UPDATE vpn_nodes SET extra_ports = ? WHERE id = ?').run(previous, id);
      return res.status(502).json({ success: false, error: result.error, server: serializeServer(selectServerWithCounts(id)) });
    }
  }
  EventService.log('info', 'server.updated', `Изменены запасные порты ноды «${server.name}»: ${ports.join(', ') || 'нет'}`, { kind: 'server', id });
  res.json(serializeServer(selectServerWithCounts(id)));
}));

// POST scan — поиск уже установленного AmneziaWG (контейнера панели или приложения Amnezia) и подключение без установки
awgServerRoutes.post('/:id/scan', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (nodeProtocol(getLocalServerOr404(id)) === 'vless') throw new HttpError(400, 'Недоступно для VLESS');
  if (ProvisionService.isInstalling(id)) throw new HttpError(409, 'Дождитесь окончания установки');
  try {
    const result = await ProvisionService.scanAndAdopt(id);
    res.json({ ...result, server: serializeServer(selectServerWithCounts(id)) });
  } catch (err: any) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(502, err.message);
  }
}));

// POST upgrade-protocol — переход на актуальную версию AmneziaWG: новые параметры и переустановка с latest-образом
awgServerRoutes.post('/:id/upgrade-protocol', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  const server = getLocalServerOr404(id);
  if (nodeProtocol(server) === 'vless') throw new HttpError(400, 'Недоступно для VLESS');
  if (server.status !== 'uninstalled' && (server.needs_apply || server.needs_sync)) {
    throw new HttpError(409, 'Сначала примените или завершите ожидающие изменения на ноде перед обновлением версии протокола');
  }
  const current = paramsFromRow(server);
  if (current.awg_version === LATEST_AWG_VERSION) throw new HttpError(400, 'Сервер уже использует актуальную версию протокола');

  const params: AwgParams = {
    ...AwgService.generateRandomParams(LATEST_AWG_VERSION),
    i1: current.i1, i2: current.i2, i3: current.i3, i4: current.i4, i5: current.i5,
    extra_params: current.extra_params,
  };
  const columns = paramsToColumns(params);
  ProvisionService.noteAppliedBaseline(server);
  db.prepare(`UPDATE vpn_nodes SET ${Object.keys(columns).map((k) => `${k} = ?`).join(', ')} WHERE id = ?`).run(
    ...(Object.values(columns) as any[]),
    id
  );

  if (server.status === 'uninstalled') {
    return res.json({ success: true, server: serializeServer(selectServerWithCounts(id)) });
  }
  const result = await ProvisionService.requestReinstall(id);
  if (!result.success) {
    // Нода осталась на параметрах, которые там реально работали. Для upgrade это база последнего успешного
    // применения (applied_baseline), а не просто значения текущего HTTP-запроса (инвариант 28).
    const keys = Object.keys(columns);
    const previous = paramsToColumns(current);
    const baseline = ProvisionService.appliedBaselineOf(id);
    const restore = (k: string): SqlValue => (baseline && k in baseline ? baseline[k] : previous[k]) ?? null;
    const restoreVersion = restore('awg_version') ?? current.awg_version;
    const rolledBack = transaction(() => {
      const row = db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(id) as ServerRow | undefined;
      if (!row) return false;
      const rowValues = row as unknown as Record<string, SqlValue>;
      // CAS: если параллельный запрос уже перезаписал параметры upgrade, чужую правку откатывать нельзя
      if (keys.some((k) => !sameValue(rowValues[k], columns[k]))) return false;
      db.prepare(`UPDATE vpn_nodes SET ${keys.map((k) => `${k} = ?`).join(', ')}, needs_apply = 1 WHERE id = ?`).run(
        ...keys.map(restore),
        id
      );
      return true;
    });
    result.error = rolledBack
      ? `${result.error}. Параметры возвращены к прежним (AmneziaWG ${restoreVersion}.x) и будут применены на ноде повторно.`
      : `${result.error}. Параметры уже изменены параллельным запросом — автоматический откат пропущен.`;
  }
  res.status(result.success ? 200 : 502).json({ ...result, server: serializeServer(selectServerWithCounts(id)) });
}));
