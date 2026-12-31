import { BridgeService } from '../../../services/bridge.service.js';
import { Router } from 'express';
import crypto from 'node:crypto';
import { db, transaction } from '../../../db/index.js';
import type { ServerRow, SubscriberRow } from '../../../db/types.js';
import { AwgService } from '../../../services/awg.service.js';
import { XrayService } from '../../../services/xray.service.js';
import { nodeProtocol } from '../../../utils/vless-params.js';
import { ProvisionService } from '../../../services/provision.service.js';
import { SubscriptionService } from '../../../services/subscription.service.js';
import { requireAuth, type AuthenticatedRequest } from '../../../middleware/auth.middleware.js';
import { asyncHandler, contentDisposition, HttpError, parseId } from '../../../utils/http.js';
import { pendingIp } from '../../../services/federation-client.service.js';
import { subscriberPeerName } from '../../../utils/names.js';
import { EventService } from '../../../services/event.service.js';

export const subscribersRouter = Router();

// All routes here require authentication
subscribersRouter.use(requireAuth);

function newToken(): string {
  return 'sub_' + crypto.randomBytes(16).toString('hex');
}

function validateName(name: unknown): string {
  if (typeof name !== 'string' || !name.trim()) throw new HttpError(400, 'Имя пользователя обязательно');
  if (name.trim().length > 64) throw new HttpError(400, 'Имя пользователя не длиннее 64 символов');
  return name.trim();
}

function validateServerIds(value: unknown): number[] {
  if (!Array.isArray(value)) throw new HttpError(400, 'server_ids должен быть массивом');
  const ids = value.map((v) => Number(v));
  if (ids.some((id) => !Number.isInteger(id) || id <= 0)) throw new HttpError(400, 'Некорректный идентификатор сервера');
  return [...new Set(ids)];
}

function validateTrafficLimit(value: unknown): number {
  const limit = Number(value);
  // Без верхней границы значения > 2^53 не точны в JS, а > 2^63-1 node:sqlite молча хранит как REAL —
  // пользователь получил бы не тот лимит, что ввёл. Практические лимиты далеки от 2^53 байт (8 ПиБ)
  if (!Number.isSafeInteger(limit) || limit < 0) {
    throw new HttpError(400, 'Лимит трафика должен быть целым неотрицательным числом байт не более 2^53-1');
  }
  return limit;
}

/** Страна пользователя: по ней подписка выбирает мост (docs/bridges.md); пусто — не задана */
function validateCountry(value: unknown): string | null {
  if (value === null || value === '') return null;
  const code = String(value).trim().toLowerCase();
  if (!/^[a-z]{2}$/.test(code)) throw new HttpError(400, 'Страна пользователя задаётся двухбуквенным кодом (например, ru)');
  return code;
}

function validateExpireAt(value: unknown): string | null {
  if (value === null || value === '') return null;
  const date = new Date(String(value));
  if (Number.isNaN(date.getTime())) throw new HttpError(400, 'Некорректная дата окончания подписки');
  return date.toISOString();
}

function validateGroupName(value: unknown): string | null {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value !== 'string') throw new HttpError(400, 'Группа пользователя должна быть строкой');
  const group = value.trim();
  if (!group) return null;
  if (group.length > 64) throw new HttpError(400, 'Группа пользователя не длиннее 64 символов');
  return group;
}

function validateTags(value: unknown): string {
  if (!Array.isArray(value)) throw new HttpError(400, 'Метки пользователя должны быть массивом строк');
  const tags: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string') throw new HttpError(400, 'Метки пользователя должны быть массивом строк');
    const tag = item.trim();
    if (!tag) continue;
    if (tag.length > 32) throw new HttpError(400, 'Метка пользователя не длиннее 32 символов');
    if (!tags.includes(tag)) tags.push(tag);
  }
  if (tags.length > 10) throw new HttpError(400, 'У пользователя не больше 10 меток');
  return JSON.stringify(tags);
}

function parseTags(value: string | null | undefined): string[] {
  if (!value) return [];
  try {
    const parsed = JSON.parse(value) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((tag): tag is string => typeof tag === 'string' && Boolean(tag.trim())).slice(0, 10);
  } catch {
    return [];
  }
}

function validateNotes(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value !== 'string') throw new HttpError(400, 'Заметки пользователя должны быть строкой');
  if (value.length > 2000) throw new HttpError(400, 'Заметки пользователя не длиннее 2000 символов');
  return value;
}

interface SubscriberTariffRow {
  id: number;
  name: string;
  days: number | null;
  traffic_limit: number;
  description: string;
  sort_order: number;
  created_at: string;
}

interface SubscriberLimitHistoryRow {
  id: number;
  subscriber_id: number;
  actor: string;
  action: string;
  old_traffic_limit: number | null;
  new_traffic_limit: number | null;
  old_expire_at: string | null;
  new_expire_at: string | null;
  note: string | null;
  created_at: string;
}

function validateTariffId(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  const id = Number(value);
  if (!Number.isInteger(id) || id <= 0) throw new HttpError(400, 'Некорректный тарифный шаблон');
  const tariff = db.prepare('SELECT id FROM subscriber_tariffs WHERE id = ?').get(id);
  if (!tariff) throw new HttpError(400, 'Тарифный шаблон не найден');
  return id;
}

function validateTariffName(value: unknown): string {
  if (typeof value !== 'string' || !value.trim()) throw new HttpError(400, 'Название тарифа обязательно');
  const name = value.trim();
  if (name.length > 64) throw new HttpError(400, 'Название тарифа не длиннее 64 символов');
  return name;
}

function validateTariffDays(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  const days = Number(value);
  if (!Number.isInteger(days) || days < 1 || days > 3650) throw new HttpError(400, 'Срок тарифа — целое число от 1 до 3650 дней');
  return days;
}

function validateTariffDescription(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value !== 'string') throw new HttpError(400, 'Описание тарифа должно быть строкой');
  if (value.length > 200) throw new HttpError(400, 'Описание тарифа не длиннее 200 символов');
  return value;
}

function validateTariffSortOrder(value: unknown): number {
  if (value === null || value === undefined || value === '') return 0;
  const order = Number(value);
  if (!Number.isSafeInteger(order)) throw new HttpError(400, 'Порядок тарифа должен быть целым числом');
  return order;
}

function assertTariffNameAvailable(name: string, excludeId?: number): void {
  const row = db.prepare('SELECT id FROM subscriber_tariffs WHERE name = ?').get(name) as { id: number } | undefined;
  if (row && row.id !== excludeId) throw new HttpError(409, 'Тариф с таким названием уже существует');
}

function addLimitHistory(
  subscriberId: number,
  actor: string,
  action: string,
  oldTrafficLimit: number | null,
  newTrafficLimit: number | null,
  oldExpireAt: string | null,
  newExpireAt: string | null,
  note: string | null = null,
): void {
  db.prepare(`
    INSERT INTO subscriber_limit_history (
      subscriber_id, actor, action, old_traffic_limit, new_traffic_limit, old_expire_at, new_expire_at, note
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(subscriberId, actor, action, oldTrafficLimit, newTrafficLimit, oldExpireAt, newExpireAt, note);
}

function requestActor(req: AuthenticatedRequest): string {
  return req.user?.username ?? 'admin';
}

function csvCell(value: unknown): string {
  let text = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

interface SubscriberPeerPreview {
  id: number;
  subscriber_id: number;
  server_id: number;
  client_ip: string;
  enabled: number;
  server_name: string;
  host: string;
}

function serializeSubscriber(sub: SubscriberRow, usage = SubscriptionService.getUsage(sub.id), peers?: SubscriberPeerPreview[]) {
  peers ??= db.prepare(`
    SELECT c.id, c.subscriber_id, c.server_id, c.client_ip, c.enabled, s.name as server_name, s.host
    FROM clients c
    JOIN vpn_nodes s ON c.server_id = s.id
    WHERE c.subscriber_id = ?
  `).all(sub.id) as unknown as SubscriberPeerPreview[];

  return {
    ...sub,
    group_name: sub.group_name ?? null,
    tags: parseTags(sub.tags),
    notes: sub.notes ?? '',
    archived: Boolean(sub.archived),
    tariff_id: sub.tariff_id ?? null,
    suspended: Boolean(sub.suspended),
    expired: SubscriptionService.isExpired(sub),
    total_rx: usage.upload,
    total_tx: usage.download,
    traffic_used: usage.used,
    peer_count: peers.length,
    server_ids: peers.map((p) => p.server_id),
    servers: peers.map((p) => ({
      id: p.server_id,
      name: p.server_name,
      host: p.host,
      client_ip: p.client_ip,
      enabled: p.enabled,
    })),
  };
}

function canReadSubscriberToken(req: AuthenticatedRequest): boolean {
  if (!req.apiKey) return true;
  return req.apiKey.scopes.includes('subscribers:write') || req.apiKey.scopes.includes('subscribers:token');
}

function subscriberForResponse<T extends { token: string }>(req: AuthenticatedRequest, subscriber: T): Omit<T, 'token'> | T {
  if (canReadSubscriberToken(req)) return subscriber;
  const { token: _token, ...rest } = subscriber;
  return rest;
}

function addPeer(subscriberId: number, subscriberName: string, enabled: number, server: ServerRow): void {
  const vless = nodeProtocol(server) === 'vless';
  const keyPair = vless ? { publicKey: '', privateKey: '' } : AwgService.generateKeyPair();
  const psk = vless ? null : AwgService.generatePresharedKey();
  const uuid = vless ? XrayService.generateUuid() : null;
  // На ноде партнёра IP выдаёт панель владельца при синхронизации
  const clientIp = vless ? '' : server.remote_panel_id ? pendingIp() : AwgService.getNextClientIp(server.id, server.subnet);
  db.prepare(`
    INSERT INTO clients (
      server_id, subscriber_id, name, client_ip, client_public_key, client_private_key, preshared_key, client_uuid, enabled
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(server.id, subscriberId, subscriberPeerName(subscriberName, server.name), clientIp, keyPair.publicKey, keyPair.privateKey, psk, uuid, enabled);
}

/**
 * Синхронизация затронутых нод. Возвращает промис для нод партнёров, чтобы ответ ушёл,
 * когда клиенты уже созданы у владельца (и подписка сразу содержит эти ноды).
 */
function syncServers(serverIds: Iterable<number>): Promise<unknown> {
  const remote: Promise<unknown>[] = [];
  for (const sId of serverIds) {
    const server = db.prepare('SELECT status, remote_panel_id FROM vpn_nodes WHERE id = ?').get(sId) as Pick<ServerRow, 'status' | 'remote_panel_id'> | undefined;
    if (!server) continue;
    if (server.remote_panel_id) {
      remote.push(ProvisionService.requestSync(sId));
    } else if (server.status !== 'uninstalled') {
      ProvisionService.requestSync(sId).catch((err) => console.error(`Ошибка синхронизации сервера #${sId}:`, err));
    }
  }
  return Promise.allSettled(remote);
}

function loadServers(ids: number[]): ServerRow[] {
  return ids.map((id) => {
    const server = db.prepare('SELECT * FROM vpn_nodes WHERE id = ?').get(id) as ServerRow | undefined;
    if (!server) throw new HttpError(400, `Сервер #${id} не найден`);
    return server;
  });
}

// GET /api/subscribers
subscribersRouter.get('/', (req: AuthenticatedRequest, res) => {
  const subscribers = db.prepare('SELECT * FROM subscribers ORDER BY id DESC').all() as unknown as SubscriberRow[];
  const usageRows = db.prepare(`
    SELECT subscriber_id, COALESCE(SUM(total_rx), 0) AS rx, COALESCE(SUM(total_tx), 0) AS tx
    FROM clients WHERE subscriber_id IS NOT NULL GROUP BY subscriber_id
  `).all() as { subscriber_id: number; rx: number; tx: number }[];
  const peers = db.prepare(`
    SELECT c.id, c.subscriber_id, c.server_id, c.client_ip, c.enabled, s.name as server_name, s.host
    FROM clients c JOIN vpn_nodes s ON c.server_id = s.id
    WHERE c.subscriber_id IS NOT NULL ORDER BY c.id
  `).all() as unknown as SubscriberPeerPreview[];
  const usage = new Map(usageRows.map((row) => [row.subscriber_id, { upload: row.rx, download: row.tx, used: row.rx + row.tx }]));
  const peersBySubscriber = new Map<number, SubscriberPeerPreview[]>();
  for (const peer of peers) {
    const list = peersBySubscriber.get(peer.subscriber_id) ?? [];
    list.push(peer);
    peersBySubscriber.set(peer.subscriber_id, list);
  }
  res.json(subscribers.map((sub) => subscriberForResponse(req, serializeSubscriber(
    sub,
    usage.get(sub.id) ?? { upload: 0, download: 0, used: 0 },
    peersBySubscriber.get(sub.id) ?? [],
  ))));
});

// GET /api/subscribers/tariffs — тарифные шаблоны (все поля публичны внутри админки, секретов здесь нет)
subscribersRouter.get('/tariffs', (_req, res) => {
  const tariffs = db.prepare('SELECT * FROM subscriber_tariffs ORDER BY sort_order ASC, id ASC').all() as unknown as SubscriberTariffRow[];
  res.json(tariffs);
});

// POST /api/subscribers/tariffs
subscribersRouter.post('/tariffs', (req, res) => {
  const body = req.body ?? {};
  const name = validateTariffName(body.name);
  const days = validateTariffDays(body.days);
  const trafficLimit = body.traffic_limit === undefined ? 0 : validateTrafficLimit(body.traffic_limit);
  const description = validateTariffDescription(body.description);
  const sortOrder = validateTariffSortOrder(body.sort_order);
  assertTariffNameAvailable(name);
  const result = db.prepare(`
    INSERT INTO subscriber_tariffs (name, days, traffic_limit, description, sort_order)
    VALUES (?, ?, ?, ?, ?)
  `).run(name, days, trafficLimit, description, sortOrder);
  const tariff = db.prepare('SELECT * FROM subscriber_tariffs WHERE id = ?').get(Number(result.lastInsertRowid)) as unknown as SubscriberTariffRow;
  res.status(201).json(tariff);
});

// PUT /api/subscribers/tariffs/:tariffId
subscribersRouter.put('/tariffs/:tariffId', (req, res) => {
  const tariffId = parseId(req.params.tariffId);
  const existing = db.prepare('SELECT * FROM subscriber_tariffs WHERE id = ?').get(tariffId) as unknown as SubscriberTariffRow | undefined;
  if (!existing) throw new HttpError(404, 'Тарифный шаблон не найден');
  const body = req.body ?? {};
  const name = body.name === undefined ? existing.name : validateTariffName(body.name);
  const days = body.days === undefined ? existing.days : validateTariffDays(body.days);
  const trafficLimit = body.traffic_limit === undefined ? existing.traffic_limit : validateTrafficLimit(body.traffic_limit);
  const description = body.description === undefined ? existing.description : validateTariffDescription(body.description);
  const sortOrder = body.sort_order === undefined ? existing.sort_order : validateTariffSortOrder(body.sort_order);
  assertTariffNameAvailable(name, tariffId);
  db.prepare(`
    UPDATE subscriber_tariffs SET name = ?, days = ?, traffic_limit = ?, description = ?, sort_order = ? WHERE id = ?
  `).run(name, days, trafficLimit, description, sortOrder, tariffId);
  res.json(db.prepare('SELECT * FROM subscriber_tariffs WHERE id = ?').get(tariffId) as unknown as SubscriberTariffRow);
});

subscribersRouter.get('/tariffs/trash', (req: AuthenticatedRequest, res) => {
  if (req.user?.role !== 'admin' || req.apiKey) throw new HttpError(403, 'Корзина доступна администратору');
  res.json(db.prepare(`SELECT id, name, days, traffic_limit, sort_order, description,
    strftime('%Y-%m-%dT%H:%M:%SZ',deleted_at) AS deleted_at FROM tariff_trash
    WHERE deleted_at >= datetime('now','-30 days') ORDER BY deleted_at DESC, id DESC`).all());
});

subscribersRouter.post('/tariffs/trash/:id/restore', (req: AuthenticatedRequest, res) => {
  if (req.user?.role !== 'admin' || req.apiKey) throw new HttpError(403, 'Корзина доступна администратору');
  const id = parseId(req.params.id);
  const restored = transaction(() => {
    const row = db.prepare("SELECT * FROM tariff_trash WHERE id=? AND deleted_at >= datetime('now','-30 days')").get(id);
    if (!row) throw new HttpError(404, 'Шаблон не найден в корзине');
    const name = validateTariffName(req.body?.name ?? row.name);
    assertTariffNameAvailable(name);
    const result = db.prepare(`INSERT INTO subscriber_tariffs(name,days,traffic_limit,description,sort_order)
      SELECT ?,days,traffic_limit,description,sort_order FROM tariff_trash WHERE id=?`).run(name, id);
    db.prepare('DELETE FROM tariff_trash WHERE id=?').run(id);
    return db.prepare('SELECT * FROM subscriber_tariffs WHERE id=?').get(result.lastInsertRowid);
  });
  res.status(201).json(restored);
});

// DELETE /api/subscribers/tariffs/:tariffId
subscribersRouter.delete('/tariffs/:tariffId', (req, res) => {
  const tariffId = parseId(req.params.tariffId);
  const existing = db.prepare('SELECT id FROM subscriber_tariffs WHERE id = ?').get(tariffId);
  if (!existing) throw new HttpError(404, 'Тарифный шаблон не найден');
  transaction(() => {
    db.prepare("DELETE FROM tariff_trash WHERE deleted_at < datetime('now','-30 days')").run();
    db.prepare(`INSERT INTO tariff_trash(id,name,days,traffic_limit,description,sort_order)
      SELECT id,name,days,traffic_limit,description,sort_order FROM subscriber_tariffs WHERE id=?`).run(tariffId);
    db.prepare('UPDATE subscribers SET tariff_id = NULL WHERE tariff_id = ?').run(tariffId);
    db.prepare('DELETE FROM subscriber_tariffs WHERE id = ?').run(tariffId);
  });
  res.json({ ok: true });
});

// POST /api/subscribers/bulk-extend — массовое продление и применение тарифа в одной транзакции
subscribersRouter.post('/bulk-extend', asyncHandler(async (req, res) => {
  const body = req.body ?? {};
  if (!Array.isArray(body.subscriber_ids) || body.subscriber_ids.length === 0) {
    throw new HttpError(400, 'subscriber_ids должен быть непустым массивом');
  }
  if (body.subscriber_ids.length > 200) throw new HttpError(400, 'За один раз можно изменить не больше 200 пользователей');
  const subscriberIds = body.subscriber_ids.map((value: unknown) => Number(value));
  if ((subscriberIds as number[]).some((id: number) => !Number.isInteger(id) || id <= 0)) throw new HttpError(400, 'Некорректный идентификатор пользователя');
  const uniqueIds = [...new Set(subscriberIds)] as number[];

  const hasDays = body.days !== undefined && body.days !== null && body.days !== '';
  const hasTariff = body.tariff_id !== undefined && body.tariff_id !== null && body.tariff_id !== '';
  if (!hasDays && !hasTariff) throw new HttpError(400, 'Укажите days или tariff_id');
  if (hasDays && hasTariff) throw new HttpError(400, 'Укажите только один источник срока: days или tariff_id');
  const explicitDays = hasDays ? validateTariffDays(body.days) : null;
  const tariff = hasTariff
    ? db.prepare('SELECT * FROM subscriber_tariffs WHERE id = ?').get(validateTariffId(body.tariff_id)) as unknown as SubscriberTariffRow | undefined
    : undefined;
  if (hasTariff && !tariff) throw new HttpError(400, 'Тарифный шаблон не найден');
  const effectiveDays = explicitDays ?? tariff?.days ?? null;
  const resetTraffic = Boolean(body.reset_traffic);
  const unarchive = Boolean(body.unarchive);
  const actor = requestActor(req as AuthenticatedRequest);
  const affectedServers = new Set<number>();
  let updated = 0;

  transaction(() => {
    for (const subscriberId of uniqueIds) {
      const subscriber = db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as SubscriberRow | undefined;
      if (!subscriber) continue;
      updated++;
      const currentExpireMs = subscriber.expire_at ? new Date(subscriber.expire_at).getTime() : 0;
      const baseMs = Math.max(Date.now(), Number.isFinite(currentExpireMs) ? currentExpireMs : 0);
      const newExpireAt = effectiveDays === null
        ? tariff ? null : subscriber.expire_at
        : new Date(baseMs + effectiveDays * 86_400_000).toISOString();
      const newTrafficLimit = tariff ? tariff.traffic_limit : subscriber.traffic_limit;
      const usage = resetTraffic ? { upload: 0, download: 0, used: 0 } : SubscriptionService.getUsage(subscriberId);
      const expired = Boolean(newExpireAt) && new Date(newExpireAt as string).getTime() <= Date.now();
      const overLimit = newTrafficLimit > 0 && usage.used >= newTrafficLimit;
      const suspended = expired || overLimit ? 1 : 0;
      const enabled = unarchive ? 1 : subscriber.enabled;
      const archived = unarchive ? 0 : subscriber.archived;

      if (resetTraffic) db.prepare('UPDATE clients SET total_rx = 0, total_tx = 0 WHERE subscriber_id = ?').run(subscriberId);
      db.prepare(`
        UPDATE subscribers SET expire_at = ?, traffic_limit = ?, archived = ?, enabled = ?, suspended = ?,
          tariff_id = COALESCE(?, tariff_id)
        WHERE id = ?
      `).run(newExpireAt, newTrafficLimit, archived, enabled, suspended, tariff?.id ?? null, subscriberId);

      const notes: string[] = [];
      if (resetTraffic) notes.push('сброшен трафик');
      if (unarchive) notes.push('возвращён из архива');
      addLimitHistory(
        subscriberId,
        actor,
        tariff ? 'tariff' : 'extend',
        subscriber.traffic_limit,
        newTrafficLimit,
        subscriber.expire_at,
        newExpireAt,
        notes.length ? notes.join(', ') : null,
      );
      const peers = db.prepare('SELECT DISTINCT server_id FROM clients WHERE subscriber_id = ?').all(subscriberId) as { server_id: number }[];
      for (const peer of peers) affectedServers.add(peer.server_id);
    }
  });

  await syncServers(affectedServers);
  const subscribers = uniqueIds
    .map((id) => db.prepare('SELECT * FROM subscribers WHERE id = ?').get(id) as SubscriberRow | undefined)
    .filter((subscriber): subscriber is SubscriberRow => Boolean(subscriber))
    .map((subscriber) => serializeSubscriber(subscriber));
  res.json({ updated, subscribers });
}));

// GET /api/subscribers/export.csv — только учётные поля; токены, ключи, UUID и адреса пиров сюда не входят
subscribersRouter.get('/export.csv', (_req, res) => {
  const subscribers = db.prepare('SELECT * FROM subscribers ORDER BY id ASC').all() as unknown as SubscriberRow[];
  const usageRows = db.prepare(`
    SELECT subscriber_id, COALESCE(SUM(total_rx + total_tx), 0) AS used, COUNT(*) AS peers
    FROM clients WHERE subscriber_id IS NOT NULL GROUP BY subscriber_id
  `).all() as { subscriber_id: number; used: number; peers: number }[];
  const bySubscriber = new Map(usageRows.map((row) => [row.subscriber_id, row]));
  const rows = subscribers.map((sub) => {
    const usage = bySubscriber.get(sub.id) ?? { used: 0, peers: 0 };
    let status = 'активен';
    if (!sub.enabled) status = 'выключен';
    else if (sub.suspended) status = 'приостановлен';
    else if (SubscriptionService.isExpired(sub)) status = 'истёк';
    return [
      sub.id,
      sub.name,
      status,
      sub.archived ? 'да' : 'нет',
      sub.group_name ?? '',
      parseTags(sub.tags).join('; '),
      sub.country ?? '',
      sub.traffic_limit,
      usage.used,
      sub.expire_at ?? '',
      usage.peers,
      sub.created_at,
      sub.notes ?? '',
    ];
  });
  const header = ['ID', 'Имя', 'Статус', 'Архив', 'Группа', 'Метки', 'Страна', 'Лимит трафика (байт)', 'Использовано (байт)', 'Действует до', 'Серверов', 'Создан', 'Заметки'];
  const csv = `\uFEFF${[header, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n')}\r\n`;
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', contentDisposition('attachment', 'subscribers.csv'));
  res.send(csv);
});

// GET /api/subscribers/:id
subscribersRouter.get('/:id', (req: AuthenticatedRequest, res) => {
  const id = parseId(req.params.id);
  const sub = db.prepare('SELECT * FROM subscribers WHERE id = ?').get(id) as SubscriberRow | undefined;
  if (!sub) throw new HttpError(404, 'Пользователь не найден');
  res.json(subscriberForResponse(req, serializeSubscriber(sub)));
});

// Отдельная проекция без ключей, адресов, токена и текста удалённых ошибок.
subscribersRouter.get('/:id/diagnostics', (req, res) => {
  const id = parseId(req.params.id);
  const sub = db.prepare('SELECT * FROM subscribers WHERE id=?').get(id) as SubscriberRow | undefined;
  if (!sub) throw new HttpError(404, 'Пользователь не найден');
  const usage = SubscriptionService.getUsage(id);
  const reasons: string[] = [];
  if (!sub.enabled) reasons.push('Доступ выключен');
  if (SubscriptionService.isExpired(sub)) reasons.push('Срок истёк');
  if (SubscriptionService.isOverLimit(sub, usage)) reasons.push('Лимит исчерпан');
  const routes = BridgeService.routesFor(sub.country);
  const peers = db.prepare(`
    SELECT s.id, s.name, s.status, s.needs_sync, s.needs_apply,
      COALESCE(r.last_sync_at, s.last_peer_sync) AS synced_at,
      CASE
        WHEN c.enabled = 0 THEN 'Клиент выключен'
        WHEN c.external = 1 THEN 'Внешний клиент'
        WHEN c.owner_blocked = 1 OR c.remote_state = 'blocked' THEN 'Заблокировано владельцем'
        WHEN s.status = 'uninstalled' THEN 'VPN не установлен'
        WHEN c.client_ip LIKE 'pending:%' THEN 'Ожидается ответ партнёра'
        WHEN s.server_public_key IS NULL THEN 'Нода не настроена'
        WHEN s.protocol = 'vless' AND COALESCE(c.client_uuid, '') = '' THEN 'Нет идентификатора VLESS'
      END AS reason
    FROM clients c JOIN vpn_nodes s ON c.server_id=s.id
    LEFT JOIN remote_panels r ON r.id=s.remote_panel_id
    WHERE c.subscriber_id=? ORDER BY s.sub_order, s.id
  `).all(id);
  res.json({
    reasons, remaining: sub.traffic_limit > 0 ? Math.max(0, sub.traffic_limit - usage.used) : null,
    nodes: peers.map(peer => {
      const route = routes.get(Number(peer.id));
      return { ...peer, bridge: route?.bridge_name ?? null, direct: !route || route.keepDirect };
    }),
  });
});

// POST /api/subscribers
subscribersRouter.post('/', asyncHandler(async (req, res) => {
  const body = req.body ?? {};
  const name = validateName(body.name);
  const serverIds = validateServerIds(body.server_ids ?? []);
  const trafficLimit = body.traffic_limit === undefined ? 0 : validateTrafficLimit(body.traffic_limit);
  const expireAt = body.expire_at === undefined ? null : validateExpireAt(body.expire_at);
  const country = body.country === undefined ? null : validateCountry(body.country);
  const groupName = body.group_name === undefined ? null : validateGroupName(body.group_name);
  const tags = body.tags === undefined ? '[]' : validateTags(body.tags);
  const notes = body.notes === undefined ? '' : validateNotes(body.notes);
  const tariffId = body.tariff_id === undefined ? null : validateTariffId(body.tariff_id);
  const archived = body.archived ? 1 : 0;
  const enabled = archived ? 0 : 1;
  const actor = requestActor(req as AuthenticatedRequest);
  const servers = loadServers(serverIds);

  const subscriberId = transaction(() => {
    const result = db.prepare(`
      INSERT INTO subscribers (name, token, enabled, traffic_limit, expire_at, country, group_name, tags, notes, archived, tariff_id)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(name, newToken(), enabled, trafficLimit, expireAt, country, groupName, tags, notes, archived, tariffId);
    const id = Number(result.lastInsertRowid);
    addLimitHistory(id, actor, 'create', null, trafficLimit, null, expireAt, archived ? 'архивирован при создании' : null);
    for (const server of servers) addPeer(id, name, enabled, server);
    return id;
  });

  SubscriptionService.refreshSuspension(subscriberId);
  await syncServers(serverIds);

  const created = db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as unknown as SubscriberRow;
  EventService.log('info', 'subscriber.created', `Создан пользователь «${name}»`, { kind: 'subscriber', id: subscriberId });
  res.status(201).json(serializeSubscriber(created));
}));

// GET /api/subscribers/:id/history — последние изменения лимитов, срока и архива
subscribersRouter.get('/:id/history', (req, res) => {
  const subscriberId = parseId(req.params.id);
  const subscriber = db.prepare('SELECT id FROM subscribers WHERE id = ?').get(subscriberId);
  if (!subscriber) throw new HttpError(404, 'Пользователь не найден');
  const rows = db.prepare(`
    SELECT * FROM subscriber_limit_history WHERE subscriber_id = ? ORDER BY id DESC LIMIT 50
  `).all(subscriberId) as unknown as SubscriberLimitHistoryRow[];
  res.json(rows);
});

// PUT /api/subscribers/:id
subscribersRouter.put('/:id', asyncHandler(async (req, res) => {
  const subscriberId = parseId(req.params.id);
  const subscriber = db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as SubscriberRow | undefined;
  if (!subscriber) throw new HttpError(404, 'Пользователь не найден');

  const body = req.body ?? {};
  const name = body.name === undefined ? subscriber.name : validateName(body.name);
  const archived = body.archived === undefined ? subscriber.archived : body.archived ? 1 : 0;
  let enabled = body.enabled === undefined ? subscriber.enabled : body.enabled ? 1 : 0;
  if (archived) enabled = 0;
  const trafficLimit = body.traffic_limit === undefined ? subscriber.traffic_limit : validateTrafficLimit(body.traffic_limit);
  const expireAt = body.expire_at === undefined ? subscriber.expire_at : validateExpireAt(body.expire_at);
  const country = body.country === undefined ? subscriber.country : validateCountry(body.country);
  const groupName = body.group_name === undefined ? subscriber.group_name : validateGroupName(body.group_name);
  const tags = body.tags === undefined ? subscriber.tags : validateTags(body.tags);
  const notes = body.notes === undefined ? subscriber.notes : validateNotes(body.notes);
  const tariffId = body.tariff_id === undefined ? subscriber.tariff_id : validateTariffId(body.tariff_id);
  const targetIds = body.server_ids === undefined ? null : validateServerIds(body.server_ids);
  const targetServers = targetIds ? loadServers(targetIds) : [];
  const actor = requestActor(req as AuthenticatedRequest);

  const affectedServers = new Set<number>();

  transaction(() => {
    db.prepare(`
      UPDATE subscribers SET name = ?, enabled = ?, traffic_limit = ?, expire_at = ?, country = ?,
        group_name = ?, tags = ?, notes = ?, archived = ?, tariff_id = ?
      WHERE id = ?
    `).run(
      name, enabled, trafficLimit, expireAt, country, groupName, tags, notes, archived, tariffId, subscriberId
    );

    if (
      trafficLimit !== subscriber.traffic_limit
      || expireAt !== subscriber.expire_at
      || archived !== subscriber.archived
      || tariffId !== subscriber.tariff_id
    ) {
      const action = archived !== subscriber.archived
        ? archived ? 'archive' : 'unarchive'
        : tariffId !== subscriber.tariff_id ? 'tariff' : 'update';
      addLimitHistory(subscriberId, actor, action, subscriber.traffic_limit, trafficLimit, subscriber.expire_at, expireAt);
    }

    const existingPeers = db.prepare('SELECT server_id FROM clients WHERE subscriber_id = ?').all(subscriberId) as { server_id: number }[];
    const currentServerIds = new Set<number>(existingPeers.map((p) => p.server_id));

    if (enabled !== subscriber.enabled) {
      currentServerIds.forEach((id) => affectedServers.add(id));
    }

    if (name !== subscriber.name) {
      const peers = db.prepare(`
        SELECT c.id, c.server_id, s.name AS server_name, s.remote_panel_id FROM clients c JOIN vpn_nodes s ON s.id = c.server_id WHERE c.subscriber_id = ?
      `).all(subscriberId) as { id: number; server_id: number; server_name: string; remote_panel_id: number | null }[];
      const rename = db.prepare('UPDATE clients SET name = ? WHERE id = ?');
      for (const peer of peers) {
        rename.run(subscriberPeerName(name, peer.server_name), peer.id);
        // Новое имя нужно владельцу нод партнёра; в конфигурации локальных нод имён нет, их синхронизировать незачем
        if (peer.remote_panel_id) affectedServers.add(peer.server_id);
      }
    }

    if (targetIds) {
      const targetSet = new Set(targetIds);
      for (const curId of currentServerIds) {
        if (!targetSet.has(curId)) {
          db.prepare('DELETE FROM clients WHERE subscriber_id = ? AND server_id = ?').run(subscriberId, curId);
          affectedServers.add(curId);
        }
      }
      for (const server of targetServers) {
        if (!currentServerIds.has(server.id)) {
          addPeer(subscriberId, name, enabled, server);
          affectedServers.add(server.id);
        }
      }
    }
  });

  // Пересчёт срока/лимита сам синхронизирует ноды при смене статуса
  SubscriptionService.refreshSuspension(subscriberId);
  await syncServers(affectedServers);

  const updated = db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as unknown as SubscriberRow;
  if (updated.enabled !== subscriber.enabled) {
    EventService.log('info', updated.enabled ? 'vpn.subscriber.enabled' : 'vpn.subscriber.disabled',
      `${updated.enabled ? 'Открыт' : 'Отключён'} VPN-доступ пользователя №${subscriberId}`,
      { kind: 'subscriber', id: subscriberId }, { silent: true });
  }
  EventService.log('info', 'subscriber.updated', `Изменён пользователь «${name}»`, { kind: 'subscriber', id: subscriberId });
  res.json(serializeSubscriber(updated));
}));

// POST /api/subscribers/:id/archive
subscribersRouter.post('/:id/archive', asyncHandler(async (req, res) => {
  const subscriberId = parseId(req.params.id);
  const subscriber = db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as SubscriberRow | undefined;
  if (!subscriber) throw new HttpError(404, 'Пользователь не найден');
  transaction(() => {
    db.prepare('UPDATE subscribers SET archived = 1, enabled = 0 WHERE id = ?').run(subscriberId);
    addLimitHistory(
      subscriberId,
      requestActor(req as AuthenticatedRequest),
      'archive',
      subscriber.traffic_limit,
      subscriber.traffic_limit,
      subscriber.expire_at,
      subscriber.expire_at,
    );
  });
  const peers = db.prepare('SELECT DISTINCT server_id FROM clients WHERE subscriber_id = ?').all(subscriberId) as { server_id: number }[];
  await syncServers(peers.map((peer) => peer.server_id));
  EventService.log('info', 'subscriber.archived', `Пользователь «${subscriber.name}» перемещён в архив`, { kind: 'subscriber', id: subscriberId });
  res.json(serializeSubscriber(db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as unknown as SubscriberRow));
}));

// POST /api/subscribers/:id/unarchive
subscribersRouter.post('/:id/unarchive', asyncHandler(async (req, res) => {
  const subscriberId = parseId(req.params.id);
  const subscriber = db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as SubscriberRow | undefined;
  if (!subscriber) throw new HttpError(404, 'Пользователь не найден');
  transaction(() => {
    db.prepare('UPDATE subscribers SET archived = 0, enabled = 1 WHERE id = ?').run(subscriberId);
    addLimitHistory(
      subscriberId,
      requestActor(req as AuthenticatedRequest),
      'unarchive',
      subscriber.traffic_limit,
      subscriber.traffic_limit,
      subscriber.expire_at,
      subscriber.expire_at,
    );
  });
  SubscriptionService.refreshSuspension(subscriberId);
  const peers = db.prepare('SELECT DISTINCT server_id FROM clients WHERE subscriber_id = ?').all(subscriberId) as { server_id: number }[];
  await syncServers(peers.map((peer) => peer.server_id));
  EventService.log('info', 'subscriber.unarchived', `Пользователь «${subscriber.name}» возвращён из архива`, { kind: 'subscriber', id: subscriberId });
  res.json(serializeSubscriber(db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as unknown as SubscriberRow));
}));

// POST /api/subscribers/:id/reset-traffic
subscribersRouter.post('/:id/reset-traffic', (req, res) => {
  const subscriberId = parseId(req.params.id);
  const subscriber = db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as SubscriberRow | undefined;
  if (!subscriber) throw new HttpError(404, 'Пользователь не найден');

  transaction(() => {
    db.prepare('UPDATE clients SET total_rx = 0, total_tx = 0 WHERE subscriber_id = ?').run(subscriberId);
    addLimitHistory(
      subscriberId,
      requestActor(req as AuthenticatedRequest),
      'reset_traffic',
      subscriber.traffic_limit,
      subscriber.traffic_limit,
      subscriber.expire_at,
      subscriber.expire_at,
    );
  });
  SubscriptionService.refreshSuspension(subscriberId);
  EventService.log('info', 'subscriber.traffic_reset', `Сброшен трафик пользователя «${subscriber.name}»`, { kind: 'subscriber', id: subscriberId });
  res.json(serializeSubscriber(db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as unknown as SubscriberRow));
});

// DELETE /api/subscribers/:id
subscribersRouter.delete('/:id', asyncHandler(async (req, res) => {
  const subscriberId = parseId(req.params.id);
  const subscriber = db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId) as SubscriberRow | undefined;
  if (!subscriber) throw new HttpError(404, 'Пользователь не найден');

  // Find all affected server IDs before deleting
  const peers = db.prepare('SELECT DISTINCT server_id FROM clients WHERE subscriber_id = ?').all(subscriberId) as { server_id: number }[];

  // Delete subscriber (cascades to clients)
  db.prepare('DELETE FROM subscribers WHERE id = ?').run(subscriberId);
  await syncServers(peers.map((p) => p.server_id));

  EventService.log('info', 'subscriber.deleted', `Удалён пользователь «${subscriber.name}»`, { kind: 'subscriber', id: subscriberId });
  res.json({ success: true, message: 'Пользователь и его пиры удалены' });
}));

// POST /api/subscribers/:id/reset-token
subscribersRouter.post('/:id/reset-token', asyncHandler(async (req, res) => {
  const subscriberId = parseId(req.params.id);
  const subscriber = db.prepare('SELECT * FROM subscribers WHERE id = ?').get(subscriberId);
  if (!subscriber) throw new HttpError(404, 'Пользователь не найден');

  // Вместе со ссылкой перевыпускаются ключи пиров: иначе тот, кто успел скачать старую подписку,
  // сохранил бы доступ к VPN
  const token = newToken();
  const peers = db.prepare(`
    SELECT c.id, c.server_id, s.remote_panel_id, s.protocol FROM clients c JOIN vpn_nodes s ON s.id = c.server_id WHERE c.subscriber_id = ?
  `).all(subscriberId) as { id: number; server_id: number; remote_panel_id: number | null; protocol: string }[];
  transaction(() => {
    db.prepare('UPDATE subscribers SET token = ? WHERE id = ?').run(token, subscriberId);
    for (const peer of peers) {
      if (nodeProtocol(peer) === 'vless') {
        db.prepare('UPDATE clients SET client_uuid = ?, rx_counter = 0, tx_counter = 0 WHERE id = ?')
          .run(XrayService.generateUuid(), peer.id);
        continue;
      }
      const keyPair = AwgService.generateKeyPair();
      if (peer.remote_panel_id) {
        db.prepare(`
          UPDATE clients SET client_public_key = ?, client_private_key = ?, preshared_key = NULL,
            remote_peer_id = NULL, client_ip = ?, rx_counter = 0, tx_counter = 0
          WHERE id = ?
        `).run(keyPair.publicKey, keyPair.privateKey, pendingIp(), peer.id);
        continue;
      }
      db.prepare(`
        UPDATE clients SET client_public_key = ?, client_private_key = ?, preshared_key = ?, rx_counter = 0, tx_counter = 0
        WHERE id = ?
      `).run(keyPair.publicKey, keyPair.privateKey, AwgService.generatePresharedKey(), peer.id);
    }
  });
  // Ноды партнёров ждём: пока владелец не выдал IP новым ключам, они не попадают в подписку
  await syncServers(new Set(peers.map((p) => p.server_id)));

  EventService.log('warning', 'subscriber.token_reset', `Перевыпущена подписка пользователя #${subscriberId}`, { kind: 'subscriber', id: subscriberId });
  res.json({ success: true, token });
}));
