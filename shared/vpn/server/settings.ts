import net from 'node:net';
import { db, getSetting } from '../../db/index.js';
import { HttpError } from '../../utils/http.js';

// Existing consumers keep their settings and transaction history across upgrades.
export const settings = {
  fields: ['client_dns','client_mtu'],
  read() {
    return {
      client_dns: getSetting('client_dns') || '1.1.1.1, 8.8.8.8',
      client_mtu: Number(getSetting('client_mtu')) || 1280,
    };
  },
  updates(body: Record<string,unknown>) {
    const updates: [string,string | null][] = [];
    if (body.client_dns !== undefined) {
      const servers = String(body.client_dns).split(',').map((s) => s.trim()).filter(Boolean);
      if (servers.length === 0 || servers.length > 4 || servers.some((s) => !net.isIP(s))) {
        throw new HttpError(400, 'DNS: от 1 до 4 IP-адресов через запятую');
      }
      updates.push(['client_dns', servers.join(', ')]);
    }

    if (body.client_mtu !== undefined) {
      const mtu = Number(body.client_mtu);
      if (!Number.isInteger(mtu) || mtu < 576 || mtu > 1500) throw new HttpError(400, 'MTU должен быть от 576 до 1500');
      updates.push(['client_mtu', String(mtu)]);
    }
    return updates;
  },
};

export function traffic(hour: number) {
  return {
    since: Number(getSetting('traffic_since')),
    traffic: db.prepare('SELECT hour,rx,tx FROM traffic_hours WHERE hour BETWEEN ? AND ? ORDER BY hour').all(hour-719,hour),
  };
}

export function gauges() {
  const values = db.prepare(`SELECT CASE WHEN archived != 0 THEN 'archived' WHEN suspended != 0 THEN 'suspended'
    ELSE 'active' END AS state, COUNT(*) AS count FROM subscribers GROUP BY state`).all();
  return [{ name:'velafall_subscribers', help:'Подписчики по состоянию',
    samples:values.map(row => [{state:String(row.state)},Number(row.count)] as [Record<string,string>,number]) }];
}

type Operation = (summary: string, options: { tag: string; description?: string; requestBody?: object; contentType?: string }) => object;
export function apiPaths({operation, jsonBody}: {operation: Operation;jsonBody: () => object}) {
  return {
    '/api/subscribers': {
      get: operation('Список подписчиков', {
        tag: 'Подписчики',
        description: 'Пользователи VPN с лимитами, сроками действия, устройствами и состоянием архива.',
      }),
      post: operation('Создание подписчика', {
        tag: 'Подписчики',
        description: 'Создаёт пользователя и при необходимости выдаёт доступ на выбранных нодах.',
        requestBody: jsonBody(),
      }),
    },
    '/api/subscribers/tariffs': {
      get: operation('Тарифы подписчиков', {
        tag: 'Подписчики',
        description: 'Справочник тарифов: лимиты трафика и сроки действия для массового применения.',
      }),
      post: operation('Создание тарифа', {
        tag: 'Подписчики',
        requestBody: jsonBody(),
      }),
    },
    '/api/subscribers/bulk-extend': {
      post: operation('Массовое продление подписчиков', {
        tag: 'Подписчики',
        description: 'Продлевает срок действия и обновляет лимиты сразу у группы пользователей.',
        requestBody: jsonBody(),
      }),
    },
    '/api/subscribers/export.csv': {
      get: operation('Экспорт подписчиков в CSV', {
        tag: 'Подписчики',
        description: 'Табличная выгрузка пользователей без приватных ключей и конфигураций.',
        contentType: 'text/csv',
      }),
    },
  };
}
