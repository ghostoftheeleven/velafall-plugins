import { db } from '../../../db/index.js';
import type { SubscriberRow } from '../../../db/types.js';
import { ProvisionService } from '../../../services/provision.service.js';
import { NotificationService } from '../../../services/notification.service.js';

const EXPIRY_REMINDER_MS = 3 * 24 * 3_600_000;
const DAY_MS = 24 * 3_600_000;

export interface SubscriberUsage {
  upload: number;
  download: number;
  used: number;
}

interface SubscriberUsageProjection {
  subscriber_id: number;
  rx: number;
  tx: number;
}

function zeroUsage(): SubscriberUsage {
  return { upload: 0, download: 0, used: 0 };
}

export class SubscriptionService {
  /**
   * Трафик подписчика по всем нодам: rx сервера = upload клиента, tx сервера = download клиента
   */
  static getUsage(subscriberId: number): SubscriberUsage {
    const row = db.prepare(`
      SELECT COALESCE(SUM(total_rx), 0) AS rx, COALESCE(SUM(total_tx), 0) AS tx
      FROM clients WHERE subscriber_id = ?
    `).get(subscriberId) as { rx: number; tx: number };
    return { upload: row.rx, download: row.tx, used: row.rx + row.tx };
  }

  private static getAllUsage(): Map<number, SubscriberUsage> {
    const rows = db.prepare(`
      SELECT subscriber_id, COALESCE(SUM(total_rx), 0) AS rx, COALESCE(SUM(total_tx), 0) AS tx
      FROM clients
      WHERE subscriber_id IS NOT NULL
      GROUP BY subscriber_id
    `).all() as unknown as SubscriberUsageProjection[];
    return new Map(rows.map((row) => [row.subscriber_id, { upload: row.rx, download: row.tx, used: row.rx + row.tx }]));
  }

  static isExpired(sub: { expire_at: string | null }): boolean {
    return Boolean(sub.expire_at) && new Date(sub.expire_at as string).getTime() <= Date.now();
  }

  static isOverLimit(sub: { traffic_limit: number }, usage: SubscriberUsage): boolean {
    return sub.traffic_limit > 0 && usage.used >= sub.traffic_limit;
  }

  /**
   * Пересчитать признак приостановки (истёк срок / превышен лимит) и синхронизировать затронутые ноды
   */
  static refreshSuspension(subscriberId?: number): boolean {
    let changed = false;
    const single = subscriberId !== undefined;
    const subs = (single
      ? db.prepare('SELECT * FROM subscribers WHERE id = ?').all(subscriberId)
      : db.prepare('SELECT * FROM subscribers').all()) as unknown as SubscriberRow[];
    const usages = single ? null : this.getAllUsage();

    for (const sub of subs) {
      const usage = single ? this.getUsage(sub.id) : usages?.get(sub.id) ?? zeroUsage();
      const expired = this.isExpired(sub);
      const overLimit = this.isOverLimit(sub, usage);
      const suspended = expired || overLimit ? 1 : 0;

      if (!suspended && sub.enabled && sub.expire_at) {
        const msLeft = new Date(sub.expire_at).getTime() - Date.now();
        if (msLeft > 0 && msLeft <= EXPIRY_REMINDER_MS) {
          const daysLeft = Math.max(1, Math.ceil(msLeft / DAY_MS));
          const dayKey = new Date().toISOString().slice(0, 10);
          void NotificationService.notify({
            source: 'subscriptions',
            level: 'warning',
            title: 'Истекает подписка',
            message: `Подписка «${sub.name}» истекает через ${daysLeft} дн.`,
            dedupeKey: `sub-expiring:${sub.id}:${dayKey}`,
            dedupeTtlMs: DAY_MS,
          }).catch(() => {});
        }
      }

      if (suspended === sub.suspended) continue;

      changed = true;
      db.prepare('UPDATE subscribers SET suspended = ? WHERE id = ?').run(suspended, sub.id);
      const servers = db.prepare(`
        SELECT DISTINCT c.server_id FROM clients c JOIN vpn_nodes s ON s.id = c.server_id
        WHERE c.subscriber_id = ? AND s.status != 'uninstalled'
      `).all(sub.id) as { server_id: number }[];
      for (const { server_id } of servers) {
        ProvisionService.requestSync(server_id).catch(() => {});
      }
      if (suspended) {
        const reason = expired ? 'истёк срок действия' : 'исчерпан лимит трафика';
        void NotificationService.notify({
          source: 'subscriptions',
          level: 'warning',
          title: 'Подписка приостановлена',
          message: `Подписка «${sub.name}» приостановлена (${reason})`,
          dedupeKey: `sub-suspended:${sub.id}:${reason}`,
          dedupeTtlMs: DAY_MS,
        }).catch(() => {});
      }
      console.log(`[SUB] Подписка "${sub.name}" ${suspended ? 'приостановлена (срок/лимит)' : 'возобновлена'}`);
    }
    return changed;
  }
}
