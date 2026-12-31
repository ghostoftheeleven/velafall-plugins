import { EventService } from '../../../services/event.service.js';
import { db, transaction } from '../../../db/index.js';
import { HttpError } from '../../../utils/http.js';
import { trackActivity } from '../../../services/activity.js';
import { LiveService } from '../../../services/live.service.js';
import { MigrationService } from '../../../services/migration.service.js';
import { ProvisionService } from '../../../services/provision.service.js';

type Job = { id: number; actor: string; created_at: string; finished_at: string | null };

export function interruptSyncJobs() {
  transaction(() => {
    db.prepare("UPDATE sync_items SET state='failed', error='Панель перезапущена. Проверьте состояние ноды' WHERE state IN ('queued','running')").run();
    db.prepare('UPDATE sync_jobs SET finished_at=? WHERE finished_at IS NULL').run(new Date().toISOString());
  });
}

export function listSyncJobs() {
  const jobs = db.prepare('SELECT * FROM sync_jobs ORDER BY id DESC LIMIT 30').all() as Job[];
  const items = db.prepare('SELECT server_id, state, error FROM sync_items WHERE job_id=? ORDER BY server_id');
  return jobs.map(job => ({ ...job, items: items.all(job.id) }));
}

export function cancelQueuedSync(job: number) {
  const count = db.prepare("UPDATE sync_items SET state='cancelled' WHERE job_id=? AND state='queued'").run(job).changes;
  if (!count) throw new HttpError(409, 'Нет ожидающих нод');
  EventService.log('info', 'sync.cancelled', `Синхронизация №${job}: снято с очереди — ${count}`, { kind: 'sync', id: job });
  return { cancelled: Number(count) };
}

export function enqueueSync(ids: number[], actor: string) {
  const id = transaction(() => {
    if (db.prepare('SELECT 1 FROM sync_jobs WHERE finished_at IS NULL').get()) {
      throw new HttpError(409, 'Дождитесь завершения текущей синхронизации');
    }
    const result = db.prepare('INSERT INTO sync_jobs(actor,created_at) VALUES (?,?)').run(actor, new Date().toISOString());
    const jobId = Number(result.lastInsertRowid);
    const insert = db.prepare('INSERT INTO sync_items(job_id,server_id) VALUES (?,?)');
    for (const serverId of ids) insert.run(jobId, serverId);
    db.exec('DELETE FROM sync_jobs WHERE id NOT IN (SELECT id FROM sync_jobs ORDER BY id DESC LIMIT 30)');
    return jobId;
  });
  void trackActivity(() => execute(id, ids)).catch(err => {
    console.error('[SYNC] Сбой фонового задания', err);
    interruptSyncJobs();
  });
  return id;
}

async function execute(job: number, ids: number[]) {
  let cursor = 0;
  const update = db.prepare('UPDATE sync_items SET state=?,error=? WHERE job_id=? AND server_id=?');
  const select = db.prepare('SELECT status FROM vpn_nodes WHERE id=?');
  const claim = db.prepare("UPDATE sync_items SET state='running' WHERE job_id=? AND server_id=? AND state='queued'");
  async function worker() {
    while (cursor < ids.length) {
      const id = ids[cursor++];
      if (!claim.run(job, id).changes) continue;
      const server = select.get(id);
      let error: string | null = null;
      if (MigrationService.isBackgroundPaused()) error = 'Начат перенос панели';
      else if (!server) error = 'Сервер не найден';
      else if (server.status === 'uninstalled') error = 'VPN не установлен';
      else {
        try {
          const result = await ProvisionService.requestSync(id);
          if (!result.success) error = 'Нода не приняла конфигурацию. Проверьте журнал ноды';
        } catch {
          error = 'Синхронизация не удалась. Проверьте журнал ноды';
        }
      }
      update.run(error ? 'failed' : 'done', error, job, id);
    }
  }
  const workers = await Promise.allSettled(Array.from({ length: Math.min(3, ids.length) }, worker));
  if (workers.some(w => w.status === 'rejected')) throw new Error('Ошибка записи результата');
  db.prepare('UPDATE sync_jobs SET finished_at=? WHERE id=?').run(new Date().toISOString(), job);
  const failed = Number(db.prepare("SELECT COUNT(*) AS count FROM sync_items WHERE job_id=? AND state='failed'").get(job)?.count);
  const cancelled = Number(db.prepare("SELECT COUNT(*) AS count FROM sync_items WHERE job_id=? AND state='cancelled'").get(job)?.count);
  EventService.log(failed ? 'warning' : 'info', 'sync.completed', `Синхронизация №${job}. Нод — ${ids.length}, ошибок — ${failed}, отменено — ${cancelled}`, {kind:'sync', id:job});
  LiveService.notify('servers');
}
