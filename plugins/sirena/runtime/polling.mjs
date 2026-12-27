import { CLOSED_ALERT_STATUSES, MAX_ALERTS_PER_SERVER, MAX_AUDIT_ACTIONS, nowIso } from './shared.mjs';

export function startPolling({
  ctx, getSettings, retention, behavior, refreshNodeCounters, releaseBlock, store, logEvent, isStopped,
  sources, pullNodeEvents, settleOfflineFail2ban, refreshStaleFail2ban, monitorFleet, alertEngine,
  runScheduledAudit, sendScheduledReports, ensureCollector,
}) {
  const { db, ssh, migration } = ctx;
  function runRetentionCleanup() {
    const settings = getSettings();
    const cutoff = new Date(Date.now() - settings.retention_days * 86400 * 1000).toISOString();
    // Срок и лимит относятся только к закрытым инцидентам.
    const closedPlaceholders = CLOSED_ALERT_STATUSES.map(() => '?').join(',');
    db.prepare(`DELETE FROM plg_sirena_alerts WHERE status IN (${closedPlaceholders}) AND last_seen_at < ?`).run(...CLOSED_ALERT_STATUSES, cutoff);
    db.prepare(`
      DELETE FROM plg_sirena_alerts WHERE id IN (
        SELECT id FROM (
          SELECT id, ROW_NUMBER() OVER (PARTITION BY server_id ORDER BY last_seen_at DESC, id DESC) AS position
          FROM plg_sirena_alerts WHERE status IN (${closedPlaceholders})
        ) WHERE position > ?
      )
    `).run(...CLOSED_ALERT_STATUSES, MAX_ALERTS_PER_SERVER);
    const removed = retention.batch(settings,true);
    retentionPending = removed.more;
    behavior.cleanup();
    retention.orphanCleanup();
    db.prepare('DELETE FROM plg_sirena_alert_events WHERE event_id NOT IN (SELECT id FROM plg_sirena_events) OR alert_id NOT IN (SELECT id FROM plg_sirena_alerts)').run();
    db.prepare('DELETE FROM plg_sirena_responses WHERE alert_id NOT IN (SELECT id FROM plg_sirena_alerts)').run();
    db.prepare('DELETE FROM plg_sirena_alert_notes WHERE alert_id NOT IN (SELECT id FROM plg_sirena_alerts)').run();
    db.exec(`DELETE FROM plg_sirena_sources WHERE NOT EXISTS (SELECT 1 FROM plg_sirena_events e
      WHERE e.server_id = plg_sirena_sources.server_id AND e.src_ip = plg_sirena_sources.ip)`);
    db.prepare('DELETE FROM plg_sirena_transitions WHERE ts < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_audit_history WHERE checked_at < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_decisions WHERE ts < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_block_history WHERE ts < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_audit_actions WHERE created_at < ?').run(cutoff);
    const auditTotal = Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_audit_actions').get()?.c || 0);
    if (auditTotal > MAX_AUDIT_ACTIONS) {
      db.prepare(`
        DELETE FROM plg_sirena_audit_actions WHERE id IN (
          SELECT id FROM plg_sirena_audit_actions ORDER BY id ASC LIMIT ?
        )
      `).run(auditTotal - MAX_AUDIT_ACTIONS);
    }
    refreshNodeCounters();
  }

  async function expireOldBlocks() {
    const expired = db.prepare("SELECT * FROM plg_sirena_blocks WHERE active = 1 AND expires_at IS NOT NULL AND expires_at <= ?").all(nowIso());
    for (const blk of expired) {
      const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(blk.server_id);
      if (server && !server.remote_panel_id) {
        try {
          await ssh.runExclusive(server.id, async () => {
            if (!db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE id = ? AND active = 1 AND expires_at = ?').get(blk.id, blk.expires_at)) return;
            await releaseBlock(server, blk, 'system', 'Истекла');
          });
        } catch {
          // Retry on the next poll.
        }
      } else {
        db.prepare('UPDATE plg_sirena_blocks SET active = 0 WHERE id = ?').run(blk.id);
      }
    }
  }

  let lastPollAt = 0;
  let lastCleanupAt = 0;
  let pollRunning = false;
  let retentionPending = false;
  let retentionTimer = null;

  function ingestionPaused() {
    const state=store.paused();
    if(state!==store.get('ingestion_paused',false)){
      store.set('ingestion_paused',state);
      logEvent(state?'warn':'info',state
        ?'Сирена · приём событий приостановлен до освобождения места. Проверьте защищённые дела и лимит хранения.'
        :'Сирена · приём событий возобновлён. Проверьте разрывы в источниках.');
    }
    return state;
  }

  function retentionError() {
    retentionPending=false;
    // A full disk may also prevent writing diagnostics in this database.
    try { store.set('archive_errors',store.get('archive_errors',0)+1); } catch { /* separate WAL */ }
    logEvent('warn','Сирена · не удалось обработать архив и сроки хранения. Проверьте доступное место.');
  }
  function continueRetention() {
    if (isStopped() || !retentionPending || retentionTimer || migration.isBackgroundPaused()) return;
    // One 512 KiB slice per 200 ms while catching up. It never opens a
    // connection to a monitored node. Stop when a full pass finds no work.
    retentionTimer=setTimeout(()=>{
      retentionTimer=null;
      if(isStopped() || !retentionPending || migration.isBackgroundPaused())return;
      try {
        retentionPending=retention.batch(getSettings()).more;
        continueRetention();
      } catch { retentionError(); }
    },200);
    retentionTimer.unref?.();
  }

  ctx.scheduleInterval(async () => {
    if (isStopped() || migration.isBackgroundPaused() || pollRunning) return;
    const settings = getSettings();
    const now = Date.now();
    if (now - lastPollAt < settings.poll_interval_sec * 1000) return;

    pollRunning = true;
    lastPollAt = now;
    try {
      if(!ingestionPaused()) {
        try {sources.readJournal();}
        catch {logEvent('warn','Сирена · журнал панели временно недоступен');}
        store.backfill();
      }
      const installed = db.prepare(`
        SELECT s.*, n.agent_version AS sirena_agent_version, n.modules_json AS sirena_modules_json
        FROM servers s
        JOIN plg_sirena_nodes n ON n.server_id = s.id
        WHERE n.installed = 1 AND s.remote_panel_id IS NULL
      `).all();

      for (const srv of installed) {
        if (isStopped() || migration.isBackgroundPaused() || store.paused()) break;
        await ensureCollector(srv);
        if (isStopped() || migration.isBackgroundPaused()) break;
        try {
          await pullNodeEvents(srv,{catchup:true});
        } catch {
          // error already recorded on node row
        }
      }

      if(!isStopped() && !migration.isBackgroundPaused() && !store.paused()) {
        try {settleOfflineFail2ban();}
        catch {logEvent('warn','Сирена · не удалось завершить ожидающие проверки Fail2ban');}
        try {await refreshStaleFail2ban();}
        catch {logEvent('warn','Сирена · не удалось обновить состояние Fail2ban');}
      }
      if(isStopped() || migration.isBackgroundPaused())return;
      const paused=ingestionPaused();
      try { if(!paused)monitorFleet(Date.now()); }
      catch { logEvent('warn','Сирена · не удалось проверить состояние агентов'); }
      alertEngine.flush();
      await expireOldBlocks();
      try { if(!paused && !isStopped())await runScheduledAudit(); }
      catch { logEvent('warn', 'Сирена · ошибка планировщика аудита'); }
      try { await sendScheduledReports(Date.now()); }
      catch { logEvent('warn', 'Сирена · не удалось сформировать отчёт'); }

      try {
        if (now - lastCleanupAt >= 15 * 60 * 1000) {
          runRetentionCleanup();
          lastCleanupAt = now;
        } else {
          retentionPending=retention.batch(settings).more;
        }
        continueRetention();
      } catch {retentionError();}
    } finally {
      pollRunning = false;
    }
  }, 15_000);

  return { ingestionPaused, stop: () => clearTimeout(retentionTimer) };
}
