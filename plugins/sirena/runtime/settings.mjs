import { isIP } from 'node:net';
import { DEFAULT_SETTINGS, SETTINGS_KEY, clampInt, normalizeModules, parseJsonSafe } from './shared.mjs';

export function createSettings({ ctx }) {
  function getSettings() {
    const stored = parseJsonSafe(ctx.getSetting(SETTINGS_KEY) || '{}', {});
    const allowlist = Array.isArray(stored.allowlist_ips)
      ? stored.allowlist_ips.map((x) => String(x || '').trim()).filter((x) => isIP(x))
      : [];
    const tgSev = ['off', 'critical', 'high', 'medium'].includes(stored.telegram_min_severity)
      ? stored.telegram_min_severity
      : DEFAULT_SETTINGS.telegram_min_severity;
    return {
      poll_interval_sec: clampInt(stored.poll_interval_sec, 10, 300, DEFAULT_SETTINGS.poll_interval_sec),
      retention_days: clampInt(stored.retention_days, 1, 90, DEFAULT_SETTINGS.retention_days),
      max_events: clampInt(stored.max_events, 5000, 500000, DEFAULT_SETTINGS.max_events),
      telegram_min_severity: tgSev,
      ssh_bruteforce_threshold: clampInt(stored.ssh_bruteforce_threshold, 3, 200, DEFAULT_SETTINGS.ssh_bruteforce_threshold),
      port_scan_threshold: clampInt(stored.port_scan_threshold, 5, 500, DEFAULT_SETTINGS.port_scan_threshold),
      allowlist_ips: [...new Set(allowlist)],
      ignore_panel_ssh: stored.ignore_panel_ssh !== false,
      fail2ban_autoclose: stored.fail2ban_autoclose !== false,
    };
  }

  function saveSettings(patch) {
    const cur = getSettings();
    const allowlist = Array.isArray(patch.allowlist_ips)
      ? patch.allowlist_ips.map((x) => String(x || '').trim()).filter((x) => isIP(x))
      : cur.allowlist_ips;
    const tgSev = ['off', 'critical', 'high', 'medium'].includes(patch.telegram_min_severity)
      ? patch.telegram_min_severity
      : cur.telegram_min_severity;
    const next = {
      poll_interval_sec: clampInt(patch.poll_interval_sec, 10, 300, cur.poll_interval_sec),
      retention_days: clampInt(patch.retention_days, 1, 90, cur.retention_days),
      max_events: clampInt(patch.max_events, 5000, 500000, cur.max_events),
      telegram_min_severity: tgSev,
      ssh_bruteforce_threshold: clampInt(patch.ssh_bruteforce_threshold, 3, 200, cur.ssh_bruteforce_threshold),
      port_scan_threshold: clampInt(patch.port_scan_threshold, 5, 500, cur.port_scan_threshold),
      allowlist_ips: [...new Set(allowlist)],
      ignore_panel_ssh: patch.ignore_panel_ssh !== undefined ? Boolean(patch.ignore_panel_ssh) : cur.ignore_panel_ssh,
      fail2ban_autoclose: patch.fail2ban_autoclose !== undefined ? Boolean(patch.fail2ban_autoclose) : cur.fail2ban_autoclose,
    };
    ctx.setSetting(SETTINGS_KEY, JSON.stringify(next));
    return next;
  }

  return { getSettings, saveSettings };
}

export function registerSettingsRoutes({
  ctx, requireAdmin, getSettings, saveSettings, agentConfig, runNodeScript, readAgentReply, logEvent,
  notifyLive,
}) {
  const { router, asyncHandler, db, ssh, HttpError } = ctx;
  router.get('/settings', asyncHandler(async (req, res) => {
    requireAdmin(req);
    res.json(getSettings());
  }));

  router.put('/settings', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const updated = saveSettings(req.body || {});
    const servers = db.prepare(`
      SELECT s.* FROM servers s JOIN plg_sirena_nodes n ON n.server_id = s.id
      WHERE n.installed = 1 AND s.remote_panel_id IS NULL
    `).all();
    const failed = [];
    for (const server of servers) {
      try {
        await ssh.runExclusive(server.id, async () => {
          const node = db.prepare('SELECT modules_json FROM plg_sirena_nodes WHERE server_id = ? AND installed = 1').get(server.id);
          if (!node) return;
          const config = await agentConfig(server, normalizeModules(parseJsonSafe(node.modules_json, {})));
          const stdout = await runNodeScript(server, { SIRENA_MODE: 'configure' }, 30000, { config });
          if (!readAgentReply(stdout).running) throw new HttpError(502, 'Агент Сирены не запущен');
        });
      } catch (err) {
        failed.push(server.name);
        logEvent('error', `Не удалось применить настройки Сирены на ноде «${server.name}»: ${err.message}`, server.id);
      }
    }
    notifyLive();
    res.json({ ...updated, failed_nodes: failed });
  }));
}
