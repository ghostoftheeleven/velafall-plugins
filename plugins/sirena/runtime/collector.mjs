import { isIP } from 'node:net';
import { lookup } from 'node:dns/promises';
import {
  DEFAULT_MODULES, PULL_END, PULL_START, STATUS_END, STATUS_START, extractMarked, normalizeModules, nowIso,
  parseJsonSafe,
} from './shared.mjs';

export function createCollector({
  ctx, getSettings, logEvent, notifyLive, AGENT_VERSION, AGENT_SCRIPT, DEPLOY_SCRIPT, PULL_SCRIPT,
}) {
  const { HttpError, ssh, db } = ctx;
  const UPGRADE_RETRY_COOLDOWN_MS = 10 * 60 * 1000;
  const upgradeRetryAfter = new Map();

  async function runNodeScript(server, envVars, timeoutMs = 90000, payloadObj = null, isUpgrade = false) {
    if (ctx.agent) {
      // Only data fields cross WSS. The collector and deployment scripts are local to the pinned worker.
      const mode = envVars.SIRENA_MODE;
      const operation = mode === 'install' ? (isUpgrade ? 'update' : 'install') : mode === 'remove' ? 'remove'
        : ['pull', 'status', 'ports', 'logs', 'hygiene', 'inventory', 'triage', 'fail2ban-status'].includes(mode) ? 'inspect' : 'apply';
      const payload = {
        mode,
        config: payloadObj?.config,
        version: mode === 'install' ? AGENT_VERSION : undefined,
        fail2ban: mode === 'fail2ban-install' ? payloadObj : undefined,
        cursor: envVars.SIRENA_CURSOR, limit: envVars.SIRENA_LIMIT, lookup: envVars.SIRENA_LOOKUP,
        lines: envVars.SIRENA_LOG_LINES, ip: envVars.SIRENA_TARGET_IP, user: envVars.SIRENA_TARGET_USER,
        pid: envVars.SIRENA_TARGET_PID, backend: envVars.SIRENA_BACKEND, automatic: envVars.SIRENA_AUTOMATIC,
        jail: envVars.SIRENA_F2B_JAIL, stop: envVars.SIRENA_F2B_STOP,
      };
      const result = await ctx.agent.run(server, operation, payload);
      if (result !== null) {
        if (result.code !== 0) throw new HttpError(502, 'Агент не выполнил операцию Сирены. Проверьте версию исполнителя и состояние службы.');
        return result.stdout || '';
      }
    }
    const creds = ssh.getCredentials(server);
    const exports = Object.entries(envVars)
      .filter(([, v]) => v !== undefined && v !== null)
      .map(([k, v]) => `${k}=${ssh.shellQuote(String(v))}`)
      .join(' ');
    const sudoPrefix = ssh.sudo(creds);
    let cmd;
    let stdinData = envVars.SIRENA_MODE === 'pull' ? PULL_SCRIPT : DEPLOY_SCRIPT;
    if (payloadObj !== null) {
      const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64');
      stdinData = `${DEPLOY_SCRIPT}\n@@DEMENTIA_SIRENA_PAYLOAD@@\n${payloadB64}\n`;
      // Большой payload (AGENT_SCRIPT + config > 128 КБ) нельзя передавать через переменную окружения:
      // Linux ограничивает один элемент argv/envp лимитом MAX_ARG_STRLEN (128 КБ → "Argument list too long").
      // Разделяем поток stdin во временные файлы (umask 077) и передаём путь через SIRENA_PAYLOAD_FILE.
      const wrapper = [
        'set -e',
        'umask 077',
        'd=$(mktemp -d /tmp/.sirena-run.XXXXXX)',
        'trap \'rm -rf "$d"\' EXIT',
        'awk -v s="$d/script.sh" -v p="$d/payload.b64" \'/^@@DEMENTIA_SIRENA_PAYLOAD@@$/{f=1;next}{print > (f?p:s)}\'',
        'SIRENA_PAYLOAD_FILE="$d/payload.b64" bash "$d/script.sh"',
      ].join('; ');
      cmd = `${sudoPrefix}env ${exports} bash -c ${ssh.shellQuote(wrapper)}`;
    } else {
      cmd = `${sudoPrefix}env ${exports} bash -s`;
    }
    const res = await ssh.executeCommand(creds, cmd, { input: stdinData, timeoutMs });
    if (res.code !== 0) {
      const msg = (res.stderr || res.stdout || `exit code ${res.code}`).trim().slice(0, 400);
      throw new HttpError(502, `Ошибка выполнения на ноде «${server.name}»: ${msg}`);
    }
    return res.stdout || '';
  }

  async function detectPanelClientIp(server) {
    if (ctx.agent?.enabled(server)) {
      // An ambiguous address cannot be safely excluded from automatic blocks.
      const url = ctx.agent.panelUrl(server);
      if (!url) return null;
      try {
        const name = new URL(url).hostname.replace(/^\[|\]$/g, '');
        if (isIP(name)) return name;
        const addresses = new Set((await lookup(name, { all: true })).map(entry => entry.address));
        return addresses.size === 1 ? [...addresses][0] : null;
      } catch {
        return null;
      }
    }
    try {
      const creds = ssh.getCredentials(server);
      const res = await ssh.executeCommand(creds, 'printf "%s" "${SSH_CLIENT%% *}"', { timeoutMs: 10000 });
      const ip = String(res.stdout || '').trim();
      return isIP(ip) ? ip : null;
    } catch {
      return null;
    }
  }

  async function agentConfig(server, modules) {
    const panelIp = await detectPanelClientIp(server);
    const settings = getSettings();
    return {
      modules,
      allowlist_ips: [...new Set([...settings.allowlist_ips, ...(panelIp && settings.ignore_panel_ssh ? [panelIp] : [])])],
      ssh_bruteforce_threshold: settings.ssh_bruteforce_threshold,
      port_scan_threshold: settings.port_scan_threshold,
      ignore_panel_ssh: settings.ignore_panel_ssh,
    };
  }

  function readAgentReply(stdout, cursor = null) {
    const raw = cursor === null
      ? extractMarked(stdout, STATUS_START, STATUS_END)
      : extractMarked(stdout, PULL_START, PULL_END);
    const data = parseJsonSafe(raw, null);
    const invalid = () => new HttpError(502, 'Некорректный ответ агента Сирены');
    if (typeof data?.running !== 'boolean' || typeof data.auditd_mode !== 'string') throw invalid();
    if (cursor === null) {
      if (typeof data.agent_version !== 'string' || !data.agent_version ||
          typeof data.firewall_backend !== 'string') throw invalid();
    } else {
      if (!Array.isArray(data.events) || data.events.length > 500) throw invalid();
      if (data.generation != null && (typeof data.generation !== 'string' || !/^[a-f0-9]{32}$/.test(data.generation))) throw invalid();
      for (const key of ['oldest_id','latest_id','gap_count']) {
        if (data[key] != null && (!Number.isSafeInteger(data[key]) || data[key] < 0)) throw invalid();
      }
      if (data.partial != null && typeof data.partial !== 'boolean') throw invalid();
      let maxId = cursor;
      for (const event of data.events) {
        if (!Number.isSafeInteger(event?.id) || event.id <= maxId) throw invalid();
        maxId = Math.max(maxId, event.id);
      }
      if (data.cursor !== maxId) throw invalid();
    }
    return data;
  }

  async function installNodeAgent(server, modules, { isUpgrade = false, previousVersion = '' } = {}) {
    const result = await ssh.runExclusive(server.id, async () => {
      const agentCfg = await agentConfig(server, modules);
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'install',
        SIRENA_MOD_AUDITD: modules.auditd ? '1' : '0',
      }, 150000, { agent: AGENT_SCRIPT, config: agentCfg }, isUpgrade);

      const st = readAgentReply(stdout);
      const now = nowIso();
      db.prepare(`
        INSERT INTO plg_sirena_nodes
          (server_id, installed, agent_version, auditd_mode, firewall_backend, modules_json, last_sync_at, last_error, status, installed_at)
        VALUES (?, 1, ?, ?, ?, ?, ?, NULL, ?, ?)
        ON CONFLICT(server_id) DO UPDATE SET
          last_cursor = CASE WHEN installed = 0 THEN 0 ELSE last_cursor END,
          installed_at = CASE WHEN installed = 0 THEN excluded.installed_at ELSE installed_at END,
          installed = 1,
          agent_version = excluded.agent_version,
          auditd_mode = excluded.auditd_mode,
          firewall_backend = excluded.firewall_backend,
          modules_json = excluded.modules_json,
          last_sync_at = excluded.last_sync_at,
          last_error = NULL,
          status = excluded.status
      `).run(
        server.id,
        st.agent_version || AGENT_VERSION,
        st.auditd_mode || 'unknown',
        st.firewall_backend || 'none',
        JSON.stringify(modules),
        now,
        st.running ? 'running' : 'stopped',
        now
      );
      return st;
    });

    upgradeRetryAfter.delete(server.id);
    const nextVersion = result.agent_version || AGENT_VERSION;
    if (isUpgrade) {
      const fromLabel = previousVersion ? `v${previousVersion} → ` : '';
      logEvent('info', `Автообновление агента Сирена SIEM на ноде «${server.name}» (${fromLabel}v${nextVersion}, auditd: ${result.auditd_mode || 'unknown'})`, server.id);
    } else {
      logEvent('info', `Установлен агент Сирена SIEM на ноду «${server.name}» (auditd: ${result.auditd_mode || 'unknown'})`, server.id);
    }
    notifyLive();
    return result;
  }

  async function ensureCollector(srv) {
    const previousVersion = String(srv.sirena_agent_version || '').trim();
    if (previousVersion === AGENT_VERSION || Date.now() < (upgradeRetryAfter.get(srv.id) || 0)) return;
    const modules = normalizeModules(parseJsonSafe(srv.sirena_modules_json || '{}', DEFAULT_MODULES));
    try {
      await installNodeAgent(srv, modules, { isUpgrade: true, previousVersion });
    } catch (err) {
      upgradeRetryAfter.set(srv.id, Date.now() + UPGRADE_RETRY_COOLDOWN_MS);
      const msg = String(err?.message || err || 'Ошибка автообновления агента').slice(0, 400);
      db.prepare('UPDATE plg_sirena_nodes SET last_error = ? WHERE server_id = ?').run(msg, srv.id);
    }
  }

  return {
    runNodeScript, installNodeAgent, ensureCollector, readAgentReply, detectPanelClientIp, agentConfig,
  };
}
