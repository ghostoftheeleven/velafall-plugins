// The host and server may share an id. Never mix the two history namespaces.
export function createSirenaFleet({
  db, transaction, agent, sources, getSettings, logEvent, sanitizeSingleLine,
  normalizeModules, parseJsonSafe, defaults, initial,
}) {
  function windowsFleet(now = Date.now(), details = false) {
    if (!agent?.windowsHosts) return [];
    const policies = new Map(db.prepare('SELECT * FROM plg_sirena_windows_policy').all().map(row => [row.host_id,row]));
    return agent.windowsHosts(details).map(host => {
      const policy = policies.get(host.id);
      const threshold = policy?.threshold ?? 10;
      const expectedRdp = !!policy?.expected_rdp;
      const m = host.sirena;
      const fresh = m?.enabled === true && m.windowMinutes === 15 && Number.isSafeInteger(m.sampledAt)
        && m.sampledAt <= now + 60000 && m.sampledAt >= now - 240000;
      const status = !host.enabled ? 'off' : !host.online ? 'offline' : !m?.enabled ? 'pending' : !fresh ? 'stale' : 'active';
      const checks = [];
      if (status === 'active') {
        const flag = (key,title,problem,fix) => {
          const value = m[key];
          checks.push({key,title,value:typeof value === 'boolean' ? value : null,
            level:typeof value !== 'boolean' ? 'unknown' : value === problem ? (key === 'rdp' ? 'warn' : 'high') : 'ok',fix});
        };
        flag('defender','Защита Defender в реальном времени',false,'Проверьте антивирус и политику защиты в реальном времени.');
        flag('firewall','Брандмауэр Windows',false,'Проверьте защиту всех сетевых профилей.');
        flag('rdp','Удалённый рабочий стол',true,'Если RDP необходим, ограничьте доступ доверенными адресами.');
        if (expectedRdp && m.rdp === true) checks.at(-1).level = 'ok';
        for (const [key,title,limit,fix] of [
          ['threats','Обнаружения Defender',1,'Проверьте журнал защиты Defender и результат обработки угроз.'],
          ['failedLogons','Неудачные входы',threshold,'Изучите события 4625 в журнале «Безопасность». Проверьте источники входов.'],
        ]) {
          const count = Number.isInteger(m[key]) && m[key] >= 0 && m[key] <= 1000 ? m[key] : null;
          checks.push({key,title,value:count,level:count === null ? 'unknown' : count >= limit ? 'high' : 'ok',fix});
        }
        if ('response' in m || 'signatureAgeDays' in m) {
          flag('tamperProtection','Защита Defender от изменений',false,'Проверьте политику защиты от изменений.');
          flag('uac','Контроль учётных записей',false,'Проверьте настройки UAC.');
          flag('secureBoot','Безопасная загрузка',false,'Проверьте совместимость оборудования и параметры UEFI.');
          if (m.rdp !== false) flag('nla','Проверка подлинности на уровне сети',false,'Проверьте политику NLA для RDP.');
          else checks.push({key:'nla',title:'NLA при отключённом RDP',level:'ok',value:'Не требуется'});
          for (const [key,title,limit,fix,days] of [
            ['signatureAgeDays','Возраст сигнатур, дней',3,'Обновите сигнатуры Defender.',true],
            ['lastQuickScanDays','После быстрой проверки, дней',8,'Запустите быструю проверку.',true],
            ['lastFullScanDays','После полной проверки, дней',31,'Согласуйте полную проверку в период низкой нагрузки.',true],
            ['lockouts','Блокировки учётных записей',1,'Проверьте события 4740 за 15 минут.',false],
            ['logClears','Очистки журнала безопасности',1,'Проверьте события 1102 за 15 минут и учётную запись инициатора.',false],
          ]) {
            const value = Number.isSafeInteger(m[key]) && m[key] >= 0 ? m[key] : null;
            checks.push({key,title,value,level:value === null ? 'unknown' : value < limit ? 'ok' : days ? 'warn' : 'high',fix});
          }
        }
      }
      return {
        ...(details && { jobs: (host.jobs ?? agent.windowsJobs?.(host.id) ?? []).slice(0, 10) }),
        response:m?.response === true && !!agent.enqueueWindows,
        auditAvailable:typeof m?.response === 'boolean' && !!agent.enqueueWindows,
        id:host.id,name:host.name,hostname:host.hostname,supported:!!m,enabled:host.enabled,lastSeen:host.lastSeen,
        sampledAt:status === 'active' ? new Date(m.sampledAt).toISOString() : null,
        status,threshold,expectedRdp,checks};
    });
  }

  // Write transitions, never one alert per poll. Unknown data cannot close a finding.
  function monitorFleet(now) {
    const current = new Map();
    const changes = [];
    const add = (key,title,state,host,check) => current.set(key,{title,state,host,check});
    for (const host of windowsFleet(now)) {
      if (!host.enabled) continue;
      const prefix = 'win/' + host.id + '/';
      const label = 'Windows · ' + sanitizeSingleLine(host.name,80) + ' · ';
      add(prefix+'connection',label+'связь с агентом',host.status !== 'active');
      for (const key of ['defender','firewall','rdp','threats','failedLogons','tamperProtection','uac','secureBoot','nla',
        'signatureAgeDays','lastQuickScanDays','lastFullScanDays','lockouts','logClears']) {
        const check = host.checks.find(c => c.key === key);
        add(prefix+key,label+(check?.title || key),!check || check.level === 'unknown' ? null : check.level !== 'ok',host,check);
      }
    }
    const grace = Math.max(90, 3 * getSettings().poll_interval_sec) * 1000;
    for (const node of getNodesList()) {
      if (!node.installed) continue;
      const synced = Date.parse(node.last_sync_at);
      add('linux/'+node.server_id+'/collector','Linux · '+sanitizeSingleLine(node.name,80)+' · состояние коллектора',
        node.status !== 'running' || !!node.last_error || !Number.isFinite(synced) || now - synced > grace);
    }
    const messages=[];
    transaction(()=>{
      const saved = new Set(db.prepare('SELECT issue FROM plg_sirena_health').all().map(r => r.issue));
      for (const [key,{state,title,host,check}] of current) {
        if (state === null || state === saved.has(key)) continue;
        if (host && check) changes.push({host,check,state,title});
        if (state) db.prepare('INSERT INTO plg_sirena_health(issue) VALUES (?)').run(key);
        else db.prepare('DELETE FROM plg_sirena_health WHERE issue=?').run(key);
        db.prepare('INSERT INTO plg_sirena_transitions(target,ts,warning,title) VALUES(?,?,?,?)')
          .run(key.split('/').slice(0,2).join('/'),new Date(now).toISOString(),Number(state),title);
        messages.push([state ? 'warn' : 'info', (state ? 'Сирена · предупреждение · ' : 'Сирена · восстановлено · ') + title]);
      }
      sources.windows(changes);
      for (const key of saved) if (!current.has(key)) db.prepare('DELETE FROM plg_sirena_health WHERE issue=?').run(key);
    });
    for (const args of messages) logEvent(...args);
  }

  function getNodesList() {
    const servers = db.prepare(`
      SELECT s.id, s.name, s.host, s.status AS server_status, n.*, b.count AS active_blocks
      FROM servers s
      LEFT JOIN plg_sirena_nodes n ON n.server_id = s.id
      LEFT JOIN (SELECT server_id, COUNT(*) AS count FROM plg_sirena_blocks WHERE active=1 GROUP BY server_id) b
        ON b.server_id = s.id
      WHERE s.remote_panel_id IS NULL ORDER BY s.id
    `).all();
    const staleMs = Math.max(90, 3 * getSettings().poll_interval_sec) * 1000;
    const now = Date.now();
    return servers.map(s => {
      const lastSync = Date.parse(s.last_sync_at);
      return {
        server_id: s.id,
        name: s.name,
        host: s.host,
        server_status: s.server_status,
        sync_stale: !!s.installed && (!Number.isFinite(lastSync) || now - lastSync > staleMs),
        installed: Boolean(s.installed),
        status: s.installed ? (s.status || 'stopped') : 'not_installed',
        agent_version: s.agent_version || '',
        auditd_mode: s.auditd_mode || 'unknown',
        firewall_backend: s.firewall_backend || 'none',
        modules: s.installed ? normalizeModules(parseJsonSafe(s.modules_json || '{}', defaults)) : {...initial},
        last_sync_at: s.last_sync_at || null,
        last_error: s.last_error || null,
        installed_at: s.installed_at || null,
        events_total: Number(s.events_total || 0),
        open_alerts: Number(s.open_alerts || 0),
        active_blocks: s.active_blocks || 0,
      };
    });
  }

  function fleetDetails() {
    const nodes = getNodesList();
    const hosts = windowsFleet(Date.now(), true);
    const history = new Map();
    function collect(key, item) {
      item.history = [];
      history.set(key, item.history);
    }
    for (const node of nodes) collect('linux/' + node.server_id, node);
    for (const host of hosts) collect('win/' + host.id, host);
    // Each key uses the (target,id) index. Never scan or rank the full transition log.
    const rows = db.prepare(`
      SELECT t.target, t.ts, t.warning, t.title
      FROM json_each(?) AS targets CROSS JOIN plg_sirena_transitions AS t
      WHERE t.id IN (
        SELECT id FROM plg_sirena_transitions
        WHERE target=targets.value ORDER BY id DESC LIMIT 10
      ) ORDER BY t.id DESC
    `).all(JSON.stringify([...history.keys()]));
    for (const { target, ...change } of rows) history.get(target).push(change);
    return { nodes, windows: hosts };
  }

  return { getNodesList, windowsFleet, monitorFleet, fleetDetails };
}
