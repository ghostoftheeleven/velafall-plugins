import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { register } from '../plugins/sirena/server.mjs';
import { mount } from '../plugins/sirena/client.mjs';

const noop = () => {};
const marked = (kind, data) =>
  `---DEMENTIA_SIRENA_${kind}---\n${JSON.stringify(data)}\n---END_DEMENTIA_SIRENA_${kind}---`;

function fixture(t, opts = {}) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`
    CREATE TABLE servers(id INTEGER PRIMARY KEY, name TEXT, host TEXT, ssh_port INTEGER, status TEXT, remote_panel_id INTEGER);
    INSERT INTO servers VALUES
      (1, 'EU-1', '10.0.0.1', 2222, 'online', NULL),
      (2, 'US-2', '10.0.0.2', 22, 'online', NULL);
  `);
  const handlers = {};
  const router = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
    router[method] = (path, fn) => { handlers[`${method}${path}`] = fn; };
  }
  const menus = [];
  const calls = [];
  const intervals = [];
  let settings;

  const ssh = {
    runExclusive: (_, fn) => fn(),
    getCredentials: (s) => s,
    sudo: () => '',
    shellQuote: (v) => `'${String(v).replace(/'/g, `'\\''`)}'`,
    async executeCommand(server, cmd, { input } = {}) {
      if (!input) return { code: 0, stdout: '198.51.100.250' };
      const [, encoded] = input.split('@@DEMENTIA_SIRENA_PAYLOAD@@');
      const payload = encoded ? JSON.parse(Buffer.from(encoded, 'base64').toString('utf8')) : null;
      const mode = cmd.match(/SIRENA_MODE='?([^'\s]+)'?/)?.[1] || '';
      calls.push({ serverId: server.id, mode, cmd, payload });

      if (mode === 'ports') {
        return {
          code: 0,
          stdout: marked('PORTS', {
            ports: [
              { protocol: 'tcp', bind_addr: '0.0.0.0', port: 2222, pid: 100, process_name: 'sshd', cmdline: '/usr/sbin/sshd', docker_container: '', external: true },
              { protocol: 'udp', bind_addr: '0.0.0.0', port: 51820, pid: 200, process_name: 'amneziawg-go', cmdline: 'amneziawg-go', docker_container: 'amnezia-awg', external: true },
              { protocol: 'tcp', bind_addr: '127.0.0.1', port: 5432, pid: 300, process_name: 'postgres', cmdline: 'postgres', docker_container: '', external: false },
              { protocol: 'tcp', bind_addr: '0.0.0.0', port: 4444, pid: 999, process_name: 'nc', cmdline: 'nc -lvp 4444', docker_container: '', external: true },
            ],
          }),
        };
      }
      if (mode === 'fail2ban-status' || mode === 'fail2ban-install' || mode === 'fail2ban-unban' || mode === 'fail2ban-remove') {
        const banned = mode === 'fail2ban-unban' ? [] : ['203.0.113.55'];
        return {
          code: 0,
          stdout: marked('FAIL2BAN', {
            installed: true,
            running: mode !== 'fail2ban-remove',
            version: 'Fail2Ban v1.0.2',
            config: payload ? { managed: true, bantime: String(payload.bantime), maxretry: String(payload.maxretry) } : { managed: true },
            jails: mode === 'fail2ban-remove' ? [] : [{ name: 'sshd', currently_failed: 2, total_failed: 15, currently_banned: banned.length, total_banned: 4, banned_ips: banned }],
          }),
        };
      }
      if (mode === 'triage') {
        return {
          code: 0,
          stdout: marked('TRIAGE', {
            hostname: server.name,
            uptime: 'up 10 days',
            who: 'root pts/0',
            top_processes: '999 1 root 12.0 0.5 00:10 nc -lvp 4444',
            sockets: 'LISTEN 0 128 0.0.0.0:4444',
            last: 'root pts/0 203.0.113.55',
            timers: 'systemd-tmpfiles-clean.timer',
          }),
        };
      }
      if (mode === 'hygiene') {
        return {
          code: 0,
          stdout: marked('HYGIENE', {
            score: 85,
            max_score: 100,
            checks: [
              { id: 'ssh_password_auth', title: 'Вход по паролю SSH отключён', status: 'pass', weight: 20, detail: 'PasswordAuthentication = no', fix: '' },
              { id: 'fail2ban', title: 'Защита Fail2ban', status: 'warn', weight: 15, detail: 'Остановлен', fix: 'Включите Fail2ban' },
            ],
          }),
        };
      }
      if (mode === 'block') {
        const ip = cmd.match(/SIRENA_TARGET_IP='([^']*)'/)?.[1] || '';
        return { code: 0, stdout: `BLOCKED:nftables:${ip}` };
      }
      if (mode === 'pull') {
        const nextEvents = Array.isArray(opts.pullQueue) && opts.pullQueue.length
          ? opts.pullQueue.shift()
          : [
              {
                id: 10,
                ts: new Date().toISOString(),
                category: 'web',
                event_type: 'http_500_spike',
                severity: 'medium',
                title: 'Всплеск 500 ошибок nginx',
                summary: 'upstream timeout sqlmap probe',
                src_ip: '203.0.113.77',
                mitre_tactic: 'Initial Access',
                mitre_technique: 'T1190',
                count: 1,
              },
            ];
        return {
          code: 0,
          stdout: marked('PULL', {
            running: true,
            auditd_mode: 'active',
            agent_version: '1.4.0',
            firewall_backend: 'nftables',
            cursor: nextEvents.reduce((m, e) => Math.max(m, Number(e.id) || 0), 0),
            events: nextEvents,
          }),
        };
      }
      return { code: 0, stdout: marked('STATUS', { running: true, auditd_mode: 'active', agent_version: '1.4.4', firewall_backend: 'nftables' }) };
    },
  };

  register({
    db,
    agent:opts.agent,
    ssh,
    router,
    asyncHandler: (fn) => fn,
    transaction: (fn) => fn(),
    parseId: Number,
    HttpError: class extends Error {
      constructor(code, message) { super(message); this.status = code; }
    },
    getSetting: () => settings,
    setSetting: (_, v) => { settings = v; },
    getUsedPorts: (server) => (server?.id === 1 ? new Set([51820]) : new Set()),
    events: { log: opts.log || noop },
    live: { notify: noop },
    telegram: { notify: async () => true },
    migration: { isBackgroundPaused: () => false },
    registerNodeBadges: noop,
    registerNodeTeardown: noop,
    registerUninstallBlocker: noop,
    registerMenu: (items) => menus.push(items),
    registerDashboardWidget: noop,
    scheduleInterval: (fn) => intervals.push(fn),
  });

  async function api(method, path, { secure, apiKey, params = {}, query = {}, body = {}, user = { username: 'analyst', role: 'admin' } } = {}) {
    const handler = handlers[`${method}${path}`];
    assert.ok(handler, `missing handler ${method}${path}`);
    let result;
    const headers = {};
    const res = {
      setHeader: (k, v) => { headers[k.toLowerCase()] = v; },
      json: (v) => { result = v; },
      send: (v) => { result = v; },
    };
    await handler({ params, query, body, user, secure, apiKey }, res);
    return { data: result, headers };
  }

  return { db, api, calls, menus, intervals };
}

test('Меню включает вкладку «Порты», сканирование и классификация портов с baseline', async (t) => {
  const { api, menus } = fixture(t);
  assert.ok(menus[0].some((m) => m.id === 'ports' && m.label === 'Порты'));

  const scan = await api('post', '/nodes/:id/ports/scan', { params: { id: '1' } });
  assert.equal(scan.data.count, 4);

  const list = await api('get', '/ports', { query: { server_id: '1' } });
  const byPort = new Map(list.data.ports.map((p) => [p.port, p]));
  assert.equal(byPort.get(2222).classification, 'panel');
  assert.equal(byPort.get(51820).classification, 'panel');
  assert.equal(byPort.get(5432).classification, 'local');
  assert.equal(byPort.get(4444).classification, 'unexpected');
  assert.equal(list.data.summary.unexpected, 1);

  const bl = await api('post', '/ports/baseline', {
    body: { server_id: 1, protocol: 'tcp', port: 4444, process_name: 'nc', comment: 'Тестовый стенд' },
  });
  assert.ok(bl.data.baseline.id);

  const after = await api('get', '/ports', { query: { server_id: '1' } });
  assert.equal(after.data.summary.unexpected, 0);
  assert.equal(after.data.ports.find((p) => p.port === 4444).classification, 'baseline');

  await api('delete', '/ports/baseline/:id', { params: { id: String(bl.data.baseline.id) } });
  const reverted = await api('get', '/ports', { query: { server_id: '1' } });
  assert.equal(reverted.data.summary.unexpected, 1);
});

test('Опциональный Fail2ban: настройка с ignoreip панели, статус, разбан и удаление', async (t) => {
  const { api, calls } = fixture(t);

  const cfg = await api('post', '/nodes/:id/fail2ban/configure', {
    params: { id: '1' },
    body: { bantime: 7200, findtime: 600, maxretry: 4, sshd_enabled: true, recidive_enabled: true },
  });
  assert.equal(cfg.data.fail2ban.running, true);
  const installCall = calls.find((c) => c.mode === 'fail2ban-install');
  assert.equal(installCall.payload.sshd_port, 2222);
  assert.ok(installCall.payload.ignoreip.includes('198.51.100.250'));

  await assert.rejects(
    api('post', '/nodes/:id/fail2ban/unban', { params: { id: '1' }, body: { jail: 'bad;jail', ip: '203.0.113.55' } }),
    { status: 400 },
  );

  const unban = await api('post', '/nodes/:id/fail2ban/unban', {
    params: { id: '1' },
    body: { jail: 'sshd', ip: '203.0.113.55' },
  });
  assert.equal(unban.data.fail2ban.jails[0].currently_banned, 0);

  const list = await api('get', '/fail2ban');
  assert.equal(list.data.nodes[0].installed, true);
});

test('Активное расследование: создание карточки, привязка/отвязка событий, заметки, Triage и экспорт', async (t) => {
  const { db, api } = fixture(t);
  const now = new Date().toISOString();
  const ev1 = Number(db.prepare(`
    INSERT INTO plg_sirena_events (server_id, ts, category, event_type, severity, title, summary, src_ip, username, process_name, mitre_tactic, mitre_technique)
    VALUES (1, ?, 'ssh', 'ssh_failed', 'high', 'Перебор SSH', 'root failed', '203.0.113.99', 'root', 'sshd', 'Credential Access', 'T1110')
  `).run(now).lastInsertRowid);
  const ev2 = Number(db.prepare(`
    INSERT INTO plg_sirena_events (server_id, ts, category, event_type, severity, title, summary, src_ip, process_name)
    VALUES (1, ?, 'network', 'listen_added', 'high', 'Открыт порт 4444', 'nc -lvp 4444', '203.0.113.99', 'nc')
  `).run(now).lastInsertRowid);

  const created = await api('post', '/alerts', {
    body: {
      server_id: 1,
      title: 'Подозрительная активность с 203.0.113.99',
      severity: 'critical',
      src_ip: '203.0.113.99',
      hypothesis: 'Возможный подбор пароля и бэкдор на порту 4444',
      tags: ['ssh', 'backdoor'],
      event_ids: [ev1],
    },
  });
  const alertId = created.data.alert.id;
  assert.equal(created.data.alert.is_manual, true);
  assert.equal(created.data.events.length, 1);
  assert.ok(created.data.suggested_events.some((e) => e.id === ev2));

  const linked = await api('post', '/alerts/:id/events', {
    params: { id: String(alertId) },
    body: { event_ids: [ev2], note: 'Связанный бэкдор' },
  });
  assert.equal(linked.data.linked, 1);
  assert.equal(linked.data.events.length, 2);
  assert.ok(linked.data.iocs.processes.includes('nc'));

  const noted = await api('post', '/alerts/:id/notes', {
    params: { id: String(alertId) },
    body: { title: 'Проверка процесса', content: 'Подтверждён неавторизованный запуск nc' },
  });
  assert.equal(noted.data.notes.length, 1);

  const triaged = await api('post', '/alerts/:id/triage', { params: { id: String(alertId) } });
  assert.equal(triaged.data.notes.length, 2);
  assert.ok(triaged.data.timeline.some((x) => x.kind === 'triage'));

  const patched = await api('patch', '/alerts/:id', {
    params: { id: String(alertId) },
    body: { status: 'contained', resolution_note: 'Процесс убит, IP заблокирован' },
  });
  assert.equal(patched.data.alert.status, 'contained');

  const md = await api('get', '/alerts/:id/export', { params: { id: String(alertId) }, query: { format: 'md' } });
  assert.ok(md.data.includes('Подозрительная активность с 203.0.113.99'));
  assert.ok(md.data.includes('On-Demand Triage'));

  const unlinked = await api('delete', '/alerts/:id/events/:eventId', {
    params: { id: String(alertId), eventId: String(ev2) },
  });
  assert.equal(unlinked.data.events.length, 1);
});

for (const [needle, titles] of [
  ['a_b', ['axb', 'a_b', 'A_B']],
  ['%', ['обычное', '10%', '20%']],
  ['ошибка', ['норма', 'Ошибка входа', 'ОШИБКА записи']],
]) {
  test(`Корреляция и поиск: буквальное совпадение «${needle}» без учёта регистра`, async (t) => {
    const pullQueue = titles.map((title, i) => [{ id: i + 1, title, ts: new Date().toISOString(),
      category: 'web', event_type: 'test_event', severity: 'info', count: 1 }]);
    const { db, api } = fixture(t, { pullQueue });
    db.prepare("INSERT INTO plg_sirena_nodes (server_id, installed, status) VALUES (1, 1, 'running')").run();
    const { data: { rule } } = await api('post', '/rules', {
      body: { name: 'Порог', match_text: needle, threshold: 2, window_sec: 300, severity: 'medium' },
    });
    for (const hits of [0, 0, 1]) {
      await api('post', '/nodes/:id/sync', { params: { id: '1' } });
      assert.equal(db.prepare('SELECT hit_count FROM plg_sirena_custom_rules WHERE id=?').get(rule.id).hit_count, hits);
    }
    assert.equal((await api('get', '/events', { query: { q: needle } })).data.events.length, 2);
  });
}

test('IP Pivot, Глобальный бан, Аудит гигиены, Пользовательские правила и MITRE матрица', async (t) => {
  const { db, api } = fixture(t);
  db.prepare("INSERT INTO plg_sirena_nodes (server_id, installed, status) VALUES (1, 1, 'running'), (2, 1, 'running')").run();

  // Пользовательское правило
  const rule = await api('post', '/rules', {
    body: { name: 'SQLMap 500', category: 'web', match_text: 'sqlmap', threshold: 1, window_sec: 300, severity: 'critical' },
  });
  assert.ok(rule.data.rule.id);

  // Sync ноды 1 — должно сработать пользовательское правило
  const sync = await api('post', '/nodes/:id/sync', { params: { id: '1' } });
  assert.equal(sync.data.pulled, 1);
  assert.ok(sync.data.alerts_created >= 1);

  // MITRE ATT&CK матрица
  const mitre = await api('get', '/analytics/mitre', { query: { days: '7' } });
  assert.ok(mitre.data.matrix.some((m) => m.technique === 'T1190'));

  // IP Pivot + Глобальный бан
  const pivot = await api('get', '/pivot/ip/:ip', { params: { ip: '203.0.113.77' } });
  assert.equal(pivot.data.events.length, 1);

  const gban = await api('post', '/response/block-ip-global', { body: { ip: '203.0.113.77', ttl_minutes: 60 } });
  assert.equal(gban.data.blocked.length, 2);
  assert.equal(gban.data.failed.length, 0);

  // Защита от бана локального IP
  await assert.rejects(api('post', '/response/block-ip-global', { body: { ip: '127.0.0.1' } }), { status: 400 });

  // Аудит гигиены
  const hyg = await api('post', '/nodes/:id/hygiene/scan', { params: { id: '1' } });
  assert.equal(hyg.data.score, 85);
  const hygList = await api('get', '/hygiene');
  assert.equal(hygList.data.nodes[0].score, 85);
});

test('Клиент UI: вкладка «Порты» отображает снимок и классификацию', async () => {
  const listeners = { container: {}, document: {} };
  const container = {
    innerHTML: '',
    addEventListener: (t, fn) => { (listeners.container[t] ||= []).push(fn); },
    removeEventListener: noop,
    querySelector: () => null,
    contains: () => true,
  };
  const prevDoc = globalThis.document;
  const prevEl = globalThis.HTMLElement;
  globalThis.document = { activeElement: null, addEventListener: noop, removeEventListener: noop };
  globalThis.HTMLElement = class {};

  const dispose = mount(container, {
    pluginId: 'sirena',
    section: 'ports',
    readOnly: false,
    apiFetch: async (path) => {
      if (path.includes('/ports')) {
        return {
          summary: { total: 2, external: 2, unexpected: 1, panel: 1, baseline: 0 },
          ports: [
            { server_id: 1, server_name: 'EU-1', protocol: 'tcp', bind_addr: '0.0.0.0', port: 4444, pid: 999, process_name: 'nc', cmdline: 'nc -lvp 4444', docker_container: '', external: true, classification: 'unexpected', last_seen_at: new Date().toISOString() },
          ],
        };
      }
      if (path.endsWith('/nodes')) return { nodes: [{ server_id: 1, name: 'EU-1', host: '10.0.0.1' }] };
      return {};
    },
    toast: noop,
    confirm: async () => true,
  });

  try {
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(container.innerHTML.includes('Порты нод'));
    assert.ok(container.innerHTML.includes('TCP/4444'));
    assert.ok(container.innerHTML.includes('Неожиданный'));
    assert.ok(container.innerHTML.includes('В расследование'));
  } finally {
    dispose();
    if (prevDoc === undefined) delete globalThis.document; else globalThis.document = prevDoc;
    if (prevEl === undefined) delete globalThis.HTMLElement; else globalThis.HTMLElement = prevEl;
  }
});

test('Новая установка начинает с трёх лёгких источников, повторная без параметров сохраняет выбор', async (t)=>{
  const {api,calls}=fixture(t);
  const install=modules=>api('post','/nodes/:id/install',{params:{id:'1'},body:{modules}});
  const selected=()=>Object.entries(calls.filter(c=>c.mode==='install').at(-1).payload.config.modules).filter(([,v])=>v).map(([k])=>k).sort();
  await install();
  assert.deepEqual(selected(),['fim','ssh','systemd']);
  await install({network:true,fim:false});
  await install();
  assert.deepEqual(selected(),['network','ssh','systemd']);
  await assert.rejects(install({network:'false'}),{status:400});
  await assert.rejects(install({network:false,ssh:false,systemd:false}),{status:400});
  assert.equal(calls.filter(c=>c.mode==='install').length,3);
});

test('Установка агента передаёт большой payload через файл (SIRENA_PAYLOAD_FILE), не падая с Argument list too long', async (t) => {
  const { api, calls } = fixture(t);
  await api('post', '/nodes/:id/install', { params: { id: '1' }, body: { modules: { ssh: true, auditd: true } } });
  const installCall = calls.find((c) => c.mode === 'install');
  assert.ok(installCall, 'install call recorded');
  assert.ok(installCall.cmd.includes('SIRENA_PAYLOAD_FILE='), 'uses SIRENA_PAYLOAD_FILE instead of huge env var');
  assert.ok(!installCall.cmd.includes('SIRENA_PAYLOAD_B64='), 'does not pass payload via SIRENA_PAYLOAD_B64 env var');

  // Проверяем реальное выполнение bash-обёртки с payload > 200 КБ (выше лимита Linux MAX_ARG_STRLEN = 128 КБ)
  const bigPayload = Buffer.from(JSON.stringify({ blob: 'x'.repeat(220 * 1024) }), 'utf8').toString('base64');
  const script = 'python3 -c \'import os,json,base64; d=json.loads(base64.b64decode(open(os.environ["SIRENA_PAYLOAD_FILE"]).read())); print(len(d["blob"]))\'';
  const stdinData = `${script}\n@@DEMENTIA_SIRENA_PAYLOAD@@\n${bigPayload}\n`;
  const wrapper = [
    'set -e',
    'umask 077',
    'd=$(mktemp -d /tmp/.sirena-run.XXXXXX)',
    'trap \'rm -rf "$d"\' EXIT',
    'awk -v s="$d/script.sh" -v p="$d/payload.b64" \'/^@@DEMENTIA_SIRENA_PAYLOAD@@$/{f=1;next}{print > (f?p:s)}\'',
    'SIRENA_PAYLOAD_FILE="$d/payload.b64" bash "$d/script.sh"',
  ].join('; ');
  const run = spawnSync('bash', ['-c', wrapper], { input: stdinData, encoding: 'utf8' });
  assert.equal(run.status, 0, `wrapper failed: ${run.stderr}`);
  assert.equal(run.stdout.trim(), String(220 * 1024));
});

test('Фоновый планировщик автоматически обновляет устаревшего агента на установленных нодах, сохраняя модули', async (t) => {
  const { db, calls, intervals } = fixture(t);
  assert.equal(intervals.length, 1, 'scheduler interval registered');

  // Нода 1 уже установлена со старой версией 1.1.0 и отключённым модулем docker
  db.prepare(`
    INSERT INTO plg_sirena_nodes (server_id, installed, agent_version, auditd_mode, firewall_backend, modules_json, status)
    VALUES (1, 1, '1.1.0', 'active', 'nftables', ?, 'running')
  `).run(JSON.stringify({ ssh: true, auditd: true, docker: false }));

  await intervals[0]();

  const modesForNode1 = calls.filter((c) => c.serverId === 1).map((c) => c.mode);
  assert.equal(modesForNode1[0], 'install', 'outdated node is upgraded before pull');
  assert.equal(modesForNode1[1], 'pull', 'pull runs after upgrade');

  const upgradeCall = calls.find((c) => c.serverId === 1 && c.mode === 'install');
  assert.equal(upgradeCall.payload.config.modules.docker, false, 'saved modules preserved on auto-upgrade');

  const row = db.prepare('SELECT agent_version, last_error FROM plg_sirena_nodes WHERE server_id = 1').get();
  assert.equal(row.agent_version, '1.4.4');
  assert.equal(row.last_error, null);
});

test('Клиент UI: кнопка Fail2ban на ноде открывает модальное окно настройки Fail2ban', async () => {
  const listeners = { container: {}, document: {} };
  const container = {
    innerHTML: '',
    addEventListener: (t, fn) => { (listeners.container[t] ||= []).push(fn); },
    removeEventListener: noop,
    querySelector: () => null,
    contains: () => true,
  };
  const prevDoc = globalThis.document;
  const prevEl = globalThis.HTMLElement;
  globalThis.document = { activeElement: null, addEventListener: noop, removeEventListener: noop };
  globalThis.HTMLElement = class {};

  const dispose = mount(container, {
    pluginId: 'sirena',
    section: 'nodes',
    readOnly: false,
    apiFetch: async (path) => {
      if (path.endsWith('/nodes')) {
        return { nodes: [{ server_id: 1, name: 'EU-1', host: '10.0.0.1', installed: true, status: 'running', agent_version: '1.4.4', modules: { ssh: true, fim: true, docker: false } }] };
      }
      if (path.endsWith('/fail2ban')) {
        return { nodes: [{ server_id: 1, installed: true, running: true, version: 'Fail2Ban v1.0.2', jails: [] }] };
      }
      if (path.endsWith('/hygiene')) return { nodes: [] };
      return {};
    },
    toast: noop,
    confirm: async () => true,
  });

  try {
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(container.innerHTML.includes('data-node-fail2ban="1"'));
    const fakeBtn = {
      dataset: { nodeFail2ban: '1' },
      hasAttribute: (attr) => attr === 'data-node-fail2ban',
      closest: (sel) => (sel.includes('[data-node-fail2ban]') ? fakeBtn : null),
    };
    for (const fn of listeners.container.click || []) {
      await fn({ target: fakeBtn, stopPropagation: noop, preventDefault: noop });
    }
    assert.ok(container.innerHTML.includes('Fail2ban: EU-1'), 'Fail2ban modal opened on click');
    assert.ok(container.innerHTML.includes('data-f2b-apply="1"'), 'Fail2ban apply button rendered');
  } finally {
    dispose();
    if (prevDoc === undefined) delete globalThis.document; else globalThis.document = prevDoc;
    if (prevEl === undefined) delete globalThis.HTMLElement; else globalThis.HTMLElement = prevEl;
  }
});

test('Аудит: маркеры DEPLOY_SCRIPT, поиск по MITRE, защита от гостя и fail-closed глобальный бан', async (t) => {
  const { api, db } = fixture(t);

  // 1. Все GET-маршруты закрыты для гостя (403)
  const guest = { username: 'guest', role: 'guest' };
  for (const path of ['/overview', '/nodes', '/nodes/:id/logs', '/events', '/alerts', '/ports', '/fail2ban', '/hygiene', '/rules']) {
    await assert.rejects(
      () => api('get', path, { params: { id: '1' }, user: guest }),
      (err) => err.status === 403,
      `guest must be rejected on GET ${path}`,
    );
  }
  await assert.rejects(
    () => api('get', '/pivot/ip/:ip', { params: { ip: '203.0.113.10' }, user: guest }),
    (err) => err.status === 403,
    'guest must be rejected on GET /pivot/ip/:ip',
  );

  // 2. Поиск по q находит события по mitre_technique (клик по матрице MITRE ATT&CK)
  db.prepare(`
    INSERT INTO plg_sirena_events (server_id, node_event_id, ts, category, event_type, severity, title, summary, mitre_tactic, mitre_technique)
    VALUES (1, 1, ?, 'ssh', 'ssh_failed', 'high', 'Неудачный вход SSH', 'IP 203.0.113.9', 'Credential Access', 'T1110')
  `).run(new Date().toISOString());
  const byMitre = await api('get', '/events', { query: { q: 'T1110' } });
  assert.equal(byMitre.data.events.length, 1);
  assert.equal(byMitre.data.events[0].mitre_technique, 'T1110');

  // 3. Проверка маркеров DEPLOY_SCRIPT: HYGIENE_END совпадает с серверной константой
  const serverSrc = (await import('node:fs')).readFileSync(new URL('../plugins/sirena/server.mjs', import.meta.url), 'utf8');
  assert.ok(serverSrc.includes("'HYGIENE_END=---END_DEMENTIA_SIRENA_HYGIENE---'"), 'HYGIENE_END in DEPLOY_SCRIPT matches HYGIENE_END constant');
});

test('Аудит UI: вкладка Аналитика с матрицей MITRE ATT&CK рендерится без ReferenceError', async () => {
  const container = {
    innerHTML: '',
    addEventListener: noop,
    removeEventListener: noop,
    querySelector: () => null,
    contains: () => true,
  };
  const prevDoc = globalThis.document;
  const prevEl = globalThis.HTMLElement;
  globalThis.document = { activeElement: null, addEventListener: noop, removeEventListener: noop };
  globalThis.HTMLElement = class {};

  const dispose = mount(container, {
    pluginId: 'sirena',
    section: 'analytics',
    readOnly: false,
    apiFetch: async (path) => {
      if (path.includes('/analytics/mitre')) {
        return { days: 7, matrix: [{ tactic: 'Credential Access', technique: 'T1110', events: 12, alerts: 2, max_severity: 'high' }] };
      }
      if (path.includes('/analytics')) {
        return {
          days: 7,
          total_events: 12,
          total_alerts: 2,
          open_alerts: 1,
          affected_nodes: 1,
          daily: [{ date: '2026-12-14', events: 12, alerts: 2 }],
          categories: [{ category: 'ssh', count: 12 }],
          groups: [],
          actions: [{ ts: '2026-12-14T10:00:00Z', action: 'fail2ban_configure', actor: 'admin', detail: 'Настроен Fail2ban' }],
        };
      }
      return {};
    },
    toast: noop,
    confirm: async () => true,
  });

  try {
    await new Promise((r) => setTimeout(r, 40));
    assert.ok(container.innerHTML.includes('Матрица MITRE ATT&amp;CK'), 'MITRE matrix rendered');
    assert.ok(container.innerHTML.includes('за 7 дн.'), 'state.days rendered without ReferenceError');
    assert.ok(container.innerHTML.includes('T1110'), 'MITRE technique rendered');
    assert.ok(container.innerHTML.includes('Настройка Fail2ban'), 'v1.4 action label localized');
  } finally {
    dispose();
    if (prevDoc === undefined) delete globalThis.document; else globalThis.document = prevDoc;
    if (prevEl === undefined) delete globalThis.HTMLElement; else globalThis.HTMLElement = prevEl;
  }
});

test('SSH brute-force: базовый порог 6, Fail2ban по умолчанию maxretry=5, и подавление инцидента при активном бане Fail2ban', async (t) => {
  const now = new Date().toISOString();
  const pullQueue = [
    // Batch 1: 5 попыток с 198.51.100.10 — порог 6 не достигнут, инцидента быть не должно
    [
      { id: 1, ts: now, category: 'ssh', event_type: 'ssh_failed', severity: 'medium', title: 'Неудачный вход SSH (5x)', summary: 'root', src_ip: '198.51.100.10', username: 'root', count: 5 },
    ],
    // Batch 2: 6-я попытка с 198.51.100.10 (не в бане Fail2ban) — инцидент создаётся
    [
      { id: 2, ts: now, category: 'ssh', event_type: 'ssh_failed', severity: 'low', title: 'Неудачный вход SSH', summary: 'root', src_ip: '198.51.100.10', username: 'root', count: 1 },
    ],
    // Batch 3: 6 попыток с 198.51.100.20 + fail2ban_ban в том же батче — инцидент НЕ создаётся
    [
      { id: 3, ts: now, category: 'ssh', event_type: 'ssh_failed', severity: 'high', title: 'Неудачный вход SSH (6x)', summary: 'root', src_ip: '198.51.100.20', username: 'root', count: 6 },
      { id: 4, ts: now, category: 'firewall', event_type: 'fail2ban_ban', severity: 'medium', title: 'Fail2ban Ban: 198.51.100.20 (sshd)', summary: 'Jail: sshd', src_ip: '198.51.100.20', count: 1 },
    ],
    // Batch 4: 6 попыток с 203.0.113.55, который уже в снимке Fail2ban (banned_ips) — инцидент НЕ создаётся
    [
      { id: 5, ts: now, category: 'ssh', event_type: 'ssh_failed', severity: 'high', title: 'Неудачный вход SSH (6x)', summary: 'root', src_ip: '203.0.113.55', username: 'root', count: 6 },
    ],
    // Batch 5: unban для 198.51.100.20 и новая серия из 6 попыток — инцидент создаётся
    [
      { id: 6, ts: now, category: 'firewall', event_type: 'fail2ban_unban', severity: 'info', title: 'Fail2ban Unban: 198.51.100.20 (sshd)', summary: 'Jail: sshd', src_ip: '198.51.100.20', count: 1 },
      { id: 7, ts: now, category: 'ssh', event_type: 'ssh_failed', severity: 'high', title: 'Неудачный вход SSH (6x)', summary: 'root', src_ip: '198.51.100.20', username: 'root', count: 6 },
    ],
  ];

  const { db, api, calls } = fixture(t, { pullQueue });
  const st = await api('get', '/settings');
  assert.equal(st.data.ssh_bruteforce_threshold, 6);

  // Проверяем дефолтный maxretry = 5 при настройке Fail2ban без явного maxretry
  await api('post', '/nodes/:id/fail2ban/configure', { params: { id: '1' }, body: {} });
  const installCall = calls.find((c) => c.mode === 'fail2ban-install');
  assert.equal(installCall.payload.maxretry, 5);

  db.prepare(`INSERT INTO plg_sirena_nodes (server_id, installed, status) VALUES (1, 1, 'running')`).run();

  // Инциденты перебора ждут свежей проверки Fail2ban: старим снимок, чтобы синхронизация запрашивала статус
  const ageF2b = () => db.exec("UPDATE plg_sirena_node_fail2ban SET last_checked_at='2000-01-01T00:00:00.000Z'");
  const syncAged = async () => { ageF2b(); return api('post', '/nodes/:id/sync', { params: { id: '1' } }); };

  // Batch 1: 5 попыток — инцидента нет
  await syncAged();
  const alerts1 = db.prepare("SELECT * FROM plg_sirena_alerts WHERE rule_id = 'ssh_bruteforce'").all();
  assert.equal(alerts1.length, 0);

  // Batch 2: 6-я попытка — инцидент создан для 198.51.100.10
  await syncAged();
  const alerts2 = db.prepare("SELECT src_ip FROM plg_sirena_alerts WHERE rule_id = 'ssh_bruteforce'").all();
  assert.deepEqual(alerts2.map((a) => a.src_ip), ['198.51.100.10']);

  // Batch 3: 198.51.100.20 забанен Fail2ban в том же батче — инцидента для него нет
  await syncAged();
  const alerts3 = db.prepare("SELECT src_ip FROM plg_sirena_alerts WHERE rule_id = 'ssh_bruteforce'").all();
  assert.deepEqual(alerts3.map((a) => a.src_ip), ['198.51.100.10']);

  // Batch 4: 203.0.113.55 уже в banned_ips снимка Fail2ban — инцидента для него нет
  await syncAged();
  const alerts4 = db.prepare("SELECT src_ip FROM plg_sirena_alerts WHERE rule_id = 'ssh_bruteforce'").all();
  assert.deepEqual(alerts4.map((a) => a.src_ip), ['198.51.100.10']);

  // Batch 5: после fail2ban_unban новая серия из 6 попыток с 198.51.100.20 создаёт инцидент
  await syncAged();
  const alerts5 = db.prepare("SELECT src_ip FROM plg_sirena_alerts WHERE rule_id = 'ssh_bruteforce' ORDER BY id ASC").all();
  assert.deepEqual(alerts5.map((a) => a.src_ip), ['198.51.100.10', '198.51.100.20']);
});

test('Теги инцидентов на событиях и поиск событий из карточки инцидента по #ID, процессу, пользователю и event_type', async (t) => {
  const now = new Date().toISOString();
  const pullQueue = [
    [
      { id: 1, ts: now, category: 'ssh', event_type: 'ssh_failed', severity: 'high', title: 'Неудачный вход SSH (6x)', summary: 'admin', src_ip: '198.51.100.42', username: 'deploy_bot', process_name: 'sshd', count: 6 },
    ],
  ];
  const { db, api } = fixture(t, { pullQueue });
  db.prepare(`INSERT INTO plg_sirena_nodes (server_id, installed, status) VALUES (1, 1, 'running')`).run();

  // Создаём инцидент через корреляцию
  await api('post', '/nodes/:id/sync', { params: { id: '1' } });
  const alert = db.prepare("SELECT * FROM plg_sirena_alerts WHERE rule_id = 'ssh_bruteforce'").get();
  assert.ok(alert?.id, 'ssh_bruteforce alert created');

  // Привязываем вручную событие с ДРУГОЙ ноды и БЕЗ src_ip (например, FIM/exec)
  const extraEvId = Number(db.prepare(`
    INSERT INTO plg_sirena_events (server_id, ts, category, event_type, severity, title, summary, username, process_name)
    VALUES (2, ?, 'fim', 'fim_modified', 'high', 'Изменён /etc/shadow', 'hash changed', 'auditor_x', 'custom_daemon')
  `).run(now).lastInsertRowid);
  await api('post', '/alerts/:id/events', { params: { id: String(alert.id) }, body: { event_ids: [extraEvId] } });

  // 1) Поиск по alert_id находит оба события (включая событие с другой ноды без src_ip) и отдаёт alert_ids
  const byAlert = await api('get', '/events', { query: { alert_id: String(alert.id) } });
  assert.equal(byAlert.data.events.length, 2);
  assert.ok(byAlert.data.events.every((e) => Array.isArray(e.alert_ids) && e.alert_ids.includes(Number(alert.id))));

  // 2) Поиск по тегу инцидента (#ID и inc:ID)
  const byHashTag = await api('get', '/events', { query: { q: `#${alert.id}` } });
  assert.equal(byHashTag.data.events.length, 2);
  const byIncTag = await api('get', '/events', { query: { q: `inc:${alert.id}` } });
  assert.equal(byIncTag.data.events.length, 2);

  // 3) Поиск по process_name, username и event_type через q
  const byProc = await api('get', '/events', { query: { q: 'custom_daemon' } });
  assert.deepEqual(byProc.data.events.map((e) => e.id), [extraEvId]);
  const byUser = await api('get', '/events', { query: { q: 'auditor_x' } });
  assert.deepEqual(byUser.data.events.map((e) => e.id), [extraEvId]);
  const byType = await api('get', '/events', { query: { q: 'fim_modified' } });
  assert.deepEqual(byType.data.events.map((e) => e.id), [extraEvId]);

  // 4) После отвязки события тег инцидента снимается
  await api('delete', '/alerts/:id/events/:eventId', { params: { id: String(alert.id), eventId: String(extraEvId) } });
  const afterUnlink = await api('get', '/events', { query: { q: `#${alert.id}` } });
  assert.equal(afterUnlink.data.events.length, 1);
  assert.ok(!afterUnlink.data.events.some((e) => e.id === extraEvId));
});

test('RBAC: operator управляет инцидентами, но admin-only операции возвращают 403', async (t) => {
  const { db, api } = fixture(t);
  const operator = { username: 'incident-operator', role: 'operator' };
  const forbidden = [
    ['post', '/nodes/:id/install', { params: { id: '1' } }],
    ['post', '/nodes/:id/remove', { params: { id: '1' } }],
    ['get', '/settings', {}],
    ['put', '/settings', { body: {} }],
    ['get', '/exclusions', {}],
    ['post', '/exclusions', { body: { category: 'ssh' } }],
    ['patch', '/exclusions/:id', { params: { id: '1' }, body: { enabled: false } }],
    ['delete', '/exclusions/:id', { params: { id: '1' } }],
    ['get', '/rules', {}],
    ['post', '/rules', { body: { name: 'rule', category: 'ssh' } }],
    ['patch', '/rules/:id', { params: { id: '1' }, body: { enabled: false } }],
    ['delete', '/rules/:id', { params: { id: '1' } }],
    ['get', '/fail2ban', {}],
    ['post', '/nodes/:id/fail2ban/refresh', { params: { id: '1' } }],
    ['post', '/nodes/:id/fail2ban/configure', { params: { id: '1' }, body: {} }],
    ['post', '/nodes/:id/fail2ban/unban', { params: { id: '1' }, body: { jail: 'sshd', ip: '203.0.113.55' } }],
    ['post', '/nodes/:id/fail2ban/remove', { params: { id: '1' } }],
    ['post', '/response/block-ip', { body: { ip: '203.0.113.55', server_id: 1 } }],
    ['post', '/response/unblock-ip', { body: { ip: '203.0.113.55', server_id: 1 } }],
    ['post', '/response/kill-pid', { body: { server_id: 1, pid: 4242 } }],
    ['post', '/response/kill-ssh', { body: { server_id: 1, src_ip: '203.0.113.55' } }],
  ];

  for (const [method, path, opts] of forbidden) {
    await assert.rejects(
      () => api(method, path, { ...opts, user: operator }),
      (err) => err.status === 403 && /требуется администратор/.test(err.message),
      `operator must be rejected on ${method} ${path}`,
    );
  }

  const now = new Date().toISOString();
  const alertId = Number(db.prepare(`
    INSERT INTO plg_sirena_alerts (server_id, rule_id, fingerprint, severity, status, title, src_ip, first_seen_at, last_seen_at, updated_at)
    VALUES (1, 'ssh_bruteforce', 'fp:rbac', 'high', 'open', 'RBAC incident', '203.0.113.88', ?, ?, ?)
  `).run(now, now, now).lastInsertRowid);

  const list = await api('get', '/alerts', { user: operator });
  assert.ok(list.data.alerts.some((a) => a.id === alertId));

  const detail = await api('get', '/alerts/:id', { params: { id: String(alertId) }, user: operator });
  assert.equal(detail.data.alert.id, alertId);

  const noted = await api('post', '/alerts/:id/notes', {
    params: { id: String(alertId) },
    body: { title: 'Комментарий', content: 'Проверяю источник' },
    user: operator,
  });
  const noteId = noted.data.notes.find((n) => n.title === 'Комментарий')?.id;
  assert.ok(noteId);

  const noteRemoved = await api('delete', '/alerts/:id/notes/:noteId', {
    params: { id: String(alertId), noteId: String(noteId) },
    user: operator,
  });
  assert.ok(!noteRemoved.data.notes.some((n) => n.id === noteId));

  const acked = await api('patch', '/alerts/:id', {
    params: { id: String(alertId) },
    body: { status: 'ack' },
    user: operator,
  });
  assert.equal(acked.data.alert.status, 'ack');

  const triaged = await api('post', '/alerts/:id/triage', {
    params: { id: String(alertId) },
    user: operator,
  });
  assert.equal(triaged.data.triage.hostname, 'EU-1');
  assert.ok(triaged.data.notes.some((n) => n.kind === 'triage'));

  const bulk = await api('post', '/alerts/bulk-status', {
    body: { ids: [alertId], status: 'resolved' },
    user: operator,
  });
  assert.equal(bulk.data.updated, 1);
  assert.equal(db.prepare('SELECT status FROM plg_sirena_alerts WHERE id = ?').get(alertId).status, 'resolved');
});

test('Windows отдельно от Linux с тем же ID, только HTTPS-сеанс администратора, неизвестные и устаревшие данные',async t=>{
  const sample = {enabled:true,sampledAt:Date.now(),windowMinutes:15,defender:false,firewall:true,rdp:true,failedLogons:9,threats:null};
  const host = {id:1,name:'Windows',enabled:false,online:true,sirena:sample};
  const changes = [];
  const {api,calls} = fixture(t,{agent:{windowsHosts:()=>[host],setWindowsEnabled:(id,value)=>{
    changes.push([id,value]); host.enabled=value;
  }}});
  const update = (params={})=>api('put','/windows/:id',{secure:true,params:{id:1},
    body:{enabled:true,threshold:9,expectedRdp:true},...params});
  for(const params of [{secure:false},{apiKey:true},{user:{role:'operator'}},{params:{id:2}},{body:{enabled:true,threshold:0,expectedRdp:true}}]) {
    await assert.rejects(update(params));
  }
  assert.deepEqual(changes,[]);
  await update();
  assert.deepEqual(changes,[[1,true]]);
  const read = async ()=>(await api('get','/nodes')).data.windows[0];
  const snapshot = await read();
  assert.equal(snapshot.status,'active');
  assert.deepEqual(snapshot.checks.map(c=>c.level),['high','ok','ok','unknown','high']);
  assert.equal((await api('get','/overview')).data.windows[0].threshold,9);
  sample.sampledAt -= 300000;
  assert.equal((await read()).status,'stale');
  assert.deepEqual((await read()).checks,[]);
  host.sirena=null;
  assert.equal((await read()).supported,false);
  assert.deepEqual(calls,[]);
});

test('Состояние Linux и Windows записывается только при изменениях, пропуск замера не закрывает предупреждение',async t=>{
  t.mock.timers.enable({apis:['Date'],now:Date.now()});
  const sample={enabled:true,sampledAt:Date.now(),windowMinutes:15,defender:false,firewall:true,rdp:false,failedLogons:2,threats:0};
  const host={id:1,name:'Win',enabled:true,online:true,sirena:sample};
  const events=[];
  const {intervals,db}=fixture(t,{agent:{windowsHosts:()=>[host]},log:(...args)=>events.push(args)});
  const poll=async()=>{t.mock.timers.tick(1000000);sample.sampledAt=Date.now();await intervals[0]();};
  await poll();
  await poll();
  sample.defender=null;
  await poll();
  sample.defender=true;
  await poll();
  assert.deepEqual(events.filter(e=>e[2].includes('Defender')).map(e=>e[0]),['warn','info']);
  assert.equal(db.prepare('SELECT count(*) n FROM plg_sirena_health').get().n,0);
});

test('Windows UI без Linux-нод включает мониторинг через API панели и экранирует имена',async t=>{
  const original=globalThis.document;
  globalThis.document={activeElement:null,addEventListener:noop,removeEventListener:noop};
  let click;
  const container={innerHTML:'',contains:()=>true,querySelector:()=>null,removeEventListener:noop,
    addEventListener:(event,fn)=>{if(event==='click' && !click)click=fn;}};
  const calls=[];
  const dispose=mount(container,{pluginId:'sirena',section:'nodes',readOnly:false,toast:noop,
    apiFetch:async(path,init)=>{
      if(path.endsWith('/windows/7'))calls.push([init.method,JSON.parse(init.body)]);
      return {nodes:[],windows:[{id:7,name:'<img>',enabled:false,supported:true,threshold:10,
        expectedRdp:false,checks:[],status:'off'}]};
    }});
  t.after(()=>{dispose();globalThis.document=original;});
  await new Promise(resolve=>setImmediate(resolve));
  assert.match(container.innerHTML,/data-win-save="7"/);
  assert.doesNotMatch(container.innerHTML,/<img>|Ноды не найдены|data-hygiene-scan-all/);
  const target={dataset:{winSave:'7'},closest:sel=>sel.includes('[data-win-save]')?target:null};
  click({target});
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(calls,[['PUT',{enabled:true,threshold:10,expectedRdp:false}]]);
});

test('Windows Defender · контроль прав, подтверждение, изоляция параметров и история',async t=>{
  const sample={enabled:true,response:true,sampledAt:Date.now(),windowMinutes:15,defender:true,firewall:true,
    rdp:true,failedLogons:2,threats:0,tamperProtection:true,uac:true,secureBoot:null,nla:false,
    lastQuickScanDays:4,lastFullScanDays:37,signatureAgeDays:3,logClears:1,lockouts:0};
  const host={id:18,name:'Win',enabled:true,online:true,sirena:sample};
  const jobs=[];
  const {api,intervals,calls}=fixture(t,{agent:{windowsHosts:()=>[host],windowsJobs:id=>id===18?jobs:[],
    enqueueWindows:(id,action)=>{const j={id,action,state:'queued'};jobs.push(j);return j;}}});
  const post=(body,opts={})=>api('post','/windows/:id/response',{secure:true,params:{id:18},body,...opts});
  const valid={action:'quick',confirm:true};
  for(const opts of [{secure:false},{apiKey:true},{user:{role:'operator'}},{params:{id:1}}]) {
    await assert.rejects(post(valid,opts));
  }
  for(const body of [{action:'full'},{...valid,confirm:false},{...valid,path:'extra'},{...valid,action:'other'}]) {
    await assert.rejects(post(body),{status:400});
  }
  sample.response=false;
  await assert.rejects(post(valid),{status:409});
  sample.response=true;
  host.online=false;
  await assert.rejects(post(valid),{status:409});
  host.online=true;
  assert.deepEqual(jobs,[]);
  sample.response=false;
  await post({action:'audit',confirm:true});
  sample.response=true;
  for(const action of ['quick','signatures','full']) await post({action,confirm:true});
  await intervals[0]();
  const {windows}= (await api('get','/nodes')).data;
  assert.deepEqual(windows[0].jobs,jobs);
  const states=Object.fromEntries(windows[0].checks.map(c=>[c.key,c.level]));
  assert.equal(states.nla,'high');
  assert.equal(states.logClears,'high');
  assert.equal(states.secureBoot,'unknown');
  assert.equal(states.signatureAgeDays,'warn');
  assert.equal(states.lastQuickScanDays,'ok');
  assert.equal(states.lastFullScanDays,'warn');
  assert(windows[0].history.some(it=>it.warning && it.title.includes('Очистки')));
  assert.deepEqual(calls,[]);
});
