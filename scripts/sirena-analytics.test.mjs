import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { register } from '../plugins/sirena/server.mjs';

const noop = () => {};

function fixture(t, notify = async () => true) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`
    CREATE TABLE servers(id INTEGER PRIMARY KEY, name TEXT, host TEXT, status TEXT, remote_panel_id INTEGER);
    INSERT INTO servers VALUES
      (1,'Alpha','alpha.example.test','online',NULL),
      (2,'Beta','beta.example.test','online',NULL),
      (3,'Gamma','gamma.example.test','online',NULL);
  `);

  const handlers = {};
  const router = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
    router[method] = (path, fn) => { handlers[`${method}${path}`] = fn; };
  }
  const menus = [];
  const widgets = [];
  const intervals = [];
  let settings;

  const restart = () => register({
    db,
    ssh: {
      runExclusive: (_, fn) => fn(),
      getCredentials: value => value,
      sudo: () => '',
      shellQuote: value => `'${String(value).replace(/'/g, `'\\''`)}'`,
      executeCommand: async (server, cmd, { input } = {}) => {
        if (!input) return { code: 0, stdout: '192.0.2.1' };
        if (/SIRENA_MODE='?block'?/.test(cmd)) {
          const ips = (cmd.match(/SIRENA_TARGET_IP='([^']*)'/)?.[1] || '').split(' ').filter(Boolean);
          return { code: 0, stdout: ips.map(ip => `BLOCKED:iptables:${ip}`).join('\n') };
        }
        return { code: 0, stdout: '' };
      },
    },
    router,
    asyncHandler: fn => fn,
    transaction: fn => fn(),
    parseId: Number,
    HttpError: class extends Error {
      constructor(code, message) {
        super(message);
        this.status = code;
      }
    },
    getSetting: () => settings,
    setSetting: (_, value) => { settings = value; },
    events: { log: noop },
    live: { notify: noop },
    telegram: { notify },
    migration: { isBackgroundPaused: () => false },
    registerNodeBadges: noop,
    registerNodeTeardown: noop,
    registerUninstallBlocker: noop,
    registerMenu: items => menus.push(items),
    registerDashboardWidget: widget => widgets.push(widget),
    scheduleInterval: (fn, ms) => intervals.push({ fn, ms }),
  });

  restart();

  async function api(method, path, { params = {}, query = {}, body = {}, user = { username: 'operator', role: 'admin' } } = {}) {
    const handler = handlers[method + path];
    assert.ok(handler, `no handler for ${method}${path}`);
    let result;
    await handler({ params, query, body, user }, { json: value => { result = value; } });
    return result;
  }

  return { db, api, menus, widgets, intervals, restart };
}

function iso(date) {
  return date.toISOString();
}

function dayKey(date) {
  return date.toISOString().slice(0, 10);
}

function insertEvent(db, { serverId, ts, category = 'ssh', severity = 'high', srcIp = null, count = 1 }) {
  const info = db.prepare(`
    INSERT INTO plg_sirena_events (server_id, ts, category, event_type, severity, title, src_ip, count)
    VALUES (?, ?, ?, 'ssh_failed', ?, 'Событие', ?, ?)
  `).run(serverId, iso(ts), category, severity, srcIp, count);
  return Number(info.lastInsertRowid);
}

function insertAlert(db, { serverId, ts, severity = 'high', status = 'open', srcIp = null, title = 'Инцидент' }) {
  const stamp = iso(ts);
  const info = db.prepare(`
    INSERT INTO plg_sirena_alerts
      (server_id, rule_id, fingerprint, severity, status, title, src_ip, first_seen_at, last_seen_at, updated_at)
    VALUES (?, 'ssh_bruteforce', ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(serverId, `fp:${serverId}:${stamp}:${Math.random()}`, severity, status, title, srcIp, stamp, stamp, stamp);
  return Number(info.lastInsertRowid);
}

test('SDK5: манифест Сирены объявляет только необходимые разрешения', () => {
  const catalog = JSON.parse(fs.readFileSync(new URL('../catalog.json', import.meta.url), 'utf8'));
  const sirena = catalog.plugins.find(plugin => plugin.id === 'sirena');
  assert.ok(sirena);
  assert.equal(sirena.sdk_version, 5);
  assert.deepEqual(sirena.permissions, ['db', 'ssh', 'telegram', 'settings', 'scheduler', 'lifecycle']);
  assert.equal(new Set(sirena.permissions).size, sirena.permissions.length);
  const allowed = new Set(['db', 'ssh', 'telegram', 'settings', 'scheduler', 'lifecycle', 'tls', 'secrets', 'protocols', 'backups', 'subscriptions']);
  assert.ok(sirena.permissions.every(permission => allowed.has(permission)));
});

test('SDK5: меню содержит «Аналитику», а dashboard widget сводит открытые инциденты', async t => {
  const { db, menus, widgets } = fixture(t);
  assert.equal(menus.length, 1);
  assert.deepEqual(menus[0].find(item => item.id === 'analytics'), {
    id: 'analytics',
    label: 'Аналитика',
    parent: 'overview',
    icon: 'activity',
    guestAllowed: false,
  });

  assert.equal(widgets.length, 1);
  const [widget] = widgets;
  assert.equal(widget.id, 'sirena-open-incidents');
  assert.equal(widget.title, 'Сирена: открытые инциденты');
  assert.equal(typeof widget.load, 'function');
  assert.deepEqual(await widget.load(), {
    value: '0',
    detail: 'Открытых инцидентов нет',
    tone: 'ok',
  });

  insertAlert(db, { serverId: 1, ts: new Date(), severity: 'critical', status: 'open' });
  insertAlert(db, { serverId: 2, ts: new Date(), severity: 'low', status: 'ack' });
  const summary = await widget.load();
  assert.equal(summary.value, '1');
  assert.equal(summary.tone, 'bad');
  assert.match(summary.detail, /Критичных: 1/);
});

test('GET /analytics возвращает контракт, суточную динамику и корреляцию source IP между нодами', async t => {
  const { db, api } = fixture(t);
  const now = Date.now();
  const recent = new Date(now - 60 * 60 * 1000);
  const oneDay = new Date(now - 26 * 60 * 60 * 1000);
  const twoDays = new Date(now - 50 * 60 * 60 * 1000);
  const threeDays = new Date(now - 74 * 60 * 60 * 1000);
  const old = new Date(now - 10 * 24 * 60 * 60 * 1000);
  const source = '203.0.113.10';

  insertEvent(db, { serverId: 1, ts: recent, severity: 'high', srcIp: source, count: 3 });
  insertEvent(db, { serverId: 2, ts: twoDays, severity: 'critical', srcIp: source, count: 2 });
  insertEvent(db, { serverId: 1, ts: oneDay, category: 'web', severity: 'medium', srcIp: '203.0.113.11', count: 4 });
  insertEvent(db, { serverId: 3, ts: old, severity: 'critical', srcIp: source, count: 99 });

  insertAlert(db, { serverId: 1, ts: oneDay, severity: 'high', status: 'open', srcIp: source });
  insertAlert(db, { serverId: 2, ts: threeDays, severity: 'critical', status: 'resolved' });
  insertAlert(db, { serverId: 3, ts: twoDays, severity: 'medium', status: 'ack' });
  insertAlert(db, { serverId: 3, ts: old, severity: 'critical', status: 'open' });

  const alertsBefore = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_alerts').get().c;
  const data = await api('get', '/analytics', { query: { days: '7' } });

  assert.deepEqual(Object.keys(data), [
    'days', 'total_events', 'total_alerts', 'open_alerts', 'affected_nodes',
    'daily', 'groups', 'categories', 'actions', 'threats',
  ]);
  assert.equal(data.days, 7);
  assert.equal(data.total_events, 9);
  assert.equal(data.total_alerts, 3);
  assert.equal(data.open_alerts, 2);
  assert.equal(data.affected_nodes, 2);

  assert.equal(data.daily.length, 7);
  assert.ok(data.daily.every(day => Object.keys(day).join(',') === 'date,events,alerts'));
  assert.equal(data.daily.find(day => day.date === dayKey(recent))?.events, 3);
  assert.equal(data.daily.find(day => day.date === dayKey(twoDays))?.events, 2);
  assert.equal(data.daily.find(day => day.date === dayKey(oneDay))?.alerts, 1);
  assert.equal(data.daily.find(day => day.date === dayKey(twoDays))?.alerts, 1);
  assert.equal(data.daily.find(day => day.date === dayKey(threeDays))?.alerts, 1);
  assert.equal(data.daily.reduce((sum, day) => sum + day.events, 0), 9);
  assert.equal(data.daily.reduce((sum, day) => sum + day.alerts, 0), 3);

  assert.equal(data.groups.length, 1);
  assert.deepEqual(data.groups[0], {
    source,
    nodes: ['Alpha', 'Beta'],
    count: 5,
    severity: 'critical',
    last_at: iso(recent),
  });

  assert.deepEqual(data.categories, [
    { category: 'ssh', count: 5 },
    { category: 'web', count: 4 },
  ]);
  assert.deepEqual(data.actions, []);

  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_alerts').get().c, alertsBefore);
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_blocks').get().c, 0);
});

test('audit trail фиксирует реального оператора при одиночном и массовом изменении инцидентов', async t => {
  const { db, api } = fixture(t);
  const now = new Date();
  const first = insertAlert(db, { serverId: 1, ts: now, title: 'Перебор SSH', srcIp: '198.51.100.10' });
  const second = insertAlert(db, { serverId: 2, ts: now, title: 'Сканирование', srcIp: '198.51.100.11' });

  await api('patch', '/alerts/:id', {
    params: { id: String(first) },
    body: { status: 'ack' },
    user: { username: 'irina', role: 'admin' },
  });
  await api('post', '/alerts/bulk-status', {
    body: { ids: [second], status: 'resolved' },
    user: { username: 'security-lead', role: 'admin' },
  });

  const data = await api('get', '/analytics', { query: { days: '1' } });
  assert.equal(data.actions.length, 2);
  assert.ok(data.actions.every(action => Object.keys(action).join(',') === 'ts,action,actor,detail'));
  const patchAction = data.actions.find(action => action.actor === 'irina');
  assert.equal(patchAction.action, 'status_change');
  assert.match(patchAction.detail, new RegExp(`Инцидент #${first}`));
  assert.match(patchAction.detail, /open → ack/);
  const bulkAction = data.actions.find(action => action.actor === 'security-lead');
  assert.equal(bulkAction.action, 'status_change');
  assert.match(bulkAction.detail, new RegExp(`Инцидент #${second}`));
  assert.match(bulkAction.detail, /open → resolved/);
  assert.ok(Date.parse(patchAction.ts) <= Date.now());
});

test('audit trail фиксирует SSH-реагирование и закрытие правилом исключения', async t => {
  const { db, api } = fixture(t);
  db.exec('INSERT INTO plg_sirena_nodes(server_id, installed) VALUES(1,1)');
  const ip = '45.148.10.20';
  insertAlert(db, { serverId: 1, ts: new Date(), status: 'open', srcIp: ip, title: 'Перебор SSH' });

  const preview = await api('post', '/response/ssh-preview', {
    body: { all_open: true },
    user: { username: 'responder', role: 'admin' },
  });
  let step;
  let first = true;
  do {
    step = await api('post', '/response/ssh-step', {
      body: { token: preview.token, ...(first ? { duration_min: 1440 } : {}) },
      user: { username: 'responder', role: 'admin' },
    });
    first = false;
  } while (step.remaining > 0);
  assert.equal(step.resolved, 1);

  const exclusionIp = '198.51.100.77';
  insertAlert(db, { serverId: 2, ts: new Date(), status: 'open', srcIp: exclusionIp, title: 'Повторяющийся сканер' });
  await api('post', '/exclusions', {
    body: { name: 'Известный сканер', src_ip: exclusionIp },
    user: { username: 'exclusion-admin', role: 'admin' },
  });

  const data = await api('get', '/analytics', { query: { days: '1' } });
  const sshAction = data.actions.find(action => action.action === 'ssh_response_resolve');
  assert.equal(sshAction.actor, 'responder');
  assert.match(sshAction.detail, new RegExp(ip.replaceAll('.', '\\.')));
  assert.match(sshAction.detail, /Инцидент закрыт/);
  const exclusionAction = data.actions.find(action => action.action === 'exclusion_resolve');
  assert.equal(exclusionAction.actor, 'exclusion-admin');
  assert.match(exclusionAction.detail, /Известный сканер/);
  assert.match(exclusionAction.detail, /open → resolved/);
});

test('analytics валидирует days, использует 7 дней по умолчанию и закрыт для гостя', async t => {
  const { api } = fixture(t);
  const data = await api('get', '/analytics');
  assert.equal(data.days, 7);
  await assert.rejects(
    api('get', '/analytics', { query: { days: '2' } }),
    { status: 400 },
  );
  await assert.rejects(
    api('get', '/analytics', { query: { days: '7' }, user: { username: 'guest', role: 'guest' } }),
    { status: 403 },
  );
});

test('analytics ограничивает выборки, а retention удаляет старый audit trail', async t => {
  const { db, api, intervals } = fixture(t);
  const now = new Date();
  const insertAudit = db.prepare(`
    INSERT INTO plg_sirena_audit_actions (alert_id, actor, action, detail, created_at)
    VALUES (NULL, 'operator', 'status_change', 'detail', ?)
  `);
  for (let i = 0; i < 55; i++) {
    insertAudit.run(new Date(now.getTime() - i * 1000).toISOString());
  }
  for (let i = 0; i < 24; i++) {
    const source = `198.51.100.${i + 1}`;
    insertEvent(db, { serverId: 1, ts: now, srcIp: source });
    insertEvent(db, { serverId: 2, ts: now, srcIp: source });
  }

  const bounded = await api('get', '/analytics', { query: { days: '1' } });
  assert.equal(bounded.actions.length, 50);
  assert.equal(bounded.groups.length, 20);

  const oldTs = new Date(now.getTime() - 20 * 24 * 60 * 60 * 1000).toISOString();
  const recentTs = new Date(now.getTime() + 1000).toISOString();
  insertAudit.run(oldTs);
  insertAudit.run(recentTs);
  assert.equal(intervals.length, 1);
  await intervals[0].fn();
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_audit_actions WHERE created_at = ?').get(oldTs).c, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_audit_actions WHERE created_at = ?').get(recentTs).c, 1);
});

test('Угрозы: события с IP, UTC, сгруппированные повторы, ASN, страны и локальный риск', async t => {
  const { db, api } = fixture(t);
  const ts = new Date();
  const ip = '2001:db8::1';
  const event = opts => insertEvent(db, { serverId: 1, ts, srcIp: ip, ...opts });
  event({ severity: 'critical', count: 60 });
  event({ serverId: 2, count: 3 });
  event({ serverId: 3, severity: 'medium' });
  event({ severity: 'low', count: 10 });
  event({ srcIp: null, count: 123 });
  event({ ts: new Date(ts.getTime() - 86400000), count: 50 });
  event({ srcIp: '198.51.100.1', count: 8 });
  event({ srcIp: '198.51.100.2', severity: 'medium' });
  db.prepare('INSERT INTO plg_sirena_sources VALUES(1,?,?,?,?)').run(ip, 'DE', 64500, 'Example');
  db.exec("INSERT INTO plg_sirena_blocks(server_id,ip,created_at,country) VALUES(1,'198.51.100.1','2026-01-01','FR')");
  const { threats: d } = await api('get', '/analytics', { query: { days: '1' } });
  assert.equal(d.total, 73);
  assert.equal(d.unique, 3);
  assert.equal(d.located, 72);
  assert.equal(d.identified, 64);
  assert.equal(d.heat[(ts.getUTCDay()+6)%7][ts.getUTCHours()], 73);
  assert.equal(d.heat.flat().reduce((a,b) => a+b), 73);
  assert.deepEqual(d.countries.map(c => [c.code,c.hits]), [['DE',64],['FR',8]]);
  assert.equal(d.networks[0].provider, 'Example');
  assert.equal(d.networks[0].hits, 64);
  assert.equal(d.nodes[0].name, 'Alpha');
  assert.equal(d.nodes[0].hits, 69);
  assert.equal(d.sources[0].ip, ip);
  assert.deepEqual(d.sources.map(r => r.score), [100, 50, 15]);
  assert.equal(d.countries[0].top[0].nodes, 3);
});

test('Угрозы: лимиты рейтингов и очистка устаревших профилей', async t => {
  const { db, api, intervals } = fixture(t);
  const profile = db.prepare("INSERT INTO plg_sirena_sources VALUES(1,?,'JP',?,'Example')");
  for (let i=1; i<=15; i++) {
    const srcIp = '203.0.113.' + i;
    insertEvent(db, { serverId: 1, ts: new Date(), srcIp, count: i });
    profile.run(srcIp, 64500 + i);
  }
  profile.run('192.0.2.1', 64499);
  const { threats } = await api('get', '/analytics');
  assert.equal(threats.networks.length, 10);
  assert.equal(threats.sources.length, 10);
  assert.equal(threats.countries[0].top.length, 3);
  assert.equal(threats.countries[0].top[0].hits, 15);
  await intervals[0].fn();
  assert.equal(db.prepare('SELECT COUNT(*) n FROM plg_sirena_sources').get().n, 15);
});

test('Центр безопасности: свежесть агента и аудита, незакрытые инциденты и фильтр ноды', async t => {
  const { db, api, menus } = fixture(t);
  assert.equal(menus[0].find(x => x.id === 'security').guestAllowed, false);
  const recent = new Date(Date.now() - 30000);
  const old = new Date(Date.now() - 8 * 86400000);
  const node = db.prepare("INSERT INTO plg_sirena_nodes(server_id, installed, status, last_sync_at) VALUES(?,1,'running',?)");
  node.run(1, iso(recent));
  node.run(2, iso(old));
  const audit = db.prepare("INSERT INTO plg_sirena_node_hygiene VALUES(?,?,80,?,?)");
  audit.run(1, 60, JSON.stringify([{ status: 'fail', title: 'SSH', weight: 20 }]), iso(recent));
  audit.run(2, 80, JSON.stringify([{ status: 'pass', title: 'SSH' }]), iso(old));
  const id = insertAlert(db, { serverId: 2, ts: recent, status: 'investigating', severity: 'critical' });
  insertAlert(db, { serverId: 1, ts: recent, status: 'resolved' });
  db.prepare("INSERT INTO plg_sirena_audit_actions(alert_id,actor,action,detail,created_at) VALUES(?,'admin','note_added','note',?)").run(id, iso(new Date()));
  const data = await api('get','/security',{query:{node:'2'}});
  assert.equal(data.healthy, 1);
  assert.equal(data.incidents, 1);
  assert.equal(data.critical, 1);
  assert.equal(data.fresh, 1);
  assert.equal(data.nodes[0].server_id, 2);
  assert.equal(data.nodes[0].agent, 'stale');
  assert.equal(data.nodes[0].audit_stale, true);
  assert.equal(data.nodes.find(n=>n.server_id===3).score, null);
  assert.equal(data.nodes.find(n=>n.server_id===1).score, 75);
  assert.deepEqual(data.timeline.map(e=>[e.id,e.action]), [[id,'note_added'],[id,'created']]);
  assert.equal(data.schedules.length, 2);
  assert.ok(data.schedules.every(r=>!r.enabled));
});

test('Отчёты: завершённые периоды UTC, расписание, отсутствие дублей и сырых данных', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-01-05T08:30:00Z') });
  const messages = [];
  const { db, api, intervals, restart } = fixture(t, async text => { messages.push(text); return true; });
  const tick = intervals[0].fn;
  for (const [ts, count] of [['2025-12-28T23:59:59Z',1],['2025-12-29T00:00:00Z',2],['2026-01-04T23:59:59Z',4],['2026-01-05T00:00:00Z',8]]) {
    insertEvent(db, { serverId: 1, ts: new Date(ts), count, srcIp: '192.0.2.1' });
  }
  insertAlert(db, { serverId: 1, ts: new Date('2026-01-04T11:00:00Z'), title:'secret-log' });
  const { reports } = await api('get','/security');
  assert.equal(reports.daily.period,'2026-01-04');
  assert.equal(reports.weekly.period,'2025-12-29 — 2026-01-04');
  assert.equal(reports.daily.events,4);
  assert.equal(reports.weekly.events,6);
  assert.equal(reports.daily.incidents,1);
  await tick();
  for (const kind of ['daily','weekly']) await api('put','/security/reports',{body:{ kind, enabled:true, hour:9 }});
  t.mock.timers.tick(600000);
  await tick();
  assert.equal(messages.length,0);
  t.mock.timers.tick(1200000);
  await tick();
  assert.deepEqual(messages,[reports.daily.text,reports.weekly.text]);
  assert.doesNotMatch(messages.join(''),/192\.0\.2\.1|secret-log/);
  restart();
  t.mock.timers.tick(3600000);
  await intervals.at(-1).fn();
  assert.equal(messages.length,2);
  t.mock.timers.tick(86400000);
  await tick();
  assert.equal(messages.length,3);
  assert.match(messages[2], /2026-01-05/);
});

test('Отчёты: отказ Telegram, отложенный повтор, лимит попыток и выключение', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-02-02T10:00:00Z') });
  let calls = 0;
  const { api, intervals } = fixture(t, async () => { if (++calls === 1) throw Error('offline'); return false; });
  const body = { kind:'daily', enabled:true, hour:8 };
  for (const [method,path] of [['get','/security'],['put','/security/reports']]) {
    await assert.rejects(api(method,path,{body,user:{role:'operator'}}), {status:403});
  }
  await assert.rejects(api('put','/security/reports',{body:{...body,hour:24}}), {status:400});
  await api('put','/security/reports',{body});
  for (let i=0;i<9;i++) {
    await intervals[0].fn();
    t.mock.timers.tick(1800000);
    assert.equal(calls,Math.min(3, Math.floor(i/2)+1));
  }
  const r = (await api('get','/security')).schedules.find(x=>x.kind==='daily');
  assert.equal(r.sent_at,null);
  assert.equal(r.attempts,3);
  await api('put','/security/reports',{body:{...body,enabled:false}});
  t.mock.timers.tick(86400000);
  await intervals[0].fn();
  assert.equal(calls,3);
});
