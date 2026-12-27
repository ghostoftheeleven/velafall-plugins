import assert from 'node:assert/strict';
import test from 'node:test';
import { fixture, stamp } from './sirena-studio-fixture.mjs';

// Count statement executions, including repeated uses of the same prepared query.
function countStatements(t, db, matches) {
  const prepare = db.prepare.bind(db);
  let calls = 0;
  t.mock.method(db, 'prepare', sql => {
    const statement = prepare(sql);
    if (matches(sql)) {
      for (const method of ['get', 'all', 'iterate', 'run']) {
        const run = statement[method].bind(statement);
        t.mock.method(statement, method, (...args) => {
          calls++;
          return run(...args);
        });
      }
    }
    return statement;
  });
  return () => calls;
}

const countReads = (t, db, table) => countStatements(t, db, sql => sql.includes(table) && /SELECT/i.test(sql));

test('список узлов читает до десяти последних переходов для каждой пары платформа/номер за один запрос', async t => {
  const windows = () => [{ id: 1, name: 'Win 1', enabled: false }, { id: 3, name: 'Win 3', enabled: true }];
  const { db, api } = fixture(t, { windows });
  const add = db.prepare('INSERT INTO plg_sirena_transitions(target,ts,warning,title) VALUES(?,?,?,?)');
  for (let i = 0; i < 14; i++) {
    for (const target of ['win/1', 'linux/1', 'linux/99']) {
      add.run(target, stamp(i), i % 2, target + '#' + i);
    }
  }
  const reads = countReads(t, db, 'plg_sirena_transitions');
  const page = await api('get /nodes');
  for (const [items, prefix] of [[page.nodes,'linux'], [page.windows,'win']]) {
    assert.equal(items.length, 2);
    assert.deepEqual(items[0].history.map(row => row.title), Array.from({ length: 10 }, (_, i) => prefix + '/1#' + (13 - i)));
    assert.deepEqual(Object.keys(items[0].history[0]).sort(), ['title', 'ts', 'warning']);
    assert.deepEqual(items[1].history, []);
  }
  assert.equal(reads(), 1);
});

test('подробный список получает задания вместе с хостами и оставляет десять последних для каждой машины', async t => {
  const jobs = Array.from({ length: 25 }, (_, i) => ({ id: 25 - i, state: 'succeeded' }));
  const requests = [];
  const { api } = fixture(t, { windows: details => {
    requests.push(details);
    return [{ id: 2, name: 'Win 2', jobs }, { id: 4, name: 'Win 4', jobs: [] }];
  } });
  const { windows } = await api('get /nodes');
  assert.deepEqual(requests, [true]);
  assert.deepEqual(windows[0].jobs, jobs.slice(0, 10));
  assert.deepEqual(windows[1].jobs, []);
  assert.equal(jobs.length, 25);
});

test('все адреса карточки проверяются вместе и только по активным блокировкам нужной ноды', async t => {
  const { db, api } = fixture(t);
  const insert = db.prepare(`INSERT INTO plg_sirena_events(id,server_id,ts,category,event_type,severity,title,src_ip)
    VALUES (?,1,?,'ssh','ssh_login','info','Вход',?)`);
  const event_ids = Array.from({ length: 100 }, (_, i) => i + 1);
  for (const id of event_ids) insert.run(id, stamp(), '192.0.2.' + id);
  const { alert } = await api('post /alerts', { title: 'Связи', src_ip: '192.0.2.1', server_id: 1, event_ids });
  const block = db.prepare('INSERT INTO plg_sirena_blocks(server_id,ip,created_at,active) VALUES(?,?,?,?)');
  block.run(1, '192.0.2.1', stamp(), 1);
  block.run(1, '192.0.2.2', stamp(), 0);
  block.run(2, '192.0.2.3', stamp(), 1);
  block.run(1, '192.0.2.5', stamp(), 1);
  const reads = countReads(t, db, 'plg_sirena_blocks');
  const view = await api('get /alerts/:id', {}, { id: alert.id });
  assert.equal(view.alert.is_blocked, true);
  assert.equal(view.iocs.ips.length, 100);
  assert.deepEqual(view.iocs.ips.filter(row => row.blocked_on_node).map(row => row.ip).sort(), ['192.0.2.1', '192.0.2.5']);
  assert.equal(reads(), 1);
});

test('массовое закрытие пересчитывает счётчики только затронутых узлов одной командой', async t => {
  let counts;
  const { api, db, install } = fixture(t, { seed(database) {
    counts = countStatements(t, database, sql => /UPDATE plg_sirena_nodes[^;]*events_total/i.test(sql));
  } });
  const add = db.prepare(`INSERT INTO plg_sirena_alerts
      (server_id,rule_id,fingerprint,severity,title,first_seen_at,last_seen_at,updated_at)
      VALUES(?,'example','demo','medium','demo',?,?,?)`);
  const event = db.prepare(`INSERT INTO plg_sirena_events(server_id,ts,category,event_type,severity,title)
      VALUES(?,?,'ssh','ssh_login','info','example')`);
  const ids = [];
  for (let id = 1; id <= 101; id++) {
    install(id);
    event.run(id, stamp());
    if (id < 101) ids.push(add.run(id, stamp(), stamp(), stamp()).lastInsertRowid);
    if (id % 2 === 0) add.run(id, stamp(), stamp(), stamp());
  }
  const { updated } = await api('post /alerts/bulk-status', { ids: [...ids, ids[0]], status: 'resolved' });
  assert.equal(updated, 100);
  const nodes = db.prepare('SELECT * FROM plg_sirena_nodes ORDER BY server_id').all();
  assert.equal(nodes.length, 101);
  for (const row of nodes) {
    assert.equal(row.events_total, row.server_id === 101 ? 0 : 1);
    assert.equal(row.open_alerts, Number(row.server_id % 2 === 0));
  }
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM plg_sirena_audit_actions WHERE action='status_change'").get().n, 100);
  assert.equal(counts(), 1);
  assert.equal((await api('post /alerts/bulk-status', { ids, status:'resolved' })).updated, 0);
  assert.equal(counts(), 1);
});
