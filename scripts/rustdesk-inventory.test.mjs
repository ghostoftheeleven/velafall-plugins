import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { register } from '../plugins/rustdesk/server.mjs';

test('RustDesk observes each instance independently and expires stale checks', async t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT, host TEXT, remote_panel_id INTEGER, rustdesk_public_key TEXT);
    INSERT INTO servers VALUES (1,'one','first.example',NULL,'a'),(2,'two','second.example',NULL,'b');`);
  const services = new Map(), routes = new Map();
  let health, widget;
  let output = '';
  let calls = 0;
  register({
    router: Object.fromEntries(['post','put','patch','delete','get'].map(m => [m, (path, fn) => routes.set(m + path, fn)])),
    db, parseId: Number, asyncHandler: fn => fn,
    services: {
      register: item => services.set(item.serverId, item),
      unregister: (id, serverId) => { assert.equal(id, 'rustdesk'); services.delete(serverId); },
    },
    agent: { async run() { calls++; return { code: 0, stdout: output, stderr: '' }; } },
    ssh: { runExclusive: (_, fn) => fn() },
    health: { register: fn => { health = fn; } },
    live: { notify() {} }, events: { log() {} },
    registerDashboardWidget: item => { widget = item; },
  });
  assert.equal(services.size, 2);
  assert.equal(services.get(1).status, 'unknown');
  assert.equal((await health()).details.unknown, 2);
  assert.equal(calls, 0);
  const check = async (id, hbbs, hbbr) => {
    output = ['---DEMENTIA_RUSTDESK_STATUS---','hbbs=' + hbbs,'hbbr=' + hbbr,'public_key=-',
      'relay_host=-','---END_DEMENTIA_RUSTDESK_STATUS---'].join('\n');
    await routes.get('get/servers/:id/status')({ params: { id } }, { json() {} });
  };
  await check(1, 'running', 'running');
  await check(2, 'running', 'stopped');
  assert.equal(services.get(1).status, 'running');
  assert.equal(services.get(2).status, 'degraded');
  assert.match(services.get(2).detail, /hbbr/);
  assert.equal((await widget.load()).value, '1 / 2');
  assert.equal((await health()).status, 'warn');
  const realNow = Date.now();
  t.mock.method(Date, 'now', () => realNow + 301000);
  assert.equal((await health()).details.unknown, 2);
  assert.equal(calls, 2);
  await check(1, 'missing', 'missing');
  assert.equal(services.has(1), false);
  assert.equal(services.size, 1);
});
